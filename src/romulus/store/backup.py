"""Backup and restore of a ROMULUS home's durable state: the database, the published reports and the site file.

A backup is taken online. The database is copied with SQLite's backup API from a read-only connection that holds one
read transaction for the whole copy, so the copy is one consistent snapshot while the web UI or a hunt keeps writing
(a stepped backup without that transaction starts again at every commit by another connection and may never end).
Nothing is written to the source home. Everything is streamed: the database in page steps, every other file in
fixed-size chunks that are hashed as they are copied, and the checksum list one line at a time, so memory does not grow
with the size of the store.

A backup directory mirrors the home's layout (`db/romulus.db`, `reports/`, `site/`, and `.env` only on request) beside
`BUILD` (what made it) and `SHA256SUMS` (written last: a directory without it is not a finished backup). Restore
verifies every checksum before it writes anything, copies only what the checksum list names, and puts each file in
place under its final name only once its copy is complete and checked.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import sqlite3
import time
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager, suppress
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

from sqlalchemy import create_engine
from sqlalchemy import exc as sa_exc

from romulus.store.db import integrity_check, maintenance_lease, make_read_only_engine, schema_heads

# Files are read, hashed and written this many bytes at a time.
CHUNK_BYTES = 1024 * 1024
# The database is copied this many pages per step (64 MiB of 4 KiB pages): small enough to report progress and to
# let the copy be interrupted, large enough that a store of a hundred gigabytes is a couple of thousand steps.
STEP_PAGES = 16_384
# Progress is reported at most this often.
PROGRESS_SECONDS = 5.0
# How long the source connection waits for another process's lock, per statement.
BUSY_TIMEOUT_MS = 30_000
# The most problem lines of a kind a refusal or a note names; the count is always given in full.
NAMED = 20
# Free space asked for beyond the bytes to be written.
SPACE_MARGIN = 64 * 1024 * 1024
# A file that keeps changing while it is copied (a report being written) is copied again this many times.
COPY_ATTEMPTS = 3

DB_ENTRY = "db/romulus.db"
ENV_ENTRY = ".env"
BUILD_ENTRY = "BUILD"
SUMS_NAME = "SHA256SUMS"
# The directory trees of a home that a backup carries, copied whole.
TREES = ("reports", "site")
# What follows a working file's name while restore is still writing it.
PARTIAL_SUFFIX = ".restoring"
WEB_PID_FILE = "web.pid"

_SUMS_LINE = re.compile(r"([0-9a-f]{64}) [ *](.+)")

Say = Callable[[str], None]


class BackupRefused(RuntimeError):
    """The backup or restore was not done, or was stopped; the message says why and what to do."""


def _quiet(_message: str) -> None:
    return None


@contextmanager
def private_umask() -> Iterator[None]:
    """Files and directories created inside the block are private to their owner (umask 077)."""
    previous = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(previous)


def _open_private(path: Path, *, exclusive: bool = False) -> int:
    """A new or emptied file opened for writing, readable and writable by its owner only."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0) | (os.O_EXCL if exclusive else 0)
    return os.open(path, flags, 0o600)


def _private_dir(path: Path) -> None:
    """Create the directory, and every missing directory above it, for its owner only."""
    missing = []
    probe = path
    while not probe.exists() and probe.parent != probe:
        missing.append(probe)
        probe = probe.parent
    for directory in reversed(missing):
        directory.mkdir(mode=0o700, exist_ok=True)


def hash_file(path: Path, chunk_bytes: int = CHUNK_BYTES) -> tuple[str, int]:
    """(SHA-256, size) of a file, read `chunk_bytes` at a time into one buffer."""
    digest = hashlib.sha256()
    buffer = memoryview(bytearray(chunk_bytes))
    size = 0
    with path.open("rb", buffering=0) as handle:
        while count := handle.readinto(buffer):
            digest.update(buffer[:count])
            size += count
    return digest.hexdigest(), size


def copy_file(source: Path, target: Path, chunk_bytes: int = CHUNK_BYTES) -> tuple[str, int]:
    """Copy one file in chunks to a private file and return the (SHA-256, size) of what was written. The copy is
    flushed to the disk before this returns."""
    digest = hashlib.sha256()
    buffer = memoryview(bytearray(chunk_bytes))
    size = 0
    with source.open("rb", buffering=0) as reader, os.fdopen(_open_private(target), "wb", buffering=0) as writer:
        while count := reader.readinto(buffer):
            digest.update(buffer[:count])
            writer.write(buffer[:count])
            size += count
        os.fsync(writer.fileno())
    return digest.hexdigest(), size


def _immutable(path: Path) -> sqlite3.Connection:
    """A read-only connection to a database file that nothing else has open: no lock is taken and no side file
    (-wal, -shm) is created beside it, so the file's checksum stays what it was."""
    return sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro&immutable=1", uri=True)


def quick_check(path: Path) -> str:
    """`PRAGMA quick_check` on a database copy: "ok", or its first problem lines joined by "; "."""
    with _closing(_immutable(path)) as connection:
        lines = [str(row[0]) for row in connection.execute(f"PRAGMA quick_check({NAMED})")]
    return "ok" if lines == ["ok"] else "; ".join(lines) or "no result"


@contextmanager
def _closing(connection: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    try:
        yield connection
    finally:
        connection.close()


def snapshot_database(source: Path, target: Path, *, step_pages: int = STEP_PAGES,
                      progress: Callable[[int, int, int], None] | None = None) -> dict:
    """Copy the database at `source` to the new file `target` as one consistent snapshot, `step_pages` pages at a
    time. The source is opened read-only and is never written. `progress(pages_done, pages_total, page_size)` is
    called after every step. Returns the copy's page count, page size, size in bytes and the number of steps."""
    reader = sqlite3.connect(f"{source.resolve().as_uri()}?mode=ro", uri=True, timeout=BUSY_TIMEOUT_MS / 1000,
                             isolation_level=None)
    steps = 0
    try:
        reader.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_MS}")
        # One read transaction for the whole copy. Its first read fixes the snapshot; every step then copies pages
        # of that snapshot, whatever other connections commit meanwhile. Writers are not blocked (the store is in
        # WAL mode); the write-ahead log cannot be folded back past this snapshot until the copy ends.
        reader.execute("BEGIN")
        reader.execute("SELECT count(*) FROM sqlite_schema").fetchone()
        page_size = int(reader.execute("PRAGMA page_size").fetchone()[0])
        os.close(_open_private(target, exclusive=True))
        writer = sqlite3.connect(target)
        try:
            def step(_status: int, remaining: int, total: int) -> None:
                nonlocal steps
                steps += 1
                if progress is not None:
                    progress(total - remaining, total, page_size)

            reader.backup(writer, pages=step_pages, progress=step, sleep=0.05)
            pages = int(writer.execute("PRAGMA page_count").fetchone()[0])
        finally:
            writer.close()
        reader.execute("ROLLBACK")
    finally:
        reader.close()
    return {"pages": pages, "page_size": page_size, "bytes": target.stat().st_size, "steps": steps}


def pid_alive(pid: int) -> bool:
    """Whether a process with this id exists. A process this account may not signal counts as alive."""
    if pid <= 0:
        return False
    if os.name == "nt":
        # os.kill would end the process here: ask the system for it instead
        import ctypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = kernel.OpenProcess(0x1000, False, pid)          # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return ctypes.get_last_error() == 5                  # access denied: it exists
        try:
            code = ctypes.c_ulong()
            return bool(kernel.GetExitCodeProcess(handle, ctypes.byref(code))) and code.value == 259   # STILL_ACTIVE
        finally:
            kernel.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def live_web_pid(home: Path, alive: Callable[[int], bool] = pid_alive) -> int | None:
    """The pid the home's web UI recorded when the start script launched it, while that process is alive."""
    try:
        pid = int((home / WEB_PID_FILE).read_text(encoding="ascii", errors="replace").strip()[:20])
    except (OSError, ValueError):
        return None
    return pid if alive(pid) else None


def build_commit(home: Path) -> str:
    """The commit the install scripts recorded for the running code, or "unknown"."""
    for candidate in (Path(__file__).resolve().parents[3] / "DEPLOYED_COMMIT", home / "app" / "DEPLOYED_COMMIT"):
        try:
            with candidate.open(encoding="utf-8", errors="replace") as handle:
                line = handle.readline(200).strip()
        except OSError:
            continue
        if line and line.isprintable():
            return line
    return "unknown"


def _leases(db: Path, *, now: datetime | None = None, immutable: bool) -> list[str]:
    """The hunts holding an unexpired worker lease in this database, read without writing."""
    from romulus.store.repo import Repo
    engine = make_read_only_engine(db, immutable=immutable)
    try:
        return Repo(engine).hunts_with_live_lease(now)
    finally:
        engine.dispose()


def _schema(db: Path) -> str:
    """The migration heads a database copy records, for the backup's BUILD file."""
    engine = make_read_only_engine(db, immutable=True)
    try:
        return ",".join(sorted(schema_heads(engine)[0])) or "none"
    except (sa_exc.DBAPIError, sqlite3.Error):
        return "unreadable"
    finally:
        engine.dispose()


def _unfinished(db: Path) -> list[str]:
    """The hunts a database records as planned or running."""
    from sqlalchemy import select

    from romulus.store import schema as t
    engine = make_read_only_engine(db, immutable=True)
    try:
        with engine.connect() as connection:
            return list(connection.execute(select(t.hunt.c.id).where(
                t.hunt.c.execution_state.in_(("planned", "running"))).order_by(t.hunt.c.id)).scalars())
    finally:
        engine.dispose()


def _tree_files(root: Path, skipped: list[str]) -> Iterator[Path]:
    """Every regular file under `root`, directory by directory in name order. Symbolic links and special files are
    never followed or copied: each is added to `skipped`."""
    stack = [root]
    while stack:
        directory = stack.pop()
        try:
            entries = sorted(os.scandir(directory), key=lambda entry: entry.name)
        except OSError as error:
            skipped.append(f"{directory} (cannot be listed: {error.strerror or error})")
            continue
        for entry in entries:
            path = Path(entry.path)
            if entry.is_symlink():
                skipped.append(f"{path} (a symbolic link)")
            elif entry.is_dir(follow_symlinks=False):
                stack.append(path)
            elif entry.is_file(follow_symlinks=False):
                yield path
            else:
                skipped.append(f"{path} (not a regular file)")


def _entry_name(path: Path, root: Path) -> str | None:
    """The file's name in the checksum list (relative, with forward slashes), or None when the list cannot carry it
    (a line break or a backslash in the name)."""
    name = path.relative_to(root).as_posix()
    return None if any(mark in name for mark in ("\n", "\r", "\\")) else name


def _named(items: list[str]) -> str:
    return "; ".join(items[:NAMED]) + (f"; and {len(items) - NAMED} more" if len(items) > NAMED else "")


def _free_bytes(path: Path) -> int:
    probe = path
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    return shutil.disk_usage(probe).free


def _inside(path: Path, parent: Path) -> bool:
    return path == parent or parent in path.parents


class _Progress:
    """Reports a long copy at most every PROGRESS_SECONDS, and always its last step."""

    def __init__(self, say: Say, what: str):
        self.say, self.what = say, what
        self.last = time.monotonic()

    def __call__(self, done: int, total: int, page_size: int) -> None:
        now = time.monotonic()
        if done < total and now - self.last < PROGRESS_SECONDS:
            return
        self.last = now
        share = 100.0 * done / total if total else 100.0
        self.say(f"{self.what}: {done:,} of {total:,} pages ({done * page_size / 1e6:,.0f} MB, {share:.0f}%)")


def create_backup(home: Path, target: Path, *, env_file: Path | None = None, with_env: bool = False,
                  say: Say = _quiet, step_pages: int = STEP_PAGES) -> dict:
    """Back the home's database, reports and site file up into the new or empty directory `target`. Nothing in the
    home is written. Raises BackupRefused when the backup cannot start or its database copy fails its check; the
    summary's `notes` name everything a finished backup does not hold."""
    home, target = home.resolve(), target.resolve()
    database = home / "db" / "romulus.db"
    if not database.is_file():
        raise BackupRefused(f"no database at {database}: nothing to back up")
    if target.exists() and (not target.is_dir() or any(target.iterdir())):
        raise BackupRefused(f"{target} exists and is not an empty directory: give a new or empty directory")
    for inner in (home / "db", *(home / tree for tree in TREES), home / "stage", home / "logs"):
        if _inside(target, inner):
            raise BackupRefused(f"{target} is inside {inner}, which ROMULUS writes to: give a directory outside it")
    if target == home:
        raise BackupRefused(f"{target} is the ROMULUS home itself: give a directory of its own")
    if with_env and (env_file is None or not env_file.is_file()):
        raise BackupRefused(f"--with-env: no .env file at {env_file}")
    skipped: list[str] = []
    needed = database.stat().st_size
    wal = database.with_name(database.name + "-wal")
    with suppress(OSError):
        needed += wal.stat().st_size
    for tree in TREES:
        if (home / tree).is_dir():
            for path in _tree_files(home / tree, []):
                with suppress(OSError):
                    needed += path.stat().st_size
    free = _free_bytes(target)
    if free < needed + SPACE_MARGIN:
        raise BackupRefused(f"{target} has {free / 1e9:.1f} GB free and the backup needs about {needed / 1e9:.1f} GB")

    started = datetime.now(UTC)
    _private_dir(target)
    _private_dir(target / "db")
    partial_sums = target / (SUMS_NAME + ".partial")
    notes: list[str] = []
    changed: list[str] = []
    files = 0
    total_bytes = 0
    with os.fdopen(_open_private(partial_sums), "w", encoding="utf-8", newline="\n") as sums:
        def record(name: str, digest: str, size: int) -> None:
            nonlocal files, total_bytes
            sums.write(f"{digest}  {name}\n")
            files += 1
            total_bytes += size

        copy = target / "db" / "romulus.db"
        say(f"copying the database {database} (one snapshot; the home is not written)")
        try:
            snapshot = snapshot_database(database, copy, step_pages=step_pages,
                                         progress=_Progress(say, "database"))
        except (sqlite3.Error, OSError) as error:
            raise BackupRefused(f"the database could not be copied: {error}. {target} holds an unfinished backup "
                                f"(no {SUMS_NAME}); remove it") from error
        say(f"checking the copy ({snapshot['bytes'] / 1e6:,.0f} MB; quick_check reads all of it)")
        try:
            verdict = quick_check(copy)
        except sqlite3.Error as error:
            verdict = f"could not be read: {error}"
        if verdict != "ok":
            raise BackupRefused(f"the database copy failed its check ({verdict}). {target} holds an unfinished "
                                f"backup (no {SUMS_NAME}); remove it, run `romulus doctor` and read db.integrity")
        say("hashing the copy")
        record(DB_ENTRY, *hash_file(copy))

        running: list[str] | None
        try:
            running = _leases(copy, now=started, immutable=True)
        except (sa_exc.DBAPIError, sqlite3.Error):
            running = None

        for tree in TREES:
            root = home / tree
            if not root.is_dir():
                continue
            say(f"copying {root}")
            for path in _tree_files(root, skipped):
                name = _entry_name(path, home)
                if name is None:
                    skipped.append(f"{path} (its name has a line break or a backslash)")
                    continue
                destination = target / PurePosixPath(name)
                _private_dir(destination.parent)
                try:
                    for attempt in range(COPY_ATTEMPTS):
                        before = path.stat()
                        digest, size = copy_file(path, destination)
                        after = path.stat()
                        if (before.st_size, before.st_mtime_ns) == (after.st_size, after.st_mtime_ns):
                            break
                        if attempt == COPY_ATTEMPTS - 1:
                            changed.append(str(path))
                except OSError as error:
                    with suppress(OSError):
                        destination.unlink()
                    skipped.append(f"{path} (cannot be read: {error.strerror or error})")
                    continue
                record(name, digest, size)

        if with_env:
            record(ENV_ENTRY, *copy_file(env_file, target / ENV_ENTRY))
            notes.append(f"{target / ENV_ENTRY} is a copy of the .env file: it holds the secret key and every source "
                         "and model credential. Keep this backup as private as the .env itself")
        heads = _schema(copy)
        build = target / BUILD_ENTRY
        with os.fdopen(_open_private(build), "w", encoding="utf-8", newline="\n") as handle:
            handle.write("".join(f"{key}: {value}\n" for key, value in (
                ("romulus_backup", 1),
                ("created_utc", started.strftime("%Y-%m-%dT%H:%M:%SZ")),
                ("build_commit", build_commit(home)),
                ("schema", heads),
                ("sqlite", sqlite3.sqlite_version),
                ("database_bytes", snapshot["bytes"]),
                ("database_pages", snapshot["pages"]),
                ("hunts_running", "unknown" if running is None else ",".join(running) or "none"),
                ("env_included", "yes" if with_env else "no"),
                ("files_not_copied", len(skipped)),
                ("files_changed_while_copied", len(changed)),
            )))
            handle.flush()
            os.fsync(handle.fileno())
        record(BUILD_ENTRY, *hash_file(build))
        sums.flush()
        os.fsync(sums.fileno())
    os.replace(partial_sums, target / SUMS_NAME)

    if running:
        notes.append(f"{len(running)} hunt(s) were running when the snapshot was taken ({_named(running)}). Their "
                     "working files (the stage directory) are not in a backup, so after a restore each comes back "
                     "unfinished, as its last committed step left it")
    elif running is None:
        notes.append("the copy could not be asked whether a hunt was running (its schema is older than this build "
                     "reads). A hunt running at the snapshot comes back unfinished after a restore: its working "
                     "files (the stage directory) are not in a backup")
    if skipped:
        notes.append(f"{len(skipped)} file(s) were not copied: {_named(skipped)}")
    if changed:
        notes.append(f"{len(changed)} file(s) kept changing while they were copied, so their copies may be "
                     f"incomplete: {_named(changed)}")
    if not with_env:
        notes.append("the .env file (secrets and settings) and any TLS certificate and key are not in this backup: "
                     "keep them separately")
    return {"directory": str(target), "created_utc": started.strftime("%Y-%m-%dT%H:%M:%SZ"), "files": files,
            "bytes": total_bytes, "database": snapshot, "schema": heads, "hunts_running": running,
            "env_included": with_env, "not_copied": len(skipped), "changed_while_copied": len(changed),
            "notes": notes}


def _entries(directory: Path) -> Iterator[tuple[str, str, Path]]:
    """(SHA-256, name, file) for every line of the backup's checksum list, read a line at a time. A line that is
    not a checksum line, a name that is not one a backup holds, or a name that leads outside the backup directory
    raises BackupRefused."""
    root = directory.resolve()
    seen = 0
    with (directory / SUMS_NAME).open(encoding="utf-8", errors="strict", newline="\n") as handle:
        for number, raw in enumerate(handle, start=1):
            line = raw.rstrip("\n")
            if not line:
                continue
            match = _SUMS_LINE.fullmatch(line)
            if match is None:
                raise BackupRefused(f"{directory / SUMS_NAME} line {number} is not a checksum line")
            digest, name = match.groups()
            parts = PurePosixPath(name).parts
            plain = (name == PurePosixPath(name).as_posix() and not name.startswith("/") and "\\" not in name
                     and ":" not in parts[0] and all(part not in ("", ".", "..") for part in parts))
            known = name in (DB_ENTRY, BUILD_ENTRY, ENV_ENTRY) or (len(parts) > 1 and parts[0] in TREES)
            if not plain or not known:
                raise BackupRefused(f"{directory / SUMS_NAME} line {number} names {name!r}, which is not a file a "
                                    "ROMULUS backup holds")
            path = root.joinpath(*parts)
            if path.is_symlink() or not _inside(path.resolve(), root) or path.resolve() != path:
                raise BackupRefused(f"{directory / SUMS_NAME} line {number} names {name!r}, which leads outside "
                                    "the backup directory")
            seen += 1
            yield digest, name, path
    if not seen:
        raise BackupRefused(f"{directory / SUMS_NAME} lists no files")


def verify_backup(directory: Path, say: Say = _quiet) -> dict:
    """Check every file of a backup against its checksum list. Raises BackupRefused for a directory that is not a
    finished backup or holds a changed or missing file. Returns the number of files and bytes and whether the backup
    holds a .env copy."""
    if not (directory / SUMS_NAME).is_file():
        raise BackupRefused(f"{directory} has no {SUMS_NAME}: it is not a finished ROMULUS backup")
    problems: list[str] = []
    names = set()
    files = 0
    total = 0
    last = time.monotonic()
    for digest, name, path in _entries(directory):
        if name in (DB_ENTRY, BUILD_ENTRY, ENV_ENTRY):
            if name in names:
                raise BackupRefused(f"{directory / SUMS_NAME} lists {name} twice")
            names.add(name)
        try:
            found, size = hash_file(path)
        except OSError as error:
            problems.append(f"{name} (cannot be read: {error.strerror or error})")
            continue
        if found != digest:
            problems.append(f"{name} (checksum differs)")
        files += 1
        total += size
        if time.monotonic() - last >= PROGRESS_SECONDS:
            last = time.monotonic()
            say(f"verified {files:,} file(s), {total / 1e6:,.0f} MB")
    if problems:
        raise BackupRefused(f"{len(problems)} file(s) of the backup do not match {SUMS_NAME}: {_named(problems)}. "
                            "Nothing was restored")
    for required in (DB_ENTRY, BUILD_ENTRY):
        if required not in names:
            raise BackupRefused(f"{directory / SUMS_NAME} does not list {required}: not a finished ROMULUS backup")
    return {"files": files, "bytes": total, "env_included": ENV_ENTRY in names}


def _schema_note(database: Path) -> str | None:
    """None when the backup's schema is this build's; a note when this build will migrate it on first use. Raises
    BackupRefused for a schema this build does not know (the backup was made by a newer build)."""
    from alembic.config import Config
    from alembic.script import ScriptDirectory
    from alembic.util import CommandError

    engine = make_read_only_engine(database, immutable=True)
    try:
        current, expected = schema_heads(engine)
    except (sa_exc.DBAPIError, sqlite3.Error) as error:
        raise BackupRefused(f"the backup's database cannot be read: {error}") from error
    finally:
        engine.dispose()
    if current == expected:
        return None
    config = Config()
    config.set_main_option("script_location", str(Path(__file__).resolve().parent / "migrations"))
    script = ScriptDirectory.from_config(config)
    for revision in current:
        try:
            known = script.get_revision(revision) is not None
        except CommandError:
            known = False
        if not known:
            raise BackupRefused(f"the backup's database is at schema {', '.join(sorted(current))}, which this build "
                                f"(schema {', '.join(sorted(expected))}) does not know: it was made by a newer "
                                "build. Install that build or a later one, then restore")
    return (f"the backup's database is at schema {', '.join(sorted(current)) or 'none'} and this build expects "
            f"{', '.join(sorted(expected))}: the first command that opens the store for work migrates it")


def restore_backup(directory: Path, home: Path, *, force: bool = False, say: Say = _quiet,
                   alive: Callable[[int], bool] = pid_alive) -> dict:
    """Restore the backup in `directory` into the ROMULUS home `home`. Every checksum is verified before anything is
    written. Refused (BackupRefused) when the home's web UI is running, when a hunt holds a lease in the home's
    database, and when the home has a database and `force` is not set. The home's own .env is never replaced."""
    directory, home = directory.resolve(), home.resolve()
    if not directory.is_dir():
        raise BackupRefused(f"{directory} is not a directory")
    if _inside(home, directory) or _inside(directory, home / "db") or directory == home:
        raise BackupRefused(f"the backup directory {directory} and the home {home} overlap")
    if not (directory / SUMS_NAME).is_file():
        raise BackupRefused(f"{directory} has no {SUMS_NAME}: it is not a finished ROMULUS backup")
    database = home / "db" / "romulus.db"
    web = live_web_pid(home, alive)
    if web is not None:
        raise BackupRefused(f"the web UI of {home} is running (pid {web}, from {home / WEB_PID_FILE}): stop it, then "
                            "restore")
    replaced = database.exists()
    if replaced:
        try:
            leases = _leases(database, immutable=False)
        except (sa_exc.DBAPIError, sqlite3.Error, OSError) as error:
            reason = str(getattr(error, "orig", None) or error)
            raise BackupRefused(f"{database} exists and could not be read to see whether a hunt is running "
                                f"({reason}): move it away, then restore") from error
        if leases:
            raise BackupRefused(f"hunt(s) hold an active lease in {database}: {_named(leases)}. Stop them (`romulus "
                                "hunt stop`) and wait for the lease to end, then restore")
        if not force:
            raise BackupRefused(f"{database} exists: restoring would replace it and everything recorded since the "
                                "backup. Restore into a new home, or pass --force to replace this database")

    say(f"verifying {directory} against its {SUMS_NAME}")
    verified = verify_backup(directory, say)
    schema_note = _schema_note(directory / "db" / "romulus.db")
    free = _free_bytes(home)
    if free < verified["bytes"] + SPACE_MARGIN:
        raise BackupRefused(f"{home} has {free / 1e9:.1f} GB free and the restore needs about "
                            f"{verified['bytes'] / 1e9:.1f} GB" + (" beside the database it replaces" if replaced
                                                                    else ""))

    _private_dir(home)
    _private_dir(database.parent)
    lock_engine = create_engine(f"sqlite:///{database}")
    notes: list[str] = []
    files = 0
    env_restored = False
    with ExitStack() as stack:
        stack.callback(lock_engine.dispose)
        try:
            # hunt creation and compaction take the same lease: neither starts while files are being replaced
            stack.enter_context(maintenance_lease(lock_engine))
        except RuntimeError as error:
            raise BackupRefused(f"{database} is in use by database maintenance or a hunt that is starting "
                                f"({error}): try again when it has ended") from error
        say(f"copying the database to {database}")
        partial = database.with_name(database.name + PARTIAL_SUFFIX)
        recorded = next(digest for digest, name, _path in _entries(directory) if name == DB_ENTRY)
        try:
            digest, _size = copy_file(directory / "db" / "romulus.db", partial)
            if digest != recorded:
                raise BackupRefused(f"{DB_ENTRY} changed while it was copied: nothing in {home} was replaced")
            say("checking the restored database (integrity_check reads all of it)")
            engine = make_read_only_engine(partial, immutable=True)
            try:
                verdict = integrity_check(engine)
            finally:
                engine.dispose()
            if verdict != "ok":
                raise BackupRefused(f"the restored database failed its integrity check ({verdict}): nothing in "
                                    f"{home} was replaced")
            # a write-ahead log left by the database being replaced must never be read against the new file
            for suffix in ("-wal", "-shm"):
                with suppress(FileNotFoundError):
                    database.with_name(database.name + suffix).unlink()
            os.replace(partial, database)
        finally:
            with suppress(OSError):
                partial.unlink()
        files += 1
        failed: list[str] = []
        for recorded, name, path in _entries(directory):
            if name in (DB_ENTRY, BUILD_ENTRY):
                continue
            destination = home.joinpath(*PurePosixPath(name).parts)
            if name == ENV_ENTRY and destination.exists():
                notes.append(f"{destination} was kept; the backup's copy is {path}")
                continue
            _private_dir(destination.parent)
            partial = destination.with_name(destination.name + PARTIAL_SUFFIX)
            try:
                digest, _size = copy_file(path, partial)
                if digest != recorded:
                    failed.append(f"{name} (changed while it was copied)")
                    continue
                os.replace(partial, destination)
            except OSError as error:
                failed.append(f"{name} ({error.strerror or error})")
                continue
            finally:
                with suppress(OSError):
                    partial.unlink()
            files += 1
            env_restored = env_restored or name == ENV_ENTRY
        if failed:
            raise BackupRefused(f"the database was restored, and {len(failed)} other file(s) were not: "
                                f"{_named(failed)}. Fix the cause and restore again with --force")

    try:
        unfinished = _unfinished(database)
        leased = _leases(database, immutable=True)
    except (sa_exc.DBAPIError, sqlite3.Error):
        unfinished, leased = None, []
    if schema_note:
        notes.append(schema_note)
    return {"home": str(home), "directory": str(directory), "files": files, "bytes": verified["bytes"],
            "integrity_check": "ok", "replaced_database": replaced, "env_restored": env_restored,
            "env_present": (home / ENV_ENTRY).is_file(), "unfinished_hunts": unfinished, "leased_hunts": leased,
            "notes": notes}
