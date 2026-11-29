"""Backup and restore of a ROMULUS home's durable state: the database, the published reports and the site file.

A backup is taken online. The database is copied with SQLite's backup API from a read-only connection that holds one
read transaction for the whole copy, so the copy is one consistent snapshot while the web UI or a hunt keeps writing
(a stepped backup without that transaction starts again at every commit by another connection and may never end).
While that transaction is open SQLite cannot fold the source's write-ahead log back into the database, so the log
grows by what is written meanwhile: the copy watches the source volume's free space and stops itself before it runs
low. ROMULUS writes nothing in the source home (SQLite may leave an empty write-ahead log and its index beside the
database, as any reader does). Everything is streamed: the database in page steps, every other file in fixed-size
chunks that are hashed as they are copied, and the checksum list one line at a time, so memory does not grow with
the size of the store.

A backup directory mirrors the home's layout (`db/romulus.db`, `reports/`, `site/`, and `.env` only on request) beside
`BUILD` (what made it) and `SHA256SUMS` (written last: a directory without it is not a finished backup). The copy
passes SQLite's full integrity check before the backup is finished, the same check restore runs. Restore verifies
every checksum before it writes anything, copies only what the checksum list names, and puts the database in place
only once its copy is complete and checked and no other process has the home's store open.
"""
from __future__ import annotations

import errno
import hashlib
import os
import re
import shutil
import sqlite3
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager, suppress
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

from sqlalchemy import create_engine
from sqlalchemy import exc as sa_exc

from romulus.store.db import WAL_SIZE_LIMIT, maintenance_lease, make_read_only_engine, schema_heads

# Files are read, hashed and written this many bytes at a time.
CHUNK_BYTES = 1024 * 1024
# The database is copied this many pages per step (64 MiB of 4 KiB pages): small enough to report progress and to
# let the copy be interrupted, large enough that a store of a hundred gigabytes is a couple of thousand steps.
STEP_PAGES = 16_384
# Progress is reported at most this often.
PROGRESS_SECONDS = 5.0
# The integrity check says how long it has been running this often.
CHECK_SECONDS = 30.0
# The page cache the integrity check may use: as large as the database, within these bounds. The upper bound is
# deliberately modest. The check's time is the time to read the file from the disk; once the system has the file in
# memory a larger SQLite cache gains little, and a very large one costs more than it saves (on a 6 GB store, with
# the file in memory: 29 s with SQLite's default cache, 25 s with 256 MiB, 246 s with 1 GiB).
CHECK_CACHE_FLOOR = 2 * 1024 * 1024
CHECK_CACHE_BYTES = 256 * 1024 * 1024
# How long the source connection waits for another process's lock, per statement.
BUSY_TIMEOUT_MS = 30_000
# The most problem lines of a kind a refusal or a note names; the count is always given in full.
NAMED = 20
# Free space asked for beyond the bytes to be written.
SPACE_MARGIN = 64 * 1024 * 1024
# A file that keeps changing while it is copied (a report being written) is copied again this many times.
COPY_ATTEMPTS = 3
# The copy stops this far above the free-space reserve of the source volume. A hunt staging on the same volume stops
# keeping state when the volume reaches that reserve, and stays that way; free space is looked at once per step (at
# most 64 MiB of copying), so the copy has to stop while more is left than a hunt writes in that time.
SOURCE_HEADROOM = 2**30
# Longest name line the checksum list may hold (a path, with its checksum).
SUMS_LINE_BYTES = 8192
# How much of BUILD restore reads.
BUILD_BYTES = 64 * 1024
# How long the look for another process's open connection waits for its lock: an idle connection never lets go.
OPEN_PROBE_SECONDS = 2.0
# The largest process id a pid file may hold (the largest any supported system gives out fits in 31 bits).
MAX_PID = 2**31 - 1

DB_ENTRY = "db/romulus.db"
ENV_ENTRY = ".env"
BUILD_ENTRY = "BUILD"
SUMS_NAME = "SHA256SUMS"
# The directory trees of a home that a backup carries, copied whole.
TREES = ("reports", "site")
# What follows a working file's name while restore is still writing it.
PARTIAL_SUFFIX = ".restoring"
# What follows the name of a database copy that failed its integrity check and was kept for inspection.
FAILED_SUFFIX = ".failed-check"
WEB_PID_FILE = "web.pid"

_SUMS_LINE = re.compile(r"([0-9a-f]{64}) [ *](.+)")
# Files the report writer is still writing: it renames each to its final name when it is whole.
_IN_FLIGHT = re.compile(r"\.(?:report|fleet|visibility)-.*\.tmp")

Say = Callable[[str], None]


class BackupRefused(RuntimeError):
    """The backup or restore was not done, or was stopped; the message says why and what to do."""


class TargetWriteError(OSError):
    """A copy's target could not be written (its source could be read)."""


class _Kept(Exception):
    """The backup failed and deliberately leaves something in its target (a copy that failed its check)."""


def _quiet(_message: str) -> None:
    return None


def _why(error: BaseException) -> str:
    return getattr(error, "strerror", None) or str(error)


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


def _sync_dir(directory: Path) -> None:
    """Flush a directory's entries (a rename just made in it) to the disk, where the platform can."""
    if os.name == "nt":
        return
    with suppress(OSError):
        descriptor = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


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
    """Copy one file in chunks to a private file and return the (SHA-256, size) of what was written. Every byte read
    is written before the next is read, and the copy is flushed to the disk before this returns. A failure to write
    the target raises TargetWriteError; a failure to read the source raises the plain OSError."""
    digest = hashlib.sha256()
    buffer = memoryview(bytearray(chunk_bytes))
    size = 0
    with source.open("rb", buffering=0) as reader:
        try:
            descriptor = _open_private(target)
        except OSError as error:
            raise TargetWriteError(error.errno, _why(error), str(target)) from error
        with os.fdopen(descriptor, "wb", buffering=0) as writer:
            while count := reader.readinto(buffer):
                try:
                    written = 0
                    while written < count:              # a short write is finished, never left as a shorter file
                        step = writer.write(buffer[written:count])
                        if not step:
                            raise OSError(errno.EIO, "the write made no progress")
                        written += step
                except OSError as error:
                    raise TargetWriteError(error.errno, _why(error), str(target)) from error
                digest.update(buffer[:count])
                size += count
            try:
                os.fsync(writer.fileno())
            except OSError as error:
                raise TargetWriteError(error.errno, _why(error), str(target)) from error
    return digest.hexdigest(), size


def _immutable(path: Path) -> sqlite3.Connection:
    """A read-only connection to a database file that nothing else has open: no lock is taken and no side file
    (-wal, -shm) is created beside it, so the file's checksum stays what it was."""
    return sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro&immutable=1", uri=True)


def integrity_verdict(path: Path, say: Say = _quiet) -> str:
    """SQLite's full `PRAGMA integrity_check` on a database file nothing else has open: "ok", or its first problem
    lines joined by "; ". It reads every table and index, so on a large store it runs for minutes: `say` is told how
    long it has been running every CHECK_SECONDS."""
    started = time.monotonic()
    finished = threading.Event()

    def tick() -> None:
        # from a thread of its own: the check spends minutes inside single steps of SQLite, with no point at which
        # a handler on the connection would be called
        while not finished.wait(CHECK_SECONDS):
            say(f"still checking ({time.monotonic() - started:,.0f} s so far)")

    clock = threading.Thread(target=tick, name="backup-check-clock", daemon=True)
    with _closing(_immutable(path)) as connection:
        # The check walks every index against its table, far apart in the file; a cache above SQLite's default of
        # a few megabytes, up to CHECK_CACHE_BYTES, saves it some reading of the same pages again.
        cache = max(CHECK_CACHE_FLOOR, min(_size(path), CHECK_CACHE_BYTES))
        connection.execute(f"PRAGMA cache_size=-{cache // 1024}")
        clock.start()
        try:
            lines = [str(row[0]) for row in connection.execute(f"PRAGMA integrity_check({NAMED})")]
        finally:
            finished.set()
            clock.join()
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
    called after every step; an exception it raises stops the copy and ends the source's read transaction. Returns
    the copy's page count, page size, size in bytes and the number of steps."""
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
            seen: dict[str, int] = {}

            def step(status: int, remaining: int, total: int) -> None:
                nonlocal steps
                steps += 1
                # Inside one snapshot the page total never changes and every step that copied leaves fewer pages.
                # Anything else means SQLite began the copy again because the source changed under it: the snapshot
                # is not being held, and under a steady writer such a copy would never end.
                copied = status in (sqlite3.SQLITE_OK, sqlite3.SQLITE_DONE)
                if total != seen.setdefault("total", total) or (copied and remaining >= seen.get("left", total + 1)):
                    raise BackupRefused("the database copy was started again by a change to the source: its "
                                        "snapshot was not held. Nothing was written to the source")
                if copied:
                    seen["left"] = remaining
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
    if not 0 < pid <= MAX_PID:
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
    except (OSError, OverflowError):
        return False
    return True


def live_web_pid(home: Path, alive: Callable[[int], bool] = pid_alive) -> int | None:
    """The pid the home's web UI recorded when the start script launched it, while that process is alive. A file
    that does not hold one process id names no process."""
    try:
        text = (home / WEB_PID_FILE).read_text(encoding="ascii", errors="replace").strip()[:20]
    except OSError:
        return None
    if not (text.isascii() and text.isdigit()) or not 0 < int(text) <= MAX_PID:
        return None
    return int(text) if alive(int(text)) else None


def open_elsewhere(database: Path) -> str | None:
    """Why the database must be taken to be open in another process, or None when it is not.

    A connection to a WAL-mode database keeps a shared lock on the file for as long as it is open, idle or not, so a
    connection that asks for the file exclusively before its first read is refused while any other exists. This
    sees what a pid file and the hunt leases cannot: a web UI run by a service manager, a worker alive past its
    lease, any command that holds no lease."""
    try:
        connection = sqlite3.connect(database, timeout=OPEN_PROBE_SECONDS, isolation_level=None)
    except sqlite3.Error as error:
        return str(error)
    try:
        connection.execute("PRAGMA locking_mode=EXCLUSIVE")
        connection.execute("SELECT count(*) FROM sqlite_schema").fetchone()
    except sqlite3.Error as error:
        return str(error)
    finally:
        connection.close()
    return None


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


def _tree_files(root: Path, skipped: list[str], in_flight: list[str] | None = None) -> Iterator[Path]:
    """Every regular file under `root`, directory by directory in name order. Symbolic links and special files are
    never followed or copied: each is added to `skipped`. A file the report writer has not finished (it is renamed
    to its real name when whole) is not yielded either: it is added to `in_flight`."""
    stack = [root]
    while stack:
        directory = stack.pop()
        try:
            entries = sorted(os.scandir(directory), key=lambda entry: entry.name)
        except OSError as error:
            skipped.append(f"{directory} (cannot be listed: {_why(error)})")
            continue
        for entry in entries:
            path = Path(entry.path)
            if entry.is_symlink():
                skipped.append(f"{path} (a symbolic link)")
            elif entry.is_dir(follow_symlinks=False):
                stack.append(path)
            elif not entry.is_file(follow_symlinks=False):
                skipped.append(f"{path} (not a regular file)")
            elif _IN_FLIGHT.fullmatch(entry.name):
                if in_flight is not None:
                    in_flight.append(str(path))
            else:
                yield path


def _plain_name(name: str) -> bool:
    """Whether a checksum-list name is a plain relative path this platform reads one way only: forward slashes, no
    empty, `.` or `..` part, no backslash, no control or other unprintable character (a line break, a NUL, a
    text-direction mark), no drive (and on Windows no colon at all, which would name a stream of another file)."""
    parts = PurePosixPath(name).parts
    return (bool(parts) and name == PurePosixPath(name).as_posix() and not name.startswith("/")
            and "\\" not in name and name.isprintable()
            and ":" not in (name if os.name == "nt" else parts[0])
            and all(part not in ("", ".", "..") for part in parts))


def _entry_name(path: Path, root: Path) -> str | None:
    """The file's name in the checksum list (relative, with forward slashes), or None when the list cannot carry it
    (a control character such as a line break, or a backslash, in the name)."""
    name = path.relative_to(root).as_posix()
    return name if _plain_name(name) else None


def _named(items: list[str]) -> str:
    return "; ".join(items[:NAMED]) + (f"; and {len(items) - NAMED} more" if len(items) > NAMED else "")


def _existing(path: Path) -> Path:
    probe = path
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    return probe


def _free_bytes(path: Path) -> int:
    return shutil.disk_usage(_existing(path)).free


def _same_volume(first: Path, second: Path) -> bool:
    """Whether two paths (or their nearest existing parents) are on one volume."""
    try:
        return _existing(first).stat().st_dev == _existing(second).stat().st_dev
    except OSError:
        return False


def _size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def _inside(path: Path, parent: Path) -> bool:
    return path == parent or parent in path.parents


def _discard(target: Path, created: bool) -> None:
    """Remove what an unfinished backup wrote: the directory when this run made it, else everything in it (it was
    empty when the run began)."""
    if created:
        shutil.rmtree(target, ignore_errors=True)
        return
    with suppress(OSError):
        for entry in list(target.iterdir()):
            if entry.is_dir() and not entry.is_symlink():
                shutil.rmtree(entry, ignore_errors=True)
            else:
                with suppress(OSError):
                    entry.unlink()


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


class _SourceGuard:
    """Watches the volume of the store while the database is copied. Two things the backup does take room there.
    The copy's read transaction keeps SQLite from folding the write-ahead log back, so the log grows by everything
    written meanwhile; and a copy written to the same volume takes its own size. After every step the volume's free
    space is read: once it is under `floor` and the backup has added more than `allowance` to the volume, the copy
    is stopped. Ending it lets the next checkpoint cut the log back, and the stopped backup's files are removed, so
    the source is left no worse than it was found. A volume that was already under the floor can still be backed
    up to another volume as long as the backup itself adds no more than the allowance to it."""

    def __init__(self, wal: Path, floor: int, allowance: int, same_volume: bool):
        self.wal, self.floor, self.allowance, self.same_volume = wal, floor, allowance, same_volume
        self.start = self.peak = _size(wal)

    def __call__(self, done: int, _total: int, page_size: int) -> None:
        size = _size(self.wal)
        self.peak = max(self.peak, size)
        if not self.floor:
            return
        free = _free_bytes(self.wal.parent)
        copied = done * page_size if self.same_volume else 0
        if free < self.floor and (size - self.start) + copied > self.allowance:
            raise BackupRefused(
                f"stopped: the store's volume has {free / 1e9:.1f} GB free, under the {self.floor / 1e9:.1f} GB "
                f"the backup leaves free for hunts. While the copy held its snapshot the store's write-ahead log "
                f"grew from {self.start / 1e6:,.0f} MB to {size / 1e6:,.0f} MB"
                + (f", and the copy itself had written {copied / 1e6:,.0f} MB to the same volume" if copied else "")
                + ". The log is cut back at the store's next checkpoint now that the copy has ended. Back up to "
                  "another volume, or when less is being written, or free space on that volume")


def create_backup(home: Path, target: Path, *, env_file: Path | None = None, with_env: bool = False,
                  say: Say = _quiet, step_pages: int = STEP_PAGES, source_reserve: int = 0,
                  wal_allowance: int = WAL_SIZE_LIMIT) -> dict:
    """Back the home's database, reports and site file up into the new or empty directory `target`. ROMULUS writes
    nothing in the home. `source_reserve` is the free space a hunt needs left on the volume of the database (the
    stage reserve when a hunt stages there; 0: not watched): the copy stops itself SOURCE_HEADROOM above it once the
    write-ahead log has grown by more than `wal_allowance`. Raises BackupRefused when the backup cannot start, is
    stopped, cannot write its target, or its database copy fails the integrity check; a backup that did not finish
    is removed (a copy that failed its check is kept under a name that says so). The summary's `notes` name
    everything a finished backup does not hold."""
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
    in_flight: list[str] = []
    wal = database.with_name(database.name + "-wal")
    needed = database.stat().st_size + _size(wal)
    for tree in TREES:
        if (home / tree).is_dir():
            for path in _tree_files(home / tree, []):
                needed += _size(path)
    free = _free_bytes(target)
    if free < needed + SPACE_MARGIN:
        raise BackupRefused(f"{target} has {free / 1e9:.1f} GB free and the backup needs about {needed / 1e9:.1f} GB")
    floor = source_reserve + SOURCE_HEADROOM if source_reserve else 0
    same_volume = _same_volume(target, database.parent)
    if floor and same_volume and free - needed < floor:
        raise BackupRefused(f"{target} is on the volume of the store itself, which has {free / 1e9:.1f} GB free: "
                            f"a backup of about {needed / 1e9:.1f} GB would leave less than the "
                            f"{floor / 1e9:.1f} GB kept free there for hunts. Give a directory on another volume")

    started = datetime.now(UTC)
    created = not target.exists()
    notes: list[str] = []
    _private_dir(target)
    if not created:
        try:
            os.chmod(target, 0o700)
        except OSError as error:
            notes.append(f"{target} was there already and its permissions could not be set to its owner only "
                         f"({_why(error)}); the files in it are private all the same")
    try:
        running_before = _leases(database, immutable=False)
    except (sa_exc.DBAPIError, sqlite3.Error, OSError):
        running_before = None
    guard = _SourceGuard(wal, floor, wal_allowance, same_volume)
    if running_before or running_before is None:
        room = (f"its volume has {_free_bytes(database.parent) / 1e9:.1f} GB free"
                + (f" and the backup stops itself rather than leave less than {floor / 1e9:.1f} GB" if floor else ""))
        say(("a hunt is running" if running_before else "a hunt may be running (the store could not be asked)")
            + f": the store's write-ahead log ({guard.start / 1e6:,.0f} MB now) grows by what is written until the "
              f"copy ends, and is cut back afterwards; {room}")

    printer = _Progress(say, "database")

    def watch(done: int, total: int, page_size: int) -> None:
        guard(done, total, page_size)
        printer(done, total, page_size)

    partial_sums = target / (SUMS_NAME + ".partial")
    changed: list[str] = []
    files = 0
    total_bytes = 0
    try:
        _private_dir(target / "db")
        with os.fdopen(_open_private(partial_sums), "w", encoding="utf-8", newline="\n") as sums:
            def record(name: str, digest: str, size: int) -> None:
                nonlocal files, total_bytes
                sums.write(f"{digest}  {name}\n")
                files += 1
                total_bytes += size

            copy = target / "db" / "romulus.db"
            say(f"copying the database {database} (one snapshot; ROMULUS writes nothing in the home)")
            try:
                snapshot = snapshot_database(database, copy, step_pages=step_pages, progress=watch)
            except (sqlite3.Error, OSError) as error:
                raise BackupRefused(f"the database could not be copied: {error}") from error
            wal_end = _size(wal)
            say(f"checking the copy ({snapshot['bytes'] / 1e6:,.0f} MB): the full integrity check reads every "
                "table and index and can take minutes")
            check_started = time.monotonic()
            try:
                verdict = integrity_verdict(copy, say)
            except sqlite3.Error as error:
                verdict = f"could not be read: {error}"
            check_seconds = time.monotonic() - check_started
            if verdict != "ok":
                kept = copy.with_name(copy.name + FAILED_SUFFIX)
                sums.close()
                with suppress(OSError):
                    partial_sums.unlink()
                with suppress(OSError):
                    os.replace(copy, kept)
                raise _Kept(f"NOT BACKED UP: the database copy failed SQLite's integrity check ({verdict}). The "
                            f"store itself is damaged in the same way: run `romulus doctor` and read db.integrity. "
                            f"The copy was kept as {kept} for inspection; it is not a backup and restore refuses it")
            say(f"the copy passed the integrity check ({check_seconds:,.0f} s); hashing it")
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
                for path in _tree_files(root, skipped, in_flight):
                    name = _entry_name(path, home)
                    if name is None:
                        skipped.append(f"{path} (its name has a control character or a backslash)")
                        continue
                    destination = target / PurePosixPath(name)
                    try:
                        _private_dir(destination.parent)
                    except OSError as error:
                        raise TargetWriteError(error.errno, _why(error), str(destination.parent)) from error
                    try:
                        for attempt in range(COPY_ATTEMPTS):
                            before = path.stat()
                            digest, size = copy_file(path, destination)
                            after = path.stat()
                            if (before.st_size, before.st_mtime_ns) == (after.st_size, after.st_mtime_ns):
                                break
                            if attempt == COPY_ATTEMPTS - 1:
                                changed.append(str(path))
                    except TargetWriteError:
                        raise
                    except OSError as error:            # the source could not be read: named, and the backup goes on
                        with suppress(OSError):
                            destination.unlink()
                        skipped.append(f"{path} (cannot be read: {_why(error)})")
                        continue
                    record(name, digest, size)

            if with_env:
                try:
                    record(ENV_ENTRY, *copy_file(env_file, target / ENV_ENTRY))
                except TargetWriteError:
                    raise
                except OSError as error:
                    raise BackupRefused(f"--with-env: {env_file} could not be read ({_why(error)})") from error
                notes.append(f"{target / ENV_ENTRY} is a copy of the .env file: it holds the secret key and every "
                             "source and model credential. Keep this backup as private as the .env itself")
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
                    ("database_check", "integrity_check ok"),
                    ("source_wal_bytes_start", guard.start),
                    ("source_wal_bytes_peak", max(guard.peak, wal_end)),
                    ("source_wal_bytes_end", wal_end),
                    ("hunts_running", "unknown" if running is None else ",".join(running) or "none"),
                    ("env_included", "yes" if with_env else "no"),
                    ("files_in_flight_left_out", len(in_flight)),
                    ("files_changed_while_copied", len(changed)),
                    ("files_not_copied", len(skipped)),
                    *(("not_copied", item) for item in skipped[:NAMED]),
                )))
                handle.flush()
                os.fsync(handle.fileno())
            record(BUILD_ENTRY, *hash_file(build))
            sums.flush()
            os.fsync(sums.fileno())
        os.replace(partial_sums, target / SUMS_NAME)
        _sync_dir(target)
    except _Kept as kept_failure:
        raise BackupRefused(str(kept_failure)) from None
    except TargetWriteError as error:
        _discard(target, created)
        raise BackupRefused(f"{error.filename or target} could not be written ({_why(error)}): the backup was "
                            "stopped and what it had written was removed") from error
    except BaseException:
        _discard(target, created)
        raise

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
    if in_flight:
        notes.append(f"{len(in_flight)} report file(s) were still being written and were left out; the report they "
                     "belong to can be published again from the database")
    if not with_env:
        notes.append("the .env file (secrets and settings) and any TLS certificate and key are not in this backup: "
                     "keep them separately")
    return {"directory": str(target), "created_utc": started.strftime("%Y-%m-%dT%H:%M:%SZ"), "files": files,
            "bytes": total_bytes, "database": snapshot, "database_check": "integrity_check ok",
            "check_seconds": round(check_seconds, 1), "schema": heads, "hunts_running": running,
            "source_wal_bytes": {"start": guard.start, "peak": max(guard.peak, wal_end), "end": wal_end},
            "env_included": with_env, "not_copied": len(skipped), "changed_while_copied": len(changed),
            "in_flight_left_out": len(in_flight), "notes": notes}


def _entries(directory: Path) -> Iterator[tuple[str, str, Path]]:
    """(SHA-256, name, file) for every line of the backup's checksum list, read a line at a time. A line that is
    not a checksum line, a name that is not one a backup holds, or a name that leads outside the backup directory
    raises BackupRefused."""
    root = directory.resolve()
    listing = directory / SUMS_NAME
    seen = 0
    with listing.open("rb") as handle:
        number = 0
        while raw := handle.readline(SUMS_LINE_BYTES + 1):
            number += 1
            if len(raw) > SUMS_LINE_BYTES:
                raise BackupRefused(f"{listing} line {number} is longer than a checksum line can be")
            try:
                line = raw.decode("utf-8").removesuffix("\n")
            except UnicodeDecodeError:
                raise BackupRefused(f"{listing} line {number} is not UTF-8 text") from None
            if not line:
                continue
            if line.endswith("\r"):
                raise BackupRefused(f"{listing} line {number} ends with a carriage return: the list was converted "
                                    "to Windows line endings on its way here. Convert it back (the files are still "
                                    "checked against it)")
            match = _SUMS_LINE.fullmatch(line)
            if match is None:
                raise BackupRefused(f"{listing} line {number} is not a checksum line")
            digest, name = match.groups()
            parts = PurePosixPath(name).parts
            plain = _plain_name(name)
            known = name in (DB_ENTRY, BUILD_ENTRY, ENV_ENTRY) or (len(parts) > 1 and parts[0] in TREES)
            if not plain or not known:
                raise BackupRefused(f"{listing} line {number} names {name!r}, which is not a file a "
                                    "ROMULUS backup holds")
            path = root.joinpath(*parts)
            if path.is_symlink() or not _inside(path.resolve(), root) or path.resolve() != path:
                raise BackupRefused(f"{listing} line {number} names {name!r}, which leads outside "
                                    "the backup directory")
            seen += 1
            yield digest, name, path
    if not seen:
        raise BackupRefused(f"{listing} lists no files")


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
            problems.append(f"{name} (cannot be read: {_why(error)})")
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


def _build_facts(directory: Path) -> tuple[dict[str, str], list[str]]:
    """(the first value of every key, the files it names as not copied) from a verified backup's BUILD file."""
    facts: dict[str, str] = {}
    missing: list[str] = []
    with (directory / BUILD_ENTRY).open("rb") as handle:
        text = handle.read(BUILD_BYTES).decode("utf-8", errors="replace")
    for line in text.splitlines():
        key, separator, value = line.partition(": ")
        if not separator:
            continue
        if key == "not_copied":
            missing.append(value)
        else:
            facts.setdefault(key, value)
    return facts, missing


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


def _in_use(home: Path, database: Path, alive: Callable[[int], bool]) -> str | None:
    """Why the home's store must not be replaced right now, or None: its web UI's recorded process is alive, a hunt
    holds a lease in its database, or another process has the database open."""
    web = live_web_pid(home, alive)
    if web is not None:
        return (f"the web UI of {home} is running (pid {web}, from {home / WEB_PID_FILE}; if no web UI of this home "
                f"is running, the number now belongs to another process: remove that file)")
    if not database.exists():
        return None
    try:
        leases = _leases(database, immutable=False)
    except (sa_exc.DBAPIError, sqlite3.Error, OSError) as error:
        return f"{database} could not be read to see whether a hunt is running ({getattr(error, 'orig', None) or error})"
    if leases:
        return f"hunt(s) hold an active lease in {database}: {_named(leases)}"
    busy = open_elsewhere(database)
    if busy:
        return (f"another process has {database} open ({busy}): stop the web UI (one run by a service manager "
                "leaves no web.pid) and any hunt or romulus command that uses this home")
    return None


def restore_backup(directory: Path, home: Path, *, force: bool = False, say: Say = _quiet,
                   alive: Callable[[int], bool] = pid_alive) -> dict:
    """Restore the backup in `directory` into the ROMULUS home `home`. Every checksum is verified before anything is
    written. Refused (BackupRefused) when the home's web UI is running, when a hunt holds a lease in the home's
    database, when another process has that database open, and when the home has a database and `force` is not
    set. The in-use checks run before the long verification and again at the moment the database is replaced. The
    home's own .env is never replaced."""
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
                            f"restore. If no web UI of this home is running (the number now belongs to another "
                            f"process), remove {home / WEB_PID_FILE} and restore again")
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
                                "backup. Restore into a new home; or back this home up first (`romulus db backup`) "
                                "and pass --force to replace this database")
        busy = open_elsewhere(database)
        if busy:
            raise BackupRefused(f"another process has {database} open ({busy}): stop the web UI (one run by a "
                                "service manager leaves no web.pid) and any hunt or romulus command that uses this "
                                "home, then restore. Nothing was changed")

    say(f"verifying {directory} against its {SUMS_NAME}")
    verified = verify_backup(directory, say)
    schema_note = _schema_note(directory / "db" / "romulus.db")
    facts, missing = _build_facts(directory)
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
            try:
                digest, _size_copied = copy_file(directory / "db" / "romulus.db", partial)
            except OSError as error:
                raise BackupRefused(f"the database could not be copied into {database.parent} ({_why(error)}): "
                                    f"nothing in {home} was replaced") from error
            if digest != recorded:
                raise BackupRefused(f"{DB_ENTRY} changed while it was copied: nothing in {home} was replaced")
            say("checking the restored database: the full integrity check reads every table and index and can "
                "take minutes")
            try:
                verdict = integrity_verdict(partial, say)
            except sqlite3.Error as error:
                verdict = f"could not be read: {error}"
            if verdict != "ok":
                raise BackupRefused(f"the restored database failed its integrity check ({verdict}): nothing in "
                                    f"{home} was replaced")
            # The store may have been opened since the first look (a hunt started during the verification, a web UI
            # under a service manager): asked again now, with every connection of this restore closed. A process
            # that kept the old file open would go on writing to a file nobody reads.
            in_use = _in_use(home, database, alive)
            if in_use:
                raise BackupRefused(f"{in_use}. Stop it, then restore again; nothing in {home} was replaced")
            try:
                # a write-ahead log left by the database being replaced must never be read against the new file
                for suffix in ("-wal", "-shm"):
                    with suppress(FileNotFoundError):
                        database.with_name(database.name + suffix).unlink()
                os.replace(partial, database)
            except OSError as error:
                raise BackupRefused(f"{database} could not be replaced ({_why(error)}): another process may have "
                                    "it open. Stop the web UI and any hunt or romulus command that uses this home, "
                                    "then restore again") from error
            _sync_dir(database.parent)
        finally:
            with suppress(OSError):
                partial.unlink()
        files += 1
        failed: list[str] = []
        synced: Path | None = None
        for recorded, name, path in _entries(directory):
            if name in (DB_ENTRY, BUILD_ENTRY):
                continue
            destination = home.joinpath(*PurePosixPath(name).parts)
            if name == ENV_ENTRY and destination.exists():
                notes.append(f"{destination} was kept; the backup's copy is {path}")
                continue
            if synced is not None and synced != destination.parent:
                _sync_dir(synced)
            synced = destination.parent
            partial = destination.with_name(destination.name + PARTIAL_SUFFIX)
            try:
                _private_dir(destination.parent)
                digest, _size_copied = copy_file(path, partial)
                if digest != recorded:
                    failed.append(f"{name} (changed while it was copied)")
                    continue
                os.replace(partial, destination)
            except OSError as error:
                failed.append(f"{name} ({_why(error)})")
                continue
            finally:
                with suppress(OSError):
                    partial.unlink()
            files += 1
            env_restored = env_restored or name == ENV_ENTRY
        if synced is not None:
            _sync_dir(synced)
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
    not_copied = facts.get("files_not_copied", "0")
    if not_copied.isdigit() and int(not_copied):
        notes.append(f"the backup was taken without {not_copied} file(s) of its home, so they are not restored: "
                     + (_named(missing) if missing else "the backup does not name them")
                     + (f" (BUILD names the first {len(missing)})" if int(not_copied) > len(missing) > 0 else ""))
    for key, what in (("files_changed_while_copied", "kept changing while they were copied and may be incomplete"),
                      ("files_in_flight_left_out", "were still being written and were left out")):
        count = facts.get(key, "0")
        if count.isdigit() and int(count):
            notes.append(f"{count} report file(s) {what} when the backup was taken: publish those reports again "
                         "(`romulus report <hunt-id>`) if a download is missing or cut short")
    if replaced:
        notes.append(f"files of the store that was replaced were left where they are: report files in "
                     f"{home / 'reports'} that the backup does not hold, and the stage directory. See the operator "
                     "guide for clearing them")
    return {"home": str(home), "directory": str(directory), "files": files, "bytes": verified["bytes"],
            "integrity_check": "ok", "replaced_database": replaced, "env_restored": env_restored,
            "env_present": (home / ENV_ENTRY).is_file(), "unfinished_hunts": unfinished, "leased_hunts": leased,
            "notes": notes}
