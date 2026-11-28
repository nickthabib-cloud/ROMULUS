"""Engine creation (SQLite WAL), migrations, integrity check and small helpers."""
from __future__ import annotations

import errno
import hashlib
import json
import math
import os
import sqlite3
import threading
import time
from contextlib import ExitStack, contextmanager
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy import exc as sa_exc
from sqlalchemy.pool import NullPool

from romulus.store.schema import metadata

_write_lock = threading.Lock()
_memory_maintenance_lock = threading.Lock()
_maintenance_held = threading.local()
_memory_visibility_lock = threading.Lock()
_visibility_held = threading.local()


# A publication holds the lease for about 1 s per 100k visibility rows (measured); a mission-shape snapshot of a few
# million rows takes about a minute, so a concurrent hunt waits up to ten minutes before its visibility is unresolved.
VISIBILITY_LEASE_WAIT = 600
# While waiting, the hunt's lease is kept alive this often (each heartbeat writes the hunt row).
VISIBILITY_HEARTBEAT_EVERY = 15


@contextmanager
def zeek_visibility_lease(engine: Engine, *, wait_seconds: float = VISIBILITY_LEASE_WAIT, on_wait=None):
    """Serialize chunk publication and collection without holding a SQLite writer.

    One lock file per database bounds lock bookkeeping. The OS releases a dead
    publisher's lock, so its committed private chunks can be reclaimed later.
    This lock is separate from maintenance and does not block ordinary hunt work.
    Contention has a finite wait; each retry calls on_wait to keep the hunt alive.
    """
    database = engine.url.database
    key = str(Path(database).resolve()) if database and database != ":memory:" else ":memory:"
    held = getattr(_visibility_held, "keys", None)
    if held is None:
        held = _visibility_held.keys = set()
    if key in held:
        raise RuntimeError("A visibility publication cannot recursively publish to the same database")
    if not math.isfinite(wait_seconds):
        raise ValueError("Visibility lease wait_seconds must be finite")
    deadline = time.monotonic() + max(0, wait_seconds)
    last_beat = [None]

    def wait():
        now = time.monotonic()
        if on_wait is not None and (last_beat[0] is None or now - last_beat[0] >= VISIBILITY_HEARTBEAT_EVERY):
            on_wait()
            last_beat[0] = now
        remaining = deadline - now
        if remaining <= 0:
            raise TimeoutError("Zeek visibility publication lease wait expired; visibility is unresolved and no snapshot was published")
        time.sleep(min(0.1, remaining))

    if key == ":memory:":
        while not _memory_visibility_lock.acquire(blocking=False):
            wait()
        held.add(key)
        try:
            yield
        finally:
            held.remove(key)
            _memory_visibility_lock.release()
        return
    with Path(key + ".visibility.lock").open("a+b") as handle:
        handle.seek(0, 2)
        if handle.tell() == 0:
            handle.write(b"\0")
            handle.flush()
        while True:
            handle.seek(0)
            try:
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as error:
                if error.errno not in {errno.EACCES, errno.EAGAIN, errno.EDEADLK}:
                    raise
                wait()
        held.add(key)
        try:
            yield
        finally:
            held.remove(key)
            handle.seek(0)
            if os.name == "nt":
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


@contextmanager
def maintenance_lease(engine: Engine, *, wait_seconds: float = 0, on_wait=None, allow_nested: bool = False):
    """Acquire a bounded maintenance lease, allowing nested calls on this thread."""
    database = engine.url.database
    key = str(Path(database).resolve()) if database and database != ":memory:" else ":memory:"
    held = getattr(_maintenance_held, "keys", None)
    if held is None:
        held = _maintenance_held.keys = {}
    if held.get(key):
        yield
        return
    deadline = time.monotonic() + max(0, wait_seconds)
    notified = False
    with ExitStack() as stack:
        while True:
            try:
                stack.enter_context(_maintenance_lease_once(engine))
                break
            except RuntimeError:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise
                if not notified and on_wait is not None:
                    on_wait()
                notified = True
                time.sleep(min(0.1, remaining))
        held[key] = allow_nested
        try:
            yield
        finally:
            del held[key]


@contextmanager
def _maintenance_lease_once(engine: Engine):
    """Serialize maintenance with hunt claims across processes for this database.

    OS file locks release on process exit. The lock file stays in place to avoid
    replacing a locked inode while another process is opening it.
    """
    database = engine.url.database
    if not database or database == ":memory:":
        if not _memory_maintenance_lock.acquire(blocking=False):
            raise RuntimeError("Database maintenance is active; try again after compaction")
        try:
            yield
        finally:
            _memory_maintenance_lock.release()
        return
    with Path(str(Path(database).resolve()) + ".maintenance.lock").open("a+b") as handle:
        handle.seek(0, 2)
        if handle.tell() == 0:
            handle.write(b"\0")
            handle.flush()
        handle.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            raise RuntimeError("Database maintenance is active; try again after compaction") from error
        try:
            yield
        finally:
            handle.seek(0)
            if os.name == "nt":
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def utcnow() -> datetime:
    return datetime.now(UTC)


def digest(obj) -> str:
    """Stable sha256 over canonical JSON."""
    blob = json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()
    return hashlib.sha256(blob).hexdigest()


def make_engine(db_path: Path | str) -> Engine:
    url = "sqlite://" if str(db_path) == ":memory:" else f"sqlite:///{db_path}"
    if str(db_path) != ":memory:":
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        if not Path(db_path).exists():
            # SQLite would create the file readable by everyone the umask allows. An empty file is a valid new
            # database, and the side files (-wal, -shm) take the main file's mode.
            os.close(os.open(db_path, os.O_WRONLY | os.O_CREAT, 0o600))
    engine = create_engine(url, future=True, connect_args={"check_same_thread": False, "timeout": 30})

    @event.listens_for(engine, "connect")
    def _pragmas(dbapi_conn, _):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA synchronous=NORMAL")
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA busy_timeout=30000")
        # SQLite applies this at the next WAL reset. A large final transaction can leave a larger file;
        # explicit compaction checkpoints again after VACUUM to release that allocation immediately.
        cur.execute(f"PRAGMA journal_size_limit={WAL_SIZE_LIMIT}")
        cur.close()

    return engine


WAL_SIZE_LIMIT = 64 * 1024 * 1024


def space_report(engine: Engine) -> dict:
    """Database file sizes and how much of the main file is free pages (reclaimable by compaction)."""
    path = Path(engine.url.database or "")
    with engine.connect() as c:
        page = c.exec_driver_sql("PRAGMA page_size").scalar()
        free = c.exec_driver_sql("PRAGMA freelist_count").scalar()
    wal = path.with_name(path.name + "-wal")
    return {"file_bytes": path.stat().st_size if path.exists() else 0,
            "wal_bytes": wal.stat().st_size if wal.exists() else 0,
            "free_bytes": int(page) * int(free)}


def compact(engine: Engine) -> dict:
    """Checkpoint and truncate the write-ahead log, then VACUUM to return free pages to the disk.
    VACUUM rewrites the file and blocks writers while it runs, so callers make sure no hunt is active."""
    before = space_report(engine)
    raw = engine.raw_connection()
    dbapi = raw.driver_connection
    isolation = dbapi.isolation_level
    try:
        dbapi.isolation_level = None
        dbapi.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        dbapi.execute("VACUUM")
        dbapi.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        try:
            dbapi.isolation_level = isolation
        finally:
            raw.close()
    return {"before": before, "after": space_report(engine)}


def migrate(engine: Engine) -> None:
    """Apply Alembic migrations to head (falls back to metadata for :memory: test engines)."""
    if engine.url.database in (None, "", ":memory:"):
        metadata.create_all(engine)
        return
    from alembic import command
    from alembic.config import Config
    from alembic.migration import MigrationContext
    from alembic.script import ScriptDirectory

    here = Path(__file__).resolve().parent
    cfg = Config()
    cfg.set_main_option("script_location", str(here / "migrations"))
    with engine.connect() as conn:
        if set(MigrationContext.configure(conn).get_current_heads()) == set(ScriptDirectory.from_config(cfg).get_heads()):
            # Ordinary opens must remain read-only: no writer lock or whole-database FK scan at the current head.
            return
        conn.rollback()
        # SQLite batch migrations replace tables. Foreign-key cascades during that replacement would delete
        # children even though every parent is copied back. Disable enforcement before BEGIN, then validate
        # the complete migrated graph inside the transaction before committing it.
        conn.exec_driver_sql("PRAGMA foreign_keys=OFF")
        conn.commit()
        try:
            conn.exec_driver_sql("BEGIN IMMEDIATE")
            cfg.attributes["connection"] = conn
            command.upgrade(cfg, "head")
            if conn.exec_driver_sql("PRAGMA foreign_key_check").first() is not None:
                raise RuntimeError("Migration would leave invalid foreign-key references")
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.exec_driver_sql("PRAGMA foreign_keys=ON")
            conn.commit()


def write_txn(engine: Engine):
    """Serialize writers in-process; SQLite WAL allows one writer at a time."""

    class _Txn:
        def __enter__(self):
            _write_lock.acquire()
            try:
                self._cm = engine.begin()
                return self._cm.__enter__()
            except BaseException:
                # __exit__ never runs when __enter__ raises: a connection that cannot be checked out or opened must
                # not leave every later writer in this process waiting on the lock forever
                _write_lock.release()
                raise

        def __exit__(self, *exc):
            try:
                return self._cm.__exit__(*exc)
            finally:
                _write_lock.release()

    return _Txn()


@contextmanager
def read_snapshot(engine: Engine):
    """A connection whose reads all see one database snapshot.

    pysqlite's legacy transaction control begins a transaction only before a write, so SELECTs on one connection
    otherwise each see the latest commit: a concurrent delete between two of them can show a header without its
    rows. An explicit deferred BEGIN makes the first read fix the snapshot (WAL), and every later read on the
    connection sees exactly it; the transaction is rolled back (it wrote nothing) when the block ends.
    """
    with engine.connect() as connection:
        connection.exec_driver_sql("BEGIN")
        try:
            yield connection
        finally:
            connection.rollback()


class IntegrityCheckTimeout(TimeoutError):
    """The integrity check was stopped at its deadline: the store's integrity was not verified."""


# How many SQLite virtual-machine steps run between two looks at an integrity check's deadline.
INTEGRITY_DEADLINE_STEPS = 10_000
# The most problem lines an integrity check reports (SQLite lists one per problem it finds).
INTEGRITY_REPORT_LINES = 20


def integrity_check(engine: Engine, seconds: float | None = None) -> str:
    """`PRAGMA integrity_check`: "ok", or its first problem lines joined by "; ". With `seconds`, the check is
    interrupted at that deadline (its read transaction ends with it) and IntegrityCheckTimeout is raised."""
    with engine.connect() as conn:
        raw = conn.connection.driver_connection
        deadline = None if seconds is None else time.monotonic() + seconds
        if deadline is not None:
            raw.set_progress_handler(lambda: time.monotonic() > deadline, INTEGRITY_DEADLINE_STEPS)
        try:
            rows = conn.execute(text(f"PRAGMA integrity_check({INTEGRITY_REPORT_LINES})")).fetchall()
        except sa_exc.OperationalError as error:
            if deadline is not None and time.monotonic() > deadline:
                raise IntegrityCheckTimeout(f"integrity check interrupted after {seconds:g} s") from error
            raise
        finally:
            if deadline is not None:
                raw.set_progress_handler(None, 0)
    lines = [str(row[0]) for row in rows]
    return "ok" if lines == ["ok"] else "; ".join(lines) or "no result"


def make_read_only_engine(db_path: Path | str, *, busy_timeout_ms: int = 5_000, immutable: bool = False) -> Engine:
    """An engine for diagnostics that never writes: each connection opens the file read-only (`mode=ro`), sets no
    journal mode, runs no migration, and waits at most `busy_timeout_ms` for another process's lock. Opening a
    missing file raises (nothing is created). `immutable` is for a file no process has open (a backup copy): no lock
    is taken and no side file (-wal, -shm) is created beside it."""
    path = Path(db_path).resolve()
    uri = path.as_uri() + ("?mode=ro&immutable=1" if immutable else "?mode=ro")

    def connect():
        connection = sqlite3.connect(uri, uri=True, timeout=busy_timeout_ms / 1000, check_same_thread=False)
        connection.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)}")
        return connection

    return create_engine(f"sqlite:///{path}", creator=connect, future=True, poolclass=NullPool)


def schema_heads(engine: Engine) -> tuple[set[str], set[str]]:
    """(the store's recorded migration heads, the heads this build's migrations end at), read without writing."""
    from alembic.config import Config
    from alembic.migration import MigrationContext
    from alembic.script import ScriptDirectory

    cfg = Config()
    cfg.set_main_option("script_location", str(Path(__file__).resolve().parent / "migrations"))
    with engine.connect() as conn:
        current = set(MigrationContext.configure(conn).get_current_heads())
    return current, set(ScriptDirectory.from_config(cfg).get_heads())
