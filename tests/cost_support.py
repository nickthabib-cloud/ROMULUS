"""Load-independent measures of cost for tests that guard against super-linear work and long write-lock holds.

A wall-clock bound fails when the machine is busy, not when the code is slow. The measures here keep their meaning
however loaded the host is:

* `growth` times a small and a large input in the same process, interleaved, keeping the fastest run of each, and
  returns the ratio of the two. Another process's load slows both sides alike; super-linear work shows as a ratio
  far above the ratio of the input sizes.
* `cpu_growth` does the same for runs long enough to time by this thread's CPU time, which a busy host cannot inflate
  by descheduling the test.
* `WriteWork` records, for each write transaction the store runs, the rows it changed, the SQLite
  virtual-machine instructions it executed and the CPU time its thread spent in it: the work done while the write
  lock was held. It can also prove, after every transaction, that another connection could take the write lock at
  once.
* `ReadWork` counts the virtual-machine instructions every statement on an engine executes: an indexed probe runs a
  few thousand of them, a table scan at least one per row scanned.
"""
from __future__ import annotations

import sqlite3
import time
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass

from sqlalchemy import event

# SQLite calls a progress handler once per this many virtual-machine instructions; counts are in these units.
STEP = 1000
# The `growth` limit for two inputs sixteen times apart in size. Linear work grows at most sixteenfold (less where a
# call has a fixed cost); quadratic work grows 256-fold. 48 leaves a threefold margin for timing noise and still
# fails quadratic work fivefold.
LINEAR_16X = 48


# A call faster than this is repeated until its runs add up to it, and timed as their mean: a run of microseconds is
# mostly timer resolution and scheduling noise, which would make the ratio of two such runs meaningless.
MEASURED_SECONDS = 0.005


def _seconds(fn: Callable[[], object], clock: Callable[[], float], floor: float = 0.0) -> float:
    calls, began = 0, clock()
    while True:
        fn()
        calls += 1
        spent = clock() - began
        if spent >= floor:
            return spent / calls


def growth(small: Callable[[], object], large: Callable[[], object], *, limit: float, rounds: int = 5,
           clock: Callable[[], float] = time.perf_counter) -> float:
    """The large run's cost over the small run's: the fastest of up to `rounds` runs of each, interleaved.

    The small side is always run three times first, so a stall that slows one small run cannot make a super-linear
    large run look cheap; the large side is rerun, each time beside another small run, only while the ratio is
    above `limit`, so a stall that slows one large run cannot fail the comparison either. A run shorter than
    `MEASURED_SECONDS` is a mean over repeated calls.
    """
    smalls = [_seconds(small, clock, MEASURED_SECONDS) for _ in range(3)]
    larges: list[float] = []
    for _ in range(rounds):
        larges.append(_seconds(large, clock, MEASURED_SECONDS))
        ratio = min(larges) / max(min(smalls), 1e-9)
        if ratio <= limit:
            return ratio
        smalls.append(_seconds(small, clock, MEASURED_SECONDS))
    return min(larges) / max(min(smalls), 1e-9)


def cpu_growth(small: Callable[[], object], large: Callable[[], object], *, limit: float, rounds: int = 2) -> float:
    """`growth` by this thread's CPU time, for runs of a second or more (the CPU clock ticks coarsely on some
    hosts). Descheduling does not count; one rerun of each side absorbs contention for a shared core."""
    smalls = [_seconds(small, time.thread_time)]
    larges = [_seconds(large, time.thread_time)]
    for _ in range(rounds - 1):
        if min(larges) / max(min(smalls), 1e-9) <= limit:
            break
        smalls.append(_seconds(small, time.thread_time))
        larges.append(_seconds(large, time.thread_time))
    return min(larges) / max(min(smalls), 1e-9)


@dataclass(frozen=True)
class Transaction:
    rows: int           # rows inserted, updated or deleted (sqlite3 total_changes)
    steps: int          # virtual-machine instructions executed, in units of STEP
    statements: int     # statements executed
    cpu: float          # this thread's CPU seconds from the transaction's start to its commit (descheduling and
                        # waiting for the lock do not count)


def _lock_is_free(path) -> bool:
    """Whether another connection can take the database's write lock without waiting."""
    probe = sqlite3.connect(path, timeout=0, isolation_level=None)
    try:
        probe.execute("BEGIN IMMEDIATE")
        probe.execute("ROLLBACK")
        return True
    except sqlite3.OperationalError as error:
        if "locked" not in str(error) and "busy" not in str(error):
            raise
        return False
    finally:
        probe.close()


class WriteWork:
    """Wraps `romulus.store.repo.write_txn` and records the work of every write transaction run while installed.

    With `probe`, the path of a file-backed store, every transaction's end also checks that a separate connection
    can take the write lock at once: the lock really is released between transactions, not held by some wider one.
    """

    def __init__(self, monkeypatch, *, probe=None):
        from romulus.store import repo as repo_module
        self.transactions: list[Transaction] = []
        self.blocked_after: list[int] = []      # indexes of transactions after which the lock was still held
        real, work = repo_module.write_txn, self

        class Counted:
            def __init__(self, engine):
                self.inner = real(engine)

            def __enter__(self):
                connection = self.inner.__enter__()
                self.began = time.thread_time()
                self.raw = connection.connection.driver_connection
                self.steps, self.statements, self.changes = 0, 0, self.raw.total_changes

                def tick():
                    self.steps += 1
                    return 0

                def statement(_sql):
                    self.statements += 1

                self.raw.set_progress_handler(tick, STEP)
                self.raw.set_trace_callback(statement)
                return connection

            def __exit__(self, *exc):
                rows = self.raw.total_changes - self.changes
                self.raw.set_progress_handler(None, STEP)
                self.raw.set_trace_callback(None)
                try:
                    result = self.inner.__exit__(*exc)
                finally:
                    cpu = time.thread_time() - self.began
                    work.transactions.append(Transaction(rows, self.steps, self.statements, cpu))
                if probe is not None and not _lock_is_free(probe):
                    work.blocked_after.append(len(work.transactions) - 1)
                return result

        monkeypatch.setattr(repo_module, "write_txn", Counted)
        self._undo = lambda: monkeypatch.setattr(repo_module, "write_txn", real)

    def uninstall(self) -> None:
        self._undo()

    @property
    def most_rows(self) -> int:
        return max(item.rows for item in self.transactions)

    @property
    def most_steps(self) -> int:
        return max(item.steps for item in self.transactions)

    @property
    def most_cpu(self) -> float:
        return max(item.cpu for item in self.transactions)


class ReadWork:
    """Counts the virtual-machine instructions every connection an engine hands out executes while active."""

    def __init__(self, engine):
        self.engine, self.steps, self.active = engine, 0, False

    def _tick(self):
        if self.active:
            self.steps += 1
        return 0

    def _checkout(self, dbapi_connection, _record, _proxy):
        dbapi_connection.set_progress_handler(self._tick, STEP)

    def _checkin(self, dbapi_connection, _record):
        if dbapi_connection is not None:
            dbapi_connection.set_progress_handler(None, STEP)

    @contextmanager
    def counting(self):
        """Count the steps of every statement run inside the block; yields self (read `steps` after it)."""
        event.listen(self.engine, "checkout", self._checkout)
        event.listen(self.engine, "checkin", self._checkin)
        self.steps, self.active = 0, True
        try:
            yield self
        finally:
            self.active = False
            event.remove(self.engine, "checkout", self._checkout)
            event.remove(self.engine, "checkin", self._checkin)


@contextmanager
def connection_steps(connection: sqlite3.Connection):
    """Count the virtual-machine instructions one raw sqlite3 connection executes inside the block."""
    counter = {"steps": 0}

    def tick():
        counter["steps"] += 1
        return 0

    connection.set_progress_handler(tick, STEP)
    try:
        yield counter
    finally:
        connection.set_progress_handler(None, STEP)
