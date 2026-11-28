"""Load-independent measures of cost for tests that guard against super-linear work and long write-lock holds.

A wall-clock bound fails when the machine is busy, not when the code is slow. The measures here keep their meaning
however loaded the host is:

* `growth` times a small and a large input in the same process, interleaved, keeping the fastest run of each, and
  returns the ratio of the two. Another process's load slows both sides alike; super-linear work shows as a ratio
  far above the ratio of the input sizes.
* `relative_cost` times one call against a fixed reference pass in the same process: a bound on work that does not
  grow with the input (a capped reading) yet would not change under load either. `Yardstick` does the same for
  many calls against one reference.
* `WriteWork` records, for each write transaction the store runs, the rows it changed, the SQLite
  virtual-machine instructions it executed and the CPU time its thread spent in it: the work done while the write
  lock was held. It can also prove, after every transaction, that another connection could take the write lock at
  once.
"""
from __future__ import annotations

import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass

# SQLite calls a progress handler once per this many virtual-machine instructions; counts are in these units.
STEP = 1000
# The `growth` limit for two inputs sixteen times apart in size. Linear work grows at most sixteenfold (less where a
# call has a fixed cost); quadratic work grows 256-fold. 48 leaves a threefold margin for timing noise and still
# fails quadratic work fivefold.
LINEAR_16X = 48
# The most a 1 MB adversarial PowerShell script may cost to read (and to run every script rule over, which share
# that one reading), in reference passes (`relative_cost`). Most reads stop at a token, depth or step cap, so their
# cost is the same at every size and growth cannot see work inside the cap; this bound can. The slowest adversarial
# reading costs under 50 passes; a reader that rescans its tokens quadratically up to the token cap costs over 100.
READ_1MB_PASSES = 75
# The `growth` limit for two inputs sixty-four times apart in size. Linear work grows at most 64-fold where the work
# itself dominates; a scan of a 1 MB text can reach about 135-fold over its 16 KB form once the text and its copies
# outgrow the processor's caches. Quadratic work grows 4096-fold. A whole Zeek record's fixed cost dilutes a quadratic
# term in one field's scan, which is why a scanner is also measured on its own text (a scan that copies the text
# before each match costs over 1000-fold on 1 MB against 16 KB, but under 256-fold as a 256 KB record against a 4 KB
# one).
LINEAR_64X = 256
# The most normalizing one Zeek record with a 256 KB adversarial value may cost, in reference passes. The slowest
# clean value costs about 1.1 passes and most well under one; a scan that copies the text before each match it finds
# costs about 2 to 2.5, so this bound alone does not reliably catch it (the scanner's own `growth` does).
ZEEK_256KB_PASSES = 2.0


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


_REFERENCE_TEXT = "ab(" * (1 << 20)


def reference_pass() -> int:
    """A fixed pure-Python pass over 3 MiB of text: the unit `relative_cost` measures in. It calls nothing under
    test, so a slow reader cannot slow its own yardstick."""
    count = 0
    for character in _REFERENCE_TEXT:
        if character == "(":
            count += 1
    return count


def relative_cost(fn: Callable[[], object], *, limit: float, rounds: int = 3) -> float:
    """fn's cost in reference passes, both timed in this process: the fastest of up to `rounds` runs of fn over the
    fastest reference pass. A busy host slows both alike, so this bounds work that growth cannot see, such as work
    that a cap keeps the same at every input size. fn is rerun, beside another reference pass, only while the cost
    is above `limit`."""
    references = [_seconds(reference_pass, time.perf_counter) for _ in range(2)]
    runs: list[float] = []
    for _ in range(rounds):
        runs.append(_seconds(fn, time.perf_counter, MEASURED_SECONDS))
        references.append(_seconds(reference_pass, time.perf_counter))
        cost = min(runs) / min(references)
        if cost <= limit:
            break
    return cost


# The longest write-lock hold a test allows, in reference passes of this thread's CPU time (`reference_cpu`): about
# two seconds on a quiet host. Holds that change one bounded chunk of rows cost under 10 passes; one transaction over
# every row of a large build, or a quadratic comparison inside the hold, costs hundreds.
HOLD_PASSES = 25


def reference_cpu() -> float:
    """This thread's CPU seconds for one reference pass, the cheapest of three: the unit a write-lock hold's CPU time
    (`WriteWork`) is bounded in. A host whose cores are contended or throttled slows both alike."""
    runs = []
    for _ in range(3):
        began = time.thread_time()
        reference_pass()
        runs.append(time.thread_time() - began)
    return min(runs)


class Yardstick:
    """`relative_cost` for many calls: the reference pass is timed once up front and again only when a call looks
    too costly, so a test can bound thousands of calls (each line of a corpus scan, say) without timing a reference
    pass beside every one. A call above the limit is rerun, each time beside another reference pass, and its
    cheapest run is kept, so neither a stall in the call nor a quiet moment while the yardstick was measured can fail
    a call that is cheap."""

    def __init__(self, rounds: int = 3):
        self.rounds = rounds
        self.reference = min(_seconds(reference_pass, time.perf_counter) for _ in range(2))

    def cost(self, fn: Callable[[], object], *, limit: float) -> float:
        """fn's cost in reference passes (the cheapest of up to `rounds` runs)."""
        best = _seconds(fn, time.perf_counter, MEASURED_SECONDS)
        for _ in range(self.rounds - 1):
            if best / self.reference <= limit:
                break
            self.reference = min(self.reference, _seconds(reference_pass, time.perf_counter))
            best = min(best, _seconds(fn, time.perf_counter, MEASURED_SECONDS))
        return best / self.reference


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


class EngineSteps:
    """Counts the SQLite virtual-machine instructions (in units of STEP) that every connection an engine hands out
    executes inside the block: an indexed probe runs a few thousand, a table scan at least one per row it reads."""

    def __init__(self, engine):
        from sqlalchemy import event
        self.steps, self.active = 0, False

        def tick():
            if self.active:
                self.steps += 1
            return 0

        def checkout(dbapi_connection, _record, _proxy):
            dbapi_connection.set_progress_handler(tick, STEP)

        def checkin(dbapi_connection, _record):
            if dbapi_connection is not None:
                dbapi_connection.set_progress_handler(None, STEP)

        event.listen(engine, "checkout", checkout)
        event.listen(engine, "checkin", checkin)

    def __enter__(self):
        self.steps, self.active = 0, True
        return self

    def __exit__(self, *exc):
        self.active = False
