"""Bounded, resumable source-history baseline construction."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from romulus.baseline import (
    CarryInStore,
    HistoryFetch,
    HistoryPartition,
    HistoryPlan,
    KeyContext,
    PendingResolver,
)
from romulus.baseline.count import KeyCounter
from romulus.baseline.lookback import LookbackBudget, LookbackWriter, _identity, segment_content_id
from romulus.baseline.spec import SPEC_BY_ID, Pending
from romulus.evidence.typed import Outcome, RawRef, TypedEvent, fv
from romulus.store.db import make_engine, migrate
from romulus.store.repo import Repo
from tests.cost_support import WriteWork

START = datetime(2026, 2, 1, tzinfo=UTC)
SPEC = SPEC_BY_ID["bl.exec_path"]


def _event(index: int, ts: datetime, host: str = "web01") -> TypedEvent:
    return TypedEvent(
        id=f"event-{index}", family="process_exec", ts=ts, host=host, outcome=Outcome.success,
        fields={
            "process.executable": fv(f"/bin/tool{index % 3}", "fixture"),
            "process.exec_file.path": fv(f"/bin/tool{index % 3}", "fixture"),
            "process.user": fv("svc", "fixture"),
        },
        raw=[RawRef(target="host-index", native_id=str(index))], normalizer="fixture@1",
    )


class FakeHistory:
    def __init__(self, events=(), outcomes=None):
        self.events = tuple(events)
        self.outcomes = list(outcomes or [])
        self.plans: list[tuple[str, datetime]] = []
        self.fetches: list[HistoryPartition] = []

    def plan(self, target, start, end, *, query_budget):
        self.plans.append((target, start))
        if query_budget < 1:
            return HistoryPlan((), 0, "omitted_budget", ("planning query budget exhausted",))
        expected = sum(start <= event.ts < end for event in self.events)
        return HistoryPlan((
            HistoryPartition(target, start, end, expected, f"{target}:{start.isoformat()}"),
        ), 1, "complete", ())

    def fetch(self, partition, *, record_budget=None, query_budget=None, deadline=None):
        self.fetches.append(partition)
        if self.outcomes:
            return self.outcomes.pop(0)
        events = tuple(event for event in self.events if partition.start <= event.ts < partition.end)
        return HistoryFetch(events, "complete", (), len(events))


def _repo(path=":memory:") -> Repo:
    repo = Repo(make_engine(path))
    migrate(repo.engine)
    return repo


def _writer(repo, source, **budget):
    return LookbackWriter(
        repo, source, site="site", specs=[SPEC], normalizer="fixture@1",
        budget=LookbackBudget(**({"queries": 100, "records": 1000, "seconds": 60} | budget)),
        now=lambda: START,
    )


def test_fill_is_newest_first_per_target_and_round_robins_targets():
    repo, source = _repo(), FakeHistory()
    writer = _writer(repo, source)

    result = writer.fill(
        hunt_id="build-a", targets=["z", "a"], start=START - timedelta(hours=2), end=START,
    )

    assert source.plans == [
        ("a", START - timedelta(hours=1)), ("z", START - timedelta(hours=1)),
        ("a", START - timedelta(hours=2)), ("z", START - timedelta(hours=2)),
    ]
    assert result.complete == 4 and result.gaps == ()
    assert len(repo.baseline_segments(statuses=["active"])) == 4


@pytest.mark.parametrize(
    ("fetch", "state", "reason"),
    [
        (HistoryFetch((), "failed", ("elasticsearch unavailable",), 0), "failed", "elasticsearch unavailable"),
        (HistoryFetch((), "partial", ("cap:100<total:101",), 100), "partial", "cap:"),
        (HistoryFetch((), "partial", ("timeout",), 0), "partial", "timeout"),
    ],
)
def test_failed_capped_or_timed_out_fetch_writes_no_segment(fetch, state, reason):
    repo = _repo()
    result = _writer(repo, FakeHistory(outcomes=[fetch])).fill(
        hunt_id="build", targets=["host"], start=START - timedelta(hours=1), end=START,
    )
    assert repo.baseline_segments() == []
    assert len(result.gaps) == 1
    assert result.gaps[0].state == state and reason in result.gaps[0].reason


def test_budget_exhaustion_is_visible_and_resume_skips_completed_hours():
    repo, first_source = _repo(), FakeHistory()
    first = _writer(repo, first_source, queries=2).fill(
        hunt_id="build", targets=["a", "b"], start=START - timedelta(hours=1), end=START,
    )
    assert first.complete == 1
    assert [(gap.target, gap.state) for gap in first.gaps] == [("b", "omitted_budget")]

    resumed_source = FakeHistory()
    resumed = _writer(repo, resumed_source).fill(
        hunt_id="build", targets=["a", "b"], start=START - timedelta(hours=1), end=START,
    )
    assert resumed.complete == 1 and resumed.gaps == ()
    assert [target for target, _ in resumed_source.plans] == ["b"]


def test_exact_record_budget_omits_before_fetching_partition():
    repo, source = _repo(), FakeHistory([_event(1, START - timedelta(minutes=1))])
    result = _writer(repo, source, records=0).fill(
        hunt_id="build", targets=["host"], start=START - timedelta(hours=1), end=START,
    )
    assert source.fetches == []
    assert result.records == 0 and result.gaps[0].state == "omitted_budget"


def test_wall_budget_is_rechecked_after_a_slow_source_call():
    class Clock:
        value = 0.0

        def __call__(self):
            return self.value

    class SlowPlan(FakeHistory):
        def plan(self, target, start, end, *, query_budget):
            result = super().plan(target, start, end, query_budget=query_budget)
            clock.value = 11.0
            return result

    clock = Clock()
    repo, source = _repo(), SlowPlan()
    writer = LookbackWriter(
        repo, source, site="site", specs=[SPEC], normalizer="fixture@1",
        budget=LookbackBudget(queries=10, records=10, seconds=10), clock=clock, now=lambda: START,
    )

    result = writer.fill(
        hunt_id="build", targets=["host"], start=START - timedelta(hours=1), end=START,
    )

    assert source.fetches == [] and repo.baseline_segments() == []
    assert result.gaps[0].state == "omitted_budget"


def test_wall_budget_is_rechecked_after_a_slow_fetch():
    class Clock:
        value = 0.0

        def __call__(self):
            return self.value

    class SlowFetch(FakeHistory):
        def fetch(self, partition, *, record_budget=None, query_budget=None, deadline=None):
            result = super().fetch(
                partition, record_budget=record_budget, query_budget=query_budget, deadline=deadline,
            )
            clock.value = 11.0
            return result

    clock = Clock()
    repo, source = _repo(), SlowFetch([_event(1, START - timedelta(minutes=1))])
    writer = LookbackWriter(
        repo, source, site="site", specs=[SPEC], normalizer="fixture@1",
        budget=LookbackBudget(queries=10, records=10, seconds=10), clock=clock, now=lambda: START,
    )

    result = writer.fill(
        hunt_id="build", targets=["host"], start=START - timedelta(hours=1), end=START,
    )

    assert len(source.fetches) == 1 and repo.baseline_segments() == []
    assert result.records == 1 and result.gaps[0].state == "omitted_budget"


def test_lookback_counts_equal_direct_key_counter_counts():
    events = [_event(1, START - timedelta(minutes=50)), _event(2, START - timedelta(minutes=40))]
    repo, source = _repo(), FakeHistory(events)
    result = _writer(repo, source).fill(
        hunt_id="build", targets=["host-index"], start=START - timedelta(hours=1), end=START,
    )
    assert result.gaps == ()
    segment = repo.baseline_segments(statuses=["active"])[0]
    stored = [{k: v for k, v in row.items() if k != "segment_id"}
              for row in repo.baseline_counts(segment["id"])]
    direct = KeyCounter("direct", SPEC)
    for event in events:
        direct.consume(event, KeyContext())
    expected = [{k: v for k, v in row.items() if k != "segment_id"} for row in direct.count_rows()]
    assert result.complete == 1 and stored == expected


def test_segment_identity_is_content_derived_and_revoked_rewrite_is_usable():
    common = {
        "site": "site", "target": "host", "spec": SPEC, "start": START - timedelta(hours=1), "end": START,
        "normalizer": "fixture@1", "exclusion_digest": "x", "excluded_keys": ["b", "a"],
    }
    assert segment_content_id(**common, built_by_hunt_id="hunt-a") == segment_content_id(
        **{**common, "excluded_keys": ["a", "b"]}, built_by_hunt_id="hunt-b",
    )
    repo, source = _repo(), FakeHistory()
    writer = _writer(repo, source)
    writer.fill(hunt_id="hunt-a", targets=["host"], start=START - timedelta(hours=1), end=START)
    original = repo.baseline_segments()[0]
    repo.set_baseline_segment_status(original["id"], "revoked")
    writer.fill(hunt_id="hunt-b", targets=["host"], start=START - timedelta(hours=1), end=START)
    rows = repo.baseline_segments()
    assert [row["status"] for row in rows] == ["revoked", "active"]
    assert rows[1]["id"] == f"{rows[0]['id']}-r1"


def test_external_destination_segment_identity_is_bound_to_the_network_definition():
    ext = SPEC_BY_ID["bl.ext_dest"]
    common = {
        "site": "site", "target": "network", "spec": ext,
        "start": START - timedelta(hours=1), "end": START,
        "normalizer": "fixture@1", "exclusion_digest": "none", "excluded_keys": [],
    }

    assert segment_content_id(**common, network_digest="network-a") != segment_content_id(
        **common, network_digest="network-b",
    )

    repo = _repo()
    writer = LookbackWriter(
        repo, FakeHistory(), site="site", specs=[ext], normalizer="fixture@1",
        budget=LookbackBudget(queries=10, records=10, seconds=10), network_digest="network-a",
        now=lambda: START,
    )
    row = writer.segment_row(
        hunt_id="h1", target="network", spec=ext,
        start=START - timedelta(hours=1), end=START, events_total=0,
    )
    assert row["network_digest"] == "network-a"


def test_building_segment_is_invisible_and_stale_cleanup_removes_its_rows():
    repo = _repo()
    row = _writer(repo, FakeHistory()).segment_row(
        hunt_id="build", target="host", spec=SPEC,
        start=START - timedelta(hours=1), end=START, events_total=1,
    )
    assert repo.begin_baseline_segment(row)
    count = KeyCounter(row["id"], SPEC)
    count.consume(_event(1, START - timedelta(minutes=1)), KeyContext())
    repo.append_baseline_segment_rows(row["id"], count.count_rows(), count.scope_hour_rows())
    assert repo.baseline_segments_for_cover(
        site="site", target="host", spec_id=SPEC.id, spec_version=SPEC.version,
        key_version=SPEC.key_version, start=START - timedelta(hours=1), end=START,
    ) == []
    assert repo.cleanup_baseline_building(before=START + timedelta(days=1)) == 1
    assert repo.baseline_segments() == [] and list(repo.baseline_counts(row["id"])) == []


def test_resume_reclaims_its_own_crashed_build_immediately():
    repo = _repo()
    writer = _writer(repo, FakeHistory([_event(1, START - timedelta(minutes=1))]))
    row = writer.segment_row(
        hunt_id="build", target="host", spec=SPEC,
        start=START - timedelta(hours=1), end=START, events_total=1,
    )
    assert repo.begin_baseline_segment(row)
    partial = KeyCounter(row["id"], SPEC)
    partial.consume(_event(99, START - timedelta(minutes=1)), KeyContext())
    repo.append_baseline_segment_rows(row["id"], partial.count_rows(), partial.scope_hour_rows())

    result = writer.fill(
        hunt_id="build", targets=["host"], start=START - timedelta(hours=1), end=START,
    )

    assert result.complete == 1 and result.gaps == ()
    segments = repo.baseline_segments()
    assert len(segments) == 1 and segments[0]["status"] == "active"
    assert len(list(repo.baseline_counts(row["id"]))) == 2


def test_fresh_building_segment_is_not_cleaned_by_a_concurrent_writer():
    repo = _repo()
    writer = _writer(repo, FakeHistory())
    row = writer.segment_row(
        hunt_id="build", target="host", spec=SPEC,
        start=START - timedelta(hours=1), end=START, events_total=0,
    )
    assert repo.begin_baseline_segment(row) == "begun"
    contender = _writer(repo, FakeHistory()).fill(
        hunt_id="other-builder", targets=["host"], start=START - timedelta(hours=1), end=START,
    )
    assert contender.complete == 0
    assert repo.baseline_segments()[0]["status"] == "building"
    # Never skipped silently: the hour is a gap for this hunt, with the reason.
    assert [(gap.start, gap.state, gap.reason) for gap in contender.gaps] == [
        (START - timedelta(hours=1), "unresolved", "bl.exec_path: being built by another hunt"),
    ]


def test_segment_another_hunt_finished_meanwhile_counts_as_built():
    repo = _repo()
    first = _writer(repo, FakeHistory())
    row = first.segment_row(
        hunt_id="first", target="host", spec=SPEC, start=START - timedelta(hours=1), end=START, events_total=0,
    )
    assert repo.begin_baseline_segment(row) == "begun"
    repo.finalize_baseline_segment(row["id"])
    late = {**row, "built_by_hunt_id": "second", "status": "building"}
    assert repo.begin_baseline_segment(late, reclaim_owner=True) == "active"


def test_unresolved_exec_pair_pending_never_becomes_an_empty_complete_segment():
    repo = _repo()
    child = TypedEvent(
        id="child", family="process_exec", ts=START - timedelta(minutes=1), host="web01",
        outcome=Outcome.success,
        fields={"process.executable": fv("/bin/sh", "fixture"), "process.ppid": fv(99, "fixture")},
        raw=[], normalizer="fixture@1",
    )
    writer = LookbackWriter(
        repo, FakeHistory([child]), site="site", specs=[SPEC_BY_ID["bl.exec_pair"]],
        normalizer="fixture@1", budget=LookbackBudget(queries=10, records=10, seconds=10),
        now=lambda: START,
    )
    result = writer.fill(
        hunt_id="build", targets=["host-index"], start=START - timedelta(hours=1), end=START,
    )
    assert repo.baseline_segments(statuses=["active"]) == []
    assert result.gaps[0].state == "unresolved" and "parent exec before history" in result.gaps[0].reason


def test_complete_lookback_fetch_records_parent_carry_on_disk():
    repo = _repo()
    repo.create_hunt("build", {}, "d", "test")
    event = _event(1, START - timedelta(minutes=1))
    event.fields.update({
        "process.pid": fv(42, "fixture"), "process.ppid": fv(1, "fixture"),
        "host.boot.id": fv("boot-a", "fixture"),
    })
    carry = CarryInStore(repo, "build")
    writer = LookbackWriter(
        repo, FakeHistory([event]), site="site", specs=[SPEC], normalizer="fixture@1",
        budget=LookbackBudget(queries=10, records=10, seconds=10), parent_carry=carry,
        now=lambda: START,
    )
    writer.fill(hunt_id="build", targets=["host-index"], start=START - timedelta(hours=1), end=START)
    # The carry is per target, and answers only inside the hours the writer observed completely.
    at = (START - timedelta(seconds=1)).timestamp()
    assert carry.for_target("host-index").lookup("web01", 42, at, "boot-a")[1] == "/bin/tool1"
    assert carry.for_target("host-index").lookup("web01", 42, START.timestamp(), "boot-a") is None


def test_a_history_child_resolves_to_its_parent_in_an_older_hour_in_one_newest_first_fill():
    repo = _repo()
    repo.create_hunt("build", {}, "d", "test")
    parent = TypedEvent(
        id="parent", family="process_exec", ts=START - timedelta(minutes=90), host="web01", outcome=Outcome.success,
        fields={
            "process.pid": fv(10, "fixture"), "process.ppid": fv(1, "fixture"),
            "process.executable": fv("/usr/sbin/parent", "fixture"),
            "host.boot.id": fv("boot-a", "fixture"),
        }, raw=[], normalizer="fixture@1",
    )
    child = TypedEvent(
        id="child", family="process_exec", ts=START - timedelta(minutes=30), host="web01", outcome=Outcome.success,
        fields={
            "process.pid": fv(11, "fixture"), "process.ppid": fv(10, "fixture"),
            "process.executable": fv("/bin/sh", "fixture"),
            "host.boot.id": fv("boot-a", "fixture"),
        }, raw=[], normalizer="fixture@1",
    )
    carry = CarryInStore(repo, "build")

    def run():
        return LookbackWriter(
            repo, FakeHistory([parent, child]), site="site", specs=[SPEC_BY_ID["bl.exec_pair"]],
            normalizer="fixture@1", budget=LookbackBudget(queries=20, records=20, seconds=10),
            parent_carry=carry, now=lambda: START,
        ).fill(hunt_id="build", targets=["host-index"], start=START - timedelta(hours=2), end=START)

    first = run()
    assert first.gaps == ()
    assert first.complete == 2
    assert _pair_keys(repo) == [
        (START - timedelta(hours=2), "init", "/usr/sbin/parent"),
        (START - timedelta(hours=1), "/usr/sbin/parent", "/bin/sh"),
    ]
    assert repo.baseline_history_cells("build") == []
    # A rerun reuses both completed hours without changing their material.
    second = run()
    assert second.gaps == ()
    assert _pair_keys(repo) == [
        (START - timedelta(hours=2), "init", "/usr/sbin/parent"),
        (START - timedelta(hours=1), "/usr/sbin/parent", "/bin/sh"),
    ]


def test_exec_pair_writer_matches_direct_counter_with_same_hour_parent():
    repo = _repo()
    repo.create_hunt("build", {}, "d", "test")
    parent = TypedEvent(
        id="parent", family="process_exec", ts=START - timedelta(minutes=2), host="web01", outcome=Outcome.success,
        fields={
            "process.pid": fv(10, "fixture"), "process.ppid": fv(1, "fixture"),
            "process.executable": fv("/usr/sbin/parent", "fixture"),
            "host.boot.id": fv("boot-a", "fixture"),
        }, raw=[], normalizer="fixture@1",
    )
    child = TypedEvent(
        id="child", family="process_exec", ts=START - timedelta(minutes=1), host="web01", outcome=Outcome.success,
        fields={
            "process.pid": fv(11, "fixture"), "process.ppid": fv(10, "fixture"),
            "process.executable": fv("/bin/sh", "fixture"),
            "host.boot.id": fv("boot-a", "fixture"),
        }, raw=[], normalizer="fixture@1",
    )
    carry = CarryInStore(repo, "build", "host-index")
    carry.observe_events([parent])
    result = LookbackWriter(
        repo, FakeHistory([child]), site="site", specs=[SPEC_BY_ID["bl.exec_pair"]],
        normalizer="fixture@1", budget=LookbackBudget(queries=10, records=10, seconds=10),
        parent_carry=carry, now=lambda: START,
    ).fill(hunt_id="build", targets=["host-index"], start=START - timedelta(hours=1), end=START)

    segment = repo.baseline_segments(statuses=["active"])[0]
    stored = [{key: value for key, value in row.items() if key != "segment_id"}
              for row in repo.baseline_counts(segment["id"])]
    direct = KeyCounter("direct", SPEC_BY_ID["bl.exec_pair"])
    direct.consume(child, KeyContext(pid_table=carry))
    expected = [{key: value for key, value in row.items() if key != "segment_id"}
                for row in direct.count_rows()]
    assert result.complete == 1 and stored == expected


def test_exec_pair_resolves_children_before_three_pid_reuses_are_compacted():
    repo = _repo()
    repo.create_hunt("build", {}, "d", "test")
    events = []
    for index, executable in enumerate(("/p1", "/p3", "/p5"), start=1):
        events.append(TypedEvent(
            id=f"parent-{index}", family="process_exec", outcome=Outcome.success,
            ts=START - timedelta(minutes=10) + timedelta(seconds=index * 2), host="web01",
            fields={
                "process.pid": fv(10, "fixture"), "process.ppid": fv(1, "fixture"),
                "process.executable": fv(executable, "fixture"),
                "host.boot.id": fv("boot-a", "fixture"),
            }, raw=[], normalizer="fixture@1",
        ))
        events.append(TypedEvent(
            id=f"child-{index}", family="process_exec", outcome=Outcome.success,
            ts=events[-1].ts + timedelta(seconds=1), host="web01",
            fields={
                "process.pid": fv(20 + index, "fixture"), "process.ppid": fv(10, "fixture"),
                "process.executable": fv("/bin/sh", "fixture"),
                "host.boot.id": fv("boot-a", "fixture"),
            }, raw=[], normalizer="fixture@1",
        ))
    carry = CarryInStore(repo, "build")
    result = LookbackWriter(
        repo, FakeHistory(events), site="site", specs=[SPEC_BY_ID["bl.exec_pair"]],
        normalizer="fixture@1", budget=LookbackBudget(queries=10, records=20, seconds=10),
        parent_carry=carry, now=lambda: START,
    ).fill(hunt_id="build", targets=["host-index"], start=START - timedelta(hours=1), end=START)

    assert result.complete == 1
    assert result.gaps == ()
    assert _pair_keys(repo) == [
        (START - timedelta(hours=1), "/p1", "/bin/sh"),
        (START - timedelta(hours=1), "/p3", "/bin/sh"),
        (START - timedelta(hours=1), "/p5", "/bin/sh"),
        (START - timedelta(hours=1), "init", "/p1"),
        (START - timedelta(hours=1), "init", "/p3"),
        (START - timedelta(hours=1), "init", "/p5"),
    ]


@pytest.mark.slow
def test_million_row_build_uses_short_transactions_and_allows_a_concurrent_writer(tmp_path, monkeypatch):
    # The write lock is held for as long as one transaction's work takes. That work is counted in SQLite
    # virtual-machine instructions, which a busy host cannot inflate: a million-row build must do no more work in
    # any one transaction than a small build does, and another connection must be able to take the lock after
    # every transaction.
    def build(path, rows):
        repo = _repo(path)
        row = _writer(repo, FakeHistory()).segment_row(
            hunt_id="build", target="host", spec=SPEC,
            start=START - timedelta(hours=1), end=START, events_total=rows,
        )
        assert repo.begin_baseline_segment(row)

        def counts():
            for index in range(rows):
                yield {
                    "segment_id": row["id"], "scope_kind": "host", "scope": f"host:{index % 1000}",
                    "key_id": f"key-{index}", "key_digest": f"digest-{index}", "key": {"n": index},
                    "bucket": START.replace(hour=0) - timedelta(days=1), "count": 1,
                    "first_ts": START - timedelta(minutes=1), "last_ts": START - timedelta(minutes=1),
                }

        work = WriteWork(monkeypatch, probe=path)
        try:
            repo.append_baseline_segment_rows(row["id"], counts(), (), chunk_size=5000)
            repo.finalize_baseline_segment(row["id"])
        finally:
            work.uninstall()
        assert repo.baseline_segments(statuses=["active"])[0]["status"] == "active"
        return work

    small, large = build(tmp_path / "small.db", 20_000), build(tmp_path / "concurrent.db", 1_000_000)
    print(f"million-row building: {len(large.transactions)} write transactions, at most {large.most_rows} rows "
          f"and {large.most_steps}k VM steps each (a 20,000-row build: {small.most_steps}k)")
    assert large.blocked_after == [] and len(large.transactions) >= 1_000_000 // 5000
    assert large.most_rows <= 5000
    assert large.most_steps <= 2 * small.most_steps


def _exec(index, ts, pid, ppid, executable, *, host="web01", boot="boot-a"):
    return TypedEvent(
        id=f"e{index}", family="process_exec", ts=ts, host=host, outcome=Outcome.success,
        fields={
            "process.pid": fv(pid, "fixture"), "process.ppid": fv(ppid, "fixture"),
            "process.executable": fv(executable, "fixture"), "host.boot.id": fv(boot, "fixture"),
        }, raw=[], normalizer="fixture@1",
    )


def _pair_writer(repo, source, carry):
    return LookbackWriter(
        repo, source, site="site", specs=[SPEC_BY_ID["bl.exec_pair"]], normalizer="fixture@1",
        budget=LookbackBudget(queries=50, records=50, seconds=60), parent_carry=carry, now=lambda: START,
    )


def _pair_keys(repo):
    return sorted(
        (segment["start"], row["key"]["parent_executable"], row["key"]["child_executable"])
        for segment in repo.baseline_segments(statuses=["active"])
        for row in repo.baseline_counts(segment["id"])
    )


F_HOUR, G_HOUR, H_HOUR = (START - timedelta(hours=n) for n in (3, 2, 1))


def test_parent_across_a_failed_hour_is_unresolved_never_the_older_generation():
    events = [
        _exec(1, F_HOUR + timedelta(minutes=10), 10, 500, "/old"),
        _exec(2, G_HOUR + timedelta(minutes=10), 10, 500, "/true_parent"),
        _exec(3, H_HOUR + timedelta(minutes=10), 11, 10, "/bin/sh"),
    ]

    class FailingG(FakeHistory):
        def fetch(self, partition, **kwargs):
            if partition.start == G_HOUR:
                return HistoryFetch((), "failed", ("shard failure",), 0)
            return super().fetch(partition, **kwargs)

    repo = _repo()
    repo.create_hunt("build", {}, "d", "test")
    carry = CarryInStore(repo, "build")
    for _ in range(2):
        result = _pair_writer(repo, FailingG(events), carry).fill(
            hunt_id="build", targets=["host-index"], start=F_HOUR, end=START,
        )
    assert ("/old", "/bin/sh") not in [(parent, child) for _, parent, child in _pair_keys(repo)]
    child_gap = [gap for gap in result.gaps if gap.start == H_HOUR]
    assert child_gap and child_gap[0].state == "unresolved"
    assert "parent exec in an unobserved hour (1 record(s): e3)" in child_gap[0].reason


def test_parent_in_an_hour_another_hunt_built_resolves_from_its_kept_carry_input_never_the_older_generation():
    repo = _repo()
    repo.create_hunt("A", {}, "d", "test")
    repo.create_hunt("B", {}, "d", "test")
    true_parent = _exec(2, G_HOUR + timedelta(minutes=10), 10, 500, "/true_parent")
    carry_a = CarryInStore(repo, "A", "host-index")
    carry_a.observe_events([_exec(0, START - timedelta(hours=4), 500, 1, "/usr/sbin/sshd")])
    carry_a.mark_observed(START - timedelta(hours=4), G_HOUR)
    built = _pair_writer(repo, FakeHistory([true_parent]), carry_a).fill(
        hunt_id="A", targets=["host-index"], start=G_HOUR, end=H_HOUR,
    )
    assert built.complete == 1

    events = [
        _exec(1, F_HOUR + timedelta(minutes=10), 10, 1, "/old"), true_parent,
        _exec(3, H_HOUR + timedelta(minutes=10), 11, 10, "/bin/sh"),
    ]
    carry_b = CarryInStore(repo, "B")
    for _ in range(2):
        source = FakeHistory(events)
        result = _pair_writer(repo, source, carry_b).fill(
            hunt_id="B", targets=["host-index"], start=F_HOUR, end=START,
        )
    # Hunt A's segment covers G, so hunt B does not read it again; B's carry replays the carry input A kept for G,
    # sees /true_parent, and the child resolves to it as on a store A never touched.
    assert G_HOUR not in [start for _, start in source.plans]
    keys = [(parent, child) for _, parent, child in _pair_keys(repo)]
    assert ("/old", "/bin/sh") not in keys and ("/true_parent", "/bin/sh") in keys
    assert not [gap for gap in result.gaps if gap.start == H_HOUR]


def test_partially_fetched_hour_breaks_parent_continuity():
    events = [
        _exec(1, F_HOUR + timedelta(minutes=10), 10, 500, "/old"),
        _exec(2, G_HOUR + timedelta(minutes=5), 12, 500, "/unrelated"),
        _exec(3, G_HOUR + timedelta(minutes=40), 10, 500, "/true_parent"),
        _exec(4, H_HOUR + timedelta(minutes=10), 11, 10, "/bin/sh"),
    ]

    class SplitG(FakeHistory):
        """G has two partitions; the first is fed to the carry, the second (holding the parent) is capped."""

        def plan(self, target, start, end, *, query_budget):
            if start != G_HOUR:
                return super().plan(target, start, end, query_budget=query_budget)
            middle = start + timedelta(minutes=30)
            return HistoryPlan((
                HistoryPartition(target, start, middle, 1, "g1"),
                HistoryPartition(target, middle, end, 1, "g2"),
            ), 1, "complete", ())

        def fetch(self, partition, **kwargs):
            if partition.identity == "g2":
                return HistoryFetch((), "partial", ("cap:0<total:1",), 0)
            return super().fetch(partition, **kwargs)

    repo = _repo()
    repo.create_hunt("build", {}, "d", "test")
    carry = CarryInStore(repo, "build")
    for _ in range(2):
        result = _pair_writer(repo, SplitG(events), carry).fill(
            hunt_id="build", targets=["host-index"], start=F_HOUR, end=START,
        )
    assert ("/old", "/bin/sh") not in [(parent, child) for _, parent, child in _pair_keys(repo)]
    child_gap = [gap for gap in result.gaps if gap.start == H_HOUR]
    assert child_gap and "parent exec in an unobserved hour (1 record(s): e4)" in child_gap[0].reason


def test_parent_resolves_across_continuously_observed_hours():
    events = [
        _exec(1, F_HOUR + timedelta(minutes=10), 10, 500, "/usr/sbin/parent"),
        _exec(2, G_HOUR + timedelta(minutes=10), 12, 500, "/unrelated"),
        _exec(3, H_HOUR + timedelta(minutes=10), 11, 10, "/bin/sh"),
    ]
    repo = _repo()
    repo.create_hunt("build", {}, "d", "test")
    carry = CarryInStore(repo, "build")
    for _ in range(2):
        _pair_writer(repo, FakeHistory(events), carry).fill(
            hunt_id="build", targets=["host-index"], start=F_HOUR, end=START,
        )
    assert (H_HOUR, "/usr/sbin/parent", "/bin/sh") in _pair_keys(repo)


def _building_with_rows(repo, rows, *, hunt_id="build"):
    row = _writer(repo, FakeHistory()).segment_row(
        hunt_id=hunt_id, target="host", spec=SPEC,
        start=START - timedelta(hours=1), end=START, events_total=rows,
    )
    assert repo.begin_baseline_segment(row)

    def counts():
        for index in range(rows):
            yield {
                "segment_id": row["id"], "scope_kind": "host", "scope": f"host:{index % 1000}",
                "key_id": f"key-{index}", "key_digest": f"digest-{index}", "key": {"n": index},
                "bucket": START.replace(hour=0) - timedelta(days=1), "count": 1,
                "first_ts": START - timedelta(minutes=1), "last_ts": START - timedelta(minutes=1),
            }

    repo.append_baseline_segment_rows(row["id"], counts(), (), chunk_size=5000)
    return row


def test_cleanup_and_reclaim_delete_child_rows_in_bounded_transactions(monkeypatch):
    from romulus.store import repo as repo_module

    monkeypatch.setattr(repo_module, "BASELINE_DELETE_CHUNK", 7)
    repo = _repo()
    statements: list[str] = []
    real = repo_module.write_txn

    class Counting:
        def __init__(self, engine):
            self.inner = real(engine)

        def __enter__(self):
            statements.append("txn")
            return self.inner.__enter__()

        def __exit__(self, *exc):
            return self.inner.__exit__(*exc)

    row = _building_with_rows(repo, 50)
    monkeypatch.setattr(repo_module, "write_txn", Counting)
    assert repo.cleanup_baseline_building(before=START + timedelta(days=1)) == 1
    # 50 child rows in chunks of 7 need at least 8 delete transactions besides the claim and the parent.
    assert len(statements) >= 10
    assert repo.baseline_segments() == [] and list(repo.baseline_counts(row["id"])) == []

    monkeypatch.setattr(repo_module, "write_txn", real)
    row = _building_with_rows(repo, 50)
    statements.clear()
    monkeypatch.setattr(repo_module, "write_txn", Counting)
    assert repo.begin_baseline_segment(row, reclaim_owner=True) == "begun"
    assert len(statements) >= 9
    assert list(repo.baseline_counts(row["id"])) == []
    assert repo.baseline_segments()[0]["status"] == "building"


def test_a_build_claimed_by_cleanup_is_not_reclaimed_by_its_owner():
    from romulus.store import repo as repo_module

    repo = _repo()
    row = _building_with_rows(repo, 3)
    with repo_module.write_txn(repo.engine) as connection:
        connection.execute(repo_module.t.baseline_segment.update().where(
            repo_module.t.baseline_segment.c.id == row["id"],
        ).values(built_by_hunt_id=repo_module.CLEANUP_OWNER))
    # A cleaner holds the row: the owner's resume must neither delete under it nor raise.
    assert repo.begin_baseline_segment(row, reclaim_owner=True) == "building_elsewhere"
    assert len(list(repo.baseline_counts(row["id"]))) == 3


@pytest.mark.slow
def test_cleanup_of_a_million_row_crashed_build_never_holds_the_write_lock_for_a_second(tmp_path, monkeypatch):
    # The write lock is held for as long as one transaction's work takes. That work is counted in SQLite
    # virtual-machine instructions, which a busy host cannot inflate: removing a crashed million-row build must do
    # no more work in any one transaction than removing a small one, and another connection must be able to take
    # the lock after every transaction.
    from romulus.store.repo import BASELINE_DELETE_CHUNK

    def cleanup(path, rows):
        repo = _repo(path)
        row = _building_with_rows(repo, rows)
        work = WriteWork(monkeypatch, probe=path)
        try:
            removed = repo.cleanup_baseline_building(before=START + timedelta(days=1))
        finally:
            work.uninstall()
        assert removed == 1 and list(repo.baseline_counts(row["id"])) == []
        return work

    small, large = cleanup(tmp_path / "small.db", 20_000), cleanup(tmp_path / "cleanup.db", 1_000_000)
    print(f"cleanup of a crashed million-row build: {len(large.transactions)} write transactions, at most "
          f"{large.most_rows} rows and {large.most_steps}k VM steps each (a 20,000-row build: {small.most_steps}k)")
    assert large.blocked_after == [] and len(large.transactions) >= 1_000_000 // BASELINE_DELETE_CHUNK
    assert large.most_rows <= BASELINE_DELETE_CHUNK
    assert large.most_steps <= 2 * small.most_steps


def test_work_beyond_the_target_hour_cap_is_returned_as_gaps(monkeypatch):
    from romulus.baseline import lookback as module

    monkeypatch.setattr(module, "MAX_WORK_ITEMS", 5)
    repo, source = _repo(), FakeHistory()
    result = _writer(repo, source).fill(
        hunt_id="build", targets=["b", "a"], start=START - timedelta(hours=4), end=START,
    )
    # Whole newest-first rounds fit the cap (two hours of both targets); the older hours are explicit gaps.
    assert result.complete == 4
    assert sorted(source.plans) == sorted(
        (target, START - timedelta(hours=offset)) for target in ("a", "b") for offset in (1, 2)
    )
    assert [(gap.target, gap.start, gap.end, gap.state) for gap in result.gaps] == [
        ("a", START - timedelta(hours=4), START - timedelta(hours=2), "omitted_budget"),
        ("b", START - timedelta(hours=4), START - timedelta(hours=2), "omitted_budget"),
    ]
    assert "target-hour cap 5" in result.gaps[0].reason


def test_event_stamped_outside_its_retrieval_hour_counts_in_that_hour_and_never_makes_a_recurring_gap():
    hour = START - timedelta(hours=1)
    # The source retrieves by its own time field; these records' typed times lie just outside the hour
    # the source returned them for (shipping delay, clock skew).
    early, late = _event(1, hour - timedelta(seconds=5)), _event(2, START + timedelta(seconds=5))

    class Skewed(FakeHistory):
        def plan(self, target, start, end, *, query_budget):
            self.plans.append((target, start))
            return HistoryPlan((HistoryPartition(target, start, end, 2, "skewed"),), 1, "complete", ())

        def fetch(self, partition, **kwargs):
            self.fetches.append(partition)
            return HistoryFetch((early, late), "complete", (), 2)

    repo = _repo()
    first = _writer(repo, Skewed()).fill(hunt_id="build", targets=["host"], start=hour, end=START)
    assert first.gaps == () and first.complete == 1
    segment = repo.baseline_segments(statuses=["active"])[0]
    rows = list(repo.baseline_counts(segment["id"]))
    # Each record counts once, in the hour it was retrieved for; its times are clamped into that hour.
    direct = KeyCounter("direct", SPEC)
    for event in (early, late):
        direct.consume(event, KeyContext())
    assert sum(row["count"] for row in rows) == sum(row["count"] for row in direct.count_rows())
    assert min(row["first_ts"] for row in rows) == hour
    assert max(row["last_ts"] for row in rows) < START
    assert {row["hour"] for row in repo.baseline_scope_hours(segment["id"])} == {hour}
    again = Skewed()
    _writer(repo, again).fill(hunt_id="build", targets=["host"], start=hour, end=START)
    assert again.plans == []


def test_an_hour_inside_a_multi_hour_segment_is_covered():
    repo, source = _repo(), FakeHistory()
    row = _writer(repo, source).segment_row(
        hunt_id="hunt", target="host", spec=SPEC, start=START - timedelta(hours=3), end=START, events_total=0,
    )
    assert repo.save_baseline_segment({**row, "status": "active"}, [], [])
    result = _writer(repo, source).fill(
        hunt_id="build", targets=["host"], start=START - timedelta(hours=4), end=START,
    )
    assert source.plans == [("host", START - timedelta(hours=4))]
    assert result.gaps == ()


def _exec_unbooted(index, ts, pid, ppid, executable):
    event = _exec(index, ts, pid, ppid, executable)
    del event.fields["host.boot.id"]
    return event


def _exec_without_pid(index, ts, ppid, executable):
    event = _exec(index, ts, 0, ppid, executable)
    del event.fields["process.pid"]
    return event


@pytest.mark.parametrize("uncarried", [
    lambda: _exec_unbooted(2, G_HOUR + timedelta(minutes=10), 10, 500, "/true_parent"),
    lambda: _exec_without_pid(2, G_HOUR + timedelta(minutes=10), 500, "/true_parent"),
], ids=["unknown-boot", "no-pid"])
def test_an_exec_the_carry_cannot_store_breaks_that_hosts_continuity(uncarried):
    """Every hour is complete, but G holds an exec of the host the carry could not store: it may be the reuse."""
    events = [
        _exec(1, F_HOUR + timedelta(minutes=10), 10, 500, "/old"),
        uncarried(),
        _exec(3, H_HOUR + timedelta(minutes=10), 11, 10, "/bin/sh"),
        # Another host in the same hours resolves normally: one host's break never blanks the others.
        _exec(4, F_HOUR + timedelta(minutes=10), 10, 500, "/usr/sbin/parent", host="web02"),
        _exec(5, H_HOUR + timedelta(minutes=10), 11, 10, "/bin/sh", host="web02"),
    ]
    repo = _repo()
    repo.create_hunt("build", {}, "d", "test")
    carry = CarryInStore(repo, "build")
    for _ in range(2):
        result = _pair_writer(repo, FakeHistory(events), carry).fill(
            hunt_id="build", targets=["host-index"], start=F_HOUR, end=START,
        )
    assert ("/old", "/bin/sh") not in [(parent, child) for _, parent, child in _pair_keys(repo)]
    child_gap = [gap for gap in result.gaps if gap.start == H_HOUR]
    assert child_gap and "an exec of the host between parent and child was not carried (1 record(s): e3)" in child_gap[0].reason
    assert "e5:" not in child_gap[0].reason


def test_an_exec_retrieved_in_an_unobserved_later_hour_breaks_continuity():
    """The parent's reuse is typed inside G but retrieved in H, which fails: G's children stay unresolved."""
    placed = [
        (_exec(1, F_HOUR + timedelta(minutes=10), 10, 500, "/old"), F_HOUR),
        (_exec(2, G_HOUR + timedelta(minutes=30), 10, 500, "/true_parent"), H_HOUR),
        (_exec(3, G_HOUR + timedelta(minutes=40), 11, 10, "/bin/sh"), G_HOUR),
    ]

    class Skewed(FakeHistory):
        def plan(self, target, start, end, *, query_budget):
            self.plans.append((target, start))
            count = sum(start <= hour < end for _, hour in placed)
            return HistoryPlan((HistoryPartition(target, start, end, count, start.isoformat()),), 1, "complete", ())

        def fetch(self, partition, **kwargs):
            if partition.start == H_HOUR:
                return HistoryFetch((), "failed", ("shard failure",), 0)
            found = tuple(event for event, hour in placed if partition.start <= hour < partition.end)
            return HistoryFetch(found, "complete", (), len(found))

    repo = _repo()
    repo.create_hunt("build", {}, "d", "test")
    carry = CarryInStore(repo, "build")
    for _ in range(2):
        result = _pair_writer(repo, Skewed(), carry).fill(
            hunt_id="build", targets=["host-index"], start=F_HOUR, end=START,
        )
    assert ("/old", "/bin/sh") not in [(parent, child) for _, parent, child in _pair_keys(repo)]
    child_gap = [gap for gap in result.gaps if gap.start == G_HOUR]
    assert child_gap and "parent exec in an unobserved hour (1 record(s): e3)" in child_gap[0].reason


def test_an_exec_typed_outside_its_retrieval_hour_breaks_the_hosts_continuity():
    """Tripwire: if exec time ever stops being the retrieval field, the skewed hours never vouch for the host."""
    placed = [
        (_exec(1, F_HOUR + timedelta(minutes=10), 10, 500, "/old"), F_HOUR),
        (_exec(2, G_HOUR + timedelta(minutes=30), 12, 500, "/skewed"), H_HOUR),
        (_exec(3, G_HOUR + timedelta(minutes=40), 11, 10, "/bin/sh"), G_HOUR),
    ]

    class Skewed(FakeHistory):
        def plan(self, target, start, end, *, query_budget):
            count = sum(start <= hour < end for _, hour in placed)
            return HistoryPlan((HistoryPartition(target, start, end, count, start.isoformat()),), 1, "complete", ())

        def fetch(self, partition, **kwargs):
            found = tuple(event for event, hour in placed if partition.start <= hour < partition.end)
            return HistoryFetch(found, "complete", (), len(found))

    repo = _repo()
    repo.create_hunt("build", {}, "d", "test")
    carry = CarryInStore(repo, "build")
    for _ in range(2):
        result = _pair_writer(repo, Skewed(), carry).fill(
            hunt_id="build", targets=["host-index"], start=F_HOUR, end=START,
        )
    assert ("/old", "/bin/sh") not in [(parent, child) for _, parent, child in _pair_keys(repo)]
    child_gap = [gap for gap in result.gaps if gap.start == G_HOUR]
    assert child_gap and "an exec of the host between parent and child was not carried (1 record(s): e3)" in child_gap[0].reason
    assert repo.baseline_parent_breaks("build", "host-index", "web01") == [(G_HOUR, START)]


def test_an_exec_without_a_host_keeps_its_hour_out_of_the_observed_ledger():
    hostless = _exec(2, G_HOUR + timedelta(minutes=10), 10, 500, "/somewhere")
    hostless.host = None
    events = [_exec(1, H_HOUR + timedelta(minutes=10), 11, 1, "/bin/sh"), hostless]
    repo = _repo()
    repo.create_hunt("build", {}, "d", "test")
    _pair_writer(repo, FakeHistory(events), CarryInStore(repo, "build")).fill(
        hunt_id="build", targets=["host-index"], start=G_HOUR, end=START,
    )
    assert repo.baseline_parent_observed_ranges("build", "host-index") == [(H_HOUR, START)]


def _serial(event, serial):
    if serial is not None:
        event.fields["audit.serial"] = fv(serial, "fixture")
    return event


def _shebang(at, *, serials, env_id, interpreter_id):
    """`#!/usr/bin/env python3`: the kernel execs env, and env execs python3 on the same pid, same instant."""
    env = _serial(_exec(env_id, at, 10, 500, "/usr/bin/env"), serials[0])
    interpreter = _serial(_exec(interpreter_id, at, 10, 500, "/usr/bin/python3"), serials[1])
    return [env, interpreter]


@pytest.mark.parametrize("fed", [1, -1], ids=["env-fed-first", "env-fed-last"])
@pytest.mark.parametrize("env_id,interpreter_id", [(1, 2), (9, 2)], ids=["env-sorts-first", "env-sorts-last"])
def test_a_shebang_exec_chain_resolves_to_the_interpreter_by_audit_serial(env_id, interpreter_id, fed):
    at = G_HOUR + timedelta(minutes=10)
    child_ts = H_HOUR + timedelta(minutes=5)
    events = [*_shebang(at, serials=(100, 101), env_id=env_id, interpreter_id=interpreter_id),
              _exec(3, child_ts, 11, 10, "/bin/sh")]
    repo = _repo()
    repo.create_hunt("build", {}, "d", "test")
    carry = CarryInStore(repo, "build")
    for _ in range(2):
        _pair_writer(repo, FakeHistory(events[:2][::fed] + events[2:]), carry).fill(
            hunt_id="build", targets=["host-index"], start=G_HOUR, end=START,
        )
    parents = {parent for _, parent, child in _pair_keys(repo) if child == "/bin/sh"}
    assert parents == {"/usr/bin/python3"}


def test_an_equal_time_exec_chain_without_serials_is_ambiguous_never_a_guess():
    at = G_HOUR + timedelta(minutes=10)
    child_ts = H_HOUR + timedelta(minutes=5)
    events = [*_shebang(at, serials=(None, None), env_id=1, interpreter_id=2),
              _exec(3, child_ts, 11, 10, "/bin/sh")]
    repo = _repo()
    repo.create_hunt("build", {}, "d", "test")
    carry = CarryInStore(repo, "build")
    for _ in range(2):
        result = _pair_writer(repo, FakeHistory(events), carry).fill(
            hunt_id="build", targets=["host-index"], start=G_HOUR, end=START,
        )
    assert not [parent for _, parent, child in _pair_keys(repo) if child == "/bin/sh"]
    child_gap = [gap for gap in result.gaps if "(1 record(s): e3)" in gap.reason]
    assert child_gap and ("an exec of the host between parent and child was not carried (1 record(s): e3)"
                          in child_gap[0].reason)


def test_an_exec_of_unknown_outcome_is_never_a_parent_generation():
    """A failed execve logged without its outcome must not replace the pid's image."""
    child_ts = H_HOUR + timedelta(minutes=5)
    unknown = _exec(2, G_HOUR + timedelta(minutes=20), 10, 500, "/tmp/notrun")
    unknown.outcome = Outcome.unknown
    events = [_exec(1, G_HOUR + timedelta(minutes=10), 10, 500, "/usr/bin/real"), unknown,
              _exec(3, child_ts, 11, 10, "/bin/sh")]
    repo = _repo()
    repo.create_hunt("build", {}, "d", "test")
    carry = CarryInStore(repo, "build")
    for _ in range(2):
        result = _pair_writer(repo, FakeHistory(events), carry).fill(
            hunt_id="build", targets=["host-index"], start=G_HOUR, end=START,
        )
    assert not [parent for _, parent, child in _pair_keys(repo) if child == "/bin/sh"]
    assert any("an exec of the host between parent and child was not carried (1 record(s): e3)" in gap.reason
               for gap in result.gaps)


def _hour_parent(events, child):
    from romulus.baseline.carry import HourParents

    table = HourParents()
    for event in events:
        table.add(event)
    keys = SPEC_BY_ID["bl.exec_pair"].keys(child, KeyContext(pid_table=table))
    return keys if isinstance(keys, Pending) else {key.key["parent_executable"] for key in keys}


@pytest.mark.parametrize("env_id,interpreter_id", [(1, 2), (9, 2)], ids=["env-sorts-first", "env-sorts-last"])
def test_the_hour_table_orders_an_equal_time_exec_chain_by_audit_serial(env_id, interpreter_id):
    at = G_HOUR + timedelta(minutes=10)
    child = _exec(3, at + timedelta(minutes=5), 11, 10, "/bin/sh")
    for order in (1, -1):
        events = _shebang(at, serials=(100, 101), env_id=env_id, interpreter_id=interpreter_id)[::order]
        assert _hour_parent(events, child) == {"/usr/bin/python3"}
    # Without serials the chain is ambiguous: the child waits for the carry, which never guesses either.
    unordered = _shebang(at, serials=(None, None), env_id=env_id, interpreter_id=interpreter_id)
    assert isinstance(_hour_parent(unordered, child), Pending)


def test_the_hour_table_skips_failed_execs_and_never_answers_with_an_unknown_outcome():
    real = _exec(1, G_HOUR + timedelta(minutes=10), 10, 500, "/usr/bin/real")
    attempt = _exec(2, G_HOUR + timedelta(minutes=20), 10, 500, "/tmp/notrun")
    child = _exec(3, G_HOUR + timedelta(minutes=30), 11, 10, "/bin/sh")
    attempt.outcome = Outcome.failure
    assert _hour_parent([real, attempt], child) == {"/usr/bin/real"}
    attempt.outcome = Outcome.unknown
    assert isinstance(_hour_parent([real, attempt], child), Pending)


def _race(at, *, serials):
    """`sh -c 'x & exec y'` in one millisecond: sh (pid 10) forks a child, then execs cmd2 on pid 10."""
    shell = _serial(_exec(2, at, 10, 500, "/bin/sh"), serials[0])
    child = _serial(_exec(3, at, 11, 10, "/bin/sh"), serials[1])
    cmd2 = _serial(_exec(4, at, 10, 500, "/usr/bin/cmd2"), serials[2])
    return shell, child, cmd2


def test_the_hour_table_orders_a_same_instant_child_against_its_parents_by_serial():
    at = G_HOUR + timedelta(minutes=10)
    shell, child, cmd2 = _race(at, serials=(5, 6, 7))
    for parents in ([shell, cmd2], [cmd2, shell]):
        assert _hour_parent(parents, child) == {"/bin/sh"}
    later = _serial(_exec(5, at, 12, 10, "/bin/sh"), 8)
    assert _hour_parent([shell, cmd2], later) == {"/usr/bin/cmd2"}
    # Without serials the child's place among its parent's execs at that instant is unknown.
    shell, child, cmd2 = _race(at, serials=(None, None, None))
    assert isinstance(_hour_parent([shell, cmd2], child), Pending)
    shell, child, cmd2 = _race(at, serials=(5, None, 7))
    assert isinstance(_hour_parent([shell, cmd2], child), Pending)


def test_the_hour_table_tie_with_a_missing_serial_and_differing_images_is_ambiguous_in_any_order():
    from itertools import permutations

    at = G_HOUR + timedelta(minutes=10)
    tied = [_serial(_exec(1, at, 10, 500, "/x"), 5), _serial(_exec(2, at, 10, 500, "/x"), None),
            _serial(_exec(4, at, 10, 500, "/y"), 7)]
    child = _exec(3, at + timedelta(seconds=1), 11, 10, "/bin/sh")
    for order in permutations(tied):
        assert isinstance(_hour_parent(list(order), child), Pending)


def test_a_same_instant_child_resolves_against_the_carry_by_serial():
    repo = _repo()
    repo.create_hunt("build", {}, "d", "test")
    at = G_HOUR + timedelta(minutes=10)
    shell, _child, cmd2 = _race(at, serials=(5, 6, 7))
    carry = CarryInStore(repo, "build", "host-index")
    carry.observe_events([cmd2, shell])
    carry.mark_observed(G_HOUR, H_HOUR)
    resolver = PendingResolver(carry)

    def resolve(serial):
        pending = Pending("web01", "boot-a", 10, at, "child", "/bin/sh", serial)
        return resolver.resolve(pending)

    assert [key.key["parent_executable"] for key in resolve(6).keys] == ["/bin/sh"]
    assert [key.key["parent_executable"] for key in resolve(8).keys] == ["/usr/bin/cmd2"]
    unordered = resolve(None)
    assert unordered.keys == () and unordered.reason == "an exec of the host between parent and child was not carried"


def _pair_exec(event_id: str, ts: datetime, pid: int, ppid: int, executable: str) -> TypedEvent:
    return TypedEvent(
        id=event_id, family="process_exec", ts=ts, host="web01", outcome=Outcome.success,
        fields={
            "process.pid": fv(pid, "fixture"), "process.ppid": fv(ppid, "fixture"),
            "process.executable": fv(executable, "fixture"), "host.boot.id": fv("boot-a", "fixture"),
        }, raw=[], normalizer="fixture@1",
    )


def test_a_deferred_history_hour_counts_what_a_direct_counter_counts():
    parent = _pair_exec("parent", START - timedelta(minutes=150), 10, 1, "/usr/sbin/parent")
    events = [parent, *(
        _pair_exec(f"child-{index}", START - timedelta(minutes=50 - index), 100 + index, 10,
                   "/bin/sh" if index % 2 else "/bin/ls")
        for index in range(5)
    ), _pair_exec("local-parent", START - timedelta(minutes=30), 30, 10, "/bin/bash"),
        _pair_exec("local-child", START - timedelta(minutes=29), 31, 30, "/bin/cat")]
    repo = _repo()
    repo.create_hunt("build", {}, "d", "test")
    carry = CarryInStore(repo, "build")

    _pair_writer(repo, FakeHistory(events), carry).fill(
        hunt_id="build", targets=["host-index"], start=START - timedelta(hours=3), end=START,
    )

    segment = next(row for row in repo.baseline_segments(statuses=["active"])
                   if row["start"] == START - timedelta(hours=1))
    stored = [{key: value for key, value in row.items() if key != "segment_id"}
              for row in repo.baseline_counts(segment["id"])]
    hours = _hour_parents(events)
    direct = KeyCounter("direct", SPEC_BY_ID["bl.exec_pair"], span=(START - timedelta(hours=1), START))
    for event in events:
        if START - timedelta(hours=1) <= event.ts < START:
            direct.consume(event, KeyContext(pid_table=hours))
    expected = [{key: value for key, value in row.items() if key != "segment_id"}
                for row in direct.count_rows()]
    assert stored == expected
    assert sum(row["count"] for row in stored) == 7
    hour_events = sum(1 for event in events if START - timedelta(hours=1) <= event.ts < START)
    assert segment["events_total"] == hour_events


def _hour_parents(events):
    from romulus.baseline.carry import HourParents

    table = HourParents()
    for event in sorted(events, key=lambda item: (item.ts, item.id)):
        table.add(event)
    return table


def test_a_fill_interrupted_before_resolution_resolves_the_staged_hour_on_resume(monkeypatch):
    events = [_pair_exec("parent", START - timedelta(minutes=90), 10, 1, "/usr/sbin/parent"),
              _pair_exec("child", START - timedelta(minutes=30), 11, 10, "/bin/sh")]
    repo = _repo()
    repo.create_hunt("build", {}, "d", "test")
    carry = CarryInStore(repo, "build")
    cells = repo.baseline_history_cells

    def crash(hunt_id):
        raise RuntimeError("injected crash before resolution")

    monkeypatch.setattr(repo, "baseline_history_cells", crash)
    with pytest.raises(RuntimeError):
        _pair_writer(repo, FakeHistory(events), carry).fill(
            hunt_id="build", targets=["host-index"], start=START - timedelta(hours=2), end=START,
        )
    monkeypatch.setattr(repo, "baseline_history_cells", cells)
    assert len(cells("build")) == 2 and _pair_keys(repo) == []

    _pair_writer(repo, FakeHistory(events), carry).fill(
        hunt_id="build", targets=["host-index"], start=START - timedelta(hours=2), end=START,
    )

    assert _pair_keys(repo) == [
        (START - timedelta(hours=2), "init", "/usr/sbin/parent"),
        (START - timedelta(hours=1), "/usr/sbin/parent", "/bin/sh"),
    ]
    child_hour = next(row for row in repo.baseline_segments(statuses=["active"])
                      if row["start"] == START - timedelta(hours=1))
    assert [row["count"] for row in repo.baseline_counts(child_hour["id"])] == [1]
    assert cells("build") == []


# ---- a spec with no stored history never costs the others theirs ----------------------------------------------------

def _new_spec():
    from dataclasses import replace
    return replace(SPEC, id="bl.exec_path_added")          # an added spec: no stored hour of its own


def _two_spec_writer(repo, source, *, queries, backfill_queries):
    return LookbackWriter(
        repo, source, site="site", specs=[SPEC, _new_spec()], normalizer="fixture@1",
        budget=LookbackBudget(queries=queries, records=1000, seconds=60),
        backfill_budget=LookbackBudget(queries=backfill_queries, records=1000, seconds=60),
        now=lambda: START,
    )


def _history_with_old_data():
    # the newest 24 hours are empty and already stored for the established spec; the older 24 hours hold its records
    # and are not stored yet (the shape of a site whose recent hours are quiet)
    repo = _repo()
    events = [_event(n, START - timedelta(hours=24 + n % 24, minutes=5)) for n in range(240)]
    _writer(repo, FakeHistory(events)).fill(hunt_id="earlier", targets=["host"],
                                            start=START - timedelta(hours=24), end=START)
    return repo, events


def _covered_hours(repo, spec):
    return sum(1 for row in repo.baseline_segments(spec_id=spec.id, statuses=["active"])
               if row["spec_version"] == spec.version)


def test_adding_a_spec_keeps_the_established_specs_reads_within_their_budget():
    new = _new_spec()
    alone_repo, events = _history_with_old_data()
    alone_source = FakeHistory(events)
    alone = _writer(alone_repo, alone_source, queries=48).fill(
        hunt_id="h", targets=["host"], start=START - timedelta(hours=48), end=START)

    repo, events = _history_with_old_data()
    source = FakeHistory(events)
    both = _two_spec_writer(repo, source, queries=48, backfill_queries=10).fill(
        hunt_id="h", targets=["host"], start=START - timedelta(hours=48), end=START)

    # the established spec reads exactly the hours it reads alone, with the same records, and finishes its history
    assert source.plans[:len(alone_source.plans)] == alone_source.plans
    assert both.records - both.backfill_records == alone.records == 240
    assert _covered_hours(repo, SPEC) == 48 and _covered_hours(alone_repo, SPEC) == 48
    assert not [gap for gap in both.gaps if SPEC.id in gap.spec_ids]
    # the new spec rode along on the 24 hours read anyway and backfilled quiet hours under its own allowance
    assert both.backfill_queries == 10 and _covered_hours(repo, new) == 24 + 5
    unread = [gap for gap in both.gaps if gap.state == "omitted_budget"]
    assert len(unread) == 19
    assert all(gap.spec_ids == (new.id,) and "backfill budget exhausted" in gap.reason for gap in unread)


def test_an_added_spec_alone_on_its_own_target_does_not_take_the_shared_budget_from_another_target():
    new = _new_spec()
    repo, events = _history_with_old_data()
    source = FakeHistory(events)
    writer = LookbackWriter(
        repo, source, site="site", specs=[SPEC, new], normalizer="fixture@1",
        budget=LookbackBudget(queries=48, records=1000, seconds=60),
        backfill_budget=LookbackBudget(queries=10, records=1000, seconds=60),
        applicable_specs={"host": {SPEC.id}, "net": {new.id}}, now=lambda: START,
    )
    result = writer.fill(hunt_id="h", targets=["host", "net"], start=START - timedelta(hours=48), end=START)
    assert _covered_hours(repo, SPEC) == 48
    assert not [gap for gap in result.gaps if gap.target == "host"]
    assert {gap.target for gap in result.gaps} == {"net"} and result.backfill_queries == 10


def test_the_backfilling_spec_heals_over_later_hunts_without_rereading_the_others():
    new = _new_spec()
    repo, events = _history_with_old_data()
    hunts = []
    for number in range(8):
        source = FakeHistory(events)
        result = _two_spec_writer(repo, source, queries=48, backfill_queries=10).fill(
            hunt_id=f"h{number}", targets=["host"], start=START - timedelta(hours=48), end=START)
        hunts.append(result)
        if not result.gaps:
            break
    assert [_covered_hours(repo, SPEC), _covered_hours(repo, new)] == [48, 48]
    # the new spec stays in catch-up until it has built its full lookback: each later hunt spends only the backfill
    # allowance on it, 5 quiet hours (a plan and a fetch each) per hunt, so the 19 left heal by the fifth hunt
    assert len(hunts) == 5 and hunts[-1].gaps == ()
    assert all(result.queries == result.backfill_queries <= 10 for result in hunts[1:])
    [record] = repo.baseline_catchup("site").values()
    assert record["spec_id"] == new.id and record["cleared"] is not None


def _demotion_setup():
    from dataclasses import replace
    established, new = replace(SPEC, id="bl.est_net"), replace(SPEC, id="bl.new_net")
    applicable = {"host": {SPEC.id}, "net": {established.id, new.id}}
    events = [_event(n, START - timedelta(hours=n % 48, minutes=5)) for n in range(480)]

    def writer(repo, specs, queries, backfill_queries):
        return LookbackWriter(
            repo, FakeHistory(events), site="site", specs=specs, normalizer="fixture@1",
            budget=LookbackBudget(queries=queries, records=100_000, seconds=600),
            backfill_budget=LookbackBudget(queries=backfill_queries, records=100_000, seconds=600),
            applicable_specs={target: ids & {spec.id for spec in specs} for target, ids in applicable.items()},
            now=lambda: START)

    repo = _repo()
    writer(repo, [SPEC], 1000, 1000).fill(hunt_id="p1", targets=["host"], start=START - timedelta(hours=48),
                                          end=START)
    # the established spec on the network target holds 47 of 48 hours: its oldest hour is a gap
    writer(repo, [established], 1000, 1000).fill(hunt_id="p2", targets=["net"], start=START - timedelta(hours=47),
                                                 end=START)
    return repo, writer, established, new


def test_an_established_spec_with_an_old_gap_reads_it_on_the_shared_budget_with_a_new_spec_present():
    repo, writer, established, new = _demotion_setup()
    result = writer(repo, [SPEC, established, new], 48, 10).fill(
        hunt_id="h", targets=["host", "net"], start=START - timedelta(hours=48), end=START)
    assert not [gap for gap in result.gaps if established.id in gap.spec_ids]
    assert _covered_hours(repo, established) == 48
    assert all(gap.spec_ids == (new.id,) and "backfill" in gap.reason for gap in result.gaps)


def test_without_a_new_spec_the_established_specs_never_use_the_backfill_pass():
    repo, writer, established, _new = _demotion_setup()
    result = writer(repo, [SPEC, established], 48, 10).fill(
        hunt_id="h", targets=["host", "net"], start=START - timedelta(hours=48), end=START)
    assert result.backfill_queries == 0 and result.backfill_records == 0 and result.gaps == ()
    assert _covered_hours(repo, established) == 48


# ---- the catch-up state: entered once, held across hunts, cleared for good at the frontier -------------------------

def _fill(writer, repo, specs, queries, backfill_queries, hunt_id):
    return writer(repo, specs, queries, backfill_queries).fill(
        hunt_id=hunt_id, targets=["host", "net"], start=START - timedelta(hours=48), end=START)


def test_a_new_spec_holding_some_history_still_leaves_old_gaps_to_the_shared_pass():
    repo, writer, established, new = _demotion_setup()
    # the first hunt with the new spec: it enters catch-up and its allowance stores one hour (a plan and a fetch)
    first = _fill(writer, repo, [SPEC, new], 20, 2, "h1")
    assert first.backfill_queries == 2 and _covered_hours(repo, new) == 1
    # later hunts: the new spec holds an hour, but stays in catch-up, so the established spec's old gap is read on the
    # shared budget before the newcomer's 47 gaps can take it
    second = _fill(writer, repo, [SPEC, established, new], 20, 2, "h2")
    assert not [gap for gap in second.gaps if established.id in gap.spec_ids]
    assert _covered_hours(repo, established) == 48
    assert second.queries - second.backfill_queries == 2 and second.backfill_queries == 2
    [record] = repo.baseline_catchup("site").values()
    assert record["spec_id"] == new.id and record["cleared"] is None


def test_catch_up_ends_at_the_frontier_and_stays_cleared():
    repo, writer, established, new = _demotion_setup()
    partial = _fill(writer, repo, [SPEC, established, new], 100, 40, "h1")     # 20 of the newcomer's 48 hours
    assert repo.baseline_catchup("site")[_identity(new)]["cleared"] is None and partial.gaps
    done = _fill(writer, repo, [SPEC, established, new], 100, 100, "h2")       # reaches the oldest hour
    assert done.gaps == () and _covered_hours(repo, new) == 48
    cleared = repo.baseline_catchup("site")[_identity(new)]["cleared"]
    assert cleared is not None
    # its history later lost (revoked) does not put it back in catch-up: it reads on the shared budget
    for row in repo.baseline_segments(spec_id=new.id):
        repo.set_baseline_segment_status(row["id"], "revoked")
    again = _fill(writer, repo, [SPEC, established, new], 100, 100, "h3")
    assert again.backfill_queries == 0 and _covered_hours(repo, new) == 48
    assert repo.baseline_catchup("site")[_identity(new)]["cleared"] == cleared


def test_a_version_bump_enters_catch_up_again_as_a_new_identity():
    from dataclasses import replace
    repo, writer, established, new = _demotion_setup()
    _fill(writer, repo, [SPEC, established, new], 1000, 1000, "h1")
    assert repo.baseline_catchup("site")[_identity(new)]["cleared"] is not None
    bumped = replace(new, version="2")
    result = _fill(writer, repo, [SPEC, established, bumped], 1000, 4, "h2")
    record = repo.baseline_catchup("site")[_identity(bumped)]
    assert record["cleared"] is None and result.backfill_queries == 4


def test_a_new_exec_pair_version_never_enters_catch_up():
    from dataclasses import replace
    repo, writer, established, _new = _demotion_setup()
    pair = replace(SPEC, id="bl.exec_pair", version="7")       # its records need no parent here: only the id matters
    result = _fill(writer, repo, [SPEC, established, pair], 20, 10, "h1")
    assert repo.baseline_catchup("site") == {} and result.backfill_queries == 0


def test_hunt_deletion_leaves_the_catch_up_state_untouched():
    repo, writer, established, new = _demotion_setup()
    repo.create_hunt("h1", {}, "d", "test")
    _fill(writer, repo, [SPEC, established, new], 20, 2, "h1")
    before = repo.baseline_catchup("site")
    repo.set_hunt_state("h1", "canceled")
    repo.delete_hunt("h1", actor="test")
    assert repo.baseline_catchup("site") == before and before
