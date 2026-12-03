"""The lead board stores what the question engine hands it, bounded and on disk, ranks it deterministically, and a
hunt's deletion removes every row it wrote."""
from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select

from romulus.questions.board import LeadBoard, host_count, sort_key, tier
from romulus.questions.entries import Counters, Exemplar, LeadEntry, LeadRow, Locator, QuestionRun, ViewResult
from romulus.store import leads as leads_module
from romulus.store import schema as t
from romulus.store.db import make_engine, migrate
from romulus.store.leads import DuplicateKey, LeadStore
from romulus.store.repo import Repo

T = datetime(2024, 11, 18, 10, 0, tzinfo=UTC)
TABLES = (t.question_run, t.lead_entry, t.lead_row, t.lead_locator, t.view_result)


def _repo(path=":memory:") -> Repo:
    engine = make_engine(path)
    migrate(engine)
    repo = Repo(engine)
    return repo


def _hunt(repo: Repo, hunt_id: str = "q1") -> str:
    repo.create_hunt(hunt_id, {"engine": {"name": "questions", "version": "1"}}, "d", "test")
    return hunt_id


def _row(n: int = 3, host: str = "web01") -> LeadRow:
    exemplar = Exemplar(index="logs-a", doc_id=f"doc-{n}", ts=T, fields={"process.name": "nc", "message": "x" * 50})
    return LeadRow(key={"source.ip": "10.0.0.5", "port": n}, count=n,
                   measure={"type": "distinct", "field": "destination.port", "value": 40, "approximate": False},
                   hosts=(host,), hosts_total=1, first_ts=T, last_ts=T + timedelta(minutes=5),
                   query={"bool": {"filter": [{"term": {"source.ip": "10.0.0.5"}}]}}, exemplars=(exemplar,))


def _entry(key: str, kind: str = "answer", *, strong: bool = False, severity: str = "medium", n: int = 5,
           hosts: tuple[str, ...] = ("web01",), ts: datetime | None = T, rows: int = 1) -> LeadEntry:
    return LeadEntry(key=key, kind=kind, question_id=f"q.{key}", rule_ids=("net.rule",), target="logs-a",
                     title=f"title {key}", strong=strong, severity=severity, n=n, n_cited=n,
                     complete=kind != "broad", rows=tuple(_row(i + 1) for i in range(rows)),
                     query={"bool": {"filter": [{"term": {"event.kind": "alert"}}]}}, first_ts=ts, last_ts=ts,
                     entities={"host": hosts, "ip": ("10.0.0.5",)}, attack=("T1046",), benign=("scanner",),
                     next_checks=("look at the host",), notes=("asked on network sessions",))


def test_an_entry_round_trips_with_its_rows_exemplars_and_pivot_keys():
    repo = _repo()
    hunt_id = _hunt(repo)
    board = LeadBoard(repo, hunt_id)
    board.entry(_entry("e1", rows=3))
    board.locators("e1", [Locator("logs-a", "doc-1", T), Locator("logs-a", "doc-2", None)])
    board.question_run(QuestionRun("q.e1", ("net.rule",), "logs-a", "network", False, "small", n=5, u=0,
                                   counters=Counters(requests=2, rows_read=10, records_fetched=5, elapsed_ms=7)))
    board.view(ViewResult("talkers", "logs-a", "Top talkers", rows=(_row(),), rows_total=50, partial=True))
    counts = board.finish()
    assert counts == {"entries": 1, "by_kind": {"answer": 1}, "locators": 2, "views": 1}
    store = LeadStore(repo.engine)
    entry = store.entry(hunt_id, rank=1)
    # what pivots need later: the entity keys, the host, the time, the question and the reproducing query
    assert entry["entities"] == {"host": ["web01"], "ip": ["10.0.0.5"]}
    assert entry["question_id"] == "q.e1" and entry["first_ts"] == T
    assert entry["query"] == {"bool": {"filter": [{"term": {"event.kind": "alert"}}]}}
    assert (entry["n"], entry["row_count"], entry["hosts"], entry["complete"]) == (5, 3, 1, True)
    rows = store.rows(hunt_id, "e1")
    assert [row["count"] for row in rows] == [1, 2, 3]
    assert rows[0]["exemplars"][0] == {"index": "logs-a", "doc_id": "doc-1", "ts": "2024-11-18T10:00:00Z",
                                       "fields": {"process.name": "nc", "message": "x" * 50}}
    assert rows[0]["first_ts"] == T and rows[0]["query"]["bool"]["filter"][0]["term"] == {"source.ip": "10.0.0.5"}
    assert [(row["doc_index"], row["doc_id"]) for row in store.locators(hunt_id, "e1")] == [
        ("logs-a", "doc-1"), ("logs-a", "doc-2")]
    run = store.question_runs(hunt_id)[0]
    assert (run["state"], run["n"], run["u"], run["requests"], run["rows_read"]) == ("small", 5, 0, 2, 10)
    totals = store.question_totals(hunt_id)
    assert totals["cost"]["records_fetched"] == 5 and totals["cost_by_target"]["logs-a"]["requests"] == 2
    view = store.views(hunt_id)[0]
    assert view["partial"] is True and view["rows_total"] == 50 and view["rows"][0]["count"] == 3


def test_a_key_handed_twice_in_one_run_is_refused_and_nothing_is_overwritten():
    """The board is emptied when a run starts, so a repeated key is a defect of whoever made it: refused loudly,
    the first record kept as it was (an entry, a question run and a view alike). A repeated locator is kept once."""
    repo = _repo()
    hunt_id = _hunt(repo)
    board = LeadBoard(repo, hunt_id)
    board.entry(_entry("e1", rows=3))
    with pytest.raises(DuplicateKey, match="lead entry 'e1'"):
        board.entry(_entry("e1", rows=1))
    board.question_run(QuestionRun("q/v", (), "logs-a", "network", False, "small", n=4))
    with pytest.raises(DuplicateKey, match="question run"):
        board.question_run(QuestionRun("q/v", (), "logs-a", "network", False, "unresolved"))
    board.view(ViewResult("talkers", "logs-a", "first", rows=(), rows_total=0, partial=False))
    with pytest.raises(DuplicateKey, match="network view"):
        board.view(ViewResult("talkers", "logs-a", "second", rows=(), rows_total=9, partial=True))
    board.locators("e1", [Locator("logs-a", "doc-1", T)] * 3)
    store = LeadStore(repo.engine)
    assert len(store.rows(hunt_id, "e1")) == 3 and store.locator_count(hunt_id, "e1") == 1
    assert store.question_runs(hunt_id)[0]["state"] == "small" and store.views(hunt_id)[0]["title"] == "first"
    # the sequence counters did not move past a refused record
    board.entry(_entry("e2"))
    assert store.entry(hunt_id, entry_key="e2")["seq"] == 1


def test_entry_pages_use_integer_positions_ranked_or_not():
    repo = _repo()
    hunt_id = _hunt(repo)
    board = LeadBoard(repo, hunt_id)
    for k in range(7):
        board.entry(_entry(f"e{k}", n=10 - k))      # arrival order is the reverse of rank order (smaller n first)
    store = LeadStore(repo.engine)
    rows, ranked = store.entry_page(hunt_id, after=0, limit=3)
    assert not ranked and [row["position"] for row in rows] == [1, 2, 3] and rows[0]["entry_key"] == "e0"
    rows, _ = store.entry_page(hunt_id, after=6, limit=3)
    assert [row["entry_key"] for row in rows] == ["e6"]
    board.finish()
    rows, ranked = store.entry_page(hunt_id, after=3, limit=3)
    assert ranked and [row["position"] for row in rows] == [4, 5, 6] and rows[0]["entry_key"] == "e3"


def test_ranking_follows_the_kind_tiers_then_hosts_count_time_and_key():
    entries = [
        _entry("broad", "broad", n=90_000),
        _entry("rows", "rows"),
        _entry("answer-late", "answer", ts=T + timedelta(hours=1)),
        _entry("answer-early", "answer", ts=T),
        _entry("answer-many-hosts", "answer", hosts=("a", "b", "c")),
        _entry("answer-big", "answer", n=50),
        _entry("answer-no-time", "answer", ts=None),
        _entry("mention", "mention"),
        _entry("strong-rows", "rows", strong=True),
        _entry("strong-stream", "stream", strong=True, n=20_000),
        _entry("alert-medium", "alert", severity="medium"),
        _entry("indicator-critical", "indicator", severity="critical"),
        _entry("alert-high", "alert", severity="high"),
    ]
    expected = ["indicator-critical", "alert-high", "alert-medium", "strong-rows", "strong-stream", "mention",
                "answer-early", "answer-late", "answer-no-time", "answer-big", "answer-many-hosts", "rows", "broad"]
    orders = []
    for seed in range(3):
        repo = _repo()
        hunt_id = _hunt(repo)
        board = LeadBoard(repo, hunt_id)
        shuffled = entries[:]
        random.Random(seed).shuffle(shuffled)
        for entry in shuffled:
            board.entry(entry)
        board.finish()
        store = LeadStore(repo.engine)
        orders.append([store.entry(hunt_id, rank=rank)["entry_key"] for rank in range(1, len(entries) + 1)])
    assert orders[0] == expected
    assert orders[0] == orders[1] == orders[2]


def test_the_rank_tier_and_host_count_come_from_the_entry_alone():
    assert tier(_entry("x", "broad", strong=True)) == 5          # a strong question is never ranked as broad
    assert tier(_entry("x", "answer", strong=True)) == 1
    assert tier(_entry("x", "mention", strong=True)) == 2
    no_host = LeadEntry(key="k", kind="answer", question_id="q", rule_ids=(), target="t", title="t", strong=False)
    assert host_count(no_host) is None and sort_key(no_host, None).startswith("03|00|9999999999|")
    wide = LeadEntry(key="k", kind="rows", question_id="q", rule_ids=(), target="t", title="t", strong=False,
                     rows=(LeadRow(key={}, count=1, hosts=("a",), hosts_total=40),))
    assert host_count(wide) == 40


def test_locators_are_streamed_to_disk_a_batch_at_a_time(tmp_path):
    """200,000 locators from a generator: never more than one batch is pulled ahead of what is on disk."""
    repo = _repo(tmp_path / "store.db")
    hunt_id = _hunt(repo)
    store = LeadStore(repo.engine)
    state = {"pulled": 0, "written": 0, "ahead": 0, "batches": 0}

    def stream():
        for i in range(200_000):
            state["pulled"] += 1
            state["ahead"] = max(state["ahead"], state["pulled"] - state["written"])
            yield Locator("logs-a", f"doc-{i:06d}", T + timedelta(seconds=i))

    def written(size):
        state["written"] += size
        state["batches"] += 1

    handed = store.save_locators(hunt_id, "e1", stream(), batch=leads_module.LOCATOR_BATCH, on_batch=written)
    assert handed == 200_000 and store.locator_count(hunt_id, "e1") == 200_000
    assert state["ahead"] <= leads_module.LOCATOR_BATCH and state["batches"] == 200
    page = store.locators(hunt_id, "e1", after=("logs-a", "doc-199998"), limit=10)
    assert [row["doc_id"] for row in page] == ["doc-199999"]


def test_a_board_fenced_on_a_lease_refuses_writes_once_the_lease_is_lost():
    repo = _repo()
    hunt_id = _hunt(repo)
    owner = repo.claim_hunt(hunt_id, 600)["lease_owner"]
    LeadBoard(repo, hunt_id, owner_token=owner).entry(_entry("e1"))
    with pytest.raises(RuntimeError):
        LeadBoard(repo, hunt_id, owner_token="someone-else").entry(_entry("e2"))
    assert LeadStore(repo.engine).entry_counts(hunt_id) == {"answer": 1}


def test_clear_removes_every_question_row_of_the_hunt_only():
    repo = _repo()
    for hunt_id in ("q1", "q2"):
        _hunt(repo, hunt_id)
        board = LeadBoard(repo, hunt_id)
        for k in range(7):
            board.entry(_entry(f"e{k}", rows=2))
            board.locators(f"e{k}", (Locator("i", f"d{k}-{j}") for j in range(5)))
        board.question_run(QuestionRun("q", (), "t", "network", False, "small"))
        board.view(ViewResult("v", "t", "V", rows=(), rows_total=0, partial=False))
    counts = LeadStore(repo.engine).clear("q1", batch=3)
    assert counts == {"lead_locator": 35, "lead_row": 14, "lead_entry": 7, "question_run": 1, "view_result": 1}
    with repo.engine.connect() as c:
        for table in TABLES:
            assert c.execute(select(func.count()).select_from(table).where(table.c.hunt_id == "q1")).scalar() == 0
            assert c.execute(select(func.count()).select_from(table).where(table.c.hunt_id == "q2")).scalar() > 0


def test_deleting_a_hunt_removes_every_lead_board_row_in_bounded_batches(tmp_path, monkeypatch):
    repo = _repo(tmp_path / "store.db")
    monkeypatch.setattr(Repo, "DELETE_BATCH", 50)
    for hunt_id in ("gone", "kept"):
        _hunt(repo, hunt_id)
        repo.set_hunt_state(hunt_id, "running")
        repo.set_hunt_state(hunt_id, "completed_within_scope", detection_result="leads_only")
        board = LeadBoard(repo, hunt_id)
        for k in range(30):
            board.entry(_entry(f"e{k}", rows=4))
            board.locators(f"e{k}", (Locator("i", f"d{k}-{j}") for j in range(40)))
            board.question_run(QuestionRun(f"q{k}", (), "t", "network", False, "small", n=1))
        board.view(ViewResult("v", "t", "V", rows=(_row(),), rows_total=1, partial=False))
        board.orient({"not_askable": [{"question": "q", "target": "t", "reason": "no field"}]})
        board.finish()
    counts = repo.delete_hunt("gone", actor="test")
    assert counts["lead_locator"] == 1200 and counts["lead_row"] == 120 and counts["lead_entry"] == 30
    assert counts["question_run"] == 30 and counts["view_result"] == 1
    with repo.engine.connect() as c:
        for table in TABLES:
            assert c.execute(select(func.count()).select_from(table).where(table.c.hunt_id == "gone")).scalar() == 0
            assert c.execute(select(func.count()).select_from(table).where(table.c.hunt_id == "kept")).scalar() > 0
        # the orient record is a system record of the hunt: it goes with it
        assert c.execute(select(func.count()).select_from(t.audit_event).where(
            t.audit_event.c.hunt_id == "gone", t.audit_event.c.action == "hunt.questions_orient")).scalar() == 0


def test_the_migration_creates_the_tables_the_metadata_declares(tmp_path):
    """A migrated store and a metadata-built one have the same columns, keys and indexes on every new table."""
    def shape(engine):
        out = {}
        with engine.connect() as c:
            raw = c.connection.driver_connection
            for table in TABLES:
                columns = [(r[1], r[2].upper(), r[3], r[5]) for r in raw.execute(f"PRAGMA table_info('{table.name}')")]
                indexes = sorted(
                    (name.startswith("sqlite_autoindex"), unique, tuple(r[2] for r in raw.execute(
                        f"PRAGMA index_info('{name}')")))
                    for _seq, name, unique, *_rest in raw.execute(f"PRAGMA index_list('{table.name}')"))
                names = sorted(name for _seq, name, *_r in raw.execute(f"PRAGMA index_list('{table.name}')")
                               if not name.startswith("sqlite_autoindex"))
                keys = sorted(tuple(r[2:5]) for r in raw.execute(f"PRAGMA foreign_key_list('{table.name}')"))
                rowid = raw.execute("SELECT sql FROM sqlite_master WHERE name=?", (table.name,)).fetchone()[0]
                out[table.name] = (columns, indexes, names, keys, "WITHOUT ROWID" in rowid)
        return out
    migrated = make_engine(tmp_path / "migrated.db")
    migrate(migrated)
    built = make_engine(":memory:")
    migrate(built)
    assert shape(migrated) == shape(built)
    with migrated.connect() as c:
        assert c.exec_driver_sql("SELECT version_num FROM alembic_version").scalar() == "0052"


def test_the_migration_downgrades_and_upgrades_again(tmp_path):
    from alembic import command

    from tests.test_local_content_migration import config
    engine = make_engine(tmp_path / "store.db")
    with engine.begin() as connection:
        command.upgrade(config(connection), "head")
        command.downgrade(config(connection), "0051")
        assert connection.exec_driver_sql(
            "SELECT count(*) FROM sqlite_master WHERE name IN ('lead_entry','lead_locator','question_run')").scalar() == 0
        command.upgrade(config(connection), "0052")
        assert connection.exec_driver_sql("PRAGMA foreign_key_check").all() == []
    engine.dispose()


def test_a_board_whose_ranking_stopped_part_way_is_paged_in_arrival_order_so_no_entry_hides(monkeypatch):
    repo = _repo()
    hunt_id = _hunt(repo)
    board = LeadBoard(repo, hunt_id)
    for k in range(5):
        board.entry(_entry(f"e{k}"))
    store = LeadStore(repo.engine)
    with repo.engine.begin() as c:                  # ranking stopped after two entries
        c.execute(t.lead_entry.update().where(t.lead_entry.c.entry_key.in_(["e0", "e1"]))
                  .values(rank=t.lead_entry.c.seq + 1))
    assert not store.ranked(hunt_id)
    rows, ranked = store.entry_page(hunt_id, limit=10)
    assert not ranked and [row["entry_key"] for row in rows] == ["e0", "e1", "e2", "e3", "e4"]
    board.finish()
    assert store.ranked(hunt_id) and len(store.entry_page(hunt_id, limit=10)[0]) == 5
    assert not LeadStore(repo.engine).ranked("no-such-hunt")
