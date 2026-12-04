"""The refinement ladder, state by state, against the fake cluster. Budgets are shrunk so each state is reached with
a few hundred documents; the logic is the same at full size."""
import json

import pytest

from romulus.errors import SourceError
from romulus.questions import budget
from romulus.questions import ladder as L
from romulus.questions.catalog import check_question
from romulus.questions.ladder import Ladder, Part, emit
from romulus.questions.reader import Reader
from tests.questions_fake import WINDOW, FakeES, Sink, T, contract

IDX = "net-a"
FLOW = {"term": {"event.dataset": "flow"}}


@pytest.fixture(autouse=True)
def small_budgets(monkeypatch):
    for name, value in {"FETCH_CEILING": 20, "PROBE_PAGE": 11, "PROBE_FIT": 10, "REFINE_ROWS": 60,
                        "STREAM_CEILING": 50, "ROW_ANSWER": 3, "BROAD_TOP": 4}.items():
        monkeypatch.setattr(budget, name, value)
    monkeypatch.setattr(L, "LOCATOR_PAGE", 7)


def question(qid="net.port_scan/t", rule="net.port_scan", kind="view", strong=False, min_count=1, measure=None,
             judgment=False, **variant):
    v = {"name": "eve", "class": FLOW, "ask": {"exists": {"field": "source.ip"}}, "stack_key": ["source.ip"],
         "required_fields": ["source.ip"], "host_field": "source.ip"}
    v.update(variant)
    raw = {"id": qid, "rules": [rule], "kind": kind, "strong": strong, "variants": [v], "judgment": judgment}
    if kind == "view":
        raw["min_count"] = min_count
        if measure:
            raw["measure"] = measure
    return check_question(raw, "network")


def flow(i, t, **f):
    d = {"_id": f"SENTINEL_{i}", "@timestamp": t, "event.dataset": "flow"}
    d.update({k.replace("__", "."): v for k, v in f.items()})
    return d


def run(docs, q, *, es=None, history=None, parts=1, fail=None, extra_index=None, target=IDX):
    es = es or FakeES({IDX: docs, **(extra_index or {})}, fail=fail)
    hb = budget.HuntBudget()
    lad = Ladder(Reader(es, hb), hb, *WINDOW)
    v = q.variants[0]
    fields = tuple(dict.fromkeys(["@timestamp", "source.ip", *v.stack_key]))
    p = Part(question=q, variant=v, target=target, contract=contract(IDX), host_field="source.ip", parts=parts,
             history=history, fields=fields)
    sink = Sink()
    outcomes = lad.run_question([p])
    for o in outcomes:
        emit(o, sink, WINDOW)
    return outcomes[0], sink, es, hb


def only_entry(sink):
    assert len(sink.entries) == 1, list(sink.entries)
    return next(iter(sink.entries.values()))


def assert_reproduces(es, entry):
    """The entry's own query re-counts to its members, and each row's query to the row's count."""
    reader = Reader(es, budget.HuntBudget())
    assert reader.count(None, IDX, entry.query) == entry.n == entry.n_cited
    for row in entry.rows:
        assert row.query is not None and reader.count(None, IDX, row.query) == row.count, row.key


def assert_no_values_in_steps(sink):
    assert "SENTINEL" not in json.dumps([r.steps for r in sink.runs], default=str)


def window_clamped(body):
    q = body["query"]
    return any(c.get("range", {}).get("@timestamp", {}).get("gte") == WINDOW[0].isoformat()
               for c in q.get("bool", {}).get("filter", []))


# ---- states ------------------------------------------------------------------------------------------------------
def test_small_answer_cites_every_record_within_the_window():
    docs = [flow(i, T(i), source__ip=f"10.0.0.{i % 3}") for i in range(10)]
    docs += [flow(100 + i, T(0, hour=9), source__ip="10.0.0.1") for i in range(5)]       # before the window
    docs += [flow(200 + i, T(30), destination__ip="x") for i in range(2)]                 # no source: U
    _o, sink, es, _ = run(docs, question(kind="ask"))
    run_ = sink.runs[0]
    assert (run_.state, run_.n, run_.u) == ("small", 10, 2)
    e = only_entry(sink)
    assert e.kind == "answer" and e.n == 10 and e.n_cited == 10 and e.complete
    assert len(sink.locs[e.key]) == 10 and sink.pages == [7, 3]
    assert sum(r.count for r in e.rows) == 10 and all(len(r.exemplars) <= 5 for r in e.rows)
    assert sink.order.index(("entry", e.key)) < sink.order.index(("run", run_.question_id, IDX))
    for kind, _t, body in es.log:
        if kind in ("search", "fetch"):
            assert window_clamped(body)
        if kind == "fetch":
            assert body["_source"] and "docvalue_fields" not in body
    assert es.pits_open == es.pits_closed
    assert_no_values_in_steps(sink)


def test_zero_is_a_negative_only_when_nothing_is_unjudgeable():
    docs = [flow(i, T(i), destination__ip="x", source__ip="10.0.0.1") for i in range(3)]
    q = question(kind="ask", ask={"term": {"destination.port": 445}}, required_fields=["destination.port"])
    _o, sink, _es, _ = run(docs, q)
    r = sink.runs[0]
    assert r.state == "unresolved" and r.n == 0 and r.u == 3 and not sink.entries
    docs = [flow(i, T(i), destination__port=80, source__ip="10.0.0.1") for i in range(3)]
    _o, sink, _es, _ = run(docs, q)
    r = sink.runs[0]
    assert (r.state, r.n, r.u) == ("small", 0, 0) and not sink.entries


def test_stack_selected_by_the_row_measure():
    docs = [flow(i, T(i % 60), source__ip=f"10.0.0.{i % 6}", destination__port=i % 4) for i in range(60)]
    docs += [flow(100 + i, T(i), source__ip="10.9.9.9", destination__port=1000 + i) for i in range(20)]
    q = question(min_count=20, measure={"type": "distinct", "field": "destination.port"})
    _o, sink, es, _ = run(docs, q)
    r = sink.runs[0]
    assert r.state == "stack_selected" and r.n == 80
    e = only_entry(sink)
    assert e.n == 20 and e.n_cited == 20 and [row.key for row in e.rows] == [{"source.ip": "10.9.9.9"}]
    # the entry's own query re-counts to its members (the selected rows), not to the whole question's 80
    assert_reproduces(es, e)
    assert e.n == 20 and e.complete
    assert any(s.get("step") == "threshold" and s["asked_at"] == 19 for s in r.steps)


def test_refined_by_a_coarser_key():
    docs = [flow(i, T(i % 60), source__ip=f"10.0.0.{i}", proc="good" if i >= 3 else "evil") for i in range(30)]
    q = question(kind="ask", stack_key=["source.ip"], coarser_keys=[["proc"]],
                 row_select=["eq", "proc", "EVIL"])
    _o, sink, _es, _ = run(docs, q)
    r = sink.runs[0]
    assert r.state == "refined:coarser_keys"
    assert r.steps[0]["fits"] is False and r.counters.rows_read == 11 + 2
    e = only_entry(sink)
    assert e.n_cited == 3


def test_refined_by_doubling_the_view_threshold():
    docs = []
    for s in range(5):
        docs += [flow(f"{s}-{i}", T(i % 60), source__ip=f"10.0.0.{s}") for i in range(8 + 2 * s)]
    q = question(min_count=2)
    _o, sink, _es, _ = run(docs, q)
    r = sink.runs[0]
    assert r.state == "refined:min_count"
    step = next(s for s in r.steps if s.get("step") == "min_count")
    assert step["min_count"] == 16 and step["S"] == 16
    assert only_entry(sink).n_cited == 16


def test_exclude_known_needs_history_before_the_window():
    docs = [flow(i, T(i % 60), source__ip=f"10.0.0.{i % 12}", image="known") for i in range(40)]
    docs += [flow(100 + i, T(i), source__ip="10.0.0.1", image="new") for i in range(3)]
    docs += [flow(200 + i, T(i, hour=9), source__ip="10.0.0.1", image="known") for i in range(4)]
    q = question(kind="ask", history_key=["image"])
    _o, sink, _es, _ = run(docs, q)
    r = sink.runs[0]
    assert r.state == "broad" and {"step": "exclude_known", "skipped": "no history before the window"} in r.steps
    _o, sink, _es, _ = run(docs, q, history=(WINDOW[0].replace(hour=8), WINDOW[0]))
    r = sink.runs[0]
    assert r.state == "refined:exclude_known"
    e = only_entry(sink)
    assert e.n_cited == 3
    assert_reproduces(_es, e)


def test_fleet_rarity_keeps_values_seen_on_few_hosts():
    docs = []
    for h in range(8):
        docs += [flow(f"{h}-{i}", T(i), source__ip=f"10.0.0.{h}", tool="common", dst=f"d{h}-{i}") for i in range(4)]
    docs += [flow("rare", T(50), source__ip="10.0.0.1", tool="rare", dst="dz")]
    q = question(kind="ask", stack_key=["dst"], rarity_key=["tool"])
    _o, sink, _es, _ = run(docs, q)
    r = sink.runs[0]
    assert r.state == "refined:fleet_rarity"
    e = only_entry(sink)
    assert e.n_cited == 1
    assert_reproduces(_es, e)


def test_judgment_rows_reproduce_and_bound_exemplars():
    docs = []
    for s in range(2):
        docs += [flow(f"{s}-{i}", T(i % 60), source__ip=f"10.0.0.{s}", destination__port=i) for i in range(30)]
    docs += [flow(f"q-{i}", T(i), source__ip="10.0.0.9", destination__port=1) for i in range(5)]
    q = question(min_count=25, measure={"type": "distinct", "field": "destination.port"}, judgment=True)
    _o, sink, _es, _ = run(docs, q)
    r = sink.runs[0]
    assert r.state == "rows_judged"
    e = only_entry(sink)
    assert e.kind == "rows" and not e.complete and e.n == 60
    assert len(e.rows) == 2 and all(row.count == 30 for row in e.rows)
    assert all(row.measure == {"type": "distinct", "field": "destination.port", "value": 30, "approximate": True}
               for row in e.rows)
    per = budget.exemplars_per_row(2)
    assert all(len(row.exemplars) == per for row in e.rows) and e.n_cited == 2 * per
    assert all(len(ex.fields) <= 40 for row in e.rows for ex in row.exemplars)
    es = FakeES({IDX: docs})
    for row in e.rows:                                   # each row's query re-counts to its count
        assert es.search(IDX, {"size": 0, "track_total_hits": True, "timeout": budget.TIMEOUT,
                               "query": row.query})["hits"]["total"]["value"] == row.count
        assert row.first_ts is not None and row.hosts


def test_a_row_that_does_not_reproduce_is_not_an_answer():
    docs = [flow(f"m-{i}", T(i), source__ip="10.0.0.1", destination__port=i) for i in range(30)]
    docs += [flow(f"n-{i}", T(i), source__ip="10.0.0.2", destination__port=i) for i in range(30)]

    def recount_differs(kind, target, body):
        if kind == "search" and "first" in (body.get("aggs") or {}) and "10.0.0.2" in json.dumps(body["query"]):
            return {"timed_out": False, "_shards": {"failed": 0}, "hits": {"total": {"value": 31, "relation": "eq"}},
                    "aggregations": {}}
        return None
    q = question(min_count=25, measure={"type": "distinct", "field": "destination.port"}, judgment=True)
    o, _sink, _es, _ = run(docs, q, fail=recount_differs)
    assert o.state == "rows_judged" and [r.key["source.ip"] for r in o.rows] == ["10.0.0.1"]
    assert any("did not re-count" in n for n in o.notes)


def test_broad_entry_when_refinement_cannot_reach_the_ceiling():
    docs = [flow(i, T(i % 60), source__ip=f"10.0.0.{i % 30}") for i in range(90)]
    q = question(kind="ask")
    _o, sink, _es, _ = run(docs, q)
    r = sink.runs[0]
    assert r.state == "broad"
    e = only_entry(sink)
    assert e.kind == "broad" and not e.complete and e.n == 90 and e.n_cited == 0 and e.key not in sink.locs
    assert len(e.rows) == min(budget.BROAD_TOP, budget.ROW_ANSWER) and e.rows_total == 11
    assert all(row.query and not row.exemplars for row in e.rows)


def test_strong_question_streams_every_match_within_the_ceiling():
    docs = [flow(i, T(i % 60), source__ip=f"10.0.0.{i % 30}") for i in range(45)]
    _o, sink, _es, hb = run(docs, question(kind="ask", strong=True, rule="net.c2_default_certificate"))
    r = sink.runs[0]
    assert r.state == "stream_complete" and r.counters.stream_records == 45 and hb.stream == 45
    e = only_entry(sink)
    assert e.kind == "stream" and e.complete and e.n_cited == 45 and e.strong and e.lane == "lead"
    assert L.STRONG_NOTE in e.notes


def test_strong_stream_past_the_ceiling_says_what_was_not_reached():
    docs = [flow(i, T(i % 60), source__ip=f"10.0.0.{i % 30}") for i in range(80)]
    _o, sink, _es, _ = run(docs, question(kind="ask", strong=True, rule="net.c2_default_certificate"))
    r = sink.runs[0]
    assert r.state == "stream_partial" and "30 narrow matches were not reached" in r.reason
    e = only_entry(sink)
    assert not e.complete and e.n == 80 and e.n_cited == 50 and all(row.query is None for row in e.rows)


SWEEP = {"qid": "net.horizontal_sweep/strong-tcp", "rule": "net.horizontal_sweep", "strong": True, "judgment": True,
             "min_count": 64, "measure": {"type": "distinct", "field": "destination.ip"},
             "stack_key": ["source.ip", "destination.port"], "ask": {"term": {"network.transport": "tcp"}},
             "required_fields": ["network.transport"]}


def sweep_docs(src, n, port=445, start=0, prefix="10.1"):
    return [flow(f"{src}-{port}-{i}", T((start + i) % 60, i % 60), source__ip=src, destination__ip=f"{prefix}.{i // 250}.{i % 250}",
                 destination__port=port, network__transport="tcp") for i in range(n)]


def test_strong_sweep_answers_with_bounded_rows_not_a_stream():
    docs = sweep_docs("10.0.0.5", 400) + sweep_docs("10.0.0.6", 70, port=22) + sweep_docs("10.0.0.7", 30)
    _o, sink, _es, hb = run(docs, question(**SWEEP))
    r = sink.runs[0]
    assert r.state == "rows_judged" and r.n == 500 and r.counters.stream_records == 0 and hb.stream == 0
    e = only_entry(sink)
    assert e.kind == "rows" and e.strong and not e.complete and e.n == 470
    assert {tuple(row.key.values()) for row in e.rows} == {("10.0.0.5", 445), ("10.0.0.6", 22)}
    assert e.n_cited <= budget.FETCH_CEILING and L.STRONG_NOTE in e.notes
    # the rows do not grow with the sweep's sessions
    more = docs + sweep_docs("10.0.0.5", 4000, prefix="10.2")
    _o, sink2, _es, _ = run(more, question(**SWEEP))
    e2 = only_entry(sink2)
    assert len(e2.rows) == 2 and e2.n_cited == e.n_cited


def test_strong_sweep_with_nothing_at_its_threshold_has_no_entry():
    docs = sweep_docs("10.0.0.5", 60) + sweep_docs("10.0.0.6", 50)
    _o, sink, _es, _ = run(docs, question(**SWEEP))
    assert sink.runs[0].state == "stack_selected" and not sink.entries


def test_strong_sweep_falls_back_to_a_stream_when_too_many_rows_qualify():
    docs = []
    for s in range(4):                                   # 4 rows at the threshold, more than the 3-row answer
        docs += sweep_docs(f"10.0.0.{s}", 64, port=s + 1)
    _o, sink, _es, _ = run(docs, question(**SWEEP))
    r = sink.runs[0]
    assert r.state == "stream_partial" and only_entry(sink).kind == "stream"


def test_shared_threshold_and_completion_across_sources():
    # one sweep split across two sensors: 40 destinations seen by each (64 together)
    a = sweep_docs("10.0.0.5", 40)
    b = [dict(d, _id=d["_id"] + "b") for d in sweep_docs("10.0.0.5", 64)[24:]]
    b += [dict(d, _id=d["_id"] + "c") for d in sweep_docs("10.0.0.8", 20)]
    es = FakeES({"net-a": a, "net-b": b})
    q = question(**SWEEP)
    hb = budget.HuntBudget()
    lad = Ladder(Reader(es, hb), hb, *WINDOW)
    parts = [Part(question=q, variant=q.variants[0], target=t, contract=contract(t), host_field="source.ip", parts=2,
                  fields=("@timestamp", "source.ip", "destination.port")) for t in ("net-a", "net-b")]
    outs = lad.run_question(parts)
    assert [o.state for o in outs] == ["rows_judged", "rows_judged"]
    assert all(o.selected_keys == [("10.0.0.5", 445)] for o in outs)
    # alone each sensor holds 40 < ceil(0.95 x 64): only the shared threshold ceil(0.95 x 32) selects them
    assert any(s.get("asked_at") == 31 for s in outs[0].steps)
    # a key selected on one source only gets its rows from the other
    a2 = sweep_docs("10.0.0.5", 40)
    b2 = [dict(d, _id=f"{d['_id']}b{k}") for k in range(3) for d in sweep_docs("10.0.0.5", 10)]
    es = FakeES({"net-a": a2, "net-b": b2})
    hb = budget.HuntBudget()
    lad = Ladder(Reader(es, hb), hb, *WINDOW)
    outs = lad.run_question([Part(question=q, variant=q.variants[0], target=t, contract=contract(t),
                                  host_field="source.ip", parts=2, fields=("@timestamp", "source.ip"))
                             for t in ("net-a", "net-b")])
    assert outs[0].state == "rows_judged" and outs[1].state == "stack_selected"
    assert outs[1].kind == "rows" and [r.count for r in outs[1].rows] == [30]
    assert any("selected on another source" in n for n in outs[1].notes)


# ---- failures ----------------------------------------------------------------------------------------------------
def timed_out(kind, target, body):
    return {"timed_out": True, "_shards": {"failed": 0}, "hits": {"total": {"value": 0, "relation": "eq"}}}


def test_a_timeout_is_unresolved_never_zero():
    docs = [flow(i, T(i), source__ip="10.0.0.1") for i in range(3)]
    _o, sink, es, _ = run(docs, question(kind="ask"), fail=timed_out)
    r = sink.runs[0]
    assert r.state == "unresolved" and r.n is None and r.reason == "timed out" and not sink.entries
    assert sum(1 for k, *_ in es.log if k == "search") == 1          # no retry


@pytest.mark.parametrize("status,state", [(400, "not_askable"), (503, "unresolved"), (500, "unresolved")])
def test_request_errors(status, state):
    def fail(kind, target, body):
        raise SourceError(f"HTTP {status} secret-value", status=status)
    docs = [flow(i, T(i), source__ip="10.0.0.1") for i in range(3)]
    _o, sink, _es, _ = run(docs, question(kind="ask"), fail=fail)
    r = sink.runs[0]
    assert r.state == state and "secret-value" not in (r.reason or "") and not sink.entries


def test_a_failed_fetch_leaves_no_entry_and_no_locators():
    def fail(kind, target, body):
        return SourceError("lost", status=502) if kind == "fetch" else None
    docs = [flow(i, T(i), source__ip="10.0.0.1") for i in range(3)]
    _o, sink, es, _ = run(docs, question(kind="ask"), fail=fail)
    assert sink.runs[0].state == "unresolved" and not sink.entries and not sink.locs
    assert es.pits_open == es.pits_closed


def test_a_shard_failure_is_unresolved():
    def fail(kind, target, body):
        return {"timed_out": False, "_shards": {"failed": 1}, "hits": {"total": {"value": 5, "relation": "eq"}}}
    _o, sink, _es, _ = run([flow(1, T(1), source__ip="x")], question(kind="ask"), fail=fail)
    assert sink.runs[0].state == "unresolved" and sink.runs[0].reason == "shard failure"


def test_hunt_fetch_cap_makes_the_answer_unresolved():
    docs = [flow(i, T(i), source__ip="10.0.0.1") for i in range(5)]
    es = FakeES({IDX: docs})
    hb = budget.HuntBudget(fetched=budget.HUNT_FETCH)
    lad = Ladder(Reader(es, hb), hb, *WINDOW)
    q = question(kind="ask")
    o = lad.ask(Part(question=q, variant=q.variants[0], target=IDX, contract=contract(IDX), host_field="source.ip"))
    assert o.state == "unresolved" and "hunt cap reached" in o.reason


def test_a_declared_empty_required_fields_zero_is_not_unresolved_and_not_a_negative():
    docs = [flow(i, T(i), source__ip="10.0.0.1") for i in range(3)]
    q = question(kind="ask", ask={"bool": {"should": [{"exists": {"field": "a"}}, {"exists": {"field": "b"}}],
                                           "minimum_should_match": 1}}, required_fields=[])
    _o, sink, _es, _ = run(docs, q)
    r = sink.runs[0]
    assert (r.state, r.n, r.u) == ("small", 0, None)
    assert any(s.get("step") == "unjudgeable" for s in r.steps)


def test_a_strong_row_that_does_not_reproduce_falls_back_to_the_stream():
    docs = sweep_docs("10.0.0.5", 70)

    def recount_differs(kind, target, body):
        if kind == "search" and "first" in (body.get("aggs") or {}):
            return {"timed_out": False, "_shards": {"failed": 0}, "hits": {"total": {"value": 1, "relation": "eq"}},
                    "aggregations": {}}
        return None
    o, sink, _es, _ = run(docs, question(**SWEEP), fail=recount_differs)
    assert o.state == "stream_partial" and only_entry(sink).kind == "stream"
    assert any("streamed" in n for n in o.notes)


# ---- what an answer's queries reproduce ----------------------------------------------------------------------------
def test_rows_of_a_coarser_key_answer_reproduce():
    # two records per source address, of which the selection keeps one: a row's query must not count the other
    docs = [flow(i, T(i % 60), source__ip=f"10.0.0.{i % 15}", proc="good" if i >= 3 else "evil") for i in range(30)]
    q = question(kind="ask", stack_key=["source.ip"], coarser_keys=[["proc"]], row_select=["eq", "proc", "EVIL"])
    _o, sink, es, _ = run(docs, q)
    assert sink.runs[0].state == "refined:coarser_keys"
    e = only_entry(sink)
    assert e.n == 3 and [row.count for row in e.rows] == [1, 1, 1]
    assert_reproduces(es, e)


def test_a_record_holding_one_key_value_twice_counts_once_in_its_row():
    docs = [flow("d1", T(1), source__ip="10.0.0.5", issuer=["ca one", "ca one", "ca two"]),
            flow("d2", T(2), source__ip="10.0.0.6", issuer=["ca one"])]
    _o, sink, _es, _ = run(docs, question(kind="ask", stack_key=["issuer"]))
    e = only_entry(sink)
    assert {row.key["issuer"]: row.count for row in e.rows} == {"ca one": 2, "ca two": 1}
    assert all(len({x.doc_id for x in row.exemplars}) == len(row.exemplars) for row in e.rows)


def test_a_selection_past_one_chunk_of_rows_says_its_query_is_the_whole_question(monkeypatch):
    monkeypatch.setattr(L, "ROW_FETCH_CHUNK", 2)
    docs = [flow(f"a{i}", T(i), source__ip=f"10.0.0.{i % 3}", destination__port=1000 + i) for i in range(9)]
    docs += [flow(f"b{i}", T(i), source__ip=f"10.0.1.{i % 5}", destination__port=1) for i in range(30)]
    q = question(min_count=3, measure={"type": "distinct", "field": "destination.port"})
    _o, sink, es, _ = run(docs, q)
    assert sink.runs[0].state == "stack_selected"
    e = only_entry(sink)
    assert e.n == 9 and e.n_cited == 9 and len(e.rows) == 3
    assert any("its members are the selected rows only" in note for note in e.notes)
    assert all(row.query is None for row in e.rows)
    assert Reader(es, budget.HuntBudget()).count(None, IDX, e.query) == 39       # the whole question, as the note says


def test_a_long_members_query_is_kept_once_on_the_entry(monkeypatch):
    monkeypatch.setattr(L, "ROW_QUERY_CHARS", 300)
    docs = [flow(i, T(i % 60), source__ip=f"10.0.0.{i % 12}", image=f"known-{i % 8}") for i in range(40)]
    docs += [flow(100 + i, T(i), source__ip="10.0.0.1", image="new") for i in range(3)]
    docs += [flow(200 + i, T(i, hour=9), source__ip="10.0.0.1", image=f"known-{i}") for i in range(8)]
    q = question(kind="ask", history_key=["image"])
    _o, sink, es, _ = run(docs, q, history=(WINDOW[0].replace(hour=8), WINDOW[0]))
    assert sink.runs[0].state == "refined:exclude_known"
    e = only_entry(sink)
    assert len(json.dumps(e.query, default=str)) > 300
    assert Reader(es, budget.HuntBudget()).count(None, IDX, e.query) == e.n == e.n_cited == 3
    assert e.rows and all(row.query is None for row in e.rows)
    assert any("a row re-counts with the entry's query" in note for note in e.notes)


def test_rows_added_to_an_answer_make_it_the_whole_question_again():
    # sensor a judges one key by rows; sensor b answers another key by its records and holds 5 records of a's key
    a = sweep_docs("10.0.0.5", 30)
    b = [dict(d, _id=d["_id"] + "b") for d in sweep_docs("10.0.0.5", 5)] + sweep_docs("10.0.0.6", 12, port=22)
    for s in range(3):
        b += [dict(d, _id=f"f{s}-{i}", **{"destination.ip": "10.9.9.9"})
              for i, d in enumerate(sweep_docs(f"10.0.3.{s}", 4, port=80))]
    es = FakeES({"net-a": a, "net-b": b})
    q = question(**{**SWEEP, "strong": False, "min_count": 20})
    hb = budget.HuntBudget()
    lad = Ladder(Reader(es, hb), hb, *WINDOW)
    outs = lad.run_question([Part(question=q, variant=q.variants[0], target=t, contract=contract(t),
                                  host_field="source.ip", parts=2,
                                  fields=("@timestamp", "source.ip", "destination.port")) for t in ("net-a", "net-b")])
    assert [(o.state, o.kind) for o in outs] == [("rows_judged", "rows"), ("stack_selected", "answer")]
    sink = Sink()
    for o in outs:
        emit(o, sink, WINDOW)
    e = next(x for x in sink.entries.values() if x.target == "net-b")
    reader = Reader(es, budget.HuntBudget())
    assert {(row.key["source.ip"], row.count) for row in e.rows} == {("10.0.0.6", 12), ("10.0.0.5", 5)}
    assert all(reader.count(None, "net-b", row.query) == row.count for row in e.rows)
    # 17 records are cited (the answer's 12 and the added row's 5) of the 29 the question matches on this sensor
    assert e.n_cited == 17 and e.n == 29 == reader.count(None, "net-b", e.query) and not e.complete


def two_sensor_sweep(es):
    q = question(**{**SWEEP, "strong": False, "min_count": 20})
    hb = budget.HuntBudget()
    lad = Ladder(Reader(es, hb), hb, *WINDOW)
    outs = lad.run_question([Part(question=q, variant=q.variants[0], target=t, contract=contract(t),
                                  host_field="source.ip", parts=2,
                                  fields=("@timestamp", "source.ip", "destination.port")) for t in ("net-a", "net-b")])
    sink = Sink()
    for o in outs:
        emit(o, sink, WINDOW)
    return outs, sink


def test_a_key_the_answer_already_holds_in_full_adds_nothing():
    # sensor a judges one key by rows; sensor b's first selection is too large, and at the doubled threshold its
    # answer is that same key with every record of it: nothing is added, and the answer stays complete
    a = sweep_docs("10.0.0.5", 30)
    b = [dict(d, _id=d["_id"] + "b") for d in sweep_docs("10.0.0.5", 20)]
    for s in range(4):
        b += sweep_docs(f"10.0.2.{s}", 10, port=22)
    es = FakeES({"net-a": a, "net-b": b})
    outs, sink = two_sensor_sweep(es)
    assert [(o.state, o.kind) for o in outs] == [("rows_judged", "rows"), ("refined:min_count", "answer")]
    e = next(x for x in sink.entries.values() if x.target == "net-b")
    assert [(row.key["source.ip"], row.count) for row in e.rows] == [("10.0.0.5", 20)]
    assert e.complete and e.n == e.n_cited == 20 == Reader(es, budget.HuntBudget()).count(None, "net-b", e.query)
    assert not any("rows added" in note for note in e.notes)


def test_an_answer_made_the_whole_question_again_drops_what_it_said_about_its_rows(monkeypatch):
    monkeypatch.setattr(L, "ROW_QUERY_CHARS", 10)       # every members query is long: the answer's rows carry none
    a = sweep_docs("10.0.0.5", 30)
    b = [dict(d, _id=d["_id"] + "b") for d in sweep_docs("10.0.0.5", 5)] + sweep_docs("10.0.0.6", 12, port=22)
    for s in range(3):
        b += [dict(d, _id=f"f{s}-{i}", **{"destination.ip": "10.9.9.9"})
              for i, d in enumerate(sweep_docs(f"10.0.3.{s}", 4, port=80))]
    es = FakeES({"net-a": a, "net-b": b})
    outs, sink = two_sensor_sweep(es)
    assert [(o.state, o.kind) for o in outs] == [("rows_judged", "rows"), ("stack_selected", "answer")]
    e = next(x for x in sink.entries.values() if x.target == "net-b")
    reader = Reader(es, budget.HuntBudget())
    assert e.n == 29 == reader.count(None, "net-b", e.query) and not e.complete
    by_ip = {row.key["source.ip"]: row for row in e.rows}
    assert by_ip["10.0.0.6"].query is None and reader.count(None, "net-b", by_ip["10.0.0.5"].query) == 5
    assert L.NOTE_ROW_RECOUNT not in e.notes and L.NOTE_SELECTED_ONLY not in e.notes
    assert L.NOTE_WHOLE_AGAIN in e.notes


def test_matches_are_listed_when_the_unjudgeable_count_cannot_be_read():
    def fail(kind, target, body):
        if kind == "search" and "_ignored" in json.dumps(body, default=str):
            return {"timed_out": True, "_shards": {"failed": 0}, "hits": {"total": {"value": 0, "relation": "eq"}}}
    docs = [flow(i, T(i), source__ip="10.0.0.1") for i in range(3)]
    _o, sink, _es, _ = run(docs, question(kind="ask"), fail=fail)
    r = sink.runs[0]
    assert r.state == "small" and r.n == 3 and r.u is None
    e = only_entry(sink)
    assert e.n == e.n_cited == 3 and any("were not counted" in note for note in e.notes)
    # with no match, the same failure leaves the question without an answer
    _o, sink, _es, _ = run([flow(9, T(1))], question(kind="ask"), fail=fail)
    assert sink.runs[0].state == "unresolved" and sink.runs[0].reason == "timed out" and not sink.entries


def test_a_request_refused_after_records_matched_is_unresolved_not_not_askable():
    def fail(kind, target, body):
        return SourceError("HTTP 400 secret-value", status=400) if kind == "fetch" else None
    docs = [flow(i, T(i), source__ip="10.0.0.1") for i in range(3)]
    _o, sink, _es, _ = run(docs, question(kind="ask"), fail=fail)
    r = sink.runs[0]
    assert r.state == "unresolved" and r.n == 3 and r.reason.startswith("3 records matched")
    assert "secret-value" not in r.reason and not sink.entries


def test_raising_a_minimum_of_one_leaves_the_entry_the_whole_question_and_not_complete():
    # three hosts with six records each, six hosts seen once: the rows seen once are matches like the rest, so the
    # entry counts all 24, cites the 18 of the rows it lists, and says it is not complete
    docs = []
    for s in range(3):
        docs += [flow(f"{s}-{i}", T(i), source__ip=f"10.0.0.{s}") for i in range(6)]
    docs += [flow(f"once-{s}", T(s), source__ip=f"10.0.1.{s}") for s in range(6)]
    _o, sink, es, _ = run(docs, question(min_count=1, judgment=True))
    r = sink.runs[0]
    assert r.state == "refined:min_count" and r.n == 24
    e = only_entry(sink)
    reader = Reader(es, budget.HuntBudget())
    assert e.kind == "answer" and not e.complete and e.n_cited == 18
    assert e.n == 24 == reader.count(None, IDX, e.query)
    assert {row.key["source.ip"] for row in e.rows} == {"10.0.0.0", "10.0.0.1", "10.0.0.2"}
    assert all(row.query is None or reader.count(None, IDX, row.query) == row.count for row in e.rows)
    assert any("rows seen fewer than 2 times are not listed" in note for note in e.notes)


def test_a_minimum_of_one_is_raised_only_after_rarity_had_its_turn():
    # one fingerprint on five hosts and three fingerprints seen once on one host each: the rare ones are the answer;
    # raising the minimum first would list the common fingerprint's busiest rows and leave the rare ones out
    docs = []
    for h in range(5):
        docs += [flow(f"c{h}-{i}", T(i), source__ip=f"10.0.0.{h}", ja3="common") for i in range(6)]
    docs += [flow(f"rare{k}", T(k), source__ip=f"10.0.1.{k}", ja3=f"rare-{k}") for k in range(3)]
    q = question(min_count=1, ask={"exists": {"field": "ja3"}}, required_fields=["ja3"],
                 stack_key=["ja3", "source.ip"], rarity_key=["ja3"])
    _o, sink, es, _ = run(docs, q)
    r = sink.runs[0]
    assert r.state == "refined:fleet_rarity" and r.n == 33
    assert not any(s.get("step") == "min_count" for s in r.steps)
    e = only_entry(sink)
    assert e.kind == "answer" and e.complete and e.n == e.n_cited == 3
    assert {row.key["ja3"] for row in e.rows} == {"rare-0", "rare-1", "rare-2"}
    assert_reproduces(es, e)


def test_a_minimum_of_one_is_still_raised_when_nothing_is_rare():
    # every fingerprint is on many hosts, so rarity picks nothing and the last step lists the busiest rows
    docs = []
    for s in range(3):
        docs += [flow(f"{s}-{i}", T(i), source__ip=f"10.0.0.{s}", ja3="common") for i in range(6)]
    docs += [flow(f"once-{s}", T(s), source__ip=f"10.0.1.{s}", ja3="common") for s in range(6)]
    q = question(min_count=1, ask={"exists": {"field": "ja3"}}, required_fields=["ja3"],
                 stack_key=["ja3", "source.ip"], rarity_key=["ja3"])
    _o, sink, _es, _ = run(docs, q)
    r = sink.runs[0]
    assert r.state == "refined:min_count" and r.n == 24
    names = [s.get("step") for s in r.steps]
    assert names.index("fleet_rarity:cross") < names.index("min_count")
    e = only_entry(sink)
    assert not e.complete and e.n == 24 and e.n_cited == 18


def test_rows_without_a_query_stay_explained_when_a_minimum_of_one_is_raised(monkeypatch):
    monkeypatch.setattr(L, "ROW_QUERY_CHARS", 10)       # every members query is long: the answer's rows carry none
    docs = []
    for s in range(3):
        docs += [flow(f"{s}-{i}", T(i), source__ip=f"10.0.0.{s}") for i in range(6)]
    docs += [flow(f"once-{s}", T(s), source__ip=f"10.0.1.{s}") for s in range(6)]
    _o, sink, es, _ = run(docs, question(min_count=1, judgment=True))
    e = only_entry(sink)
    reader = Reader(es, budget.HuntBudget())
    assert not e.complete and e.n == 24 == reader.count(None, IDX, e.query)
    assert e.rows and all(row.query is None for row in e.rows)
    assert L.NOTE_ROW_RECOUNT in e.notes and L.NOTE_SELECTED_ONLY not in e.notes
    for row in e.rows:      # what the note says holds: the entry's query and the row's key values give its count
        again = {"bool": {"filter": [e.query, *[{"term": {k: v}} for k, v in row.key.items()]]}}
        assert reader.count(None, IDX, again) == row.count == 6


def test_a_broad_entry_shows_the_questions_own_rows_not_a_coarser_key_of_them():
    # eight hosts with three records each: too many rows and records for an answer at any step, so the entry is
    # broad; its rows are the hosts (the question's own key, read whole), not the one dataset they share
    docs = []
    for s in range(8):
        docs += [flow(f"{s}-{i}", T(i), source__ip=f"10.0.0.{s}") for i in range(3)]
    q = question(min_count=1, judgment=True, stack_key=["source.ip", "event.dataset"],
                 coarser_keys=[["event.dataset"]])
    _o, sink, es, _ = run(docs, q)
    assert sink.runs[0].state == "broad"
    e = only_entry(sink)
    assert e.kind == "broad" and e.n == 24 and e.n_cited == 0 and not e.complete and e.rows_total == 8
    assert len(e.rows) == min(budget.BROAD_TOP, budget.ROW_ANSWER)
    assert all(set(row.key) == {"source.ip", "event.dataset"} for row in e.rows)
    reader = Reader(es, budget.HuntBudget())
    assert all(reader.count(None, IDX, row.query) == row.count == 3 for row in e.rows)
