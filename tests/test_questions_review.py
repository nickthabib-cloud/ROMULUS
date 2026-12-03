"""Paged stacks, overflowing lookups, strong rows past the answer, positive-only zeros, unindexed keyword values and
fault containment: each case where an answer could silently cite the wrong records, drop part of what it read, or
let a zero pass for a negative."""
import textwrap

import pytest

from romulus.detect.indicators import IndicatorSet
from romulus.questions import budget
from romulus.questions import known_bad as K
from romulus.questions import ladder as L
from romulus.questions.engine import run_questions
from romulus.questions.ladder import Ladder, Part, emit
from romulus.questions.orient import positive_only
from romulus.questions.reader import Reader
from romulus.sources.models import Window
from tests.questions_fake import WINDOW, FakeES, Sink, T, contract
from tests.test_questions_known_bad import alert, alert_entry, ind, net_docs, setup
from tests.test_questions_ladder import IDX, SWEEP, flow, only_entry, question, run, sweep_docs


@pytest.fixture
def small(monkeypatch):
    for name, value in {"FETCH_CEILING": 20, "PROBE_PAGE": 11, "PROBE_FIT": 10, "REFINE_ROWS": 60,
                        "STREAM_CEILING": 50, "ROW_ANSWER": 3, "BROAD_TOP": 4}.items():
        monkeypatch.setattr(budget, name, value)
    monkeypatch.setattr(L, "LOCATOR_PAGE", 7)


# ---- paged stacks: the answer is the chosen rows' records, never the first records of the whole question ----------
def test_a_paged_judgment_view_cites_the_selected_rows(small):
    docs = [flow(f"n{i}", T(i % 60, 0, hour=10), source__ip=f"10.0.1.{i}", destination__port=80) for i in range(30)]
    docs += [flow(f"s{i}", T(i, 0, hour=14), source__ip="10.0.0.99", destination__port=1000 + i) for i in range(6)]
    q = question(min_count=5, measure={"type": "distinct", "field": "destination.port"}, judgment=True,
                 stack_key=["source.ip"])
    _o, sink, _es, _ = run(docs, q)
    assert sink.runs[0].state == "stack_selected"
    e = only_entry(sink)
    assert [row.key for row in e.rows] == [{"source.ip": "10.0.0.99"}]
    assert e.n == 6 and e.n_cited == 6
    assert all(loc.doc_id.startswith("SENTINEL_s") for loc in sink.locs[e.key])


def test_doubling_on_a_paged_stack_fetches_the_chosen_rows_only(small):
    docs = [flow(f"n{i}", T(i % 60), source__ip=f"10.0.1.{i}", destination__port=80) for i in range(30)]
    for s in range(2):
        docs += [flow(f"s{s}-{i}", T(i % 60, hour=14), source__ip=f"10.0.0.{90 + s}", destination__port=i)
                 for i in range(12 + 8 * s)]
    q = question(min_count=5, measure={"type": "distinct", "field": "destination.port"}, judgment=True,
                 stack_key=["source.ip"])
    _o, sink, _es, _ = run(docs, q)
    e = only_entry(sink)
    assert {row.key["source.ip"] for row in e.rows} <= {"10.0.0.90", "10.0.0.91"}
    assert all(loc.doc_id.startswith("SENTINEL_s") for loc in sink.locs[e.key])


def test_chosen_rows_are_fetched_in_chunks_and_only_theirs(small, monkeypatch):
    monkeypatch.setattr(L, "ROW_FETCH_CHUNK", 2)
    docs = [flow(i, T(i % 60), source__ip=f"10.0.0.{i % 5}") for i in range(15)]
    docs += [flow(f"x{i}", T(i % 60), source__ip=f"10.9.0.{i}") for i in range(20)]
    q = question(kind="ask")
    es = FakeES({IDX: docs})
    hb = budget.HuntBudget()
    lad = Ladder(Reader(es, hb), hb, *WINDOW)
    p = Part(question=q, variant=q.variants[0], target=IDX, contract=contract(IDX), host_field="source.ip",
             fields=("@timestamp", "source.ip"))
    chosen = [((f"10.0.0.{i}",), 3, None) for i in range(5)]
    hits = lad.fetch_answer(L.Outcome(p), lad._base(p), ["source.ip"], chosen, whole=None)
    assert len(hits) == 15 and not any(str(h["_id"]).startswith("SENTINEL_x") for h in hits)
    assert sum(1 for k, *_ in es.log if k == "fetch") == 3
    # the whole question only when every row of the whole stack is chosen
    assert len(lad.fetch_answer(L.Outcome(p), lad._base(p), ["source.ip"], chosen, whole=6)) == 15
    assert len(lad.fetch_answer(L.Outcome(p), lad._base(p), ["source.ip"], chosen, whole=5)) == 20


# ---- strong rows past the answer ------------------------------------------------------------------------------------
def test_strong_rows_past_the_answer_keep_the_top_rows_and_stream_their_records_first(small, monkeypatch):
    monkeypatch.setattr(budget, "STREAM_CEILING", 300)
    docs = []
    for s in range(4):                       # 4 rows reach the threshold; the answer holds 3
        docs += sweep_docs(f"10.0.0.{s}", 64 + 10 * s, port=s + 1)
    o, sink, _es, _ = run(docs, question(**SWEEP))
    e = only_entry(sink)
    assert e.kind == "stream" and sink.runs[0].state == "stream_partial" and not e.complete
    assert [row.key["source.ip"] for row in e.rows] == ["10.0.0.3", "10.0.0.2", "10.0.0.1"]
    assert e.rows_total == 4 and all(row.exemplars and row.query for row in e.rows)
    cited = [loc.doc_id for loc in sink.locs[e.key]]
    top_ids = {d["_id"] for d in docs if d.get("source.ip") in ("10.0.0.3", "10.0.0.2", "10.0.0.1")}
    assert set(cited[:len(top_ids)]) == top_ids           # the top rows' records lead the stream
    assert any("top rows by the rule's measure" in n for n in o.notes)


# ---- faults ------------------------------------------------------------------------------------------------------
def test_a_fault_while_completing_rows_ends_that_question_only(small, monkeypatch):
    a = sweep_docs("10.0.0.5", 40)
    b = [dict(d, _id=f"{d['_id']}b{k}") for k in range(3) for d in sweep_docs("10.0.0.5", 10)]
    es = FakeES({"net-a": a, "net-b": b})
    q = question(**SWEEP)
    hb = budget.HuntBudget()
    lad = Ladder(Reader(es, hb), hb, *WINDOW)

    def broken(*args, **kw):
        raise KeyError("SENTINEL_value")
    parts = [Part(question=q, variant=q.variants[0], target=t, contract=contract(t), host_field="source.ip",
                  parts=2, fields=("@timestamp", "source.ip")) for t in ("net-a", "net-b")]
    outs = [lad.ask(p) for p in parts]
    assert outs[0].state == "rows_judged" and outs[1].state == "stack_selected"
    monkeypatch.setattr(lad, "_row", broken)
    lad.complete_rows(outs)
    assert outs[0].state == "rows_judged"
    assert outs[1].state == "unresolved" and outs[1].reason == "engine error: KeyError"


# ---- positive-only zeros -----------------------------------------------------------------------------------------
def test_a_question_whose_rule_does_not_assure_negatives_is_positive_only():
    docs = [flow(i, T(i), source__ip="10.0.0.1") for i in range(3)]
    q = question(kind="ask", rule="net.rpc_coercion_call", ask={"term": {"rpc.operation": "x"}},
                 required_fields=["rpc.operation"])
    assert not q.meaning.assures_negative and positive_only(q, q.variants[0], [])
    es = FakeES({IDX: docs})
    hb = budget.HuntBudget()
    lad = Ladder(Reader(es, hb), hb, *WINDOW)
    p = Part(question=q, variant=q.variants[0], target=IDX, contract=contract(IDX), host_field="source.ip",
             positive_only=True)
    sink = Sink()
    emit(lad.ask(p), sink, WINDOW)
    r = sink.runs[0]
    assert (r.state, r.n, r.reason) == ("small", 0, "positive-only: a zero is not a negative")
    assert L.POSITIVE_ONLY_REASON == "positive-only: a zero is not a negative"


def test_a_text_ask_is_positive_only_even_when_the_rule_assures_negatives():
    class Src:
        def __init__(self, text):
            self.text = text

        def types(self, f):
            return {"text"} if self.text else {"keyword"}
    q = question(kind="ask", rule="net.port_scan", ask={"wildcard": {"message": "*x*"}})
    assert q.meaning.assures_negative
    assert positive_only(q, q.variants[0], [Src(True)]) and not positive_only(q, q.variants[0], [Src(False)])
    q = question(kind="ask", rule="net.port_scan", ask={"match_phrase": {"message": "x"}})
    assert positive_only(q, q.variants[0], [Src(False)])


def test_a_zero_indicator_run_carries_the_positive_only_reason():
    kb, _o, sink, _es = setup({"net-a": net_docs()})
    kb.indicators(K.load_known_bad(), IndicatorSet([ind("ind.ip", "ip", "198.18.0.1")]), list)
    assert sink.run("ioc.indicator_match/ip", "net-a").reason == "positive-only: a zero is not a negative"


# ---- overflowing lookups and stacks ------------------------------------------------------------------------------
def test_an_indicator_past_the_paging_read_is_split_out_and_marked_incomplete(monkeypatch):
    docs = [{"_id": f"a{i}", "@timestamp": T(i), "source.ip": "10.0.0.5", "dns.question.name": f"h{i:02d}.aaa.example"}
            for i in range(10)]
    docs.append({"_id": "z", "@timestamp": T(40), "source.ip": "10.0.0.6", "dns.question.name": "zzz.example"})
    kb, _o, sink, _es = setup({"net-a": docs})
    monkeypatch.setattr(budget, "PROBE_PAGE", 3)
    monkeypatch.setattr(budget, "REFINE_ROWS", 6)
    kb.indicators(K.load_known_bad(), IndicatorSet([ind("ind.a", "domain", "aaa.example"),
                                                    ind("ind.z", "domain", "zzz.example")]), list)
    run_ = sink.run("ioc.indicator_match/domain", "net-a")
    assert run_.state == "broad" and "matched more distinct values than the stack read allows" in run_.reason
    assert any(s.get("split") for s in run_.steps)
    z = sink.entries["ioc.indicator_match/domain|net-a|indicator|ind.z"]
    assert [r.key for r in z.rows] == [{"dns.question.name": "zzz.example"}]
    a = sink.entries["ioc.indicator_match/domain|net-a|indicator|ind.a"]
    assert not a.complete and a.n == 10 and len(a.rows) == 6
    assert any("rows shown are those read" in n for n in a.notes)


def test_an_alert_stack_past_the_paging_read_says_so(monkeypatch):
    kb, o, sink, _es = setup({"net-a": [alert(i, 1000 + i, 3) for i in range(10)]})
    monkeypatch.setattr(budget, "PROBE_PAGE", 3)
    monkeypatch.setattr(budget, "REFINE_ROWS", 6)
    kb.alerts(K.load_known_bad(), o, list)
    run_ = sink.run("net.suricata_alert_stack/alerts/eve-typed", "net-a")
    assert run_.state == "broad" and "signatures past it were not listed" in run_.reason


def test_alert_pairs_are_the_busiest_not_the_first_in_key_order(monkeypatch):
    monkeypatch.setattr(budget, "ROW_ANSWER", 3)
    docs = [alert(i, 5, 1, src=f"10.0.0.{i}") for i in range(4)]           # four pairs seen once
    docs += [alert(100 + i, 5, 1, src="10.9.9.9") for i in range(5)]       # one pair seen five times
    kb, o, sink, _es = setup({"net-a": docs})
    kb.alerts(K.load_known_bad(), o, list)
    e = alert_entry(sink, "5")
    assert e.rows[1].key["source.ip"] == "10.9.9.9" and e.rows[1].count == 5 and len(e.rows) == 3


# ---- mentions: keyword values too long to index ------------------------------------------------------------------
PATTERN = textwrap.dedent("""\
    - id: mention.tool_linpeas
      title: LinPEAS
      match: {literal: [linpeas]}
      case_sensitive: false
      strength: strong
      telemetry: [any]
      source: {name: test, url: "https://example.invalid", license: MIT}
      rationale: test
      examples: {positive: ["./linpeas.sh"]}
""")


def test_a_mention_zero_counts_unindexed_keyword_values(tmp_path, monkeypatch):
    (tmp_path / "p.yaml").write_text(PATTERN, encoding="utf-8")
    monkeypatch.setenv("ROMULUS_MENTION_DIR", str(tmp_path))
    docs = [{"_id": f"o{i}", "@timestamp": T(i), "host.name": "web-2", "message": "session opened for user root",
             "process.command_line": "ls", "_ignored": ["process.command_line"] if i < 2 else []} for i in range(3)]
    es = FakeES({"host-a": docs}, text_fields=("message",))
    sink = Sink()
    run_questions(es, {}, ["host-a"], {"host-a": contract("host-a", role="host", os_family="linux")},
                  Window(start=WINDOW[0], end=WINDOW[1]), sink)
    r = sink.run("mention.tool_linpeas/text", "host-a")
    assert r.state == "small" and r.n == 0 and r.reason == "positive-only: a zero is not a negative"
    assert r.u == 2 and any("too long to index" in str(s) for s in r.steps)


# ---- a strong stream fills its ceiling: refined records read again in time order are skipped, not charged as room ---
def test_top_rows_stream_cites_every_match_within_the_ceiling(small):
    docs = []
    for s in range(4):
        docs += sweep_docs(f"10.0.0.{s}", 5, port=s + 1, start=30)
    docs += sweep_docs("10.0.0.9", 1, port=9, start=0)
    docs += [dict(d, _id=f"early{i}") for i, d in enumerate(sweep_docs("10.0.0.8", 15, port=8, start=0))]
    q = question(**dict(SWEEP, min_count=5))
    _o, sink, _es, _ = run(docs, q)
    r = sink.runs[0]
    assert r.n <= budget.STREAM_CEILING
    assert r.state == "stream_complete", (r.state, r.reason)
    stream = [s for s in r.steps if s.get("step") == "stream"][0]
    assert stream["streamed"] == r.n and stream["not_reached"] == 0


def test_protected_patterns_are_read_from_the_env_file(tmp_path, monkeypatch):
    from romulus.config import load_settings
    from romulus.questions.guard import protected_patterns
    monkeypatch.delenv("ROMULUS_PROTECTED_INDEX_PATTERNS", raising=False)
    env = tmp_path / ".env"
    env.write_text(f"ROMULUS_HOME={tmp_path}\nROMULUS_PROTECTED_INDEX_PATTERNS=vault-*, Archive-*\n")
    s = load_settings(env)
    assert protected_patterns(s) == ("vault-*", "archive-*")


# ---- a field under a list of objects that holds a list itself (lists inside a list) -------------------------------
def test_a_key_field_holding_lists_inside_a_list_is_answered_by_each_value():
    nested = {"cert": [{"issuerCN": ["ca one", "ca two"]}, {"issuerCN": ["ca three"]}, {"serial": "01"}]}
    assert L.get_path(nested, "cert.issuerCN") == [["ca one", "ca two"], ["ca three"]]
    assert L._values(L.get_path(nested, "cert.issuerCN")) == ["ca one", "ca two", "ca three"]
    assert L._values(L.get_path(nested, "cert")) == []           # objects are not values
    docs = [flow("c1", T(1, 0, hour=14), source__ip="10.0.0.5", cert__issuerCN=[["ca one", "ca two"], ["ca three"]]),
            flow("c2", T(2, 0, hour=14), source__ip="10.0.0.6", cert__issuerCN=[["ca one"]])]
    q = question(kind="ask", stack_key=["cert.issuerCN"])
    _o, sink, _es, _ = run(docs, q)
    assert sink.runs[0].state == "small" and sink.runs[0].reason is None
    e = only_entry(sink)
    assert e.n == 2 and e.n_cited == 2
    assert {row.key["cert.issuerCN"]: row.count for row in e.rows} == {"ca one": 2, "ca two": 1, "ca three": 1}
    assert all("[" not in text for row in e.rows for x in row.exemplars for text in x.fields.values())
