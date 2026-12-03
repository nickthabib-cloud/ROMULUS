"""Record identities: no two entries or question records of one run share an identity, and work the engine could not
do is recorded as unresolved, never left out."""
import pytest

from romulus.questions import known_bad as K
from romulus.questions.catalog import (
    Catalog,
    CatalogError,
    NotAsked,
    check_question,
    check_record_ids,
    load_catalog,
)
from romulus.questions.engine import run_questions
from romulus.sources.models import Window
from tests.questions_fake import WINDOW, FakeES, Sink, T, contract
from tests.test_questions_engine import hunt_docs
from tests.test_questions_known_bad import alert, setup

W = Window(start=WINDOW[0], end=WINDOW[1])


def test_one_signature_under_two_texts_or_severities_is_two_alert_entries():
    docs = [alert(i, 2001, 1) for i in range(3)]
    docs += [dict(alert(10 + i, 2001, 2), **{"suricata.eve.alert.signature": "SIG 2001 updated"})
             for i in range(2)]
    kb, o, sink, _es = setup({"net-a": docs})
    kb.alerts(K.load_known_bad(), o, list)
    alerts = [e for e in sink.entries.values() if e.kind == "alert"]
    assert len(alerts) == 2 and len({e.key for e in alerts}) == 2
    assert sorted(e.severity for e in alerts) == ["high", "medium"]
    assert all(e.key.startswith("net.suricata_alert_stack/alerts/eve-typed|net-a|alert|2001|") for e in alerts)
    assert K.alert_key("r", "t", (1, "a", 1)) != K.alert_key("r", "t", (1, "a", 2))


def test_no_two_records_or_entries_of_a_run_share_an_identity():
    docs, contracts = hunt_docs()

    class KeyCheckingSink(Sink):
        def entry(self, e):
            assert e.key not in self.entries, e.key
            super().entry(e)

    sink = KeyCheckingSink()
    run_questions(FakeES(docs), {}, list(docs), contracts, W, sink)
    ids = [(r.question_id, r.target) for r in sink.runs]
    assert len(ids) == len(set(ids))
    views = [(v.view_id, v.target) for v in sink.views]
    assert len(views) == len(set(views))


def test_the_shipped_record_ids_are_distinct():
    check_record_ids(load_catalog())


def q(qid, *names):
    return check_question({"id": qid, "rules": ["net.port_scan"], "kind": "ask", "strong": False,
                           "variants": [{"name": n, "class": {"term": {"event.dataset": "x"}},
                                         "ask": {"exists": {"field": "source.ip"}}, "stack_key": ["source.ip"]}
                                        for n in names]}, "network")


@pytest.mark.parametrize("catalog", [
    Catalog(questions=[q("net.port_scan/view", "eve"), q("net.port_scan/view/eve", "x")]),     # question = run id
    Catalog(questions=[q("net.port_scan/a", "b")], not_asked=[NotAsked("net.port_scan", "r", "net.port_scan/a/b")]),
    Catalog(not_asked=[NotAsked("net.port_scan", "r", "x.y/z"), NotAsked("net.port_scan", "s", "x.y/z")]),
])
def test_colliding_record_ids_are_refused_at_load(catalog):
    with pytest.raises(CatalogError, match="record id"):
        check_record_ids(catalog)


def test_mention_patterns_that_do_not_load_are_an_unresolved_record(tmp_path, monkeypatch):
    monkeypatch.setenv("ROMULUS_MENTION_DIR", str(tmp_path / "missing"))
    docs = {"host-a": [{"_id": "1", "@timestamp": T(1), "host.name": "h", "message": "session opened"}]}
    sink = Sink()
    summary = run_questions(FakeES(docs, text_fields=("message",)), {}, ["host-a"],
                            {"host-a": contract("host-a", role="host", os_family="linux")}, W, sink)
    r = sink.run("mention/all", "*")
    assert r.state == "unresolved" and r.reason.startswith("mention patterns not loaded: ")
    assert summary["mentions"]["asked"] == 0


def test_imported_indicator_lists_the_engine_does_not_read_are_unresolved():
    docs, contracts = hunt_docs()
    sink = Sink()
    run_questions(FakeES(docs), {"indicator_lists": {"applied": [{"id": "list-1"}]}}, list(docs), contracts, W,
                  sink)
    r = sink.run("ioc.indicator_match/imported-lists", "*")
    assert r.state == "unresolved"
    assert r.reason.startswith("imported indicator lists pinned by the hunt were not read: ")
