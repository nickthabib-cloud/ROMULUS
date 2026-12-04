"""Known bad: indicator lookups chunked and counted first, mapped back by the indicator rule's matching; IDS alerts
stacked by signature, then by pair for the rare and the most severe."""
import pytest

from romulus.detect.indicators import Indicator, IndicatorSet
from romulus.questions import budget
from romulus.questions import known_bad as K
from romulus.questions.orient import Orienter
from romulus.questions.reader import Reader
from tests.questions_fake import WINDOW, FakeES, Sink, T, contract


def setup(docs_by_index, contracts=None, text_fields=()):
    es = FakeES(docs_by_index, text_fields=text_fields)
    hb = budget.HuntBudget()
    reader = Reader(es, hb)
    o = Orienter(reader, es, *WINDOW)
    o.sources(list(docs_by_index), contracts or {t: contract(t) for t in docs_by_index})
    sink = Sink()
    kb = K.KnownBad(reader, hb, o.o, *WINDOW, sink, sink.question_run)
    return kb, o, sink, es


def ind(iid, kind, *values, lane="lead", severity="high"):
    return Indicator(iid, kind, tuple(values), f"label {iid}", severity, lane)


def net_docs():
    docs = []
    for i, (src, dst) in enumerate([("10.0.0.1", "203.0.113.7"), ("10.0.0.2", "198.51.100.9"),
                                    ("10.0.0.3", "192.0.2.44"), ("10.0.0.4", "10.0.0.9")]):
        docs.append({"_id": f"f{i}", "@timestamp": T(i), "source.ip": src, "destination.ip": dst})
    for i, name in enumerate(["a.evil.example", "evil.example.", "notevil.example", "EVIL.example"]):
        docs.append({"_id": f"d{i}", "@timestamp": T(10 + i), "source.ip": "10.0.0.5", "dns.question.name": name})
    docs.append({"_id": "t1", "@timestamp": T(20), "source.ip": "10.0.0.6", "tls.client.ja3": "ABCDEF0123"})
    return docs


def test_indicator_lookups_are_chunked_counted_first_and_mapped_back(monkeypatch):
    monkeypatch.setattr(K, "CHUNK", {**K.CHUNK, "ip": 2, "domain": 1, "exact_ci": 2})
    kb, _o, sink, es = setup({"net-a": net_docs()})
    content = K.load_known_bad()
    indicators = IndicatorSet([
        ind("ind.ip", "ip", "203.0.113.7", "198.51.100.200", "192.0.2.44", "198.18.0.1", "198.18.0.2"),
        ind("ind.cidr", "cidr", "198.51.100.0/24"),
        ind("ind.dom", "domain", "evil.example", "other.example"),
        ind("ind.ja3", "ja3", "abcdef0123"),
        ind("ind.hassh", "hassh", "aa" * 16, lane="high"),
    ])
    kb.indicators(content, indicators, list)
    ip_run = sink.run("ioc.indicator_match/ip", "net-a")
    lookups = [s for s in ip_run.steps if s.get("step") == "lookup"]
    # 5 values in chunks of 2, on each address field the source maps, each chunk counted
    assert {s["values"] for s in lookups} == {1, 2} and ip_run.state == "rows_judged"
    composites_after_zero = [b for k, t, b in es.log if k == "search" and "c" in (b.get("aggs") or {})]
    assert len(composites_after_zero) <= sum(1 for s in lookups if s["N"]) + 6
    e = sink.entries["ioc.indicator_match/ip|net-a|indicator|ind.ip"]
    assert e.kind == "indicator" and e.lane == "lead" and e.severity == "high" and e.n == 2
    assert sorted(r.key["destination.ip"] for r in e.rows) == ["192.0.2.44", "203.0.113.7"]
    assert all(r.exemplars and r.query for r in e.rows)
    cidr = sink.entries["ioc.indicator_match/cidr|net-a|indicator|ind.cidr"]
    assert [r.key for r in cidr.rows] == [{"destination.ip": "198.51.100.9"}]
    dom = sink.entries["ioc.indicator_match/domain|net-a|indicator|ind.dom"]
    assert sorted(r.key["dns.question.name"] for r in dom.rows) == ["EVIL.example", "a.evil.example",
                                                                    "evil.example."]
    ja3 = sink.entries["ioc.indicator_match/ja3|net-a|indicator|ind.ja3"]
    assert ja3.rows[0].key == {"tls.client.ja3": "ABCDEF0123"}
    hassh = sink.run("ioc.indicator_match/hassh", "*")
    assert hassh.state == "not_askable" and hassh.strong


def test_a_zero_indicator_lookup_is_positive_only():
    kb, _o, sink, _es = setup({"net-a": net_docs()})
    kb.indicators(K.load_known_bad(), IndicatorSet([ind("ind.ip", "ip", "198.18.0.1")]), list)
    r = sink.run("ioc.indicator_match/ip", "net-a")
    assert r.state == "small" and r.n == 0 and r.u is None and any(s.get("step") == "positive_only" for s in r.steps)
    assert not sink.entries


def test_an_indicator_kind_no_source_maps_is_unresolved_when_a_source_was_not_read():
    # md5 indicators have no field on a network source: not askable when every source was read, unresolved when one
    # was not (it may map such a field)
    kb, _o, sink, _es = setup({"net-a": net_docs()})
    kb.indicators(K.load_known_bad(), IndicatorSet([ind("ind.h", "md5", "0" * 32)]), list)
    r = sink.run("ioc.indicator_match/md5", "*")
    assert r.state == "not_askable" and "no source of this hunt maps" in r.reason
    kb, _o, sink, _es = setup({"net-a": net_docs(), "host-x": []}, contracts={"net-a": contract("net-a")})
    kb.indicators(K.load_known_bad(), IndicatorSet([ind("ind.h", "md5", "0" * 32)]), list)
    r = sink.run("ioc.indicator_match/md5", "*")
    assert r.state == "unresolved" and "1 source(s) could not be read at orient" in r.reason


def test_program_names_match_by_basename_on_host_sources():
    docs = [{"_id": f"p{i}", "@timestamp": T(i), "host.name": "h1", "process.executable": path}
            for i, path in enumerate(["/tmp/LinPEAS.sh", "/usr/bin/linpeas.sh.bak", "C:\\t\\linpeas.sh", "/bin/ls"])]
    kb, _o, sink, _es = setup({"host-a": docs}, {"host-a": contract("host-a", role="host", os_family="linux")})
    kb.indicators(K.load_known_bad(), IndicatorSet([ind("ind.tool.linpeas", "program_name", "linpeas.sh",
                                                        lane="high")]), list)
    e = sink.entries["ioc.indicator_match/program_name|host-a|indicator|ind.tool.linpeas"]
    assert sorted(r.key["process.executable"] for r in e.rows) == ["/tmp/LinPEAS.sh", "C:\\t\\linpeas.sh"]
    assert e.lane == "lead" and e.strong and any("high lane" in n for n in e.notes)


def timed_out_body():
    return {"timed_out": True, "_shards": {"failed": 0}, "hits": {"total": {"value": 0, "relation": "eq"}}}


def test_a_failed_indicator_lookup_on_one_field_keeps_what_the_other_fields_matched():
    docs = [{"_id": f"p{i}", "@timestamp": T(i), "host.name": "h1", "process.name": "linpeas.sh",
             "process.executable": "/tmp/linpeas.sh"} for i in range(3)]
    lists = IndicatorSet([ind("ind.tool.linpeas", "program_name", "linpeas.sh", lane="high")])
    kb, _o, sink, es = setup({"host-a": docs}, {"host-a": contract("host-a", role="host", os_family="linux")})
    kb.indicators(K.load_known_bad(), lists, list)
    whole = sink.run("ioc.indicator_match/program_name", "host-a")
    assert whole.state == "rows_judged" and whole.n == 6
    # the lookup on one of the two fields times out: the other field's matches are still an entry
    kb, _o, sink, es = setup({"host-a": docs}, {"host-a": contract("host-a", role="host", os_family="linux")})
    es.fail = lambda kind, target, body: timed_out_body() if "process.executable" in str(body) else None
    kb.indicators(K.load_known_bad(), lists, list)
    r = sink.run("ioc.indicator_match/program_name", "host-a")
    assert r.state == "unresolved" and r.n == 3 and r.reason.startswith("3 records matched, and a lookup failed")
    e = sink.entries["ioc.indicator_match/program_name|host-a|indicator|ind.tool.linpeas"]
    assert [row.key for row in e.rows] == [{"process.name": "linpeas.sh"}] and e.rows[0].count == 3


def test_alerts_are_listed_when_the_count_of_alerts_without_a_signature_cannot_be_read():
    docs = [alert(i, 100, 3) for i in range(4)] + [alert(10 + i, 200, 1) for i in range(2)]
    kb, o, sink, es = setup({"net-a": docs})
    es.fail = lambda kind, target, body: (timed_out_body() if "must_not" in str(body) and "aggs" not in body
                                          else None)
    kb.alerts(K.load_known_bad(), o, list)
    run = sink.run("net.suricata_alert_stack/alerts/eve-typed", "net-a")
    assert run.state == "rows_judged" and run.n == 6 and run.u is None
    assert any(s.get("step") == "unjudgeable" for s in run.steps)
    assert alert_entry(sink, "100").n == 4 and alert_entry(sink, "200").n == 2


def test_an_alert_stack_refused_after_alerts_were_counted_is_unresolved_with_its_count():
    from romulus.errors import SourceError
    docs = [alert(i, 100, 3) for i in range(4)] + [alert(10 + i, 200, 1) for i in range(2)]
    kb, o, sink, es = setup({"net-a": docs})

    def fail(kind, target, body):
        if "composite" in str(body):
            raise SourceError("HTTP 400 secret-value", status=400)
    es.fail = fail
    kb.alerts(K.load_known_bad(), o, list)
    run = sink.run("net.suricata_alert_stack/alerts/eve-typed", "net-a")
    assert run.state == "unresolved" and run.n == 6 and run.reason.startswith("6 records matched")
    assert "secret-value" not in run.reason


def alert_entry(sink, sig):
    """The one alert entry of a signature id (its key also digests the signature text and severity)."""
    found = [e for k, e in sink.entries.items() if e.kind == "alert" and k.split("|")[3] == sig]
    assert len(found) == 1, sorted(sink.entries)
    return found[0]


def alert(i, sig, sev, src="10.0.0.1", dst="10.0.0.2"):
    return {"_id": f"a{i}", "@timestamp": T(i % 60), "event.dataset": "suricata.eve",
            "suricata.eve.event_type": "alert", "suricata.eve.alert.signature_id": sig,
            "suricata.eve.alert.signature": f"SIG {sig}", "event.severity": sev, "source.ip": src,
            "destination.ip": dst}


def test_alert_stacks_rare_and_severe_first_with_pairs(monkeypatch):
    docs = [alert(i, 100, 3, dst=f"10.0.1.{i}") for i in range(40)]           # common, low severity
    docs += [alert(100 + i, 200, 1, dst=f"10.0.2.{i % 3}") for i in range(30)]  # severe
    docs += [alert(200 + i, 300, 2) for i in range(2)]                          # rare
    kb, o, sink, _es = setup({"net-a": docs})
    kb.alerts(K.load_known_bad(), o, list)
    run = sink.run("net.suricata_alert_stack/alerts/eve-typed", "net-a")
    assert run.state == "rows_judged" and run.n == 72 and run.u == 0
    order = [x[1].split("|")[3] for x in sink.order if x[0] == "entry"]
    assert order == ["200", "300", "100"]
    severe = alert_entry(sink, "200")
    assert severe.severity == "high" and severe.n == 30 and severe.strong and len(severe.rows) == 1 + 3
    assert severe.title.endswith("SIG 200") and "ip" in severe.entities
    rare = alert_entry(sink, "300")
    assert rare.severity == "medium" and len(rare.rows) == 2
    common = alert_entry(sink, "100")
    assert common.severity == "low" and len(common.rows) == 1 and common.rows[0].count == 40


def test_signatures_past_the_row_limit_are_one_broad_entry(monkeypatch):
    monkeypatch.setattr(budget, "ROW_ANSWER", 2)
    docs = [alert(i, 1000 + i % 5, 3) for i in range(25)]
    kb, o, sink, _es = setup({"net-a": docs})
    kb.alerts(K.load_known_bad(), o, list)
    kinds = sorted(e.kind for e in sink.entries.values())
    assert kinds == ["alert", "alert", "broad"]
    broad = sink.entries["net.suricata_alert_stack/alerts/eve-typed|net-a|broad"]
    assert broad.n == 15 and broad.rows_total == 3 and not broad.complete


def test_a_cap_makes_known_bad_not_asked():
    kb, o, sink, _es = setup({"net-a": [alert(1, 5, 1)]})
    kb.alerts(K.load_known_bad(), o, lambda: ["records fetched"])
    r = sink.run("net.suricata_alert_stack/alerts/eve-typed", "net-a")
    assert r.state == "not_asked" and "records fetched" in r.reason


@pytest.mark.parametrize("form,record,value,expected", [
    ("ip", "10.0.0.1", "10.0.0.1", True), ("ip", "::ffff:10.0.0.1", "10.0.0.1", False),
    ("cidr", "10.1.2.3", "10.0.0.0/8", True), ("domain", "x.EVIL.com.", "evil.com", True),
    ("domain", "notevil.com", "evil.com", False), ("basename", "C:\\a\\Tool.EXE", "tool.exe", True),
    ("exact_ci", "ABC", "abc", True),
])
def test_matching_mirrors_the_indicator_rule(form, record, value, expected):
    assert K._matches(form, "x", record, value) is expected
