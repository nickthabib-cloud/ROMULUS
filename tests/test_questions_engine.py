"""The whole run: run_questions' summary, per-hunt caps, stops, views, and the order and bounds of what reaches the
sink, on a hunt with an EVE flow index and Arkime daily session indices."""
import json

import pytest

from romulus.questions import budget
from romulus.questions.engine import run_questions
from romulus.sources.models import Window
from tests.questions_fake import WINDOW, FakeES, Sink, T, contract

W = Window(start=WINDOW[0], end=WINDOW[1])


def hunt_docs():
    eve, n = [], 0

    def flow(t, src, dst, port, proto="tcp"):
        nonlocal n
        n += 1
        return {"_id": f"SENTINEL_e{n}", "@timestamp": t, "event.dataset": "suricata.eve",
                "suricata.eve.event_type": "flow", "source.ip": src, "destination.ip": dst,
                "destination.port": port, "network.transport": proto, "destination.packets": 0}
    eve += [flow(T(5, i % 60), "10.0.0.5", f"10.1.{i // 200}.{i % 200}", 445) for i in range(300)]
    eve += [flow(T(10 + i % 200), f"10.0.2.{i % 7}", "10.0.0.1", 443) for i in range(700)]
    eve += [{"_id": f"SENTINEL_a{i}", "@timestamp": T(30, i), "event.dataset": "suricata.eve",
             "suricata.eve.event_type": "alert", "suricata.eve.alert.signature_id": 7,
             "suricata.eve.alert.signature": "ET SCAN", "event.severity": 1, "source.ip": "10.0.0.5",
             "destination.ip": "10.1.0.1"} for i in range(3)]
    ark = {}
    for day, hour in ((1, 11), (2, 13)):
        ark[f"sess-{day}"] = [{"_id": f"SENTINEL_s{day}-{i}", "firstPacket": T(i % 60, hour=hour),
                               "source.ip": "10.0.0.5", "destination.ip": f"10.1.0.{i}", "destination.port": 445,
                               "ipProtocol": 6, "destination.packets": 0} for i in range(40)]
    docs = {"net-eve": eve, **ark}
    contracts = {"net-eve": contract("net-eve"), **{t: contract(t, time_field="firstPacket") for t in ark}}
    return docs, contracts


def run(**kw):
    docs, contracts = hunt_docs()
    es = FakeES(docs)
    sink = Sink()
    summary = run_questions(es, {"indicator_lists": {"applied": [{"id": "x"}]}}, list(docs), contracts, W, sink,
                            **kw)
    return summary, sink, es


def test_summary_totals_by_source_and_family():
    summary, sink, _es = run()
    assert summary["engine"]["name"] == "questions" and not summary["partial"] and summary["caps_reached"] == []
    assert set(summary["per_family"]) >= {"network", "alert", "indicator", "mention"}
    assert set(summary["per_target"]) >= {"net-eve", "sess-1,sess-2", "*"}
    totals = summary["totals"]
    assert totals["requests"] == sum(c["requests"] for c in summary["per_target"].values())
    assert summary["questions"] == len(sink.runs) and sum(summary["states"].values()) == len(sink.runs)
    assert summary["hunt_use"]["records_fetched"] <= budget.HUNT_FETCH
    assert summary["requests"] >= totals["requests"]
    assert sink.orients and sink.orients[0]["sources"][0]["target"] == "net-eve"
    json.dumps(summary)       # the summary is plain data (the audit record stores it)
    imported = sink.run("ioc.indicator_match/imported-lists", "*")
    assert imported.state == "unresolved"
    assert imported.reason.startswith("imported indicator lists pinned by the hunt were not read: ")


def test_the_sweep_is_one_question_over_both_sensors_and_the_daily_indices():
    _summary, sink, _es = run()
    eve = sink.run("net.horizontal_sweep/strong-tcp/eve-typed", "net-eve")
    ark = sink.run("net.horizontal_sweep/strong-tcp/arkime", "sess-1,sess-2")
    assert eve.state == "rows_judged"
    # each sensor alone holds 300 and 80 destinations; asked at ceil(0.95 x 32) as one of two sources
    assert any(s.get("asked_at") == 31 for s in eve.steps)
    assert ark.state == "small" and ark.n == 80       # both days' sessions, within the fetch ceiling
    entry = sink.entries["net.horizontal_sweep/strong-tcp/arkime|sess-1,sess-2|answer"]
    assert entry.rows[0].count == 80 and entry.n_cited == 80


def test_order_known_bad_then_strong_then_the_rest_then_mentions():
    _summary, sink, _es = run()
    ids = [x[1] for x in sink.order if x[0] == "run"]
    first_alert = ids.index("net.suricata_alert_stack/alerts/eve-typed")
    first_strong = ids.index("net.horizontal_sweep/strong-tcp/arkime")
    first_lead = ids.index("net.horizontal_sweep/view/eve-typed")
    assert first_alert < first_strong < first_lead
    assert ids.index("mention/all") > first_lead


def test_every_entry_is_bounded_and_carries_no_engine_fault():
    _summary, sink, _es = run()
    for e in sink.entries.values():
        assert e.lane == "lead" and len(e.rows) <= budget.ROW_ANSWER
        assert all(len(r.exemplars) <= budget.EXEMPLARS for r in e.rows)
        assert e.n_cited == len(sink.locs.get(e.key, []))
    assert not any("engine error" in (r.reason or "") for r in sink.runs)
    steps = json.dumps([r.steps for r in sink.runs], default=str)
    assert "SENTINEL" not in steps


def test_views_rows_reproduce():
    _summary, sink, es = run()
    views = {(v.view_id, v.target): v for v in sink.views}
    talkers = views[("view.talkers/eve-typed", "net-eve")]
    assert talkers.rows and len(talkers.rows) <= budget.ROW_ANSWER and not talkers.partial
    for v in sink.views:
        for row in v.rows[:5]:
            n = es.search(v.target, {"size": 0, "track_total_hits": True, "timeout": budget.TIMEOUT,
                                     "query": row.query})["hits"]["total"]["value"]
            assert n == row.count
    fan = views[("view.fanout/arkime", "sess-1,sess-2")]
    assert fan.rows[0].measure["value"] == 40


def test_a_hunt_cap_leaves_the_rest_not_asked_and_the_run_partial(monkeypatch):
    monkeypatch.setattr(budget, "HUNT_QUESTIONS", 3)
    summary, sink, _es = run()
    assert summary["partial"] and "questions" in summary["caps_reached"]
    not_asked = [r for r in sink.runs if r.state == "not_asked" and "hunt cap reached" in (r.reason or "")]
    assert not_asked and all(r.target != "*" for r in not_asked)


def test_a_stop_ends_the_run_at_a_safe_point():
    calls = []

    def stop():
        calls.append(1)
        return "analyst stop" if len(calls) > 3 else None
    summary, sink, _es = run(stop_check=stop)
    assert summary["stopped"] == "analyst stop" and summary["partial"]
    assert any(r.state == "not_asked" and "stopped" in (r.reason or "") for r in sink.runs)


def test_protected_targets_are_never_read(monkeypatch):
    monkeypatch.setenv("ROMULUS_PROTECTED_INDEX_PATTERNS", "vault-*")
    docs, contracts = hunt_docs()
    docs["vault-net-1"] = docs["net-eve"][:5]
    contracts["vault-net-1"] = contract("vault-net-1")
    es = FakeES(docs)
    sink = Sink()
    summary = run_questions(es, {}, list(docs), contracts, W, sink)
    assert summary["orient"]["sources"] == 4
    assert not any("vault" in (t or "") for _k, t, _b in es.log)
    refused = sink.run("orient", "vault-net-1")
    # a source the hunt named and did not read: unresolved (the hunt is partial), never a question for later
    assert refused.state == "unresolved"
    assert refused.reason == "the source was not read: the target matches a protected index pattern the engine "                              "never reads"
    assert sink.orients[0]["refused_targets"] == ["vault-net-1"]


def test_a_protected_source_is_an_unread_source_not_an_absent_one(monkeypatch):
    plain, plain_sink, _es = run()
    monkeypatch.setenv("ROMULUS_PROTECTED_INDEX_PATTERNS", "vault-*")
    docs, contracts = hunt_docs()
    docs["vault-net-1"] = docs["net-eve"][:5]
    es = FakeES(docs)
    sink = Sink()
    # the hunt holds no contract for a source it did not profile
    summary = run_questions(es, {"indicator_lists": {"applied": [{"id": "x"}]}}, list(docs), contracts, W, sink)
    assert not any("vault" in (t or "") for _k, t, _b in es.log)
    assert "protected index pattern" in sink.run("orient", "vault-net-1").reason
    assert [s["error"] for s in sink.orients[0]["sources"] if s["target"] == "vault-net-1"] == [
        "refused: the target matches a protected index pattern the engine never reads"]
    # a question none of whose shapes is in a source that was read: the unread source may hold them
    assert not any("no source of this hunt holds records" in (r.reason or "") for r in sink.runs)
    absent = sink.run("net.external_rdp/ask", "*")
    assert absent.state == "unresolved" and "1 source(s) could not be read" in absent.reason
    assert plain_sink.run("net.external_rdp/ask", "*").state == "not_askable"
    # the sources that were read are asked the same questions, and answer them the same way
    asked = lambda s: {(r.question_id, r.target, r.state) for r in s.runs if r.target not in ("*", "vault-net-1")}
    assert asked(sink) == asked(plain_sink)
    # catalog deferrals stay questions for later
    later = lambda s: {(r.question_id, r.reason) for r in s.runs if r.state == "not_asked"}
    assert later(sink) == later(plain_sink) and later(sink)
    assert summary["states"]["unresolved"] > plain["states"].get("unresolved", 0)


def test_a_hunt_whose_every_source_is_protected_sends_no_request(monkeypatch):
    monkeypatch.setenv("ROMULUS_PROTECTED_INDEX_PATTERNS", "vault-*")
    docs = {"vault-a": hunt_docs()[0]["net-eve"][:5], "vault-b": hunt_docs()[0]["net-eve"][5:9]}
    es = FakeES(docs)
    sink = Sink()
    run_questions(es, {}, list(docs), {}, W, sink)
    assert es.log == [] and not sink.entries
    assert [sink.run("orient", t).state for t in docs] == ["unresolved", "unresolved"]
    assert not any(r.state == "not_askable" and r.question_id.startswith("net.") for r in sink.runs)


def test_a_source_left_out_when_the_hunt_was_created_stays_unread_when_its_pattern_is_gone():
    docs, contracts = hunt_docs()
    docs["vault-net-1"] = docs["net-eve"][:5]
    es = FakeES(docs)
    sink = Sink()
    run_questions(es, {"engine": {"name": "questions", "protected_targets": ["vault-net-1"]}}, list(docs),
                  contracts, W, sink)
    assert not any("vault" in (t or "") for _k, t, _b in es.log)
    left_out = sink.run("orient", "vault-net-1")
    assert left_out.state == "unresolved" and "when the hunt was created" in left_out.reason


def test_a_record_from_a_protected_index_is_refused(monkeypatch):
    from romulus.questions.reader import Reader
    monkeypatch.setenv("ROMULUS_PROTECTED_INDEX_PATTERNS", "vault-*")
    docs = {"vault-x": [{"_id": "1", "@timestamp": T(1), "a": 1}]}
    es = FakeES(docs)
    es.docs["logs-alias"] = docs["vault-x"]          # an alias whose records come from a protected index

    def via_alias(q, max_records, page_size=2000, **kw):
        yield [{"_index": "vault-x", "_id": "1", "_source": {}}], {"problems": [], "total": 1,
                                                                   "total_relation": "eq"}
    es.iterate = via_alias
    from romulus.questions.guard import GuardError
    with pytest.raises(GuardError):
        Reader(es, budget.HuntBudget()).fetch(None, contract("logs-alias"), "logs-alias", {"exists": {"field": "a"}}, 5)


def test_strong_flag_of_rules_not_asked():
    _summary, sink, _es = run()
    corr = [r for r in sink.runs if r.question_id == "corr.network_admin_logon/trigger/eve"]
    assert corr and corr[0].strong and corr[0].reason == "needs pivot questions"


def test_every_catalog_question_has_a_record():
    from romulus.questions.catalog import load_catalog
    _summary, sink, _es = run()
    ids = {r.question_id for r in sink.runs}
    for q in load_catalog().questions:
        names = {f"{q.id}/{v.name}" for v in q.variants}
        assert q.id in ids or ids & names, q.id


def test_a_timeout_in_one_class_count_is_that_variant_unresolved():
    docs, contracts = hunt_docs()

    def fail(kind, target, body):
        q = json.dumps(body.get("query"))
        if kind == "search" and target == "net-eve" and '"suricata.eve.event_type": "dns"' in q \
                and "aggs" not in body:
            return {"timed_out": True, "_shards": {"failed": 0}, "hits": {"total": {"value": 0, "relation": "eq"}}}
        return None
    es = FakeES(docs, fail=fail)
    sink = Sink()
    summary = run_questions(es, {}, list(docs), contracts, W, sink)
    r = sink.run("net.dns_nxdomain_burst/view/eve-typed", "net-eve")
    assert r.state == "unresolved" and "class count failed" in r.reason
    assert summary["questions"] == len(sink.runs)


def test_a_cluster_that_times_out_everything_still_returns_a_summary():
    docs, contracts = hunt_docs()

    def fail(kind, target, body):
        if kind == "search":
            return {"timed_out": True, "_shards": {"failed": 0}, "hits": {"total": {"value": 0, "relation": "eq"}}}
        return None
    es = FakeES(docs, fail=fail)
    sink = Sink()
    summary = run_questions(es, {}, list(docs), contracts, W, sink)
    assert not sink.entries
    orient_runs = [r for r in sink.runs if r.question_id == "orient"]
    assert len(orient_runs) == 3 and all(r.state == "unresolved" for r in orient_runs)
    stars = [r for r in sink.runs if r.target == "*" and r.question_id.startswith("net.")
             and r.reason and "could not be read" in r.reason]
    assert stars and all(r.state == "unresolved" for r in stars)
    assert summary["states"].get("small", 0) == 0


def test_a_time_bound_reaches_the_cluster_as_this_hunts_time():
    from datetime import timedelta
    docs, contracts = hunt_docs()
    for name in ("sess-1", "sess-2"):
        for i, d in enumerate(docs[name]):
            d.update({"cert.issuerCN": f"ca {i % 3}", "cert.notBefore": 1, "cert.notAfter": 2,
                      "cert.validSeconds": 86_400 * 400, "cert.validDays": 400})
    es = FakeES(docs)
    sink = Sink()
    run_questions(es, {"indicator_lists": {"applied": [{"id": "x"}]}}, list(docs), contracts, W, sink)
    tls = [r for r in sink.runs if r.question_id.startswith("net.tls_short_lived_or_new_certificate_outbound/")
           and r.target.startswith("sess-")]
    assert tls and all(r.state != "not_askable" and r.n is not None for r in tls), [(r.state, r.reason) for r in tls]
    bodies = json.dumps([entry[2] for entry in es.log], default=str)
    assert "window.start" not in bodies
    assert (W.start - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ") in bodies
