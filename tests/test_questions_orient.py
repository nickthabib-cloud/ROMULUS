"""Orient: sources, coverage and gaps, history, canaries, and which question variants are askable where."""
import pytest

from romulus.questions import budget
from romulus.questions.catalog import load_catalog
from romulus.questions.orient import Orienter
from romulus.questions.reader import Reader
from tests.questions_fake import TIMED_OUT, WINDOW, FakeES, T, contract, fault, sent


def flows(n, index_shape="typed", start=0, **extra):
    out = []
    for i in range(n):
        d = {"_id": f"{index_shape}-{start + i}", "@timestamp": T((start + i) % 60, hour=10),
             "source.ip": "10.0.0.1", "destination.ip": f"10.0.1.{i % 250}", "destination.port": 445,
             "network.transport": "tcp"}
        if index_shape == "typed":
            d.update({"event.dataset": "suricata.eve", "suricata.eve.event_type": "flow"})
        d.update(extra)
        out.append(d)
    return out


def orient(docs_by_index, contracts=None, questions=None, fail=None, text_fields=()):
    es = FakeES(docs_by_index, fail=fail, text_fields=text_fields)
    contracts = contracts or {t: contract(t) for t in docs_by_index}
    o = Orienter(Reader(es, budget.HuntBudget()), es, *WINDOW)
    o.sources(list(docs_by_index), contracts)
    o.plan(questions if questions is not None else load_catalog().ordered())
    return o.o, es


def test_sources_coverage_gaps_history_and_hosts():
    docs = flows(30)
    docs += [dict(d, _id=d["_id"] + "h", **{"@timestamp": T(5, hour=9)}) for d in flows(3)]   # history
    o, _es = orient({"net-a": docs})
    s = o.sources["net-a"]
    assert s.records == 30 and s.history and s.history_records == 3
    assert s.first.hour == 10 and s.last.hour == 10
    assert s.gaps_total >= 1 and s.gaps[0][0].hour >= 10       # nothing after the first hour
    assert s.host_field == "source.ip" and s.hosts == 1 and s.top_hosts == ["10.0.0.1"]
    summary = o.summary()
    assert summary["sources"][0]["history_before_window"] is True and summary["sources"][0]["gaps_total"] >= 1


def test_daily_indices_of_one_shape_are_one_part():
    arkime = lambda day, n: [{"_id": f"s{day}-{i}", "firstPacket": T(i % 60, hour=10 + day), "source.ip": "10.0.0.1",
                              "destination.ip": f"10.0.2.{i}", "destination.port": 22, "ipProtocol": 6}
                             for i in range(n)]
    docs = {"sess-1": arkime(0, 5), "sess-2": arkime(1, 5)}
    contracts = {t: contract(t, time_field="firstPacket") for t in docs}
    o, _es = orient(docs, contracts)
    parts = o.parts["net.horizontal_sweep/strong-tcp"]
    assert [p.target for p in parts] == ["sess-1,sess-2"] and parts[0].variant.name == "arkime"
    assert parts[0].parts == 1


def test_parts_count_every_source_shape_of_the_rule():
    arkime = [{"_id": f"s{i}", "firstPacket": T(i), "source.ip": "10.0.0.1", "destination.ip": f"10.0.2.{i}",
               "destination.port": 22, "ipProtocol": 6} for i in range(5)]
    docs = {"net-a": flows(5), "sess-1": arkime}
    contracts = {"net-a": contract("net-a"), "sess-1": contract("sess-1", time_field="firstPacket")}
    o, _es = orient(docs, contracts)
    parts = o.parts["net.horizontal_sweep/strong-tcp"]
    assert sorted(p.variant.name for p in parts) == ["arkime", "eve-typed"] and all(p.parts == 2 for p in parts)


def test_a_failed_canary_makes_the_variant_not_askable_with_its_reason():
    dns = [{"_id": f"d{i}", "@timestamp": T(i), "event.dataset": "suricata.eve", "suricata.eve.event_type": "dns",
            "source.ip": "10.0.0.1", "dns.response_code": "NXDOMAIN", "dns.type": "answer"} for i in range(5)]

    def wildcard_broken(kind, target, body):
        text = str(body.get("query"))
        if kind == "search" and "'wildcard': {'dns.response_code'" in text:
            return {"timed_out": False, "_shards": {"failed": 0}, "hits": {"total": {"value": 0, "relation": "eq"}}}
        return None
    o, _es = orient({"net-a": dns}, fail=wildcard_broken)
    runs = [r for r in o.not_askable if r.question_id.startswith("net.dns_nxdomain_burst/view/")]
    assert runs and all(r.state == "not_askable" and "wildcard canary on dns.response_code" in r.reason
                        for r in runs)
    assert not o.parts["net.dns_nxdomain_burst/view"]


def test_a_tokenless_text_field_has_no_values_not_a_failed_canary():
    docs = [{"_id": f"m{i}", "@timestamp": T(i), "message": "-"} for i in range(3)]
    es = FakeES({"h": docs}, text_fields=("message",))
    o = Orienter(Reader(es, budget.HuntBudget()), es, *WINDOW)
    o.sources(["h"], {"h": contract("h", role="host", os_family="linux")})
    assert o.canary(o.o.sources["h"], "wildcard", "message") == "no_values (no tokens)"
    docs = [{"_id": f"m{i}", "@timestamp": T(i), "message": "session opened for user root"} for i in range(3)]
    es = FakeES({"h": docs}, text_fields=("message",))
    o = Orienter(Reader(es, budget.HuntBudget()), es, *WINDOW)
    o.sources(["h"], {"h": contract("h", role="host", os_family="linux")})
    assert o.canary(o.o.sources["h"], "wildcard", "message").startswith("pass")
    assert o.canary(o.o.sources["h"], "match_phrase", "message") == "pass"


def test_missing_fields_and_absent_shapes():
    docs = flows(5)
    for d in docs:
        d.pop("network.transport")
    o, _es = orient({"net-a": docs})
    reasons = {r.question_id: r.reason for r in o.not_askable}
    assert "network.transport" in reasons["net.horizontal_sweep/strong-tcp/eve-typed"]
    # a question none of whose shapes is in the hunt is listed once, for every source
    star = [r for r in o.not_askable if r.target == "*" and r.question_id == "net.arkime_ssh_reverse_shell_tag/ask"]
    assert len(star) == 1 and "no source of this hunt holds records" in star[0].reason


def test_a_source_that_cannot_be_read_is_recorded(monkeypatch):
    monkeypatch.setenv("ROMULUS_PROTECTED_INDEX_PATTERNS", "vault-*")

    class Broken(FakeES):
        def field_caps(self, target):
            raise RuntimeError("down")

        def resolve(self, target):
            return ["vault-2024"] if target == "alias-x" else [target]
    es = Broken({"net-a": flows(3), "alias-x": flows(2)})
    o = Orienter(Reader(es, budget.HuntBudget()), es, *WINDOW)
    o.sources(["net-a", "vault-h", "alias-x"], {t: contract(t) for t in ("net-a", "vault-h", "alias-x")})
    assert "field capabilities unavailable" in o.o.sources["net-a"].error
    assert o.o.sources["vault-h"].error.startswith("refused")
    # an allowed name that resolves to a protected index is refused too
    assert "resolves to a protected index" in o.o.sources["alias-x"].error


def test_a_protected_source_without_a_contract_is_refused_and_counts_as_unread(monkeypatch):
    monkeypatch.setenv("ROMULUS_PROTECTED_INDEX_PATTERNS", "vault-*")
    es = FakeES({"net-a": flows(5), "vault-h": flows(3)})
    o = Orienter(Reader(es, budget.HuntBudget()), es, *WINDOW)
    o.sources(["net-a", "vault-h", "net-b"], {"net-a": contract("net-a")})
    assert o.o.sources["vault-h"].error.startswith("refused: the target matches a protected index pattern")
    assert o.o.sources["net-b"].error == "no source contract"
    assert not any("vault" in (t or "") for _k, t, _b in es.log)
    o.plan(load_catalog().ordered())
    # the sweep is one of two sources' worth: the source that failed may hold its records too; the protected
    # source is outside what the hunt reads and takes no share of the threshold
    assert [p.parts for p in o.o.parts["net.horizontal_sweep/strong-tcp"]] == [2]
    star = [r for r in o.o.not_askable if r.target == "*" and r.question_id == "net.arkime_ssh_reverse_shell_tag/ask"]
    assert len(star) == 1 and star[0].state == "unresolved" and "2 source(s) could not be read" in star[0].reason


# ---- a canary that could not run is not a failed form ----------------------------------------------------------------
def dns_answers(n=5):
    return [{"_id": f"d{i}", "@timestamp": T(i), "event.dataset": "suricata.eve", "suricata.eve.event_type": "dns",
             "source.ip": "10.0.0.1", "dns.response_code": "NXDOMAIN", "dns.type": "answer"} for i in range(n)]


WILDCARD_CANARY = '"wildcard": {"dns.response_code"'
IGNORED_CANARY = '{"exists": {"field": "_ignored"}}'


@pytest.mark.parametrize("outcome, state, said", [
    (TIMED_OUT, "unresolved", "wildcard canary on dns.response_code could not run: timed out"),
    (429, "unresolved", "wildcard canary on dns.response_code could not run: request failed (HTTP 429)"),
    (400, "not_askable", "wildcard canary on dns.response_code: fail: the cluster refused the query form (400)"),
])
def test_a_field_canary_that_could_not_run_is_unresolved_and_a_refused_form_stays_not_askable(outcome, state, said):
    o, es = orient({"net-a": dns_answers()}, fail=fault(WILDCARD_CANARY, outcome))
    runs = [r for r in o.not_askable if r.question_id.startswith("net.dns_nxdomain_burst/view/")]
    assert [(r.target, r.state, r.reason) for r in runs] == [("net-a", state, said)]
    # not asked either way: its zero is never reported
    assert not o.parts["net.dns_nxdomain_burst/view"]
    canaries = o.summary()["canaries"]["net-a"]
    could_not_run = state == "unresolved"
    assert canaries["unread"] == (1 if could_not_run else 0) and canaries["fail_total"] == (0 if could_not_run else 1)
    assert canaries["pass"] == 0 and canaries["ignored_field"] in (None, "pass")
    # the result is kept for the source and form: the canary is sent once, not once per variant
    assert sent(es, WILDCARD_CANARY) == 1
    assert o.sources["net-a"].canaries[("wildcard", "dns.response_code")].startswith(
        "unread: " if could_not_run else "fail: ")


@pytest.mark.parametrize("outcome, state, said", [
    (TIMED_OUT, "unresolved", "_ignored canary could not run: timed out"),
    (400, "not_askable", "_ignored canary: fail: the cluster refused the query form (400)"),
])
def test_the_unindexed_values_canary_that_could_not_run_is_unresolved_for_every_variant_that_needs_it(outcome, state,
                                                                                                      said):
    o, es = orient({"net-a": flows(5)}, fail=fault(IGNORED_CANARY, outcome))
    needing = [r for r in o.not_askable if r.target == "net-a" and "_ignored canary" in (r.reason or "")]
    assert len(needing) > 3 and all((r.state, r.reason) == (state, said) for r in needing)
    assert "net.horizontal_sweep/strong-tcp/eve-typed" in {r.question_id for r in needing}
    assert not o.parts["net.horizontal_sweep/strong-tcp"]
    canaries = o.summary()["canaries"]["net-a"]
    assert canaries["unread"] == (1 if state == "unresolved" else 0)
    assert canaries["ignored_field"] == ("unread: timed out" if state == "unresolved" else
                                         "fail: the cluster refused the query form (400)")
    assert canaries["fail_total"] == 0                # the field canaries' tally only, as before
    assert sent(es, IGNORED_CANARY) == 1
    # a variant that needs no such field is asked as before
    plain, _es = orient({"net-a": flows(5)})
    assert o.parts.keys() == plain.parts.keys()
    assert sum(map(len, plain.parts.values())) - sum(map(len, o.parts.values())) == len(needing)


def test_a_source_without_records_in_the_window_is_not_unresolved():
    before = [dict(d, **{"@timestamp": T(5, hour=9)}) for d in flows(3)]
    o, es = orient({"net-a": before}, fail=fault(IGNORED_CANARY, TIMED_OUT))
    assert o.sources["net-a"].records == 0 and o.sources["net-a"].error is None
    assert o.not_askable and all(r.state == "not_askable" and r.target == "*" for r in o.not_askable)
    assert sent(es, IGNORED_CANARY) == 0 and o.summary()["canaries"]["net-a"]["unread"] == 0


def test_a_text_field_whose_known_value_could_not_be_read_is_unread_only_when_no_token_is_found():
    from types import SimpleNamespace

    def source(message, fail=None, **more):
        docs = [{"_id": f"m{i}", "@timestamp": T(i), "message": message, "message.keyword": message, **more}
                for i in range(3)]
        es = FakeES({"h": docs}, text_fields=("message", "note"), fail=fail)
        o = Orienter(Reader(es, budget.HuntBudget()), es, *WINDOW)
        o.sources(["h"], {"h": contract("h", role="host", os_family="linux")})
        return o, o.o.sources["h"]
    twin_down = fault("message.keyword", TIMED_OUT, part="aggs")
    phrase = SimpleNamespace(cls=None, ask={"match_phrase": {"message": "alpha"}}, required_fields=())
    o, s = source("alpha beta")
    assert o.canary(s, "match_phrase", "message") == "pass"           # found by the words of its keyword twin
    o, s = source("alpha beta", twin_down)
    assert o.canary(s, "match_phrase", "message") == "unread: the field's known value could not be read (timed out)"
    assert o.canary(s, "wildcard", "message").startswith("unread: ")
    assert o.form_problems(s, phrase) == ([], [
        "match_phrase canary on message could not run: the field's known value could not be read (timed out)"])
    o, s = source("session alpha", twin_down)                         # a common word is found without the twin
    assert o.canary(s, "match_phrase", "message") == "pass"
    assert o.canary(s, "wildcard", "message").startswith("pass")
    # another text field of the source proves the phrase form: the field is unverified, as when no token is found
    o, s = source("alpha beta", twin_down, note="session opened")
    assert o.canary(s, "match_phrase", "note") == "pass"
    assert o.form_problems(s, phrase) == ([], [])
    # the phrase count itself could not run: never dropped
    o, s = source("alpha beta", fault('"match_phrase": {"message"', TIMED_OUT), note="session opened")
    assert o.canary(s, "match_phrase", "note") == "pass"
    assert o.form_problems(s, phrase) == ([], ["match_phrase canary on message could not run: timed out"])
