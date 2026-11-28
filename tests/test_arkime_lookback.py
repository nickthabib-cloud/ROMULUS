"""An Arkime session that began before the hunt window and ran into it is evaluated; one that began earlier than the
lookback is named as not evaluated; the window's own reads are unchanged by either."""
import json
from datetime import timedelta

from romulus.config import Settings
from romulus.hunt.packets import OVERLAP_LOOKBACK
from romulus.hunt.sweep import Sweep
from romulus.sources.es import ElasticClient
from romulus.sources.models import Window
from romulus.sources.profile import contract_from_types
from romulus.store.db import make_engine, migrate
from romulus.store.repo import Repo
from tests.test_arkime_sessions import INDEX, T0, session
from tests.throughput_fixture import ARKIME_TYPES, MiniES

WINDOW = Window(start=T0 - timedelta(hours=1), end=T0 + timedelta(hours=2))
CONTRACT = contract_from_types(INDEX, ARKIME_TYPES)
LONG = "net.long_external_connection"


def _in_window() -> list[dict]:
    """Short sessions inside the window, and a long channel that also began inside it."""
    return [session(f"w{i}", first=WINDOW.start + timedelta(minutes=7 * i), seconds=30, sport=40000 + i,
                    dst="10.1.1.5", dport=443, cid=f"1:w{i}=") for i in range(12)] + [
        session("in-long", first=WINDOW.start + timedelta(minutes=10), seconds=2 * 3600, sport=52000,
                dst="198.51.100.9", dport=8443, cid="1:inlong=")]


def _hunt(docs: list[dict], tmp_path, contract=CONTRACT):
    engine = make_engine(":memory:")
    migrate(engine)
    repo = Repo(engine)
    repo.create_hunt("h1", {"targets": [INDEX]}, "d", "t")
    es = MiniES({INDEX: docs}, {INDEX: contract.time_field})
    seen: list[dict] = []
    transport = es.transport()

    def recording(request):
        if request.content:
            seen.append(json.loads(request.content))
        return transport.handle_request(request)
    import httpx
    client = ElasticClient(Settings(es_url="http://es.invalid"), transport=httpx.MockTransport(recording))
    sweep = Sweep(repo, client, "h1", WINDOW, {INDEX: contract}, stage_dir=tmp_path)
    sweep.run_target(INDEX)
    sweep.finalize()
    return repo, sweep, seen


def _window_reads(seen: list[dict]) -> list[str]:
    """Every request that reads by firstPacket inside the window, with point-in-time ids removed."""
    out = []
    for body in seen:
        text = json.dumps({k: v for k, v in body.items() if k != "pit"}, sort_keys=True)
        if f'"gte": "{WINDOW.start.isoformat()}"' in text and '"firstPacket"' in text and '"lastPacket"' not in text:
            out.append(text)
    return out


def _window_cells(repo) -> list[tuple]:
    start = WINDOW.start.isoformat()
    return sorted((c["rule_id"], c["partition"], c["state"], c["matched"], c["evaluated"])
                  for c in repo.rule_cells("h1") if c["partition"].startswith(start))


def _findings(repo) -> list[tuple]:
    return sorted((c["rule_id"], c["claim"]) for c in repo.candidates("h1"))


def test_a_session_that_began_before_the_window_and_ran_into_it_is_evaluated(tmp_path):
    channel = session("pre-long", first=WINDOW.start - timedelta(minutes=5), seconds=3600, sport=51000,
                      dst="192.0.2.174", dport=4444, cid="1:prelong=")
    repo, sweep, _seen = _hunt([*_in_window(), channel], tmp_path)
    claims = [claim for rule, claim in _findings(repo) if rule == LONG]
    (claim,) = [claim for claim in claims if "192.0.2.174:4444" in claim]
    # the claim states which records the span covers, which now includes the earlier start
    assert "began up to 7 days before it and ran into it" in claim and "earlier part" in claim
    assert not sweep.partial_reasons


def test_the_window_reads_are_byte_identical_with_or_without_earlier_sessions(tmp_path):
    base_repo, base, base_seen = _hunt(_in_window(), tmp_path / "a")
    earlier = [session("pre-long", first=WINDOW.start - timedelta(minutes=5), seconds=3600, sport=51000,
                       dst="192.0.2.174", dport=4444, cid="1:prelong="),
               # ended before the window: never selected
               session("pre-short", first=WINDOW.start - timedelta(hours=3), seconds=60, sport=51001,
                       dst="192.0.2.175", dport=4444, cid="1:preshort=")]
    repo, sweep, seen = _hunt([*_in_window(), *earlier], tmp_path / "b")
    assert _window_reads(seen) == _window_reads(base_seen) and _window_reads(seen)
    assert _window_cells(repo) == _window_cells(base_repo) and _window_cells(repo)
    added = sorted(set(_findings(repo)) - set(_findings(base_repo)))
    assert set(_findings(base_repo)) <= set(_findings(repo))
    # only findings about the earlier session are added (the long-connection rules see it)
    assert LONG in {rule for rule, _claim in added} and all("192.0.2.174" in claim for _rule, claim in added)
    assert "pre-short" not in json.dumps([c["detail"] for c in repo.rule_cells("h1")])
    assert not sweep.partial_reasons and not base.partial_reasons


def test_a_session_older_than_the_lookback_that_ran_into_the_window_is_named(tmp_path):
    ancient = session("ancient", first=WINDOW.start - OVERLAP_LOOKBACK - timedelta(hours=1),
                      seconds=OVERLAP_LOOKBACK.total_seconds() + 7200, dst="192.0.2.180", cid="1:ancient=")
    repo, sweep, _seen = _hunt([*_in_window(), ancient], tmp_path)
    reasons = [r for r in sweep.partial_reasons if "more than 7 days before" in r]
    assert reasons == [(f"{INDEX}: 1 Arkime session document(s) began more than 7 days before the hunt window and "
                        "ran into it; they are not evaluated")]
    gaps = [c for c in repo.rule_cells("h1") if c["partition"].startswith("arkime-lookback:")]
    assert gaps and all(c["state"] == "evaluated_partial" for c in gaps)


def test_without_a_searchable_last_packet_the_earlier_sessions_are_named_as_not_evaluated(tmp_path):
    contract = contract_from_types(INDEX, {k: v for k, v in ARKIME_TYPES.items() if k != "lastPacket"}
                                   | {"lastPacket": "keyword"})
    assert not contract.supports("lastPacket", "gte")
    repo, sweep, _seen = _hunt(_in_window(), tmp_path, contract)
    assert any("lastPacket is not range-searchable" in r for r in sweep.partial_reasons)
    gaps = [c for c in repo.rule_cells("h1") if c["partition"].startswith("arkime-lookback:")]
    assert gaps and all(c["state"] == "evaluated_partial" for c in gaps)
    # only rules that read Arkime sessions carry the gap
    families = {pb.id: set(pb.families) for pb in sweep.pack}
    assert all("net_session" in families[c["rule_id"]] for c in gaps)
    assert any("net_session" not in fams for fams in families.values())


def test_the_whole_stack_with_baselines_takes_an_earlier_session_without_failing_or_losing_anything(tmp_path,
                                                                                                  monkeypatch):
    """The sweep, baselines, join, expansion and report over the throughput fixture, with and without one Arkime
    session that began before the window and ran into it: nothing fails, no reason is added, and the only findings
    added are about that session."""
    import copy

    from tests import throughput_fixture as tf
    tf.patched_sizes(monkeypatch)
    docs = tf.build(1)
    base = tf.run_stack(tmp_path / "base", docs=docs)
    extra = copy.deepcopy(docs[tf.ARKIME_TARGET][0])
    first = int(tf.WINDOW_START.timestamp() * 1000) - 10 * 60 * 1000
    extra["_id"] = "pre-window-channel"
    extra["_source"].update(firstPacket=first, lastPacket=first + 50 * 60 * 1000)
    extra["_source"]["destination"] = {**extra["_source"]["destination"], "ip": "203.0.113.77", "port": 4444}
    extra["_source"]["network"] = {"community_id": "1:prewindow="}
    more = {**docs, tf.ARKIME_TARGET: [*docs[tf.ARKIME_TARGET], extra]}
    plus = tf.run_stack(tmp_path / "plus", docs=more)
    assert not plus["stats"].get("rule_failures")

    def reasons(snapshot):
        return [row["detail"].get("partial_reasons") for row in snapshot["audit"]
                if row["action"] == "hunt.sweep_summary"]
    assert reasons(plus) == reasons(base)
    before = {(c["rule_id"], c["claim"]) for c in base["candidates"]}
    after = {(c["rule_id"], c["claim"]) for c in plus["candidates"]}
    assert before <= after
    added = after - before
    assert any(rule == LONG for rule, _claim in added)
    assert all("203.0.113.77" in claim for _rule, claim in added), added
