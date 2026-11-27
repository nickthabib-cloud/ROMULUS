"""Several local indicator lists naming the same value: every entry is matched and reported under its own indicator at
its own lane, whatever order the files load in, and each finding names the other lists that matched the value."""
from datetime import UTC, datetime

import pytest

from romulus.decide.policy import decide
from romulus.detect.indicators import IndicatorMatch, load_indicators
from romulus.evidence.typed import Outcome, RawRef, TypedEvent, fv

T = datetime(2026, 11, 9, 12, tzinfo=UTC)

THREAT = """schema_version: 1
indicators:
  - {id: threat.chisel, kind: program_name, values: [chisel], label: Chisel tunnel, severity: high, lane: high}
  - {id: threat.c2net, kind: cidr, values: ["203.0.113.0/24"], label: C2 range, severity: high, lane: high}
  - {id: threat.c2wide, kind: cidr, values: ["203.0.0.0/16"], label: hosting block, severity: medium, lane: lead}
  - {id: threat.dom, kind: domain, values: [evil.example], label: C2 domain, severity: high, lane: high}
  - {id: threat.ja3, kind: ja3, values: [deadbeef], label: implant client, severity: high, lane: high}
"""
SITE = """schema_version: 1
indicators:
  - {id: site.chisel, kind: program_name, values: [chisel], label: approved tunnel, severity: low, lane: context}
  - {id: site.gw, kind: ip, values: ["203.0.113.7"], label: partner gateway, severity: low, lane: context}
  - {id: site.dom, kind: domain, values: [cdn.evil.example], label: partner CDN, severity: low, lane: context}
  - {id: site.ja3, kind: ja3, values: [DEADBEEF], label: inventory client, severity: low, lane: context}
"""


def lists(tmp_path, threat_name, site_name):
    (tmp_path / threat_name).write_text(THREAT, encoding="utf-8")
    (tmp_path / site_name).write_text(SITE, encoding="utf-8")
    return IndicatorMatch(load_indicators(tmp_path))


def event(family, _id, **fields):
    return TypedEvent(id=_id, family=family, ts=T, host="app01", outcome=Outcome.success,
                      fields={k.replace("__", "."): fv(v, f"{_id}:{k}") for k, v in fields.items()},
                      raw=[RawRef(target="host", native_id=_id)], normalizer="fixture")


def run(rule, *events):
    try:
        rule.consume(list(events))
        return {m.group_key.split("|")[0]: m for m in rule.finalize()}
    finally:
        rule.close_spill()


# the threat list loads first in one order and last in the other: the file names must not decide the lane
ORDERS = [("a_threat.yaml", "z_site.yaml"), ("z_threat.yaml", "a_site.yaml")]


@pytest.mark.parametrize("threat_name, site_name", ORDERS)
def test_a_program_listed_high_by_one_list_and_context_by_another_is_reported_at_high(tmp_path, threat_name,
                                                                                    site_name):
    found = run(lists(tmp_path, threat_name, site_name),
                event("process_exec", "e1", process__executable="/tmp/chisel",
                      process__argv=["/tmp/chisel", "client", "203.0.113.7:443", "R:socks"]))
    assert set(found) == {"threat.chisel", "site.chisel"}
    high, site = found["threat.chisel"], found["site.chisel"]
    assert decide(high, "h1").lane == "high" and decide(site, "h1").lane == "context"
    assert "also matched by 1 other listed indicator(s)" in high.claim
    assert f"site.chisel (approved tunnel, list {site_name}, lane context)" in high.claim
    assert f"threat.chisel (Chisel tunnel, list {threat_name}, lane high)" in site.claim


@pytest.mark.parametrize("threat_name, site_name", ORDERS)
def test_an_exact_address_entry_never_hides_the_networks_that_contain_it(tmp_path, threat_name, site_name):
    found = run(lists(tmp_path, threat_name, site_name),
                event("net_flow", "n1", source__ip="10.0.0.5", destination__ip="203.0.113.7"))
    assert set(found) == {"site.gw", "threat.c2net", "threat.c2wide"}
    assert decide(found["threat.c2net"], "h1").lane == "high"
    assert "threat.c2net (C2 range" in found["site.gw"].claim and "threat.c2wide (hosting block" in \
        found["site.gw"].claim
    # an address inside only the wider network matches only it
    rule = lists(tmp_path, threat_name, site_name)
    assert set(run(rule, event("net_flow", "n2", source__ip="10.0.0.5", destination__ip="203.0.9.9"))) == \
        {"threat.c2wide"}


@pytest.mark.parametrize("threat_name, site_name", ORDERS)
def test_a_listed_subdomain_never_hides_its_listed_parent_domain(tmp_path, threat_name, site_name):
    found = run(lists(tmp_path, threat_name, site_name),
                event("dns_query", "d1", dns__question__name="x.cdn.evil.example"))
    assert set(found) == {"site.dom", "threat.dom"}
    assert decide(found["threat.dom"], "h1").lane == "high"


@pytest.mark.parametrize("threat_name, site_name", ORDERS)
def test_a_fingerprint_listed_twice_is_matched_for_both_lists(tmp_path, threat_name, site_name):
    found = run(lists(tmp_path, threat_name, site_name), event("tls_session", "t1", tls__ja3="DeadBeef"))
    assert set(found) == {"site.ja3", "threat.ja3"}
    assert decide(found["threat.ja3"], "h1").lane == "high"


def test_a_value_named_by_one_list_only_reads_as_before(tmp_path):
    found = run(lists(tmp_path, *ORDERS[0]), event("net_flow", "n3", source__ip="10.0.0.5",
                                                   destination__ip="203.0.113.9"))
    assert set(found) == {"threat.c2net", "threat.c2wide"}
    assert "also matched" in found["threat.c2net"].claim       # the containing wider network
    alone = run(lists(tmp_path, *ORDERS[0]), event("process_exec", "e9", process__executable="/usr/bin/hydra",
                                                    process__argv=["/usr/bin/hydra"]))
    assert alone == {}


def test_many_overlapping_values_across_two_lists_all_match(tmp_path):
    # synthetic volume: 2,000 names listed by both files at different lanes, each executed once
    names = [f"tool{i:04d}" for i in range(2000)]
    (tmp_path / "a.yaml").write_text("schema_version: 1\nindicators:\n  - {id: a.tools, kind: program_name, values: ["
                                     + ", ".join(names) + "], label: A, severity: high, lane: high}\n",
                                     encoding="utf-8")
    (tmp_path / "b.yaml").write_text("schema_version: 1\nindicators:\n  - {id: b.tools, kind: program_name, values: ["
                                     + ", ".join(names) + "], label: B, severity: low, lane: context}\n",
                                     encoding="utf-8")
    rule = IndicatorMatch(load_indicators(tmp_path))
    try:
        rule.consume([event("process_exec", f"e{i}", process__executable=f"/opt/{name}",
                            process__argv=[f"/opt/{name}"]) for i, name in enumerate(names)])
        out = rule.finalize()
    finally:
        rule.close_spill()
    by_indicator = {}
    for m in out:
        by_indicator.setdefault(m.group_key.split("|")[0], set()).add(m.group_key.split("|")[3])
    assert by_indicator == {"a.tools": set(names), "b.tools": set(names)}
    assert all(m.proposed_lane == "high" for m in out if m.group_key.startswith("a.tools|"))
