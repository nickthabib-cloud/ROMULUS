"""A target of relayed syslog lines is profiled, selected and inventoried by its envelope: role, hosts, programs.

The source here is an in-memory index that evaluates the very queries and aggregations the preflight sends, over the
dynamic mapping Elasticsearch builds for the envelope (every string a text field with a keyword subfield). All records
are synthetic.
"""
from __future__ import annotations

import copy
from datetime import timedelta
from types import SimpleNamespace

import pytest

from romulus.config import Settings
from romulus.detect.netdef import SiteNetworks
from romulus.doctor import check_linux_text_sources, relay_inventory_text
from romulus.errors import SourceError
from romulus.evidence.linux_catalog import LINUX_LOGICAL_DATASETS
from romulus.evidence.syslog_relay import RELAY_ALERT_NORMALIZER, is_relay_syslog
from romulus.hunt import sweep as sw
from romulus.hunt.site_networks import check_host_addresses
from romulus.sources.compile import _pred
from romulus.sources.models import Predicate
from romulus.sources.profile import (
    RELAY_PROGRAM_LIMIT,
    build_profile,
    contract_from_types,
    flatten_mapping,
    relay_mapping,
    relay_query,
)
from tests import relay_syslog_fixtures as rf
from tests import throughput_fixture as tf


class TinyIndex:
    """An in-memory source for the preflight: a mapping per target and its documents, with the query clauses and the
    aggregations (terms, min, max, value_count, cardinality, filter) evaluated over them."""

    def __init__(self, indices: dict[str, tuple[dict, list[dict]]], *, fail=None):
        self.indices = indices
        self.settings = SimpleNamespace(es_flavor="elasticsearch")
        self.version = "8.15.0"
        self.fail = fail
        self.bodies: list[tuple[str, dict]] = []

    def resolve(self, _pattern):
        return sorted(self.indices)

    def mapping(self, target):
        return {target: {"mappings": self.indices[target][0]}}

    def search(self, target, body):
        self.bodies.append((target, body))
        if self.fail is not None and self.fail(body):
            raise SourceError("source refused the request")
        try:
            rows = self._rows(target, body.get("query"))
            out = {"timed_out": False, "_shards": {"total": 1, "successful": 1, "failed": 0},
                   "hits": {"total": {"value": len(rows), "relation": "eq"}, "hits": rows[:body.get("size", 10)]}}
            if "aggs" in body:
                out["aggregations"] = self._aggs(rows, body["aggs"])
        except AssertionError as unsupported:
            # a clause this source does not evaluate (a regexp) is refused, as a backend that disallows it would
            raise SourceError(str(unsupported)) from unsupported
        return out

    def _rows(self, target, query):
        docs = self.indices[target][1]
        return [doc for doc in docs if query is None or tf._matches(query, doc["_source"], "@timestamp", doc)]

    @staticmethod
    def _composite(rows, body):
        """A composite aggregation over terms sources (a document without a source's value is in no bucket), paged
        by `after`."""
        names = [next(iter(source)) for source in body["sources"]]
        fields = [next(iter(source.values()))["terms"]["field"] for source in body["sources"]]
        counts: dict = {}
        for doc in rows:
            values = [tf._values(doc["_source"], field) for field in fields]
            if all(values):
                key = tuple(str(found[0]) for found in values)
                counts[key] = counts.get(key, 0) + 1
        after = body.get("after")
        keys = sorted(key for key in counts if after is None or key > tuple(str(after[name]) for name in names))
        page = keys[:body["size"]]
        buckets = [{"key": dict(zip(names, key, strict=True)), "doc_count": counts[key]} for key in page]
        return {"buckets": buckets, **({"after_key": buckets[-1]["key"]} if buckets else {})}

    def _aggs(self, rows, aggs):
        out = {}
        for name, spec in aggs.items():
            (kind, body), = ((key, value) for key, value in spec.items() if key != "aggs")
            if kind == "composite":
                out[name] = self._composite(rows, body)
                continue
            if kind == "filter":
                kept = [doc for doc in rows if tf._matches(body, doc["_source"], "@timestamp", doc)]
                out[name] = {"doc_count": len(kept), **self._aggs(kept, spec.get("aggs", {}))}
                continue
            values = [value for doc in rows for value in tf._values(doc["_source"], body["field"])]
            if kind in ("min", "max"):
                stamps = [tf._ns(value) for value in values]
                picked = (min if kind == "min" else max)(stamps) if stamps else None
                out[name] = {"value": None if picked is None else picked // 1_000_000,
                             **({} if picked is None else {"value_as_string": tf._ns_text(picked)})}
            elif kind == "terms":
                counts: dict = {}
                for value in values:
                    counts[value] = counts.get(value, 0) + 1
                ordered = sorted(counts.items(), key=lambda item: (-item[1], str(item[0])))
                shown = ordered[:body.get("size", 10)]
                inner = spec.get("aggs")
                out[name] = {"buckets": [
                    {"key": key, "doc_count": count,
                     **(self._aggs([doc for doc in rows if key in tf._values(doc["_source"], body["field"])], inner)
                        if inner else {})} for key, count in shown],
                             "sum_other_doc_count": sum(count for _key, count in ordered[len(shown):]),
                             "doc_count_error_upper_bound": 0}
            elif kind == "value_count":
                out[name] = {"value": len(values)}
            elif kind == "cardinality":
                out[name] = {"value": len(set(values))}
            else:
                raise AssertionError(f"TinyIndex: unsupported aggregation {kind}")
        return out


def _syslog_docs():
    docs = []

    def add(program, body, *, n=1, host=rf.HOST, address=rf.ADDRESS, **extra):
        for _ in range(n):
            docs.append(rf.relay_doc(program, body, native_id=f"d{len(docs)}", logsource=host, address=address,
                                     when=rf.T0 + timedelta(seconds=len(docs)), **extra))

    add("sshd", "Accepted publickey for user1 from 203.0.113.9 port 40001 ssh2: RSA SHA256:abc", n=3)
    add("sshd", "Failed password for invalid user user2 from 203.0.113.9 port 40002 ssh2", n=2, host="host2",
        address="192.0.2.11")
    add("CRON", "pam_unix(cron:session): session closed for user user1", n=4, host="host2", address="192.0.2.11")
    add("auditbeat", "2025-01-01T00:00:00.000Z#011INFO#011[monitoring]#011made-up metrics", n=9)
    add("postfix/qmgr", "ABCD1234EF: removed", n=5, host="host3", address="198.51.100.7", facility=2)
    add("made-up-daemon", "started", n=1, pid=None)
    docs += [rf.alert_doc(rf.alert_line(2000001 + n), native_id=f"x{n}", index=rf.SYSLOG_INDEX, variant="text",
                          when=rf.T0 + timedelta(seconds=100 + n)) for n in range(6)]
    return docs


def _alert_docs(n=8):
    return [rf.alert_doc(rf.alert_line(2000001 + i), native_id=f"a{i}", when=rf.T0 + timedelta(seconds=100 + i))
            for i in range(n)]


def _source(**extra):
    return TinyIndex({rf.SYSLOG_INDEX: (rf.relay_mapping_body("text"), _syslog_docs()),
                      rf.ALERT_INDEX: (rf.relay_mapping_body("numeric"), _alert_docs())}, **extra)


# ------------------------------------------------------------------------------------------------ the mapping marker
def test_only_the_envelopes_mapping_is_a_relay_mapping():
    assert relay_mapping(rf.relay_types("text")) and relay_mapping(rf.relay_types("numeric"))
    for name in ("program", "logsource", "message"):
        assert not relay_mapping({k: v for k, v in rf.relay_types().items() if k != name}), name
    without = {k: v for k, v in rf.relay_types().items() if k not in ("priority", "facility", "severity")}
    assert not relay_mapping(without)
    assert relay_mapping({**without, "syslog_pri": "text", "syslog_pri.keyword": "keyword"})
    assert relay_mapping({**without, "syslog_facility_code": "long", "syslog_severity_code": "long"})
    assert not relay_mapping({**without, "facility": "long"})                  # half of a group marks nothing


EXISTING_MAPPINGS = {
    "stack_host": tf.HOST_TYPES, "stack_network": tf.NETWORK_TYPES, "stack_arkime": tf.ARKIME_TYPES,
    "filebeat_host": {**tf.HOST_TYPES, "message": "match_only_text", "event.original": "keyword:not_indexed",
                      "input.type": "keyword", "log.file.path": "keyword", "process.name": "keyword",
                      "process.pid": "long", "log.syslog.priority": "long", "log.syslog.facility.code": "long"},
    "winlogbeat": {"@timestamp": "date", "winlog.channel": "keyword", "winlog.computer_name": "keyword",
                   "winlog.event_id": "keyword", "winlog.provider_name": "keyword", "message": "text",
                   "event.dataset": "keyword", "host.name": "keyword"},
    "nxlog_flat": {"@timestamp": "date", "Hostname": "keyword", "Channel": "keyword", "EventID": "long",
                   "SourceName": "keyword", "Message": "text", "EventTime": "date", "Severity": "keyword",
                   "SeverityValue": "long", "ProcessID": "long"},
}


@pytest.mark.parametrize("name", sorted(EXISTING_MAPPINGS))
def test_existing_mappings_get_the_contract_they_always_had(name, monkeypatch):
    """No existing mapping is a relay mapping, and its contract, as stored and as hashed into a hunt's manifest, is
    what it was: no new key, no alias."""
    types = EXISTING_MAPPINGS[name]
    assert not relay_mapping(types)
    now = contract_from_types("t", types)
    assert now.relay_syslog is False and "relay_syslog" not in now.model_dump()
    from romulus.sources import profile

    monkeypatch.setattr(profile, "relay_mapping", lambda _types: False)
    assert contract_from_types("t", types).model_dump() == now.model_dump()


def test_a_relay_contract_names_the_envelopes_host_and_address_by_their_exact_fields():
    contract = contract_from_types(rf.SYSLOG_INDEX, rf.relay_types("text"))
    assert contract.relay_syslog and (contract.role, contract.os_family) == ("host", "linux")
    host, address = contract.spec("host.name"), contract.spec("host.ip")
    assert (host.native, host.type, host.aggregatable) == ("logsource.keyword", "keyword", True)
    assert (address.native, address.type, address.aggregatable) == ("host.keyword", "keyword", True)
    assert contract.supports("host.name", "eq") and contract.supports("message", "exists")
    # an address the relay wrote as a string is counted and listed, never matched by equality: another spelling of
    # the same address would be missed, and a lookup by address must not read this target as searched
    assert address.ops == ["exists", "missing"] and not contract.supports("host.ip", "eq")
    assert _pred(Predicate(field="host.name", op="eq", value="host1"), contract) == {
        "term": {"logsource.keyword": "host1"}}
    # a mapping that types the envelope's fields as keywords, or its address as an ip, is read as it is
    keyworded = {**{k: v for k, v in rf.relay_types().items() if not k.endswith(".keyword")},
                 "logsource": "keyword", "program": "keyword", "host": "ip"}
    contract = contract_from_types("k", keyworded)
    assert (contract.spec("host.name").native, contract.spec("host.ip").native) == ("logsource", "host")
    assert contract.spec("host.ip").type == "ip" and contract.supports("host.ip", "eq")
    # and never over a field the mapping holds under that name itself
    own = contract_from_types("o", {**{k: v for k, v in rf.relay_types().items() if not k.startswith("host")},
                                    "host.name": "keyword", "host.ip": "ip"})
    assert own.relay_syslog and (own.spec("host.name").native, own.spec("host.ip").native) == ("host.name", "host.ip")


# ------------------------------------------------------------------------------------------------ the source profile
def test_a_relay_index_of_host_lines_is_a_linux_host_source_with_hosts_from_logsource():
    client = _source()
    profile, contract = build_profile(client, rf.SYSLOG_INDEX)
    assert (profile.role, profile.os_family, profile.kind) == ("host", "linux", "es_index")
    assert profile.hosts == {"host1": 13, "host2": 6, "host3": 5, "sensor1": 6}       # by logsource, never by `host`
    assert profile.doc_count == 30 and profile.datasets == {"linux.text": 30}
    assert contract.relay_syslog and contract.hosts == ("host1", "host2", "host3", "sensor1")
    assert contract.host_inventory_complete
    relay = profile.model_dump()["linux_text"]["relay"]
    assert relay["records"] == 30 and relay["programs_complete"] and relay["hosts_complete"]
    assert relay["programs"] == {"CRON": 4, "auditbeat": 9, "made-up-daemon": 1, "postfix/qmgr": 5, "sshd": 5,
                                 "suricata": 6}
    assert relay["alert_only"] is False
    assert relay["sample"] == {"sampled": 30, "typed": {"CRON": 4, "sshd": 5, "suricata": 6},
                               "not_normalized": {"auditbeat": 9, "made-up-daemon": 1, "postfix/qmgr": 5},
                               "other_documents": 0, "errors": 0, "complete": True}
    assert profile.model_dump()["linux_text"]["rollup"]["records"] == 30
    assert not [note for note in profile.notes if "truncated" in note]
    families = sw.delivered_families(profile.model_dump(mode="json"), contract)
    assert {"auth", "net_alert", "privilege_use", "mail_message"} <= families


def test_the_inventory_names_hosts_as_the_normalizer_does_and_the_senders_that_are_alert_feeds():
    """Hosts are the header names as events carry them (lower case, first label); records whose header names no one
    machine are counted apart, never as a host called localhost. A sender that sends alert lines and no other
    program is an alert feed; one that also sends other programs is not, and without complete counts none is."""
    docs = _syslog_docs()
    profile, contract = build_profile(TinyIndex({rf.SYSLOG_INDEX: (rf.relay_mapping_body(), docs)}), rf.SYSLOG_INDEX)
    assert contract.relay_alert_senders == ("sensor1",)
    assert profile.model_dump()["linux_text"]["relay"]["alert_senders"] == ["sensor1"]
    mixed = docs + [rf.relay_doc("kernel", "made-up notice", logsource="sensor1", native_id="k1"),
                    rf.relay_doc("sshd", "x", logsource="Host2.Example.TEST.", native_id="c1")]
    profile, contract = build_profile(TinyIndex({rf.SYSLOG_INDEX: (rf.relay_mapping_body(), mixed)}),
                                      rf.SYSLOG_INDEX)
    assert contract.relay_alert_senders == ()
    assert profile.hosts == {"host1": 13, "host2": 7, "host3": 5, "sensor1": 7}
    unnamed = docs + [rf.relay_doc("sshd", "x", logsource="localhost", address=f"192.0.2.{30 + n}", native_id=f"l{n}")
                      for n in range(3)]
    profile, contract = build_profile(TinyIndex({rf.SYSLOG_INDEX: (rf.relay_mapping_body(), unnamed)}),
                                      rf.SYSLOG_INDEX)
    relay = profile.model_dump()["linux_text"]["relay"]
    assert "localhost" not in profile.hosts and relay["unnamed_host_records"] == 3
    assert any("names no one machine" in note for note in relay["notes"])
    assert contract.relay_alert_senders is None            # a sender without a name: no sender is taken for a sensor
    assert "relay_alert_senders" not in contract_from_types("t", tf.HOST_TYPES).model_dump()


def test_the_inventory_names_the_peers_that_forward_for_several_hosts():
    """A peer address that sends under more than one header name is a forwarding relay: the contract lists it, and
    only the other peers' addresses are their hosts' own. Without a complete count no peer is taken for a host's."""
    docs = _syslog_docs() + [rf.relay_doc("sshd", "x", logsource=name, address="192.0.2.50", native_id=f"r-{name}")
                             for name in ("host5", "host6")]
    profile, contract = build_profile(TinyIndex({rf.SYSLOG_INDEX: (rf.relay_mapping_body(), docs)}), rf.SYSLOG_INDEX)
    assert contract.relay_shared_peers == ("192.0.2.50",)
    assert profile.model_dump()["linux_text"]["relay"]["shared_peers"] == ["192.0.2.50"]
    _profile, paired = build_profile(_source(), rf.SYSLOG_INDEX)
    assert paired.relay_shared_peers == ()
    refused, unknown = build_profile(_source(fail=lambda body: "pairs" in (body.get("aggs") or {})), rf.SYSLOG_INDEX)
    assert unknown.relay_shared_peers is None
    # the profile says so: without the pairing no relayed host record is given an address of its own
    assert any(note.startswith("syslog relay peer addresses are not paired with header host names")
               for note in refused.notes)
    assert "relay_shared_peers" not in contract_from_types("t", tf.HOST_TYPES).model_dump()


def test_the_peer_pairing_is_paged_without_a_fixed_bound_and_reads_names_as_the_normalizer_does(monkeypatch):
    """Every (peer, header name) pair is read a page at a time, so a site with more senders than one page holds is
    still paired. One machine whose header name is spelled several ways (case, a trailing dot, its domain) is one
    name; two machines behind one peer are two. Past the page budget the pairing is unknown, and the profile says
    so."""
    from romulus.sources import profile as profiles

    monkeypatch.setattr(profiles, "RELAY_PEER_PAGE_SIZE", 50)
    docs = [rf.relay_doc("sshd", "x", logsource=f"host{n}", address=f"192.0.{2 + n // 250}.{n % 250 + 1}",
                         native_id=f"p{n}") for n in range(600)]
    docs += [rf.relay_doc("sshd", "x", logsource=name, address="198.51.100.5", native_id=f"s{n}")
             for n, name in enumerate(("Web1", "web1.example.test.", "WEB1.example.test"))]
    docs += [rf.relay_doc("sshd", "x", logsource=name, address="198.51.100.9", native_id=f"r{n}")
             for n, name in enumerate(("hosta", "hostb"))]
    client = TinyIndex({rf.SYSLOG_INDEX: (rf.relay_mapping_body(), docs)})
    profile, contract = build_profile(client, rf.SYSLOG_INDEX)
    assert contract.relay_shared_peers == ("198.51.100.9",)            # one spelling-varied machine is not shared
    pages = [body for _target, body in client.bodies if "pairs" in (body.get("aggs") or {})]
    assert len(pages) >= 12 and not [note for note in profile.notes if "not paired" in note]
    monkeypatch.setattr(profiles, "RELAY_PEER_PAGE_LIMIT", 3)
    profile, contract = build_profile(TinyIndex({rf.SYSLOG_INDEX: (rf.relay_mapping_body(), docs)}), rf.SYSLOG_INDEX)
    assert contract.relay_shared_peers is None
    assert any("not paired with header host names (more than 150 peer and name pairs)" in note
               for note in profile.notes)


def test_a_mapping_that_only_hints_at_windows_keeps_its_relay_hosts_and_their_note():
    """An index whose mapping holds winlog fields and whose records are all relayed lines is a Linux relay source:
    the host count is taken again by host.name (it finds none), and the relay hosts and the note that they are not
    all counted stay in the inventory."""
    mapping = rf.relay_mapping_body()
    mapping["properties"]["winlog"] = {"properties": {"computer_name": {"type": "keyword"},
                                                      "channel": {"type": "keyword"}}}
    docs = [rf.relay_doc("sshd", "x", logsource=f"host{n}", address=f"192.0.2.{n % 200 + 1}", native_id=f"w{n}")
            for n in range(520)]
    profile, contract = build_profile(TinyIndex({rf.SYSLOG_INDEX: (mapping, docs)}), rf.SYSLOG_INDEX)
    assert (profile.role, profile.os_family, contract.relay_syslog) == ("host", "linux", True)
    assert len(profile.hosts) == 500 and "host1" in profile.hosts              # the relay hosts, to the count's bound
    assert "hosts inventory truncated (syslog relay source hosts are not all counted)" in profile.notes
    assert not contract.host_inventory_complete
    small, _contract = build_profile(TinyIndex({rf.SYSLOG_INDEX: (mapping, docs[:3])}), rf.SYSLOG_INDEX)
    assert small.hosts == {"host0": 1, "host1": 1, "host2": 1} and not [n for n in small.notes if "truncated" in n]


def test_a_windows_target_is_no_relay_target_in_its_contract_or_its_profile(monkeypatch):
    """One gate decides both: a Windows host source whose mapping also holds the envelope's field names gets no
    relay contract, and the preflight neither asks for nor merges relay hosts into its inventory."""
    from romulus.sources import profile as profiles

    types = {**rf.relay_types(), "winlog.channel": "keyword", "winlog.computer_name": "keyword",
             "winlog.event_id": "keyword", "winlog.provider_name": "keyword", "winlog.record_id": "long",
             "event.dataset": "keyword"}
    assert profiles.relay_mapping(types)
    assert not profiles.relay_target(types, ecar=False, windows=True)
    assert profiles.relay_target(types, ecar=False, windows=False)
    assert not profiles.relay_target(types, ecar=True, windows=False)
    contract = contract_from_types("win", types, role="host", os_family="windows")
    assert not contract.relay_syslog and contract.spec("host.name").native == "winlog.computer_name"
    assert contract.spec("host.ip") is None
    calls = []
    monkeypatch.setattr(profiles, "_relay_profile", lambda *args: calls.append(args) or None)
    monkeypatch.setattr(profiles, "source_role", lambda *_args: "host")
    monkeypatch.setattr(profiles, "source_os_family", lambda *_args: "windows")
    monkeypatch.setattr(profiles, "_windows_record_count", lambda *_args: 5)
    monkeypatch.setattr(profiles, "_extra_host_inventory", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(profiles, "_temporal_inventory", lambda *_args, **_kwargs: [])
    monkeypatch.setattr(profiles, "_mixed_text_profile", lambda *_args: (False, None))
    monkeypatch.setattr(profiles, "_text_missing_host_count", lambda *_args: None)
    docs = [rf.relay_doc("sshd", "x", native_id="w1")]
    built, built_contract = build_profile(TinyIndex({"win": (rf.relay_mapping_body(), docs)}), "win")
    assert not calls and built.hosts == {} and not built_contract.relay_syslog
    assert "linux_text" not in built.model_dump() or "relay" not in built.model_dump()["linux_text"]


def test_an_index_of_only_relayed_alert_lines_is_network_alert_telemetry():
    client = _source()
    profile, contract = build_profile(client, rf.ALERT_INDEX)
    assert (profile.role, profile.os_family) == ("network", "unknown")
    assert (contract.role, contract.os_family, contract.relay_syslog) == ("network", "unknown", True)
    assert profile.hosts == {"sensor1": 8} and profile.datasets == {"linux.text": 8}
    relay = profile.model_dump()["linux_text"]["relay"]
    assert relay["alert_only"] and relay["programs"] == {"suricata": 8} and relay["sample"]["typed"] == {"suricata": 8}
    assert "net_alert" in sw.delivered_families(profile.model_dump(mode="json"), contract)


@pytest.mark.parametrize("extra,why", [
    ([rf.relay_doc("sshd", "Accepted password for user1 from 203.0.113.9 port 1 ssh2", native_id="h1",
                   index=rf.ALERT_INDEX)], "a host line"),
    ([{"_index": rf.ALERT_INDEX, "_id": "o1", "_source": {"@timestamp": rf.iso(rf.T0), "message": "other"}}],
     "a document of another shape"),
])
def test_an_alert_index_that_holds_anything_else_stays_a_host_source(extra, why):
    client = TinyIndex({rf.ALERT_INDEX: (rf.relay_mapping_body("numeric"), _alert_docs() + extra)})
    profile, contract = build_profile(client, rf.ALERT_INDEX)
    assert (profile.role, contract.role) == ("host", "host"), why


def test_a_program_inventory_past_its_bound_is_stated_as_incomplete_and_never_decides_the_role():
    docs = [rf.relay_doc(f"made-up-{n:03d}", "started", native_id=f"p{n}") for n in range(RELAY_PROGRAM_LIMIT + 5)]
    client = TinyIndex({rf.SYSLOG_INDEX: (rf.relay_mapping_body(), docs)})
    profile, _contract = build_profile(client, rf.SYSLOG_INDEX)
    relay = profile.model_dump()["linux_text"]["relay"]
    assert relay["records"] == RELAY_PROGRAM_LIMIT + 5 and len(relay["programs"]) == RELAY_PROGRAM_LIMIT
    assert relay["programs_complete"] is False and relay["alert_only"] is False and profile.role == "host"
    assert any("program inventory incomplete" in note for note in relay["notes"])
    text, read = relay_inventory_text(relay)
    assert not read and "program inventory incomplete" in text and "(and 160 more: 160)" in text
    # a program name longer than the exact field holds is not in the count: also stated, never a silent total
    docs = _alert_docs(3) + [rf.relay_doc("p" * 300, "x", native_id="long", index=rf.ALERT_INDEX)]
    profile, _contract = build_profile(TinyIndex({rf.ALERT_INDEX: (rf.relay_mapping_body("numeric"), docs)}),
                                       rf.ALERT_INDEX)
    relay = profile.model_dump()["linux_text"]["relay"]
    assert relay["programs"] == {"suricata": 3} and not relay["programs_complete"] and profile.role == "host"


def test_an_inventory_the_source_refuses_is_unknown_never_zero():
    client = _source(fail=lambda body: "programs" in (body.get("aggs") or {}))
    profile, contract = build_profile(client, rf.SYSLOG_INDEX)
    relay = profile.model_dump()["linux_text"]["relay"]
    assert relay["records"] is None and relay["programs"] == {} and not relay["programs_complete"]
    assert "ds inventory truncated (syslog relay record count is unknown)" in profile.notes
    assert (profile.role, contract.relay_syslog) == ("host", True)
    assert "linux.text" not in profile.datasets
    # an inventory that cannot be read in full falls back to every family of the role
    assert "auth" in sw.delivered_families(profile.model_dump(mode="json"), contract)
    text, read = relay_inventory_text(relay)
    assert not read and "unknown records" in text and "inventory unavailable" in text


def test_a_profile_id_does_not_move_for_a_target_without_the_envelope():
    """The preflight sends a mapping without the envelope no relay request, and its profile is what it was."""
    mapping = {"properties": {"@timestamp": {"type": "date"}, "message": {"type": "match_only_text"},
                              "event": {"properties": {"dataset": {"type": "keyword"}}},
                              "host": {"properties": {"name": {"type": "keyword"}}},
                              "program": {"type": "keyword"}}}
    docs = [{"_index": "logs", "_id": "1", "_source": {"@timestamp": rf.iso(rf.T0), "message": "x",
                                                       "event": {"dataset": "made.up"}, "host": {"name": "web1"}}}]
    client = TinyIndex({"logs": (mapping, docs)})
    profile, contract = build_profile(client, "logs")
    assert not contract.relay_syslog and "relay" not in (profile.model_dump().get("linux_text") or {})
    assert not [body for _target, body in client.bodies if "programs" in (body.get("aggs") or {})]


# ------------------------------------------------------------------------------------------------ doctor
def test_doctor_lists_a_relay_targets_programs_and_what_no_reader_types():
    client = _source()
    settings = Settings(es_index_patterns=["relay-*"])
    checks = {check.name: check for check in check_linux_text_sources(settings, client)}
    syslog = checks[f"es.text_inventory[{rf.SYSLOG_INDEX}]"]
    assert syslog.status == "warn"                                   # programs no reader types are a warning
    assert "syslog relay: 30 records from 4 source host(s)" in syslog.detail
    assert "programs auditbeat=9, suricata=6, postfix/qmgr=5, sshd=5, CRON=4, made-up-daemon=1" in syslog.detail
    assert "sampled 30: typed suricata=6, sshd=5, CRON=4" in syslog.detail
    assert "not normalized auditbeat=9, postfix/qmgr=5, made-up-daemon=1" in syslog.detail
    alerts = checks[f"es.text_inventory[{rf.ALERT_INDEX}]"]
    assert alerts.status == "ok" and "alert lines only: a sensor's alert feed" in alerts.detail
    assert "not normalized none" in alerts.detail


# ------------------------------------------------------------------------------------------------ site networks
def test_the_site_network_check_reads_host_addresses_from_the_string_host():
    client = _source()
    contracts = {target: contract_from_types(target, flatten_mapping(client.mapping(target)))
                 for target in client.resolve("relay-*")}
    definition = SiteNetworks.from_lists(["192.0.2.0/24"], [])
    result = check_host_addresses(client, contracts, definition, None)
    assert sorted(result["checked_targets"]) == [rf.ALERT_INDEX, rf.SYSLOG_INDEX] and not result["unchecked_targets"]
    assert result["values_present"] == 38
    assert (result["outside"], result["examples"], result["at_least"]) == (1, ["198.51.100.7"], False)
    inside = check_host_addresses(client, contracts, SiteNetworks.from_lists(["192.0.2.0/24", "198.51.100.0/24"], []),
                                  None)
    assert inside["outside"] == 0 and inside["warning"] is None
    # in a hunt, a sensor's alert feed is network telemetry: its envelope address is not a host address checked here
    _profile, network = build_profile(client, rf.ALERT_INDEX)
    hunt = check_host_addresses(client, {**contracts, rf.ALERT_INDEX: network}, definition, None)
    assert hunt["checked_targets"] == [rf.SYSLOG_INDEX] and hunt["values_present"] == 30


# ------------------------------------------------------------------------------------------------ selection
MIXED_TYPES = {**tf.HOST_TYPES, **{k: v for k, v in rf.relay_types().items() if not k.startswith("host")},
               "message": "match_only_text", "input.type": "keyword", "log.file.path": "keyword"}


def _selection(contract):
    return _pred(Predicate(field="event.dataset", op="in", value=list(LINUX_LOGICAL_DATASETS)), contract,
                 os_family="linux")


def test_the_dataset_selection_of_a_mixed_target_is_a_superset_of_the_recognizer():
    """On a target that also holds other shippers' documents, the Linux dataset selection gains the envelope's own
    clause: every document the recognizer accepts is retrieved, whatever its body, pid or priority fields."""
    contract = contract_from_types("mixed", MIXED_TYPES)
    assert contract.relay_syslog and contract.spec("event.dataset") is not None
    query = _selection(contract)
    assert relay_query(contract.fields) in query["bool"]["should"]
    zoo = [rf.relay_doc("sshd", "x", address=None), rf.relay_doc("made-up", "     ", address=None),
           rf.relay_doc("made-up", "", address=None, newline=""), rf.relay_doc("p" * 200, "x", address=None, pid=None),
           rf.relay_doc("-", "x", address=None), rf.alert_doc(address=None)]
    zoo += [{"_index": "mixed", "_id": "p", "_source": {"@timestamp": rf.iso(rf.T0), "logsource": "h", "program": "p",
                                                        "message": "m", "syslog_pri": "38"}}]
    for doc in zoo:
        assert is_relay_syslog(doc["_source"])
        assert tf._matches(query, doc["_source"], "@timestamp", doc), doc["_source"]["program"][:20]
    # a contract without the envelope compiles the selection it always did
    plain = {k: v for k, v in MIXED_TYPES.items() if k not in rf.relay_types() or k in tf.HOST_TYPES
             or k == "message"}
    assert relay_query(contract.fields) not in _selection(contract_from_types("plain", plain))["bool"]["should"]


def test_a_mixed_target_delivers_its_dataset_records_and_its_relayed_lines(tmp_path):
    builder = tf.Builder(3)
    builder.journal("web1", rf.T0 + timedelta(seconds=1), "sshd",
                    "Accepted password for alice from 203.0.113.9 port 50000 ssh2")
    relayed = [rf.relay_doc("sshd", f"Failed password for invalid user user{n} from 203.0.113.9 port {5000 + n} ssh2",
                            when=rf.T0 + timedelta(seconds=10 + n), native_id=f"m{n}", index=tf.HOST_TARGET,
                            address=None) for n in range(12)]
    relayed += [rf.alert_doc(rf.alert_line(2000001 + n, prio=1), when=rf.T0 + timedelta(seconds=40 + n),
                             native_id=f"ma{n}", index=tf.HOST_TARGET, address=None, variant="text") for n in range(3)]
    docs = {tf.HOST_TARGET: builder.host + relayed}
    result = rf.run_sweep(tmp_path, docs, {tf.HOST_TARGET: contract_from_types(tf.HOST_TARGET, MIXED_TYPES)})
    stats = result["stats"]
    assert stats["records"] == len(docs[tf.HOST_TARGET]) and stats["errors"] == 0
    assert stats["linux_shapes"][tf.HOST_TARGET]["linux.text:syslog relay"] == 15
    assert stats["linux_shapes"][tf.HOST_TARGET]["systemd.journal"] == len(builder.host)
    assert stats["linux_shipper_inventory"][tf.HOST_TARGET]["linux.text"]["syslog relay"] == "not counted"
    found = {row["rule_id"] for row in result["candidates"]}
    assert {"host.ssh_password_spraying", "net.suricata_alert_stack"} <= found
    assert "dataset_reconciliation" not in stats                     # nothing selected went unread
    # every record was in the selection: the pass over the records outside it offers the scan nothing again
    scanner = result["sweep"].mentions
    assert scanner.stats["records_offered"] == 0 and scanner.stats["residue_offered"] == 0


def test_a_relay_only_target_is_read_whole_and_other_documents_stay_counted(tmp_path):
    """A target that names no dataset anywhere cannot be selected by dataset: every record is read, each relayed
    line is recognized by its shape, and a document of another shape is counted as not normalized (which leaves
    every rule partial on that partition), never left out."""
    docs = copy.deepcopy(_syslog_docs())
    docs.append({"_index": rf.SYSLOG_INDEX, "_id": "other", "_source": {
        "@timestamp": rf.iso(rf.T0 + timedelta(seconds=7)), "message": "a document of another shape", "host": "x"}})
    client = TinyIndex({rf.SYSLOG_INDEX: (rf.relay_mapping_body(), docs)})
    profile, contract = build_profile(client, rf.SYSLOG_INDEX)
    stored = {**profile.model_dump(mode="json"), "target": rf.SYSLOG_INDEX}
    result = rf.run_sweep(tmp_path, {rf.SYSLOG_INDEX: docs}, {rf.SYSLOG_INDEX: contract},
                          profiles={rf.SYSLOG_INDEX: stored})
    stats = result["stats"]
    assert stats["records"] == 31 and stats["linux_shapes"] == {rf.SYSLOG_INDEX: {"linux.text:syslog relay": 30}}
    assert stats["linux_shipper_inventory"][rf.SYSLOG_INDEX]["linux.text"] == {"syslog relay": 30}
    assert rf.SYSLOG_INDEX not in stats.get("dataset_filter", {})
    assert stats["skips"] == {
        "dataset: is not normalized": 1,
        "relayed syslog program 'auditbeat' is not normalized": 9,
        "relayed syslog program 'made-up-daemon' is not normalized": 1,
        "relayed syslog program 'postfix/qmgr' is not normalized": 5}
    assert any("unsupported_records=1" in reason for reason in result["partial"])
    assert {"net.suricata_alert_stack"} <= {row["rule_id"] for row in result["candidates"]}
    # the unread lines reached the mention scan, each once, under their host
    scanner = result["sweep"].mentions
    # (tests load no mention patterns: each offered record reaches the matcher once and is counted there)
    assert scanner.stats["records_offered"] == 16 and scanner.stats["no_patterns"] == 16
    assert scanner.stats["residue_offered"] == 0                     # nothing is outside an unrestricted selection
    assert not scanner.not_scanned and not scanner.in_part and not scanner.no_free_text


def test_an_alert_feed_the_preflight_makes_network_telemetry_is_read_whole_and_its_alerts_reported(tmp_path):
    """The role and contract the preflight gives an index of only relayed alert lines (network alert telemetry,
    selected by no dataset) read every line in the sweep: each is typed under the relayed-alert producer and the
    existing alert rule reports them, with nothing unread, skipped or partial."""
    docs = _alert_docs()
    client = TinyIndex({rf.ALERT_INDEX: (rf.relay_mapping_body("numeric"), copy.deepcopy(docs))})
    profile, contract = build_profile(client, rf.ALERT_INDEX)
    assert (profile.role, contract.role, contract.relay_syslog) == ("network", "network", True)
    stored = {**profile.model_dump(mode="json"), "target": rf.ALERT_INDEX}
    result = rf.run_sweep(tmp_path, {rf.ALERT_INDEX: docs}, {rf.ALERT_INDEX: contract},
                          profiles={rf.ALERT_INDEX: stored})
    stats = result["stats"]
    assert stats["records"] == len(docs) and stats["errors"] == 0 and not result["partial"]
    assert stats["linux_shapes"] == {rf.ALERT_INDEX: {"linux.text:syslog relay": len(docs)}}
    assert not stats["skips"]
    assert rf.ALERT_INDEX not in stats.get("dataset_filter", {})          # a network target is read whole
    [finding] = [row for row in result["candidates"] if row["rule_id"] == "net.suricata_alert_stack"]
    assert f"Suricata raised {len(docs)} 'Made Up Classification' alert(s)" in finding["claim"]
    assert f"across {len(docs)} distinct signature(s) for traffic from 203.0.113.9 to 192.0.2.20" in finding["claim"]
    cells = {(row["rule_id"], row["target"]): row for row in result["cells"] if row["partition"] == "window"}
    assert cells[("net.suricata_alert_stack", "*")]["evaluated"] == len(docs)
    stored_alerts = [row for row in result["events"] if row["family"] == "net_alert"]
    assert stored_alerts and {row["normalizer"] for row in stored_alerts} == {RELAY_ALERT_NORMALIZER}
