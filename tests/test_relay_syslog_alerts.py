"""IDS alert lines a sensor sends through syslog, as a relay indexes them, become typed network alerts: one per alert.

The line is Suricata's syslog alert output (src/alert-syslog.c, `AlertSyslogIPv4`, `AlertSyslogIPv6` and
`AlertSyslogDecoderEvent`, https://github.com/OISF/suricata/blob/master/src/alert-syslog.c): no time, no `[**]`
markers, the packet's port slots printed as they are. Every line, signature and address below is synthetic.
"""
from __future__ import annotations

import copy
import json
from datetime import timedelta

import pytest

from romulus.detect import netdef
from romulus.detect.correlation import external
from romulus.detect.netdef import SiteNetworks
from romulus.evidence.normalize import RELAY_ALERT_DUPLICATE, normalize_hits
from romulus.evidence.syslog_relay import (
    AMBIGUOUS_ENDPOINT_CAVEAT,
    DECODER_EVENT,
    EVE_OVER_SYSLOG,
    ICMP_SLOTS_CAVEAT,
    MALFORMED_ALERT,
    OTHER_PROGRAM_ALERT,
    RELAY_ALERT_CAVEAT,
    RELAY_ALERT_NORMALIZER,
    UNATTESTED_ALERT_CAVEAT,
    UNATTESTED_INCOMPLETE,
    UNATTESTED_NO_INVENTORY,
    UNATTESTED_OTHER_SENDER,
    UNREAD_ALERT_FORM,
    alert_content_key,
    parse_relay_alert,
)
from romulus.hunt import stage as stage_mod
from romulus.hunt import sweep as sw
from romulus.sources.profile import contract_from_types
from tests import relay_syslog_fixtures as rf

COPY_SKIP = RELAY_ALERT_DUPLICATE


def _values(event) -> dict:
    return {name: field.value for name, field in event.fields.items()}


def _alerts(hits, **kwargs):
    events, skips, errors = normalize_hits(hits, **kwargs)
    assert not errors, errors
    return [event for event in events if event.family == "net_alert"], skips


# ------------------------------------------------------------------------------------------------ the line's contract
def test_an_alert_line_types_every_field_the_alert_rules_read_with_the_sensor_and_time_of_the_envelope():
    when = rf.T0 + timedelta(seconds=3, milliseconds=250)
    hit = rf.alert_doc(rf.alert_line(2001219, rev=7, prio=2), when=when, native_id="a1")
    original = copy.deepcopy(hit)
    [event], skips = _alerts([hit])
    assert not skips and hit == original
    values = _values(event)
    assert {key: values[key] for key in (
        "alert.signature", "alert.signature_id", "alert.gid", "alert.rev", "alert.category", "alert.severity",
        "alert.action", "source.ip", "source.port", "destination.ip", "destination.port", "network.transport")} == {
        "alert.signature": "TEST made-up scan of a made-up service", "alert.signature_id": 2001219, "alert.gid": 1,
        "alert.rev": 7, "alert.category": "Made Up Classification", "alert.severity": 2, "alert.action": "allowed",
        "source.ip": "203.0.113.9", "source.port": 4444, "destination.ip": "192.0.2.20", "destination.port": 80,
        "network.transport": "tcp"}
    assert type(values["alert.severity"]) is int and type(values["alert.signature_id"]) is int
    assert values["network.community_id"].startswith("1:")
    assert event.fields["network.community_id"].origin.endswith("#computed:community_id_v1")
    # the sensor and the time are the envelope's; the sensor is an observer, never an endpoint, and its address is
    # not a host address of the traffic
    assert event.host == rf.SENSOR and event.ts == when and ("host", rf.SENSOR, "observer") in event.entities()
    assert "host.ip" not in values and values["log.syslog.hostname"] == rf.SENSOR
    assert (values["log.syslog.facility.code"], values["log.syslog.severity.code"]) == (21, 3)
    assert event.normalizer == RELAY_ALERT_NORMALIZER
    assert "alert.provider" not in values          # the Suricata alert rules read it; Zeek's alerts set it
    # what the line does not carry is absent, and the event says so
    for absent in ("suricata.flow_id", "network.app_proto", "alert.mitre_technique_id", "alert.signature_severity"):
        assert absent not in values
    assert RELAY_ALERT_CAVEAT in event.caveats
    assert event.fields["alert.signature"].origin == "a1:message~suricata-syslog"
    assert [(ref.target, ref.native_id) for ref in event.raw] == [(rf.ALERT_INDEX, "a1")]


def test_a_relayed_alert_equals_the_eve_alert_on_every_field_the_alert_rules_read():
    eve = {"timestamp": "2024-11-18T14:00:03.123456+0000", "event_type": "alert", "src_ip": "203.0.113.9",
           "src_port": 4444, "dest_ip": "192.0.2.20", "dest_port": 80, "proto": "TCP",
           "alert": {"action": "allowed", "gid": 1, "signature_id": 2000001, "rev": 3,
                     "signature": "TEST made-up scan of a made-up service",
                     "category": "Made Up Classification", "severity": 2}}
    hit = {"_index": "i", "_id": "e1", "_source": {"@timestamp": "2024-11-18T14:00:03Z", "message": json.dumps(eve),
                                                   "event": {"dataset": "suricata.eve.alert"}}}
    [from_eve], skips, errors = normalize_hits([hit])
    assert not skips and not errors and from_eve.family == "net_alert"
    [relayed], _skips = _alerts([rf.alert_doc()])
    read = ("alert.signature", "alert.signature_id", "alert.category", "alert.severity", "alert.action",
            "source.ip", "source.port", "destination.ip", "destination.port", "network.transport",
            "network.community_id")
    assert {name: relayed.get(name) for name in read} == {name: from_eve.get(name) for name in read}
    assert {type(relayed.get(name)) for name in read} == {type(from_eve.get(name)) for name in read}


@pytest.mark.parametrize("internal,expected", [
    (["192.0.2.0/24"], (True, False)),                     # from outside to the site: inbound
    (["203.0.113.0/24"], (False, True)),                   # from the site to outside: outbound
    (["192.0.2.0/24", "203.0.113.0/24"], (False, False)),  # inside the site
])
def test_a_relayed_alert_takes_its_direction_from_the_site_networks_as_the_eve_alert_does(internal, expected):
    """Neither form types a direction: a rule judges it from the endpoints under the site's internal networks, so
    the relayed alert and the EVE alert of one packet are inbound, or not, alike."""
    eve = {"timestamp": "2024-11-18T14:00:03.123456+0000", "event_type": "alert", "src_ip": "203.0.113.9",
           "src_port": 4444, "dest_ip": "192.0.2.20", "dest_port": 80, "proto": "TCP",
           "alert": {"action": "allowed", "gid": 1, "signature_id": 2000001, "rev": 3,
                     "signature": "TEST made-up scan of a made-up service",
                     "category": "Made Up Classification", "severity": 2}}
    hit = {"_index": "i", "_id": "e1", "_source": {"@timestamp": "2024-11-18T14:00:03Z", "message": json.dumps(eve),
                                                   "event": {"dataset": "suricata.eve.alert"}}}
    [from_eve], _skips, _errors = normalize_hits([hit])
    [relayed], _skips = _alerts([rf.alert_doc()])
    netdef.install(SiteNetworks.from_lists(internal, []))

    def judged(event):
        return external(event.get("source.ip")), external(event.get("destination.ip"))

    assert judged(relayed) == judged(from_eve) == expected
    assert "network.direction" not in relayed.fields and "network.direction" not in from_eve.fields


@pytest.mark.parametrize("parts,expected,absent", [
    ({"proto": "UDP", "dst": "192.0.2.20:53"}, {"network.transport": "udp", "destination.port": 53}, ()),
    ({"action": "[Drop] "}, {"alert.action": "blocked"}, ()),
    ({"action": "[wDrop] "}, {"alert.action": "allowed"}, ()),
    # the port-less form: addresses only
    ({"proto": "ICMP", "src": "203.0.113.9", "dst": "192.0.2.20"}, {"network.transport": "icmp"},
     ("source.port", "destination.port", "icmp.type", "icmp.code", "network.community_id")),
    # the sensor's own form for ICMP: the packet's port slots, which hold neither ports nor a portable type and code
    ({"proto": "ICMP", "src": "203.0.113.9:8", "dst": "192.0.2.20:0"}, {"network.transport": "icmp"},
     ("source.port", "destination.port", "icmp.type", "icmp.code")),
    ({"proto": "IPv6-ICMP", "src": "2001:0db8:0000:0000:0000:0000:0000:0009:128",
      "dst": "2001:0db8:0000:0000:0000:0000:0000:0010:0"},
     {"source.ip": "2001:db8::9", "destination.ip": "2001:db8::10", "network.transport": "ipv6-icmp"},
     ("source.port", "icmp.type")),
    ({"proto": "IPv6-ICMP", "src": "2001:db8::9", "dst": "2001:db8::10"},
     {"source.ip": "2001:db8::9", "destination.ip": "2001:db8::10"}, ("source.port",)),
    # IPv6 as the sensor prints it: all eight groups, the port after the last colon
    ({"src": "2001:0db8:0000:0000:0000:0000:0000:0009:4444", "dst": "2001:0db8:0000:0000:0000:0000:0000:0010:443"},
     {"source.ip": "2001:db8::9", "source.port": 4444, "destination.ip": "2001:db8::10", "destination.port": 443},
     ()),
    ({"src": "2001:db8::9:4444", "dst": "2001:db8::10:443"},
     {"source.ip": "2001:db8::9", "source.port": 4444, "destination.port": 443}, ()),
    ({"src": "[2001:db8::9]:4444", "dst": "[2001:db8::10]:443"},
     {"source.ip": "2001:db8::9", "source.port": 4444, "destination.ip": "2001:db8::10"}, ()),
    ({"proto": "PROTO:047", "src": "203.0.113.9:0", "dst": "192.0.2.20:0"}, {"network.iana_number": "47"},
     ("network.transport",)),
    ({"proto": "PROTO:03143", "src": "2001:db8::9:0", "dst": "2001:db8::10:0"}, {"network.iana_number": "143"},
     ("network.transport",)),
    ({"cls": None}, {"alert.signature": "TEST made-up scan of a made-up service"}, ("alert.category",)),
    ({"cls": "(null)"}, {"alert.severity": 2}, ("alert.category",)),
    ({"cls": ""}, {"alert.severity": 2}, ("alert.category",)),
    # the signature text is everything up to the last classification block
    ({"msg": "TEST odd [bracketed] text [Classification: not this] [Priority: 9] {TCP} 198.51.100.1:1 -> x"},
     {"alert.signature": "TEST odd [bracketed] text [Classification: not this] [Priority: 9] {TCP} 198.51.100.1:1 "
                         "-> x", "alert.category": "Made Up Classification", "alert.severity": 2,
      "source.ip": "203.0.113.9"}, ()),
    ({"msg": "TEST text with [Classification: inside] and no block", "cls": None},
     {"alert.signature": "TEST text with [Classification: inside] and no block"}, ("alert.category",)),
    ({"gid": 3, "rev": 12, "prio": 1}, {"alert.gid": 3, "alert.rev": 12, "alert.severity": 1}, ()),
])
def test_alert_line_forms(parts, expected, absent):
    parsed = parse_relay_alert(rf.alert_line(**parts))
    assert parsed is not None and parsed.family == "net_alert"
    assert {key: parsed.fields.get(key) for key in expected} == expected
    assert not [name for name in absent if name in parsed.fields]
    [event], skips = _alerts([rf.alert_doc(rf.alert_line(**parts))])
    assert not skips and {key: event.get(key) for key in expected} == expected
    assert not [name for name in absent if event.has(name)]


def test_number_slots_of_an_icmp_alert_and_an_ambiguous_ipv6_endpoint_are_stated():
    slots = parse_relay_alert(rf.alert_line(proto="ICMP", src="203.0.113.9:771", dst="192.0.2.20:0"))
    assert ICMP_SLOTS_CAVEAT in slots.caveats
    bare = parse_relay_alert(rf.alert_line(proto="ICMP", src="203.0.113.9", dst="192.0.2.20"))
    assert ICMP_SLOTS_CAVEAT not in bare.caveats
    short = parse_relay_alert(rf.alert_line(src="2001:db8::9:4444", dst="2001:db8::10:443"))
    assert AMBIGUOUS_ENDPOINT_CAVEAT in short.caveats
    full = parse_relay_alert(rf.alert_line(src="2001:0db8:0000:0000:0000:0000:0000:0009:4444",
                                           dst="2001:0db8:0000:0000:0000:0000:0000:0010:443"))
    assert AMBIGUOUS_ENDPOINT_CAVEAT not in full.caveats
    assert AMBIGUOUS_ENDPOINT_CAVEAT not in parse_relay_alert(rf.alert_line()).caveats


@pytest.mark.parametrize("line,reason", [
    ("[1:2000001:3] TEST made-up [Classification: Made Up] [Priority: 3] [**] [Raw pkt: 00 01 02 03 ]",
     DECODER_EVENT),
    (rf.alert_line(dst="192.0.2.20"), MALFORMED_ALERT),                       # one endpoint with a port, one without
    (rf.alert_line(src="203.0.113.999:1"), MALFORMED_ALERT),
    (rf.alert_line(src="203.0.113.9:70000"), MALFORMED_ALERT),
    (rf.alert_line(proto="PROTO:999", src="203.0.113.9:0", dst="192.0.2.20:0"), MALFORMED_ALERT),
    (rf.alert_line().replace(" -> ", " => "), MALFORMED_ALERT),
    (rf.alert_line() + " trailing words", MALFORMED_ALERT),
    ("[1:2000001:3]  [Classification: Made Up] [Priority: 3] {TCP} 203.0.113.9:1 -> 192.0.2.20:2", MALFORMED_ALERT),
    ("[1:2000001:3] TEST made-up signature with no trailer at all", MALFORMED_ALERT),
])
def test_an_alert_line_that_cannot_be_typed_is_counted_and_leaves_alert_rules_partial(line, reason):
    """A line that begins as an alert and cannot be typed hides an alert: a counted skip by its reason, offered to
    the mention scan, and a reason no alert rule may read past (never a clean negative)."""
    assert parse_relay_alert(line) is None
    unread: list = []
    fed: dict = {}
    events, skips, errors = normalize_hits([rf.alert_doc(line)], unread=unread, skip_families=fed)
    assert not events and not errors and skips == {reason: 1}
    assert fed == {reason: frozenset({"net_alert"})} and len(unread) == 1
    assert sw.Sweep._unsupported_skips(skips) == skips


@pytest.mark.parametrize("line", [
    "This is Suricata version 7.0.0 RELEASE running in SYSTEM mode",
    "all 4 packet processing threads, 4 management threads initialized, engine started.",
    "Signal Received.  Stopping engine.",
])
def test_a_sensors_own_notices_are_not_alerts_and_poison_nothing(line):
    events, skips, errors = normalize_hits([rf.alert_doc(line)])
    assert not events and not errors
    assert skips == {"relayed syslog program 'suricata' (not an alert line) is not normalized": 1}
    assert sw.Sweep._unsupported_skips(skips) == {}


@pytest.mark.parametrize("line", [
    "rule reload complete [1:2000001:3] mentioned inside a notice",
    "Alert: [1:2000001:3] TEST made-up signature from 203.0.113.9 to 192.0.2.20",
    "  [**] [1:2000001:3] TEST made-up signature [**] {TCP} 203.0.113.9:1 -> 192.0.2.20:2",
    "TEST made-up signature [Classification: Made Up] [Priority: 1] {TCP} 203.0.113.9:1 -> 192.0.2.20:2",
    "11/18/2024-14:00:03.123456  [**] [1:2000001:3] TEST made-up [**] [Classification: x] [Priority: 1] {TCP} bad",
])
def test_an_alert_shaped_line_in_a_form_no_reader_types_is_never_read_as_a_notice(line):
    """A line under the IDS's program that names a signature or carries an alert trailer, in a form the readers
    decline, hides an alert: it is counted under its own reason and leaves every rule reading alerts partial; it
    is never an engine notice that changes nothing."""
    fed: dict = {}
    unread: list = []
    events, skips, errors = normalize_hits([rf.alert_doc(line)], skip_families=fed, unread=unread)
    assert not events and not errors and skips == {UNREAD_ALERT_FORM: 1}
    assert fed == {UNREAD_ALERT_FORM: frozenset({"net_alert"})} and len(unread) == 1
    assert sw.Sweep._unsupported_skips(skips) == skips


def test_the_alert_files_line_form_relayed_through_syslog_is_typed_by_its_existing_reader():
    """A site that relays the alert file's lines (a time and `[**]` markers) instead of the syslog output's: the
    existing reader of that file types them, with the envelope's sensor and time."""
    line = ("11/18/2024-14:00:03.123456  [**] [1:2000001:3] TEST made-up signature [**] [Classification: Made Up] "
            "[Priority: 2] {TCP} 203.0.113.9:4444 -> 192.0.2.20:80")
    [event], skips = _alerts([rf.alert_doc(line)])
    assert not skips and event.host == rf.SENSOR and event.ts == rf.T0
    assert (event.get("alert.signature"), event.get("alert.signature_id"), event.get("source.port")) == (
        "TEST made-up signature", 2000001, 4444)


EVE_LINE = ('{"timestamp":"2024-11-18T14:00:03.123456+0000","flow_id":1,"event_type":"alert","src_ip":"203.0.113.9",'
            '"src_port":4444,"dest_ip":"192.0.2.20","dest_port":80,"proto":"TCP","alert":{"signature_id":2000001,'
            '"signature":"TEST made-up signature","category":"Made Up","severity":1}}')
UNTYPED_FORMS = {
    "unread_form": ("suricata", "Alert: [1:2000001:3] TEST made-up signature from 203.0.113.9 to 192.0.2.20",
                    UNREAD_ALERT_FORM, "net.suricata_alert_stack"),
    # the sensor's JSON event log sent through syslog: any EVE record type, none read here
    "eve_json": ("suricata", EVE_LINE, EVE_OVER_SYSLOG, "net.suricata_alert_stack"),
    "eve_json_dns_rule": ("suricata", EVE_LINE.replace('"alert"', '"dns"', 1), EVE_OVER_SYSLOG,
                          "net.dns_tunnel_shape"),
    # the forms Suricata's documented syslog output and real transports give the same record
    "eve_cee_cookie": ("suricata", "@cee: " + EVE_LINE, EVE_OVER_SYSLOG, "net.suricata_alert_stack"),
    "eve_byte_order_mark": ("suricata", "\ufeff" + EVE_LINE, EVE_OVER_SYSLOG, "net.suricata_alert_stack"),
    "eve_escaped_tab": ("suricata", "#011" + EVE_LINE, EVE_OVER_SYSLOG, "net.suricata_alert_stack"),
    "eve_cut_by_a_size_limit": ("suricata", EVE_LINE[:150], EVE_OVER_SYSLOG, "net.dns_tunnel_shape"),
    "eve_under_its_own_identity": ("suricata-eve", "@cee:" + EVE_LINE, EVE_OVER_SYSLOG, "net.dns_tunnel_shape"),
    # another IDS's syslog alert output: the very line, under a program whose alerts no reader types
    "other_program": ("snort", rf.alert_line(prio=1), OTHER_PROGRAM_ALERT, "net.suricata_alert_stack"),
    "other_program_portless": ("snort", "[1:2000001:3] TEST made-up signature {ICMP} 203.0.113.9 -> 192.0.2.20",
                               OTHER_PROGRAM_ALERT, "net.suricata_alert_stack"),
    "other_program_marked": ("snort", "[**] " + rf.alert_line(prio=1), OTHER_PROGRAM_ALERT,
                             "net.suricata_alert_stack"),
}


@pytest.mark.parametrize("form", sorted(UNTYPED_FORMS))
def test_alert_cells_are_partial_never_no_events_when_an_alert_line_was_not_typed(tmp_path, form):
    """A target whose alert lines are in a form no reader types has no alert event; the cell of a rule reading what
    the line could hold is partial with the reason for that partition and for the window, on a host source and on a
    sensor's alert feed alike. It never reads "no events"."""
    program, body, reason, rule = UNTYPED_FORMS[form]
    docs = [rf.relay_doc(program, body, logsource=rf.SENSOR, address=rf.SENSOR_ADDRESS, native_id=f"n{n}",
                         when=rf.T0 + timedelta(seconds=n)) for n in range(3)]
    fed: dict = {}
    events, skips, errors = normalize_hits(copy.deepcopy(docs), skip_families=fed)
    assert not events and not errors and skips == {reason: 3}
    assert "net_alert" in fed[reason] and sw.Sweep._unsupported_skips(skips) == skips
    assert ("dns_query" in fed[reason]) is (reason == EVE_OVER_SYSLOG)
    for index, contract in ((rf.ALERT_INDEX, _contracts()[rf.ALERT_INDEX]),
                            (rf.SYSLOG_INDEX, _contracts()[rf.SYSLOG_INDEX])):
        placed = [{**doc, "_index": index} for doc in docs]
        result = rf.run_sweep(tmp_path / index, {index: placed}, {index: contract})
        cells = [row for row in result["cells"] if row["rule_id"] == rule
                 and row["target"] == index and row["partition"] != "window"]
        assert cells and {row["state"] for row in cells} <= {"evaluated_partial", "positive_only_partial"}, index
        assert reason in " ".join(str(row["detail"]["reasons"]) for row in cells)
        window = next(row for row in result["cells"] if row["rule_id"] == rule
                      and row["partition"] == "window" and row["target"] == "*")
        assert window["state"] in ("evaluated_partial", "positive_only_partial")
        assert result["stats"]["skips"] == {reason: 3}
        assert any("unsupported_records=3" in text for text in result["partial"])


@pytest.mark.parametrize("program", ["bash", "logger", "sshd", "snort", "suricata-update"])
def test_an_alert_line_under_another_program_is_never_an_alert_and_never_reads_as_nothing(tmp_path, program):
    """The alert line under a program whose alerts no reader types (another IDS, a shell that quotes one) is no
    typed alert: it is counted as an alert-shaped line not typed, offered to the mention scan, and the alert rule's
    cells for its partition are partial with that reason."""
    unread: list = []
    events, skips, errors = normalize_hits([rf.relay_doc(program, rf.alert_line())], unread=unread)
    assert not errors and not [event for event in events if event.family == "net_alert"]
    assert skips == {OTHER_PROGRAM_ALERT: 1} and len(unread) == 1
    result = rf.run_sweep(tmp_path, {rf.SYSLOG_INDEX: [rf.relay_doc(program, rf.alert_line())]},
                          {rf.SYSLOG_INDEX: _contracts()[rf.SYSLOG_INDEX]})
    cells = [row for row in result["cells"] if row["rule_id"] == "net.suricata_alert_stack"
             and row["target"] in (rf.SYSLOG_INDEX, "*")]
    assert cells and {row["state"] for row in cells} == {"evaluated_partial"}
    assert OTHER_PROGRAM_ALERT in str([row["detail"] for row in cells if row["target"] == rf.SYSLOG_INDEX])
    assert not _stack(result)


@pytest.mark.parametrize("program,body", [
    ("made-up-daemon", "[12:34:56] worker started"),
    ("nginx", "upstream timed out [12:00:01] while reading response header"),
    ("made-up-daemon", "[1:2:3] step one of three"),
    ("made-up-daemon", "job [10:20:30] moved 192.0.2.1 -> 192.0.2.2"),
    ("made-up-daemon", "operator note: saw [1:2000001:3] TEST quoted alert [Classification: x] [Priority: 1] today"),
    ("made-up-daemon", "[**] restarting [**]"),
])
def test_clock_times_and_quoted_alerts_in_ordinary_lines_stay_lines_of_their_program(tmp_path, program, body):
    """A bracketed clock time, a numbered step or an alert quoted in the middle of a line is ordinary syslog: the
    line is counted under its program, no reason says an alert-shaped line was seen, and no alert cell is partial
    for it."""
    assert _CLOCK_REASON_PREFIX
    fed: dict = {}
    events, skips, errors = normalize_hits([rf.relay_doc(program, body)], skip_families=fed)
    assert not events and not errors and not fed
    assert skips == {f"relayed syslog program {program!r} is not normalized": 1}
    assert sw.Sweep._unsupported_skips(skips) == {}
    result = rf.run_sweep(tmp_path, {rf.SYSLOG_INDEX: [rf.relay_doc(program, body)]},
                          {rf.SYSLOG_INDEX: _contracts()[rf.SYSLOG_INDEX]})
    states = {row["state"] for row in result["cells"] if row["rule_id"] == "net.suricata_alert_stack"}
    assert "evaluated_partial" not in states and not result["partial"]


_CLOCK_REASON_PREFIX = OTHER_PROGRAM_ALERT


# ------------------------------------------------------------------------------------------------ one alert, one event
def _copies(line=None, when=rf.T0, n=0):
    """The same alert line as its two indices hold it: differing only in how the envelope's fields are typed."""
    line = line or rf.alert_line()
    return (rf.alert_doc(line, when=when, native_id=f"s{n}", index=rf.SYSLOG_INDEX, variant="text"),
            rf.alert_doc(line, when=when, native_id=f"a{n}", index=rf.ALERT_INDEX, variant="numeric"))


def test_an_alerts_identity_is_its_line_and_its_document_and_its_copy_is_known_by_the_line():
    in_syslog, in_alerts = _copies()
    [first], _ = _alerts([in_syslog])
    [second], _ = _alerts([in_alerts])
    # two documents are two events; what tells that they hold one alert is the line's own key
    assert first.id != second.id
    assert first.get("alert.line_identity") == second.get("alert.line_identity")
    assert {k: v for k, v in _values(first).items() if k != "alert.sender_attested"} == {
        k: v for k, v in _values(second).items() if k != "alert.sender_attested"}
    fields = parse_relay_alert(rf.alert_line()).fields
    base = alert_content_key(rf.SENSOR, rf.T0, fields)
    assert base == first.get("alert.line_identity") and len(base) == 32
    assert base == alert_content_key(rf.SENSOR, rf.T0 + timedelta(microseconds=999), fields)
    different = [
        alert_content_key("sensor2", rf.T0, fields),
        alert_content_key(rf.SENSOR, rf.T0 + timedelta(milliseconds=1), fields),
        *[alert_content_key(rf.SENSOR, rf.T0, parse_relay_alert(rf.alert_line(**change)).fields) for change in (
            {"sid": 2000002}, {"rev": 4}, {"gid": 3}, {"proto": "UDP"}, {"src": "203.0.113.9:4445"},
            {"src": "203.0.113.10:4444"}, {"dst": "192.0.2.20:81"}, {"dst": "192.0.2.21:80"}, {"action": "[Drop] "})],
    ]
    assert len({base, *different}) == len(different) + 1
    # a record read again (a resumed partition, a later query) is the same event
    [again], _ = _alerts([_copies()[0]])
    assert again.id == first.id


@pytest.mark.parametrize("order", ["syslog_first", "alerts_first"])
def test_the_two_copies_in_one_batch_are_one_alert_citing_both_records(order):
    in_syslog, in_alerts = _copies()
    hits = [in_syslog, in_alerts] if order == "syslog_first" else [in_alerts, in_syslog]
    [event], skips = _alerts(hits)
    assert skips == {RELAY_ALERT_DUPLICATE: 1}
    assert sorted((ref.target, ref.native_id) for ref in event.raw) == [(rf.ALERT_INDEX, "a0"),
                                                                        (rf.SYSLOG_INDEX, "s0")]


def test_identical_lines_of_one_index_are_separate_alerts_however_they_are_read(tmp_path):
    """A signature that fires twice on one flow in one millisecond writes two identical lines: two alerts, never
    one, whether the two documents are read in one batch, in two, or one at a time by a later query. Each index
    that holds the line holds both; the other index's lines are their copies."""
    line = rf.alert_line()

    def docs(index, variant, ids):
        return [rf.alert_doc(line, native_id=native_id, index=index, variant=variant) for native_id in ids]

    together, skips = _alerts(docs(rf.ALERT_INDEX, "numeric", ["a1", "a2"]))
    assert len(together) == 2 and not skips and len({event.id for event in together}) == 2
    apart = [_alerts(docs(rf.ALERT_INDEX, "numeric", [native_id]))[0][0] for native_id in ("a2", "a1")]
    assert {event.id for event in apart} == {event.id for event in together}          # never merged across batches
    assert len({event.get("alert.line_identity") for event in together}) == 1
    # both indices in one batch: two alerts, each citing its own copy
    both, skips = _alerts(docs(rf.ALERT_INDEX, "numeric", ["a2", "a1"]) + docs(rf.SYSLOG_INDEX, "text", ["s1", "s2"]))
    assert len(both) == 2 and skips == {RELAY_ALERT_DUPLICATE: 2}
    assert sorted(sorted(ref.native_id for ref in event.raw) for event in both) == [["a1", "s1"], ["a2", "s2"]]
    # read as a sweep reads them, a document at a time: the first index's two lines are two alerts, the other
    # index's two lines are their copies
    stage = stage_mod.EventStage(tmp_path)
    try:
        fresh_total, copies_total = 0, 0
        for index, variant, ids in ((rf.ALERT_INDEX, "numeric", ["a1", "a2"]), (rf.SYSLOG_INDEX, "text", ["s1", "s2"])):
            for native_id in ids:
                events, _ = _alerts(docs(index, variant, [native_id]))
                fresh, again = stage.unique_windows(events, producers=(RELAY_ALERT_NORMALIZER,))
                assert not again
                found, refused, _why = stage.relay_alert_copies(
                    [(event.get("alert.line_identity"), index, event.id) for event in fresh])
                assert not refused
                fresh_total += len(fresh) - len(found)
                copies_total += len(found)
        assert (fresh_total, copies_total) == (2, 2)
    finally:
        stage.close()


def test_copies_read_in_different_partitions_and_targets_are_found_in_the_disk_backed_store(tmp_path):
    """The copies are read minutes apart, from other targets and partitions: the stage's store (SQLite on the stage
    volume, charged to the hunt's state budget) recognizes each by its line, in either read order, names the event
    the line was first read as, and holds one short row per line and no event or record body. A record read again
    from the same target is the same event, never a copy."""
    lines = [rf.alert_line(2000001 + n, src=f"203.0.113.9:{4000 + n}") for n in range(50)]
    pairs = [_copies(line, when=rf.T0 + timedelta(seconds=n), n=n) for n, line in enumerate(lines)]
    for first, second in ((0, 1), (1, 0)):
        stage = stage_mod.EventStage(tmp_path)
        targets = (rf.SYSLOG_INDEX, rf.ALERT_INDEX)
        try:
            originals = {}
            for batch in ([pair[first] for pair in pairs[:25]], [pair[first] for pair in pairs[25:]]):
                events, _ = _alerts(batch)
                fresh, again = stage.unique_windows(events, producers=(RELAY_ALERT_NORMALIZER,))
                found, refused, _why = stage.relay_alert_copies(
                    [(event.get("alert.line_identity"), targets[first], event.id) for event in fresh])
                assert len(fresh) == 25 and not again and not found and not refused
                originals.update({event.get("alert.line_identity"): event.id for event in fresh})
            reread, again = stage.unique_windows(_alerts([pairs[0][first]])[0], producers=(RELAY_ALERT_NORMALIZER,))
            assert not reread and len(again) == 1                       # the same document, read again
            later, _ = _alerts([pair[second] for pair in reversed(pairs)])
            fresh, again = stage.unique_windows(later, producers=(RELAY_ALERT_NORMALIZER,))
            assert len(fresh) == 50 and not again
            found, refused, _why = stage.relay_alert_copies(
                [(event.get("alert.line_identity"), targets[second], event.id) for event in fresh])
            assert not refused and len(found) == 50
            assert all(found[position] == originals[event.get("alert.line_identity")]
                       for position, event in enumerate(fresh))
            assert stage.windows_db.execute("SELECT count(*) FROM relay_alert").fetchone()[0] == 50
            assert stage.db.execute("SELECT count(*) FROM event").fetchone()[0] == 0
        finally:
            stage.close()


def test_the_copy_store_refuses_honestly_under_its_budget(tmp_path):
    from romulus.detect.bounded import StateBudget

    budget = StateBudget(tmp_path, disk_total=64 * 1024, reserve=0)
    budget.plan(2)
    account = budget.account("windows_seen")
    stage = stage_mod.EventStage(tmp_path, budget=budget, windows_account=account)
    try:
        assert stage.relay_alert_copies([("k1", "a", "e1")]) == ({}, 0, "")
        budget.force_full("dedup floor spent (test)", lambda candidate: candidate is account)
        found, refused, why = stage.relay_alert_copies([("k1", "b", "e9"), ("k2", "a", "e2")])
        assert found == {0: "e1"} and refused == 1 and "dedup floor spent" in why   # a known line is still found
        assert stage.relay_alert_copies([("k2", "b", "e3")])[0] == {}               # the refused one is not known
    finally:
        stage.close()


# ---- who sent the line -------------------------------------------------------------------------------------------
def test_an_alert_line_from_a_general_syslog_sender_keeps_its_lane_and_says_who_relayed_it(tmp_path):
    """Any host that reaches the relay can write a line under the IDS's program (`logger -t suricata`), so a relayed
    alert says whether its sender is an alert feed by the target's inventory, and why not when it is not. That is
    information for the analyst: the finding keeps the lane the alerts' priority and classification give (attack
    activity is never demoted for where it was relayed from), and its claim and notes carry the statement."""
    forged = rf.relay_doc("suricata", rf.alert_line(prio=1), logsource="host7", address="192.0.2.77", native_id="f1")
    general = contract_from_types(rf.SYSLOG_INDEX, rf.relay_types("text"), relay_alert_senders=("sensor1",))
    [event], _ = _alerts([forged], contract=general)
    assert event.get("alert.sender_attested") is False
    assert event.get("alert.sender_attestation") == UNATTESTED_OTHER_SENDER
    assert f"{UNATTESTED_ALERT_CAVEAT}: {UNATTESTED_OTHER_SENDER}" in event.caveats
    for contract, why in ((None, UNATTESTED_NO_INVENTORY),
                          (contract_from_types(rf.SYSLOG_INDEX, rf.relay_types("text")), UNATTESTED_INCOMPLETE)):
        [event], _ = _alerts([rf.alert_doc(index=rf.SYSLOG_INDEX)], contract=contract)
        assert (event.get("alert.sender_attested"), event.get("alert.sender_attestation")) == (False, why)
    [event], _ = _alerts([rf.alert_doc(index=rf.SYSLOG_INDEX)], contract=general)
    assert event.get("alert.sender_attested") is True
    assert not [caveat for caveat in event.caveats if caveat.startswith(UNATTESTED_ALERT_CAVEAT)]
    [event], _ = _alerts([rf.alert_doc()], contract=_contracts()[rf.ALERT_INDEX])
    assert event.get("alert.sender_attested") is True                 # a target that holds only alert lines

    docs = [rf.relay_doc("suricata", rf.alert_line(2000001 + n, prio=1, src=f"203.0.113.9:{4000 + n}"),
                         logsource="host7", address="192.0.2.77", native_id=f"f{n}",
                         when=rf.T0 + timedelta(seconds=n)) for n in range(3)]
    result = rf.run_sweep(tmp_path / "general", {rf.SYSLOG_INDEX: docs}, {rf.SYSLOG_INDEX: general})
    [finding] = _stack(result)
    assert finding["lane"] == "high" and "Suricata raised 3 " in finding["claim"]        # priority 1: never demoted
    assert "relayed from a sender the source inventory does not show to be an alert feed" in finding["claim"]
    assert UNATTESTED_OTHER_SENDER in finding["claim"]
    docs = [rf.alert_doc(rf.alert_line(2000001 + n, prio=1, src=f"203.0.113.9:{4000 + n}"), index=rf.SYSLOG_INDEX,
                         variant="text", native_id=f"g{n}", when=rf.T0 + timedelta(seconds=n)) for n in range(3)]
    result = rf.run_sweep(tmp_path / "sensor", {rf.SYSLOG_INDEX: docs}, {rf.SYSLOG_INDEX: general})
    [finding] = _stack(result)
    assert finding["lane"] == "high" and "alert feed" not in finding["claim"]


# ------------------------------------------------------------------------------------------------ through the sweep
def _site_docs(alerts: int = 6, *, repeated: bool = True):
    """A site's two relay indices over ten minutes: the syslog index holds host lines and every alert line, the
    alert index the alert lines again. One alert line is written twice in the same millisecond."""
    syslog, alert_index = [], []
    for n in range(alerts):
        when = rf.T0 + timedelta(minutes=n)
        line = rf.alert_line(2000001 + n, prio=1, src=f"203.0.113.9:{4000 + n}")
        for copy_number in range(2 if repeated and n == 0 else 1):
            syslog.append(rf.alert_doc(line, when=when, native_id=f"s{n}-{copy_number}", index=rf.SYSLOG_INDEX,
                                       variant="text"))
            alert_index.append(rf.alert_doc(line, when=when, native_id=f"a{n}-{copy_number}", index=rf.ALERT_INDEX,
                                            variant="numeric"))
    for n in range(12):
        syslog.append(rf.relay_doc("sshd", f"Failed password for invalid user user{n} from 203.0.113.9 port "
                                           f"{5000 + n} ssh2", when=rf.T0 + timedelta(seconds=20 * n),
                                   native_id=f"h{n}"))
    syslog.append(rf.relay_doc("auditbeat", "2025-01-01T00:00:00.000Z#011INFO#011made-up metrics",
                               when=rf.T0 + timedelta(seconds=5), native_id="u1"))
    return syslog, alert_index


def _contracts():
    # the general index's inventory names no alert-only sender (its sensors also send other programs); the alert
    # index holds only alert lines
    return {rf.SYSLOG_INDEX: contract_from_types(rf.SYSLOG_INDEX, rf.relay_types("text"), relay_alert_senders=()),
            rf.ALERT_INDEX: contract_from_types(rf.ALERT_INDEX, rf.relay_types("numeric"), role="network",
                                                os_family="unknown")}


def _stack(result):
    return [row for row in result["candidates"] if row["rule_id"] == "net.suricata_alert_stack"]


@pytest.mark.parametrize("order", ["syslog_first", "alerts_first"])
def test_the_alert_rules_fire_once_on_relayed_alerts_indexed_twice(tmp_path, monkeypatch, order):
    """Both indices are swept (in either order, in partitions small enough that the copies are read in different
    ones): the existing alert rule, unchanged, reports each alert once."""
    monkeypatch.setattr(sw, "PARTITION_MAX_DOCS", 4)
    syslog, alert_index = _site_docs()
    docs = ({rf.SYSLOG_INDEX: syslog, rf.ALERT_INDEX: alert_index} if order == "syslog_first"
            else {rf.ALERT_INDEX: alert_index, rf.SYSLOG_INDEX: syslog})
    result = rf.run_sweep(tmp_path, docs, _contracts())
    stats = result["stats"]
    assert stats["records"] == len(syslog) + len(alert_index) and stats["errors"] == 0 and not result["partial"]
    assert stats["partitions"] > 4                                      # the copies were read partitions apart
    assert stats["linux_shapes"] == {rf.SYSLOG_INDEX: {"linux.text:syslog relay": len(syslog)},
                                     rf.ALERT_INDEX: {"linux.text:syslog relay": len(alert_index)}}
    # seven alerts (six signatures, one line written twice), each read from two indices: seven events, and the
    # other index's seven lines counted as their copies under their own reason
    assert stats["skips"][COPY_SKIP] == 7 and "duplicate typed event across source partitions" not in stats["skips"]
    assert stats["skips"]["relayed syslog program 'auditbeat' is not normalized"] == 1
    [finding] = _stack(result)
    # priority 1, as the same alerts from EVE, whichever index was read first
    assert finding["lane"] == "high"
    # The claim agrees with the records it cites. Read first from the general index, the cited lines carry that
    # index's caveat and the claim says the sensors' own feed holds the same lines; read first from the feed, the
    # cited lines are the feed's and nothing needs saying.
    if order == "syslog_first":
        cited = len(finding["event_ids"])
        assert (f"{cited} of the {cited} cited line(s) relayed from a general syslog sender are also in a sensor's "
                f"own alert feed, which attests those.") in finding["claim"]
        assert "do not show that the IDS engine wrote them" not in finding["claim"]
    else:
        assert "alert feed" not in finding["claim"]

    assert "Suricata raised 7 'Made Up Classification' alert(s)" in finding["claim"]
    assert "across 6 distinct signature(s) for traffic from 203.0.113.9 to 192.0.2.20" in finding["claim"]
    cells = {(row["rule_id"], row["target"]): row for row in result["cells"] if row["partition"] == "window"}
    assert cells[("net.suricata_alert_stack", "*")]["state"] == "matched"
    assert cells[("net.suricata_alert_stack", "*")]["evaluated"] == 7
    # the host lines of the same index reached the host rules
    assert {"host.ssh_password_spraying"} <= {row["rule_id"] for row in result["candidates"]}
    stored = [row for row in result["events"] if row["family"] == "net_alert"]
    assert stored and all(row["normalizer"] == RELAY_ALERT_NORMALIZER for row in stored)
    # What a sweep does with the second copy: the two indices are read as separate partitions, so the copy is
    # recognized by the id store and counted. A cited alert names the document of the index read first; the copy's
    # document joins a citation only when its alert was already stored (a rule that publishes at once).
    first = rf.SYSLOG_INDEX if order == "syslog_first" else rf.ALERT_INDEX
    second = rf.ALERT_INDEX if order == "syslog_first" else rf.SYSLOG_INDEX
    records = {row["id"]: row["target"] for row in result["raw"]}
    assert all(len(row["raw_ids"]) == 1 for row in stored)
    assert {records[row["raw_ids"][0]] for row in stored} == {first}
    states: dict[str, set[str]] = {first: set(), second: set()}
    for row in result["cells"]:
        if row["rule_id"] == "net.suricata_alert_stack" and row["target"] in states:
            states[row["target"]].add(row["state"])
    # the alert rule evaluated the alerts where they were read first; in the other index every alert line was a
    # copy: its partitions that held alert lines are evaluated (their lines accounted for), never "no events"
    assert "evaluated_complete" in states[first]
    copied = [row for row in result["cells"] if row["rule_id"] == "net.suricata_alert_stack"
              and row["target"] == second and (row["detail"] or {}).get("relayed_alert_copies")]
    assert sum(row["detail"]["relayed_alert_copies"] for row in copied) == 7
    assert {row["state"] for row in copied} == {"evaluated_complete"}


@pytest.mark.parametrize("order", ["syslog_first", "alerts_first"])
def test_only_the_cited_lines_a_feed_copy_repeats_are_said_to_be_attested(tmp_path, order):
    """Three alert lines in the general index, of which the sensor's own feed holds one. Read first from the general
    index, the claim says one of the three cited lines is attested by the feed and gives the reason for the other
    two; it never says all are. Read first from the feed, the feed's line is cited as it is and the two other lines
    carry their own statement."""
    lines = [rf.alert_line(2000001 + n, prio=1, src=f"203.0.113.9:{4000 + n}") for n in range(3)]
    syslog = [rf.alert_doc(line, when=rf.T0 + timedelta(seconds=n), native_id=f"s{n}", index=rf.SYSLOG_INDEX,
                           variant="text") for n, line in enumerate(lines)]
    feed = [rf.alert_doc(lines[1], when=rf.T0 + timedelta(seconds=1), native_id="a1", index=rf.ALERT_INDEX)]
    docs = ({rf.SYSLOG_INDEX: syslog, rf.ALERT_INDEX: feed} if order == "syslog_first"
            else {rf.ALERT_INDEX: feed, rf.SYSLOG_INDEX: syslog})
    result = rf.run_sweep(tmp_path, docs, _contracts())
    [finding] = _stack(result)
    assert finding["lane"] == "high" and "Suricata raised 3 " in finding["claim"]
    assert result["stats"]["skips"][COPY_SKIP] == 1
    if order == "syslog_first":
        assert ("1 of the 3 cited line(s) relayed from a general syslog sender are also in a sensor's own alert "
                "feed, which attests those. For the other 2, the records do not show that the IDS engine wrote "
                "them") in finding["claim"]
    else:
        assert "These alerts are syslog lines relayed from a sender the source inventory does not show" in (
            finding["claim"])
        assert "Other alerts of this group are from an attested source." in finding["claim"]
    assert "cited line(s) relayed" not in finding["claim"] or "3 of the 3" not in finding["claim"]


@pytest.mark.parametrize("order", ["syslog_first", "alerts_first"])
def test_an_alert_index_holding_weeks_outside_the_window_changes_nothing_inside_it(tmp_path, monkeypatch, order):
    """The alert index keeps weeks of alert lines beside the hunt window's (the syslog index holds only the window's
    days). Records outside the window are never read, the same line at the same time of another day is another
    alert, and each alert inside the window is one event whose copy is counted, whichever index is read first."""
    monkeypatch.setattr(sw, "PARTITION_MAX_DOCS", 50)
    low, high = rf.window(30)
    inside = [(rf.T0 + timedelta(minutes=n), rf.alert_line(2000001 + n, prio=1, src=f"203.0.113.9:{4000 + n}"))
              for n in range(5)]
    syslog = [rf.alert_doc(line, when=when, native_id=f"s{n}", index=rf.SYSLOG_INDEX, variant="text")
              for n, (when, line) in enumerate(inside)]
    syslog += [rf.relay_doc("made-up-daemon", "started", when=rf.T0 + timedelta(seconds=n), native_id=f"u{n}")
               for n in range(3)]
    alert_index = [rf.alert_doc(line, when=when, native_id=f"a{n}", index=rf.ALERT_INDEX, variant="numeric")
                   for n, (when, line) in enumerate(inside)]
    outside = 0
    for day in (*range(-20, 0), *range(1, 9)):
        for n, (when, line) in enumerate(inside):
            # the very same lines at the same time of day, on days the hunt does not cover
            alert_index.append(rf.alert_doc(line, when=when + timedelta(days=day), native_id=f"o{day}-{n}",
                                            index=rf.ALERT_INDEX, variant="numeric"))
            outside += 1
        for n in range(40):
            alert_index.append(rf.alert_doc(
                rf.alert_line(2001000 + n, msg="TEST made-up alert of another day", prio=1),
                when=rf.T0 + timedelta(days=day, seconds=17 * n), native_id=f"x{day}-{n}", index=rf.ALERT_INDEX,
                variant="numeric"))
            outside += 1
    assert outside == 28 * 45 and len(alert_index) == 5 + outside
    docs = ({rf.SYSLOG_INDEX: syslog, rf.ALERT_INDEX: alert_index} if order == "syslog_first"
            else {rf.ALERT_INDEX: alert_index, rf.SYSLOG_INDEX: syslog})
    offered: list[tuple[int, int]] = []
    remember = stage_mod.EventStage.relay_alert_copies

    def counting(self, observed):
        found, refused, why = remember(self, observed)
        offered.append((len(observed) - len(found), len(found)))
        return found, refused, why

    monkeypatch.setattr(stage_mod.EventStage, "relay_alert_copies", counting)
    result = rf.run_sweep(tmp_path, docs, _contracts(), start=low, end=high)
    stats = result["stats"]
    assert stats["records"] == len(syslog) + 5 and stats["errors"] == 0 and not result["partial"]
    assert stats["linux_shapes"][rf.ALERT_INDEX] == {"linux.text:syslog relay": 5}
    assert stats["skips"][COPY_SKIP] == 5
    [finding] = _stack(result)
    assert "Suricata raised 5 'Made Up Classification' alert(s)" in finding["claim"]
    assert "across 5 distinct signature(s)" in finding["claim"] and "another day" not in finding["claim"]
    # the id store was offered the window's alerts only, once new and once as copies: nothing outside the window
    # was read or remembered
    assert (sum(new for new, _copies_seen in offered), sum(copies for _new, copies in offered)) == (5, 5)


def test_a_window_boundary_alert_is_inside_at_the_start_and_outside_at_the_end(tmp_path):
    low, high = rf.window(10)
    docs = [rf.alert_doc(rf.alert_line(2000001, msg="TEST at the start", prio=1), when=low, native_id="b1"),
            rf.alert_doc(rf.alert_line(2000002, msg="TEST at the end", prio=1), when=high, native_id="b2"),
            rf.alert_doc(rf.alert_line(2000003, msg="TEST just inside", prio=1),
                         when=high - timedelta(milliseconds=1), native_id="b3")]
    result = rf.run_sweep(tmp_path, {rf.ALERT_INDEX: docs}, {rf.ALERT_INDEX: _contracts()[rf.ALERT_INDEX]},
                          start=low, end=high)
    claims = " ".join(row["claim"] for row in _stack(result))
    assert result["stats"]["records"] == 2
    assert "TEST at the start" in claims and "TEST just inside" in claims and "TEST at the end" not in claims


def test_a_refused_dedup_store_leaves_alert_rules_partial_and_says_what_may_be_counted_twice(tmp_path):
    """When the hunt's state budget refuses the id store, nothing is withheld: the alerts are evaluated, a copy read
    later is evaluated again, and every rule reading alerts is partial on those partitions with the reason."""
    syslog, alert_index = _site_docs(alerts=3, repeated=False)

    def spend(sweep):
        # the id store's own account of the hunt's state budget, put into no-growth mode before anything is read
        account = sweep._windows_seen_account = sweep.budget.account("windows_seen")
        sweep.budget.force_full("dedup floor spent (test)", lambda candidate: candidate is account)

    result = rf.run_sweep(tmp_path, {rf.SYSLOG_INDEX: syslog, rf.ALERT_INDEX: alert_index}, _contracts(),
                          before=spend)
    cells = [row for row in result["cells"] if row["rule_id"] == "net.suricata_alert_stack"
             and row["partition"] != "window" and row["target"] in (rf.SYSLOG_INDEX, rf.ALERT_INDEX)]
    assert cells and {row["state"] for row in cells} == {"evaluated_partial"}
    reasons = " ".join(str(row["detail"].get("reasons")) for row in cells)
    assert "relayed alert dedup state refused" in reasons and "dedup floor spent (test)" in reasons
    assert "may include duplicates" in reasons
    # a rule that reads no alerts is not made partial by it
    others = [row for row in result["cells"] if row["rule_id"] == "host.ssh_password_spraying"
              and row["target"] == rf.SYSLOG_INDEX and row["partition"] != "window"]
    assert others and "relayed alert dedup" not in " ".join(str(row["detail"]) for row in others)
    [finding] = _stack(result)
    assert "Suricata raised 6 " in finding["claim"]                    # stated as it was counted, with the reason
