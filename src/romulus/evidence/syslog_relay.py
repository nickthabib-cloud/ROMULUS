"""Syslog lines a relay indexed as flat documents, and the IDS alert lines a sensor sends through syslog.

The envelope. A relay that parses the syslog header itself (Logstash's syslog input with ECS compatibility off, or a
grok of `SYSLOGLINE` followed by the syslog_pri filter) indexes one flat document per line and names no dataset:
- `logsource`: the header's host name (grok `SYSLOGHOST:logsource`), the machine that wrote the line;
- `host`: a string, the address the relay received the line from (the input sets it from the socket's peer);
- `program` and `pid`: the header's tag (grok `SYSLOGPROG`: `%{PROG:program}(?:\\[%{POSINT:pid}\\])?`); the pid is a
  string as grok captures it, an integer when the pipeline converts it, absent for a tag without one;
- `priority`, `facility`, `severity` (integers, `priority == facility * 8 + severity`) with `facility_label` and
  `severity_label` from the syslog input; `syslog_pri`, `syslog_facility_code`, `syslog_severity_code`,
  `syslog_facility` and `syslog_severity` from the syslog_pri filter;
- `message`: the line's body only (the grok overwrites it), still ending with the newline the transport framed it with;
- `@timestamp`: the header's time, an ISO 8601 string or an epoch-millisecond integer (both are valid `date` source
  values, and `_source` returns whichever the pipeline wrote).
Sources: logstash-plugins/logstash-input-syslog `lib/logstash/inputs/syslog.rb`, logstash-plugins/logstash-filter-
syslog_pri `lib/logstash/filters/syslog_pri.rb`, logstash-plugins/logstash-patterns-core `patterns/legacy/linux-syslog`
and `grok-patterns`.

A document is this envelope by its shape alone (`is_relay_syslog`); a field named `type` or `tags` is site-chosen and
never read. A document that carries any ECS object another shipper writes (`event`, `host` as an object, `log`,
`process`, `agent`, `input`, `data_stream`, `ecs`, `winlog`), a Windows event marker or an Arkime session's packet
times is not this envelope.

The host. A syslog header's host name is whatever the sending machine calls itself. It is read as the other text
headers are (lower case, without a trailing dot, its first label), and a name that names no one machine (`localhost`,
`-`, `(none)`, an empty name, a loopback address) is never a host identity: every machine that says `localhost` would
become one host. Such a line's host is the address the relay received it from (the string `host`), and the event
says so; with neither, the event has no host.

Who sent an alert line. Any host that can reach the relay can write a line under the IDS's program name (`logger -t
suricata`). The envelope cannot show that a line came from the IDS engine, so an alert line is attested as the
sensor's only when its sender is one the target's inventory shows sending nothing but alert lines
(`alert_sender_attestation`). Every other relayed alert is typed with a caveat, a typed marker and the reason
attestation was not available. Attestation is information for the analyst: it never lowers an alert's lane.

Whose address the peer is. The string `host` is the address the relay received the line from. It is the sending
machine's own address only when the source inventory shows that address sending under one header name; behind a
forwarding relay several machines share it. It is always typed as the line's source address
(`log.source.address`), and as the host's own address (`host.ip`) only with that one-to-one evidence.

The body. rsyslog replaces a control character it receives with its escape prefix and the character's three-digit
octal code (`$EscapeControlCharactersOnReceive`, `$ControlCharacterEscapePrefix`), so a tab arrives as the four
characters `#011` under the `#` prefix. `relay_line` reads that sequence as a tab, removes the trailing line end and
the leading spaces a sender left after the tag's colon, and leaves every other character as it is. A line that held
the literal text `#011` is read the same way: the escape is not reversible.

The alert line. Suricata's syslog alert output (src/alert-syslog.c, `AlertSyslogIPv4`/`AlertSyslogIPv6`) writes one
line per alert, with no time and no `[**]` markers:
    `[Drop] [gid:sid:rev] <msg> [Classification: <class>] [Priority: <n>] {<proto>} <src>:<sp> -> <dst>:<dp>`
`[Drop] ` marks a packet dropped in IPS mode and `[wDrop] ` one a drop rule matched outside it; a protocol without a
name prints as `PROTO:nnn` (the IPv6 writer prints a literal `03` before the number); IPv6 addresses print without
brackets (the port is after the last colon; `PrintInet`
writes all eight groups). The message is printed raw, so the last ` [Classification: ` begins the trailer. Unlike
fast.log, the syslog output prints the packet's port slots as they are for ICMP too (src/decode.h overlays them with
the ICMP type and code bytes), so for an ICMP alert those numbers are neither ports nor a portable type and code: they
are not typed. Other IDS syslog outputs of this family omit the number slots for ICMP (`{ICMP} a -> b`) or the
classification block; both are read. A decoder-event alert (`AlertSyslogDecoderEvent`: `[**] [Raw pkt: ...`) names no
addresses and is not typed.

Every parser here is linear in the line's length: fixed-string searches, and one bounded expression over a trailer
that is cut to `MAX_TRAILER` characters first.
"""
from __future__ import annotations

import hashlib
import ipaddress
import math
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from romulus.evidence.linux_service_text import _endpoint, _ip
from romulus.evidence.linux_text_types import ParsedLine
from romulus.evidence.typed import Outcome

# The producer of typed alerts read from relayed syslog lines. Their event id is the alert's own identity (sensor,
# time, signature, protocol and endpoints), never the document's, so a line indexed twice is one event.
RELAY_ALERT_NORMALIZER = "suricata-syslog@2"
# The producer in the event ids of typed host events read from relayed lines. The readers are the shared text
# readers, so the events carry their normalizer; the id carries this version, so events typed under an earlier
# reading of the envelope (its host identity among them) are never reused.
RELAY_NORMALIZER = "syslog-relay@2"
# The name relayed lines are counted under among a target's record shapes.
RELAY_SHAPE = "linux.text:syslog relay"
MAX_PROGRAM_CHARS = 256
MAX_HOST_CHARS = 255
MAX_BODY_CHARS = 65_536            # a longer body is counted as too long, as a text line is
MAX_TRAILER = 512                  # "] {PROTO} <address>:<port> -> <address>:<port>" is far shorter
PROGRAM_SHOWN = 64                 # characters of a program name shown in a skip reason
ALERT_PROGRAMS = frozenset({"suricata"})

# Objects only other shippers write: a document holding one is theirs, whatever else it carries.
_FOREIGN_OBJECTS = ("event", "data_stream", "log", "process", "agent", "input", "ecs", "winlog", "Event", "suricata",
                    "zeek", "journald", "auditd", "system", "syslog")
# Top-level names of other flat shapes (dotted ECS names a pipeline wrote as literal keys, Windows event exports,
# Suricata EVE and Zeek records).
_FOREIGN_KEYS = ("event.dataset", "data_stream.dataset", "event.module", "host.name", "event.original", "input.type",
                 "log.file.path", "Channel", "EventID", "SourceName", "event_type", "_path", "firstPacket",
                 "lastPacket")
# Header host names that name no one machine: a host identity is never taken from them.
NONUNIQUE_HOSTS = frozenset({"localhost", "localhost4", "localhost6", "ip6-localhost", "ip6-loopback", "-",
                             "(none)", "none", "unknown"})
PEER_HOST_CAVEAT = ("Host is the address the relay received the line from: the syslog header names no unique host "
                    "(a name such as localhost that many machines give themselves); that address is the sending "
                    "machine's, or a relay forwarding several machines")
PEER_ADDRESS_CAVEAT = ("The address the relay received this line from is not typed as the host's own address: the "
                       "source inventory does not show it belongs to this one host (it may be a relay forwarding "
                       "several machines)")
NO_HOST_CAVEAT = ("The syslog header names no unique host and the relay recorded no sender address: the event is "
                  "attributed to no host")
_PRIORITY_NAMES = ("priority", "syslog_pri")
_FACILITY_NAMES = ("facility", "syslog_facility_code")
_SEVERITY_NAMES = ("severity", "syslog_severity_code")
_FACILITY_LABELS = ("facility_label", "syslog_facility")
_SEVERITY_LABELS = ("severity_label", "syslog_severity")
TAB_ESCAPE = "#011"
TAB_CAVEAT = "The sender's control-character escape #011 in the message was read as a tab."
RELAY_TIME_ERROR = "relayed syslog record has no usable @timestamp"
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_EPOCH_DIGITS = re.compile(r"-?[0-9]{5,16}")
# 0001-01-01 and 9999-12-31 in epoch milliseconds: the range a date field and a datetime both hold
_MIN_MS, _MAX_MS = -62_135_596_800_000, 253_402_300_799_999


def _number(value, top: int) -> int | None:
    """An integer in [0, top] as the relay wrote it: a JSON integer, or the decimal string a grok capture leaves."""
    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        if not (0 < len(value) <= 3 and value.isascii() and value.isdigit()):
            return None
        value = int(value)
    return value if isinstance(value, int) and 0 <= value <= top else None


def _first(source: dict, names: tuple[str, ...], top: int) -> tuple[int, str] | None:
    for name in names:
        number = _number(source.get(name), top)
        if number is not None:
            return number, name
    return None


def is_relay_syslog(source) -> bool:
    """Whether a document is a relayed syslog line in the flat envelope: a program, a source host and a body as
    strings, and the header's priority as numbers (the priority itself, or its facility and severity). Only the
    document's own top-level fields decide; no value of `type` or `tags` is required or read."""
    if not isinstance(source, dict):
        return False
    program, logsource = source.get("program"), source.get("logsource")
    if not (isinstance(program, str) and program and isinstance(logsource, str)
            and isinstance(source.get("message"), str)):
        return False
    host = source.get("host")
    if host is not None and not isinstance(host, str):
        return False                       # an ECS host object (or a list): another shipper's document
    if any(isinstance(source.get(name), dict) for name in _FOREIGN_OBJECTS):
        return False
    if any(name in source for name in _FOREIGN_KEYS):
        return False
    return (_first(source, _PRIORITY_NAMES, 191) is not None
            or (_first(source, _FACILITY_NAMES, 23) is not None and _first(source, _SEVERITY_NAMES, 7) is not None))


def relay_time(value) -> datetime:
    """The envelope's `@timestamp` as UTC: an ISO 8601 string, or epoch milliseconds as a number (or the digits of
    one). Anything else raises ValueError: a record without a time is a counted error, never an event at a guess."""
    if isinstance(value, bool) or value is None:
        raise ValueError(RELAY_TIME_ERROR)
    if isinstance(value, str):
        text = value.strip()
        if _EPOCH_DIGITS.fullmatch(text):
            # digits a date field reads as epoch milliseconds (a four-digit string is a year there, and here)
            value = int(text)
        else:
            if not 0 < len(text) <= 64:
                raise ValueError(RELAY_TIME_ERROR)
            try:
                parsed = datetime.fromisoformat(text)
            except ValueError as error:
                raise ValueError(RELAY_TIME_ERROR) from error
            return (parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed).astimezone(UTC)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(RELAY_TIME_ERROR)
        value = int(value)
    if not isinstance(value, int) or not _MIN_MS <= value <= _MAX_MS:
        raise ValueError(RELAY_TIME_ERROR)
    return _EPOCH + timedelta(milliseconds=value)


def relay_body(source: dict) -> str:
    """The line's body as its program wrote it: `message` without the transport's line end and the spaces left
    before it, with the sender's `#011` read as a tab. Linear in the message's length."""
    message = source.get("message")
    if not isinstance(message, str):
        return ""
    body = message.rstrip("\r\n").lstrip(" ")
    return body.replace(TAB_ESCAPE, "\t") if TAB_ESCAPE in body else body


def _address(value) -> str | None:
    """A string as one host's address, canonical; None for anything else, a loopback or an unspecified address."""
    if not isinstance(value, str) or not 0 < len(value) <= 64:
        return None
    try:
        address = ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return None
    mapped = getattr(address, "ipv4_mapped", None)
    address = mapped or address
    return None if address.is_loopback or address.is_unspecified else str(address)


def header_host(name) -> str | None:
    """A syslog header's host name as a host identity: lower case, without a trailing dot, its first label (an
    address whole); None for a name that names no one machine."""
    if not isinstance(name, str) or len(name) > 1024:
        return None
    header = name.strip().lower().rstrip(".")
    if not header:
        return None
    if ":" in header or header.replace(".", "").isdigit():
        return _address(header)
    short = header.split(".", 1)[0]
    return short[:MAX_HOST_CHARS] if short and short not in NONUNIQUE_HOSTS else None


def relay_identity(source: dict) -> tuple[str | None, str]:
    """(host identity, the envelope field it was read from) of a relayed line: the header's host name (`logsource`)
    when it names one machine, else the address the relay received the line from (`host`), else (None, "")."""
    named = header_host(source.get("logsource"))
    if named is not None:
        return named, "logsource"
    peer = _address(source.get("host"))
    return (peer, "host") if peer is not None else (None, "")


def relay_host(source: dict) -> str | None:
    """The host a relayed line is attributed to (`relay_identity`); None when the envelope identifies none."""
    return relay_identity(source)[0]


@dataclass(frozen=True)
class RelayLine:
    """One relayed line, with the document field each value was read from."""
    host: str | None                       # the host identity (relay_identity), None when the envelope gives none
    program: str
    body: str
    when: datetime
    pid: int | None = None
    address: str | None = None             # the string `host`: the address the relay received the line from
    priority: tuple[int, str] | None = None
    facility: tuple[int, str] | None = None
    severity: tuple[int, str] | None = None
    facility_label: tuple[str, str] | None = None
    severity_label: tuple[str, str] | None = None
    tabs: bool = False                     # the body held the sender's tab escape
    host_field: str = "logsource"          # the envelope field the host identity was read from ("" for none)
    logsource: str = ""                    # the header's host name as written


def _label(source: dict, names: tuple[str, ...]) -> tuple[str, str] | None:
    for name in names:
        value = source.get(name)
        if isinstance(value, str) and 0 < len(value) <= 64:
            return value, name
    return None


def relay_line(source: dict) -> RelayLine:
    """The envelope of a document `is_relay_syslog` accepted. Raises ValueError for a record without a usable time."""
    when = relay_time(source.get("@timestamp"))
    pid = source.get("pid")
    if isinstance(pid, str):
        pid = int(pid) if 0 < len(pid) <= 10 and pid.isascii() and pid.isdigit() else None
    elif isinstance(pid, bool) or not isinstance(pid, int) or not 0 <= pid < 10 ** 10:
        pid = None
    address = source.get("host")
    priority = _first(source, _PRIORITY_NAMES, 191)
    facility, severity = _first(source, _FACILITY_NAMES, 23), _first(source, _SEVERITY_NAMES, 7)
    if priority is not None:
        # a relay that indexed only the priority: its two parts, as RFC 5424 section 6.2.1 defines them
        facility = facility or (priority[0] >> 3, priority[1])
        severity = severity or (priority[0] & 7, priority[1])
    message = source.get("message")
    host, host_field = relay_identity(source)
    logsource = source.get("logsource")
    return RelayLine(
        host=host, host_field=host_field, logsource=logsource.strip() if isinstance(logsource, str) else "",
        program=source["program"], body=relay_body(source), when=when, pid=pid or None,
        address=address.strip() if isinstance(address, str) and address.strip() else None,
        priority=priority, facility=facility, severity=severity,
        facility_label=_label(source, _FACILITY_LABELS), severity_label=_label(source, _SEVERITY_LABELS),
        tabs=isinstance(message, str) and TAB_ESCAPE in message)


def shown_program(program: str) -> str:
    """A program name as a skip reason shows it: quoted, and cut to a bounded length."""
    return repr(program if len(program) <= PROGRAM_SHOWN else program[:PROGRAM_SHOWN] + "...")


# ---------------------------------------------------------------------------------------------------- alert lines
_HEAD = re.compile(r"(?:\[(?P<action>Drop|wDrop)\] )?\[(?P<gid>\d{1,10}):(?P<sid>\d{1,10}):(?P<rev>\d{1,10})\] ")
_TRAILER = re.compile(r"(?P<prio>\d{1,10})\] \{(?P<proto>[A-Za-z0-9-]{1,32}|PROTO:\d{1,6})\} "
                      r"(?P<src>[0-9A-Fa-f.:\[\]]{2,64}) -> (?P<dst>[0-9A-Fa-f.:\[\]]{2,64})")
_CLASS, _PRIORITY = " [Classification: ", " [Priority: "
_ICMP = frozenset({"ICMP", "IPV6-ICMP", "ICMPV6", "ICMP6"})
RELAY_ALERT_CAVEAT = ("Suricata alert line relayed through syslog: no flow id, application protocol, payload or "
                      "signature metadata (ATT&CK ids, signature severity) is logged; the time is the syslog header's")
ICMP_SLOTS_CAVEAT = ("The line's number slots are the packet's port fields, which an ICMP packet overlays with its "
                     "type and code bytes: neither ports nor an ICMP type and code are typed from them")
AMBIGUOUS_ENDPOINT_CAVEAT = ("An IPv6 endpoint of this line also reads as a longer address without a port; it is "
                             "read as address and port, the form the sensor writes")
ALERT_HEAD_UNTYPED = "relayed alert line not typed: "
DECODER_EVENT = ALERT_HEAD_UNTYPED + "decoder event without addresses"
MALFORMED_ALERT = ALERT_HEAD_UNTYPED + "trailer is not a classification, priority, protocol and two endpoints"


def is_alert_head(body: str) -> bool:
    """Whether a body begins as an alert line does (`[gid:sid:rev] `, after an optional drop marker)."""
    return _HEAD.match(body) is not None


def parse_relay_alert(body: str) -> ParsedLine | None:
    """The typed fields of one alert line, or None for a body that is no complete alert line. The signature text is
    everything between the head and the last classification block (or the last priority block of a line without a
    classification), so brackets and trailer-like text inside it stay part of it."""
    if not isinstance(body, str) or len(body) > MAX_BODY_CHARS or "\n" in body or "\r" in body or "\x00" in body:
        return None
    head = _HEAD.match(body)
    if head is None:
        return None
    start = head.end()
    priority_at = body.rfind(_PRIORITY, start)
    if priority_at < 0 or len(body) - priority_at > MAX_TRAILER:
        return None
    class_at = body.rfind(_CLASS, start, priority_at)
    category, message = None, body[start:priority_at]
    if class_at >= 0:
        # a classification block is "[Classification: <class>]" directly before the priority block; text after the
        # last " [Classification: " that is not such a block is signature text of a line without one
        text = body[class_at + len(_CLASS):priority_at]
        if text.endswith("]") and "]" not in text[:-1]:
            category, message = text[:-1], body[start:class_at]
    trailer = _TRAILER.fullmatch(body, priority_at + len(_PRIORITY))
    if trailer is None or not message:
        return None
    source, destination = _endpoint(trailer["src"]), _endpoint(trailer["dst"])
    if source is None or destination is None or (source[1] is None) != (destination[1] is None):
        return None
    fields: dict[str, object] = {
        "alert.signature": message, "alert.signature_id": int(head["sid"]), "alert.gid": int(head["gid"]),
        "alert.rev": int(head["rev"]), "alert.severity": int(trailer["prio"]),
        # a line without "[Drop]" was not dropped by the engine
        "alert.action": "blocked" if head["action"] == "Drop" else "allowed",
        "source.ip": source[0], "destination.ip": destination[0],
    }
    if category not in (None, "", "(null)"):
        fields["alert.category"] = category
    caveats = [RELAY_ALERT_CAVEAT]
    proto = trailer["proto"]
    if proto.startswith("PROTO:"):
        digits = proto[6:]
        if ":" in source[0] and len(digits) > 2 and digits.startswith("03"):
            # the IPv6 writer's format is "PROTO:03<number>" (a literal "03"), the IPv4 writer's "PROTO:<nnn>"
            digits = digits[2:]
        if int(digits) > 255:
            return None
        fields["network.iana_number"] = str(int(digits))
    else:
        fields["network.transport"] = proto.lower()
    if proto.upper() in _ICMP:
        if source[1] is not None:
            caveats.append(ICMP_SLOTS_CAVEAT)
    elif source[1] is not None:
        fields["source.port"], fields["destination.port"] = source[1], destination[1]
        if any(":" in address and _ip(token) is not None
               for address, token in ((source[0], trailer["src"]), (destination[0], trailer["dst"]))):
            caveats.append(AMBIGUOUS_ENDPOINT_CAVEAT)
    return ParsedLine("net_alert", fields, Outcome.unknown, tuple(caveats))


_SIGNATURE_ID = re.compile(r"\[\d{1,10}:\d{1,10}:\d{1,10}\]")
_ALERT_WORDS = ("[Classification:", "[Priority:", "[**]")
ALERT_SHAPE_WINDOW = 512
UNREAD_ALERT_FORM = ALERT_HEAD_UNTYPED + "it names a signature or an alert trailer in a form no reader types"
EVE_OVER_SYSLOG = ALERT_HEAD_UNTYPED + "a JSON event record (EVE) sent through syslog is not read"
OTHER_PROGRAM_ALERT = ALERT_HEAD_UNTYPED + "an alert-shaped line under a program whose alerts no reader types"


EVE_WINDOW = 2048                  # characters of a body searched for the record's event_type key
_EVE_LEAD = " \t\ufeff"
_CEE_COOKIE = "@cee:"
# An alert line at the head of a body: the signature id first (after the alert file's marker or a drop marker).
_FOREIGN_HEAD = re.compile(r"(?:\[\*\*\] )?(?:\[w?Drop\] )?\[\d{1,10}:\d{1,10}:\d{1,10}\] ")
_FOREIGN_TRAILER = re.compile(r"\{[A-Za-z0-9:-]{1,32}\} [0-9A-Fa-f.:\[\]]{2,64} -> [0-9A-Fa-f.:\[\]]{2,64}")


def eve_shaped(body: str) -> bool:
    """Whether a body is a sensor's JSON event record (EVE) sent through syslog: after leading spaces, tabs, a byte
    order mark and the structured-syslog cookie Suricata can write before it (`@cee:`), it opens a JSON object and
    names an `event_type` near its start. The object is not parsed: a record a syslog size limit cut short is one
    too. Fixed-string tests over a bounded prefix."""
    if not isinstance(body, str):
        return False
    head = body[:EVE_WINDOW + 64].lstrip(_EVE_LEAD)
    if head.startswith(_CEE_COOKIE):
        head = head[len(_CEE_COOKIE):].lstrip(_EVE_LEAD)
    return head.startswith("{") and '"event_type"' in head[:EVE_WINDOW]


def foreign_alert_shaped(body: str) -> bool:
    """Whether a body under a program that is not the IDS's is an alert line: a signature id (`[gid:sid:rev]`) at its
    head together with the alert trailer's words or its `{PROTO} a -> b` endpoints. A bracketed clock time at the
    head of an ordinary line, or an alert quoted in the middle of one, is not: those stay lines of their program.
    One anchored match and bounded searches."""
    if not isinstance(body, str) or _FOREIGN_HEAD.match(body) is None:
        return False
    return ("[Classification:" in body or "[Priority:" in body
            or _FOREIGN_TRAILER.search(body, max(0, len(body) - MAX_TRAILER)) is not None)


def alert_shaped(body: str) -> bool:
    """Whether a body under the IDS's program looks like an alert in any form: a signature id (`[gid:sid:rev]`) near
    its start, or one of the alert trailer's words anywhere. Fixed-string searches and one search of a bounded
    prefix."""
    if not isinstance(body, str):
        return False
    return (_SIGNATURE_ID.search(body, 0, ALERT_SHAPE_WINDOW) is not None
            or any(word in body for word in _ALERT_WORDS))


def alert_skip_reason(body: str) -> str | None:
    """Why a body that looks like an alert was not typed; None for any other body (an engine notice). An alert the
    readers decline is never counted as a notice: it hides an alert."""
    if not alert_shaped(body):
        return None
    if " [**] [Raw pkt: " in body:
        return DECODER_EVENT
    return MALFORMED_ALERT if is_alert_head(body[:64]) else UNREAD_ALERT_FORM


def alert_content_key(sensor: str | None, when: datetime, fields: dict[str, object]) -> str:
    """What two documents holding the same alert line share: the sensor, the time to the millisecond, the signature
    (gid:sid:rev) and action, the protocol and the endpoints, as one short digest. The same alert indexed in two
    targets has one key; it is never an event's identity by itself, because one index can hold the same line twice
    (one signature firing twice on one flow in a millisecond)."""
    millis = (when - _EPOCH) // timedelta(milliseconds=1)
    parts = [sensor, millis, fields.get("alert.gid"), fields.get("alert.signature_id"), fields.get("alert.rev"),
             fields.get("alert.action"), fields.get("network.transport") or fields.get("network.iana_number"),
             fields.get("source.ip"), fields.get("source.port"), fields.get("destination.ip"),
             fields.get("destination.port")]
    text = "|".join("" if part is None else str(part) for part in parts)
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:32]


def alert_identity(content_key: str, index: str, native_id: str) -> str:
    """The identity of one relayed alert: what its line says (`alert_content_key`) and the document that holds it.
    Identical lines of one index are separate alerts however they are read (in one batch, in several, or by a
    later query); a copy of a line in another target is recognized by the content key, never by this identity."""
    return f"{content_key}|{index}/{native_id}"


UNATTESTED_ALERT_CAVEAT = ("Alert line relayed from a general syslog sender: the record does not show it came from "
                           "the IDS engine (any host that reaches the relay can write a line under this program)")


ATTESTED_FEED = "the target holds only alert lines (a sensor's alert feed)"
ATTESTED_SENDER = "the source inventory shows this sender sending alert lines and no other program"
UNATTESTED_NO_INVENTORY = "no source inventory of this target's senders was available"
UNATTESTED_INCOMPLETE = ("the source inventory of senders is incomplete (programs or hosts past its bound, a partial "
                         "answer, or records whose header names no one machine)")
UNATTESTED_OTHER_SENDER = ("this sender also sends other programs, or is not among the senders the source inventory "
                           "counted")
UNATTESTED_UNNAMED = "the line's header names no one machine"


def alert_sender_attestation(contract, sender: str | None, named: bool = True) -> tuple[bool, str]:
    """(whether a relayed alert line's sender is an alert feed by the target's own inventory, why). It is when the
    target holds only alert lines (it was profiled as network alert telemetry), or the preflight counted this sender
    sending alert lines and no other program. Without a contract, a complete inventory or a header name of its own,
    no sender is, and the reason says which."""
    if contract is None or not getattr(contract, "relay_syslog", False):
        return False, UNATTESTED_NO_INVENTORY
    if getattr(contract, "role", None) == "network":
        return True, ATTESTED_FEED
    senders = getattr(contract, "relay_alert_senders", None)
    if senders is None:
        return False, UNATTESTED_INCOMPLETE
    if sender is None or not named:
        return False, UNATTESTED_UNNAMED
    return (True, ATTESTED_SENDER) if sender in senders else (False, UNATTESTED_OTHER_SENDER)


def alert_sender_attested(contract, sender: str | None) -> bool:
    return alert_sender_attestation(contract, sender)[0]


def peer_is_host_address(contract, peer: str | None) -> bool:
    """Whether the address the relay received a line from is the sending host's own, by the target's inventory: the
    preflight counted every peer address with the header names it sends under, completely, and this one sends under
    one name. Without that evidence the address may be a forwarding relay's."""
    shared = getattr(contract, "relay_shared_peers", None) if contract is not None else None
    return peer is not None and shared is not None and peer not in shared
