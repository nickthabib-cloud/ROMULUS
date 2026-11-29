"""Normalization changes must change the evidence version.

Typed events are stored once per event id. When normalization improved without a version change, a new hunt
silently reused an older hunt's rows (no `process.session_id`), and every login-session link went unsupported.
Event ids now carry the version of the producer that made them. These tests pin each producer's source to its
version: if you changed how raw records become typed events, bump the version and record the new digest here. If
you only changed comments or formatting, record the new digest under the same version.
"""
import hashlib
import inspect
from pathlib import Path

from romulus.detect import packets as packet_rules
from romulus.evidence import typed
from romulus.evidence.arkime_protocols import ARKIME_NORMALIZER
from romulus.evidence.ecar import ECAR_NORMALIZER
from romulus.evidence.normalize import NORMALIZER_VERSION
from romulus.evidence.suricata_protocols import SURICATA_NORMALIZER
from romulus.evidence.syslog_relay import RELAY_ALERT_NORMALIZER
from romulus.evidence.typed import EVIDENCE_VERSION, RawRef, event_id
from romulus.evidence.windows import WINDOWS_NORMALIZER
from romulus.evidence.zeek import ZEEK_NORMALIZER
from romulus.hunt import packets as packet_stage
from romulus.sources import packets as packet_sources

# The files that turn ES/OpenSearch records into typed events (not shellparse.py, which only detectors use).
EVIDENCE_FILES = ("__init__.py", "auditd.py", "certificates.py", "community.py", "linux_catalog.py",
                  "linux_text.py", "linux_auth_text.py", "linux_service_text.py", "linux_text_types.py",
                  "normalize.py", "raw_scrub.py",
                  "surrogates.py", "syslog_relay.py", "typed.py")
PINNED_EVIDENCE = {9: "4e9103b2e1eab468361e1cde83127dd13cd5d87a4c7a0926ac35cf2116524009",
                   10: "e4dffd0944b86200b3c94aa301bead206967c58f565b30d426ee0071bd4f1aa9",
                   11: "150e5e4d74cb0f4891ef4cca7114a709f2038a42fc456e69f7952dcf0f6c9b32",
                   12: "fcda4d383cdb9d9d56aadffc237dcab81d4902dd3893e7b673aafd6cb6bdfb64",
                   # Suricata TCP/ICMP, Arkime ICMP and Zeek ICMP conn fields gained strict typed contracts.
                   13: "faf22327da69e63f594c999c9c5c68b909408308e37b0d1ab22ad86da1111b44",
                   # Arkime ICMP lists and Zeek ICMP type/address-family semantics are normalized truthfully.
                   # Then Zeek records moved to their own producer (zeek-ecs); no other record's output changed
                   # (tests/test_zeek_dispatch.py compares every previous shape with its output before the move).
                   # The certificate contract moved to certificates.py, shared with the Zeek producer, and the
                   # observer families gained app_tx and x509_certificate: no output of this producer changed (the
                   # same golden compares every one of its records). So too when they gained the Windows-protocol
                   # families (smb_tx, rpc_tx, kerberos_tx, ntlm_tx, remote_session, ldap_tx, address_assignment,
                   # asset_observed), which this producer never writes.
                   # Then lone UTF-16 surrogates were replaced at the normalization boundary (surrogates.py) and raw
                   # digests became the digest of the stored form (raw_scrub.py): only inputs that used to crash (a
                   # lone surrogate) change, and a non-Zeek record's stored form and digest are the record as read.
                   # Then normalize_hits gained an optional report of the families a skipped record could have fed,
                   # and the package registers its cleaners with the store on import: no output changed.
                   # The observer families also include sensor_health, and an explicit source declaration may
                   # route plain Zeek through its own producer. Every previous generic/native shape stays
                   # identical; only the Zeek producer changes its epoch and adds health records.
                   # Then normalize_hits may skip looking for lone surrogates in a batch whose every response was
                   # proved free of them (sources.es.surrogate_free): output is identical for every input.
                   14: "8d11cab49e970e0840b796080224e11d00b47edf37b78229108fa651f06bc3c3",
                   15: "476048cddffe2557e45a3c71a2e1e0a5e8f878bc96d858ff15c095730aa11971",
                   # Linux host records are read in every shipper's shape (Filebeat, Elastic Agent, Auditbeat,
                   # journald fields, syslog lines) through linux_catalog's shape table; records rebuilt from a
                   # shipper's parsed fields name their indexed paths and say so. The dev importer's records
                   # normalize exactly as before (tests/test_throughput_equality.py's normalization goldens).
                   16: "6e3812d30f1bb0011172854e2d47d2113cba533a17e857bdf65ee92af39b8935",
                   # Suricata records that Filebeat's suricata module or the Agent's Suricata integration indexed
                   # without their EVE line are rebuilt from the shipper's fields (normalize.ELASTIC_SURICATA_MOVES)
                   # instead of failing, and NXLog's flat Windows records are dispatched to the Windows producer (an
                   # error names its channel's dataset); every other record normalizes exactly as before (with the
                   # version set back to 16 the throughput and dispatch goldens are the earlier ones).
                   # Unreleased: re-pinned when Filebeat's template escapes were inverted as JSON, the alert action
                   # was read only from "allowed"/"denied", and a non-http record's dropped HTTP fields gained a
                   # caveat; only shipped Suricata records changed.
                   # Re-pinned 2026-11-10 when unsupported Linux text gained bounded daemon parsers, writer
                   # checks and honest skip accounting. The four new parser modules now join this pin.
                   # Previously typed records retain identical output and identities (normalization/pivot
                   # goldens); the added text records were previously unsupported, so the epoch stays 17.
                   # Re-pinned again when a writer that disagrees with its identifier kept its event with a caveat
                   # (only an SSH claim is refused), a unit stopped counting against user-invoked tools, and PAM
                   # failures of natively logging daemons were typed on their own channel; again only records
                   # that were unsupported before change.
                   17: "baa63f719e26813a9e8a1d8f1bcce8c505ba46cb4cb5b36a7b2c052e0e0384b7",
                   # Hostless text records gain their syslog header host; all event identities use this epoch.
                   # Then normalize_hits gained an optional report of each Windows event's record digest (the
                   # record without its collection source): no output changed.
                   18: "fd9a7ba8288929edc84aef696feeb7bae622f7d9d90b2312fe275eff9ae9bc0b",
                   # Suricata fast.log alert lines are typed net_alert records, and dnsmasq lines gain their query
                   # serial, requester, transport and the documented answer forms; every other record normalizes as
                   # before.
                   19: "e17c2bfc19a5c8db2e267419a48d421dcfaee0dd092a6539f1389d3b86ee3bd5",
                   # dnsmasq reverse-lookup replies, numeric reply codes, auth questions and DHCP acknowledgements are
                   # typed, its extra-mode forwarded line names the requester apart from the client, and OpenVPN's own
                   # log file is typed; every other record normalizes as before.
                   # Then normalize_hits gained an optional report of the records no normalizer read (for the
                   # mention sweep): no output changed.
                   20: "e6b6482b7465bf1f900a5c0f605e7217fc674456979cdf5964f11f400de11cf9",
                   # su, runuser and pkexec lines, sudo's optional fields and refusal reasons, every shadow-utils
                   # account statement (in the account audit records' actions and operations, with the writer's pid),
                   # kernel module taint notices, BIND transfer lines and the ovpn-<instance> OpenVPN identifier are
                   # typed; journald-shaped useradd/groupadd lines are typed as the syslog ones were; sudo records carry
                   # the writer's pid; a pkexec SHELL or environment rejection has an unknown outcome. Account,
                   # broker and kernel-module text records name their identifier and journald's writer; sudo lines
                   # that journald says another program wrote carry the mismatch caveat; split sudo records are joined
                   # per batch (a first part before a complete record, never on the id hash, never with a piece
                   # journald says another program wrote); journald's kernel transport verifies a kernel writer.
                   # Merged with the report of unread records (version 20's last pin): no output of it changed.
                   # Then the report of unread records also lists a Windows record on a network target and the audit
                   # text no typed event reads (a group that made no event, a record that does not parse, a process
                   # title outside an exec group): no typed output changed.
                   # Then that report names the typed events made from a process title's group: no typed
                   # output changed.
                   # Then syslog lines a relay indexed as flat documents naming no dataset are read by their shape
                   # (syslog_relay.py, which joins this pin): their program, pid, host and body go to the readers the
                   # other syslog shapes use, and an IDS alert line among them is typed under its own producer
                   # (suricata-syslog, pinned below). Such documents were counted as records of no normalized
                   # dataset before, so no stored event is superseded and the epoch stays 21: every other record
                   # normalizes exactly as before (the normalization, pivot and stack goldens are unchanged), and the
                   # event ids of existing sources do not move.
                   # Then the sudo command record is read by a linear reader that gives exactly what the expression
                   # gave (tested against it), and relayed lines take their host identity, source address and alert
                   # identity as evidence.syslog_relay documents, under the relay producers' own versions
                   # (syslog-relay, suricata-syslog): no record of an existing source normalizes differently.
                   21: "9e5c3efba8107ec51b8b4daf01305232ed9e96370ae5bee0ed34c32a24c22929"}
WINDOWS_EVIDENCE_FILES = ("community.py", "windows.py", "windows_catalog.py", "windows_reassembly.py", "rpc_catalog.py")
PINNED_WINDOWS = {
    # A record's host addresses stand beside its stable source identifier, so clones that share the identifier
    # stay apart; a record-id sequence still follows the identifier alone. Record ids missing between the
    # sources of one computer are reported (continuity state only: no event changed).
    "windows-ecs@23": "a6a945dcc19ed5b51efb406602f972d12574dbc11d673bbb7cb55eb505339222",
    # Stable source identity separates cloned machines while preserving same-source copies.
    "windows-ecs@22": "2deebdc059de6edd6ea01ceef343a1941a60305dcc5a4bdd6d20919f7d6b3434",
    # Shipper read time cannot replace the Windows event clock in duplicate identity.
    "windows-ecs@21": "7caa946e17f102f674387e6cdfdaa3cfbb14e4c1bf573c3e4e13429e54a4f6c9",
    # Native Windows copies share an instant identity at exporter millisecond precision.
    "windows-ecs@20": "22faf9d891c5f4a56274ad258a4a0622c688d4da87b8e8ae27e1e68ada85a081",
    # Native EVTX JSON records gain typed normalization with their original field paths.
    "windows-ecs@19": "38b3631781b9192adf2a8657f7b677174b4327da0191efffbe3c785fc7731af5",
    # NXLog's flat im_msvistalog records are read (windows.nxlog_to_winlog); Winlogbeat and Agent records normalize
    # exactly as before (the public sample corpus is identical with the versions held at their earlier values).
    # Unreleased: re-pinned when a zoneless @timestamp became an error, an Eventlog record whose Channel data replaced
    # NXLog's kept its class, and a catalogued event under another channel was counted against its families; only
    # NXLog records changed.
    "windows-ecs@18": "9947e9cc0db37f00210965d9485253a9b3282eb5101481184f5da0124a18a51a",
    "windows-ecs@17": "c022428db9afea396a8420febde66b10e3d934b2f1472732f22a9e29c60247d6",
    "windows-ecs@16": "1f06783de9c4bcc48be2807bfbf26aa83f35d0c9b6eabf147567f3b3b07191e3",
    "windows-ecs@15": "25b5a842851ea66af4086d63dc5aac56fe8d0ec486396a456ed6330cc8ed721b",
    "windows-ecs@14": "167de2e4eade937df0f30ea8b82da2b81e5c3923e40707190c55240a53480bf5",
    "windows-ecs@13": "82231992a4a67abefc57f4c0b4bb7c3df0bbef1d63a21cef6303371b7b84ad70",
    "windows-ecs@12": "f77b93e9fb7012437e7b1e158cbfd4675e1381bfe3985a3b783f3c75ffdea223",
    "windows-ecs@11": "89b0392c0b506597732e45f1ada089cfee28c773f6f346d4993286a239c47f54",
    "windows-ecs@10": "3253f9ad37fe28bbede48043781594a03152874e8875094b0abea9cede271dcf",
    "windows-ecs@1": "8c2f1668700a3f7d0a143eef00473770e2e5c746fadf6ce3b2c95ae6bbe6a419",
    "windows-ecs@2": "c8931d60bb8eeb86c02b50d07950baea0e4225e01d3b9999cd12454609093255",
    "windows-ecs@3": "f0a941924e4c0b95b0e2f9dbc2635ae325708c7739b3fcf780e803e7dbfdf203",
    "windows-ecs@4": "6d31ffa710c230e79dc39509fd40740e69c35240028cfbc0a4759cb587dafd7d",
    "windows-ecs@5": "7ee0edd8506debc8fe682226a6ce8b87a9dc689e56e0fe58363a01e50262b0d6",
    "windows-ecs@6": "ce4b42e3ec76bc710b30631b261e0a6b78cab03539066d7237a9f86097e9cecc",
    "windows-ecs@7": "46edd73e96683bc4762130b48ad158c13664101a185fb3cd9f361b2ba66c0f78",
    "windows-ecs@9": "c7c70f9618344ea9ec418499d03747524e2b187491de32420da96002a35dbddc",
    "windows-ecs@8": "1d6de025af778e584dfc052227555d628b830af0735a61f4b26e61787905cdee",
}
# Shared path, credential and scalar cleaners are part of the eCAR producer contract.
ECAR_EVIDENCE_FILES = ('community.py', 'ecar.py', 'ecar_catalog.py', 'raw_scrub.py', 'surrogates.py', 'windows.py')
# Native epoch, ISO timestamps and pipeline-only exports retain ordered clock provenance. The Windows source
# identity in windows.py is read by no eCAR record: its change moved this digest and no eCAR output.
PINNED_ECAR = {"ecar@3": "08636b2ca33ab4ecaab6f2330f478cac762f500ff4923799be69b496a32a4079",
               "ecar@2": "0b6340adce420e237b1633435c321244e88ec744ee37a7b83e7818b6d4439c75",
               "ecar@1": "539a0832b610df1dca02729b594756bb1a0ae70a9c825beec154611b0cde56cd"}
ZEEK_EVIDENCE_FILES = ("certificates.py", "community.py", "ics_catalog.py", "rpc_catalog.py", "zeek.py", "zeek_catalog.py",
                       "zeek_credentials.py")
PINNED_ZEEK = {
    "zeek-ecs@4": "6b6092641e997f293f9e3ca160c77a65769f1106c8027d2941705875545147bc",
    "zeek-ecs@3": "93c7a682f05558dcfaab69f49444d90bf095fc7652efa1c62d5c9777081b99fa",
    # unreleased: re-pinned when the zeek_record precheck (a record with no Zeek marker skips the full recognition)
    # merged in; every recognition result is unchanged.
    "zeek-ecs@2": "7ade7bb451eb4cfa7b271def32593544c4beae76573676336eee896a6d00fff4",
    # unreleased: re-pinned when a Zeek record's raw digest became the digest of its stored form, credentials masked
    # (scrub_zeek_source); typed values are unchanged. Re-pinned again when zeek_record gained a precheck that turns
    # away a record carrying no Zeek marker before the full recognition: every recognition result is unchanged.
    "zeek-ecs@1": "a0913ccf746ede45a5f39255d94aca832da9a95dbb3276729f53bc1be6c4d085",
}
# Network producers carry separate event identities. Shared dispatcher and raw
# scrubber sources remain pinned here too, including their scalar/certificate contracts.
SURICATA_EVIDENCE_FILES = ("normalize.py", "suricata_protocols.py", "raw_scrub.py", "community.py",
                           "certificates.py", "rpc_catalog.py", "zeek_catalog.py", "zeek_credentials.py",
                           "surrogates.py", "typed.py")
ARKIME_EVIDENCE_FILES = ("normalize.py", "arkime_protocols.py", "raw_scrub.py", "community.py",
                        "certificates.py", "zeek_credentials.py", "surrogates.py", "typed.py")
# The dispatcher's optional report of Windows record digests changes no network record's output. Neither does the
# typing of text alert lines and the evidence version that types them: EVE and Arkime records are read as before.
# Nor do the Linux daemon families (privilege brokers, account tools, kernel taint notices, BIND transfers) and the
# evidence version that types them.
# Nor does the dispatcher's optional report of the records no normalizer read, nor that report's audit text and
# Windows records on a network target.
# Nor does the reading of relayed syslog documents, which no EVE or Arkime record is.
# Nor does the linear sudo reader, nor what the dispatcher does with relayed lines.
PINNED_SURICATA = {"suricata-eve@2": "ad8e4588bd5b33ea2788b75eed2fab2e91372ddbe1bf6208985d7cb8fd73c437",
                   "suricata-eve@1": "8aba0c3bbb2061eef70c0c9dd77e5ab49a42bbed9a68b01ba4b4eeffad181e38"}
PINNED_ARKIME = {"arkime@1": "6fd2d989863b9b01d8f87f23c36b119689080b034ed7406728a69ed07fd92486"}


# The packet stage's normalizer: HTTP bodies rebuilt by TShark -> http_body events, and TCP connections rebuilt
# from per-segment payload -> tcp_stream events (with the shell analysis and the tables it reads).
PACKET_FUNCTIONS = (packet_stage._body_event, packet_rules.analyze_body, packet_rules._text, packet_rules._shebang,
                    packet_sources.decode_hex_body, packet_stage._stream_event, packet_sources.addresses,
                    packet_sources._endpoint, packet_sources.reassemble_tcp, packet_sources.TcpStreams,
                    packet_sources._flag, packet_stage._StreamTarget._judge,
                    packet_stage._StreamTarget.judge_capture,
                    packet_rules._echo, packet_sources._address, packet_sources._port, packet_sources.stream_key,
                    packet_sources._first, packet_sources._last, packet_stage._first, packet_stage._canon,
                    packet_rules.analyze_stream, packet_rules._Side, packet_rules._clean, packet_rules._lines,
                    packet_rules._bursts, packet_rules._texty, packet_rules._tokens, packet_rules._args_fit,
                    packet_rules._command_name, packet_rules.ShellIndicator)
PACKET_TABLES = (packet_sources.STREAM_PREFS, packet_sources.QUERIES["tcp_payload"],
                 [p.pattern for p in (*packet_rules.PROMPTS, *packet_rules.BANNERS, *packet_rules.SHELL_ERRORS,
                                      packet_rules.BARE_PROMPT, packet_rules.LOGIN_PROMPT,
                                      packet_rules.PASSWORD_PROMPT, packet_rules._IAC, packet_rules._ANSI,
                                      packet_rules._LINE_END)],
                 packet_rules.OUTPUT_SIGNATURES, sorted(packet_rules.WINDOWS_COMMANDS), packet_rules.OPENING_BYTES,
                 packet_rules.OUTPUT_WINDOW_BYTES, packet_rules.MAX_COMMAND_CHARS, packet_rules.MAX_COMMANDS,
                 packet_rules.PROMPT_SCAN_BYTES, packet_rules.MIN_INDICATORS, sorted(packet_rules.TYPED_TEXT_KINDS),
                 packet_sources.MAX_ADDRESS_CHARS, packet_stage.STREAM_DIRECTION_BYTES)
# The stream judgement of a fetched capture (judge_capture) is pinned with the rest of the stream normalizer; its
# optional observer sees the event and never changes it.
PINNED_PACKETS = {"tshark-packets@5": "54a9c76d39f0aa572b2272f47e11c375677dcfca920aba91235a788101b6ecea"}


def _files_digest() -> str:
    h = hashlib.sha256()
    for name in EVIDENCE_FILES:
        path = Path(typed.__file__).parent / name
        h.update(name.encode() + b"\0" + path.read_bytes().replace(b"\r\n", b"\n") + b"\0")
    return h.hexdigest()


def _windows_files_digest() -> str:
    h = hashlib.sha256()
    for name in WINDOWS_EVIDENCE_FILES:
        path = Path(typed.__file__).parent / name
        h.update(name.encode() + b"\0" + path.read_bytes().replace(b"\r\n", b"\n") + b"\0")
    return h.hexdigest()


def _ecar_files_digest() -> str:
    h = hashlib.sha256()
    for name in ECAR_EVIDENCE_FILES:
        path = Path(typed.__file__).parent / name
        h.update(name.encode() + b"\0" + path.read_bytes().replace(b"\r\n", b"\n") + b"\0")
    return h.hexdigest()


def _zeek_files_digest() -> str:
    h = hashlib.sha256()
    for name in ZEEK_EVIDENCE_FILES:
        path = Path(typed.__file__).parent / name
        h.update(name.encode() + b"\0" + path.read_bytes().replace(b"\r\n", b"\n") + b"\0")
    return h.hexdigest()


def _functions_digest() -> str:
    h = hashlib.sha256()
    for fn in PACKET_FUNCTIONS:
        h.update(fn.__qualname__.encode() + b"\0" + inspect.getsource(fn).replace("\r\n", "\n").encode() + b"\0")
    h.update(repr(PACKET_TABLES).encode())
    return h.hexdigest()


def test_evidence_normalization_matches_the_pinned_version():
    assert PINNED_EVIDENCE.get(EVIDENCE_VERSION) == _files_digest(), (
        "evidence normalization changed: if its output changed, bump EVIDENCE_VERSION in evidence/typed.py; then "
        f"record {_files_digest()} for version {EVIDENCE_VERSION} in tests/test_evidence_version.py")


def test_windows_normalization_matches_the_pinned_producer_version():
    assert PINNED_WINDOWS.get(WINDOWS_NORMALIZER) == _windows_files_digest(), (
        "Windows evidence normalization changed: bump WINDOWS_NORMALIZER, then record "
        f"{_windows_files_digest()} for {WINDOWS_NORMALIZER} in tests/test_evidence_version.py"
    )


def test_ecar_normalization_matches_the_pinned_producer_version():
    assert PINNED_ECAR.get(ECAR_NORMALIZER) == _ecar_files_digest(), (
        "eCAR evidence normalization changed: bump ECAR_NORMALIZER, then record "
        f"{_ecar_files_digest()} for {ECAR_NORMALIZER} in tests/test_evidence_version.py"
    )


def test_zeek_normalization_matches_the_pinned_producer_version():
    assert PINNED_ZEEK.get(ZEEK_NORMALIZER) == _zeek_files_digest(), (
        "Zeek evidence normalization changed: bump ZEEK_NORMALIZER, then record "
        f"{_zeek_files_digest()} for {ZEEK_NORMALIZER} in tests/test_evidence_version.py"
    )


def test_packet_normalization_matches_the_pinned_version():
    version = packet_stage.PACKET_NORMALIZER
    assert PINNED_PACKETS.get(version) == _functions_digest(), (
        "packet normalization changed: if its output changed, bump PACKET_NORMALIZER in hunt/packets.py; then "
        f"record {_functions_digest()} for {version} in tests/test_evidence_version.py")


def test_event_ids_carry_the_producer_and_version():
    ref = RawRef(target="idx", native_id="doc-1")
    assert NORMALIZER_VERSION.endswith(f"@{EVIDENCE_VERSION}")
    legacy = hashlib.sha256(b"process_exec|" + ref.key.encode()).hexdigest()[:24]
    assert event_id("process_exec", [ref]) != legacy                    # never collides with pre-versioned rows
    assert event_id("process_exec", [ref], WINDOWS_NORMALIZER) != event_id("process_exec", [ref])
    assert event_id("process_exec", [ref], ECAR_NORMALIZER) != event_id("process_exec", [ref], WINDOWS_NORMALIZER)
    assert event_id("net_flow", [ref], ZEEK_NORMALIZER) != event_id("net_flow", [ref])
    assert event_id("http_body", [ref], "tshark-http@3") != event_id("http_body", [ref], "tshark-http@4")
    assert event_id("http_body", [ref], "tshark-http@4") != event_id("http_body", [ref], "tshark-packets@5")


def _network_files_digest(names):
    h = hashlib.sha256()
    for name in names:
        path = Path(typed.__file__).parent / name
        h.update(name.encode() + b"\0" + path.read_bytes().replace(b"\r\n", b"\n") + b"\0")
    return h.hexdigest()


def test_suricata_normalization_matches_the_pinned_producer_version():
    assert PINNED_SURICATA.get(SURICATA_NORMALIZER) == _network_files_digest(SURICATA_EVIDENCE_FILES)


def test_arkime_normalization_matches_the_pinned_producer_version():
    assert PINNED_ARKIME.get(ARKIME_NORMALIZER) == _network_files_digest(ARKIME_EVIDENCE_FILES)


# Relayed IDS alert lines: the envelope and alert-line readers, the dispatcher that types and identifies the alert,
# and the address, community id and field helpers they use. An alert's event id is its own identity, so a change
# to how it is read or identified needs a new producer version.
RELAY_ALERT_EVIDENCE_FILES = ("syslog_relay.py", "normalize.py", "linux_service_text.py", "linux_text_types.py",
                              "community.py", "typed.py")
# Version 2: an alert's identity is its line and the document that holds it (identical lines of one index are never
# merged), the sensor is the envelope's host identity (never a header name such as localhost), a line in the alert
# file's form or an unread alert form is no longer a notice, and each alert says whether its sender is an alert feed.
# (Version 2 has not been released: its digest also holds the sender attestation's reason, the line's source address
# and the unread forms counted as alerts not typed.)
PINNED_RELAY_ALERT = {"suricata-syslog@2": "c021c572e068d437497bc07344b4caee068bb694817a6a995e01ac92999cf957",
                      "suricata-syslog@1": "4752e7474bd9ef8920748911e8806a1af73ba84f138828895381b030717983d9"}


def test_relayed_alert_normalization_matches_the_pinned_producer_version():
    assert PINNED_RELAY_ALERT.get(RELAY_ALERT_NORMALIZER) == _network_files_digest(RELAY_ALERT_EVIDENCE_FILES), (
        "relayed alert normalization changed: if its output or identity changed, bump RELAY_ALERT_NORMALIZER in "
        f"evidence/syslog_relay.py; then record {_network_files_digest(RELAY_ALERT_EVIDENCE_FILES)} for "
        f"{RELAY_ALERT_NORMALIZER} in tests/test_evidence_version.py")
