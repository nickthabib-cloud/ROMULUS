"""Indicator lists matched by field role: exact, typed, worded by where the value matched."""
import os
import subprocess
import sys
import textwrap
from datetime import UTC, datetime
from pathlib import Path

import pytest

from romulus.decide.policy import decide
from romulus.detect.indicators import IndicatorFileError, IndicatorMatch, indicator_dir, load_indicators
from romulus.evidence.typed import Outcome, RawRef, TypedEvent, fv

T = datetime(2024, 11, 18, 14, 30, tzinfo=UTC)

LIST = """schema_version: 1
indicators:
  - {id: t.linpeas, kind: program_name, values: [linpeas.sh, linpeas], label: LinPEAS, severity: high, lane: high}
  - {id: t.hydra, kind: program_name, values: [hydra], label: Hydra, severity: high, lane: lead}
  - {id: t.ip, kind: ip, values: ["192.0.2.174"], label: C2 address, severity: high, lane: high}
  - {id: t.net, kind: cidr, values: ["198.51.100.0/24"], label: bad range, severity: medium, lane: lead}
  - {id: t.dom, kind: domain, values: [evil.example], label: bad domain, severity: high, lane: lead}
  - {id: t.ja3, kind: ja3, values: [DEADBEEF], label: implant TLS client, severity: high, lane: high}
"""


@pytest.fixture()
def rule(tmp_path):
    (tmp_path / "list.yaml").write_text(LIST, encoding="utf-8")
    return IndicatorMatch(load_indicators(tmp_path))


def exec_event(argv, exe, _id="e1", host="videoserver"):
    return TypedEvent(id=_id, family="process_exec", ts=T, host=host, outcome=Outcome.success,
                      fields={"process.argv": fv(argv, "fixture:argv"), "process.executable": fv(exe, "fixture:exe")},
                      raw=[RawRef(target="host", native_id=_id)], normalizer="fixture")


def net_event(family, _id="n1", **fields):
    return TypedEvent(id=_id, family=family, ts=T, host="sensor",
                      fields={k.replace("__", "."): fv(v, f"fixture:{k}") for k, v in fields.items()},
                      raw=[RawRef(target="net", native_id=_id)], normalizer="fixture")


def run(rule, *events):
    rule.consume(list(events))
    return rule.finalize()


# ---- program names: exact, by role -------------------------------------------------------------

def test_executed_program_name_is_an_observed_match_with_the_indicator_lane(rule):
    m = run(rule, exec_event(["/tmp/linpeas.sh"], "/tmp/linpeas.sh"))
    assert len(m) == 1 and m[0].proposed_lane == "high"
    assert "kernel-recorded executable is named 'linpeas.sh'" in m[0].claim
    assert "a renamed copy would not match" in m[0].claim


def test_interpreter_script_operand_is_matched_as_a_script(rule):
    m = run(rule, exec_event(["sh", "./linpeas.sh"], "/usr/bin/dash"))
    assert len(m) == 1 and m[0].claim_type == "script_content" and "script operand 'linpeas.sh'" in m[0].claim


@pytest.mark.parametrize("argv, exe", [
    (["grep", "-r", "linpeas", "/var/log/syslog"], "/usr/bin/grep"),         # searching for the name
    (["cat", "/opt/notes/linpeas.sh"], "/usr/bin/cat"),                       # reading a file of that name
])
def test_a_name_in_an_argument_is_a_mention_surfaced_as_a_lead(rule, argv, exe):
    # Naming an offensive tool is associated with an attack even when the tool is not shown running: it stays
    # visible as a lead, and the claim says it is a mention.
    m = run(rule, exec_event(argv, exe))
    assert len(m) == 1 and "is a mention, not evidence that the tool ran" in m[0].claim
    assert m[0].claim_type == "mention" and decide(m[0], "h1").lane == "lead"


@pytest.mark.parametrize("argv, exe", [
    (["apt-get", "install", "-y", "dehydrated"], "/usr/bin/apt-get"),        # v1 fired "hydra" on this
    (["cat", "/srv/linpeas.sh.txt"], "/usr/bin/cat"),                         # different basename
    (["/usr/bin/hydrate"], "/usr/bin/hydrate"),
    (["echo", "run linpeas.sh now"], "/usr/bin/echo"),                        # one argument, not the name
])
def test_substrings_and_lookalikes_never_match(rule, argv, exe):
    assert run(rule, exec_event(argv, exe)) == []


def test_name_match_is_case_insensitive_and_grouped(rule):
    m = run(rule, exec_event(["/tmp/LinPEAS.SH"], "/tmp/LinPEAS.SH", "a"),
            exec_event(["/tmp/LinPEAS.SH"], "/tmp/LinPEAS.SH", "b"))
    assert len(m) == 1 and m[0].claim.startswith("2 auditd exec record(s)")


def test_windows_executable_basename_matches_and_claim_does_not_call_it_auditd(rule):
    event = exec_event([], r"C:\Tools\LINPEAS.EXE")
    event.fields["host.os.family"] = fv("windows", "fixture:os")
    # Reuse the loaded rule shape while making the assertion independent of the repository's indicator files.
    indicator = next(item for item in rule.set.indicators if item.id == "t.linpeas")
    rule.names = {"linpeas.exe": [indicator]}

    [match] = run(rule, event)

    assert "executable is named 'LINPEAS.EXE'" in match.claim
    assert "auditd" not in match.claim


def test_linux_backslash_is_a_legal_filename_character_not_a_path_separator(rule):
    indicator = next(item for item in rule.set.indicators if item.id == "t.linpeas")
    rule.names = {"linpeas.exe": [indicator]}

    assert run(rule, exec_event([], r"/tmp/prefix\linpeas.exe")) == []


def test_mixed_os_program_group_uses_os_neutral_record_wording(rule):
    linux = exec_event([], "/tmp/linpeas", "linux", host="shared")
    windows = exec_event([], r"C:\Tools\linpeas", "windows", host="shared")
    windows.fields["host.os.family"] = fv("windows", "fixture:os")

    [match] = run(rule, linux, windows)

    assert match.claim.startswith("2 process-execution record(s)")
    assert "auditd" not in match.claim and "Windows process-creation" not in match.claim


def test_mixed_os_wording_tracks_matches_beyond_the_retained_example_limit(rule):
    linux = [exec_event([], "/tmp/linpeas", f"linux-{number}", host="shared") for number in range(20)]
    windows = exec_event([], r"C:\Tools\linpeas", "windows-late", host="shared")
    windows.fields["host.os.family"] = fv("windows", "fixture:os")

    [match] = run(rule, *linux, windows)

    assert match.claim.startswith("21 process-execution record(s)")
    assert len(match.events) == 20


# ---- network indicators ------------------------------------------------------------------------

def test_address_and_range_match_typed_address_fields(rule):
    m = run(rule, net_event("net_flow", "f1", source__ip="172.17.100.121", destination__ip="192.0.2.174"),
            net_event("net_flow", "f2", source__ip="198.51.100.7", destination__ip="10.0.0.1"))
    roles = sorted(x.group_key.split("|")[1] for x in m)
    assert roles == ["address:destination", "address:source"]


def test_domain_matches_at_a_label_boundary_only(rule):
    m = run(rule, net_event("dns_query", "d1", dns__question__name="a.b.evil.example."),
            net_event("dns_query", "d2", dns__question__name="notevil.example"))
    assert len(m) == 1 and "'a.b.evil.example'" in m[0].claim


def test_fingerprint_matches_list_valued_session_fields(rule):
    m = run(rule, net_event("net_session", "s1", tls__ja3=["deadbeef", "0123"]))
    assert len(m) == 1 and "JA3 client fingerprint deadbeef" in m[0].claim


# ---- lists -------------------------------------------------------------------------------------

@pytest.mark.parametrize("body, error", [
    ("schema_version: 2\nindicators: []\n", "schema_version"),
    ("schema_version: 1\nindicators:\n  - {id: a, kind: unknown, values: [x]}\n", "kind"),
    ("schema_version: 1\nindicators:\n  - {id: a, kind: url, values: [x]}\n", "invalid"),
    ("schema_version: 1\nindicators:\n  - {id: a, kind: ip, values: [999.1.1.1]}\n", "valid ip"),
    ("schema_version: 1\nindicators:\n  - {id: a, kind: program_name, values: [/tmp/x]}\n", "basenames"),
    (("schema_version: 1\nindicators:\n  - {id: a, kind: ip, values: [192.0.2.1]}\n"
     "  - {id: a, kind: ip, values: [192.0.2.2]}\n"), "duplicated"),
    ("schema_version: 1\nindicators:\n  - {id: a, kind: ip, values: []}\n", "non-empty"),
])
def test_malformed_lists_are_refused_not_ignored(tmp_path, body, error):
    (tmp_path / "bad.yaml").write_text(body, encoding="utf-8")
    with pytest.raises(IndicatorFileError, match=error):
        load_indicators(tmp_path)


def test_list_digest_changes_with_content_so_manifests_record_the_lists(tmp_path):
    (tmp_path / "a.yaml").write_text(LIST, encoding="utf-8")
    first = load_indicators(tmp_path).digest
    (tmp_path / "a.yaml").write_text(LIST.replace("hydra]", "hydra, medusa]"), encoding="utf-8")
    assert load_indicators(tmp_path).digest != first


def test_a_missing_directory_is_an_error_and_an_empty_one_is_not(tmp_path, monkeypatch):
    from romulus.detect import indicators

    monkeypatch.delenv("ROMULUS_INDICATOR_DIR", raising=False)
    monkeypatch.setattr(indicators, "_shipped_dir", lambda: tmp_path / "content" / "indicators")
    with pytest.raises(IndicatorFileError, match="indicator directory .*indicators does not exist: this install"):
        load_indicators()
    (tmp_path / "content" / "indicators").mkdir(parents=True)
    empty = load_indicators()
    assert empty.indicators == [] and empty.files == []
    # a directory a caller or the operator names may be empty, but it must exist: absent is never an empty set
    with pytest.raises(IndicatorFileError, match="indicator directory .*absent does not exist"):
        load_indicators(tmp_path / "absent")
    monkeypatch.setattr(indicators, "_shipped_dir", lambda: tmp_path / "gone")
    monkeypatch.setenv("ROMULUS_INDICATOR_DIR", str(tmp_path / "operator-lists"))
    with pytest.raises(IndicatorFileError, match=r"operator-lists \(ROMULUS_INDICATOR_DIR\) does not exist"):
        load_indicators()
    (tmp_path / "operator-lists").mkdir()
    assert load_indicators().indicators == []


def test_lists_that_do_not_load_at_import_stop_the_rule_not_the_import(tmp_path):
    """The package still imports (so `romulus doctor` can report the problem), but every hunt builds the rule, and
    building it raises: a hunt never runs with no indicators because its lists were missing."""
    code = textwrap.dedent(f"""
        import romulus.doctor
        from romulus.detect.indicators import IndicatorFileError, IndicatorMatch
        from romulus.detect.registry import fresh_pack
        from romulus.hunt.run import create_hunt
        hunt = lambda: create_hunt(romulus.doctor.Settings(home={str(tmp_path)!r}), None, None, "analyst")
        for build in (IndicatorMatch, fresh_pack, hunt):
            try:
                build()
            except IndicatorFileError as error:
                print("refused:", error)
            else:
                print("built")
        print(romulus.doctor.check_shipped_content(romulus.doctor.Settings(home={str(tmp_path)!r})).status)
        """)
    env = {**os.environ, "ROMULUS_INDICATOR_DIR": str(tmp_path / "missing"),
           "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")}
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, check=False)
    assert result.returncode == 0, result.stderr
    lines = result.stdout.splitlines()
    assert lines[:3] == [f"refused: the indicator directory {tmp_path / 'missing'} (ROMULUS_INDICATOR_DIR) does not "
                         "exist"] * 3
    assert lines[3] == "fail"
    # no hunt was created: create_hunt refused before it opened the store
    assert list(tmp_path.iterdir()) == []


def test_shipped_seed_list_loads():
    s = load_indicators(indicator_dir())
    assert s.files == ["tools.yaml"] and len(s.indicators) >= 15
    assert all(i.kind == "program_name" for i in s.indicators)


def test_no_lists_means_no_matches(tmp_path):
    rule = IndicatorMatch(load_indicators(tmp_path))
    assert run(rule, exec_event(["/tmp/linpeas.sh"], "/tmp/linpeas.sh")) == []


def test_a_mention_is_never_above_lead_whatever_its_rule_proposes():
    from romulus.detect.base import Match, pf
    record = exec_event(["cat", "/opt/notes/linpeas.sh"], "/usr/bin/cat")
    match = Match("x.rule", "a mention", "mention", [record], [pf(record, "process.argv")], record.ts, "high",
                  "urgent", "high", record.entities())
    decision = decide(match, "h1")
    assert decision.admitted and decision.lane == "lead" and decision.severity == "medium"
