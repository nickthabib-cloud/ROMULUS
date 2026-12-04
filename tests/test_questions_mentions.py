"""Mention questions: pattern-to-query generation per field kind, honest not-askable cases, and mention entries worded
as mentions through the whole engine."""
import textwrap

import pytest

from romulus.content.mention_patterns import MentionPattern, load_mention_patterns
from romulus.questions import mentions as M
from romulus.questions.engine import run_questions
from romulus.questions.guard import validate_query
from romulus.sources.models import Window
from tests.questions_fake import TIMED_OUT, WINDOW, FakeES, Sink, T, contract, fault


def pattern(match, *, case_sensitive=False, strength="strong", telemetry=("any",), title="Example tool"):
    return MentionPattern.model_validate({
        "id": "mention.example_tool", "title": title, "match": match, "case_sensitive": case_sensitive,
        "strength": strength, "attack": ["T1046"], "telemetry": list(telemetry),
        "source": {"name": "test", "url": "https://example.invalid", "license": "MIT"}, "rationale": "test",
        "examples": {"positive": ["x"]}})


def text_query(p, field="message", json_mode=False):
    return M.field_query(field, "json" if json_mode else "text", M.alternatives(p), None)


def test_whole_token_prefix_suffix_and_infix():
    # a run with a hard separator on both sides is a whole token
    q, _ = text_query(pattern({"literal": [" nc -e "]}))
    assert q == {"match_phrase": {"message": "nc"}}
    # on the left only: a token prefix
    q, _ = text_query(pattern({"literal": ["/mimikatz"]}))
    assert q == {"prefix": {"message": "mimikatz"}}
    # on the right only: a token suffix
    q, _ = text_query(pattern({"literal": ["xmrig/"]}))
    assert q == {"wildcard": {"message": {"value": "*xmrig", "case_insensitive": True}}}
    # neither: an infix
    q, _ = text_query(pattern({"literal": ["xmrig"]}))
    assert q == {"wildcard": {"message": {"value": "*xmrig*", "case_insensitive": True}}}
    # several runs are ANDed without adjacency
    q, _ = text_query(pattern({"literal": [" sekurlsa::logonpasswords "]}))
    validate_query(q)
    assert "sekurlsa" in str(q) and "logonpasswords" in str(q)


def test_json_text_does_not_trust_whitespace_as_a_separator():
    p = pattern({"anchored": r"\bnc\s+-e\b"})
    plain, _ = text_query(p)
    in_json, _ = text_query(p, json_mode=True)
    assert plain == {"wildcard": {"message": {"value": "*nc", "case_insensitive": True}}}
    assert in_json == {"wildcard": {"message": {"value": "*nc*", "case_insensitive": True}}}


def test_keyword_fields_use_the_skeleton_wildcard():
    alts = M.alternatives(pattern({"anchored": r"mimikatz\s+sekurlsa"}))
    q, missing = M.field_query("process.command_line", "kw", alts, None)
    assert missing == 0
    assert q == {"wildcard": {"process.command_line": {"value": "*mimikatz*sekurlsa*", "case_insensitive": True}}}
    q, _ = M.field_query("process.command_line", "kw", [list("a*b?")], None)
    assert q["wildcard"]["process.command_line"]["value"] == "*a\\*b\\?*"


def test_an_alternative_without_a_word_run_is_not_askable_on_a_text_only_field():
    p = pattern({"literal": ["|||"]})
    q, missing = M.field_query("message", "text", M.alternatives(p), None)
    assert q is None and missing == 1
    q, missing = M.field_query("message", "text", M.alternatives(p), "message.keyword")
    assert q == {"wildcard": {"message.keyword": {"value": "*|||*", "case_insensitive": True}}} and missing == 0


def test_hex_route_for_raw_audit_values():
    q = M.hex_alt("auditd.log.proctitle", list("linpeas"))
    values = [c["wildcard"]["auditd.log.proctitle"]["value"] for c in q["bool"]["should"]]
    assert "*" + b"linpeas".hex() + "*" in values and "*" + b"LINPEAS".hex() + "*" in values
    assert M.hex_alt("message", list("abc")) is None


def test_shipped_patterns_all_build_valid_queries():
    from tests.conftest import SHIPPED_MENTION_DIR
    ps = load_mention_patterns(SHIPPED_MENTION_DIR)
    assert len(ps.patterns) > 300
    for p in ps.patterns:
        for kind in ("text", "json", "kw", "kw_multi"):
            q, _missing = M.field_query("message", kind, M.alternatives(p), None)
            if q is not None:
                validate_query(q)


PATTERNS = textwrap.dedent("""\
    - id: mention.tool_linpeas
      title: LinPEAS
      match: {literal: [linpeas]}
      case_sensitive: false
      strength: strong
      attack: [T1082]
      telemetry: [any]
      source: {name: test, url: "https://example.invalid", license: MIT}
      rationale: test
      examples: {positive: ["./linpeas.sh"]}
    - id: mention.tool_pipes
      title: Pipes only
      match: {literal: ["|||"]}
      case_sensitive: false
      strength: weak
      telemetry: [linux_text]
      source: {name: test, url: "https://example.invalid", license: MIT}
      rationale: test
      examples: {positive: ["a ||| b"]}
""")


def test_mention_entries_through_the_engine(tmp_path, monkeypatch):
    (tmp_path / "p.yaml").write_text(PATTERNS, encoding="utf-8")
    monkeypatch.setenv("ROMULUS_MENTION_DIR", str(tmp_path))
    docs = [{"_id": f"m{i}", "@timestamp": T(i), "host.name": "web-1", "event.dataset": "nginx.access",
             "message": f"GET /tools/linpeas.sh HTTP/1.1 {i}"} for i in range(4)]
    docs += [{"_id": f"o{i}", "@timestamp": T(i), "host.name": "web-2", "event.dataset": "nginx.access",
              "message": "GET /index.html"} for i in range(6)]
    es = FakeES({"host-a": docs}, text_fields=("message",))
    sink = Sink()
    summary = run_questions(es, {}, ["host-a"], {"host-a": contract("host-a", role="host", os_family="linux")},
                            Window(start=WINDOW[0], end=WINDOW[1]), sink)
    e = sink.entries["mention.tool_linpeas/text|host-a|mention"]
    assert e.kind == "mention" and e.lane == "lead" and not e.strong and e.n == 4 and e.n_cited == 4
    assert e.title == "LinPEAS named in message text" and "ran" not in e.title
    assert e.entities["pattern"] == ("mention.tool_linpeas",) and e.entities["host"] == ("web-1",)
    assert e.rows[0].key == {"host.name": "web-1", "event.dataset": "nginx.access"}
    pipes = sink.run("mention.tool_pipes/text", "host-a")
    assert pipes.state == "not_askable" and "no word run" in pipes.reason
    assert summary["mentions"]["asked"] == 1 and summary["mentions"]["not_askable"] == 1


def test_a_zero_mention_is_positive_only(tmp_path, monkeypatch):
    (tmp_path / "p.yaml").write_text(PATTERNS, encoding="utf-8")
    monkeypatch.setenv("ROMULUS_MENTION_DIR", str(tmp_path))
    docs = [{"_id": f"o{i}", "@timestamp": T(i), "host.name": "web-2", "message": "session opened for user root"}
            for i in range(3)]
    es = FakeES({"host-a": docs}, text_fields=("message",))
    sink = Sink()
    run_questions(es, {}, ["host-a"], {"host-a": contract("host-a", role="host", os_family="linux")},
                  Window(start=WINDOW[0], end=WINDOW[1]), sink)
    r = sink.run("mention.tool_linpeas/text", "host-a")
    assert r.state == "small" and r.n == 0 and r.u is None and any(s.get("step") == "positive_only" for s in r.steps)


def test_sources_asked_the_same_way_share_one_mention_question(tmp_path, monkeypatch):
    (tmp_path / "p.yaml").write_text(PATTERNS, encoding="utf-8")
    monkeypatch.setenv("ROMULUS_MENTION_DIR", str(tmp_path))

    def day(n, host, text):
        return [{"_id": f"d{n}-{i}", "@timestamp": T(i), "host.name": host, "event.dataset": "nginx.access",
                 "message": f"{text} {i}"} for i in range(3)]
    # three daily indices of one shape, and one source of another shape (no dataset field, so other row keys)
    es = FakeES({"web-01": day(1, "web-1", "GET /index.html HTTP/1.1"),
                 "web-02": day(2, "web-2", "GET /tools/linpeas.sh HTTP/1.1"),
                 "web-03": day(3, "web-3", "GET /index.html HTTP/1.1"),
                 "other": [{"_id": "x1", "@timestamp": T(1), "host.name": "db-1",
                            "message": "GET /linpeas.sh HTTP/1.1"}]},
                text_fields=("message",))
    sink = Sink()
    names = ["web-01", "web-02", "web-03", "other"]
    summary = run_questions(es, {}, names, {t: contract(t, role="host", os_family="linux") for t in names},
                            Window(start=WINDOW[0], end=WINDOW[1]), sink)
    asked = sorted(r.target for r in sink.runs if r.question_id == "mention.tool_linpeas/text")
    assert asked == ["other", "web-01,web-02,web-03"]            # one question for the three days, not three
    assert summary["mentions"]["asked"] == 2
    e = sink.entries["mention.tool_linpeas/text|web-01,web-02,web-03|mention"]
    assert e.n == e.n_cited == 3 and e.entities["host"] == ("web-2",)
    assert {loc.index for loc in sink.locs[e.key]} == {"web-02"}  # each cited record keeps its own index
    assert sink.entries["mention.tool_linpeas/text|other|mention"].n == 1


# ---- which pattern directory the engine reads, and a set that changed since the hunt pinned it ---------------------
def linpeas_host(settings=None, fail=None, message="GET /tools/linpeas.sh HTTP/1.1", **more):
    """A Linux host source with four records naming linpeas; `settings`: what its client carries, when given."""
    docs = [{"_id": f"m{i}", "@timestamp": T(i), "host.name": "web-1", "message": f"{message} {i}", **more}
            for i in range(4)]
    es = FakeES({"host-a": docs}, text_fields=("message",), fail=fail)
    if settings is not None:
        es.settings = settings
    return es


def ask_mentions(es, manifest=None):
    sink = Sink()
    summary = run_questions(es, manifest or {}, ["host-a"], {"host-a": contract("host-a", role="host",
                                                                                 os_family="linux")},
                            Window(start=WINDOW[0], end=WINDOW[1]), sink)
    return summary, sink


def test_the_pattern_directory_of_the_env_file_is_the_one_asked(tmp_path, monkeypatch):
    from romulus.config import load_settings
    from romulus.content.mention_patterns import pattern_pin
    site = tmp_path / "site-mentions"
    site.mkdir()
    (site / "p.yaml").write_text(PATTERNS, encoding="utf-8")
    # the deployment names its directory in the env file only: the process environment does not hold it
    monkeypatch.delenv("ROMULUS_MENTION_DIR", raising=False)
    env = tmp_path / ".env"
    env.write_text(f"ROMULUS_HOME={tmp_path.as_posix()}\nROMULUS_MENTION_DIR={site.as_posix()}\n")
    settings = load_settings(env)
    pin = pattern_pin(load_mention_patterns(settings=settings))        # what creating the hunt pins
    summary, sink = ask_mentions(linpeas_host(settings), {"mention_patterns": pin})
    assert sink.entries["mention.tool_linpeas/text|host-a|mention"].n == 4
    assert summary["mentions"]["digest"] == pin["digest"] and summary["mentions"]["files_differing_from_pin"] == []
    assert not [r for r in sink.runs if r.question_id == "mention/all"]


def test_a_client_whose_settings_name_no_directory_reads_the_environments(tmp_path, monkeypatch):
    from types import SimpleNamespace
    (tmp_path / "p.yaml").write_text(PATTERNS, encoding="utf-8")
    monkeypatch.setenv("ROMULUS_MENTION_DIR", str(tmp_path))
    _summary, sink = ask_mentions(linpeas_host(SimpleNamespace(mention_dir=None)))
    assert sink.entries["mention.tool_linpeas/text|host-a|mention"].n == 4
    # a directory that does not exist is one unresolved record, never an empty set
    _summary, sink = ask_mentions(linpeas_host(SimpleNamespace(mention_dir=tmp_path / "gone")))
    missing = sink.run("mention/all", "*")
    assert missing.state == "unresolved" and missing.reason.startswith("mention patterns not loaded")
    assert not sink.entries


def test_pattern_files_changed_since_the_hunt_pinned_them_are_asked_and_leave_one_unresolved_record(tmp_path,
                                                                                                    monkeypatch):
    from romulus.content.mention_patterns import pattern_pin
    (tmp_path / "p.yaml").write_text(PATTERNS, encoding="utf-8")
    monkeypatch.setenv("ROMULUS_MENTION_DIR", str(tmp_path))
    pin = pattern_pin(load_mention_patterns(tmp_path))
    summary, sink = ask_mentions(linpeas_host(), {"mention_patterns": pin})
    assert summary["mentions"]["files_differing_from_pin"] == []
    assert not [r for r in sink.runs if r.question_id == "mention/all"]
    (tmp_path / "p.yaml").write_text(PATTERNS.replace("title: LinPEAS", "title: LinPEAS script"), encoding="utf-8")
    (tmp_path / "added.yaml").write_text(PATTERNS.replace("tool_", "more_"), encoding="utf-8")
    summary, sink = ask_mentions(linpeas_host(), {"mention_patterns": pin})
    assert summary["mentions"]["files_differing_from_pin"] == ["added.yaml", "p.yaml"]
    changed = sink.run("mention/all", "*")
    assert changed.state == "unresolved" and changed.family == "mention"
    assert changed.reason == ("the mention pattern files differ from those pinned when the hunt was created, and "
                              "were asked as they are now: added.yaml, p.yaml")
    # the set is asked as it is now
    assert sink.entries["mention.tool_linpeas/text|host-a|mention"].title == "LinPEAS script named in message text"
    assert sink.entries["mention.more_linpeas/text|host-a|mention"].n == 4


# ---- a mention field whose canary could not run -----------------------------------------------------------------------
def test_a_mention_field_whose_canary_could_not_run_is_unresolved_and_the_other_fields_are_still_asked(tmp_path,
                                                                                                      monkeypatch):
    (tmp_path / "p.yaml").write_text(PATTERNS, encoding="utf-8")
    monkeypatch.setenv("ROMULUS_MENTION_DIR", str(tmp_path))
    es = linpeas_host(fail=fault('"wildcard": {"process.command_line"', TIMED_OUT),
                      **{"process.command_line": "sh -c id"})
    summary, sink = ask_mentions(es)
    unread = sink.run("mention/all", "host-a")
    assert unread.state == "unresolved" and unread.family == "mention"
    assert unread.reason == ("the mention patterns were not asked on fields of this source whose canary could not "
                             "run: process.command_line")
    asked = sink.run("mention.tool_linpeas/text", "host-a")
    assert asked.n == 4 and sink.entries["mention.tool_linpeas/text|host-a|mention"].n == 4
    assert any("fields not asked (their canary could not run): process.command_line" in str(s) for s in asked.steps)
    assert summary["mentions"]["asked"] == 1 and summary["mentions"]["fields_unread"] == 1
    # the same source when the cluster answers: nothing is left unresolved
    summary, sink = ask_mentions(linpeas_host(**{"process.command_line": "sh -c id"}))
    assert not [r for r in sink.runs if r.question_id == "mention/all"] and summary["mentions"]["fields_unread"] == 0


def test_a_source_whose_every_mention_canary_could_not_run_is_unresolved_and_one_that_failed_stays_not_askable(
        tmp_path, monkeypatch):
    (tmp_path / "p.yaml").write_text(PATTERNS, encoding="utf-8")
    monkeypatch.setenv("ROMULUS_MENTION_DIR", str(tmp_path))
    summary, sink = ask_mentions(linpeas_host(fail=fault('{"exists": {"field": "message"}}', TIMED_OUT)))
    unread = sink.run("mention/all", "host-a")
    assert unread.state == "unresolved"
    assert unread.reason == "no mention pattern was asked on this source: the canary could not run on message"
    assert not [r for r in sink.runs if r.question_id.startswith("mention.")] and not sink.entries
    assert summary["mentions"]["asked"] == 0 and summary["mentions"]["not_askable"] == 0
    # the canary ran and its known token was not found: a failed form, not askable
    summary, sink = ask_mentions(linpeas_host(message="zzz linpeas.sh"))
    failed = sink.run("mention/all", "host-a")
    assert failed.state == "not_askable" and failed.reason.endswith("(canary failed on message)")
    assert summary["mentions"]["not_askable"] == 1 and summary["mentions"]["fields_unread"] == 0


@pytest.mark.parametrize("role,os_family,expected", [("network", "unknown", ("network",)),
                                                      ("host", "linux", ("linux",)),
                                                      ("host", "windows", ("windows",))])
def test_families(role, os_family, expected):
    class S:
        contract = contract("t", role=role, os_family=os_family)
    assert M.families_of(S) == expected
