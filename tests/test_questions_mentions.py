"""Mention questions: pattern-to-query generation per field kind, honest not-askable cases, and mention entries worded
as mentions through the whole engine."""
import textwrap

import pytest
from tests.questions_fake import WINDOW, FakeES, Sink, T, contract

from romulus.content.mention_patterns import MentionPattern, load_mention_patterns
from romulus.questions import mentions as M
from romulus.questions.engine import run_questions
from romulus.questions.guard import validate_query
from romulus.sources.models import Window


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


@pytest.mark.parametrize("role,os_family,expected", [("network", "unknown", ("network",)),
                                                      ("host", "linux", ("linux",)),
                                                      ("host", "windows", ("windows",))])
def test_families(role, os_family, expected):
    class S:
        contract = contract("t", role=role, os_family=os_family)
    assert M.families_of(S) == expected
