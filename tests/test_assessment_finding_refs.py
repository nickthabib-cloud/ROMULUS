"""Finding references in the AI assessment are shown as the report's own finding numbers, or as unmapped."""
import re
from xml.etree import ElementTree
from zipfile import ZipFile

import pytest
from jinja2 import Environment, FileSystemLoader, select_autoescape

from romulus.agent.aliases import AliasBook
from romulus.agent.assessment import _assessment_input
from romulus.agent.toolbox import Toolbox
from romulus.hunt.rank import PASS_FINAL, compute_rank_pass
from romulus.report import ai_refs, executive, markdown
from romulus.report.manifest import build_manifest
from romulus.store import schema as t
from romulus.store.db import utcnow
from romulus.web import app
from romulus.web.agent_views import assessment_view
from tests.test_agent_render_a6 import _docx
from tests.test_report import T, _repo_with_finding


def _clone(repo, source: dict, finding_id: str, lane: str, priority: float, **extra) -> None:
    repo.save_candidate({**{key: source[key] for key in (
        "hunt_id", "rule_id", "rule_version", "claim", "claim_type", "event_ids", "predicate_fields", "entities",
        "severity", "confidence", "priority_reasons", "gate_results", "benign_alternatives", "next_checks")},
        "id": finding_id, "lane": lane, "priority": priority, "ts": T, "source_case_id": None, **extra})


@pytest.fixture
def hunt():
    """Findings whose agent aliases differ from their report numbers: the aliases are issued over every finding
    (context lane included) when the agent starts, and a finding stored later gets the next alias although it heads
    the report."""
    repo, first = _repo_with_finding()
    source = repo.candidate(first)
    _clone(repo, source, "lead-finding", "lead", 5.0)
    _clone(repo, source, "context-finding", "context", 1.0)
    book = AliasBook(repo, "h1")
    _clone(repo, source, "late-urgent", "urgent", 99.0)
    aliases = {name: book.alias_for("F", name) for name in (first, "lead-finding", "context-finding", "late-urgent")}
    yield repo, first, aliases
    repo.engine.dispose()


def _store(repo, text: str, cites: list[str]) -> None:
    sentence = {"text": text, "cites": cites, "kind": "inferred"}
    body = {"overall": [sentence], "key_steps": [{"time": None, "tactic": None, "sentence": sentence}],
            "narrative": [{"time_span": {"start": "", "end": ""}, "phase": "Execution", "sentences": [sentence]}],
            "confidence": {"overall": "low", "reasons": [sentence]}, "alternatives": [sentence], "gaps": [sentence],
            "next_checks": [sentence]}
    repo.save_agent_run({"hunt_id": "h1", "state": "completed"})
    repo.save_agent_assessment({"id": "refs", "hunt_id": "h1", "revision": 1, "source": "agent", "model": {},
                                "body": body, "checker": {}, "created_at": utcnow()})


def _headings(rendered: str) -> dict[str, int]:
    """Each finding's number as the technical report's finding sections show it."""
    return {finding: int(number) for finding, number in
            re.findall(r'<a id="f-([^"]+)"></a>\n\n### (\d+)\. ', rendered)}


def test_every_reference_renders_as_the_report_number_of_its_finding(hunt, tmp_path, monkeypatch):
    repo, first, aliases = hunt
    late, lead, context = aliases["late-urgent"], aliases["lead-finding"], aliases["context-finding"]
    # the trap the live hunt fell into: the aliases are not the report's numbers
    assert late != "F1"
    text = f"{late} came first, then {aliases[first]} and {lead}; {context} is context; F999 is not an alias."
    _store(repo, text, ["late-urgent", first])
    manifest = build_manifest(repo, "h1", "test")
    manifest["revision"] = {"number": 1, "id": "h1-r1", "supersedes": None}
    assert manifest["ai_assessment"]["references"] == {
        late: "late-urgent", aliases[first]: first, lead: "lead-finding", context: "context-finding"}

    rendered = markdown.render(manifest)
    headings = _headings(rendered)
    assert headings == ai_refs.report_numbers(manifest)
    assert headings["late-urgent"] == 1
    section = rendered.split("## AI assessment", 1)[1].split("\n## ", 1)[0]
    line = (f"[F{headings['late-urgent']}](#f-late-urgent) came first, then [F{headings[first]}](#f-{first}) and "
            f"[F{headings['lead-finding']}](#f-lead-finding); \\[finding `context-finding`, not listed in this "
            "report\\] is context; \\[unmapped: agent alias `F999`\\] is not an alias.")
    # overall, key step (after its time and tactic, none here), narrative, confidence, alternatives, gaps, next checks
    assert section.count(f":* {line} (`late-urgent`, `{first}`)") == 7
    # no reference is left as an agent alias that could be read as a report number
    shown = set(re.findall(r"(?<![A-Za-z0-9_`])F\d+(?![A-Za-z0-9_`])", section))
    assert shown == {f"F{headings[finding]}" for finding in ("late-urgent", first, "lead-finding")}

    path = _docx(tmp_path, monkeypatch, manifest)
    with ZipFile(path) as archive:
        document = ElementTree.fromstring(archive.read("word/document.xml"))
    words = "\n".join(node.text or "" for node in document.iter(f"{{{executive._WORD}}}t"))
    numbers = executive._numbers(executive.report_order(manifest))
    assert numbers == headings
    expected = (f"F{numbers['late-urgent']} came first, then F{numbers[first]} and F{numbers['lead-finding']}; "
                "[finding context-finding, not listed in this report] is context; "
                "[unmapped: agent alias F999] is not an alias.")
    # overall, key step, narrative, confidence, alternatives, gaps, next checks
    assert words.count(expected) == 7
    assert text not in words


def test_a_ranked_report_numbers_references_by_its_rank_order(tmp_path, monkeypatch):
    repo, first = _repo_with_finding()
    stored = {key: value for key, value in repo.candidate(first).items() if key != "created_at"}
    for index, priority in enumerate((5.0, 30.0, 12.0)):
        repo.save_candidate({**stored, "id": f"lead-{index}", "lane": "lead", "priority": priority,
                             "entities": [["host", f"quiet{index:02d}", "host"]], "claim": f"quiet lead {index}"})
    compute_rank_pass(repo, "h1", PASS_FINAL)
    book = AliasBook(repo, "h1")
    with repo.engine.begin() as connection:
        connection.execute(t.candidate.insert().values(
            **{**stored, "id": "agent-late", "lane": "high", "priority": 40.0, "provenance": "agent",
               "entities": [["host", "quiet01", "host"]], "claim": "agent lead", "created_at": utcnow()}))
    ids = [first, "lead-0", "lead-1", "lead-2", "agent-late"]
    aliases = {finding: book.alias_for("F", finding) for finding in ids}
    _store(repo, " ".join(f"{aliases[finding]} is {finding}." for finding in ids), [first])
    manifest = build_manifest(repo, "h1", "test")
    manifest["revision"] = {"number": 1, "id": "h1-r1", "supersedes": None}
    assert markdown.is_ranked(manifest)
    rendered = markdown.render(manifest)
    headings = _headings(rendered)
    assert set(headings) == set(ids)
    assert headings == ai_refs.report_numbers(manifest) == executive._numbers(executive.report_order(manifest))
    assert any(f"F{headings[finding]}" != aliases[finding] for finding in ids)
    line = " ".join(f"[F{headings[finding]}](#f-{finding}) is {markdown.esc(finding)}." for finding in ids)
    assert rendered.count(f":* {line} (`{first}`)") == 7


def test_the_assess_input_and_the_incident_tool_count_the_report_s_incidents():
    repo, first = _repo_with_finding()
    stored = {key: value for key, value in repo.candidate(first).items() if key != "created_at"}
    repo.save_candidate({**stored, "id": "other-host", "lane": "lead", "priority": 3.0,
                         "entities": [["host", "elsewhere", "host"]], "claim": "other host"})
    with repo.engine.begin() as connection:
        connection.execute(t.candidate.insert().values(
            **{**stored, "id": "agent-alone", "lane": "high", "priority": 40.0, "provenance": "agent",
               "entities": [["host", "agent-only", "host"]], "claim": "agent lead", "created_at": utcnow()}))
    incidents = build_manifest(repo, "h1", "test")["incident_graph"]["incidents"]
    # the report's incidents group deterministic findings only; the assess input reads the same set
    assert len(incidents) == 2 and all("agent-alone" not in incident["finding_ids"] for incident in incidents)
    assert _assessment_input(repo, "h1", token_budget=100_000)["data"]["incident_count"] == len(incidents)
    assert Toolbox(repo, "h1").execute("list_incidents", {"page": 1})["counts"]["total"] == len(incidents)
    repo.engine.dispose()


def test_hypotheses_and_agent_link_rationales_render_report_numbers(hunt, tmp_path, monkeypatch):
    repo, first, aliases = hunt
    late = aliases["late-urgent"]
    now = utcnow()
    repo.save_agent_session({"id": "as-1", "hunt_id": "h1", "hypothesis_id": None, "purpose": "orient",
                             "state": "finished", "tool_calls": 0, "summary": "", "started_at": now,
                             "ended_at": now})
    repo.save_agent_hypothesis({
        "id": "hyp-1", "hunt_id": "h1", "statement": f"{late} began the intrusion.", "techniques": [],
        "entity_ids": [], "status": "open", "confidence": "low", "questions": [], "created_session_id": None,
        "sessions_run": 0, "created_at": now, "updated_at": now})
    with repo.engine.begin() as connection:
        connection.execute(t.agent_link.insert().values(
            id="al-1", hunt_id="h1", session_id="as-1", hypothesis_id=None, from_kind="finding",
            from_id="late-urgent", to_kind="finding", to_id=first, relation="precedes", cites=[],
            rationale=f"{late} came before {aliases[first]}.", created_at=now))
    # the assessment names no alias: the references come from the hypothesis and the link alone
    _store(repo, "The findings are related.", [first])
    manifest = build_manifest(repo, "h1", "test")
    manifest["revision"] = {"number": 1, "id": "h1-r1", "supersedes": None}
    assert manifest["ai_assessment"]["references"] == {late: "late-urgent", aliases[first]: first}
    rendered = markdown.render(manifest)
    headings = _headings(rendered)
    number, other = headings["late-urgent"], headings[first]
    assert f"[F{number}](#f-late-urgent) began the intrusion." in rendered
    assert f"| [F{number}](#f-late-urgent) came before [F{other}](#f-{first}). |" in rendered
    path = _docx(tmp_path, monkeypatch, manifest)
    with ZipFile(path) as archive:
        document = ElementTree.fromstring(archive.read("word/document.xml"))
    words = "\n".join(node.text or "" for node in document.iter(f"{{{executive._WORD}}}t"))
    assert f"F{number} began the intrusion." in words and f"{late} began" not in words


def test_web_assessment_links_each_reference_to_its_finding_page(hunt):
    repo, _first, aliases = hunt
    _store(repo, f"{aliases['late-urgent']} then F999.", ["late-urgent"])
    view = assessment_view(repo, "h1")
    overall = next(section for section in view["sections"] if section["name"] == "overall")
    assert overall["sentences"][0]["parts"] == [
        {"text": "late-urgent", "url": "/findings/late-urgent", "title": f"agent alias {aliases['late-urgent']}"},
        {"text": " then "}, {"text": "[unmapped: agent alias F999]"}, {"text": "."}]
    assert view["narrative"][0]["sentences"][0]["parts"] == overall["sentences"][0]["parts"]
    environment = Environment(loader=FileSystemLoader(app.HERE / "templates"), autoescape=select_autoescape())
    html = environment.get_template("assessment_body.html").render(
        ai_panel={"state": "completed", "run": {}, "usage": {}, "budgets": {}, "counts": {}, "assessment": view},
        h={"id": "h1"}, user={"r": "analyst"})
    assert html.count('href="/findings/late-urgent"') >= 7
    # the sentence and its citations stay apart
    assert html.count('. <span class="cites">') == 6
    assert aliases["late-urgent"] not in re.sub(r'title="[^"]*"', "", html)


def test_ranges_are_listed_one_by_one_or_shown_unmapped():
    refs = {"F3": "a", "F4": "b", "F5": "c"}
    numbers = {"a": 9, "b": 2, "c": 40}
    # mapping only the endpoints would name a range of other findings: each is listed by its own number
    assert ai_refs.plain("See F3-F5 and F3–F4.", refs, numbers) == "See F9, F2, F40 and F9, F2."
    assert ai_refs.plain("All of F1-F500.", refs, numbers) == "All of [unmapped: agent alias F1-F500]."
    assert ai_refs.plain("Reversed F5-F3.", refs, numbers) == "Reversed [unmapped: agent alias F5-F3]."


def test_only_whole_alias_tokens_are_references():
    refs, numbers = {"F3": "a", "F1": "b"}, {"a": 1, "b": 2}
    values = ("AF3, F3x, F3_1, 0xF3, 00:50:56:F1:0A:2B, fe80::F1, /tmp/F1/x, C:\\F1\\y, F1.exe, x-F1, "
              "F1@host, #F1, `F1 and F3`")
    # values keep their text; a reference at a sentence's end, before a comma or in brackets is one
    assert ai_refs.plain(values, refs, numbers) == values
    assert ai_refs.plain("(F3), F3; F3. F1's", refs, numbers) == "(F1), F1; F1. F2's"
    assert ai_refs.finding_aliases([values, None, "F7 and F7, F3."]) == ["F7", "F3"]


# Map F<n> to a finding numbered 100 + n, so an alias left as written can never pass for a report number.
SHAPE_REFS = {f"F{n}": f"id{n}" for n in range(1, 30)}
SHAPE_NUMBERS = {f"id{n}": 100 + n for n in range(1, 30)}


@pytest.mark.parametrize(("text", "shown"), [
    ("Key step F12: the attacker ran x", "Key step F112: the attacker ran x"),
    ("F12/F13 show lateral movement", "F112/F113 show lateral movement"),
    ("(F12/F13) show lateral movement", "(F112/F113) show lateral movement"),
    ("F12-related activity", "F112-related activity"),
    ("F1-x and F3.", "F101-x and F103."),
    ("F3\u20137 are scanning", "[unmapped: agent alias F3\u20137] are scanning"),
    ('The 5" disk and F3 and 3" disk', 'The 5" disk and F103 and 3" disk'),
    ('"F3" and \u201cF1\u201d are quoted', '"F103" and \u201cF101\u201d are quoted'),
    # a spaced dash separates two references; only an unspaced one is a range
    ("F3 \u2014 F7 confirms it", "F103 \u2014 F107 confirms it"),
    ("F3 - F7 confirms it", "F103 - F107 confirms it"),
    ("F3 \u2013 F7 confirms it", "F103 \u2013 F107 confirms it"),
    ("F3-F5 are one burst", "F103, F104, F105 are one burst"),
    ("F3\u2013F5 are one burst", "F103, F104, F105 are one burst"),
    ("An F5 BIG-IP and F5 Networks gear; F5 itself is a finding.",
     "An F5 BIG-IP and F5 Networks gear; F105 itself is a finding."),
    ("`F3 in code` and F3.", "`F3 in code` and F103."),
])
def test_prose_shapes_render_as_report_numbers_or_unmapped(text, shown):
    assert ai_refs.plain(text, SHAPE_REFS, SHAPE_NUMBERS) == shown


def test_no_alias_reaches_the_output_unlabelled():
    """Backstop: outside inline code and the value shapes, every standalone alias token in any of these texts is
    rendered as a report number (here 101 or above) or labelled unmapped."""
    texts = ["Key step F12: x", "F12/F13", "F12-related", "F3\u20137", "F3\u20147x", "F3 \u2014F7", "F3/ F4",
             "F2:", "F2.", "F2,F3", "F2;F3", "(F2)", "[F2]", "{F2}", "F2's", "F2\u2019s", "F2?", "F2!", "F2*",
             "F2+F3", "F2=F3", "F2|F3", "F2~", "F2^", "F2&F3", "'F2'", "<F2>", "F2-", "-F2", "F2\u2014", "F99999"]
    for text in texts:
        for part in ai_refs.parts(text, SHAPE_REFS, SHAPE_NUMBERS):
            if "text" in part:
                leftover = ai_refs.TOKEN.findall(part["text"])
                assert not leftover, (text, part)
    # a token the reference pass left inside a plain run is only ever one of the value shapes
    assert ai_refs.plain("x-F1 and F1.exe", SHAPE_REFS, SHAPE_NUMBERS) == "x-F1 and F1.exe"


def test_a_reference_without_an_alias_table_is_never_shown_as_a_number():
    # a manifest stored before references were recorded: every alias is shown unmapped, never as a number
    assert ai_refs.plain("F1 and F2.", {}, {"x": 1}) == ("[unmapped: agent alias F1] and "
                                                        "[unmapped: agent alias F2].")
