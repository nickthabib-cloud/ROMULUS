"""Report text from the model or telemetry cannot break a report: it is always encodable, it cannot change the
Markdown structure it lands in, and a claim keeps its AI and mention labels in every rendering."""
import json
import re
from argparse import Namespace
from datetime import UTC, datetime
from zipfile import ZipFile

import pytest

from romulus.report import bundle, executive, markdown
from romulus.report.manifest import publish_revision
from tests.test_report import _repo_with_finding

LONE = "\ud800"


def _assessment(repo, text: str, hunt_id: str = "h1"):
    repo.save_agent_run({"hunt_id": hunt_id, "state": "partial"})
    repo.save_agent_assessment({"id": "a-1", "hunt_id": hunt_id, "revision": 1, "source": "agent", "model": {},
                                "body": {"overall": [{"kind": "inferred", "text": text, "cites": []}]},
                                "checker": {}, "created_at": datetime.now(UTC)})


def _docx_text(path) -> str:
    with ZipFile(path) as archive:
        return archive.read("word/document.xml").decode("utf-8")


# ---------------------------------------------------------------------------------------------- unencodable text
def test_a_lone_surrogate_in_stored_ai_text_is_replaced_once_and_every_file_is_written(tmp_path):
    repo, _ = _repo_with_finding()
    _assessment(repo, f"The operator ran a tool named x{LONE}y on web01.")
    manifest = publish_revision(repo, "h1", "test")
    # the manifest itself is encodable, and the replacement is counted where the reader sees it
    json.dumps(manifest, ensure_ascii=False).encode("utf-8")
    repaired = manifest["integrity"]["unencodable_text"]
    assert repaired["fields"] == 1 and repaired["replacement"] == "U+FFFD"
    assert any(path.startswith("ai_assessment") for path in repaired["paths"])
    assert manifest["integrity"]["finalizable"]
    paths = bundle.write_reports(repo, manifest, tmp_path)
    assert {"json", "md", "docx"} <= set(paths) and not {"md_error", "docx_error"} & set(paths)
    md = paths["md"].read_text(encoding="utf-8")
    # every renderer shows the same marker in the same place
    assert "x�y" in md and "Text repaired: 1 text field(s)" in md
    assert "x�y" in _docx_text(paths["docx"]) and "Text repaired" in _docx_text(paths["docx"])
    assert "x�y" in json.dumps(json.loads(paths["json"].read_text(encoding="utf-8")), ensure_ascii=False)
    assert not (tmp_path / f"{manifest['revision']['id']}.{bundle.REPORT_ERROR_SUFFIX}").exists()


def test_a_clean_manifest_carries_no_repair_entry():
    repo, _ = _repo_with_finding()
    _assessment(repo, "The operator ran a tool on web01.")
    assert "unencodable_text" not in publish_revision(repo, "h1", "test")["integrity"]


def test_a_markdown_failure_leaves_json_docx_and_a_note_naming_it(tmp_path, monkeypatch):
    repo, _ = _repo_with_finding()
    manifest = publish_revision(repo, "h1", "test")
    first = bundle.write_reports(repo, manifest, tmp_path)
    earlier = first["md"].read_bytes()

    def broken(*args, **kwargs):
        yield "partial report"
        raise UnicodeEncodeError("utf-8", LONE, 0, 1, "surrogates not allowed")

    monkeypatch.setattr(markdown, "iter_render", broken)
    paths = bundle.write_reports(repo, manifest, tmp_path)
    assert set(paths) == {"json", "md_error", "docx", "iocs_csv", "iocs_stix"}
    assert paths["json"].is_file() and paths["docx"].is_file()
    note = paths["md_error"].read_text(encoding="utf-8")
    assert "technical Markdown report" in note and "was not written" in note and "UnicodeEncodeError" in note
    # the earlier Markdown of the same revision is left as it was, and no staging file remains
    assert first["md"].read_bytes() == earlier
    assert not list(tmp_path.glob(".report-*"))
    monkeypatch.undo()
    again = bundle.write_reports(repo, manifest, tmp_path)
    assert "md" in again and not paths["md_error"].exists()


def test_a_failure_that_stops_every_file_is_named_in_a_note_and_raised(tmp_path, monkeypatch):
    repo, candidate = _repo_with_finding()
    repo.save_candidate_hosts(candidate, "h1", [("first", "e1"), ("second", "e2")], expected_count=2)
    manifest = publish_revision(repo, "h1", "test")

    def interrupted(*args):
        yield {"host": "first", "first_event_id": "e1"}
        raise RuntimeError(f"injected interrupted appendix read {LONE}")

    monkeypatch.setattr(repo, "report_hosts", interrupted)
    with pytest.raises(RuntimeError, match="interrupted"):
        bundle.write_reports(repo, manifest, tmp_path)
    note = (tmp_path / f"h1-r1.{bundle.REPORT_ERROR_SUFFIX}").read_text(encoding="utf-8")
    assert "were not all written" in note and "injected interrupted appendix read \\ud800" in note
    monkeypatch.undo()
    bundle.write_reports(repo, manifest, tmp_path)
    assert not (tmp_path / f"h1-r1.{bundle.REPORT_ERROR_SUFFIX}").exists()


def test_cli_report_names_a_revision_whose_files_were_not_written(tmp_path, monkeypatch, capsys):
    from romulus import cli
    from romulus.config import Settings
    from romulus.hunt import run

    repo, _ = _repo_with_finding()
    settings = Settings(home=tmp_path)
    monkeypatch.setattr(cli, "load_settings", lambda _: settings)
    monkeypatch.setattr(run, "open_repo", lambda _: repo)

    def broken(*args, **kwargs):
        raise OSError("injected disk failure")

    monkeypatch.setattr(bundle, "_write_reports", broken)
    assert cli.cmd_report(Namespace(env_file="unused", hunt_id="h1")) == cli.EXIT_FAIL
    err = capsys.readouterr().err
    assert "revision 1 was recorded" in err and "injected disk failure" in err
    assert (settings.reports_dir / "h1" / f"h1-r1.{bundle.REPORT_ERROR_SUFFIX}").is_file()
    monkeypatch.setattr(bundle, "write_reports", lambda *a, **k: {"json": tmp_path / "x.json",
                                                                   "md_error": tmp_path / "x.md-error.txt"})
    assert cli.cmd_report(Namespace(env_file="unused", hunt_id="h1")) == cli.EXIT_FAIL
    assert "technical Markdown report was not written" in capsys.readouterr().err


# ------------------------------------------------------------------------------------------ hostile Markdown text
HOSTILE = [
    "cat x\n~~~\n",
    "line one\n```\nline two",
    "a | b | c",
    "first\n# Heading injected\nlast",
    "x\n---\n",
    "x\n===",
    "- list item",
    "1. ordered",
    "+ plus",
    "    indented code",
    "> quote\n> more",
    "<a id=\"f-evil\"></a>",
    "row\r\n| injected | row |",
    "tab\tand line separator\x85next line",
    "`code` and ``double``",
    "~~~",
    "---",
]


@pytest.mark.parametrize("text", HOSTILE)
def test_esc_keeps_hostile_text_on_one_inert_line(text):
    out = markdown.esc(text)
    assert "\n" not in out and "\r" not in out and " " not in out and "\x85" not in out
    # no unescaped pipe, fence, heading, HTML or block marker survives anywhere a line may start
    assert not re.search(r"(?<!\\)[|`~<>#]", out)
    assert not re.match(r"\s|[-+=]|\d{1,9}[.)](\s|$)", out)


@pytest.mark.parametrize("text", HOSTILE)
def test_code_span_holds_hostile_text_without_closing(text):
    span = markdown.code(text)
    assert "\n" not in span
    delimiter = re.match(r"`+", span).group()
    inner = span[len(delimiter):-len(delimiter)]
    assert span.endswith(delimiter) and delimiter not in inner and not re.search(r"(?<!\\)\|", inner)


def _structure(md: str) -> list[str]:
    """The lines that carry the report's structure: headings, anchors, table separators and fences."""
    return [line for line in md.splitlines()
            if line.startswith(("#", "<a id=", "|---", "```", "~~~")) or re.match(r"^\|[-:| ]+\|$", line)]


def _rows_are_whole(md: str):
    """Every table row has the column count of its header (an injected newline or pipe would change it)."""
    columns = None
    for line in md.splitlines():
        if not line.startswith("|"):
            columns = None
            continue
        count = len(re.findall(r"(?<!\\)\|", line))
        if columns is None:
            columns = count
        assert count == columns, line


def _report_with(text: str) -> str:
    """A report whose claim, AI sentence, notes, benign alternatives, hypothesis statement, question and a heading
    value all hold `text`."""
    repo, _ = _repo_with_finding(claim_suffix=" " + text)
    _assessment(repo, text)
    manifest = publish_revision(repo, "h1", "test")
    manifest["findings"][0]["notes"] = [text]
    manifest["findings"][0]["benign_alternatives"] = [text]
    manifest["ai_agent"]["hypotheses"] = [{"id": "hy-1", "status": text, "confidence": "low", "statement": text,
                                           "techniques": [], "entity_ids": [], "questions": [text], "cites": []}]
    return markdown.render(manifest)


def _breaks(md: str) -> list[str]:
    """Lines that would open or close a fence or underline the line before them."""
    return [line for line in md.splitlines() if re.match(r" {0,3}(~~~|```|-{3,}\s*$|=+\s*$)", line)]


@pytest.mark.parametrize("text", HOSTILE)
def test_hostile_claims_and_ai_text_leave_the_report_structure_as_it_was(text):
    plain, hostile = _report_with("plain words"), _report_with(text)
    _rows_are_whole(hostile)
    # the hostile text adds no heading, anchor, table or fence line of its own and removes none (the one heading
    # that holds it keeps its place)
    shape = re.compile(r"^(### hy-1 · ).*( · low)$")
    assert [shape.sub(r"\1…\2", line) for line in _structure(hostile)] == [
        shape.sub(r"\1…\2", line) for line in _structure(plain)]
    assert _breaks(hostile) == _breaks(plain)
    assert len(hostile.splitlines()) == len(plain.splitlines())


# ---------------------------------------------------------------------------------------- AI and mention labels
def _agent_mention(repo):
    repo.save_candidate({"id": "agent-1", "hunt_id": "h1", "rule_id": "agent.finding", "rule_version": "1",
                         "claim": "Operator ran PROBEMIMI credential dumping on dc01", "claim_type": "mention",
                         "event_ids": [], "predicate_fields": [], "entities": [["host", "dc01", "subject"]],
                         "ts": datetime(2024, 11, 18, 11, tzinfo=UTC), "severity": "medium",
                         "confidence": "low", "lane": "lead", "priority": 10.0, "priority_reasons": [],
                         "gate_results": {}, "benign_alternatives": [], "next_checks": [], "source_case_id": None,
                         "provenance": "agent"})


def test_an_ai_mention_claim_is_labelled_alike_in_every_rendering(tmp_path):
    repo, _ = _repo_with_finding()
    _agent_mention(repo)
    manifest = publish_revision(repo, "h1", "test")
    [finding] = [item for item in manifest["findings"] if item["id"] == "agent-1"]
    label = markdown.labelled_claim(finding)
    assert label == ("Agent finding (AI-proposed, unconfirmed): Mention (text a record contains, not an action): "
                     "Operator ran PROBEMIMI credential dumping on dc01")
    md = markdown.render(manifest)
    rows = [line for line in md.splitlines() if "PROBEMIMI" in line]
    # each summary row and the detail's Claim line carry both labels
    assert rows and all(markdown.esc(label) in line for line in rows), rows
    assert f"**Claim.** {markdown.esc(label)}" in md
    paths = bundle.write_reports(repo, manifest, tmp_path)
    assert label in _docx_text(paths["docx"])
    # the JSON keeps the typed facts the labels come from
    stored = json.loads(paths["json"].read_text(encoding="utf-8"))
    [kept] = [item for item in stored["findings"] if item["id"] == "agent-1"]
    assert (kept["provenance"], kept["claim_type"], kept["label"]) == ("agent", "mention", "Agent finding")


def test_a_long_claim_is_cut_but_its_labels_never_are():
    finding = {"claim": "A" * 400, "claim_type": "mention", "provenance": "agent"}
    text = markdown.labelled_claim(finding, markdown.SUMMARY_CLAIM_CHARS)
    assert text.startswith(markdown.AGENT_CLAIM_PREFIX + markdown.MENTION_CLAIM_PREFIX)
    assert text.endswith("…") and len(text) == (len(markdown.AGENT_CLAIM_PREFIX) + len(markdown.MENTION_CLAIM_PREFIX)
                                                + markdown.SUMMARY_CLAIM_CHARS)


def test_executive_and_markdown_share_the_claim_labels():
    assert executive.claim_text is markdown.claim_text and executive.labelled_claim is markdown.labelled_claim


def test_web_claim_labels_match_the_report_label():
    from jinja2 import Environment, FileSystemLoader

    from romulus.web import app as web_app
    templates = __import__("pathlib").Path(web_app.__file__).parent / "templates"
    env = Environment(loader=FileSystemLoader(str(templates)), autoescape=True)
    macro = env.get_template("ui_macros.html").module.finding_claim
    shown = str(macro({"id": "agent-1", "claim": "Operator ran PROBEMIMI", "claim_type": "mention",
                       "provenance": "agent", "agent_hypothesis_id": None}, {"id": "h1"}))
    mention = markdown.MENTION_CLAIM_PREFIX.rstrip(": ")
    assert mention in shown and "AI agent · unconfirmed" in shown
    plain = str(macro({"id": "f-1", "claim": "x", "claim_type": "observed_action", "provenance": "deterministic"},
                      {"id": "h1"}))
    assert mention not in plain
    for name in ("finding.html", "hunt_overview.html", "timeline.html"):
        assert mention in (templates / name).read_text(encoding="utf-8"), name
