"""What orient measured on each source is shown where question coverage is shown: a source with no records in the
hunt window (no question was asked on it), a source that could not be read (not read, never zero), intervals
without records, and the canary tally. The facts come from the orient record the engine stores; a record written
before a key existed renders with that fact as not recorded."""
from __future__ import annotations

import html
import json
import re
import tempfile
import zipfile
from pathlib import Path
from xml.etree import ElementTree

import pytest

from romulus.questions.board import LeadBoard
from romulus.report import executive
from romulus.report import questions as report_questions
from romulus.report.manifest import build_manifest
from romulus.report.markdown import render
from romulus.store.db import make_engine, migrate
from romulus.store.repo import Repo
from tests.test_delete import _login, env  # noqa: F401 - the web fixture
from tests.test_questions_report import HOSTILE, _seed

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
NO_RECORDS = "0 records in the hunt window; no question was asked on this source"
ORIENT = {
    "sources": [
        {"target": "logs-ok", "role": "network", "error": None, "records_in_window": 120_000,
         "first": "2024-11-18T10:00:03+00:00", "last": "2024-11-18T17:29:58+00:00", "coverage_interval_s": 60,
         "gaps_total": 0, "gaps": [], "hosts": 4, "top_hosts": [["10.9.9.9", 77]]},
        {"target": "logs-gaps", "role": "network", "error": None, "records_in_window": 900,
         "first": "2024-11-18T10:05:00+00:00", "last": "2024-11-18T16:00:00+00:00", "coverage_interval_s": 3600,
         "gaps_total": 23, "gaps": [["2024-11-18T11:00:00+00:00", "2024-11-18T13:00:00+00:00"],
                                    ["2024-11-18T16:00:00+00:00", "2024-11-18T18:00:00+00:00"]]},
        {"target": "logs-empty", "role": "host", "error": None, "records_in_window": 0, "first": None, "last": None,
         "coverage_interval_s": None, "gaps_total": 0, "gaps": []},
        {"target": "logs-broken", "role": None, "error": "TransportError: 503 " + HOSTILE, "records_in_window": None,
         "first": None, "last": None, "gaps_total": 0, "gaps": []},
        {"target": "logs-old"},                     # a record written before these keys existed
        {"target": "logs-" + HOSTILE, "records_in_window": 0},
        "not a source record",
    ],
    "canaries": {
        "logs-ok": {"pass": 12, "fail": [{"form": "match_phrase", "field": "message", "result": "fail"}],
                    "fail_total": 1, "unread": 2},
        "logs-gaps": {"pass": 3, "fail": [], "fail_total": 0, "unread": [{"form": "term", "field": "a"}]},
        "logs-empty": "not a tally",
    },
    "not_askable": 1, "not_askable_runs": [{"question": "mention.x", "target": "logs-a", "reason": "no field"}],
    "refused_targets": [],
}


def _repo() -> Repo:
    engine = make_engine(":memory:")
    migrate(engine)
    return Repo(engine)


def _manifest(repo: Repo, hunt_id: str) -> dict:
    m = build_manifest(repo, hunt_id, "test")
    m["revision"] = {"number": 1, "id": f"{hunt_id}-r1", "supersedes": None}
    return m


def _docx_text(m: dict) -> str:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "executive.docx"
        executive.write(m, path, "technical.md")
        with zipfile.ZipFile(path) as archive:
            root = ElementTree.fromstring(archive.read("word/document.xml"))
    return "\n".join("".join(node.text or "" for node in paragraph.iter(f"{W}t")) for paragraph in root.iter(f"{W}p"))


def _hunt(repo: Repo, hunt_id: str, orient: dict) -> dict:
    _seed(repo, hunt_id)
    LeadBoard(repo, hunt_id).orient(orient)          # the latest orient record is the one read
    return _manifest(repo, hunt_id)


def test_the_orient_record_is_read_as_bounded_facts_per_source_whatever_it_holds():
    view = report_questions.orient_sources(ORIENT)
    assert (view["recorded"], view["total"], view["shown"]) == (True, 6, 6)
    assert (view["not_read"], view["no_records"], view["not_recorded"], view["with_gaps"]) == (1, 2, 1, 1)
    rows = {row["target"]: row for row in view["sources"]}
    # what needs a reader's eye comes first: not read, no records, not recorded, gaps, then the rest
    assert list(rows) == ["logs-broken", "logs-empty", "logs-" + HOSTILE, "logs-old", "logs-gaps", "logs-ok"]
    broken = rows["logs-broken"]
    assert broken["state"] == "not_read" and broken["records"] is None        # not read is never a zero
    assert report_questions.source_fact(broken).startswith("not read at orient: TransportError: 503")
    assert rows["logs-empty"]["state"] == "no_records" and report_questions.source_fact(rows["logs-empty"]) == NO_RECORDS
    old = rows["logs-old"]
    assert old["state"] == "not_recorded" and old["records"] is None and old["gaps_total"] is None
    assert report_questions.source_fact(old) == "records in the hunt window: not recorded"
    assert old["canaries"] == {"passed": None, "failed": None, "unread": None}
    gaps = rows["logs-gaps"]
    assert gaps["gaps_total"] == 23 and len(gaps["gaps"]) == 2 and gaps["interval_s"] == 3600
    assert report_questions.source_fact(gaps) == ("900 records in the hunt window; no records in 23 interval(s) of "
                                                  "3600 s")
    assert gaps["canaries"] == {"passed": 3, "failed": 0, "unread": 1}
    assert rows["logs-ok"]["canaries"] == {"passed": 12, "failed": 1, "unread": 2}
    assert rows["logs-empty"]["canaries"] == {"passed": None, "failed": None, "unread": None}
    assert "top_hosts" not in json.dumps(view) and "10.9.9.9" not in json.dumps(view)
    # bounded: the rows are cut, the counts are of every source
    cut = report_questions.orient_sources(ORIENT, limit=2)
    assert (cut["total"], cut["shown"], cut["no_records"]) == (6, 2, 2)
    assert [row["target"] for row in cut["sources"]] == ["logs-broken", "logs-empty"]
    many = {"sources": [{"target": "s", "records_in_window": 5, "gaps_total": 400,
                         "gaps": [[f"a{i}", f"b{i}"] for i in range(300)] + ["x", ["one"]]}]}
    assert len(report_questions.orient_sources(many)["sources"][0]["gaps"]) == report_questions.MANIFEST_SOURCE_GAPS
    # a record without per-source facts (an earlier hunt, or not a record at all) is told apart from an empty one
    for older in ({"not_askable": [{"question": "q"}]}, {}, None, {"sources": "x"}):
        assert report_questions.orient_sources(older) == {
            "recorded": False, "total": 0, "shown": 0, "not_read": 0, "no_records": 0, "not_recorded": 0,
            "with_gaps": 0, "sources": []}


def test_markdown_and_the_executive_report_state_the_source_facts():
    m = _hunt(_repo(), "q-src", ORIENT)
    sources = m["question_coverage"]["sources"]
    assert sources["total"] == 6 and sources["no_records"] == 2 and "top_hosts" not in json.dumps(sources)
    text = render(m)
    section = text.split("**Sources at orient** (6)", 1)[1].split("\n**", 1)[0].split("\n| Question |", 1)[0]
    assert "1 could not be read, 2 held no records in the hunt window" in section
    lines = [line for line in section.splitlines() if line.startswith("|")]
    width = len(re.findall(r"(?<!\\)\|", lines[0]))
    assert len(lines) == 2 + 6 and all(len(re.findall(r"(?<!\\)\|", line)) == width for line in lines)
    by_source = {line.split("|")[1].strip(): line for line in lines[2:]}
    assert NO_RECORDS in by_source["logs-empty"]
    assert "not read at orient: TransportError: 503" in by_source["logs-broken"]
    assert "| 0 |" not in by_source["logs-broken"] and "0 records" not in by_source["logs-broken"]
    assert "records in the hunt window: not recorded" in by_source["logs-old"]
    assert "900 records in the hunt window; no records in 23 interval(s) of 3600 s" in by_source["logs-gaps"]
    assert "2024-11-18 11:00:00 UTC to 2024-11-18 13:00:00 UTC" in by_source["logs-gaps"]
    assert "21 more" in by_source["logs-gaps"]
    assert "12 passed, 1 failed, 2 unread" in by_source["logs-ok"]
    assert "120,000 records in the hunt window" in by_source["logs-ok"]
    assert "2024-11-18 10:00:03 UTC" in by_source["logs-ok"]
    # facts only, and telemetry in a source name or an error stays inert
    assert "shipper" not in section and "outage" not in section and "10.9.9.9" not in text
    prose = re.sub(r"(`+)(.+?)\1", "", section)
    assert "<script>" not in prose and "\x1b" not in section
    document = _docx_text(m)
    assert ("2 of 6 sources held no records in the hunt window, so no question was asked on them: logs-empty, "
            "logs-<script>") in document
    assert "1 of 6 sources could not be read at orient and is not counted as searched: logs-broken" in document
    # intervals without records are ordinary on a quiet source: they stay in the technical report's table
    assert "intervals without records" not in document
    assert "technical.md lists every source's records under Question coverage, Sources at orient." in document


def test_a_source_list_longer_than_the_report_holds_is_cut_with_its_count(monkeypatch):
    monkeypatch.setattr(report_questions, "MANIFEST_SOURCES", 3)
    m = _hunt(_repo(), "q-cut", ORIENT)
    assert m["question_coverage"]["sources"]["shown"] == 3 and m["question_coverage"]["sources"]["total"] == 6
    text = render(m)
    assert "**Sources at orient** (6)" in text and "3 more source(s) are not listed here" in text
    assert "logs-ok" not in text.split("**Sources at orient** (6)", 1)[1].split("\n| Question |", 1)[0]


@pytest.mark.parametrize("orient", [{"not_askable": [{"question": "mention.x", "target": "logs-a", "reason": "r"}]},
                                    {"sources": []}])
def test_a_record_without_source_facts_adds_nothing_to_any_report(orient):
    m = _hunt(_repo(), "q-older", orient)
    text, document = render(m), _docx_text(m)
    assert "Sources at orient" not in text and "## Question coverage" in text
    assert "held no records" not in document and "could not be read at orient" not in document


def test_the_web_question_coverage_page_shows_the_source_facts_escaped(env):  # noqa: F811
    client, repo, _settings, password = env
    _hunt(repo, "q-web", ORIENT)
    _login(client, "analyst1", password)
    page = client.get("/hunts/q-web/questions")
    assert page.status_code == 200
    text = html.unescape(page.text)
    assert "Sources at orient (6)" in text and NO_RECORDS in text
    assert "not read at orient: TransportError: 503" in text
    assert "records in the hunt window: not recorded" in text
    assert "900 records in the hunt window; no records in 23 interval(s) of 3600 s" in text
    assert "12 passed, 1 failed, 2 unread" in text and "10.9.9.9" not in text
    assert "<script>alert" not in page.text and "&lt;script&gt;" in page.text
    panel = text.split('id="sources"', 1)[1].split("</section>", 1)[0]
    assert "shipper" not in panel and "outage" not in panel and "logs-gaps" in panel
    # later pages of the runs point back at the table and do not repeat it
    later = html.unescape(client.get("/hunts/q-web/questions?after=0").text)
    assert 'id="sources"' not in later and "Sources at orient (6): 1 could not be read" in later
    assert "/hunts/q-web/questions#sources" in later
    # an earlier hunt's record has no such table, and the page still renders
    _hunt(repo, "q-web-old", {"not_askable": [{"question": "q", "target": "t", "reason": "r"}]})
    older = client.get("/hunts/q-web-old/questions")
    assert older.status_code == 200 and "Sources at orient" not in older.text
