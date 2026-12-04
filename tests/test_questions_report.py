"""A question hunt's report carries its lead board, coverage by question, network views and cost in the manifest, and
every renderer (Markdown, executive DOCX, web) shows them with telemetry escaped. Every other hunt's manifest is
unchanged."""
from __future__ import annotations

import hashlib
import html
import json
import re
import tempfile
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from xml.etree import ElementTree

import pytest

from romulus.questions.board import LeadBoard
from romulus.questions.entries import Counters, Exemplar, LeadEntry, LeadRow, Locator, QuestionRun, ViewResult
from romulus.report import executive
from romulus.report import questions as report_questions
from romulus.report.manifest import build_manifest, publish_revision
from romulus.report.markdown import render
from romulus.store.db import make_engine, migrate
from romulus.store.leads import LeadStore
from romulus.store.repo import Repo
from tests.test_delete import _login, env  # noqa: F401 - the web fixture
from tests.test_report import _repo_with_finding

T = datetime(2024, 11, 18, 10, 0, tzinfo=UTC)
# untrusted telemetry: markup, Markdown structure, a table pipe, backticks, a line break and terminal escapes
HOSTILE = "<script>alert(1)</script> | `x` **b**\n# heading \x1b[31mred"
MANIFEST = {"style": "broad", "hypothesis": "", "ai_agent": {"requested": False},
            "window": {"start": "2024-11-18T10:00:00+00:00", "end": "2024-11-18T17:30:00+00:00"},
            "original_input": {}, "targets": ["logs-a"], "pack": {"version": "p"}, "normalizer": "n",
            "policy": "d", "model": {}, "romulus_version": "0", "engine": {"name": "questions", "version": "1"}}
# the report manifest of the reference hunt (tests.test_report) before the question engine existed, with its run
# times fixed: a hunt the question engine did not run has exactly this manifest
SWEEP_MANIFEST_SHA256 = "2c85605a2c2223339047fd0a793827a6c39c744f2c787fda854f4eaef082bfe6"


def _row(host: str = "web01") -> LeadRow:
    return LeadRow(key={"source.ip": "10.0.0.5", "process.command_line": HOSTILE}, count=4,
                   measure={"type": "distinct", "field": "destination.port", "value": 40, "approximate": False},
                   hosts=(host,), hosts_total=1, first_ts=T, last_ts=T + timedelta(minutes=2),
                   query={"bool": {"filter": [{"match_phrase": {"message": HOSTILE}}]}},
                   exemplars=(Exemplar("logs-a", "doc-1", T, {"message": HOSTILE, "host.name": "web01"}),))


def _seed(repo: Repo, hunt_id: str = "q1") -> str:
    repo.create_hunt(hunt_id, MANIFEST, "d", "test")
    repo.set_hunt_state(hunt_id, "running")
    board = LeadBoard(repo, hunt_id)
    common = {"rule_ids": ("net.rule",), "target": "logs-a", "first_ts": T,
              "entities": {"host": ("web01",), "ip": (HOSTILE,)}}
    board.entry(LeadEntry(key="alert", kind="alert", question_id="alert.stack", title="ET SCAN " + HOSTILE,
                          strong=False, severity="high", n=12, n_cited=12, rows=(_row(),), **common))
    board.entry(LeadEntry(key="strong", kind="stream", question_id="net.sweep/strong", title="A sweep from 10.0.0.5",
                          strong=True, n=900, n_cited=500, complete=False, rows=(_row(),),
                          query={"bool": {"filter": [{"term": {"source.ip": "10.0.0.5"}}]}}, **common))
    board.entry(LeadEntry(key="mention", kind="mention", question_id="mention.linpeas",
                          title="linpeas named in message text", strong=False, n=2, n_cited=2, **common))
    board.entry(LeadEntry(key="broad", kind="broad", question_id="net.rare", title="Rare destinations",
                          strong=False, n=91_000, n_cited=0, complete=False, **common))
    board.locators("strong", (Locator("logs-a", f"doc-{i}", T) for i in range(500)))
    for number, state in enumerate(("small", "broad", "not_askable", "unresolved")):
        board.question_run(QuestionRun(f"q{number}", ("net.rule",), "logs-a", "network", False, state, n=3, u=1,
                                       reason=None if state == "small" else HOSTILE,
                                       counters=Counters(requests=2, rows_read=7, records_fetched=3, elapsed_ms=9)))
    board.view(ViewResult("talkers", "logs-a", "Top talkers", rows=(_row(),), rows_total=80, partial=True))
    board.orient({"not_askable": [{"question": "mention.x", "target": "logs-a", "reason": HOSTILE}]})
    board.finish()
    repo.set_hunt_state(hunt_id, "partial", detection_result="leads_only", stop_reason="1 question(s) unresolved")
    return hunt_id


@pytest.fixture
def seeded():
    engine = make_engine(":memory:")
    migrate(engine)
    repo = Repo(engine)
    return repo, _seed(repo)


def _manifest(repo, hunt_id) -> dict:
    m = build_manifest(repo, hunt_id, "test")
    m["revision"] = {"number": 1, "id": f"{hunt_id}-r1", "supersedes": None}
    return m


def test_a_question_hunt_manifest_carries_the_board_coverage_views_and_cost(seeded):
    repo, hunt_id = seeded
    m = _manifest(repo, hunt_id)
    board = m["lead_board"]
    assert [entry["key"] for entry in board["entries"]] == ["alert", "strong", "mention", "broad"]
    assert [entry["rank"] for entry in board["entries"]] == [1, 2, 3, 4]
    assert board["total"] == 4 and board["locators"] == 500
    strong = board["entries"][1]
    assert strong["locators"] == 500 and strong["complete"] is False and report_questions.STRONG_NOTE in strong["notes"]
    assert strong["query"] == {"bool": {"filter": [{"term": {"source.ip": "10.0.0.5"}}]}}
    assert strong["entities"]["host"] == ["web01"] and strong["first_seen"] == "2024-11-18T10:00:00Z"
    row = strong["rows"][0]
    assert row["exemplars"][0]["fields"]["message"] == HOSTILE and row["exemplars_total"] == 1
    assert board["entries"][2]["kind_label"] == "mention" and report_questions.MENTION_NOTE in board["entries"][2]["notes"]
    assert board["entries"][3]["kind_label"] == "broad: 91000 hits, unresolved for negatives"
    coverage = m["question_coverage"]
    assert coverage["states"] == {"broad": 1, "not_askable": 1, "small": 1, "unresolved": 1}
    assert coverage["runs"][3]["counters"]["rows_read"] == 7 and coverage["not_askable_total"] == 1
    assert m["network_views"]["views"][0]["partial"] is True and m["network_views"]["views"][0]["rows_total"] == 80
    assert m["question_cost"]["totals"]["requests"] == 8
    # locators are not typed-event citations: counted on their own, never as broken citations
    assert m["integrity"]["lead_locators"] == 500 and m["integrity"]["broken_citations"] == 0
    assert m["integrity"]["finalizable"] is True and m["findings"] == []
    json.dumps(m)                                   # JSON-safe


def test_the_manifest_bounds_what_it_carries(seeded, monkeypatch):
    repo, hunt_id = seeded
    monkeypatch.setattr(report_questions, "MANIFEST_ENTRIES", 2)
    monkeypatch.setattr(report_questions, "MANIFEST_FIELD_CHARS", 10)
    monkeypatch.setattr(report_questions, "MANIFEST_QUERY_CHARS", 20)
    board = _manifest(repo, hunt_id)["lead_board"]
    assert board["shown"] == 2 and board["total"] == 4
    exemplar = board["entries"][0]["rows"][0]["exemplars"][0]
    assert exemplar["fields"]["message"] == HOSTILE[:10] and exemplar["fields_cut"] == ["message"]
    assert board["entries"][1]["query"] is None and "characters" in board["entries"][1]["query_omitted"]


def test_markdown_shows_the_sections_with_telemetry_inert(seeded):
    repo, hunt_id = seeded
    text = render(_manifest(repo, hunt_id))
    for heading in ("## Lead board", "## Question coverage", "## Network views", "## Question engine cost"):
        assert heading in text
    assert "found no qualifying behavior" not in text and "kept 4 lead entries" in text
    assert "broad: 91000 hits, unresolved for negatives" in text and report_questions.STRONG_NOTE in text
    assert report_questions.MENTION_NOTE in text
    assert "\x1b" not in text
    # telemetry markup is inert: outside code spans and fenced blocks it is escaped
    prose = re.sub(r"(`+)(.+?)\1", "", re.sub(r"(?ms)^(`{3,})json$.*?^\1$", "", text))
    assert "<script>" not in prose and r"\<script\>" in text
    # no telemetry line break starts a heading or ends a table row
    assert not re.search(r"^# heading", text, re.MULTILINE)
    lines = text.splitlines()
    for start, line in enumerate(lines):
        if line.startswith(("| Rank | Kind | Entry", "| Field | Value")):
            width = len(re.findall(r"(?<!\\)\|", line))
            body = []
            for row in lines[start + 2:]:
                if not row.startswith("|"):
                    break
                body.append(row)
            assert body and all(len(re.findall(r"(?<!\\)\|", row)) == width for row in body), line


def test_the_executive_document_shows_the_board_and_is_well_formed(seeded):
    repo, hunt_id = seeded
    m = _manifest(repo, hunt_id)
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "executive.docx"
        executive.write(m, path, "technical.md")
        with zipfile.ZipFile(path) as archive:
            document = archive.read("word/document.xml").decode("utf-8")
    ElementTree.fromstring(document)                 # telemetry cannot break the XML
    assert "Lead board" in document and "Question coverage" in document
    assert "<script>" not in document and "&lt;script&gt;" in document
    assert "Lead entries (question engine; leads, not judged findings)" in document
    assert "found no qualifying behavior" not in document


def test_a_published_revision_of_a_question_hunt_is_finalizable(seeded):
    repo, hunt_id = seeded
    m = publish_revision(repo, hunt_id, actor="test")
    assert m["revision"]["number"] == 1 and m["integrity"]["finalizable"]


def test_a_hunt_the_question_engine_did_not_run_has_exactly_its_old_manifest():
    repo, _finding = _repo_with_finding()
    m = build_manifest(repo, "h1", "test")
    for key in ("started_at", "ended_at"):
        m["hunt"][key] = "fixed"
    for finding in m["findings"]:
        for item in finding["disposition_history"]:
            item["at"] = "fixed"
    assert not {"lead_board", "question_coverage", "network_views", "question_cost"} & set(m)
    assert "lead_locators" not in m["integrity"]
    assert hashlib.sha256(json.dumps(m, sort_keys=True, default=str).encode()).hexdigest() == SWEEP_MANIFEST_SHA256


def test_the_web_leads_tab_entry_and_coverage_pages_escape_telemetry(env):  # noqa: F811
    client, repo, _settings, password = env
    hunt_id = _seed(repo, "q-web")
    _login(client, "analyst1", password)
    overview = client.get(f"/hunts/{hunt_id}")
    assert overview.status_code == 200 and f"/hunts/{hunt_id}/leads" in overview.text and "Lead entries" in overview.text
    page = client.get(f"/hunts/{hunt_id}/leads")
    assert page.status_code == 200
    assert "broad: 91000 hits, unresolved for negatives" in page.text
    assert html.unescape(page.text).count(report_questions.STRONG_NOTE) >= 2      # the page note and the entry
    assert "<script>alert" not in page.text and "&lt;script&gt;" in page.text
    entry = client.get(f"/hunts/{hunt_id}/leads/2")
    assert entry.status_code == 200 and "Cited records (500)" in entry.text and "doc-1" in entry.text
    assert "<script>alert" not in entry.text and "Next locators" in entry.text
    more = client.get(f"/hunts/{hunt_id}/leads/2?loc_index=logs-a&loc_doc=doc-98")
    assert more.status_code == 200 and "doc-99" in more.text
    questions = client.get(f"/hunts/{hunt_id}/questions")
    assert questions.status_code == 200 and "unresolved" in questions.text and "<script>alert" not in questions.text
    assert client.get(f"/hunts/{hunt_id}/questions?state=broad").status_code == 200
    assert client.get(f"/hunts/{hunt_id}/leads/99").status_code == 404
    # a hunt the question engine did not run has no Leads tab and no lead pages
    assert "/hunts/h1/leads" not in client.get("/hunts/h1").text
    assert client.get("/hunts/h1/leads").status_code == 404


def test_the_report_files_of_a_question_hunt_are_all_written(seeded, tmp_path):
    from romulus.report.bundle import write_reports
    repo, hunt_id = seeded
    m = publish_revision(repo, hunt_id, actor="test")
    paths = write_reports(repo, m, tmp_path)
    assert not {key for key in paths if key.endswith("_error")}
    for key in ("json", "md", "docx"):
        assert Path(paths[key]).is_file(), key
    assert "## Lead board" in Path(paths["md"]).read_text(encoding="utf-8")


def test_a_complete_question_hunt_reads_complete_and_points_coverage_at_its_questions():
    engine = make_engine(":memory:")
    migrate(engine)
    repo = Repo(engine)
    repo.create_hunt("q-done", MANIFEST, "d", "test")
    repo.set_hunt_state("q-done", "running")
    board = LeadBoard(repo, "q-done")
    board.entry(LeadEntry(key="e", kind="answer", question_id="q", rule_ids=(), target="logs-a", title="t",
                          strong=False, n=1, n_cited=1))
    board.question_run(QuestionRun("q", (), "logs-a", "network", False, "small", n=1, u=0))
    board.finish()
    repo.set_hunt_state("q-done", "completed_within_scope", detection_result="leads_only",
                        stop_reason="every question asked was answered within its budget")
    m = _manifest(repo, "q-done")
    assert m["coverage"]["gaps"] == [] and m["coverage"]["rules"] == []
    assert report_questions.QUESTION_COVERAGE_NOTE in m["coverage"]["notes"][0]["note"]
    text = render(m)
    assert "no coverage was recorded" not in text and "other recorded reason" not in text
    assert "| Stop reason | Completed within scope: 1 question run(s) ended within their budgets" in text
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "executive.docx"
        executive.write(m, path, "technical.md")
        with zipfile.ZipFile(path) as archive:
            document = archive.read("word/document.xml").decode("utf-8")
    assert "no coverage was recorded" not in document


def test_a_lone_surrogate_in_telemetry_is_stored_replaced_and_every_page_still_renders(env):  # noqa: F811
    client, repo, _settings, password = env
    bad = "evil\ud800text"
    repo.create_hunt("q-bad", MANIFEST, "d", "test")
    board = LeadBoard(repo, "q-bad")
    board.entry(LeadEntry(key="e" + bad, kind="answer", question_id="q" + bad, rule_ids=(bad,), target="logs-a",
                          title=bad, strong=False, n=1, n_cited=1, entities={"host": (bad,)},
                          rows=(LeadRow(key={bad: bad}, count=1, hosts=(bad,),
                                        exemplars=(Exemplar("logs-a", bad, T, {bad: bad}),)),)))
    board.locators("e" + bad, [Locator("logs-a", bad, T)])
    board.question_run(QuestionRun("q" + bad, (), "logs-a", "network", False, "unresolved", reason=bad))
    board.view(ViewResult("v" + bad, "logs-a", bad, rows=(), rows_total=0, partial=False))
    board.finish()
    entry = LeadStore(repo.engine).entry("q-bad", rank=1)
    assert entry["title"] == "evil\N{REPLACEMENT CHARACTER}text" and "\ud800" not in json.dumps(entry, default=str,
                                                                                                    ensure_ascii=False)
    assert LeadStore(repo.engine).locator_count("q-bad", entry["entry_key"]) == 1
    _login(client, "analyst1", password)
    for url in ("/hunts/q-bad/leads", "/hunts/q-bad/leads/1", "/hunts/q-bad/questions"):
        assert client.get(url).status_code == 200, url
    render(_manifest(repo, "q-bad"))


def test_every_page_of_a_board_with_long_keys_is_reachable(env):  # noqa: F811
    """Keys carry the comma-joined source list (up to a couple of thousand characters): the board pages by rank, so
    page 2 and beyond are reachable however long the keys are."""
    client, repo, _settings, password = env
    repo.create_hunt("q-long", MANIFEST, "d", "test")
    board = LeadBoard(repo, "q-long")
    target = ",".join(f"logs-suricata-2024.{m:02d}.{d:02d}" for m in range(1, 4) for d in range(1, 29))[:1990]
    for i in range(120):
        board.entry(LeadEntry(key=f"net.q{i:03d}/eve|{target}|answer", kind="answer", question_id=f"net.q{i:03d}/eve",
                              rule_ids=(), target=target, title=f"title-{i:03d}", strong=False, n=1, n_cited=1,
                              first_ts=T))
    board.finish()
    _login(client, "analyst1", password)
    url, seen = "/hunts/q-long/leads", []
    while url:
        page = client.get(url)
        assert page.status_code == 200, page.text[:300]
        seen += re.findall(r"title-(\d{3})", page.text)
        nxt = re.search(r'href="([^"]*/leads\?after=\d+)"', page.text)
        url = html.unescape(nxt.group(1)) if nxt else ""
    assert sorted(set(seen)) == [f"{i:03d}" for i in range(120)]
    assert client.get("/hunts/q-long/leads?after=-1").status_code == 400
    assert client.get("/hunts/q-long/leads?after=x").status_code == 422


def test_a_page_cursor_no_store_column_can_hold_is_refused_as_invalid(env):  # noqa: F811
    client, repo, _settings, password = env
    hunt_id = _seed(repo, "q-cursor")
    _login(client, "analyst1", password)
    huge = 10 ** 30
    for url in (f"/hunts/{hunt_id}/leads?after={huge}", f"/hunts/{hunt_id}/questions?after={huge}",
                f"/hunts/{hunt_id}/questions?deferred_after={huge}", f"/hunts/{hunt_id}/views?after={huge}"):
        assert client.get(url).status_code == 400, url
    # a cursor past the last row, within what the store holds, is an empty page
    for url in (f"/hunts/{hunt_id}/leads?after=999999", f"/hunts/{hunt_id}/questions?after=999999",
                f"/hunts/{hunt_id}/views?after=999999"):
        assert client.get(url).status_code == 200, url


def test_every_tab_of_a_question_hunt_speaks_for_the_question_engine(env):  # noqa: F811
    client, repo, _settings, password = env
    hunt_id = _seed(repo, "q-tabs")
    _login(client, "analyst1", password)
    for suffix in ("", "/findings", "/mentions", "/assessment", "/triage", "/timeline", "/coverage", "/run",
                   "/leads", "/questions", "/views"):
        page = client.get(f"/hunts/{hunt_id}{suffix}")
        assert page.status_code == 200, suffix
        assert 'id="question-hunt"' in page.text and "lead entries on the Leads tab" in page.text, suffix
        assert "complete on their own" not in page.text, suffix
    # the Mentions tab is the mention sweep's: for a question hunt it points at the board's mention entries
    mentions = client.get(f"/hunts/{hunt_id}/mentions").text
    assert 'id="question-mentions"' in mentions and f'href="/hunts/{hunt_id}/leads"' in mentions
    assert 'id="question-mentions"' not in client.get("/hunts/h1/mentions").text
    overview = client.get(f"/hunts/{hunt_id}").text
    assert "Top lead entries" in overview and "No reportable findings" not in overview
    assert "Rare destinations" in overview and "/hunts/q-tabs/leads/4" in overview
    # a sweep hunt's pages are as they were
    sweep = client.get("/hunts/h1").text
    assert 'id="question-hunt"' not in sweep and "Top lead entries" not in sweep


def test_views_past_the_manifest_cut_are_paged_on_the_web_and_pointed_at(env, monkeypatch):  # noqa: F811
    client, repo, _settings, password = env
    repo.create_hunt("q-views", MANIFEST, "d", "test")
    board = LeadBoard(repo, "q-views")
    for i in range(45):
        board.view(ViewResult(f"view-{i:02d}", "logs-a", f"View {i:02d}", rows=(_row(),), rows_total=1,
                              partial=i % 2 == 0))
    board.finish()
    monkeypatch.setattr(report_questions, "MANIFEST_VIEWS", 10)
    m = _manifest(repo, "q-views")
    assert m["network_views"]["shown"] == 10 and m["network_views"]["partial_total"] == 23
    assert "35 more view(s) on the web Network views page" in render(m)
    _login(client, "analyst1", password)
    url, seen = "/hunts/q-views/views", []
    while url:
        page = client.get(url)
        assert page.status_code == 200
        seen += re.findall(r"View (\d\d)", page.text)
        nxt = re.search(r'href="([^"]*/views\?after=\d+)"', page.text)
        url = html.unescape(nxt.group(1)) if nxt else ""
    assert sorted(set(seen)) == [f"{i:02d}" for i in range(45)]


def test_positive_only_zeros_are_named_and_counted_apart(seeded):
    repo, hunt_id = seeded
    repo.set_hunt_state(hunt_id, "running")
    board = LeadBoard(repo, hunt_id)
    board._runs = 100
    for i in range(3):
        board.question_run(QuestionRun(f"mention.x{i}/text", (), "logs-a", "mention", False, "small", n=0, u=0,
                                       reason="positive-only: a zero is not a negative"))
    m = _manifest(repo, hunt_id)
    coverage = m["question_coverage"]
    assert coverage["positive_only_zeros"] == 3 and "positive-only: a zero is not a negative" in coverage["meaning"]
    assert ("small: positive-only zero (not a negative)", 3) in report_questions.state_counts(coverage)
    assert ("small", 1) in report_questions.state_counts(coverage)
    assert "small: positive-only zero (not a negative) 3" in render(m)
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "executive.docx"
        executive.write(m, path, "technical.md")
        with zipfile.ZipFile(path) as archive:
            assert "positive-only zero (not a negative)" in archive.read("word/document.xml").decode("utf-8")


def test_lists_cut_in_the_manifest_say_how_many_more_and_where(seeded, monkeypatch):
    repo, hunt_id = seeded
    repo.set_hunt_state(hunt_id, "running")
    board = LeadBoard(repo, hunt_id)
    board._runs = 200
    for i in range(5):
        board.question_run(QuestionRun(f"bl.rule{i}", (f"bl.rule{i}",), "*", "network", False, "not_asked",
                                       reason="needs history"))
    monkeypatch.setattr(report_questions, "MANIFEST_NOT_ASKABLE", 2)
    text = render(_manifest(repo, hunt_id))
    assert "Not assessed in this engine yet** (5)" in text
    assert "3 more on the web Question coverage page (Not assessed in this engine yet)" in text


def test_the_coverage_tab_of_a_question_hunt_points_at_its_question_coverage(env):  # noqa: F811
    client, repo, _settings, password = env
    hunt_id = _seed(repo, "q-cov")
    _login(client, "analyst1", password)
    page = client.get(f"/hunts/{hunt_id}/coverage")
    assert page.status_code == 200
    text = html.unescape(page.text)
    assert "No data in scope was left unassessed" not in text and "No coverage gaps recorded" not in text
    assert report_questions.QUESTION_COVERAGE_NOTE in text and f"/hunts/{hunt_id}/questions" in text
    for label in ("unresolved", "not askable on a source", "broad (unresolved for negatives)"):
        assert re.search(rf">{re.escape(label)}</a></td><td class=\"n\">1<", text), label
    assert re.search(r"positive-only zeros \(not negatives\)</td><td class=\"n\">0<", text)
    # a sweep hunt's Coverage tab is the rule coverage it always was
    sweep = client.get("/hunts/h1/coverage").text
    assert "Coverage by question" not in sweep and "What each rule searched" in sweep
