"""The reports of a question hunt state its coverage by question: the runs that are not negatives, counted, with a
pointer to Question coverage. They print none of a sweep hunt's rule-coverage rows, which would read as zero gaps
and zero data not assessed. A sweep hunt's reports keep those rows."""
from __future__ import annotations

import html
import tempfile
import zipfile
from pathlib import Path
from xml.etree import ElementTree

import pytest

from romulus.questions.board import LeadBoard
from romulus.questions.entries import LeadEntry, QuestionRun
from romulus.report import executive
from romulus.report import questions as report_questions
from romulus.report.manifest import build_manifest
from romulus.report.markdown import render
from romulus.store.db import make_engine, migrate
from romulus.store.repo import Repo
from tests.test_delete import _login, env  # noqa: F401 - the web fixture
from tests.test_questions_report import MANIFEST
from tests.test_report import _repo_with_finding

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
# what a sweep hunt's reports say about rule coverage: none of it describes a question hunt
SWEEP_ONLY_MARKDOWN = ("### Coverage gaps", "### Data not assessed", "\n| none | none | none | none |\n",
                       "\n| none | none | 0 | none | none |\n", "These are not gaps", "What each rule searched",
                       "| Rule | Records evaluated | Search result | Cell states |")
SWEEP_ONLY_DOCX = ("Coverage gaps (partitions not fully searched)", "Data not assessed (rows)", "0 coverage gaps",
                   "0 rows of data", "rows of data not assessed", "where at least one rule was not fully searched",
                   "that no rule evaluated", "Rules by search result", "These are not gaps", "every gap under Coverage")


def _repo() -> Repo:
    engine = make_engine(":memory:")
    migrate(engine)
    return Repo(engine)


def _hunt(repo: Repo, hunt_id: str, runs: list[tuple[str, str | None]], *, state: str, stop_reason: str) -> dict:
    """A question hunt with one lead entry and the given (run state, reason) question runs."""
    repo.create_hunt(hunt_id, MANIFEST, "d", "test")
    repo.set_hunt_state(hunt_id, "running")
    board = LeadBoard(repo, hunt_id)
    board.entry(LeadEntry(key="e", kind="answer", question_id="q", rule_ids=(), target="logs-a", title="t",
                          strong=False, n=1, n_cited=1))
    for number, (run_state, reason) in enumerate(runs):
        board.question_run(QuestionRun(f"q{number}", (), "logs-a", "network", False, run_state,
                                       n=0 if run_state == "small" else None, u=0 if run_state == "small" else None,
                                       reason=reason))
    board.finish()
    repo.set_hunt_state(hunt_id, state, detection_result="leads_only", stop_reason=stop_reason)
    m = build_manifest(repo, hunt_id, "test")
    m["revision"] = {"number": 1, "id": f"{hunt_id}-r1", "supersedes": None}
    return m


def _docx_text(m: dict) -> str:
    """Every paragraph of the executive document as one line of text."""
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "executive.docx"
        executive.write(m, path, "technical.md")
        with zipfile.ZipFile(path) as archive:
            root = ElementTree.fromstring(archive.read("word/document.xml"))
    return "\n".join("".join(node.text or "" for node in paragraph.iter(f"{W}t")) for paragraph in root.iter(f"{W}p"))


COMPLETE = [("small", None), ("broad", "still broad after refinement"), ("not_askable", "no such field"),
            ("not_asked", "needs history"), ("not_asked", "needs pivot questions"),
            ("small", "positive-only: a zero is not a negative")]
PARTIAL = [("small", None), ("unresolved", "timeout"), ("unresolved", "shard failure"), ("not_askable", "no field"),
           ("broad", "still broad"), ("stream_partial", "cut at its cap"),
           ("not_asked", "hunt cap reached: requests"), ("not_asked", "stopped: by an analyst"), ("not_asked", None),
           ("not_asked", "needs history")]


def test_a_complete_question_hunt_reports_its_non_answers_and_no_zero_gap_rows():
    m = _hunt(_repo(), "q-done", COMPLETE, state="completed_within_scope",
              stop_reason="every question asked was answered within its budget")
    # the manifest's rule coverage stays empty: the renderers, not synthetic gap rows, carry the question counts
    assert m["coverage"]["gaps"] == [] and m["coverage"]["rules"] == []
    counts = {label: count for label, count, _state in report_questions.non_answer_counts(m["question_coverage"])}
    assert counts == {"unresolved": 0, "not askable on a source": 1, "broad (unresolved for negatives)": 1,
                      "stream cut at its cap": 0, "not asked: a hunt cap or a stop left them unasked": 0,
                      "not assessed in this engine yet": 2, "positive-only zeros (not negatives)": 1}
    said = ("5 of 6 question run(s) are not negatives: not askable on a source 1, broad (unresolved for negatives) 1, "
            "not assessed in this engine yet 2, positive-only zeros (not negatives) 1")
    text = render(m)
    for absent in SWEEP_ONLY_MARKDOWN:
        assert absent not in text, absent
    coverage = text.split("\n## Coverage\n", 1)[1].split("\n## ", 1)[0]
    assert said in coverage and "Question coverage" in coverage
    assert html.unescape(report_questions.QUESTION_COVERAGE_NOTE) in coverage
    assert "Context-only items (not listed above)" in coverage
    document = _docx_text(m)
    for absent in SWEEP_ONLY_DOCX:
        assert absent not in document, absent
    assert document.count(said) >= 2                 # hunt scope and coverage limitations
    assert "Question runs that are not negatives (see Question coverage)\n5 of 6" in document
    assert report_questions.QUESTION_COVERAGE_NOTE in document
    assert "no coverage was recorded" not in text and "no coverage was recorded" not in document


def test_a_partial_question_hunt_counts_each_non_answer_state_and_only_undone_work_as_not_asked():
    m = _hunt(_repo(), "q-part", PARTIAL, state="partial", stop_reason="2 question(s) unresolved")
    # three runs were left undone (a cap, a stop, no reason recorded); the fourth not_asked run is a deferral
    assert m["question_coverage"]["states"]["not_asked"] == 4
    said = ("9 of 10 question run(s) are not negatives: unresolved 2, not askable on a source 1, "
            "broad (unresolved for negatives) 1, stream cut at its cap 1, "
            "not asked: a hunt cap or a stop left them unasked 3, not assessed in this engine yet 1")
    text, document = render(m), _docx_text(m)
    assert said in text and document.count(said) >= 2
    assert "left them unasked 4" not in text and "left them unasked 4" not in document
    for absent in SWEEP_ONLY_MARKDOWN:
        assert absent not in text, absent
    for absent in SWEEP_ONLY_DOCX:
        assert absent not in document, absent
    assert "the question runs by state under Question coverage" in document


def test_a_question_hunt_whose_every_run_answered_says_so_without_a_zero_gap_claim():
    m = _hunt(_repo(), "q-all", [("small", None), ("small", None)], state="completed_within_scope",
              stop_reason="every question asked was answered within its budget")
    said = ("none of the 2 question run(s) ended unresolved, not askable, broad, cut at a cap, not asked or not "
            "assessed")
    text, document = render(m), _docx_text(m)
    assert said in text and said in document
    for absent in SWEEP_ONLY_DOCX:
        assert absent not in document, absent
    assert "Question runs that are not negatives (see Question coverage)\n0 of 2" in document


def test_a_sweep_hunt_keeps_its_rule_coverage_rows_in_both_reports():
    repo, _finding = _repo_with_finding()
    m = build_manifest(repo, "h1", "test")
    m["revision"] = {"number": 1, "id": "h1-r1", "supersedes": None}
    assert m.get("question_coverage") is None
    text = render(m)
    for present in ("What each rule searched", "| Rule | Records evaluated | Search result | Cell states |",
                    "### Coverage gaps", "### Data not assessed", "| Target | Dataset | Records | Count scope | Reason |"):
        assert present in text, present
    assert "are not negatives" not in text
    document = _docx_text(m)
    gaps, unassessed = len(m["coverage"]["gaps"]), len(m["coverage"]["not_assessed"])
    for present in (f"Coverage gaps (partitions not fully searched)\n{gaps}", f"Data not assessed (rows)\n{unassessed}",
                    "Rules by search result", "where at least one rule was not fully searched",
                    "of data in scope that no rule evaluated", "of data not assessed. Coverage limitations",
                    "This contains the full findings, citations and coverage gaps."):
        assert present in document, present
    assert "are not negatives" not in document and "Question coverage" not in document


@pytest.mark.parametrize("runs", [COMPLETE, PARTIAL])
def test_the_web_coverage_tab_and_the_reports_count_the_same_runs(env, runs):  # noqa: F811
    from romulus.web.lead_routes import question_coverage_counts
    client, repo, _settings, password = env
    m = _hunt(repo, "q-web", runs, state="partial", stop_reason="1 question(s) unresolved")
    web = question_coverage_counts(repo, repo.get_hunt("q-web"))
    assert web["counts"] == report_questions.non_answer_counts(m["question_coverage"])
    assert question_coverage_counts(repo, repo.get_hunt("h1")) is None
    _login(client, "analyst1", password)
    assert client.get("/hunts/q-web/coverage").status_code == 200
