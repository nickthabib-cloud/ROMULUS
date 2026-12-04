"""What a report carries of a lead board larger than its limit: the top of the board, and always the first entries of
strong questions and the first mentions, however many entries rank above them. The list stays in rank order and
within its limit, and says what it holds of each kind. A board that fits is listed as it always was."""
from __future__ import annotations

import html
import re
import tempfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from xml.etree import ElementTree

from romulus.questions import board as board_module
from romulus.questions.board import LeadBoard
from romulus.questions.entries import LeadEntry
from romulus.report import executive
from romulus.report import markdown as report_markdown
from romulus.report import questions as report_questions
from romulus.report.manifest import build_manifest
from romulus.report.markdown import render
from romulus.store.db import make_engine, migrate
from romulus.store.leads import LeadStore
from romulus.store.repo import Repo
from tests.test_delete import _login, env  # noqa: F401 - the web fixture
from tests.test_questions_report import MANIFEST

T = datetime(2024, 11, 18, 10, 0, tzinfo=UTC)
W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


def _repo() -> Repo:
    engine = make_engine(":memory:")
    migrate(engine)
    return Repo(engine)


def _entry(name: str, kind: str, *, strong: bool = False, n: int = 1, severity: str = "low") -> LeadEntry:
    return LeadEntry(key=name, kind=kind, question_id=f"q.{name}", rule_ids=(), target="logs-a", title=f"title-{name}",
                     strong=strong, severity=severity, n=n, n_cited=n, first_ts=T)


def _board(repo: Repo, hunt_id: str, *, alerts: int, strong: int, mentions: int, answers: int = 0) -> None:
    """A ranked board: `alerts` IDS alert entries (the top tier), then strong answers, mentions and answers."""
    repo.create_hunt(hunt_id, MANIFEST, "d", "test")
    repo.set_hunt_state(hunt_id, "running")
    board = LeadBoard(repo, hunt_id)
    for i in range(mentions):
        board.entry(_entry(f"mention-{i:03d}", "mention", n=i + 1))
    for i in range(answers):
        board.entry(_entry(f"answer-{i:03d}", "answer", n=i + 1))
    for i in range(strong):
        board.entry(_entry(f"strong-{i:03d}", "stream" if i % 2 else "rows", strong=True, n=i + 1))
    for i in range(alerts):
        board.entry(_entry(f"alert-{i:03d}", "alert", n=i + 1))
    board.finish()
    repo.set_hunt_state(hunt_id, "completed_within_scope", detection_result="leads_only")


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


def _items(tiers: list[int | None]) -> list[dict]:
    return [{"key": f"e{i}", "tier": tier} for i, tier in enumerate(tiers)]


def test_the_floored_tiers_are_the_boards_tiers_for_strong_answers_and_mentions():
    from romulus.questions.board import KIND_TIER, sort_key, tier
    assert report_questions.STRONG_TIER == board_module.STRONG_TIER == tier(_entry("s", "rows", strong=True))
    assert report_questions.MENTION_TIER == KIND_TIER["mention"] == tier(_entry("m", "mention"))
    assert report_questions.FLOOR_TIERS == {board_module.STRONG_TIER: "strong", KIND_TIER["mention"]: "mention"}
    # the tier a report reads back from a stored sort key is the tier the board ranked the entry in
    for entry in (_entry("a", "alert"), _entry("s", "stream", strong=True), _entry("m", "mention"),
                  _entry("b", "broad")):
        assert report_questions.sort_tier(sort_key(entry, None)) == tier(entry)
    assert report_questions.sort_tier(None) is None and report_questions.sort_tier("xx|") is None


def test_the_pick_keeps_a_floor_of_each_later_tier_in_board_order_within_the_limit():
    pick = report_questions.pick_entries
    entries = _items([0] * 30 + [1] * 5 + [2] * 4 + [3] * 3)
    picked = pick(entries, 16)                      # a sixteen-slot list keeps two of each floored tier
    assert len(picked) == 16 and [item["tier"] for item in picked] == [0] * 12 + [1, 1, 2, 2]
    assert [item["key"] for item in picked] == [f"e{i}" for i in (*range(12), 30, 31, 35, 36)]
    # a floor slot nothing fills goes back to the top of the board
    picked = pick(_items([0] * 30 + [1] + [3] * 3), 16)
    assert [item["tier"] for item in picked] == [0] * 15 + [1]
    # entries already inside the top are not counted twice, and the result is then the plain top
    entries = _items([0] * 3 + [1] * 2 + [2] * 2 + [3] * 30)
    assert pick(entries, 16) == entries[:16]
    # a list that fits is returned whole; a limit too small to share is the plain top
    assert pick(entries[:10], 16) == entries[:10]
    entries = _items([0] * 30 + [1] * 5 + [2] * 4)
    assert pick(entries, 7) == entries[:7] and pick(entries, 0) == []
    # entries that carry no tier (a manifest written before tiers were carried) are cut as the plain top
    assert pick(_items([None] * 40), 16) == _items([None] * 40)[:16]


def test_a_board_with_more_top_tier_entries_than_the_report_holds_still_reports_strong_answers_and_mentions():
    repo = _repo()
    limit = report_questions.MANIFEST_ENTRIES
    _board(repo, "q-big", alerts=limit + 5, strong=3, mentions=4, answers=2)
    m = _manifest(repo, "q-big")
    board = m["lead_board"]
    entries = board["entries"]
    assert board["total"] == limit + 14 and board["shown"] == len(entries) == limit
    ranks = [entry["rank"] for entry in entries]
    assert ranks == sorted(ranks) and len(set(ranks)) == limit
    kinds = [entry["key"].split("-")[0] for entry in entries]
    assert (kinds.count("alert"), kinds.count("strong"), kinds.count("mention"), kinds.count("answer")) == (
        limit - 7, 3, 4, 0)
    # the alerts carried are the board's first ones, and every strong answer and mention keeps its own rank
    assert ranks[:limit - 7] == list(range(1, limit - 6))
    assert ranks[limit - 7:] == list(range(limit + 6, limit + 13))
    assert board["floor"] == {"per_tier": limit // 8, "leading": limit - 7,
                              "totals": {"strong": 3, "mention": 4}}
    text = render(m)
    assert f"carries the top {limit}" not in text
    said = (f"the board's first {limit - 7} in rank order, then the first entries of strong questions and the first "
            f"mentions, which the entries ranked above them would otherwise leave out (IDS alert stack {limit - 7} of "
            f"{limit + 5}, answer 0 of 2, mention 4 of 4, judgment rows 2 of 2, strong-question matches 1 of 1; "
            "entries of strong questions 3 of 3)")
    assert f"The JSON manifest carries {limit} of them with at most 10 rows each: {said}." in text
    # the detailed entries and the executive list are cut the same way, each with its own floor
    detailed = [int(rank) for rank in re.findall(r"^### Lead (\d+):", text, re.MULTILINE)]
    floor = report_markdown.MARKDOWN_LEAD_DETAILS // 8
    assert len(detailed) == report_markdown.MARKDOWN_LEAD_DETAILS and detailed == sorted(detailed)
    assert detailed[-(3 + 4):] == list(range(limit + 6, limit + 13)) and floor >= 4
    assert f"the board's first {report_markdown.MARKDOWN_LEAD_DETAILS - 7} in rank order, then the first" in text
    document = _docx_text(m)
    floor = executive.EXECUTIVE_LEADS // 8
    listed = executive.EXECUTIVE_LEADS
    assert f"{listed} listed here in rank order (" in document
    assert (f"; these are not the board's first {listed}: the board's first {listed - 2 * floor} in rank order, then "
            "the first entries of strong questions") in document
    assert f"IDS alert stack {listed - 2 * floor} of {limit + 5}" in document
    assert "technical.md details more of the board's entries, picked the same way, with their rows" in document
    assert "details the top entries" not in document
    assert f"entries of strong questions {floor} of 3" in document and f"mention {floor} of 4" in document
    for name in ("title-strong-000", "title-mention-000", "title-alert-000"):
        assert name in document, name
    assert f"{limit + 14 - listed} more lead entr(ies) not listed here." in document


def test_a_board_that_fits_is_reported_whole_in_rank_order_with_the_wording_it_had():
    repo = _repo()
    _board(repo, "q-small", alerts=3, strong=2, mentions=2, answers=1)
    m = _manifest(repo, "q-small")
    board = m["lead_board"]
    assert [entry["rank"] for entry in board["entries"]] == list(range(1, 9)) and board["shown"] == 8
    assert [entry["tier"] for entry in board["entries"]] == [0, 0, 0, 1, 1, 2, 2, 3]
    assert board["floor"]["leading"] == 8
    text = render(m)
    assert "The JSON manifest carries the top 8 with at most 10 rows each; the web Leads tab shows every entry" in text
    assert "would otherwise leave out" not in text
    document = _docx_text(m)
    assert "8 listed here in rank order (" in document and "would otherwise leave out" not in document
    assert "technical.md details the top entries with their rows, exemplars and reproducing queries" in document


def test_a_manifest_cut_at_the_top_of_one_tier_says_top(monkeypatch):
    """Too few slots to share (fewer than eight) is the plain top of the board, worded as the top."""
    repo = _repo()
    _board(repo, "q-top", alerts=6, strong=1, mentions=1)
    monkeypatch.setattr(report_questions, "MANIFEST_ENTRIES", 4)
    board = _manifest(repo, "q-top")["lead_board"]
    assert [entry["rank"] for entry in board["entries"]] == [1, 2, 3, 4] and board["floor"]["per_tier"] == 0
    assert "The JSON manifest carries the top 4 with" in render(_manifest(repo, "q-top"))


def test_the_store_reads_the_first_entries_of_one_tier_bounded_and_within_the_hunt():
    repo = _repo()
    _board(repo, "q-a", alerts=5, strong=3, mentions=4, answers=2)
    _board(repo, "q-b", alerts=1, strong=1, mentions=1)
    store = LeadStore(repo.engine)
    assert [row["entry_key"] for row in store.tier_entries("q-a", 2, limit=3)] == [
        "mention-000", "mention-001", "mention-002"]
    assert [row["rank"] for row in store.tier_entries("q-a", 1, limit=10)] == [6, 7, 8]
    assert [row["entry_key"] for row in store.tier_entries("q-b", 2, limit=10)] == ["mention-000"]
    assert store.tier_entries("q-a", 4, limit=10) == [] and store.tier_entries("q-a", 2, limit=0) == []
    assert (store.tier_count("q-a", 0), store.tier_count("q-a", 1), store.tier_count("q-a", 2)) == (5, 3, 4)
    assert store.tier_count("q-a", 4) == 0 and store.tier_count("none", 1) == 0


def test_the_leads_page_jumps_to_the_first_strong_entry_and_the_first_mention(env):  # noqa: F811
    client, repo, _settings, password = env
    _board(repo, "q-jump", alerts=70, strong=3, mentions=4)
    _login(client, "analyst1", password)
    page = html.unescape(client.get("/hunts/q-jump/leads").text)
    assert "title-mention-000" not in page          # the first page holds alerts only
    strong = re.search(r'href="(/hunts/q-jump/leads\?after=70)"[^>]*>first entry of a strong question \(rank 71\)<',
                       page)
    mention = re.search(r'href="(/hunts/q-jump/leads\?after=73)"[^>]*>first mention \(rank 74\)<', page)
    assert strong and mention
    jumped = client.get(mention.group(1)).text
    assert "title-mention-000" in jumped and "title-strong-002" not in jumped
    # a board with neither has no jump, and an unranked board (listed in arrival order) offers none
    _board(repo, "q-plain", alerts=2, strong=0, mentions=0)
    assert "Jump to" not in client.get("/hunts/q-plain/leads").text
    repo.create_hunt("q-raw", MANIFEST, "d", "test")
    LeadBoard(repo, "q-raw").entry(_entry("mention-000", "mention"))
    assert "Jump to" not in client.get("/hunts/q-raw/leads").text


def test_the_executive_mentions_row_of_a_question_hunt_points_at_the_boards_mention_entries():
    repo = _repo()
    _board(repo, "q-row", alerts=1, strong=0, mentions=4)
    document = _docx_text(_manifest(repo, "q-row"))
    assert ("Mentions kept (text records contain, not findings)\n4 mention entries on the lead board; the mention "
            "sweep did not run for this hunt") in document
    assert "not part of this report" not in document
