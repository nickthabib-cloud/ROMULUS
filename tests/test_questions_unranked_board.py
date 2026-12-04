"""A lead board whose run never ranked it (the run is still writing, or it ended first) is still opened whole on the
web: every entry by the number it arrived under, with its rows and cited-record locators paged, and a notice worded
by the state the hunt is in."""
from __future__ import annotations

import html
import re
from datetime import UTC, datetime

import pytest

from romulus.questions.board import LeadBoard
from romulus.questions.entries import LeadEntry, LeadRow, Locator
from romulus.store.leads import LeadStore
from tests.test_delete import _login, env  # noqa: F401 - the web fixture

T = datetime(2024, 11, 18, 10, 0, tzinfo=UTC)
MANIFEST = {"style": "broad", "hypothesis": "", "ai_agent": {"requested": False},
            "window": {"start": "2024-11-18T10:00:00+00:00", "end": "2024-11-18T17:30:00+00:00"},
            "original_input": {}, "targets": ["logs-a"], "pack": {"version": "p"}, "normalizer": "n",
            "policy": "d", "model": {}, "romulus_version": "0", "engine": {"name": "questions", "version": "1"}}
STILL_WRITING = "The run is still writing this board"
NOT_RANKED = "This board is not ranked"
RESUME = "A resume asks every question again and ranks them"


def _entry(name: str, n: int, rows: int = 0) -> LeadEntry:
    return LeadEntry(key=f"key-{name}", kind="answer", question_id=f"q.{name}", rule_ids=(), target="logs-a",
                     title=f"entry-{name}", strong=False, n=n, n_cited=n, first_ts=T,
                     rows=tuple(LeadRow(key={"k": f"{name}-row-{i:03d}"}, count=1) for i in range(rows)))


def _board(repo, hunt_id: str, *, entries: int = 5, rows: int = 60, locators: int = 250) -> LeadBoard:
    """A board written and not ranked. Entries arrive in the reverse of their rank order (a smaller count ranks
    first), so an arrival number and a rank that are equal name different entries. The first to arrive has more
    rows and locators than one page of each."""
    repo.create_hunt(hunt_id, MANIFEST, "d", "test")
    repo.set_hunt_state(hunt_id, "running")
    board = LeadBoard(repo, hunt_id)
    for i in range(entries):
        board.entry(_entry(f"{hunt_id}-{i}", n=100 - i, rows=rows if i == 0 else 1))
    board.locators(f"key-{hunt_id}-0", (Locator("logs-a", f"{hunt_id}-doc-{j:04d}", T) for j in range(locators)))
    return board


def _hrefs(page: str, pattern: str) -> list[str]:
    return [html.unescape(href) for href in re.findall(rf'href="({pattern})"', page)]


def test_a_board_left_unranked_by_a_failed_run_opens_every_entry_with_all_its_rows_and_locators(env):  # noqa: F811
    client, repo, _settings, password = env
    _board(repo, "q-failed")
    repo.set_hunt_state("q-failed", "failed", stop_reason="question engine error: boom")
    _login(client, "analyst1", password)
    page = client.get("/hunts/q-failed/leads")
    assert page.status_code == 200
    text = html.unescape(page.text)
    assert STILL_WRITING not in text and NOT_RANKED in text and "failed" in text and RESUME in text
    links = _hrefs(page.text, r"/hunts/q-failed/leads/\d+\?[^\"]*")
    assert sorted(set(links)) == [f"/hunts/q-failed/leads/{n}?by=arrival" for n in range(1, 6)]
    # the entry that arrived first, opened by the link the list gives
    entry = client.get(links[0])
    assert entry.status_code == 200 and "entry-q-failed-0" in entry.text
    assert "not ranked (arrival 1)" in entry.text and "Lead None" not in entry.text
    assert "Cited records (250)" in entry.text
    assert "q-failed-0-row-049" in entry.text and "q-failed-0-row-050" not in entry.text
    # its rows past the first page, by the link the page gives
    (rows_next,) = _hrefs(entry.text, r"[^\"]*rows_page=2[^\"]*")
    assert "by=arrival" in rows_next
    more_rows = client.get(rows_next)
    assert more_rows.status_code == 200 and "entry-q-failed-0" in more_rows.text
    assert "q-failed-0-row-059" in more_rows.text and "q-failed-0-row-049" not in more_rows.text
    assert all("by=arrival" in href for href in _hrefs(more_rows.text, r"[^\"]*rows_page=1[^\"]*"))
    # every locator, by following the links the pages give
    url, seen, pages = links[0], [], 0
    while url:
        got = client.get(url)
        assert got.status_code == 200 and "entry-q-failed-0" in got.text, url
        seen += re.findall(r"q-failed-doc-(\d{4})", got.text)
        nxt = _hrefs(got.text, r"[^\"]*loc_doc=[^\"]*")
        assert all("by=arrival" in href for href in nxt)
        url, pages = (nxt[0].split("#")[0] if nxt else ""), pages + 1
    assert sorted(set(seen)) == [f"{j:04d}" for j in range(250)] and pages == 3
    (first,) = _hrefs(got.text, r"[^\"]*/leads/1\?by=arrival#locators")
    assert client.get(first.split("#")[0]).status_code == 200
    # no rank exists, so nothing opens by rank; an arrival number nothing arrived under opens nothing
    assert client.get("/hunts/q-failed/leads/1").status_code == 404
    assert client.get("/hunts/q-failed/leads/6?by=arrival").status_code == 404
    assert client.get("/hunts/q-failed/leads/0?by=arrival").status_code == 404
    # a number no store column can hold names no entry: refused as not found, in either reading
    assert client.get(f"/hunts/q-failed/leads/{10 ** 30}?by=arrival").status_code == 404
    assert client.get(f"/hunts/q-failed/leads/{10 ** 30}").status_code == 404
    # the marker is one of a fixed set
    assert client.get("/hunts/q-failed/leads/1?by=rank").status_code == 400
    assert client.get("/hunts/q-failed/leads/1?by=" + "a" * 5000).status_code == 400
    # the overview's first entries open the same way
    overview = client.get("/hunts/q-failed")
    assert "/hunts/q-failed/leads/1?by=arrival" in html.unescape(overview.text)


def test_the_notice_says_the_run_is_still_writing_only_while_the_hunt_runs(env):  # noqa: F811
    client, repo, _settings, password = env
    _board(repo, "q-running", rows=1, locators=1)
    _login(client, "analyst1", password)
    text = html.unescape(client.get("/hunts/q-running/leads").text)
    assert STILL_WRITING in text and NOT_RANKED not in text and RESUME not in text
    # an entry opens while the run is still writing
    opened = client.get("/hunts/q-running/leads/2?by=arrival")
    assert opened.status_code == 200 and "entry-q-running-1" in opened.text


@pytest.mark.parametrize(("state", "resumable"), [("partial", True), ("failed", True), ("canceled", False)])
def test_the_notice_of_an_ended_hunt_names_its_state_and_offers_a_resume_only_where_one_exists(env, state,  # noqa: F811
                                                                                              resumable):
    client, repo, _settings, password = env
    _board(repo, "q-ended", rows=1, locators=1)
    repo.set_hunt_state("q-ended", state)
    _login(client, "analyst1", password)
    text = html.unescape(client.get("/hunts/q-ended/leads").text)
    assert STILL_WRITING not in text and f"{NOT_RANKED}: the hunt is {state}" in text
    assert (RESUME in text) is resumable


def test_an_arrival_number_and_an_equal_rank_open_different_entries_and_stay_stable(env):  # noqa: F811
    client, repo, _settings, password = env
    board = _board(repo, "q-both", rows=1, locators=1)
    _board(repo, "q-other", rows=1, locators=1)
    _login(client, "analyst1", password)
    before = client.get("/hunts/q-both/leads/2?by=arrival")
    assert before.status_code == 200 and "entry-q-both-1" in before.text and "not ranked (arrival 2)" in before.text
    board.finish()
    repo.set_hunt_state("q-both", "partial", detection_result="leads_only")
    # ranked: the smallest count first, so rank 2 is the entry that arrived fourth
    by_rank = client.get("/hunts/q-both/leads/2")
    assert by_rank.status_code == 200 and "entry-q-both-3" in by_rank.text and "Lead 2:" in by_rank.text
    # a link kept from before ranking still opens the entry it named, now under its rank
    after = client.get("/hunts/q-both/leads/2?by=arrival")
    assert after.status_code == 200 and "entry-q-both-1" in after.text and "entry-q-both-3" not in after.text
    assert "Lead 4:" in after.text and "not ranked" not in after.text
    # a ranked board links by rank and carries no notice
    listing = client.get("/hunts/q-both/leads").text
    assert "by=arrival" not in listing and "/hunts/q-both/leads/5" in listing
    assert STILL_WRITING not in listing and NOT_RANKED not in html.unescape(listing)
    # another hunt's entries are never reached through this hunt's address
    other = client.get("/hunts/q-other/leads/2?by=arrival")
    assert other.status_code == 200 and "entry-q-other-1" in other.text and "q-both" not in other.text
    assert client.get("/hunts/h1/leads/1?by=arrival").status_code == 404


def test_a_board_ranked_only_part_way_lists_and_links_every_entry_by_arrival(env):  # noqa: F811
    from romulus.store import schema as t
    client, repo, _settings, password = env
    _board(repo, "q-part", rows=1, locators=1)
    with repo.engine.begin() as c:                  # ranking stopped after the first two it reached
        c.execute(t.lead_entry.update().where(t.lead_entry.c.hunt_id == "q-part",
                                              t.lead_entry.c.entry_key.in_(["key-q-part-4", "key-q-part-3"]))
                  .values(rank=5 - t.lead_entry.c.seq))
    repo.set_hunt_state("q-part", "failed")
    _login(client, "analyst1", password)
    page = client.get("/hunts/q-part/leads").text
    links = _hrefs(page, r"/hunts/q-part/leads/\d+[^\"]*")
    assert sorted(set(links)) == [f"/hunts/q-part/leads/{n}?by=arrival" for n in range(1, 6)]
    # arrival 5 and rank 1 are the same entry here; rank 2 and arrival 2 are not
    assert "entry-q-part-4" in client.get("/hunts/q-part/leads/5?by=arrival").text
    assert "entry-q-part-3" in client.get("/hunts/q-part/leads/2").text
    assert "entry-q-part-1" in client.get("/hunts/q-part/leads/2?by=arrival").text


def test_the_store_reads_one_entry_by_arrival_within_its_hunt(env):  # noqa: F811
    _client, repo, _settings, _password = env
    _board(repo, "q-a", rows=1, locators=1)
    _board(repo, "q-b", entries=2, rows=1, locators=1)
    store = LeadStore(repo.engine)
    assert store.entry("q-a", seq=3)["entry_key"] == "key-q-a-3"
    assert store.entry("q-b", seq=1)["entry_key"] == "key-q-b-1"
    assert store.entry("q-b", seq=3) is None and store.entry("q-a", seq=-1) is None
    assert store.entry("q-a", rank=1) is None       # nothing is ranked
