"""The lead board on the web, for a hunt run by the question engine: the ranked entries a page at a time, one entry
with its rows, exemplars, reproducing queries and cited-record locators (each paged), coverage by question and
source, and the network views. Every read is a bounded page through an index led by the hunt, and every list cursor
but the locators' is an integer position (rank or recorded order), so no key text can make a cursor too long.
Telemetry values are shown as text (the templates autoescape them) and never as markup.
"""
from __future__ import annotations

import json

from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse

from romulus.questions.pin import ORIENT_ACTION, UNDONE_REASON_PREFIXES, is_question_hunt
from romulus.report import questions as report_questions
from romulus.store.leads import LeadStore

LEAD_PAGE = 50
ROW_PAGE = 50
LOCATOR_PAGE = 100
QUESTION_PAGE = 100
DEFERRED_PAGE = 200
VIEW_PAGE = 20
ROWS_IN_LIST = 3                # rows each listed entry previews
FIELD_CHARS = 2_000             # an exemplar field as stored (the store already bounds it)
# a locator cursor is (source index, document id): an index name and a document id are each a few hundred bytes
CURSOR_CHARS = 2_048


def _json(value) -> str:
    return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False, default=str)


TOP_LEADS = 10                  # board entries the overview of a question hunt shows
# how a lead page's number is read: "" as a rank, BY_ARRIVAL as the order the entry arrived in (a number every
# stored entry has, so an entry of a board that was never ranked can still be opened)
BY_ARRIVAL = "arrival"
MAX_LEAD_NUMBER = 10 ** 12      # far past any board; a larger number names no entry and is not handed to the store
MAX_CURSOR = 2 ** 62            # a page cursor is a stored position: one past what the store can hold is invalid
# the rank tiers the Leads page links to the start of
JUMP_TIERS = ((report_questions.STRONG_TIER, "first entry of a strong question"),
              (report_questions.MENTION_TIER, "first mention"))


def top_leads(repo, hunt: dict) -> list[dict] | None:
    """The overview's first board entries of a question hunt (None for any other hunt)."""
    if not is_question_hunt(hunt):
        return None
    rows, ranked = LeadStore(repo.engine).entry_page(hunt["id"], limit=TOP_LEADS)
    return [{**report_questions.entry_view(row, []), "position": row["position"],
             "by": "" if ranked else BY_ARRIVAL} for row in rows]


def question_coverage_counts(repo, hunt: dict) -> dict | None:
    """What the Coverage tab of a question hunt shows in place of the rule tables (None for any other hunt): the
    note naming where its coverage is, and the runs a reader must not take as negatives, counted."""
    if not is_question_hunt(hunt):
        return None
    store = LeadStore(repo.engine)
    totals = store.question_totals(hunt["id"])
    undone, deferred = store.not_asked_split(hunt["id"], UNDONE_REASON_PREFIXES)
    # the same counts, from the same helper, as the reports print: the web and the reports cannot disagree
    return {"note": report_questions.QUESTION_COVERAGE_NOTE, "meaning": report_questions.COVERAGE_MEANING,
            "total": totals["questions"], "counts": report_questions.non_answer_counts({
                "states": totals["states"], "not_asked_undone": undone, "not_assessed_yet_total": deferred,
                "positive_only_zeros": store.reason_count(hunt["id"], "small",
                                                          report_questions.POSITIVE_ONLY_PREFIX)})}


def register_lead_routes(app, repo, need, hunt_page, hunt_url):
    store = LeadStore(repo.engine)

    def question_hunt(hunt_id: str) -> dict:
        h = repo.get_hunt(hunt_id)
        if h is None or not is_question_hunt(h):
            raise HTTPException(404)
        return h

    @app.get("/hunts/{hunt_id}/leads", response_class=HTMLResponse)
    def hunt_leads(request: Request, hunt_id: str, after: int = 0):
        """The lead board in rank order (in arrival order while it is not ranked: a run still writing it, or one
        that stopped before ranking), a page at a time, each entry with its first rows and a link that opens it.
        `after` is the last position of the previous page."""
        u = need(request)
        h = question_hunt(hunt_id)
        if not 0 <= after <= MAX_CURSOR:
            raise HTTPException(400, "Invalid page cursor")
        rows, ranked = store.entry_page(hunt_id, after=after, limit=LEAD_PAGE + 1)
        page = rows[:LEAD_PAGE]
        previews = store.rows_for(hunt_id, [entry["entry_key"] for entry in page], per_entry=ROWS_IN_LIST)
        entries = [{**report_questions.entry_view(entry, previews[entry["entry_key"]]),
                    "position": entry["position"], "by": "" if ranked else BY_ARRIVAL,
                    "query_text": _json(entry.get("query"))} for entry in page]
        totals = store.question_totals(hunt_id)
        # a ranked board's top tier can run to many pages: one bounded read each finds where the entries of strong
        # questions and the mentions start, so the page links straight to them
        jumps = []
        for tier, what in JUMP_TIERS if ranked else ():
            first = store.tier_entries(hunt_id, tier, limit=1)
            if first and first[0]["rank"]:
                jumps.append((what, first[0]["rank"], hunt_url(hunt_id, "/leads", after=first[0]["rank"] - 1)))
        return hunt_page(request, "hunt_leads.html", u, h, "leads", entries=entries, jumps=jumps,
                         by_kind=store.entry_counts(hunt_id), locators=store.locator_count(hunt_id),
                         states=totals["states"], questions=totals["questions"], cost=totals["cost"],
                         label=report_questions.LEAD_BOARD_LABEL, order=report_questions.LEAD_BOARD_ORDER,
                         strong_note=report_questions.STRONG_NOTE, ranked=ranked,
                         next_url=(hunt_url(hunt_id, "/leads", after=page[-1]["position"])
                                   if len(rows) > LEAD_PAGE else ""),
                         first_url=hunt_url(hunt_id, "/leads") if after else "")

    @app.get("/hunts/{hunt_id}/leads/{rank}", response_class=HTMLResponse)
    def hunt_lead(request: Request, hunt_id: str, rank: int, by: str = "", rows_page: int = 1, loc_index: str = "",
                  loc_doc: str = ""):
        """One entry: every row (paged) with every exemplar, the reproducing queries, entities, notes and the
        cited-record locators (paged). The number in the address is the entry's rank, or with `by=arrival` the
        order it arrived in. The marker is explicit, so a link names the same entry before and after the board is
        ranked, and an equal rank and arrival number are never confused."""
        u = need(request)
        h = question_hunt(hunt_id)
        if by not in ("", BY_ARRIVAL):
            raise HTTPException(400, "Invalid lead number kind")
        if rows_page < 1 or len(loc_index) > CURSOR_CHARS or len(loc_doc) > CURSOR_CHARS:
            raise HTTPException(400, "Invalid page")
        if not 0 < rank <= MAX_LEAD_NUMBER:
            raise HTTPException(404)
        entry = store.entry(hunt_id, seq=rank - 1) if by else store.entry(hunt_id, rank=rank)
        if entry is None:
            raise HTTPException(404)
        key = entry["entry_key"]
        all_rows = store.rows(hunt_id, key)              # at most the entry's row limit
        start = (rows_page - 1) * ROW_PAGE
        rows = [{**report_questions.row_view(row, exemplars=len(row.get("exemplars") or []), fields=10_000,
                                             chars=FIELD_CHARS, query_chars=10 ** 9),
                 "query_text": _json(row.get("query")), "number": start + number}
                for number, row in enumerate(all_rows[start:start + ROW_PAGE], 1)]
        after = (loc_index, loc_doc) if loc_index or loc_doc else None
        located = store.locators(hunt_id, key, after=after, limit=LOCATOR_PAGE + 1)
        locators = located[:LOCATOR_PAGE]
        base = f"/leads/{rank}"
        return hunt_page(request, "hunt_lead.html", u, h, "leads",
                         entry={**report_questions.entry_view(entry, []), "query_text": _json(entry.get("query"))},
                         rows=rows, rows_total=len(all_rows), arrival=rank if by else None,
                         rows_prev=(hunt_url(hunt_id, base, by=by, rows_page=rows_page - 1)
                                    if rows_page > 1 else ""),
                         rows_next=(hunt_url(hunt_id, base, by=by, rows_page=rows_page + 1)
                                    if start + ROW_PAGE < len(all_rows) else ""),
                         locators=locators, locator_total=store.locator_count(hunt_id, key),
                         locators_next=(hunt_url(hunt_id, base, by=by,
                                                 rows_page=rows_page if rows_page > 1 else "",
                                                 loc_index=locators[-1]["doc_index"], loc_doc=locators[-1]["doc_id"])
                                        if len(located) > LOCATOR_PAGE else ""),
                         locators_first=hunt_url(hunt_id, base, by=by) if after else "")

    @app.get("/hunts/{hunt_id}/questions", response_class=HTMLResponse)
    def hunt_questions(request: Request, hunt_id: str, after: int = -1, state: str = "", deferred_after: int = -1):
        """Coverage by question and source: every question run in the order the engine asked, paged; and the
        questions not assessed in this engine yet, paged."""
        u = need(request)
        h = question_hunt(hunt_id)
        if len(state) > 64 or not -1 <= after <= MAX_CURSOR or not -1 <= deferred_after <= MAX_CURSOR:
            raise HTTPException(400, "Invalid state filter or page")
        rows = store.question_runs(hunt_id, after_seq=after, limit=QUESTION_PAGE + 1,
                                   states=(state,) if state else ())
        page = rows[:QUESTION_PAGE]
        totals = store.question_totals(hunt_id)
        orient = (repo.latest_audit(hunt_id, ORIENT_ACTION) or {}).get("detail") or {}
        not_askable, not_askable_total = report_questions.not_askable_at_orient(orient)
        _undone, deferred_total = store.not_asked_split(hunt_id, UNDONE_REASON_PREFIXES)
        deferred_rows = store.deferred_runs(hunt_id, UNDONE_REASON_PREFIXES, after_seq=deferred_after,
                                            limit=DEFERRED_PAGE + 1)
        deferred = deferred_rows[:DEFERRED_PAGE]
        # what orient measured on each source, from the record already loaded: bounded rows, counts of every source
        sources = report_questions.orient_sources(orient, limit=report_questions.WEB_SOURCES)
        source_rows = [{**row, "fact": report_questions.source_fact(row), "gap_text": report_questions.gap_text(row),
                        "canary": report_questions.canary_text(row)} for row in sources["sources"]]
        return hunt_page(request, "hunt_questions.html", u, h, "leads", runs=page, totals=totals, state=state,
                         sources=sources, source_rows=source_rows if after < 0 else [],
                         sources_summary=report_questions.sources_summary(sources),
                         sources_url=hunt_url(hunt_id, "/questions", state=state) + "#sources",
                         meaning=report_questions.COVERAGE_MEANING, not_run_note=report_questions.NOT_RUN_NOTE,
                         state_counts=report_questions.state_counts({
                             "states": totals["states"], "positive_only_zeros": store.reason_count(
                                 hunt_id, "small", report_questions.POSITIVE_ONLY_PREFIX)}),
                         not_askable=[_json(item) for item in not_askable],
                         not_askable_total=not_askable_total,
                         not_askable_more=report_questions.more_text(
                             not_askable_total, len(not_askable), "are listed in the table above with state "
                             "not_askable"),
                         deferred=[report_questions.deferred_view(run) for run in deferred],
                         deferred_total=deferred_total, deferred_label=report_questions.NOT_ASSESSED_YET_LABEL,
                         deferred_next=(hunt_url(hunt_id, "/questions", after=after if after >= 0 else "",
                                                 state=state, deferred_after=deferred[-1]["seq"]) + "#deferred"
                                        if len(deferred_rows) > DEFERRED_PAGE else ""),
                         view_total=store.view_count(hunt_id), views_url=hunt_url(hunt_id, "/views"),
                         next_url=(hunt_url(hunt_id, "/questions", after=page[-1]["seq"], state=state)
                                   if len(rows) > QUESTION_PAGE else ""),
                         first_url=hunt_url(hunt_id, "/questions", state=state) if after >= 0 else "")

    @app.get("/hunts/{hunt_id}/views", response_class=HTMLResponse)
    def hunt_views_page(request: Request, hunt_id: str, after: int = -1):
        """The network views, a page at a time in the order the engine recorded them."""
        u = need(request)
        h = question_hunt(hunt_id)
        if not -1 <= after <= MAX_CURSOR:
            raise HTTPException(400, "Invalid page cursor")
        rows = store.views(hunt_id, after_seq=after, limit=VIEW_PAGE + 1)
        page = rows[:VIEW_PAGE]
        return hunt_page(request, "hunt_views.html", u, h, "leads", views=page, view_total=store.view_count(hunt_id),
                         label=report_questions.VIEWS_LABEL,
                         next_url=(hunt_url(hunt_id, "/views", after=page[-1]["seq"])
                                   if len(rows) > VIEW_PAGE else ""),
                         first_url=hunt_url(hunt_id, "/views") if after >= 0 else "")
