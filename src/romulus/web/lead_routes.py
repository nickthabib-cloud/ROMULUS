"""The lead board on the web, for a hunt run by the question engine: the ranked entries a page at a time, one entry
with its rows, exemplars, reproducing queries and cited-record locators (each paged), and coverage by question and
source. Every read is a bounded page through an index led by the hunt. Telemetry values are shown as text (the
templates autoescape them) and never as markup.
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
ROWS_IN_LIST = 3                # rows each listed entry previews
FIELD_CHARS = 2_000             # an exemplar field as stored (the store already bounds it)
CURSOR_CHARS = 2_048


def _json(value) -> str:
    return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False, default=str)


def register_lead_routes(app, repo, need, hunt_page, hunt_url):
    store = LeadStore(repo.engine)

    def question_hunt(hunt_id: str) -> dict:
        h = repo.get_hunt(hunt_id)
        if h is None or not is_question_hunt(h):
            raise HTTPException(404)
        return h

    @app.get("/hunts/{hunt_id}/leads", response_class=HTMLResponse)
    def hunt_leads(request: Request, hunt_id: str, after: str = ""):
        """The lead board in rank order, a page at a time, each entry with its first rows."""
        u = need(request)
        h = question_hunt(hunt_id)
        if len(after) > CURSOR_CHARS:
            raise HTTPException(400, "Invalid page cursor")
        rows = store.entries(hunt_id, after=after or None, limit=LEAD_PAGE + 1)
        page = rows[:LEAD_PAGE]
        previews = store.rows_for(hunt_id, [entry["entry_key"] for entry in page], per_entry=ROWS_IN_LIST)
        entries = [{**report_questions.entry_view(entry, previews[entry["entry_key"]]),
                    "query_text": _json(entry.get("query"))} for entry in page]
        totals = store.question_totals(hunt_id)
        return hunt_page(request, "hunt_leads.html", u, h, "leads", entries=entries,
                         by_kind=store.entry_counts(hunt_id), locators=store.locator_count(hunt_id),
                         states=totals["states"], questions=totals["questions"], cost=totals["cost"],
                         label=report_questions.LEAD_BOARD_LABEL, order=report_questions.LEAD_BOARD_ORDER,
                         strong_note=report_questions.STRONG_NOTE,
                         next_url=(hunt_url(hunt_id, "/leads", after=page[-1]["sort_key"])
                                   if len(rows) > LEAD_PAGE else ""),
                         first_url=hunt_url(hunt_id, "/leads") if after else "")

    @app.get("/hunts/{hunt_id}/leads/{rank}", response_class=HTMLResponse)
    def hunt_lead(request: Request, hunt_id: str, rank: int, rows_page: int = 1, loc_index: str = "",
                  loc_doc: str = ""):
        """One entry: every row (paged) with every exemplar, the reproducing queries, entities, notes and the
        cited-record locators (paged)."""
        u = need(request)
        h = question_hunt(hunt_id)
        if rows_page < 1 or len(loc_index) > CURSOR_CHARS or len(loc_doc) > CURSOR_CHARS:
            raise HTTPException(400, "Invalid page")
        entry = store.entry(hunt_id, rank=rank)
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
                         rows=rows, rows_total=len(all_rows),
                         rows_prev=hunt_url(hunt_id, base, rows_page=rows_page - 1) if rows_page > 1 else "",
                         rows_next=(hunt_url(hunt_id, base, rows_page=rows_page + 1)
                                    if start + ROW_PAGE < len(all_rows) else ""),
                         locators=locators, locator_total=store.locator_count(hunt_id, key),
                         locators_next=(hunt_url(hunt_id, base, rows_page=rows_page if rows_page > 1 else "",
                                                 loc_index=locators[-1]["doc_index"], loc_doc=locators[-1]["doc_id"])
                                        if len(located) > LOCATOR_PAGE else ""),
                         locators_first=hunt_url(hunt_id, base) if after else "")

    @app.get("/hunts/{hunt_id}/questions", response_class=HTMLResponse)
    def hunt_questions(request: Request, hunt_id: str, after: int = -1, state: str = ""):
        """Coverage by question and source: every question run in the order the engine asked, paged."""
        u = need(request)
        h = question_hunt(hunt_id)
        if len(state) > 64:
            raise HTTPException(400, "Invalid state filter")
        rows = store.question_runs(hunt_id, after_seq=after, limit=QUESTION_PAGE + 1,
                                   states=(state,) if state else ())
        page = rows[:QUESTION_PAGE]
        totals = store.question_totals(hunt_id)
        orient = (repo.latest_audit(hunt_id, ORIENT_ACTION) or {}).get("detail") or {}
        not_askable, not_askable_total = report_questions.not_askable_at_orient(orient)
        _undone, deferred_total = store.not_asked_split(hunt_id, UNDONE_REASON_PREFIXES)
        return hunt_page(request, "hunt_questions.html", u, h, "leads", runs=page, totals=totals, state=state,
                         meaning=report_questions.COVERAGE_MEANING, not_run_note=report_questions.NOT_RUN_NOTE,
                         not_askable=[_json(item) for item in not_askable],
                         not_askable_total=not_askable_total,
                         deferred=[report_questions.deferred_view(run) for run in store.deferred_runs(
                             hunt_id, UNDONE_REASON_PREFIXES, limit=report_questions.MANIFEST_NOT_ASKABLE)],
                         deferred_total=deferred_total, deferred_label=report_questions.NOT_ASSESSED_YET_LABEL,
                         views=store.views(hunt_id, limit=report_questions.MANIFEST_VIEWS),
                         next_url=(hunt_url(hunt_id, "/questions", after=page[-1]["seq"], state=state)
                                   if len(rows) > QUESTION_PAGE else ""),
                         first_url=hunt_url(hunt_id, "/questions", state=state) if after >= 0 else "")
