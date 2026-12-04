"""The question engine's report sections: the ranked lead board, coverage by question and source, the network views
and what the run cost. One builder feeds the report manifest (and through it Markdown and the executive DOCX); the
web pages read the same store a page at a time and word entries with the same helpers.

The sections exist only for a hunt run by the question engine, so every other hunt's manifest is unchanged. The
manifest carries the top of the board with trimmed rows and exemplars and every total; the web pages show the rest.
Telemetry values (row keys, exemplar fields, query literals) are untrusted data: this module bounds them and every
renderer escapes them.
"""
from __future__ import annotations

import json

from romulus.questions.pin import (
    NOT_ASSESSED_YET,
    ORIENT_ACTION,
    POSITIVE_ONLY_PREFIX,
    STAGES_NOT_RUN,
    SUMMARY_ACTION,
    UNDONE_REASON_PREFIXES,
)
from romulus.store.leads import COUNTER_FIELDS, LeadStore, plain

# what the manifest carries (the web pages show every entry, row, exemplar and locator)
MANIFEST_ENTRIES = 200
MANIFEST_ROWS = 10
MANIFEST_EXEMPLARS = 1
MANIFEST_EXEMPLAR_FIELDS = 12
MANIFEST_FIELD_CHARS = 256
MANIFEST_ENTITY_VALUES = 20
MANIFEST_QUERY_CHARS = 20_000           # an entry's reproducing query
MANIFEST_ROW_QUERY_CHARS = 4_000        # a row's reproducing query
MANIFEST_QUESTION_RUNS = 5_000
MANIFEST_NOT_ASKABLE = 1_000
MANIFEST_VIEWS = 100
MANIFEST_VIEW_ROWS = 20
MANIFEST_SOURCES = 200                  # sources whose orient facts the manifest lists (its counts are of all)
MANIFEST_SOURCE_GAPS = 20               # intervals without records listed per source
WEB_SOURCES = 1_000                     # sources the web Question coverage page lists
SOURCE_NAME_CHARS = 2_048               # a source name (it can be a comma-joined list of indices)
SOURCE_ERROR_CHARS = 300
# The rank tiers a cut list always holds the first entries of, however many entries rank above them: the answers
# of strong questions and the mentions of offensive or dual-use tools. The top tier (indicator and alert entries)
# grows with the hunt, one entry per signature and source, so a plain cut at the top of the board can leave every
# strong answer and every mention out of a report. Each of these tiers is kept one slot in FLOOR_SHARE of a list.
# The numbers are the board's own (the tier its sort key leads with); a test holds the two together.
STRONG_TIER = 1
MENTION_TIER = 2
FLOOR_TIERS = {STRONG_TIER: "strong", MENTION_TIER: "mention"}
FLOOR_SHARE = 8

LEAD_BOARD_LABEL = ("Lead board: every hit of the question engine as a list entry, ranked. An entry is a question's "
                    "answer with exact counts, rows, exemplars and the query that reproduces it; it is a lead to "
                    "investigate, not a judged finding")
LEAD_BOARD_ORDER = ("indicator and alert entries by severity, then answers of strong questions, mentions of offensive "
                    "or dual-use tools, answers, judgment rows, and broad entries last; ties go to fewer hosts, a "
                    "smaller count, an earlier first time, then the entry key")
STRONG_NOTE = "a high or urgent finding needs the rule's judge, which this engine does not run yet"
MENTION_NOTE = "a mention: the tool is named in text a record contains; it is not evidence that the tool ran"
COVERAGE_MEANING = ("N counts documents matching the question in the window (documents, not events: a duplicate "
                    "shipper can count one event twice); U counts documents the question cannot judge. A question "
                    "that is broad, unresolved, not askable or not asked is not a negative, and neither is a zero on "
                    "a positive-only question (reason 'positive-only: a zero is not a negative': its rule matches "
                    "text or a list and cannot prove an absence)")
NOT_ASSESSED_YET_LABEL = ("Not assessed in this engine yet: questions the engine does not ask yet (they need pivot "
                          "questions or history, or their question is not written yet). Their behaviour was not "
                          "searched by this hunt; that is not a negative")
VIEWS_LABEL = ("Network views: rows to look at, never a negative. A view cut at its row limit is partial")
NOT_RUN_NOTE = ("The question engine does not run these stages, so this report has nothing from them: "
                + ", ".join(STAGES_NOT_RUN))
KIND_LABELS = {"answer": "answer", "rows": "judgment rows", "stream": "strong-question matches", "broad": "broad",
               "mention": "mention", "indicator": "indicator match", "alert": "IDS alert stack"}


def kind_label(entry: dict) -> str:
    """How an entry's kind is named everywhere; a broad entry says it is unresolved for negatives."""
    if entry.get("kind") == "broad":
        return f"broad: {entry.get('n', 0)} hits, unresolved for negatives"
    return KIND_LABELS.get(str(entry.get("kind")), str(entry.get("kind")))


def entry_notes(entry: dict) -> list[str]:
    """The entry's scope notes plus the labels every renderer must show: a strong entry's unjudged state, a mention's
    wording and a broad entry's meaning for negatives."""
    notes = [str(note) for note in entry.get("notes") or []]
    extra = []
    if entry.get("strong"):
        extra.append(STRONG_NOTE)
    if entry.get("kind") == "mention":
        extra.append(MENTION_NOTE)
    if entry.get("kind") == "broad":
        extra.append(f"broad: {entry.get('n', 0)} hits, unresolved for negatives; its rows are counts only")
    return extra + [note for note in notes if note not in extra]


def clip(value, chars: int) -> tuple[str, bool]:
    text = "" if value is None else str(value)
    return (text, False) if len(text) <= chars else (text[:chars], True)


def bounded_query(query, chars: int) -> dict:
    """The reproducing query when its JSON fits `chars`, else a note of its size (the store and the web keep it)."""
    if query is None:
        return {"query": None}
    text = json.dumps(query, sort_keys=True, default=str)
    if len(text) <= chars:
        return {"query": query}
    return {"query": None, "query_omitted": f"{len(text):,} characters; shown whole on the web lead page"}


def exemplar_view(exemplar: dict, *, fields: int, chars: int) -> dict:
    items = sorted((exemplar.get("fields") or {}).items())
    shown, cut = {}, []
    for name, value in items[:fields]:
        shown[name], was_cut = clip(value, chars)
        if was_cut:
            cut.append(name)
    return {"index": exemplar.get("index"), "doc_id": exemplar.get("doc_id"), "ts": exemplar.get("ts"),
            "fields": shown, "fields_total": len(items), "fields_cut": cut}


def row_view(row: dict, *, exemplars: int | None = None, fields: int | None = None, chars: int | None = None,
             query_chars: int | None = None) -> dict:
    """One row as the manifest carries it (the manifest's limits unless others are given)."""
    exemplars = MANIFEST_EXEMPLARS if exemplars is None else exemplars
    fields = MANIFEST_EXEMPLAR_FIELDS if fields is None else fields
    chars = MANIFEST_FIELD_CHARS if chars is None else chars
    query_chars = MANIFEST_ROW_QUERY_CHARS if query_chars is None else query_chars
    all_exemplars = row.get("exemplars") or []
    return {"key": row.get("key") or {}, "count": row.get("count"), "measure": row.get("measure"),
            "hosts": row.get("hosts") or [], "hosts_total": row.get("hosts_total"),
            "first_seen": row.get("first_ts"), "last_seen": row.get("last_ts"),
            **bounded_query(row.get("query"), query_chars),
            "exemplars": [exemplar_view(item, fields=fields, chars=chars) for item in all_exemplars[:exemplars]],
            "exemplars_total": len(all_exemplars)}


def sort_tier(sort_key) -> int | None:
    """The rank tier a stored entry's sort key leads with (None when it has none)."""
    head = str(sort_key or "")[:2]
    return int(head) if head.isdigit() else None


def tier_floor(limit: int) -> int:
    """The slots a list of `limit` entries keeps for each floored tier (none when the list is too short to share)."""
    return max(0, limit) // FLOOR_SHARE


def pick_entries(entries: list[dict], limit: int, *, tier=lambda entry: entry.get("tier")) -> list[dict]:
    """At most `limit` of `entries` (given in board order), still in board order: the first `tier_floor(limit)`
    entries of each floored tier, and in the other slots the entries from the top of the board. A floor slot no
    entry fills goes back to the top of the board; entries without a tier are cut as the plain top. One pick for
    the manifest, the Markdown details and the executive list, so none of them is all one tier while another tier
    has entries."""
    if limit <= 0:
        return []
    if len(entries) <= limit:
        return list(entries)
    floor, kept, taken = tier_floor(limit), set(), dict.fromkeys(FLOOR_TIERS, 0)
    if floor:
        for index, entry in enumerate(entries):
            entry_tier = tier(entry)
            if entry_tier in taken and taken[entry_tier] < floor:
                taken[entry_tier] += 1
                kept.add(index)
    free = limit - len(kept)
    for index in range(len(entries)):
        if free <= 0:
            break
        if index not in kept:
            kept.add(index)
            free -= 1
    return [entries[index] for index in sorted(kept)]


def pick_text(board: dict, shown: list[dict]) -> str:
    """'' when `shown` are the board's first entries. Otherwise what they are, so no reader takes the list for the
    top of the board: how many lead the board, why the others are listed, and how many of each kind are listed of
    how many the board holds."""
    carried = board.get("entries") or []
    leading = 0
    for entry, other in zip(shown, carried, strict=False):
        if entry.get("key") != other.get("key"):
            break
        leading += 1
    # the carried entries are themselves the board's first only up to `leading` (a manifest without it was a plain cut)
    leading = min(leading, int((board.get("floor") or {}).get("leading", len(carried))))
    if leading == len(shown):
        return ""
    listed: dict = {}
    for entry in shown:
        listed[entry.get("kind")] = listed.get(entry.get("kind"), 0) + 1
    kinds = ", ".join(f"{KIND_LABELS.get(kind, kind)} {listed.get(kind, 0)} of {total}"
                      for kind, total in (board.get("by_kind") or {}).items())
    strong = sum(1 for entry in shown if entry.get("tier") == STRONG_TIER)
    strong_total = ((board.get("floor") or {}).get("totals") or {}).get("strong", strong)
    return (f"the board's first {leading} in rank order, then the first entries of strong questions and the first "
            f"mentions, which the entries ranked above them would otherwise leave out ({kinds}; entries of strong "
            f"questions {strong} of {strong_total})")


def entry_view(entry: dict, rows: list[dict], *, locators: int | None = None) -> dict:
    entities = {kind: list(values)[:MANIFEST_ENTITY_VALUES] for kind, values in (entry.get("entities") or {}).items()}
    return {
        "rank": entry.get("rank"), "tier": sort_tier(entry.get("sort_key")),
        "key": entry["entry_key"], "kind": entry["kind"], "kind_label": kind_label(entry),
        "title": entry["title"], "question_id": entry["question_id"], "rule_ids": entry.get("rule_ids") or [],
        "target": entry["target"], "strong": bool(entry.get("strong")), "lane": entry.get("lane"),
        "severity": entry.get("severity"), "n": entry.get("n"), "n_cited": entry.get("n_cited"),
        "locators": locators, "complete": bool(entry.get("complete")), "hosts": entry.get("hosts"),
        "rows_total": entry.get("rows_total") if entry.get("rows_total") is not None else entry.get("row_count"),
        "row_count": entry.get("row_count"), "rows_shown": len(rows),
        "first_seen": entry.get("first_ts"), "last_seen": entry.get("last_ts"),
        **bounded_query(entry.get("query"), MANIFEST_QUERY_CHARS),
        "entities": entities, "attack": entry.get("attack") or [], "benign": entry.get("benign") or [],
        "next_checks": entry.get("next_checks") or [], "notes": entry_notes(entry),
        "rows": [row_view(row) for row in rows],
    }


QUESTION_COVERAGE_NOTE = ("This hunt was run by the question engine: it evaluates no rule over every record, so its "
                          "coverage is recorded per question and source under Question coverage (state, N, U and "
                          "reason for each), not per rule here")


def rule_coverage_stand_in(hunt_manifest: dict) -> dict:
    """What a question hunt's rule coverage says: no rule rows and no per-source gaps (the engine records no rule
    cells), and a note naming where its coverage is."""
    return {"rules": [], "gaps": [], "notes": [{"target": "all sources", "records": 0, "note": QUESTION_COVERAGE_NOTE}]}


def lead_board(repo, hunt_id: str) -> dict:
    """The board as the manifest carries it: at most MANIFEST_ENTRIES entries in rank order (the top of the board,
    and the first entries of each floored tier when the top alone would leave them out), with every total."""
    store = LeadStore(repo.engine)
    top = store.entries(hunt_id, limit=MANIFEST_ENTRIES)
    floor = tier_floor(MANIFEST_ENTRIES)
    # candidates: the top of the board and the head of each floored tier (three bounded reads), in board order
    found = {entry["entry_key"]: entry for entry in top}
    for tier in FLOOR_TIERS if floor else ():
        for entry in store.tier_entries(hunt_id, tier, limit=floor):
            found.setdefault(entry["entry_key"], entry)
    entries = pick_entries(sorted(found.values(), key=lambda entry: entry["sort_key"]), MANIFEST_ENTRIES,
                           tier=lambda entry: sort_tier(entry.get("sort_key")))
    leading = 0                                     # how many of the carried entries are the board's first ones
    for entry, first in zip(entries, top, strict=False):
        if entry["entry_key"] != first["entry_key"]:
            break
        leading += 1
    keys = [entry["entry_key"] for entry in entries]
    rows = store.rows_for(hunt_id, keys, per_entry=MANIFEST_ROWS)
    by_kind = store.entry_counts(hunt_id)
    return {
        "label": LEAD_BOARD_LABEL, "order": LEAD_BOARD_ORDER, "total": sum(by_kind.values()), "by_kind": by_kind,
        "locators": store.locator_count(hunt_id), "shown": len(entries),
        "floor": {"per_tier": floor, "leading": leading,
                  "totals": {name: store.tier_count(hunt_id, tier) for tier, name in FLOOR_TIERS.items()}},
        "limits": {"entries": MANIFEST_ENTRIES, "rows_per_entry": MANIFEST_ROWS,
                   "exemplars_per_row": MANIFEST_EXEMPLARS, "fields_per_exemplar": MANIFEST_EXEMPLAR_FIELDS,
                   "field_chars": MANIFEST_FIELD_CHARS},
        "strong_note": STRONG_NOTE,
        "entries": [entry_view(entry, rows[entry["entry_key"]],
                               locators=store.locator_count(hunt_id, entry["entry_key"])) for entry in entries],
    }


def not_askable_at_orient(orient: dict) -> tuple[list, int]:
    """Orient's list of questions it could not ask (as much as it recorded) and how many there were."""
    if not isinstance(orient, dict):
        return [], 0
    items = orient.get("not_askable_runs")
    if not isinstance(items, list):
        items = orient.get("not_askable") if isinstance(orient.get("not_askable"), list) else []
    total = orient.get("not_askable")
    total = total if isinstance(total, int) and not isinstance(total, bool) else len(items)
    return items[:MANIFEST_NOT_ASKABLE], max(total, len(items))


def _count(value) -> int | None:
    """A count as recorded, or None when the record holds none (a key an earlier run did not write, or no number)."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _tally(value) -> int | None:
    """A tally recorded as a count or as the list of what was counted."""
    return len(value) if isinstance(value, list) else _count(value)


def _text_or_none(value, chars: int) -> str | None:
    return None if value is None or value == "" else clip(value, chars)[0]


# how a source stands after orient, in the order a reader needs them: a source that was not read, one with no
# records in the window (no question was asked on it), one whose count was not recorded, then the sources read
_SOURCE_ORDER = {"not_read": 0, "no_records": 1, "not_recorded": 2, "records": 3}


def orient_sources(orient, *, limit: int | None = None) -> dict:
    """What orient measured on each source, read from its stored record: whether the source could be read, its
    records in the hunt window, the first and last record, the intervals without records and the canary tally.

    The record is read defensively: a key an earlier run did not write is None here (shown as not recorded), and a
    source orient could not read has no record count at all, so it never reads as zero. At most `limit` rows are
    returned (the sources a reader must see first, then those with gaps); the counts are of every source. Host
    names the record also carries are telemetry and are left out."""
    limit = MANIFEST_SOURCES if limit is None else limit
    items = orient.get("sources") if isinstance(orient, dict) else None
    out = {"recorded": isinstance(items, list), "total": 0, "shown": 0, "not_read": 0, "no_records": 0,
           "not_recorded": 0, "with_gaps": 0, "sources": []}
    if not isinstance(items, list):
        return out
    tallies = orient.get("canaries") if isinstance(orient.get("canaries"), dict) else {}
    rows = []
    for item in items:
        if not isinstance(item, dict):
            continue
        target = str(item.get("target") if item.get("target") is not None else "")
        error = _text_or_none(item.get("error"), SOURCE_ERROR_CHARS)
        records = None if error else _count(item.get("records_in_window"))
        state = "not_read" if error else "not_recorded" if records is None else "records" if records else "no_records"
        spans = [[str(pair[0]), str(pair[1])] for pair in item.get("gaps") or []
                 if isinstance(pair, (list, tuple)) and len(pair) == 2] if isinstance(item.get("gaps"), list) else []
        gaps_total = _count(item.get("gaps_total"))
        if state != "records":
            gaps_total, spans = None, []            # intervals are measured only on a source that holds records
        elif spans:
            gaps_total = max(gaps_total or 0, len(spans))
        tally = tallies.get(target) if isinstance(tallies.get(target), dict) else {}
        failed = _count(tally.get("fail_total"))
        unread = _count(tally.get("unread_total"))
        rows.append({
            "target": clip(target, SOURCE_NAME_CHARS)[0], "role": _text_or_none(item.get("role"), 64),
            "state": state, "error": error, "records": records,
            "first": _text_or_none(item.get("first"), 64), "last": _text_or_none(item.get("last"), 64),
            "interval_s": _count(item.get("coverage_interval_s")), "gaps_total": gaps_total,
            "gaps": spans[:MANIFEST_SOURCE_GAPS],
            "canaries": {"passed": _count(tally.get("pass")),
                         "failed": failed if failed is not None else _tally(tally.get("fail")),
                         "unread": unread if unread is not None else _tally(tally.get("unread"))}})
        if state != "records":
            out[state] += 1
        if gaps_total:
            out["with_gaps"] += 1
    rows.sort(key=lambda row: (_SOURCE_ORDER[row["state"]], not row["gaps_total"]))     # stable: recorded order within
    out["total"] = len(rows)
    out["sources"] = rows[:max(0, limit)]
    out["shown"] = len(out["sources"])
    return out


def source_fact(source: dict) -> str:
    """What orient found on one source, as a fact: never a cause (an empty interval is not called an outage)."""
    state = source.get("state")
    if state == "not_read":
        return f"not read at orient: {source.get('error')}"
    if state == "no_records":
        return "0 records in the hunt window; no question was asked on this source"
    if state == "not_recorded":
        return "records in the hunt window: not recorded"
    text = f"{source.get('records'):,} records in the hunt window"
    if source.get("gaps_total"):
        interval = source.get("interval_s")
        text += (f"; no records in {source['gaps_total']} interval(s)"
                 + (f" of {interval} s" if interval else ""))
    return text


def canary_text(source: dict) -> str:
    """A source's canary tally (the checks that a query form finds a record known to be there)."""
    tally = source.get("canaries") or {}
    parts = [f"{tally[name]} {name}" for name in ("passed", "failed", "unread") if tally.get(name) is not None]
    return ", ".join(parts) or "not recorded"


def gap_text(source: dict, show=str) -> str:
    """A source's intervals without records, for a table cell: how many and the spans the record lists. '-' for a
    source with no records to measure; 'not recorded' when the record holds no count. `show` words a time."""
    if source.get("state") != "records":
        return "-"
    total = source.get("gaps_total")
    if total is None:
        return "not recorded"
    spans = source.get("gaps") or []
    if not total or not spans:
        return str(total)
    rest = total - len(spans)
    return (f"{total}: " + "; ".join(f"{show(start)} to {show(end)}" for start, end in spans)
            + (f" ({rest} more)" if rest > 0 else ""))


def sources_summary(sources: dict) -> str:
    """The sources counted by how they stood at orient."""
    parts = [f"{sources.get(key, 0)} {text}" for key, text in (
        ("not_read", "could not be read"), ("no_records", "held no records in the hunt window"),
        ("not_recorded", "with no recorded count"), ("with_gaps", "with intervals without records"))
        if sources.get(key)]
    return ", ".join(parts) or "every source was read and held records in the hunt window"


def deferred_view(run: dict) -> dict:
    return {"question_id": run["question_id"], "rule_ids": run["rule_ids"] or [], "target": run["target"],
            "family": run["family"], "reason": run["reason"], "status": NOT_ASSESSED_YET}


def question_coverage(repo, hunt_id: str) -> dict:
    store = LeadStore(repo.engine)
    totals = store.question_totals(hunt_id)
    runs = store.question_runs(hunt_id, limit=MANIFEST_QUESTION_RUNS)
    orient_audit = repo.latest_audit(hunt_id, ORIENT_ACTION)
    not_askable, not_askable_total = not_askable_at_orient((orient_audit or {}).get("detail") or {})
    undone, deferred = store.not_asked_split(hunt_id, UNDONE_REASON_PREFIXES)
    return {
        # what orient measured on each source: a source with no records in the window is asked no question and
        # so has no question run; it is stated here or nowhere
        "sources": orient_sources((orient_audit or {}).get("detail") or {}),
        # questions this engine does not ask yet (catalog deferrals): not assessed, never a negative, and not a
        # reason the hunt is partial
        "not_assessed_yet": [deferred_view(run) for run in store.deferred_runs(
            hunt_id, UNDONE_REASON_PREFIXES, limit=MANIFEST_NOT_ASKABLE)],
        "not_assessed_yet_total": deferred, "not_assessed_yet_label": NOT_ASSESSED_YET_LABEL,
        "not_asked_undone": undone,
        "meaning": COVERAGE_MEANING, "total": totals["questions"], "states": totals["states"],
        # zeros on positive-only questions, counted apart from the states they ended in: not negatives
        "positive_only_zeros": store.reason_count(hunt_id, "small", POSITIVE_ONLY_PREFIX),
        "families": totals["families"], "shown": len(runs), "stages_not_run": list(STAGES_NOT_RUN),
        "not_run_note": NOT_RUN_NOTE,
        "runs": [{"question_id": run["question_id"], "target": run["target"], "family": run["family"],
                  "rule_ids": run["rule_ids"] or [], "strong": bool(run["strong"]), "state": run["state"],
                  "n": run["n"], "u": run["u"], "reason": run["reason"], "steps": len(run["steps"] or []),
                  "counters": {name: run[name] for name in COUNTER_FIELDS}} for run in runs],
        "not_askable": not_askable, "not_askable_total": not_askable_total,
    }


def network_views(repo, hunt_id: str) -> dict:
    store = LeadStore(repo.engine)
    views = store.views(hunt_id, limit=MANIFEST_VIEWS)
    return {
        "label": VIEWS_LABEL, "total": store.view_count(hunt_id), "shown": len(views),
        "partial_total": store.partial_view_count(hunt_id),
        "views": [{"view_id": view["view_id"], "target": view["target"], "title": view["title"],
                   "partial": bool(view["partial"]), "rows_total": view["rows_total"],
                   "rows_shown": min(len(view["rows"] or []), MANIFEST_VIEW_ROWS),
                   **bounded_query(view["query"], MANIFEST_QUERY_CHARS),
                   "rows": [row_view({**row, "first_ts": row.get("first_ts"), "last_ts": row.get("last_ts")})
                            for row in (view["rows"] or [])[:MANIFEST_VIEW_ROWS]]} for view in views],
    }


def question_cost(repo, hunt_id: str) -> dict:
    totals = LeadStore(repo.engine).question_totals(hunt_id)
    summary = (repo.latest_audit(hunt_id, SUMMARY_ACTION) or {}).get("detail") or {}
    return {"totals": totals["cost"], "by_target": totals["cost_by_target"], "by_family": totals["cost_by_family"],
            "run": summary.get("run") or {}}


def sections(repo, hunt_id: str) -> dict:
    """The manifest sections of a question hunt (JSON-safe)."""
    return plain({"lead_board": lead_board(repo, hunt_id), "question_coverage": question_coverage(repo, hunt_id),
                  "network_views": network_views(repo, hunt_id), "question_cost": question_cost(repo, hunt_id)})


POSITIVE_ONLY_STATE = "small: positive-only zero (not a negative)"


def state_counts(coverage: dict) -> list[tuple[str, int]]:
    """Question runs per state as every renderer lists them, with positive-only zeros counted apart from `small`."""
    states = dict(coverage.get("states") or {})
    zeros = int(coverage.get("positive_only_zeros") or 0)
    if zeros:
        states["small"] = max(0, int(states.get("small", 0)) - zeros)
        if not states["small"]:
            states.pop("small")
    rows = sorted(states.items())
    return rows + ([(POSITIVE_ONLY_STATE, zeros)] if zeros else [])


def non_answer_counts(coverage: dict) -> list[tuple[str, int, str]]:
    """The question runs a reader must not take as negatives, counted from question coverage (the manifest's, or the
    same counts read from the store): (label, runs, the run state the web lists them under or ''). The kinds do not
    overlap. A `not_asked` run is counted as work left undone or as a question this engine does not ask yet, never
    as both: the raw `not_asked` state holds the two together."""
    states = coverage.get("states") or {}

    def count(value) -> int:
        return int(value or 0)

    return [("unresolved", count(states.get("unresolved")), "unresolved"),
            ("not askable on a source", count(states.get("not_askable")), "not_askable"),
            ("broad (unresolved for negatives)", count(states.get("broad")), "broad"),
            ("stream cut at its cap", count(states.get("stream_partial")), "stream_partial"),
            ("not asked: a hunt cap or a stop left them unasked", count(coverage.get("not_asked_undone")), "not_asked"),
            (NOT_ASSESSED_YET, count(coverage.get("not_assessed_yet_total")), ""),
            ("positive-only zeros (not negatives)", count(coverage.get("positive_only_zeros")), "")]


def non_answer_total(coverage: dict) -> int:
    return sum(count for _label, count, _state in non_answer_counts(coverage))


def non_answer_text(coverage: dict) -> str:
    """The runs that are not negatives as one clause for a report: how many of the hunt's question runs, by kind."""
    total = int(coverage.get("total") or 0)
    counts = [(label, count) for label, count, _state in non_answer_counts(coverage) if count]
    if not counts:
        return (f"none of the {total} question run(s) ended unresolved, not askable, broad, cut at a cap, not asked "
                "or not assessed")
    return (f"{sum(count for _label, count in counts)} of {total} question run(s) are not negatives: "
            + ", ".join(f"{label} {count}" for label, count in counts))


def more_text(total: int, shown: int, where: str) -> str:
    """'' when everything is shown, else how many more there are and where."""
    return f"{total - shown} more {where}" if total > shown else ""


def partial_text(head: str, reasons: list[str], coverage: dict) -> str:
    """How a question hunt ended, as one sentence: its recorded reasons (already plain words) or, when complete,
    that every question asked was answered within its budget."""
    if reasons and head != "Completed within scope":
        return f"{head}: " + "; ".join(reasons) + ". Question coverage lists every question by state."
    return (f"{head}: {coverage.get('total', 0)} question run(s) ended within their budgets; broad questions "
            "(unresolved for negatives) and questions not askable on a source are listed under Question coverage.")


def outcome_text(board: dict) -> str:
    """The outcome sentence of a question hunt (it has no findings: its hits are lead entries)."""
    total = int(board.get("total") or 0)
    if not total:
        return ("The question engine kept no lead entry from the questions it asked, listed under Question coverage. "
                "That does not mean nothing is there.")
    kinds = ", ".join(f"{count} {KIND_LABELS.get(kind, kind)}" for kind, count in sorted((board.get("by_kind") or
                                                                                         {}).items()))
    return (f"The question engine kept {total} lead entr{'y' if total == 1 else 'ies'} ({kinds}) for review, ranked "
            "on the lead board. They are leads to investigate, not judged findings.")
