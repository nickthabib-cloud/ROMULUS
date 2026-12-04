"""The refinement ladder: how one question is asked on one source, from a count to an answer an analyst can read.

1. **Count.** N = window AND class AND ask; U = the class records the ask cannot judge (a field it needs is missing
   or was not indexed). A zero is a negative only when N and U are both zero and the response was clean; a zero
   with unjudgeable records is `unresolved`.
2. **Small.** N within the fetch ceiling: every record is fetched and cited (`small`).
3. **Probe.** One stack page of budget-plus-one rows on the question's stack key. Selected rows (by the view's row
   measure and threshold, and the question's row condition) whose records fit the fetch ceiling are fetched
   (`stack_selected`). A judgment view, whose key and measure are the rule's own, keeps its 1 to 200 selected rows as
   the answer (`rows_judged`): each row re-counts to its count by its own query and keeps a few exemplars. A
   judgment view whose stack is larger than one page is read page by page within the refinement budget.
4. **Refine**, in order, probing again after each step: each coarser key; the view's threshold doubled; excluding
   the values seen in the source's own history before the window (only when there is such history); restricting to
   values seen on few hosts. The first step that brings the answer within the fetch ceiling ends the ladder
   (`refined:<step>`).
5. **Still too broad.** A strong question (one whose rule can raise a high or urgent finding) is never set aside: its
   narrow matches are streamed up to the stream ceiling, refined records first (`stream_complete` or
   `stream_partial`, with what was not reached). A strong judgment view answers with its rows instead: the rows are
   bounded however many records stand behind them, and each row's query holds every record the rule reads for that
   group. A lead question becomes a visible `broad` entry: its count, its largest rows as counts and its query.

A rule that sums its measure over several sources (sensors, index families) is asked on each at its threshold
divided by the number of sources (a union reaching the threshold reaches that share in one source), and the keys
selected on one source are completed with their rows from every other source.
"""
from __future__ import annotations

import itertools
import json
import logging
from dataclasses import dataclass, field, replace
from datetime import datetime

from romulus.questions import budget
from romulus.questions.catalog import Question, Variant, eval_row
from romulus.questions.entries import (
    EXEMPLAR_FIELD_CHARS,
    EXEMPLAR_FIELDS,
    Exemplar,
    LeadEntry,
    LeadRow,
    Locator,
    QuestionRun,
)
from romulus.questions.guard import GuardError, validate_query
from romulus.questions.reader import (
    AND,
    OR,
    Acct,
    NotAskable,
    Reader,
    Unresolved,
    agg_time,
    date_format,
    parse_time,
    row_query,
    window_clause,
)

log = logging.getLogger(__name__)

STRONG_NOTE = "a high or urgent finding needs the rule's judge, which this engine does not run yet"
# The reason a positive-only question's zero carries: its rule cannot prove an absence (a text or list match, or a rule
# that does not assure negatives), so no match is not a negative.
POSITIVE_ONLY_REASON = "positive-only: a zero is not a negative"
ROW_FETCH_CHUNK = 100                   # row queries one record fetch ORs together
ROW_QUERY_CHARS = 2_000                 # a members query longer than this is kept once, on the entry, not per row
# what an answer says about the rows that carry no query of their own; both stop being true when rows from another
# source make the entry the whole question again
NOTE_ROW_RECOUNT = "a row re-counts with the entry's query and the row's key values"
NOTE_SELECTED_ONLY = ("the entry's query is the whole question; its members are the selected rows only, "
                      "so the rows carry no query of their own")
NOTE_WHOLE_AGAIN = ("the entry's query is the whole question on this source; a row without a query of its own was "
                    "counted inside the selection the answer made")
ANSWER_STATES = ("small", "stack_selected", "refined:coarser_keys", "refined:min_count", "refined:exclude_known",
                 "refined:fleet_rarity", "rows_judged", "stream_complete", "stream_partial", "broad")
LOCATOR_PAGE = 1_000
TRUNCATED = " [truncated]"

# Field names that name an entity a pivot can seed from, by kind.
ENTITY_FIELDS = {
    "source.ip": "ip", "destination.ip": "ip", "client.ip": "ip", "server.ip": "ip", "host.ip": "ip",
    "id.orig_h": "ip", "id.resp_h": "ip", "src_addr": "ip", "dst_addr": "ip",
    "destination.port": "port", "id.resp_p": "port", "dst_port": "port",
    "host.name": "host", "Hostname": "host", "Hostname.keyword": "host", "agent.name": "host",
    "observer.name": "host", "Computer": "host",
    "user.name": "user", "source.user.name": "user", "winlog.event_data.TargetUserName": "user",
    "process.executable": "process", "process.name": "process", "Image": "process", "Image.keyword": "process",
    "file.path": "file", "file.name": "file",
    "dns.question.name": "domain", "url.domain": "domain", "tls.client.server_name": "domain",
    "tls.server.subject": "domain", "query": "domain", "server_name": "domain",
    "url.original": "url", "url.full": "url",
    "suricata.eve.alert.signature": "signature", "suricata.alert.signature": "signature",
    "rule.name": "signature", "alert.signature": "signature", "note": "signature",
    "suricata.eve.alert.signature_id": "signature", "suricata.alert.signature_id": "signature",
}
ENTITY_VALUES = 20


def entity_kind(name: str) -> str | None:
    kind = ENTITY_FIELDS.get(name) or ENTITY_FIELDS.get(name.removesuffix(".keyword"))
    if kind:
        return kind
    low = name.lower()
    if low.endswith((".ip", "_ip", "_addr")):
        return "ip"
    if "hash" in low or low.endswith((".md5", ".sha1", ".sha256")):
        return "hash"
    if low.endswith((".domain", ".hostname")):
        return "domain"
    return None


def get_path(source, path: str):
    """A dotted field from a record's _source, whether it is held flat ("a.b") or nested ({"a": {"b": ...}})."""
    if not isinstance(source, dict):
        return None
    if path in source:
        return source[path]
    parts = path.split(".")
    for i in range(1, len(parts)):
        head = ".".join(parts[:i])
        if head in source:
            node = source[head]
            rest = ".".join(parts[i:])
            if isinstance(node, dict):
                found = get_path(node, rest)
                if found is not None:
                    return found
            elif isinstance(node, list):
                vals = [get_path(x, rest) for x in node if isinstance(x, dict)]
                vals = [x for x in vals if x is not None]
                if vals:
                    return vals if len(vals) > 1 else vals[0]
    return None


def _values(v) -> list:
    """A field's scalar values, in order. A field under a list of objects that itself holds a list (a session's
    certificates, each with several names) arrives as lists inside a list: they are flattened, so every value is one
    scalar that can be a row key. An object is not a value and is left out."""
    if v is None or isinstance(v, dict):
        return []
    if not isinstance(v, list):
        return [v]
    out: list = []
    for x in v:
        out.extend(_values(x))
    return out


def bounded_text(value) -> str:
    text = ", ".join(str(x) for x in _values(value)) if isinstance(value, list) else str(value)
    if len(text) > EXEMPLAR_FIELD_CHARS:
        return text[:EXEMPLAR_FIELD_CHARS - len(TRUNCATED)] + TRUNCATED
    return text


def exemplar(hit: dict, fields, contract) -> Exemplar:
    src = hit.get("_source") or {}
    out: dict[str, str] = {}
    for f in fields:
        if len(out) >= EXEMPLAR_FIELDS:
            break
        v = get_path(src, f)
        if v is None or v == []:
            continue
        out[f] = bounded_text(v)
    return Exemplar(index=str(hit.get("_index")), doc_id=str(hit.get("_id")),
                    ts=parse_time(get_path(src, contract.time_field), contract), fields=out)


@dataclass
class Part:
    """One question variant asked on one group of sources that share a time field."""
    question: Question
    variant: Variant
    target: str                         # the sources, comma-joined
    contract: object                    # the first source's contract (time field and its form)
    host_field: str | None = None       # aggregatable host field of these sources, or None
    parts: int = 1                      # the question's askable parts in this hunt (the rule's union)
    history: tuple[datetime, datetime] | None = None   # the sources' own records before the window
    fleet_hosts: int | None = None
    no_values: frozenset = frozenset()  # fields without values in the window on these sources
    fields: tuple[str, ...] = ()        # fields fetched with every record (exemplars, rows)
    positive_only: bool = False         # the rule cannot prove an absence: a zero is never a negative
    count_u: bool = True                # count the unjudgeable records (a mention or list lookup does not)

    @property
    def run_id(self) -> str:
        return f"{self.question.id}/{self.variant.name}"


@dataclass
class Outcome:
    part: Part
    acct: Acct = field(default_factory=Acct)
    state: str | None = None
    n: int | None = None
    u: int | None = None
    reason: str | None = None
    steps: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    kind: str | None = None             # the entry kind when the answer carries one
    rows: list[LeadRow] = field(default_factory=list)
    rows_total: int | None = None
    hits: list[dict] = field(default_factory=list)      # cited records, bounded by the stream ceiling
    complete: bool = True
    selected_keys: list[tuple] = field(default_factory=list)
    query: dict | None = None
    refine_rows: int = 0                # stack rows read while refining or paging
    entry_kind: str | None = None       # the entry's kind when it is not the answer's (a mention)
    title: str | None = None            # the entry's claim when it is not the rule's title
    extra_entities: dict = field(default_factory=dict)
    answer_n: int | None = None         # members of the answer (documents), when not every match is a member
    members_query: dict | None = None   # the query of the answer's members, when they are a selection of rows
    declared_no_u: bool = False         # the variant declares no required field: U is not counted
    not_reproduced: int = 0             # selected rows whose own query did not re-count to their count


@dataclass
class Probe:
    rows: list | None                   # (values, doc_count, measure) rows; None when a budget cut the read
    fits: bool | None                   # None: the paging budget ended the read
    total_rows: int = 0
    paged: bool = False                 # read past one page: `rows` then holds only the rows that can be selected

    @property
    def whole(self) -> int | None:
        """The number of rows of the whole stack when `rows` is all of it, else None."""
        return len(self.rows) if self.rows is not None and self.fits and not self.paged else None


class Ladder:
    def __init__(self, reader: Reader, hunt_budget: budget.HuntBudget, window_start: datetime,
                 window_end: datetime):
        self.reader = reader
        self.budget = hunt_budget
        self.start = window_start
        self.end = window_end

    # ---- one question over its parts ---------------------------------------------------------------------------
    def run_question(self, parts: list[Part]) -> list[Outcome]:
        outcomes = [self.ask(p) for p in parts]
        q = parts[0].question if parts else None
        if q is not None and q.judgment and len(parts) > 1:
            self.complete_rows(outcomes)
        return outcomes

    @staticmethod
    def _fault(o: Outcome, e: Exception) -> None:
        # a fault ends this question only; its type is recorded, never a message that could hold record values
        log.error("question %s failed: %s", o.part.run_id, type(e).__name__)
        Ladder._fail(o, "unresolved", f"engine error: {type(e).__name__}")

    def ask(self, part: Part) -> Outcome:
        o = Outcome(part)
        try:
            self._ladder(part, o)
        except NotAskable as e:
            if o.n:
                # records matched and a later request was refused: the matches are not listed, which is not an answer
                self._fail(o, "unresolved", f"{o.n} records matched, but a later request could not be asked on this "
                                            f"source: {e}"[:300])
            else:
                self._fail(o, "not_askable", str(e))
        except Unresolved as e:
            self._fail(o, "unresolved", str(e))
        except GuardError as e:
            self._fail(o, "unresolved", f"refused by the request guard: {e}")
        except Exception as e:  # noqa: BLE001 - a fault ends this question only
            self._fault(o, e)
        return o

    @staticmethod
    def _fail(o: Outcome, state: str, reason: str) -> None:
        o.state, o.reason = state, reason
        o.kind, o.rows, o.hits, o.rows_total, o.selected_keys = None, [], [], None, []

    # ---- helpers -----------------------------------------------------------------------------------------------
    def _base(self, p: Part) -> dict:
        return AND(window_clause(p.contract, self.start, self.end), p.variant.cls, p.variant.ask)

    def _threshold(self, p: Part, o: Outcome) -> int | None:
        q = p.question
        if q.kind != "view":
            return None
        mc = budget.share_threshold(q.min_count, p.parts)
        if q.measure_of(p.variant)[0] == "distinct":
            mc = budget.distinct_threshold(mc)
        if mc != q.min_count:
            o.steps.append({"step": "threshold", "rule_threshold": q.min_count, "sources": p.parts,
                            "asked_at": mc})
        return mc

    def _unjudgeable(self, p: Part, o: Outcome) -> int | None:
        """Class records the ask did not match that miss a field it needs, or whose value was not indexed. A
        variant that declares no required field (its ask's alternatives each need different fields) is not counted:
        records lacking them are outside the rule's records, and U stays unknown, never zero."""
        v = p.variant
        W = window_clause(p.contract, self.start, self.end)
        if v.required_fields is not None and not v.required_fields:
            o.declared_no_u = True
            o.steps.append({"step": "unjudgeable", "note": "not counted: the question declares no field every "
                                                           "record of its class needs"})
            return None
        if v.required_fields:
            req = list(v.required_fields)
            miss = OR(*[{"bool": {"must_not": [{"exists": {"field": f}}]}} for f in req],
                      {"terms": {"_ignored": req}})
        else:
            fields = set()
            if v.ask is not None:
                validate_query(v.ask, fields)
            fields = sorted(f for f in fields if not f.startswith("_"))
            if not fields:
                return 0
            miss = OR(AND(*[{"bool": {"must_not": [{"exists": {"field": f}}]}} for f in fields]),
                      {"terms": {"_ignored": fields}})
        uq = AND(W, v.cls, miss, not_=[v.ask] if v.ask is not None else None)
        try:
            return self.reader.count(o.acct, p.target, uq)
        except NotAskable:
            o.notes.append("the unjudgeable count could not be asked on this source")
            return None

    def _row_aggs(self, p: Part) -> dict:
        tf = p.contract.time_field
        aggs = {"first": {"min": {"field": tf, **date_format(p.contract)}},
                "last": {"max": {"field": tf, **date_format(p.contract)}}}
        if p.host_field:
            aggs["hosts"] = {"terms": {"field": p.host_field, "size": budget.ROW_HOSTS}}
            aggs["hosts_n"] = {"cardinality": {"field": p.host_field, "precision_threshold": budget.DISTINCT_PRECISION}}
        return aggs

    def _fetch(self, o: Outcome, query: dict, limit: int, *, stream: bool = False) -> tuple[list[dict], int | None]:
        p = o.part
        return self.reader.fetch(o.acct, p.contract, p.target, query, limit, list(p.fields), stream=stream)

    def _fetch_small(self, o: Outcome, query: dict) -> list[dict]:
        room = self.budget.fetch_room()
        if room <= 0:
            raise Unresolved("hunt cap reached: records fetched")
        lim = min(budget.FETCH_CEILING - o.acct.records_fetched, room)
        if lim <= 0:
            raise Unresolved("fetch ceiling reached")
        hits, total = self._fetch(o, query, lim)
        if total is not None and total > len(hits):
            if lim < budget.FETCH_CEILING:
                raise Unresolved("hunt cap reached: records fetched")
            o.notes.append(f"fetch total {total} over the fetch ceiling; {len(hits)} fetched")
        return hits

    # ---- rows from fetched records ------------------------------------------------------------------------------
    def rows_from_hits(self, p: Part, hits: list[dict], keys, query: dict, exact: bool = True) -> tuple[list, int]:
        """Rows by `keys` over records already fetched (a record with list values counts in each combination, as a
        composite stack counts it). Returns (rows cut at the row limit, rows before the cut)."""
        groups: dict[tuple, dict] = {}
        per = budget.EXEMPLARS
        for h in hits:
            src = h.get("_source") or {}
            # a record counts once per distinct value of a key, as a stack counts it
            choices = [(list(dict.fromkeys(_values(get_path(src, f)))) or [None])[:8] for f in keys]
            ts = parse_time(get_path(src, p.contract.time_field), p.contract)
            host_vals = _values(get_path(src, p.host_field)) if p.host_field else []
            for combo in itertools.product(*choices):
                g = groups.setdefault(combo, {"count": 0, "first": None, "last": None, "hosts": [], "ex": []})
                g["count"] += 1
                if ts is not None:
                    g["first"] = ts if g["first"] is None or ts < g["first"] else g["first"]
                    g["last"] = ts if g["last"] is None or ts > g["last"] else g["last"]
                for hv in host_vals:
                    if len(g["hosts"]) < budget.ROW_HOSTS and str(hv) not in g["hosts"]:
                        g["hosts"].append(str(hv))
                if len(g["ex"]) < per:
                    g["ex"].append(exemplar(h, p.fields, p.contract))
        order = sorted(groups.items(), key=lambda kv: (-kv[1]["count"], tuple(str(x) for x in kv[0])))
        rows = []
        for vals, g in order[:budget.ROW_ANSWER]:
            rows.append(LeadRow(key=dict(zip(keys, vals)), count=g["count"], hosts=tuple(g["hosts"]),
                                hosts_total=len(g["hosts"]) if len(g["hosts"]) < budget.ROW_HOSTS else None,
                                first_ts=g["first"], last_ts=g["last"],
                                query=AND(query, row_query(keys, vals)) if exact else None,
                                exemplars=tuple(g["ex"])))
        return rows, len(groups)

    # ---- probes ---------------------------------------------------------------------------------------------------
    def probe(self, o: Outcome, query: dict, keys, refine: bool, measure=None, *, page_all: bool = False,
              keep_at: int | None = None) -> Probe:
        """One page of the stack (rows, and whether the stack fits the row budget). With `page_all` (a judgment
        view), a stack larger than one page is read on, page by page, within the refinement budget; only rows whose
        measure reaches `keep_at` are kept from the later pages."""
        p = o.part
        size = min(budget.PROBE_PAGE, self.budget.rows_room())
        if refine:
            size = min(size, budget.REFINE_ROWS - o.refine_rows)
        if size <= 0:
            return Probe(None, None)
        rows, after = self.reader.composite(o.acct, p.target, query, keys, size, measure)
        if refine:
            o.refine_rows += len(rows)
        if size < budget.PROBE_PAGE and len(rows) >= size:
            return Probe(rows, None, len(rows))
        if len(rows) <= budget.PROBE_FIT:
            return Probe(rows, True, len(rows))
        if not page_all:
            return Probe(rows, False, len(rows))
        # read on: keep the rows that can be selected; the rest are counted only
        kept = [r for r in rows if keep_at is None or (r[2] if r[2] is not None else r[1]) >= keep_at]
        total = len(rows)
        while after is not None:
            room = min(budget.PROBE_PAGE, self.budget.rows_room(), budget.REFINE_ROWS - o.refine_rows)
            if room <= 0:
                o.steps.append({"step": "probe:paged", "rows": total, "kept": len(kept), "budget": "spent"})
                return Probe(kept, None, total, paged=True)
            page, after = self.reader.composite(o.acct, p.target, query, keys, room, measure, after)
            o.refine_rows += len(page)
            total += len(page)
            kept.extend(r for r in page if keep_at is None or (r[2] if r[2] is not None else r[1]) >= keep_at)
            if len(kept) > budget.PROBE_FIT:
                o.steps.append({"step": "probe:paged", "rows": total, "kept": len(kept), "result": "too many rows"})
                return Probe(kept, False, total, paged=True)
            if len(page) < room:
                break
        o.steps.append({"step": "probe:paged", "rows": total, "kept": len(kept)})
        return Probe(kept, True, total, paged=True)

    @staticmethod
    def select(rows, keys, rs, min_count):
        """Rows whose measure reaches min_count and that the row condition keeps; S = their summed doc_count."""
        chosen, S = [], 0
        for vals, dc, m in rows:
            mv = dc if m is None else m
            if min_count is not None and mv < min_count:
                continue
            if rs is not None and eval_row(rs, dict(zip(keys, vals))) is False:
                continue
            chosen.append((vals, dc, m))
            S += dc
        return chosen, S

    @staticmethod
    def judgeable(chosen, keys, rs):
        """Rows that may be the rule's own groups: every key value present, and the row condition true."""
        out = []
        for vals, dc, m in chosen:
            if any(x is None for x in vals):
                continue
            if rs is not None and eval_row(rs, dict(zip(keys, vals))) is not True:
                continue
            out.append((vals, dc, m))
        return out

    def judgment_rows(self, o: Outcome, query: dict, keys, chosen, measure, exemplars: bool = True) -> list[LeadRow]:
        """The selected rows as answer rows. Each row's own query must re-count to its count, else it is not an
        answer; up to `exemplars_per_row` records per row (earliest first, within the fetch ceiling) are kept."""
        p = o.part
        per = budget.exemplars_per_row(len(chosen)) if exemplars else 0
        approx = measure is not None and measure[0] == "distinct"
        not_reproduced = short = 0
        out = []
        for vals, dc, m in chosen:
            rq = AND(query, row_query(keys, vals))
            r = self.reader.search(o.acct, p.target, rq, self._row_aggs(p))
            n = r["hits"]["total"]["value"]
            if n != dc:
                not_reproduced += 1
                continue
            row = self._row(p, r, keys, vals, dc, rq)
            ex: tuple = ()
            if per:
                room = min(self.budget.fetch_room(), budget.FETCH_CEILING - o.acct.records_fetched)
                hits = []
                if room > 0:
                    hits, _ = self._fetch(o, rq, min(per, room))
                    o.hits.extend(hits)
                    ex = tuple(exemplar(h, p.fields, p.contract) for h in hits)
                if len(hits) < min(per, dc):
                    short += 1
            if measure is not None and measure[0] != "count":
                row = replace(row, measure={"type": measure[0], "field": measure[1], "value": m,
                                            "approximate": approx})
            out.append(replace(row, exemplars=ex))
        if short:
            o.notes.append(f"{short} rows kept fewer exemplars than planned (fetch ceiling)")
        if not_reproduced:
            o.not_reproduced += not_reproduced
            o.notes.append(f"{not_reproduced} selected rows did not re-count by their own query: not answers")
        return out

    def _row(self, p: Part, r: dict, keys, vals, count: int, rq: dict) -> LeadRow:
        aggs = r.get("aggregations") or {}
        hosts = tuple(str(b.get("key")) for b in (aggs.get("hosts") or {}).get("buckets", []))
        hosts_total = (aggs.get("hosts_n") or {}).get("value")
        return LeadRow(key=dict(zip(keys, vals)), count=count, hosts=hosts,
                       hosts_total=int(hosts_total) if isinstance(hosts_total, (int, float)) else None,
                       first_ts=agg_time(aggs.get("first"), p.contract), last_ts=agg_time(aggs.get("last"),
                                                                                           p.contract),
                       query=rq)

    def fetch_answer(self, o: Outcome, query: dict, keys, chosen, whole: int | None) -> list[dict]:
        """The records of the chosen rows. Only when every row of the whole stack is chosen (`whole` is the stack's
        row count) is that all of `query`; otherwise the chosen rows' own queries are fetched, a chunk at a time,
        within the fetch ceiling."""
        if not chosen:
            return []
        # the query that reproduces the answer's members: the query asked here (the whole question, or a narrowed
        # one) when every row is chosen, else that query and the chosen rows; None past one chunk of rows
        o.members_query = None
        if whole is not None and len(chosen) == whole:
            o.members_query = query
            hits = self._fetch_small(o, query)
        else:
            if len(chosen) <= ROW_FETCH_CHUNK:
                o.members_query = AND(query, OR(*[row_query(keys, v) for v, _, _ in chosen]))
            hits, seen = [], set()
            for i in range(0, len(chosen), ROW_FETCH_CHUNK):
                part = chosen[i:i + ROW_FETCH_CHUNK]
                for h in self._fetch_small(o, AND(query, OR(*[row_query(keys, v) for v, _, _ in part]))):
                    k = (h.get("_index"), h.get("_id"))
                    if k not in seen:
                        seen.add(k)
                        hits.append(h)
        S = sum(dc for _, dc, _ in chosen)
        if len(hits) != S:
            o.notes.append(f"selected-row fetch returned {len(hits)} records for {S} row members")
        return hits

    def _row_records(self, o: Outcome, query: dict, keys, rows, limit: int) -> list[dict]:
        """Records of the given rows, in row order, as a stream (at most `limit`)."""
        p = o.part
        out, seen = [], set()
        for i in range(0, len(rows), ROW_FETCH_CHUNK):
            room = limit - len(out)
            if room <= 0:
                break
            q = AND(query, OR(*[row_query(keys, v) for v, _, _ in rows[i:i + ROW_FETCH_CHUNK]]))
            hits, _ = self.reader.fetch(o.acct, p.contract, p.target, q, room, list(p.fields), stream=True)
            for h in hits:
                k = (h.get("_index"), h.get("_id"))
                if k not in seen:
                    seen.add(k)
                    out.append(h)
        return out

    # ---- the ladder ---------------------------------------------------------------------------------------------
    def _ladder(self, p: Part, o: Outcome) -> None:
        q, v = p.question, p.variant
        base = self._base(p)
        o.query = base
        view = q.kind == "view"
        measure = q.measure_of(v) if view else None
        judgment = bool(view and q.judgment)
        strong = q.strong
        mc = self._threshold(p, o)
        rs = v.row_select
        keys = list(v.stack_key)

        N = self.reader.count(o.acct, p.target, base)
        o.n = N
        o.u = None
        if p.count_u:
            try:
                o.u = self._unjudgeable(p, o)
            except (Unresolved, GuardError) as e:
                if N == 0:
                    raise           # a zero needs U: without it the question has no answer
                o.notes.append(f"the records the ask cannot judge were not counted ({e}); the matches are listed")
        if p.positive_only:
            o.steps.append({"step": "positive_only", "note": POSITIVE_ONLY_REASON})
            if N == 0:
                o.state, o.reason = "small", POSITIVE_ONLY_REASON
                return
        if N == 0:
            if o.u is None and o.declared_no_u:
                o.state = "small"           # no match; not a negative, since U is unknown
                return
            if o.u is None or o.u > 0:
                o.state = "unresolved"
                o.reason = ("no record matched, but the records the ask cannot judge were not counted"
                            if o.u is None else f"no record matched, but {o.u} records of the class lack a field "
                                                f"the question needs or were not indexed")
            else:
                o.state = "small"
            return

        if N <= budget.FETCH_CEILING:
            hits = self._fetch_small(o, base)
            if len(hits) != N:
                o.notes.append(f"small fetch returned {len(hits)} of {N}")
            o.hits = hits
            o.rows, total = self.rows_from_hits(p, hits, keys, base)
            o.rows_total = total if total > len(o.rows) else None
            o.state, o.kind = "small", "answer"
            return

        if strong and judgment:
            self._strong_rows(p, o, base, keys, N, measure, mc, rs)
            return

        if strong and N <= budget.STREAM_CEILING:
            self._stream(o, base, N, [], "time (all narrow matches fit the stream)")
            return

        self._refine(p, o, base, keys, N, measure, judgment, strong, mc, rs)

    def _strong_rows(self, p, o, base, keys, N, measure, mc, rs) -> None:
        """A strong judgment view's answer: its rows, the rule's own groups at its threshold, bounded however many
        records stand behind them. When more rows qualify than one answer holds, or the stack is larger than the
        paging read, the top rows by measure are kept as the answer's rows (marked incomplete) and the narrow matches
        are streamed as well, those rows' records first: a strong question is never set aside."""
        pr = self.probe(o, base, keys, False, measure, page_all=True, keep_at=mc)
        o.steps.append({"step": "probe:rows", "N": o.n, "rows": pr.total_rows, "fits": pr.fits})
        if pr.rows is None:
            self._stream(o, base, N, [], "time (the stack could not be read)")
            return
        chosen, S = self.select(pr.rows, keys, rs, mc)
        ok = self.judgeable(chosen, keys, rs)
        o.steps[-1].update({"rows_selected": len(chosen), "S": S})
        if pr.fits and not ok:
            # every group the rule could judge is below its threshold on this source
            o.state = "stack_selected"
            return
        if pr.fits and len(ok) <= budget.ROW_ANSWER:
            rows = self.judgment_rows(o, base, keys, ok, measure, exemplars=True)
            if not o.not_reproduced:
                o.rows = rows
                o.selected_keys = [tuple(r.key[k] for k in keys) for r in rows]
                o.state, o.kind, o.complete = "rows_judged", "rows", False
                o.notes.append(STRONG_NOTE)
                return
            # a group the rule could raise would leave the answer: stream the narrow matches instead
            o.notes.append("a selected row did not re-count by its own query: the narrow matches are streamed")
            self._stream(o, base, N, [], "time (a selected row did not re-count)")
            return
        def measure_of(r):
            return r[2] if r[2] is not None else r[1]
        top = sorted(ok, key=lambda r: (-measure_of(r), str(r[0])))[:budget.ROW_ANSWER]
        rows = self.judgment_rows(o, base, keys, top, measure, exemplars=True)
        lim = min(budget.STREAM_CEILING, self.budget.stream_room())
        first = self._row_records(o, base, keys, top, lim) if lim > 0 else []
        o.rows = rows
        o.selected_keys = [tuple(r.key[k] for k in keys) for r in rows]
        o.rows_total = len(ok) if pr.fits is not None else None
        o.notes.append("more rows reach the rule's threshold than one answer holds" if pr.fits is not None else
                       "the stack is larger than the paging read: rows past it were not judged")
        o.notes.append("the answer's rows are the top rows by the rule's measure; their records are streamed first")
        self._stream(o, base, N, first, "the top rows by measure, then time", keep_rows=True)

    def _refine(self, p, o, base, keys, N, measure, judgment, strong, mc, rs) -> None:
        v = p.variant
        last: dict = {"rows": None, "query": base, "keys": keys, "fits": None, "total": 0}
        own: dict = {}          # the whole question stacked by its own key, when that stack fit one page
        fit_pages: list = []

        def finish(state: str, hits: list[dict]):
            if strong:
                self._stream(o, base, N, hits, state)
                return
            o.state = state
            if not hits:
                return          # the selection is empty: nothing to list
            o.hits = hits
            o.answer_n = len(hits)
            if o.members_query is not None:
                # the entry's query and each row's query re-count to the members, not to the whole question
                # a long members query (many selected rows, many known values) is kept once, on the entry
                o.query = o.members_query
                exact = len(json.dumps(o.query, default=str)) <= ROW_QUERY_CHARS
                if not exact:
                    o.notes.append(NOTE_ROW_RECOUNT)
                o.rows, total = self.rows_from_hits(p, hits, keys, o.query, exact=exact)
            else:
                o.notes.append(NOTE_SELECTED_ONLY)
                o.rows, total = self.rows_from_hits(p, hits, keys, base, exact=False)
            o.rows_total = total if total > len(o.rows) else None
            o.state, o.kind = state, "answer"

        def attempt(step: str, query: dict, ks, refine: bool, n=None, empty_ends=True):
            first = step == "probe"
            pr = self.probe(o, query, ks, refine, measure, page_all=judgment and first, keep_at=mc)
            rec = {"step": step, "N": n, "rows": pr.total_rows if pr.rows is not None else None, "fits": pr.fits}
            o.steps.append(rec)
            if pr.rows is None or pr.fits is None:
                rec["budget"] = "spent"
                return "budget", None
            last.update(rows=pr.rows, query=query, keys=ks, fits=pr.fits, total=pr.total_rows)
            if not pr.fits:
                return "over", None
            if first:
                own.update(last)
            chosen, S = self.select(pr.rows, ks, rs, mc)
            rec["S"], rec["rows_selected"] = S, len(chosen)
            if first or step.startswith("coarser_keys"):
                fit_pages.append((query, ks, pr.rows, pr.whole))
            ok = self.judgeable(chosen, ks, rs) if judgment and first else []
            if 0 < len(ok) <= budget.ROW_ANSWER and S > budget.FETCH_CEILING and not strong:
                rows = self.judgment_rows(o, query, ks, ok, measure, exemplars=True)
                if rows:
                    o.rows = rows
                    o.selected_keys = [tuple(r.key[k] for k in ks) for r in rows]
                    return "rows", None
            if S > budget.FETCH_CEILING or (S == 0 and not empty_ends):
                return "over", None
            hits = self.fetch_answer(o, query, ks, chosen, pr.whole)
            if judgment and first and ok and not strong:
                o.selected_keys = [tuple(vals) for vals, _, _ in ok]
            return "done", hits

        st, hits = attempt("probe", base, keys, False, N)
        if st == "done":
            finish("stack_selected", hits)
            return
        if st == "rows":
            o.state, o.kind, o.complete = "rows_judged", "rows", False
            return

        state = {"narrowed": base}

        def coarser(i, ck):
            missing = [f for f in ck if f in p.no_values]
            if missing:
                return "skip", "a coarser key field has no values in the window"
            return attempt(f"coarser_keys[{i}]", base, list(ck), True, N)

        def doubling():
            if not fit_pages:
                o.steps.append({"step": "min_count", "skipped": "no probe page within the row budget"})
                return "over", None
            query, ks, rows, whole = fit_pages[0]
            m = mc
            for _ in range(budget.MAX_DOUBLINGS):
                m *= 2
                chosen, S = self.select(rows, ks, rs, m)
                if not chosen:
                    o.steps.append({"step": "min_count", "min_count": m, "S": 0, "result": "selection emptied"})
                    return "over", None
                if S <= budget.FETCH_CEILING:
                    o.steps.append({"step": "min_count", "min_count": m, "S": S, "rows_selected": len(chosen)})
                    return "done", self.fetch_answer(o, query, ks, chosen, whole)
            return "over", None

        def history():
            hk = list(v.history_key)
            if any(f in p.no_values for f in hk):
                return "skip", "a history key field has no values in the window"
            hs, he = p.history
            H = AND(window_clause(p.contract, hs, he), v.cls, v.ask)
            pr = self.probe(o, H, hk, True)
            rec = {"step": "exclude_known:history", "rows": pr.total_rows if pr.rows is not None else None,
                   "fits": pr.fits}
            o.steps.append(rec)
            if pr.fits is None:
                return "budget", None
            if not pr.fits:
                rec["skipped"] = "history does not fit one page"
                return "over", None
            known = [vals for vals, _, _ in pr.rows if all(x is not None for x in vals)]
            rec["known_values"] = len(known)
            if not known:
                rec["skipped"] = "no known values"
                return "over", None
            excl = ([{"terms": {hk[0]: [vals[0] for vals in known]}}] if len(hk) == 1
                    else [row_query(hk, vals) for vals in known])
            narrowed = AND(base, not_=excl)
            n2 = self.reader.count(o.acct, p.target, narrowed)
            state["narrowed"] = narrowed
            return attempt("exclude_known", narrowed, keys, True, n2, empty_ends=False)

        def rarity():
            rk = list(v.rarity_key)
            hf = p.host_field
            if hf is None:
                return "skip", "no aggregatable host field on this source"
            if any(f in p.no_values for f in rk):
                return "skip", "a rarity key field has no values in the window"
            pr = self.probe(o, base, rk + [hf], True)
            rec = {"step": "fleet_rarity:cross", "rows": pr.total_rows if pr.rows is not None else None,
                   "fits": pr.fits}
            o.steps.append(rec)
            if pr.fits is None:
                return "budget", None
            if not pr.fits:
                rec["skipped"] = "cross does not fit one page"
                return "over", None
            hosts: dict[tuple, set] = {}
            for vals, _, _ in pr.rows:
                hosts.setdefault(vals[:-1], set()).add(vals[-1])
            fleet = len({h for hs in hosts.values() for h in hs})
            limit = 1 if fleet <= budget.SMALL_FLEET else budget.RARE_HOSTS
            rare = [k for k, hs in hosts.items() if len(hs) <= limit]
            rec["values"], rec["rare_values"] = len(hosts), len(rare)
            if not rare:
                rec["skipped"] = "no rare values"
                return "over", None
            if len(rk) == 1 and all(k[0] is not None for k in rare):
                filt = {"terms": {rk[0]: [k[0] for k in rare]}}
            else:
                filt = OR(*[row_query(rk, k) for k in rare])
            q3 = AND(state["narrowed"], filt)
            n3 = self.reader.count(o.acct, p.target, q3)
            return attempt("fleet_rarity", q3, keys, True, n3, empty_ends=False)

        steps = [(f"coarser_keys[{i}]", "refined:coarser_keys", (lambda i=i, ck=ck: coarser(i, ck)))
                 for i, ck in enumerate(v.coarser_keys)]
        # raising a minimum of one is no threshold of the rule: it lists the busiest rows, so it is the last resort,
        # after the steps that pick what is new or rare
        floor_of_one = (p.question.min_count or 0) <= 1
        if mc is not None and not floor_of_one:
            steps.append(("min_count", "refined:min_count", doubling))
        if v.history_key:
            if p.history is not None:
                steps.append(("exclude_known", "refined:exclude_known", history))
            else:
                o.steps.append({"step": "exclude_known", "skipped": "no history before the window"})
        if v.rarity_key:
            steps.append(("fleet_rarity", "refined:fleet_rarity", rarity))
        if mc is not None and floor_of_one:
            steps.append(("min_count", "refined:min_count", doubling))
        stop = None
        for name, done_state, fn in steps:
            try:
                st, hits = fn()
            except NotAskable as e:
                o.steps.append({"step": name, "skipped": f"not askable: {e}"})
                continue
            if st == "skip":
                o.steps.append({"step": name, "skipped": hits})
                continue
            if st == "done":
                finish(done_state, hits)
                if name == "min_count" and floor_of_one and o.kind == "answer":
                    # a minimum of one is no volume threshold, so the rows left out by raising it (a tool named once
                    # on one host) are matches like the rest: the entry is the whole question, with the records of
                    # the rows it lists cited, and is not complete
                    raised = next((x.get("min_count") for x in reversed(o.steps) if x.get("step") == "min_count"),
                                  None)
                    o.complete, o.answer_n, o.query = False, None, base
                    # a row without a query of its own still re-counts with the whole question and its key values
                    # when the page the minimum was raised on is keyed inside the question's own key
                    o.notes[:] = [n for n in o.notes if n not in (NOTE_ROW_RECOUNT, NOTE_SELECTED_ONLY)]
                    if set(fit_pages[0][1]) <= set(keys) and any(r.query is None for r in o.rows):
                        o.notes.append(NOTE_ROW_RECOUNT)
                    o.notes.append(f"rows seen fewer than {raised} times are not listed and their records are not "
                                   f"cited; the entry's query is the whole question")
                return
            if st == "budget":
                stop = "refinement paging budget spent"
                break
        if stop:
            o.notes.append(stop)
        if strong:
            self._stream(o, base, N, [], "time (no refinement reached the fetch ceiling)")
            return
        # a coarser key of the same question says less than the question's own rows: when those were read whole,
        # the broad entry shows them (a mention then names its hosts, not only its datasets)
        self._broad(o, own if own and last["query"] is base and list(last["keys"]) != keys else last)

    def _broad(self, o: Outcome, last: dict) -> None:
        rows = last["rows"] or []
        top = sorted(rows, key=lambda r: (-r[1], tuple(str(x) for x in r[0])))[:budget.BROAD_TOP]
        ks = last["keys"]
        # a long query is kept once, on the entry: its rows then re-count with it and their key values
        exact = last["query"] is not o.query or len(json.dumps(o.query, default=str)) <= ROW_QUERY_CHARS
        if not exact:
            o.notes.append(NOTE_ROW_RECOUNT)
        o.rows = [LeadRow(key=dict(zip(ks, vals)), count=dc,
                          measure=({"type": "row", "value": m} if m is not None else None),
                          query=AND(last["query"], row_query(ks, vals)) if exact else None) for vals, dc, m in top]
        o.rows_total = last["total"] or (len(rows) if rows else None)
        o.state, o.kind, o.complete = "broad", "broad", False
        o.notes.append("too broad after refinement: unresolved for negatives; its largest rows are shown as counts "
                       + ("(whole stack)" if last["fits"] else "(first page in key order)"))

    # ---- strong streams ---------------------------------------------------------------------------------------------
    def _stream(self, o: Outcome, base: dict, N: int, first: list[dict], ordered_by: str,
                keep_rows: bool = False) -> None:
        """Every narrow match up to the stream ceiling: refined records first, then the rest in time order. With
        `keep_rows` the answer's rows are the ones already chosen (the rule's own rows), not rows of the stream."""
        p = o.part
        room = self.budget.stream_room()
        lim = min(budget.STREAM_CEILING, room)
        if lim <= 0:
            raise Unresolved("hunt cap reached: stream records")
        first = first[:lim]
        seen = {(h["_index"], h["_id"]) for h in first}
        # the refined records come again in the time-ordered read and are skipped there, so the read asks for the
        # whole ceiling and stops once it is filled
        rest, _total = self.reader.fetch(o.acct, p.contract, p.target, base, min(lim, N),
                                         list(p.fields), stream=True) if min(lim, N) > len(first) else ([], None)
        hits = list(first)
        for h in rest:
            if len(hits) >= lim:
                break
            if (h["_index"], h["_id"]) not in seen:
                seen.add((h["_index"], h["_id"]))
                hits.append(h)
        o.hits = hits
        not_reached = max(0, N - len(hits))
        o.steps.append({"step": "stream", "N": N, "streamed": len(hits), "refined_first": len(first),
                        "not_reached": not_reached, "ordered_by": ordered_by})
        keys = list(p.variant.stack_key)
        if N <= budget.STREAM_CEILING and len(hits) >= N:
            o.state = "stream_complete"
            o.complete = not keep_rows
            if not keep_rows:
                o.rows, total = self.rows_from_hits(p, hits, keys, base)
                o.rows_total = total if total > len(o.rows) else None
        else:
            o.state, o.complete = "stream_partial", False
            o.reason = f"{not_reached} narrow matches were not reached by the stream"
            if lim < budget.STREAM_CEILING and N > lim:
                o.notes.append("stream cut by the hunt's stream cap")
            if not keep_rows:
                # rows over the streamed records only: their counts are of cited records, so they carry no query
                o.rows, total = self.rows_from_hits(p, hits, keys, base, exact=False)
                o.rows_total = total if total > len(o.rows) else None
                o.notes.append("row counts of a partial stream are of the streamed records only")
        o.kind = "stream"
        o.notes.append(STRONG_NOTE)

    # ---- completion across sources ------------------------------------------------------------------------------
    def complete_rows(self, outcomes: list[Outcome]) -> None:
        """A key selected on one source gets its rows from every other source of the question, so the rows of each
        selected key together hold every record the rule reads for it."""
        union: list[tuple] = []
        for o in outcomes:
            for k in o.selected_keys:
                if k not in union:
                    union.append(k)
        if not union:
            return
        for o in outcomes:
            if o.state in ("not_askable", "unresolved", "small", "stream_complete", None):
                continue
            p = o.part
            keys = list(p.variant.stack_key)
            have = set(o.selected_keys)
            missing = [k for k in union if k not in have]
            if not missing:
                continue
            base = self._base(p)
            added = 0
            # an answer's own rows, by stack key: a key whose row already holds every record of that key on this
            # source needs nothing added (a refined answer records no selected keys of its own)
            held = ({tuple(r.key.get(f) for f in keys): r.count for r in o.rows if all(f in r.key for f in keys)}
                    if o.kind == "answer" else {})
            try:
                per = budget.exemplars_per_row(len(missing))
                for k in missing:
                    rq = AND(base, row_query(keys, k))
                    r = self.reader.search(o.acct, p.target, rq, self._row_aggs(p))
                    n = r["hits"]["total"]["value"]
                    if n == 0:
                        continue
                    if held.get(tuple(k)) == n:
                        o.selected_keys.append(tuple(k))
                        continue
                    row = self._row(p, r, keys, k, n, rq)
                    room = min(self.budget.fetch_room(), budget.FETCH_CEILING - o.acct.records_fetched)
                    hits = []
                    if room > 0:
                        hits, _ = self._fetch(o, rq, min(per, room))
                        o.hits.extend(hits)
                    row = replace(row, exemplars=tuple(exemplar(h, p.fields, p.contract) for h in hits))
                    if len(o.rows) < budget.ROW_ANSWER:
                        o.rows.append(row)
                    else:
                        o.rows_total = (o.rows_total or len(o.rows)) + 1
                    o.selected_keys.append(tuple(k))
                    added += 1
            except (NotAskable, Unresolved, GuardError) as e:
                o.notes.append(f"rows of keys selected on other sources not completed: {e}")
            except Exception as e:  # noqa: BLE001 - a fault ends this question only
                self._fault(o, e)
                continue
            if added:
                o.notes.append(f"{added} rows added for keys selected on another source of this rule")
                if o.kind is None:
                    o.kind, o.complete = "rows", False
                elif o.kind == "stream":
                    o.complete = False
                elif o.kind == "answer":
                    # the added rows lie outside the answer's members and are cited by exemplars only: the entry is
                    # the whole question on this source again, with its selected rows cited
                    o.complete, o.answer_n, o.query = False, None, base
                    kept = [n for n in o.notes if n not in (NOTE_ROW_RECOUNT, NOTE_SELECTED_ONLY)]
                    if len(kept) != len(o.notes) or any(r.query is None for r in o.rows):
                        kept.append(NOTE_WHOLE_AGAIN)
                    o.notes[:] = kept


# ---- what the sink receives ----------------------------------------------------------------------------------------
def entities_of(rows, hits, fields, contract, host_field) -> dict[str, tuple[str, ...]]:
    out: dict[str, list[str]] = {}

    def add(kind, value):
        if kind is None or value is None:
            return
        vals = out.setdefault(kind, [])
        text = str(value)[:256]
        if text not in vals and len(vals) < ENTITY_VALUES:
            vals.append(text)

    for r in rows:
        for f, v in r.key.items():
            add(entity_kind(f), v)
        for h in r.hosts:
            add((entity_kind(host_field) if host_field else None) or "host", h)
    for h in hits[:200]:
        src = h.get("_source") or {}
        for f in fields:
            kind = entity_kind(f)
            if kind:
                for x in _values(get_path(src, f))[:3]:
                    add(kind, x)
    return {k: tuple(v) for k, v in out.items()}


def emit(o: Outcome, sink, window) -> None:
    """Hands one outcome to the sink: its entry and locators (in pages), then its run record."""
    p = o.part
    q = p.question
    if o.kind is not None and (o.state in ANSWER_STATES or (o.kind == "rows" and o.rows)):
        hits = o.hits
        seen: set = set()
        locators: list[Locator] = []
        for h in hits:
            key = (h.get("_index"), h.get("_id"))
            if key in seen or None in key:
                continue
            seen.add(key)
            locators.append(Locator(index=str(key[0]), doc_id=str(key[1]),
                                    ts=parse_time(get_path(h.get("_source") or {}, p.contract.time_field),
                                                  p.contract)))
        times = [r.first_ts for r in o.rows if r.first_ts] + [r.last_ts for r in o.rows if r.last_ts]
        times += [loc.ts for loc in locators[:LOCATOR_PAGE] if loc.ts]
        n = o.answer_n if o.answer_n is not None else (o.n or 0)
        if o.kind == "rows":
            n = sum(r.count for r in o.rows)
        notes = [f"asked: {q.id} on {p.variant.name} records"] + list(dict.fromkeys(o.notes))
        entities = entities_of(o.rows, hits, p.fields, p.contract, p.host_field)
        for k, vals in o.extra_entities.items():
            entities[k] = tuple(dict.fromkeys(tuple(entities.get(k, ())) + tuple(vals)))[:ENTITY_VALUES]
        kind = o.entry_kind or o.kind
        if q.strong and STRONG_NOTE not in notes:
            notes.append(STRONG_NOTE)
        entry = LeadEntry(
            key=f"{p.run_id}|{p.target}|{kind}", kind=kind, question_id=p.run_id, rule_ids=q.rules,
            target=p.target, title=(o.title or q.meaning.title)[:300], strong=q.strong, lane="lead",
            severity=q.meaning.severity,
            n=n, n_cited=len(locators), complete=o.complete and o.kind not in ("broad", "rows"),
            rows=tuple(o.rows[:budget.ROW_ANSWER]), rows_total=o.rows_total, query=o.query,
            first_ts=min(times) if times else None, last_ts=max(times) if times else None,
            entities=entities, attack=q.meaning.attack, benign=q.meaning.benign, next_checks=q.meaning.next_checks,
            notes=tuple(notes))
        sink.entry(entry)
        for i in range(0, len(locators), LOCATOR_PAGE):
            sink.locators(entry.key, locators[i:i + LOCATOR_PAGE])
    steps = tuple(o.steps) + tuple({"note": n} for n in dict.fromkeys(o.notes))
    sink.question_run(QuestionRun(question_id=p.run_id, rule_ids=q.rules, target=p.target, family=q.family,
                                  strong=q.strong, state=o.state, n=o.n, u=o.u, reason=o.reason, steps=steps,
                                  counters=o.acct.counters()))


def not_asked_run(question: Question, target: str, state: str, reason: str, run_id: str | None = None) -> QuestionRun:
    return QuestionRun(question_id=run_id or question.id, rule_ids=question.rules, target=target,
                       family=question.family, strong=question.strong, state=state, reason=reason)
