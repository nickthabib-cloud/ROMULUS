"""Network views: volume and shape at a glance, one aggregation each, never a log download.

- **Talkers:** connection records per source address, the busiest first.
- **Fan-out:** distinct destination addresses per source (the cluster's estimate, near exact below 1,000).
- **Pairs over time:** for each source and destination pair, the hours in which it had connections and its record
  count; the most persistent pairs first (the shape of beaconing and long-lived control channels).

Each view keeps at most 200 rows, and each row carries the query that reproduces its count. A view read in part (the
paging budget ended, or more rows than it shows) says so, and a view showing nothing unusual is never a negative.
The rule-judgment views (each a rule's own key and measure) run as questions through the ladder.
"""
from __future__ import annotations

import heapq
import json
from dataclasses import dataclass
from pathlib import Path

from romulus.content.shipped import require_dir, shipped_dir
from romulus.questions import budget
from romulus.questions.catalog import CatalogError, site_values
from romulus.questions.entries import LeadRow, ViewResult
from romulus.questions.guard import FIELD_NAME, GuardError, QueryFormError, validate_query
from romulus.questions.reader import (
    AND,
    Acct,
    NotAskable,
    Unresolved,
    agg_time,
    date_format,
    row_query,
    window_clause,
)
from romulus.sources.compile import numeric_milliseconds

HOUR = 3600


@dataclass(frozen=True)
class _Group:
    target: str
    contract: object


@dataclass(frozen=True)
class FlowShape:
    name: str
    cls: dict
    source: str
    destination: str


def load_views(directory: Path | None = None) -> list[FlowShape]:
    root = require_dir(directory or shipped_dir("questions"), "the question content")
    try:
        doc = json.loads((Path(root) / "views.json").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        raise CatalogError(f"views.json: not readable JSON ({type(e).__name__})") from None
    if not isinstance(doc, dict) or doc.get("schema_version") != 1 or site_values(doc):
        raise CatalogError("views.json: schema_version must be 1 and no site value may appear")
    out = []
    for raw in doc.get("flow_shapes") or []:
        try:
            validate_query(raw["class"])
            if not FIELD_NAME.match(raw["source"]) or not FIELD_NAME.match(raw["destination"]):
                raise CatalogError("views.json: bad field name")
            out.append(FlowShape(raw["name"], raw["class"], raw["source"], raw["destination"]))
        except (KeyError, TypeError, QueryFormError) as e:
            raise CatalogError(f"views.json: flow shape not valid ({type(e).__name__})") from None
    if len({s.name for s in out}) != len(out):
        raise CatalogError("views.json: flow shape names repeat")
    return out


class Views:
    def __init__(self, reader, hunt_budget: budget.HuntBudget, orientation, window_start, window_end, sink):
        self.reader = reader
        self.budget = hunt_budget
        self.o = orientation
        self.start = window_start
        self.end = window_end
        self.sink = sink

    def run(self, shapes: list[FlowShape], orienter, caps_reached) -> dict:
        """Every view on every source holding connection records of a known shape. Returns the views' cost."""
        acct = Acct()
        shown = 0
        for shape in shapes:
            sources = []
            for _t, s in sorted(self.o.sources.items()):
                if s.error or not s.records:
                    continue
                n, _state, why = orienter.class_state(s, shape.cls)
                if n is None:
                    self.sink.view(ViewResult(view_id=f"view.unavailable/{shape.name}", target=s.target,
                                              title=f"Views not available: {why}"[:200], rows=(), rows_total=None,
                                              partial=True))
                    continue
                if n and s.aggregatable(shape.source) and s.aggregatable(shape.destination):
                    sources.append(s)
            # the sources of one shape that share a time field are one view (daily indices of one pattern)
            for group in orienter._groups(sources):
                target = ",".join(s.target for s in group)
                src = _Group(target, group[0].contract)
                for view in (self.talkers, self.fanout, self.pairs):
                    if caps_reached():
                        return {"views": shown, "counters": acct.counters(), "stopped": "hunt cap reached"}
                    try:
                        result = view(acct, shape, src)
                    except (NotAskable, Unresolved, GuardError) as e:
                        result = ViewResult(view_id=f"view.{view.__name__}/{shape.name}", target=target,
                                            title=f"{view.__name__}: not available ({e})"[:200], rows=(),
                                            rows_total=None, partial=True)
                    self.sink.view(result)
                    shown += 1
        return {"views": shown, "counters": acct.counters()}

    def _base(self, shape: FlowShape, s) -> dict:
        return AND(window_clause(s.contract, self.start, self.end), shape.cls)

    def _page_all(self, acct, s, query, keys, measure=None, sources=None):
        """Every row of a stack, page by page, within the paging budget: yields rows; the last value says whether
        the read was complete."""
        after, read = None, 0
        while True:
            size = min(budget.PROBE_PAGE, budget.REFINE_ROWS - read, self.budget.rows_room())
            if size <= 0:
                return False
            rows, after = self.reader.composite(acct, s.target, query, keys, size, measure, after, sources=sources)
            read += len(rows)
            yield from rows
            if after is None:
                return True

    def _top(self, acct, s, query, keys, measure, score):
        """The 200 best rows by `score`, and (rows seen, whether the stack was read whole)."""
        heap: list = []
        seen = 0
        gen = self._page_all(acct, s, query, keys, measure)
        complete = False
        while True:
            try:
                row = next(gen)
            except StopIteration as stop:
                complete = bool(stop.value)
                break
            seen += 1
            item = (score(row), str(row[0]), row)
            if len(heap) < budget.ROW_ANSWER:
                heapq.heappush(heap, item)
            elif item > heap[0]:
                heapq.heapreplace(heap, item)
        return [r for _s, _k, r in sorted(heap, reverse=True)], seen, complete

    def _rows(self, acct, s, base, keys, rows, measure_name=None) -> tuple[LeadRow, ...]:
        out = []
        for vals, dc, m in rows:
            out.append(LeadRow(key=dict(zip(keys, vals)), count=dc,
                               measure=({"type": measure_name, "value": m, "approximate": measure_name == "distinct"}
                                        if measure_name else None),
                               query=AND(base, row_query(keys, vals))))
        return tuple(out)

    def talkers(self, acct, shape: FlowShape, s) -> ViewResult:
        base = self._base(shape, s)
        keys = [shape.source]
        top, seen, complete = self._top(acct, s, base, keys, None, lambda r: r[1])
        return ViewResult(view_id=f"view.talkers/{shape.name}", target=s.target,
                          title="Talkers: connection records per source address",
                          rows=self._rows(acct, s, base, keys, [r for r in top if r[0][0] is not None]),
                          rows_total=seen if complete else None, partial=not complete or seen > len(top),
                          query=base)

    def fanout(self, acct, shape: FlowShape, s) -> ViewResult:
        base = self._base(shape, s)
        keys = [shape.source]
        top, seen, complete = self._top(acct, s, base, keys, ("distinct", shape.destination),
                                        lambda r: (r[2] or 0, r[1]))
        return ViewResult(view_id=f"view.fanout/{shape.name}", target=s.target,
                          title="Fan-out: distinct destination addresses per source",
                          rows=self._rows(acct, s, base, keys, [r for r in top if r[0][0] is not None], "distinct"),
                          rows_total=seen if complete else None, partial=not complete or seen > len(top),
                          query=base)

    def pairs(self, acct, shape: FlowShape, s) -> ViewResult:
        """Pairs by the hours they were active. Rows of (pair, hour) are read within the paging budget; the pairs
        shown are re-counted by their own query, so every count shown is exact even when the read was cut."""
        c = s.contract
        tf = c.time_field
        base = self._base(shape, s)
        if c.zeek_sensor:
            hour = {"histogram": {"field": tf, "interval": HOUR}}
        elif numeric_milliseconds(c):
            hour = {"histogram": {"field": tf, "interval": HOUR * 1000}}
        else:
            hour = {"date_histogram": {"field": tf, "fixed_interval": "1h"}}
        sources = [{"k0": {"terms": {"field": shape.source, "missing_bucket": True}}},
                   {"k1": {"terms": {"field": shape.destination, "missing_bucket": True}}},
                   {"k2": hour}]
        pairs: dict[tuple, list] = {}
        gen = self._page_all(acct, s, base, None, None, sources=sources)
        complete = False
        while True:
            try:
                vals, dc, _m = next(gen)
            except StopIteration as stop:
                complete = bool(stop.value)
                break
            if vals[0] is None or vals[1] is None:
                continue
            p = pairs.setdefault((vals[0], vals[1]), [0, 0])
            p[0] += 1
            p[1] += dc
        best = heapq.nlargest(budget.ROW_ANSWER, pairs.items(), key=lambda kv: (kv[1][0], kv[1][1], str(kv[0])))
        keys = [shape.source, shape.destination]
        rows = []
        for pair, (hours, count) in best:
            rq = AND(base, row_query(keys, pair))
            first = last = None
            if not complete:
                r = self.reader.search(acct, s.target, rq, {"first": {"min": {"field": tf, **date_format(c)}},
                                                            "last": {"max": {"field": tf, **date_format(c)}}})
                count = r["hits"]["total"]["value"]
                a = r.get("aggregations") or {}
                first, last = agg_time(a.get("first"), c), agg_time(a.get("last"), c)
            rows.append(LeadRow(key=dict(zip(keys, pair)), count=count,
                                measure={"type": "active_hours", "value": hours,
                                         "approximate": not complete},
                                first_ts=first, last_ts=last, query=rq))
        return ViewResult(view_id=f"view.pairs_over_time/{shape.name}", target=s.target,
                          title="Pairs over time: hours with connections per source and destination",
                          rows=tuple(rows), rows_total=len(pairs) if complete else None,
                          partial=not complete or len(pairs) > len(rows), query=base)
