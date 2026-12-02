"""Every ceiling and cap the question engine works within, in one place.

A ceiling is the most one question may use; a cap is the most one hunt may use. The caps bind first in practice: most
questions return a handful of rows, so the caps are not the product of the ceilings. When a hunt cap is reached the
questions not yet asked are recorded as `not_asked` and the hunt is partial.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field

from romulus.questions.entries import EXEMPLAR_LIMIT, ROW_LIMIT

# ---- per question ----------------------------------------------------------------------------------------------
FETCH_CEILING = 500             # records fetched as one question's answer, exemplars included
PROBE_PAGE = 5_001              # one stack page: the row budget plus one, so "more than the budget" is visible
PROBE_FIT = 5_000
REFINE_ROWS = 20_000            # stack rows read during refinement and composite paging, per question
STREAM_CEILING = 20_000         # records a strong question's stream reads
STREAM_PAGE = 2_000             # records per page of a fetch or stream
ROW_ANSWER = ROW_LIMIT          # rows one answer may select (judgment rows, alert rows, view rows)
EXEMPLARS = EXEMPLAR_LIMIT      # exemplar records per row, within FETCH_CEILING per question
BROAD_TOP = 20                  # rows a broad entry shows, as counts with their queries
ROW_HOSTS = 20                  # host names one row lists (the row also says how many there are)
MAX_DOUBLINGS = 40

# ---- per hunt --------------------------------------------------------------------------------------------------
HUNT_QUESTIONS = 5_000
HUNT_ROWS = 500_000             # stack rows read by code
HUNT_FETCH = 100_000            # records fetched as answers, exemplars and evidence
HUNT_STREAM = 500_000           # records read by strong-question streams

# ---- requests --------------------------------------------------------------------------------------------------
TIMEOUT = "30s"                 # server-side timeout of every search
DISTINCT_PRECISION = 1_000      # cardinality precision: near exact below it, about 8 KB per row
DISTINCT_MARGIN = 0.95          # a distinct-count row is selected at ceil(0.95 x its threshold) (promote-only)
TARGET_CHARS = 2_000            # the longest comma-joined target list one request names
INDICATOR_CHUNK = 500           # exact values per indicator lookup request
PATTERN_CHUNK = 100             # wildcard values per lookup request (domains under a listed name)
FIELD_PRESENCE_CHUNK = 50       # fields whose presence one request counts

# ---- refinement ------------------------------------------------------------------------------------------------
RARE_HOSTS = 2                  # a value on at most this many hosts is rare in the fleet ...
SMALL_FLEET = 4                 # ... or on one host, when the fleet seen has at most this many hosts
HISTORY_DAYS = 30               # exclude-known reads at most this much of a source's own history before the window

# ---- orient ----------------------------------------------------------------------------------------------------
COVERAGE_BUCKETS = 500          # time-coverage buckets per source (the interval is chosen to fit)
ORIENT_HOSTS = 20               # hosts orient lists per source

# ---- alerts ----------------------------------------------------------------------------------------------------
ALERT_RARE_RECORDS = 20         # a signature with at most this many alerts is rare and is stacked by its pairs
ALERT_SEVERE = 1                # and so is every signature at this severity (1 is the most severe)


def exemplars_per_row(rows: int) -> int:
    """Exemplars each of `rows` answer rows keeps, within the per-question fetch ceiling."""
    return max(1, min(EXEMPLARS, FETCH_CEILING // max(1, rows)))


def distinct_threshold(threshold: int) -> int:
    """The selection threshold for an approximate distinct count: never below what the rule needs, minus the margin
    the cluster's estimate may be off by (rounded up, so it never drops one below 0.95 x the threshold)."""
    return max(1, math.ceil(threshold * DISTINCT_MARGIN))


def share_threshold(threshold: int, parts: int) -> int:
    """The threshold each of `parts` sources must be asked at when the rule sums its measure over all of them: a
    group reaching `threshold` in the union reaches at least threshold / parts in one of them (counts, sums and
    distinct counts of a union are at most the sum over its parts)."""
    return max(1, math.ceil(threshold / max(1, parts)))


@dataclass
class HuntBudget:
    """What the hunt has used so far against its caps. One instance per hunt run; nothing here grows with data."""
    questions: int = 0
    rows: int = 0
    fetched: int = 0
    stream: int = 0
    reached: list[str] = field(default_factory=list)   # caps reached, in the order they were reached

    def caps_reached(self) -> list[str]:
        out = []
        if self.questions >= HUNT_QUESTIONS:
            out.append("questions")
        if self.rows >= HUNT_ROWS:
            out.append("stack rows")
        if self.fetched >= HUNT_FETCH:
            out.append("records fetched")
        if self.stream >= HUNT_STREAM:
            out.append("stream records")
        for cap in out:
            if cap not in self.reached:
                self.reached.append(cap)
        return out

    def fetch_room(self) -> int:
        return max(0, HUNT_FETCH - self.fetched)

    def stream_room(self) -> int:
        return max(0, HUNT_STREAM - self.stream)

    def rows_room(self) -> int:
        return max(0, HUNT_ROWS - self.rows)
