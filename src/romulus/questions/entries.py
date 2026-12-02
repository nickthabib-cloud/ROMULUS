"""What the question engine hands to the lead board: one record per question asked on a source, and one list entry
per hit. The engine produces these; the board stores, ranks and reports them. Neither side reaches into the other.

Bounds: a LeadEntry holds at most ROW_LIMIT rows and EXEMPLAR_LIMIT exemplars per row. Locators (one per cited record)
are never held in a list on the entry: the engine hands them to the sink in batches, so a stream of many thousand
records costs the engine one page of memory and the board one disk table.

Telemetry values in these records (key values, exemplar fields, query literals) are untrusted data. They are stored
and shown as data and never interpreted.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable, Literal, Protocol

ROW_LIMIT = 200            # rows one entry carries (the judgment-row answer limit)
EXEMPLAR_LIMIT = 5         # exemplar records per row
EXEMPLAR_FIELD_CHARS = 2_000   # one exemplar field value, truncated beyond this (and marked so)
EXEMPLAR_FIELDS = 40       # fields kept per exemplar

# How a question ended on one source. `small`, `stack_selected`, `refined:<step>`, `rows_judged` and the two stream
# states carry an answer; `broad` is a visible entry with counts only; the last three carry none.
QuestionState = Literal[
    "small", "stack_selected", "refined:coarser_keys", "refined:min_count", "refined:exclude_known",
    "refined:fleet_rarity", "rows_judged", "stream_complete", "stream_partial", "broad",
    "not_askable", "unresolved", "not_asked",
]

# What kind of list entry a hit is. `answer`: the records of a small or selected answer; `rows`: judgment rows
# (each row is the rule's own grouping and measure); `stream`: a strong question's narrow matches; `broad`: a lead-lane
# question still too broad after refinement (unresolved for negatives); `mention`: a curated pattern found in text
# (worded as a mention, never as an action); `indicator`: an indicator-list match; `alert`: an IDS alert stack row.
EntryKind = Literal["answer", "rows", "stream", "broad", "mention", "indicator", "alert"]


@dataclass(frozen=True)
class Counters:
    """Cost of one question on one source, or of a whole hunt when summed."""
    requests: int = 0
    rows_read: int = 0          # stack rows read by code
    records_fetched: int = 0    # records fetched as answers, exemplars and evidence
    stream_records: int = 0     # records read by strong-question streams
    elapsed_ms: int = 0

    def __add__(self, other: "Counters") -> "Counters":
        return Counters(self.requests + other.requests, self.rows_read + other.rows_read,
                        self.records_fetched + other.records_fetched, self.stream_records + other.stream_records,
                        self.elapsed_ms + other.elapsed_ms)


@dataclass(frozen=True)
class QuestionRun:
    """Coverage of one question on one source: what was asked, its exact counts and where the ladder ended."""
    question_id: str
    rule_ids: tuple[str, ...]
    target: str                     # the source (index or pattern) as the hunt recorded it
    family: str                     # network | windows | linux | mention | indicator | alert | view
    strong: bool
    state: QuestionState
    n: int | None = None            # documents matching class AND ask in the window (documents, not events)
    u: int | None = None            # class documents the ask cannot judge (required field missing or not indexed)
    reason: str | None = None       # why not_askable, unresolved or not_asked; stream_partial: what was not reached
    steps: tuple[dict, ...] = ()    # the ladder's steps, bounded summaries (no telemetry values)
    counters: Counters = field(default_factory=Counters)


@dataclass(frozen=True)
class Exemplar:
    """One cited record shown on the entry: its locator plus a bounded copy of the fields that matter."""
    index: str
    doc_id: str
    ts: datetime | None
    fields: dict[str, str]          # at most EXEMPLAR_FIELDS, each value at most EXEMPLAR_FIELD_CHARS (truncated)


@dataclass(frozen=True)
class LeadRow:
    """One answer row: key values, exact count, the row's measure, its hosts and time span, its reproducing query."""
    key: dict[str, str | int | float | None]
    count: int                      # documents in the row (exact)
    measure: dict | None = None     # {"type": "distinct"|"sum", "field": ..., "value": ..., "approximate": bool}
    hosts: tuple[str, ...] = ()     # at most 20; `hosts_total` says how many
    hosts_total: int | None = None
    first_ts: datetime | None = None
    last_ts: datetime | None = None
    query: dict | None = None       # window AND class AND ask AND the row's key values; re-counts to `count`
    exemplars: tuple[Exemplar, ...] = ()


@dataclass(frozen=True)
class LeadEntry:
    """A hit as a list entry. The engine sets everything except the rank, which the board computes."""
    key: str                        # stable within the hunt: question id + target + kind (+ row key for alerts)
    kind: EntryKind
    question_id: str
    rule_ids: tuple[str, ...]
    target: str
    title: str                      # the claim, worded from the rule's meaning; a mention is worded as a mention
    strong: bool                    # the question can raise a high or urgent finding once judged
    lane: Literal["lead", "high", "urgent"] = "lead"
    severity: str = "medium"
    n: int = 0                      # members (documents) in the entry
    n_cited: int = 0                # locators handed to the sink for this entry
    complete: bool = True           # False: members exist beyond the cited ones (stream_partial, broad, rows)
    rows: tuple[LeadRow, ...] = ()  # at most ROW_LIMIT
    rows_total: int | None = None   # rows selected before the ROW_LIMIT cut (None when not cut)
    query: dict | None = None       # the whole entry's reproducing query (window AND class AND ask)
    first_ts: datetime | None = None
    last_ts: datetime | None = None
    # what pivots need: entity keys by kind ("host", "ip", "user", "process", "file", "hash", "domain", "url",
    # "port", "signature", "pattern"), each a short list of values
    entities: dict[str, tuple[str, ...]] = field(default_factory=dict)
    attack: tuple[str, ...] = ()    # ATT&CK technique ids from the rule
    benign: tuple[str, ...] = ()
    next_checks: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()     # scope notes: what was asked, what was not judged


@dataclass(frozen=True)
class Locator:
    index: str
    doc_id: str
    ts: datetime | None = None


@dataclass(frozen=True)
class ViewResult:
    """A network view (talkers, fan-out, pair sessions over time): rows to look at, never a negative."""
    view_id: str
    target: str
    title: str
    rows: tuple[LeadRow, ...]
    rows_total: int | None          # rows before the cut; a view cut off is partial
    partial: bool
    query: dict | None = None


class LeadSink(Protocol):
    """Implemented by the lead board. Calls are made in this order per question: entries and their locators, then
    the question's run record. A sink may write through to disk at any call."""

    def entry(self, entry: LeadEntry) -> None: ...

    def locators(self, entry_key: str, locators: Iterable[Locator]) -> None: ...

    def question_run(self, run: QuestionRun) -> None: ...

    def view(self, view: ViewResult) -> None: ...

    def orient(self, summary: dict) -> None: ...
