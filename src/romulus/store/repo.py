"""Idempotent repository operations over the single SQLite authority."""
from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from itertools import groupby, islice
from typing import Any, ClassVar

from sqlalchemy import (
    DateTime,
    Engine,
    Integer,
    String,
    and_,
    bindparam,
    case,
    cast,
    func,
    literal,
    literal_column,
    or_,
    select,
    text,
    true,
    tuple_,
    union_all,
)
from sqlalchemy.dialects.sqlite import insert

from romulus.store import schema as t
from romulus.store.cleaning import clean_event, clean_source
from romulus.store.db import (
    VISIBILITY_LEASE_WAIT,
    maintenance_lease,
    read_snapshot,
    utcnow,
    write_txn,
    zeek_visibility_lease,
)

# The origin suffix of a boot id a hunt's boot-interval map placed (the normalizer's BOOT_INTERVAL_ORIGIN; the
# store does not import the evidence layer, and a test keeps the two equal).
DERIVED_BOOT_SUFFIX = "#derived:boot-interval"


def is_derived_boot(field: dict | None) -> bool:
    """Whether a stored boot id field was placed by a boot-interval map rather than stated by a record."""
    origin = (field or {}).get("origin")
    return isinstance(origin, str) and origin.endswith(DERIVED_BOOT_SUFFIX)


# Lanes an analyst may join with an asserted link (the report's reportable lanes).
REPORTABLE_LANES = ("urgent", "high", "lead")
# The actor of records the hunt machinery writes about its own work (summaries, maps), as opposed to people.
SYSTEM_ACTOR = "system"
LANE_STRENGTH = {"suppressed": 0, "context": 1, "lead": 2, "high": 3, "urgent": 4}
SEVERITY_STRENGTH = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
# Page plans are durable model state. These mission-scale ceilings bound repeated or
# adversarial tool calls without constraining any one source result; hunt-sized indexes
# use table high-water marks rather than copied item rows.
AGENT_PAGE_PLAN_LIMIT = 256
AGENT_PAGE_ITEM_LIMIT = 250_000
CANDIDATE_FILTER_SNAPSHOT_LIMIT = 5_000
_candidate_writer = ContextVar("candidate_writer", default=None)


# Rows per executemany call: one compiled single-row statement runs over each chunk, so a batch of any size never
# meets SQLite's limit on bind parameters per statement, and the parameter lists stay bounded.
INSERT_CHUNK = 5000


@lru_cache(maxsize=64)          # one entry per (table, key) the store writes
def _insert_ignore(table, keys: tuple[str, ...]):
    """INSERT ... ON CONFLICT DO NOTHING for one row; built once per (table, keys) so SQLAlchemy compiles it once."""
    return insert(table).on_conflict_do_nothing(index_elements=list(keys))


def _upsert_ignore(conn, table, rows: list[dict], keys: list[str]):
    """Insert rows that are not stored yet. A row whose key is stored, or repeats an earlier row of the batch,
    is skipped: the first written wins."""
    if not rows:
        return
    stmt = _insert_ignore(table, tuple(keys))
    for start in range(0, len(rows), INSERT_CHUNK):
        conn.execute(stmt, rows[start:start + INSERT_CHUNK])


def _rule_cell_upsert():
    stmt = insert(t.rule_run)
    return stmt.on_conflict_do_update(
        index_elements=["hunt_id", "rule_id", "rule_version", "target", "partition"],
        set_={name: stmt.excluded[name] for name in ("state", "matched", "evaluated", "detail")})


_RULE_CELL_UPSERT = _rule_cell_upsert()


# A stored typed event's boot id field, read in SQL without loading the event body (JSON text; NULL when absent).
_STORED_BOOT = func.json_extract(t.typed_event.c.event, '$.fields."host.boot.id"')


# the admission-gate key an AI finding lists its cited raw record ids under (evidence.raw_citation.RAW_GATE)
AGENT_RAW_GATE = "_agent_raw_records"


def raw_id(target: str, native_id: str) -> str:
    return hashlib.sha256(f"{target}/{native_id}".encode()).hexdigest()[:32]


# ---- baseline probes ------------------------------------------------------------------------
# Each probe ranges over a data index and probes the frozen snapshot membership primary key. Snapshot
# membership is data, never a Python-generated SQL IN list, so probe shape stays bounded at mission scale.
def _snapshot_member(segment_id, hunt_id: str, spec_id: str):
    """Join condition onto one hunt's frozen membership for one spec (the membership primary key)."""
    m = t.baseline_snapshot_segment.c
    return and_(m.segment_id == segment_id, m.hunt_id == hunt_id, m.spec_id == spec_id)


def _count_in_span(c, span: tuple[datetime, datetime] | None) -> tuple:
    """A count row seen inside the snapshot span. A member segment may straddle the span's start; a row whose
    last sighting is before the span is outside it. A day bucket that straddles the start still counts its
    earlier sightings in the row's total, so such totals are an upper bound on the in-span count."""
    if span is None:
        return ()
    return (c.last_ts >= _utc(span[0], "span start"), c.first_ts < _utc(span[1], "span end"))


def _hour_in_span(c, span: tuple[datetime, datetime] | None) -> tuple:
    if span is None:
        return ()
    return (c.hour >= _utc(span[0], "span start"), c.hour < _utc(span[1], "span end"))


def baseline_prevalence_query(key_id: str, scope_kind: str, hunt_id: str, spec_id: str,
                              span: tuple[datetime, datetime] | None = None):
    """Distinct scopes of `scope_kind` holding `key_id` in one hunt's frozen snapshot of one spec."""
    c = t.baseline_count.c
    return (select(func.count(c.scope.distinct()))
            .join(t.baseline_snapshot_segment, _snapshot_member(c.segment_id, hunt_id, spec_id))
            .where(c.key_id == key_id, c.scope_kind == scope_kind, *_count_in_span(c, span)))


def baseline_key_history_query(key_id: str, scope_kind: str, scope: str, hunt_id: str, spec_id: str,
                               span: tuple[datetime, datetime] | None = None):
    """Every count row of one key in one scope across the segments (ix_baseline_count_key)."""
    c = t.baseline_count.c
    return (select(c.segment_id, c.bucket, c.count, c.first_ts, c.last_ts)
            .join(t.baseline_snapshot_segment, _snapshot_member(c.segment_id, hunt_id, spec_id))
            .where(c.key_id == key_id, c.scope_kind == scope_kind, c.scope == scope, *_count_in_span(c, span))
            .order_by(c.key_id, c.scope_kind, c.scope, c.segment_id))


def baseline_peer_scopes_query(scope_kind: str, hunt_id: str, spec_id: str,
                               span: tuple[datetime, datetime] | None = None):
    """Distinct live scopes of `scope_kind` in one spec's segments (ix_baseline_scope_hour_lookup, covering)."""
    c = t.baseline_scope_hour.c
    return (select(func.count(c.scope.distinct()))
            .join(t.baseline_snapshot_segment, _snapshot_member(c.segment_id, hunt_id, spec_id))
            .where(c.scope_kind == scope_kind, *_hour_in_span(c, span)))


def observation_citations_query(hunt_id: str, event_ids: list[str] | None = None):
    """(event id, citing hunt) for every event `hunt_id` stored (or only those of `event_ids`) that another hunt's
    baseline observation cites as its first event, the lowest citing hunt id when several do: one walk of the
    hunt's events in id order, each probing ix_baseline_observation_first_event."""
    obs, ev = t.baseline_observation.c, t.typed_event.c
    narrow = () if event_ids is None else (ev.id.in_(event_ids),)
    return (select(ev.id, func.min(obs.hunt_id))
            .join(t.baseline_observation, obs.first_event_id == ev.id)
            .where(ev.hunt_id == hunt_id, obs.hunt_id != hunt_id, *narrow)
            .group_by(ev.id))


def baseline_scope_series_query(scope_kind: str, scope: str, hunt_id: str, spec_id: str,
                                span: tuple[datetime, datetime] | None = None):
    """One scope's live hours and event totals across one spec's segments (ix_baseline_scope_hour_lookup)."""
    c = t.baseline_scope_hour.c
    return (select(c.segment_id, c.hour, c.events)
            .join(t.baseline_snapshot_segment, _snapshot_member(c.segment_id, hunt_id, spec_id))
            .where(c.scope_kind == scope_kind, c.scope == scope, *_hour_in_span(c, span))
            .order_by(c.scope_kind, c.scope, c.segment_id, c.hour))


def baseline_host_hours_query(host: str, hunt_id: str,
                              span: tuple[datetime, datetime] | None = None):
    """Distinct hours where any frozen baseline spec directly observed a host scope."""
    c = t.baseline_scope_hour.c
    member = t.baseline_snapshot_segment.c
    return (select(c.hour).distinct()
            .join(t.baseline_snapshot_segment, and_(
                member.segment_id == c.segment_id,
                member.hunt_id == hunt_id,
            ))
            .where(c.scope_kind == "host", c.scope == f"host:{host}", *_hour_in_span(c, span))
            .order_by(c.hour))


# ---- baseline rows ---------------------------------------------------------------------------
BASELINE_CHUNK = 5000      # rows per executemany batch while streaming a segment or observations
BASELINE_PAGE = 5000       # rows per keyset page on reads
# Child rows deleted per write transaction when an abandoned build is removed. One chunk is about as costly as
# one append chunk, so the write lock is released every fraction of a second however large the build was.
BASELINE_DELETE_CHUNK = 5000
# Ids bound into one `IN (...)` list. SQLite refuses a statement with more host parameters than its compiled limit
# (999 before 3.32, 32,766 after), and a large hunt owns hundreds of thousands of events, so id sets are bound in
# chunks well under either limit.
ID_CHUNK = 500
# The builder recorded on a building segment while cleanup removes it: never a hunt id, so no owner reclaims it.
CLEANUP_OWNER = "\x00cleanup"
_BUCKET_WIDTH = {"day": timedelta(days=1), "hour": timedelta(hours=1)}
_SEGMENT_COLUMNS = frozenset(column.name for column in t.baseline_segment.columns) - {"rows_digest"}
_SEGMENT_OPTIONAL = frozenset({"source_hunt_id", "built_by_hunt_id", "network_digest", "events_basis",
                               "first_event_hour"})
# What a segment's events_total counts (see the schema). Covers select only segments of this basis, so segments
# counted another way are never mixed into one history.
BASELINE_EVENTS_BASIS = 2
_SEGMENT_TIMES = ("start", "end", "created_at", "first_event_hour")
# What makes two writes of one segment id the same segment: everything but its lifecycle status and the time
# this copy was written (the rows are compared through rows_digest).
# The two hunt ids are provenance rather than content. A twin hunt reuses an immutable segment written by the
# first, while the stored provenance continues to identify that original write.
_SEGMENT_IDENTITY = tuple(sorted(
    _SEGMENT_COLUMNS - {"status", "created_at", "source_hunt_id", "built_by_hunt_id"},
))
_BUILD_CONTENT = _SEGMENT_IDENTITY
_COUNT_COLUMNS = tuple(column.name for column in t.baseline_count.columns)
_HOUR_COLUMNS = tuple(column.name for column in t.baseline_scope_hour.columns)
_EVENT_HOUR_COLUMNS = ("segment_id", "hour", "events")
_OBSERVATION_COLUMNS = tuple(column.name for column in t.baseline_observation.columns)
_OBSERVATION_KEY = ("hunt_id", "spec_id", "spec_version", "scope", "key_digest")
_OBSERVATION_REQUIRED = frozenset({*_OBSERVATION_KEY, "scope_kind", "key_id", "key", "window_count", "verdict"})


def _baseline_observation_row(row: dict) -> dict:
    _columns(row, _OBSERVATION_COLUMNS, frozenset(_OBSERVATION_COLUMNS) - _OBSERVATION_REQUIRED,
             "observation")
    out = {name: row.get(name) for name in _OBSERVATION_COLUMNS}
    out["first_event_refs"] = list(out.get("first_event_refs") or [])
    for name in ("first_ts", "last_ts"):
        if out[name] is not None:
            out[name] = _utc(out[name], name)
    return out


def _utc(value: Any, name: str) -> datetime:
    """A timezone-aware time as UTC; a naive time is refused, never assumed to be UTC."""
    if not isinstance(value, datetime):
        # every invalid baseline row is one error type, so a writer handles a refusal in one place
        raise ValueError(f"baseline {name} must be a datetime, not {type(value).__name__}")  # noqa: TRY004
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"baseline {name} must carry a timezone (naive time refused)")
    return value.astimezone(UTC)


def _stored_utc(value: datetime | None) -> datetime | None:
    """SQLite returns naive values; every baseline time was stored as UTC."""
    return value.replace(tzinfo=UTC) if value is not None and value.tzinfo is None else value


class ExclusionsChanged(ValueError):
    """A build's exclusions no longer hold the durable cited-key union over its hours."""


def _with_utc(row, columns: tuple[str, ...]) -> dict:
    out = dict(row)
    for name in columns:
        out[name] = _stored_utc(out.get(name))
    return out


def _columns(row: dict, allowed: frozenset[str] | tuple[str, ...], optional: frozenset[str], what: str) -> None:
    allowed = frozenset(allowed)
    unknown, missing = set(row) - allowed, allowed - optional - set(row)
    if unknown or missing:
        raise ValueError(f"baseline {what} column mismatch: unknown {sorted(unknown)}, missing {sorted(missing)}")


def _text_value(row: dict, name: str, what: str) -> None:
    if not isinstance(row.get(name), str) or not row[name]:
        raise ValueError(f"baseline {what} {name} must be a non-empty string")


def _aligned(value: datetime, width: timedelta) -> bool:
    if (value.minute, value.second, value.microsecond) != (0, 0, 0):
        return False
    return width == _BUCKET_WIDTH["hour"] or value.hour == 0


def _baseline_segment_row(row: dict) -> dict:
    _columns(row, _SEGMENT_COLUMNS, _SEGMENT_OPTIONAL, "segment")
    out = {name: row.get(name) for name in _SEGMENT_COLUMNS}
    for name in ("start", "end", "created_at"):
        out[name] = _utc(row[name], name)
    if not (_aligned(out["start"], _BUCKET_WIDTH["hour"]) and _aligned(out["end"], _BUCKET_WIDTH["hour"])):
        raise ValueError("baseline segment span must be hour-aligned")
    if out["start"] >= out["end"]:
        raise ValueError("baseline segment start before end is required")
    out["events_basis"] = row.get("events_basis", BASELINE_EVENTS_BASIS)
    if out["events_basis"] != BASELINE_EVENTS_BASIS:
        raise ValueError(f"baseline segment events_basis must be {BASELINE_EVENTS_BASIS}")
    events_total = out["events_total"]
    if isinstance(events_total, bool) or not isinstance(events_total, int) or events_total < 0:
        raise ValueError("baseline segment events_total must be a non-negative integer")
    if "first_event_hour" not in row:
        # A caller that states no first hour claims records from the segment's start (an hourly segment).
        out["first_event_hour"] = out["start"] if events_total else None
    elif row["first_event_hour"] is not None:
        out["first_event_hour"] = _utc(row["first_event_hour"], "first_event_hour")
    if (out["first_event_hour"] is None) != (events_total == 0):
        raise ValueError("baseline segment first_event_hour is set exactly when events_total is positive")
    first = out["first_event_hour"]
    if first is not None and (not _aligned(first, _BUCKET_WIDTH["hour"]) or not out["start"] <= first < out["end"]):
        raise ValueError("baseline segment first_event_hour must be an hour inside the span")
    if out["bucket"] not in _BUCKET_WIDTH:
        raise ValueError(f"baseline segment bucket must be day or hour, not {out['bucket']!r}")
    return out


def _baseline_count_row(row: dict, segment: dict) -> dict:
    _columns(row, _COUNT_COLUMNS, frozenset(), "count")
    if row["segment_id"] != segment["id"]:
        raise ValueError("baseline child row belongs to a different segment")
    for name in ("scope_kind", "scope", "key_id", "key_digest"):
        _text_value(row, name, "count")
    if not isinstance(row["key"], dict):
        raise ValueError("baseline count key must be a JSON object")  # noqa: TRY004
    if isinstance(row["count"], bool) or not isinstance(row["count"], int) or row["count"] < 1:
        raise ValueError("baseline count must be a positive integer")
    out = dict(row)
    for name in ("bucket", "first_ts", "last_ts"):
        out[name] = _utc(row[name], name)
    width, start, end = _BUCKET_WIDTH[segment["bucket"]], segment["start"], segment["end"]
    bucket = out["bucket"]
    if not _aligned(bucket, width) or not (bucket < end and bucket + width > start):
        raise ValueError(f"baseline count bucket {bucket.isoformat()} is not a {segment['bucket']} bucket "
                         f"overlapping the segment span")
    if not (max(start, bucket) <= out["first_ts"]):
        raise ValueError("baseline count first_ts is before its bucket or the segment span")
    if out["first_ts"] > out["last_ts"]:
        raise ValueError("baseline count first_ts is after last_ts")
    if not (out["last_ts"] < min(end, bucket + width)):
        raise ValueError("baseline count last_ts is not inside its bucket and the segment span")
    return out


def _baseline_hour_row(row: dict, segment: dict) -> dict:
    _columns(row, _HOUR_COLUMNS, frozenset(), "scope hour")
    if row["segment_id"] != segment["id"]:
        raise ValueError("baseline child row belongs to a different segment")
    for name in ("scope_kind", "scope"):
        _text_value(row, name, "scope hour")
    if isinstance(row["events"], bool) or not isinstance(row["events"], int) or row["events"] < 0:
        raise ValueError("baseline scope hour events must be a non-negative integer")
    out = dict(row)
    out["hour"] = hour = _utc(row["hour"], "hour")
    if not _aligned(hour, _BUCKET_WIDTH["hour"]):
        raise ValueError("baseline scope hour must be hour-aligned")
    if not segment["start"] <= hour < segment["end"]:
        raise ValueError("baseline scope hour must be inside the segment span")
    return out


def _baseline_event_hour_row(row: dict, segment: dict) -> dict:
    """One hour of a segment holding its spec's records: an hour of the span and a positive total."""
    out = {"segment_id": segment["id"], "hour": _utc(row["hour"], "event hour"), "events": row["events"]}
    if row.get("segment_id", segment["id"]) != segment["id"]:
        raise ValueError("baseline child row belongs to a different segment")
    if isinstance(out["events"], bool) or not isinstance(out["events"], int) or out["events"] < 1:
        raise ValueError("baseline event hour events must be a positive integer")
    if not _aligned(out["hour"], _BUCKET_WIDTH["hour"]) or not segment["start"] <= out["hour"] < segment["end"]:
        raise ValueError("baseline event hour must be an hour inside the segment span")
    return out


def _default_event_hours(segment: dict) -> list[dict]:
    """A caller that states no event hours places every record in the segment's first event hour."""
    if not segment["events_total"]:
        return []
    return [{"hour": segment["first_event_hour"], "events": segment["events_total"]}]


def _jsonable(value: Any) -> Any:
    return value.isoformat() if isinstance(value, datetime) else value


class _EventTally:
    """Checks that a segment's event hours sum to its events_total and begin at its first_event_hour."""

    def __init__(self, segment: dict) -> None:
        self.segment, self.total, self.first = segment, 0, None

    def add(self, row: dict) -> dict:
        self.total += row["events"]
        self.first = row["hour"] if self.first is None else min(self.first, row["hour"])
        return row

    def check(self) -> None:
        if self.total != self.segment["events_total"] or self.first != self.segment["first_event_hour"]:
            raise ValueError("baseline segment event hours must sum to events_total and begin at first_event_hour")


class _RowsDigest:
    """Order-independent digest of a segment's child rows: a sum of per-row hashes, plus the row counts."""

    def __init__(self) -> None:
        self.total, self.rows = 0, {"count": 0, "hour": 0, "event": 0}

    def add(self, kind: str, columns: tuple[str, ...], rows: list[dict]) -> None:
        for row in rows:
            material = json.dumps([kind, *(_jsonable(row[name]) for name in columns)], sort_keys=True,
                                  separators=(",", ":"), ensure_ascii=False)
            self.total = (self.total + int.from_bytes(hashlib.sha256(material.encode()).digest())) % (1 << 256)
        self.rows[kind] += len(rows)

    def hexdigest(self) -> str:
        return hashlib.sha256(
            f"{self.rows['count']}|{self.rows['hour']}|{self.rows['event']}|{self.total:064x}".encode(),
        ).hexdigest()


def _chunks(rows: Iterable[dict], size: int) -> Iterator[list[dict]]:
    if size < 1:
        raise ValueError("chunk size must be positive")
    iterator = iter(rows)
    while chunk := list(islice(iterator, size)):
        yield chunk


# Execution states with a finished detection result, the only ones the agent may work from.
AGENT_ELIGIBLE_STATES = ("completed_within_scope", "partial")


# The ranking pass reports read (pass 2, after expansion); the hunt layer names it PASS_FINAL.
FINAL_RANK_PASS = 2


# -- report order over candidate snapshots ----------------------------------------------------------------------------
# The final pass's audit summary; every publication (or failure) of the pass writes a new one.
FINAL_RANK_SUMMARY = "hunt.rank_pass_2_summary"
# The audit action that records each AI triage pass's summary, published with its group rows.
TRIAGE_SUMMARY = "hunt.ai_triage_summary"
# The model-call purpose of the triage pass: its calls are spent from its own budget, never the agent's.
TRIAGE_PURPOSE = "triage"
# A triage attempt that failed before publishing (its previous pass, if any, stays the view).
TRIAGE_FAILED = "hunt.ai_triage_failed"
# A resume that continued the hunt's agent on another model than the one it recorded (--force-model): from, to.
AGENT_MODEL_FORCED = "hunt.agent_model_forced"
# Each secret-guard trip of an agent session: the setting, the part of the reply and the session (never a value).
SECRET_GUARD_ACTION = "agent.secret_guard_tripped"
# A model call whose reply held a weak secret's text, replaced before the reply was used (the session went on): the
# setting, how many replacements, the call and its session (never a value).
WEAK_SECRET_ACTION = "agent.weak_secret_redacted"
# The AI agent's hunt-total and session-share source-query caps. Reaching either one means some leads could not be
# followed at all, so they limit the investigation. The per-call slice and per-source caps are routine on dense
# sources (a later call or a narrower window reads on); they are counted on the run page only.
AGENT_HUNT_BUDGET_CAP = "agent_source_query_budget"
AGENT_SESSION_SHARE_CAP = "agent_session_source_query_share"
AGENT_LIMITING_CAPS = (AGENT_HUNT_BUDGET_CAP, AGENT_SESSION_SHARE_CAP)
# A secret's setting as the agent's counts name it (an environment name), and how many distinct names are kept.
SECRET_SETTING_NAME = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
SECRET_NAMES_KEPT = 32


def _add_redactions(total: dict[str, int], stored) -> None:
    """Add one model call's stored redaction counts ({setting: replacements}) to `total`. Malformed entries count
    under "?"; at most SECRET_NAMES_KEPT names are kept (the rest count under "?")."""
    try:
        counts = json.loads(stored) if isinstance(stored, str) else stored
    except ValueError:
        counts = None
    if not isinstance(counts, dict):
        return
    for name, count in counts.items():
        if not isinstance(count, int) or isinstance(count, bool) or count <= 0:
            continue
        key = name if isinstance(name, str) and SECRET_SETTING_NAME.fullmatch(name) else "?"
        if key not in total and len(total) >= SECRET_NAMES_KEPT:
            key = "?"
        total[key] = total.get(key, 0) + count
# The reason on the agent record a triage pass creates for a hunt with no agent record: terminal, removed on release.
TRIAGE_PLACEHOLDER = "triage_lease_placeholder"
# A snapshot taken while the hunt has its final ranking lists findings in report order, as segments: ranked confirmed
# (section 0), confirmed findings stored after the pass (lane urgent, no rank row), ranked reported (1), ranked not
# reported (2), then every other member. Ranked members are ordered by position (`ix_finding_rank_section`), the
# others by id. The pass's state (its latest summary and row count) is kept with the snapshot, and a pass published
# again while it is paged is reported, never silently reordered.
_SEGMENT_SECTIONS = (0, None, 1, 2)


def _rank_state(connection, hunt_id: str) -> list[int]:
    summary = connection.execute(select(func.max(t.audit_event.c.id)).where(
        t.audit_event.c.action == FINAL_RANK_SUMMARY, t.audit_event.c.hunt_id == hunt_id)).scalar()
    rows = int(connection.execute(select(func.count()).select_from(t.finding_rank).where(
        t.finding_rank.c.hunt_id == hunt_id, t.finding_rank.c["pass"] == FINAL_RANK_PASS)).scalar_one())
    return [int(summary or 0), rows]


def _rank_row(row: dict) -> dict:
    """A finding rank row with its reasons as a list. A row that holds its reasons as an encoded JSON string inside
    the JSON column is decoded, so every reader gets the reasons line by line."""
    reasons = row.get("reasons")
    if isinstance(reasons, str):
        try:
            decoded = json.loads(reasons)
        except ValueError:
            decoded = [reasons]
        row["reasons"] = [str(item) for item in decoded] if isinstance(decoded, list) else [reasons]
    return row


def _rank_on(hunt_id: str):
    return and_(t.finding_rank.c.hunt_id == hunt_id, t.finding_rank.c["pass"] == FINAL_RANK_PASS,
                t.finding_rank.c.candidate_id == t.candidate.c.id)


def _ranked_candidates(hunt_id: str):
    return t.finding_rank.join(t.candidate, _rank_on(hunt_id))


def _unranked(hunt_id: str):
    return ~select(1).where(_rank_on(hunt_id)).exists()


# The keys of an episode summary, the aggregate summary whose publication is monotonic.
_EPISODE_KEYS = frozenset({"peak", "episodes", "first", "last"})
# The counts of a summary that is not an episode; a revision never lowers one.
_COUNT_KEYS = ("record_count", "member_count")


def _on_confirmed_entity():
    """A finding rank whose entity carries a confirmed finding in the same pass."""
    entity = t.entity_rank
    return select(entity.c.entity).where(
        entity.c.hunt_id == t.finding_rank.c.hunt_id, entity.c["pass"] == t.finding_rank.c["pass"],
        entity.c.entity_kind == t.finding_rank.c.entity_kind, entity.c.entity == t.finding_rank.c.entity,
        entity.c.confirmed > 0).exists()


def _unranked_reportable(hunt_id: str) -> tuple:
    return t.candidate.c.hunt_id == hunt_id, t.candidate.c.lane.in_(REPORTABLE_LANES), _unranked(hunt_id)


def _report_order(query, hunt_id: str):
    rank = t.finding_rank
    segment = case((rank.c.section == 0, 0), (and_(rank.c.section.is_(None), t.candidate.c.lane == "urgent"), 1),
                   (rank.c.section == 1, 2), (rank.c.section == 2, 3), else_=4)
    return query.select_from(t.candidate.outerjoin(rank, _rank_on(hunt_id))).order_by(
        segment, rank.c.position, t.candidate.c.id)


def _with_rank_section(query, hunt_id: str):
    return query.outerjoin(t.finding_rank, _rank_on(hunt_id)).add_columns(
        t.finding_rank.c.section.label("_rank_section"))


def _segment_sizes(connection, hunt_id: str, where: list) -> list[int]:
    """Members in each segment before the last (the last is the rest of the snapshot)."""
    sections = dict(connection.execute(select(t.finding_rank.c.section, func.count()).select_from(
        _ranked_candidates(hunt_id)).where(*where).group_by(t.finding_rank.c.section)).all())
    late_confirmed = int(connection.execute(select(func.count()).select_from(t.candidate).where(
        *where, t.candidate.c.lane == "urgent", _unranked(hunt_id))).scalar_one())
    return [late_confirmed if section is None else int(sections.get(section, 0)) for section in _SEGMENT_SECTIONS]


def _report_order_page(connection, hunt_id: str, snapshot: dict, where: list, *, offset: int, limit: int,
                       total: int) -> list[dict]:
    """Rows [offset, offset + limit) of a live snapshot in report order (`_SEGMENT_SECTIONS`, then the rest)."""
    if _rank_state(connection, hunt_id) != list(snapshot["rank_state"]):
        raise ValueError("candidate snapshot order changed during paging")
    aliases = t.agent_alias.alias("candidate_page_alias")
    alias_on = and_(aliases.c.hunt_id == t.candidate.c.hunt_id, aliases.c.kind == "F",
                    aliases.c.target_id == t.candidate.c.id)
    sizes = [int(size) for size in snapshot["segments"]]
    sizes.append(max(0, total - sum(sizes)))
    rows, first = [], 0
    for index, size in enumerate(sizes):
        begin = max(0, offset - first)
        first += size
        if begin >= size or len(rows) >= limit:
            continue
        section = _SEGMENT_SECTIONS[index] if index < len(_SEGMENT_SECTIONS) else None
        if section is not None:
            query = (select(t.candidate, aliases.c.alias.label("_alias"),
                            t.finding_rank.c.section.label("_rank_section"))
                     .select_from(_ranked_candidates(hunt_id).outerjoin(aliases, alias_on))
                     .where(*where, t.finding_rank.c.section == section).order_by(t.finding_rank.c.position))
        else:
            lanes = (t.candidate.c.lane == "urgent",) if index < len(_SEGMENT_SECTIONS) else (
                t.candidate.c.lane != "urgent",)
            query = (select(t.candidate, aliases.c.alias.label("_alias"), literal(None).label("_rank_section"))
                     .outerjoin(aliases, alias_on).where(*where, *lanes, _unranked(hunt_id))
                     .order_by(t.candidate.c.id))
        rows.extend(dict(row) for row in connection.execute(query.offset(begin).limit(limit - len(rows))).mappings())
    return rows


def _detection_result_on(connection, hunt_id: str) -> tuple[dict[str, int], str]:
    """The hunt's deterministic lane counts and headline result. With a complete final ranking the result follows
    the report's headline: reportable when any confirmed or Reported finding exists, leads only when the ranked pool
    has findings but none is reported. Without one (failed, or a hunt stored before ranking) it follows the lanes.
    A rule match an investigator pivot found is a deterministic finding like any other here (as in the lane rule);
    it is kept out of entity evidence only, not out of the hunt's result."""
    counts = {lane: int(n) for lane, n in connection.execute(select(t.candidate.c.lane, func.count()).where(
        t.candidate.c.hunt_id == hunt_id, t.candidate.c.provenance == "deterministic",
    ).group_by(t.candidate.c.lane))}
    ranked_pass = connection.execute(select(t.finding_rank.c.candidate_id).where(
        t.finding_rank.c.hunt_id == hunt_id, t.finding_rank.c["pass"] == FINAL_RANK_PASS).limit(1)).first()
    if ranked_pass is None:
        ranked_pass = connection.execute(select(t.entity_rank.c.entity).where(
            t.entity_rank.c.hunt_id == hunt_id, t.entity_rank.c["pass"] == FINAL_RANK_PASS).limit(1)).first()
    if ranked_pass is not None:
        ranked, reported = connection.execute(
            select(func.count(), func.coalesce(func.sum(case((t.finding_rank.c.reported.is_(True), 1), else_=0)), 0))
            .select_from(t.finding_rank.join(t.candidate, t.candidate.c.id == t.finding_rank.c.candidate_id))
            .where(t.finding_rank.c.hunt_id == hunt_id, t.finding_rank.c["pass"] == FINAL_RANK_PASS,
                   t.candidate.c.provenance == "deterministic")).one()
        return counts, ("reportable_findings" if reported else "leads_only" if ranked else
                        "no_qualifying_observation_in_assessed_scope")
    return counts, ("reportable_findings" if counts.get("urgent", 0) + counts.get("high", 0) else
                    "leads_only" if counts.get("lead", 0) else "no_qualifying_observation_in_assessed_scope")


def is_triage_placeholder(row) -> bool:
    """Whether an agent record is only the placeholder a triage pass made for a hunt with no agent record."""
    return (row is not None and row["state"] == "skipped" and row["reason"] == TRIAGE_PLACEHOLDER
            and row["started_at"] is None)


def triage_placeholder_clause():
    return and_(t.agent_run.c.state == "skipped", func.coalesce(t.agent_run.c.reason, "") == TRIAGE_PLACEHOLDER,
                t.agent_run.c.started_at.is_(None))


def is_lease_lost(exc: BaseException) -> bool:
    """Recognize fencing failures without swallowing unrelated repository errors."""
    return isinstance(exc, RuntimeError) and "lease ownership lost" in str(exc)


class Repo:
    def __init__(self, engine: Engine):
        self.engine = engine
        # Per hunt, the exec-capable host holders its source profiles name: profiles are saved once, at creation,
        # and never changed, so the per-host lookup does not decode every profile again (cleared on save/delete).
        self._exec_holders: dict[str, list[tuple[str, bool, frozenset[str]]]] = {}

    # ---- hunts ------------------------------------------------------------------------------
    def create_hunt(self, hunt_id: str, manifest: dict, digest_: str, created_by: str, parent: str | None = None):
        with maintenance_lease(self.engine), write_txn(self.engine) as c:
            c.execute(t.hunt.insert().values(id=hunt_id, created_at=utcnow(), created_by=created_by, manifest=manifest,
                                             manifest_digest=digest_, parent_hunt_id=parent, execution_state="planned"))
            c.execute(t.audit_event.insert().values(at=utcnow(), actor=created_by, action="hunt.create",
                                                    hunt_id=hunt_id, detail={"digest": digest_}))

    def get_hunt(self, hunt_id: str, *, include_deleting: bool = False) -> dict | None:
        """The hunt's row, or None. A hunt being deleted reads as gone (its rows are half removed), except to the
        deletion itself (`include_deleting`)."""
        with self.engine.connect() as c:
            r = c.execute(select(t.hunt).where(t.hunt.c.id == hunt_id)).mappings().first()
            if r is None or (r["execution_state"] == self.DELETING and not include_deleting):
                return None
            return dict(r)

    def list_hunts(self) -> list[dict]:
        with self.engine.connect() as c:
            return [dict(r) for r in c.execute(select(t.hunt).order_by(t.hunt.c.created_at.desc())).mappings()]

    @staticmethod
    def _fence_lease(c, hunt_id: str, owner_token: str | None) -> None:
        """Take SQLite's write lock while proving this worker still owns the hunt lease."""
        if owner_token is None:
            return
        fenced = c.execute(t.hunt.update().where(
            t.hunt.c.id == hunt_id,
            t.hunt.c.execution_state == "running",
            t.hunt.c.lease_owner == owner_token,
        ).values(lease_owner=t.hunt.c.lease_owner))
        if fenced.rowcount != 1:
            Repo._fence_agent_lease(c, hunt_id, owner_token)

    @staticmethod
    def _fence_agent_lease(c, hunt_id: str, owner_token: str | None,
                           now: datetime | None = None) -> None:
        """Lock the writer while proving ownership of an unexpired agent lease."""
        if owner_token is None:
            return
        fenced = c.execute(t.agent_run.update().where(
            t.agent_run.c.hunt_id == hunt_id,
            t.agent_run.c.lease_owner == owner_token,
            t.agent_run.c.lease_until > (now or utcnow()),
        ).values(lease_owner=t.agent_run.c.lease_owner))
        if fenced.rowcount != 1:
            raise RuntimeError(f"hunt {hunt_id} agent lease ownership lost")

    @staticmethod
    def _sweep_stopped(c, hunt_id: str) -> bool:
        """Whether the hunt's latest sweep was stopped before it finished (an analyst's stop, or a force stop): its
        detection is unfinished, though the hunt ended partial."""
        summary = c.execute(select(t.audit_event.c.detail).where(
            t.audit_event.c.hunt_id == hunt_id, t.audit_event.c.action == "hunt.sweep_summary",
        ).order_by(t.audit_event.c.id.desc()).limit(1)).scalar()
        return isinstance(summary, dict) and bool(summary.get("stopped")) and not summary.get("finished")

    def claim_agent_lease(self, hunt_id: str, lease_seconds: int, now: datetime | None = None,
                          owner_token: str | None = None) -> dict:
        """Claim agent-only work without changing the detection run's state."""
        return self._claim_agent_lease(hunt_id, lease_seconds, now, owner_token)[0]

    def _claim_agent_lease(self, hunt_id: str, lease_seconds: int, now: datetime | None, owner_token: str | None,
                           *, initial: dict | None = None) -> tuple[dict, dict | None]:
        """Claim the agent lease; return the claimed record and the record as it was before (None: the claim
        created it, with `initial`'s state and reason, else pending)."""
        if lease_seconds <= 0:
            raise ValueError("agent lease_seconds must be positive")
        now = now or utcnow()
        owner_token = owner_token or uuid.uuid4().hex
        with maintenance_lease(self.engine), write_txn(self.engine) as c:
            # Acquire SQLite's writer before the cross-lease check and compare-and-set.
            c.execute(t.hunt.update().where(t.hunt.c.id == hunt_id).values(id=t.hunt.c.id))
            hunt = c.execute(select(t.hunt).where(t.hunt.c.id == hunt_id)).mappings().one()
            if _stored_utc(hunt["lease_until"]) is not None and _stored_utc(hunt["lease_until"]) > now:
                raise RuntimeError(f"hunt {hunt_id} has an active detection lease")
            if hunt["execution_state"] not in AGENT_ELIGIBLE_STATES or self._sweep_stopped(c, hunt_id):
                # The agent works from a finished detection result; finalizing over a planned, running or
                # failed hunt, or one stopped during its sweep, would publish a negative for scope never assessed.
                raise RuntimeError(f"hunt {hunt_id} is {hunt['execution_state']}: the agent runs only after "
                                   "detection finishes; resume the hunt first")
            before = c.execute(select(t.agent_run).where(t.agent_run.c.hunt_id == hunt_id)).mappings().first()
            values = {"hunt_id": hunt_id, "state": "pending", "prompt_digests": {}, "provider": {},
                      "lease_owner": owner_token, "lease_until": now + timedelta(seconds=lease_seconds),
                      "updated_at": now, **(initial or {})}
            claimed = c.execute(insert(t.agent_run).values(**values).on_conflict_do_update(
                index_elements=["hunt_id"],
                set_={key: values[key] for key in ("lease_owner", "lease_until", "updated_at")},
                where=or_(t.agent_run.c.lease_until.is_(None), t.agent_run.c.lease_until <= now),
            ))
            if claimed.rowcount != 1:
                raise RuntimeError(f"hunt {hunt_id} agent phase has an active lease")
            return (dict(c.execute(select(t.agent_run).where(t.agent_run.c.hunt_id == hunt_id)).mappings().one()),
                    dict(before) if before is not None else None)

    def heartbeat_agent_lease(self, hunt_id: str, lease_seconds: int, now: datetime | None = None,
                              *, owner_token: str | None = None) -> dict:
        """Renew only an agent lease that is still owned and live."""
        if lease_seconds <= 0:
            raise ValueError("agent lease_seconds must be positive")
        now = now or utcnow()
        with write_txn(self.engine) as c:
            self._fence_agent_lease(c, hunt_id, owner_token, now)
            result = c.execute(t.agent_run.update().where(t.agent_run.c.hunt_id == hunt_id).values(
                lease_until=now + timedelta(seconds=lease_seconds), updated_at=now,
            ))
            if result.rowcount != 1:
                raise RuntimeError(f"hunt {hunt_id} agent lease ownership lost")
            return dict(c.execute(select(t.agent_run).where(t.agent_run.c.hunt_id == hunt_id)).mappings().one())

    def claim_triage_lease(self, hunt_id: str, lease_seconds: int) -> tuple[str, bool]:
        """Claim the agent lease for a triage pass; return the owner token and whether the hunt's agent record is the
        triage placeholder (a hunt with no agent record). The check and the claim are one transaction. The
        placeholder is a terminal `skipped` record named by its reason, so an interrupted pass never leaves anything
        `hunt resume` treats as a resumable agent phase; a later triage pass claims and removes it."""
        claimed, before = self._claim_agent_lease(hunt_id, lease_seconds, None, None, initial={
            "state": "skipped", "reason": TRIAGE_PLACEHOLDER})
        return claimed["lease_owner"], before is None or is_triage_placeholder(before)

    def release_triage_lease(self, hunt_id: str, *, owner_token: str, created: bool) -> None:
        """Release a triage pass's lease; the placeholder record is deleted rather than left behind."""
        if not created:
            self.release_agent_lease(hunt_id, owner_token=owner_token)
            return
        with write_txn(self.engine) as c:
            self._fence_agent_lease(c, hunt_id, owner_token)
            # only the placeholder itself: a record anything else changed since (a pending agent handoff keeps the
            # reason but not the state) is released, never deleted
            deleted = c.execute(t.agent_run.delete().where(
                t.agent_run.c.hunt_id == hunt_id, t.agent_run.c.lease_owner == owner_token,
                triage_placeholder_clause()))
            if deleted.rowcount != 1:
                c.execute(t.agent_run.update().where(t.agent_run.c.hunt_id == hunt_id).values(
                    lease_owner=None, lease_until=None, updated_at=utcnow()))

    def release_agent_lease(self, hunt_id: str, *, owner_token: str | None = None) -> None:
        """Release a claimed phase while retaining its existing progress and assessment."""
        with write_txn(self.engine) as c:
            self._fence_agent_lease(c, hunt_id, owner_token)
            c.execute(t.agent_run.update().where(t.agent_run.c.hunt_id == hunt_id).values(
                lease_owner=None, lease_until=None, updated_at=utcnow(),
            ))

    def claim_hunt(self, hunt_id: str, lease_seconds: int, resume: bool = False,
                   now: datetime | None = None, owner_token: str | None = None,
                   agent_only: bool = False) -> dict:
        """Claim a planned hunt or safely reclaim a resumable hunt."""
        if agent_only:
            return self.claim_agent_lease(hunt_id, lease_seconds, now=now, owner_token=owner_token)
        now = now or utcnow()
        owner_token = owner_token or uuid.uuid4().hex
        lease_until = now + timedelta(seconds=lease_seconds)
        with maintenance_lease(self.engine), write_txn(self.engine) as c:
            c.execute(t.hunt.update().where(t.hunt.c.id == hunt_id).values(id=t.hunt.c.id))
            agent_lease = c.execute(select(t.agent_run.c.lease_until).where(
                t.agent_run.c.hunt_id == hunt_id,
            )).scalar_one_or_none()
            if _stored_utc(agent_lease) is not None and _stored_utc(agent_lease) > now:
                raise RuntimeError("the AI agent phase is running; wait for it or let its lease expire")
            current = c.execute(select(t.hunt).where(t.hunt.c.id == hunt_id)).mappings().one()
            state = current["execution_state"]
            action = "hunt.claim"
            if resume:
                if state == "running":
                    current_lease = current["lease_until"]
                    if current_lease is not None:
                        if current_lease.tzinfo is None:
                            current_lease = current_lease.replace(tzinfo=UTC)
                        if current_lease > now:
                            raise RuntimeError(f"hunt {hunt_id} has an active lease")
                    action = "hunt.resume_stale"
                elif state in {"partial", "failed"}:
                    action = "hunt.resume"
                else:
                    raise ValueError(f"hunt {hunt_id} in state {state} cannot be resumed")
            elif state != "planned":
                raise ValueError(f"hunt {hunt_id} in state {state} cannot be claimed")

            values: dict[str, Any] = {
                "execution_state": "running",
                "heartbeat_at": now,
                "lease_until": lease_until,
                "lease_owner": owner_token,
                "ended_at": None,
            }
            if state == "planned":
                values["started_at"] = now
            claim_condition = and_(t.hunt.c.id == hunt_id, t.hunt.c.execution_state == state)
            if state == "running":
                claim_condition = and_(
                    claim_condition,
                    or_(t.hunt.c.lease_until.is_(None), t.hunt.c.lease_until <= now),
                )
            updated = c.execute(t.hunt.update().where(claim_condition).values(**values))
            if updated.rowcount != 1:
                raise RuntimeError(f"hunt {hunt_id} state or lease changed while claiming it")
            c.execute(t.audit_event.insert().values(
                at=now, actor="system", action=action, hunt_id=hunt_id,
                detail={"previous_state": state, "lease_seconds": lease_seconds},
            ))
            claimed = c.execute(select(t.hunt).where(t.hunt.c.id == hunt_id)).mappings().one()
            return dict(claimed)

    def heartbeat_hunt(self, hunt_id: str, lease_seconds: int, now: datetime | None = None,
                       *, owner_token: str | None = None) -> dict:
        now = now or utcnow()
        with write_txn(self.engine) as c:
            conditions = [t.hunt.c.id == hunt_id, t.hunt.c.execution_state == "running"]
            if owner_token is not None:
                conditions.append(t.hunt.c.lease_owner == owner_token)
            updated = c.execute(t.hunt.update().where(*conditions).values(
                heartbeat_at=now, lease_until=now + timedelta(seconds=lease_seconds),
            ))
            if updated.rowcount != 1:
                reason = "lease ownership lost" if owner_token is not None else "is not running"
                raise RuntimeError(f"hunt {hunt_id} {reason}")
            row = c.execute(select(t.hunt).where(t.hunt.c.id == hunt_id)).mappings().one()
            return dict(row)

    FINISHED_STATES: ClassVar[set[str]] = {"completed_within_scope", "partial", "failed", "canceled"}

    # A hunt being deleted: hidden from every reader, refused by every claim, and finished by deleting it again.
    DELETING: ClassVar[str] = "deleting"
    # One deletion transaction removes or reassigns at most this many parent rows (events, overlays, candidates, ...),
    # so it holds SQLite's write lock for a time set by the batch, never by the size of other hunts' data.
    DELETE_BATCH: ClassVar[int] = 500

    def delete_hunt(self, hunt_id: str, actor: str, now: datetime | None = None) -> dict[str, int]:
        """Permanently delete one hunt and everything only it owns. Evidence that another hunt still
        cites is kept and handed to that hunt; shared raw copies are kept while any event cites them.
        Refuses a hunt that may still be executing. The system's own per-hunt records (summaries, maps) go with
        the hunt; records of what people did, and an audit record of the deletion, are kept.

        The hunt is first marked deleting (no reader shows it, no worker can claim it); then its rows go in short
        transactions of at most DELETE_BATCH parent rows each, every lookup served by an index, so a hunt running
        meanwhile in another process waits for one batch at most. Each batch decides, under the write lock, which of
        its events another hunt cites, so a citation committed between batches is honoured. A deletion that stops
        part way leaves the hunt deleting; deleting it again finishes the work."""
        now = now or utcnow()
        self._claim_deletion(hunt_id, actor, now)
        counts: dict[str, int] = {}
        self._delete_owned_events(hunt_id, counts)
        self._delete_own_overlays(hunt_id, counts)
        self._delete_hunt_rows(hunt_id, counts)
        with write_txn(self.engine) as c:
            self._hold_writer(c)
            c.execute(t.hunt.delete().where(t.hunt.c.id == hunt_id, t.hunt.c.execution_state == self.DELETING))
            # the deletion itself stays auditable (audit_event has no foreign key to hunt)
            c.execute(t.audit_event.insert().values(at=now, actor=actor, action="hunt.delete", hunt_id=hunt_id,
                                                    detail={k: str(v) for k, v in counts.items()}))
        return counts

    def _claim_deletion(self, hunt_id: str, actor: str, now: datetime) -> None:
        """Mark the hunt deleting, after checking (under the write lock) that no worker may still run it. A hunt
        already deleting is a deletion that stopped part way: it is taken up again."""
        with write_txn(self.engine) as c:
            self._hold_writer(c)
            h = c.execute(select(t.hunt).where(t.hunt.c.id == hunt_id)).mappings().first()
            if h is None:
                raise KeyError(hunt_id)
            if h["execution_state"] != self.DELETING:
                lease_until = h.get("lease_until")
                if lease_until is not None and lease_until.tzinfo is None:
                    lease_until = lease_until.replace(tzinfo=UTC)
                agent_until = c.execute(select(t.agent_run.c.lease_until).where(
                    t.agent_run.c.hunt_id == hunt_id,
                )).scalar_one_or_none()
                live = ((lease_until is not None and lease_until > now)
                        or (_stored_utc(agent_until) is not None and _stored_utc(agent_until) > now))
                if live:
                    raise ValueError(f"hunt {hunt_id} is {h['execution_state']} with a live worker lease; "
                                     f"let it finish (or wait for the lease to expire) before deleting")
                c.execute(t.hunt.update().where(t.hunt.c.id == hunt_id).values(
                    execution_state=self.DELETING, lease_until=None, lease_owner=None))
                c.execute(t.agent_run.update().where(t.agent_run.c.hunt_id == hunt_id).values(
                    lease_until=None, lease_owner=None))
                c.execute(t.audit_event.insert().values(at=now, actor=actor, action="hunt.delete_started",
                                                        hunt_id=hunt_id,
                                                        detail={"previous_state": h["execution_state"]}))
        self._exec_holders.pop(hunt_id, None)

    def deleting_hunts(self) -> list[str]:
        """Hunts whose deletion stopped part way (deleting one again finishes it)."""
        with self.engine.connect() as c:
            return list(c.execute(select(t.hunt.c.id).where(t.hunt.c.execution_state == self.DELETING)
                                  .order_by(t.hunt.c.id)).scalars())

    def _deletion_batches(self, step) -> None:
        """Run `step(connection)` in its own write transaction, holding the lock from its first read, until it
        reports that it found nothing left to do."""
        while True:
            with write_txn(self.engine) as c:
                self._hold_writer(c)
                if not step(c):
                    return

    @staticmethod
    def _event_users(c, hunt_id: str, ids: list[str]) -> dict[str, tuple[str, set[str]]]:
        """For each of `ids` (events `hunt_id` owns) that another hunt uses: (its new owner, every hunt using it).
        Event IDs are global and the first hunt to store an event owns the row, so other hunts depend on it through
        their findings' cited events, the events their investigation steps and expansion links cite, their own entity
        links, their scoped citation overlays, their observation markers and their baseline observations' first
        events. Each is one indexed lookup per batch. The new owner is the lowest hunt id in the first of those kinds
        that has one."""
        kinds: list[dict[str, set[str]]] = [{} for _ in range(6)]
        queries = (
            select(t.candidate_event.c.event_id, t.candidate_event.c.hunt_id).where(
                t.candidate_event.c.event_id.in_(ids), t.candidate_event.c.hunt_id != hunt_id),
            select(t.event_step_ref.c.event_id, t.event_step_ref.c.hunt_id).where(
                t.event_step_ref.c.event_id.in_(ids), t.event_step_ref.c.hunt_id != hunt_id),
            select(t.event_entity.c.event_id, t.entity.c.hunt_id).join(
                t.entity, t.entity.c.id == t.event_entity.c.entity_id).where(
                t.event_entity.c.event_id.in_(ids), t.entity.c.hunt_id != hunt_id),
            select(t.event_citation.c.event_id, t.event_citation.c.hunt_id).where(
                t.event_citation.c.event_id.in_(ids), t.event_citation.c.hunt_id != hunt_id),
            select(t.event_observation.c.event_id, t.event_observation.c.hunt_id).where(
                t.event_observation.c.event_id.in_(ids), t.event_observation.c.hunt_id != hunt_id),
            observation_citations_query(hunt_id, ids),
        )
        for kind, query in zip(kinds, queries, strict=True):
            for event_id, user in c.execute(query):
                kind.setdefault(event_id, set()).add(user)
        users: dict[str, tuple[str, set[str]]] = {}
        for event_id in ids:
            owner = next((min(kind[event_id]) for kind in kinds if kind.get(event_id)), None)
            if owner is not None:
                users[event_id] = (owner, set().union(*(kind.get(event_id, set()) for kind in kinds)))
        return users

    def _drop_unreferenced_raw(self, c, raw_ids: set[str], counts: dict[str, int]) -> None:
        """Delete the raw copies among `raw_ids` that no stored event or citation overlay cites any more."""
        r = t.raw_record
        for chunk in _chunks(sorted(raw_ids), ID_CHUNK):
            counts["raw_records"] = counts.get("raw_records", 0) + (c.execute(r.delete().where(
                r.c.id.in_(chunk),
                ~select(t.event_raw_ref.c.raw_id).where(t.event_raw_ref.c.raw_id == r.c.id).exists(),
            )).rowcount or 0)

    def _delete_owned_events(self, hunt_id: str, counts: dict[str, int]) -> None:
        """The hunt's own stable events, one batch at a time: an event another hunt uses is handed to that hunt,
        the rest go with this hunt's own overlays and entity links on them, and so do the raw copies they leave
        uncited."""
        counts.setdefault("events_kept_for_other_hunts", 0)
        counts.setdefault("typed_events", 0)
        ev, cit = t.typed_event, t.event_citation

        def step(c) -> bool:
            # no order: every row read is reassigned or deleted in this transaction, so the next read finds new rows
            rows = c.execute(select(ev.c.id, ev.c.raw_ids).where(ev.c.hunt_id == hunt_id)
                             .limit(self.DELETE_BATCH)).all()
            if not rows:
                return False
            ids = [row.id for row in rows]
            users = self._event_users(c, hunt_id, ids)
            touched: set[str] = set()
            overlays = {
                (row["event_id"], row["hunt_id"]): dict(row)
                for row in c.execute(select(cit).where(cit.c.event_id.in_(sorted(users)))).mappings()
            } if users else {}
            for event_id, (owner, using) in users.items():
                overlay = overlays.get((event_id, owner))
                values: dict[str, Any] = {"hunt_id": owner}
                if overlay is not None:
                    # Hunts whose identical observation needed no overlay currently fall through to the stable row.
                    # Preserve that exact old row before replacing it with another hunt's differing overlay.
                    stable = c.execute(select(ev.c.event, ev.c.raw_ids).where(ev.c.id == event_id)).mappings().one()
                    for fallback_hunt in sorted(using - {owner}):
                        if (event_id, fallback_hunt) in overlays:
                            continue
                        c.execute(cit.insert().values(hunt_id=fallback_hunt, event_id=event_id,
                                                      event=stable["event"], raw_ids=stable["raw_ids"]))
                    touched.update(stable["raw_ids"] or [])
                    values.update(event=overlay["event"], raw_ids=overlay["raw_ids"])
                    normalizer = (overlay["event"] or {}).get("normalizer")
                    if isinstance(normalizer, str):
                        values["normalizer"] = normalizer
                c.execute(ev.update().where(ev.c.id == event_id).values(**values))
                # the new owner observed the event by owning it: its marker row says nothing more
                c.execute(t.event_observation.delete().where(
                    t.event_observation.c.hunt_id == owner, t.event_observation.c.event_id == event_id))
                if overlay is not None:
                    c.execute(cit.delete().where(cit.c.hunt_id == owner, cit.c.event_id == event_id))
            drop = [row for row in rows if row.id not in users]
            drop_ids = [row.id for row in drop]
            for row in drop:
                touched.update(row.raw_ids or [])
            if drop_ids:
                # this hunt's own overlays on its own events (a later differing copy it retrieved) go with them
                touched.update(raw for (raw_ids,) in c.execute(select(cit.c.raw_ids).where(
                    cit.c.hunt_id == hunt_id, cit.c.event_id.in_(drop_ids))) for raw in raw_ids or [])
                counts["event_citations"] = counts.get("event_citations", 0) + (c.execute(cit.delete().where(
                    cit.c.hunt_id == hunt_id, cit.c.event_id.in_(drop_ids))).rowcount or 0)
                counts["entity_links"] = counts.get("entity_links", 0) + (c.execute(t.event_entity.delete().where(
                    t.event_entity.c.event_id.in_(drop_ids))).rowcount or 0)
                counts["typed_events"] += c.execute(ev.delete().where(ev.c.id.in_(drop_ids))).rowcount or 0
            self._drop_unreferenced_raw(c, touched, counts)
            counts["events_kept_for_other_hunts"] += len(users)
            return True

        self._deletion_batches(step)

    def _delete_own_overlays(self, hunt_id: str, counts: dict[str, int]) -> None:
        """The hunt's citation overlays on events other hunts own, then the raw copies only they cited."""
        cit = t.event_citation

        def step(c) -> bool:
            rows = c.execute(select(cit.c.event_id, cit.c.raw_ids).where(cit.c.hunt_id == hunt_id)
                             .limit(self.DELETE_BATCH)).all()
            if not rows:
                return False
            counts["event_citations"] = counts.get("event_citations", 0) + (c.execute(cit.delete().where(
                cit.c.hunt_id == hunt_id, cit.c.event_id.in_([row.event_id for row in rows]))).rowcount or 0)
            self._drop_unreferenced_raw(c, {raw for row in rows for raw in row.raw_ids or []}, counts)
            return True

        self._deletion_batches(step)

    def _batched_rows(self, name: str | None, table, where, *, values: dict | None = None,
                      counts: dict[str, int]) -> None:
        """Delete (or, with `values`, update) the rows of `table` matching `where(table)`, at most DELETE_BATCH per
        transaction, selected by primary key (rowid when it has none) through the index `where` is served by. An
        update's `where` must stop matching the rows it changed."""
        key = list(table.primary_key.columns)

        def step(c) -> bool:
            batch = table.alias("batch")
            if key:
                picked = select(*(batch.c[column.name] for column in key))
                target = (key[0] if len(key) == 1 else tuple_(*key)).in_(
                    picked.select_from(batch).where(*where(batch)).limit(self.DELETE_BATCH))
            else:
                target = literal_column("rowid").in_(select(literal_column("batch.rowid")).select_from(batch)
                                                     .where(*where(batch)).limit(self.DELETE_BATCH))
            if values is None:
                done = c.execute(table.delete().where(target)).rowcount or 0
            else:
                done = c.execute(table.update().where(target).values(**values)).rowcount or 0
            if name is not None:
                counts[name] = counts.get(name, 0) + done
            return done >= self.DELETE_BATCH

        self._deletion_batches(step)

    def _batched_parents(self, name: str, table, hunt_id: str, children, *, counts: dict[str, int]) -> None:
        """Delete the hunt's rows of `table` a batch at a time, each batch's child rows first, also in bounded
        batches. `children`: (count name or None, child table, child column referencing table.id, values): the child
        rows are deleted, or with `values` updated (detached)."""
        while True:
            with self.engine.connect() as c:
                ids = list(c.execute(select(table.c.id).where(table.c.hunt_id == hunt_id)
                                     .limit(self.DELETE_BATCH)).scalars())
            if not ids:
                return
            for child_name, child, column, values in children:
                self._batched_rows(child_name, child, lambda alias, column=column, ids=ids: (
                    alias.c[column].in_(ids),), values=values, counts=counts)
            with write_txn(self.engine) as c:
                self._hold_writer(c)
                counts[name] = counts.get(name, 0) + (c.execute(table.delete().where(
                    table.c.id.in_(ids))).rowcount or 0)

    def _delete_hunt_rows(self, hunt_id: str, counts: dict[str, int]) -> None:
        """Every other row of the hunt, child tables first, each in bounded batches."""

        def by_hunt(name, table, *extra):
            self._batched_rows(name, table, lambda alias: (alias.c.hunt_id == hunt_id, *(
                condition(alias) for condition in extra)), counts=counts)

        # Rows that would otherwise go by ON DELETE CASCADE with the hunt row (baseline carry and window state, report
        # appendices, per-anchor budgets): in bounded batches first, children before parents, so the hunt row's own
        # delete cascades to nothing.
        for table in reversed(t.metadata.sorted_tables):
            if "hunt_id" in table.c and any(fk.ondelete == "CASCADE" for fk in table.c.hunt_id.foreign_keys):
                by_hunt({"report_host": "report_hosts", "zeek_link_budget": "zeek_link_budgets",
                         "candidate_event": "candidate_events"}.get(table.name, table.name), table)
        # Break nullable back-references, then remove the agent graph child-first.
        # (found through the hunt's sessions and hypotheses, so a batch never walks every call or finding of the hunt)
        sessions = select(t.agent_session.c.id).where(t.agent_session.c.hunt_id == hunt_id)
        hypotheses = select(t.agent_hypothesis.c.id).where(t.agent_hypothesis.c.hunt_id == hunt_id)
        self._batched_rows(None, t.model_call, lambda a: (a.c.session_id.in_(sessions), a.c.hunt_id == hunt_id),
                           values={"session_id": None}, counts=counts)
        self._batched_rows(None, t.candidate, lambda a: (a.c.agent_hypothesis_id.in_(hypotheses),
                                                         a.c.hunt_id == hunt_id),
                           values={"agent_hypothesis_id": None}, counts=counts)
        for table in (t.agent_tool_call, t.agent_note, t.agent_rule_request, t.agent_link,
                      t.agent_hypothesis_cite, t.agent_hypothesis_event, t.agent_assessment,
                      t.agent_raw_record, t.agent_session, t.agent_hypothesis, t.agent_run,
                      t.mention, t.mention_loss, t.mention_scan):
            by_hunt(table.name, table)
        # the journal is written by triggers until the rows above are gone, so it goes after them
        by_hunt("agent_changes", t.agent_change)
        # the citation index of the hunt's findings; deleting a finding would otherwise remove its rows one by one
        by_hunt("candidate_events", t.candidate_event)

        # detach shared hunts from this one
        with write_txn(self.engine) as c:
            self._hold_writer(c)
            c.execute(t.hunt.update().where(t.hunt.c.parent_hunt_id == hunt_id).values(parent_hunt_id=None))
        for name, table in (("analyst_links", t.analyst_link), ("agent_page_items", t.agent_page_item),
                            ("agent_page_plans", t.agent_page_plan), ("agent_aliases", t.agent_alias),
                            ("expansion_links", t.expansion_link), ("zeek_link_budgets", t.zeek_link_budget),
                            ("expansion_anchors", t.expansion_anchor),
                            ("baseline_observations", t.baseline_observation),
                            ("baseline_snapshots", t.baseline_snapshot),
                            # a deleted hunt no longer holds history back: its marks go with it
                            ("baseline_exclusions_incomplete", t.baseline_exclusions_incomplete)):
            by_hunt(name, table)
        # Baseline segments are site history counted from the source, not this hunt's data: the ones it built or
        # derived from its window stay active for every later hunt (their ids are content-derived, and other
        # hunts' snapshots name them), and the hunt id on them remains as provenance. Its cited-key exclusion
        # ledger stays too, so the segments' exclusion digests stay current. Only a segment it was still
        # building is unfinished work of this hunt alone, and is revoked.
        with write_txn(self.engine) as c:
            self._hold_writer(c)
            counts["baseline_segments_revoked"] = c.execute(t.baseline_segment.update().where(
                t.baseline_segment.c.built_by_hunt_id == hunt_id, t.baseline_segment.c.status == "building",
            ).values(status="revoked")).rowcount or 0
            counts["baseline_segments_kept"] = c.execute(
                select(func.count()).select_from(t.baseline_segment).where(or_(
                    t.baseline_segment.c.source_hunt_id == hunt_id,
                    t.baseline_segment.c.built_by_hunt_id == hunt_id,
                ), t.baseline_segment.c.status != "revoked")).scalar_one()
        for name, table in (("finding_ranks", t.finding_rank), ("ai_triage_groups", t.ai_triage_group),
                            ("entity_ranks", t.entity_rank)):
            by_hunt(name, table)
        self._batched_parents("candidates", t.candidate, hunt_id, [
            ("disposition_events", t.disposition_event, "candidate_id", None),
            ("candidate_hosts", t.candidate_host, "candidate_id", None),
        ], counts=counts)
        by_hunt("model_calls", t.model_call)
        self._batched_parents("cases", t.case, hunt_id, [("case_steps", t.case_step, "case_id", None)],
                              counts=counts)
        self._batched_parents("entities", t.entity, hunt_id, [("entity_links", t.event_entity, "entity_id", None)],
                              counts=counts)
        by_hunt("event_observations", t.event_observation)
        by_hunt("event_step_refs", t.event_step_ref)
        by_hunt("normalization_errors", t.normalization_error)
        by_hunt("rule_cells", t.rule_run)
        # shared raw copies another hunt keeps are detached from this hunt's tasks before the tasks go
        self._batched_parents("tasks", t.task, hunt_id, [(None, t.raw_record, "first_task_id",
                                                          {"first_task_id": None})], counts=counts)
        for name, table in (("report_revisions", t.report_manifest),
                            ("report_hosts", t.report_host), ("report_zeek_visibility", t.report_zeek_visibility),
                            ("source_profiles", t.source_profile), ("stop_requests", t.hunt_stop_request),
                            ("budget_extensions", t.hunt_budget_extension), ("hunt_processes", t.hunt_process)):
            by_hunt(name, table)
        self._exec_holders.pop(hunt_id, None)
        by_hunt("audit_records", t.audit_event, lambda a: a.c.actor == SYSTEM_ACTOR)

    def purge_orphan_audit(self) -> int:
        """Remove the system's per-hunt records whose hunt no longer exists (left by deletions made before
        deletion removed them); records of what people did are kept. Returns how many were removed."""
        with write_txn(self.engine) as c:
            return c.execute(t.audit_event.delete().where(
                t.audit_event.c.actor == SYSTEM_ACTOR, t.audit_event.c.hunt_id.is_not(None),
                t.audit_event.c.hunt_id.not_in(select(t.hunt.c.id)),
            )).rowcount or 0

    def hunts_with_live_lease(self, now: datetime | None = None) -> list[str]:
        """Hunts with either unexpired worker lease, including completed detection runs."""
        now = now or utcnow()
        query = (select(t.hunt.c.id).outerjoin(t.agent_run, t.agent_run.c.hunt_id == t.hunt.c.id)
                 .where(or_(t.hunt.c.lease_until > now, t.agent_run.c.lease_until > now))
                 .order_by(t.hunt.c.id))
        with self.engine.connect() as c:
            return list(c.execute(query).scalars())

    def deletion_preview(self, hunt_id: str) -> dict[str, int]:
        with self.engine.connect() as c:
            def n(table, col):
                return c.execute(select(func.count()).select_from(table).where(col == hunt_id)).scalar_one()
            return {"candidates": n(t.candidate, t.candidate.c.hunt_id),
                    "typed_events": n(t.typed_event, t.typed_event.c.hunt_id),
                    "tasks": n(t.task, t.task.c.hunt_id), "cases": n(t.case, t.case.c.hunt_id),
                    "report_revisions": n(t.report_manifest, t.report_manifest.c.hunt_id)}

    def latest_audit(self, hunt_id: str, action: str) -> dict | None:
        query = (select(t.audit_event)
                 .where(t.audit_event.c.hunt_id == hunt_id, t.audit_event.c.action == action)
                 .order_by(t.audit_event.c.id.desc()))
        with self.engine.connect() as c:
            row = c.execute(query).mappings().first()
            return dict(row) if row else None

    def audit_trail(self, hunt_id: str, action: str, *, limit: int = 20) -> tuple[list[dict], int]:
        """The latest `limit` audit records of one action for a hunt, oldest first, and how many there are in all."""
        where = (t.audit_event.c.hunt_id == hunt_id, t.audit_event.c.action == action)
        with self.engine.connect() as c:
            rows = [dict(row) for row in c.execute(select(t.audit_event).where(*where)
                                                   .order_by(t.audit_event.c.id.desc()).limit(limit)).mappings()]
            total = int(c.execute(select(func.count()).select_from(t.audit_event).where(*where)).scalar_one())
        return rows[::-1], total

    def create_agent_page_plan(self, hunt_id: str, cursor: str, identity: dict,
                               summary: dict, items: Iterable[dict], *, owner_token: str | None = None) -> dict:
        """Persist a snapshot as bounded rows; never one hunt-sized JSON value."""
        with write_txn(self.engine) as connection:
            self._fence_agent_lease(connection, hunt_id, owner_token)
            existing = connection.execute(select(t.agent_page_plan).where(
                t.agent_page_plan.c.hunt_id == hunt_id,
                t.agent_page_plan.c.cursor == cursor,
            )).mappings().first()
            if existing is not None:
                if existing["identity"] != identity:
                    raise ValueError("page cursor already belongs to a different request")
                return dict(existing)
            existing_items = self._check_agent_page_quota(connection, hunt_id, identity)
            connection.execute(t.agent_page_plan.insert().values(
                hunt_id=hunt_id, cursor=cursor, identity=identity, summary=summary,
                item_count=0, created_at=utcnow(),
            ))
            count = 0
            batch = []
            for payload in items:
                batch.append({
                    "hunt_id": hunt_id, "cursor": cursor, "ordinal": count,
                    "payload": payload,
                })
                count += 1
                if existing_items + count > AGENT_PAGE_ITEM_LIMIT:
                    raise ValueError("agent page item quota exceeded")
                if len(batch) == 500:
                    connection.execute(t.agent_page_item.insert(), batch)
                    batch = []
            if batch:
                connection.execute(t.agent_page_item.insert(), batch)
            connection.execute(t.agent_page_plan.update().where(
                t.agent_page_plan.c.hunt_id == hunt_id,
                t.agent_page_plan.c.cursor == cursor,
            ).values(item_count=count))
        return {"hunt_id": hunt_id, "cursor": cursor, "identity": identity,
                "summary": summary, "item_count": count}

    @staticmethod
    def _plan_session(identity: dict) -> str:
        return str(identity.get("session_id") or "read-only")

    def _check_agent_page_quota(self, connection, hunt_id: str, identity: dict) -> int:
        session = self._plan_session(identity)
        plans = int(connection.execute(select(func.count()).select_from(t.agent_page_plan).where(
            t.agent_page_plan.c.hunt_id == hunt_id,
            func.coalesce(func.json_extract(t.agent_page_plan.c.identity, "$.session_id"), "read-only") == session,
        )).scalar_one())
        items = int(connection.execute(select(func.count()).select_from(
            t.agent_page_item.join(t.agent_page_plan, and_(
                t.agent_page_plan.c.hunt_id == t.agent_page_item.c.hunt_id,
                t.agent_page_plan.c.cursor == t.agent_page_item.c.cursor,
            )),
        ).where(
            t.agent_page_plan.c.hunt_id == hunt_id,
            func.coalesce(func.json_extract(
                t.agent_page_plan.c.identity, "$.session_id",
            ), "read-only") == session,
        )).scalar_one())
        if plans >= AGENT_PAGE_PLAN_LIMIT:
            raise ValueError("agent page plan quota exceeded")
        if items >= AGENT_PAGE_ITEM_LIMIT:
            raise ValueError("agent page item quota exceeded")
        return items

    def agent_page_headroom(self, hunt_id: str, identity: dict) -> tuple[int, int]:
        """How many more page plans and page items the session that `identity` names may store."""
        with self.engine.connect() as connection:
            session = self._plan_session(identity)
            plans = int(connection.execute(select(func.count()).select_from(t.agent_page_plan).where(
                t.agent_page_plan.c.hunt_id == hunt_id,
                func.coalesce(func.json_extract(t.agent_page_plan.c.identity, "$.session_id"), "read-only") == session,
            )).scalar_one())
            items = int(connection.execute(select(func.count()).select_from(
                t.agent_page_item.join(t.agent_page_plan, and_(
                    t.agent_page_plan.c.hunt_id == t.agent_page_item.c.hunt_id,
                    t.agent_page_plan.c.cursor == t.agent_page_item.c.cursor,
                )),
            ).where(
                t.agent_page_plan.c.hunt_id == hunt_id,
                func.coalesce(func.json_extract(
                    t.agent_page_plan.c.identity, "$.session_id",
                ), "read-only") == session,
            )).scalar_one())
        return max(0, AGENT_PAGE_PLAN_LIMIT - plans), max(0, AGENT_PAGE_ITEM_LIMIT - items)

    def agent_page_plan(self, hunt_id: str, cursor: str) -> dict | None:
        query = select(t.agent_page_plan).where(
            t.agent_page_plan.c.hunt_id == hunt_id, t.agent_page_plan.c.cursor == cursor,
        )
        with self.engine.connect() as connection:
            row = connection.execute(query).mappings().first()
            return dict(row) if row else None

    def agent_page_items(self, hunt_id: str, cursor: str, *, offset: int,
                         limit: int) -> list[dict]:
        query = (select(t.agent_page_item.c.payload)
                 .where(t.agent_page_item.c.hunt_id == hunt_id,
                        t.agent_page_item.c.cursor == cursor)
                 .order_by(t.agent_page_item.c.ordinal).offset(offset).limit(limit))
        with self.engine.connect() as connection:
            return [dict(payload) for payload in connection.execute(query).scalars()]

    def agent_page_items_by_kind(self, hunt_id: str, cursor: str, kind: str, *,
                                 offset: int, limit: int) -> list[dict]:
        query = (select(t.agent_page_item.c.payload)
                 .where(t.agent_page_item.c.hunt_id == hunt_id,
                        t.agent_page_item.c.cursor == cursor,
                        func.json_extract(t.agent_page_item.c.payload, "$.kind") == kind)
                 .order_by(t.agent_page_item.c.ordinal).offset(offset).limit(limit))
        with self.engine.connect() as connection:
            return [dict(payload) for payload in connection.execute(query).scalars()]

    def agent_incident_index_item(self, hunt_id: str, alias: str) -> dict | None:
        query = (select(t.agent_page_item.c.payload)
                 .join(t.agent_page_plan, and_(
                     t.agent_page_plan.c.hunt_id == t.agent_page_item.c.hunt_id,
                     t.agent_page_plan.c.cursor == t.agent_page_item.c.cursor,
                 )).where(
                     t.agent_page_plan.c.hunt_id == hunt_id,
                     func.json_extract(t.agent_page_plan.c.identity, "$.kind") == "incident_index",
                     func.json_extract(t.agent_page_item.c.payload, "$.header.alias") == alias,
                 ).order_by(t.agent_page_plan.c.created_at.desc()).limit(1))
        with self.engine.connect() as connection:
            payload = connection.execute(query).scalar()
            return dict(payload) if payload is not None else None

    def create_candidate_page_plan(self, hunt_id: str, cursor: str, identity: dict,
                                   summary: dict, *, lane: str | None = None,
                                   rule_id: str | None = None,
                                   entity: tuple[str, str] | None = None,
                                   lanes: tuple[str, ...] | None = None,
                                   owner_token: str | None = None) -> dict:
        """Snapshot matching candidate ids with a stable SQL sort and bounded Python batches."""
        where = [t.candidate.c.hunt_id == hunt_id]
        if lane is not None:
            where.append(t.candidate.c.lane == lane)
        if lanes is not None:
            where.append(t.candidate.c.lane.in_(lanes))
        if rule_id is not None:
            where.append(t.candidate.c.rule_id == rule_id)
        if entity is not None:
            values = func.json_each(t.candidate.c.entities).table_valued("key", "value").alias("entities")
            where.append(select(1).select_from(values).where(
                func.json_extract(values.c.value, "$[0]") == entity[0],
                func.json_extract(values.c.value, "$[1]") == entity[1],
            ).exists())
        with write_txn(self.engine) as connection:
            self._fence_agent_lease(connection, hunt_id, owner_token)
            existing = connection.execute(select(t.agent_page_plan).where(
                t.agent_page_plan.c.hunt_id == hunt_id,
                t.agent_page_plan.c.cursor == cursor,
            )).mappings().first()
            if existing is not None:
                if existing["identity"] != identity:
                    raise ValueError("page cursor already belongs to a different request")
                return dict(existing)
            high_water = int(connection.execute(select(func.coalesce(func.max(
                literal_column("candidate.rowid"),
            ), 0)).select_from(t.candidate).where(
                t.candidate.c.hunt_id == hunt_id,
            )).scalar_one())
            where.append(literal_column("candidate.rowid") <= high_water)
            count = int(connection.execute(select(func.count()).select_from(t.candidate).where(
                *where,
            )).scalar_one())
            stored_membership = lane is not None or rule_id is not None or entity is not None
            # With the hunt's final ranking the snapshot lists its findings in report order (`_report_order`).
            rank_state = _rank_state(connection, hunt_id)
            ranked = rank_state[1] > 0
            segments = _segment_sizes(connection, hunt_id, where) if ranked and not stored_membership else None
            if stored_membership and count > CANDIDATE_FILTER_SNAPSHOT_LIMIT:
                raise ValueError(
                    "filtered candidate snapshot exceeds its bounded membership cap; "
                    "page the unfiltered finding index instead",
                )
            existing_items = self._check_agent_page_quota(connection, hunt_id, identity)
            if stored_membership and existing_items + count > AGENT_PAGE_ITEM_LIMIT:
                raise ValueError("agent page item quota exceeded")
            stored_summary = {**summary, "candidate_snapshot": {
                "rowid_high_water": high_water,
                "lane": lane, "rule_id": rule_id, "entity": list(entity) if entity else None,
                "lanes": list(lanes) if lanes else None,
                "membership": "persisted" if stored_membership else "live_keyset",
                **({"order": "rank", "rank_state": rank_state, "segments": segments} if ranked else {}),
            }}
            connection.execute(t.agent_page_plan.insert().values(
                hunt_id=hunt_id, cursor=cursor, identity=identity, summary=stored_summary,
                item_count=count, created_at=utcnow(),
            ))
            if stored_membership:
                batch = []
                members = (_report_order(select(t.candidate.c.id), hunt_id).where(*where) if ranked
                           else select(t.candidate.c.id).where(*where).order_by(t.candidate.c.id))
                for ordinal, candidate_id in enumerate(connection.execute(members).scalars()):
                    batch.append({
                        "hunt_id": hunt_id, "cursor": cursor, "ordinal": ordinal,
                        "payload": {"kind": "candidate_member", "id": candidate_id},
                    })
                    if len(batch) == 500:
                        connection.execute(t.agent_page_item.insert(), batch)
                        batch = []
                if batch:
                    connection.execute(t.agent_page_item.insert(), batch)
        return {"hunt_id": hunt_id, "cursor": cursor, "identity": identity,
                "summary": stored_summary, "item_count": count}

    def candidate_page_plan_rows(self, hunt_id: str, cursor: str, *, offset: int,
                                 limit: int) -> list[dict]:
        plan = self.agent_page_plan(hunt_id, cursor)
        if plan is None or "candidate_snapshot" not in plan["summary"]:
            return []
        snapshot = plan["summary"]["candidate_snapshot"]
        if snapshot.get("membership") == "persisted":
            items = self.agent_page_items(hunt_id, cursor, offset=offset, limit=limit)
            ids = [str(item["id"]) for item in items]
            if not ids:
                return []
            aliases = t.agent_alias.alias("candidate_page_alias")
            query = (select(t.candidate, aliases.c.alias.label("_alias")).outerjoin(
                aliases, and_(
                    aliases.c.hunt_id == t.candidate.c.hunt_id,
                    aliases.c.kind == "F", aliases.c.target_id == t.candidate.c.id,
                ),
            ).where(
                t.candidate.c.hunt_id == hunt_id, t.candidate.c.id.in_(ids),
            ))
            if snapshot.get("order") == "rank":
                query = _with_rank_section(query, hunt_id)
            with self.engine.connect() as connection:
                by_id = {str(row["id"]): dict(row) for row in connection.execute(query).mappings()}
            if len(by_id) != len(ids):
                raise ValueError("candidate snapshot membership changed during paging")
            return [by_id[candidate_id] for candidate_id in ids]
        where = [
            t.candidate.c.hunt_id == hunt_id,
            literal_column("candidate.rowid") <= int(snapshot["rowid_high_water"]),
        ]
        if snapshot.get("lane") is not None:
            where.append(t.candidate.c.lane == snapshot["lane"])
        if snapshot.get("lanes") is not None:
            where.append(t.candidate.c.lane.in_(snapshot["lanes"]))
        if snapshot.get("rule_id") is not None:
            where.append(t.candidate.c.rule_id == snapshot["rule_id"])
        entity = snapshot.get("entity")
        if entity is not None:
            values = func.json_each(t.candidate.c.entities).table_valued("key", "value").alias("entities")
            where.append(select(1).select_from(values).where(
                func.json_extract(values.c.value, "$[0]") == entity[0],
                func.json_extract(values.c.value, "$[1]") == entity[1],
            ).exists())
        # Candidate identifiers are immutable. Derive the page boundary once, then
        # fetch with a keyset predicate so lane/priority updates cannot move an item
        # across an OFFSET boundary. A deletion changes the snapshot cardinality and
        # is reported instead of silently skipping a surviving finding.
        with self.engine.connect() as connection:
            current_count = int(connection.execute(
                select(func.count()).select_from(t.candidate).where(*where),
            ).scalar_one())
            if current_count != int(plan["item_count"]):
                raise ValueError("candidate snapshot membership changed during paging")
            if snapshot.get("order") == "rank":
                return _report_order_page(connection, hunt_id, snapshot, where, offset=offset, limit=limit,
                                          total=current_count)
            if offset:
                boundary = connection.execute(
                    select(t.candidate.c.id).where(*where).order_by(t.candidate.c.id)
                    .offset(offset - 1).limit(1),
                ).scalar()
                if boundary is None:
                    return []
                where.append(t.candidate.c.id > boundary)
            aliases = t.agent_alias.alias("candidate_page_alias")
            query = (select(t.candidate, aliases.c.alias.label("_alias")).outerjoin(
                aliases, and_(
                    aliases.c.hunt_id == t.candidate.c.hunt_id,
                    aliases.c.kind == "F", aliases.c.target_id == t.candidate.c.id,
                ),
            ).where(*where).order_by(t.candidate.c.id).limit(limit))
            return [dict(row) for row in connection.execute(query).mappings()]

    def create_entity_event_page_plan(self, hunt_id: str, cursor: str, identity: dict,
                                      entity_id: str, *, owner_token: str | None = None) -> dict:
        with write_txn(self.engine) as connection:
            self._fence_agent_lease(connection, hunt_id, owner_token)
            existing = connection.execute(select(t.agent_page_plan).where(
                t.agent_page_plan.c.hunt_id == hunt_id,
                t.agent_page_plan.c.cursor == cursor,
            )).mappings().first()
            if existing is not None:
                if existing["identity"] != identity:
                    raise ValueError("page cursor already belongs to a different request")
                return dict(existing)
            base = t.typed_event.join(
                t.event_entity, t.event_entity.c.event_id == t.typed_event.c.id,
            )
            high_water = int(connection.execute(select(func.coalesce(func.max(
                literal_column("typed_event.rowid"),
            ), 0)).select_from(base).where(
                t.event_entity.c.entity_id == entity_id,
            )).scalar_one())
            total = int(connection.execute(
                select(func.count()).select_from(base).where(
                    t.event_entity.c.entity_id == entity_id,
                    literal_column("typed_event.rowid") <= high_water,
                ),
            ).scalar_one())
            families = {str(family): int(count) for family, count in connection.execute(
                select(t.typed_event.c.family, func.count()).select_from(base)
                .where(t.event_entity.c.entity_id == entity_id,
                       literal_column("typed_event.rowid") <= high_water)
                .group_by(t.typed_event.c.family).order_by(t.typed_event.c.family),
            )}
            self._check_agent_page_quota(connection, hunt_id, identity)
            summary = {"families": families, "entity_snapshot": {
                "entity_id": entity_id, "rowid_high_water": high_water,
            }}
            connection.execute(t.agent_page_plan.insert().values(
                hunt_id=hunt_id, cursor=cursor, identity=identity, summary=summary,
                item_count=total, created_at=utcnow(),
            ))
        return {"hunt_id": hunt_id, "cursor": cursor, "identity": identity,
                "summary": summary, "item_count": total}

    def entity_event_page_plan_ids(self, hunt_id: str, cursor: str, *, offset: int,
                                   limit: int) -> list[str]:
        plan = self.agent_page_plan(hunt_id, cursor)
        if plan is None or "entity_snapshot" not in plan["summary"]:
            return []
        snapshot = plan["summary"]["entity_snapshot"]
        query = (select(t.typed_event.c.id)
                 .join(t.event_entity, t.event_entity.c.event_id == t.typed_event.c.id)
                 .where(t.event_entity.c.entity_id == snapshot["entity_id"],
                        literal_column("typed_event.rowid") <= int(snapshot["rowid_high_water"]))
                 .order_by(t.typed_event.c.ts, t.typed_event.c.id).offset(offset).limit(limit))
        with self.engine.connect() as connection:
            return [str(value) for value in connection.execute(query).scalars()]

    def entity_event_fingerprint(self, entity_id: str) -> str:
        query = (select(t.typed_event.c.id, t.typed_event.c.ts)
                 .join(t.event_entity, t.event_entity.c.event_id == t.typed_event.c.id)
                 .where(t.event_entity.c.entity_id == entity_id)
                 .order_by(t.typed_event.c.ts, t.typed_event.c.id))
        fingerprint = hashlib.sha256()
        with self.engine.connect() as connection:
            for event_id, event_ts in connection.execution_options(yield_per=500).execute(query):
                fingerprint.update(f"{event_ts!s}\0{event_id}\n".encode())
        return fingerprint.hexdigest()

    VALID: ClassVar = {
        "planned": {"running", "canceled"},
        "running": {"paused", "completed_within_scope", "partial", "failed", "canceled"},
        "paused": {"running", "canceled", "partial"},
        "partial": {"running"},
        "failed": {"running"},
    }

    def set_hunt_state(self, hunt_id: str, state: str, actor: str = "system",
                       owner_token: str | None = None, *, pending_agent_owner_token: str | None = None,
                       pending_agent_lease_seconds: int | None = None,
                       pending_agent_now: datetime | None = None, **extra):
        if (pending_agent_owner_token is None) != (pending_agent_lease_seconds is None):
            raise ValueError("pending agent work requires both owner token and lease seconds")
        if pending_agent_lease_seconds is not None and pending_agent_lease_seconds <= 0:
            raise ValueError("agent lease_seconds must be positive")
        with write_txn(self.engine) as c:
            self._fence_lease(c, hunt_id, owner_token)
            cur = c.execute(select(t.hunt.c.execution_state).where(t.hunt.c.id == hunt_id)).scalar_one()
            if state != cur and state not in self.VALID.get(cur, set()):
                raise ValueError(f"invalid hunt transition {cur} -> {state}")
            vals: dict[str, Any] = {"execution_state": state, **extra}
            if state == "running" and cur == "planned":
                vals["started_at"] = utcnow()
            if state in ("completed_within_scope", "partial", "failed", "canceled"):
                vals["ended_at"] = utcnow()
                vals["lease_until"] = None
                vals["lease_owner"] = None
            c.execute(t.hunt.update().where(t.hunt.c.id == hunt_id).values(**vals))
            if state in self.ENDED_STATES:
                self._narrow_unfinished_windows(c, hunt_id, state)
            if pending_agent_owner_token is not None:
                now = pending_agent_now or utcnow()
                pending = {"hunt_id": hunt_id, "state": "pending", "prompt_digests": {}, "provider": {},
                           "lease_owner": pending_agent_owner_token,
                           "lease_until": now + timedelta(seconds=pending_agent_lease_seconds), "updated_at": now}
                claimed = c.execute(insert(t.agent_run).values(**pending).on_conflict_do_update(
                    index_elements=["hunt_id"],
                    set_={key: pending[key] for key in ("state", "lease_owner", "lease_until", "updated_at")},
                    where=or_(t.agent_run.c.lease_until.is_(None), t.agent_run.c.lease_until <= now),
                ))
                if claimed.rowcount != 1:
                    raise RuntimeError(f"hunt {hunt_id} agent phase has an active lease")
            c.execute(t.audit_event.insert().values(at=utcnow(), actor=actor, action=f"hunt.{state}", hunt_id=hunt_id,
                                                    detail={k: str(v) for k, v in extra.items()}))

    # A hunt that ends here without a finished sweep has no complete whole-window answer, so its window cells are
    # narrowed. One an analyst stopped (or force-stopped) during its sweep resumes by running the sweep again, which
    # writes every window cell anew.
    ENDED_STATES: ClassVar[frozenset[str]] = frozenset({"partial", "failed", "canceled"})
    # Whole-window states that claim the sweep saw everything, and what each becomes when it did not.
    UNFINISHED_WINDOW_STATE: ClassVar[dict[str, str]] = {
        "no_match_complete": "evaluated_partial", "evaluated_complete": "evaluated_partial",
        "not_applicable_no_events": "evaluated_partial", "matched": "match_on_partial",
        "positive_only": "positive_only_partial",
    }

    def _narrow_unfinished_windows(self, c, hunt_id: str, state: str) -> int:
        """When the hunt's latest sweep summary does not say the sweep finished (or there is none), make every
        whole-window cell that claims a complete answer partial, naming why. Finalize writes window cells rule by
        rule, so a sweep that stops part-way leaves some of them looking complete. Returns how many changed."""
        summary = c.execute(select(t.audit_event.c.detail).where(
            t.audit_event.c.hunt_id == hunt_id, t.audit_event.c.action == "hunt.sweep_summary",
        ).order_by(t.audit_event.c.id.desc()).limit(1)).scalar()
        # an older summary without "finished" is read as the report reads it
        if isinstance(summary, dict) and summary.get("finished", summary.get("complete")):
            return 0
        reason = f"the hunt ended {state} before its sweep finished: no whole-window answer is complete"
        # one pass over the hunt's index range (the write lock is held throughout, so batching would only repeat
        # the scan); window cells are one per rule, so the selected rows are bounded by the pack
        rows = c.execute(select(t.rule_run.c.id, t.rule_run.c.state, t.rule_run.c.detail).where(
            t.rule_run.c.hunt_id == hunt_id, t.rule_run.c.target == "*", t.rule_run.c.partition == "window",
            t.rule_run.c.state.in_(sorted(self.UNFINISHED_WINDOW_STATE)),
        )).all()
        for row_id, cell_state, detail in rows:
            detail = dict(detail or {})
            detail["reasons"] = list(dict.fromkeys([*(detail.get("reasons") or []), reason]))
            c.execute(t.rule_run.update().where(t.rule_run.c.id == row_id).values(
                state=self.UNFINISHED_WINDOW_STATE[cell_state], detail=detail))
        if rows:
            c.execute(t.audit_event.insert().values(at=utcnow(), actor="system", action="hunt.windows_narrowed",
                                                    hunt_id=hunt_id, detail={"cells": len(rows), "reason": reason}))
        return len(rows)

    def save_profile(self, hunt_id: str, profile: dict):
        with write_txn(self.engine) as c:
            _upsert_ignore(c, t.source_profile, [{"id": f"{hunt_id}:{profile['id']}", "hunt_id": hunt_id,
                                                  "target": profile["target"], "kind": profile["kind"],
                                                  "profile": profile, "captured_at": utcnow()}], ["id"])
        self._exec_holders.pop(hunt_id, None)

    # ---- tasks ------------------------------------------------------------------------------
    def upsert_task(self, task_id: str, hunt_id: str, kind: str, owner: str, intent: dict, fp: str,
                    priority=0.0, *, owner_token: str | None = None):
        with write_txn(self.engine) as c:
            self._fence_lease(c, hunt_id, owner_token)
            _upsert_ignore(c, t.task, [{"id": task_id, "hunt_id": hunt_id, "kind": kind, "owner": owner,
                                        "intent": intent, "fingerprint": fp, "state": "planned",
                                        "priority": priority, "attempts": 0, "created_at": utcnow(),
                                        "updated_at": utcnow()}], ["id"])

    def task(self, task_id: str) -> dict | None:
        with self.engine.connect() as c:
            row = c.execute(select(t.task).where(t.task.c.id == task_id)).mappings().first()
            return dict(row) if row else None

    def task_state(self, task_id: str) -> str | None:
        with self.engine.connect() as c:
            return c.execute(select(t.task.c.state).where(t.task.c.id == task_id)).scalar()

    TASK_STATES: ClassVar = {
        "planned", "queued", "leased", "executed", "ingested", "evaluated", "failed", "partial",
        "budget_limited", "unsupported", "not_applicable", "canceled", "split",
    }

    def update_task(self, task_id: str, state: str, outcome: dict | None = None, error: str | None = None,
                    attempt: bool = False, *, owner_token: str | None = None):
        if state not in self.TASK_STATES:
            raise ValueError(f"unknown task state {state}")
        with write_txn(self.engine) as c:
            if owner_token is not None:
                hunt_id = c.execute(select(t.task.c.hunt_id).where(t.task.c.id == task_id)).scalar_one()
                self._fence_lease(c, hunt_id, owner_token)
            vals: dict[str, Any] = {"state": state, "updated_at": utcnow()}
            if outcome is not None:
                vals["outcome"] = outcome
            if error is not None:
                vals["error"] = error
            if attempt:
                vals["attempts"] = t.task.c.attempts + 1
            c.execute(t.task.update().where(t.task.c.id == task_id).values(**vals))

    def record_task_source_query(self, task_id: str, *, owner_token: str | None = None) -> int:
        """Checkpoint one physical source call before I/O so crashes can only under-spend."""
        with write_txn(self.engine) as c:
            hunt_id = c.execute(select(t.task.c.hunt_id).where(t.task.c.id == task_id)).scalar_one()
            self._fence_lease(c, hunt_id, owner_token)
            c.execute(t.task.update().where(t.task.c.id == task_id).values(
                source_queries=t.task.c.source_queries + 1,
                updated_at=utcnow(),
            ))
            return int(c.execute(select(t.task.c.source_queries).where(
                t.task.c.id == task_id,
            )).scalar_one())

    def agent_source_queries(self, hunt_id: str) -> int:
        """Durable source-call spend reserved by the AI agent across every session and resume."""
        with self.engine.connect() as c:
            return int(c.execute(select(func.count()).select_from(t.audit_event).where(
                t.audit_event.c.hunt_id == hunt_id,
                t.audit_event.c.action == "agent.source_query",
            )).scalar_one())

    def agent_purpose_source_queries(self, hunt_id: str, purpose: str) -> int:
        """Durable source-call spend of every AI-agent session of one purpose (orient, investigate) in this hunt,
        across resumes. A reservation recorded without its purpose (by an older build) counts toward the purpose of the
        session whose pivot task it was spent on; one that names no such task counts toward no purpose, and the hunt
        total still bounds it."""
        detail = t.audit_event.c.detail
        session_purpose = select(t.agent_session.c.purpose).select_from(
            t.task.join(t.agent_session, t.agent_session.c.id == t.task.c.owner),
        ).where(
            t.task.c.id == func.json_extract(detail, "$.task_id"), t.task.c.hunt_id == hunt_id,
        ).limit(1).scalar_subquery()
        with self.engine.connect() as c:
            return int(c.execute(select(func.count()).select_from(t.audit_event).where(
                t.audit_event.c.hunt_id == hunt_id,
                t.audit_event.c.action == "agent.source_query",
                or_(func.json_extract(detail, "$.purpose") == purpose,
                    and_(func.json_extract(detail, "$.purpose").is_(None), session_purpose == purpose)),
            )).scalar_one())

    def agent_source_query_caps(self, hunt_id: str, *, limiting_only: bool = False) -> dict[str, int]:
        """How many AI-agent tool calls each source-query cap (hunt total, session share, call slice, source share)
        stopped; with `limiting_only`, only the caps that limit the investigation (`AGENT_LIMITING_CAPS`)."""
        cap = func.json_extract(t.audit_event.c.detail, "$.cap")
        with self.engine.connect() as c:
            rows = c.execute(select(cap, func.count()).where(
                t.audit_event.c.hunt_id == hunt_id, t.audit_event.c.action == "agent.source_query_cap",
            ).group_by(cap)).all()
        return {str(kind): int(count) for kind, count in rows
                if kind and (not limiting_only or kind in AGENT_LIMITING_CAPS)}

    def reserve_agent_source_query(self, hunt_id: str, limit: int, task_id: str | None,
                                   *, owner_token: str | None = None, session_id: str | None = None,
                                   purpose: str | None = None) -> int | None:
        """Atomically reserve one query under the per-hunt AI-agent cap; return new spend or None. The reservation
        names the session and its purpose, so a session's share is derived from persisted spend."""
        with write_txn(self.engine) as c:
            self._fence_agent_lease(c, hunt_id, owner_token)
            used = int(c.execute(select(func.count()).select_from(t.audit_event).where(
                t.audit_event.c.hunt_id == hunt_id,
                t.audit_event.c.action == "agent.source_query",
            )).scalar_one())
            if used >= limit:
                return None
            if task_id is not None:
                c.execute(t.task.update().where(
                    t.task.c.id == task_id, t.task.c.hunt_id == hunt_id,
                ).values(source_queries=t.task.c.source_queries + 1, updated_at=utcnow()))
            detail = {"task_id": task_id, "ordinal": used + 1, "limit": limit}
            if session_id is not None:
                detail["session_id"] = session_id
            if purpose is not None:
                detail["purpose"] = purpose
            c.execute(t.audit_event.insert().values(
                at=utcnow(), actor="system", action="agent.source_query", hunt_id=hunt_id, detail=detail,
            ))
            return used + 1

    def agent_session_reads(self, hunt_id: str) -> tuple[int, int]:
        """(session reads held, packet bytes they fetched) by the AI agent's read_session in this hunt, across every
        session and resume. A refunded read (its fetch got no bytes) is not held."""
        with self.engine.connect() as c:
            return self._agent_session_reads(c, hunt_id)

    @staticmethod
    def _audit_count(c, hunt_id: str, action: str, task_id: str | None = None) -> int:
        where = [t.audit_event.c.hunt_id == hunt_id, t.audit_event.c.action == action]
        if task_id is not None:
            where.append(func.json_extract(t.audit_event.c.detail, "$.task_id") == task_id)
        return int(c.execute(select(func.count()).select_from(t.audit_event).where(*where)).scalar_one())

    @classmethod
    def _agent_session_reads(cls, c, hunt_id: str) -> tuple[int, int]:
        reads = (cls._audit_count(c, hunt_id, "agent.session_read")
                 - cls._audit_count(c, hunt_id, "agent.session_read_refund"))
        fetched = int(c.execute(select(func.coalesce(func.sum(func.json_extract(t.audit_event.c.detail, "$.bytes")),
                                                     0)).where(
            t.audit_event.c.hunt_id == hunt_id, t.audit_event.c.action == "agent.session_read_bytes",
        )).scalar_one())
        return max(0, reads), fetched

    def reserve_agent_session_read(self, hunt_id: str, max_reads: int, max_bytes: int, task_id: str, *,
                                   owner_token: str | None = None, session_id: str | None = None
                                   ) -> tuple[int | None, int, str | None]:
        """Atomically reserve one packet read under the hunt's session-read caps, before anything is fetched: (the reads
        held with it, the packet bytes left to fetch, None), or (None, bytes left, the cap that refuses it). A task that
        already holds a read (a retry of the same request) keeps it and reserves no second one."""
        with write_txn(self.engine) as c:
            self._fence_agent_lease(c, hunt_id, owner_token)
            reads, fetched = self._agent_session_reads(c, hunt_id)
            left = max(0, max_bytes - fetched)
            held = (self._audit_count(c, hunt_id, "agent.session_read", task_id)
                    > self._audit_count(c, hunt_id, "agent.session_read_refund", task_id))
            if held:
                return (reads, left, None) if left > 0 else (None, 0, f"agent_session_read_bytes:{max_bytes}")
            if reads >= max_reads:
                return None, left, f"agent_session_reads:{max_reads}"
            if left <= 0:
                return None, 0, f"agent_session_read_bytes:{max_bytes}"
            c.execute(t.audit_event.insert().values(
                at=utcnow(), actor="system", action="agent.session_read", hunt_id=hunt_id,
                detail={"task_id": task_id, "ordinal": reads + 1, "limit": max_reads, "session_id": session_id}))
            return reads + 1, left, None

    def refund_agent_session_read(self, hunt_id: str, task_id: str, *, owner_token: str | None = None) -> None:
        """Give back a reserved read whose fetch got no bytes: nothing was read, so it holds no read."""
        with write_txn(self.engine) as c:
            self._fence_agent_lease(c, hunt_id, owner_token)
            if (self._audit_count(c, hunt_id, "agent.session_read", task_id)
                    > self._audit_count(c, hunt_id, "agent.session_read_refund", task_id)):
                c.execute(t.audit_event.insert().values(
                    at=utcnow(), actor="system", action="agent.session_read_refund", hunt_id=hunt_id,
                    detail={"task_id": task_id}))

    def record_agent_session_read_bytes(self, hunt_id: str, task_id: str | None, fetched: int, *,
                                        owner_token: str | None = None) -> None:
        """The packet bytes one reserved read fetched (counted against the hunt's byte cap)."""
        with write_txn(self.engine) as c:
            self._fence_agent_lease(c, hunt_id, owner_token)
            c.execute(t.audit_event.insert().values(
                at=utcnow(), actor="system", action="agent.session_read_bytes", hunt_id=hunt_id,
                detail={"task_id": task_id, "bytes": int(fetched)}))

    def record_agent_session_read_done(self, hunt_id: str, task_id: str, session_ids: list[str], *,
                                       owner_token: str | None = None) -> None:
        """A read that fetched and extracted a session completely: its task outcome holds what it found, and a later
        read of the same session in this hunt may answer from it."""
        with write_txn(self.engine) as c:
            self._fence_agent_lease(c, hunt_id, owner_token)
            c.execute(t.audit_event.insert().values(
                at=utcnow(), actor="system", action="agent.session_read_done", hunt_id=hunt_id,
                detail={"task_id": task_id, "session_ids": list(session_ids)}))

    def agent_session_read_done(self, hunt_id: str, session_ids: Iterable[str]) -> str | None:
        """The task of the latest complete read of any of these Arkime session ids in this hunt, or None. Bounded: one
        row per complete read, and reads are capped per hunt."""
        wanted = set(session_ids)
        with self.engine.connect() as c:
            rows = c.execute(select(t.audit_event.c.detail).where(
                t.audit_event.c.hunt_id == hunt_id, t.audit_event.c.action == "agent.session_read_done",
            ).order_by(t.audit_event.c.id.desc())).scalars()
            for detail in rows:
                if isinstance(detail, dict) and wanted & set(detail.get("session_ids") or []):
                    return detail.get("task_id")
        return None

    def packet_session_evidence(self, hunt_id: str, session_ids: Iterable[str], start: datetime, end: datetime, *,
                                include_ids: Iterable[str] = (), scan_limit: int = 2_000
                                ) -> tuple[list[str], list[str], bool]:
        """The packet-content events (http_body, tcp_stream) this hunt holds for these Arkime session ids, with the
        hunt's findings that cite them: (event ids, candidate ids, complete). Only this hunt's events count: the ones
        it stored first (read through its (hunt, family, time) index) and the ones another hunt stored that it
        observed; only those timed in [start, end] are scanned, at most `scan_limit` per family and kind, and complete
        is False when a scan was cut. `include_ids` (an aliased packet event) are always looked up by id."""
        wanted = set(session_ids)
        start, end = (moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment.astimezone(UTC)
                      for moment in (start, end))
        found: set[str] = set()
        complete = True
        families = ("http_body", "tcp_stream")
        ev = t.typed_event

        def names(event: dict) -> set:
            fields = (event or {}).get("fields") or {}
            named = {(fields.get("arkime.session_id") or {}).get("value")}
            many = (fields.get("arkime.session_ids") or {}).get("value")
            if isinstance(many, list):
                named |= {item for item in many if isinstance(item, str)}
            return named

        def visible(c, event_id: str, owner: str) -> bool:
            return owner == hunt_id or c.execute(select(t.event_observation.c.event_id).where(
                t.event_observation.c.hunt_id == hunt_id, t.event_observation.c.event_id == event_id)).first() is not None

        with self.engine.connect() as c:
            included = list(dict.fromkeys(include_ids))
            for event_id, owner, family in c.execute(select(ev.c.id, ev.c.hunt_id, ev.c.family).where(
                    ev.c.id.in_(included))) if included else ():
                if family in families and visible(c, event_id, owner):
                    found.add(event_id)
            for family in families:
                owned = select(ev.c.id, ev.c.event).where(
                    ev.c.hunt_id == hunt_id, ev.c.family == family, ev.c.ts >= start, ev.c.ts <= end,
                ).order_by(ev.c.ts, ev.c.id).limit(scan_limit + 1)
                observed = select(ev.c.id, ev.c.event).select_from(t.event_observation.join(
                    ev, ev.c.id == t.event_observation.c.event_id)).where(
                    t.event_observation.c.hunt_id == hunt_id, ev.c.family == family, ev.c.ts >= start,
                    ev.c.ts <= end).order_by(ev.c.ts, ev.c.id).limit(scan_limit + 1)
                for query in (owned, observed):
                    rows = c.execute(query).all()
                    if len(rows) > scan_limit:
                        complete = False
                        rows = rows[:scan_limit]
                    found.update(event_id for event_id, event in rows if names(event) & wanted)
            ids = sorted(found)
            candidates: set[str] = set()
            for begin in range(0, len(ids), 500):
                candidates.update(c.execute(select(t.candidate_event.c.candidate_id).where(
                    t.candidate_event.c.hunt_id == hunt_id,
                    t.candidate_event.c.event_id.in_(ids[begin:begin + 500]))).scalars())
        return ids, sorted(candidates), complete

    def expansion_source_queries(self, hunt_id: str) -> int:
        """Durable physical-query spend for expansion, including an interrupted link."""
        with self.engine.connect() as c:
            task_spend = int(c.execute(select(func.coalesce(func.sum(t.task.c.source_queries), 0)).where(
                t.task.c.hunt_id == hunt_id, t.task.c.kind == "expansion_link",
            )).scalar_one())
            link_spend = int(c.execute(select(func.coalesce(func.sum(t.expansion_link.c.query_spend), 0)).where(
                t.expansion_link.c.hunt_id == hunt_id,
                t.expansion_link.c.strength != "agent_hypothesis",
                ~t.expansion_link.c.link_type.like("agent_%"),
            )).scalar_one())
        # Completed links and tasks describe the same calls. The max also supports
        # databases upgraded from link-only accounting without double-counting.
        return max(task_spend, link_spend)

    def expansion_rule_consumers(self, hunt_id: str, rule_ids: set[str]) -> int:
        """Count distinct deterministic anchors from these rules that actually spent source queries."""
        if not rule_ids:
            return 0
        with self.engine.connect() as c:
            return int(c.execute(select(func.count(func.distinct(t.expansion_link.c.anchor_id))).select_from(
                t.expansion_link.join(t.candidate, t.candidate.c.id == t.expansion_link.c.anchor_id),
            ).where(t.expansion_link.c.hunt_id == hunt_id, t.candidate.c.rule_id.in_(rule_ids),
                    t.expansion_link.c.query_spend > 0, t.expansion_link.c.strength != 'agent_hypothesis',
                    ~t.expansion_link.c.link_type.like('agent_%'))).scalar_one())

    def host_resolution_tasks(self, hunt_id: str) -> list[dict]:
        """The hunt's durable host-address lookups (one per looked-up address and window), oldest first."""
        with self.engine.connect() as c:
            return [dict(r) for r in c.execute(select(t.task).where(
                t.task.c.hunt_id == hunt_id, t.task.c.kind == "expansion_link",
                t.task.c.owner == "host-resolution").order_by(t.task.c.created_at, t.task.c.id)).mappings()]

    def tasks(self, hunt_id: str) -> list[dict]:
        with self.engine.connect() as c:
            return [dict(r) for r in c.execute(select(t.task).where(t.task.c.hunt_id == hunt_id)
                                               .order_by(t.task.c.created_at)).mappings()]

    # ---- evidence ---------------------------------------------------------------------------
    def save_evidence(self, hunt_id: str, events: Iterable, raw_sources: dict[str, dict], task_id: str | None,
                      *, owner_token: str | None = None):
        """Persist typed events plus retained raw copies for every record they cite. A row already stored is never
        written again (the first written wins), so a re-save serializes only what is new: the events and raw copies
        no hunt stored yet, and this hunt's entity rows for events it does not own. Raw copies are stored as
        raw_scrub.clean_source makes them (credentials masked, lone surrogates replaced), and an event holding a lone
        surrogate is stored with it replaced, so one record never ends the write."""
        events = [clean_event(event) for event in events]
        with write_txn(self.engine) as c:
            self._fence_lease(c, hunt_id, owner_token)
            if owner_token is None:
                # what is stored is read under the write lock: a deletion cannot remove a row between this read
                # and the writes that rely on it being there
                self._lock(c, hunt_id)
            # rows this hunt already stored (with their entity rows) need no rebuild; another hunt's rows still
            # get this hunt's entity rows, which deletion relies on to keep events another hunt uses
            ids = sorted({event.id for event in events})
            existing = self._stored_events(c, ids)
            own_ids = {event_id for event_id, row in existing.items() if row["hunt_id"] == hunt_id}
            # Admit one copy of each new Windows identity before deriving dependent rows, so duplicate source
            # copies cannot contribute uncited raw records or entities. Other evidence keeps every observation.
            # Existing rows also keep every observation because hunt-scoped citation overlays merge the copies
            # retrieved by this hunt.
            first_new: set[str] = set()
            admitted = []
            for event in events:
                windows_event = str(getattr(event, "normalizer", "")).startswith("windows-ecs@")
                if not windows_event or event.id in existing or event.id not in first_new:
                    admitted.append(event)
                    if windows_event and event.id not in existing:
                        first_new.add(event.id)
            events = admitted
            raw_rows = self._new_raw_rows(c, events, raw_sources, task_id)
            ev_rows: dict[str, dict] = {}
            ent_rows: dict[str, dict] = {}
            link_rows = []
            for e in events:
                if e.id in own_ids:
                    continue
                if e.id not in existing and e.id not in ev_rows:
                    ev_rows[e.id] = {"id": e.id, "hunt_id": hunt_id, "family": e.family, "ts": e.ts, "host": e.host,
                                     "event": e.model_dump(mode="json"),
                                     "raw_ids": [raw_id(r.target, r.native_id) for r in e.raw],
                                     "normalizer": e.normalizer}
                for kind, value, role in e.entities():
                    eid = f"{hunt_id}:{kind}:{value}"
                    ent_rows.setdefault(eid, {"id": eid, "hunt_id": hunt_id, "kind": kind, "value": value,
                                              "first_seen": e.ts, "last_seen": e.ts, "event_count": 0})
                    link_rows.append({"event_id": e.id, "entity_id": eid, "role": role})
            _upsert_ignore(c, t.raw_record, raw_rows, ["id"])
            _upsert_ignore(c, t.typed_event, list(ev_rows.values()), ["id"])
            if existing:
                self._merge_citation_raw(c, hunt_id, events, existing)
            self._observe(c, hunt_id, ids)
            self._fill_boot(c, events)
            _upsert_ignore(c, t.entity, list(ent_rows.values()), ["id"])
            _upsert_ignore(c, t.event_entity, link_rows, ["event_id", "entity_id", "role"])

    @staticmethod
    def _merge_citation_raw(c, hunt_id: str, events: list, existing: dict[str, dict]) -> None:
        """Keep the stable event immutable and snapshot only hunt-specific raw-reference differences."""
        ids = sorted(existing)
        overlays: dict[str, dict] = {}
        prior_citations: set[str] = set()
        for start in range(0, len(ids), 500):
            chunk = ids[start:start + 500]
            overlays.update((row["event_id"], dict(row)) for row in c.execute(select(t.event_citation).where(
                t.event_citation.c.hunt_id == hunt_id,
                t.event_citation.c.event_id.in_(chunk),
            )).mappings())
            prior_citations.update(c.execute(select(t.event_observation.c.event_id).where(
                t.event_observation.c.hunt_id == hunt_id,
                t.event_observation.c.event_id.in_(chunk),
            )).scalars())
        incoming: dict[str, tuple[Any, list]] = {}
        for event in events:
            if event.id not in existing:
                continue
            state = incoming.setdefault(event.id, (event, []))
            known = {(raw.target, raw.native_id) for raw in state[1]}
            for raw in event.raw:
                key = (raw.target, raw.native_id)
                if key not in known:
                    state[1].append(raw)
                    known.add(key)
        for event_id, (event, incoming_raw) in incoming.items():
            global_row = existing.get(event_id)
            if global_row is None:
                continue
            row = overlays.get(event_id)
            if row:
                stored = dict(row["event"])
                stored_raw = list(stored.get("raw") or [])
                known = {(item.get("target"), item.get("native_id")) for item in stored_raw}
                additions = [raw.model_dump(mode="json") for raw in incoming_raw
                             if (raw.target, raw.native_id) not in known]
                if not additions:
                    continue
                stored["raw"] = [*stored_raw, *additions]
                raw_ids = list(dict.fromkeys([
                    *(row.get("raw_ids") or []),
                    *(raw_id(raw.target, raw.native_id) for raw in incoming_raw),
                ]))
                c.execute(t.event_citation.update().where(
                    t.event_citation.c.hunt_id == hunt_id,
                    t.event_citation.c.event_id == event_id,
                ).values(event=stored, raw_ids=raw_ids))
            else:
                incoming_ids = list(dict.fromkeys(
                    raw_id(raw.target, raw.native_id) for raw in incoming_raw
                ))
                stable_ids = list(global_row.get("raw_ids") or [])
                if set(incoming_ids) == set(stable_ids):
                    continue
                # A prior identical observation needed no overlay; when this hunt later retrieves another copy,
                # its exact history is the stable set plus that copy. A first differing observation starts only
                # from what this hunt actually retrieved, never from the owning hunt's citation set.
                stored = event.model_dump(mode="json")
                stored["raw"] = [raw.model_dump(mode="json") for raw in incoming_raw]
                raw_ids = incoming_ids
                if global_row["hunt_id"] == hunt_id or event_id in prior_citations:
                    # the stable body is read only here, the one case that extends it
                    stable = c.execute(select(t.typed_event.c.event).where(
                        t.typed_event.c.id == event_id)).scalar_one()
                    stable_raw = list((stable or {}).get("raw") or [])
                    known = {(item.get("target"), item.get("native_id")) for item in stable_raw}
                    additions = [raw.model_dump(mode="json") for raw in incoming_raw
                                 if (raw.target, raw.native_id) not in known]
                    stored["raw"] = [*stable_raw, *additions]
                    raw_ids = list(dict.fromkeys([*stable_ids, *incoming_ids]))
                c.execute(t.event_citation.insert().values(
                    hunt_id=hunt_id, event_id=event_id, event=stored, raw_ids=raw_ids,
                ))
            overlays[event_id] = {
                "hunt_id": hunt_id, "event_id": event_id, "event": stored, "raw_ids": raw_ids,
            }

    def merge_evidence_raw(self, hunt_id: str, events: Iterable, raw_sources: dict[str, dict], *,
                           owner_token: str | None = None) -> None:
        """Merge raw copies only when a cited event already exists; never persist an uncited event."""
        events = list(events)
        ids = sorted({event.id for event in events})
        if not ids:
            return
        with write_txn(self.engine) as c:
            self._fence_lease(c, hunt_id, owner_token)
            if owner_token is None:
                self._lock(c, hunt_id)
            existing = self._stored_events(c, ids)
            _upsert_ignore(c, t.raw_record, self._new_raw_rows(
                c, [event for event in events if event.id in existing], raw_sources, None,
            ), ["id"])
            self._merge_citation_raw(c, hunt_id, events, existing)
            self._observe(c, hunt_id, sorted(existing))

    @staticmethod
    def _lock(c, hunt_id: str) -> None:
        """Take SQLite's write lock now (pysqlite defers BEGIN until the first write), so the rows this transaction
        reads next stay as read until it commits. The no-op write touches no key, so no foreign key is checked."""
        c.execute(t.hunt.update().where(t.hunt.c.id == hunt_id).values(lease_owner=t.hunt.c.lease_owner))

    @staticmethod
    def _stored_events(c, ids: list[str]) -> dict[str, dict]:
        """The stored stable rows among `ids`: id, owning hunt and raw references (never the event body)."""
        existing: dict[str, dict] = {}
        for start in range(0, len(ids), 500):
            for row in c.execute(select(
                t.typed_event.c.id, t.typed_event.c.hunt_id, t.typed_event.c.raw_ids,
            ).where(t.typed_event.c.id.in_(ids[start:start + 500]))).mappings():
                existing[row["id"]] = dict(row)
        return existing

    @staticmethod
    def _new_raw_rows(c, events: list, raw_sources: dict[str, dict], task_id: str | None) -> list[dict]:
        """Rows for the raw copies the events reference that no hunt stored yet, one per id with the first reference
        given winning, as an insert that skips stored keys would keep them: a stored copy is never serialized
        again."""
        wanted: dict[str, Any] = {}
        for event in events:
            for raw in event.raw:
                if raw_sources.get(raw.key) is not None:     # a missing copy is not stored, never as null
                    wanted.setdefault(raw_id(raw.target, raw.native_id), raw)
        ids = sorted(wanted)
        stored: set[str] = set()
        for start in range(0, len(ids), 500):
            stored.update(c.execute(select(t.raw_record.c.id).where(
                t.raw_record.c.id.in_(ids[start:start + 500]))).scalars())
        now = utcnow()
        return [{"id": rid, "target": raw.target, "native_id": raw.native_id, "digest": raw.digest,
                 "source": clean_source(raw_sources[raw.key]), "first_task_id": task_id, "retrieved_at": now}
                for rid, raw in wanted.items() if rid not in stored]

    @staticmethod
    def _observe(c, hunt_id: str, ids: list[str]) -> None:
        """Record that this hunt directly observed these stored events. The hunt that owns an event's stable row
        (`typed_event.hunt_id`) observed it by definition, so only an event another hunt owns gets a marker row:
        a hunt observed an event when it owns the row or holds a marker for it. Runs after the batch's own rows are
        written, inside the same write transaction, so ownership is read as it is stored."""
        for start in range(0, len(ids), 500):
            c.execute(insert(t.event_observation).from_select(
                ["hunt_id", "event_id"],
                select(literal(hunt_id), t.typed_event.c.id).where(
                    t.typed_event.c.id.in_(ids[start:start + 500]), t.typed_event.c.hunt_id != hunt_id,
                ),
            ).on_conflict_do_nothing())

    @staticmethod
    def _fill_boot(c, events: list) -> None:
        """An audit event's boot id depends on its journald copy being in the same retrieval batch, so one event id
        can be stored first without it (a link fetch) and seen later with it (the sweep). Fill a recorded boot id
        forward onto the stored row when the row has none, or only one a boot-interval map placed (a hunt's
        inference, see `is_derived_boot`); a map-placed boot id is never written forward, and a recorded one is
        never overwritten. Nothing else about the row changes."""
        dumped = {e.id: e.fields["host.boot.id"].model_dump(mode="json") for e in events
                  if e.has("host.boot.id") and e.fields["host.boot.id"].value != ""}
        booted = {event_id: field for event_id, field in dumped.items() if not is_derived_boot(field)}
        ids = sorted(booted)
        for start in range(0, len(ids), 500):
            # only the stored boot field is read to decide; a row's body is read when it takes the boot id
            unfilled = []
            for event_id, current in c.execute(select(t.typed_event.c.id, _STORED_BOOT)
                                               .where(t.typed_event.c.id.in_(ids[start:start + 500]))):
                current = json.loads(current) if isinstance(current, str) else None
                current = current if isinstance(current, dict) else {}
                if current.get("value") not in (None, "") and not is_derived_boot(current):
                    continue
                unfilled.append(event_id)
            for event_id in unfilled:
                stored = c.execute(select(t.typed_event.c.event).where(t.typed_event.c.id == event_id)).scalar_one()
                fields = stored.get("fields") or {}
                stored = {**stored, "fields": {**fields, "host.boot.id": booted[event_id]}}
                c.execute(t.typed_event.update().where(t.typed_event.c.id == event_id).values(event=stored))

    def events_by_ids(self, ids: list[str]) -> list[dict]:
        # Batched: one IN list per chunk keeps every statement under SQLite's bound-variable limit.
        with self.engine.connect() as c:
            return [dict(r) for chunk in _chunks(sorted(set(ids)), ID_CHUNK)
                    for r in c.execute(select(t.typed_event).where(t.typed_event.c.id.in_(chunk))).mappings()]

    def citation_events(self, hunt_id: str, ids: list[str]) -> list[dict]:
        """Typed events with the raw provenance retained specifically for this hunt.

        The ids are read in chunks so a hunt citing any number of records stays under SQLite's
        bound-variable limit."""
        rows = {}
        with self.engine.connect() as c:
            for chunk in _chunks(sorted(set(ids)), ID_CHUNK):
                query = select(
                    *t.typed_event.c,
                    t.event_citation.c.event.label("citation_event"),
                    t.event_citation.c.raw_ids.label("citation_raw_ids"),
                ).select_from(t.typed_event.outerjoin(t.event_citation, and_(
                    t.event_citation.c.event_id == t.typed_event.c.id,
                    t.event_citation.c.hunt_id == hunt_id,
                ))).where(t.typed_event.c.id.in_(chunk))
                for result in c.execute(query).mappings():
                    row = dict(result)
                    citation_event = row.pop("citation_event")
                    citation_raw_ids = row.pop("citation_raw_ids")
                    if citation_event is not None:
                        row.update(event=citation_event, raw_ids=citation_raw_ids)
                    rows[row["id"]] = row
        return list(rows.values())

    def raw_records(self, ids: list[str]) -> list[dict]:
        with self.engine.connect() as c:
            return [dict(r) for chunk in _chunks(sorted(set(ids)), ID_CHUNK)
                    for r in c.execute(select(t.raw_record).where(t.raw_record.c.id.in_(chunk))).mappings()]

    # ---- candidates -------------------------------------------------------------------------
    @staticmethod
    def _candidate_subject_raw_identity(c, row: dict) -> tuple[tuple[str, ...], ...]:
        """Raw-record identity of the records a candidate is about, excluding claim-only context."""
        event_ids = list(row.get("event_ids") or [])
        context_ids = set(row.get("context_event_ids") or ())
        subject_ids = [event_id for event_id in event_ids if event_id not in context_ids] or event_ids
        stored = {
            event_id: tuple(sorted(raw_ids or ()))
            for event_id, raw_ids in c.execute(select(
                t.typed_event.c.id, t.typed_event.c.raw_ids,
            ).where(t.typed_event.c.id.in_(subject_ids)))
        }
        return tuple(sorted(stored.get(event_id) or (f"event:{event_id}",) for event_id in subject_ids))

    def candidate_subject_raw_identity(self, row: dict) -> tuple[tuple[str, ...], ...]:
        """Read-only subject identity used when deterministic publication may replace an agent-first candidate."""
        with self.engine.connect() as c:
            return self._candidate_subject_raw_identity(c, row)

    @contextmanager
    def candidate_publication(self):
        """Candidate decision and its streamed host list share one fenced transaction."""
        active = _candidate_writer.get()
        if active is not None and active[0] is self.engine:
            yield active[1]
            return
        with write_txn(self.engine) as connection:
            token = _candidate_writer.set((self.engine, connection))
            try:
                yield connection
            finally:
                _candidate_writer.reset(token)

    def save_candidate(self, row: dict, *, canonicalize_agent: bool = False,
                       max_agent_findings: int | None = None, owner_token: str | None = None) -> bool:
        """Insert once, while retaining deterministic provenance for the two supported duplicate cases."""
        with self.candidate_publication() as c:
            if row.get("provenance") == "agent":
                self._fence_agent_lease(c, row["hunt_id"], owner_token)
            else:
                self._fence_lease(c, row["hunt_id"], owner_token)
            existing = c.execute(select(t.candidate).where(
                t.candidate.c.id == row["id"],
            )).mappings().first()
            if (existing
                    and existing["source_case_id"] is None
                    and row.get("source_case_id") is None
                    and existing["source_anchor_id"] is not None
                    and row.get("source_anchor_id") is not None
                    and self._candidate_subject_raw_identity(c, existing)
                    != self._candidate_subject_raw_identity(c, row)):
                # A legacy or hostile caller reused a group-key candidate id for different subject evidence.
                # Keep both complete rows; the normal publication path already includes this digest up front.
                subject = self._candidate_subject_raw_identity(c, row)
                material = json.dumps(subject, sort_keys=True, separators=(",", ":"))
                row["id"] = hashlib.sha256(f"{row['id']}|{material}".encode()).hexdigest()[:20]
                existing = c.execute(select(t.candidate).where(
                    t.candidate.c.id == row["id"],
                )).mappings().first()
            if existing:
                deterministic_expansion_duplicate = (
                    existing["source_case_id"] is None
                    and row.get("source_case_id") is None
                    and existing["source_anchor_id"] is not None
                    and row.get("source_anchor_id") is not None
                    and self._candidate_subject_raw_identity(c, existing)
                    == self._candidate_subject_raw_identity(c, row)
                )
                if deterministic_expansion_duplicate:
                    before = dict(existing)
                    existing_reaches = (existing["gate_results"] or {}).get("_context_reaches", [])
                    incoming_reaches = (row.get("gate_results") or {}).get("_context_reaches", [])
                    indexed = {
                        (reach["anchor_id"], reach["link_id"], reach["link_type"], reach["strength"]): reach
                        for reach in [*existing_reaches, *incoming_reaches]
                    }
                    reaches = [indexed[key] for key in sorted(indexed)]
                    if not reaches:
                        return False

                    # The finding has the same raw subject but may have been evaluated through routes with
                    # different decision strength and wording. Select one complete row; synthesizing a claim
                    # from one evaluation with gates, entities, or a lane from the other would be false
                    # provenance. The final content and tie break are independent of arrival order.
                    coherent_fields = (
                        "rule_version", "claim", "claim_type", "event_ids", "context_event_ids",
                        "predicate_fields", "entities", "ts", "severity", "confidence", "lane",
                        "priority", "priority_reasons", "gate_results", "benign_alternatives",
                        "next_checks", "group_key", "source_anchor_id", "source_link_id",
                    )

                    def representative_rank(candidate: dict) -> tuple:
                        candidate_gates = dict(candidate.get("gate_results") or {})
                        candidate_reaches = candidate_gates.pop("_context_reaches", [])
                        route_strength = max(
                            ({"inferred": 0, "observed": 1}.get(reach.get("strength"), -1)
                             for reach in candidate_reaches),
                            default=-1,
                        )
                        stable_material = {
                            field: (candidate_gates if field == "gate_results" else candidate.get(field))
                            for field in coherent_fields
                        }
                        return (
                            LANE_STRENGTH.get(str(candidate.get("lane")), -1),
                            SEVERITY_STRENGTH.get(str(candidate.get("severity")), -1),
                            {"low": 0, "medium": 1, "high": 2}.get(
                                str(candidate.get("confidence")), -1,
                            ),
                            float(candidate.get("priority") or 0),
                            route_strength,
                            candidate.get("source_anchor_id") != candidate.get("id"),
                            json.dumps(stable_material, sort_keys=True, separators=(",", ":"), default=str),
                        )

                    representative = max((before, row), key=representative_rank)
                    gates = dict(representative["gate_results"] or {})
                    relation_notes = {
                        str(note)
                        for candidate in (before, row)
                        for note in (candidate["gate_results"] or {}).get("_notes", [])
                        if str(note).startswith((
                            "reached through an inferred ",
                            "reached through an agent-requested ",
                        ))
                    }
                    if relation_notes:
                        gates["_notes"] = sorted({
                            *(str(note) for note in gates.get("_notes", [])),
                            *relation_notes,
                        })
                    gates["_context_reaches"] = reaches
                    values = {
                        field: (gates if field == "gate_results" else representative.get(field))
                        for field in coherent_fields
                    }
                    changed = (
                        reaches != existing_reaches
                        or any(existing[field] != value for field, value in values.items())
                    )
                    if changed:
                        c.execute(t.candidate.update().where(t.candidate.c.id == row["id"]).values(**values))
                        c.execute(t.audit_event.insert().values(
                            at=utcnow(), actor="system", action="candidate.merge_expansion_routes",
                            hunt_id=row["hunt_id"], detail={
                                "candidate_id": row["id"], "routes": reaches,
                                "representative": {
                                    "anchor_id": representative.get("source_anchor_id"),
                                    "link_id": representative.get("source_link_id"),
                                },
                            },
                        ))
                    return False
                if not (canonicalize_agent and existing["source_case_id"] is not None
                        and row.get("source_case_id") is None):
                    return False
                before = dict(existing)
                existing_priority = float(existing["priority"])
                incoming_priority = float(row["priority"])
                lane = max(
                    (str(existing["lane"]), str(row["lane"])),
                    key=lambda value: LANE_STRENGTH.get(value, -1),
                )
                severity = max(
                    (str(existing["severity"]), str(row["severity"])),
                    key=lambda value: SEVERITY_STRENGTH.get(value, -1),
                )
                event_ids = sorted({*(existing["event_ids"] or []), *(row.get("event_ids") or [])})
                # a record the deterministic pass cites only for its statements stays context; an agent-first
                # citation of it keeps it the finding's own
                context = sorted(set(row.get("context_event_ids") or ()) - set(existing["event_ids"] or ()))
                # Preserve the stronger agent-first machine decision exactly as before; add only deterministic
                # route provenance and the combined explanatory notes.
                canonical_gates = dict(existing["gate_results"] or {})
                incoming_reaches = (row["gate_results"] or {}).get("_context_reaches")
                if incoming_reaches:
                    canonical_gates["_context_reaches"] = incoming_reaches
                canonical_notes = sorted({
                    str(note)
                    for candidate in (existing, row)
                    for note in (candidate["gate_results"] or {}).get("_notes", [])
                })
                if canonical_notes:
                    canonical_gates["_notes"] = canonical_notes
                values = {
                    # The later deterministic pass owns canonical wording and provenance. It must
                    # never weaken the machine decision or discard evidence already cited.
                    "rule_version": row["rule_version"],
                    "claim": row["claim"],
                    "claim_type": row["claim_type"],
                    "event_ids": event_ids,
                    "context_event_ids": context,
                    "lane": lane,
                    "severity": severity,
                    "priority": max(existing_priority, incoming_priority),
                    "priority_reasons": (row["priority_reasons"] if incoming_priority > existing_priority
                                         else existing["priority_reasons"]),
                    "gate_results": canonical_gates,
                    "source_case_id": None,
                    "source_anchor_id": row.get("source_anchor_id"),
                    "source_link_id": row.get("source_link_id"),
                }
                c.execute(t.candidate.update().where(t.candidate.c.id == row["id"]).values(**values))
                after = {**before, **values}
                audit_fields = (
                    "claim", "claim_type", "event_ids", "lane", "severity", "priority",
                    "source_case_id", "source_anchor_id", "source_link_id",
                )
                c.execute(t.audit_event.insert().values(
                    at=utcnow(), actor="system", action="candidate.canonicalize_agent_first",
                    hunt_id=row["hunt_id"], detail={
                        "candidate_id": row["id"],
                        "before": {field: before[field] for field in audit_fields},
                        "after": {field: after[field] for field in audit_fields},
                    },
                ))
                return True
            if (row.get("provenance") == "agent" and max_agent_findings is not None
                    and self._agent_cap_count(c, "agent_finding", row["hunt_id"]) >= max_agent_findings):
                raise ValueError("agent finding limit reached")
            c.execute(t.candidate.insert().values(**row, created_at=utcnow()))
            c.execute(t.disposition_event.insert().values(candidate_id=row["id"], actor="romulus", at=utcnow(),
                                                          status="new", note="machine decision"))
            return True

    # The candidate fields a revision of a direct (sweep) finding replaces with the corrected decision.
    _REVISION_FIELDS = (
        "rule_version", "claim", "claim_type", "event_ids", "context_event_ids", "predicate_fields", "entities",
        "severity", "confidence", "lane", "priority", "priority_reasons", "gate_results",
    )
    # Candidate summaries and audit citation diffs are independently bounded.
    REVISION_SUMMARIES = 8

    def revise_candidate(self, row: dict, reason: str, *, owner_token: str | None = None,
                         evidence_view: bool = False, bounded_revision: bool = False) -> str:
        """Revise a direct finding or opted-in script evidence view under the same id, in one transaction. Returns "inserted" (no
        candidate had the id), "revised", or "" (nothing written).

        - Inserted as a new candidate when the id does not exist yet (nothing was published to revise).
        - Idempotent: a candidate whose recorded revision digest equals this revision's writes nothing (a re-run
          finalize or a resume).
        - Ordinary revisions retain prior citations as context. Bounded aggregate revisions replace them with
          first/latest witnesses. Audit rows carry bounded citation diffs plus full-list counts and digests,
          and the candidate keeps a bounded list of revision summaries; analyst
          dispositions recorded against the id are untouched; expansion anchors keep pointing at the same id (their
          copied lane and severity follow the revision).
        - It never deletes a candidate and never moves one to the context lane. The caller states the reason; a lane
          is lowered only by a revision whose evidence changed, which the reason must say.
        - evidence_view explicitly permits grouped script-content revisions owned by an investigator or expansion.
          Existing hunt/rule/group identity and discovery ownership remain fixed; discovery routes merge without
          creating an evidence revision when the preferred content is unchanged."""
        if not reason:
            raise ValueError("a candidate revision needs its reason")
        if row.get("lane") == "context":
            raise ValueError("a revision never moves a direct finding to the context lane")

        def script_view(candidate):
            return (candidate.get("claim_type") == "script_content" and bool(candidate.get("group_key"))
                    and any(item.get("field") == "script.view" and item.get("value") in {"fragment", "single", "joined"}
                            for item in candidate.get("predicate_fields", [])))

        if evidence_view and not script_view(row):
            raise ValueError("an evidence view revision requires grouped script content with a script.view predicate")
        if not evidence_view and (row.get("source_case_id") is not None or row.get("source_anchor_id") is not None):
            raise ValueError("only direct (sweep) findings are revised in place")
        revised = {field: row[field] for field in self._REVISION_FIELDS if field != "gate_results"}
        digest = hashlib.sha256(json.dumps(
            {**revised, "gate_results": {k: v for k, v in (row["gate_results"] or {}).items()
                                         if not str(k).startswith("_")}},
            sort_keys=True, separators=(",", ":"), default=str,
        ).encode()).hexdigest()
        with self.candidate_publication() as c:
            self._fence_lease(c, row["hunt_id"], owner_token)
            existing = c.execute(select(t.candidate).where(t.candidate.c.id == row["id"])).mappings().first()
            if evidence_view and existing is not None and (
                    not script_view(existing) or any(existing[field] != row.get(field)
                                                      for field in ("hunt_id", "rule_id", "group_key"))):
                raise ValueError("an evidence view revision must retain the existing hunt, rule and group identity")
            if existing is None:
                gates = {**(row["gate_results"] or {}), "_revision": {"digest": digest, "count": 0}}
                c.execute(t.candidate.insert().values(**{**row, "gate_results": gates}, created_at=utcnow()))
                c.execute(t.disposition_event.insert().values(candidate_id=row["id"], actor="romulus", at=utcnow(),
                                                              status="new", note="machine decision"))
                return "inserted"
            previous_gates = dict(existing["gate_results"] or {})
            history = dict(previous_gates.get("_revision") or {})
            incoming_gates = dict(row["gate_results"] or {})
            # Episode summaries opt in to monotonic publication. This check is
            # inside the candidate transaction: a fresh evaluator's replay
            # prefix must not lower a finding stored by an earlier evaluator.
            # A summary of another shape (a roll-up's member and record counts) carries no episode to compare; the
            # same rule holds for the counts it does carry: a re-read that saw fewer records (a failed source, an
            # expired index) never lowers a stored count.
            published = previous_gates.get("aggregate_summary")
            if published and _EPISODE_KEYS <= published.keys():
                incoming = incoming_gates.get("aggregate_summary")
                if (not incoming or not _EPISODE_KEYS <= incoming.keys()
                        or LANE_STRENGTH[row["lane"]] < LANE_STRENGTH[existing["lane"]]
                        or any(incoming[name] < published[name] for name in ("peak", "episodes", "last"))
                        or incoming["first"] > published["first"]):
                    return ""
            elif published:
                incoming = incoming_gates.get("aggregate_summary") or {}
                if any(isinstance(published.get(name), (int, float)) and isinstance(incoming.get(name), (int, float))
                       and incoming[name] < published[name] for name in _COUNT_KEYS):
                    return ""
            if evidence_view:
                def preference(candidate):
                    predicates = candidate.get("predicate_fields") or []
                    quality = [item["value"] for item in predicates if item.get("field") == "script.view_quality"
                               and isinstance(item.get("value"), int) and not isinstance(item["value"], bool)]
                    if quality:
                        return max(quality)
                    ranks = {"fragment": 0, "single": 1, "joined": 2}
                    return max((ranks.get(item.get("value"), -1) for item in predicates
                                if item.get("field") == "script.view"), default=-1)

                indexed = {
                    (reach["anchor_id"], reach["link_id"], reach["link_type"], reach["strength"]): reach
                    for reach in [*previous_gates.get("_context_reaches", []), *incoming_gates.get("_context_reaches", [])]
                }
                if indexed:
                    incoming_gates["_context_reaches"] = [indexed[key] for key in sorted(indexed)]
                origin = previous_gates.get("_evidence_view_origin")
                if origin is not None:
                    incoming_gates["_evidence_view_origin"] = origin
                # A rediscovery may add a route without providing a preferred view.
                # Merge that provenance atomically without changing the claim,
                # analyst disposition, ownership, or evidence-revision history.
                same_view = all(existing[field] == value for field, value in revised.items())
                same_gates = ({k: v for k, v in previous_gates.items() if not str(k).startswith("_")}
                              == {k: v for k, v in incoming_gates.items() if not str(k).startswith("_")})
                if preference(row) <= preference(existing) or history.get("digest") == digest or same_view and same_gates:
                    gates = dict(previous_gates)
                    for key in ("_context_reaches", "_evidence_view_origin"):
                        if key in incoming_gates:
                            gates[key] = incoming_gates[key]
                    if gates != previous_gates:
                        c.execute(t.candidate.update().where(t.candidate.c.id == row["id"]).values(gate_results=gates))
                        c.execute(t.audit_event.insert().values(
                            at=utcnow(), actor="system", action="candidate.merge_evidence_view_routes",
                            hunt_id=row["hunt_id"], detail={"candidate_id": row["id"],
                                                          "routes": gates.get("_context_reaches", [])},
                        ))
                    return ""
            if history.get("digest") == digest:
                return ""
            if existing["lane"] == "context":
                raise ValueError("a context finding is never revised through the direct path")
            old_events = list(existing["event_ids"] or [])
            old_context = set(existing["context_event_ids"] or [])
            new_events = list(row["event_ids"] or [])
            new_context = set(row.get("context_event_ids") or [])
            subject = [event_id for event_id in new_events if event_id not in new_context]
            event_ids = list(dict.fromkeys(new_events if bounded_revision else [*new_events, *old_events]))
            context = sorted(set(event_ids) - set(subject))
            at = utcnow()
            summary = {"at": at.isoformat(), "reason": reason, "lane": existing["lane"],
                       "severity": existing["severity"], "claim": str(existing["claim"])[:500],
                       "rule_version": existing["rule_version"]}
            summaries = [*list(history.get("summaries") or []), summary][-self.REVISION_SUMMARIES:]
            gates = incoming_gates
            # Membership is a separate durable stream. Keep its retained count while
            # the accompanying revision adds a delta, avoiding a full host recount.
            for key in ("_fleet_hosts_retained", "_fleet_hosts_complete"):
                if key in previous_gates:
                    gates.setdefault(key, previous_gates[key])
            gates["_notes"] = sorted({*(str(note) for note in gates.get("_notes", [])),
                                      f"revised in place: {reason}"})
            gates["_revision"] = {"digest": digest, "count": int(history.get("count") or 0) + 1,
                                  "summaries": summaries}
            values = {**revised, "event_ids": event_ids, "context_event_ids": context, "gate_results": gates}
            c.execute(t.candidate.update().where(t.candidate.c.id == row["id"]).values(**values))
            c.execute(t.expansion_anchor.update().where(t.expansion_anchor.c.candidate_id == row["id"]).values(
                lane=values["lane"], severity=values["severity"], updated_at=at))
            c.execute(t.audit_event.insert().values(
                at=at, actor="system", action="candidate.revised", hunt_id=row["hunt_id"], detail={
                    "candidate_id": row["id"], "reason": reason, "digest": digest,
                    "previous": {
                        "claim": existing["claim"], "lane": existing["lane"], "severity": existing["severity"],
                        "rule_version": existing["rule_version"],
                    },
                    "revised": {"lane": values["lane"], "severity": values["severity"]},
                    "citations": self._citation_revision(old_events, event_ids, old_context, context),
                },
            ))
            return "revised"

    @staticmethod
    def _citation_revision(previous, revised, previous_context, revised_context):
        """Audit consumers read decision summaries; no consumer reconstructs events from these lists.

        Count and SHA256 cover each complete sorted list; only twenty added/removed ids are copied.
        The retained typed evidence remains addressable independently of this bounded audit summary.
        """
        def fingerprint(values):
            ordered = sorted(values)
            return {"count": len(ordered), "sha256": hashlib.sha256(
                json.dumps(ordered, separators=(",", ":")).encode()).hexdigest()}
        before, after = set(previous), set(revised)
        added, removed = sorted(after-before), sorted(before-after)
        return {"previous": fingerprint(previous), "revised": fingerprint(revised),
                "previous_context": fingerprint(previous_context), "revised_context": fingerprint(revised_context),
                "added": added[:20], "removed": removed[:20],
                "added_count": len(added), "removed_count": len(removed),
                "added_sha256": fingerprint(added)["sha256"], "removed_sha256": fingerprint(removed)["sha256"],
                "sample_limit": 20}

    def save_candidate_hosts(self, candidate_id, hunt_id, hosts, *, owner_token=None, replace=False,
                             expected_count=None, claim=None):
        """Consume host membership without materializing the fleet in candidate JSON."""
        from sqlalchemy.dialects.sqlite import insert

        with self.candidate_publication() as connection:
            self._fence_lease(connection, hunt_id, owner_token)
            stored = connection.execute(select(t.candidate).where(
                t.candidate.c.id == candidate_id)).mappings().one()
            if stored["hunt_id"] != hunt_id:
                raise ValueError("fleet membership must belong to the candidate hunt")
            gates = dict(stored["gate_results"] or {})
            retained = gates.get("_fleet_hosts_retained")
            if replace:
                connection.execute(t.candidate_host.delete().where(t.candidate_host.c.candidate_id == candidate_id))
                retained = 0
            elif retained is None:
                retained = connection.execute(select(func.count()).select_from(t.candidate_host).where(
                    t.candidate_host.c.candidate_id == candidate_id)).scalar_one()
            statement = insert(t.candidate_host).on_conflict_do_nothing()
            batch = []
            reason = ""
            try:
                for host, event_id in hosts:
                    batch.append({"candidate_id": candidate_id, "host": host, "first_event_id": event_id})
                    if len(batch) == 100:
                        retained += connection.execute(statement, batch).rowcount
                        batch.clear()
            except (LookupError, RuntimeError) as error:
                # Optional membership reads may fail after the positive was computed.
                # Commit the retained prefix with an explicit incomplete-list claim.
                reason = f"{type(error).__name__}: {str(error)[:300]}"
            if batch:
                retained += connection.execute(statement, batch).rowcount
            if expected_count is None:
                expected_count = retained if replace else max(gates.get("_fleet_host_count", 0), retained)
            gates["_fleet_host_count"] = expected_count
            gates["_fleet_hosts_retained"] = retained
            gates["_fleet_hosts_complete"] = retained == expected_count and not reason
            gates["_notes"] = [note for note in gates.get("_notes", [])
                               if not str(note).startswith("Host list coverage is partial:")]
            updated_claim = claim if claim is not None else stored["claim"]
            if not gates["_fleet_hosts_complete"]:
                note = (f"Host list coverage is partial: {retained} of {expected_count} counted host names "
                        f"are retained in the paged list" + (f" ({reason})" if reason else "") + ".")
                gates["_notes"].append(note)
                complete_phrase = f"All {expected_count} host names are retained in the paged host list."
                updated_claim = updated_claim.replace(complete_phrase, "").strip() + " " + note
            values = {"claim": updated_claim, "gate_results": gates}
            connection.execute(t.candidate.update().where(t.candidate.c.id == candidate_id).values(**values))
            return values

    def candidate_hosts(self, candidate_id, *, after="", limit=50):
        limit = min(100, max(1, limit))
        with self.engine.connect() as connection:
            rows = connection.execute(select(t.candidate_host).where(
                t.candidate_host.c.candidate_id == candidate_id, t.candidate_host.c.host > after
            ).order_by(t.candidate_host.c.host).limit(limit+1)).mappings().all()
        page = [dict(row) for row in rows[:limit]]
        return page, page[-1]["host"] if len(rows) > limit else ""

    @staticmethod
    def report_host_line(row):
        """Canonical appendix bytes, shared by the snapshot digest and exported JSONL."""
        return json.dumps({"host": row["host"], "first_event_id": row["first_event_id"]},
                          ensure_ascii=True, sort_keys=True, separators=(",", ":"))+"\n"

    def snapshot_candidate_hosts(self, candidate_id, hunt_id, *, expected_count, complete, expected_candidate=None):
        """Copy a consistent membership stream; future revisions cannot change this appendix."""
        from sqlalchemy import literal
        from sqlalchemy.dialects.sqlite import insert

        with self.candidate_publication() as connection:
            # pysqlite legacy mode does not begin a transaction for SELECT. Fence
            # other processes before checking the decision and hashing its hosts.
            if not connection.connection.driver_connection.in_transaction:
                connection.exec_driver_sql("BEGIN IMMEDIATE")
            current = connection.execute(select(t.candidate).where(
                t.candidate.c.id == candidate_id)).mappings().one()
            if current["hunt_id"] != hunt_id:
                raise ValueError("report membership must belong to the candidate hunt")
            if expected_candidate is not None and any(current[name] != expected_candidate[name]
                                                     for name in (*self._REVISION_FIELDS, "ts", "group_key")):
                raise RuntimeError("Candidate changed while building report; publish a fresh report revision")
            hasher, count = hashlib.sha256(), 0
            query = select(t.candidate_host.c.host, t.candidate_host.c.first_event_id).where(
                t.candidate_host.c.candidate_id == candidate_id).order_by(t.candidate_host.c.host)
            for batch in connection.execute(query).mappings().partitions(100):
                for row in batch:
                    hasher.update(self.report_host_line(row).encode("utf-8"))
                    count += 1
            snapshot = hasher.hexdigest()
            connection.execute(insert(t.report_host).from_select(
                ["hunt_id", "snapshot", "host", "first_event_id"],
                select(literal(hunt_id), literal(snapshot), t.candidate_host.c.host,
                       t.candidate_host.c.first_event_id).where(t.candidate_host.c.candidate_id == candidate_id)
            ).on_conflict_do_nothing())
        return {"sha256": snapshot, "filename": f"fleet-hosts-{snapshot}.jsonl", "count": count,
                "expected_count": expected_count, "complete": bool(complete and count == expected_count)}

    @staticmethod
    def zeek_visibility_line(row):
        return json.dumps(row, ensure_ascii=True, sort_keys=True, separators=(",", ":"))+"\n"

    @staticmethod
    def _zeek_visibility_cleanup_warning(exc):
        return ("Zeek visibility was published; post-publication orphan cleanup encountered "
                f"{type(exc).__name__}: {str(getattr(exc, 'orig', exc))[:512]}")

    def save_zeek_visibility(self, hunt_id, rows, *, wait_seconds=VISIBILITY_LEASE_WAIT, heartbeat=None):
        """Publish one complete appendix, then collect only unreferenced private chunks."""
        import sqlite3

        from sqlalchemy.exc import OperationalError

        with zeek_visibility_lease(self.engine, wait_seconds=wait_seconds, on_wait=heartbeat):
            reference = self._save_zeek_visibility_locked(hunt_id, rows)
            try:
                self._clean_zeek_visibility_orphans(hunt_id)
            except (OSError, sqlite3.Error, OperationalError) as exc:
                reference["cleanup_warning"] = self._zeek_visibility_cleanup_warning(exc)
            return reference

    def _clean_zeek_visibility_orphans(self, hunt_id):
        """Keep all publication pointers in SQLite, then delete orphan rows in bounded pages."""
        table = t.report_zeek_visibility
        with self.engine.connect() as reader:
            previous_temp_store = reader.exec_driver_sql("PRAGMA temp_store").scalar_one()
            reader.exec_driver_sql("PRAGMA temp_store=FILE")
            try:
                reader.exec_driver_sql(
                    "CREATE TEMP TABLE zeek_visibility_keep(snapshot TEXT PRIMARY KEY) WITHOUT ROWID")
                reader.execute(text(
                    "INSERT OR IGNORE INTO temp.zeek_visibility_keep "
                    "SELECT json_extract(body,'$.row_snapshot') FROM report_zeek_visibility "
                    "WHERE hunt_id=:hunt AND ordinal=-1 AND json_type(body,'$.row_snapshot')='text'"),
                    {"hunt": hunt_id})
                reader.commit()
                after, ordinal = "", -1
                while True:
                    keys = reader.execute(text(
                        "SELECT snapshot,ordinal FROM report_zeek_visibility "
                        "WHERE hunt_id=:hunt AND snapshot LIKE 'pending-%' "
                        "AND (snapshot,ordinal)>(:after,:ordinal) "
                        "AND snapshot NOT IN (SELECT snapshot FROM temp.zeek_visibility_keep) "
                        "ORDER BY snapshot,ordinal LIMIT 256"),
                        {"hunt": hunt_id, "after": after, "ordinal": ordinal}).all()
                    reader.commit()
                    if not keys:
                        break
                    with write_txn(self.engine) as connection:
                        connection.execute(table.delete().where(table.c.hunt_id == hunt_id,
                            tuple_(table.c.snapshot, table.c.ordinal).in_(keys)))
                    after, ordinal = keys[-1]
            finally:
                reader.exec_driver_sql("DROP TABLE IF EXISTS temp.zeek_visibility_keep")
                reader.commit()
                reader.exec_driver_sql(f"PRAGMA temp_store={int(previous_temp_store)}")
                reader.commit()

    def _save_zeek_visibility_locked(self, hunt_id, rows):
        """Commit bounded private chunks, then atomically expose the complete immutable appendix.

        The digest's ordinal -1 is a small publication record pointing at the
        private row set. This avoids a hunt-sized rename while keeping readers
        from seeing a partly committed appendix. Older digest-keyed rows remain
        readable without a publication record.
        """
        import sqlite3

        from sqlalchemy.exc import OperationalError

        table = t.report_zeek_visibility
        pending = "pending-"+uuid.uuid4().hex
        hasher, count, batch, families = hashlib.sha256(), 0, [], {}
        keep, published, cleanup_warning = False, False, None
        try:
            for row in rows:
                hasher.update(self.zeek_visibility_line(row).encode())
                summary = families.setdefault(row["family"], {"intervals": 0, "partial": 0})
                summary["intervals"] += 1
                summary["partial"] += bool(row.get("partial"))
                batch.append({"hunt_id": hunt_id, "snapshot": pending, "ordinal": count, "body": row})
                count += 1
                if len(batch) == 256:
                    with write_txn(self.engine) as connection:
                        connection.execute(table.insert(), batch)
                    batch.clear()
            if batch:
                with write_txn(self.engine) as connection:
                    connection.execute(table.insert(), batch)
            snapshot = hasher.hexdigest()
            with write_txn(self.engine) as connection:
                exists = connection.execute(select(table.c.ordinal).where(
                    table.c.hunt_id == hunt_id, table.c.snapshot == snapshot).limit(1)).first()
                if exists is None:
                    result = connection.execute(insert(table).values(hunt_id=hunt_id, snapshot=snapshot,
                        ordinal=-1, body={"row_snapshot": pending}).on_conflict_do_nothing())
                    keep = result.rowcount == 1
            published = True
        finally:
            if not keep:
                # Failed streams and identical re-publications release their
                # private chunks without taking one unbounded deletion lock.
                try:
                    while True:
                        with write_txn(self.engine) as connection:
                            ordinals = connection.execute(select(table.c.ordinal).where(
                                table.c.hunt_id == hunt_id, table.c.snapshot == pending
                            ).order_by(table.c.ordinal).limit(256)).scalars().all()
                            if not ordinals:
                                break
                            connection.execute(table.delete().where(table.c.hunt_id == hunt_id,
                                table.c.snapshot == pending, table.c.ordinal <= ordinals[-1]))
                except (OSError, sqlite3.Error, OperationalError) as exc:
                    if not published:
                        raise
                    cleanup_warning = self._zeek_visibility_cleanup_warning(exc)
        reference = {"sha256": snapshot, "filename": f"zeek-visibility-{snapshot}.jsonl", "count": count,
                     "families": families}
        if cleanup_warning:
            reference["cleanup_warning"] = cleanup_warning
        return reference

    def zeek_visibility_rows(self, hunt_id, snapshot):
        """Read every immutable interval in keyset pages without a hunt-sized Python collection."""
        table, after = t.report_zeek_visibility, -1
        if snapshot.startswith("pending-"):
            return
        with self.engine.connect() as connection:
            publication = connection.execute(select(table.c.body).where(
                table.c.hunt_id == hunt_id, table.c.snapshot == snapshot, table.c.ordinal == -1)).scalar_one_or_none()
        if publication is not None:
            snapshot = publication["row_snapshot"]
        while True:
            with self.engine.connect() as connection:
                rows = connection.execute(select(table.c.ordinal, table.c.body).where(
                    table.c.hunt_id == hunt_id, table.c.snapshot == snapshot, table.c.ordinal > after
                ).order_by(table.c.ordinal).limit(256)).all()
            if not rows:
                return
            for ordinal, body in rows:
                yield body
                after = ordinal

    def report_hosts(self, hunt_id, snapshot):
        """Keyset pages of an immutable report appendix, without an open reader between pages."""
        after = None
        while True:
            query = select(t.report_host.c.host, t.report_host.c.first_event_id).where(
                t.report_host.c.hunt_id == hunt_id, t.report_host.c.snapshot == snapshot)
            if after is not None:
                query = query.where(t.report_host.c.host > after)
            with self.engine.connect() as connection:
                rows = connection.execute(query.order_by(t.report_host.c.host).limit(100)).mappings().all()
            if not rows:
                return
            for row in rows:
                yield dict(row)
            after = rows[-1]["host"]

    def candidates(self, hunt_id: str, lanes: list[str] | None = None, *,
                   provenance: str | None = None) -> list[dict]:
        q = select(t.candidate).where(t.candidate.c.hunt_id == hunt_id)
        if lanes:
            q = q.where(t.candidate.c.lane.in_(lanes))
        if provenance is not None:
            q = q.where(t.candidate.c.provenance == provenance)
        with self.engine.connect() as c:
            return [dict(r) for r in c.execute(q).mappings()]

    def candidates_with_finding_aliases(self, hunt_id: str, lanes: list[str]) -> list[dict]:
        aliases = t.agent_alias.alias("finding_alias")
        query = (select(t.candidate, aliases.c.alias.label("_alias"))
                 .join(aliases, and_(
                     aliases.c.hunt_id == t.candidate.c.hunt_id,
                     aliases.c.kind == "F", aliases.c.target_id == t.candidate.c.id,
                 )).where(t.candidate.c.hunt_id == hunt_id, t.candidate.c.lane.in_(lanes)))
        with self.engine.connect() as connection:
            return [dict(row) for row in connection.execute(query).mappings()]

    def candidate_count(self, hunt_id: str, *, lane: str | None = None,
                        rule_id: str | None = None) -> int:
        query = select(func.count()).select_from(t.candidate).where(t.candidate.c.hunt_id == hunt_id)
        if lane is not None:
            query = query.where(t.candidate.c.lane == lane)
        if rule_id is not None:
            query = query.where(t.candidate.c.rule_id == rule_id)
        with self.engine.connect() as connection:
            return int(connection.execute(query).scalar_one())

    def candidate_count_lanes(self, hunt_id: str, lanes: tuple[str, ...]) -> int:
        query = select(func.count()).select_from(t.candidate).where(
            t.candidate.c.hunt_id == hunt_id, t.candidate.c.lane.in_(lanes),
        )
        with self.engine.connect() as connection:
            return int(connection.execute(query).scalar_one())

    def expansion_link_count(self, hunt_id: str) -> int:
        query = select(func.count()).select_from(t.expansion_link).where(
            t.expansion_link.c.hunt_id == hunt_id,
        )
        with self.engine.connect() as connection:
            return int(connection.execute(query).scalar_one())

    def expansion_link_payload_bytes(self, hunt_id: str) -> int:
        """Approximate persisted variable payload bytes before Python JSON materialization."""
        payload = sum(
            func.length(cast(column, String))
            for column in (
                t.expansion_link.c.key, t.expansion_link.c.event_ids,
                t.expansion_link.c.evidence_ids, t.expansion_link.c.task_ids,
                t.expansion_link.c.coverage, t.expansion_link.c.reasons,
            )
        )
        query = select(func.coalesce(func.sum(payload), 0)).where(
            t.expansion_link.c.hunt_id == hunt_id,
        )
        with self.engine.connect() as connection:
            return int(connection.execute(query).scalar_one())

    def entity_count(self, hunt_id: str) -> int:
        with self.engine.connect() as connection:
            return int(connection.execute(select(func.count()).select_from(t.entity).where(
                t.entity.c.hunt_id == hunt_id,
            )).scalar_one())

    def entities_for_keys(self, hunt_id: str, keys: set[tuple[str, str]]) -> list[dict]:
        """Fetch only entity identities cited by the bounded candidate materialization."""
        if not keys:
            return []
        ordered = sorted(keys)
        rows: list[dict] = []
        with self.engine.connect() as connection:
            for offset in range(0, len(ordered), 250):
                batch = ordered[offset:offset + 250]
                query = select(t.entity).where(
                    t.entity.c.hunt_id == hunt_id,
                    tuple_(t.entity.c.kind, t.entity.c.value).in_(batch),
                ).order_by(t.entity.c.kind, t.entity.c.value, t.entity.c.id)
                rows.extend(dict(row) for row in connection.execute(query).mappings())
        return rows

    def rule_cell_count(self, hunt_id: str) -> int:
        query = select(func.count()).select_from(t.rule_run).where(t.rule_run.c.hunt_id == hunt_id)
        with self.engine.connect() as connection:
            return int(connection.execute(query).scalar_one())

    def rule_cell_state_counts(self, hunt_id: str) -> dict[str, int]:
        """Return bounded coverage health aggregates without materializing rule rows."""
        query = (select(t.rule_run.c.state, func.count())
                 .where(t.rule_run.c.hunt_id == hunt_id)
                 .group_by(t.rule_run.c.state))
        with self.engine.connect() as connection:
            return {str(state): int(count) for state, count in connection.execute(query)}

    def rule_cell_coverage_counts(self, hunt_id: str, rule_ids: set[str],
                                  targets: set[str]) -> dict[str, int]:
        """Aggregate expected rule/target coverage without loading individual cells."""
        expected = len(rule_ids) * len(targets)
        if not rule_ids or not targets:
            return {"cells": 0, "expected_rule_targets": expected,
                    "present_rule_targets": 0, "incomplete": 0}
        target = func.replace(t.rule_run.c.target, "arkime-pcap:", "")
        relevant = and_(
            t.rule_run.c.hunt_id == hunt_id,
            t.rule_run.c.state != "split",
            t.rule_run.c.rule_id.in_(sorted(rule_ids)),
            target.in_(sorted(targets)),
        )
        pair = t.rule_run.c.rule_id + literal_column("char(31)") + target
        incomplete = case(
            (or_(
                t.rule_run.c.state.in_(("planned", "failed")),
                t.rule_run.c.state.like("%partial%"),
            ), 1),
            else_=0,
        )
        query = select(
            func.count(), func.count(func.distinct(pair)), func.coalesce(func.sum(incomplete), 0),
        ).where(relevant)
        with self.engine.connect() as connection:
            cells, present, bad = connection.execute(query).one()
        return {
            "cells": int(cells), "expected_rule_targets": expected,
            "present_rule_targets": int(present), "incomplete": int(bad),
        }

    def rule_cell_gap_summary(self, hunt_id: str, states: Iterable[str], targets: Iterable[str], *,
                              top_targets: int, top_gaps: int) -> dict:
        """Coverage gaps aggregated in SQL, without loading the hunt's rule cells: a gap is one (target, partition)
        with a cell in `states`, or one of `targets` with no cell at all (packet cells are written as
        "arkime-pcap:<target>"). Returns the gap total, the unresolved cells and gaps by cell state, the gaps on the
        `top_targets` targets with the most, and the first `top_gaps` gaps in (target, partition) order, each with
        its unresolved cells (rule, state, detail), as `cells_at`."""
        states = sorted(set(states))
        unresolved = and_(t.rule_run.c.hunt_id == hunt_id, t.rule_run.c.state.in_(states))
        pair = t.rule_run.c.target + literal_column("char(31)") + t.rule_run.c.partition
        pcap_free = func.replace(t.rule_run.c.target, "arkime-pcap:", "")
        wanted = sorted(set(targets))
        with self.engine.connect() as connection:
            keyed = select(t.rule_run.c.target, t.rule_run.c.partition).where(unresolved).distinct().subquery()
            cell_gaps = int(connection.execute(select(func.count()).select_from(keyed)).scalar_one())
            by_state = {str(state): {"cells": int(cells), "gaps": int(gaps)} for state, cells, gaps in
                        connection.execute(select(t.rule_run.c.state, func.count(), func.count(func.distinct(pair)))
                                           .where(unresolved).group_by(t.rule_run.c.state))}
            covered: set[str] = set()
            for offset in range(0, len(wanted), ID_CHUNK):
                chunk = wanted[offset:offset + ID_CHUNK]
                covered.update(str(value) for value in connection.execute(
                    # a split cell is superseded by its children, so it alone does not cover a target
                    select(pcap_free).where(t.rule_run.c.hunt_id == hunt_id, t.rule_run.c.state != "split",
                                            pcap_free.in_(chunk)).distinct()
                ).scalars())
            per_target = func.count(func.distinct(t.rule_run.c.partition))
            target_rows = connection.execute(
                select(t.rule_run.c.target, per_target).where(unresolved).group_by(t.rule_run.c.target)
                .order_by(per_target.desc(), t.rule_run.c.target).limit(max(0, top_targets))).all()
            target_total = int(connection.execute(
                select(func.count(func.distinct(t.rule_run.c.target))).where(unresolved)).scalar_one())
            first = connection.execute(
                select(t.rule_run.c.target, t.rule_run.c.partition).where(unresolved).distinct()
                .order_by(t.rule_run.c.target, t.rule_run.c.partition).limit(max(0, top_gaps))).all()
            cells_at: dict[tuple[str, str], list[dict]] = {(str(a), str(b)): [] for a, b in first}
            keys = sorted(cells_at)
            for offset in range(0, len(keys), ID_CHUNK):
                chunk = keys[offset:offset + ID_CHUNK]
                query = (select(t.rule_run.c.target, t.rule_run.c.partition, t.rule_run.c.rule_id,
                                t.rule_run.c.state, t.rule_run.c.detail)
                         .where(unresolved, tuple_(t.rule_run.c.target, t.rule_run.c.partition).in_(chunk))
                         .order_by(t.rule_run.c.target, t.rule_run.c.partition, t.rule_run.c.rule_id))
                for row in connection.execute(query).mappings():
                    cells_at[(row["target"], row["partition"])].append(
                        {"rule_id": row["rule_id"], "state": row["state"], "detail": row["detail"]})
        missing = [target for target in wanted if target not in covered]
        return {"gap_count": cell_gaps + len(missing), "by_state": by_state, "missing_targets": missing,
                "targets_with_gaps": target_total,
                "by_target": [{"target": str(target), "gaps": int(count)} for target, count in target_rows],
                "cells_at": cells_at}

    def candidate_page(self, hunt_id: str, *, offset: int, limit: int,
                       lane: str | None = None, rule_id: str | None = None) -> list[dict]:
        """Return one stable finding page without materializing the hunt's candidate table."""
        lane_order = case(
            (t.candidate.c.lane == "urgent", 0), (t.candidate.c.lane == "high", 1),
            (t.candidate.c.lane == "lead", 2), (t.candidate.c.lane == "context", 3),
            (t.candidate.c.lane == "suppressed", 4), else_=99,
        )
        query = select(t.candidate).where(t.candidate.c.hunt_id == hunt_id)
        if lane is not None:
            query = query.where(t.candidate.c.lane == lane)
        if rule_id is not None:
            query = query.where(t.candidate.c.rule_id == rule_id)
        query = query.order_by(
            lane_order, t.candidate.c.priority.desc(), t.candidate.c.ts, t.candidate.c.id,
        ).offset(offset).limit(limit)
        with self.engine.connect() as connection:
            return [dict(row) for row in connection.execute(query).mappings()]

    def candidate_rule_counts(self, hunt_id: str, *, lane: str) -> dict[str, int]:
        query = (select(t.candidate.c.rule_id, func.count())
                 .where(t.candidate.c.hunt_id == hunt_id, t.candidate.c.lane == lane)
                 .group_by(t.candidate.c.rule_id))
        with self.engine.connect() as connection:
            return {str(rule_id): int(count) for rule_id, count in connection.execute(query)}

    def candidate_fingerprint(self, hunt_id: str) -> str:
        """Hash candidate content in stable order without collecting the result set."""
        query = (select(t.candidate.c.id, t.candidate.c.rule_id, t.candidate.c.claim,
                        t.candidate.c.entities, t.candidate.c.ts, t.candidate.c.lane,
                        t.candidate.c.priority, t.candidate.c.source_case_id,
                        t.candidate.c.source_anchor_id, t.candidate.c.source_link_id)
                 .where(t.candidate.c.hunt_id == hunt_id).order_by(t.candidate.c.id))
        fingerprint = hashlib.sha256()
        with self.engine.connect() as connection:
            for row in connection.execution_options(yield_per=500).execute(query).mappings():
                fingerprint.update(json.dumps(dict(row), sort_keys=True, default=str,
                                              separators=(",", ":")).encode())
                fingerprint.update(b"\n")
        return fingerprint.hexdigest()

    def candidate(self, cid: str) -> dict | None:
        """One finding, or None (also while its hunt is being deleted)."""
        with self.engine.connect() as c:
            r = c.execute(select(t.candidate).join(t.hunt, t.hunt.c.id == t.candidate.c.hunt_id).where(
                t.candidate.c.id == cid, t.hunt.c.execution_state != self.DELETING)).mappings().first()
            return dict(r) if r else None

    # -- evidence ranks ---------------------------------------------------------------------------------------------
    def rank_workspace(self, hunt_id: str, pass_no: int):
        """Staging tables for computing one ranking pass; its `publish` replaces the pass atomically."""
        from romulus.store.ranks import rank_workspace
        return rank_workspace(self.engine, hunt_id, pass_no, self._fence_lease)

    def rank_state(self, hunt_id: str) -> list[int]:
        """The final ranking's identity (latest summary, row count): part of every agent page cursor, so a pass
        published again gives new snapshots rather than reordering old ones."""
        with self.engine.connect() as connection:
            return _rank_state(connection, hunt_id)

    def unranked_findings(self, hunt_id: str) -> int:
        """How many reportable findings have no row in the final pass: those stored after it ran (an AI agent's
        proposals and its pivots' rule matches)."""
        with self.engine.connect() as connection:
            return int(connection.execute(select(func.count()).select_from(t.candidate).where(
                *_unranked_reportable(hunt_id))).scalar_one())

    def unranked_findings_page(self, hunt_id: str, limit: int) -> list[dict]:
        """The first `limit` of those findings, by id."""
        query = select(t.candidate).where(*_unranked_reportable(hunt_id)).order_by(t.candidate.c.id).limit(limit)
        with self.engine.connect() as connection:
            return [dict(row) for row in connection.execute(query).mappings()]

    def place_late_ranks(self, hunt_id: str, rows: list[dict], summary: dict, *,
                         owner_token: str | None = None) -> dict:
        """Add final-pass rows for findings stored after the pass ran, with the pass's new summary (its finding counts
        read from the stored rows), in one transaction; return that summary. Every existing row keeps its score,
        reported flag and section, and every entity row is untouched; positions are renumbered in the pass's own order
        (score, then time, then id) so the new rows sit among the others."""
        rank = t.finding_rank
        with write_txn(self.engine) as c:
            self._fence_lease(c, hunt_id, owner_token)
            base = c.execute(select(func.coalesce(func.max(rank.c.position), 0)).where(
                rank.c.hunt_id == hunt_id, rank.c["pass"] == FINAL_RANK_PASS)).scalar_one()
            c.execute(insert(rank).on_conflict_do_nothing(), [
                {**row, "hunt_id": hunt_id, "pass": FINAL_RANK_PASS, "position": base + index}
                for index, row in enumerate(rows, start=1)])
            params = {"hunt": hunt_id, "pass": FINAL_RANK_PASS}
            # Two steps keep clear of the unique position index: every row is first moved to a negative position.
            c.execute(text('UPDATE finding_rank SET position = -position WHERE hunt_id = :hunt AND "pass" = :pass'),
                      params)
            c.execute(text("""
                UPDATE finding_rank SET position = ordered.pos FROM (
                    SELECT r.candidate_id,
                           ROW_NUMBER() OVER (ORDER BY r.score DESC, c.ts IS NULL, c.ts, r.candidate_id) AS pos
                    FROM finding_rank r JOIN candidate c ON c.hunt_id = r.hunt_id AND c.id = r.candidate_id
                    WHERE r.hunt_id = :hunt AND r."pass" = :pass) AS ordered
                WHERE finding_rank.hunt_id = :hunt AND finding_rank."pass" = :pass
                  AND finding_rank.candidate_id = ordered.candidate_id"""), params)
            ranked, reported = c.execute(select(
                func.count(), func.coalesce(func.sum(case((rank.c.reported.is_(True), 1), else_=0)), 0)).where(
                rank.c.hunt_id == hunt_id, rank.c["pass"] == FINAL_RANK_PASS)).one()
            summary = {**summary, "ranked_findings": int(ranked), "reported_findings": int(reported)}
            c.execute(t.audit_event.insert().values(at=utcnow(), actor="system", action=FINAL_RANK_SUMMARY,
                                                    hunt_id=hunt_id, detail=summary))
            return summary

    def has_rank_pass(self, hunt_id: str, pass_no: int) -> bool:
        query = select(t.finding_rank.c.candidate_id).where(
            t.finding_rank.c.hunt_id == hunt_id, t.finding_rank.c["pass"] == pass_no).limit(1)
        with self.engine.connect() as connection:
            if connection.execute(query).first() is not None:
                return True
            return connection.execute(select(t.entity_rank.c.entity).where(
                t.entity_rank.c.hunt_id == hunt_id, t.entity_rank.c["pass"] == pass_no).limit(1)).first() is not None

    def finding_ranks_page(self, hunt_id: str, pass_no: int, *, after_position: int = 0, limit: int = 500,
                           reported: bool | None = None, confirmed_entity: bool = False) -> list[dict]:
        """One page of a pass's finding ranks in rank order (keyset on position), with each finding's lane. With
        `confirmed_entity`, only findings whose entity carries a confirmed finding in that pass."""
        query = (select(t.finding_rank, t.candidate.c.lane, t.candidate.c.rule_id, t.candidate.c.ts)
                 .join(t.candidate, t.candidate.c.id == t.finding_rank.c.candidate_id, isouter=True)
                 .where(t.finding_rank.c.hunt_id == hunt_id, t.finding_rank.c["pass"] == pass_no,
                        t.finding_rank.c.position > after_position))
        if reported is not None:
            query = query.where(t.finding_rank.c.reported == reported)
        if confirmed_entity:
            query = query.where(_on_confirmed_entity())
        with self.engine.connect() as connection:
            return [_rank_row(dict(row)) for row in connection.execute(
                query.order_by(t.finding_rank.c.position).limit(limit)).mappings()]

    def detection_result(self, hunt_id: str) -> tuple[dict[str, int], str]:
        """The hunt's deterministic lane counts and headline result (see `_detection_result_on`)."""
        with self.engine.connect() as connection:
            return _detection_result_on(connection, hunt_id)

    def finding_rank_counts(self, hunt_id: str, pass_no: int, *, after_position: int = 0,
                            reported: bool | None = None, exclude_lanes: tuple[str, ...] = (),
                            confirmed_entity: bool = False) -> dict[str, int]:
        """Of a pass's ranked deterministic findings (after `after_position`), how many per rule; with
        `confirmed_entity`, only those whose entity carries a confirmed finding in that pass."""
        joined = t.finding_rank.join(t.candidate, t.candidate.c.id == t.finding_rank.c.candidate_id)
        query = (select(t.candidate.c.rule_id, func.count()).select_from(joined).where(
            t.finding_rank.c.hunt_id == hunt_id, t.finding_rank.c["pass"] == pass_no,
            t.finding_rank.c.position > after_position, t.candidate.c.provenance == "deterministic",
            t.candidate.c.source_case_id.is_(None)).group_by(t.candidate.c.rule_id))
        if reported is not None:
            query = query.where(t.finding_rank.c.reported == reported)
        if exclude_lanes:
            query = query.where(t.candidate.c.lane.not_in(exclude_lanes))
        if confirmed_entity:
            query = query.where(_on_confirmed_entity())
        with self.engine.connect() as connection:
            return {str(rule_id): int(count) for rule_id, count in connection.execute(query)}

    def finding_ranks_for(self, hunt_id: str, pass_no: int, candidate_ids) -> dict[str, dict]:
        out: dict[str, dict] = {}
        ids = sorted(set(candidate_ids))
        with self.engine.connect() as connection:
            for offset in range(0, len(ids), ID_CHUNK):
                out.update((row["candidate_id"], dict(row)) for row in connection.execute(
                    select(t.finding_rank).where(
                        t.finding_rank.c.hunt_id == hunt_id, t.finding_rank.c["pass"] == pass_no,
                        t.finding_rank.c.candidate_id.in_(ids[offset:offset + ID_CHUNK]))).mappings())
        return {key: _rank_row(row) for key, row in out.items()}

    def entity_ranks_page(self, hunt_id: str, pass_no: int, *, after_position: int = 0,
                          limit: int = 500) -> list[dict]:
        """One page of a pass's entity ranks in rank order (keyset on position)."""
        query = (select(t.entity_rank).where(
            t.entity_rank.c.hunt_id == hunt_id, t.entity_rank.c["pass"] == pass_no,
            t.entity_rank.c.position > after_position).order_by(t.entity_rank.c.position).limit(limit))
        with self.engine.connect() as connection:
            return [dict(row) for row in connection.execute(query).mappings()]

    def entity_ranks_for(self, hunt_id: str, pass_no: int, keys) -> dict[tuple[str, str], dict]:
        """The stored ranks of the given (kind, value) entities of one pass."""
        out: dict[tuple[str, str], dict] = {}
        ordered = sorted(set(keys))
        with self.engine.connect() as connection:
            for offset in range(0, len(ordered), 250):
                for row in connection.execute(select(t.entity_rank).where(
                        t.entity_rank.c.hunt_id == hunt_id, t.entity_rank.c["pass"] == pass_no,
                        tuple_(t.entity_rank.c.entity_kind, t.entity_rank.c.entity).in_(
                            ordered[offset:offset + 250]))).mappings():
                    out[(row["entity_kind"], row["entity"])] = dict(row)
        return out

    def rank_group_sizes(self, hunt_id: str, pass_no: int, keys) -> dict[tuple[str, str, str], int]:
        """How many of a pass's finding ranks each given (entity kind, entity, rule) group holds: findings of that
        rule listed under that entity. The AI agent's proposals are not counted: they take no ordinal."""
        out: dict[tuple[str, str, str], int] = {}
        ordered = sorted(set(keys))
        rank, c = t.finding_rank, t.candidate
        with self.engine.connect() as connection:
            for offset in range(0, len(ordered), 250):
                chunk = ordered[offset:offset + 250]
                query = (select(rank.c.entity_kind, rank.c.entity, c.c.rule_id, func.count())
                         .select_from(c.join(rank, and_(rank.c.hunt_id == c.c.hunt_id, rank.c["pass"] == pass_no,
                                                        rank.c.candidate_id == c.c.id)))
                         .where(c.c.hunt_id == hunt_id, c.c.provenance != "agent",
                                c.c.rule_id.in_(sorted({key[2] for key in chunk})),
                                tuple_(rank.c.entity_kind, rank.c.entity, c.c.rule_id).in_(chunk))
                         .group_by(rank.c.entity_kind, rank.c.entity, c.c.rule_id))
                for kind, entity, rule_id, count in connection.execute(query).all():
                    out[(kind, entity, rule_id)] = int(count)
        return out

    def delete_rank_pass(self, hunt_id: str, pass_no: int, *, owner_token: str | None = None) -> None:
        with write_txn(self.engine) as connection:
            self._fence_lease(connection, hunt_id, owner_token)
            for table in (t.finding_rank, t.entity_rank):
                connection.execute(table.delete().where(table.c.hunt_id == hunt_id, table.c["pass"] == pass_no))

    # -- AI triage order ---------------------------------------------------------------------------------------------
    def reportable_page(self, hunt_id: str, *, after_id: str = "", limit: int = 1000) -> list[dict]:
        """One keyset page (by id) of a hunt's reportable findings (urgent, high, lead) with the fields an ordering
        and a group card need: no citations, predicate fields or gate results beyond the stored ATT&CK techniques."""
        c = t.candidate.c
        query = (select(c.id, c.rule_id, c.lane, c.ts, c.priority, c.provenance, c.source_case_id, c.entities,
                        c.claim, func.json_extract(c.gate_results, "$._attack").label("attack"))
                 .where(c.hunt_id == hunt_id, c.lane.in_(("urgent", "high", "lead")), c.id > after_id)
                 .order_by(c.id).limit(limit))
        with self.engine.connect() as connection:
            rows = [dict(row) for row in connection.execute(query).mappings()]
        for row in rows:
            attack = row["attack"]
            try:
                row["attack"] = json.loads(attack) if isinstance(attack, str) else list(attack or [])
            except ValueError:
                row["attack"] = []
            if not isinstance(row["attack"], list):
                row["attack"] = []
        return rows

    def reportable_count(self, hunt_id: str) -> int:
        return self.candidate_count_lanes(hunt_id, ("urgent", "high", "lead"))

    def publish_triage(self, hunt_id: str, pass_no: int, rows: Iterable[dict], summary: dict, *,
                       owner_token: str | None = None) -> None:
        """Replace the hunt's triage rows with one pass's rows and record its summary, in one transaction."""
        with write_txn(self.engine) as c:
            self._fence_agent_lease(c, hunt_id, owner_token)
            c.execute(t.ai_triage_group.delete().where(t.ai_triage_group.c.hunt_id == hunt_id))
            batch: list[dict] = []
            for row in rows:
                batch.append({**row, "hunt_id": hunt_id, "pass": pass_no})
                if len(batch) >= INSERT_CHUNK:
                    c.execute(t.ai_triage_group.insert(), batch)
                    batch = []
            if batch:
                c.execute(t.ai_triage_group.insert(), batch)
            c.execute(t.audit_event.insert().values(at=utcnow(), actor="system", action=TRIAGE_SUMMARY,
                                                    hunt_id=hunt_id, detail=summary))

    def triage_groups(self, hunt_id: str, *, statuses: tuple[str, ...] | None = None, after_position: int = 0,
                      limit: int = 500) -> list[dict]:
        """One page of the latest triage pass's groups in triage-view order (keyset on position)."""
        g = t.ai_triage_group.c
        query = select(t.ai_triage_group).where(g.hunt_id == hunt_id, g.position > after_position)
        if statuses is not None:
            query = query.where(g.status.in_(statuses))
        with self.engine.connect() as connection:
            return [dict(row) for row in connection.execute(query.order_by(g.position).limit(limit)).mappings()]

    def triage_status_counts(self, hunt_id: str) -> dict[str, int]:
        g = t.ai_triage_group.c
        with self.engine.connect() as connection:
            return {str(status): int(count) for status, count in connection.execute(
                select(g.status, func.count()).where(g.hunt_id == hunt_id).group_by(g.status))}

    def candidates_by_ids(self, ids: list[str] | str, candidate_ids: list[str] | None = None, *,
                          hunt_id: str | None = None, finding_alias: bool = False) -> list[dict]:
        """Read only requested finding rows; accept the hunt-scoped two-argument form too."""
        if candidate_ids is not None:
            hunt_id, ids = ids, candidate_ids
        if not ids:
            return []
        rows = []
        with self.engine.connect() as connection:
            for chunk in _chunks(sorted(set(ids)), ID_CHUNK):
                query = select(t.candidate).where(t.candidate.c.id.in_(chunk))
                if finding_alias:
                    aliases = t.agent_alias.alias("candidate_alias")
                    query = (select(t.candidate, aliases.c.alias.label("_alias"))
                             .outerjoin(aliases, and_(
                                 aliases.c.hunt_id == t.candidate.c.hunt_id,
                                 aliases.c.kind == "F", aliases.c.target_id == t.candidate.c.id,
                             )).where(t.candidate.c.id.in_(chunk)))
                if hunt_id is not None:
                    query = query.where(t.candidate.c.hunt_id == hunt_id)
                rows.extend(dict(row) for row in connection.execute(query).mappings())
        return rows

    def candidate_graph_inputs(self, ids: Iterable[str]) -> Iterator[dict]:
        """Stream only stored graph inputs, with bounded binds and no complete candidates."""
        with self.engine.connect() as c:
            for chunk in _chunks(ids, ID_CHUNK):
                query = select(t.candidate.c.id, t.candidate.c.provenance,
                    func.json_extract(t.candidate.c.gate_results, "$._attack").label("attack_json"),
                    t.candidate.c.event_ids, t.candidate.c.context_event_ids).where(t.candidate.c.id.in_(chunk))
                for row in c.execute(query).mappings():
                    values = dict(row)
                    raw = values.pop("attack_json")
                    values["attack"] = json.loads(raw) if isinstance(raw, str) else raw
                    yield values

    def candidate_ids_for_event(self, hunt_id: str, event_id: str, lanes: Iterable[str], limit: int) -> list[str]:
        """At most `limit` ids of the hunt's deterministic findings in `lanes` that cite the event (by id), through
        the event index."""
        query = (select(t.candidate_event.c.candidate_id).join(
            t.candidate, t.candidate.c.id == t.candidate_event.c.candidate_id,
        ).where(t.candidate_event.c.hunt_id == hunt_id, t.candidate_event.c.event_id == event_id,
                t.candidate.c.lane.in_(tuple(lanes)), t.candidate.c.provenance == "deterministic")
            .order_by(t.candidate_event.c.candidate_id).limit(limit))
        with self.engine.connect() as connection:
            return [str(row[0]) for row in connection.execute(query)]

    def candidate_duplicate_batches(self, hunt_id: str, event_ids: Iterable[str], lanes: Iterable[str],
                                    batch_size: int = 500) -> Iterator[list[dict]]:
        """Stream SQL-filtered, overlapping findings with bounded candidate materialization."""
        if not 1 <= batch_size <= 500:
            raise ValueError("duplicate batch_size must be between 1 and 500")
        cited = sorted(set(event_ids))
        lanes = tuple(lanes)
        if not cited or not lanes:
            return
        def matching_ids(chunk, after):
            # Limit each event's indexed range before combining it with other cites.
            # A global IN + ORDER BY can sort the whole overlap again for every page.
            branches = []
            for event_id in chunk:
                page = (select(t.candidate_event.c.candidate_id).join(
                    t.candidate, t.candidate.c.id == t.candidate_event.c.candidate_id,
                ).where(t.candidate_event.c.hunt_id == hunt_id,
                        t.candidate_event.c.event_id == event_id,
                        t.candidate_event.c.candidate_id > after,
                        t.candidate.c.lane.in_(lanes))
                        .order_by(t.candidate_event.c.candidate_id).limit(batch_size).subquery())
                branches.append(select(page.c.candidate_id))
            merged = union_all(*branches).subquery()
            return select(merged.c.candidate_id).distinct().order_by(merged.c.candidate_id).limit(batch_size)

        # Each branch binds its scope, lane filter, cursor and limit independently.
        # Sixty branches remain below SQLite's conservative 999-variable ceiling.
        cite_chunk_size = 60
        after = ""
        while True:
            if len(cited) <= cite_chunk_size:
                query = select(t.candidate).where(t.candidate.c.id.in_(matching_ids(cited, after)))
                with self.engine.connect() as c:
                    rows = [dict(row) for row in c.execute(query.order_by(t.candidate.c.id)).mappings()]
            else:
                selected = []
                with self.engine.connect() as c:
                    for chunk in _chunks(cited, cite_chunk_size):
                        selected = sorted(set(selected).union(c.execute(matching_ids(chunk, after)).scalars()))[:batch_size]
                rows = self.candidates_by_ids(selected, hunt_id=hunt_id)
                rows.sort(key=lambda row: row["id"])
            if not rows:
                return
            after = rows[-1]["id"]
            count = len(rows)
            yield rows
            del rows
            if count < batch_size:
                return

    # ---- durable per-hunt aliases -----------------------------------------------------------
    def agent_aliases(self, hunt_id: str) -> list[dict]:
        query = (select(t.agent_alias).where(t.agent_alias.c.hunt_id == hunt_id)
                 .order_by(t.agent_alias.c.kind, t.agent_alias.c.alias))
        with self.engine.connect() as c:
            return [dict(row) for row in c.execute(query).mappings()]

    def agent_alias(self, hunt_id: str, alias: str) -> dict | None:
        query = select(t.agent_alias).where(
            t.agent_alias.c.hunt_id == hunt_id, t.agent_alias.c.alias == alias,
        )
        with self.engine.connect() as c:
            row = c.execute(query).mappings().first()
            return dict(row) if row else None

    def agent_alias_rows(self, hunt_id: str, aliases: Iterable[str]) -> dict[str, dict]:
        """The hunt's alias rows for the given alias names, by name; a name the hunt never issued is absent."""
        names = sorted(set(aliases))
        out: dict[str, dict] = {}
        with self.engine.connect() as c:
            for offset in range(0, len(names), ID_CHUNK):
                query = select(t.agent_alias).where(t.agent_alias.c.hunt_id == hunt_id,
                                                    t.agent_alias.c.alias.in_(names[offset:offset + ID_CHUNK]))
                out.update((row["alias"], dict(row)) for row in c.execute(query).mappings())
        return out

    def agent_alias_target_hunts(self, kind: str, target_id: str,
                                 *, hunt_id: str | None = None) -> list[str]:
        table = {"F": t.candidate, "E": t.typed_event, "N": t.entity, "L": t.expansion_link,
                 "H": t.agent_hypothesis, "A": t.agent_link, "Q": t.agent_raw_record}.get(kind)
        if table is None:
            return []
        with self.engine.connect() as c:
            owners = set(c.execute(select(table.c.hunt_id).where(table.c.id == target_id)).scalars())
            # Typed events can be retained once and cited by more than one hunt. Those citing hunts
            # own an E alias even when the physical row remains attributed to its first hunt.
            if kind == "E":
                scoped_hunts = [hunt_id] if hunt_id is not None else sorted(owners)
                for scoped_hunt in scoped_hunts:
                    associated = c.execute(select(1).select_from(t.entity).join(
                        t.event_entity, t.event_entity.c.entity_id == t.entity.c.id,
                    ).where(
                        t.entity.c.hunt_id == scoped_hunt,
                        t.event_entity.c.event_id == target_id,
                    ).limit(1)).scalar()
                    cited_candidate = c.execute(select(1).select_from(t.candidate_event).where(
                        t.candidate_event.c.hunt_id == scoped_hunt,
                        t.candidate_event.c.event_id == target_id,
                    ).limit(1)).scalar()
                    link_events = func.json_each(t.expansion_link.c.event_ids).table_valued(
                        "key", "value",
                    ).alias("link_events")
                    link_evidence = func.json_each(t.expansion_link.c.evidence_ids).table_valued(
                        "key", "value",
                    ).alias("link_evidence")
                    cited_link = c.execute(select(1).select_from(t.expansion_link).where(
                        t.expansion_link.c.hunt_id == scoped_hunt,
                        or_(
                            select(1).select_from(link_events).where(
                                link_events.c.value == target_id,
                            ).exists(),
                            select(1).select_from(link_evidence).where(
                                link_evidence.c.value == target_id,
                            ).exists(),
                        ),
                    ).limit(1)).scalar()
                    if associated or cited_candidate or cited_link:
                        owners.add(scoped_hunt)
            return sorted(owners)

    def get_or_create_agent_alias(self, hunt_id: str, kind: str, target_id: str,
                                   *, owner_token: str | None = None) -> dict:
        """Allocate the next alias inside the serialized repository writer."""
        with write_txn(self.engine) as c:
            self._fence_agent_lease(c, hunt_id, owner_token)
            if c.execute(select(t.hunt.c.id).where(t.hunt.c.id == hunt_id)).scalar() is None:
                raise KeyError(hunt_id)
            existing = c.execute(select(t.agent_alias).where(
                t.agent_alias.c.hunt_id == hunt_id,
                t.agent_alias.c.kind == kind,
                t.agent_alias.c.target_id == target_id,
            )).mappings().first()
            if existing is not None:
                return dict(existing)
            names = c.execute(select(t.agent_alias.c.alias).where(
                t.agent_alias.c.hunt_id == hunt_id, t.agent_alias.c.kind == kind,
            )).scalars()
            number = max((int(name[1:]) for name in names if name[1:].isdigit()), default=0) + 1
            row = {"hunt_id": hunt_id, "alias": f"{kind}{number}", "kind": kind,
                   "target_id": target_id, "created_at": utcnow()}
            c.execute(t.agent_alias.insert().values(**row))
            return row

    def seed_agent_aliases(self, hunt_id: str, targets: list[tuple[str, str]],
                           *, owner_token: str | None = None) -> list[dict]:
        """Assign an ordered seed set atomically, preserving existing aliases."""
        with write_txn(self.engine) as c:
            self._fence_agent_lease(c, hunt_id, owner_token)
            if c.execute(select(t.hunt.c.id).where(t.hunt.c.id == hunt_id)).scalar() is None:
                raise KeyError(hunt_id)
            existing = [dict(row) for row in c.execute(select(t.agent_alias).where(
                t.agent_alias.c.hunt_id == hunt_id,
            )).mappings()]
            by_target = {(row["kind"], row["target_id"]): row for row in existing}
            next_number: dict[str, int] = {}
            for row in existing:
                suffix = row["alias"][1:]
                if suffix.isdigit():
                    next_number[row["kind"]] = max(next_number.get(row["kind"], 1), int(suffix) + 1)
            created = []
            ordered = []
            for kind, target_id in targets:
                key = (kind, target_id)
                row = by_target.get(key)
                if row is None:
                    number = next_number.get(kind, 1)
                    next_number[kind] = number + 1
                    row = {"hunt_id": hunt_id, "alias": f"{kind}{number}", "kind": kind,
                           "target_id": target_id, "created_at": utcnow()}
                    by_target[key] = row
                    created.append(row)
                ordered.append(row)
            if created:
                c.execute(t.agent_alias.insert(), created)
            return ordered

    def seed_agent_base_aliases(self, hunt_id: str, *, owner_token: str | None = None) -> None:
        """Seed finding/entity aliases in SQL so opening a toolbox is mission-scale bounded."""
        lane_order = case(
            (t.candidate.c.lane == "urgent", 0), (t.candidate.c.lane == "high", 1),
            (t.candidate.c.lane == "lead", 2), (t.candidate.c.lane == "context", 3),
            (t.candidate.c.lane == "suppressed", 4), else_=99,
        )
        with write_txn(self.engine) as connection:
            self._fence_agent_lease(connection, hunt_id, owner_token)
            for kind, source, ordering in (
                ("F", t.candidate, (lane_order, t.candidate.c.priority.desc(),
                                     t.candidate.c.ts, t.candidate.c.id)),
                ("N", t.entity, (t.entity.c.kind, t.entity.c.value, t.entity.c.id)),
            ):
                maximum = (select(func.coalesce(func.max(cast(func.substr(
                    t.agent_alias.c.alias, 2), Integer)), 0))
                    .where(t.agent_alias.c.hunt_id == hunt_id,
                           t.agent_alias.c.kind == kind).scalar_subquery())
                missing = ~select(1).where(
                    t.agent_alias.c.hunt_id == hunt_id,
                    t.agent_alias.c.kind == kind,
                    t.agent_alias.c.target_id == source.c.id,
                ).exists()
                numbered = (select(
                    source.c.id.label("target_id"),
                    (maximum + func.row_number().over(order_by=ordering)).label("number"),
                ).where(source.c.hunt_id == hunt_id, missing).subquery())
                values = select(
                    literal(hunt_id), literal(kind) + cast(numbered.c.number, String),
                    literal(kind), numbered.c.target_id, literal(utcnow()),
                )
                connection.execute(t.agent_alias.insert().from_select(
                    ["hunt_id", "alias", "kind", "target_id", "created_at"], values,
                ))

    def entities(self, hunt_id: str) -> list[dict]:
        query = (select(t.entity).where(t.entity.c.hunt_id == hunt_id)
                 .order_by(t.entity.c.kind, t.entity.c.value, t.entity.c.id))
        with self.engine.connect() as c:
            return [dict(row) for row in c.execute(query).mappings()]

    def entity(self, entity_id: str) -> dict | None:
        with self.engine.connect() as c:
            row = c.execute(select(t.entity).where(t.entity.c.id == entity_id)).mappings().first()
            return dict(row) if row else None

    def entity_for(self, hunt_id: str, kind: str, value: str) -> dict | None:
        query = select(t.entity).where(
            t.entity.c.hunt_id == hunt_id, t.entity.c.kind == kind, t.entity.c.value == value,
        )
        with self.engine.connect() as c:
            row = c.execute(query).mappings().first()
            return dict(row) if row else None

    def events_for_entity(self, entity_id: str) -> list[dict]:
        query = (select(t.typed_event)
                 .join(t.event_entity, t.event_entity.c.event_id == t.typed_event.c.id)
                 .where(t.event_entity.c.entity_id == entity_id)
                 .order_by(t.typed_event.c.ts, t.typed_event.c.id))
        with self.engine.connect() as c:
            return [dict(row) for row in c.execute(query).mappings()]

    def update_context_candidate(
        self, candidate_id: str, values: dict, *, owner_token: str | None = None,
    ) -> None:
        """Merge repeated context reachability without changing direct-finding identity semantics."""
        allowed = {
            "claim", "event_ids", "severity", "confidence", "lane", "priority",
            "priority_reasons", "gate_results", "source_anchor_id", "source_link_id",
            "predicate_fields", "entities", "ts",
        }
        if not values or not set(values) <= allowed:
            raise ValueError("unsupported context candidate update")
        with write_txn(self.engine) as c:
            hunt_id = c.execute(select(t.candidate.c.hunt_id).where(
                t.candidate.c.id == candidate_id,
            )).scalar_one()
            self._fence_lease(c, hunt_id, owner_token)
            c.execute(t.candidate.update().where(t.candidate.c.id == candidate_id).values(**values))

    # Fields a finalize pass owns on a context candidate. `digest` is the idempotence key.
    _FINALIZE_FIELDS = (
        "claim", "claim_type", "event_ids", "predicate_fields", "entities", "ts", "severity",
        "confidence", "lane", "priority", "priority_reasons", "gate_results",
        "source_anchor_id", "source_link_id",
    )

    def finalize_context_candidate(self, row: dict, digest: str, audit_detail: dict,
                                   *, owner_token: str | None = None) -> bool:
        """Upsert one context candidate and, when it changed, write its audit row in the SAME transaction.
        Idempotent: a candidate whose stored finalize digest already equals `digest` is left untouched and no
        audit row is written. Returns True when a write happened."""
        with write_txn(self.engine) as c:
            self._fence_lease(c, row["hunt_id"], owner_token)
            existing = c.execute(select(t.candidate).where(t.candidate.c.id == row["id"])).mappings().first()
            if existing is not None and existing["gate_results"].get("_finalize_digest") == digest:
                return False
            audit_detail = {**audit_detail,
                            "old_lane": existing["lane"] if existing else None,
                            "old_claim_digest": existing["gate_results"].get("_finalize_digest", "")
                            if existing else ""}
            if existing is None:
                c.execute(t.candidate.insert().values(**row, created_at=utcnow()))
                c.execute(t.disposition_event.insert().values(
                    candidate_id=row["id"], actor="romulus", at=utcnow(), status="new", note="machine decision"))
            else:
                c.execute(t.candidate.update().where(t.candidate.c.id == row["id"]).values(
                    **{field: row[field] for field in self._FINALIZE_FIELDS}))
            c.execute(t.audit_event.insert().values(
                at=utcnow(), actor="system", action="context.finalize", hunt_id=row["hunt_id"],
                detail=audit_detail))
            return True

    def context_candidate_ids(self, hunt_id: str, rule_ids: set[str]) -> list[dict]:
        """Minimal rows for the context candidates of the given rules, to find ones a finalize pass dropped."""
        q = select(t.candidate.c.id, t.candidate.c.rule_id, t.candidate.c.lane, t.candidate.c.group_key,
                   t.candidate.c.event_ids, t.candidate.c.gate_results).where(
            t.candidate.c.hunt_id == hunt_id, t.candidate.c.rule_id.in_(rule_ids))
        with self.engine.connect() as c:
            return [dict(r) for r in c.execute(q).mappings()]

    # ---- deterministic expansion -----------------------------------------------------------
    def save_expansion_anchor(self, row: dict, *, owner_token: str | None = None) -> bool:
        now = utcnow()
        values = {**row, "created_at": now, "updated_at": now}
        with write_txn(self.engine) as c:
            self._fence_lease(c, row["hunt_id"], owner_token)
            result = c.execute(insert(t.expansion_anchor).values(values).on_conflict_do_nothing(
                index_elements=["id"],
            ))
            return bool(result.rowcount)

    def update_expansion_anchor(self, anchor_id: str, status: str, reasons: list[str],
                                *, owner_token: str | None = None) -> None:
        with write_txn(self.engine) as c:
            hunt_id = c.execute(select(t.expansion_anchor.c.hunt_id).where(
                t.expansion_anchor.c.id == anchor_id,
            )).scalar_one()
            self._fence_lease(c, hunt_id, owner_token)
            c.execute(t.expansion_anchor.update().where(t.expansion_anchor.c.id == anchor_id).values(
                status=status, reasons=reasons, updated_at=utcnow(),
            ))

    def expansion_anchors(self, hunt_id: str) -> list[dict]:
        q = (select(t.expansion_anchor).where(t.expansion_anchor.c.hunt_id == hunt_id)
             .order_by(t.expansion_anchor.c.depth, t.expansion_anchor.c.ts, t.expansion_anchor.c.id))
        with self.engine.connect() as c:
            return [dict(row) for row in c.execute(q).mappings()]

    def save_expansion_link(self, row: dict, *, owner_token: str | None = None) -> bool:
        now = utcnow()
        values = {**row, "created_at": now, "updated_at": now}
        budget = values.pop("zeek_budget", None)
        with write_txn(self.engine) as c:
            self._fence_lease(c, row["hunt_id"], owner_token)
            result = c.execute(insert(t.expansion_link).values(values).on_conflict_do_nothing(
                index_elements=["id"],
            ))
            if result.rowcount and budget is not None:
                checkpoint = {name: row[name] for name in ("hunt_id", "anchor_id", "link_type", "window_label")}
                c.execute(insert(t.zeek_link_budget).values(**checkpoint, body=budget).on_conflict_do_update(
                    index_elements=list(checkpoint), set_={"body": budget},
                ))
            return bool(result.rowcount)

    def zeek_link_budget(self, hunt_id: str, anchor_id: str, link_type: str, label: str) -> dict | None:
        with self.engine.connect() as c:
            return c.execute(select(t.zeek_link_budget.c.body).where(
                t.zeek_link_budget.c.hunt_id == hunt_id, t.zeek_link_budget.c.anchor_id == anchor_id,
                t.zeek_link_budget.c.link_type == link_type, t.zeek_link_budget.c.window_label == label,
            )).scalar_one_or_none()

    def mark_expansion_link_evaluated(self, link_id: str, *, owner_token: str | None = None) -> None:
        with write_txn(self.engine) as c:
            hunt_id = c.execute(select(t.expansion_link.c.hunt_id).where(
                t.expansion_link.c.id == link_id,
            )).scalar_one()
            self._fence_lease(c, hunt_id, owner_token)
            c.execute(t.expansion_link.update().where(t.expansion_link.c.id == link_id).values(
                evaluated=1, updated_at=utcnow(),
            ))

    def expansion_link(self, link_id: str) -> dict | None:
        with self.engine.connect() as c:
            row = c.execute(select(t.expansion_link).where(t.expansion_link.c.id == link_id)).mappings().first()
            return dict(row) if row else None

    def expansion_link_for(self, anchor_id: str, link_type: str, label: str,
                           start: datetime, end: datetime) -> dict | None:
        q = select(t.expansion_link).where(
            t.expansion_link.c.anchor_id == anchor_id,
            t.expansion_link.c.link_type == link_type,
            t.expansion_link.c.window_label == label,
            t.expansion_link.c.window_start == start,
            t.expansion_link.c.window_end == end,
        )
        with self.engine.connect() as c:
            row = c.execute(q).mappings().first()
            return dict(row) if row else None

    def add_analyst_link(self, hunt_id: str, from_finding: str, to_finding: str, relation: str,
                         note: str | None, actor: str) -> dict:
        """Record an analyst's asserted relation between two findings of this hunt (never an observed link)."""
        relation = " ".join(relation.split())[:200]
        if not relation or from_finding == to_finding:
            raise ValueError("an analyst link needs two different findings and a relation")
        with write_txn(self.engine) as c:
            rows = {row.id: row for row in c.execute(
                select(t.candidate.c.id, t.candidate.c.hunt_id, t.candidate.c.lane)
                .where(t.candidate.c.id.in_([from_finding, to_finding])))}
            if any(item not in rows or rows[item].hunt_id != hunt_id for item in (from_finding, to_finding)):
                raise ValueError("both findings must belong to this hunt")
            if any(rows[item].lane not in REPORTABLE_LANES for item in (from_finding, to_finding)):
                raise ValueError("analyst links join reportable findings (urgent, high or lead)")
            row = {"id": "AL-" + uuid.uuid4().hex[:16], "hunt_id": hunt_id, "from_finding": from_finding,
                   "to_finding": to_finding, "relation": relation, "note": (note or "").strip()[:2000] or None,
                   "actor": actor, "created_at": utcnow()}
            c.execute(t.analyst_link.insert().values(**row))
            c.execute(t.audit_event.insert().values(at=utcnow(), actor=actor, action="analyst_link.add",
                                                    hunt_id=hunt_id, detail={k: str(v) for k, v in row.items()}))
        return row

    def analyst_links(self, hunt_id: str) -> list[dict]:
        q = (select(t.analyst_link).where(t.analyst_link.c.hunt_id == hunt_id)
             .order_by(t.analyst_link.c.created_at, t.analyst_link.c.id))
        with self.engine.connect() as c:
            return [dict(row) for row in c.execute(q).mappings()]

    def expansion_links(self, hunt_id: str) -> list[dict]:
        q = (select(t.expansion_link).where(t.expansion_link.c.hunt_id == hunt_id)
             .order_by(t.expansion_link.c.created_at, t.expansion_link.c.id))
        with self.engine.connect() as c:
            return [dict(row) for row in c.execute(q).mappings()]

    def add_disposition(self, cid: str, actor: str, status: str, note: str | None):
        with write_txn(self.engine) as c:
            c.execute(t.disposition_event.insert().values(candidate_id=cid, actor=actor, at=utcnow(), status=status,
                                                          note=note))

    def dispositions(self, cid: str) -> list[dict]:
        with self.engine.connect() as c:
            return [dict(r) for r in c.execute(select(t.disposition_event).where(
                t.disposition_event.c.candidate_id == cid).order_by(t.disposition_event.c.id)).mappings()]

    # ---- baseline store --------------------------------------------------------------------
    def baseline_store_cut_digest(self, *, site: str, targets: Iterable[str], specs: Iterable[dict],
                                  start: datetime, end: datetime) -> str:
        """Digest active segment identities eligible at hunt creation, streamed in canonical order."""
        start, end = _utc(start, "baseline cut start"), _utc(end, "baseline cut end")
        hasher = hashlib.sha256()
        segment = t.baseline_segment.c
        with self.engine.connect() as connection:
            for target in sorted(set(targets)):
                for spec in sorted(specs, key=lambda item: item["id"]):
                    query = (select(segment.id, segment.status)
                             .where(segment.site == site, segment.target == target,
                                    segment.spec_id == spec["id"],
                                    segment.spec_version == spec["version"],
                                    segment.key_version == spec["key_version"],
                                    segment.status == "active",
                                    segment.events_basis == BASELINE_EVENTS_BASIS, segment.start < end,
                                    segment.end > start, segment.end <= end)
                             .order_by(segment.id))
                    for segment_id, status in connection.execute(query):
                        material = {"id": segment_id, "status": status, "target": target,
                                    "spec_id": spec["id"]}
                        hasher.update(json.dumps(
                            material, sort_keys=True, separators=(",", ":"),
                        ).encode())
                        hasher.update(b"\n")
        return hasher.hexdigest()

    def save_baseline_segment(self, row: dict, counts: Iterable[dict], scope_hours: Iterable[dict],
                              event_hours: Iterable[dict] | None = None, *,
                              chunk_size: int = BASELINE_CHUNK) -> bool:
        """Insert one immutable, complete segment and its rows in one atomic transaction.

        Rows stream from the iterables in chunks and are never collected whole. Every time must be
        timezone-aware (stored as UTC); child buckets, timestamps and scope hours must sit inside the span.
        Any invalid row rolls the whole segment back. Writing an existing id again is a no-op when the content
        is identical (status and created_at aside) and a ValueError when it differs."""
        segment = _baseline_segment_row(row)
        digest = _RowsDigest()
        with write_txn(self.engine) as c:
            existing = c.execute(select(t.baseline_segment).where(
                t.baseline_segment.c.id == segment["id"])).mappings().first()
            if existing is not None:
                stored = _with_utc(existing, _SEGMENT_TIMES)
                if any(stored[name] != segment[name] for name in _SEGMENT_IDENTITY):
                    raise ValueError(f"baseline segment {segment['id']} exists with different content")
            else:
                c.execute(t.baseline_segment.insert().values(**segment, rows_digest=""))
            hours = _default_event_hours(segment) if event_hours is None else event_hours
            tally = _EventTally(segment)
            for table, kind, columns, rows, check in (
                    (t.baseline_count, "count", _COUNT_COLUMNS, counts, _baseline_count_row),
                    (t.baseline_scope_hour, "hour", _HOUR_COLUMNS, scope_hours, _baseline_hour_row),
                    (t.baseline_segment_event_hour, "event", _EVENT_HOUR_COLUMNS, hours,
                     lambda item, segment: tally.add(_baseline_event_hour_row(item, segment)))):
                for chunk in _chunks((check(item, segment) for item in rows), chunk_size):
                    digest.add(kind, columns, chunk)
                    if existing is None:
                        c.execute(table.insert(), chunk)
            tally.check()
            if existing is not None:
                if existing["rows_digest"] != digest.hexdigest():
                    raise ValueError(f"baseline segment {segment['id']} exists with different content")
                return False
            c.execute(t.baseline_segment.update().where(t.baseline_segment.c.id == segment["id"])
                      .values(rows_digest=digest.hexdigest()))
            return True

    def set_baseline_segment_status(self, segment_id: str, status: str) -> bool:
        if status not in {"active", "stale", "revoked"}:
            raise ValueError(f"invalid baseline segment status: {status}")
        with write_txn(self.engine) as c:
            result = c.execute(t.baseline_segment.update().where(
                t.baseline_segment.c.id == segment_id,
            ).values(status=status))
            return bool(result.rowcount)

    def prune_baseline_segment(self, segment_id: str) -> bool:
        """Delete one stale/revoked segment unless a retained snapshot still references it."""
        segment, member = t.baseline_segment.c, t.baseline_snapshot_segment.c
        with write_txn(self.engine) as connection:
            status = connection.execute(select(segment.status).where(
                segment.id == segment_id,
            )).scalar_one_or_none()
            if status not in {"stale", "revoked"}:
                return False
            retained = connection.execute(select(member.segment_id).where(
                member.segment_id == segment_id,
            ).limit(1)).first()
            if retained is not None:
                return False
            return bool(connection.execute(t.baseline_segment.delete().where(
                segment.id == segment_id, segment.status.in_(("stale", "revoked")),
            )).rowcount)

    def usable_baseline_segment_id(self, base_id: str) -> str:
        """Return the stable usable generation for content, advancing only after revocation.

        Revocation is permanent: the original id is never reactivated. A rewrite therefore gets ``-rN``;
        retries reuse the first non-revoked generation, while another revocation advances N.
        """
        s = t.baseline_segment.c
        with self.engine.connect() as c:
            rows = list(c.execute(select(s.id, s.status).where(or_(
                s.id == base_id, s.id.like(f"{base_id}-r%"),
            ))).mappings())
        if not rows:
            return base_id
        usable = sorted(row["id"] for row in rows if row["status"] != "revoked")
        if usable:
            return usable[0]
        generations = [0]
        for row in rows:
            suffix = row["id"].removeprefix(f"{base_id}-r")
            if suffix.isdigit():
                generations.append(int(suffix))
        return f"{base_id}-r{max(generations) + 1}"

    def begin_baseline_segment(self, row: dict, *, reclaim_owner: bool = False) -> str:
        """Create an invisible building segment, optionally restarting this hunt's crashed build.

        Returns "begun" when the caller now owns an empty building row; "active" when the identical segment
        is already active (another hunt finished it); "building_elsewhere" when another hunt, or cleanup,
        holds it; otherwise the stored status (for example "stale" or "revoked"), which the caller must report.

        The hunt lease serializes one writer per hunt. Reclamation is therefore safe only for the same
        ``built_by_hunt_id``; a building row owned by another hunt, or claimed by cleanup, remains protected.
        Reclaiming first refreshes the row's ``created_at`` so a concurrent cleanup cannot claim it, then drops
        the crashed rows in bounded transactions, then replaces the row.
        """
        segment = _baseline_segment_row(row)
        if segment["status"] != "building":
            raise ValueError("a chunked baseline segment must begin with status building")
        s = t.baseline_segment.c
        owned = and_(s.id == segment["id"], s.status == "building",
                     s.built_by_hunt_id == segment["built_by_hunt_id"])
        with write_txn(self.engine) as c:
            existing = c.execute(select(t.baseline_segment).where(s.id == segment["id"])).mappings().first()
            if existing is None:
                c.execute(t.baseline_segment.insert().values(**segment, rows_digest=""))
                return "begun"
            stored = _with_utc(existing, _SEGMENT_TIMES)
            if any(stored[name] != segment[name] for name in _BUILD_CONTENT):
                raise ValueError(f"baseline segment {segment['id']} exists with different content")
            if stored["status"] != "building":
                return stored["status"]
            if not (reclaim_owner and stored["built_by_hunt_id"] == segment["built_by_hunt_id"]):
                return "building_elsewhere"
            c.execute(t.baseline_segment.update().where(owned).values(created_at=segment["created_at"]))
        self._drop_baseline_children(segment["id"])
        with write_txn(self.engine) as c:
            if not c.execute(t.baseline_segment.delete().where(owned)).rowcount:
                return "building_elsewhere"
            c.execute(t.baseline_segment.insert().values(**segment, rows_digest=""))
            return "begun"

    def _drop_baseline_children(self, segment_id: str) -> None:
        """Delete one segment's child rows, one short write transaction per bounded chunk."""
        chunk = BASELINE_DELETE_CHUNK
        for table in (t.baseline_count, t.baseline_scope_hour, t.baseline_segment_event_hour):
            statement = text(
                f"DELETE FROM {table.name} WHERE rowid IN "
                f"(SELECT rowid FROM {table.name} WHERE segment_id = :segment_id LIMIT :chunk)"
            )
            while True:
                with write_txn(self.engine) as c:
                    deleted = c.execute(statement, {"segment_id": segment_id, "chunk": chunk}).rowcount
                if deleted < chunk:
                    break

    def append_baseline_segment_rows(self, segment_id: str, counts: Iterable[dict],
                                     scope_hours: Iterable[dict], event_hours: Iterable[dict] | None = None, *,
                                     chunk_size: int = BASELINE_CHUNK) -> float:
        """Append validated rows to a building segment, one bounded write transaction per chunk.

        Returns the longest measured write-lock hold for operational verification; it is never persisted or
        used in content identity.
        """
        if chunk_size < 1:
            raise ValueError("chunk size must be positive")
        with self.engine.connect() as c:
            stored = c.execute(select(t.baseline_segment).where(
                t.baseline_segment.c.id == segment_id,
            )).mappings().first()
        if stored is None or stored["status"] != "building":
            raise ValueError(f"baseline segment {segment_id} is not building")
        segment = _with_utc(stored, _SEGMENT_TIMES)
        longest = 0.0
        hours = _default_event_hours(segment) if event_hours is None else event_hours
        tally = _EventTally(segment)
        for table, rows, check in (
                (t.baseline_count, counts, _baseline_count_row),
                (t.baseline_scope_hour, scope_hours, _baseline_hour_row),
                (t.baseline_segment_event_hour, hours,
                 lambda item, segment: tally.add(_baseline_event_hour_row(item, segment)))):
            for chunk in _chunks((check(item, segment) for item in rows), chunk_size):
                started = time.perf_counter()
                with write_txn(self.engine) as c:
                    state = c.execute(select(t.baseline_segment.c.status).where(
                        t.baseline_segment.c.id == segment_id,
                    )).scalar_one_or_none()
                    if state != "building":
                        raise ValueError(f"baseline segment {segment_id} stopped building")
                    c.execute(table.insert(), chunk)
                longest = max(longest, time.perf_counter() - started)
        tally.check()
        return longest

    def _segment_rows_digest(self, segment_id: str) -> str:
        digest = _RowsDigest()
        for kind, columns, rows in (
                ("count", _COUNT_COLUMNS, self.baseline_counts(segment_id)),
                ("hour", _HOUR_COLUMNS, self.baseline_scope_hours(segment_id)),
                ("event", _EVENT_HOUR_COLUMNS, self.baseline_segment_event_hours(segment_id))):
            for chunk in _chunks(rows, BASELINE_PAGE):
                digest.add(kind, columns, chunk)
        return digest.hexdigest()

    @staticmethod
    def _hold_writer(c) -> None:
        """Begin this transaction with SQLite's write lock (BEGIN IMMEDIATE). pysqlite's legacy mode begins a
        transaction only before the first write, so reads that guard a later write would otherwise see no fixed
        state: another process could commit between the guard and the write."""
        if not c.connection.driver_connection.in_transaction:
            c.exec_driver_sql("BEGIN IMMEDIATE")

    @staticmethod
    def _missing_exclusion(c, segment_id: str) -> str | None:
        """A cited key of the durable union over a building segment's span that its exclusions lack, or None.

        Callers read it first in the activation's transaction after `_hold_writer` took SQLite's write lock, so no
        ledger write from any process can fall between the check and the activation: a build whose exclusions were
        read before another hunt cited more keys is never published."""
        s, e = t.baseline_segment.c, t.baseline_hunt_exclusion.c
        row = c.execute(select(s.site, s.target, s.spec_id, s.spec_version, s.key_version, s.start, s.end,
                               s.excluded_keys).where(s.id == segment_id)).mappings().first()
        if row is None:
            return None
        excluded = set(row["excluded_keys"] or [])
        for (key,) in c.execute(select(e.key_digest).where(
                e.site == row["site"], e.target == row["target"], e.spec_id == row["spec_id"],
                e.spec_version == row["spec_version"], e.key_version == row["key_version"],
                e.start < row["end"], e.end > row["start"]).distinct()):
            if key not in excluded:
                return key
        return None

    def publish_derived_baseline_segment(self, segment_id: str, *, replaces: str, replaces_digest: str) -> str:
        """Expose a completed derived build in place of the segment it replaces, in one transaction.

        The replaced segment is retired first, and only while it is still active with the exclusions it was judged
        on; the build is activated only when that retirement happened and its exclusions still hold every key of
        the durable union over its span. So the two are never both active, never both out of cover, and a build
        made from an older reading of the union never becomes cover. Returns "published", "superseded" (the replaced
        segment had already left cover) or "union_changed"; on either refusal nothing changes and the caller
        discards the build. Raises when the build is not building."""
        value = self._segment_rows_digest(segment_id)
        s = t.baseline_segment.c
        with write_txn(self.engine) as c:
            self._hold_writer(c)
            if self._missing_exclusion(c, segment_id) is not None:
                return "union_changed"
            if not c.execute(t.baseline_segment.update().where(
                    s.id == replaces, s.status == "active", s.exclusion_digest == replaces_digest,
            ).values(status="stale")).rowcount:
                return "superseded"
            if not c.execute(t.baseline_segment.update().where(s.id == segment_id, s.status == "building")
                             .values(rows_digest=value, status="active")).rowcount:
                raise ValueError(f"baseline segment {segment_id} is not building")
            return "published"

    def discard_baseline_build(self, segment_id: str, built_by_hunt_id: str) -> bool:
        """Drop one unpublished build its owner gave up on (child rows in bounded chunks, then the row), so the id
        stays free for an identical later build. Returns whether the row was removed."""
        s = t.baseline_segment.c
        owned = and_(s.id == segment_id, s.status == "building", s.built_by_hunt_id == built_by_hunt_id)
        with self.engine.connect() as c:
            if c.execute(select(s.id).where(owned)).first() is None:
                return False
        self._drop_baseline_children(segment_id)
        with write_txn(self.engine) as c:
            return bool(c.execute(t.baseline_segment.delete().where(owned)).rowcount)

    def baseline_segment_state(self, segment_id: str) -> tuple[str, str] | None:
        """(status, exclusion digest) of one segment, or None."""
        s = t.baseline_segment.c
        with self.engine.connect() as c:
            row = c.execute(select(s.status, s.exclusion_digest).where(s.id == segment_id)).first()
        return None if row is None else (row[0], row[1])

    def stale_baseline_segment(self, segment_id: str, exclusion_digest: str) -> bool:
        """Retire one active segment judged on `exclusion_digest`; False when it is no longer that."""
        s = t.baseline_segment.c
        with write_txn(self.engine) as c:
            return bool(c.execute(t.baseline_segment.update().where(
                s.id == segment_id, s.status == "active", s.exclusion_digest == exclusion_digest,
            ).values(status="stale")).rowcount)

    def finalize_baseline_segment(self, segment_id: str) -> str:
        """Digest a completed build without a write lock, then expose it in one metadata update.

        Raises ExclusionsChanged, changing nothing, when the durable cited-key union over its span holds a key its
        exclusions lack (another hunt cited it after this build read the union)."""
        value = self._segment_rows_digest(segment_id)
        with write_txn(self.engine) as c:
            self._hold_writer(c)
            if (key := self._missing_exclusion(c, segment_id)) is not None:
                raise ExclusionsChanged(f"baseline segment {segment_id}: cited key {key} joined the union over its "
                                        "hours after the build read it")
            result = c.execute(t.baseline_segment.update().where(
                t.baseline_segment.c.id == segment_id,
                t.baseline_segment.c.status == "building",
            ).values(rows_digest=value, status="active"))
            if not result.rowcount:
                raise ValueError(f"baseline segment {segment_id} is not building")
        return value

    def cleanup_baseline_building(self, *, before: datetime) -> int:
        """Delete abandoned builds before history work resumes, never holding the write lock for long.

        Each abandoned row is claimed in one small transaction (its builder becomes ``CLEANUP_OWNER``, so its
        owner can no longer reclaim it), its child rows go in bounded chunks, and the row itself goes last. A
        cleaner that crashes part way leaves a claimed row that the next cleanup finishes.
        """
        before = _utc(before, "building cleanup time")
        s = t.baseline_segment.c
        abandoned = and_(s.status == "building", s.created_at < before)
        removed = 0
        while True:
            with self.engine.connect() as c:
                segment_id = c.execute(select(s.id).where(abandoned).order_by(s.id).limit(1)).scalar_one_or_none()
            if segment_id is None:
                return removed
            with write_txn(self.engine) as c:
                claimed = c.execute(t.baseline_segment.update().where(s.id == segment_id, abandoned)
                                    .values(built_by_hunt_id=CLEANUP_OWNER)).rowcount
            if not claimed:
                continue  # its owner refreshed it between the read and the claim; it is no longer abandoned
            self._drop_baseline_children(segment_id)
            with write_txn(self.engine) as c:
                removed += c.execute(t.baseline_segment.delete().where(
                    s.id == segment_id, s.status == "building", s.built_by_hunt_id == CLEANUP_OWNER,
                )).rowcount

    def baseline_segments(self, *, site: str | None = None, target: str | None = None,
                          spec_id: str | None = None, statuses: Iterable[str] | None = None) -> list[dict]:
        query = select(t.baseline_segment)
        if site is not None:
            query = query.where(t.baseline_segment.c.site == site)
        if target is not None:
            query = query.where(t.baseline_segment.c.target == target)
        if spec_id is not None:
            query = query.where(t.baseline_segment.c.spec_id == spec_id)
        if statuses is not None:
            query = query.where(t.baseline_segment.c.status.in_(list(statuses)))
        query = query.order_by(
            t.baseline_segment.c.site, t.baseline_segment.c.target, t.baseline_segment.c.spec_id,
            t.baseline_segment.c.start, t.baseline_segment.c.end, t.baseline_segment.c.id,
        )
        with self.engine.connect() as c:
            return [_with_utc(item, _SEGMENT_TIMES) for item in c.execute(query).mappings()]

    def baseline_segments_for_cover(self, *, site: str, target: str, spec_id: str,
                                    spec_version: str, key_version: str, start: datetime,
                                    end: datetime, network_digest: str | None = None) -> list[dict]:
        """Active segments usable before ``end``, including ones that straddle the left boundary."""
        start, end = _utc(start, "cover start"), _utc(end, "cover end")
        s = t.baseline_segment.c
        query = (select(t.baseline_segment).where(
            s.site == site, s.target == target, s.spec_id == spec_id,
            s.spec_version == spec_version, s.key_version == key_version,
            s.status == "active", s.events_basis == BASELINE_EVENTS_BASIS,
            s.start < end, s.end > start, s.end <= end,
        ).order_by(s.start, s.end, s.id))
        if network_digest is not None:
            query = query.where(s.network_digest == network_digest)
        with self.engine.connect() as c:
            return [_with_utc(item, _SEGMENT_TIMES) for item in c.execute(query).mappings()]

    def baseline_catchup(self, site: str) -> dict[tuple[str, str, str], dict]:
        """Every recorded catch-up of the site's baseline spec identities, keyed (spec, version, key version)."""
        c = t.baseline_catchup.c
        with self.engine.connect() as connection:
            rows = connection.execute(select(t.baseline_catchup).where(c.site == site)).mappings()
            return {(row["spec_id"], row["spec_version"], row["key_version"]): _with_utc(row, ("since", "cleared"))
                    for row in rows}

    def enter_baseline_catchup(self, site: str, identity: tuple[str, str, str], since: datetime) -> None:
        """Record that a spec identity started catching up; an identity already recorded keeps its record."""
        spec_id, spec_version, key_version = identity
        with write_txn(self.engine) as connection:
            connection.execute(insert(t.baseline_catchup).values(
                site=site, spec_id=spec_id, spec_version=spec_version, key_version=key_version,
                since=_utc(since, "catch-up start"), cleared=None,
            ).on_conflict_do_nothing())

    def clear_baseline_catchup(self, site: str, identity: tuple[str, str, str], at: datetime) -> None:
        """The identity has built its full lookback once: it is cleared for good."""
        spec_id, spec_version, key_version = identity
        c = t.baseline_catchup.c
        with write_txn(self.engine) as connection:
            connection.execute(t.baseline_catchup.update().where(
                c.site == site, c.spec_id == spec_id, c.spec_version == spec_version, c.key_version == key_version,
                c.cleared.is_(None),
            ).values(cleared=_utc(at, "catch-up clear")))

    def baseline_segment_covers(self, *, site: str, target: str, spec_id: str, spec_version: str,
                                key_version: str, start: datetime, end: datetime,
                                network_digest: str | None = None) -> bool:
        """Whether one active segment of the spec's versions contains [start, end), whatever its width."""
        start, end = _utc(start, "cover start"), _utc(end, "cover end")
        s = t.baseline_segment.c
        query = select(s.id).where(
            s.site == site, s.target == target, s.spec_id == spec_id,
            s.spec_version == spec_version, s.key_version == key_version,
            s.status == "active", s.events_basis == BASELINE_EVENTS_BASIS, s.start <= start, s.end >= end,
        ).limit(1)
        if network_digest is not None:
            query = query.where(s.network_digest == network_digest)
        with self.engine.connect() as c:
            return c.execute(query).first() is not None

    def _keyset(self, table, where, order: tuple[str, ...], times: tuple[str, ...], page_size: int) -> Iterator[dict]:
        """Rows in `order` (a unique key), one page per short-lived read: nothing holds a cursor open."""
        if page_size < 1:
            raise ValueError("page size must be positive")
        columns = [table.c[name] for name in order]
        after = None
        while True:
            query = select(table).where(*where)
            if after is not None:
                query = query.where(tuple_(*columns) > tuple_(*after))
            query = query.order_by(*columns).limit(page_size)
            with self.engine.connect() as c:
                page = [_with_utc(item, times) for item in c.execute(query).mappings()]
            yield from page
            if len(page) < page_size:
                return
            after = [page[-1][name] for name in order]

    def baseline_counts(self, segment_id: str, *, page_size: int = BASELINE_PAGE) -> Iterator[dict]:
        """A segment's count rows in primary-key order (scope, key_digest, bucket), paged."""
        return self._keyset(t.baseline_count, [t.baseline_count.c.segment_id == segment_id],
                            ("scope", "key_digest", "bucket"), ("bucket", "first_ts", "last_ts"), page_size)

    def baseline_segment_event_hours(self, segment_id: str, *, page_size: int = BASELINE_PAGE) -> Iterator[dict]:
        """A segment's hours holding its spec's records, in hour order, paged."""
        return self._keyset(t.baseline_segment_event_hour,
                            [t.baseline_segment_event_hour.c.segment_id == segment_id], ("hour",), ("hour",),
                            page_size)

    def baseline_first_event_hour(self, segment_id: str, start: datetime, end: datetime) -> datetime | None:
        """The first hour of [start, end) in which one segment holds a record of its spec (a primary-key seek)."""
        c = t.baseline_segment_event_hour.c
        with self.engine.connect() as connection:
            value = connection.execute(select(func.min(c.hour)).where(
                c.segment_id == segment_id, c.hour >= _utc(start, "event start"), c.hour < _utc(end, "event end"),
            )).scalar_one_or_none()
        return _stored_utc(value)

    def baseline_scope_hours(self, segment_id: str, *, page_size: int = BASELINE_PAGE) -> Iterator[dict]:
        """A segment's scope hours in primary-key order (scope, hour), paged."""
        return self._keyset(t.baseline_scope_hour, [t.baseline_scope_hour.c.segment_id == segment_id],
                            ("scope", "hour"), ("hour",), page_size)

    # `span` is the snapshot's [history_start, window_start): rows of a member segment outside it never count.
    def baseline_key_prevalence(self, key_id: str, scope_kind: str, hunt_id: str, spec_id: str,
                                span: tuple[datetime, datetime] | None = None) -> int:
        """How many distinct scopes hold `key_id` in the hunt's frozen snapshot of `spec_id`."""
        with self.engine.connect() as c:
            return int(c.execute(baseline_prevalence_query(
                key_id, scope_kind, hunt_id, spec_id, span)).scalar_one())

    def baseline_key_prevalences(self, key_ids: list[str], scope_kind: str, hunt_id: str, spec_id: str,
                                 span: tuple[datetime, datetime] | None = None) -> dict[str, int]:
        """`baseline_key_prevalence` for a bounded batch of keys in one query; absent keys are 0."""
        if not key_ids:
            return {}
        c = t.baseline_count.c
        query = (select(c.key_id, func.count(c.scope.distinct()))
                 .join(t.baseline_snapshot_segment, _snapshot_member(c.segment_id, hunt_id, spec_id))
                 .where(c.key_id.in_(sorted(set(key_ids))), c.scope_kind == scope_kind, *_count_in_span(c, span))
                 .group_by(c.key_id))
        with self.engine.connect() as connection:
            found = {str(key_id): int(count) for key_id, count in connection.execute(query)}
        return {key_id: found.get(key_id, 0) for key_id in key_ids}

    def baseline_key_history_counts(self, key_ids: list[str], scope_kind: str, scope: str, hunt_id: str,
                                    spec_id: str, span: tuple[datetime, datetime] | None = None, *,
                                    complete_only: bool = False) -> dict[str, int]:
        """The summed history count of each key of a bounded batch in one scope, in one query; absent keys are 0.

        Equal, key by key, to summing `baseline_key_history` rows. With `complete_only`, only the member segments
        the snapshot did not flag as covering hours whose finding-associated exclusions were incomplete."""
        if not key_ids:
            return {}
        c = t.baseline_count.c
        complete = ((t.baseline_snapshot_segment.c.exclusions_incomplete.is_(False),) if complete_only else ())
        query = (select(c.key_id, func.sum(c.count))
                 .join(t.baseline_snapshot_segment, _snapshot_member(c.segment_id, hunt_id, spec_id))
                 .where(c.key_id.in_(sorted(set(key_ids))), c.scope_kind == scope_kind, c.scope == scope,
                        *_count_in_span(c, span), *complete)
                 .group_by(c.key_id))
        with self.engine.connect() as connection:
            found = {str(key_id): int(total) for key_id, total in connection.execute(query)}
        return {key_id: found.get(key_id, 0) for key_id in key_ids}

    def update_baseline_scope_first_seen(self, hunt_id: str, spec_id: str, spec_version: str, scope: str, *,
                                         candidate_id: str | None = None,
                                         unresolved_reason: str | None = None) -> int:
        """Tie one scope's first-seen observations to their published candidate, or make them unresolved with a
        reason, in one statement however many keys the scope holds. Returns the rows changed."""
        if (candidate_id is None) == (unresolved_reason is None):
            raise ValueError("give exactly one of candidate_id and unresolved_reason")
        table = t.baseline_observation.c
        values = ({"candidate_id": candidate_id} if candidate_id is not None
                  else {"verdict": "unresolved", "reason": unresolved_reason})
        with write_txn(self.engine) as connection:
            return connection.execute(t.baseline_observation.update().where(
                table.hunt_id == hunt_id, table.spec_id == spec_id, table.spec_version == spec_version,
                table.scope == scope, table.verdict == "first_seen",
            ).values(**values)).rowcount

    def baseline_peer_scopes(self, scope_kind: str, hunt_id: str, spec_id: str,
                             span: tuple[datetime, datetime] | None = None) -> int:
        """How many distinct scopes were live in one spec's snapshot (the prevalence denominator)."""
        with self.engine.connect() as c:
            return int(c.execute(baseline_peer_scopes_query(scope_kind, hunt_id, spec_id, span)).scalar_one())

    def baseline_key_history(self, key_id: str, scope_kind: str, scope: str,
                             hunt_id: str, spec_id: str,
                             span: tuple[datetime, datetime] | None = None) -> list[dict]:
        """One key's count rows in one scope; at most one row per segment bucket of the snapshot span."""
        with self.engine.connect() as c:
            return [_with_utc(row, ("bucket", "first_ts", "last_ts")) for row in c.execute(
                baseline_key_history_query(key_id, scope_kind, scope, hunt_id, spec_id, span)).mappings()]

    def baseline_scope_series(self, scope_kind: str, scope: str, hunt_id: str, spec_id: str,
                              span: tuple[datetime, datetime] | None = None, *,
                              page_size: int = BASELINE_PAGE) -> Iterator[dict]:
        """One scope's history rows in exact segment/hour order, read in keyset pages."""
        if page_size < 1:
            raise ValueError("page size must be positive")
        table = t.baseline_scope_hour.c
        after = None
        while True:
            query = baseline_scope_series_query(scope_kind, scope, hunt_id, spec_id, span)
            if after is not None:
                query = query.where(tuple_(table.segment_id, table.hour) > tuple_(*after))
            query = query.limit(page_size)
            with self.engine.connect() as connection:
                page = [_with_utc(row, ("hour",)) for row in connection.execute(query).mappings()]
            yield from page
            if len(page) < page_size:
                return
            after = [page[-1]["segment_id"], page[-1]["hour"]]

    def baseline_host_hours(self, host: str, hunt_id: str,
                            span: tuple[datetime, datetime] | None = None, *,
                            page_size: int = BASELINE_PAGE) -> Iterator[datetime]:
        """Hours in which a host was live according to any host-scoped segment in the frozen snapshot."""
        if page_size < 1:
            raise ValueError("page size must be positive")
        after = None
        while True:
            query = baseline_host_hours_query(host, hunt_id, span)
            if after is not None:
                query = query.where(t.baseline_scope_hour.c.hour > after)
            query = query.limit(page_size)
            with self.engine.connect() as connection:
                page = [_stored_utc(hour) for hour in connection.execute(query).scalars()]
            yield from page
            if len(page) < page_size:
                return
            after = page[-1]

    def save_baseline_snapshot(self, row: dict) -> bool:
        """Atomically freeze the first snapshot and normalized membership for a hunt."""
        row = dict(row)
        segment_ids = sorted(set(row["segment_ids"]))
        row["segment_ids"] = segment_ids
        with write_txn(self.engine) as c:
            result = c.execute(insert(t.baseline_snapshot).values(**row).on_conflict_do_nothing(
                index_elements=["hunt_id"],
            ))
            if not result.rowcount:
                return False
            # Membership copies each segment's spec and target from the segment row itself, one keyed
            # insert-select per id in bounded chunks; an id with no segment rolls the whole snapshot back.
            s = t.baseline_segment.c
            member = insert(t.baseline_snapshot_segment).from_select(
                ["hunt_id", "spec_id", "segment_id", "target"],
                select(literal(row["hunt_id"]), s.spec_id, s.id, s.target).where(s.id == bindparam("sid")),
            )
            for chunk in _chunks(({"sid": segment_id} for segment_id in segment_ids), BASELINE_CHUNK):
                inserted = c.execute(member, chunk).rowcount
                if inserted != len(chunk):
                    raise ValueError("snapshot names an unknown baseline segment")
            # members over hours whose finding-associated exclusions were incomplete, as the coverage names them
            m = t.baseline_snapshot_segment.c
            flag = (t.baseline_snapshot_segment.update()
                    .where(m.hunt_id == row["hunt_id"], m.segment_id == bindparam("sid"))
                    .values(exclusions_incomplete=True))
            flagged = sorted({segment_id for item in (row.get("coverage") or {}).values()
                              for segment_id in (item.get("incomplete") or {}).get("segment_ids") or []})
            for chunk in _chunks(({"sid": segment_id} for segment_id in flagged), BASELINE_CHUNK):
                c.execute(flag, chunk)
            return True

    def baseline_snapshot(self, hunt_id: str) -> dict | None:
        with self.engine.connect() as c:
            row = c.execute(select(t.baseline_snapshot).where(
                t.baseline_snapshot.c.hunt_id == hunt_id,
            )).mappings().first()
            return dict(row) if row else None

    def baseline_snapshot_segments(self, hunt_id: str) -> list[str]:
        query = (select(t.baseline_snapshot_segment.c.segment_id)
                 .where(t.baseline_snapshot_segment.c.hunt_id == hunt_id)
                 .order_by(t.baseline_snapshot_segment.c.segment_id))
        with self.engine.connect() as c:
            return list(c.execute(query).scalars())

    def baseline_snapshot_exclusions(self, hunt_id: str, spec_id: str) -> dict:
        """Bounded provenance summary for a spec's frozen segments, without materializing exclusion lists."""
        segment, member = t.baseline_segment.c, t.baseline_snapshot_segment.c
        query = select(
            func.count(),
            func.coalesce(func.sum(func.json_array_length(segment.excluded_keys)), 0),
            func.coalesce(func.sum(segment.hunted), 0),
        ).select_from(t.baseline_segment.join(
            t.baseline_snapshot_segment, member.segment_id == segment.id,
        )).where(
            member.hunt_id == hunt_id, member.spec_id == spec_id,
        )
        with self.engine.connect() as connection:
            segments, excluded, hunted = connection.execute(query).one()
        return {"segments": int(segments), "excluded_keys": int(excluded),
                "hunted_segments": int(hunted)}

    def baseline_parent_boot(self, hunt_id: str, target: str, host: str) -> tuple[str, datetime] | None:
        with self.engine.connect() as c:
            row = c.execute(select(t.baseline_parent_host_boot).where(
                t.baseline_parent_host_boot.c.hunt_id == hunt_id,
                t.baseline_parent_host_boot.c.target == target,
                t.baseline_parent_host_boot.c.host == host,
            )).mappings().first()
        if row is None:
            return None
        return row["boot"], _stored_utc(row["latest_ts"])

    def set_baseline_parent_boot(self, hunt_id: str, target: str, host: str, boot: str,
                                 latest_ts: datetime) -> bool:
        """Advance one host's carry state; an older different boot is rejected."""
        latest_ts = _utc(latest_ts, "parent boot latest_ts")
        table = t.baseline_parent_host_boot.c
        with write_txn(self.engine) as c:
            current = c.execute(select(t.baseline_parent_host_boot).where(
                table.hunt_id == hunt_id, table.target == target, table.host == host,
            )).mappings().first()
            if current is not None:
                current_ts = _stored_utc(current["latest_ts"])
                if current["boot"] != boot and current_ts >= latest_ts:
                    return False
                if current["boot"] != boot:
                    c.execute(t.baseline_parent_carry.delete().where(
                        t.baseline_parent_carry.c.hunt_id == hunt_id,
                        t.baseline_parent_carry.c.target == target,
                        t.baseline_parent_carry.c.host == host,
                    ))
                    c.execute(t.baseline_parent_observation.delete().where(
                        t.baseline_parent_observation.c.hunt_id == hunt_id,
                        t.baseline_parent_observation.c.target == target,
                        t.baseline_parent_observation.c.host == host,
                    ))
                elif current_ts > latest_ts:
                    latest_ts = current_ts
            stmt = insert(t.baseline_parent_host_boot).values(
                hunt_id=hunt_id, target=target, host=host, boot=boot, latest_ts=latest_ts,
            ).on_conflict_do_update(
                index_elements=["hunt_id", "target", "host"],
                set_={"boot": boot, "latest_ts": latest_ts},
            )
            c.execute(stmt)
            return True

    def source_profiles(self, hunt_id: str) -> dict[str, dict]:
        """Each target's most recently captured source profile for this hunt."""
        table = t.source_profile.c
        with self.engine.connect() as c:
            rows = c.execute(select(table.target, table.profile).where(table.hunt_id == hunt_id)
                             .order_by(table.captured_at, table.id)).all()
        return {str(target): profile for target, profile in rows if isinstance(profile, dict)}

    def baseline_parent_targets(self, hunt_id: str, host: str) -> list[str]:
        """Every target that could deliver this host's execs, including a holder that delivered none.

        Carry rows prove delivery. Source profiles conservatively add host-capable holders whose inventory names
        the host; a target that failed throughout the window therefore still prevents a cross-target parent guess.
        """
        table = t.baseline_parent_host_boot.c
        with self.engine.connect() as c:
            targets = set(c.execute(select(table.target).where(
                table.hunt_id == hunt_id, table.host == host,
            )).scalars())
            holders = self._profile_exec_holders(c, hunt_id)
        wanted = host.strip().rstrip(".").casefold()
        targets.update(target for target, truncated, names in holders if truncated or wanted in names)
        return sorted(targets)

    def _profile_exec_holders(self, c, hunt_id: str) -> list[tuple[str, bool, frozenset[str]]]:
        """(target, inventory truncated, host names) of each exec-capable host profile of the hunt, read once."""
        cached = self._exec_holders.get(hunt_id)
        if cached is not None:
            return cached
        holders = []
        for target, profile in c.execute(select(t.source_profile.c.target, t.source_profile.c.profile).where(
                t.source_profile.c.hunt_id == hunt_id)).all():
            if not isinstance(profile, dict) or profile.get("role") != "host":
                continue
            datasets = profile.get("datasets") or {}
            fields = profile.get("field_types") or {}
            exec_capable = any(str(name).startswith("linux.audit") for name in datasets) or (
                "process.executable" in fields and "process.pid" in fields
            )
            if not exec_capable:
                continue
            inventory_truncated = any(
                str(note).startswith("hosts inventory truncated")
                for note in profile.get("notes") or []
            )
            names = frozenset(str(name).strip().rstrip(".").casefold() for name in profile.get("hosts") or {})
            holders.append((str(target), inventory_truncated, names))
        self._exec_holders[hunt_id] = holders
        return holders

    def upsert_baseline_parents(self, rows: Iterable[dict]) -> None:
        """Keep the latest two observed exec generations for each live PID, ordered by (time, audit serial).

        An exec at the instant of a held generation is the same exec unless both carry distinct serials (then the
        serial orders them). If it is "the same" instant but a different image, the generation is marked
        ambiguous: without an order the PID's image after that instant is unknown, never guessed.
        """
        stmt = insert(t.baseline_parent_carry)
        table, excluded = t.baseline_parent_carry.c, stmt.excluded

        def ordered(ts_a, serial_a, ts_b, serial_b):
            return and_(ts_a == ts_b, serial_a.is_not(None), serial_b.is_not(None), serial_a > serial_b)

        def same_instant(ts_a, serial_a, ts_b, serial_b):
            return and_(ts_a == ts_b, or_(serial_a.is_(None), serial_b.is_(None), serial_a == serial_b))

        newer = or_(excluded.exec_ts > table.exec_ts,
                    ordered(excluded.exec_ts, excluded.serial, table.exec_ts, table.serial))
        at_current = same_instant(excluded.exec_ts, excluded.serial, table.exec_ts, table.serial)
        older_candidate = and_(
            ~newer, ~at_current,
            or_(table.previous_exec_ts.is_(None), excluded.exec_ts > table.previous_exec_ts,
                ordered(excluded.exec_ts, excluded.serial, table.previous_exec_ts, table.previous_serial)),
        )
        at_previous = and_(~newer, ~at_current, same_instant(
            excluded.exec_ts, excluded.serial, table.previous_exec_ts, table.previous_serial))

        evicted = case(
            (and_(newer, table.previous_exec_ts.is_not(None)), table.previous_exec_ts),
            (and_(older_candidate, table.previous_exec_ts.is_not(None)), table.previous_exec_ts),
            (and_(~newer, ~at_current, ~older_candidate, ~at_previous), excluded.exec_ts),
            else_=None,
        )

        def earlier(left, right):
            return case(
                (left.is_(None), right), (right.is_(None), left), (left <= right, left), else_=right,
            )

        def later(left, right):
            return case(
                (left.is_(None), right), (right.is_(None), left), (left >= right, left), else_=right,
            )

        incoming_earliest = earlier(excluded.evicted_earliest_ts, evicted)
        incoming_latest = later(excluded.evicted_latest_ts, evicted)

        def flag(held, ambiguous, held_executable):
            return case((or_(held == 1, ambiguous == 1, excluded.executable != held_executable), 1), else_=0)

        stmt = stmt.on_conflict_do_update(
            index_elements=["hunt_id", "target", "host", "boot", "pid"],
            set_={
                **{f"previous_{name}": case((newer, table[name]), (older_candidate, excluded[name]),
                                            else_=table[f"previous_{name}"])
                   for name in ("exec_ts", "executable", "parent_pid", "raw_id", "serial")},
                "previous_ambiguous": case(
                    (newer, table.ambiguous), (older_candidate, excluded.ambiguous),
                    (at_previous, flag(table.previous_ambiguous, excluded.ambiguous, table.previous_executable)),
                    else_=table.previous_ambiguous,
                ),
                **{name: case((newer, excluded[name]), else_=table[name])
                   for name in ("exec_ts", "executable", "parent_pid", "raw_id", "serial")},
                "ambiguous": case(
                    (newer, excluded.ambiguous),
                    (at_current, flag(table.ambiguous, excluded.ambiguous, table.executable)),
                    else_=table.ambiguous,
                ),
                "evicted_earliest_ts": earlier(table.evicted_earliest_ts, incoming_earliest),
                "evicted_latest_ts": later(table.evicted_latest_ts, incoming_latest),
            },
        )
        for chunk in _chunks(rows, BASELINE_CHUNK):
            with write_txn(self.engine) as c:
                c.execute(stmt, chunk)

    def baseline_parent_generations(self, hunt_id: str, target: str, host: str, pid: int,
                                    boot: str | None) -> list[dict]:
        """The stored generations of `pid` (at most two, newest first); choosing one is the caller's job."""
        if isinstance(pid, bool) or not isinstance(pid, int) or pid < 0:
            return []
        table = t.baseline_parent_carry.c
        with self.engine.connect() as c:
            row = c.execute(select(t.baseline_parent_carry).where(
                table.hunt_id == hunt_id, table.target == target, table.host == host,
                table.boot == (boot or ""), table.pid == pid,
            )).mappings().first()
        if row is None:
            return []
        out = [{"exec_ts": _stored_utc(row["exec_ts"]), "serial": row["serial"], "executable": row["executable"],
                "parent_pid": row["parent_pid"], "raw_id": row["raw_id"], "ambiguous": bool(row["ambiguous"])}]
        if row["previous_exec_ts"] is not None and row["previous_executable"]:
            out.append({
                "exec_ts": _stored_utc(row["previous_exec_ts"]), "serial": row["previous_serial"],
                "executable": row["previous_executable"], "parent_pid": row["previous_parent_pid"],
                "raw_id": row["previous_raw_id"], "ambiguous": bool(row["previous_ambiguous"]),
            })
        return out

    def baseline_parent_eviction_bounds(self, hunt_id: str, target: str, host: str, pid: int,
                                        boot: str | None) -> tuple[datetime, datetime] | None:
        """The inclusive time bounds of exec generations displaced from the two exact carry slots."""
        if isinstance(pid, bool) or not isinstance(pid, int) or pid < 0:
            return None
        table = t.baseline_parent_carry.c
        with self.engine.connect() as connection:
            row = connection.execute(select(
                table.evicted_earliest_ts, table.evicted_latest_ts,
            ).where(
                table.hunt_id == hunt_id, table.target == target, table.host == host,
                table.boot == (boot or ""), table.pid == pid,
            )).first()
        if row is None or row.evicted_earliest_ts is None or row.evicted_latest_ts is None:
            return None
        return _stored_utc(row.evicted_earliest_ts), _stored_utc(row.evicted_latest_ts)

    def baseline_parent_count(self, hunt_id: str) -> int:
        with self.engine.connect() as c:
            return int(c.execute(select(func.count()).select_from(t.baseline_parent_carry).where(
                t.baseline_parent_carry.c.hunt_id == hunt_id,
            )).scalar_one())

    def upsert_baseline_parent_observations(self, rows: Iterable[dict], *,
                                            chunk_size: int = BASELINE_CHUNK) -> int:
        """Persist process-image observations in bounded chunks; duplicate source views are idempotent."""
        if chunk_size < 1:
            raise ValueError("observation chunk size must be positive")

        def normalized():
            for row in rows:
                yield {**row, "observed_ts": _utc(row["observed_ts"], "parent observation timestamp")}

        written = 0
        stmt = insert(t.baseline_parent_observation).on_conflict_do_nothing(
            index_elements=[
                "hunt_id", "target", "host", "boot", "pid", "observed_ts", "event_id",
            ],
        )
        for chunk in _chunks(normalized(), chunk_size):
            with write_txn(self.engine) as connection:
                connection.exec_driver_sql("""
                    CREATE TEMP TABLE IF NOT EXISTS baseline_parent_observation_incoming (
                        hunt_id TEXT NOT NULL,
                        target TEXT NOT NULL,
                        host TEXT NOT NULL,
                        boot TEXT NOT NULL,
                        pid INTEGER NOT NULL,
                        observed_ts DATETIME NOT NULL,
                        event_id TEXT NOT NULL,
                        PRIMARY KEY (hunt_id, target, host, boot, pid, observed_ts, event_id)
                    ) WITHOUT ROWID
                """)
                connection.exec_driver_sql("DELETE FROM baseline_parent_observation_incoming")
                incoming = text("""
                    INSERT OR IGNORE INTO baseline_parent_observation_incoming
                        (hunt_id, target, host, boot, pid, observed_ts, event_id)
                    VALUES (:hunt_id, :target, :host, :boot, :pid, :observed_ts, :event_id)
                """).bindparams(bindparam("observed_ts", type_=DateTime(timezone=True)))
                connection.execute(incoming, chunk)
                connection.execute(stmt, chunk)
                # The table is already compact before this insert. Therefore only an incoming row or its former
                # immediate neighbour can have become the interior of a state run. Indexed predecessor/successor
                # lookups keep compaction proportional to this chunk even when the hunt retains millions of other
                # boundaries, while applying the ordering after insert preserves out-of-order correctness.
                connection.execute(text("""
                    WITH incoming_rows AS MATERIALIZED (
                        SELECT observation.rowid AS rid,
                               observation.hunt_id,
                               observation.target,
                               observation.host,
                               observation.boot,
                               observation.pid,
                               observation.observed_ts,
                               observation.serial,
                               observation.event_id
                        FROM baseline_parent_observation_incoming AS incoming
                        CROSS JOIN baseline_parent_observation AS observation
                            INDEXED BY ix_baseline_parent_observation_lookup
                        WHERE observation.hunt_id = incoming.hunt_id
                          AND observation.target = incoming.target
                          AND observation.host = incoming.host
                          AND observation.boot = incoming.boot
                          AND observation.pid = incoming.pid
                          AND observation.observed_ts = incoming.observed_ts
                          AND observation.event_id = incoming.event_id
                    ), candidate_ids AS MATERIALIZED (
                        SELECT rid FROM incoming_rows
                        UNION
                        SELECT (
                            SELECT prior.rowid
                            FROM baseline_parent_observation AS prior
                                INDEXED BY ix_baseline_parent_observation_lookup
                            WHERE prior.hunt_id = incoming.hunt_id
                              AND prior.target = incoming.target
                              AND prior.host = incoming.host
                              AND prior.boot = incoming.boot
                              AND prior.pid = incoming.pid
                              AND prior.observed_ts <= incoming.observed_ts
                              AND (prior.observed_ts,
                                   prior.serial IS NULL,
                                   COALESCE(prior.serial, 0),
                                   prior.event_id)
                                  < (incoming.observed_ts,
                                     incoming.serial IS NULL,
                                     COALESCE(incoming.serial, 0),
                                     incoming.event_id)
                            ORDER BY prior.observed_ts DESC,
                                     prior.serial IS NULL DESC,
                                     prior.serial DESC,
                                     prior.event_id DESC
                            LIMIT 1
                        )
                        FROM incoming_rows AS incoming
                        UNION
                        SELECT (
                            SELECT following.rowid
                            FROM baseline_parent_observation AS following
                                INDEXED BY ix_baseline_parent_observation_lookup
                            WHERE following.hunt_id = incoming.hunt_id
                              AND following.target = incoming.target
                              AND following.host = incoming.host
                              AND following.boot = incoming.boot
                              AND following.pid = incoming.pid
                              AND following.observed_ts >= incoming.observed_ts
                              AND (following.observed_ts,
                                   following.serial IS NULL,
                                   COALESCE(following.serial, 0),
                                   following.event_id)
                                  > (incoming.observed_ts,
                                     incoming.serial IS NULL,
                                     COALESCE(incoming.serial, 0),
                                     incoming.event_id)
                            ORDER BY following.observed_ts,
                                     following.serial IS NULL,
                                     following.serial,
                                     following.event_id
                            LIMIT 1
                        )
                        FROM incoming_rows AS incoming
                    ), candidate_rows AS MATERIALIZED (
                        SELECT observation.rowid AS rid,
                               observation.*,
                               (
                                   SELECT prior.rowid
                                   FROM baseline_parent_observation AS prior
                                       INDEXED BY ix_baseline_parent_observation_lookup
                                   WHERE prior.hunt_id = observation.hunt_id
                                     AND prior.target = observation.target
                                     AND prior.host = observation.host
                                     AND prior.boot = observation.boot
                                     AND prior.pid = observation.pid
                                     AND prior.observed_ts <= observation.observed_ts
                                     AND (prior.observed_ts,
                                          prior.serial IS NULL,
                                          COALESCE(prior.serial, 0),
                                          prior.event_id)
                                         < (observation.observed_ts,
                                            observation.serial IS NULL,
                                            COALESCE(observation.serial, 0),
                                            observation.event_id)
                                   ORDER BY prior.observed_ts DESC,
                                            prior.serial IS NULL DESC,
                                            prior.serial DESC,
                                            prior.event_id DESC
                                   LIMIT 1
                               ) AS previous_rid,
                               (
                                   SELECT following.rowid
                                   FROM baseline_parent_observation AS following
                                       INDEXED BY ix_baseline_parent_observation_lookup
                                   WHERE following.hunt_id = observation.hunt_id
                                     AND following.target = observation.target
                                     AND following.host = observation.host
                                     AND following.boot = observation.boot
                                     AND following.pid = observation.pid
                                     AND following.observed_ts >= observation.observed_ts
                                     AND (following.observed_ts,
                                          following.serial IS NULL,
                                          COALESCE(following.serial, 0),
                                          following.event_id)
                                         > (observation.observed_ts,
                                            observation.serial IS NULL,
                                            COALESCE(observation.serial, 0),
                                            observation.event_id)
                                   ORDER BY following.observed_ts,
                                            following.serial IS NULL,
                                            following.serial,
                                            following.event_id
                                   LIMIT 1
                               ) AS next_rid
                        FROM candidate_ids AS candidate
                        CROSS JOIN baseline_parent_observation AS observation
                          ON observation.rowid = candidate.rid
                    )
                    DELETE FROM baseline_parent_observation
                    WHERE rowid IN (
                        SELECT current.rid
                        FROM candidate_rows AS current
                        CROSS JOIN baseline_parent_observation AS previous
                          ON previous.rowid = current.previous_rid
                        CROSS JOIN baseline_parent_observation AS following
                          ON following.rowid = current.next_rid
                        WHERE current.executable = previous.executable
                          AND current.parent_pid = previous.parent_pid
                          AND current.session IS previous.session
                          AND current.executable = following.executable
                          AND current.parent_pid = following.parent_pid
                          AND current.session IS following.session
                    )
                """))
            written += len(chunk)
        return written

    def baseline_parent_observations(self, hunt_id: str, target: str, host: str, pid: int,
                                     boot: str, at: datetime, serial: int | None = None) -> list[dict]:
        """A bounded set of process states nearest one child instant in its strongest ordering domain."""
        at = _utc(at, "parent observation lookup timestamp")
        table = t.baseline_parent_observation.c
        where = (
            table.hunt_id == hunt_id, table.target == target, table.host == host,
            table.boot == boot, table.pid == pid,
        )
        with self.engine.connect() as connection:
            def states_at(timestamp, *extra):
                if timestamp is None:
                    return []
                return connection.execute(
                    select(t.baseline_parent_observation).where(
                        *where, table.observed_ts == timestamp, *extra,
                    ).group_by(table.executable, table.parent_pid, table.session, table.serial)
                    .order_by(table.executable, table.parent_pid, table.session, table.serial)
                    .limit(2),
                ).mappings().all()

            def states_at_serial(value):
                if value is None:
                    return []
                return connection.execute(
                    select(t.baseline_parent_observation).where(*where, table.serial == value)
                    .group_by(table.executable, table.parent_pid, table.session, table.serial)
                    .order_by(table.executable, table.parent_pid, table.session).limit(2),
                ).mappings().all()

            def ordered_states_at(timestamp, *, newest):
                if timestamp is None:
                    return []
                order = table.serial.desc() if newest else table.serial.asc()
                known = connection.execute(
                    select(t.baseline_parent_observation).where(
                        *where, table.observed_ts == timestamp, table.serial.is_not(None),
                    ).order_by(order, table.event_id).limit(1),
                ).mappings().all()
                unknown = states_at(timestamp, table.serial.is_(None))
                states = {
                    tuple(row[name] for name in ("executable", "parent_pid", "session")): row
                    for row in [*known, *unknown]
                }
                return list(states.values())[:2]

            rows = []
            if serial is not None:
                prior_serial = connection.execute(select(func.max(table.serial)).where(
                    *where, table.serial.is_not(None), table.serial < serial,
                )).scalar_one_or_none()
                later_serial = connection.execute(select(func.min(table.serial)).where(
                    *where, table.serial.is_not(None), table.serial >= serial,
                )).scalar_one_or_none()
                rows.extend(states_at_serial(prior_serial))
                rows.extend(states_at_serial(later_serial))
                unknown = (table.serial.is_(None),)
                latest_before = connection.execute(select(func.max(table.observed_ts)).where(
                    *where, *unknown, table.observed_ts < at,
                )).scalar_one_or_none()
                earliest_after = connection.execute(select(func.min(table.observed_ts)).where(
                    *where, *unknown, table.observed_ts > at,
                )).scalar_one_or_none()
                rows.extend(states_at(latest_before, *unknown))
                rows.extend(states_at(at, *unknown))
                rows.extend(states_at(earliest_after, *unknown))
            else:
                latest_before = connection.execute(select(func.max(table.observed_ts)).where(
                    *where, table.observed_ts < at,
                )).scalar_one_or_none()
                earliest_after = connection.execute(select(func.min(table.observed_ts)).where(
                    *where, table.observed_ts > at,
                )).scalar_one_or_none()
                rows.extend(ordered_states_at(latest_before, newest=True))
                rows.extend(states_at(at))
                rows.extend(ordered_states_at(earliest_after, newest=False))
        unique = {row["event_id"]: row for row in rows}
        return [_with_utc(row, ("observed_ts",)) for row in unique.values()]

    def baseline_parent_observation_count(self, hunt_id: str) -> int:
        with self.engine.connect() as connection:
            return int(connection.execute(select(func.count()).select_from(
                t.baseline_parent_observation,
            ).where(t.baseline_parent_observation.c.hunt_id == hunt_id)).scalar_one())

    def _coalesce_range(self, table, keys: dict, start: datetime, end: datetime) -> None:
        """Add [start, end) to a range ledger keyed by `keys`, merging overlapping or touching rows in the
        same transaction, so the ledger holds one row per continuous run."""
        start, end = _utc(start, "range start"), _utc(end, "range end")
        if end <= start:
            raise ValueError("ledger range must be nonempty")
        columns = table.c
        scope = [columns[name] == value for name, value in keys.items()]
        with write_txn(self.engine) as c:
            touching = c.execute(select(columns.start, columns.end).where(
                *scope, columns.start <= end, columns.end >= start,
            )).all()
            for row in touching:
                start = min(start, _stored_utc(row.start))
                end = max(end, _stored_utc(row.end))
            if touching:
                c.execute(table.delete().where(*scope, columns.start.in_([row.start for row in touching])))
            c.execute(table.insert().values(**keys, start=start, end=end))

    def mark_baseline_parent_observed(self, hunt_id: str, target: str, start: datetime,
                                      end: datetime) -> None:
        """Record that every record of `target` in [start, end) was fed to the carry."""
        self._coalesce_range(t.baseline_parent_observed, {"hunt_id": hunt_id, "target": target}, start, end)

    def mark_baseline_parent_break(self, hunt_id: str, target: str, host: str, start: datetime,
                                   end: datetime) -> None:
        """Record that `host` had an exec in [start, end) whose identity the carry does not hold."""
        self._coalesce_range(t.baseline_parent_break,
                             {"hunt_id": hunt_id, "target": target, "host": host}, start, end)

    def baseline_parent_break_overlaps(self, hunt_id: str, target: str, host: str, start: datetime,
                                       end: datetime) -> bool:
        """Whether any break of `host` intersects [start, end) (a primary-key range search)."""
        start, end = _utc(start, "break start"), _utc(end, "break end")
        table = t.baseline_parent_break.c
        with self.engine.connect() as c:
            row = c.execute(select(table.end).where(
                table.hunt_id == hunt_id, table.target == target, table.host == host, table.start < end,
            ).order_by(table.start.desc()).limit(1)).first()
        return row is not None and _stored_utc(row.end) > start

    def widen_baseline_parent_boot_spans(self, hunt_id: str, target: str, rows: list[dict]) -> None:
        """Widen each (host, boot)'s span of seen record times to include the given earliest and latest."""
        table = t.baseline_parent_boot_span.c
        stmt = insert(t.baseline_parent_boot_span)
        stmt = stmt.on_conflict_do_update(index_elements=["hunt_id", "target", "host", "boot"], set_={
            "earliest": func.min(table.earliest, stmt.excluded.earliest),
            "latest": func.max(table.latest, stmt.excluded.latest),
        })
        values = [{"hunt_id": hunt_id, "target": target, "host": row["host"], "boot": row["boot"],
                   "earliest": _utc(row["earliest"], "boot span earliest"),
                   "latest": _utc(row["latest"], "boot span latest")} for row in rows]
        for chunk in _chunks(values, BASELINE_CHUNK):
            with write_txn(self.engine) as connection:
                connection.execute(stmt, chunk)

    def baseline_parent_boot_spans(self, hunt_id: str, target: str, host: str) -> dict[str, tuple]:
        """{boot: (earliest, latest)} of the host's seen record times (a host's boots are few)."""
        table = t.baseline_parent_boot_span.c
        with self.engine.connect() as connection:
            rows = connection.execute(select(table.boot, table.earliest, table.latest).where(
                table.hunt_id == hunt_id, table.target == target, table.host == host)).all()
        return {row.boot: (_stored_utc(row.earliest), _stored_utc(row.latest)) for row in rows}

    def baseline_parent_breaks(self, hunt_id: str, target: str, host: str) -> list[tuple[datetime, datetime]]:
        table = t.baseline_parent_break.c
        with self.engine.connect() as c:
            rows = c.execute(select(table.start, table.end).where(
                table.hunt_id == hunt_id, table.target == target, table.host == host,
            ).order_by(table.start)).all()
        return [(_stored_utc(row.start), _stored_utc(row.end)) for row in rows]

    def baseline_parent_observed_covers(self, hunt_id: str, target: str, start: datetime,
                                        end: datetime) -> bool:
        """Whether one continuous observed run contains [start, end) (a primary-key range search)."""
        start, end = _utc(start, "observed start"), _utc(end, "observed end")
        table = t.baseline_parent_observed.c
        with self.engine.connect() as c:
            row = c.execute(select(table.end).where(
                table.hunt_id == hunt_id, table.target == target, table.start <= start,
            ).order_by(table.start.desc()).limit(1)).first()
        return row is not None and _stored_utc(row.end) >= end

    def baseline_parent_observed_ranges(self, hunt_id: str, target: str) -> list[tuple[datetime, datetime]]:
        table = t.baseline_parent_observed.c
        with self.engine.connect() as c:
            rows = c.execute(select(table.start, table.end).where(
                table.hunt_id == hunt_id, table.target == target,
            ).order_by(table.start)).all()
        return [(_stored_utc(row.start), _stored_utc(row.end)) for row in rows]

    def upsert_baseline_observation(self, row: dict) -> None:
        self.upsert_baseline_observations([row])

    def upsert_baseline_observations(self, rows: Iterable[dict], *, chunk_size: int = BASELINE_CHUNK) -> int:
        """Insert or replace window observations in one transaction, streaming in chunks.

        A replacement rewrites every column except `candidate_id`, which a None never clears: once an
        observation is tied to a published candidate, a later pass without one keeps the tie."""
        stmt = insert(t.baseline_observation)
        table = t.baseline_observation.c
        values = {name: stmt.excluded[name] for name in _OBSERVATION_COLUMNS if name not in _OBSERVATION_KEY}
        values["candidate_id"] = func.coalesce(stmt.excluded.candidate_id, table.candidate_id)
        stmt = stmt.on_conflict_do_update(index_elements=list(_OBSERVATION_KEY), set_=values)

        written = 0
        with write_txn(self.engine) as c:
            for chunk in _chunks((_baseline_observation_row(row) for row in rows), chunk_size):
                c.execute(stmt, chunk)
                written += len(chunk)
        return written

    def baseline_window_cell_done(self, hunt_id: str, rule_id: str, version: str,
                                  target: str, partition: str) -> bool:
        """Whether one baseline cell was durably merged already (anything other than planned/split)."""
        table = t.rule_run.c
        with self.engine.connect() as c:
            state = c.execute(select(table.state).where(
                table.hunt_id == hunt_id, table.rule_id == rule_id, table.rule_version == version,
                table.target == target, table.partition == partition,
            )).scalar_one_or_none()
        return state is not None and state not in {"planned", "split", "executed_failed"}

    def stage_baseline_window_cell(self, hunt_id: str, cell: dict, execs: Iterable[dict],
                                   observations: Iterable[dict], pendings: Iterable[dict],
                                   counts: Iterable[dict] = (), scope_hours: Iterable[dict] = (),
                                   event_hours: Iterable[dict] = ()) -> None:
        """Replace one unresolved exec-pair cell with compact durable state."""
        key = (hunt_id, cell["target"], cell["partition"])

        def json_body(value: dict) -> dict:
            return json.loads(json.dumps(value, default=_jsonable))

        with write_txn(self.engine) as connection:
            for table in (t.baseline_window_exec, t.baseline_window_observation,
                          t.baseline_window_pending):
                connection.execute(table.delete().where(
                    table.c.hunt_id == key[0], table.c.target == key[1],
                    table.c.partition == key[2],
                ))
            stmt = insert(t.baseline_window_cell).values(
                hunt_id=hunt_id, target=cell["target"], partition=cell["partition"],
                spec_version=cell["spec_version"], start=_utc(cell["start"], "window start"),
                end=_utc(cell["end"], "window end"),
                target_applicable=int(bool(cell["target_applicable"])),
                source_complete=int(bool(cell["source_complete"])),
                reasons=sorted(set(cell.get("reasons") or [])), task_id=cell.get("task_id"),
                evaluated=int(cell.get("evaluated") or 0),
            ).on_conflict_do_update(
                index_elements=["hunt_id", "target", "partition"],
                set_={
                    "spec_version": cell["spec_version"], "start": _utc(cell["start"], "window start"),
                    "end": _utc(cell["end"], "window end"),
                    "target_applicable": int(bool(cell["target_applicable"])),
                    "source_complete": int(bool(cell["source_complete"])),
                    "reasons": sorted(set(cell.get("reasons") or [])),
                    "task_id": cell.get("task_id"), "evaluated": int(cell.get("evaluated") or 0),
                },
            )
            connection.execute(stmt)
            _upsert_ignore(connection, t.baseline_window_exec, [
                {"hunt_id": hunt_id, "target": key[1], "partition": key[2], "ordinal": ordinal,
                 **row}
                for ordinal, row in enumerate(execs)
            ], ["hunt_id", "target", "partition", "ordinal"])
            _upsert_ignore(connection, t.baseline_window_observation, [
                {"hunt_id": hunt_id, "target": key[1], "partition": key[2], "ordinal": ordinal,
                 "body": json_body(row)}
                for ordinal, row in enumerate(observations)
            ], ["hunt_id", "target", "partition", "ordinal"])
            _upsert_ignore(connection, t.baseline_window_pending, [
                {"hunt_id": hunt_id, "target": key[1], "partition": key[2], "ordinal": ordinal,
                 "body": json_body(row)}
                for ordinal, row in enumerate(pendings)
            ], ["hunt_id", "target", "partition", "ordinal"])
            self._replace_baseline_window_counter_rows(
                connection, hunt_id, "bl.exec_pair", cell["spec_version"], key[1], key[2],
                counts, scope_hours, event_hours,
            )

    def baseline_window_cells(self, hunt_id: str) -> list[dict]:
        with self.engine.connect() as connection:
            rows = connection.execute(select(t.baseline_window_cell).where(
                t.baseline_window_cell.c.hunt_id == hunt_id,
            ).order_by(
                t.baseline_window_cell.c.target, t.baseline_window_cell.c.start,
                t.baseline_window_cell.c.partition,
            )).mappings()
            return [_with_utc(row, ("start", "end")) for row in rows]

    def _baseline_window_children(self, table, hunt_id: str, target: str, partition: str) -> list[dict]:
        with self.engine.connect() as connection:
            return [dict(row) for row in connection.execute(select(table).where(
                table.c.hunt_id == hunt_id, table.c.target == target, table.c.partition == partition,
            ).order_by(table.c.ordinal)).mappings()]

    def baseline_window_execs(self, hunt_id: str, target: str, partition: str) -> list[dict]:
        return [_with_utc(row, ("ts",)) for row in self._baseline_window_children(
            t.baseline_window_exec, hunt_id, target, partition,
        )]

    def baseline_window_observations(self, hunt_id: str, target: str, partition: str) -> list[dict]:
        rows = self._baseline_window_children(t.baseline_window_observation, hunt_id, target, partition)
        out = []
        for row in rows:
            body = dict(row["body"])
            for name in ("first_ts", "last_ts"):
                if body.get(name):
                    body[name] = datetime.fromisoformat(body[name])
            out.append(body)
        return out

    def baseline_window_pendings(self, hunt_id: str, target: str, partition: str) -> list[dict]:
        rows = self._baseline_window_children(t.baseline_window_pending, hunt_id, target, partition)
        out = []
        for row in rows:
            body = dict(row["body"])
            body["ts"] = datetime.fromisoformat(body["ts"])
            body["raw_refs"] = tuple(tuple(ref) for ref in body.get("raw_refs") or ())
            out.append(body)
        return out

    def drop_baseline_window_cell(self, hunt_id: str, target: str, partition: str) -> None:
        with write_txn(self.engine) as connection:
            connection.execute(t.baseline_window_cell.delete().where(
                t.baseline_window_cell.c.hunt_id == hunt_id,
                t.baseline_window_cell.c.target == target,
                t.baseline_window_cell.c.partition == partition,
            ))

    def reject_baseline_window_cell(self, hunt_id: str, spec_id: str,
                                    target: str, partition: str) -> None:
        """Discard one incompatible compact cell and only that spec's staged counter material."""
        with write_txn(self.engine) as connection:
            connection.execute(t.baseline_window_cell.delete().where(
                t.baseline_window_cell.c.hunt_id == hunt_id,
                t.baseline_window_cell.c.target == target,
                t.baseline_window_cell.c.partition == partition,
            ))
            for table in (t.baseline_window_count, t.baseline_window_scope_hour, t.baseline_window_event_hour):
                connection.execute(table.delete().where(
                    table.c.hunt_id == hunt_id, table.c.spec_id == spec_id,
                    table.c.target == target, table.c.partition == partition,
                ))

    def clear_baseline_history_stage(self, hunt_id: str) -> None:
        """Forget every staged history hour of a hunt; a fill re-reads hours that hold no segment."""
        with write_txn(self.engine) as connection:
            connection.execute(t.baseline_history_cell.delete().where(t.baseline_history_cell.c.hunt_id == hunt_id))

    def stage_baseline_history_cell(self, hunt_id: str, cell: dict, counts: Iterable[dict],
                                    scope_hours: Iterable[dict], pendings: Iterable[dict]) -> None:
        """Replace one history hour's compact counts, scope hours and Pendings, atomically."""
        start = _utc(cell["start"], "history start")
        key = {"hunt_id": hunt_id, "target": cell["target"], "spec_id": cell["spec_id"], "start": start}

        def rows(kind: str, items: Iterable[dict]):
            for ordinal, item in enumerate(items):
                yield {**key, "kind": kind, "ordinal": ordinal,
                       "body": json.loads(json.dumps(item, default=_jsonable))}

        with write_txn(self.engine) as connection:
            table = t.baseline_history_cell.c
            connection.execute(t.baseline_history_cell.delete().where(
                table.hunt_id == hunt_id, table.target == cell["target"], table.spec_id == cell["spec_id"],
                table.start == start,
            ))
            connection.execute(t.baseline_history_cell.insert().values(
                **key, end=_utc(cell["end"], "history end"), events_total=int(cell["events_total"]),
            ))
            for kind, items in (("count", counts), ("scope_hour", scope_hours), ("pending", pendings)):
                batch: list[dict] = []
                for row in rows(kind, items):
                    batch.append(row)
                    if len(batch) >= 5_000:
                        connection.execute(t.baseline_history_row.insert(), batch)
                        batch = []
                if batch:
                    connection.execute(t.baseline_history_row.insert(), batch)

    def baseline_history_cells(self, hunt_id: str) -> list[dict]:
        """A hunt's staged history hours, oldest first; at most one per target hour and deferring spec."""
        table = t.baseline_history_cell.c
        with self.engine.connect() as connection:
            rows = connection.execute(select(t.baseline_history_cell).where(table.hunt_id == hunt_id).order_by(
                table.target, table.spec_id, table.start,
            )).mappings()
            return [_with_utc(row, ("start", "end")) for row in rows]

    def baseline_history_rows(self, hunt_id: str, target: str, spec_id: str, start: datetime,
                              kind: str) -> Iterator[dict]:
        """One staged hour's rows of one kind, in staging order, keyset-paged."""
        table = t.baseline_history_row.c
        start = _utc(start, "history start")
        after = -1
        while True:
            with self.engine.connect() as connection:
                page = connection.execute(select(table.ordinal, table.body).where(
                    table.hunt_id == hunt_id, table.target == target, table.spec_id == spec_id,
                    table.start == start, table.kind == kind, table.ordinal > after,
                ).order_by(table.ordinal).limit(5_000)).all()
            if not page:
                return
            for ordinal, body in page:
                yield dict(body)
            after = page[-1][0]

    def drop_baseline_history_cell(self, hunt_id: str, target: str, spec_id: str, start: datetime) -> None:
        table = t.baseline_history_cell.c
        with write_txn(self.engine) as connection:
            connection.execute(t.baseline_history_cell.delete().where(
                table.hunt_id == hunt_id, table.target == target, table.spec_id == spec_id,
                table.start == _utc(start, "history start"),
            ))

    def save_baseline_window_cell(self, hunt_id: str, cell: dict, observations: Iterable[dict], *,
                                  counts: Iterable[dict] = (),
                                  scope_hours: Iterable[dict] = (),
                                  event_hours: Iterable[dict] = ()) -> bool:
        """Atomically add one cell's observations once and close its ordinary rule cell.

        The terminal rule cell is the idempotency marker. A killed or restarted sweep can process its direct
        rules again while baseline counting skips cells already committed; counts therefore never double.
        """
        rows = (_baseline_observation_row(row) for row in observations)
        table = t.baseline_observation.c
        stmt = insert(t.baseline_observation)
        earlier = or_(
            stmt.excluded.first_ts < table.first_ts,
            and_(stmt.excluded.first_ts == table.first_ts,
                 stmt.excluded.first_event_id < table.first_event_id),
        )
        stmt = stmt.on_conflict_do_update(
            index_elements=list(_OBSERVATION_KEY),
            set_={
                "window_count": table.window_count + stmt.excluded.window_count,
                "first_ts": func.min(table.first_ts, stmt.excluded.first_ts),
                "last_ts": func.max(table.last_ts, stmt.excluded.last_ts),
                "first_event_id": case((earlier, stmt.excluded.first_event_id), else_=table.first_event_id),
                "first_event_refs": case(
                    (earlier, stmt.excluded.first_event_refs), else_=table.first_event_refs,
                ),
                # A window merge precedes judgement. Keep all history fields and verdicts at their pending values.
                "history_count": None,
                "history_decayed": None,
                "peer_scopes_with_key": None,
                "peer_scopes": None,
                "threshold": None,
                "mean": None,
                "sigma": None,
                "n_hours": None,
                "verdict": "unresolved",
                "reason": "baseline judgement pending",
            },
        )
        rule = t.rule_run.c
        with write_txn(self.engine) as connection:
            current = connection.execute(select(rule.state).where(
                rule.hunt_id == hunt_id,
                rule.rule_id == cell["rule_id"],
                rule.rule_version == cell["version"],
                rule.target == cell["target"],
                rule.partition == cell["partition"],
            )).scalar_one_or_none()
            if current is not None and current not in {"planned", "split"}:
                return False
            self._replace_baseline_window_counter_rows(
                connection, hunt_id, cell["rule_id"], cell["version"], cell["target"],
                cell["partition"], counts, scope_hours, event_hours,
            )
            for chunk in _chunks(rows, BASELINE_CHUNK):
                connection.execute(stmt, chunk)
            connection.execute(_RULE_CELL_UPSERT, [{
                "hunt_id": hunt_id,
                "rule_id": cell["rule_id"],
                "rule_version": cell["version"],
                "target": cell["target"],
                "partition": cell["partition"],
                "state": cell["state"],
                "matched": cell["matched"],
                "evaluated": cell["evaluated"],
                "detail": cell.get("detail") or {},
            }])
        return True

    def _replace_baseline_window_counter_rows(self, connection, hunt_id: str, spec_id: str,
                                              spec_version: str, target: str, partition: str,
                                              counts: Iterable[dict], scope_hours: Iterable[dict],
                                              event_hours: Iterable[dict]) -> None:
        """Replace one cell's segment material inside its caller's transaction."""
        for table in (t.baseline_window_count, t.baseline_window_scope_hour, t.baseline_window_event_hour):
            connection.execute(table.delete().where(
                table.c.hunt_id == hunt_id, table.c.spec_id == spec_id,
                table.c.target == target, table.c.partition == partition,
            ))
        count_rows = (
                {
                    "hunt_id": hunt_id,
                    "spec_id": spec_id,
                    "spec_version": spec_version,
                    "target": target,
                    "partition": partition,
                    "ordinal": ordinal,
                    "scope_kind": row["scope_kind"],
                    "scope": row["scope"],
                    "key_id": row["key_id"],
                    "key_digest": row["key_digest"],
                    "key": row["key"],
                    "bucket": _utc(row["bucket"], "window count bucket"),
                    "material_hour": _utc(
                        row.get("material_hour") or row["first_ts"], "window count material hour",
                    ).replace(minute=0, second=0, microsecond=0),
                    "count": int(row["count"]),
                    "first_ts": _utc(row["first_ts"], "window count first_ts"),
                    "last_ts": _utc(row["last_ts"], "window count last_ts"),
                    "token": row.get("token", ""),
                }
                for ordinal, row in enumerate(counts)
            )
        for chunk in _chunks(count_rows, BASELINE_CHUNK):
            connection.execute(t.baseline_window_count.insert(), chunk)
        hour_rows = (
                {
                    "hunt_id": hunt_id,
                    "spec_id": spec_id,
                    "spec_version": spec_version,
                    "target": target,
                    "partition": partition,
                    "ordinal": ordinal,
                    "scope_kind": row["scope_kind"],
                    "scope": row["scope"],
                    "hour": _utc(row["hour"], "window scope hour"),
                    "events": int(row["events"]),
                    "first_event_id": row.get("first_event_id"),
                    "first_event_refs": list(row.get("first_event_refs") or []),
                }
                for ordinal, row in enumerate(scope_hours)
            )
        for chunk in _chunks(hour_rows, BASELINE_CHUNK):
            connection.execute(t.baseline_window_scope_hour.insert(), chunk)
        event_rows = (
            {
                "hunt_id": hunt_id,
                "spec_id": spec_id,
                "spec_version": spec_version,
                "target": target,
                "partition": partition,
                "ordinal": ordinal,
                "hour": _utc(row["hour"], "window event hour"),
                "events": int(row["events"]),
            }
            for ordinal, row in enumerate(event_hours)
        )
        for chunk in _chunks(event_rows, BASELINE_CHUNK):
            connection.execute(t.baseline_window_event_hour.insert(), chunk)

    def baseline_window_counts(self, hunt_id: str, spec_id: str, target: str, *,
                               spec_version: str | None = None,
                               partition: str | None = None) -> list[dict]:
        """Compact count rows retained from complete sweep cells, in deterministic cell order."""
        table = t.baseline_window_count.c
        with self.engine.connect() as connection:
            query = select(t.baseline_window_count).where(
                table.hunt_id == hunt_id,
                table.spec_id == spec_id,
                table.target == target,
            )
            if spec_version is not None:
                query = query.where(table.spec_version == spec_version)
            if partition is not None:
                query = query.where(table.partition == partition)
            rows = connection.execute(query.order_by(table.partition, table.ordinal)).mappings()
            return [_with_utc(row, ("bucket", "material_hour", "first_ts", "last_ts")) for row in rows]

    def baseline_window_event_hours(self, hunt_id: str, spec_id: str, target: str, *,
                                    spec_version: str | None = None,
                                    partition: str | None = None) -> list[dict]:
        """Per-hour evaluated-record totals retained from sweep cells."""
        table = t.baseline_window_event_hour.c
        with self.engine.connect() as connection:
            query = select(t.baseline_window_event_hour).where(
                table.hunt_id == hunt_id, table.spec_id == spec_id, table.target == target,
            )
            if spec_version is not None:
                query = query.where(table.spec_version == spec_version)
            if partition is not None:
                query = query.where(table.partition == partition)
            rows = connection.execute(query.order_by(table.partition, table.ordinal)).mappings()
            return [_with_utc(row, ("hour",)) for row in rows]

    def baseline_window_scope_hours(self, hunt_id: str, spec_id: str, target: str, *,
                                    spec_version: str | None = None,
                                    partition: str | None = None) -> list[dict]:
        """Compact scope-hour rows retained from complete sweep cells."""
        table = t.baseline_window_scope_hour.c
        with self.engine.connect() as connection:
            query = select(t.baseline_window_scope_hour).where(
                table.hunt_id == hunt_id,
                table.spec_id == spec_id,
                table.target == target,
            )
            if spec_version is not None:
                query = query.where(table.spec_version == spec_version)
            if partition is not None:
                query = query.where(table.partition == partition)
            rows = connection.execute(query.order_by(table.partition, table.ordinal)).mappings()
            return [_with_utc(row, ("hour",)) for row in rows]

    def baseline_window_has_unplaced_counts(self, hunt_id: str, spec_id: str,
                                            spec_version: str, target: str) -> bool:
        """Whether legacy count material lacks the per-hour placement required for a clipped write."""
        table = t.baseline_window_count.c
        query = select(func.count()).select_from(t.baseline_window_count).where(
            table.hunt_id == hunt_id, table.spec_id == spec_id,
            table.spec_version == spec_version, table.target == target,
            table.material_hour.is_(None),
        )
        with self.engine.connect() as connection:
            return bool(connection.execute(query).scalar_one())

    def longest_baseline_history_days(self, *, default: int) -> int:
        """The largest history_days any hunt with baseline specs configures, read in SQL without loading
        manifests (`default` stands for a hunt that does not state one)."""
        baseline = func.json_extract(t.hunt.c.manifest, "$.baseline")
        days = func.coalesce(func.json_extract(t.hunt.c.manifest, "$.baseline.history_days"), default)
        with self.engine.connect() as connection:
            value = connection.execute(select(func.max(days)).where(
                baseline.is_not(None), func.json_extract(t.hunt.c.manifest, "$.baseline.specs").is_not(None),
            )).scalar_one_or_none()
        return max(int(value), 1) if value is not None else default

    def baseline_window_token_rows(self, hunt_id: str) -> int:
        """How many dedup-token rows of window material a hunt keeps (one range of its rows)."""
        table = t.baseline_window_count.c
        with self.engine.connect() as connection:
            return int(connection.execute(select(func.count()).select_from(t.baseline_window_count).where(
                table.hunt_id == hunt_id, table.token.is_not(None), table.token != "")).scalar_one())

    def baseline_window_has_untokened_material(self, hunt_id: str, spec_id: str, spec_version: str,
                                               target: str) -> bool:
        """Whether material staged before dedup tokens were kept exists: it cannot be merged across cells."""
        table = t.baseline_window_count.c
        query = select(literal(1)).where(
            table.hunt_id == hunt_id, table.spec_id == spec_id, table.spec_version == spec_version,
            table.target == target, table.token.is_(None),
        ).limit(1)
        with self.engine.connect() as connection:
            return connection.execute(query).first() is not None

    def baseline_window_merged_dedup_counts(self, hunt_id: str, spec_id: str, target: str, *,
                                            spec_version: str, span: tuple[datetime, datetime],
                                            page_size: int = BASELINE_PAGE) -> Iterator[dict]:
        """A deduplicating spec's merged count rows: records of keys without a token, plus each key's distinct
        tokens per hour across every cell. That is what hourly counters count, so a run written from cells of any
        width equals the hourly segments of the same hours. Keyset-paged in segment-row order."""
        if page_size < 1:
            raise ValueError("page size must be positive")
        table = t.baseline_window_count.c
        order = (table.scope, table.key_digest, table.bucket)
        start, end = _utc(span[0], "merge start"), _utc(span[1], "merge end")
        tokened = and_(table.token.is_not(None), table.token != "")
        after = None
        while True:
            query = (select(
                table.scope_kind, table.scope, table.key_id, table.key_digest, table.key, table.bucket,
                (func.coalesce(func.sum(case((tokened, 0), else_=table.count)), 0)
                 + func.count(func.distinct(case((tokened, cast(table.material_hour, String) + "|"
                                                  + table.token), else_=None)))).label("count"),
                func.min(table.first_ts).label("first_ts"), func.max(table.last_ts).label("last_ts"),
            ).where(
                table.hunt_id == hunt_id, table.spec_id == spec_id, table.target == target,
                table.spec_version == spec_version,
                table.material_hour >= start, table.material_hour < end,
                *(() if after is None else (tuple_(*order) > tuple_(*after),)),
            ).group_by(*order).order_by(*order).limit(page_size))
            with self.engine.connect() as connection:
                page = [_with_utc(row, ("bucket", "first_ts", "last_ts"))
                        for row in connection.execute(query).mappings()]
            yield from page
            if len(page) < page_size:
                return
            after = [page[-1]["scope"], page[-1]["key_digest"], page[-1]["bucket"]]

    def baseline_window_dedup_bucket_spans_cells(self, hunt_id: str, spec_id: str,
                                                 spec_version: str, target: str,
                                                 span: tuple[datetime, datetime]) -> bool:
        """Whether one counted key/bucket is distributed across cells whose dedup sets were independent."""
        table = t.baseline_window_count.c
        start, end = _utc(span[0], "dedup span start"), _utc(span[1], "dedup span end")
        query = (select(table.scope_kind).where(
            table.hunt_id == hunt_id, table.spec_id == spec_id,
            table.spec_version == spec_version, table.target == target,
            or_(
                and_(table.material_hour.is_not(None),
                     table.material_hour >= start, table.material_hour < end),
                and_(table.material_hour.is_(None), table.first_ts >= start, table.last_ts < end),
            ),
        ).group_by(table.scope_kind, table.scope, table.key_digest, table.bucket)
            .having(func.count(func.distinct(table.partition)) > 1).limit(1))
        with self.engine.connect() as connection:
            return connection.execute(query).first() is not None

    def baseline_window_merged_counts(self, hunt_id: str, spec_id: str, target: str, *,
                                      spec_version: str | None = None,
                                      span: tuple[datetime, datetime] | None = None,
                                      page_size: int = BASELINE_PAGE) -> Iterator[dict]:
        """Merge a hunt's per-cell count rows in bounded pages, ordered like segment count rows.

        With `span`, per-hour material is selected even when its source cell straddles a span edge. Rows staged
        before migration 0022 have no material hour and retain the conservative timestamp filter.
        """
        if page_size < 1:
            raise ValueError("page size must be positive")
        table = t.baseline_window_count.c
        order = (table.scope, table.key_digest, table.bucket)
        after = None
        while True:
            query = (select(
                table.scope_kind, table.scope, table.key_id, table.key_digest, table.key, table.bucket,
                func.sum(table.count).label("count"), func.min(table.first_ts).label("first_ts"),
                func.max(table.last_ts).label("last_ts"),
            ).where(
                table.hunt_id == hunt_id, table.spec_id == spec_id, table.target == target,
                *(() if spec_version is None else (table.spec_version == spec_version,)),
                *(() if span is None else (or_(
                    and_(table.material_hour.is_not(None),
                         table.material_hour >= _utc(span[0], "merge start"),
                         table.material_hour < _utc(span[1], "merge end")),
                    and_(table.material_hour.is_(None),
                         table.first_ts >= _utc(span[0], "merge start"),
                         table.last_ts < _utc(span[1], "merge end")),
                ),)),
                # (scope, key_digest, bucket) identifies a group, so filtering rows before grouping keeps whole
                # groups, and grouping in index order makes each page one range of ix_baseline_window_count_merge
                # with no sort. scope_kind, key_id and key follow from the scoped key digest, so they are read bare.
                *(() if after is None else (tuple_(*order) > tuple_(*after),)),
            ).group_by(*order))
            query = query.order_by(*order).limit(page_size)
            with self.engine.connect() as connection:
                page = [_with_utc(row, ("bucket", "first_ts", "last_ts"))
                        for row in connection.execute(query).mappings()]
            yield from page
            if len(page) < page_size:
                return
            after = [page[-1]["scope"], page[-1]["key_digest"], page[-1]["bucket"]]

    def baseline_window_merged_scope_hours(self, hunt_id: str, spec_id: str, target: str, *,
                                           spec_version: str | None = None,
                                           span: tuple[datetime, datetime] | None = None,
                                           page_size: int = BASELINE_PAGE) -> Iterator[dict]:
        """Merge a hunt's per-cell scope-hour rows without collecting the hunt in memory."""
        if page_size < 1:
            raise ValueError("page size must be positive")
        table = t.baseline_window_scope_hour.c
        order = (table.scope, table.hour)
        after = None
        while True:
            query = (select(
                table.scope_kind, table.scope, table.hour, func.sum(table.events).label("events"),
            ).where(
                table.hunt_id == hunt_id, table.spec_id == spec_id, table.target == target,
                *(() if spec_version is None else (table.spec_version == spec_version,)),
                *(() if span is None else (table.hour >= _utc(span[0], "merge start"),
                                           table.hour < _utc(span[1], "merge end"))),
                # (scope, hour) is constant within a group: whole groups survive the filter, and each page is one
                # range of ix_baseline_window_scope_hour_merge.
                *(() if after is None else (tuple_(*order) > tuple_(*after),)),
            ).group_by(table.scope, table.hour))
            query = query.order_by(*order).limit(page_size)
            with self.engine.connect() as connection:
                page = [_with_utc(row, ("hour",)) for row in connection.execute(query).mappings()]
            yield from page
            if len(page) < page_size:
                return
            after = [page[-1]["scope"], page[-1]["hour"]]

    def baseline_window_merged_event_hours(self, hunt_id: str, spec_id: str, target: str, *,
                                           spec_version: str | None = None,
                                           span: tuple[datetime, datetime],
                                           page_size: int = BASELINE_PAGE) -> Iterator[dict]:
        """Sum evaluated-record totals per hour without materializing the hunt window."""
        if page_size < 1:
            raise ValueError("page size must be positive")
        table = t.baseline_window_event_hour.c
        start, end = _utc(span[0], "event merge start"), _utc(span[1], "event merge end")
        after = None
        while True:
            query = (select(table.hour, func.sum(table.events).label("events")).where(
                table.hunt_id == hunt_id, table.spec_id == spec_id, table.target == target,
                *(() if spec_version is None else (table.spec_version == spec_version,)),
                table.hour >= start, table.hour < end,
            ).group_by(table.hour))
            if after is not None:
                query = query.having(table.hour > after)
            query = query.order_by(table.hour).limit(page_size)
            with self.engine.connect() as connection:
                page = [_with_utc(row, ("hour",)) for row in connection.execute(query).mappings()]
            yield from page
            if len(page) < page_size:
                return
            after = page[-1]["hour"]

    def baseline_window_scope_series(self, hunt_id: str, spec_id: str, scope_kind: str, scope: str, *,
                                     spec_version: str | None = None,
                                     span: tuple[datetime, datetime],
                                     page_size: int = BASELINE_PAGE) -> Iterator[dict]:
        """One scope's window hours summed exactly across targets and partitions, keyset-paged."""
        if page_size < 1:
            raise ValueError("page size must be positive")
        start, end = _utc(span[0], "window rate start"), _utc(span[1], "window rate end")
        if start > end:
            raise ValueError("window rate span is reversed")
        table = t.baseline_window_scope_hour.c
        after = None
        current = None
        while True:
            order = (table.hour, table.target, table.partition, table.ordinal)
            query = (select(
                table.hour, table.events, table.first_event_id, table.first_event_refs,
                table.target, table.partition, table.ordinal,
            ).where(
                table.hunt_id == hunt_id,
                table.spec_id == spec_id,
                *(() if spec_version is None else (table.spec_version == spec_version,)),
                table.scope_kind == scope_kind,
                table.scope == scope,
                table.hour >= start,
                table.hour < end,
            ).order_by(*order).limit(page_size))
            if after is not None:
                query = query.where(tuple_(*order) > tuple_(*after))
            with self.engine.connect() as connection:
                page = [_with_utc(row, ("hour",)) for row in connection.execute(query).mappings()]
            for row in page:
                if current is None or row["hour"] != current["hour"]:
                    if current is not None:
                        yield current
                    current = {
                        "hour": row["hour"],
                        "events": 0,
                        "first_event_id": None,
                        "first_event_refs": [],
                    }
                current["events"] += int(row["events"])
                event_id = row.get("first_event_id")
                if event_id is not None and (
                        current["first_event_id"] is None or event_id < current["first_event_id"]):
                    current["first_event_id"] = event_id
                    current["first_event_refs"] = list(row.get("first_event_refs") or [])
            if len(page) < page_size:
                if current is not None:
                    yield current
                return
            after = [page[-1][name] for name in ("hour", "target", "partition", "ordinal")]

    def baseline_window_release(self, hunt_id: str, spec_id: str, target: str) -> str | None:
        """Why one (hunt, spec, target)'s window counter material was released, or None while it is kept."""
        table = t.baseline_window_release.c
        with self.engine.connect() as connection:
            return connection.execute(select(table.reason).where(
                table.hunt_id == hunt_id, table.spec_id == spec_id, table.target == target,
            )).scalar_one_or_none()

    def release_baseline_window_material(self, hunt_id: str, spec_id: str, target: str, reason: str) -> int:
        """Mark one (hunt, spec, target)'s counter material released, then delete it in short transactions.

        The marker commits first: a crash part-way leaves rows behind under the marker, and a later call (from a
        resumed finish) deletes the rest. No writer uses material under a marker. Returns the rows deleted.
        """
        with write_txn(self.engine) as connection:
            connection.execute(insert(t.baseline_window_release).values(
                hunt_id=hunt_id, spec_id=spec_id, target=target, reason=reason,
            ).on_conflict_do_nothing(index_elements=["hunt_id", "spec_id", "target"]))
        deleted = 0
        for table in (t.baseline_window_count, t.baseline_window_scope_hour, t.baseline_window_event_hour):
            c = table.c
            while True:
                with write_txn(self.engine) as connection:
                    keys = connection.execute(select(c.partition, c.ordinal).where(
                        c.hunt_id == hunt_id, c.spec_id == spec_id, c.target == target,
                    ).order_by(c.partition, c.ordinal).limit(BASELINE_DELETE_CHUNK)).all()
                    if keys:
                        last = keys[-1]
                        connection.execute(table.delete().where(
                            c.hunt_id == hunt_id, c.spec_id == spec_id, c.target == target,
                            tuple_(c.partition, c.ordinal) <= tuple_(last[0], last[1]),
                        ))
                deleted += len(keys)
                if len(keys) < BASELINE_DELETE_CHUNK:
                    break
        return deleted

    _MATERIAL_TABLES = ("baseline_window_count", "baseline_window_scope_hour", "baseline_window_event_hour")

    # Estimated stored bytes of carry rows: a row header and the fixed-width columns, plus the text columns' lengths.
    _CARRY_EXEC_BYTES, _CARRY_OBSERVATION_BYTES, _CARRY_OTHER_BYTES = 48, 44, 24

    def save_baseline_carry_hour(self, *, site: str, target: str, hour: datetime, normalizer: str, format_: int,
                                 hostless: bool, hosts: list[tuple[str, str | None]], execs: list[dict],
                                 observations: list[dict], breaks: list[dict]) -> bool:
        """Persist one hour's carry input once, atomically; False when the store already holds it (the first
        complete read of an hour is kept, so every later hunt replays the same input). Rows are typed: `hosts` is
        the hour's (host, boot) dictionary, which the other rows reference by index; times are epoch microseconds.
        One hour's rows are bounded by the pids exec'd in it."""
        hour = _utc(hour, "carry hour")
        size = (self._CARRY_OTHER_BYTES * (1 + len(hosts) + len(breaks))
                + sum(len(host) + len(boot or "") for host, boot in hosts)
                + sum(self._CARRY_EXEC_BYTES + len(row["executable"]) + len(row["raw_id"]) for row in execs)
                + sum(self._CARRY_OBSERVATION_BYTES + len(row["executable"]) + len(row["event_id"])
                      for row in observations))
        with write_txn(self.engine) as connection:
            seq = connection.execute(insert(t.baseline_carry_hour).values(
                site=site, target=target, hour=hour, normalizer=normalizer, format=format_,
                hostless=int(bool(hostless)), bytes=size, hosts=len(hosts), execs=len(execs),
                observations=len(observations), breaks=len(breaks), created_at=utcnow(),
            ).on_conflict_do_nothing(
                index_elements=["site", "target", "hour", "normalizer", "format"],
            ).returning(t.baseline_carry_hour.c.seq)).scalar_one_or_none()
            if seq is None:
                return False
            for table, rows in (
                    (t.baseline_carry_host, ({"carry_seq": seq, "ref": ref, "host": host, "boot": boot}
                                             for ref, (host, boot) in enumerate(hosts))),
                    (t.baseline_carry_exec, ({"carry_seq": seq, "ordinal": ordinal, **row}
                                             for ordinal, row in enumerate(execs))),
                    (t.baseline_carry_observation, ({"carry_seq": seq, "ordinal": ordinal, **row}
                                                    for ordinal, row in enumerate(observations))),
                    (t.baseline_carry_break, ({"carry_seq": seq, **row} for row in breaks))):
                for chunk in _chunks(rows, BASELINE_CHUNK):
                    connection.execute(table.insert(), chunk)
        return True

    def baseline_carry_hour(self, *, site: str, target: str, hour: datetime, normalizer: str,
                            format_: int) -> dict | None:
        """One persisted carry hour: {"hostless", "hosts", "exec", "observation", "break"}, or None.

        Every read sees one snapshot (`read_snapshot`), so a concurrent prune yields all of the hour or none of it.
        The header also records how many rows of each kind it holds; any other count read back means the hour is
        not kept whole, and it is reported as not kept (the caller reads it again or leaves it unobserved), never
        replayed short."""
        head = t.baseline_carry_hour.c
        with read_snapshot(self.engine) as connection:
            row = connection.execute(select(
                head.seq, head.hostless, head.hosts, head.execs, head.observations, head.breaks,
            ).where(
                head.site == site, head.target == target, head.hour == _utc(hour, "carry hour"),
                head.normalizer == normalizer, head.format == format_,
            )).first()
            if row is None:
                return None
            seq = row.seq
            out: dict = {"hostless": bool(row.hostless)}
            hosts = t.baseline_carry_host.c
            out["hosts"] = {ref: (host, boot) for ref, host, boot in connection.execute(
                select(hosts.ref, hosts.host, hosts.boot).where(hosts.carry_seq == seq))}
            for kind, table in (("exec", t.baseline_carry_exec), ("observation", t.baseline_carry_observation)):
                out[kind] = [dict(item) for item in connection.execute(
                    select(table).where(table.c.carry_seq == seq).order_by(table.c.ordinal)).mappings()]
            breaks = t.baseline_carry_break.c
            out["break"] = [dict(item) for item in connection.execute(
                select(breaks.ref, breaks.start_us, breaks.end_us).where(breaks.carry_seq == seq)).mappings()]
        if (len(out["hosts"]), len(out["exec"]), len(out["observation"]), len(out["break"])) != (
                row.hosts, row.execs, row.observations, row.breaks):
            return None
        return out

    def baseline_carry_bytes(self) -> int:
        with self.engine.connect() as connection:
            return int(connection.execute(select(func.coalesce(func.sum(t.baseline_carry_hour.c.bytes), 0)))
                       .scalar_one())

    def _delete_carry_hours(self, where, *, chunk: int, limit: int | None = None) -> tuple[int, int]:
        """Delete carry hours matching `where`, oldest first, `chunk` hours per short write transaction (each takes
        its rows with it). Returns (hours, bytes) removed; `limit` stops once that many bytes are gone."""
        head = t.baseline_carry_hour.c
        hours = removed = 0
        while limit is None or removed < limit:
            with write_txn(self.engine) as connection:
                batch = connection.execute(select(head.seq, head.bytes).where(where).order_by(
                    head.hour, head.seq).limit(chunk)).all()
                if not batch:
                    break
                if limit is not None:
                    kept = []
                    for seq, size in batch:
                        kept.append((seq, size))
                        if removed + sum(item[1] for item in kept) >= limit:
                            break
                    batch = kept
                connection.execute(t.baseline_carry_hour.delete().where(head.seq.in_([seq for seq, _ in batch])))
            hours += len(batch)
            removed += sum(size for _, size in batch)
        return hours, removed

    def prune_baseline_carry_hours(self, *, site: str, target: str, before: datetime,
                                   chunk: int = 4) -> tuple[int, int]:
        """Delete one target's carry hours older than `before`: (hours, bytes) removed."""
        head = t.baseline_carry_hour.c
        return self._delete_carry_hours(
            and_(head.site == site, head.target == target, head.hour < _utc(before, "carry prune horizon")),
            chunk=chunk,
        )

    def trim_baseline_carry(self, budget: int, *, chunk: int = 4) -> tuple[int, int]:
        """Delete the store's oldest carry hours until their estimated bytes fit `budget`: (hours, bytes)."""
        excess = self.baseline_carry_bytes() - max(0, budget)
        if excess <= 0:
            return 0, 0
        return self._delete_carry_hours(true(), chunk=chunk, limit=excess)

    def baseline_carry_newest_hour(self, *, site: str, target: str,
                                   at_most: datetime | None = None) -> datetime | None:
        """A target's newest kept carry hour, ignoring any later than `at_most`."""
        head = t.baseline_carry_hour.c
        query = select(func.max(head.hour)).where(head.site == site, head.target == target)
        if at_most is not None:
            query = query.where(head.hour <= _utc(at_most, "carry anchor bound"))
        with self.engine.connect() as connection:
            value = connection.execute(query).scalar_one_or_none()
        return _stored_utc(value)

    def baseline_window_released(self, hunt_id: str, spec_id: str) -> str | None:
        """Why some target's window counter material of one spec was released, or None while all of it is kept."""
        table = t.baseline_window_release.c
        with self.engine.connect() as connection:
            return connection.execute(select(table.reason).where(
                table.hunt_id == hunt_id, table.spec_id == spec_id,
            ).order_by(table.target).limit(1)).scalar_one_or_none()

    def baseline_window_material_pairs(self, hunt_id: str) -> list[tuple[str, str]]:
        """The (spec, target) pairs one hunt still holds window counter material for."""
        pairs: set[tuple[str, str]] = set()
        with self.engine.connect() as connection:
            for name in self._MATERIAL_TABLES:
                table = t.metadata.tables[name].c
                pairs.update(tuple(row) for row in connection.execute(
                    select(table.spec_id, table.target).where(table.hunt_id == hunt_id).distinct()))
        return sorted(pairs)

    def baseline_window_material_hunts(self) -> list[str]:
        """Every hunt holding any window counter material: one primary-key seek per hunt and table, never a scan of
        the material itself."""
        hunt = t.hunt.c
        held = or_(*(
            select(literal(1)).where(t.metadata.tables[name].c.hunt_id == hunt.id).exists()
            for name in self._MATERIAL_TABLES
        ))
        with self.engine.connect() as connection:
            return list(connection.execute(select(hunt.id).where(held).order_by(hunt.id)).scalars())

    def baseline_window_material_bytes(self, hunt_id: str) -> int:
        """An estimate of the disk one hunt's window counter material occupies.

        The stored text of every variable-width column plus a fixed per-row allowance for the integer and time
        columns and the row header, doubled for the primary key and secondary indexes that repeat most of it.
        """
        count, hour, event = (t.baseline_window_count.c, t.baseline_window_scope_hour.c,
                              t.baseline_window_event_hour.c)

        def width(*columns):
            return sum((func.coalesce(func.length(column), 0) for column in columns), literal(0))

        queries = (
            select(func.coalesce(func.sum(width(
                count.hunt_id, count.spec_id, count.spec_version, count.target, count.partition, count.scope_kind,
                count.scope, count.key_id, count.key_digest, count.key) + 64), 0)).where(count.hunt_id == hunt_id),
            select(func.coalesce(func.sum(width(
                hour.hunt_id, hour.spec_id, hour.spec_version, hour.target, hour.partition, hour.scope_kind,
                hour.scope, hour.first_event_id, hour.first_event_refs) + 48), 0)).where(hour.hunt_id == hunt_id),
            select(func.coalesce(func.sum(width(
                event.hunt_id, event.spec_id, event.spec_version, event.target, event.partition) + 40), 0))
            .where(event.hunt_id == hunt_id),
        )
        with self.engine.connect() as connection:
            payload = sum(int(connection.execute(query).scalar_one()) for query in queries)
        return 2 * payload

    def baseline_window_retention(self, hunt_id: str) -> dict | None:
        table = t.baseline_window_retention.c
        with self.engine.connect() as connection:
            row = connection.execute(select(t.baseline_window_retention).where(
                table.hunt_id == hunt_id)).mappings().first()
        return _with_utc(row, ("retained_at",)) if row else None

    def baseline_window_retentions(self) -> list[dict]:
        """Every retained hunt's charge, oldest first: the order the disk budget releases them in."""
        table = t.baseline_window_retention.c
        with self.engine.connect() as connection:
            rows = connection.execute(select(t.baseline_window_retention).order_by(
                table.retained_at, table.hunt_id)).mappings()
            return [_with_utc(row, ("retained_at",)) for row in rows]

    def retain_baseline_window_material(self, hunt_id: str, *, bytes_: int, retained_at: datetime,
                                        reason: str) -> None:
        """Charge one hunt's kept material to the disk budget; a later charge of the same hunt replaces it."""
        stmt = insert(t.baseline_window_retention).values(
            hunt_id=hunt_id, bytes=int(bytes_), retained_at=_utc(retained_at, "retention time"), reason=reason,
        )
        stmt = stmt.on_conflict_do_update(index_elements=["hunt_id"], set_={
            "bytes": stmt.excluded.bytes, "reason": stmt.excluded.reason,
        })
        with write_txn(self.engine) as connection:
            connection.execute(stmt)

    def drop_baseline_window_retention(self, hunt_id: str) -> None:
        with write_txn(self.engine) as connection:
            connection.execute(t.baseline_window_retention.delete().where(
                t.baseline_window_retention.c.hunt_id == hunt_id))

    def replace_baseline_hunt_exclusions(self, hunt_id: str, *, site: str,
                                         start: datetime, end: datetime,
                                         exclusions: dict[tuple[str, str], set[str]],
                                         spec_versions: dict[str, tuple[str, str]]) -> None:
        """Replace one hunt's cited-key ledger atomically; a resumed finish is idempotent."""
        start, end = _utc(start, "exclusion start"), _utc(end, "exclusion end")
        if start >= end:
            raise ValueError("baseline exclusion start before end is required")
        rows = (
            {
                "hunt_id": hunt_id, "site": site, "target": target, "spec_id": spec_id,
                "spec_version": spec_versions[spec_id][0], "key_version": spec_versions[spec_id][1],
                "key_digest": key_digest, "start": start, "end": end,
            }
            for (target, spec_id), keys in sorted(exclusions.items())
            for key_digest in sorted(keys)
        )
        with write_txn(self.engine) as connection:
            connection.execute(t.baseline_hunt_exclusion.delete().where(
                t.baseline_hunt_exclusion.c.hunt_id == hunt_id,
            ))
            for chunk in _chunks(rows, BASELINE_CHUNK):
                connection.execute(t.baseline_hunt_exclusion.insert(), chunk)

    def mark_baseline_exclusions_incomplete(self, hunt_id: str, *, site: str, start: datetime, end: datetime,
                                            pairs: dict[tuple[str, str], str],
                                            spec_versions: dict[str, tuple[str, str]]) -> None:
        """Record that one hunt's finding-associated exclusions over its window are not all known, per (target,
        spec), with why; a later mark of the same pair replaces its reason and versions. One transaction."""
        start, end = _utc(start, "incomplete start"), _utc(end, "incomplete end")
        if start >= end:
            raise ValueError("baseline incomplete-exclusion start before end is required")
        now = utcnow()
        rows = [{"hunt_id": hunt_id, "site": site, "target": target, "spec_id": spec_id,
                 "spec_version": spec_versions[spec_id][0], "key_version": spec_versions[spec_id][1],
                 "start": start, "end": end, "reason": str(reason)[:500], "marked_at": now}
                for (target, spec_id), reason in sorted(pairs.items())]
        if not rows:
            return
        statement = insert(t.baseline_exclusions_incomplete)
        statement = statement.on_conflict_do_update(
            index_elements=["hunt_id", "target", "spec_id"],
            set_={name: statement.excluded[name] for name in
                  ("site", "spec_version", "key_version", "start", "end", "reason", "marked_at")},
        )
        with write_txn(self.engine) as connection:
            for chunk in _chunks(iter(rows), BASELINE_CHUNK):
                connection.execute(statement, chunk)

    def clear_baseline_exclusions_incomplete(self, hunt_id: str, *, keep: set[tuple[str, str]] | None = None) -> int:
        """Drop one hunt's incomplete-exclusion marks, except the (target, spec) pairs in `keep`."""
        table = t.baseline_exclusions_incomplete.c
        with write_txn(self.engine) as connection:
            removed = 0
            for row in connection.execute(select(table.target, table.spec_id).where(
                    table.hunt_id == hunt_id)).all():
                if keep and (row[0], row[1]) in keep:
                    continue
                removed += connection.execute(t.baseline_exclusions_incomplete.delete().where(
                    table.hunt_id == hunt_id, table.target == row[0], table.spec_id == row[1])).rowcount
            return removed

    def baseline_exclusions_incomplete(self, *, site: str | None = None, target: str | None = None,
                                       spec_id: str | None = None, spec_version: str | None = None,
                                       key_version: str | None = None, start: datetime | None = None,
                                       end: datetime | None = None, hunt_id: str | None = None) -> list[dict]:
        """Incomplete-exclusion marks, narrowed by any of site, target, spec and versions, an overlapping span, or
        one hunt; in (hunt, target, spec) order."""
        table = t.baseline_exclusions_incomplete.c
        query = select(t.baseline_exclusions_incomplete)
        for column, value in ((table.site, site), (table.target, target), (table.spec_id, spec_id),
                              (table.spec_version, spec_version), (table.key_version, key_version),
                              (table.hunt_id, hunt_id)):
            if value is not None:
                query = query.where(column == value)
        if start is not None:
            query = query.where(table.end > _utc(start, "incomplete query start"))
        if end is not None:
            query = query.where(table.start < _utc(end, "incomplete query end"))
        query = query.order_by(table.hunt_id, table.target, table.spec_id)
        with self.engine.connect() as connection:
            return [_with_utc(row, ("start", "end", "marked_at")) for row in connection.execute(query).mappings()]

    def add_baseline_hunt_exclusions(self, hunt_id: str, *, site: str, start: datetime, end: datetime,
                                     exclusions: dict[tuple[str, str], set[str]],
                                     spec_versions: dict[str, tuple[str, str]]) -> None:
        """Add keys to one hunt's cited-key ledger, keeping every key it already holds (one transaction)."""
        start, end = _utc(start, "exclusion start"), _utc(end, "exclusion end")
        if start >= end:
            raise ValueError("baseline exclusion start before end is required")
        rows = (
            {
                "hunt_id": hunt_id, "site": site, "target": target, "spec_id": spec_id,
                "spec_version": spec_versions[spec_id][0], "key_version": spec_versions[spec_id][1],
                "key_digest": key_digest, "start": start, "end": end,
            }
            for (target, spec_id), keys in sorted(exclusions.items())
            for key_digest in sorted(keys)
        )
        statement = _insert_ignore(t.baseline_hunt_exclusion, ("hunt_id", "target", "spec_id", "key_digest"))
        with write_txn(self.engine) as connection:
            for chunk in _chunks(rows, BASELINE_CHUNK):
                connection.execute(statement, chunk)

    def baseline_exclusion_keys(self, *, site: str, target: str, spec_id: str,
                                spec_version: str, key_version: str,
                                start: datetime, end: datetime) -> list[str]:
        """Distinct cited keys from every hunt whose half-open window overlaps the span."""
        start, end = _utc(start, "exclusion query start"), _utc(end, "exclusion query end")
        table = t.baseline_hunt_exclusion.c
        query = (select(table.key_digest).where(
            table.site == site, table.target == target, table.spec_id == spec_id,
            table.spec_version == spec_version, table.key_version == key_version,
            table.start < end, table.end > start,
        ).distinct().order_by(table.key_digest))
        with self.engine.connect() as connection:
            return list(connection.execute(query).scalars())

    @staticmethod
    def _baseline_exclusion_digest(keys: list[str]) -> str:
        if not keys:
            return "none"
        return hashlib.sha256(json.dumps(
            keys, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode()).hexdigest()

    def stale_baseline_segments_for_exclusions(self, *, site: str, start: datetime, end: datetime,
                                               chunk: int = 500) -> int:
        """Mark active overlapping segments stale when the durable cited-key union changed.

        The changed segments are flipped in short transactions of `chunk` ids. A flip only applies to a segment
        still active with the exclusion digest it was judged on, so a concurrent rewrite is never staled on stale
        information.
        """
        changed = [(row["id"], row["exclusion_digest"])
                   for row in self.baseline_exclusion_changes(site=site, start=start, end=end)]
        stale = 0
        segment = t.baseline_segment.c
        for index in range(0, len(changed), chunk):
            with write_txn(self.engine) as connection:
                for segment_id, digest in changed[index:index + chunk]:
                    stale += connection.execute(t.baseline_segment.update().where(
                        segment.id == segment_id, segment.status == "active",
                        segment.exclusion_digest == digest,
                    ).values(status="stale")).rowcount
        return stale

    def baseline_exclusion_changes(self, *, site: str, start: datetime, end: datetime) -> list[dict]:
        """Active segments overlapping [start, end) whose stored exclusions differ from the durable cited-key
        union over their span: each segment row (child rows aside) with `keys`, that union in sorted order.

        Segments and exclusions are read without the write lock. The exclusion rows of one (target, spec,
        versions) are read once and each segment's union is computed from them."""
        start, end = _utc(start, "staleness start"), _utc(end, "staleness end")
        segment, exclusion = t.baseline_segment.c, t.baseline_hunt_exclusion.c
        with self.engine.connect() as connection:
            segments = list(connection.execute(select(t.baseline_segment).where(
                segment.site == site, segment.status == "active", segment.start < end, segment.end > start,
            ).order_by(segment.target, segment.spec_id, segment.spec_version, segment.key_version,
                       segment.id)).mappings())
        changed: list[dict] = []
        group = lambda row: (row["target"], row["spec_id"], row["spec_version"], row["key_version"])
        for (target, spec_id, spec_version, key_version), rows in groupby(segments, key=group):
            rows = [_with_utc(row, _SEGMENT_TIMES) for row in rows]
            low, high = min(row["start"] for row in rows), max(row["end"] for row in rows)
            with self.engine.connect() as connection:
                cited = [(key, _stored_utc(first), _stored_utc(last)) for key, first, last in connection.execute(
                    select(exclusion.key_digest, exclusion.start, exclusion.end).where(
                        exclusion.site == site, exclusion.target == target, exclusion.spec_id == spec_id,
                        exclusion.spec_version == spec_version, exclusion.key_version == key_version,
                        exclusion.start < high, exclusion.end > low,
                    ))]
            for row in rows:
                keys = sorted({key for key, first, last in cited if first < row["end"] and last > row["start"]})
                if (keys != sorted(row["excluded_keys"] or [])
                        or self._baseline_exclusion_digest(keys) != row["exclusion_digest"]):
                    changed.append({**row, "keys": keys})
        return changed

    def baseline_observations(self, hunt_id: str, *, page_size: int = BASELINE_PAGE) -> Iterator[dict]:
        """A hunt's observations in key order (spec, version, scope, key digest), paged."""
        return self._keyset(t.baseline_observation, [t.baseline_observation.c.hunt_id == hunt_id],
                            ("spec_id", "spec_version", "scope", "key_digest"), ("first_ts", "last_ts"),
                            page_size)

    def baseline_observations_for_spec(self, hunt_id: str, spec_id: str, spec_version: str, *,
                                       page_size: int = BASELINE_PAGE) -> Iterator[dict]:
        """One spec's observations in scope/key order, keyset-paged for streaming judgement."""
        return self._keyset(
            t.baseline_observation,
            [t.baseline_observation.c.hunt_id == hunt_id,
             t.baseline_observation.c.spec_id == spec_id,
             t.baseline_observation.c.spec_version == spec_version],
            ("scope", "key_digest"), ("first_ts", "last_ts"), page_size,
        )

    def baseline_observation_verdict_counts(self, hunt_id: str) -> dict[str, dict[str, int]]:
        """Bounded report aggregate: verdict counts per spec, independent of observation volume."""
        query = (select(t.baseline_observation.c.spec_id, t.baseline_observation.c.verdict, func.count())
                 .where(t.baseline_observation.c.hunt_id == hunt_id)
                 .group_by(t.baseline_observation.c.spec_id, t.baseline_observation.c.verdict)
                 .order_by(t.baseline_observation.c.spec_id, t.baseline_observation.c.verdict))
        out: dict[str, dict[str, int]] = {}
        with self.engine.connect() as connection:
            for spec_id, verdict, count in connection.execute(query):
                out.setdefault(str(spec_id), {})[str(verdict)] = int(count)
        return out

    # ---- investigator state ----------------------------------------------------------------
    def create_case(self, row: dict, *, owner_token: str | None = None) -> bool:
        now = utcnow()
        values = {
            "status": "open", "steps_used": 0, "hypotheses": [],
            "created_at": now, "updated_at": now, **row,
        }
        with write_txn(self.engine) as c:
            self._fence_lease(c, row["hunt_id"], owner_token)
            result = c.execute(insert(t.case).values(**values).on_conflict_do_nothing(index_elements=["id"]))
            return result.rowcount == 1

    def case(self, case_id: str) -> dict | None:
        with self.engine.connect() as c:
            row = c.execute(select(t.case).where(t.case.c.id == case_id)).mappings().first()
            return dict(row) if row else None

    def cases(self, hunt_id: str, statuses: list[str] | None = None) -> list[dict]:
        query = select(t.case).where(t.case.c.hunt_id == hunt_id)
        if statuses:
            query = query.where(t.case.c.status.in_(statuses))
        query = query.order_by(t.case.c.priority.desc(), t.case.c.created_at, t.case.c.id)
        with self.engine.connect() as c:
            return [dict(row) for row in c.execute(query).mappings()]

    def update_case(self, case_id: str, *, owner_token: str | None = None, **values) -> None:
        allowed = {"title", "status", "priority", "entities", "hypotheses", "steps_used", "step_budget", "summary"}
        unknown = set(values) - allowed
        if unknown:
            raise ValueError(f"unknown case fields: {sorted(unknown)}")
        with write_txn(self.engine) as c:
            hunt_id = c.execute(select(t.case.c.hunt_id).where(t.case.c.id == case_id)).scalar_one()
            self._fence_lease(c, hunt_id, owner_token)
            c.execute(t.case.update().where(t.case.c.id == case_id).values(**values, updated_at=utcnow()))

    def repartition_case(self, case_id: str, step_n: int, decision: dict, *, priority: float,
                         entities: list[dict], owner_token: str | None = None) -> None:
        """Atomically update bounded seed metadata and append its durable partition marker."""
        now = utcnow()
        with write_txn(self.engine) as c:
            hunt_id = c.execute(select(t.case.c.hunt_id).where(t.case.c.id == case_id)).scalar_one()
            self._fence_lease(c, hunt_id, owner_token)
            c.execute(t.case.update().where(t.case.c.id == case_id).values(
                priority=priority, entities=entities, updated_at=now,
            ))
            c.execute(t.case_step.insert().values(
                case_id=case_id, n=step_n, decision=decision, accepted=1,
                rejection=None, model_call_id=None, task_id=None, result_digest=None, at=now,
            ))

    def append_case_step(self, case_id: str, n: int, decision: dict, accepted: bool,
                         rejection: str | None = None, model_call_id: str | None = None,
                         task_id: str | None = None, result_digest: dict | None = None,
                         owner_token: str | None = None) -> int:
        values = {
            "case_id": case_id, "n": n, "decision": decision, "accepted": int(accepted),
            "rejection": rejection, "model_call_id": model_call_id, "task_id": task_id,
            "result_digest": result_digest, "at": utcnow(),
        }
        with write_txn(self.engine) as c:
            hunt_id = c.execute(select(t.case.c.hunt_id).where(t.case.c.id == case_id)).scalar_one()
            self._fence_lease(c, hunt_id, owner_token)
            c.execute(insert(t.case_step).values(**values).on_conflict_do_nothing(
                index_elements=["case_id", "n"],
            ))
            return c.execute(select(t.case_step.c.id).where(
                t.case_step.c.case_id == case_id, t.case_step.c.n == n,
            )).scalar_one()

    def update_case_step(self, case_id: str, n: int, *, owner_token: str | None = None,
                         **values) -> None:
        allowed = {"model_call_id", "decision", "accepted", "rejection", "task_id", "result_digest"}
        unknown = set(values) - allowed
        if unknown:
            raise ValueError(f"unknown case step fields: {sorted(unknown)}")
        if "accepted" in values:
            values["accepted"] = int(values["accepted"])
        with write_txn(self.engine) as c:
            hunt_id = c.execute(select(t.case.c.hunt_id).where(t.case.c.id == case_id)).scalar_one()
            self._fence_lease(c, hunt_id, owner_token)
            c.execute(t.case_step.update().where(
                t.case_step.c.case_id == case_id, t.case_step.c.n == n,
            ).values(**values))

    def case_steps(self, case_id: str) -> list[dict]:
        with self.engine.connect() as c:
            return [dict(row) for row in c.execute(select(t.case_step).where(
                t.case_step.c.case_id == case_id,
            ).order_by(t.case_step.c.n)).mappings()]

    def pending_case_steps(self, hunt_id: str) -> list[dict]:
        query = (select(t.case_step)
                 .join(t.case, t.case.c.id == t.case_step.c.case_id)
                 .where(t.case.c.hunt_id == hunt_id, t.case_step.c.accepted == 1,
                        t.case_step.c.task_id.is_not(None), t.case_step.c.result_digest.is_(None))
                 .order_by(t.case_step.c.case_id, t.case_step.c.n))
        with self.engine.connect() as c:
            return [dict(row) for row in c.execute(query).mappings()]

    def save_model_call(self, row: dict, *, owner_token: str | None = None) -> bool:
        values = {"at": utcnow(), **row}
        with write_txn(self.engine) as c:
            if row.get("session_id") is not None:
                self._fence_agent_lease(c, row["hunt_id"], owner_token)
            else:
                self._fence_lease(c, row["hunt_id"], owner_token)
            result = c.execute(insert(t.model_call).values(**values).on_conflict_do_nothing(index_elements=["id"]))
            return result.rowcount == 1

    def agent_work_since(self, hunt_id: str, at: datetime) -> bool:
        """Whether anything the assessment reads changed after `at`: an orient or investigate session, a hypothesis, a
        finding (the agent's, or one a resumed deterministic run stored), a note, a link or a raw record the agent
        cited. Each is one indexed or hunt-bounded existence check."""
        checks = [
            select(t.agent_session.c.id).where(
                t.agent_session.c.hunt_id == hunt_id, t.agent_session.c.purpose.in_(("orient", "investigate")),
                or_(t.agent_session.c.ended_at > at, t.agent_session.c.started_at > at)).exists(),
            select(t.agent_hypothesis.c.id).where(t.agent_hypothesis.c.hunt_id == hunt_id,
                                                  t.agent_hypothesis.c.updated_at > at).exists(),
            select(t.candidate.c.id).where(t.candidate.c.hunt_id == hunt_id, t.candidate.c.created_at > at).exists(),
            select(t.agent_note.c.id).where(t.agent_note.c.hunt_id == hunt_id, t.agent_note.c.created_at > at).exists(),
            select(t.agent_link.c.id).where(t.agent_link.c.hunt_id == hunt_id, t.agent_link.c.created_at > at).exists(),
            select(t.agent_raw_record.c.id).where(t.agent_raw_record.c.hunt_id == hunt_id,
                                                  t.agent_raw_record.c.origin == "agent",
                                                  t.agent_raw_record.c.created_at > at).exists(),
        ]
        with self.engine.connect() as c:
            return any(bool(c.execute(select(check)).scalar_one()) for check in checks)

    def model_calls(self, hunt_id: str | None = None, case_id: str | None = None,
                    session_id: str | None = None) -> list[dict]:
        query = select(t.model_call)
        if hunt_id is not None:
            query = query.where(t.model_call.c.hunt_id == hunt_id)
        if case_id is not None:
            query = query.where(t.model_call.c.case_id == case_id)
        if session_id is not None:
            query = query.where(t.model_call.c.session_id == session_id)
        query = query.order_by(t.model_call.c.at, t.model_call.c.id)
        with self.engine.connect() as c:
            return [dict(row) for row in c.execute(query).mappings()]

    # ---- hypothesis-driven agent state -----------------------------------------------------
    def agent_lease_live(self, hunt_id: str, *, now: datetime | None = None) -> bool:
        with self.engine.connect() as c:
            until = c.execute(select(t.agent_run.c.lease_until).where(t.agent_run.c.hunt_id == hunt_id)).scalar()
        return _stored_utc(until) is not None and _stored_utc(until) > (now or utcnow())

    def agent_reassessment_refusal(self, hunt_id: str) -> str | None:
        """Explain the same eligibility and live-lease rules enforced by the claim."""
        now = utcnow()
        with self.engine.connect() as c:
            hunt = c.execute(select(t.hunt.c.execution_state, t.hunt.c.lease_until).where(
                t.hunt.c.id == hunt_id)).mappings().first()
            if hunt is None:
                return "Hunt not found."
            if hunt["execution_state"] not in AGENT_ELIGIBLE_STATES or self._sweep_stopped(c, hunt_id):
                return "The agent runs only after detection finishes; resume the hunt first."
            until = c.execute(select(t.agent_run.c.lease_until).where(t.agent_run.c.hunt_id == hunt_id)).scalar()
            if any(_stored_utc(value) is not None and _stored_utc(value) > now
                   for value in (hunt["lease_until"], until)):
                return "This hunt has an active worker lease; wait for it to finish or expire."
        return None

    def agent_change_page(self, hunt_id: str, after_seq: int = 0, limit: int = 200) -> list[dict]:
        """A bounded page in serialized writer order, independent of event timestamps."""
        if not 1 <= limit <= 200 or after_seq < 0:
            raise ValueError("change pages require a nonnegative cursor and a limit from 1 to 200")
        with self.engine.connect() as c:
            return [dict(row) for row in c.execute(select(t.agent_change).where(
                t.agent_change.c.hunt_id == hunt_id, t.agent_change.c.seq > after_seq,
            ).order_by(t.agent_change.c.seq).limit(limit)).mappings()]

    def agent_change_max_seq(self, hunt_id: str) -> int:
        with self.engine.connect() as c:
            return int(c.execute(select(func.coalesce(func.max(t.agent_change.c.seq), 0)).where(
                t.agent_change.c.hunt_id == hunt_id)).scalar_one())

    def agent_change_rows(self, hunt_id: str, kind: str, ids: Iterable[str]) -> dict[str, dict]:
        """Read only live-view fields for at most one change page; large text is bounded in SQL."""
        definitions = {
            "run": (t.agent_run, "hunt_id", (t.agent_run.c.hunt_id, t.agent_run.c.state,
                        func.substr(t.agent_run.c.reason, 1, 300).label("reason"))),
            "hypothesis": (t.agent_hypothesis, "id", (t.agent_hypothesis.c.id,
                t.agent_hypothesis.c.status, t.agent_hypothesis.c.confidence,
                func.substr(t.agent_hypothesis.c.statement, 1, 300).label("statement"))),
            "session": (t.agent_session, "id", (t.agent_session.c.id, t.agent_session.c.purpose,
                t.agent_session.c.state, t.agent_session.c.tool_calls)),
            "tool_call": (t.agent_tool_call, "id", (t.agent_tool_call.c.id, t.agent_tool_call.c.session_id,
                t.agent_tool_call.c.seq, func.substr(t.agent_tool_call.c.name, 1, 100).label("name"),
                t.agent_tool_call.c.status)),
            "finding": (t.candidate, "id", (t.candidate.c.id, t.candidate.c.lane,
                t.candidate.c.rule_id, func.substr(t.candidate.c.claim, 1, 300).label("claim"),
                t.candidate.c.ts, t.candidate.c.provenance)),
        }
        if kind not in definitions:
            raise ValueError("unsupported change kind")
        bounded = list(islice(iter(ids), 201))
        if len(bounded) > 200:
            raise ValueError("at most 200 change references can be read at once")
        table, key, columns = definitions[kind]
        rows = {}
        with self.engine.connect() as c:
            for chunk in _chunks(sorted(set(bounded)), ID_CHUNK):
                rows.update((row[key], dict(row)) for row in c.execute(select(*columns).where(
                    table.c.hunt_id == hunt_id, table.c[key].in_(chunk))).mappings())
        return rows

    def agent_lease(self, hunt_id: str) -> dict | None:
        """The agent lease on a hunt, whoever holds it (a triage pass's placeholder included): for lease checks."""
        with self.engine.connect() as connection:
            row = connection.execute(select(t.agent_run.c.lease_owner, t.agent_run.c.lease_until).where(
                t.agent_run.c.hunt_id == hunt_id)).mappings().first()
            return dict(row) if row else None

    def agent_run(self, hunt_id: str) -> dict | None:
        """The hunt's agent record; a triage pass's placeholder is no agent record (lease checks use `agent_lease`)."""
        with self.engine.connect() as connection:
            row = connection.execute(select(t.agent_run).where(t.agent_run.c.hunt_id == hunt_id)).mappings().first()
            return dict(row) if row and not is_triage_placeholder(row) else None

    @staticmethod
    def _agent_cap_count(connection, table_name: str, hunt_id: str) -> int:
        if table_name == "agent_finding":
            query = select(func.count()).select_from(t.candidate).where(
                t.candidate.c.hunt_id == hunt_id, t.candidate.c.provenance == "agent",
            )
        else:
            table = {
                "agent_hypothesis": t.agent_hypothesis,
                "agent_link": t.agent_link,
                "agent_note": t.agent_note,
                "agent_rule_request": t.agent_rule_request,
            }.get(table_name)
            if table is None:
                raise ValueError(f"unsupported agent cap table: {table_name}")
            query = select(func.count()).select_from(table).where(table.c.hunt_id == hunt_id)
        return int(connection.execute(query).scalar_one())

    def agent_cap_count(self, hunt_id: str, table_name: str) -> int:
        """Count capped agent output without materializing findings or payloads."""
        with self.engine.connect() as connection:
            return self._agent_cap_count(connection, table_name, hunt_id)

    def finalize_agent_run(self, hunt_id: str, values: dict, *, owner_token: str | None = None,
                           now: datetime | None = None, summary: dict | None = None) -> dict:
        """Commit terminal progress, deterministic results and lease release atomically."""
        if values.get("state") not in {"completed", "partial", "failed", "skipped"}:
            raise ValueError("agent finalization requires a terminal state")
        now = now or utcnow()
        with write_txn(self.engine) as connection:
            self._fence_agent_lease(connection, hunt_id, owner_token, now)
            state = connection.execute(select(t.hunt.c.execution_state).where(t.hunt.c.id == hunt_id)).scalar_one()
            if state not in AGENT_ELIGIBLE_STATES:
                raise RuntimeError(f"hunt {hunt_id} is {state}: no detection result to refresh")
            counts, result = _detection_result_on(connection, hunt_id)
            connection.execute(t.hunt.update().where(t.hunt.c.id == hunt_id).values(detection_result=result))
            terminal = {"prompt_digests": {}, "provider": {}, "ended_at": now, **values,
                        "hunt_id": hunt_id, "updated_at": now, "lease_owner": None, "lease_until": None}
            updates = {key: value for key, value in terminal.items() if key != "hunt_id"}
            for key in ("prompt_digests", "provider"):
                if key not in values:
                    updates.pop(key)
            connection.execute(insert(t.agent_run).values(**terminal).on_conflict_do_update(
                index_elements=["hunt_id"], set_=updates,
            ))
            for action, detail in (
                ("hunt.detection_refresh", {"detection_result": result, "lanes": counts}),
                ("hunt.ai_agent_summary", summary or {"state": values["state"], "reason": values.get("reason")}),
            ):
                connection.execute(t.audit_event.insert().values(
                    at=now, actor="system", action=action, hunt_id=hunt_id, detail=detail,
                ))
            return {"detection_result": result, "lane_counts": counts}

    def save_agent_run(self, row: dict, *, owner_token: str | None = None) -> None:
        values = {"updated_at": utcnow(), "prompt_digests": {}, "provider": {}, **row}
        with write_txn(self.engine) as connection:
            self._fence_agent_lease(connection, values["hunt_id"], owner_token)
            connection.execute(insert(t.agent_run).values(**values).on_conflict_do_update(
                index_elements=["hunt_id"], set_={key: value for key, value in values.items() if key != "hunt_id"},
            ))

    def agent_hypotheses(self, hunt_id: str) -> list[dict]:
        with self.engine.connect() as connection:
            rows = connection.execute(select(t.agent_hypothesis).where(
                t.agent_hypothesis.c.hunt_id == hunt_id,
            ).order_by(t.agent_hypothesis.c.created_at, t.agent_hypothesis.c.id)).mappings()
            return [dict(row) for row in rows]

    def agent_hypothesis(self, hunt_id: str, hypothesis_id: str) -> dict | None:
        with self.engine.connect() as connection:
            row = connection.execute(select(t.agent_hypothesis).where(
                t.agent_hypothesis.c.hunt_id == hunt_id, t.agent_hypothesis.c.id == hypothesis_id,
            )).mappings().first()
            return dict(row) if row else None

    def create_agent_hypothesis(self, row: dict, event: dict, cites: list[dict] = (), *,
                                max_count: int | None = None, owner_token: str | None = None) -> bool:
        with write_txn(self.engine) as connection:
            self._fence_agent_lease(connection, row["hunt_id"], owner_token)
            if (max_count is not None and self._agent_cap_count(connection, "agent_hypothesis", row["hunt_id"])
                    >= max_count):
                raise ValueError("hypothesis limit reached; update an existing one")
            result = connection.execute(insert(t.agent_hypothesis).values(**row).on_conflict_do_nothing(
                index_elements=["id"],
            ))
            if result.rowcount != 1:
                return False
            connection.execute(insert(t.agent_hypothesis_event).values(**event))
            if cites:
                connection.execute(insert(t.agent_hypothesis_cite).values(cites).on_conflict_do_nothing())
            return True

    def save_agent_hypothesis(self, row: dict, *, owner_token: str | None = None) -> bool:
        with write_txn(self.engine) as connection:
            self._fence_agent_lease(connection, row["hunt_id"], owner_token)
            result = connection.execute(insert(t.agent_hypothesis).values(**row).on_conflict_do_nothing(
                index_elements=["id"],
            ))
            return result.rowcount == 1

    def update_agent_hypothesis(self, hypothesis_id: str, hunt_id: str, changes: dict, event: dict,
                                cites: list[dict] = (), *, owner_token: str | None = None) -> None:
        with write_txn(self.engine) as connection:
            self._fence_agent_lease(connection, hunt_id, owner_token)
            changed = connection.execute(t.agent_hypothesis.update().where(
                t.agent_hypothesis.c.id == hypothesis_id, t.agent_hypothesis.c.hunt_id == hunt_id,
            ).values(**changes))
            if changed.rowcount != 1:
                raise KeyError(hypothesis_id)
            connection.execute(insert(t.agent_hypothesis_event).values(**event))
            if cites:
                connection.execute(insert(t.agent_hypothesis_cite).values(cites).on_conflict_do_nothing())

    def increment_agent_hypothesis_sessions(self, hypothesis_id: str, hunt_id: str,
                                           *, owner_token: str | None = None) -> None:
        with write_txn(self.engine) as connection:
            self._fence_agent_lease(connection, hunt_id, owner_token)
            changed = connection.execute(t.agent_hypothesis.update().where(
                t.agent_hypothesis.c.id == hypothesis_id, t.agent_hypothesis.c.hunt_id == hunt_id,
            ).values(sessions_run=t.agent_hypothesis.c.sessions_run + 1, updated_at=utcnow()))
            if changed.rowcount != 1:
                raise KeyError(hypothesis_id)

    def agent_hypothesis_events(self, hypothesis_id: str) -> list[dict]:
        with self.engine.connect() as connection:
            rows = connection.execute(select(t.agent_hypothesis_event).where(
                t.agent_hypothesis_event.c.hypothesis_id == hypothesis_id,
            ).order_by(t.agent_hypothesis_event.c.created_at, t.agent_hypothesis_event.c.id)).mappings()
            return [dict(row) for row in rows]

    def agent_hypothesis_cites(self, hypothesis_id: str | None = None, hunt_id: str | None = None) -> list[dict]:
        query = select(t.agent_hypothesis_cite)
        if hypothesis_id is not None:
            query = query.where(t.agent_hypothesis_cite.c.hypothesis_id == hypothesis_id)
        if hunt_id is not None:
            query = query.where(t.agent_hypothesis_cite.c.hunt_id == hunt_id)
        with self.engine.connect() as connection:
            return [dict(row) for row in connection.execute(query).mappings()]

    def save_agent_session(self, row: dict, *, owner_token: str | None = None) -> bool:
        with write_txn(self.engine) as connection:
            self._fence_agent_lease(connection, row["hunt_id"], owner_token)
            result = connection.execute(insert(t.agent_session).values(**row).on_conflict_do_nothing(
                index_elements=["id"],
            ))
            return result.rowcount == 1

    def update_agent_session(self, session_id: str, hunt_id: str, changes: dict,
                             *, owner_token: str | None = None) -> None:
        with write_txn(self.engine) as connection:
            self._fence_agent_lease(connection, hunt_id, owner_token)
            result = connection.execute(t.agent_session.update().where(
                t.agent_session.c.id == session_id, t.agent_session.c.hunt_id == hunt_id,
            ).values(**changes))
            if result.rowcount != 1:
                raise KeyError(session_id)

    def interrupt_running_agent_session(self, session_id: str, hunt_id: str, *, owner_token: str | None = None) -> bool:
        """Close a crashed session and release its hypothesis slot, preserving its durable outputs and calls."""
        with write_txn(self.engine) as connection:
            self._fence_agent_lease(connection, hunt_id, owner_token)
            row = connection.execute(select(t.agent_session.c.hypothesis_id).where(
                t.agent_session.c.id == session_id, t.agent_session.c.hunt_id == hunt_id,
                t.agent_session.c.state == "running",
            )).first()
            if row is None:
                return False
            connection.execute(t.agent_session.update().where(
                t.agent_session.c.id == session_id, t.agent_session.c.hunt_id == hunt_id,
                t.agent_session.c.state == "running",
            ).values(state="interrupted", ended_at=utcnow(),
                     summary="Interrupted before session completion."))
            if row.hypothesis_id is not None:
                connection.execute(t.agent_hypothesis.update().where(
                    t.agent_hypothesis.c.id == row.hypothesis_id, t.agent_hypothesis.c.hunt_id == hunt_id,
                ).values(sessions_run=case((t.agent_hypothesis.c.sessions_run > 0,
                                             t.agent_hypothesis.c.sessions_run - 1), else_=0),
                         updated_at=utcnow()))
            return True

    def agent_session(self, hunt_id: str, session_id: str) -> dict | None:
        with self.engine.connect() as connection:
            row = connection.execute(select(t.agent_session).where(
                t.agent_session.c.hunt_id == hunt_id, t.agent_session.c.id == session_id,
            )).mappings().first()
            return dict(row) if row else None

    def agent_sessions(self, hunt_id: str, *, hypothesis_id: str | None = None,
                       purpose: str | None = None) -> list[dict]:
        query = select(t.agent_session).where(t.agent_session.c.hunt_id == hunt_id)
        if hypothesis_id is not None:
            query = query.where(t.agent_session.c.hypothesis_id == hypothesis_id)
        if purpose is not None:
            query = query.where(t.agent_session.c.purpose == purpose)
        query = query.order_by(t.agent_session.c.started_at, t.agent_session.c.id)
        with self.engine.connect() as connection:
            return [dict(row) for row in connection.execute(query).mappings()]

    def save_agent_tool_call(self, row: dict, *, owner_token: str | None = None) -> bool:
        with write_txn(self.engine) as connection:
            self._fence_agent_lease(connection, row["hunt_id"], owner_token)
            result = connection.execute(insert(t.agent_tool_call).values(**row).on_conflict_do_nothing(
                index_elements=["id"],
            ))
            return result.rowcount == 1

    def agent_tool_calls(self, hunt_id: str, *, session_id: str | None = None) -> list[dict]:
        query = select(t.agent_tool_call).where(t.agent_tool_call.c.hunt_id == hunt_id)
        if session_id is not None:
            query = query.where(t.agent_tool_call.c.session_id == session_id)
        query = query.order_by(t.agent_tool_call.c.session_id, t.agent_tool_call.c.seq)
        with self.engine.connect() as connection:
            return [dict(row) for row in connection.execute(query).mappings()]

    def agent_refusal_counts(self, hunt_id: str, *, group_limit: int = 200) -> dict:
        """Why the agent's tool calls and assessment answers were refused, as counts by tool and reason: refused tool
        calls by tool name, and assessment answers that failed validation under "assessment". Rows are read in bounded
        pages; at most `group_limit` (tool, reason) groups are kept, and `more` counts the refusals in groups past it.
        Reasons are field paths and error types (romulus.agent.refusals checks their shape before they are stored),
        never values."""
        counts: dict[str, dict[str, int]] = {}
        groups, more = 0, 0

        def add(tool: str, reasons) -> None:
            nonlocal groups, more
            tool = tool if re.fullmatch(r"[a-z][a-z0-9_]{0,63}", tool or "") else "?"
            for item in reasons if isinstance(reasons, list) else []:
                key = item if isinstance(item, str) and len(item) <= 200 else "?: invalid"
                by_tool = counts.setdefault(tool, {})
                if key not in by_tool:
                    if groups >= group_limit:
                        more += 1
                        continue
                    groups += 1
                by_tool[key] = by_tool.get(key, 0) + 1

        reasons = func.json_extract(t.model_call.c.validation, "$.reasons")
        sources = (
            (t.agent_tool_call, t.agent_tool_call.c.name, t.agent_tool_call.c.refusal_reasons,
             t.agent_tool_call.c.refusal_reasons.is_not(None)),
            (t.model_call, literal("assessment"), t.model_call.c.validation,
             and_(t.model_call.c.purpose == "assess", reasons.is_not(None))),
        )
        with self.engine.connect() as c:
            for table, name, column, condition in sources:
                after = ""
                while True:
                    rows = c.execute(select(table.c.id, name, column).where(
                        table.c.hunt_id == hunt_id, condition, table.c.id > after,
                    ).order_by(table.c.id).limit(500)).all()
                    for _row_id, tool, value in rows:
                        add(str(tool), value.get("reasons") if isinstance(value, dict) else value)
                    if len(rows) < 500:
                        break
                    after = rows[-1][0]
        out = {tool: dict(sorted(by_reason.items())) for tool, by_reason in sorted(counts.items()) if by_reason}
        return {"by_tool": out, "more": more} if more else {"by_tool": out}

    def _agent_rows(self, table, hunt_id: str) -> list[dict]:
        with self.engine.connect() as connection:
            rows = connection.execute(select(table).where(table.c.hunt_id == hunt_id).order_by(table.c.id)).mappings()
            return [dict(row) for row in rows]

    def save_agent_output(self, table_name: str, row: dict, *, max_count: int | None = None,
                          owner_token: str | None = None) -> bool:
        tables = {"agent_link": t.agent_link, "agent_note": t.agent_note,
                  "agent_rule_request": t.agent_rule_request}
        table = tables.get(table_name)
        if table is None:
            raise ValueError("unsupported agent output table")
        with write_txn(self.engine) as connection:
            self._fence_agent_lease(connection, row["hunt_id"], owner_token)
            if max_count is not None and self._agent_cap_count(connection, table_name, row["hunt_id"]) >= max_count:
                label = {"agent_link": "agent link", "agent_note": "agent note",
                         "agent_rule_request": "agent rule request"}[table_name]
                raise ValueError(f"{label} limit reached")
            result = connection.execute(insert(table).values(**row).on_conflict_do_nothing(
                index_elements=["id"],
            ))
            return result.rowcount == 1

    def save_agent_hypothesis_note(self, row: dict, event: dict, *, max_count: int | None = None,
                                   owner_token: str | None = None) -> bool:
        """Persist a hypothesis note and its append-only history event together."""
        with write_txn(self.engine) as connection:
            self._fence_agent_lease(connection, row["hunt_id"], owner_token)
            if max_count is not None and self._agent_cap_count(connection, "agent_note", row["hunt_id"]) >= max_count:
                raise ValueError("agent note limit reached")
            result = connection.execute(insert(t.agent_note).values(**row).on_conflict_do_nothing(
                index_elements=["id"],
            ))
            if result.rowcount != 1:
                return False
            connection.execute(insert(t.agent_hypothesis_event).values(**event))
            return True

    def agent_links(self, hunt_id: str) -> list[dict]:
        return self._agent_rows(t.agent_link, hunt_id)

    def agent_notes(self, hunt_id: str) -> list[dict]:
        return self._agent_rows(t.agent_note, hunt_id)

    def agent_rule_requests(self, hunt_id: str) -> list[dict]:
        return self._agent_rows(t.agent_rule_request, hunt_id)

    # ---- raw records the agent can cite (returned rows no normalizer read) ---------------------------------------
    RAW_RECORDS_NOT_STORED = "agent.raw_records_not_stored"

    def save_agent_raw_records(self, hunt_id: str, rows: list[dict], *, max_count: int,
                               owner_token: str | None = None) -> tuple[list[str], int]:
        """Keep each row unless its record is already kept for this hunt (that row and its id are reused, unchanged)
        or the hunt already keeps `max_count` raw records. Returns the ids kept, in row order, and how many rows were
        not kept at the cap; that count is also recorded for the hunt's report. Counting and inserting share one
        write transaction, so concurrent sessions never pass the cap."""
        kept: list[str] = []
        refused = 0
        with write_txn(self.engine) as connection:
            self._fence_lease(connection, hunt_id, owner_token)
            count = int(connection.execute(select(func.count()).select_from(t.agent_raw_record).where(
                t.agent_raw_record.c.hunt_id == hunt_id, t.agent_raw_record.c.origin == "agent")).scalar_one())
            now = utcnow()
            for row in rows:
                if row["hunt_id"] != hunt_id:
                    raise ValueError("a raw record must belong to the hunt it is saved for")
                stored = connection.execute(select(t.agent_raw_record.c.id, t.agent_raw_record.c.origin).where(
                    t.agent_raw_record.c.hunt_id == hunt_id, t.agent_raw_record.c.target == row["target"],
                    t.agent_raw_record.c.native_id == row["native_id"])).first()
                if stored is not None:
                    if stored.origin != "agent":
                        # the mention sweep kept this record as a mention's citation; the agent's own query returned
                        # it too, so it becomes the agent's, under the agent's cap and with the agent's provenance (a
                        # sweep run again replaces only its own rows)
                        if count >= max_count:
                            refused += 1
                            continue
                        connection.execute(t.agent_raw_record.update().where(t.agent_raw_record.c.id == stored.id)
                                           .values(origin="agent", session_id=row.get("session_id"),
                                                   task_id=row.get("task_id"), query_digest=row["query_digest"],
                                                   query=row["query"]))
                        count += 1
                    kept.append(stored.id)
                    continue
                if count >= max_count:
                    refused += 1
                    continue
                connection.execute(t.agent_raw_record.insert().values(**row, created_at=now))
                count += 1
                kept.append(row["id"])
            if refused:
                connection.execute(t.audit_event.insert().values(
                    at=now, actor=SYSTEM_ACTOR, action=self.RAW_RECORDS_NOT_STORED, hunt_id=hunt_id,
                    detail={"not_stored": refused, "cap": max_count,
                            "task_id": next((row.get("task_id") for row in rows), None)}))
        return kept, refused

    def agent_raw_records(self, hunt_id: str, ids: list[str]) -> list[dict]:
        """The hunt's stored raw records among `ids`, in the order asked (unknown ids are left out)."""
        wanted = list(dict.fromkeys(ids))
        found: dict[str, dict] = {}
        with self.engine.connect() as connection:
            for chunk in _chunks(wanted, ID_CHUNK):
                for row in connection.execute(select(t.agent_raw_record).where(
                        t.agent_raw_record.c.hunt_id == hunt_id, t.agent_raw_record.c.id.in_(chunk))).mappings():
                    found[row["id"]] = dict(row)
        return [found[item] for item in wanted if item in found]

    def agent_raw_record_stats(self, hunt_id: str) -> dict:
        """How many raw records the hunt keeps, and how many returned rows its cap left unkept."""
        with self.engine.connect() as connection:
            stored = int(connection.execute(select(func.count()).select_from(t.agent_raw_record).where(
                t.agent_raw_record.c.hunt_id == hunt_id, t.agent_raw_record.c.origin == "agent")).scalar_one())
            not_stored = 0
            for detail in connection.execute(select(t.audit_event.c.detail).where(
                    t.audit_event.c.hunt_id == hunt_id,
                    t.audit_event.c.action == self.RAW_RECORDS_NOT_STORED)).scalars():
                if isinstance(detail, dict) and isinstance(detail.get("not_stored"), int):
                    not_stored += detail["not_stored"]
        return {"stored": stored, "not_stored": not_stored}

    # ---- the mention pool (romulus.hunt.mentions) -------------------------------------------------------------------
    MENTION_PAGE_ROWS = 500

    def replace_mentions(self, hunt_id: str, rows: Iterable[tuple[dict, dict]], summary: dict, *,
                         owner_token: str | None = None, losses: Iterable[dict] = ()) -> int:
        """Replace the hunt's mention pool, its losses and its coverage with `rows` ((mention row, raw record row)
        pairs in pool order) and `losses` ((pattern, host) rows whose lines were not kept) in one transaction. The raw
        record rows are the mentions' citations (origin 'mention_sweep'); a record the hunt already keeps (the agent's
        own) is cited as it is. Returns the mentions stored."""
        stored = 0
        with write_txn(self.engine) as connection:
            self._fence_lease(connection, hunt_id, owner_token)
            connection.execute(t.mention.delete().where(t.mention.c.hunt_id == hunt_id))
            connection.execute(t.mention_loss.delete().where(t.mention_loss.c.hunt_id == hunt_id))
            pending: list[dict] = []
            for loss in losses:
                pending.append(loss)
                if len(pending) >= self.MENTION_PAGE_ROWS:
                    connection.execute(t.mention_loss.insert(), pending)
                    pending = []
            if pending:
                connection.execute(t.mention_loss.insert(), pending)
            connection.execute(t.agent_raw_record.delete().where(t.agent_raw_record.c.hunt_id == hunt_id,
                                                                 t.agent_raw_record.c.origin == "mention_sweep"))
            now = utcnow()
            batch: list[dict] = []
            raws: dict[str, dict] = {}

            def flush():
                if raws:
                    connection.execute(insert(t.agent_raw_record).on_conflict_do_nothing(), [
                        {**raw, "created_at": now} for raw in raws.values()])
                    raws.clear()
                if batch:
                    connection.execute(t.mention.insert(), batch)
                    batch.clear()

            for mention, raw in rows:
                if mention["hunt_id"] != hunt_id or raw["hunt_id"] != hunt_id:
                    raise ValueError("a mention must belong to the hunt it is saved for")
                batch.append(mention)
                raws.setdefault(raw["id"], raw)
                stored += 1
                if len(batch) >= self.MENTION_PAGE_ROWS:
                    flush()
            flush()
            connection.execute(t.mention_scan.delete().where(t.mention_scan.c.hunt_id == hunt_id))
            connection.execute(t.mention_scan.insert().values(hunt_id=hunt_id, summary=summary, created_at=now))
        return stored

    def mention_scan(self, hunt_id: str) -> dict | None:
        """The hunt's mention coverage summary; None for a hunt the mention sweep never ran on."""
        with self.engine.connect() as connection:
            return connection.execute(select(t.mention_scan.c.summary).where(
                t.mention_scan.c.hunt_id == hunt_id)).scalar_one_or_none()

    def mention_losses(self, hunt_id: str, *, after: int = 0, limit: int = 50) -> list[dict]:
        """One page of the (pattern, host) pairs whose lines the pool did not keep, strongest patterns first."""
        query = (select(t.mention_loss).where(t.mention_loss.c.hunt_id == hunt_id, t.mention_loss.c.id > after)
                 .order_by(t.mention_loss.c.id).limit(max(0, int(limit))))
        with self.engine.connect() as connection:
            return [dict(row) for row in connection.execute(query).mappings()]

    def mention_count(self, hunt_id: str) -> int:
        with self.engine.connect() as connection:
            return int(connection.execute(select(func.count()).select_from(t.mention).where(
                t.mention.c.hunt_id == hunt_id)).scalar_one())

    def mentions(self, hunt_id: str, *, after_rank: int = 0, limit: int = 50, pattern_id: str | None = None,
                 host: str | None = None) -> list[dict]:
        """One page of the pool in pool order, after `after_rank` (a keyset page), optionally of one pattern or host."""
        query = select(t.mention).where(t.mention.c.hunt_id == hunt_id, t.mention.c.rank > after_rank)
        if pattern_id is not None:
            query = query.where(t.mention.c.pattern_id == pattern_id)
        if host is not None:
            query = query.where(t.mention.c.host == host)
        with self.engine.connect() as connection:
            return [dict(row) for row in connection.execute(
                query.order_by(t.mention.c.rank).limit(max(0, int(limit)))).mappings()]

    def mention_citations(self, hunt_id: str, mentions: list[dict], *, per_mention: int = 5) -> dict[str, dict]:
        """For each mention shown (its `id`, `raw_id`, `linked_events`), the hunt's findings that cite the same source
        record: a typed finding citing a typed event the normalizer made from the record when it offered the record
        to the scan (an audit group's process title: `linked_events`), or an AI finding citing the raw record itself.
        Up to `per_mention` findings each (lane order), with the exact count of those findings. A typed event made
        from the record by another path (an expansion reading it again) is not linked. Read when the pool is shown,
        since findings arrive after the pool is published; bounded by the page (the candidate-event index for its
        linked events, the hunt's AI findings for its raw records); it never changes a finding, a lane or the pool."""
        if not mentions:
            return {}
        order = "CASE c.lane WHEN 'urgent' THEN 0 WHEN 'high' THEN 1 WHEN 'lead' THEN 2 ELSE 3 END"
        typed = text(f"""
            SELECT DISTINCT ce.event_id AS ref, c.id AS id, c.rule_id AS rule_id, c.lane AS lane, {order} AS rank,
                   c.priority AS priority
            FROM candidate_event ce JOIN candidate c ON c.id = ce.candidate_id
            WHERE ce.hunt_id = :hunt AND ce.event_id IN :refs""").bindparams(bindparam("refs", expanding=True))
        agent = text(f"""
            SELECT DISTINCT j.value AS ref, c.id AS id, c.rule_id AS rule_id, c.lane AS lane, {order} AS rank,
                   c.priority AS priority
            FROM candidate c, json_each(c.gate_results, '$.{AGENT_RAW_GATE}') j
            WHERE c.hunt_id = :hunt AND c.provenance = 'agent' AND j.value IN :refs""").bindparams(
            bindparam("refs", expanding=True))
        by_event: dict[str, set[str]] = {}
        for item in mentions:
            for event_id in item.get("linked_events") or ():
                by_event.setdefault(str(event_id), set()).add(item["id"])
        by_raw = {item["raw_id"]: item["id"] for item in mentions}
        found: dict[str, dict[str, tuple]] = {}
        with self.engine.connect() as connection:
            refs = sorted(by_event)
            for start in range(0, len(refs), 500):
                for row in connection.execute(typed, {"hunt": hunt_id, "refs": refs[start:start + 500]}).mappings():
                    for mention in by_event[row["ref"]]:
                        found.setdefault(mention, {})[row["id"]] = (
                            row["rank"], -(row["priority"] or 0.0), row["id"], row["rule_id"], row["lane"])
            for row in connection.execute(agent, {"hunt": hunt_id, "refs": sorted(by_raw)}).mappings():
                found.setdefault(by_raw[row["ref"]], {})[row["id"]] = (
                    row["rank"], -(row["priority"] or 0.0), row["id"], row["rule_id"], row["lane"])
        out: dict[str, dict] = {}
        for mention, findings in found.items():
            ordered = sorted(findings.values())
            out[mention] = {"count": len(ordered),
                            "findings": [{"id": fid, "rule_id": rule, "lane": lane}
                                         for _rank, _priority, fid, rule, lane in ordered[:per_mention]]}
        return out

    def save_agent_assessment(self, row: dict, *, owner_token: str | None = None) -> bool:
        with write_txn(self.engine) as connection:
            self._fence_agent_lease(connection, row["hunt_id"], owner_token)
            result = connection.execute(insert(t.agent_assessment).values(**row).on_conflict_do_nothing(
                index_elements=["id"],
            ))
            return result.rowcount == 1

    def agent_assessments(self, hunt_id: str) -> list[dict]:
        with self.engine.connect() as connection:
            rows = connection.execute(select(t.agent_assessment).where(
                t.agent_assessment.c.hunt_id == hunt_id,
            ).order_by(t.agent_assessment.c.revision)).mappings()
            return [dict(row) for row in rows]

    def model_call_token_sums(self, hunt_id: str, purposes: tuple[str, ...]) -> tuple[int, int]:
        """The prompt and output tokens the hunt's calls of `purposes` reported (a call without reported usage counts
        its prompt estimate and no output), summed in the database."""
        c = t.model_call.c
        query = select(func.coalesce(func.sum(func.coalesce(c.prompt_eval_count, c.prompt_tokens_est, 0)), 0),
                       func.coalesce(func.sum(func.coalesce(c.eval_count, 0)), 0)).where(
            c.hunt_id == hunt_id, c.provider.is_not(None), c.purpose.in_(purposes))
        with self.engine.connect() as connection:
            prompt, completion = connection.execute(query).one()
        return int(prompt), int(completion)

    def agent_usage(self, hunt_id: str, *, group_limit: int | None = None,
                    exclude_purposes: tuple[str, ...] = (), purposes: tuple[str, ...] | None = None) -> dict:
        """Persisted spending, streamed in bounded pages; UI model breakdowns may be limited. A budget counts only its
        own calls: `exclude_purposes` leaves out other passes' calls (the agent's budget leaves out triage), and
        `purposes` keeps only the named ones. `tokens` counts raw tokens; `budget_tokens` counts them weighted by
        price as each call recorded it (a call recorded without that weighting, or with estimated usage, counts its
        raw tokens)."""
        if group_limit is not None and not 1 <= group_limit <= 200:
            raise ValueError("usage group_limit must be between 1 and 200")
        scope = (t.model_call.c.hunt_id == hunt_id, t.model_call.c.provider.is_not(None),
                 *((t.model_call.c.purpose.not_in(exclude_purposes),) if exclude_purposes else ()),
                 *((t.model_call.c.purpose.in_(purposes),) if purposes is not None else ()))
        calls, tokens, budget_tokens, cost, ms, estimated = 0, 0, 0, 0.0, 0, False
        redactions: dict[str, int] = {}
        written: dict[str, int] = {}
        weighted = func.json_extract(t.model_call.c.options, "$.budget_tokens")
        redacted = func.json_extract(t.model_call.c.options, "$.redactions")
        redacted_output = func.json_extract(t.model_call.c.options, "$.output_redactions")
        with self.engine.connect() as c:
            after = ""
            while True:
                # Raw text is only needed for unreported usage. SQL's length() stops at a NUL,
                # so preserve Python's exact fallback by reading that one bounded page as text.
                rows = c.execute(select(t.model_call.c.id,
                    t.model_call.c.prompt_tokens_est, t.model_call.c.prompt_eval_count, t.model_call.c.eval_count,
                    case((or_(t.model_call.c.prompt_eval_count.is_(None), t.model_call.c.eval_count.is_(None)),
                          t.model_call.c.raw_response), else_=None),
                    t.model_call.c.cost_usd_est, t.model_call.c.duration_ms, weighted, redacted, redacted_output,
                ).where(*scope, t.model_call.c.id > after).order_by(t.model_call.c.id).limit(200)).all()
                for (call_id, prompt_est, prompt, completion, raw, row_cost, duration, row_budget, row_redacted,
                     row_written) in rows:
                    if row_redacted:
                        _add_redactions(redactions, row_redacted)
                    if row_written:
                        _add_redactions(written, row_written)
                    if prompt is None or completion is None:
                        estimated = True
                        prompt, completion, row_budget = prompt_est or 0, int(len(raw or "") / 3.2) + 8, None
                    calls += 1
                    tokens += int(prompt) + int(completion)
                    budget_tokens += (int(row_budget) if isinstance(row_budget, (int, float))
                                      else int(prompt) + int(completion))
                    cost += float(row_cost or 0.0)
                    ms += int(duration or 0)
                if len(rows) < 200:
                    break
                after = rows[-1][0]

            def groups(columns, names, condition):
                query = select(*columns, func.count().label("calls")).where(*scope, condition).group_by(*columns)
                total = int(c.execute(select(func.count()).select_from(query.subquery())).scalar_one())
                query = query.order_by(*columns)
                if group_limit is not None:
                    query = query.limit(group_limit)
                values = [dict(zip((*names, "calls"), row, strict=True)) for row in c.execute(query)]
                return values, total - len(values)

            remote, remote_more = groups((func.coalesce(func.nullif(t.model_call.c.endpoint_host, ""), "unknown"), t.model_call.c.model),
                ("endpoint_host", "model"), or_(t.model_call.c.egress.is_(None), t.model_call.c.egress != "local"))
            answered, answered_more = groups((t.model_call.c.model, t.model_call.c.model_reported),
                ("model", "model_reported"), and_(t.model_call.c.model_reported.is_not(None), t.model_call.c.model_reported != ""))
        result = {"calls": calls, "tokens": tokens, "budget_tokens": budget_tokens, "cost_usd": cost, "model_ms": ms, "estimated": estimated,
                  "remote_calls": remote, "models_reported": answered}
        if redactions:
            # replacements outgoing redaction made in the text the calls added, by secret setting: telemetry the model
            # was not shown (each call counts only what it added, so a resent history is not counted again)
            result["redactions"] = dict(sorted(redactions.items()))
        if written:
            # replacements in the model's own answers before they were stored, by secret setting
            result["output_redactions"] = dict(sorted(written.items()))
        if group_limit is not None:
            result.update(remote_calls_more=remote_more, models_reported_more=answered_more)
        return result

    def agent_secret_guard_counts(self, hunt_id: str) -> dict[str, int]:
        """Sessions the agent's secret guard ended, by the setting (environment name) whose text a reply held. Names
        and counts only: the audit records never hold a value. A name outside the setting-name shape counts as "?"."""
        setting = func.json_extract(t.audit_event.c.detail, "$.setting")
        session = func.json_extract(t.audit_event.c.detail, "$.session_id")
        out: dict[str, int] = {}
        with self.engine.connect() as c:
            rows = c.execute(select(setting, func.count(func.distinct(session))).where(
                t.audit_event.c.action == SECRET_GUARD_ACTION, t.audit_event.c.hunt_id == hunt_id,
            ).group_by(setting).order_by(setting).limit(SECRET_NAMES_KEPT)).all()
        for name, sessions in rows:
            key = name if isinstance(name, str) and SECRET_SETTING_NAME.fullmatch(name) else "?"
            out[key] = out.get(key, 0) + int(sessions or 0)
        return out

    def agent_fallbacks(self, hunt_id: str, *, group_limit: int = 50) -> dict:
        """Model calls a fallback model answered after the configured model declined, and calls that ended declined,
        counted by purpose, serving model and refusal category, from the provider details each call recorded. Rows
        are read in bounded pages; at most `group_limit` serving models are named (the rest are counted in
        `fallback_models_more`). A category outside the provider's word shape is counted as unknown."""
        details = "$.provider_details"
        served = func.json_extract(t.model_call.c.options, f"{details}.fallback.served_by")
        category = func.json_extract(t.model_call.c.options, f"{details}.fallback.category")
        stop = func.json_extract(t.model_call.c.options, f"{details}.stop_reason")
        declined = func.json_extract(t.model_call.c.options, f"{details}.refusal.category")
        out = {"fallback_calls": 0, "fallback_by_purpose": {}, "fallback_models": {}, "fallback_by_category": {},
               "refusals": 0, "refusals_by_category": {}}
        more = 0

        def word(value) -> str:
            return value if isinstance(value, str) and re.fullmatch(r"[a-z][a-z_]{0,31}", value) else "unknown"

        def bump(key: str, name: str) -> None:
            out[key][name] = out[key].get(name, 0) + 1

        with self.engine.connect() as c:
            after = ""
            while True:
                rows = c.execute(select(t.model_call.c.id, t.model_call.c.purpose, served, category, stop, declined)
                                 .where(t.model_call.c.hunt_id == hunt_id, t.model_call.c.id > after,
                                        or_(served.is_not(None), stop == "refusal"))
                                 .order_by(t.model_call.c.id).limit(500)).all()
                for _call_id, purpose, model, why, reason_, refused in rows:
                    if model is not None:
                        out["fallback_calls"] += 1
                        bump("fallback_by_purpose", purpose if isinstance(purpose, str) and re.fullmatch(
                            r"[a-z][a-z0-9_.]{0,63}", purpose) else "unknown")
                        name = str(model)[:200]
                        if name in out["fallback_models"] or len(out["fallback_models"]) < group_limit:
                            bump("fallback_models", name)
                        else:
                            more += 1
                        bump("fallback_by_category", word(why))
                    if reason_ == "refusal":
                        out["refusals"] += 1
                        bump("refusals_by_category", word(refused))
                if len(rows) < 500:
                    break
                after = rows[-1][0]
        if more:
            out["fallback_models_more"] = more
        return out

    def agent_elapsed_ms(self, hunt_id: str, *, exclude_purposes: tuple[str, ...] = ()) -> int:
        with self.engine.connect() as c:
            model_ms = c.execute(select(func.coalesce(func.sum(t.model_call.c.duration_ms), 0)).where(
                t.model_call.c.hunt_id == hunt_id,
                *((t.model_call.c.purpose.not_in(exclude_purposes),) if exclude_purposes else ()),
            )).scalar_one()
            digests = c.execute(select(t.case_step.c.result_digest).join(
                t.case, t.case.c.id == t.case_step.c.case_id,
            ).where(t.case.c.hunt_id == hunt_id, t.case_step.c.result_digest.is_not(None))).scalars()
            pivot_ms = sum(int(digest.get("duration_ms", 0)) for digest in digests if isinstance(digest, dict))
            return int(model_ms) + pivot_ms

    # ---- coverage ---------------------------------------------------------------------------
    def set_rule_cell(self, hunt_id: str, rule_id: str, version: str, target: str, partition: str, state: str,
                      matched: int, evaluated: int, detail: dict | None = None,
                      *, owner_token: str | None = None):
        self.set_rule_cells(hunt_id, [{"rule_id": rule_id, "version": version, "target": target,
                                       "partition": partition, "state": state, "matched": matched,
                                       "evaluated": evaluated, "detail": detail}], owner_token=owner_token)

    def set_rule_cells(self, hunt_id: str, cells: list[dict], *, owner_token: str | None = None) -> None:
        """Write coverage cells in order, in one transaction. Each cell is (rule_id, version, target, partition,
        state, matched, evaluated, detail); an existing cell keeps its row and takes the new state, counts and
        detail."""
        if not cells:
            return
        rows = [{"hunt_id": hunt_id, "rule_id": cell["rule_id"], "rule_version": cell["version"],
                 "target": cell["target"], "partition": cell["partition"], "state": cell["state"],
                 "matched": cell["matched"], "evaluated": cell["evaluated"], "detail": cell.get("detail") or {}}
                for cell in cells]
        with write_txn(self.engine) as c:
            self._fence_lease(c, hunt_id, owner_token)
            for start in range(0, len(rows), INSERT_CHUNK):
                c.execute(_RULE_CELL_UPSERT, rows[start:start + INSERT_CHUNK])

    def clear_uncited_anchor_cells(self, hunt_id: str, *, owner_token=None):
        """The final context pass recomputes these named citation-gap cells on resume."""
        with write_txn(self.engine) as connection:
            self._fence_lease(connection, hunt_id, owner_token)
            connection.execute(t.rule_run.delete().where(t.rule_run.c.hunt_id == hunt_id,
                                                         t.rule_run.c.target == "context:uncited_anchor"))

    def rule_cells(self, hunt_id: str, rule_ids: set[str] | None = None,
                   *, rule_id: str | None = None, max_id: int | None = None) -> list[dict]:
        if rule_ids is not None and rule_id is not None:
            raise ValueError("give rule_ids or rule_id, not both")
        if rule_id is not None:
            rule_ids = {rule_id}
        query = select(t.rule_run).where(t.rule_run.c.hunt_id == hunt_id)
        if rule_ids is not None:
            if not rule_ids:
                return []
            query = query.where(t.rule_run.c.rule_id.in_(sorted(rule_ids)))
        if max_id is not None:
            query = query.where(t.rule_run.c.id <= max_id)
        with self.engine.connect() as c:
            return [dict(r) for r in c.execute(query).mappings()]

    def rule_presence_counts(self, hunt_id: str,
                             keys: set[tuple[str, str]]) -> dict[tuple[str, str], int]:
        """Count all distinct rules at selected coverage cells without loading their rows."""
        if not keys:
            return {}
        out: dict[tuple[str, str], int] = {}
        ordered = sorted(keys)
        with self.engine.connect() as connection:
            for offset in range(0, len(ordered), 250):
                batch = ordered[offset:offset + 250]
                query = (select(
                    t.rule_run.c.target, t.rule_run.c.partition,
                    func.count(t.rule_run.c.rule_id.distinct()),
                ).where(
                    t.rule_run.c.hunt_id == hunt_id,
                    tuple_(t.rule_run.c.target, t.rule_run.c.partition).in_(batch),
                ).group_by(t.rule_run.c.target, t.rule_run.c.partition))
                out.update({(str(target), str(partition)): int(count)
                            for target, partition, count in connection.execute(query)})
        return out

    def rule_cell_fingerprint(self, hunt_id: str) -> str:
        query = (select(
            t.rule_run.c.id, t.rule_run.c.rule_id, t.rule_run.c.rule_version,
            t.rule_run.c.target, t.rule_run.c.partition, t.rule_run.c.state,
            t.rule_run.c.matched, t.rule_run.c.evaluated, t.rule_run.c.detail,
        ).where(t.rule_run.c.hunt_id == hunt_id).order_by(t.rule_run.c.id))
        fingerprint = hashlib.sha256()
        with self.engine.connect() as connection:
            for row in connection.execution_options(yield_per=500).execute(query).mappings():
                fingerprint.update(json.dumps(dict(row), sort_keys=True, default=str,
                                              separators=(",", ":")).encode())
                fingerprint.update(b"\n")
        return fingerprint.hexdigest()

    def lane_counts(self, hunt_id: str, *, provenance: str | None = "deterministic") -> dict[str, int]:
        query = select(t.candidate.c.lane, func.count()).where(t.candidate.c.hunt_id == hunt_id)
        if provenance is not None:
            query = query.where(t.candidate.c.provenance == provenance)
        with self.engine.connect() as c:
            rows = c.execute(query.group_by(t.candidate.c.lane))
            return {lane: n for lane, n in rows}

    def audit(self, actor: str, action: str, hunt_id: str | None = None, detail: dict | None = None,
              *, owner_token: str | None = None):
        with write_txn(self.engine) as c:
            if hunt_id is not None:
                self._fence_lease(c, hunt_id, owner_token)
            c.execute(t.audit_event.insert().values(at=utcnow(), actor=actor, action=action, hunt_id=hunt_id,
                                                    detail=detail or {}))

    # ---- analyst controls: stop requests, budget extensions, the worker process -------------------------------
    def _live_leases(self, c, hunt_id: str, now: datetime) -> tuple[dict, dict | None, bool, bool]:
        hunt = c.execute(select(t.hunt).where(t.hunt.c.id == hunt_id)).mappings().first()
        if hunt is None:
            raise KeyError(hunt_id)
        run = c.execute(select(t.agent_run).where(t.agent_run.c.hunt_id == hunt_id)).mappings().first()
        hunt_live = (hunt["execution_state"] == "running" and _stored_utc(hunt["lease_until"]) is not None
                     and _stored_utc(hunt["lease_until"]) > now)
        agent_live = (run is not None and run["state"] in ("pending", "running")
                      and _stored_utc(run["lease_until"]) is not None and _stored_utc(run["lease_until"]) > now)
        return dict(hunt), (dict(run) if run is not None else None), hunt_live, agent_live

    def run_liveness(self, hunt_id: str, *, now: datetime | None = None) -> dict:
        """Whether the hunt's detection run and its agent phase hold live leases."""
        with self.engine.connect() as c:
            _, _, hunt_live, agent_live = self._live_leases(c, hunt_id, now or utcnow())
        return {"hunt": hunt_live, "agent": agent_live}

    def request_hunt_stop(self, hunt_id: str, scope: str, actor: str, *, now: datetime | None = None) -> dict:
        """Record an analyst's stop request for a running hunt (scope "hunt") or its AI agent (scope "agent"). A request
        already open for the same or a wider scope is returned as it is. Raises ValueError when nothing runs."""
        if scope not in ("hunt", "agent"):
            raise ValueError(f"unknown stop scope {scope!r}")
        now = now or utcnow()
        with write_txn(self.engine) as c:
            c.execute(t.hunt.update().where(t.hunt.c.id == hunt_id).values(id=t.hunt.c.id))
            hunt, run, hunt_live, agent_live = self._live_leases(c, hunt_id, now)
            agent_wanted = bool(((hunt["manifest"] or {}).get("ai_agent") or {}).get("requested"))
            if scope == "hunt" and not (hunt_live or agent_live):
                raise ValueError(f"hunt {hunt_id} is not running ({hunt['execution_state']})")
            if scope == "agent" and not (agent_live or (hunt_live and agent_wanted)):
                raise ValueError(f"hunt {hunt_id} has no AI agent running or still to run")
            open_rows = c.execute(select(t.hunt_stop_request).where(
                t.hunt_stop_request.c.hunt_id == hunt_id, t.hunt_stop_request.c.state == "requested",
            ).order_by(t.hunt_stop_request.c.id.desc())).mappings().all()
            for row in open_rows:
                if row["scope"] == "hunt" or row["scope"] == scope:
                    return {**_with_utc(row, ("requested_at", "honored_at", "closed_at")), "existing": True}
            row_id = c.execute(t.hunt_stop_request.insert().values(
                hunt_id=hunt_id, scope=scope, requested_by=actor, requested_at=now, state="requested",
                detail={"hunt_state": hunt["execution_state"], "agent_state": (run or {}).get("state")},
            )).inserted_primary_key[0]
            c.execute(t.audit_event.insert().values(at=now, actor=actor, action="hunt.stop_requested",
                                                    hunt_id=hunt_id, detail={"scope": scope, "request": row_id}))
            row = c.execute(select(t.hunt_stop_request).where(t.hunt_stop_request.c.id == row_id)).mappings().one()
            return {**_with_utc(row, ("requested_at", "honored_at", "closed_at")), "existing": False}

    def active_stop(self, hunt_id: str, scopes: tuple[str, ...] = ("hunt", "agent")) -> dict | None:
        """The open stop request a run must honour (requested, or honoured and not yet cleared by a resume), of one of
        `scopes`; None when there is none. One indexed lookup."""
        with self.engine.connect() as c:
            row = c.execute(select(t.hunt_stop_request).where(
                t.hunt_stop_request.c.hunt_id == hunt_id,
                t.hunt_stop_request.c.state.in_(("requested", "honored")),
                t.hunt_stop_request.c.scope.in_(scopes),
            ).order_by(t.hunt_stop_request.c.id.desc()).limit(1)).mappings().first()
        return _with_utc(row, ("requested_at", "honored_at", "closed_at")) if row is not None else None

    def latest_stop(self, hunt_id: str) -> dict | None:
        """The hunt's latest stop request in any state, for the stopped-by banner."""
        with self.engine.connect() as c:
            row = c.execute(select(t.hunt_stop_request).where(t.hunt_stop_request.c.hunt_id == hunt_id)
                            .order_by(t.hunt_stop_request.c.id.desc()).limit(1)).mappings().first()
        return _with_utc(row, ("requested_at", "honored_at", "closed_at")) if row is not None else None

    def honor_stop(self, request_id: int, where: str, *, now: datetime | None = None) -> None:
        """The run stopped for this request at `where` (a stage name)."""
        now = now or utcnow()
        with write_txn(self.engine) as c:
            row = c.execute(select(t.hunt_stop_request).where(t.hunt_stop_request.c.id == request_id)).mappings().first()
            if row is None or row["state"] not in ("requested", "honored"):
                return
            detail = {**(row["detail"] or {}), "honored_in": list(dict.fromkeys([
                *((row["detail"] or {}).get("honored_in") or []), where]))[:10]}
            c.execute(t.hunt_stop_request.update().where(t.hunt_stop_request.c.id == request_id).values(
                state="honored", honored_at=row["honored_at"] or now, detail=detail))
            c.execute(t.audit_event.insert().values(at=now, actor=row["requested_by"], action="hunt.stop_honored",
                                                    hunt_id=row["hunt_id"], detail={"request": request_id,
                                                                                    "scope": row["scope"],
                                                                                    "where": where}))

    def clear_stops(self, hunt_id: str, actor: str, *, scopes: tuple[str, ...] = ("hunt", "agent"),
                    up_to_id: int | None = None, now: datetime | None = None) -> int:
        """A resume or continuation clears the hunt's open stop requests: the analyst asked it to run again. With
        `up_to_id` (the latest request id read before the resume claimed the hunt) only requests made before the
        claim are cleared: one made after it is for the resumed run."""
        now = now or utcnow()
        with write_txn(self.engine) as c:
            conditions = [t.hunt_stop_request.c.hunt_id == hunt_id,
                          t.hunt_stop_request.c.state.in_(("requested", "honored", "forced")),
                          t.hunt_stop_request.c.scope.in_(scopes)]
            if up_to_id is not None:
                conditions.append(t.hunt_stop_request.c.id <= up_to_id)
            cleared = c.execute(t.hunt_stop_request.update().where(*conditions).values(
                state="cleared", closed_at=now, closed_by=actor)).rowcount or 0
            if cleared:
                c.execute(t.audit_event.insert().values(at=now, actor=actor, action="hunt.stop_cleared",
                                                        hunt_id=hunt_id, detail={"requests": cleared}))
            return cleared

    def honor_open_stops(self, hunt_id: str, where: str, *, now: datetime | None = None) -> int:
        """Every open request of the hunt, of either scope, is honoured by a stop that ends the whole run (an agent
        stop is satisfied too: the agent will not run)."""
        now = now or utcnow()
        with write_txn(self.engine) as c:
            rows = c.execute(select(t.hunt_stop_request).where(
                t.hunt_stop_request.c.hunt_id == hunt_id, t.hunt_stop_request.c.state == "requested",
            )).mappings().all()
            for row in rows:
                detail = {**(row["detail"] or {}), "honored_in": [where]}
                c.execute(t.hunt_stop_request.update().where(t.hunt_stop_request.c.id == row["id"]).values(
                    state="honored", honored_at=now, detail=detail))
                c.execute(t.audit_event.insert().values(at=now, actor=row["requested_by"], action="hunt.stop_honored",
                                                        hunt_id=hunt_id, detail={"request": row["id"],
                                                                                 "scope": row["scope"],
                                                                                 "where": where}))
            return len(rows)

    def mark_stops_unapplied(self, hunt_id: str, scopes: tuple[str, ...] = ("hunt", "agent"), *,
                             now: datetime | None = None) -> int:
        """Requests the run never reached a safe point for, because it ended first."""
        now = now or utcnow()
        with write_txn(self.engine) as c:
            return c.execute(t.hunt_stop_request.update().where(
                t.hunt_stop_request.c.hunt_id == hunt_id, t.hunt_stop_request.c.state == "requested",
                t.hunt_stop_request.c.scope.in_(scopes),
            ).values(state="unapplied", closed_at=now, closed_by=SYSTEM_ACTOR)).rowcount or 0

    def record_hunt_process(self, hunt_id: str, *, pid: int, start_marker: str, host: str, command: str,
                            pgid: int | None = None) -> None:
        """`pgid`: the process group the worker leads (its children, TShark among them, are in it), else None."""
        with write_txn(self.engine) as c:
            values = {"pid": pid, "pgid": pgid, "start_marker": start_marker, "host": host, "command": command[:200],
                      "recorded_at": utcnow(), "ended_at": None}
            c.execute(insert(t.hunt_process).values(hunt_id=hunt_id, **values).on_conflict_do_update(
                index_elements=["hunt_id"], set_=values))

    def end_hunt_process(self, hunt_id: str, pid: int, start_marker: str) -> None:
        with write_txn(self.engine) as c:
            c.execute(t.hunt_process.update().where(
                t.hunt_process.c.hunt_id == hunt_id, t.hunt_process.c.pid == pid,
                t.hunt_process.c.start_marker == start_marker, t.hunt_process.c.ended_at.is_(None),
            ).values(ended_at=utcnow()))

    def hunt_process(self, hunt_id: str) -> dict | None:
        with self.engine.connect() as c:
            row = c.execute(select(t.hunt_process).where(t.hunt_process.c.hunt_id == hunt_id)).mappings().first()
        return _with_utc(row, ("recorded_at", "ended_at")) if row is not None else None

    def end_force_stopped(self, hunt_id: str, *, request_id: int, actor: str, hunt_owner: str | None,
                          agent_owner: str | None, pid: int, start_marker: str,
                          now: datetime | None = None) -> dict:
        """After a force stop ended the hunt's worker, leave the hunt resumable: in one transaction, provided the leases
        are still the dead worker's, a running hunt ends `partial` (a sweep that had not finished gets a summary that
        says it was stopped, so a resume runs it again) and an agent phase that was running ends `partial` with an
        `interrupted` reason. Returns what changed."""
        now = now or utcnow()
        reason = f"interrupted: force-stopped by {actor} at {now.isoformat()}"
        changed: dict[str, Any] = {}
        with write_txn(self.engine) as c:
            c.execute(t.hunt.update().where(t.hunt.c.id == hunt_id).values(id=t.hunt.c.id))
            # under the write lock: the worker the force stop ended is still the recorded one, and the request is still
            # open (a resume that started meanwhile records a new worker and clears the request)
            process = c.execute(select(t.hunt_process).where(t.hunt_process.c.hunt_id == hunt_id)).mappings().first()
            if process is None or process["pid"] != pid or process["start_marker"] != start_marker:
                raise ValueError("another worker took over the hunt meanwhile; it is left as it is")
            request = c.execute(select(t.hunt_stop_request.c.state).where(
                t.hunt_stop_request.c.id == request_id)).scalar()
            if request not in ("requested", "honored"):
                raise ValueError("the stop request was cleared meanwhile (the hunt was resumed); it is left as it is")
            hunt, run, _, _ = self._live_leases(c, hunt_id, now)
            if hunt["execution_state"] == "running" and hunt["lease_owner"] == hunt_owner:
                summary = c.execute(select(t.audit_event.c.detail).where(
                    t.audit_event.c.hunt_id == hunt_id, t.audit_event.c.action == "hunt.sweep_summary",
                ).order_by(t.audit_event.c.id.desc()).limit(1)).scalar()
                summary = summary if isinstance(summary, dict) else {}
                if not summary.get("finished"):
                    c.execute(t.audit_event.insert().values(
                        at=now, actor=SYSTEM_ACTOR, action="hunt.sweep_summary", hunt_id=hunt_id,
                        detail={"finished": False, "complete": False, "partial_reasons": [reason],
                                "stats": summary.get("stats") or {},
                                "stopped": {"by": actor, "at": now.isoformat(), "force": True,
                                            "request": request_id},
                                "error": "the sweep was force-stopped before it finished"}))
                c.execute(t.hunt.update().where(t.hunt.c.id == hunt_id).values(
                    execution_state="partial", ended_at=now, lease_until=None, lease_owner=None,
                    stop_reason=reason))
                self._narrow_unfinished_windows(c, hunt_id, "partial")
                c.execute(t.audit_event.insert().values(at=now, actor=actor, action="hunt.partial", hunt_id=hunt_id,
                                                        detail={"stop_reason": reason}))
                changed["hunt"] = "partial"
            if run is not None and run["state"] in ("pending", "running") and run["lease_owner"] == agent_owner:
                c.execute(t.agent_run.update().where(t.agent_run.c.hunt_id == hunt_id).values(
                    state="partial", reason=reason, ended_at=now, lease_owner=None, lease_until=None,
                    updated_at=now))
                changed["agent"] = "partial"
            c.execute(t.hunt_stop_request.update().where(
                t.hunt_stop_request.c.id == request_id, t.hunt_stop_request.c.state.in_(("requested", "honored")),
            ).values(state="forced", honored_at=now, detail={"forced_by": actor, "changed": changed}))
            c.execute(t.hunt_process.update().where(t.hunt_process.c.hunt_id == hunt_id).values(ended_at=now))
            c.execute(t.audit_event.insert().values(at=now, actor=actor, action="hunt.force_stopped",
                                                    hunt_id=hunt_id, detail={"request": request_id, **changed}))
        return changed

    def add_budget_extension(self, hunt_id: str, *, added_by: str, role: str, amounts: dict, profile: str | None,
                             above_ceiling: list[str], max_extensions: int, check=None,
                             now: datetime | None = None) -> dict:
        """Record one extension. `check(existing)` runs under the write lock with the hunt's extensions as they are
        then, and returns the (amounts, above_ceiling) to record or raises ValueError: two extensions made at once are
        checked against each other, never each against the limits without the other."""
        now = now or utcnow()
        with write_txn(self.engine) as c:
            c.execute(t.hunt.update().where(t.hunt.c.id == hunt_id).values(id=t.hunt.c.id))
            if c.execute(select(t.hunt.c.id).where(t.hunt.c.id == hunt_id)).scalar() is None:
                raise KeyError(hunt_id)
            existing = [_with_utc(row, ("added_at",)) for row in c.execute(select(t.hunt_budget_extension).where(
                t.hunt_budget_extension.c.hunt_id == hunt_id).order_by(t.hunt_budget_extension.c.id)).mappings()]
            if check is not None:
                amounts, above_ceiling = check(existing)
            count = len(existing)
            if count >= max_extensions:
                raise ValueError(f"hunt {hunt_id} already has {count} budget extensions, the most one hunt keeps; "
                                 "add a larger amount in one extension")
            row_id = c.execute(t.hunt_budget_extension.insert().values(
                hunt_id=hunt_id, added_by=added_by, role=role, added_at=now, profile=profile, amounts=amounts,
                above_ceiling=above_ceiling)).inserted_primary_key[0]
            c.execute(t.audit_event.insert().values(at=now, actor=added_by, action="hunt.agent_budget_extended",
                                                    hunt_id=hunt_id, detail={"extension": row_id, "role": role,
                                                                             "profile": profile, "amounts": amounts,
                                                                             "above_ceiling": above_ceiling}))
            row = c.execute(select(t.hunt_budget_extension).where(
                t.hunt_budget_extension.c.id == row_id)).mappings().one()
            return _with_utc(row, ("added_at",))

    def agent_budget_extensions(self, hunt_id: str) -> list[dict]:
        with self.engine.connect() as c:
            rows = c.execute(select(t.hunt_budget_extension).where(t.hunt_budget_extension.c.hunt_id == hunt_id)
                             .order_by(t.hunt_budget_extension.c.id)).mappings().all()
        return [_with_utc(row, ("added_at",)) for row in rows]

    def latest_budget_extension_at(self, hunt_id: str) -> datetime | None:
        with self.engine.connect() as c:
            return _stored_utc(c.execute(select(func.max(t.hunt_budget_extension.c.added_at)).where(
                t.hunt_budget_extension.c.hunt_id == hunt_id)).scalar())

    def create_budget_grant(self, *, created_by: str, role: str, choice: dict, max_age_seconds: int,
                            now: datetime | None = None) -> str:
        """Store a checked budget choice for the hunt process the web starts; grants older than `max_age_seconds`
        (never read: their process failed to start) are removed at the same time."""
        now = now or utcnow()
        grant_id = uuid.uuid4().hex
        with write_txn(self.engine) as c:
            c.execute(t.agent_budget_grant.delete().where(
                t.agent_budget_grant.c.created_at < now - timedelta(seconds=max_age_seconds)))
            c.execute(t.agent_budget_grant.insert().values(id=grant_id, created_at=now, created_by=created_by,
                                                           role=role, choice=choice))
        return grant_id

    def consume_budget_grant(self, grant_id: str, *, max_age_seconds: int, now: datetime | None = None) -> dict | None:
        """Read and delete one grant; None when it does not exist or is older than `max_age_seconds`."""
        now = now or utcnow()
        with write_txn(self.engine) as c:
            row = c.execute(select(t.agent_budget_grant).where(t.agent_budget_grant.c.id == grant_id)).mappings().first()
            if row is None:
                return None
            c.execute(t.agent_budget_grant.delete().where(t.agent_budget_grant.c.id == grant_id))
            if _stored_utc(row["created_at"]) < now - timedelta(seconds=max_age_seconds):
                return None
            return dict(row)
