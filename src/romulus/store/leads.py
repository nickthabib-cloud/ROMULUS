"""The lead board's store: question runs, list entries with their rows and cited-record locators, and network views.

Writes are bounded: an entry carries at most its row limit, and locators are written a batch at a time from an
iterable that is never materialised. Reads are paged through indexes led by the hunt. With an owner token, every
write first proves (under the write lock) that the caller still holds the hunt's lease, so a worker that lost it
cannot keep writing.

Telemetry values (row keys, exemplar fields, query literals) are stored as data and never interpreted.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import asdict, is_dataclass
from datetime import UTC, datetime
from itertools import islice
from typing import Any

from sqlalchemy import Engine, delete, func, or_, select, tuple_
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.exc import IntegrityError

from romulus.store import schema as t
from romulus.store.db import write_txn

TABLES = (t.lead_locator, t.lead_row, t.lead_entry, t.question_run, t.view_result)
LOCATOR_BATCH = 1_000           # locators per write transaction
CLEAR_BATCH = 500               # rows removed per write transaction when a run starts again
RANK_BATCH = 1_000              # entries ranked per write transaction
COUNTER_FIELDS = ("requests", "rows_read", "records_fetched", "stream_records", "elapsed_ms")
# a lone UTF-16 surrogate (telemetry can carry one) cannot be stored as UTF-8 text or served: it is replaced
_SURROGATE = re.compile(r"[\ud800-\udfff]")


def text(value: Any) -> Any:
    """A text value as stored: lone surrogates replaced with U+FFFD (anything else unchanged)."""
    return _SURROGATE.sub("\N{REPLACEMENT CHARACTER}", value) if isinstance(value, str) else value


def utc(value: datetime | None) -> datetime | None:
    """A time as stored (UTC; SQLite keeps no zone) or read back (naive, meaning UTC)."""
    if value is None:
        return None
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def plain(value: Any) -> Any:
    """A JSON-safe copy: dataclasses as dicts, tuples as lists, times as ISO 8601 UTC text."""
    if is_dataclass(value) and not isinstance(value, type):
        value = asdict(value)
    if isinstance(value, datetime):
        return utc(value).isoformat().replace("+00:00", "Z")
    if isinstance(value, str):
        return text(value)
    if isinstance(value, dict):
        return {text(str(key)): plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [plain(item) for item in value]
    return value


def _fence(c, hunt_id: str, owner_token: str | None) -> None:
    if owner_token is not None:
        from romulus.store.repo import Repo
        Repo._fence_lease(c, hunt_id, owner_token)


class DuplicateKey(ValueError):
    """A record handed to the board under a key it already holds in this run. The board is emptied when a run
    starts, so a repeated key is a defect of whoever made the key: it is refused, never merged or overwritten."""


def _insert_once(c, table, values: dict, what: str, key: str) -> None:
    # the whole write transaction rolls back with the refusal: nothing of the repeated record is kept
    try:
        c.execute(table.insert().values(**values))
    except IntegrityError as exc:
        raise DuplicateKey(f"{what} {key!r} was already stored in this run; refused (no record is overwritten)") \
            from exc


def _row(row) -> dict:
    out = dict(row)
    for key in ("first_ts", "last_ts", "ts"):
        if key in out:
            out[key] = utc(out[key])
    return out


class LeadStore:
    """Repository functions for the question engine's tables (romulus.store.schema)."""

    def __init__(self, engine: Engine):
        self.engine = engine

    # ------------------------------------------------------------------------------------------------- writes
    def clear(self, hunt_id: str, *, owner_token: str | None = None, batch: int = CLEAR_BATCH,
              heartbeat=None) -> dict[str, int]:
        """Remove every question-engine row of the hunt (a run that starts again asks every question anew), in
        transactions of at most `batch` rows each; `heartbeat()` is called between transactions."""
        counts: dict[str, int] = {}
        for table in TABLES:
            key = list(table.primary_key.columns)
            while True:
                with write_txn(self.engine) as c:
                    _fence(c, hunt_id, owner_token)
                    picked = select(*key).where(table.c.hunt_id == hunt_id).limit(batch)
                    done = c.execute(delete(table).where(tuple_(*key).in_(picked))).rowcount or 0
                counts[table.name] = counts.get(table.name, 0) + done
                if heartbeat is not None:
                    heartbeat()
                if done < batch:
                    break
        return counts

    def save_question_run(self, hunt_id: str, run, seq: int, *, owner_token: str | None = None) -> None:
        counters = run.counters
        values = {
            "hunt_id": hunt_id, "question_id": text(run.question_id), "target": text(run.target), "seq": seq,
            "rule_ids": plain(list(run.rule_ids)), "family": text(run.family), "strong": bool(run.strong),
            "state": text(run.state), "n": run.n, "u": run.u, "reason": text(run.reason),
            "steps": plain(list(run.steps)),
            **{name: int(getattr(counters, name)) for name in COUNTER_FIELDS},
        }
        with write_txn(self.engine) as c:
            _fence(c, hunt_id, owner_token)
            _insert_once(c, t.question_run, values, "question run",
                         f"{values['question_id']} on {values['target']}")

    def save_entry(self, hunt_id: str, entry, *, seq: int, sort_key: str, hosts: int | None,
                   owner_token: str | None = None) -> None:
        """Store one entry with its rows. A key this run already stored is refused (`DuplicateKey`)."""
        values = {
            "hunt_id": hunt_id, "entry_key": text(entry.key), "seq": seq, "kind": text(entry.kind),
            "question_id": text(entry.question_id), "rule_ids": plain(list(entry.rule_ids)),
            "target": text(entry.target), "title": text(entry.title), "strong": bool(entry.strong),
            "lane": text(entry.lane), "severity": text(entry.severity),
            "n": int(entry.n), "n_cited": int(entry.n_cited), "complete": bool(entry.complete),
            "row_count": len(entry.rows), "rows_total": entry.rows_total, "hosts": hosts,
            "query": plain(entry.query), "first_ts": utc(entry.first_ts), "last_ts": utc(entry.last_ts),
            "entities": plain({str(kind): [str(v) for v in values]
                               for kind, values in (entry.entities or {}).items()}),
            "attack": plain(list(entry.attack)), "benign": plain(list(entry.benign)),
            "next_checks": plain(list(entry.next_checks)), "notes": plain(list(entry.notes)),
            "sort_key": text(sort_key), "rank": None,
        }
        rows = [{
            "hunt_id": hunt_id, "entry_key": text(entry.key), "ordinal": ordinal, "key": plain(row.key),
            "count": int(row.count), "measure": plain(row.measure), "hosts": plain([str(h) for h in row.hosts]),
            "hosts_total": row.hosts_total, "first_ts": utc(row.first_ts), "last_ts": utc(row.last_ts),
            "query": plain(row.query), "exemplars": plain(list(row.exemplars)),
        } for ordinal, row in enumerate(entry.rows)]
        with write_txn(self.engine) as c:
            _fence(c, hunt_id, owner_token)
            _insert_once(c, t.lead_entry, values, "lead entry", values["entry_key"])
            if rows:
                c.execute(t.lead_row.insert(), rows)

    def save_locators(self, hunt_id: str, entry_key: str, locators: Iterable, *, owner_token: str | None = None,
                      batch: int = LOCATOR_BATCH, on_batch=None) -> int:
        """Write an entry's locators, `batch` at a time, without holding more than one batch. A locator already
        stored is kept once. Returns how many were handed. `on_batch(size)` is called after each written batch."""
        iterator: Iterator = iter(locators)
        handed = 0
        while True:
            chunk = list(islice(iterator, batch))
            if not chunk:
                return handed
            rows = [{"hunt_id": hunt_id, "entry_key": text(entry_key), "doc_index": text(str(item.index)),
                     "doc_id": text(str(item.doc_id)), "ts": utc(item.ts)} for item in chunk]
            with write_txn(self.engine) as c:
                _fence(c, hunt_id, owner_token)
                c.execute(insert(t.lead_locator).on_conflict_do_nothing(), rows)
            handed += len(chunk)
            if on_batch is not None:
                on_batch(len(chunk))
            del chunk, rows

    def save_view(self, hunt_id: str, view, seq: int, *, owner_token: str | None = None) -> None:
        values = {"hunt_id": hunt_id, "view_id": text(view.view_id), "target": text(view.target), "seq": seq,
                  "title": text(view.title), "rows": plain(list(view.rows)), "rows_total": view.rows_total,
                  "partial": bool(view.partial), "query": plain(view.query)}
        with write_txn(self.engine) as c:
            _fence(c, hunt_id, owner_token)
            _insert_once(c, t.view_result, values, "network view", f"{values['view_id']} on {values['target']}")

    def assign_ranks(self, hunt_id: str, *, owner_token: str | None = None, batch: int = RANK_BATCH,
                     heartbeat=None) -> int:
        """Number the hunt's entries 1, 2, ... in sort-key order, `batch` entries per transaction (an ordered keyset
        read through the sort index); `heartbeat()` is called between transactions. Returns how many were ranked."""
        e = t.lead_entry
        position, after = 0, None
        while True:
            with write_txn(self.engine) as c:
                _fence(c, hunt_id, owner_token)
                query = select(e.c.entry_key, e.c.sort_key).where(e.c.hunt_id == hunt_id)
                if after is not None:
                    query = query.where(e.c.sort_key > after)
                keys = c.execute(query.order_by(e.c.sort_key).limit(batch)).all()
                for entry_key, _sort in keys:
                    position += 1
                    c.execute(e.update().where(e.c.hunt_id == hunt_id, e.c.entry_key == entry_key)
                              .values(rank=position))
            if heartbeat is not None:
                heartbeat()
            if len(keys) < batch:
                return position
            after = keys[-1].sort_key

    # -------------------------------------------------------------------------------------------------- reads
    def entries(self, hunt_id: str, *, limit: int = 50) -> list[dict]:
        """The first `limit` entries in board order (sort key: the rank order, also before ranks are assigned)."""
        e = t.lead_entry
        with self.engine.connect() as c:
            return [_row(row) for row in c.execute(select(e).where(e.c.hunt_id == hunt_id)
                                                   .order_by(e.c.sort_key).limit(limit)).mappings()]

    @staticmethod
    def _in_tier(tier: int):
        # the sort key leads with the two-digit rank tier, so one tier is one range of the sort index
        e = t.lead_entry
        return e.c.sort_key >= f"{tier:02d}|", e.c.sort_key < f"{tier + 1:02d}|"

    def tier_entries(self, hunt_id: str, tier: int, *, limit: int = 50) -> list[dict]:
        """The first `limit` entries of one rank tier, in board order: a bounded range read through the sort
        index, whatever number of entries rank above the tier."""
        e = t.lead_entry
        with self.engine.connect() as c:
            return [_row(row) for row in c.execute(select(e).where(e.c.hunt_id == hunt_id, *self._in_tier(tier))
                                                   .order_by(e.c.sort_key).limit(limit)).mappings()]

    def tier_count(self, hunt_id: str, tier: int) -> int:
        """Entries in one rank tier."""
        e = t.lead_entry
        with self.engine.connect() as c:
            return int(c.execute(select(func.count()).select_from(e).where(
                e.c.hunt_id == hunt_id, *self._in_tier(tier))).scalar_one())

    def ranked(self, hunt_id: str) -> bool:
        """Whether every entry of the board has its rank (the run finished ranking them). A board with any entry
        still unranked (a run writing, or ranking stopped part way) is paged in arrival order, so no entry hides."""
        e = t.lead_entry
        with self.engine.connect() as c:
            if c.execute(select(e.c.seq).where(e.c.hunt_id == hunt_id).limit(1)).first() is None:
                return False
            return c.execute(select(e.c.seq).where(e.c.hunt_id == hunt_id, e.c.rank.is_(None))
                             .limit(1)).first() is None

    def entry_page(self, hunt_id: str, *, after: int = 0, limit: int = 50) -> tuple[list[dict], bool]:
        """A page of entries after position `after`, and whether they are ranked: by rank once the board is ranked,
        else (a run still writing) in the order they arrived. The cursor is an integer, whatever the keys hold."""
        e = t.lead_entry
        ranked = self.ranked(hunt_id)
        column = e.c.rank if ranked else e.c.seq
        floor = after if ranked else after - 1          # seq starts at 0, a position at 1
        with self.engine.connect() as c:
            rows = [_row(row) for row in c.execute(select(e).where(e.c.hunt_id == hunt_id, column > floor)
                                                   .order_by(column).limit(limit)).mappings()]
        for row in rows:
            row["position"] = row["rank"] if ranked else row["seq"] + 1
        return rows, ranked

    def entry(self, hunt_id: str, *, rank: int | None = None, seq: int | None = None,
              entry_key: str | None = None) -> dict | None:
        """One entry of the hunt: by rank, by the order it arrived in (`seq`, from 0; set when the entry is stored,
        so it finds an entry of a board that was never ranked), or by key. One indexed read."""
        e = t.lead_entry
        if rank is not None:
            condition = e.c.rank == rank
        elif seq is not None:
            condition = e.c.seq == seq
        else:
            condition = e.c.entry_key == entry_key
        with self.engine.connect() as c:
            row = c.execute(select(e).where(e.c.hunt_id == hunt_id, condition)).mappings().first()
        return _row(row) if row is not None else None

    def rows(self, hunt_id: str, entry_key: str, *, limit: int | None = None) -> list[dict]:
        r = t.lead_row
        query = select(r).where(r.c.hunt_id == hunt_id, r.c.entry_key == entry_key).order_by(r.c.ordinal)
        if limit is not None:
            query = query.limit(limit)
        with self.engine.connect() as c:
            return [_row(row) for row in c.execute(query).mappings()]

    def rows_for(self, hunt_id: str, entry_keys: list[str], *, per_entry: int) -> dict[str, list[dict]]:
        """The first `per_entry` rows of each of a bounded list of entries."""
        r = t.lead_row
        out: dict[str, list[dict]] = {key: [] for key in entry_keys}
        with self.engine.connect() as c:
            for start in range(0, len(entry_keys), 200):
                chunk = entry_keys[start:start + 200]
                for row in c.execute(select(r).where(r.c.hunt_id == hunt_id, r.c.entry_key.in_(chunk),
                                                     r.c.ordinal < per_entry)).mappings():
                    out[row["entry_key"]].append(_row(row))
        for rows in out.values():
            rows.sort(key=lambda row: row["ordinal"])
        return out

    def locators(self, hunt_id: str, entry_key: str, *, after: tuple[str, str] | None = None,
                 limit: int = 100) -> list[dict]:
        """A page of an entry's locators in (index, document id) order; `after` is the previous page's last pair."""
        loc = t.lead_locator
        query = select(loc.c.doc_index, loc.c.doc_id, loc.c.ts).where(loc.c.hunt_id == hunt_id,
                                                                       loc.c.entry_key == entry_key)
        if after is not None:
            query = query.where(tuple_(loc.c.doc_index, loc.c.doc_id) > tuple_(*after))
        with self.engine.connect() as c:
            return [_row(row) for row in c.execute(
                query.order_by(loc.c.doc_index, loc.c.doc_id).limit(limit)).mappings()]

    def locator_count(self, hunt_id: str, entry_key: str | None = None) -> int:
        loc = t.lead_locator
        query = select(func.count()).select_from(loc).where(loc.c.hunt_id == hunt_id)
        if entry_key is not None:
            query = query.where(loc.c.entry_key == entry_key)
        with self.engine.connect() as c:
            return int(c.execute(query).scalar_one())

    def entry_counts(self, hunt_id: str) -> dict[str, int]:
        """Entries per kind."""
        e = t.lead_entry
        with self.engine.connect() as c:
            return {str(kind): int(n) for kind, n in c.execute(
                select(e.c.kind, func.count()).where(e.c.hunt_id == hunt_id).group_by(e.c.kind).order_by(e.c.kind))}

    @staticmethod
    def _undone(prefixes: tuple[str, ...]):
        q = t.question_run
        return or_(q.c.reason.is_(None), q.c.reason == "",
                   *(q.c.reason.startswith(prefix, autoescape=True) for prefix in prefixes))

    def not_asked_split(self, hunt_id: str, undone_prefixes: tuple[str, ...]) -> tuple[int, int]:
        """(not_asked runs left undone: reason missing or starting with one of `undone_prefixes`, the other
        not_asked runs)."""
        q = t.question_run
        base = select(func.count()).select_from(q).where(q.c.hunt_id == hunt_id, q.c.state == "not_asked")
        with self.engine.connect() as c:
            total = int(c.execute(base).scalar_one())
            undone = int(c.execute(base.where(self._undone(undone_prefixes))).scalar_one())
        return undone, total - undone

    def deferred_runs(self, hunt_id: str, undone_prefixes: tuple[str, ...], *, after_seq: int = -1,
                      limit: int = 1_000) -> list[dict]:
        """The not_asked runs that are not undone work (see `not_asked_split`), in recorded order."""
        q = t.question_run
        with self.engine.connect() as c:
            return [dict(row) for row in c.execute(
                select(q).where(q.c.hunt_id == hunt_id, q.c.state == "not_asked", q.c.seq > after_seq,
                                ~self._undone(undone_prefixes))
                .order_by(q.c.seq).limit(limit)).mappings()]

    def reason_count(self, hunt_id: str, state: str, prefix: str) -> int:
        """Question runs in `state` whose reason starts with `prefix`."""
        q = t.question_run
        with self.engine.connect() as c:
            return int(c.execute(select(func.count()).select_from(q).where(
                q.c.hunt_id == hunt_id, q.c.state == state,
                q.c.reason.startswith(prefix, autoescape=True))).scalar_one())

    def partial_view_count(self, hunt_id: str) -> int:
        v = t.view_result
        with self.engine.connect() as c:
            return int(c.execute(select(func.count()).select_from(v).where(
                v.c.hunt_id == hunt_id, v.c.partial.is_(True))).scalar_one())

    def question_runs(self, hunt_id: str, *, after_seq: int = -1, limit: int = 100,
                      states: tuple[str, ...] = ()) -> list[dict]:
        q = t.question_run
        query = select(q).where(q.c.hunt_id == hunt_id, q.c.seq > after_seq)
        if states:
            query = query.where(q.c.state.in_(states))
        with self.engine.connect() as c:
            return [dict(row) for row in c.execute(query.order_by(q.c.seq).limit(limit)).mappings()]

    def question_totals(self, hunt_id: str) -> dict:
        """Questions per state and per family, and the cost counters summed per target and per family."""
        q = t.question_run
        sums = [func.coalesce(func.sum(q.c[name]), 0) for name in COUNTER_FIELDS]
        with self.engine.connect() as c:
            states = {str(state): int(n) for state, n in c.execute(
                select(q.c.state, func.count()).where(q.c.hunt_id == hunt_id).group_by(q.c.state)
                .order_by(q.c.state))}
            families = {str(family): int(n) for family, n in c.execute(
                select(q.c.family, func.count()).where(q.c.hunt_id == hunt_id).group_by(q.c.family)
                .order_by(q.c.family))}
            total = c.execute(select(func.count(), *sums).where(q.c.hunt_id == hunt_id)).one()
            by_target = {str(row[0]): dict(zip(COUNTER_FIELDS, map(int, row[1:]), strict=True)) for row in c.execute(
                select(q.c.target, *sums).where(q.c.hunt_id == hunt_id).group_by(q.c.target).order_by(q.c.target))}
            by_family = {str(row[0]): dict(zip(COUNTER_FIELDS, map(int, row[1:]), strict=True)) for row in c.execute(
                select(q.c.family, *sums).where(q.c.hunt_id == hunt_id).group_by(q.c.family).order_by(q.c.family))}
        return {"questions": int(total[0]), "states": states, "families": families,
                "cost": dict(zip(COUNTER_FIELDS, map(int, total[1:]), strict=True)),
                "cost_by_target": by_target, "cost_by_family": by_family}

    def views(self, hunt_id: str, *, after_seq: int = -1, limit: int = 200) -> list[dict]:
        v = t.view_result
        with self.engine.connect() as c:
            return [dict(row) for row in c.execute(
                select(v).where(v.c.hunt_id == hunt_id, v.c.seq > after_seq).order_by(v.c.seq).limit(limit))
                .mappings()]

    def view_count(self, hunt_id: str) -> int:
        v = t.view_result
        with self.engine.connect() as c:
            return int(c.execute(select(func.count()).select_from(v).where(v.c.hunt_id == hunt_id)).scalar_one())
