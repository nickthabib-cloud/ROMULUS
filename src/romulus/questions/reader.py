"""The engine's only way to the cluster: guarded, accounted, one request at a time.

Every body passes the request guard first. A refused request (HTTP 400) makes the asking question not askable; a
timeout, a partial response, a shard failure, an inexact total or any other error makes it unresolved, never zero.
Each request is counted against the question that sent it.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import UTC, datetime

from romulus.errors import SourceError
from romulus.questions import budget, guard
from romulus.questions.entries import Counters
from romulus.sources.compile import epoch_ms_ceiling, numeric_milliseconds
from romulus.sources.compile import time_unit as contract_time_unit
from romulus.sources.models import CompiledQuery


class NotAskable(Exception):
    """The cluster refused the question's form on this source."""


class Unresolved(Exception):
    """The question's answer is unknown: a timeout, partial response, error or a cap."""


@dataclass
class Acct:
    """Cost of one question on one source, counted as it runs."""
    requests: int = 0
    rows_read: int = 0
    records_fetched: int = 0
    stream_records: int = 0
    started: float = 0.0

    def __post_init__(self):
        self.started = time.perf_counter()

    def counters(self) -> Counters:
        return Counters(self.requests, self.rows_read, self.records_fetched, self.stream_records,
                        round((time.perf_counter() - self.started) * 1000))


def AND(*qs, not_=None) -> dict:
    b: dict = {"filter": [q for q in qs if q is not None]}
    if not_:
        b["must_not"] = list(not_)
    return {"bool": b}


def OR(*qs) -> dict:
    return {"bool": {"should": list(qs), "minimum_should_match": 1}}


def row_query(keys, values) -> dict:
    """One stack row as a conjunction; a null key value means the field is absent."""
    filt, absent = [], []
    for f, v in zip(keys, values):
        if v is None:
            absent.append({"exists": {"field": f}})
        else:
            filt.append({"term": {f: v}})
    b: dict = {"filter": filt}
    if absent:
        b["must_not"] = absent
    return {"bool": b}


def window_clause(contract, start: datetime, end: datetime) -> dict:
    """[start, end) on the source's time field, in the form its mapping takes (as the source compiler writes it)."""
    tf = contract.time_field
    if contract.zeek_sensor:
        return {"range": {tf: {"gte": start.timestamp(), "lt": end.timestamp()}}}
    if numeric_milliseconds(contract):
        return {"range": {tf: {"gte": epoch_ms_ceiling(start), "lt": epoch_ms_ceiling(end)}}}
    return {"range": {tf: {"gte": start.astimezone(UTC).isoformat(), "lt": end.astimezone(UTC).isoformat(),
                           "format": "strict_date_optional_time"}}}


def date_format(contract) -> dict:
    """The format a min/max aggregation names on a date-mapped time field (none on a numeric one)."""
    if contract.zeek_sensor or numeric_milliseconds(contract):
        return {}
    spec = contract.fields.get(contract.time_field)
    if spec is not None and spec.type not in ("date", "date_nanos"):
        return {}
    return {"format": "strict_date_optional_time_nanos" if spec is not None and spec.type == "date_nanos"
            else "strict_date_optional_time"}


def parse_time(value, contract) -> datetime | None:
    """A time value from a record or an aggregation, in the source's own representation."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, list):
        return parse_time(value[0], contract) if value else None
    try:
        if isinstance(value, (int, float)):
            if contract.zeek_sensor:
                return datetime.fromtimestamp(float(value), UTC)
            seconds = float(value) / 1000 if abs(float(value)) > 1e11 else float(value)
            return datetime.fromtimestamp(seconds, UTC)
        if isinstance(value, str):
            text = value.strip()
            if text.replace(".", "", 1).isdigit():
                return parse_time(float(text), contract)
            if text.endswith("Z"):
                text = text[:-1] + "+00:00"
            head, sep, rest = text.partition(".")
            if sep:
                digits = "".join(ch for ch in rest if ch.isdigit())
                zone = rest[len(digits):]
                text = f"{head}.{digits[:6]}{zone}"
            moment = datetime.fromisoformat(text)
            return moment if moment.tzinfo else moment.replace(tzinfo=UTC)
    except (ValueError, OverflowError, OSError):
        return None
    return None


def agg_time(agg: dict | None, contract) -> datetime | None:
    """A min/max aggregation's value as a time."""
    if not isinstance(agg, dict):
        return None
    if isinstance(agg.get("value_as_string"), str):
        moment = parse_time(agg["value_as_string"], contract)
        if moment is not None:
            return moment
    value = agg.get("value")
    if value is None:
        return None
    if contract.zeek_sensor:
        return parse_time(float(value), contract)
    try:
        return datetime.fromtimestamp(float(value) / 1000, UTC)
    except (ValueError, OverflowError, OSError):
        return None


class Reader:
    """Guarded reads for one hunt run. `client` is the source client (sources.es.ElasticClient or a test fake)."""

    def __init__(self, client, hunt_budget: budget.HuntBudget):
        self.client = client
        self.budget = hunt_budget
        self.flavor = getattr(client, "flavor", "elasticsearch")
        self.requests = 0
        self.protected = guard.protected_patterns(getattr(client, "settings", None))

    # ---- size-0 searches -----------------------------------------------------------------------------------------
    def search(self, acct: Acct | None, target: str, query: dict, aggs: dict | None = None) -> dict:
        guard.check_target(target, self.protected)
        body = {"size": 0, "track_total_hits": True, "timeout": budget.TIMEOUT, "query": query}
        if aggs:
            body["aggs"] = aggs
        guard.check_search_body(body)
        self.requests += 1
        if acct is not None:
            acct.requests += 1
        try:
            r = self.client.search(target, body)
        except SourceError as e:
            if getattr(e, "status", None) == 400:
                raise NotAskable("the cluster refused the query form (400)") from None
            status = getattr(e, "status", None)
            raise Unresolved(f"request failed ({'HTTP ' + str(status) if status else 'no answer'})") from None
        self._problems(r)
        return r

    @staticmethod
    def _problems(r: dict) -> None:
        if not isinstance(r, dict):
            raise Unresolved("unreadable response")
        if r.get("timed_out"):
            raise Unresolved("timed out")
        if (r.get("_shards") or {}).get("failed"):
            raise Unresolved("shard failure")
        if r.get("terminated_early"):
            raise Unresolved("terminated early")
        total = (r.get("hits") or {}).get("total")
        if not isinstance(total, dict) or not isinstance(total.get("value"), int):
            raise Unresolved("no exact total")
        if total.get("relation", "eq") != "eq":
            raise Unresolved("total is a lower bound")

    def count(self, acct: Acct | None, target: str, query: dict) -> int:
        return self.search(acct, target, query)["hits"]["total"]["value"]

    def composite(self, acct: Acct | None, target: str, query: dict, keys, size: int,
                  measure: tuple[str, str | None] | None = None, after: dict | None = None,
                  sources: list | None = None) -> tuple[list[tuple[tuple, int, float | int | None]], dict | None]:
        """One composite page: rows (key values, doc_count, measure value) and the after key (None at the end)."""
        srcs = sources or [{f"k{i}": {"terms": {"field": f, "missing_bucket": True}}} for i, f in enumerate(keys)]
        agg: dict = {"composite": {"size": size, "sources": srcs}}
        if after:
            agg["composite"]["after"] = after
        mt, mf = measure or ("count", None)
        if mt == "distinct":
            agg["aggs"] = {"m": {"cardinality": {"field": mf, "precision_threshold": budget.DISTINCT_PRECISION}}}
        elif mt == "sum":
            agg["aggs"] = {"m": {"sum": {"field": mf}}}
        r = self.search(acct, target, query, {"c": agg})
        body = (r.get("aggregations") or {}).get("c")
        if not isinstance(body, dict) or not isinstance(body.get("buckets"), list):
            raise Unresolved("aggregation missing from the response")
        names = [next(iter(s)) for s in srcs]
        rows = []
        for b in body["buckets"]:
            m = None
            if mt != "count":
                m = (b.get("m") or {}).get("value")
                m = 0 if m is None else m
            rows.append((tuple(b["key"].get(n) for n in names), int(b["doc_count"]), m))
        if acct is not None:
            acct.rows_read += len(rows)
        self.budget.rows += len(rows)
        nxt = body.get("after_key") if len(rows) >= size else None
        return rows, nxt

    # ---- record fetch --------------------------------------------------------------------------------------------
    def fetch(self, acct: Acct | None, contract, target: str, query: dict, limit: int,
              fields: list[str] | None = None, stream: bool = False) -> tuple[list[dict], int | None]:
        """Records of `query` in time order, up to `limit`: [{_index, _id, _source}], and the exact total."""
        if limit <= 0:
            return [], None
        guard.check_target(target, self.protected)
        tf = contract.time_field
        time_sort: dict = {"order": "asc"}
        if self.flavor != "opensearch" and not contract.zeek_sensor and not numeric_milliseconds(contract):
            time_sort["format"] = "strict_date_optional_time_nanos"
        source = sorted(set(fields))[:guard.MAX_SOURCE_FIELDS] if fields else False
        body = {"query": query, "sort": [{tf: time_sort}, {"_shard_doc": "asc"}], "_source": source,
                "timeout": budget.TIMEOUT}
        guard.check_fetch_body(body, tf)
        compiled = CompiledQuery(backend=self.flavor, target=target, body=body, fingerprint="questions",
                                 time_unit=contract_time_unit(contract))
        hits: list[dict] = []
        total = None
        pages = 0
        pager = self.client.iterate(compiled, max_records=limit, page_size=min(budget.STREAM_PAGE, limit))
        try:
            for page, meta in pager:
                pages += 1
                if meta.get("problems"):
                    raise Unresolved("partial page: " + ", ".join(str(p) for p in meta["problems"])[:120])
                if meta.get("total_relation") not in (None, "eq"):
                    raise Unresolved("total is a lower bound")
                if total is None:
                    total = meta.get("total")
                for h in page:
                    if len(hits) >= limit:
                        break
                    if guard.is_protected(h.get("_index", ""), self.protected):
                        raise guard.GuardError("a record came from a protected index")
                    hits.append({"_index": h.get("_index"), "_id": h.get("_id"), "_source": h.get("_source") or {}})
                if len(hits) >= limit:
                    break
        except SourceError as e:
            if getattr(e, "status", None) == 400:
                raise NotAskable("the cluster refused the fetch (400)") from None
            raise Unresolved("fetch failed") from None
        finally:
            pager.close()          # releases the point in time when the fetch stops before the source's end
            # a page and the opening and release of its point in time
            n = pages + 2
            self.requests += n
            if acct is not None:
                acct.requests += n
        if acct is not None:
            if stream:
                acct.stream_records += len(hits)
            else:
                acct.records_fetched += len(hits)
        if stream:
            self.budget.stream += len(hits)
        else:
            self.budget.fetched += len(hits)
        return hits, total
