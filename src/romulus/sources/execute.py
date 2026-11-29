"""Execute compiled intents against a source and produce complete-or-explicitly-partial outcomes."""
from __future__ import annotations

import hashlib
import time
from collections.abc import Callable
from datetime import UTC, datetime

from romulus.sources.compile import UnsupportedSelection, compile_es
from romulus.sources.es import ElasticClient, SourceBudgetExhausted, SourceError
from romulus.sources.models import Completeness, SearchIntent, SearchOutcome
from romulus.sources.profile import FieldContract

MAX_COMPOSITE_PAGES = 500
_HIT_KEYS = frozenset({"_id", "_index", "_source", "sort"})


def _record(hit: dict) -> dict:
    """A raw record ({_id, _index, _source, _sort}) from one search hit. The search's filter_path returns exactly
    these keys, so the hit itself becomes the record (its sort values renamed); a hit with other keys is copied."""
    if hit.keys() <= _HIT_KEYS and "_id" in hit and "_index" in hit and "_source" in hit:
        hit["_sort"] = hit.pop("sort", None)
        return hit
    return {"_id": hit["_id"], "_index": hit["_index"], "_source": hit["_source"], "_sort": hit.get("sort")}


def execute(client: ElasticClient, intent: SearchIntent, contract: FieldContract, *, pit=None,
            on_query: Callable[[], bool] | None = None, deadline: float | None = None,
            clock: Callable[[], float] = time.monotonic) -> SearchOutcome:
    try:
        q = compile_es(intent, contract, client.settings.es_flavor)
    except UnsupportedSelection as error:
        now = datetime.now(UTC)
        reason = str(error)
        return SearchOutcome(
            target=intent.target, fingerprint=hashlib.sha256(intent.model_dump_json().encode()).hexdigest(),
            started_at=now, ended_at=now, completeness=Completeness.failed,
            reasons=[reason], error=reason, total=None, total_relation="unknown",
        )
    started = datetime.now(UTC)
    # a retry of a refused aggregate or histogram request counts against the caller's budget and deadline
    retry_kwargs = ({"on_retry": on_query, "deadline": deadline, "clock": clock}
                    if on_query is not None or deadline is not None else {})

    def outcome(**kw) -> SearchOutcome:
        try:
            version = client.version
        except SourceError:
            version = ""
        return SearchOutcome(target=intent.target, fingerprint=q.fingerprint, started_at=started,
                             ended_at=datetime.now(UTC), backend_version=version, **kw)

    try:
        if intent.kind == "raw":
            records, reasons, total, rel = [], [], None, "unknown"
            free = True
            try:
                iterate_kwargs = {"pit": pit}
                if on_query is not None or deadline is not None:
                    iterate_kwargs.update(on_query=on_query, deadline=deadline, clock=clock)
                for hits, meta in client.iterate(q, intent.max_records, **iterate_kwargs):
                    reasons += meta["problems"]
                    total, rel = meta["total"], meta["total_relation"]
                    free = free and meta.get("surrogate_free", False)
                    records += [_record(h) for h in hits]
            except SourceBudgetExhausted as error:
                reasons.append(str(error))
            if total is not None and len(records) < total:
                reasons.append(f"cap:{intent.max_records}<total:{total}")
            if rel != "eq":
                reasons.append(f"total_relation:{rel}")
            # the records join the outcome as they are: validating the outcome would copy every record dict
            raw = outcome(completeness=Completeness.partial if reasons else Completeness.complete,
                          reasons=sorted(set(reasons)), total=total, total_relation=rel,
                          returned=len(records)).model_copy(update={"records": records})
            raw._surrogate_free = free
            return raw

        if intent.kind == "aggregate":
            buckets, reasons, total, rel = [], [], None, "unknown"
            body = q.body
            capped = False
            for _ in range(MAX_COMPOSITE_PAGES):
                d = client.search(q.target, body, **retry_kwargs)
                if d.get("timed_out"):
                    reasons.append("timed_out")
                if d.get("_shards", {}).get("failed"):
                    reasons.append("shard_failures")
                t = d.get("hits", {}).get("total", {})
                total, rel = t.get("value"), t.get("relation", "unknown")
                agg = d.get("aggregations", {}).get("g", {})
                for b in agg.get("buckets", []):
                    if len(buckets) >= intent.max_records:
                        capped = True
                        break
                    buckets.append({"key": b["key"], "count": b["doc_count"],
                                    "first": b.get("first", {}).get("value_as_string"),
                                    "last": b.get("last", {}).get("value_as_string")})
                after = agg.get("after_key")
                represented = sum(bucket["count"] for bucket in buckets)
                if len(buckets) >= intent.max_records:
                    capped = rel != "eq" or represented != (total or 0)
                    break
                if not after or not agg.get("buckets"):
                    break
                remaining = intent.max_records - len(buckets)
                body = {**body, "aggs": {"g": {**body["aggs"]["g"],
                                               "composite": {
                                                   **body["aggs"]["g"]["composite"],
                                                   "size": min(
                                                       body["aggs"]["g"]["composite"]["size"], remaining,
                                                   ),
                                                   "after": after,
                                               }}}}
            else:
                reasons.append(f"composite_page_cap:{MAX_COMPOSITE_PAGES}")
            if capped:
                reasons.append(f"aggregate_bucket_cap:{intent.max_records}")
            elif sum(b["count"] for b in buckets) != (total or 0) and rel == "eq":
                reasons.append("bucket_sum_mismatch")
            if rel != "eq":
                reasons.append(f"total_relation:{rel}")
            return outcome(completeness=Completeness.partial if reasons else Completeness.complete,
                           reasons=sorted(set(reasons)), total=total, total_relation=rel,
                           returned=len(buckets), buckets=buckets)

        if intent.kind == "histogram":
            shell, d = client.run(q, **retry_kwargs)
            if d is None:
                return shell
            buckets = [{"key": (datetime.fromtimestamp(b["key"], UTC).isoformat() if contract.zeek_sensor
                               else datetime.fromtimestamp(b["key"]/1000, UTC).isoformat() if q.time_unit == "epoch_ms"
                               else b["key_as_string"]), "count": b["doc_count"]}
                       for b in d.get("aggregations", {}).get("h", {}).get("buckets", [])]
            return shell.model_copy(update={"buckets": buckets, "returned": len(buckets)})
    except SourceError as e:
        return outcome(completeness=Completeness.failed, reasons=["source_error"], error=str(e))
    raise ValueError(intent.kind)
