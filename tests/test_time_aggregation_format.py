"""Time aggregations name their date format, so a custom time-field mapping format cannot stop a target's sweep.

Without a `format`, a cluster writes date_histogram keys and min/max values in the time field's first mapping format
and parses extended bounds with it. The fake cluster here does exactly that: it renders text in the mapping's format
unless the request names one, and refuses ISO bounds on an epoch-only mapping."""
import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from romulus.config import Settings
from romulus.hunt.sweep import plan_partitions
from romulus.sources.compile import compile_es
from romulus.sources.es import ElasticClient
from romulus.sources.execute import execute
from romulus.sources.models import Completeness, SearchIntent, Window
from romulus.sources.profile import contract_from_types

W = Window(start=datetime(2024, 11, 18, 10, tzinfo=UTC), end=datetime(2024, 11, 18, 11, tzinfo=UTC))
STAMPS = [W.start + timedelta(minutes=minute) for minute in (1, 2, 17, 44)]
C = contract_from_types("idx", {"@timestamp": "date", "host.name": "keyword"})
NANOS = contract_from_types("idx", {"@timestamp": "date_nanos", "host.name": "keyword"})


def _render(moment: datetime, mapping_format: str, requested: str | None) -> str:
    if requested is not None:
        return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"
    if mapping_format == "epoch_millis":
        return str(int(moment.timestamp() * 1000))
    return moment.strftime("%Y-%m-%d %H:%M:%S")          # yyyy-MM-dd HH:mm:ss, no zone


def _cluster(mapping_format: str, seen: list[dict]):
    def handler(request: httpx.Request):
        if request.url.path == "/":
            return httpx.Response(200, json={"version": {"number": "8.17.0"}})
        body = json.loads(request.content)
        seen.append(body)
        aggs = body.get("aggs", {})
        out = {"timed_out": False, "_shards": {"failed": 0},
               "hits": {"total": {"value": len(STAMPS), "relation": "eq"}, "hits": []}}
        if "h" in aggs:
            spec = aggs["h"]["date_histogram"]
            requested = spec.get("format")
            bounds = spec.get("extended_bounds", {})
            if mapping_format == "epoch_millis" and requested is None and any(
                    not str(value).isdigit() for value in bounds.values()):
                return httpx.Response(400, json={"error": {"type": "parse_exception",
                                                           "reason": "failed to parse date field"}})
            step = int(spec["fixed_interval"].rstrip("s"))
            buckets = []
            at = W.start
            while at < W.end:
                count = sum(at <= stamp < at + timedelta(seconds=step) for stamp in STAMPS)
                buckets.append({"key": int(at.timestamp() * 1000), "doc_count": count,
                                "key_as_string": _render(at, mapping_format, requested)})
                at += timedelta(seconds=step)
            out["aggregations"] = {"h": {"buckets": buckets}}
        if "g" in aggs:
            first, last = aggs["g"]["aggs"]["first"]["min"], aggs["g"]["aggs"]["last"]["max"]
            out["aggregations"] = {"g": {"buckets": [{
                "key": {"host.name": "ws1"}, "doc_count": len(STAMPS),
                "first": {"value": min(STAMPS).timestamp() * 1000,
                          "value_as_string": _render(min(STAMPS), mapping_format, first.get("format"))},
                "last": {"value": max(STAMPS).timestamp() * 1000,
                         "value_as_string": _render(max(STAMPS), mapping_format, last.get("format"))},
            }]}}
        return httpx.Response(200, json=out)
    return httpx.MockTransport(handler)


@pytest.mark.parametrize("mapping_format", ["yyyy-MM-dd HH:mm:ss", "epoch_millis"])
def test_partitions_are_planned_whatever_the_time_field_mapping_format(mapping_format):
    seen: list[dict] = []
    client = ElasticClient(Settings(es_url="http://es"), transport=_cluster(mapping_format, seen))
    parts = plan_partitions(client, "idx", C, W, [])
    assert parts == [(W, len(STAMPS))]
    assert seen[-1]["aggs"]["h"]["date_histogram"]["format"] == "strict_date_optional_time"


@pytest.mark.parametrize("mapping_format", ["yyyy-MM-dd HH:mm:ss", "epoch_millis"])
def test_aggregate_first_and_last_are_utc_whatever_the_mapping_format(mapping_format):
    seen: list[dict] = []
    client = ElasticClient(Settings(es_url="http://es"), transport=_cluster(mapping_format, seen))
    out = execute(client, SearchIntent(kind="aggregate", target="idx", window=W, group_by=["host.name"]), C)
    assert out.completeness == Completeness.complete
    (bucket,) = out.buckets
    # the continuity reader turns these into UTC: a naive text would be read as the host's local time
    assert datetime.fromisoformat(bucket["first"]) == min(STAMPS)
    assert datetime.fromisoformat(bucket["first"]).tzinfo is not None
    assert datetime.fromisoformat(bucket["last"]) == max(STAMPS)


def test_the_named_format_is_what_a_default_mapping_writes():
    histogram = compile_es(SearchIntent(kind="histogram", target="idx", window=W, interval_seconds=300), C).body
    assert histogram["aggs"]["h"]["date_histogram"]["format"] == "strict_date_optional_time"
    nanos = compile_es(SearchIntent(kind="aggregate", target="idx", window=W, group_by=["host.name"]), NANOS).body
    assert nanos["aggs"]["g"]["aggs"]["first"]["min"]["format"] == "strict_date_optional_time_nanos"
    assert nanos["aggs"]["g"]["aggs"]["last"]["max"]["format"] == "strict_date_optional_time_nanos"
