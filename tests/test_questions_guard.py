"""The question engine's request guard: only size-0 searches and sorted fetches of the allowed forms leave."""
from types import SimpleNamespace

import pytest

from romulus.questions import budget
from romulus.questions.guard import (
    PROTECTED_ENV,
    GuardError,
    QueryFormError,
    check_fetch_body,
    check_search_body,
    check_target,
    protected_patterns,
    validate_query,
)
from romulus.sources.agent_query import FORBIDDEN_KEYS


def body(query=None, aggs=None, **over):
    b = {"size": 0, "track_total_hits": True, "timeout": budget.TIMEOUT, "query": query or {"match_all_x": {}}}
    if query is None:
        b["query"] = {"exists": {"field": "a"}}
    if aggs is not None:
        b["aggs"] = aggs
    b.update(over)
    return b


def test_allowed_forms_collect_fields_and_forms():
    q = {"bool": {"filter": [{"term": {"a": 1}}, {"terms": {"b": ["x"]}},
                             {"prefix": {"c": {"value": "p", "case_insensitive": True}}},
                             {"wildcard": {"d": "*x*"}}, {"range": {"@timestamp": {"gte": "2024-01-01"}}},
                             {"exists": {"field": "e"}}, {"match_phrase": {"f": "word"}}],
                  "must_not": [{"term": {"g": "h"}}], "should": [{"term": {"i": 1}}], "minimum_should_match": 1}}
    fields, forms = validate_query(q)
    assert fields == {"a", "b", "c", "d", "@timestamp", "e", "f", "g", "i"}
    assert ("wildcard", "d") in forms and ("match_phrase", "f") in forms


@pytest.mark.parametrize("q", [
    {"script": {"script": "1"}},
    {"bool": {"filter": [{"script": {"source": "x"}}]}},
    {"terms": {"a": {"index": "other", "id": "1", "path": "p"}}},          # a terms lookup
    {"match": {"a": "x"}},
    {"regexp": {"a": ".*"}},
    {"query_string": {"query": "a:b"}},
    {"wildcard": {"a": "x" * 1001}},
    {"term": {"bad field": 1}},
    {"range": {"a": {"gte": 1, "script": "x"}}},
    {"bool": {"filter": [], "boost": 2}},
    {"term": {"a": {"value": 1, "boost": 2}}},
])
def test_refused_query_forms(q):
    with pytest.raises(QueryFormError):
        validate_query(q)


@pytest.mark.parametrize("key", sorted(FORBIDDEN_KEYS))
def test_every_forbidden_key_is_refused_as_a_query_key(key):
    with pytest.raises(QueryFormError):
        validate_query({key: {"a": 1}})
    with pytest.raises(GuardError):
        check_search_body(body(aggs={key: {"terms": {"field": "a", "size": 1}}}))


@pytest.mark.parametrize("bad", [
    {"size": 1}, {"track_total_hits": 10_000}, {"timeout": "5m"}, {"from": 10}, {"sort": [{"a": "asc"}]},
    {"_source": True}, {"pit": {"id": "x"}}, {"search_after": [1]}, {"runtime_mappings": {}},
])
def test_search_body_is_size_zero_only(bad):
    with pytest.raises(GuardError):
        check_search_body(body(**bad))


@pytest.mark.parametrize("aggs", [
    {"c": {"composite": {"size": budget.PROBE_PAGE + 1, "sources": [{"k": {"terms": {"field": "a"}}}]}}},
    {"c": {"composite": {"size": 10, "sources": [{"k": {"terms": {"script": "x"}}}]}}},
    {"c": {"composite": {"size": 10, "sources": [{"k": {"terms": {"field": "a"}}}]},
           "aggs": {"m": {"cardinality": {"field": "b", "precision_threshold": 40_000}}}}},
    {"c": {"composite": {"size": 10, "sources": [{"k": {"terms": {"field": "a"}}}]},
           "aggs": {"x": {"top_hits": {"size": 1}}}}},
    {"t": {"terms": {"field": "a", "size": 1000}}},
    {"t": {"terms": {"field": "a", "size": 5, "min_doc_count": 0}}},
    {"s": {"scripted_metric": {}}},
    {"t": {"top_hits": {"size": 1}}},
    {"h": {"date_histogram": {"field": "a", "fixed_interval": "1h"}}},
    {"c": {"composite": {"size": 10, "sources": [{"k": {"date_histogram": {"field": "a", "calendar_interval": "1M"}}}]}}},
])
def test_refused_aggregations(aggs):
    with pytest.raises(GuardError):
        check_search_body(body(aggs=aggs))


def test_allowed_aggregations():
    check_search_body(body(aggs={
        "c": {"composite": {"size": 5001, "after": {"k0": "x", "k1": None},
                            "sources": [{"k0": {"terms": {"field": "a", "missing_bucket": True}}},
                                        {"k1": {"date_histogram": {"field": "@timestamp", "fixed_interval": "1h"}}}]},
              "aggs": {"m": {"cardinality": {"field": "b", "precision_threshold": budget.DISTINCT_PRECISION}}}},
        "first": {"min": {"field": "@timestamp", "format": "strict_date_optional_time"}},
        "hosts": {"terms": {"field": "host.name", "size": 20}},
        "f0": {"filter": {"exists": {"field": "a"}}},
        "n": {"cardinality": {"field": "a", "precision_threshold": budget.DISTINCT_PRECISION}}}))


@pytest.mark.parametrize("target", ["vault-net", "logs,VAULT-h-1", "_all", "a/b", "", "-x", "a b"])
def test_refused_targets(target):
    with pytest.raises(GuardError):
        check_target(target, protected_patterns(SimpleNamespace(protected_index_patterns="vault-*, other")))


def test_allowed_targets():
    assert check_target("logs-net-1,sessions-01*") == "logs-net-1,sessions-01*"
    assert check_target("vault-net") == "vault-net"          # nothing is protected unless the deployment says so


def test_protected_patterns_come_from_the_settings_else_the_environment(monkeypatch):
    monkeypatch.delenv(PROTECTED_ENV, raising=False)
    assert protected_patterns() == ()
    monkeypatch.setenv(PROTECTED_ENV, " Vault-* ,keep?x,, ")
    assert protected_patterns() == ("vault-*", "keep?x")
    assert protected_patterns(SimpleNamespace(protected_index_patterns="a*")) == ("a*",)
    assert PROTECTED_ENV == "ROMULUS_PROTECTED_INDEX_PATTERNS"


def test_fetch_body():
    good = {"query": {"exists": {"field": "a"}}, "_source": ["a", "b"], "timeout": budget.TIMEOUT,
            "sort": [{"@timestamp": {"order": "asc", "format": "strict_date_optional_time_nanos"}},
                     {"_shard_doc": "asc"}]}
    check_fetch_body(good, "@timestamp")
    for bad in ({**good, "_source": True}, {**good, "sort": [{"@timestamp": {"order": "desc"}}, {"_shard_doc": "asc"}]},
                {**good, "sort": [{"other": {"order": "asc"}}, {"_shard_doc": "asc"}]},
                {**good, "script_fields": {}}, {**good, "docvalue_fields": [{"field": "a"}]},
                {**good, "query": {"script": {}}}):
        with pytest.raises(GuardError):
            check_fetch_body(bad, "@timestamp")
