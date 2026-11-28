"""What the model reads of its own source queries (query_source) never carries a credential the stored records mask:
preview rows, aggregation bucket keys and metrics, top hits, sort values and source errors all pass through the
stored form's scrubbers, and a value read without its record is withheld when its field can hold a credential."""
from __future__ import annotations

import json
from datetime import timedelta

import pytest

from romulus.config import Settings
from romulus.evidence.arkime_protocols import _CREDENTIAL_HEADERS
from romulus.evidence.credential_fields import credential_field, zeek_credential_paths
from romulus.evidence.zeek import ZEEK_LOGS, _credential_paths
from romulus.hunt.agent_query import WITHHELD_MEANING, SourceQueryRunner
from romulus.sources.es import SourceError
from tests.fixtures import zeek_logs as zl
from tests.test_agent_query_source import TERM, QueryES, _box, _query, _response
from tests.test_agent_search_events import T, _dns
from tests.test_arkime_sessions import session
from tests.test_suricata_protocols import hit as suricata_hit

SECRET = zl.SECRET
ROWS = [(name, {**h, "_id": f"secret-{index}"}) for index, (name, h) in enumerate(zl.secret_rows())]
# a credential-shaped value the fixtures do not carry, for the other producers and the error text
OTHER = "Gx7-synthetic-credential-9Q"


def _leaves(node, path=""):
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _leaves(value, f"{path}.{key}" if path else key)
    elif isinstance(node, list):
        for item in node:
            yield from _leaves(item, path)
    else:
        yield path, node


def _shown(result: dict, toolbox) -> str:
    """Everything the model and the store hold of one query's answer, as one text."""
    search = result["data"]["result"]["search"]
    stored = toolbox.repo.agent_page_plan("h1", result["data"]["result"]["cursor"])
    return json.dumps(result) + json.dumps(stored, default=str) + json.dumps(search)


def _telemetry(result: dict, toolbox) -> dict:
    """The whole preview the query stored (the result shows it in chunks)."""
    plan = toolbox.repo.agent_page_plan("h1", result["data"]["result"]["cursor"])
    return json.loads(plan["summary"]["search"]["telemetry_json"])


def _secret_free(text: str) -> bool:
    return SECRET not in text and "Hunter2" not in text and OTHER not in text


# ---- preview rows ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("fields", [None, ["*password*", "*arg*", "*community*", "*reply*", "*addl*", "*value*",
                                           "*filter*", "*argument*", "*url*", "*uri*", "*original", "message"]],
                         ids=["whole", "selected"])
def test_every_credential_bearing_zeek_row_is_shown_as_it_is_stored(fields):
    shown_rows = 0
    for offset in range(0, len(ROWS), 20):
        hits = [h for _name, h in ROWS[offset:offset + 20]]
        toolbox = _box(QueryES(_response(hits)))
        arguments = {"query": {"term": {"dns.question.name": f"chunk-{offset}"}}, "size": 20}
        if fields is not None:
            arguments["source_fields"] = fields
        result = _query(toolbox, **arguments)
        assert _secret_free(_shown(result, toolbox)), [name for name, _ in ROWS[offset:offset + 20]]
        shown_rows += len(_telemetry(result, toolbox)["rows"])
    assert shown_rows == len(ROWS)


def test_other_producers_rows_are_shown_as_they_are_stored():
    ftp = suricata_hit("ftp", {"command": "PASS", "command_data": OTHER})
    arkime = session("credential")
    arkime["_source"]["http"] = {"request-authorization": [f"Basic {OTHER}"], "requestHeader": ["authorization"]}
    toolbox = _box(QueryES(_response([ftp, arkime])))
    result = _query(toolbox, query=TERM)
    assert len(_telemetry(result, toolbox)["rows"]) == 2
    assert _secret_free(_shown(result, toolbox))


# ---- aggregations ------------------------------------------------------------------------------------------------

def test_every_field_a_scrubber_masks_is_withheld_or_masked_when_read_without_its_record():
    """Parity with the scrubbers: each path holding the secret in any credential fixture row, each path the Zeek
    scrubber can mask in any shape, and the Arkime and Suricata credential fields."""
    runner = SourceQueryRunner(None, None)
    seen = set()
    for _name, h in ROWS:
        for path, value in _leaves(h["_source"]):
            if isinstance(value, str) and SECRET in value and path not in seen:
                seen.add(path)
                assert credential_field(path) is not None, path
                counter = [0]
                aggregations = runner._scrub_aggregations(
                    {"a": {"terms": {"field": path}}},
                    {"a": {"buckets": [{"key": value, "doc_count": 1}]}}, counter)
                assert _secret_free(json.dumps(aggregations)), (path, aggregations)
    assert seen
    for log in ZEEK_LOGS:
        for shape in log.names:
            for path in _credential_paths(log, shape):
                assert credential_field(path) is not None, (log.name, shape, path)
                assert credential_field(path + ".keyword") is not None
    for direction in ("request", "response"):
        for name in _CREDENTIAL_HEADERS:
            assert credential_field(f"http.{direction}-{name}") == "whole"
    for path in ("suricata.eve.ftp.command_data", "suricata.ftp.reply", "suricata.eve.snmp.community",
                 "suricata.eve.ldap.request.bind_request.password", "zeek.http.post_password_plain"):
        assert credential_field(path) == "whole", path
    assert credential_field("dns.question.name") is None and credential_field("event.code") is None
    whole, text = zeek_credential_paths()
    assert whole and text and not whole & text


def test_aggregation_keys_metrics_and_top_hits_of_credential_fields_are_withheld():
    [(_name, ftp)] = [(name, h) for name, h in ROWS if name == "ftp-security_onion"]
    top_source = {"zeek": {"ftp": {"arg": SECRET}}, "url": {"original": f"ftp://alice:{OTHER}@files.example.test/"}}
    aggregations = {
        "pw": {"buckets": [{"key": SECRET, "doc_count": 3}], "sum_other_doc_count": 0},
        "by_host": {"buckets": [{"key": "10.0.0.8", "doc_count": 2, "pw_inner": {
            "buckets": [{"key": OTHER, "doc_count": 2}]}, "last": {"hits": {"total": {"value": 2}, "hits": [
                {"_index": "net-a", "_id": "x", "_score": None, "_source": top_source, "sort": [OTHER]}]}}}]},
        "uri": {"buckets": [{"key": f"/login?user=alice&password={OTHER}", "doc_count": 1},
                            {"key": "/index.html", "doc_count": 4}]},
        "pair": {"buckets": [{"key": ["alice", SECRET], "key_as_string": f"alice|{SECRET}", "doc_count": 1}]},
        "longest": {"value": 12.0, "value_as_string": OTHER},
    }
    toolbox = _box(QueryES(_response([ftp], aggregations=aggregations)))
    result = _query(toolbox, query=TERM, aggs={
        "pw": {"terms": {"field": "zeek.ftp.arg"}},
        "by_host": {"terms": {"field": "source.ip"}, "aggs": {
            "pw_inner": {"terms": {"field": "snmp.community"}},
            "last": {"top_hits": {"size": 1, "sort": [{"zeek.ftp.arg": "asc"}]}}}},
        "uri": {"terms": {"field": "url.original"}},
        "pair": {"multi_terms": {"terms": [{"field": "user.name"}, {"field": "zeek.ftp.password"}]}},
        "longest": {"max": {"field": "zeek.ftp.password"}},
    }, size=1)
    assert result["status"] in {"complete", "partial"}, result
    assert _secret_free(_shown(result, toolbox))
    telemetry = _telemetry(result, toolbox)
    shown = telemetry["aggregations"]
    assert shown["pw"]["buckets"] == [{"key": "[withheld]", "doc_count": 3}]
    host = shown["by_host"]["buckets"][0]
    assert host["key"] == "10.0.0.8" and host["doc_count"] == 2       # other fields are shown
    assert host["pw_inner"]["buckets"][0]["key"] == "[withheld]"
    top = host["last"]["hits"]["hits"][0]
    assert top["_source"]["zeek"]["ftp"]["arg"] == "[withheld]" and top["sort"] == ["[withheld]"]
    assert top["_source"]["url"]["original"] == "ftp://files.example.test/"
    assert [bucket["key"] for bucket in shown["uri"]["buckets"]][1] == "/index.html"
    assert shown["pair"]["buckets"][0]["key"] == ["[withheld]", "[withheld]"]
    assert shown["longest"] == {"value": 12.0, "value_as_string": "[withheld]"}
    assert telemetry["withheld"]["meaning"] == WITHHELD_MEANING and telemetry["withheld"]["credential_values"] >= 7


def test_a_query_without_credentials_reads_as_before():
    hits = [_dns("net-a", n, T + timedelta(minutes=n)) for n in range(2)]
    aggregations = {"names": {"buckets": [{"key": "example.test", "doc_count": 2}]}}
    toolbox = _box(QueryES(_response(hits, aggregations=aggregations)))
    result = _query(toolbox, query=TERM, aggs={"names": {"terms": {"field": "dns.question.name"}}})
    telemetry = _telemetry(result, toolbox)
    assert "withheld" not in telemetry
    assert telemetry["aggregations"] == aggregations
    assert [row["source"] for row in telemetry["rows"]] == [h["_source"] for h in hits]


# ---- errors ------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("status", [400, 500])
def test_a_source_error_quoting_a_credential_is_masked(status):
    error = SourceError(f"HTTP {status} POST /net-a/_search: failed to parse [password={OTHER}] "
                        f"in https://alice:{OTHER}@files.example.test/", status=status)
    toolbox = _box(QueryES(error=error), settings=Settings())
    result = _query(toolbox, query=TERM)
    assert OTHER not in json.dumps(result)
    assert "files.example.test" in json.dumps(result)
