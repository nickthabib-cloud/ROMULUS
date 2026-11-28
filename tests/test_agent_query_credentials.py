"""What the model reads of its own source queries (query_source) never carries a credential the stored records mask:
preview rows, aggregation bucket keys and metrics, top hits, sort values and source errors all pass through the
stored form's scrubbers, and a value read without its record is withheld when its field can hold a credential."""
from __future__ import annotations

import json
from datetime import timedelta

import pytest

from romulus.config import Settings
from romulus.evidence.arkime_protocols import _CREDENTIAL_HEADERS
from romulus.evidence.credential_fields import field_class
from romulus.evidence.zeek import ZEEK_LOGS, _credential_paths
from romulus.hunt.agent_query import WITHHELD_MEANING, SourceQueryRunner
from romulus.sources.es import SourceError
from tests.fixtures import zeek_logs as zl
from tests.test_agent_query_source import TERM, QueryES, _box, _query, _response
from tests.test_agent_search_events import T, _dns, _keyword_contract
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
    for name, h in ROWS:
        plain = name.split("-")[1] == "plain"
        for path, value in _leaves(h["_source"]):
            if isinstance(value, str) and SECRET in value and (path, plain) not in seen:
                seen.add((path, plain))
                assert field_class(path, plain=plain) is not None, path
                counter = [0]
                aggregations = runner._scrub_aggregations(
                    {"a": {"terms": {"field": path}}},
                    {"a": {"buckets": [{"key": value, "doc_count": 1}]}}, counter, plain=plain)
                assert _secret_free(json.dumps(aggregations)), (path, aggregations)
                assert counter[0] == 1
    assert seen
    for log in ZEEK_LOGS:
        for shape in log.names:
            for path in _credential_paths(log, shape):
                plain = shape == "plain"
                assert field_class(path, plain=plain) is not None, (log.name, shape, path)
                assert field_class(path + ".keyword", plain=plain) is not None
    for direction in ("request", "response"):
        for name in _CREDENTIAL_HEADERS:
            assert field_class(f"http.{direction}-{name}") == "secret"
    for path in ("suricata.eve.snmp.community", "suricata.eve.ldap.request.bind_request.password",
                 "zeek.http.post_password_plain", "zeek.ftp.password", "zeek.snmp.community"):
        assert field_class(path) == "secret", path
    for path in ("suricata.eve.ftp.command_data", "suricata.ftp.reply", "zeek.ftp.arg", "zeek.redis.cmd_key"):
        assert field_class(path) == "command", path
    # a bare plain-Zeek name, and a name under one, is read only for a source of Zeek records
    for path in ("arg", "argument", "value", "filter", "response", "addl", "community", "reply.value", "cmd.key",
                 "response.status_code", "dns.question.name", "event.code"):
        assert field_class(path) is None, path
    assert field_class("arg", plain=True) == "command" and field_class("response.status_code", plain=True) is None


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
    assert shown["pair"]["buckets"][0]["key"] == ["alice", "[withheld]"]          # each part by its own field
    assert shown["pair"]["buckets"][0]["key_as_string"] == "alice|[withheld]"
    assert shown["longest"] == {"value": "[withheld]", "value_as_string": "[withheld]"}     # a metric of it too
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


# ---- what is not a credential stays visible ----------------------------------------------------------------------

VISIBLE = {
    "ftp": (zl.FTP.with_(command="RETR", arg="/exports/finance_db_dump.7z"), "/exports/finance_db_dump.7z"),
    "mysql": (zl.MYSQL.with_(arg="SELECT name FROM accounts WHERE id = 7"), "SELECT name FROM accounts WHERE id = 7"),
    "ldap_search": (zl.LDAP_SEARCH.with_(filter="(&(objectCategory=user)(servicePrincipalName=*))"),
                    "(&(objectCategory=user)(servicePrincipalName=*))"),
    "redis": (zl.REDIS, "session:42"),
    "smb_cmd": (zl.SMB_CMD, "svc-update.exe"),
}


@pytest.mark.parametrize("log", sorted(VISIBLE))
def test_a_recognized_rows_ordinary_values_are_shown_as_stored(log):
    row, value = VISIBLE[log]
    hits = [{**h, "_id": f"{log}-{shape}"} for shape, h in zl.in_every_shape(row, "visible-").items()]
    toolbox = _box(QueryES(_response(hits)))
    result = _query(toolbox, query={"term": {"dns.question.name": log}}, size=len(hits))
    telemetry = _telemetry(result, toolbox)
    assert len(telemetry["rows"]) == len(hits)
    for shown in telemetry["rows"]:
        assert value in json.dumps(shown, ensure_ascii=False).replace("\\\\", "\\"), (log, shown)
    assert "withheld" not in telemetry


def _aggregate(aggs: dict, aggregations: dict, contracts=None):
    toolbox = _box(QueryES(_response([], aggregations=aggregations)), contracts=contracts)
    result = _query(toolbox, query=TERM, aggs=aggs, size=0)
    return _telemetry(result, toolbox), _shown(result, toolbox)


def test_aggregation_keys_that_are_no_credential_stay_visible():
    sql = "SELECT name FROM accounts WHERE id = 7"
    spn = "(&(objectCategory=user)(servicePrincipalName=*))"
    telemetry, shown = _aggregate({
        "status": {"terms": {"field": "response.status_code"}},
        "argument": {"terms": {"field": "argument"}},
        "headers": {"terms": {"field": "http.requestHeaderValue"}},
        "sql": {"terms": {"field": "zeek.mysql.arg"}},
        "filter": {"terms": {"field": "zeek.ldap_search.filter"}},
        "smb": {"terms": {"field": "zeek.smb_cmd.argument"}},
        "ftp": {"multi_terms": {"terms": [{"field": "zeek.ftp.command"}, {"field": "zeek.ftp.arg"}]}},
        "redis": {"composite": {"sources": [{"cmd": {"terms": {"field": "zeek.redis.cmd_name"}}},
                                            {"key": {"terms": {"field": "zeek.redis.cmd_key"}}}]}},
        "alone": {"terms": {"field": "zeek.ftp.arg"}},
    }, {
        "status": {"buckets": [{"key": 200, "doc_count": 9}]},
        "argument": {"buckets": [{"key": "Temp\\svc-update.exe", "doc_count": 1}]},
        "headers": {"buckets": [{"key": "beacon-7f3a", "doc_count": 4}, {"key": f"Basic {OTHER}", "doc_count": 1}]},
        "sql": {"buckets": [{"key": sql, "doc_count": 2},
                            {"key": f"CREATE USER 'app'@'%' IDENTIFIED BY '{OTHER}'", "doc_count": 1}]},
        "filter": {"buckets": [{"key": spn, "doc_count": 3},
                               {"key": f"(&(objectclass=user)(userPassword={OTHER}))", "doc_count": 1}]},
        "smb": {"buckets": [{"key": "Temp\\svc-update.exe", "doc_count": 1}]},
        "ftp": {"buckets": [{"key": ["RETR", "/exports/finance_db_dump.7z"], "key_as_string": "x", "doc_count": 1},
                            {"key": ["PASS", OTHER], "key_as_string": "x", "doc_count": 1},
                            {"key": [None, "/unknown-command"], "doc_count": 1}]},
        "redis": {"buckets": [{"key": {"cmd": "GET", "key": "session:42"}, "doc_count": 5},
                              {"key": {"cmd": "AUTH", "key": OTHER}, "doc_count": 1}],
                  "after_key": {"cmd": "AUTH", "key": OTHER}},
        "alone": {"buckets": [{"key": "/exports/finance_db_dump.7z", "doc_count": 1}]},
    })
    assert _secret_free(shown)
    aggregations = telemetry["aggregations"]
    assert aggregations["status"]["buckets"][0]["key"] == 200
    assert aggregations["argument"]["buckets"][0]["key"] == "Temp\\svc-update.exe"
    assert aggregations["smb"]["buckets"][0]["key"] == "Temp\\svc-update.exe"
    assert [bucket["key"] for bucket in aggregations["headers"]["buckets"]] == ["beacon-7f3a", "Basic [withheld]"]
    assert aggregations["sql"]["buckets"][0]["key"] == sql
    assert aggregations["filter"]["buckets"][0]["key"] == spn
    assert aggregations["filter"]["buckets"][1]["key"] == "[withheld]"
    ftp = aggregations["ftp"]["buckets"]
    assert ftp[0]["key"] == ["RETR", "/exports/finance_db_dump.7z"]
    assert ftp[0]["key_as_string"] == "RETR|/exports/finance_db_dump.7z"
    assert ftp[1]["key"] == ["PASS", "[withheld]"] and ftp[2]["key"] == [None, "[withheld]"]
    redis = aggregations["redis"]
    assert redis["buckets"][0]["key"] == {"cmd": "GET", "key": "session:42"}
    assert redis["buckets"][1]["key"] == {"cmd": "AUTH", "key": "[withheld]"}
    assert redis["after_key"] == {"cmd": "AUTH", "key": "[withheld]"}
    # an argument whose command the aggregation does not pair with it cannot be told from a password
    assert aggregations["alone"]["buckets"][0]["key"] == "[withheld]"
    assert telemetry["withheld"]["credential_values"] >= 8


def test_bare_plain_zeek_names_are_read_only_for_a_source_of_zeek_records():
    zeek = _keyword_contract("net-a").model_copy(update={"zeek_sensor": "sensor-1"})
    telemetry, shown = _aggregate({"arg": {"terms": {"field": "arg"}}},
                                  {"arg": {"buckets": [{"key": OTHER, "doc_count": 1}]}},
                                  contracts={"net-a": zeek, "host-a": _keyword_contract("host-a", "host")})
    assert telemetry["aggregations"]["arg"]["buckets"][0]["key"] == "[withheld]" and _secret_free(shown)


def test_an_unrecognized_record_has_every_string_masked_and_its_credential_fields_withheld():
    record = {"_id": "win-1", "_index": "net-a", "_source": {
        "@timestamp": "2024-11-18T14:05:00Z", "winlog": {"event_data": {"TerminalSessionId": "2"}},
        "process": {"command_line": f"mysql -uroot -p{OTHER} --password {OTHER} inventory"},
        "message": f"Authorization: Bearer {OTHER}\nTerminalSessionId: 2", "user": {"password": OTHER},
        "response": {"status_code": 200}}}
    toolbox = _box(QueryES(_response([record])))
    result = _query(toolbox, query=TERM)
    assert _secret_free(_shown(result, toolbox))
    telemetry = _telemetry(result, toolbox)
    [row] = telemetry["rows"]
    source = row["source"]
    assert source["user"]["password"] == "[withheld]" and source["response"]["status_code"] == 200
    assert source["process"]["command_line"] == "mysql -uroot -p[withheld] --password [withheld] inventory"
    assert source["message"] == "Authorization: [withheld]\nTerminalSessionId: 2"
    assert source["winlog"]["event_data"]["TerminalSessionId"] == "2"
    assert telemetry["withheld"]["credential_values"] == 3


@pytest.mark.parametrize("text,shown", [
    ("Proxy: Basic dXNlcjpwYXNzd29yZA==", "Proxy: Basic [withheld]"),
    ("header value Bearer eyJhbGciOiJIUzI1NiJ9.e30.x", "header value Bearer [withheld]"),
    ("Reply NTLM TlRMTVNTUAADAAAAGAAYAH4", "Reply NTLM [withheld]"),
    ("this is basic authentication guidance", "this is basic authentication guidance"),
    ("sshpass -pS3cret ssh admin@host", "sshpass -p[withheld] ssh admin@host"),
    ("find / -perm -4000 -print", "find / -perm -4000 -print"),
    ("psql --password=S3cret -h db", "psql --password=[withheld] -h db"),
    ("TerminalSessionId: 3", "TerminalSessionId: 3"),
    ("logon type 10 SessionId=12 user=alice", "logon type 10 SessionId=12 user=alice"),
    ("PHPSESSID=8f2a91c0ffee12ab", "PHPSESSID=[withheld]"),
])
def test_the_text_masker_reads_schemes_options_and_numbered_sessions(text, shown):
    from romulus.detect.packet_preview import Masker
    assert Masker(None).line(text) == shown
