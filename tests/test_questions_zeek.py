"""Zeek: the network questions' Zeek variants on fixtures of the ECS-named shipper shapes and of plain Zeek JSON
(epoch-second `ts`), through the whole engine against the fake cluster."""
from datetime import UTC, datetime

import pytest
from tests.questions_fake import WINDOW, FakeES, Sink, T, contract

from romulus.questions.engine import run_questions
from romulus.sources.models import Window

W = Window(start=WINDOW[0], end=WINDOW[1])
BASE = datetime(2024, 1, 1, 10, 0, tzinfo=UTC).timestamp()


def ecs_conn(i, src, dst, port, proto="tcp", minute=None, **extra):
    d = {"_id": f"zc{i}", "@timestamp": T((minute if minute is not None else i) % 60, i % 60),
         "event.dataset": "zeek.connection", "event.module": "zeek", "source.ip": src, "destination.ip": dst,
         "destination.port": port, "network.transport": proto, "destination.packets": 0,
         "zeek.connection.state": "S0"}
    d.update(extra)
    return d


def plain_conn(i, src, dst, port, proto="tcp"):
    return {"_id": f"zp{i}", "ts": BASE + 60 + i, "uid": f"C{i}", "id.orig_h": src, "id.orig_p": 40000 + i,
            "id.resp_h": dst, "id.resp_p": port, "proto": proto, "conn_state": "S0", "resp_pkts": 0}


@pytest.fixture
def plain_zeek():
    docs = [plain_conn(i, "10.0.0.5", f"10.1.{i // 200}.{i % 200}", 445) for i in range(700)]
    docs += [plain_conn(1000 + i, "10.0.0.9", "10.0.0.1", 53, "udp") for i in range(50)]
    docs += [{"_id": f"zn{i}", "ts": BASE + 120 + i, "uid": f"N{i}", "note": "Scan::Address_Scan",
              "msg": "10.0.0.5 scanned at least 25 unique hosts", "src": "10.0.0.5", "dst": "10.1.0.1"}
             for i in range(2)]
    es = FakeES({"zeek-conn": docs}, seconds_time={"zeek-conn": "ts"})
    c = {"zeek-conn": contract("zeek-conn", time_field="ts", zeek_sensor="sensor-1", time_type="double")}
    return es, c


def run(es, contracts):
    sink = Sink()
    summary = run_questions(es, {}, list(contracts), contracts, W, sink)
    return summary, sink


def test_plain_zeek_sweep_is_strong_rows_on_its_own_field_names(plain_zeek):
    es, c = plain_zeek
    _s, sink = run(es, c)
    run_ = sink.run("net.horizontal_sweep/strong-tcp/zeek-plain", "zeek-conn")
    assert run_.state == "rows_judged" and run_.n == 700
    e = sink.entries["net.horizontal_sweep/strong-tcp/zeek-plain|zeek-conn|rows"]
    assert e.strong and e.kind == "rows" and [row.key for row in e.rows] == [{"id.orig_h": "10.0.0.5",
                                                                              "id.resp_p": 445}]
    row = e.rows[0]
    assert row.count == 700 and row.measure["value"] == 700 and row.measure["field"] == "id.resp_h"
    assert row.first_ts and row.first_ts.year == 2024 and 0 < len(row.exemplars) <= 5
    assert "ip" in e.entities and "10.0.0.5" in e.entities["ip"]
    # the window was written in epoch seconds on the plain Zeek time field
    bodies = [b for k, t, b in es.log if k == "search" and t == "zeek-conn"]
    assert any(f.get("range", {}).get("ts", {}).get("gte") == WINDOW[0].timestamp()
               for b in bodies for f in b["query"].get("bool", {}).get("filter", []))


def test_plain_zeek_notices_are_alert_stacks(plain_zeek):
    es, c = plain_zeek
    _s, sink = run(es, c)
    alerts = [e for e in sink.entries.values() if e.kind == "alert"]
    assert len(alerts) == 1 and alerts[0].rule_ids == ("net.zeek_alert",) and alerts[0].n == 2
    assert "Scan::Address_Scan" in alerts[0].title
    assert sink.run("net.zeek_alert/alerts/zeek-notice-plain", "zeek-conn").state == "rows_judged"


def test_plain_zeek_views(plain_zeek):
    es, c = plain_zeek
    _s, sink = run(es, c)
    ids = {v.view_id: v for v in sink.views}
    fan = ids["view.fanout/zeek-plain"]
    assert fan.rows[0].key == {"id.orig_h": "10.0.0.5"} and fan.rows[0].measure["value"] == 700
    assert ids["view.talkers/zeek-plain"].rows[0].count == 700
    pairs = ids["view.pairs_over_time/zeek-plain"]
    assert len(pairs.rows) <= 200 and pairs.rows[0].measure["type"] == "active_hours"


def test_ecs_zeek_conn_and_dns_questions():
    docs = [ecs_conn(i, "10.0.0.5", "10.1.0.7", 1000 + i) for i in range(40)]           # a vertical scan
    docs += [ecs_conn(100 + i, f"10.0.3.{i % 50}", "10.0.0.1", 443) for i in range(600)]
    docs += [{"_id": f"dn{i}", "@timestamp": T(i % 60), "event.dataset": "zeek.dns", "source.ip": "10.0.0.7",
              "destination.ip": "10.0.0.53", "dns.question.name": f"x{i}.example.org",
              "dns.response_code": "NXDOMAIN"} for i in range(30)]
    es = FakeES({"zeek-ecs": docs})
    _s, sink = run(es, {"zeek-ecs": contract("zeek-ecs")})
    scan = sink.run("net.port_scan/view/zeek-ecs", "zeek-ecs")
    assert scan.state == "stack_selected" and scan.n == 640      # the selected row's 40 records fit the fetch
    e = sink.entries["net.port_scan/view/zeek-ecs|zeek-ecs|answer"]
    assert [r.key for r in e.rows] == [{"source.ip": "10.0.0.5", "destination.ip": "10.1.0.7"}]
    assert e.rows[0].count == 40 and e.n_cited == 40 and not e.strong
    nx = sink.run("net.dns_nxdomain_burst/view/zeek-ecs", "zeek-ecs")
    assert nx.state == "small" and nx.n == 30
    assert sink.entries["net.dns_nxdomain_burst/view/zeek-ecs|zeek-ecs|answer"].n_cited == 30
    # the EVE and Arkime shapes are not in this hunt: no question is asked on them
    assert not any(r.question_id.endswith(("/arkime", "/eve-typed")) and r.state not in ("not_askable",)
                   for r in sink.runs if r.target == "zeek-ecs")
