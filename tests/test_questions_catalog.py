"""Question content: the shipped files load and validate, carry no site values, and read their meaning from rules."""
import copy
import json
import re
from pathlib import Path

import pytest

from romulus.content.shipped import shipped_dir
from romulus.questions.catalog import (
    CatalogError,
    check_question,
    load_catalog,
    load_file,
    meaning_of,
    site_values,
)
from romulus.questions.known_bad import load_known_bad
from romulus.questions.views import load_views

CONTENT = shipped_dir("questions")
FILES = sorted(CONTENT.glob("*.json"))


def test_shipped_catalog_loads():
    c = load_catalog()
    assert len(c.questions) >= 50
    ids = [q.id for q in c.questions]
    assert len(ids) == len(set(ids))
    ordered = c.ordered()
    assert all(q.strong for q in ordered[:sum(1 for q in ordered if q.strong)])
    load_known_bad()
    assert {s.name for s in load_views()} >= {"arkime", "eve-typed", "zeek-ecs", "zeek-plain"}


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_no_site_values_in_content(path):
    text = path.read_text(encoding="utf-8")
    assert not site_values(json.loads(text))
    # no index name and no address literal anywhere, not even in prose
    assert not re.search(r"-logs-|arkime_sessions\d*-", text)
    assert not re.search(r"(?<![\w.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\w.])", text)
    assert "\r\n" not in text


def test_site_values_detects_addresses_and_index_names():
    assert site_values({"a": ["10.1.2.3"]})
    assert site_values({"a": "x 192.168.0.0/16 y"})
    assert site_values({"a": "fe80::1"})
    assert site_values({"a": "corp-network-logs-x"})
    assert site_values({"a": "arkime_sessions3-240101"})
    assert site_values({"a": {"range": {"cert.notBefore": {"gt": "2031-02-03T04:05:00Z"}}}})   # a date is one too
    assert site_values({"a": "seen since 1999-12-31"})
    assert not site_values({"a": {"range": {"cert.notBefore": {"gt": "window.start-2d"}}}})
    assert site_values({"a": "winlogbeat-2024.01.01"})
    assert site_values({"a": "fw-20240101"})
    assert not site_values({"a": "suricata.eve.flow", "b": "*ngrok.io", "c": 6, "d": "v1.2.3",
                            "e": "zeek.connection", "f": "suricata-fast.log", "g": "dnsmasq.log"})


def test_meaning_is_read_from_the_rule_class():
    from romulus.detect.flows import HorizontalSweep
    m = meaning_of("net.horizontal_sweep")
    assert m.title == HorizontalSweep.title and m.attack == HorizontalSweep.attack
    assert m.benign == HorizontalSweep.benign and m.next_checks == HorizontalSweep.next_checks
    with pytest.raises(CatalogError):
        meaning_of("net.no_such_rule")


def test_corr_and_baseline_questions_are_not_asked_with_reasons():
    c = load_catalog()
    reasons = {na.rule: na.reason for na in c.not_asked}
    assert "needs pivot questions" in reasons["corr.alert_then_host_execution"]
    assert reasons["bl.ext_dest"] == "needs history"
    assert not any(q.id.startswith(("corr.", "bl.")) for q in c.questions)


def test_strong_sweep_question_is_rows_with_the_narrowing_argument():
    q = next(q for q in load_catalog().questions if q.id == "net.horizontal_sweep/strong-tcp")
    assert q.strong and q.judgment and q.kind == "view" and q.min_count == 64
    assert q.measure == ("distinct", "destination.ip")
    for word in ("Judge-complete", "Bounded", "upper bound on silence", "never used to narrow"):
        assert word in q.notes
    names = {v.name for v in q.variants}
    assert {"arkime", "eve-typed", "zeek-ecs", "zeek-plain"} <= names
    plain = next(v for v in q.variants if v.name == "zeek-plain")
    assert plain.stack_key == ("id.orig_h", "id.resp_p") and q.measure_of(plain) == ("distinct", "id.resp_h")


def test_port_scan_trial_split_is_gone():
    c = load_catalog()
    assert not any(q.id.endswith("part-b") for q in c.questions)
    q = next(q for q in c.questions if q.id == "net.port_scan/view")
    assert q.judgment and all("source.ip\": \"0" not in json.dumps(v.ask) for v in q.variants)


GOOD = {"id": "net.port_scan/test", "rules": ["net.port_scan"], "kind": "view", "strong": False, "min_count": 25,
        "measure": {"type": "distinct", "field": "destination.port"}, "judgment": True,
        "variants": [{"name": "eve", "class": {"term": {"event.dataset": "suricata.eve.flow"}},
                      "ask": {"exists": {"field": "destination.port"}}, "stack_key": ["source.ip", "destination.ip"],
                      "required_fields": ["destination.port"]}]}


def bad(**changes):
    q = copy.deepcopy(GOOD)
    for k, v in changes.items():
        if k.startswith("v_"):
            q["variants"][0][k[2:]] = v
        else:
            q[k] = v
    return q


def test_good_question_checks():
    q = check_question(copy.deepcopy(GOOD), "network")
    assert q.variants[0].stack_key == ("source.ip", "destination.ip")


@pytest.mark.parametrize("raw", [
    bad(id="Bad Id"), bad(extra=1), bad(kind="trigger"), bad(strong="yes"), bad(rules=["net.nope"]),
    bad(min_count=None), bad(kind="ask"), bad(measure={"type": "avg", "field": "x"}),
    bad(v_class={"script": {}}), bad(v_ask={"match": {"a": "b"}}), bad(v_stack_key=[]),
    bad(v_stack_key=["bad field"]), bad(v_name="Bad Name"), bad(v_unknown=1),
    bad(v_ask={"term": {"source.ip": "10.20.30.40"}}), bad(v_class={"term": {"_index": "corp-network-logs-x"}}),
    bad(v_row_select=["eq", "not.in.key", "x"]), bad(variants=[]),
    bad(v_measure_field="bad field"),
])
def test_catalog_validation_errors(raw):
    with pytest.raises(CatalogError):
        check_question(raw, "network")


def test_file_level_errors(tmp_path):
    p = tmp_path / "network.json"
    p.write_text("{not json", encoding="utf-8")
    with pytest.raises(CatalogError):
        load_file(p)
    p.write_text(json.dumps({"schema_version": 2, "family": "network", "questions": []}), encoding="utf-8")
    with pytest.raises(CatalogError):
        load_file(p)
    p.write_text(json.dumps({"schema_version": 1, "family": "network", "questions": [GOOD, GOOD]}),
                 encoding="utf-8")
    with pytest.raises(CatalogError, match="duplicate"):
        load_file(p)
    p.write_text(json.dumps({"schema_version": 1, "family": "network", "questions": [],
                             "not_asked": [{"rule": "net.port_scan"}]}), encoding="utf-8")
    with pytest.raises(CatalogError):
        load_file(p)
    with pytest.raises(FileNotFoundError):
        load_catalog(Path(tmp_path) / "missing")


# ---- time bounds written against the hunt window -----------------------------------------------------------------
def test_a_window_bound_takes_each_hunts_own_time():
    from datetime import UTC, datetime, timedelta

    from romulus.questions.catalog import bind_window
    start = datetime(2031, 2, 3, 4, 5, tzinfo=UTC)
    q = {"bool": {"should": [{"range": {"t": {"gt": "window.start-2d", "lte": "window.start"}}},
                             {"range": {"n": {"lte": 15}}}, {"range": {"t": {"gte": "window.start-6h"}}},
                             {"term": {"note": "window.start-2d"}}], "minimum_should_match": 1}}
    bound = bind_window(q, start)
    should = bound["bool"]["should"]
    assert should[0] == {"range": {"t": {"gt": "2031-02-01T04:05:00Z", "lte": "2031-02-03T04:05:00Z"}}}
    assert should[1] == {"range": {"n": {"lte": 15}}}
    assert should[2] == {"range": {"t": {"gte": "2031-02-02T22:05:00Z"}}}
    assert should[3] == {"term": {"note": "window.start-2d"}}        # only a range bound is a time bound
    assert q["bool"]["should"][0]["range"]["t"]["gt"] == "window.start-2d"   # the shipped question is not changed
    assert bind_window(q, start + timedelta(days=1))["bool"]["should"][0]["range"]["t"]["gt"] == "2031-02-02T04:05:00Z"
    naive = bind_window(q, datetime(2031, 2, 3, 4, 5))
    assert naive["bool"]["should"][0]["range"]["t"]["gt"] == "2031-02-01T04:05:00Z"


def test_the_catalog_bound_to_a_hunt_carries_no_unbound_time():
    from datetime import UTC, datetime
    shipped = load_catalog()
    assert "window.start" in json.dumps([[v.cls, v.ask] for q in shipped.questions for v in q.variants])
    bound = shipped.bound(datetime(2031, 2, 3, 4, 5, tzinfo=UTC))
    text = json.dumps([[v.cls, v.ask] for q in bound.questions for v in q.variants])
    assert "window.start" not in text and "2031-02-01T04:05:00Z" in text
    assert [q.id for q in bound.ordered()] == [q.id for q in shipped.ordered()]
    assert bound.not_asked == shipped.not_asked


@pytest.mark.parametrize("bound", ["window.start-2w", "window.end", "window.start-1000d", "window.start - 2d",
                                   "window.start+2d", "now-2d", "NOW", " window.start"])
def test_a_time_bound_this_engine_does_not_bind_is_refused(bound):
    raw = {"id": "net.port_scan/t", "rules": ["net.port_scan"], "kind": "ask", "strong": False, "judgment": False,
           "variants": [{"name": "eve", "class": {"term": {"event.dataset": "flow"}},
                         "ask": {"range": {"cert.notBefore": {"gt": bound}}}, "stack_key": ["source.ip"]}]}
    with pytest.raises(CatalogError, match="time bound"):
        check_question(raw, "network")
    raw["variants"][0]["ask"] = {"range": {"cert.notBefore": {"gt": "window.start-36h"}}}
    check_question(raw, "network")
