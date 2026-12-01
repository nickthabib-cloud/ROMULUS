"""The agent and the assess call see the coverage gaps and incidents the hunt has, at any dossier size."""
from __future__ import annotations

from datetime import timedelta

import pytest

import romulus.agent.dossier as dossier_module
import romulus.agent.toolbox as toolbox_module
from romulus.agent.assessment import _assessment_input, _report_findings
from romulus.agent.dossier import build_dossier
from romulus.agent.toolbox import Toolbox
from romulus.report.incidents import build_incident_graph
from romulus.report.manifest import coverage_for_hunt, coverage_summary
from romulus.store.db import make_engine, migrate
from romulus.store.repo import Repo
from tests.test_agent_dossier import T, _repo


def _cell(repo, rule, target, partition, state, detail=None):
    repo.set_rule_cell("cov", rule, "1", target, partition, state, 0, 3, detail or {})


@pytest.fixture
def coverage_repo():
    repo = Repo(make_engine(":memory:"))
    migrate(repo.engine)
    repo.create_hunt("cov", {
        "window": {"start": T.isoformat(), "end": (T + timedelta(hours=1)).isoformat()},
        "targets": ["idx", "pcap-src", "empty", "only-split"],
        "pack": {"playbooks": [{"id": "host.a"}, {"id": "host.b"}]},
    }, "digest", "test")
    _cell(repo, "host.a", "idx", "p0", "evaluated_partial", {"reasons": ["one shard timed out"]})
    _cell(repo, "host.b", "idx", "p0", "failed", {"error": "query rejected"})
    _cell(repo, "host.a", "idx", "p1", "no_match_complete")
    _cell(repo, "host.a", "idx", "p2", "planned")
    _cell(repo, "host.b", "idx", "p3", "omitted_budget", {"reasons": ["budget"]})
    _cell(repo, "pcap.r", "arkime-pcap:pcap-src", "p0", "partial", {"reasons": ["cap:10<total:12"]})
    _cell(repo, "host.a", "only-split", "p0", "split")
    yield repo
    repo.engine.dispose()


def test_the_sql_coverage_summary_counts_the_gaps_the_report_lists(coverage_repo):
    report = coverage_for_hunt(coverage_repo, "cov")
    summary = coverage_summary(coverage_repo, "cov", gap_rows=100)
    assert summary["gap_count"] == len(report["gaps"]) == 6
    assert summary["not_assessed_count"] == len(report["not_assessed"])
    assert {(row["target"], row["partition"]) for row in summary["gaps"]} == {
        (gap["target"], gap["partition"]) for gap in report["gaps"]}
    # a target whose only cell was split, and one with no cell, have no coverage at all
    assert summary["targets_without_coverage"] == 2
    assert summary["gaps_by_state"] == {"evaluated_partial": {"cells": 1, "gaps": 1},
                                        "failed": {"cells": 1, "gaps": 1}, "planned": {"cells": 1, "gaps": 1},
                                        "omitted_budget": {"cells": 1, "gaps": 1},
                                        "partial": {"cells": 1, "gaps": 1}}
    first = summary["gaps"][2]
    assert (first["target"], first["partition"], first["rule_count"]) == ("arkime-pcap:pcap-src", "p0", 1)
    shown = coverage_summary(coverage_repo, "cov", gap_rows=3)
    # the rows are bounded; the totals are not
    assert shown["gap_count"] == 6 and shown["gaps_shown"] == 3
    assert [row["target"] for row in shown["gaps"][:2]] == ["empty", "only-split"]


def test_a_bounded_dossier_still_carries_the_hunt_coverage_and_incidents(monkeypatch):
    repo = _repo()
    # coverage cells past their cap alone make the dossier bounded; it never sizes the incident graph
    monkeypatch.setattr(dossier_module, "MATERIALIZE_COVERAGE_LIMIT", 1)
    monkeypatch.setattr(toolbox_module, "MATERIALIZE_COVERAGE_LIMIT", 1, raising=False)
    report = coverage_for_hunt(repo, "h1")
    incidents = build_incident_graph(repo, "h1", _report_findings(repo, "h1"))["incidents"]
    assert report["gaps"] and incidents

    dossier = build_dossier(repo, "h1", token_budget=8_000)
    assert dossier.payload["header"]["status"] == "partial_at_materialization_cap"
    coverage = dossier.payload["scope"]["coverage"]
    assert coverage["summary"]["gap_count"] == len(report["gaps"])
    assert coverage["summary"]["not_assessed_count"] == len(report["not_assessed"])
    assert [(gap["target"], gap["partition"]) for gap in coverage["gaps"]] == [
        (gap["target"], gap["partition"]) for gap in report["gaps"]]
    assert coverage["collections"]["gaps"]["total"] == len(report["gaps"])
    assert dossier.payload["incidents_status"]["status"] == "not_in_dossier"

    result = Toolbox(repo, "h1").execute("list_incidents", {"page": 1})
    assert result["status"] == "complete"
    assert result["counts"]["total"] == len(incidents)
    assert len(result["data"]["incidents"]) == min(len(incidents), toolbox_module.INCIDENT_PAGE_SIZE)

    data = _assessment_input(repo, "h1", token_budget=100_000)["data"]
    assert data["coverage"]["gap_count"] == len(report["gaps"])
    assert data["coverage"]["not_assessed_count"] == len(report["not_assessed"])
    assert [(gap["target"], gap["partition"]) for gap in data["coverage_gaps"]] == [
        (gap["target"], gap["partition"]) for gap in report["gaps"]]
    assert data["incident_count"] == len(incidents)
    repo.engine.dispose()


def test_trimming_the_assess_input_keeps_the_coverage_totals():
    repo = _repo()
    data = _assessment_input(repo, "h1", token_budget=1)["data"]
    assert data["coverage_gaps"] == [] and data["omitted"]["coverage_gaps"] >= 1
    assert data["coverage"]["gap_count"] == len(coverage_for_hunt(repo, "h1")["gaps"]) >= 1
    repo.engine.dispose()


def test_incidents_capped_by_their_own_inputs_say_they_were_not_built(monkeypatch):
    repo = _repo()
    monkeypatch.setattr(dossier_module, "MATERIALIZE_FINDING_LIMIT", 1)
    result = Toolbox(repo, "h1").execute("list_incidents", {"page": 1})
    assert result["status"] == "partial" and result["counts"]["total"] is None
    assessment = result["data"]["assessment"]
    assert assessment["status"] == "unassessed_at_materialization_cap"
    assert "not an absence" in assessment["meaning"]
    repo.engine.dispose()
