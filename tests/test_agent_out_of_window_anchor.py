"""An anchor finding observed outside the hunt window (a connection that began before it, say) has only the wider
link windows, or none: get_finding, follow_link and the orient dossier answer honestly instead of failing."""
from __future__ import annotations

import json
from datetime import timedelta

from romulus.agent.aliases import AliasBook
from romulus.agent.dossier import _expansion
from romulus.agent.toolbox import FOLLOW_LINK_KINDS, Toolbox
from romulus.hunt.agent_tools import HuntToolExecutor
from romulus.hunt.links import LinkFetcher
from tests.test_agent_toolbox import T
from tests.test_agent_toolbox import _repo as toolbox_repo
from tests.test_expansion_links import FakePivot


def _executor(repo, start, end):
    pivot = FakePivot([])
    pivot.source_queries = 0
    return pivot, HuntToolExecutor(repo, "h1", pivot, LinkFetcher(pivot, start, end), start, end)


def _agent_links(repo):
    return [row for row in repo.expansion_links("h1") if row["link_type"].startswith("agent_follow_")]


def test_an_anchor_ten_minutes_before_the_window_is_planned_on_its_wider_windows():
    repo = toolbox_repo(2)                                  # finding-00 is observed at T
    start, end = T + timedelta(minutes=10), T + timedelta(hours=3)
    pivot, executor = _executor(repo, start, end)
    _, inside = _executor(toolbox_repo(2), T - timedelta(minutes=10), end)

    kinds = executor.followable_links("finding-00")
    # the same typed keys decide it: the anchor's records carry an account, a host and no process ID
    assert kinds == inside.followable_links("finding-00")
    assert "account" in kinds and "process_lineage" not in kinds
    toolbox = Toolbox(repo, "h1", executor=executor, session_id="s1")
    finding = toolbox.execute("get_finding", {"finding": "F1"})["data"]["finding"]
    assert finding["follow_link_kinds"] == list(kinds)

    # the default window does not reach the hunt: a named partial, no source query, no link written
    result = executor.follow_link("s1", "finding-00", "account", None)
    assert result.status == "partial"
    assert result.anchor_event_ids == ["event-0"]
    reason = " ".join(result.reasons)
    assert reason.startswith("windows inside the hunt: anchor ±30 min, anchor ±2 h; the anchor ±5 min window")
    assert "no record was found or ruled out" in reason
    assert "anchor ±30 min" in reason and "anchor ±2 h" in reason
    assert pivot.calls == [] and _agent_links(repo) == []
    through_tool = toolbox.execute("follow_link", {"anchor": "F1", "link_type": "account"})
    assert through_tool["status"] == "partial", through_tool
    assert "lies outside the hunt window" in json.dumps(through_tool)
    assert pivot.calls == [] and _agent_links(repo) == []

    # a window that does reach the hunt is followed, clipped to the hunt window
    followed = executor.follow_link("s1", "finding-00", "account", "anchor ±30 min")
    assert followed.status != "failed"
    (link,) = _agent_links(repo)
    assert link["window_label"] == "anchor ±30 min"
    assert link["window_start"].replace(tzinfo=start.tzinfo) == start


def test_an_anchor_no_window_reaches_offers_every_kind_and_each_answers_partial():
    repo = toolbox_repo(2)
    start = T + timedelta(hours=3)
    pivot, executor = _executor(repo, start, start + timedelta(hours=1))
    assert executor.followable_links("finding-00") == FOLLOW_LINK_KINDS
    for label in (None, "anchor ±30 min", "anchor ±2 h"):
        result = executor.follow_link("s1", "finding-00", "process_lineage", label)
        assert result.status == "partial"
        assert result.reasons[0].startswith("windows inside the hunt: none;")
    assert pivot.calls == [] and _agent_links(repo) == []


def test_the_orient_dossier_marks_an_unexpanded_out_of_window_anchor():
    repo = toolbox_repo(2)
    repo.save_expansion_anchor({
        "id": "finding-01", "hunt_id": "h1", "candidate_id": "finding-01", "depth": 0, "parent_anchor_id": None,
        "host": "web01", "lane": "high", "severity": "high", "ts": T + timedelta(seconds=1), "status": "pending",
        "reasons": [],
    })
    _pivot, executor = _executor(repo, T + timedelta(minutes=10), T + timedelta(hours=3))
    section = _expansion(repo, "h1", AliasBook(repo, "h1"), executor.followable_links)
    marked = [item for item in section["link_tiers_not_reached"] if item.get("followable")]
    assert {item["link_type"] for item in marked} >= {"account"}
