"""The assess call's input is trimmed to its token budget with each card serialized once: the work grows with the
input, not with the input times the cards removed. Measured as characters serialized, never as time."""
from __future__ import annotations

import json
import random
from datetime import UTC, datetime, timedelta

import pytest

import romulus.agent.assessment as assessment
from romulus.agent.assessment import _assessment_input, _dumped, _SerializedSize
from romulus.agent.provider.base import estimate_tokens
from romulus.store.db import make_engine, migrate
from romulus.store.repo import Repo

T = datetime(2024, 11, 18, 14, 0, tzinfo=UTC)


def _repo(findings: int) -> Repo:
    repo = Repo(make_engine(":memory:"))
    migrate(repo.engine)
    repo.create_hunt("h1", {"window": {}, "targets": [], "ai_agent": {"requested": True}}, "d", "test")
    repo.set_hunt_state("h1", "running")
    repo.set_hunt_state("h1", "completed_within_scope", detection_result="leads_only", stop_reason="scope")
    for index in range(findings):
        repo.save_candidate({
            "id": f"finding-{index:05d}", "hunt_id": "h1", "rule_id": "host.test", "rule_version": "1",
            "claim": f"A process execution was recorded on host {index} " + "x" * 120,
            "claim_type": "observed_action", "event_ids": [], "context_event_ids": [], "predicate_fields": [],
            "entities": [["host", f"web{index:05d}", "host"]], "ts": T + timedelta(seconds=index),
            "severity": "high", "confidence": "high", "lane": "high" if index % 3 else "lead",
            "priority": float(index % 17), "priority_reasons": [], "gate_results": {}, "benign_alternatives": [],
            "next_checks": [], "group_key": f"g{index}", "source_case_id": None, "source_anchor_id": None,
            "source_link_id": None,
        })
    return repo


class _CountingJson:
    """The json module as the assessment module sees it, counting the characters each dumps call produces."""

    def __init__(self):
        self.chars = 0

    def dumps(self, *args, **kwargs):
        text = json.dumps(*args, **kwargs)
        self.chars += len(text)
        return text

    def __getattr__(self, name):
        return getattr(json, name)


def _serialized(monkeypatch, findings: int, budget: int) -> tuple[int, dict]:
    repo = _repo(findings)
    counting = _CountingJson()
    monkeypatch.setattr(assessment, "json", counting)
    context = _assessment_input(repo, "h1", token_budget=budget)
    monkeypatch.setattr(assessment, "json", json)
    return counting.chars, context["data"]


def test_trimming_serializes_each_card_once(monkeypatch):
    full_chars, full = _serialized(monkeypatch, 400, 10_000_000)
    assert len(full["incidents"]) == 400 and "omitted" not in full
    size = len(_dumped(full))
    # a budget that keeps a tenth of the cards: about 360 cards are removed one at a time
    chars, trimmed = _serialized(monkeypatch, 400, estimate_tokens("x" * (size // 10)))
    assert 0 < len(trimmed["incidents"]) < 60
    assert trimmed["omitted"]["lower_lane_incidents"] == 400 - len(trimmed["incidents"])
    assert estimate_tokens(_dumped(trimmed)) <= estimate_tokens("x" * (size // 10))
    # removing the cards costs no more than serializing the input a few times (once per card removed before)
    assert chars < 4 * size, (chars, size)


@pytest.mark.parametrize("seed", range(40))
def test_the_kept_length_is_the_serialized_length(seed):
    rng = random.Random(seed)
    words = ["a", "é", "☃", "x" * 30, "quote\"d", "line\nbreak", "\\"]
    output = {
        "triage": {"state": rng.choice(words)},
        **{key: [{"alias": f"{key}{i}", "text": rng.choice(words), "n": rng.random(),
                  "when": T, "list": [rng.choice(words) for _ in range(rng.randint(0, 3))]}
                 for i in range(rng.randint(0, 8))]
           for key in ("incidents", "hypotheses", "agent_links", "agent_findings", "coverage_gaps")},
    }
    if rng.random() < 0.5:
        output["investigation_limits"] = {"meaning": rng.choice(words)}
    size = _SerializedSize(output, ("incidents", "hypotheses", "agent_links", "agent_findings", "coverage_gaps"))
    assert size.chars() == len(_dumped(output))
    for step in range(30):
        filled = [key for key in size.items if output[key]]
        if not filled:
            break
        key = rng.choice(filled)
        size.pop(key, rng.randrange(len(output[key])) if rng.random() < 0.3 else -1)
        output["omitted"] = {"message": rng.choice(words) * step, key: step}
        assert size.chars() == len(_dumped(output))
