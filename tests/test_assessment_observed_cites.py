"""An assessment sentence labelled observed must rest on a record of the action: one citing only an entity (a name)
or an incident (a grouping) is downgraded to inferred in every section, and counted."""
from __future__ import annotations

from datetime import UTC, datetime

import pytest

from romulus.agent.aliases import AliasBook
from romulus.agent.assessment import check_assessment
from romulus.evidence.typed import Outcome, TypedEvent, fv
from romulus.store.db import make_engine, migrate
from romulus.store.repo import Repo

EMPTY = {"overall": [], "key_steps": [], "narrative": [], "confidence": {"overall": "low", "reasons": []},
         "alternatives": [], "gaps": [], "next_checks": []}
TEXT = "The host ran a credential dumping tool."


def _repo() -> tuple[Repo, AliasBook]:
    repo = Repo(make_engine(":memory:"))
    migrate(repo.engine)
    repo.create_hunt("h1", {"window": {}, "targets": []}, "d", "test")
    event = TypedEvent(id="ev1", family="process_exec", ts=datetime(2024, 11, 18, 14, 0, tzinfo=UTC),
                       host="web01", outcome=Outcome.success, fields={"process.argv": fv(["id"], "fixture")},
                       raw=[], normalizer="test@1")
    repo.save_evidence("h1", [event], {}, None)
    repo.save_candidate({
        "id": "det", "hunt_id": "h1", "rule_id": "host.test", "rule_version": "1",
        "claim": "A process execution finding", "claim_type": "observed_action",
        "event_ids": [], "context_event_ids": [], "predicate_fields": [], "entities": [["host", "web01", "host"]],
        "ts": None, "severity": "high", "confidence": "high", "lane": "high", "priority": 2.0,
        "priority_reasons": [], "gate_results": {}, "benign_alternatives": [], "next_checks": [],
        "group_key": "det", "source_case_id": None, "source_anchor_id": None, "source_link_id": None,
    })
    return repo, AliasBook(repo, "h1")


def _entity(repo: Repo) -> str:
    return repo.entity_for("h1", "host", "web01")["id"]


def _body(section: str, sentence: dict) -> dict:
    body = {**EMPTY, "confidence": {"overall": "low", "reasons": []}}
    if section == "key_steps":
        body["key_steps"] = [{"time": None, "tactic": None, "sentence": sentence}]
    elif section == "confidence":
        body["confidence"]["reasons"] = [sentence]
    else:
        body[section] = [sentence]
    return body


def _checked(checked: dict, section: str) -> dict:
    if section == "key_steps":
        return checked["key_steps"][0]["sentence"]
    if section == "confidence":
        return checked["confidence"]["reasons"][0]
    return checked[section][0]


SECTIONS = ("overall", "key_steps", "confidence", "alternatives", "gaps", "next_checks")


@pytest.mark.parametrize("section", SECTIONS)
@pytest.mark.parametrize("kind", ["N", "I", "N+I"])
def test_an_observed_sentence_citing_only_an_entity_or_incident_is_inferred(section, kind):
    repo, aliases = _repo()
    cites = {"N": [aliases.alias_for("N", _entity(repo))], "I": [aliases.alias_for("I", "I-abc")],
             "N+I": [aliases.alias_for("N", _entity(repo)), aliases.alias_for("I", "I-abc")]}[kind]
    checked, counts = check_assessment(repo, "h1", _body(section, {"text": TEXT, "cites": cites,
                                                                   "kind": "observed"}))
    assert _checked(checked, section)["kind"] == "inferred"
    assert counts["downgraded_observed"] == 1


@pytest.mark.parametrize("section", SECTIONS)
def test_an_observed_sentence_that_also_cites_a_deterministic_finding_stays_observed(section):
    repo, aliases = _repo()
    cites = [aliases.alias_for("N", _entity(repo)), aliases.alias_for("I", "I-abc"), aliases.alias_for("F", "det")]
    checked, counts = check_assessment(repo, "h1", _body(section, {"text": TEXT, "cites": cites,
                                                                   "kind": "observed"}))
    assert _checked(checked, section)["kind"] == "observed"
    assert "downgraded_observed" not in counts
