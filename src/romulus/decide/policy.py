"""Canonical FindingDecision policy shared by every interface (spec section 10)."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from romulus.detect.base import Match
from romulus.evidence.typed import Outcome

POLICY_VERSION = "decide@3"
LANE_ORDER = {"urgent": 0, "high": 1, "lead": 2, "context": 3, "suppressed": 4}
SEV_WEIGHT = {"critical": 40, "high": 30, "medium": 20, "low": 10, "info": 0}
CONF_WEIGHT = {"high": 20, "medium": 10, "low": 0}


@dataclass
class Decision:
    candidate_id: str
    admitted: bool
    lane: str
    severity: str
    confidence: str
    priority: float
    priority_reasons: list[str]
    gates: dict[str, str]                    # gate -> pass | fail:<why> | n/a
    notes: list[str] = field(default_factory=list)


def candidate_group_id(rule_id: str, group_key: str, hunt_id: str) -> str:
    """Resolve a documented group identity without constructing an evidence view."""
    return hashlib.sha256(f"{hunt_id}|{rule_id}|{group_key}".encode()).hexdigest()[:20]


def candidate_id(m: Match, hunt_id: str) -> str:
    """Stable identity within a hunt: hunt + rule + exact evidence (or documented aggregate group key).
    Scoped to the hunt so re-hunting the same data creates that hunt's own candidates. The evidence is the finding's
    own records: records cited only to support what its claim states (`Match.context_ids`) do not name it, so two
    findings about different records stay apart, and one finding stays one whatever context it cites."""
    ident = m.group_key or "|".join(sorted(r.key for e in m.events if e.id not in m.context_ids for r in e.raw))
    if not ident and m.citation_unavailable:
        ident = m.identity_key
    return candidate_group_id(m.playbook_id, ident, hunt_id)


def publishable(decision: Decision) -> bool:
    """Whether a decided match is stored as a finding: admitted, or a cited positive whose admission is incomplete
    and is kept as a lead for review. A match with nothing citable is not."""
    return decision.admitted or decision.lane != "context"


def decide(m: Match, hunt_id: str) -> Decision:
    gates: dict[str, str] = {}
    notes: list[str] = []
    gates["observation"] = "pass" if m.events else "fail:no events"
    gates["provenance"] = "pass" if m.events and all(e.raw for e in m.events) else "fail:missing raw reference"
    gates["predicate_fields"] = "pass" if m.predicate and all(p.origin for p in m.predicate) \
        else "fail:predicate lacks field lineage"
    gates["entity_time"] = "pass" if m.events and m.events[0].host or m.entities else "fail:no affected entity"
    # A mention (a tool or indicator named in text) is never an action finding. It is still kept visible when it
    # is associated with an attack: admitted, capped at lead, and worded as a mention by its rule.
    gates["claim_type"] = "pass" if m.claim_type != "mention" else "pass:mention (capped at lead, not an action)"

    lane = m.proposed_lane
    severity = m.severity
    if m.claim_type == "mention":
        if lane in ("urgent", "high"):
            lane = "lead"
            notes.append("lane capped at lead: a mention is not an action")
        if severity in ("critical", "high"):
            severity = "medium"
            notes.append("severity capped at medium: a mention is not an action")
    confidence = m.confidence
    # Outcome semantics: a direct action claim's lane is judged on the operation it is about, never on a record it
    # cites only in support. Its subject records are its own records (`Match.context_ids` excluded): the claim's
    # operation succeeded when any of them succeeded, so an earlier refusal or retry it cites never lowers its lane.
    # The lane is lowered only when none succeeded and one failed (an attempt), and from urgent when none succeeded and
    # the outcome is unknown. A rule that has already judged the outcome over every record it counted
    # (`Match.outcome_judged`) keeps its lane: its cited records may be a sample of what it counted. Confidence is
    # lowered whenever any cited record failed, whatever the lane: only the lane follows the claimed operation, so a
    # finding whose lane does not change keeps the same confidence and priority.
    if m.claim_type == "observed_action":
        subject = [e for e in m.events if e.id not in m.context_ids] or m.events
        outcomes = {e.outcome for e in subject}
        if any(e.outcome == Outcome.failure for e in m.events):
            confidence = "medium" if confidence == "high" else confidence
        if Outcome.success in outcomes:
            gates["outcome"] = "pass"
            if Outcome.failure in {e.outcome for e in m.events}:
                notes.append("Some cited records record a failed operation (an earlier attempt, refusal or "
                             "supporting record); the operation this finding is about succeeded.")
        elif m.outcome_judged:
            gates["outcome"] = "pass:outcome judged by the rule over every record it counted"
        elif Outcome.failure in outcomes:
            gates["outcome"] = "pass:failed operation (worded as attempt)"
            if lane in ("urgent", "high"):
                lane = "lead"
                notes.append("lane lowered: the recorded operation failed")
        elif Outcome.unknown in outcomes:
            gates["outcome"] = "pass:outcome unknown (stated in claim)"
            if lane == "urgent":
                lane = "high"
                notes.append("lane lowered from urgent: outcome unknown")
        else:
            gates["outcome"] = "pass"
    else:
        gates["outcome"] = "n/a"
    # the caveats of the records the predicate is read from (a cited anchor or link record's caveat is about that
    # record, not about this claim)
    origins = {field.origin.split(":", 1)[0] for field in m.predicate}
    for e in m.events:
        if e.caveats and any(r.native_id in origins for r in e.raw):
            notes.extend(sorted(set(e.caveats)))
            break
    admitted = all(not v.startswith("fail") for v in gates.values())
    if not admitted and not m.citation_unavailable:
        failed = [f"{gate} ({verdict[5:]})" for gate, verdict in gates.items() if verdict.startswith("fail")]
        if gates["observation"].startswith("fail") or gates["provenance"].startswith("fail") or lane == "context":
            lane = "context"            # nothing citable: no record, or a record without its raw reference
        else:
            # The rule's positive cites its records but a predicate field or the affected entity is incomplete: it
            # stays visible for review, never above lead, saying what is missing.
            if lane in ("urgent", "high"):
                lane = "lead"
            if severity in ("critical", "high"):
                severity = "medium"
            notes.append("Admission is incomplete: " + ", ".join(failed) + "; kept as a lead for review.")
    elif m.citation_unavailable:
        coverage = "a surviving reference is retained" if m.events else "no citation could be retained"
        notes.append(f"Citation coverage is partial: {coverage}; lane reflects the computed positive.")

    reasons = [f"severity {severity} (+{SEV_WEIGHT[severity]})", f"confidence {confidence} (+{CONF_WEIGHT[confidence]})"]
    score = SEV_WEIGHT[severity] + CONF_WEIGHT[confidence]
    if m.claim_type == "observed_action":
        score += 10
        reasons.append("direct observed action (+10)")
    if lane == "urgent":
        score += 20
        reasons.append("urgent lane (+20)")
    return Decision(candidate_id=candidate_id(m, hunt_id), admitted=admitted, lane=lane, severity=severity,
                    confidence=confidence, priority=float(score), priority_reasons=reasons, gates=gates,
                    notes=notes + m.notes)
