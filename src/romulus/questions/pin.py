"""How a hunt run by the question engine is recognised, and the names of the records its run leaves. Free of source
adapters, so the report and the web can read a question hunt without reaching the cluster code."""
from __future__ import annotations

ENGINE_NAME = "questions"
ENGINE_VERSION = "1"
SUMMARY_ACTION = "hunt.questions_summary"       # the run's summary (audit record)
ORIENT_ACTION = "hunt.questions_orient"         # orient's summary, with the questions it could not ask (audit record)
STAGES_NOT_RUN = ("AI agent", "AI triage", "expansion", "baselines", "packets")


def is_question_hunt(hunt: dict | None) -> bool:
    """Whether the hunt (a stored hunt row with its manifest) is run by the question engine."""
    return is_question_manifest((hunt or {}).get("manifest"))


def is_question_manifest(hunt_manifest: dict | None) -> bool:
    return ((hunt_manifest or {}).get("engine") or {}).get("name") == ENGINE_NAME


# A `not_asked` question run is either work this hunt left undone (a hunt cap was reached, or the run was stopped:
# the hunt is partial) or a question this engine does not ask yet (a catalog deferral: it needs pivot questions or
# history, its question is not written yet, ...): listed as not assessed in this engine yet, never a reason for
# partial on its own. The engine marks the first kind by these reason prefixes; a not_asked run without a reason is
# counted as undone work.
UNDONE_REASON_PREFIXES = ("hunt cap reached", "stopped:")
NOT_ASSESSED_YET = "not assessed in this engine yet"
# The reason the engine gives a zero on a positive-only question (its rule cannot prove an absence: a text or list
# match): such a zero is not a negative, and coverage counts it apart from the answered questions.
POSITIVE_ONLY_PREFIX = "positive-only"


def is_deferral(state: str | None, reason: str | None) -> bool:
    """Whether a question run is a question this engine does not ask yet (not work the hunt left undone)."""
    return state == "not_asked" and bool(reason) and not str(reason).startswith(UNDONE_REASON_PREFIXES)
