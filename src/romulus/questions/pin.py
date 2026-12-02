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
