"""Create, run and resume a question hunt.

A question hunt is created like any hunt (the same source inventory, manifest, indicator, Sigma and mention pins), with
`manifest["engine"]` naming this engine, so the report finds every key it reads. Its run claims the hunt's lease,
heartbeats through the engine, honours an analyst's stop at the engine's safe points, writes every answer through the
lead board to the store, ranks the board and ends the hunt honestly: `partial` when a cap was reached, a question
ended unresolved or was not asked, or the run was stopped. The AI agent, expansion, baselines, packets and AI triage do
not run on a question hunt. A resume asks every question again from the start.

A source whose name matches a protected index pattern (`guard.protected_patterns`) is never requested: not profiled
when the hunt is created (its name is kept in `manifest["engine"]["protected_targets"]`), not profiled before a run or
a resume (the patterns are read again then, so one added since the hunt was created holds too), and handed to the
engine by name only, which records it as a source that was not read.
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta

from romulus.config import Settings
from romulus.questions.board import LeadBoard
from romulus.questions.pin import (
    ENGINE_NAME,
    ENGINE_VERSION,
    STAGES_NOT_RUN,
    SUMMARY_ACTION,
    UNDONE_REASON_PREFIXES,
    is_question_hunt,
)
from romulus.store.leads import LeadStore, plain

log = logging.getLogger("romulus.questions")

__all__ = [
    "AGENT_REFUSED",
    "ENGINE_NAME",
    "ENGINE_VERSION",
    "STAGES_NOT_RUN",
    "SUMMARY_ACTION",
    "create_question_hunt",
    "is_question_hunt",
    "resume_question_hunt",
    "run_question_hunt",
    "status_text",
]
# question states that leave the hunt partial: an answer cut at its stream cap and a question that could not be
# answered. A `not_asked` run leaves it partial only when a hunt cap or a stop left it unasked (pin.UNDONE_REASON_
# PREFIXES); a question this engine does not ask yet (a catalog deferral) is listed as not assessed, not partial.
PARTIAL_STATES = ("stream_partial", "unresolved")
AGENT_REFUSED = ("the question engine runs without the AI agent: start the hunt without --agent (or use the default "
                 "engine for an agent hunt)")


def create_question_hunt(s: Settings, start: datetime, end: datetime, created_by: str, style: str = "broad",
                         hypothesis: str = "", original_input: dict | None = None,
                         ai_agent: bool | None = None) -> str:
    """Create a planned question hunt; returns its id. The agent is refused, not silently dropped."""
    if ai_agent:
        raise ValueError(AGENT_REFUSED)
    from romulus.content.indicator_lists import IndicatorLists
    from romulus.content.mention_patterns import load_mention_patterns, pattern_pin
    from romulus.content.sigma_store import SigmaRules
    from romulus.detect import netdef
    from romulus.detect.indicators import default_indicators
    from romulus.hunt.expansion import PER_ANCHOR_SOURCE_QUERIES
    from romulus.hunt.manifest import build_manifest, new_hunt_id
    from romulus.hunt.run import ai_agent_entry, arkime_profile_fields, network_coverage_entry, open_repo
    from romulus.questions.guard import is_protected, protected_patterns
    from romulus.site import load_site_facts
    from romulus.sources.es import ElasticClient
    from romulus.sources.models import Window
    from romulus.sources.profile import build_profile
    from romulus.store.db import digest

    # the indicator lists every hunt matches: when they did not load, no hunt is created
    default_indicators()
    repo = open_repo(s)
    window = Window(start=start, end=end)
    client = ElasticClient(s)
    profiles, targets, contracts = {}, [], {}
    site_facts = load_site_facts(s.home)
    if not s.es_index_patterns:
        raise ValueError("no ES_INDEX_PATTERNS configured: nothing to hunt")
    # sources this engine never reads: none is resolved, profiled or given a contract, so nothing below requests one
    protected = protected_patterns(s)
    left_out: set[str] = set()
    for pat in s.es_index_patterns:
        if is_protected(pat, protected):
            left_out.add(pat)
            continue
        resolved = client.resolve(pat)
        if not resolved:
            raise ValueError(f"source pattern {pat!r} resolves to no index or data stream; fix the "
                             f"configuration or remove the pattern before hunting")
        for target in resolved:
            if is_protected(target, protected):
                left_out.add(target)
                continue
            options = ({"site_facts": site_facts}
                       if target in (site_facts.content.get("zeek") or {}).get("plain_sources", {}) else {})
            prof, contract = build_profile(client, target, **options)
            profiles[target] = prof.model_dump(mode="json")
            contracts[target] = contract
            targets.append(target)
    if not targets:
        raise ValueError("every configured source matches a protected index pattern "
                         "(ROMULUS_PROTECTED_INDEX_PATTERNS): nothing to hunt")
    manifest = build_manifest(s, window, original_input or {"start": start.isoformat(), "end": end.isoformat()},
                              style, targets, profiles, hypothesis, ai_agent=ai_agent_entry(s, False),
                              site_facts=site_facts)
    manifest["internal_networks"]["coverage"] = network_coverage_entry(
        client, contracts, netdef.SiteNetworks.from_record(manifest["internal_networks"]), window)
    baseline = manifest["baseline"]
    baseline["store_cut_digest"] = repo.baseline_store_cut_digest(
        site=baseline["site"], targets=targets, specs=baseline["specs"],
        start=window.start - timedelta(days=int(baseline["history_days"])), end=window.start,
    )
    manifest["expansion"] = {
        "enabled": False, "max_depth": 0, "per_anchor_source_queries": PER_ANCHOR_SOURCE_QUERIES,
        "max_source_queries": s.expansion_max_source_queries, "wall_clock_minutes": s.expansion_wall_clock_minutes,
    }
    manifest["indicator_lists"] = IndicatorLists(repo).pin()
    manifest["sigma_rules"] = SigmaRules(repo).pin()
    manifest["mention_patterns"] = pattern_pin(load_mention_patterns(settings=s))
    manifest["engine"] = {"name": ENGINE_NAME, "version": ENGINE_VERSION}
    if left_out:
        manifest["engine"]["protected_targets"] = sorted(left_out)
    hid = new_hunt_id()
    repo.create_hunt(hid, manifest, digest(manifest), created_by)
    arkime = arkime_profile_fields(s, [target for target in targets
                                       if getattr(contracts[target], "time_field", None) == "firstPacket"])
    for target, p in profiles.items():
        repo.save_profile(hid, {**p, **arkime[target]} if target in arkime else p)
    return hid


def _partial_reasons(summary: dict, states: dict[str, int], stopped: str | None, *, undone: int = 0,
                     cut_views: int = 0) -> list[str]:
    """Why the hunt is partial (empty: it is not). `undone`: not_asked runs a cap or a stop left unasked;
    `cut_views`: network views cut at their row limit."""
    reasons = []
    if stopped:
        reasons.append(f"stopped by an analyst ({stopped}); resuming the hunt asks every question again")
    caps = summary.get("caps_reached") or summary.get("caps") or []
    if isinstance(caps, dict):
        caps = [name for name, reached in caps.items() if reached]
    if caps:
        reasons.append("hunt cap reached: " + ", ".join(str(cap) for cap in caps))
    engine_reasons = [str(item) for item in summary.get("partial_reasons") or [] if item]
    if summary.get("partial") is True and not caps and not engine_reasons and not stopped:
        engine_reasons.append("the engine reported its run partial")
    for state in PARTIAL_STATES:
        if states.get(state):
            reasons.append(f"{states[state]} question(s) {state.replace('_', ' ')}")
    if undone:
        reasons.append(f"{undone} question(s) not asked: a hunt cap or a stop left them unasked")
    if cut_views:
        reasons.append(f"{cut_views} network view(s) cut at their row limit")
    # the engine's own words for why its run was partial, after the counts (repeats left out)
    reasons += [item for item in engine_reasons if item not in reasons and (not stopped or stopped not in item)]
    return reasons


def run_question_hunt(s: Settings, hunt_id: str, *, claimed_owner: str | None = None, resume: bool = False) -> dict:
    """Run a question hunt (claimed now, or already claimed by `claimed_owner`) to its end. `resume`: the hunt ran
    before; every question-engine row it stored is cleared and every question is asked again, and its sources must
    still have the role and OS family the hunt recorded."""
    from romulus.hunt.controls import HuntStopped, StopWatch
    from romulus.hunt.run import _contracts, _lease_seconds, open_repo
    from romulus.hunt.site_networks import install_for_hunt
    from romulus.questions.guard import is_protected, protected_patterns
    from romulus.site import ensure_site_unchanged
    from romulus.sources.es import ElasticClient
    from romulus.sources.models import Window

    repo = open_repo(s)
    hunt = repo.get_hunt(hunt_id)
    if hunt is None:
        raise KeyError(hunt_id)
    if not is_question_hunt(hunt):
        raise ValueError(f"hunt {hunt_id} is not a question hunt")
    manifest = hunt["manifest"]
    ensure_site_unchanged(s.home, manifest.get("site"))
    install_for_hunt(s, hunt_id, manifest)
    lease = _lease_seconds(s)
    if claimed_owner is None:
        owner = repo.claim_hunt(hunt_id, lease)["lease_owner"]
    else:
        if hunt["execution_state"] != "running" or hunt["lease_owner"] != claimed_owner:
            raise RuntimeError("hunt start ownership changed before execution")
        repo.heartbeat_hunt(hunt_id, lease, owner_token=claimed_owner)
        owner = claimed_owner
    window = Window(start=datetime.fromisoformat(manifest["window"]["start"]),
                    end=datetime.fromisoformat(manifest["window"]["end"]))
    client = ElasticClient(s)
    hunt = repo.get_hunt(hunt_id)
    # the protected patterns as they are now: a source they match is not profiled before the run (a hunt created
    # before a pattern was set still lists it among its targets). The engine gets every source the hunt named, the
    # ones left out when it was created too, and records each protected one as not read.
    protected = protected_patterns(s)
    readable = [target for target in manifest["targets"] if not is_protected(target, protected)]
    named = list(dict.fromkeys([*manifest["targets"],
                                *((manifest.get("engine") or {}).get("protected_targets") or [])]))
    profiled = {**hunt, "manifest": {**manifest, "targets": readable}}
    try:
        contracts = _contracts(s, repo, {**profiled, "_resume_scope_check": True} if resume else profiled, client,
                               owner)
    except Exception as exc:
        repo.audit("system", SUMMARY_ACTION, hunt_id, {"run": {"finished": False,
                                                                "error": f"source preflight error: {exc}"[:500]}},
                   owner_token=owner)
        repo.set_hunt_state(hunt_id, "failed", owner_token=owner, stop_reason=f"source preflight error: {exc}")
        raise
    store = LeadStore(repo.engine)
    board = LeadBoard(repo, hunt_id, owner_token=owner)
    watch = StopWatch(repo, hunt_id, ("hunt",))

    def heartbeat():
        repo.heartbeat_hunt(hunt_id, lease, owner_token=owner)

    def fail(stage: str, exc: BaseException) -> None:
        """End the hunt failed, naming the stage and the error, so it never waits as running for its lease to
        expire. A lost lease leaves the hunt to its new owner; the original error is raised either way."""
        log.exception("question hunt %s failed in %s", hunt_id, stage)
        try:
            repo.audit("system", SUMMARY_ACTION, hunt_id, {"run": {
                "finished": False, "stage": stage, "error": f"{type(exc).__name__}: {exc}"[:500]}},
                owner_token=owner)
            repo.set_hunt_state(hunt_id, "failed", owner_token=owner, stop_reason=f"{stage} error: {exc}"[:500])
        except Exception:
            log.exception("could not record question hunt %s's failure", hunt_id)

    try:
        # a run that starts again asks every question anew: nothing of an earlier run is mixed into its answers
        store.clear(hunt_id, owner_token=owner, heartbeat=heartbeat)
    except Exception as exc:
        fail("clearing the earlier run", exc)
        raise
    stopped = None
    try:
        from romulus.questions.engine import run_questions
        summary = run_questions(client, manifest, named, contracts, window, board,
                                stop_check=watch, heartbeat=heartbeat) or {}
        if summary.get("stopped"):
            stopped = summary["stopped"] if isinstance(summary["stopped"], str) else (watch() or "stop requested")
    except HuntStopped as stop:
        stopped, summary = stop.detail, {}
    except Exception as exc:
        fail("question engine", exc)
        raise
    try:
        board_counts = board.finish(heartbeat=heartbeat)
        totals = store.question_totals(hunt_id)
        undone, _deferred = store.not_asked_split(hunt_id, UNDONE_REASON_PREFIXES)
        reasons = _partial_reasons(summary, totals["states"], stopped, undone=undone,
                                   cut_views=store.partial_view_count(hunt_id))
        state = "partial" if reasons else "completed_within_scope"
        result = "leads_only" if board_counts["entries"] else "no_qualifying_observation_in_assessed_scope"
        repo.audit("system", SUMMARY_ACTION, hunt_id, {
            **plain(summary),
            "run": {"finished": stopped is None, "stopped": stopped, "partial_reasons": reasons},
            "board": board_counts, "question_runs": {"total": totals["questions"], "states": totals["states"]},
        }, owner_token=owner)
        # the report's agent record: this engine runs without the agent
        repo.audit("system", "hunt.agent_summary", hunt_id, {"status": "disabled", "mode": "off"},
                   owner_token=owner)
        stop_reason = "; ".join(reasons[:10]) or "every question asked was answered within its budget"
        repo.set_hunt_state(hunt_id, state, owner_token=owner, detection_result=result,
                            stop_reason=stop_reason[:2000])
    except Exception as exc:
        fail("ranking and recording the board", exc)
        raise
    if stopped:
        watch.honor("questions")
        repo.honor_open_stops(hunt_id, "questions")
    else:
        try:
            repo.mark_stops_unapplied(hunt_id)
        except Exception:
            log.exception("could not close hunt %s's unapplied stop requests", hunt_id)
    return {"hunt_id": hunt_id, "execution_state": state, "detection_result": result, "partial_reasons": reasons,
            "board": board_counts, "questions": totals, "summary": plain(summary),
            **({"stopped": stopped} if stopped else {})}


def resume_question_hunt(s: Settings, hunt_id: str, *, actor: str = "system", on_claimed=None) -> dict:
    """Run a partial, failed or abandoned (lease expired) question hunt again from the start. `on_claimed()` runs
    once this resume holds the lease. A stop requested before the resume claimed the hunt no longer applies."""
    from romulus.hunt.run import _lease_seconds, open_repo
    repo = open_repo(s)
    hunt = repo.get_hunt(hunt_id)
    if hunt is None:
        raise KeyError(hunt_id)
    if not is_question_hunt(hunt):
        raise ValueError(f"hunt {hunt_id} is not a question hunt")
    if hunt["execution_state"] == "completed_within_scope":
        raise ValueError(f"hunt {hunt_id} is complete: every question was answered; start a new hunt to ask again")
    before = (repo.latest_stop(hunt_id) or {}).get("id")
    owner = repo.claim_hunt(hunt_id, _lease_seconds(s), resume=True)["lease_owner"]
    if on_claimed is not None:
        on_claimed()
    repo.clear_stops(hunt_id, actor, up_to_id=before)
    return run_question_hunt(s, hunt_id, claimed_owner=owner, resume=True)


def status_text(repo, hunt_id: str) -> str:
    """One status line's question-engine part: entries by kind, questions by state, locators."""
    store = LeadStore(repo.engine)
    kinds = store.entry_counts(hunt_id)
    states = store.question_totals(hunt_id)["states"]
    return (f"engine=questions entries={sum(kinds.values())} "
            + "(" + (",".join(f"{kind}:{n}" for kind, n in kinds.items()) or "none") + ") "
            + "questions=" + (",".join(f"{state}:{n}" for state, n in states.items()) or "none")
            + f" locators={store.locator_count(hunt_id)}")
