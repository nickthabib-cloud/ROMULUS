"""Command-line entry point (`romulus ...`). Thin: parses arguments and calls services."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from romulus.config import (
    SettingsError,
    load_settings,
    session_secret_problem,
    triage_model,
    with_agent_model,
)

EXIT_OK, EXIT_FAIL, EXIT_USAGE = 0, 1, 2
# the web server ended without ever having started serving (the status uvicorn itself uses for that): not a refusal
# of the configuration
EXIT_NOT_STARTED = 3


def _env_file(args) -> Path:
    if args.env_file:
        return Path(args.env_file)
    home = os.environ.get("ROMULUS_HOME", str(Path.home() / "romulus"))
    p = Path(home) / ".env"
    return p if p.exists() else Path(".env")


def _settings(args):
    """The run's settings: the .env, with --agent-model (where the command takes it) replacing AGENT_MODEL for this
    run only. Raises ValueError for a malformed model id."""
    return with_agent_model(load_settings(_env_file(args)), getattr(args, "agent_model", None))


def _positive_seconds(value: str) -> float:
    try:
        seconds = float(value)
    except ValueError:
        seconds = 0.0
    if not 0 < seconds <= 86_400:
        raise argparse.ArgumentTypeError("a number of seconds above 0 and at most 86400")
    return seconds


def cmd_doctor(args) -> int:
    from romulus.doctor import Check, run_all
    env = _env_file(args)

    def show(c) -> None:
        mark = {"ok": "OK  ", "warn": "WARN", "fail": "FAIL"}[c.status]
        print(f"[{mark}] {c.name:32} {c.detail}", flush=True)

    try:
        s = _settings(args)
    except SettingsError as exc:
        # settings that do not load are doctor's first failure: nothing else can be checked until they are fixed
        failed = Check("settings", "fail", str(exc))
        if args.json:
            print(json.dumps([failed.__dict__], indent=2))
        else:
            show(failed)
        return EXIT_FAIL
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_USAGE

    # each line is printed as its check finishes, so a slow check is visible while it runs
    checks = run_all(s, env, check_seconds=getattr(args, "check_timeout", None),
                     on_check=None if args.json else show)
    if args.json:
        print(json.dumps([c.__dict__ for c in checks], indent=2))
    return EXIT_FAIL if any(c.status == "fail" for c in checks) else EXIT_OK


def _ai_agent_line(result: dict) -> str:
    ai = result.get("ai_agent") or {}
    line = f"AI agent: {ai.get('status', 'unknown')}"
    if ai.get("reason"):
        line += f" ({ai['reason']})"
    if ai.get("status") != "completed":
        line += "; the deterministic results do not depend on it"
    return line


# --agent-* override flag -> agent limit (romulus.agent.hunt_budget.LIMITS)
BUDGET_FLAGS = {"agent_max_calls": "max_calls", "agent_max_tokens": "max_tokens",
                "agent_max_cost_usd": "max_cost_usd", "agent_max_source_queries": "max_source_queries",
                "agent_max_initial_hypotheses": "max_initial_hypotheses", "agent_max_hypotheses": "max_hypotheses",
                "agent_max_sessions_per_hypothesis": "max_sessions_per_hypothesis",
                "agent_max_tool_calls_per_session": "max_tool_calls_per_session"}


def _cli_user() -> str:
    return os.environ.get("USER") or os.environ.get("USERNAME") or "cli"


def _cli_role(args, repo) -> tuple[str, str]:
    """(actor, role) for a budget choice: an operator's choices stay within the site ceiling unless a lead account
    (--user, with its password) is authenticated."""
    if not getattr(args, "user", None):
        return f"cli:{_cli_user()}", "analyst"
    import getpass

    from romulus.web.auth import RateLimiter, verify
    account = verify(repo.engine, args.user, getpass.getpass("Password: "), "local-cli", RateLimiter())
    if account is None:
        raise PermissionError("an active account is required")
    return f"cli:{account['username']}", account["role"]


def _overrides(args) -> dict:
    out = {limit: getattr(args, flag) for flag, limit in BUDGET_FLAGS.items() if getattr(args, flag, None) is not None}
    if getattr(args, "agent_minutes", None) is not None:
        out["max_wall_seconds"] = int(args.agent_minutes * 60)
    return out


def _agent_budget(args, s, repo) -> dict:
    """The budget a new hunt pins: a grant the web checked (--budget-grant), else --effort and the override flags."""
    from romulus.agent import hunt_budget
    from romulus.hunt.controls import GRANT_MAX_AGE_SECONDS
    grant_id = getattr(args, "budget_grant", None)
    if grant_id:
        grant = repo.consume_budget_grant(grant_id, max_age_seconds=GRANT_MAX_AGE_SECONDS)
        if grant is None:
            raise hunt_budget.BudgetRefused("the budget grant is unknown or expired; start the hunt again")
        choice = grant["choice"]
        # checked again here: the ceiling and maxima in force now, for the role the web verified
        return hunt_budget.choose(s, choice["profile"], choice["overrides"], role=grant["role"],
                                  chosen_by=grant["created_by"])
    actor, role = _cli_role(args, repo)
    return hunt_budget.choose(s, getattr(args, "effort", None) or hunt_budget.DEFAULT_PROFILE, _overrides(args),
                              role=role,
                              chosen_by=actor)


def _parse_time(value: str, tz: str):
    from datetime import UTC, datetime
    from zoneinfo import ZoneInfo
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC if tz == "UTC" else ZoneInfo(tz))
    return dt.astimezone(UTC)


def cmd_hunt(args) -> int:
    import logging

    from romulus.agent.hunt_budget import BudgetRefused
    from romulus.hunt.controls import ControlRefused, worker
    from romulus.hunt.run import (
        AgentModelMismatch,
        ai_agent_entry,
        create_hunt,
        open_repo,
        resume_hunt,
        run_hunt,
    )
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    logging.getLogger("alembic").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    try:
        s = _settings(args)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_USAGE
    force_model = bool(getattr(args, "force_model", False))
    if force_model and args.action != "resume":
        print("--force-model applies only to hunt resume", file=sys.stderr)
        return EXIT_USAGE
    if getattr(args, "engine", None) is not None and args.action != "start":
        print("--engine applies only to hunt start (a hunt keeps the engine it was started with)", file=sys.stderr)
        return EXIT_USAGE
    if args.action in ("stop", "extend"):
        return _hunt_control(args, s)
    if args.action == "start" and getattr(args, "engine", None) == "questions":
        return _start_question_hunt(args, s)
    if args.action == "resume" and _is_question_hunt(s, args.hunt_id):
        return _resume_question_hunt(args, s)
    if args.action == "start":
        from romulus.content.shipped import ContentMissingError
        from romulus.hunt.run import _lease_seconds
        from romulus.store.db import maintenance_lease
        requested = True if args.agent else False if args.no_agent else None
        start, end = _parse_time(args.start, s.mission_timezone), _parse_time(args.end, s.mission_timezone)
        user = _cli_user()
        hid = None
        try:
            repo = open_repo(s)
            agent_budget = _agent_budget(args, s, repo)
            with maintenance_lease(repo.engine, wait_seconds=30, allow_nested=True, on_wait=lambda: print(
                    "Waiting up to 30 seconds for database maintenance before creating the hunt...", file=sys.stderr,
                    flush=True)):
                hid = create_hunt(s, start, end, created_by=f"cli:{user}", style=args.style,
                                  hypothesis=args.hypothesis or "",
                                  original_input={"start": args.start, "end": args.end, "tz": s.mission_timezone},
                                  expand=not args.no_expand, ai_agent=requested, agent_budget=agent_budget)
                owner = repo.claim_hunt(hid, _lease_seconds(s))["lease_owner"]
        except (PermissionError, EOFError, ContentMissingError) as e:
            # ContentMissingError: a content directory the hunt reads (the mention patterns) is not there
            print(f"hunt not created: {e}", file=sys.stderr)
            return EXIT_FAIL
        except (ValueError, RuntimeError) as e:
            if hid is None:
                print(f"hunt not created: {e}", file=sys.stderr)
            else:
                print(f"hunt {hid} was created but could not be claimed: {e}. "
                      f"Check its state at /hunts/{hid}. If still planned, delete it at /hunts/{hid}/delete "
                      "and start a new hunt; planned hunts cannot be resumed.",
                      file=sys.stderr)
            return EXIT_FAIL
        print(f"hunt {hid} created [{start.isoformat()}, {end.isoformat()})")
        ai = ai_agent_entry(s, requested)
        if ai.get("state") == "blocked" and ai.get("requested"):
            print(f"AI agent blocked: {ai.get('reason')}; the hunt runs without it", file=sys.stderr)

        def show(c):
            if c["lane"] in ("urgent", "high"):
                print(f"  [{c['lane'].upper():6}] {c['rule_id']}: {c['claim'][:180]}", flush=True)
        with worker(repo, hid, "hunt start"):
            res = run_hunt(s, hid, on_candidate=show, expand=not args.no_expand, claimed_owner=owner)
        print(json.dumps(res, indent=2, default=str) if args.json else
              f"done: {res['execution_state']} {res['detection_result']} lanes={res['lanes']} "
              f"stats={ {k: v for k, v in res['stats'].items() if k != 'skips'} }\n" + _ai_agent_line(res))
        return EXIT_OK
    if args.action == "resume":
        if args.agent or args.no_agent:
            print("resume uses the agent request recorded on the hunt", file=sys.stderr)
            return EXIT_FAIL
        from contextlib import ExitStack
        try:
            with ExitStack() as stack:
                repo = open_repo(s)
                # the worker is recorded only once the resume holds the lease
                result = resume_hunt(s, args.hunt_id, force_model=force_model, continue_agent=args.agent_only,
                                     actor=f"cli:{_cli_user()}", on_claimed=lambda: stack.enter_context(
                                         worker(repo, args.hunt_id, "hunt resume")))
        except (AgentModelMismatch, ControlRefused, BudgetRefused) as exc:
            print(str(exc), file=sys.stderr)
            return EXIT_FAIL
        except (ValueError, RuntimeError, KeyError) as exc:
            print(f"hunt {args.hunt_id} not resumed: {exc}", file=sys.stderr)
            return EXIT_FAIL
        if args.json:
            print(json.dumps(result, indent=2, default=str))
        else:
            agent = result.get("ai_agent") or result.get("agent") or {}
            print(f"resumed: {result['execution_state']} agent={agent.get('status', 'unknown')} "
                  f"unworked={len(agent.get('unworked') or [])}\n" + _ai_agent_line(result))
        return EXIT_OK
    if args.action == "status":
        repo = open_repo(s)
        hunts = [repo.get_hunt(args.hunt_id)] if args.hunt_id else repo.list_hunts()
        from romulus.questions.hunt import is_question_hunt, status_text
        for h in hunts:
            if h and is_question_hunt(h):
                print(f"{h['id']}  {h['execution_state']:24} {h['detection_result'] or '-':40} "
                      + status_text(repo, h["id"]))
            elif h:
                agent_audit = repo.latest_audit(h["id"], "hunt.ai_agent_summary")
                if agent_audit is None:  # Historical hunts kept their original audit record.
                    agent_audit = repo.latest_audit(h["id"], "hunt.agent_summary")
                agent = agent_audit["detail"] if agent_audit else {}
                print(f"{h['id']}  {h['execution_state']:24} {h['detection_result'] or '-':40} "
                      f"lanes={repo.lane_counts(h['id'])} " + _stage_status(repo, h["id"], agent))
        return EXIT_OK
    return EXIT_USAGE


def _is_question_hunt(s, hunt_id: str) -> bool:
    from romulus.hunt.run import open_repo
    from romulus.questions.hunt import is_question_hunt
    return is_question_hunt(open_repo(s).get_hunt(hunt_id))


def _question_result_text(result: dict) -> str:
    board = result.get("board") or {}
    states = (result.get("questions") or {}).get("states") or {}
    return (f"{result['execution_state']} {result['detection_result']} entries={board.get('entries', 0)} "
            f"{board.get('by_kind') or {}} locators={board.get('locators', 0)} questions={states}"
            + "".join(f"\n  partial: {reason}" for reason in result.get("partial_reasons") or []))


def _start_question_hunt(args, s) -> int:
    """`hunt start --engine questions`: create, claim and run a question hunt (the AI agent is refused)."""
    from romulus.content.shipped import ContentMissingError
    from romulus.hunt.controls import worker
    from romulus.hunt.run import _lease_seconds, open_repo
    from romulus.questions.hunt import AGENT_REFUSED, create_question_hunt, run_question_hunt
    from romulus.store.db import maintenance_lease
    if args.agent:
        print(f"hunt not created: {AGENT_REFUSED}", file=sys.stderr)
        return EXIT_USAGE
    start, end = _parse_time(args.start, s.mission_timezone), _parse_time(args.end, s.mission_timezone)
    hid = None
    try:
        repo = open_repo(s)
        with maintenance_lease(repo.engine, wait_seconds=30, allow_nested=True, on_wait=lambda: print(
                "Waiting up to 30 seconds for database maintenance before creating the hunt...", file=sys.stderr,
                flush=True)):
            hid = create_question_hunt(s, start, end, created_by=f"cli:{_cli_user()}", style=args.style,
                                       hypothesis=args.hypothesis or "",
                                       original_input={"start": args.start, "end": args.end,
                                                       "tz": s.mission_timezone})
            owner = repo.claim_hunt(hid, _lease_seconds(s))["lease_owner"]
    except ContentMissingError as e:
        print(f"hunt not created: {e}", file=sys.stderr)
        return EXIT_FAIL
    except (ValueError, RuntimeError) as e:
        if hid is None:
            print(f"hunt not created: {e}", file=sys.stderr)
        else:
            print(f"hunt {hid} was created but could not be claimed: {e}. Check its state at /hunts/{hid}. If still "
                  f"planned, delete it at /hunts/{hid}/delete and start a new hunt; planned hunts cannot be resumed.",
                  file=sys.stderr)
        return EXIT_FAIL
    print(f"hunt {hid} created [{start.isoformat()}, {end.isoformat()}) engine=questions")
    with worker(repo, hid, "hunt start"):
        res = run_question_hunt(s, hid, claimed_owner=owner)
    print(json.dumps(res, indent=2, default=str) if args.json else "done: " + _question_result_text(res))
    return EXIT_OK


def _resume_question_hunt(args, s) -> int:
    """`hunt resume` of a question hunt: every question is asked again (it has no AI agent to continue)."""
    from contextlib import ExitStack

    from romulus.hunt.controls import ControlRefused, worker
    from romulus.hunt.run import open_repo
    from romulus.questions.hunt import resume_question_hunt
    if args.agent or args.no_agent or getattr(args, "agent_only", False):
        print(f"hunt {args.hunt_id} is a question hunt: it runs without the AI agent, so there is no agent to "
              "request or continue", file=sys.stderr)
        return EXIT_FAIL
    try:
        with ExitStack() as stack:
            repo = open_repo(s)
            result = resume_question_hunt(s, args.hunt_id, actor=f"cli:{_cli_user()}", on_claimed=lambda: (
                stack.enter_context(worker(repo, args.hunt_id, "hunt resume"))))
    except ControlRefused as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_FAIL
    except (ValueError, RuntimeError, KeyError) as exc:
        print(f"hunt {args.hunt_id} not resumed: {exc}", file=sys.stderr)
        return EXIT_FAIL
    print(json.dumps(result, indent=2, default=str) if args.json else "resumed: " + _question_result_text(result))
    return EXIT_OK


def _hunt_control(args, s) -> int:
    """`hunt stop` and `hunt extend`. The command line runs on the server under the service account, so its operator
    may stop any hunt; an extension stays within the site ceiling unless a lead account is authenticated (--user)."""
    from romulus.agent.hunt_budget import BudgetRefused
    from romulus.hunt.controls import ControlRefused, extend_budget, force_stop, request_stop, worker
    from romulus.hunt.run import AgentModelMismatch, open_repo, resume_hunt
    repo = open_repo(s)
    actor = f"cli:{_cli_user()}"
    try:
        if repo.get_hunt(args.hunt_id) is None:
            print(f"unknown hunt: {args.hunt_id}", file=sys.stderr)
            return EXIT_FAIL
        if args.action == "stop":
            if args.force:
                done = force_stop(s, repo, args.hunt_id, actor=actor, role="lead")
                print(f"hunt {args.hunt_id}: worker process {done['pid']} "
                      + ("ended" if done["signalled"] else "had already ended")
                      + f"; left resumable ({', '.join(f'{k} {v}' for k, v in done['changed'].items()) or 'unchanged'})")
                return EXIT_OK
            row = request_stop(repo, args.hunt_id, scope="agent" if args.agent_only else "hunt", actor=actor,
                               role="lead")
            print(f"hunt {args.hunt_id}: stop of the {'AI agent' if row['scope'] == 'agent' else 'hunt'} "
                  + ("already requested" if row.get("existing") else "requested")
                  + f" by {row['requested_by']}; the run stops at its next safe point. If it has not stopped within "
                  f"{s.hunt_stop_grace_seconds} s, `romulus hunt stop {args.hunt_id} --force` ends its process.")
            return EXIT_OK
        from romulus.questions.hunt import is_question_hunt
        if is_question_hunt(repo.get_hunt(args.hunt_id)):
            print(f"hunt {args.hunt_id} is a question hunt: it runs without the AI agent, so it has no agent budget "
                  "to extend", file=sys.stderr)
            return EXIT_FAIL
        actor, role = _cli_role(args, repo)
        amounts = {"max_calls": args.calls, "max_tokens": args.tokens, "max_source_queries": args.source_queries,
                   "max_cost_usd": args.cost_usd,
                   "max_wall_seconds": int(args.minutes * 60) if args.minutes is not None else None}
        amounts = {key: value for key, value in amounts.items() if value is not None}
        # the service account may extend any hunt; its totals stay within the ceiling unless --user is a lead
        done = extend_budget(s, repo, args.hunt_id, actor=actor, role=role, profile=args.effort,
                             amounts=amounts or None, control_role="lead")
        print(f"hunt {args.hunt_id}: agent budget extended by {done['extension']['amounts']}; limits now "
              + ", ".join(f"{key}={value}" for key, value in done["limits"].items()))
        if done["running"]:
            print("the hunt is running: its agent uses the added calls, tokens and time from its next model call, "
                  "and added source queries from its next session")
            return EXIT_OK
        if args.no_continue:
            print(f"continue the agent with `romulus hunt resume {args.hunt_id} --agent-only`")
            return EXIT_OK
        from contextlib import ExitStack
        with ExitStack() as stack:
            result = resume_hunt(s, args.hunt_id, continue_agent=True, actor=actor, on_claimed=lambda: stack.enter_context(
                worker(repo, args.hunt_id, "hunt extend")))
        print(json.dumps(result, indent=2, default=str) if args.json else
              f"continued: {result['execution_state']}\n" + _ai_agent_line(result))
        return EXIT_OK
    except (ControlRefused, BudgetRefused, AgentModelMismatch, PermissionError, EOFError) as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_FAIL
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_FAIL


def cmd_findings(args) -> int:
    from romulus.decide.policy import LANE_ORDER
    from romulus.hunt.run import open_repo
    repo = open_repo(load_settings(_env_file(args)))
    rows = repo.candidates(args.hunt_id, args.lane or None)
    rows.sort(key=lambda r: (LANE_ORDER.get(r["lane"], 9), -r["priority"], str(r["ts"])))
    if args.json:
        print(json.dumps(rows, indent=2, default=str))
        return EXIT_OK
    for r in rows:
        print(f"{r['id']}  [{r['lane']:7}] sev={r['severity']:6} conf={r['confidence']:6} {r['ts']}  {r['rule_id']}")
        print(f"    {r['claim']}")
    return EXIT_OK


def cmd_report(args) -> int:
    from romulus.hunt.run import open_repo
    from romulus.report.bundle import REPORT_ERROR_SUFFIX, write_reports
    from romulus.report.manifest import publish_revision
    s = load_settings(_env_file(args))
    repo = open_repo(s)
    user = os.environ.get("USER") or os.environ.get("USERNAME") or "cli"
    m = publish_revision(repo, args.hunt_id, actor=f"cli:{user}", settings=s)
    out_dir = s.reports_dir / args.hunt_id
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        paths = write_reports(repo, m, out_dir, settings=s)
    except Exception as exc:  # noqa: BLE001 - the committed revision is named with the reason its files are missing
        note = out_dir / f"{m['revision']['id']}.{REPORT_ERROR_SUFFIX}"
        where = f"the reason is in {note}" if note.is_file() else "no note could be written beside it"
        print(f"revision {m['revision']['number']} was recorded, but its report files were not all written "
              f"({type(exc).__name__}: {exc}); {where}".encode("utf-8", "backslashreplace").decode("utf-8"),
              file=sys.stderr)
        return EXIT_FAIL
    print(f"revision {m['revision']['number']}: {len(m['findings'])} findings/leads, "
          f"broken citations={m['integrity']['broken_citations']}")
    if repaired := m["integrity"].get("unencodable_text"):
        print(f"text repaired: {repaired['fields']} field(s) held a lone UTF-16 surrogate, each replaced with "
              "U+FFFD", file=sys.stderr)
    for path in paths.values():
        print(f"  {path}")
    for key, what in (("md_error", "the technical Markdown report"), ("docx_error", "the executive DOCX"),
                      ("iocs_error", "the indicator export")):
        if key in paths:
            print(f"{what} was not written; the reason is in {paths[key]}", file=sys.stderr)
    if any(key in paths for key in ("md_error", "docx_error", "iocs_error")):
        return EXIT_FAIL
    return EXIT_OK if m["integrity"]["finalizable"] else EXIT_FAIL


def cmd_agent(args) -> int:
    """Create a fresh assessment and report revision for a stored hunt."""
    from dataclasses import replace
    from time import monotonic

    from romulus.agent.assessment import run_assessment
    from romulus.agent.provider import AgentBudget, agent_readiness, build_provider
    from romulus.hunt.run import _agent_heartbeat, _lease_seconds, open_repo
    from romulus.report.manifest import publish_revision
    from romulus.store.db import utcnow
    from romulus.store.repo import TRIAGE_PURPOSE

    settings = load_settings(_env_file(args))
    repo = open_repo(settings)
    hunt = repo.get_hunt(args.hunt_id)
    if hunt is None:
        print(f"unknown hunt: {args.hunt_id}", file=sys.stderr)
        return EXIT_FAIL
    try:
        claimed = repo.claim_agent_lease(args.hunt_id, _lease_seconds(settings))
    except (RuntimeError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_FAIL
    owner_token = claimed["lease_owner"]
    try:
        with _agent_heartbeat(repo, args.hunt_id, owner_token, _lease_seconds(settings)) as heartbeat:
            from romulus.agent.investigate import _budget, _store_template
            from romulus.store.agent_recovery import recover_for_reassessment
            recovered = recover_for_reassessment(repo, args.hunt_id, owner_token)
            existing = repo.agent_run(args.hunt_id) or {}
            interrupted = recovered or str(existing.get("reason") or "").startswith("interrupted_by_reassessment")
            repo.save_agent_run({"hunt_id": args.hunt_id, "state": "running", "reason": "reassessment",
                                 "prompt_digests": existing.get("prompt_digests") or {},
                                 "provider": existing.get("provider") or {}, "ended_at": None},
                                owner_token=owner_token)
            readiness = agent_readiness(settings)
            provider = build_provider(settings, readiness=readiness) if readiness.ready else None
            usage = repo.agent_usage(args.hunt_id, exclude_purposes=(TRIAGE_PURPOSE,))
            budget = _budget(settings, hunt["manifest"], repo, args.hunt_id, monotonic)
            if args.max_calls is not None or args.max_tokens is not None:
                limits = replace(budget.limits,
                                 max_calls=budget.calls + args.max_calls if args.max_calls is not None else budget.limits.max_calls,
                                 max_tokens=budget.budget_tokens + args.max_tokens if args.max_tokens is not None else budget.limits.max_tokens)
                budget = AgentBudget.from_usage(limits, usage,
                                                wall_seconds_before=repo.agent_elapsed_ms(
                                                    args.hunt_id, exclude_purposes=(TRIAGE_PURPOSE,)) / 1000.0,
                                                clock=monotonic)
            result = (run_assessment(settings, repo, args.hunt_id, provider, budget,
                                     owner_token=owner_token, heartbeat=heartbeat) if provider is not None else None)
            sessions = repo.agent_sessions(args.hunt_id, purpose="assess")
            latest_summary = (sessions[-1].get("summary") or "") if sessions else ""
            reason = (None if result is not None else f"provider_not_ready: {readiness.message()}" if provider is None
                      else latest_summary or "assessment_not_produced")
            if result is None:
                _store_template(repo, args.hunt_id, reason, owner_token=owner_token)
            state = "completed" if result is not None else "partial"
            if interrupted:
                state = "partial"
                reason = "interrupted_by_reassessment" + (f"; {reason}" if reason else "")
            repo.finalize_agent_run(args.hunt_id, {"state": state, "reason": reason, "ended_at": utcnow()},
                                    owner_token=owner_token,
                                    summary={"status": state, "reason": reason, "usage": repo.agent_usage(args.hunt_id),
                                             "refusals": repo.agent_refusal_counts(args.hunt_id)})
    except Exception as exc:  # noqa: BLE001 - the agent's failures must not escape into hunt execution.
        from romulus.store.repo import is_lease_lost
        if not is_lease_lost(exc):
            try:
                repo.finalize_agent_run(args.hunt_id, {"state": "failed", "reason": type(exc).__name__,
                                                      "ended_at": utcnow()}, owner_token=owner_token)
            except Exception as failure:  # noqa: BLE001 - an unavailable store cannot record its own failure.
                print(f"could not persist assessment failure: {type(failure).__name__}", file=sys.stderr)
        print(f"assessment failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_FAIL
    manifest = publish_revision(repo, args.hunt_id,
                                actor=f"cli:{os.environ.get('USER') or os.environ.get('USERNAME') or 'cli'}",
                                settings=settings)
    print(json.dumps({"assessment_revision": (repo.agent_assessments(args.hunt_id)[-1]["revision"]),
                      "report_revision": manifest["revision"]["number"],
                      "source": repo.agent_assessments(args.hunt_id)[-1]["source"]}, indent=2))
    return EXIT_OK


def cmd_triage(args) -> int:
    """Run the AI triage pass on a finished hunt (idempotent per prompt digest) and optionally export its order."""
    from romulus.hunt.run import open_repo
    from romulus.hunt.triage import StaleTriage, run_triage, stage_limits, write_export

    settings = load_settings(_env_file(args))
    try:
        # --agent-model replaces the triage model (AGENT_TRIAGE_MODEL, else AGENT_MODEL) for this run only
        triage_model(settings, args.agent_model)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_USAGE
    repo = open_repo(settings)
    if repo.get_hunt(args.hunt_id) is None:
        print(f"unknown hunt: {args.hunt_id}", file=sys.stderr)
        return EXIT_FAIL
    summary = None
    if not args.no_run:
        from romulus.agent.hunt_budget import hunt_settings
        # the triage limits the hunt pinned when it was created
        summary = run_triage(hunt_settings(settings, repo, args.hunt_id), repo, args.hunt_id, force=args.force,
                             model=args.agent_model)
        print(json.dumps(summary, indent=2, default=str) if args.json else
              f"AI triage: {summary.get('status')}" + (f" ({summary['reason']})" if summary.get("reason") else "")
              + ("; reused the stored pass with the same prompt digest" if summary.get("reused") else "")
              + "; the deterministic report order is authoritative. Run `romulus report` to publish it.")
    if args.export:
        try:
            header = write_export(repo, args.hunt_id, Path(args.export), allow_stale=args.allow_stale,
                                  **stage_limits(settings))
        except StaleTriage as exc:
            print(f"triage export refused: {exc}", file=sys.stderr)
            return EXIT_FAIL
        print(f"triage order of {header['written']} findings written to {header['path']} "
              f"(status {header['status']}{', stale' if header['stale'] else ''})")
        if header.get("latest_failed_attempt"):
            print(f"the latest triage attempt failed: {header['latest_failed_attempt'].get('reason')}",
                  file=sys.stderr)
    if summary is not None and summary.get("status") in ("skipped", "failed") and not summary.get("reused"):
        return EXIT_FAIL
    return EXIT_OK


def cmd_user(args) -> int:
    """Web UI accounts. Every change to an existing account also ends its open web sessions."""
    import getpass

    from romulus.hunt.run import open_repo
    from romulus.web import auth
    repo = open_repo(load_settings(_env_file(args)))
    try:
        if args.action in ("add", "passwd"):
            pw = getpass.getpass(f"Password for {args.username} (12+ chars): ")
            if pw != getpass.getpass("Repeat password: "):
                print("passwords do not match", file=sys.stderr)
                return EXIT_USAGE
        if args.action == "add":
            role = args.role or "analyst"
            auth.create_user(repo.engine, args.username, pw, role)
            repo.audit("cli", "user.create", detail={"username": args.username, "role": role})
            print(f"created {role} account '{args.username}'")
            return EXIT_OK
        if args.action == "role" and not args.role:
            print("user role needs --role lead|analyst", file=sys.stderr)
            return EXIT_USAGE
        change = {"disable": lambda: auth.set_disabled(repo.engine, args.username, True),
                  "enable": lambda: auth.set_disabled(repo.engine, args.username, False),
                  "role": lambda: auth.set_role(repo.engine, args.username, args.role),
                  "passwd": lambda: auth.set_password(repo.engine, args.username, pw),
                  "logout": lambda: auth.end_sessions(repo.engine, args.username)}[args.action]
        if not change():
            print(f"no account '{args.username}'", file=sys.stderr)
            return EXIT_FAIL
        detail = {"username": args.username, **({"role": args.role} if args.action == "role" else {})}
        repo.audit(f"cli:{_cli_user()}", f"user.{args.action}", detail=detail)
        print(f"{args.action}: account '{args.username}' updated; its open web sessions have ended")
        return EXIT_OK
    except ValueError as e:
        print(str(e), file=sys.stderr)
        return EXIT_USAGE
    finally:
        repo.engine.dispose()


def cmd_indicators(args) -> int:
    from contextlib import ExitStack
    from datetime import UTC, datetime

    from romulus.content.indicator_import import parse_indicator_file
    from romulus.content.indicator_lists import IndicatorLists
    from romulus.hunt.run import open_repo
    repo = open_repo(load_settings(_env_file(args)))
    store = IndicatorLists(repo)
    user = os.environ.get("USER") or os.environ.get("USERNAME") or "cli"
    author = f"cli:{user}"
    try:
        if args.action == "import":
            import getpass

            from romulus.web.auth import RateLimiter, verify
            role = 'analyst'
            if args.user or args.lane == 'high':
                username = args.user or input('Lead username: ')
                account = verify(repo.engine, username, getpass.getpass('Password: '), 'local-cli', RateLimiter())
                if account is None:
                    raise PermissionError('An active account is required')
                author, role = account['username'], account['role']
            expiry = datetime.fromisoformat(args.expires) if args.expires else None
            if expiry is not None and expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=UTC)
            if args.list_id is not None and store.get(args.list_id) is None:
                raise ValueError("Unknown indicator list")
            result = parse_indicator_file(Path(args.file), include_non_ids=args.include_non_ids)
            row = store.create_version(result.rows, name=args.name, source=args.source, author=author,
                expires_at=expiry, notes=args.notes, list_id=args.list_id, report=result.summary,
                role=role, lane=args.lane, severity=args.severity, reason=args.reason)
            print(json.dumps(row, indent=2, default=str))
        else:
            if args.out and Path(args.out).as_posix().startswith("//"):
                raise ValueError("A local export path is required")
            from romulus.content.indicator_export import export_indicators
            if store.get(args.list_id, args.version) is None:
                raise ValueError("Unknown indicator list version")
            if args.version is not None and args.version < 1:
                raise ValueError("Invalid version")
            with ExitStack() as stack:
                output = stack.enter_context(Path(args.out).open("w", encoding="utf-8", newline="")) if args.out else sys.stdout
                for chunk in export_indicators(store, args.list_id, args.version, format=args.format):
                    output.write(chunk)
        return EXIT_OK
    except (ValueError, OSError, UnicodeError, OverflowError, PermissionError, EOFError) as exc:
        if args.action == "import":
            if not getattr(exc, 'audit_recorded', False):
                repo.audit(author, "indicator_list.import_rejected", detail={"reason": "invalid_file_or_metadata"})
            print("indicator import rejected: invalid local CSV/JSON file or metadata; no version was saved", file=sys.stderr)
        else:
            print("indicator export failed: invalid list, version or local output path", file=sys.stderr)
        return EXIT_FAIL


def cmd_web(args) -> int:
    from romulus import web_exposure as serve
    env = _env_file(args)
    try:
        s = load_settings(env)
    except SettingsError as exc:
        print(f"romulus web: {exc}", file=sys.stderr)
        return EXIT_FAIL
    # checked before anything is served, so a bad key is a message, never a traceback from the app
    refusal = serve.refusal(s) or session_secret_problem(s.secret_key.get_secret_value())
    if refusal:
        print(f"romulus web: {refusal}", file=sys.stderr)
        return EXIT_FAIL
    options = serve.uvicorn_options(s)
    if serve.plaintext_state(s) == "allowed":
        print(f"WARNING: serving plain HTTP on {options['host'] or 'every interface'} under "
              f"{serve.PLAINTEXT_SWITCH} (isolated lab only). Set ROMULUS_WEB_TLS_CERT and ROMULUS_WEB_TLS_KEY for "
              "TLS.", file=sys.stderr)
    from romulus.web.app import create_app
    app = create_app(s, env)
    try:
        # under built-in TLS this loads the certificate and key and sets the protocol floor
        config = serve.server_config(app, s, log_level="info")
    except OSError as exc:
        if not s.web_tls_enabled:
            raise
        print(f"romulus web: the TLS certificate or key could not be loaded: {exc}", file=sys.stderr)
        return EXIT_FAIL
    return EXIT_OK if serve.run(config) else EXIT_NOT_STARTED


def cmd_sigma(args) -> int:
    import getpass

    from romulus.content.sigma_store import SigmaRules
    from romulus.hunt.run import open_repo
    from romulus.web.auth import RateLimiter, verify

    repo = open_repo(load_settings(_env_file(args)))
    try:
        store = SigmaRules(repo)
        if args.action == 'import':
            result = store.import_directory(args.directory, upstream=args.upstream, commit=args.commit,
                actor=f"cli:{os.environ.get('USER') or os.environ.get('USERNAME') or '?'}")
        elif args.action == 'list':
            result = store.list(limit=args.limit, offset=args.offset, status=args.status)
        elif args.action == 'show':
            result = store.get(args.rule_id)
            if result is None:
                raise ValueError('Missing Sigma rule')
        else:
            username = args.user or input('Lead username: ')
            account = verify(repo.engine, username, getpass.getpass('Password: '), 'local-cli', RateLimiter())
            if account is None or account['role'] != 'lead':
                print('Sigma change refused: a live lead account is required.', file=sys.stderr)
                return EXIT_FAIL
            if args.action == 'activate':
                result = store.activate(args.rule_id, args.positive, args.benign, actor=account['username'],
                    role=account['role'], lane=args.lane, reason=args.reason)
            else:
                result = store.retire(args.rule_id, actor=account['username'], role=account['role'])
        print(json.dumps(result, indent=2))
        return EXIT_OK
    except (ValueError, OSError, PermissionError, EOFError):
        print('Sigma operation rejected: check local input, content status, fixture results and limits.',
              file=sys.stderr)
        return EXIT_FAIL
    finally:
        repo.engine.dispose()


def _say(message: str) -> None:
    """Progress of a long command: on stderr, so stdout stays the result (and valid JSON under --json)."""
    print(message, file=sys.stderr, flush=True)


def _db_backup(args) -> int:
    """`db backup <dir>`: ROMULUS writes nothing in the home (no migration, no audit record)."""
    from romulus.hunt.sweep import state_budget
    from romulus.store import backup
    env = _env_file(args)
    s = load_settings(env)
    # What a hunt needs left free on the volume of the database: the reserve its sweep keeps on the stage volume
    # (ROMULUS_STATE_DISK_RESERVE_GB, or 15% of the volume when that is more), since the stage is on this volume
    # unless ROMULUS_STAGE_DIR moves it. The copy's write-ahead log growth stops short of it.
    reserve = state_budget(s, s.db_path.parent).reserve
    try:
        with backup.private_umask():
            done = backup.create_backup(s.home, Path(args.directory), env_file=env, with_env=args.with_env, say=_say,
                                        source_reserve=reserve)
    except (backup.BackupRefused, OSError) as exc:
        print(f"romulus db backup: {exc}", file=sys.stderr)
        return EXIT_FAIL
    if args.json:
        print(json.dumps(done, indent=2))
        return EXIT_OK
    log = done["source_wal_bytes"]
    print(f"backup written to {done['directory']}: {done['files']} file(s), {done['bytes'] / 1e6:,.0f} MB; the "
          f"database copy passed SQLite's full integrity check ({done['check_seconds']:,.0f} s); checksums are in "
          f"{backup.SUMS_NAME}")
    print(f"the store's write-ahead log was {log['start'] / 1e6:,.0f} MB when the copy began, at most "
          f"{log['peak'] / 1e6:,.0f} MB during it and {log['end'] / 1e6:,.0f} MB when it ended")
    for note in done["notes"]:
        print(f"NOTE: {note}")
    if done["env_included"]:
        print("WARNING: this backup holds secrets (a copy of the .env file).", file=sys.stderr)
    return EXIT_OK


def _db_restore(args) -> int:
    """`db restore <dir> --home <home>`: the home is named on the command line, so no .env is needed (or read)."""
    from romulus.store import backup
    home = Path(args.home)
    try:
        with backup.private_umask():
            done = backup.restore_backup(Path(args.directory), home, force=args.force, say=_say)
    except (backup.BackupRefused, OSError) as exc:
        print(f"romulus db restore: {exc}", file=sys.stderr)
        return EXIT_FAIL
    if args.json:
        print(json.dumps(done, indent=2))
        return EXIT_OK
    print(f"restored {done['files']} file(s) into {done['home']}; the database passed integrity_check")
    for note in done["notes"]:
        print(f"NOTE: {note}")
    unfinished = done["unfinished_hunts"]
    if unfinished:
        print(f"NOTE: {len(unfinished)} hunt(s) were not finished when the backup was taken: "
              f"{', '.join(unfinished[:20])}{' ...' if len(unfinished) > 20 else ''}. Their working files (the stage "
              "directory) are not in a backup: do not rely on resuming them, start a new hunt over the same window.")
    elif unfinished is None:
        print("NOTE: the restored store could not be asked for unfinished hunts; see `romulus hunt status`.")
    if done["leased_hunts"]:
        print(f"NOTE: {', '.join(done['leased_hunts'][:20])} still hold the worker lease they had at the backup; "
              "commands that need the store idle (hunt resume, db compact) refuse until it has run out.")
    env = home / ".env"
    print("Next steps:")
    if done["env_restored"]:
        print(f"  1. {env} came from the backup: check ROMULUS_HOME={home} and the source addresses in it.")
    elif done["env_present"]:
        print(f"  1. {env} was already there and was not changed: check ROMULUS_HOME={home} in it.")
    else:
        print(f"  1. Put the .env file at {env} (chmod 600) with ROMULUS_HOME={home}. A new ROMULUS_SECRET_KEY "
              "logs everyone out; accounts and passwords are in the database and are unchanged.")
    print("  2. Put the TLS certificate and key back, if the web UI serves built-in TLS.")
    print(f"  3. Run `romulus --env-file {env} doctor`.")
    print("  4. Start the web UI.")
    print("Hunt logs, the stage directory and everything recorded after the backup are not restored. A hunt that "
          "had stopped or ended partial has no working files here either: start a new hunt over its window rather "
          "than resuming it.")
    return EXIT_OK


def cmd_db(args) -> int:
    if args.action == "backup":
        return _db_backup(args)
    if args.action == "restore":
        return _db_restore(args)
    from romulus.hunt.run import open_repo
    from romulus.store.db import compact
    s = load_settings(_env_file(args))
    repo = open_repo(s)
    active = repo.hunts_with_live_lease()
    if active:
        print(f"refusing to compact while hunts hold an active lease: {', '.join(active)}", file=sys.stderr)
        return EXIT_FAIL
    purged = repo.purge_orphan_audit()
    res = compact(repo.engine)
    res["orphan_audit_records_removed"] = purged
    b, a = res["before"], res["after"]
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"database {b['file_bytes'] / 1e6:.0f} MB + log {b['wal_bytes'] / 1e6:.0f} MB -> "
              f"{a['file_bytes'] / 1e6:.0f} MB + log {a['wal_bytes'] / 1e6:.0f} MB; "
              f"{purged} system record(s) of deleted hunts removed")
    repo.audit(f"cli:{os.environ.get('USER', '?')}", "db.compact",
               detail={"before": b, "after": a, "orphan_audit_records_removed": purged})
    return EXIT_OK


def _stage_status(repo, hunt_id: str, agent: dict) -> str:
    """One status line per deterministic stage and the independent agent phase."""
    parts = []
    packet_audit = repo.latest_audit(hunt_id, "hunt.packet_summary")
    if packet_audit:
        packet = packet_audit["detail"]
        parts.append(f"packets={packet.get('status', '-')} responses={packet.get('responses', 0)} "
                     f"matched={packet.get('matched', 0)}")
    expansion_audit = repo.latest_audit(hunt_id, "hunt.expansion_summary")
    if expansion_audit:
        expansion = expansion_audit["detail"]
        parts.append(f"expansion={expansion.get('status', '-')} anchors={expansion.get('anchors', 0)} "
                     f"(complete {expansion.get('expanded_complete', 0)}, partial {expansion.get('expanded_partial', 0)}, "
                     f"unexpanded {len(expansion.get('unexpanded') or [])}) queries={expansion.get('source_queries', '-')}")
    # A phase summary carries `status`; a finalisation recorded without one (a stop or a failure) carries `state`;
    # while the phase runs there is no summary yet, and the run row holds the live state.
    status = agent.get("status") or agent.get("state")
    if status in (None, "disabled"):
        # the legacy deterministic summary says "disabled" even when an agent phase follows it
        run = repo.agent_run(hunt_id)
        status = run.get("state") if run else status
    if status in (None, "disabled", "skipped"):
        parts.append("agent=off" if status != "skipped" else "agent=skipped")
    else:
        parts.append(f"agent={status} unworked={len(agent.get('unworked') or [])} "
                     f"limits={len(agent.get('limits_hit') or [])}")
    if repo.agent_run(hunt_id) is not None:
        from sqlalchemy import func, select

        from romulus.store import schema as t
        with repo.engine.connect() as connection:
            counts = connection.execute(select(t.agent_hypothesis.c.status, func.count()).where(
                t.agent_hypothesis.c.hunt_id == hunt_id,
            ).group_by(t.agent_hypothesis.c.status).order_by(t.agent_hypothesis.c.status))
            parts.append("hypotheses=" + (",".join(f"{status}:{count}" for status, count in counts) or "none"))
        parts.append(f"agent_findings={repo.agent_cap_count(hunt_id, 'agent_finding')}")
    stop = repo.latest_stop(hunt_id)
    if stop is not None and stop["state"] in ("requested", "honored", "forced"):
        parts.append(f"stop={stop['scope']}:{stop['state']} by {stop['requested_by']}")
    return " ".join(parts)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="romulus", description="ROMULUS threat hunting")
    p.add_argument("--env-file", help="path to .env (default: $ROMULUS_HOME/.env)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    sub = p.add_subparsers(dest="cmd", required=True)
    model_help = ("the agent's model id for this run only, in place of AGENT_MODEL (the .env is not changed; "
                  "the hunt records the model it used)")
    dop = sub.add_parser("doctor", help="check sources, privileges, model endpoint, tools and storage")
    dop.add_argument("--agent-model", help=model_help)
    dop.add_argument("--check-timeout", type=_positive_seconds, metavar="SECONDS",
                     help="the deadline of every check, in seconds (default: each check's own, 60 to 400 s); a check "
                          "that overruns is reported as timed out and the others still run")
    hp = sub.add_parser("hunt", help="create/run hunts and show status")
    hp.add_argument("action", choices=["start", "resume", "status", "stop", "extend"])
    hp.add_argument("hunt_id", nargs="?")
    hp.add_argument("--start")
    hp.add_argument("--end")
    hp.add_argument("--style", default="broad", choices=["broad", "directed"])
    hp.add_argument("--engine", choices=["sweep", "questions"],
                    help="start: the hunt engine (default sweep, which reads the window's records). questions asks "
                         "narrow typed questions, counts before it looks, and keeps every hit as a lead entry; it "
                         "runs without the AI agent")
    hp.add_argument("--hypothesis")
    agent_switch = hp.add_mutually_exclusive_group()
    agent_switch.add_argument("--agent", action="store_true", help="request the AI investigating agent")
    agent_switch.add_argument("--no-agent", action="store_true", help="run the deterministic hunt without the agent")
    hp.add_argument("--agent-model", help=model_help + "; resume refuses a model other than the one the hunt's "
                    "agent used, unless --force-model")
    hp.add_argument("--force-model", action="store_true",
                    help="resume: let the agent continue with a different model than the hunt recorded")
    hp.add_argument("--no-expand", action="store_true", help=argparse.SUPPRESS)
    budget = hp.add_argument_group(
        "AI agent budget", "start: the budget pinned for the hunt's agent (a profile, and limits that replace its "
        "values); extend: the budget added to a hunt's agent (amounts, or a profile to raise every limit to). The "
        "limits stay within the site ceiling (AGENT_BUDGET_CEILING_MULTIPLIER) unless --user authenticates a lead")
    budget.add_argument("--effort", choices=["quick", "standard", "deep"],
                        help="the agent's budget profile (not the model's thinking effort, AGENT_EFFORT): quick, "
                             "standard (the .env limits) or deep")
    budget.add_argument("--agent-max-calls", type=int, help="start: model calls for the hunt's agent")
    budget.add_argument("--agent-max-tokens", type=int, help="start: budget tokens for the hunt's agent")
    budget.add_argument("--agent-minutes", type=float, help="start: the agent's wall clock, in minutes")
    budget.add_argument("--agent-max-cost-usd", type=float, help="start: the agent's cost budget (USD)")
    budget.add_argument("--agent-max-source-queries", type=int, help="start: the agent's source queries")
    budget.add_argument("--agent-max-initial-hypotheses", type=int, help="start: hypotheses the agent opens first")
    budget.add_argument("--agent-max-hypotheses", type=int, help="start: hypotheses in all")
    budget.add_argument("--agent-max-sessions-per-hypothesis", type=int, help="start: sessions per hypothesis")
    budget.add_argument("--agent-max-tool-calls-per-session", type=int, help="start: tool calls per session")
    budget.add_argument("--calls", type=int, help="extend: model calls to add")
    budget.add_argument("--tokens", type=int, help="extend: budget tokens to add")
    budget.add_argument("--minutes", type=float, help="extend: wall-clock minutes to add")
    budget.add_argument("--source-queries", type=int, help="extend: source queries to add")
    budget.add_argument("--cost-usd", type=float, help="extend: cost budget (USD) to add")
    budget.add_argument("--no-continue", action="store_true",
                        help="extend: record the extension without continuing the agent now")
    budget.add_argument("--user", help="a lead account (its password is asked) to go above the site ceiling")
    budget.add_argument("--budget-grant", help=argparse.SUPPRESS)
    hp.add_argument("--agent-only", action="store_true",
                    help="resume: continue only the AI agent from its persisted state (never a deterministic stage); "
                         "stop: stop only the AI agent (the deterministic hunt keeps running)")
    hp.add_argument("--force", action="store_true",
                    help="stop: end the hunt's worker process when a stop requested more than "
                         "ROMULUS_HUNT_STOP_GRACE_SECONDS ago has not taken effect")
    ap = sub.add_parser("agent", help="run an AI assessment for a stored hunt")
    agent_actions = ap.add_subparsers(dest="action", required=True)
    reassess = agent_actions.add_parser("reassess", help="store a new assessment and report revision")
    reassess.add_argument("hunt_id")
    reassess.add_argument("--max-calls", type=int, help="additional call budget for this reassessment")
    reassess.add_argument("--max-tokens", type=int, help="additional token budget for this reassessment")
    tp = sub.add_parser("triage", help="run the AI triage order (a labelled, promote-only view) on a finished hunt")
    tp.add_argument("hunt_id")
    tp.add_argument("--export", help="write the triage order (every surfaced finding id) as JSON to this file")
    tp.add_argument("--no-run", action="store_true", help="export the stored pass without calling the model")
    tp.add_argument("--force", action="store_true", help="run a new pass even when the prompt digest is unchanged")
    tp.add_argument("--allow-stale", action="store_true",
                    help="export a pass whose hunt's findings or order changed after it ran")
    tp.add_argument("--agent-model", help="the triage pass's model id for this run only, in place of "
                    "AGENT_TRIAGE_MODEL (else AGENT_MODEL), on the same provider (the .env is not changed; the "
                    "triage summary records the model it used)")
    fp = sub.add_parser("findings", help="list candidates of a hunt, ranked by lane and priority")
    fp.add_argument("hunt_id")
    fp.add_argument("--lane", action="append", choices=["urgent", "high", "lead", "context"])
    rp = sub.add_parser("report", help="publish a report revision (JSON, technical Markdown and executive DOCX)")
    rp.add_argument("hunt_id")
    up = sub.add_parser("user", help="manage web UI accounts")
    up.add_argument("action", choices=["add", "disable", "enable", "role", "passwd", "logout"],
                    help="add an account; disable or enable it; change its role (--role) or password; or end its "
                         "web sessions (logout). Every change ends the account's open web sessions.")
    up.add_argument("username")
    up.add_argument("--role", choices=["lead", "analyst"], help="the role for add (default analyst) or role")
    sub.add_parser("web", help="serve the browser UI on ROMULUS_WEB_BIND")
    indicators = sub.add_parser("indicators", help="import and export offline analyst indicators")
    indicator_actions = indicators.add_subparsers(dest="action", required=True)
    indicator_import = indicator_actions.add_parser("import", help="import a local CSV or STIX/MISP JSON file")
    indicator_import.add_argument("file")
    indicator_import.add_argument("--name", required=True)
    indicator_import.add_argument("--source", required=True)
    indicator_import.add_argument("--expires", help="ISO 8601 expiry (default: 90 days after import)")
    indicator_import.add_argument("--include-non-ids", action="store_true")
    indicator_import.add_argument("--list-id", help="create a new version of an existing list")
    indicator_import.add_argument("--notes", default="")
    indicator_import.add_argument('--lane', choices=['high', 'lead', 'context'], default='lead')
    indicator_import.add_argument('--severity', choices=['critical', 'high', 'medium', 'low', 'info'], default='medium')
    indicator_import.add_argument('--reason', default='', help='required for any high lane')
    indicator_import.add_argument('--user', help='authenticate an account for lead-only imports')
    indicator_export = indicator_actions.add_parser("export", help="export a complete list version")
    indicator_export.add_argument("list_id")
    indicator_export.add_argument("--version", type=int)
    indicator_export.add_argument("--format", choices=["yaml", "csv"], default="yaml")
    indicator_export.add_argument("--out", help="local output file (default: stdout)")
    sigma = sub.add_parser('sigma', help='import and manage offline typed Sigma rules')
    sigma_actions = sigma.add_subparsers(dest='action', required=True)
    sigma_import = sigma_actions.add_parser('import', help='import a local Sigma YAML directory')
    sigma_import.add_argument('directory')
    sigma_import.add_argument('--upstream', required=True)
    sigma_import.add_argument('--commit', required=True)
    sigma_list = sigma_actions.add_parser('list', help='list a page of local Sigma rules')
    sigma_list.add_argument('--limit', type=int, default=100)
    sigma_list.add_argument('--offset', type=int, default=0)
    sigma_list.add_argument('--status', choices=['draft', 'reference-only', 'active', 'retired'])
    sigma_show = sigma_actions.add_parser('show', help='show a local Sigma rule and mapping')
    sigma_show.add_argument('rule_id')
    sigma_activate = sigma_actions.add_parser('activate', help='verify fixtures and activate as a lead')
    sigma_activate.add_argument('rule_id')
    sigma_activate.add_argument('--positive', required=True)
    sigma_activate.add_argument('--benign', required=True)
    sigma_activate.add_argument('--lane', choices=['lead', 'high'], default='lead')
    sigma_activate.add_argument('--reason', default='')
    sigma_activate.add_argument('--user', help='lead username (default: prompt)')
    sigma_retire = sigma_actions.add_parser('retire', help='retire a rule as a lead')
    sigma_retire.add_argument('rule_id')
    sigma_retire.add_argument('--user', help='lead username (default: prompt)')
    dp = sub.add_parser("db", help="database maintenance")
    dp.add_argument("action", choices=["compact", "backup", "restore"],
                    help="compact: return space freed by deleted hunts to the disk. backup <dir>: copy the database "
                         "(one consistent snapshot, taken while the web UI or a hunt runs, then checked in full), "
                         "the reports and the site file into a new directory, with checksums. restore <dir> --home "
                         "<home>: verify a backup and put it into a home that no process is using")
    dp.add_argument("directory", nargs="?", help="backup: a new or empty directory to write; restore: the backup")
    dp.add_argument("--home", help="restore: the ROMULUS home to restore into (it may be new)")
    dp.add_argument("--force", action="store_true",
                    help="restore: replace the database the home already has (never while a hunt, the web UI or "
                         "any other process is using that home)")
    dp.add_argument("--with-env", action="store_true",
                    help="backup: also copy the .env file (mode 600). The backup then holds every secret")
    args = p.parse_args(argv)
    if args.cmd == "hunt" and args.action == "start" and not (args.start and args.end):
        p.error("hunt start needs --start and --end")
    if args.cmd == "hunt" and args.action in ("resume", "stop", "extend") and not args.hunt_id:
        p.error(f"hunt {args.action} needs a hunt id")
    if args.cmd == "hunt" and args.action == "extend" and not (
            args.effort or any(getattr(args, name) is not None
                               for name in ("calls", "tokens", "minutes", "source_queries", "cost_usd"))):
        p.error("hunt extend needs --calls, --tokens, --minutes, --source-queries, --cost-usd or --effort")
    if args.cmd == "hunt" and args.action == "extend" and args.effort and any(
            getattr(args, name) is not None for name in ("calls", "tokens", "minutes", "source_queries", "cost_usd")):
        p.error("hunt extend takes amounts or --effort, not both")
    if args.cmd == "db":
        if args.action == "compact" and (args.directory or args.home or args.force or args.with_env):
            p.error("db compact takes no directory or options")
        if args.action in ("backup", "restore") and not args.directory:
            p.error(f"db {args.action} needs a directory")
        if args.action == "backup" and (args.home or args.force):
            p.error("db backup takes --with-env only (the home is the one the .env names)")
        if args.action == "restore" and not args.home:
            p.error("db restore needs --home <romulus-home>")
        if args.action == "restore" and args.with_env:
            p.error("db restore takes --home and --force only")
    handlers = {"doctor": cmd_doctor, "hunt": cmd_hunt, "agent": cmd_agent, "triage": cmd_triage,
                "findings": cmd_findings, "report": cmd_report,
                "user": cmd_user, "web": cmd_web, "db": cmd_db,
                "indicators": cmd_indicators, "sigma": cmd_sigma}
    return handlers[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
