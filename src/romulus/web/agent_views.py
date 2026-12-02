"""Bounded read models and live activity for the AI investigation views."""
from __future__ import annotations

import json
import sqlite3
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import quote, urlencode

import anyio
from sqlalchemy import func, select, tuple_
from starlette.concurrency import run_in_threadpool

from romulus.agent.hunt_budget import extended_record
from romulus.evidence.raw_citation import RAW_ID_PREFIX
from romulus.report import ai_refs
from romulus.report.manifest import (
    NARRATIVE_KINDS,
    NARRATIVE_PARAGRAPHS,
    NARRATIVE_SENTENCES,
    _ai_assessment,
    fallback_view,
)
from romulus.report.markdown import (
    ATTACK_STEPS,
    checker_text,
    narrative_context_reason,
    narrative_label,
    narrative_muted,
    narrative_step_label,
    narrative_step_text,
    narrative_steps_more,
    narrative_support,
    narrative_weak_reason,
    narrative_when,
)
from romulus.store import schema as t

PAGE_SIZE = 50
REASSESS_MESSAGES = {
    "not_ready": "The agent runs only after detection finishes; resume the hunt first.",
    "busy": "This hunt has an active worker lease; wait for it to finish or expire.",
    "refused": "Reassessment is not available for this hunt.",
}


def reassess_code(reason):
    return next((code for code, message in REASSESS_MESSAGES.items() if message == reason), "refused")


def clip(value, limit=600):
    value = str(value or "")
    return value if len(value) <= limit else value[:limit] + " … [truncated]"


def json_text(value, limit=2048):
    # iterencode stops before serializing an arbitrarily large persisted value.
    chunks, size = [], 0
    for chunk in json.JSONEncoder(ensure_ascii=False, sort_keys=True, default=str).iterencode(value):
        encoded = chunk.encode("utf-8")
        room = limit - size
        chunks.append(encoded[:room].decode("utf-8", errors="ignore"))
        size += len(encoded)
        if size > limit:
            return "".join(chunks) + " … [truncated]"
    return "".join(chunks)


def href(hunt_id, suffix=""):
    return "/hunts/" + quote(hunt_id, safe="") + suffix


def page_rows(repo, table, hunt_id, *, after="", limit=PAGE_SIZE, predicates=(), columns=None):
    """ID-keyset pagination with an exact remaining count; no offset or full-table Python read."""
    where = (table.c.hunt_id == hunt_id, *predicates, table.c.id > after)
    with repo.engine.connect() as connection:
        rows = [dict(row) for row in connection.execute(select(*(columns or (table,))).where(*where)
            .order_by(table.c.id).limit(limit)).mappings()]
        remaining = int(connection.execute(select(func.count()).select_from(table).where(
            table.c.hunt_id == hunt_id, *predicates, table.c.id > (rows[-1]["id"] if rows else after)
        )).scalar_one()) if rows else 0
    return rows, remaining, rows[-1]["id"] if rows and remaining else None


def counts(repo, hunt_id):
    tables = {"hypotheses": t.agent_hypothesis, "findings": t.candidate, "links": t.agent_link,
              "notes": t.agent_note, "requests": t.agent_rule_request}
    with repo.engine.connect() as connection:
        return {name: int(connection.execute(select(func.count()).select_from(table).where(
            table.c.hunt_id == hunt_id, *([table.c.provenance == "agent"] if name == "findings" else [])
        )).scalar_one()) for name, table in tables.items()}


def resolved_cite(repo, hunt_id, cite):
    if isinstance(cite, str):
        # Assessment bodies persist validated target IDs, whereas notes retain typed references.
        kind, row_id = None, cite
    elif isinstance(cite, dict):
        kind = cite.get("kind") or cite.get("target_kind")
        row_id = cite.get("id") or cite.get("target_id")
    else:
        return {"label": "unresolved cite", "url": None}
    if not isinstance(row_id, str) or len(row_id) > 512:
        return {"label": "unresolved cite", "url": None}
    if kind in {"Q", "raw_record"} or (kind is None and row_id.startswith(RAW_ID_PREFIX)):
        # a raw record: text a returned record contains, labelled as such wherever it is cited
        if repo.agent_raw_records(hunt_id, [row_id]):
            return {"label": clip(f"raw record {row_id} (not normalized)", 160),
                    "url": f"/hunts/{quote(hunt_id, safe='')}/raw-records/{quote(row_id, safe='')}"}
        return {"label": "unresolved cite", "url": None}
    with repo.engine.connect() as connection:
        if kind in {None, "F", "finding"}:
            found = connection.execute(select(t.candidate.c.id).where(
                t.candidate.c.hunt_id == hunt_id, t.candidate.c.id == row_id)).scalar_one_or_none()
            if found:
                return {"label": clip(found, 160), "url": "/findings/" + quote(found, safe="")}
        if kind in {None, "E", "evidence"}:
            candidate = connection.execute(select(t.candidate_event.c.candidate_id).where(
                t.candidate_event.c.hunt_id == hunt_id, t.candidate_event.c.event_id == row_id
            ).order_by(t.candidate_event.c.candidate_id).limit(1)).scalar_one_or_none()
            if candidate and repo.citation_events(hunt_id, [row_id]):
                return {"label": clip(row_id, 160), "url": "/findings/" + quote(candidate, safe="")
                        + "?" + urlencode({"event": row_id}) + "#evidence-" + quote(row_id, safe="")}
    return {"label": "unresolved cite", "url": None}


def cites_view(repo, hunt_id, cites, limit=20):
    return [resolved_cite(repo, hunt_id, cite) for cite in (cites or [])[:limit]]


def hypothesis_event_view(repo, hunt_id, payload) -> list[dict]:
    """What one hypothesis history event recorded, as sentences, each with its citations resolved to links (at
    most 20 per sentence, the rest counted). A key this view does not word is shown as escaped JSON, so nothing
    the event recorded is hidden."""
    payload = payload if isinstance(payload, dict) else {"value": payload}
    parts: list[dict] = []

    def shown(cite):
        resolved = resolved_cite(repo, hunt_id, cite)
        if resolved["url"] is None and isinstance(cite, dict) and isinstance(cite.get("id"), str):
            # a cite with no page of its own (an expansion or agent link) is named, not hidden
            resolved = {"label": clip(f"{cite.get('kind') or 'cite'} {cite['id']}", 160), "url": None}
        return resolved

    def say(text, cites=()):
        cites = list(cites or [])
        more = max(0, len(cites) - 20)
        parts.append({"text": clip(text, 2000), "cites": [shown(cite) for cite in cites[:20]],
                      "more": f"{more} more citations" if more else ""})

    done = {key for key, value in payload.items() if value in (None, "", [], {})}
    by = payload.get("by")
    if by == "controller" and isinstance(payload.get("finding_id"), str):
        say("Opened by the controller for finding", [{"kind": "finding", "id": payload["finding_id"]}])
        done |= {"by", "finding_id"}
    elif isinstance(by, str):
        say(f"Opened by the {'AI agent' if by == 'agent' else by}.")
        done.add("by")
    texts = (("statement", "Statement: {}"), ("note", "Note: {}"), ("status", "Status set to {}."),
             ("confidence", "Confidence set to {}."),
             ("statement_digest", ("The stored statement is the checked wording; the model's own wording has "
                                   "digest {}.")))
    for key, words in texts:
        if isinstance(payload.get(key), str) and payload[key]:
            cites = payload.get("cites") if key == "note" and isinstance(payload.get("cites"), list) else []
            say(words.format(payload[key]), cites)
            done |= {key, "cites"} if cites else {key}
    for key, words in (("techniques", "Techniques"), ("entity_ids", "Entities"), ("questions", "Open questions")):
        if isinstance(payload.get(key), list) and payload[key]:
            say(f"{words}: " + "; ".join(str(item) for item in payload[key]))
            done.add(key)
    for key, words in (("supporting", "Supporting citations"), ("add_support", "Support added"),
                       ("add_contradiction", "Contradiction added"), ("cites", "Cites")):
        if key not in done and isinstance(payload.get(key), list) and payload[key]:
            say(f"{words}:", payload[key])
            done.add(key)
    for key in sorted(set(payload) - done):
        say(f"{str(key).replace('_', ' ')}: {json_text(payload[key])}")
    if not parts:
        say("No details recorded.")
    return parts


def text_parts(text, refs) -> list[dict]:
    """A model-written sentence as escaped runs for the page: each finding alias it names linked to that finding's
    page and labelled with the finding's id (the web has no report revision, so no report number is shown), or
    labelled unmapped when the hunt issued no such finding alias."""
    out = []
    for part in ai_refs.parts(clip(text, 2000), refs, {}):
        if "text" in part:
            out.append({"text": part["text"]})
        elif part["finding"] is not None:
            out.append({"text": clip(part["finding"], 160), "url": "/findings/" + quote(part["finding"], safe=""),
                        "title": f"agent alias {part['alias']}"})
        else:
            out.append({"text": ai_refs.unmapped_label(part["alias"])})
    return out


def assessment_view(repo, hunt_id):
    assessment = _ai_assessment(repo, hunt_id, stored_only=True)
    if not assessment:
        return None
    result = {**assessment, "header": clip(assessment["header"], 1000), "sections": []}
    refs = assessment.get("references") or {}
    body = assessment.get("body") or {}
    sections = [(name, body.get(name, [])) for name in
                ("overall", "key_steps", "alternatives", "gaps", "next_checks")]
    sections.append(("confidence reasons", (body.get("confidence") or {}).get("reasons", [])))
    for name, items in sections:
        sentences = []
        for item in items[:30]:
            sentence = item.get("sentence", item)
            sentences.append({"text": clip(sentence.get("text"), 2000), "parts": text_parts(sentence.get("text"), refs),
                              "kind": clip(sentence.get("kind"), 50),
                              "cites": cites_view(repo, hunt_id, sentence.get("cites")),
                              "cites_more": max(0, len(sentence.get("cites") or []) - 20),
                              "suspicious_content": bool(sentence.get("suspicious_content"))})
        if sentences:
            result["sections"].append({"name": name.replace("_", " "), "sentences": sentences,
                                       "more": max(0, len(items) - 30)})
    if "narrative" in assessment:
        result["narrative"] = narrative_view(repo, hunt_id, assessment["narrative"], refs)
    confidence = body.get("confidence") or {}
    result["confidence"] = clip(confidence.get("overall"), 100)
    result["checker_text"] = clip(checker_text(assessment.get("checker") or {}), 2048)
    return result


def narrative_view(repo, hunt_id, paragraphs, refs=None):
    """The narrative's paragraphs for the page: phase, time span, and each sentence with its kind (one of the three
    labels, used as a style class) and resolved citations. Bounded by the checker's caps."""
    out = []
    for paragraph in (paragraphs or [])[:NARRATIVE_PARAGRAPHS[1]]:
        span = paragraph.get("time_span") or {}
        start, end = clip(span.get("start"), 40), clip(span.get("end"), 40)
        shown = {"phase": clip(paragraph.get("phase"), 120), "weakly_supported": paragraph.get("weakly_supported"),
                 "support_reason": paragraph.get("support_reason"), "context_reason": paragraph.get("context_reason"),
                 "model_phase": clip(paragraph.get("model_phase"), 120)}
        out.append({"phase": narrative_label(shown), "weak": narrative_weak_reason(shown),
                    "context": narrative_context_reason(shown), "muted": narrative_muted(shown),
                    # the attack-associated steps a context paragraph lifts out, each linked to its finding
                    "steps": [{"label": narrative_step_label(step), "text": clip(narrative_step_text(step), 600),
                               "finding": clip(step["finding"], 160),
                               "url": "/findings/" + quote(step["finding"], safe="")}
                              for step in (paragraph.get("attack_steps") or [])[:ATTACK_STEPS]
                              if isinstance(step, dict) and isinstance(step.get("finding"), str)],
                    "steps_more": narrative_steps_more(paragraph),
                    "support": narrative_support(paragraph),
                    "when": narrative_when(start, end, "→"),
                    "sentences": [{"text": clip(sentence.get("text"), 2000),
                                   "parts": text_parts(sentence.get("text"), refs or {}),
                                   "kind": sentence["kind"] if sentence.get("kind") in NARRATIVE_KINDS else "uncertain",
                                   "cites": cites_view(repo, hunt_id, sentence.get("cites")),
                                   "cites_more": max(0, len(sentence.get("cites") or []) - 20),
                                   "suspicious_content": bool(sentence.get("suspicious_content")),
                                   "strong": sentence.get("strong_support") is True}
                                  for sentence in (paragraph.get("sentences") or [])[:NARRATIVE_SENTENCES[1]]]})
    return out


def panel(repo, hunt, usage, *, with_assessment=True):
    run = repo.agent_run(hunt["id"])
    if run is None:
        return None
    configured = hunt["manifest"].get("ai_agent") or {}
    provider = run.get("provider") or configured
    reason = str(run.get("reason") or "")
    limit_items = [clip(item.strip(), 200) for item in reason.split(";")[:100]
                   if item.strip().startswith(("cap:", "budget:"))]
    summary = repo.latest_audit(hunt["id"], "hunt.ai_agent_summary")
    limit_items.extend(clip(item, 200) for item in ((summary or {}).get("detail") or {}).get("limits_hit", [])[:100])
    # each source-query cap the agent's pivots reached, apart: the hunt total, a session's share, a call's slice
    limit_items.extend(f"{clip(cap, 80)}: reached in {count} tool call(s)"
                       for cap, count in sorted(repo.agent_source_query_caps(hunt["id"]).items()))
    return {"run": run, "state": "interrupted (lease expired)" if run["state"] == "running"
            and not repo.agent_lease_live(hunt["id"]) else run["state"],
            "reason": clip(reason, 2000), "provider": clip(provider.get("provider"), 200),
            "model": clip(provider.get("model") or provider.get("model_requested"), 300),
            # the limits in force: those the hunt recorded plus its budget extensions
            "usage": usage, "budgets": extended_record(configured.get("budgets") or provider.get("budgets") or {},
                                                       repo, hunt["id"]),
            "source_queries": repo.agent_source_queries(hunt["id"]),
            "wall_seconds": repo.agent_elapsed_ms(hunt["id"]) / 1000,
            "limits": sorted(set(limit_items)), "counts": counts(repo, hunt["id"]),
            # the stored assessment the latest run kept instead of writing one (revision and when it was written)
            "assessment_reused": ((summary or {}).get("detail") or {}).get("assessment_reused"),
            "assessment": assessment_view(repo, hunt["id"]) if with_assessment else None,
            "refusal": repo.agent_reassessment_refusal(hunt["id"]),
            # why the model's tool calls and assessment answers were refused: counts by tool and reason
            "refused_calls": repo.agent_refusal_counts(hunt["id"]),
            # calls a fallback model answered after the configured model declined, and calls left declined
            "fallbacks": fallback_view(repo, hunt["id"]),
            # what the secret guard did, by setting name only: replacements outgoing redaction made in telemetry
            # sent to the model, and sessions ended because a reply held a secret's text
            "redactions": dict((usage or {}).get("redactions") or {}),
            "output_redactions": dict((usage or {}).get("output_redactions") or {}),
            "secret_guard": repo.agent_secret_guard_counts(hunt["id"])}


RUN_HISTORY = 20


def run_history(repo, hunt_id) -> dict:
    """The agent's runs on one hunt, oldest first: each run's end (its state and reason, kept even when a later
    continuation clears a stop) and each continuation (who, why, where it started). The latest RUN_HISTORY of each."""
    ends, ended_total = repo.audit_trail(hunt_id, "hunt.ai_agent_summary", limit=RUN_HISTORY)
    starts, started_total = repo.audit_trail(hunt_id, "hunt.agent_resume", limit=RUN_HISTORY)
    rows = [{"at": row["at"], "kind": "run ended", "who": "",
             "what": clip((row["detail"] or {}).get("status") or (row["detail"] or {}).get("state"), 40),
             "why": clip((row["detail"] or {}).get("reason"), 600)} for row in ends]
    rows += [{"at": row["at"], "kind": "continued", "who": clip(row["actor"], 120),
              "what": f"from {clip((row['detail'] or {}).get('starting_phase'), 40)}",
              "why": clip((row["detail"] or {}).get("reason"), 120)} for row in starts]
    rows.sort(key=lambda row: str(row["at"]))
    return {"rows": rows, "more": max(0, ended_total - len(ends)) + max(0, started_total - len(starts))}


def hypotheses_page(repo, hunt_id, after=""):
    rows, remaining, cursor = page_rows(repo, t.agent_hypothesis, hunt_id, after=after)
    ids = [row["id"] for row in rows]
    totals = defaultdict(dict)
    with repo.engine.connect() as connection:
        for hid, role, count in connection.execute(select(t.agent_hypothesis_cite.c.hypothesis_id,
                t.agent_hypothesis_cite.c.role, func.count()).where(t.agent_hypothesis_cite.c.hunt_id == hunt_id,
                t.agent_hypothesis_cite.c.hypothesis_id.in_(ids)).group_by(
                    t.agent_hypothesis_cite.c.hypothesis_id, t.agent_hypothesis_cite.c.role)):
            totals[hid][role] = count
        for row in rows:
            row["cite_counts"] = totals[row["id"]]
            row["statement"] = clip(row["statement"], 300)
            entity_ids = row.get("entity_ids") or []
            row["entity_names"] = [clip(value, 200) for value in connection.execute(select(t.entity.c.value).where(
                t.entity.c.hunt_id == hunt_id, t.entity.c.id.in_(entity_ids[:50])).limit(50)).scalars()]
            row["entities_more"] = max(0, len(entity_ids) - 50)
    return rows, remaining, cursor


def validate_hypothesis_links(repo, hunt_id, rows):
    ids = {row.get("agent_hypothesis_id") for row in rows if row.get("agent_hypothesis_id")}
    with repo.engine.connect() as connection:
        found = set(connection.execute(select(t.agent_hypothesis.c.id).where(
            t.agent_hypothesis.c.hunt_id == hunt_id, t.agent_hypothesis.c.id.in_(ids))).scalars())
    for row in rows:
        if row.get("agent_hypothesis_id") not in found:
            row["agent_hypothesis_id"] = None


def hypothesis_cites(repo, hunt_id, hid, after=""):
    try:
        cursor = json.loads(after) if after else ["", "", ""]
        if not isinstance(cursor, list) or len(cursor) != 3 or any(not isinstance(value, str) for value in cursor):
            raise ValueError("Invalid cite cursor")
    except (ValueError, TypeError) as error:
        raise ValueError("Invalid cite cursor") from error
    table = t.agent_hypothesis_cite
    key = tuple_(table.c.role, table.c.target_kind, table.c.target_id)
    where = (table.c.hunt_id == hunt_id, table.c.hypothesis_id == hid, key > tuple(cursor))
    with repo.engine.connect() as connection:
        rows = [dict(row) for row in connection.execute(select(table).where(*where)
            .order_by(table.c.role, table.c.target_kind, table.c.target_id).limit(PAGE_SIZE)).mappings()]
        last = [rows[-1][name] for name in ("role", "target_kind", "target_id")] if rows else cursor
        more = int(connection.execute(select(func.count()).select_from(table).where(
            table.c.hunt_id == hunt_id, table.c.hypothesis_id == hid, key > tuple(last))).scalar_one())
    return [{**row, "resolved": resolved_cite(repo, hunt_id, row)} for row in rows], more, json.dumps(last)


def _event(name, payload):
    return "event: " + name + "\ndata: " + json.dumps(payload, default=str) + "\n\n"


def stream_live(repo, hunt, run=None):
    """Stream eligibility only: an abandoned agent does not keep a page polling."""
    return hunt["execution_state"] in {"planned", "running"} or bool(
        run and run["state"] in {"pending", "running"} and repo.agent_lease_live(hunt["id"]))


def _stream_snapshot(repo, hunt_id):
    hunt = repo.get_hunt(hunt_id)
    return hunt, bool(hunt and stream_live(repo, hunt, repo.agent_run(hunt_id)))


def _open_seen(path):
    seen = sqlite3.connect(path, check_same_thread=False)
    seen.execute("PRAGMA cache_size=-256")
    seen.execute("CREATE TABLE seen (id TEXT PRIMARY KEY)")
    return seen


def _stream_messages(repo, seen, hunt_id, changes, start_seq, last_run):
    grouped = defaultdict(list)
    for change in changes:
        grouped[change["kind"]].append(change["row_id"])
    rows = {kind: repo.agent_change_rows(hunt_id, kind, list(dict.fromkeys(ids)))
            for kind, ids in grouped.items()}
    finding_changes = Counter(grouped.get("finding", ()))
    previous = set()
    if start_seq and grouped.get("finding"):
        with repo.engine.connect() as connection:
            previous = set(connection.execute(select(t.agent_change.c.row_id).where(
                t.agent_change.c.hunt_id == hunt_id, t.agent_change.c.kind == "finding",
                t.agent_change.c.row_id.in_(grouped["finding"]), t.agent_change.c.seq <= start_seq,
            ).distinct()).scalars())
    messages, emitted = [], set()
    for change in changes:
        kind, row_id = change["kind"], change["row_id"]
        if (kind, row_id) in emitted:
            continue
        emitted.add((kind, row_id))
        row = rows[kind].get(row_id)
        if not row:
            continue
        if kind == "finding":
            if row["lane"] not in {"urgent", "high", "lead"}:
                continue
            # A row inserted during page rendering may already be in the browser.
            # Coalescing its insert and update must still deliver the revision.
            revised = finding_changes[row_id] > 1 or row_id in previous or seen.execute(
                "SELECT 1 FROM seen WHERE id=?", (row_id,)).fetchone() is not None
            seen.execute("INSERT OR IGNORE INTO seen VALUES (?)", (row_id,))
            payload = {"id": row_id, "lane": row["lane"], "rule": row["rule_id"],
                       "claim": row["claim"][:300], "ts": str(row["ts"]), "revised": revised}
            if row.get("provenance") == "agent":
                payload["provenance"] = "agent"
            messages.append(_event("finding", payload))
            if row.get("provenance") == "agent":
                messages.append(_event("agent_finding", payload))
        elif kind == "run":
            current_run = (row["state"], clip(row.get("reason"), 600))
            if current_run != last_run:
                last_run = current_run
                messages.append(_event("agent_run", {"state": current_run[0], "reason": current_run[1]}))
        elif kind == "hypothesis":
            messages.append(_event("hypothesis", {"id": row_id, "status": row["status"],
                "confidence": row["confidence"], "statement": row["statement"][:300]}))
        elif kind == "session":
            messages.append(_event("session", {key: row[key] for key in ("id", "purpose", "state", "tool_calls")}))
        elif kind == "tool_call":
            messages.append(_event("tool_call", {"session": row["session_id"], "seq": row["seq"],
                                                "name": clip(row["name"], 100), "status": row["status"]}))
    seen.commit()
    return messages, last_run


async def live_events(repo, request, hunt_id, sleep, *, authorised, after_seq=0):
    # Every database operation, including the disk-backed revision set, runs off the event loop. `authorised` is
    # asked before each poll (one account read); once it is false the stream ends, so a session that was ended or an
    # account that was disabled stops receiving events within one poll interval.
    with tempfile.TemporaryDirectory(prefix="romulus-stream-") as scratch:
        seen = await run_in_threadpool(_open_seen, Path(scratch) / "seen.sqlite")
        cursor, end_seq, last_run = after_seq, None, None
        try:
            while not await request.is_disconnected():
                if not await run_in_threadpool(authorised):
                    yield _event("end", {})
                    return
                hunt, active = await run_in_threadpool(_stream_snapshot, repo, hunt_id)
                if hunt is None:
                    yield _event("end", {})
                    return
                if active:
                    end_seq = None
                elif end_seq is None:
                    end_seq = await run_in_threadpool(repo.agent_change_max_seq, hunt_id)
                changes = await run_in_threadpool(repo.agent_change_page, hunt_id, after_seq=cursor, limit=200)
                messages, last_run = await run_in_threadpool(
                    _stream_messages, repo, seen, hunt_id, changes, after_seq, last_run)
                for message in messages:
                    yield message
                if changes:
                    cursor = changes[-1]["seq"]
                current_hunt, active = await run_in_threadpool(_stream_snapshot, repo, hunt_id)
                if current_hunt is None:
                    yield _event("end", {})
                    return
                if active:
                    end_seq = None
                elif end_seq is None:
                    end_seq = await run_in_threadpool(repo.agent_change_max_seq, hunt_id)
                drained = end_seq is not None and cursor >= end_seq
                if len(changes) < 200 or drained:
                    lanes = await run_in_threadpool(repo.lane_counts, hunt_id)
                    yield _event("state", {"state": current_hunt["execution_state"], "lanes": lanes})
                if drained:
                    yield _event("end", {})
                    return
                if len(changes) < 200:
                    await sleep(2)
        finally:
            with anyio.CancelScope(shield=True):
                await run_in_threadpool(seen.close)
