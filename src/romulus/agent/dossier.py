"""Deterministic, paged JSON dossier assembled only from persisted hunt state."""
from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass
from typing import Any

from romulus.agent.aliases import AliasBook
from romulus.agent.hunt_budget import with_extensions
from romulus.agent.provider.base import estimate_tokens
from romulus.agent.provider.budget import AgentBudget, BudgetLimits
from romulus.agent.safety import injection_flags
from romulus.decide.policy import LANE_ORDER
from romulus.hunt.expansion_plan import TIER_PLAN
from romulus.report.incidents import build_incident_graph
from romulus.report.manifest import coverage_for_hunt, coverage_summary
from romulus.store.db import digest
from romulus.store.repo import FINAL_RANK_PASS, TRIAGE_PURPOSE, Repo

DOSSIER_SCHEMA = "agent-dossier@1"
REPORTABLE_LANES = ("urgent", "high", "lead")
CLAIM_LIMIT = 180
DATA_TEXT_LIMIT = 180
DATA_COLLECTION_LIMIT = 50
INCIDENT_MEMBER_PREVIEW_LIMIT = 25
INCIDENT_LINK_PREVIEW_LIMIT = 8
INCIDENT_TARGET_PREVIEW_LIMIT = 10
MATERIALIZE_FINDING_LIMIT = 5_000
MATERIALIZE_LINK_LIMIT = 10_000
MATERIALIZE_COVERAGE_LIMIT = 10_000
MATERIALIZE_ENTITY_LIMIT = 10_000
MATERIALIZE_LINK_BYTES_LIMIT = 16_000_000
LARGE_DOSSIER_PAGE_SIZE = 25
# the coverage gap and not-assessed rows the bounded dossier's header shows beside the exact totals: none, since
# the header rides in every session's first message, read at a 1,000-token page; list_coverage pages the rows
LARGE_DOSSIER_COVERAGE_ROWS = 0
# the top of the mention pool the dossier carries; list_mentions pages through the rest
MENTION_DOSSIER_LIMIT = 10
MENTION_RULE = ("text a record contains, not an action and not citable: corroborate with typed evidence and cite "
                "that; list_mentions pages the pool")
# The strong and medium mention groups orient's first message carries beside the dossier page (`mention_seed`).
MENTION_SEED_LIMIT = 15
# The hosts an investigate card counts mention groups on (`mention_hint`), and the most groups it counts per host.
MENTION_HINT_HOSTS = 8
MENTION_HINT_COUNT = 25
MENTION_SEED_STRENGTHS = frozenset({"strong", "medium"})
MENTION_SEED_LABEL = ("mentions, not findings: lines of records no normalizer read where a curated pattern's text "
                      "occurs; text a record contains, never an action, with no alias")
# A finding's place in the report (from the hunt's final ranking); its stored lane stays the rule's own estimate.
RANK_SECTIONS = ("confirmed", "reported", "ranked_not_reported")
NOT_RANKED = "not_ranked"


def incident_input_counts(repo: Repo, hunt_id: str) -> dict[str, int]:
    """The sizes of what the incident graph reads: the reportable findings and the expansion links."""
    return {"reportable_findings": repo.candidate_count_lanes(hunt_id, REPORTABLE_LANES),
            "expansion_links": repo.expansion_link_count(hunt_id),
            "expansion_link_payload_bytes": repo.expansion_link_payload_bytes(hunt_id)}


def incident_inputs_over_cap(counts: dict[str, int]) -> bool:
    """Whether building the incident graph in memory would pass a materialization cap. Coverage cells and entities
    are not its inputs, so their counts never withhold incidents."""
    return (counts["reportable_findings"] > MATERIALIZE_FINDING_LIMIT
            or counts["expansion_links"] > MATERIALIZE_LINK_LIMIT
            or counts["expansion_link_payload_bytes"] > MATERIALIZE_LINK_BYTES_LIMIT)


def _bounded_text(value: Any, limit: int = DATA_TEXT_LIMIT) -> str:
    text = str(value)
    if len(text) <= limit:
        return text
    return f"{text[:limit]}…[{len(text) - limit} chars omitted]"


def _jsonable(value: Any) -> Any:
    return json.loads(json.dumps(value, sort_keys=True, default=str))


def _bounded_data(value: Any) -> Any:
    """Return persisted input data without an unbounded scalar/container."""
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda item: str(item[0]))
        bounded = {
            _bounded_text(key): _bounded_data(item)
            for key, item in items[:DATA_COLLECTION_LIMIT]
        }
        if len(items) > DATA_COLLECTION_LIMIT:
            bounded["_omitted"] = f"{len(items) - DATA_COLLECTION_LIMIT} entries omitted"
        return bounded
    if isinstance(value, (list, tuple, set, frozenset)):
        items = list(value)
        bounded = [_bounded_data(item) for item in items[:DATA_COLLECTION_LIMIT]]
        if len(items) > DATA_COLLECTION_LIMIT:
            bounded.append(f"…[{len(items) - DATA_COLLECTION_LIMIT} entries omitted]")
        return bounded
    if isinstance(value, str):
        return _bounded_text(value)
    return _jsonable(value)


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class DossierPages(Sequence[dict[str, Any]]):
    """Lazy sequence over bounded dossier page rows persisted in SQLite."""

    def __init__(self, repo: Repo, hunt_id: str, cursor: str, count: int):
        self.repo = repo
        self.hunt_id = hunt_id
        self.cursor = cursor
        self.count = count

    def __len__(self) -> int:
        return self.count

    def __getitem__(self, index):
        if isinstance(index, slice):
            return [self[number] for number in range(*index.indices(self.count))]
        if index < 0:
            index += self.count
        if index < 0 or index >= self.count:
            raise IndexError(index)
        rows = self.repo.agent_page_items(self.hunt_id, self.cursor, offset=index, limit=1)
        if not rows:
            raise IndexError(index)
        return _page_payload(rows[0]["page"], index + 1, self.count, self.cursor)

    def __iter__(self) -> Iterator[dict[str, Any]]:
        for offset in range(0, self.count, 50):
            rows = self.repo.agent_page_items(
                self.hunt_id, self.cursor, offset=offset, limit=min(50, self.count - offset),
            )
            for relative, row in enumerate(rows):
                index = offset + relative
                yield _page_payload(row["page"], index + 1, self.count, self.cursor)


class LargeDossierPages(Sequence[dict[str, Any]]):
    """Virtual pages over a SQL candidate snapshot for hunts above materialization caps."""

    def __init__(self, repo: Repo, hunt_id: str, cursor: str, total: int,
                 aliases: AliasBook, base: dict):
        self.repo = repo
        self.hunt_id = hunt_id
        self.cursor = cursor
        self.total = total
        self.aliases = aliases
        self.base = base

    def __len__(self) -> int:
        return max(1, (self.total + LARGE_DOSSIER_PAGE_SIZE - 1) // LARGE_DOSSIER_PAGE_SIZE)

    def __getitem__(self, index):
        if isinstance(index, slice):
            return [self[number] for number in range(*index.indices(len(self)))]
        if index < 0:
            index += len(self)
        if index < 0 or index >= len(self):
            raise IndexError(index)
        rows = self.repo.candidate_page_plan_rows(
            self.hunt_id, self.cursor, offset=index * LARGE_DOSSIER_PAGE_SIZE,
            limit=LARGE_DOSSIER_PAGE_SIZE,
        )
        return self._payload(index, rows)

    def _payload(self, index: int, rows: list[dict]) -> dict:
        findings = [_finding_row(row, self.aliases) for row in rows]
        payload = _jsonable(self.base if index == 0 else {
            "schema": DOSSIER_SCHEMA, "header": self.base["header"], "findings": [],
        })
        payload["findings"] = findings
        flags = injection_flags({"findings": findings}, "$.findings")
        safety = payload.setdefault("safety", {})
        safety["flags"] = flags[:DATA_COLLECTION_LIMIT]
        safety["page_scan_status"] = "complete" if len(flags) <= DATA_COLLECTION_LIMIT else "partial"
        if len(flags) > DATA_COLLECTION_LIMIT:
            safety["flags_omitted"] = len(flags) - DATA_COLLECTION_LIMIT
            safety["fetch"] = f"list_findings page={index + 1} cursor={self.cursor}"
        return _page_payload(payload, index + 1, len(self), self.cursor)

    def __iter__(self) -> Iterator[dict[str, Any]]:
        if self.total == 0:
            yield self._payload(0, [])
            return
        # Fetch twenty dossier pages at a time. The response page remains fixed at
        # 25 findings, while SQLite connection/query overhead does not scale per page.
        batch_size = LARGE_DOSSIER_PAGE_SIZE * 20
        for offset in range(0, self.total, batch_size):
            rows = self.repo.candidate_page_plan_rows(
                self.hunt_id, self.cursor, offset=offset,
                limit=min(batch_size, self.total - offset),
            )
            for inner in range(0, len(rows), LARGE_DOSSIER_PAGE_SIZE):
                index = (offset + inner) // LARGE_DOSSIER_PAGE_SIZE
                yield self._payload(index, rows[inner:inner + LARGE_DOSSIER_PAGE_SIZE])


@dataclass(frozen=True)
class Dossier:
    """The first model page plus every deterministic findings-index page."""

    payload: dict[str, Any]
    pages: Sequence[dict[str, Any]]

    def page(self, number: int) -> dict[str, Any]:
        if number < 1 or number > len(self.pages):
            raise IndexError(f"dossier page {number} is outside 1..{len(self.pages)}")
        return self.pages[number - 1]

    def json_bytes(self, page: int = 1) -> bytes:
        return _canonical(self.page(page)).encode("utf-8")


def _candidate_key(row: dict) -> tuple:
    return (LANE_ORDER.get(row["lane"], 99), -float(row["priority"]),
            row["ts"] is None, row["ts"], row["id"])


# Report order as segments (as the web page lists it): ranked confirmed, confirmed findings stored after the pass,
# ranked reported, ranked not reported, then every other finding stored after the pass.
_SECTION_SEGMENT = {0: 0, 1: 2, 2: 3}


def _report_key(row: dict, rank: dict | None) -> tuple:
    if rank is None:
        return (1 if row["lane"] == "urgent" else 4, 0, _candidate_key(row))
    return (_SECTION_SEGMENT[int(rank["section"])], int(rank["position"]), ())


def _entity_value(entities: list, kind: str) -> str | None:
    for item in entities or []:
        if isinstance(item, dict):
            item_kind, value = item.get("kind"), item.get("value")
        elif isinstance(item, (list, tuple)) and len(item) >= 2:
            item_kind, value = item[0], item[1]
        else:
            continue
        if item_kind == kind and value not in (None, ""):
            return _bounded_text(value)
    return None


def _claim(text: str, alias: str) -> str:
    if len(text) <= CLAIM_LIMIT:
        return text
    return f"{text[:CLAIM_LIMIT]}…[+{len(text) - CLAIM_LIMIT} chars: get_finding {alias}]"


def _finding_row(row: dict, aliases: AliasBook) -> dict:
    alias = row.get("_alias") or aliases.alias_for("F", row["id"])
    return {
        "alias": alias,
        "lane": row["lane"],
        "rule_id": _bounded_text(row["rule_id"]),
        "claim": _claim(row["claim"], alias),
        "host": _entity_value(row.get("entities") or [], "host"),
        "account": _entity_value(row.get("entities") or [], "account"),
        "time": str(row["ts"]) if row["ts"] is not None else None,
        **rank_label(row),
    }


def rank_label(row: dict) -> dict:
    """{"rank": section} for a row read with its final rank section (`_rank_section`); a reportable finding the pass
    did not rank is "not_ranked". Nothing for other rows (context and suppressed records are never ranked)."""
    if "_rank_section" not in row:
        return {}
    section = row["_rank_section"]
    if section is not None:
        return {"rank": RANK_SECTIONS[section] if 0 <= section < len(RANK_SECTIONS) else NOT_RANKED}
    # a confirmed finding stored after the pass is confirmed like any other
    if row.get("lane") == "urgent":
        return {"rank": RANK_SECTIONS[0]}
    return {"rank": NOT_RANKED} if row.get("lane") in REPORTABLE_LANES else {}


def _findings(repo: Repo, hunt_id: str) -> tuple[Counter, list[dict]]:
    counts = Counter(repo.lane_counts(hunt_id))
    rows = repo.candidates_with_finding_aliases(hunt_id, list(REPORTABLE_LANES))
    if not repo.has_rank_pass(hunt_id, FINAL_RANK_PASS):
        return counts, sorted(rows, key=_candidate_key)
    ranks = repo.finding_ranks_for(hunt_id, FINAL_RANK_PASS, [row["id"] for row in rows])
    keys = {}
    for row in rows:
        rank = ranks.get(row["id"])
        row["_rank_section"] = rank["section"] if rank is not None else None
        keys[row["id"]] = _report_key(row, rank)
    return counts, sorted(rows, key=lambda row: keys[row["id"]])


def _coverage(repo: Repo, hunt_id: str) -> dict:
    canonical = coverage_for_hunt(repo, hunt_id)
    coverage = {
        key: [_bounded_data(item) for item in canonical[key]]
        for key in ("rules", "gaps", "not_assessed")
    }
    cells = repo.rule_cells(hunt_id)
    coverage["summary"] = {
        "recorded_cells": len(cells),
        "gap_count": len(coverage["gaps"]),
        "not_assessed_count": len(coverage["not_assessed"]),
    }
    return coverage


def _budget(repo: Repo, hunt_id: str, manifest: dict) -> dict:
    configured = ((manifest.get("ai_agent") or {}).get("budgets") or {})
    required = {"max_calls", "max_tokens", "max_wall_seconds"}
    if not required <= configured.keys():
        return {"configured": False, "spent": {}, "remaining": {}}
    limits = BudgetLimits.from_dict(configured, str((manifest.get("ai_agent") or {}).get("model") or ""))
    # the limits the hunt pinned plus every budget extension an analyst added
    limits = with_extensions(limits, repo, hunt_id)
    # the agent's own budget: the triage pass spends from its own
    usage = repo.agent_usage(hunt_id, exclude_purposes=(TRIAGE_PURPOSE,))
    budget = AgentBudget.from_usage(
        limits, usage, wall_seconds_before=repo.agent_elapsed_ms(
            hunt_id, exclude_purposes=(TRIAGE_PURPOSE,)) / 1000.0, clock=lambda: 0.0,
    )
    spent = budget.snapshot()
    remaining = {
        "calls": max(0, limits.max_calls - budget.calls),
        "tokens": max(0, limits.max_tokens - budget.budget_tokens),
        "wall_seconds": max(0.0, limits.max_wall_seconds - budget.wall_seconds()),
        "cost_usd": (max(0.0, limits.max_cost_usd - budget.cost_usd) if limits.max_cost_usd else None),
    }
    return {"configured": True, "spent": spent, "remaining": remaining}


def _incidents(repo: Repo, hunt_id: str, candidates: list[dict], aliases: AliasBook) -> list[dict]:
    graph_findings = [{
        "id": row["id"], "lane": row["lane"], "rule_id": row["rule_id"],
        "observed_at": str(row["ts"]) if row["ts"] is not None else None, "entities": row.get("entities") or [],
        "event_ids": row.get("event_ids") or [], "citations": [],
        "source_link_id": row.get("source_link_id"),
    } for row in candidates]
    graph = build_incident_graph(repo, hunt_id, graph_findings)
    links = {row["id"]: row for row in graph["links"]}
    out = []
    for incident in graph["incidents"]:
        member_ids = incident["finding_ids"]
        link_ids = sorted(incident["link_ids"])
        if len(member_ids) <= 1 and not link_ids:
            continue
        incident_alias = aliases.alias_for("I", incident["id"])
        members = [aliases.alias_for("F", target)
                   for target in member_ids[:INCIDENT_MEMBER_PREVIEW_LIMIT]]
        incident_links = []
        for link_id in link_ids[:INCIDENT_LINK_PREVIEW_LIMIT]:
            link = links[link_id]
            target_ids = link["target_finding_ids"]
            link_header = {
                "alias": aliases.alias_for("L", link_id),
                "link_type": _bounded_text(link["link_type"]),
                "strength": _bounded_text(link["style"]), "status": _bounded_text(link["status"]),
                "anchor": aliases.alias_for("F", link["anchor_finding_id"]),
                "targets": [aliases.alias_for("F", target)
                            for target in target_ids[:INCIDENT_TARGET_PREVIEW_LIMIT]],
                "target_count": len(target_ids),
            }
            if len(target_ids) > len(link_header["targets"]):
                link_header["targets_page"] = {
                    "omitted": len(target_ids) - len(link_header["targets"]),
                    "fetch": f"get_incident incident={incident_alias} page=1",
                }
            incident_links.append(link_header)
        # A singleton with no link adds no investigative hypothesis beyond the
        # findings index. Keep only correlated incidents so the bounded dossier
        # spends its prompt budget on actual relationships.
        header = {
            "alias": incident_alias, "members": members, "member_count": len(member_ids),
            "link_count": len(link_ids), "links": incident_links,
            "open_ends": {key: len(values) for key, values in sorted(
                incident.get("open_ends", {}).items()
            )},
        }
        if len(member_ids) > len(members):
            header["members_page"] = {
                "omitted": len(member_ids) - len(members),
                "fetch": f"get_incident incident={incident_alias} page=1",
            }
        if len(link_ids) > len(incident_links):
            header["links_page"] = {
                "omitted": len(link_ids) - len(incident_links),
                "fetch": f"get_incident incident={incident_alias} page=1",
            }
        out.append(header)
    return out


def _expansion(repo: Repo, hunt_id: str, aliases: AliasBook,
               followable: Callable[[str], Iterable[str]] | None = None) -> dict:
    """What deterministic expansion did not finish. A link it recorded as unsupported (the anchor's records carry
    no key for its kind, or no source can be searched by it) is marked not followable. With `followable` (the
    follow_link kinds an anchor finding supports), each tier not reached is marked whether follow_link can follow
    it from that anchor; nothing is dropped."""
    links = repo.expansion_links(hunt_id)
    by_anchor: dict[str, list[dict]] = {}
    for link in links:
        by_anchor.setdefault(link["anchor_id"], []).append(link)
    unfinished = []
    not_reached = []
    partial_links = []
    for row in repo.expansion_anchors(hunt_id):
        if row["status"] not in {"pending", "unexpanded", "expanded_partial"}:
            continue
        anchor_alias = aliases.alias_for("F", row["candidate_id"])
        reasons = _bounded_data(sorted(str(reason) for reason in row.get("reasons") or []))
        unfinished.append({"anchor": anchor_alias, "status": row["status"], "reasons": reasons})
        existing = {(link["link_type"], link["window_label"]) for link in by_anchor.get(row["id"], [])}
        kinds = set(followable(row["candidate_id"])) if followable is not None else None
        for tier, link_types, label in TIER_PLAN:
            for link_type in link_types:
                if (link_type, label) not in existing:
                    item = {
                        "anchor": anchor_alias, "tier": tier, "link_type": link_type,
                        "window": label,
                        "reasons": reasons or ["not reached before deterministic expansion stopped"],
                    }
                    if kinds is not None:
                        item["followable"] = link_type in kinds
                    not_reached.append(item)
        for link in by_anchor.get(row["id"], []):
            if link["status"] != "complete":
                item = {
                    "alias": aliases.alias_for("L", link["id"]), "anchor": anchor_alias,
                    "link_type": link["link_type"], "status": link["status"],
                    "reasons": _bounded_data(sorted(str(reason) for reason in link.get("reasons") or [])),
                }
                if link["status"] == "unsupported":
                    item["followable"] = False
                partial_links.append(item)
    return {"unfinished_anchors": unfinished, "link_tiers_not_reached": not_reached,
            "partial_links": partial_links}


def _entity_refs(repo: Repo, candidates: list[dict], aliases: AliasBook) -> list[dict]:
    wanted = {(str(item[0]), str(item[1])) for row in candidates for item in row.get("entities") or []
              if isinstance(item, (list, tuple)) and len(item) >= 2}
    return [{
        "alias": aliases.alias_for("N", row["id"]), "kind": _bounded_text(row["kind"]),
        "value": _bounded_text(row["value"]),
    } for row in repo.entities_for_keys(aliases.hunt_id, wanted)]


def _mention_header(repo: Repo, hunt_id: str) -> dict:
    """The mention pool in a few tokens: its status and size, and how to read it."""
    summary = repo.mention_scan(hunt_id)
    total = repo.mention_count(hunt_id) if summary is not None else 0
    return {"status": (summary or {}).get("status", "not_scanned"), "total": total,
            "in_dossier": min(total, MENTION_DOSSIER_LIMIT), "rule": MENTION_RULE}


def _mentions(repo: Repo, hunt_id: str) -> list[dict]:
    """The top of the mention pool, each labelled, the text around its match bounded as untrusted telemetry, and its
    own flags beside it when that text holds instruction-shaped content."""
    from romulus.report.mentions import mention_item
    out = []
    for row in repo.mentions(hunt_id, limit=MENTION_DOSSIER_LIMIT):
        item = mention_item(row, line_chars=DATA_TEXT_LIMIT)
        entry = {"rank": row["rank"], "kind": "mention", "pattern": _bounded_text(row["pattern_id"]),
                 "headline": _bounded_text(item["headline"]), "strength": row["strength"],
                 "host": _bounded_text(row["host"]) if row["host"] else None, "count": row["count"],
                 "first_seen": _jsonable(row["first_ts"]), "text_around_match": item["line"],
                 "suspicious_content": item["suspicious_content"]}
        if flags := injection_flags(item["line"], "$.text_around_match"):
            entry["safety_flags"] = flags
        out.append(entry)
    return out


def mention_seed(repo: Repo, hunt_id: str) -> dict | None:
    """The mention pool as orient's first message carries it, beside the dossier's first page and whatever that page
    holds: its header, and its strong and medium groups (at most MENTION_SEED_LIMIT, in pool order), each labelled a
    mention with its text bounded and flagged as untrusted telemetry. None when the pool is empty. The dossier lists
    mentions after every finding, so on a hunt with many findings they never reach its first page; this keeps the
    stronger ones in view. A mention is never a finding: it has no alias and cannot be cited."""
    header = _mention_header(repo, hunt_id)
    if not header["total"]:
        return None
    from romulus.report.mentions import mention_item
    items = []
    # pool order is pattern strength first: the strong and medium groups lead it
    for row in repo.mentions(hunt_id, limit=MENTION_SEED_LIMIT):
        if row["strength"] not in MENTION_SEED_STRENGTHS:
            break
        item = mention_item(row, line_chars=DATA_TEXT_LIMIT)
        entry = {"rank": row["rank"], "kind": "mention", "pattern": _bounded_text(row["pattern_id"]),
                 "headline": _bounded_text(item["headline"]), "strength": row["strength"],
                 "host": _bounded_text(row["host"]) if row["host"] else None, "count": row["count"],
                 "first_seen": _jsonable(row["first_ts"]), "text_around_match": item["line"],
                 "suspicious_content": item["suspicious_content"]}
        if flags := injection_flags(item["line"], "$.text_around_match"):
            entry["safety_flags"] = flags
        items.append(entry)
    return {**header, "label": MENTION_SEED_LABEL, "strong_and_medium": items,
            "next": "list_mentions pages the whole pool, weak groups included (host= filters it)"}


def mention_hint(repo: Repo, hunt_id: str, hosts: Sequence[str]) -> dict | None:
    """The mention pool as an investigate session's card carries it: its header, the pool's strongest strength, and
    how many of its groups are on each host the hypothesis's findings name (at most MENTION_HINT_HOSTS hosts, each
    count at most MENTION_HINT_COUNT, the host as the finding names it). None when the pool is empty, so the playbook
    step to page it is offered whenever it holds anything, weak groups alone included. No mention text, and no
    alias: list_mentions reads the groups."""
    header = _mention_header(repo, hunt_id)
    if not header["total"]:
        return None
    first = repo.mentions(hunt_id, limit=1)
    on_hosts = []
    for host in list(hosts)[:MENTION_HINT_HOSTS]:
        count = len(repo.mentions(hunt_id, host=host, limit=MENTION_HINT_COUNT + 1))
        if count:
            on_hosts.append({"host": _bounded_text(host), "groups": min(count, MENTION_HINT_COUNT),
                             "more": count > MENTION_HINT_COUNT})
    return {"status": header["status"], "total": header["total"], "label": MENTION_SEED_LABEL,
            "strongest": first[0]["strength"] if first else None, "on_hypothesis_hosts": on_hosts,
            "rule": MENTION_RULE,
            "next": ("list_mentions host=<a host above> for the groups on this hypothesis's hosts, else "
                     "list_mentions for the top of the pool")}


def _page_payload(payload: dict, page: int, pages: int, cursor: str) -> dict:
    if page < pages:
        message = (f"index page {page} of {pages}; call list_findings(page={page + 1},"
                   f"cursor={cursor}) for the rest")
    else:
        message = f"index page {page} of {pages}; all findings in the index have been included"
    payload = {**payload, "header": {**payload["header"], "index": {
        "page": page, "pages": pages, "cursor": cursor, "message": message,
    }, "dossier": {
        "page": page, "pages": pages,
        "message": f"dossier page {page} of {pages}",
    }}}
    return _jsonable(payload)


def _append_detail(payload: dict, section: str, item: dict) -> None:
    if section in {"findings", "context_counts", "entities", "incidents"}:
        payload.setdefault(section, []).append(item)
    elif section == "mentions":
        payload.setdefault("mentions", {}).setdefault("items", []).append(item)
    elif section == "sources":
        payload.setdefault("scope", {}).setdefault("sources", []).append(item)
    elif section == "coverage_gaps":
        payload.setdefault("scope", {}).setdefault("coverage", {}).setdefault("gaps", []).append(item)
    elif section == "coverage_rules":
        payload.setdefault("scope", {}).setdefault("coverage", {}).setdefault("rules", []).append(item)
    elif section == "coverage_not_assessed":
        payload.setdefault("scope", {}).setdefault("coverage", {}).setdefault(
            "not_assessed", [],
        ).append(item)
    elif section.startswith("expansion."):
        key = section.partition(".")[2]
        payload.setdefault("expansion", {}).setdefault(key, []).append(item)
    elif section == "safety_flags":
        payload.setdefault("safety", {}).setdefault("flags", []).append(item)
    else:  # pragma: no cover - internal programming guard
        raise ValueError(f"unknown dossier section {section}")


def _paginate(base: dict, details: Iterator[tuple[str, dict]], token_budget: int,
              cursor: str) -> Iterator[dict]:
    continuation = {"schema": base["schema"], "header": base["header"], "findings": []}
    current = _jsonable(base)
    item_count = 0

    if estimate_tokens(_canonical(_page_payload(current, 999999, 999999, cursor))) > token_budget:
        current = {
            "schema": base["schema"], "header": base["header"], "findings": [],
            "omissions": [{
                "section": "fixed_summary", "reason": "fixed summary exceeded this page budget",
                "fetch": "use the paged toolbox reads for findings, coverage, incidents, and entities",
            }],
        }

    for section, item in details:
        trial = _jsonable(current)
        _append_detail(trial, section, item)
        if estimate_tokens(_canonical(_page_payload(trial, 999999, 999999, cursor))) <= token_budget:
            current = trial
            item_count += 1
            continue
        if item_count:
            yield current
            current = _jsonable(continuation)
            item_count = 0
        trial = _jsonable(current)
        _append_detail(trial, section, item)
        if estimate_tokens(_canonical(_page_payload(trial, 999999, 999999, cursor))) > token_budget:
            omission = {
                "omitted": True, "reason": f"one {section} item exceeded this page budget",
                "fetch": _detail_fetch(section, item),
            }
            trial = _jsonable(current)
            _append_detail(trial, section, omission)
            if estimate_tokens(_canonical(_page_payload(trial, 999999, 999999, cursor))) > token_budget:
                yield {
                    "schema": base["schema"], "header": base["header"], "findings": [],
                    "omissions": [{"section": section, **omission}],
                }
                current = _jsonable(continuation)
                item_count = 0
                continue
        current = trial
        item_count = 1
    yield current


def _detail_fetch(section: str, item: dict) -> str:
    alias = item.get("alias") or item.get("anchor")
    if section == "findings" and alias:
        return f"get_finding finding={alias}"
    if section == "incidents" and alias:
        return f"get_incident incident={alias} page=1"
    if section.startswith("coverage_"):
        return "list_coverage page=1"
    if section == "mentions":
        return "list_mentions"
    return "use the corresponding paged toolbox read with a narrower page"


def _large_dossier(repo: Repo, hunt_id: str, manifest: dict, token_budget: int,
                   aliases: AliasBook, *, reportable_count: int, link_count: int,
                   rule_cell_count: int, entity_count: int, link_payload_bytes: int,
                   owner_token: str | None = None) -> Dossier:
    """Build a bounded partial dossier without loading hunt-sized correlation inputs."""
    lane_counts = Counter(repo.lane_counts(hunt_id))
    profiles = manifest.get("source_profiles") or {}
    targets = list(manifest.get("targets") or [])
    source_names = sorted(set(targets[:DATA_COLLECTION_LIMIT]) |
                          set(list(profiles)[:DATA_COLLECTION_LIMIT]))
    sources = [{"target": _bounded_text(target),
                "profile": _bounded_data(profiles.get(target) or {})}
               for target in source_names]
    source_omitted = max(0, len(targets) + len(profiles) - len(source_names))
    context_counts = repo.candidate_rule_counts(hunt_id, lane="context")
    context_rows = [{"rule_id": _bounded_text(rule_id), "count": count}
                    for rule_id, count in sorted(context_counts.items())[:DATA_COLLECTION_LIMIT]]
    context_omitted = max(0, len(context_counts) - len(context_rows))
    incident_counts = {"reportable_findings": reportable_count, "expansion_links": link_count,
                       "expansion_link_payload_bytes": link_payload_bytes}
    incidents_capped = incident_inputs_over_cap(incident_counts)
    exceeded = [name for name, count, limit in (
        ("reportable_findings", reportable_count, MATERIALIZE_FINDING_LIMIT),
        ("expansion_links", link_count, MATERIALIZE_LINK_LIMIT),
        ("coverage_cells", rule_cell_count, MATERIALIZE_COVERAGE_LIMIT),
        ("entities", entity_count, MATERIALIZE_ENTITY_LIMIT),
        ("expansion_link_payload_bytes", link_payload_bytes, MATERIALIZE_LINK_BYTES_LIMIT)) if count > limit]
    omissions = [{
        "section": "incident_correlation",
        "reason": (("correlation inputs exceeded the fixed in-memory safety caps; the finding index "
                    "remains complete and disk-backed") if incidents_capped else
                   ("this bounded dossier does not carry incidents (it is bounded because "
                    f"{', '.join(exceeded)} exceeded the in-memory caps); the hunt's incidents are built on request")),
        "counts": incident_counts,
        "fetch": "call list_incidents page=1",
    }, {
        "section": "coverage_details",
        "reason": "coverage inputs exceeded the fixed in-memory safety cap",
        "counts": {"recorded_cells": rule_cell_count},
        "fetch": "call list_coverage page=1 and follow its stable cursor",
    }, {
        "section": "entity_index",
        "reason": "entity summaries are retrieved from bounded finding pages",
        "counts": {"persisted_entities": entity_count},
        "fetch": "call list_findings page=1, then entity_profile for a returned entity alias",
    }]
    if source_omitted:
        omissions.append({
            "section": "sources", "omitted": source_omitted,
            "reason": "source manifest preview capped", "fetch": "read the persisted hunt manifest",
        })
    if context_omitted:
        omissions.append({
            "section": "context_counts", "omitted": context_omitted,
            "reason": "context rule-count preview capped", "fetch": "use the technical report appendix",
        })
    unassessed = "unassessed_at_materialization_cap"

    def assessment(omission: str, fetch: str) -> dict:
        return {"status": unassessed, "omission": omission, "fetch": fetch}

    coverage_fetch = "call list_coverage page=1 and follow its stable cursor"
    incident_fetch = "call list_incidents page=1, then get_incident for a returned alias"
    entity_fetch = "call list_findings page=1, then entity_profile for a returned entity alias"
    expansion_fetch = "call get_finding for a returned finding alias and follow its cited links"
    # exact coverage totals from SQL aggregates, whatever the hunt's size
    totals = coverage_summary(repo, hunt_id, gap_rows=LARGE_DOSSIER_COVERAGE_ROWS,
                              not_assessed_rows=LARGE_DOSSIER_COVERAGE_ROWS)
    gap_rows, not_assessed_rows = totals.pop("gaps"), totals.pop("not_assessed")

    def first_rows(shown: int, total: int) -> dict:
        status = "complete" if shown >= total else "totals_only" if not shown else "first_rows_only"
        return {"status": status, "shown": shown, "total": total, "fetch": coverage_fetch}

    base = {
        "schema": DOSSIER_SCHEMA,
        "header": {"finding_counts": {
            "urgent": lane_counts["urgent"], "high": lane_counts["high"],
            "lead": lane_counts["lead"], "total": reportable_count,
        }, "status": "partial_at_materialization_cap"},
        "scope": {
            "window": {**_bounded_data(manifest.get("window") or {}), "semantics": "[start, end) UTC"},
            "sources": sources,
            "coverage": {
                "summary": {"recorded_cells": rule_cell_count, **_bounded_data(totals), "meaning": totals["meaning"]},
                "status": "partial",
                "rules": [], "gaps": _bounded_data(gap_rows), "not_assessed": _bounded_data(not_assessed_rows),
                "collections": {
                    "rules": assessment("coverage collection not materialized at the dossier cap", coverage_fetch),
                    "gaps": first_rows(len(gap_rows), totals["gap_count"]),
                    "not_assessed": first_rows(len(not_assessed_rows), totals["not_assessed_count"]),
                },
            },
        },
        "context_counts": context_rows,
        "context_counts_status": {
            "status": "partial_at_preview_cap" if context_omitted else "complete",
            "omission": context_omitted,
            "fetch": "use the technical report appendix",
        },
        "entities": [],
        "entities_status": assessment("entity collection not materialized at the dossier cap", entity_fetch),
        "incidents": [],
        "incidents_status": (assessment("incident collection not materialized at the dossier cap", incident_fetch)
                             if incidents_capped else
                             {"status": "not_in_dossier", "omission": ("incidents are built on request, not carried "
                                                                       "in this bounded dossier"),
                              "fetch": incident_fetch}),
        "expansion": {
            "summary": {"link_count": link_count}, "status": unassessed,
            "unfinished_anchors": [], "link_tiers_not_reached": [], "partial_links": [],
            "collections": {
                name: assessment("expansion collection not materialized at the dossier cap", expansion_fetch)
                for name in ("unfinished_anchors", "link_tiers_not_reached", "partial_links")
            },
        },
        "agent_budget": _budget(repo, hunt_id, manifest),
        "mentions": {**_mention_header(repo, hunt_id), "in_dossier": 0},
        "safety": {
            "flags": [], "status": "unscanned_at_materialization_cap",
            "flags_status": assessment(
                "hostile-input scan not run over unmaterialized collections",
                "inspect the bounded paged tool responses before citing telemetry text",
            ),
        },
        "findings": [], "omissions": omissions,
    }
    cursor = "D" + digest({
        "hunt_id": hunt_id, "token_budget": token_budget, "reportable_count": reportable_count,
        "link_count": link_count, "rule_cell_count": rule_cell_count,
        "entity_count": entity_count, "link_payload_bytes": link_payload_bytes,
        "candidate_fingerprint": repo.candidate_fingerprint(hunt_id), "rank_state": repo.rank_state(hunt_id),
    })[:16]
    plan = repo.agent_page_plan(hunt_id, cursor)
    if plan is None:
        plan = repo.create_candidate_page_plan(
            hunt_id, cursor, {"kind": "dossier_large"}, {
                "finding_count": reportable_count, "dossier_page_size": LARGE_DOSSIER_PAGE_SIZE,
                "status": "partial_at_materialization_cap",
            }, lanes=REPORTABLE_LANES, owner_token=owner_token,
        )
    pages = LargeDossierPages(repo, hunt_id, cursor, int(plan["item_count"]), aliases, base)
    payload = pages[0]
    if estimate_tokens(_canonical(payload)) > token_budget:
        fallback = {
            "schema": DOSSIER_SCHEMA, "header": base["header"], "findings": [],
            "omissions": [{
                "section": "fixed_summary", "reason": "fixed summary exceeded this page budget",
                "fetch": "call list_findings page=1 and list_coverage page=1",
            }],
        }
        pages = LargeDossierPages(repo, hunt_id, cursor, int(plan["item_count"]), aliases, fallback)
        payload = pages[0]
    return Dossier(payload=payload, pages=pages)


def build_dossier(repo: Repo, hunt_id: str, *, token_budget: int, owner_token: str | None = None,
                  followable: Callable[[str], Iterable[str]] | None = None) -> Dossier:
    """Build a canonical JSON dossier without querying a source or calling a model. `followable` gives the
    follow_link kinds an anchor finding supports (see `_expansion`)."""
    if token_budget < 1:
        raise ValueError("token_budget must be positive")
    hunt = repo.get_hunt(hunt_id)
    if hunt is None:
        raise KeyError(hunt_id)
    manifest = hunt.get("manifest") or {}
    reportable_count = repo.candidate_count_lanes(hunt_id, REPORTABLE_LANES)
    link_count = repo.expansion_link_count(hunt_id)
    rule_cell_count = repo.rule_cell_count(hunt_id)
    entity_count = repo.entity_count(hunt_id)
    link_payload_bytes = repo.expansion_link_payload_bytes(hunt_id)
    aliases = AliasBook(repo, hunt_id, owner_token=owner_token)
    if (reportable_count > MATERIALIZE_FINDING_LIMIT
            or link_count > MATERIALIZE_LINK_LIMIT
            or rule_cell_count > MATERIALIZE_COVERAGE_LIMIT
            or entity_count > MATERIALIZE_ENTITY_LIMIT
            or link_payload_bytes > MATERIALIZE_LINK_BYTES_LIMIT):
        return _large_dossier(
            repo, hunt_id, manifest, token_budget, aliases,
            reportable_count=reportable_count, link_count=link_count,
            rule_cell_count=rule_cell_count, entity_count=entity_count,
            link_payload_bytes=link_payload_bytes, owner_token=owner_token,
        )
    lane_counts, reportable = _findings(repo, hunt_id)
    context_counts = repo.candidate_rule_counts(hunt_id, lane="context")
    profiles = manifest.get("source_profiles") or {}
    source_targets = sorted(set(manifest.get("targets") or []) | set(profiles))
    coverage = _coverage(repo, hunt_id)
    sources = [{"target": _bounded_text(target), "profile": _bounded_data(profiles.get(target) or {})}
               for target in source_targets]
    context_rows = [{"rule_id": _bounded_text(rule_id), "count": count}
                    for rule_id, count in sorted(context_counts.items())]
    entities = _entity_refs(repo, reportable, aliases)
    incidents = _incidents(repo, hunt_id, reportable, aliases)
    expansion = _expansion(repo, hunt_id, aliases, followable)
    mentions = _mentions(repo, hunt_id)
    base = {
        "schema": DOSSIER_SCHEMA,
        "header": {"finding_counts": {
            "urgent": lane_counts["urgent"], "high": lane_counts["high"], "lead": lane_counts["lead"],
            "total": sum(lane_counts[lane] for lane in REPORTABLE_LANES),
        }},
        "scope": {
            "window": {**_bounded_data(manifest.get("window") or {}), "semantics": "[start, end) UTC"},
            "sources": [],
            "coverage": {"summary": coverage["summary"], "rules": [], "gaps": [],
                         "not_assessed": []},
        },
        "context_counts": [],
        "entities": [],
        "incidents": [],
        "expansion": {key: [] for key in expansion},
        "agent_budget": _budget(repo, hunt_id, manifest),
        "mentions": _mention_header(repo, hunt_id),
        "safety": {"flags": []},
        "findings": [],
    }
    safety_flags = injection_flags({
        "findings": reportable,
        "scope": {"sources": sources, "coverage": coverage},
        "entities": entities,
        "incidents": incidents,
        "expansion": expansion,
    })
    def details() -> Iterator[tuple[str, dict]]:
        yield from (("findings", _finding_row(item, aliases)) for item in reportable)
        # the bounded mention slice after the findings; the header says how many there are and how to page them
        yield from (("mentions", item) for item in mentions)
        yield from (("sources", item) for item in sources)
        yield from (("context_counts", item) for item in context_rows)
        yield from (("entities", item) for item in entities)
        yield from (("incidents", item) for item in incidents)
        for key, values in expansion.items():
            yield from ((f"expansion.{key}", item) for item in values)
        yield from (("coverage_rules", item) for item in coverage["rules"])
        yield from (("coverage_gaps", item) for item in coverage["gaps"])
        yield from (("coverage_not_assessed", item) for item in coverage["not_assessed"])
        yield from (("safety_flags", item) for item in safety_flags)
    cursor = "D" + digest({
        "hunt_id": hunt_id, "token_budget": token_budget, "context": base,
        "candidate_fingerprint": repo.candidate_fingerprint(hunt_id), "rank_state": repo.rank_state(hunt_id),
        "coverage": coverage, "incidents": incidents, "expansion": expansion, "mentions": mentions,
    })[:16]
    plan = repo.create_agent_page_plan(
        hunt_id, cursor, {"kind": "dossier"}, {
            "token_budget": token_budget,
            "finding_count": sum(lane_counts[lane] for lane in REPORTABLE_LANES),
        },
        ({"page": page} for page in _paginate(base, details(), token_budget, cursor)),
        owner_token=owner_token,
    )
    pages = DossierPages(repo, hunt_id, cursor, int(plan["item_count"]))
    return Dossier(payload=pages[0], pages=pages)
