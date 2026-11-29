"""Deterministic incident graph projection from persisted findings and expansion links."""
from __future__ import annotations

from collections import defaultdict

from romulus.detect.metadata import finding_attack, hunt_rule_metadata
from romulus.detect.registry import ALL_PLAYBOOKS
from romulus.store.db import digest
from romulus.store.repo import Repo

_PLAYBOOKS = {playbook.id: playbook for playbook in ALL_PLAYBOOKS}
# Rules whose one finding groups events of different processes, flows or sessions by a rule key. Two anchors
# that each reach a different member of the group are not thereby related, so such a finding is a leaf: it
# joins an incident only when everything it is observed-linked to is already one incident.
GROUPING_KINDS = frozenset({"aggregate", "packet"})


def _groups(rule_id: str, rules=None) -> bool:
    return getattr((rules or _PLAYBOOKS).get(rule_id), "kind", "direct") in GROUPING_KINDS


def _incident_role(row: dict, _finding_by_id: dict[str, dict]) -> str:
    """Classify how a link participates in incident grouping.

    Only observed links are evidence. Every deterministic inference and agent-requested relation remains a
    labelled hypothesis between incidents regardless of how narrow its query window is.
    """
    return "evidence" if row["strength"] == "observed" else "hypothesis"


def _title(rule_id: str, rules=None) -> str:
    return getattr((rules or _PLAYBOOKS).get(rule_id), "title", None) or rule_id


def incident_narrative(incident: dict, finding_by_id: dict[str, dict], edges: list[dict], rules=None) -> list[dict]:
    """A deterministic account of one incident, built from typed fields only, in time order.
    Each sentence carries its citations and a kind: `observed` (what the cited findings record), `mapping`
    (rule metadata such as ATT&CK tactics), `hypothesis` (inferred links) or `gap` (what is not known)."""
    members = incident["timeline"]
    def title(finding):
        return finding.get('rule_title') or _title(finding['rule_id'], rules)
    first, last = finding_by_id[members[0]], finding_by_id[members[-1]]
    timed = all(finding_by_id[item]["observed_at"] is not None for item in members)
    where = ", ".join(incident["hosts"]) or "no recorded host"
    who = f" involving account(s) {', '.join(incident['accounts'])}" if incident["accounts"] else ""
    sentences = [{
        "text": (f"{len(members)} finding(s) on {where}{who}, from {first['observed_at']} to "
                 f"{last['observed_at']}." if timed else
                 f"{len(members)} finding(s) on {where}{who}; observation time not recorded for every finding."),
        "cites": list(members), "kind": "observed",
    }]
    member_set = set(members)
    observed_into: dict[str, dict] = {}
    for edge in sorted(edges, key=lambda e: (e["from"], e["to"], e["link_id"])):
        if edge["style"] == "observed" and edge["from"] in member_set and edge["to"] in member_set:
            observed_into.setdefault(edge["to"], edge)

    def reached(item: str) -> tuple[str, list[str]]:
        edge = observed_into.get(item)
        if not edge:
            return "", []
        return f", reached from {edge['from']} by an observed {edge['link_type'].replace('_', ' ')} link", [edge["from"]]

    how, via = reached(first["id"])
    sentences.append({
        "text": (f"{'The earliest finding is' if timed else 'A recorded finding is'} "
                 f"{title(first)} ({first['lane']}) at "
                 f"{first['observed_at'] or 'time not recorded'}{how}."),
        "cites": [first["id"]] + via, "kind": "observed",
    })
    entry = finding_by_id[incident["entry_point"]]
    if entry["id"] != first["id"]:
        # Observed links can reach back in time (a login session, the same process), so the finding no observed
        # link leads into is not always the earliest one.
        sentences.append({
            "text": (f"No observed link leads into {title(entry)} at "
                     f"{entry['observed_at'] or 'time not recorded'}; "
                     f"expansion treats it as the entry point."),
            "cites": [entry["id"]], "kind": "observed",
        })
    for item in members[1:]:
        finding = finding_by_id[item]
        how, via = reached(item)
        sentences.append({
            "text": (f"{'Then' if timed else 'Also'} {title(finding)} ({finding['lane']}) at "
                     f"{finding['observed_at'] or 'time not recorded'}{how}."),
            "cites": [item] + via, "kind": "observed",
        })
    if incident["attack_tactics"]:
        sentences.append({
            "text": f"Rule mappings place these steps in ATT&CK tactic(s): {', '.join(incident['attack_tactics'])}.",
            "cites": list(members), "kind": "mapping",
        })
    inferred = sorted({(e["from"], e["to"], e["link_type"]) for e in edges
                       if e["style"] in {"inferred", "agent_hypothesis"}
                       and e["from"] in member_set})
    if inferred:
        listed = "; ".join(f"{a} to {b} ({t.replace('_', ' ')})" for a, b, t in inferred[:8])
        more = f" and {len(inferred) - 8} more" if len(inferred) > 8 else ""
        sentences.append({
            "text": (f"{len(inferred)} inferred link(s) from this incident remain hypotheses, not shown to be the "
                     f"same actor: {listed}{more}."),
            "cites": sorted({x for a, b, _t in inferred for x in (a, b)}), "kind": "hypothesis",
        })
    ends = incident["open_ends"]
    gaps = (len(ends["unexpanded_anchors"]) + len(ends["pending_anchors"]), len(ends.get("partial_anchors", [])),
            len(ends["unresolved_links"]))
    if any(gaps):
        sentences.append({
            "text": (f"This account may be incomplete: {gaps[0]} anchor(s) were not expanded, {gaps[1]} were expanded "
                     f"only in part, and {gaps[2]} link(s) were not fully resolved."),
            "cites": [], "kind": "gap",
        })
    return sentences


def _entity_id(kind: str, value: str) -> str:
    return "E-" + digest({"kind": kind, "value": value})[:16]


def build_incident_graph(repo: Repo, hunt_id: str, findings: list[dict], *, include_agent_links: bool = True) -> dict:
    """Observed expansion edges form components; inferred edges remain visible suggestions."""
    rules = hunt_rule_metadata(repo, hunt_id)
    finding_by_id = {finding["id"]: finding for finding in findings}
    agent_ids = set()
    agent_events: dict[str, set[str]] = {}
    attack_by_finding, tactics_by_finding = {}, {}
    findings_by_event: dict[str, set[str]] = defaultdict(set)

    def index_finding(finding, stored):
        if finding.get("provenance", (stored or {}).get("provenance")) == "agent":
            agent_ids.add(finding["id"])
            agent_events[finding["id"]] = set((stored or finding).get("event_ids") or [])
            return
        explicit_attack = finding.get("attack") or (stored or {}).get("attack")
        attack_by_finding[finding["id"]], tactics_by_finding[finding["id"]] = finding_attack(
            explicit_attack, rules.get(finding["rule_id"]))
        event_ids = (stored or finding).get("event_ids") or []
        context_ids = set((stored or finding).get("context_event_ids") or [])
        cited = set(event_ids) - context_ids
        if not cited:
            cited = set(event_ids)
        if not event_ids:
            cited.update(citation["event_id"] for citation in finding.get("citations") or [])
        for event_id in cited:
            findings_by_event[event_id].add(finding["id"])

    indexed = set()
    if hasattr(repo, "candidate_graph_inputs"):
        for stored in repo.candidate_graph_inputs(finding_by_id):
            index_finding(finding_by_id[stored["id"]], stored)
            indexed.add(stored["id"])
    for finding in findings:
        if finding["id"] not in indexed:
            index_finding(finding, None)
    del indexed
    agent_findings = [finding for finding in findings if finding["id"] in agent_ids]
    findings = [finding for finding in findings if finding["id"] not in agent_ids]
    finding_by_id = {finding["id"]: finding for finding in findings}
    nodes = [{
        "id": finding["id"], "kind": "finding", "lane": finding["lane"],
        "observed_at": finding["observed_at"], "rule_id": finding["rule_id"],
    } for finding in sorted(findings, key=lambda item: item["id"])]
    entity_nodes = {}
    finding_entities: dict[str, list[str]] = defaultdict(list)
    for finding in findings:
        for kind, value, _role in finding.get("entities") or []:
            node_id = _entity_id(str(kind), str(value))
            entity_nodes[node_id] = {"id": node_id, "kind": "entity", "entity_kind": kind, "value": value}
            finding_entities[finding["id"]].append(node_id)
    nodes.extend(entity_nodes[key] for key in sorted(entity_nodes))

    children: dict[str, list[str]] = defaultdict(list)
    for finding in findings:
        if finding.get("source_link_id"):
            children[finding["source_link_id"]].append(finding["id"])
    links = []
    edges = []
    expansion_rows = repo.expansion_links(hunt_id)
    expansion_by_id = {row["id"]: row for row in expansion_rows}
    for row in sorted(expansion_rows, key=lambda item: (
            item["anchor_id"], item["link_type"], item["window_start"], item["id"])):
        targets = set(children.get(row["id"], []))
        for event_id in row["event_ids"]:
            targets.update(findings_by_event.get(event_id, ()))
        targets.discard(row["anchor_id"])
        targets = sorted(targets)
        link_kind = "agent_hypothesis" if row["strength"] == "agent_hypothesis" else "expansion"
        incident_role = _incident_role(row, finding_by_id)
        links.append({
            "id": row["id"], "anchor_finding_id": row["anchor_id"],
            "target_finding_ids": targets, "link_type": row["link_type"],
            "style": row["strength"], "kind": link_kind, "incident_role": incident_role,
            "key": row["key"], "status": row["status"],
            "window": {"label": row["window_label"], "start": str(row["window_start"]),
                       "end": str(row["window_end"])},
            "evidence_ids": row["evidence_ids"], "coverage": row["coverage"], "reasons": row["reasons"],
        })
        edges.extend({
            "id": f"{row['id']}:{target}", "from": row["anchor_id"], "to": target,
            "link_id": row["id"], "link_type": row["link_type"], "style": row["strength"],
            "kind": link_kind, "incident_role": incident_role,
        } for target in targets if row["anchor_id"] in finding_by_id and target in finding_by_id)

    agent_links = []
    if include_agent_links:
        for row in (repo.agent_links(hunt_id) if hasattr(repo, "agent_links") else []):
            endpoints = []
            for side in ("from", "to"):
                kind, target_id = row[f"{side}_kind"], row[f"{side}_id"]
                if kind == "finding":
                    node_id = target_id
                    if node_id not in finding_by_id:
                        nodes.append({"id": node_id, "kind": "finding", "lane": None,
                                      "observed_at": None, "rule_id": None})
                else:
                    entity = repo.entity(target_id)
                    if entity is None:
                        continue
                    node_id = _entity_id(entity["kind"], entity["value"])
                    if node_id not in entity_nodes:
                        entity_nodes[node_id] = {"id": node_id, "kind": "entity", "entity_kind": entity["kind"],
                                                 "value": entity["value"]}
                        nodes.append(entity_nodes[node_id])
                endpoints.append(node_id)
            if len(endpoints) != 2:
                continue
            agent_links.append({"id": row["id"], "from": endpoints[0], "to": endpoints[1],
                                "relation": row["relation"], "style": "agent", "incident_role": "hypothesis",
                                "kind": "agent_hypothesis", "cites": row["cites"],
                                "rationale": row["rationale"]})
            edges.append({"id": row["id"], "from": endpoints[0], "to": endpoints[1],
                          "link_id": row["id"], "link_type": row["relation"], "style": "agent",
                          "kind": "agent_hypothesis", "incident_role": "hypothesis"})

    parent = {finding_id: finding_id for finding_id in finding_by_id}

    def find(item):
        while parent[item] != item:
            parent[item] = parent[parent[item]]
            item = parent[item]
        return item

    def union(left, right):
        left_root, right_root = find(left), find(right)
        if left_root != right_root:
            parent[max(left_root, right_root)] = min(left_root, right_root)

    joining = [edge for edge in edges if edge["incident_role"] == "evidence"]
    grouping = {item for item, finding in finding_by_id.items() if _groups(finding["rule_id"], rules)}
    # each grouping finding's evidence neighbours, read once (the joins below change roots as they go)
    grouping_neighbours: dict[str, list[str]] = defaultdict(list)
    for edge in joining:
        if edge["from"] not in grouping and edge["to"] not in grouping:
            union(edge["from"], edge["to"])
        for item, other in ((edge["from"], edge["to"]), (edge["to"], edge["from"])):
            if item in grouping and other not in grouping:
                grouping_neighbours[item].append(other)
    for item in sorted(grouping):
        neighbours = {find(other) for other in grouping_neighbours.get(item, ())}
        if len(neighbours) == 1:
            union(item, next(iter(neighbours)))
    components: dict[str, list[str]] = defaultdict(list)
    for finding_id in sorted(finding_by_id):
        components[find(finding_id)].append(finding_id)

    # Each incident reads only the edges that leave its members and the links anchored on them, indexed once: an
    # observed edge can still reach another incident (a grouping finding that joined none), so `to` is checked.
    edges_from: dict[str, list[dict]] = defaultdict(list)
    for edge in edges:
        edges_from[edge["from"]].append(edge)
    links_by_anchor: dict[str, list[int]] = defaultdict(list)
    for index, link in enumerate(links):
        links_by_anchor[link["anchor_finding_id"]].append(index)
    anchor_by_id = {row["id"]: row for row in repo.expansion_anchors(hunt_id)}
    incidents = []
    for finding_ids in components.values():
        finding_ids.sort(key=lambda item: (finding_by_id[item]["observed_at"] is None,
                                          finding_by_id[item]["observed_at"] or "", item))
        member_set = set(finding_ids)
        # edges with one `from` keep their order, so the narrative's stable sort reads them as over every edge
        member_edges = [edge for item in finding_ids for edge in edges_from.get(item, ())]
        incoming = {edge["to"] for edge in member_edges if edge["style"] == "observed"
                    and edge["to"] in member_set}
        entry_candidates = [item for item in finding_ids if item not in incoming]
        entry_point = entry_candidates[0] if entry_candidates else finding_ids[0]
        techniques = sorted({technique for item in finding_ids for technique in attack_by_finding[item]})
        tactics = sorted({tactic for item in finding_ids for tactic in tactics_by_finding[item]})
        entity_ids = sorted({entity for item in finding_ids for entity in finding_entities[item]})
        hosts = sorted({str(entity_nodes[item]["value"]) for item in entity_ids
                        if entity_nodes[item]["entity_kind"] == "host"})
        accounts = sorted({str(entity_nodes[item]["value"]) for item in entity_ids
                           if entity_nodes[item]["entity_kind"] == "account"})
        incident_links = [links[index] for index in sorted(
            index for item in finding_ids for index in links_by_anchor.get(item, ()))]
        unexpanded = [{"anchor_id": item, "reasons": anchor_by_id[item]["reasons"]}
                      for item in finding_ids if item in anchor_by_id
                      and anchor_by_id[item]["status"] == "unexpanded"]
        pending = [{"anchor_id": item, "reasons": anchor_by_id[item]["reasons"]}
                   for item in finding_ids if item in anchor_by_id
                   and anchor_by_id[item]["status"] == "pending"]
        partial = [{"anchor_id": item, "reasons": anchor_by_id[item]["reasons"]}
                   for item in finding_ids if item in anchor_by_id
                   and anchor_by_id[item]["status"] == "expanded_partial"]
        unresolved = [{"link_id": link["id"], "status": link["status"], "reasons": link["reasons"]}
                      for link in incident_links if link["status"] != "complete"]
        incident = {
            "id": "I-" + digest(finding_ids)[:12], "finding_ids": finding_ids,
            "entity_node_ids": entity_ids, "timeline": finding_ids, "entry_point": entry_point,
            "attack_techniques": techniques, "attack_tactics": tactics,
            "hosts": hosts, "accounts": accounts,
            "link_ids": [link["id"] for link in incident_links],
            "observed_edges": sum(edge["style"] == "observed" for edge in member_edges),
            "hypothesis_edges": sum(edge["incident_role"] == "hypothesis" for edge in member_edges),
            "inferred_edges": sum(edge["style"] in {"inferred", "agent_hypothesis"} for edge in member_edges),
            "open_ends": {"unexpanded_anchors": unexpanded, "pending_anchors": pending, "partial_anchors": partial,
                          "unresolved_links": unresolved},
        }
        incident["narrative"] = incident_narrative(incident, finding_by_id, member_edges, rules)
        incidents.append(incident)
    incidents.sort(key=lambda incident: (finding_by_id[incident["finding_ids"][0]]["observed_at"] is None,
                                        finding_by_id[incident["finding_ids"][0]]["observed_at"] or "", incident["id"]))
    # Add AI-only nodes and citation relationships after deterministic membership and narratives are fixed.
    if include_agent_links and agent_findings:
        # each AI finding's node replaces any placeholder node of its id; the anchors of the links that reached an
        # event it cites are read from one index of link events
        replaced = {finding["id"] for finding in agent_findings}
        nodes = [item for item in nodes if item["id"] not in replaced]
        cited_events = set().union(*agent_events.values())
        anchors_by_event: dict[str, set[str]] = defaultdict(set)
        for link in links:
            for event_id in expansion_by_id[link["id"]]["event_ids"]:
                if event_id in cited_events:
                    anchors_by_event[event_id].add(link["anchor_finding_id"])
        agent_nodes: dict[str, tuple[int, dict]] = {}
        for position, finding in enumerate(agent_findings):
            # a repeated id keeps one node, its latest, placed where it was last listed
            agent_nodes[finding["id"]] = (position, {
                "id": finding["id"], "kind": "finding", "lane": finding["lane"],
                "observed_at": finding["observed_at"], "rule_id": finding["rule_id"],
                "provenance": "agent", "style": "agent", "incident_role": "hypothesis"})
            event_ids = agent_events[finding["id"]]
            targets = {item for eid in event_ids for item in findings_by_event.get(eid, ())}
            targets.update(anchor for eid in event_ids for anchor in anchors_by_event.get(eid, ()))
            for target in sorted(targets & finding_by_id.keys()):
                edges.append({"id": f"agent-cite:{finding['id']}:{target}", "from": finding["id"], "to": target,
                              "link_id": None, "link_type": "cited_evidence", "style": "agent",
                              "kind": "agent_hypothesis", "incident_role": "hypothesis"})
        nodes.extend(node for _position, node in sorted(agent_nodes.values(), key=lambda pair: pair[0]))
    return {"nodes": nodes, "edges": edges, "links": links, "agent_links": agent_links,
            "incidents": incidents}
