"""SQLAlchemy Core table definitions (versioned via Alembic)."""
from __future__ import annotations

from sqlalchemy import (
    DDL,
    JSON,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    MetaData,
    PrimaryKeyConstraint,
    String,
    Table,
    Text,
    UniqueConstraint,
    event,
    literal_column,
)

from romulus.store.change_log import trigger_statements as _change_triggers

metadata = MetaData()

hunt = Table(
    "hunt", metadata,
    Column("id", String, primary_key=True),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("created_by", String, nullable=False),
    Column("manifest", JSON, nullable=False),          # immutable after start
    Column("manifest_digest", String, nullable=False),
    Column("parent_hunt_id", String, ForeignKey("hunt.id")),
    Column("execution_state", String, nullable=False),
    Column("detection_result", String),
    Column("stop_reason", Text),
    Column("started_at", DateTime(timezone=True)),
    Column("ended_at", DateTime(timezone=True)),
    Column("heartbeat_at", DateTime(timezone=True)),
    Column("lease_until", DateTime(timezone=True)),
    Column("lease_owner", String),
)

source_profile = Table(
    "source_profile", metadata,
    Column("id", String, primary_key=True),             # digest of profile content
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("target", String, nullable=False),
    Column("kind", String, nullable=False),             # es_index | arkime | pcap
    Column("profile", JSON, nullable=False),
    Column("captured_at", DateTime(timezone=True), nullable=False),
)

task = Table(
    "task", metadata,
    Column("id", String, primary_key=True),
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("kind", String, nullable=False),             # sweep | pivot | inventory
    Column("owner", String, nullable=False),            # playbook id or case id
    Column("intent", JSON, nullable=False),
    Column("fingerprint", String, nullable=False),
    Column("state", String, nullable=False),
    Column("priority", Float, nullable=False, default=0.0),
    Column("lease_until", DateTime(timezone=True)),
    Column("attempts", Integer, nullable=False, default=0),
    Column("source_queries", Integer, nullable=False, default=0),
    Column("outcome", JSON),
    Column("error", Text),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
    UniqueConstraint("hunt_id", "owner", "fingerprint", name="uq_task_owner_fp"),
)
Index("ix_task_hunt_state", task.c.hunt_id, task.c.state, task.c.priority)

raw_record = Table(
    "raw_record", metadata,
    Column("id", String, primary_key=True),             # sha256 of (target, native_id)
    Column("target", String, nullable=False),
    Column("native_id", String, nullable=False),
    Column("digest", String, nullable=False),           # sha256 of canonical source JSON
    Column("source", JSON, nullable=False),             # retained copy
    Column("first_task_id", String, ForeignKey("task.id")),
    Column("retrieved_at", DateTime(timezone=True), nullable=False),
)

typed_event = Table(
    "typed_event", metadata,
    Column("id", String, primary_key=True),
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("family", String, nullable=False),           # process_exec | auth | http_access | net_flow | ...
    Column("ts", DateTime(timezone=True), nullable=False),
    Column("host", String),
    Column("event", JSON, nullable=False),              # typed payload with field lineage
    Column("raw_ids", JSON, nullable=False),            # list of raw_record ids
    Column("normalizer", String, nullable=False),       # name@version
    UniqueConstraint("hunt_id", "id", name="uq_event"),
)
Index("ix_event_hunt_family_ts", typed_event.c.hunt_id, typed_event.c.family, typed_event.c.ts)
Index("ix_event_host_ts", typed_event.c.hunt_id, typed_event.c.host, typed_event.c.ts)

# Per-hunt citation provenance overlays a globally stable typed event. A later hunt can retain additional raw
# shipper copies without rewriting the earlier hunt's rendered evidence.
event_citation = Table(
    "event_citation", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id"), primary_key=True),
    Column("event_id", String, ForeignKey("typed_event.id"), primary_key=True),
    Column("event", JSON, nullable=False),
    Column("raw_ids", JSON, nullable=False),
)
Index("ix_event_citation_event", event_citation.c.event_id)

# A compact marker records that a hunt directly observed a stable event another hunt owns, even when its
# raw-reference set is identical and therefore needs no provenance overlay. The owning hunt (typed_event.hunt_id)
# observed the event by definition and has no marker. It must not depend on extracted entities: valid typed
# events can carry no host, account, address or domain at all.
event_observation = Table(
    "event_observation", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id"), primary_key=True),
    Column("event_id", String, ForeignKey("typed_event.id"), primary_key=True),
)
Index("ix_event_observation_event", event_observation.c.event_id)

# Which stored rows cite each raw copy, kept by triggers on typed_event (holder '') and event_citation (holder = the
# overlay's hunt), so a deletion finds the raw copies nothing cites any more by index.
event_raw_ref = Table(
    "event_raw_ref", metadata,
    Column("raw_id", String, primary_key=True),
    Column("event_id", String, primary_key=True),
    Column("holder", String, primary_key=True),
)
Index("ix_event_raw_ref_event", event_raw_ref.c.event_id, event_raw_ref.c.holder)

# Which hunts' investigation steps and expansion links cite an event another hunt owns, kept by triggers on case_step
# and expansion_link, so deleting the owner keeps the event by index. Citing an id is not an observation of the event.
event_step_ref = Table(
    "event_step_ref", metadata,
    Column("event_id", String, primary_key=True),
    Column("hunt_id", String, primary_key=True),
)
Index("ix_event_step_ref_hunt", event_step_ref.c.hunt_id)

normalization_error = Table(
    "normalization_error", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("raw_id", String, nullable=False),
    Column("normalizer", String, nullable=False),
    Column("error", Text, nullable=False),
)

entity = Table(
    "entity", metadata,
    Column("id", String, primary_key=True),             # kind:canonical value
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("kind", String, nullable=False),
    Column("value", String, nullable=False),
    Column("first_seen", DateTime(timezone=True)),
    Column("last_seen", DateTime(timezone=True)),
    Column("event_count", Integer, nullable=False, default=0),
)

agent_alias = Table(
    "agent_alias", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("alias", String, nullable=False),
    Column("kind", String, nullable=False),
    Column("target_id", String, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    CheckConstraint("kind IN ('F', 'I', 'E', 'N', 'L', 'H', 'A', 'Q')", name="ck_agent_alias_kind"),
    UniqueConstraint("hunt_id", "alias", name="uq_agent_alias_name"),
    UniqueConstraint("hunt_id", "kind", "target_id", name="uq_agent_alias_target"),
)
Index("ix_agent_alias_hunt_kind", agent_alias.c.hunt_id, agent_alias.c.kind)

# A record the agent's own source query returned that no normalizer read, kept as citable text (Q aliases): its source
# reference, time, cleaned and redacted text (bounded, `text_cut` when cut), the digest of the record as returned,
# and its provenance. No typed field is extracted from it and no detection rule runs on it. One row per hunt and
# source record; at most AGENT_MAX_RAW_RECORDS rows per hunt.
agent_raw_record = Table(
    "agent_raw_record", metadata,
    Column("id", String, primary_key=True),
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("target", String, nullable=False),
    Column("native_id", String, nullable=False),
    Column("source_kind", String, nullable=False),
    Column("ts", DateTime(timezone=True)),
    Column("time_field", String),
    Column("time_text", String),
    Column("text", Text, nullable=False),
    Column("text_cut", Boolean, nullable=False, default=False),
    Column("text_bytes", Integer, nullable=False),
    Column("digest", String, nullable=False),
    Column("session_id", String),
    Column("task_id", String),
    Column("query_digest", String, nullable=False),
    Column("query", Text, nullable=False),
    Column("suspicious_content", Boolean, nullable=False, default=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    # who kept it: the agent's own query ('agent'), or the deterministic mention sweep ('mention_sweep') as the
    # citation of a mention. Only the agent's rows count toward AGENT_MAX_RAW_RECORDS.
    Column("origin", String, nullable=False, default="agent", server_default="agent"),
    CheckConstraint("source_kind IN ('index','arkime_session')", name="ck_agent_raw_record_source_kind"),
    UniqueConstraint("hunt_id", "target", "native_id", name="uq_agent_raw_record_source"),
)
Index("ix_agent_raw_record_hunt", agent_raw_record.c.hunt_id, agent_raw_record.c.created_at)
Index("ix_agent_raw_record_origin", agent_raw_record.c.hunt_id, agent_raw_record.c.origin)

# The mention pool (romulus.hunt.mentions): one row per kept group of identical (pattern, host, normalized line), in
# pool order (`rank` 1 is the top). A mention is text a record contains, never an action: it lives here, outside the
# findings table, so no ranking, triage, expansion, entity or hypothesis path reads it. `raw_id` is its first record,
# kept on agent_raw_record (origin 'mention_sweep'). The pattern's ATT&CK tags are the pattern's metadata.
mention = Table(
    "mention", metadata,
    Column("id", String, primary_key=True),
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("rank", Integer, nullable=False),
    Column("pattern_id", String, nullable=False),
    Column("pattern_title", String, nullable=False),
    Column("strength", String, nullable=False),
    Column("pattern_attack", JSON, nullable=False),
    Column("pattern_source", JSON, nullable=False),
    # the other patterns the same line matches, weaker or loaded later: metadata of the mention, never a second one
    Column("also_matched", JSON, nullable=False),
    Column("telemetry", String, nullable=False),
    # whether the record's telemetry class is one the pattern names: a ranking hint, never a filter
    Column("telemetry_fit", Boolean, nullable=False),
    Column("host", String, nullable=False),
    Column("target", String, nullable=False),
    Column("native_id", String, nullable=False),
    Column("raw_id", String, nullable=False),
    Column("first_ts", DateTime(timezone=True)),
    Column("last_ts", DateTime(timezone=True)),
    Column("count", Integer, nullable=False),
    Column("pattern_hosts", Integer, nullable=False),
    Column("pattern_lines", Integer, nullable=False),
    Column("line", Text, nullable=False),
    Column("line_chars", Integer, nullable=False),
    # `line` is a redacted excerpt of the line: where it starts in the line, and where the first match starts in it
    Column("line_offset", Integer, nullable=False),
    Column("match_offset", Integer, nullable=False),
    Column("line_cut", Boolean, nullable=False),
    Column("suspicious_content", Boolean, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    # typed events the normalizer made from the cited record when it offered it (an audit group's process title):
    # the findings citing them are shown beside the mention (Repo.mention_citations)
    Column("linked_events", JSON),
    CheckConstraint("strength IN ('strong','medium','weak')", name="ck_mention_strength"),
    UniqueConstraint("hunt_id", "rank", name="uq_mention_rank"),
)

# Every (pattern, host) whose matching lines the pool did not keep (a cap, the budget, a failed stage), with the count:
# a host that lost a strong pattern's lines is never only a top-N name. Replaced with the pool.
mention_loss = Table(
    "mention_loss", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("pattern_id", String, nullable=False),
    Column("strength", String, nullable=False),
    Column("host", String, nullable=False),
    Column("lines_not_kept", Integer, nullable=False),
)
Index("ix_mention_loss_hunt", mention_loss.c.hunt_id, mention_loss.c.id)

# The mention pool's coverage for a hunt: what was scanned and not, patterns loaded and refused, caps hit.
mention_scan = Table(
    "mention_scan", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id"), primary_key=True),
    Column("summary", JSON, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
)

agent_page_plan = Table(
    "agent_page_plan", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id"), primary_key=True),
    Column("cursor", String, primary_key=True),
    Column("identity", JSON, nullable=False),
    Column("summary", JSON, nullable=False),
    Column("item_count", Integer, nullable=False, default=0),
    Column("created_at", DateTime(timezone=True), nullable=False),
)

agent_page_item = Table(
    "agent_page_item", metadata,
    Column("hunt_id", String, nullable=False, primary_key=True),
    Column("cursor", String, nullable=False, primary_key=True),
    Column("ordinal", Integer, nullable=False, primary_key=True),
    Column("payload", JSON, nullable=False),
)
Index("ix_agent_page_item_lookup", agent_page_item.c.hunt_id,
      agent_page_item.c.cursor, agent_page_item.c.ordinal)

event_entity = Table(
    "event_entity", metadata,
    Column("event_id", String, nullable=False),
    Column("entity_id", String, nullable=False),
    Column("role", String, nullable=False),             # actor | subject | src | dst | host
    UniqueConstraint("event_id", "entity_id", "role", name="uq_event_entity"),
)
Index("ix_event_entity_entity", event_entity.c.entity_id)

rule_run = Table(
    "rule_run", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("rule_id", String, nullable=False),
    Column("rule_version", String, nullable=False),
    Column("target", String, nullable=False),
    Column("partition", String, nullable=False),
    Column("state", String, nullable=False),            # coverage-ledger state (spec section 9)
    Column("matched", Integer, nullable=False, default=0),
    Column("evaluated", Integer, nullable=False, default=0),
    Column("detail", JSON),
    UniqueConstraint("hunt_id", "rule_id", "rule_version", "target", "partition", name="uq_rule_cell"),
)

candidate = Table(
    "candidate", metadata,
    Column("id", String, primary_key=True),             # stable: rule + evidence identity
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("rule_id", String, nullable=False),
    Column("rule_version", String, nullable=False),
    Column("claim", Text, nullable=False),
    Column("claim_type", String, nullable=False),       # observed_action | network_observation | anomaly | mention
    Column("event_ids", JSON, nullable=False),
    # of event_ids, those cited only to support the claim's statements (spans, named values, lineage ancestors);
    # expansion starts from the others. NULL in older hunts: every record is the finding's own.
    Column("context_event_ids", JSON),
    Column("predicate_fields", JSON, nullable=False),   # [{field, value, raw_path}]
    Column("entities", JSON, nullable=False),
    Column("ts", DateTime(timezone=True)),              # NULL only when a computed positive has no recoverable time
    Column("severity", String, nullable=False),
    Column("confidence", String, nullable=False),
    Column("lane", String, nullable=False),
    Column("priority", Float, nullable=False),
    Column("priority_reasons", JSON, nullable=False),
    Column("gate_results", JSON, nullable=False),
    Column("benign_alternatives", JSON, nullable=False),
    Column("next_checks", JSON, nullable=False),
    Column("group_key", String, nullable=False, default=""),
    Column("source_case_id", String),
    Column("source_anchor_id", String),
    Column("source_link_id", String),
    Column("provenance", String, nullable=False, default="deterministic", server_default="deterministic"),
    Column("agent_hypothesis_id", String,
           ForeignKey("agent_hypothesis.id", name="fk_candidate_agent_hypothesis")),
    Column("created_at", DateTime(timezone=True), nullable=False),
    CheckConstraint("provenance IN ('deterministic', 'agent')", name="ck_candidate_provenance"),
)
Index("ix_candidate_hunt_lane", candidate.c.hunt_id, candidate.c.lane, candidate.c.priority)
Index("ix_candidate_finding_order", candidate.c.hunt_id,
      literal_column("CASE lane WHEN 'urgent' THEN 0 WHEN 'high' THEN 1 WHEN 'lead' THEN 2 ELSE 3 END"),
      candidate.c.priority.desc(), literal_column("coalesce(ts, '~')"), candidate.c.id)
Index("ix_candidate_provenance_order", candidate.c.hunt_id, candidate.c.provenance,
      literal_column("CASE lane WHEN 'urgent' THEN 0 WHEN 'high' THEN 1 WHEN 'lead' THEN 2 ELSE 3 END"),
      candidate.c.priority.desc(), literal_column("coalesce(ts, '~')"), candidate.c.id)
# lane counts per provenance, and one rule's findings in the same importance order as ix_candidate_finding_order
Index("ix_candidate_hunt_provenance_lane", candidate.c.hunt_id, candidate.c.provenance, candidate.c.lane)
Index("ix_candidate_rule_order", candidate.c.hunt_id, candidate.c.rule_id,
      literal_column("CASE lane WHEN 'urgent' THEN 0 WHEN 'high' THEN 1 WHEN 'lead' THEN 2 ELSE 3 END"),
      candidate.c.priority.desc(), literal_column("coalesce(ts, '~')"), candidate.c.id)

candidate_host = Table(
    "candidate_host", metadata,
    Column("candidate_id", String, ForeignKey("candidate.id", ondelete="CASCADE"), primary_key=True),
    Column("host", String, primary_key=True),
    Column("first_event_id", String, nullable=False),
    sqlite_with_rowid=False,
)

# Evidence-based ranking, one row per ranked finding and per entity for each ranking pass (1: before expansion,
# 2: after expansion and context). A pass is always replaced as a whole in one transaction. `position` is the rank
# order (1 is the top): score descending, then observation time, then id for findings; score, kind and value for
# entities. The candidate is referenced without a foreign key, so a rebuild of the candidate table can never
# cascade into the ranks; the hunt's deletion removes them.
finding_rank = Table(
    "finding_rank", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("pass", Integer, nullable=False),
    Column("candidate_id", String, nullable=False),
    Column("position", Integer, nullable=False),
    Column("score", Float, nullable=False),
    Column("reported", Boolean, nullable=False),
    Column("entity_kind", String),
    Column("entity", String),
    Column("reasons", JSON, nullable=False),
    # The report section the finding is listed in: 0 confirmed, 1 reported, 2 ranked but not reported. Report order
    # is (section, position).
    Column("section", Integer, nullable=False, server_default="2"),
    PrimaryKeyConstraint("hunt_id", "pass", "candidate_id", name="pk_finding_rank"),
    CheckConstraint('"pass" IN (1, 2)', name="ck_finding_rank_pass"),
    CheckConstraint("section IN (0, 1, 2)", name="ck_finding_rank_section"),
)
Index("ix_finding_rank_score", finding_rank.c.hunt_id, finding_rank.c["pass"], finding_rank.c.score.desc())
Index("ix_finding_rank_position", finding_rank.c.hunt_id, finding_rank.c["pass"], finding_rank.c.position,
      unique=True)
Index("ix_finding_rank_section", finding_rank.c.hunt_id, finding_rank.c["pass"], finding_rank.c.section,
      finding_rank.c.position)

entity_rank = Table(
    "entity_rank", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("pass", Integer, nullable=False),
    Column("entity_kind", String, nullable=False),
    Column("entity", String, nullable=False),
    Column("position", Integer, nullable=False),
    Column("score", Float, nullable=False),
    Column("tactics", JSON, nullable=False),
    Column("rules", Integer, nullable=False),
    Column("cooccur", Integer, nullable=False),
    Column("confirmed", Integer, nullable=False),
    Column("findings", Integer, nullable=False),
    Column("reported", Boolean, nullable=False),
    Column("reasons", JSON, nullable=False),
    PrimaryKeyConstraint("hunt_id", "pass", "entity_kind", "entity", name="pk_entity_rank"),
    CheckConstraint('"pass" IN (1, 2)', name="ck_entity_rank_pass"),
)
Index("ix_entity_rank_score", entity_rank.c.hunt_id, entity_rank.c["pass"], entity_rank.c.score.desc())
Index("ix_entity_rank_position", entity_rank.c.hunt_id, entity_rank.c["pass"], entity_rank.c.position,
      unique=True)

# The AI triage order: one row per deterministic finding group (rule and primary target within one report section)
# of a hunt's latest triage pass. It is a separately labelled presentation order: nothing here changes a lane, rank,
# Reported flag, citation or the deterministic report order. A new pass replaces the hunt's rows in one transaction
# with its summary audit. `finding_ids` holds only the ids the model was shown (at most three, the group's first in
# deterministic order): a promotion moves those of them the model cited (`cites`) alone, and the rest of the group
# keeps its place. A group's
# full membership is its key (section, rule, entity, provenance) over the stored findings; `case_findings` counts its
# findings an investigator case discovered. `position` is the group's place in the
# triage view: by section, the promoted groups first, then the rest by their best deterministic position.
ai_triage_group = Table(
    "ai_triage_group", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("pass", Integer, nullable=False),
    Column("group_id", String, nullable=False),
    Column("section", Integer, nullable=False),
    Column("position", Integer, nullable=False),
    Column("best_position", Integer, nullable=False),
    Column("rule_id", String, nullable=False),
    Column("entity_kind", String),
    Column("entity", String),
    Column("provenance", String, nullable=False),
    Column("finding_count", Integer, nullable=False),
    Column("case_findings", Integer, nullable=False, server_default="0"),
    Column("finding_ids", JSON, nullable=False),
    Column("status", String, nullable=False),        # promoted | assessed | not_triaged | dropped | excluded
    Column("reason", String),
    Column("assessment", String),
    Column("incident_label", String),
    Column("rationale", Text),
    Column("cites", JSON, nullable=False),
    Column("prompt_digest", String, nullable=False),
    Column("model", String, nullable=False),
    PrimaryKeyConstraint("hunt_id", "pass", "group_id", name="pk_ai_triage_group"),
)
Index("ix_ai_triage_group_position", ai_triage_group.c.hunt_id, ai_triage_group.c["pass"],
      ai_triage_group.c.position, unique=True)

expansion_anchor = Table(
    "expansion_anchor", metadata,
    Column("id", String, primary_key=True),              # the anchored candidate id
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("candidate_id", String, ForeignKey("candidate.id"), nullable=False),
    Column("depth", Integer, nullable=False),
    Column("parent_anchor_id", String),
    Column("host", String),
    Column("lane", String, nullable=False),
    Column("severity", String, nullable=False),
    Column("ts", DateTime(timezone=True)),              # untimed positives remain explicitly unexpanded
    Column("status", String, nullable=False),            # pending | expanded_complete | expanded_partial | unexpanded
    Column("reasons", JSON, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
    UniqueConstraint("hunt_id", "candidate_id", name="uq_expansion_anchor_candidate"),
)
Index("ix_expansion_anchor_hunt_status", expansion_anchor.c.hunt_id, expansion_anchor.c.status)

expansion_link = Table(
    "expansion_link", metadata,
    Column("id", String, primary_key=True),
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    # A reach belongs to its candidate anchor even when the model requested it
    # before the deterministic expansion scheduler has claimed that candidate.
    Column("anchor_id", String, ForeignKey("candidate.id"), nullable=False),
    Column("link_type", String, nullable=False),
    Column("window_label", String, nullable=False),
    Column("window_start", DateTime(timezone=True), nullable=False),
    Column("window_end", DateTime(timezone=True), nullable=False),
    Column("strength", String, nullable=False),
    Column("key", JSON, nullable=False),
    Column("status", String, nullable=False),
    Column("event_ids", JSON, nullable=False),
    Column("evidence_ids", JSON, nullable=False),
    Column("task_ids", JSON, nullable=False),
    Column("coverage", JSON, nullable=False),
    Column("reasons", JSON, nullable=False),
    Column("duration_ms", Integer, nullable=False),
    Column("query_spend", Integer, nullable=False, default=0),
    Column("evaluated", Integer, nullable=False, default=0),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
)
Index("ix_expansion_link_anchor", expansion_link.c.anchor_id, expansion_link.c.link_type)

# One bounded cumulative checkpoint per anchor/link/window, independent of its key variants.
zeek_link_budget = Table(
    "zeek_link_budget", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id", ondelete="CASCADE"), primary_key=True),
    Column("anchor_id", String, ForeignKey("candidate.id", ondelete="CASCADE"), primary_key=True),
    Column("link_type", String, primary_key=True),
    Column("window_label", String, primary_key=True),
    Column("body", JSON, nullable=False),
)

# A relation an analyst asserts between two findings. Shown on the attack-path timeline in its own style and
# labelled as an assertion: never an observed or inferred link, never merged into incidents.
analyst_link = Table(
    "analyst_link", metadata,
    Column("id", String, primary_key=True),
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("from_finding", String, nullable=False),
    Column("to_finding", String, nullable=False),
    Column("relation", String, nullable=False),
    Column("note", Text),
    Column("actor", String, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
)
Index("ix_analyst_link_hunt", analyst_link.c.hunt_id)

disposition_event = Table(
    "disposition_event", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("candidate_id", String, ForeignKey("candidate.id"), nullable=False),
    Column("actor", String, nullable=False),
    Column("at", DateTime(timezone=True), nullable=False),
    Column("status", String, nullable=False),
    Column("note", Text),
)

case = Table(
    "case", metadata,
    Column("id", String, primary_key=True),
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("seed_candidate_id", String),
    Column("title", Text, nullable=False),
    Column("status", String, nullable=False),           # open | parked | fallback_parked | escalated | closed | budget_exhausted
    Column("priority", Float, nullable=False),
    Column("entities", JSON, nullable=False),
    Column("hypotheses", JSON, nullable=False),
    Column("steps_used", Integer, nullable=False, default=0),
    Column("step_budget", Integer, nullable=False),
    Column("summary", Text),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
)

model_call = Table(
    "model_call", metadata,
    Column("id", String, primary_key=True),
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("case_id", String),
    Column("session_id", String, ForeignKey("agent_session.id")),
    Column("purpose", String, nullable=False),
    Column("model", String, nullable=False),
    Column("options", JSON, nullable=False),
    Column("prompt_digest", String, nullable=False),
    Column("prompt_tokens_est", Integer),
    Column("prompt_eval_count", Integer),
    Column("eval_count", Integer),
    Column("duration_ms", Integer),
    Column("raw_response", Text),
    Column("parsed", JSON),
    Column("validation", JSON),                         # {ok, errors[]}
    Column("status", String, nullable=False),           # ok | invalid | truncated | error
    Column("at", DateTime(timezone=True), nullable=False),
    # provider-port calls only (the AI agent): where the call went and what the server reported
    Column("provider", String),
    Column("endpoint_host", String),
    Column("egress", String),                           # local | remote
    Column("model_reported", String),
    Column("finish_reason", String),
    Column("cost_usd_est", Float),
)
Index("ix_model_call_hunt_egress", model_call.c.hunt_id, model_call.c.egress)

case_step = Table(
    "case_step", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("case_id", String, ForeignKey("case.id"), nullable=False),
    Column("n", Integer, nullable=False),
    Column("model_call_id", String),
    Column("decision", JSON, nullable=False),
    Column("accepted", Integer, nullable=False),
    Column("rejection", Text),
    Column("task_id", String),
    Column("result_digest", JSON(none_as_null=True)),
    Column("at", DateTime(timezone=True), nullable=False),
    UniqueConstraint("case_id", "n", name="uq_case_step_n"),
)

agent_run = Table(
    "agent_run", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id"), primary_key=True),
    Column("state", String, nullable=False),
    Column("reason", Text),
    Column("prompt_digests", JSON, nullable=False),
    Column("provider", JSON, nullable=False),
    Column("lease_owner", String),
    Column("lease_until", DateTime(timezone=True)),
    Column("started_at", DateTime(timezone=True)),
    Column("ended_at", DateTime(timezone=True)),
    Column("updated_at", DateTime(timezone=True), nullable=False),
    CheckConstraint("state IN ('pending','running','completed','partial','failed','skipped')",
                    name="ck_agent_run_state"),
)
Index("ix_agent_run_hunt_id", agent_run.c.hunt_id)

agent_hypothesis = Table(
    "agent_hypothesis", metadata,
    Column("id", String, primary_key=True),
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("statement", Text, nullable=False),
    Column("techniques", JSON, nullable=False),
    Column("entity_ids", JSON, nullable=False),
    Column("status", String, nullable=False),
    Column("confidence", String, nullable=False),
    Column("questions", JSON, nullable=False),
    Column("created_session_id", String),
    Column("sessions_run", Integer, nullable=False, default=0),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
    CheckConstraint("length(statement) BETWEEN 1 AND 600", name="ck_agent_hypothesis_statement"),
    CheckConstraint("status IN ('open','supported','weakened','refuted','abandoned')",
                    name="ck_agent_hypothesis_status"),
    CheckConstraint("confidence IN ('low','medium','high')", name="ck_agent_hypothesis_confidence"),
)
Index("ix_agent_hypothesis_hunt_id", agent_hypothesis.c.hunt_id)
Index("ix_agent_hypothesis_hunt_status", agent_hypothesis.c.hunt_id, agent_hypothesis.c.status)

agent_hypothesis_event = Table(
    "agent_hypothesis_event", metadata,
    Column("id", String, primary_key=True),
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("hypothesis_id", String, ForeignKey("agent_hypothesis.id"), nullable=False),
    Column("session_id", String),
    Column("kind", String, nullable=False),
    Column("payload", JSON, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    CheckConstraint("kind IN ('opened','updated','support_added','contradiction_added','note')",
                    name="ck_agent_hypothesis_event_kind"),
)
Index("ix_agent_hypothesis_event_hunt_id", agent_hypothesis_event.c.hunt_id)
Index("ix_agent_hypothesis_event_history", agent_hypothesis_event.c.hypothesis_id,
      agent_hypothesis_event.c.created_at, agent_hypothesis_event.c.id)

agent_hypothesis_cite = Table(
    "agent_hypothesis_cite", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("hypothesis_id", String, ForeignKey("agent_hypothesis.id"), nullable=False),
    Column("role", String, nullable=False),
    Column("target_kind", String, nullable=False),
    Column("target_id", String, nullable=False),
    CheckConstraint("role IN ('support','contradiction')", name="ck_agent_hypothesis_cite_role"),
    CheckConstraint("target_kind IN ('finding','evidence','link','agent_link','raw_record')",
                    name="ck_agent_hypothesis_cite_target_kind"),
    UniqueConstraint("hypothesis_id", "role", "target_kind", "target_id",
                     name="uq_agent_hypothesis_cite"),
)
Index("ix_agent_hypothesis_cite_hunt_id", agent_hypothesis_cite.c.hunt_id)

agent_session = Table(
    "agent_session", metadata,
    Column("id", String, primary_key=True),
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("hypothesis_id", String, ForeignKey("agent_hypothesis.id")),
    Column("purpose", String, nullable=False),
    Column("state", String, nullable=False),
    Column("tool_calls", Integer, nullable=False, default=0),
    Column("summary", Text, nullable=False, default=""),
    Column("started_at", DateTime(timezone=True), nullable=False),
    Column("ended_at", DateTime(timezone=True)),
    CheckConstraint("purpose IN ('orient','investigate','assess')", name="ck_agent_session_purpose"),
    CheckConstraint("state IN ('running','finished','capped','context_full','refused','failed','interrupted','budget',"
                    "'secret_guard')", name="ck_agent_session_state"),
    CheckConstraint("length(summary) <= 2000", name="ck_agent_session_summary"),
)
Index("ix_agent_session_hunt_id", agent_session.c.hunt_id)
Index("ix_agent_session_hypothesis", agent_session.c.hypothesis_id, agent_session.c.started_at)

agent_tool_call = Table(
    "agent_tool_call", metadata,
    Column("id", String, primary_key=True),
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("session_id", String, ForeignKey("agent_session.id"), nullable=False),
    Column("seq", Integer, nullable=False),
    Column("name", String, nullable=False),
    Column("arguments", JSON, nullable=False),
    Column("arguments_truncated", Boolean, nullable=False, default=False),
    Column("status", String, nullable=False),
    Column("result_digest", String, nullable=False),
    Column("model_call_id", String, ForeignKey("model_call.id")),
    Column("created_at", DateTime(timezone=True), nullable=False),
    # a refused call: why, as `<path>: <type>` reasons (romulus.agent.refusals), never an argument value
    Column("refusal_reasons", JSON),
    UniqueConstraint("session_id", "seq", name="uq_agent_tool_call_seq"),
)
Index("ix_agent_tool_call_hunt_id", agent_tool_call.c.hunt_id)

agent_link = Table(
    "agent_link", metadata,
    Column("id", String, primary_key=True),
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("session_id", String, ForeignKey("agent_session.id"), nullable=False),
    Column("hypothesis_id", String, ForeignKey("agent_hypothesis.id")),
    Column("from_kind", String, nullable=False),
    Column("from_id", String, nullable=False),
    Column("to_kind", String, nullable=False),
    Column("to_id", String, nullable=False),
    Column("relation", String, nullable=False),
    Column("cites", JSON, nullable=False),
    Column("rationale", Text, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
)
Index("ix_agent_link_hunt_id", agent_link.c.hunt_id)

agent_note = Table(
    "agent_note", metadata,
    Column("id", String, primary_key=True),
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("session_id", String, ForeignKey("agent_session.id"), nullable=False),
    Column("target_kind", String, nullable=False),
    Column("target_id", String, nullable=False),
    Column("text", Text, nullable=False),
    Column("cites", JSON, nullable=False),
    Column("suspicious_content", Boolean, nullable=False, default=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
)
Index("ix_agent_note_hunt_id", agent_note.c.hunt_id)
Index("ix_agent_note_target", agent_note.c.hunt_id, agent_note.c.target_kind, agent_note.c.target_id)

agent_rule_request = Table(
    "agent_rule_request", metadata,
    Column("id", String, primary_key=True),
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("session_id", String, ForeignKey("agent_session.id"), nullable=False),
    Column("hypothesis_id", String, ForeignKey("agent_hypothesis.id")),
    Column("pattern_description", Text, nullable=False),
    Column("cites", JSON, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
)
Index("ix_agent_rule_request_hunt_id", agent_rule_request.c.hunt_id)

agent_assessment = Table(
    "agent_assessment", metadata,
    Column("id", String, primary_key=True),
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("revision", Integer, nullable=False),
    Column("source", String, nullable=False),
    Column("model", JSON, nullable=False),
    Column("body", JSON, nullable=False),
    Column("checker", JSON, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    CheckConstraint("source IN ('agent','template')", name="ck_agent_assessment_source"),
    UniqueConstraint("hunt_id", "revision", name="uq_agent_assessment_revision"),
)
Index("ix_agent_assessment_hunt_id", agent_assessment.c.hunt_id)

report_manifest = Table(
    "report_manifest", metadata,
    Column("id", String, primary_key=True),
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("revision", Integer, nullable=False),
    Column("supersedes", String),
    Column("manifest", JSON, nullable=False),
    Column("digest", String, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    UniqueConstraint("hunt_id", "revision", name="uq_report_rev"),
)

report_zeek_visibility = Table(
    "report_zeek_visibility", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id", ondelete="CASCADE"), primary_key=True),
    Column("snapshot", String, primary_key=True),
    Column("ordinal", Integer, primary_key=True),
    Column("body", JSON, nullable=False),
    sqlite_with_rowid=False,
)

report_host = Table(
    "report_host", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id", ondelete="CASCADE"), primary_key=True),
    Column("snapshot", String, primary_key=True),
    Column("host", String, primary_key=True),
    Column("first_event_id", String, nullable=False),
    sqlite_with_rowid=False,
)

user = Table(
    "user", metadata,
    Column("username", String, primary_key=True),
    Column("password_hash", String, nullable=False),
    Column("role", String, nullable=False),             # lead | analyst
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("disabled", Integer, nullable=False, default=0),
    # raised on logout, disable, role or password change: a session cookie carrying an older value is refused
    Column("session_generation", Integer, nullable=False, default=0, server_default="0"),
)

audit_event = Table(
    "audit_event", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("at", DateTime(timezone=True), nullable=False),
    Column("actor", String, nullable=False),
    Column("action", String, nullable=False),
    Column("hunt_id", String),
    Column("detail", JSON),
)

baseline_segment = Table(
    "baseline_segment", metadata,
    Column("id", String, primary_key=True),
    Column("site", String, nullable=False),
    Column("target", String, nullable=False),
    Column("spec_id", String, nullable=False),
    Column("spec_version", String, nullable=False),
    Column("key_version", String, nullable=False),
    Column("normalizer", String, nullable=False),
    Column("start", DateTime(timezone=True), nullable=False),
    Column("end", DateTime(timezone=True), nullable=False),
    Column("bucket", String, nullable=False),
    Column("origin", String, nullable=False),
    Column("source_hunt_id", String),
    Column("built_by_hunt_id", String),
    Column("exclusion_digest", String, nullable=False),
    # Direction-dependent history is reusable only under the same site boundary definition.
    Column("network_digest", String),
    Column("excluded_keys", JSON, nullable=False),
    Column("hunted", Integer, nullable=False),
    Column("events_total", Integer, nullable=False),
    # What events_total counts. Basis 2: the records of the spec's families that its playbook scope admits, per
    # target hour, whichever writer built the segment. Only the current basis is selected for a cover.
    Column("events_basis", Integer, nullable=False, server_default="1"),
    # The first hour of the span holding one of those records (None when events_total is 0): history placement is
    # per hour even when one segment spans several.
    Column("first_event_hour", DateTime(timezone=True)),
    # order-independent digest of the segment's count and scope-hour rows, so a rewrite of the same id with
    # other content is refused without reading the stored rows back
    Column("rows_digest", String, nullable=False),
    Column("status", String, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    CheckConstraint("origin IN ('lookback', 'hunt')", name="ck_baseline_segment_origin"),
    CheckConstraint("bucket IN ('day', 'hour')", name="ck_baseline_segment_bucket"),
    CheckConstraint("status IN ('building', 'active', 'stale', 'revoked')", name="ck_baseline_segment_status"),
    CheckConstraint("hunted IN (0, 1)", name="ck_baseline_segment_hunted"),
    CheckConstraint("events_total >= 0", name="ck_baseline_segment_events"),
)
Index(
    "ix_baseline_segment_cover", baseline_segment.c.site, baseline_segment.c.target,
    baseline_segment.c.spec_id, baseline_segment.c.status, baseline_segment.c.start, baseline_segment.c.end,
)
Index("ix_baseline_segment_source_hunt", baseline_segment.c.source_hunt_id)
Index("ix_baseline_segment_built_hunt", baseline_segment.c.built_by_hunt_id)

baseline_count = Table(
    "baseline_count", metadata,
    Column("segment_id", String, ForeignKey("baseline_segment.id", ondelete="CASCADE"), nullable=False),
    Column("scope_kind", String, nullable=False),
    Column("scope", String, nullable=False),
    Column("key_id", String, nullable=False),
    Column("key_digest", String, nullable=False),
    Column("key", JSON, nullable=False),
    Column("bucket", DateTime(timezone=True), nullable=False),
    Column("count", Integer, nullable=False),
    Column("first_ts", DateTime(timezone=True), nullable=False),
    Column("last_ts", DateTime(timezone=True), nullable=False),
    PrimaryKeyConstraint("segment_id", "scope", "key_digest", "bucket", name="pk_baseline_count"),
    CheckConstraint("count >= 1", name="ck_baseline_count_count"),
)
# Prevalence ("how many scopes of one kind hold this key in these segments") and the scoped history probe are
# both one range search on this index; the primary key serves per-segment reads.
Index(
    "ix_baseline_count_key", baseline_count.c.key_id, baseline_count.c.scope_kind, baseline_count.c.scope,
    baseline_count.c.segment_id,
)

baseline_scope_hour = Table(
    "baseline_scope_hour", metadata,
    Column("segment_id", String, ForeignKey("baseline_segment.id", ondelete="CASCADE"), nullable=False),
    Column("scope_kind", String, nullable=False),
    Column("scope", String, nullable=False),
    Column("hour", DateTime(timezone=True), nullable=False),
    Column("events", Integer, nullable=False),
    PrimaryKeyConstraint("segment_id", "scope", "hour", name="pk_baseline_scope_hour"),
    CheckConstraint("events >= 0", name="ck_baseline_scope_hour_events"),
)
Index(
    "ix_baseline_scope_hour_lookup", baseline_scope_hour.c.scope_kind, baseline_scope_hour.c.scope,
    baseline_scope_hour.c.segment_id, baseline_scope_hour.c.hour,
)

# The hours of a segment that hold one of its spec's records, with their totals (they sum to events_total). History
# placement reads these, so a segment that straddles a hunt's history start places its first in-plan record exactly.
baseline_segment_event_hour = Table(
    "baseline_segment_event_hour", metadata,
    Column("segment_id", String, ForeignKey("baseline_segment.id", ondelete="CASCADE"), nullable=False),
    Column("hour", DateTime(timezone=True), nullable=False),
    Column("events", Integer, nullable=False),
    PrimaryKeyConstraint("segment_id", "hour", name="pk_baseline_segment_event_hour"),
    CheckConstraint("events >= 1", name="ck_baseline_segment_event_hour_events"),
)

# What one completely fetched target hour contributes to the parent carry (execs reduced to the latest two per pid,
# observations to their state-run boundaries, hours of unstorable execs), kept beside the hour's segments so a later
# hunt that finds the hour covered feeds its carry the same input as a hunt that reads it. Raw facts: they carry no
# exclusions, so segment staleness never touches them; another normalizer or format is never read. Child rows are
# typed and compact (an integer hour key, a per-hour (host, boot) dictionary, times as epoch microseconds); `bytes`
# is the hour's estimated size, charged to the carry disk budget. Deleting an hour removes its rows with it.
baseline_carry_hour = Table(
    "baseline_carry_hour", metadata,
    Column("seq", Integer, primary_key=True, autoincrement=True),
    Column("site", String, nullable=False),
    Column("target", String, nullable=False),
    Column("hour", DateTime(timezone=True), nullable=False),
    Column("normalizer", String, nullable=False),
    Column("format", Integer, nullable=False),
    Column("hostless", Integer, nullable=False),
    Column("bytes", Integer, nullable=False),
    # how many rows of each kind the hour holds: a load that finds other counts treats the hour as not kept
    Column("hosts", Integer, nullable=False),
    Column("execs", Integer, nullable=False),
    Column("observations", Integer, nullable=False),
    Column("breaks", Integer, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    CheckConstraint("hostless IN (0, 1)", name="ck_baseline_carry_hour_hostless"),
    CheckConstraint("bytes >= 0", name="ck_baseline_carry_hour_bytes"),
)
Index("ix_baseline_carry_hour_lookup", baseline_carry_hour.c.site, baseline_carry_hour.c.target,
      baseline_carry_hour.c.hour, baseline_carry_hour.c.normalizer, baseline_carry_hour.c.format, unique=True)
Index("ix_baseline_carry_hour_age", baseline_carry_hour.c.hour, baseline_carry_hour.c.seq)

baseline_carry_host = Table(
    "baseline_carry_host", metadata,
    Column("carry_seq", Integer, ForeignKey("baseline_carry_hour.seq", ondelete="CASCADE"), nullable=False),
    Column("ref", Integer, nullable=False),
    Column("host", String, nullable=False),
    Column("boot", String),
    PrimaryKeyConstraint("carry_seq", "ref", name="pk_baseline_carry_host"),
    sqlite_with_rowid=False,
)

baseline_carry_exec = Table(
    "baseline_carry_exec", metadata,
    Column("carry_seq", Integer, ForeignKey("baseline_carry_hour.seq", ondelete="CASCADE"), nullable=False),
    Column("ordinal", Integer, nullable=False),
    Column("ref", Integer, nullable=False),
    Column("pid", Integer, nullable=False),
    Column("ts_us", Integer, nullable=False),
    Column("serial", Integer),
    Column("executable", String, nullable=False),
    Column("parent_pid", Integer),
    Column("raw_id", String, nullable=False),
    Column("ambiguous", Integer, nullable=False),
    Column("evicted_earliest_us", Integer),
    Column("evicted_latest_us", Integer),
    PrimaryKeyConstraint("carry_seq", "ordinal", name="pk_baseline_carry_exec"),
    sqlite_with_rowid=False,
)

baseline_carry_observation = Table(
    "baseline_carry_observation", metadata,
    Column("carry_seq", Integer, ForeignKey("baseline_carry_hour.seq", ondelete="CASCADE"), nullable=False),
    Column("ordinal", Integer, nullable=False),
    Column("ref", Integer, nullable=False),
    Column("pid", Integer, nullable=False),
    Column("ts_us", Integer, nullable=False),
    Column("serial", Integer),
    Column("executable", String, nullable=False),
    Column("parent_pid", Integer, nullable=False),
    Column("session", Integer),
    Column("event_id", String, nullable=False),
    PrimaryKeyConstraint("carry_seq", "ordinal", name="pk_baseline_carry_observation"),
    sqlite_with_rowid=False,
)

baseline_carry_break = Table(
    "baseline_carry_break", metadata,
    Column("carry_seq", Integer, ForeignKey("baseline_carry_hour.seq", ondelete="CASCADE"), nullable=False),
    Column("ref", Integer, nullable=False),
    Column("start_us", Integer, nullable=False),
    Column("end_us", Integer, nullable=False),
    PrimaryKeyConstraint("carry_seq", "ref", "start_us", name="pk_baseline_carry_break"),
    sqlite_with_rowid=False,
)

baseline_snapshot = Table(
    "baseline_snapshot", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id"), primary_key=True),
    Column("plan", JSON, nullable=False),
    Column("store_cut", JSON, nullable=False),
    Column("segment_ids", JSON, nullable=False),
    Column("coverage", JSON, nullable=False),
    Column("status", String, nullable=False),
    Column("digest", String, nullable=False),
    CheckConstraint(
        "status IN ('resolved', 'shortened', 'gap_shortened', 'unresolved')", name="ck_baseline_snapshot_status",
    ),
)

# Snapshot membership is normalized so every baseline probe joins the frozen hunt cut instead of
# interpolating a potentially huge list of segment ids into SQL. Probes are per spec: two specs keyed from
# the same events each hold a scope-hour row, so a hunt-wide join would double a scope's series and mix peers.
# The segment's spec and target are copied here (segments are immutable) so the join stays on the key.
baseline_snapshot_segment = Table(
    "baseline_snapshot_segment", metadata,
    Column("hunt_id", String, ForeignKey("baseline_snapshot.hunt_id", ondelete="CASCADE"), nullable=False),
    Column("spec_id", String, nullable=False),
    Column("segment_id", String, ForeignKey("baseline_segment.id", ondelete="RESTRICT"), nullable=False),
    Column("target", String, nullable=False),
    # the segment covers hours whose finding-associated exclusions were incomplete when the snapshot was frozen
    Column("exclusions_incomplete", Boolean, nullable=False, default=False, server_default="0"),
    PrimaryKeyConstraint("hunt_id", "spec_id", "segment_id", name="pk_baseline_snapshot_segment"),
)
Index("ix_baseline_snapshot_segment_segment", baseline_snapshot_segment.c.segment_id)

# Parent carry state is per (hunt, target): a child resolves only from execs its own target delivered, and only
# across hours that target delivered completely (baseline_parent_observed).
baseline_parent_host_boot = Table(
    "baseline_parent_host_boot", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id", ondelete="CASCADE"), nullable=False),
    Column("target", String, nullable=False),
    Column("host", String, nullable=False),
    Column("boot", String, nullable=False),
    Column("latest_ts", DateTime(timezone=True), nullable=False),
    PrimaryKeyConstraint("hunt_id", "target", "host", name="pk_baseline_parent_host_boot"),
)
Index("ix_baseline_parent_host_boot_host", baseline_parent_host_boot.c.hunt_id, baseline_parent_host_boot.c.host)

# Hours whose every record was fed to the carry, stored as coalesced half-open ranges so the ledger grows with
# the number of breaks, not the number of hours.
baseline_parent_observed = Table(
    "baseline_parent_observed", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id", ondelete="CASCADE"), nullable=False),
    Column("target", String, nullable=False),
    Column("start", DateTime(timezone=True), nullable=False),
    Column("end", DateTime(timezone=True), nullable=False),
    PrimaryKeyConstraint("hunt_id", "target", "start", name="pk_baseline_parent_observed"),
    CheckConstraint("end > start", name="ck_baseline_parent_observed_span"),
)

# Per host, the hours holding an exec the carry could not store (no pid or executable, an unknown boot against
# a recorded one, a typed time outside its retrieval hour). Coalesced ranges, like the observed ledger; a break
# between a generation and a child makes the child's parent unknown for that host only.
baseline_parent_break = Table(
    "baseline_parent_break", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id", ondelete="CASCADE"), nullable=False),
    Column("target", String, nullable=False),
    Column("host", String, nullable=False),
    Column("start", DateTime(timezone=True), nullable=False),
    Column("end", DateTime(timezone=True), nullable=False),
    PrimaryKeyConstraint("hunt_id", "target", "host", "start", name="pk_baseline_parent_break"),
    CheckConstraint("end > start", name="ck_baseline_parent_break_span"),
)

# The earliest and latest record time the carry has seen of each (host, boot): evidence of which boot ran when, so a
# break that provably lies in an earlier boot never blocks a child of a later one.
baseline_parent_boot_span = Table(
    "baseline_parent_boot_span", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id", ondelete="CASCADE"), nullable=False),
    Column("target", String, nullable=False),
    Column("host", String, nullable=False),
    Column("boot", String, nullable=False),
    Column("earliest", DateTime(timezone=True), nullable=False),
    Column("latest", DateTime(timezone=True), nullable=False),
    PrimaryKeyConstraint("hunt_id", "target", "host", "boot", name="pk_baseline_parent_boot_span"),
    CheckConstraint("latest >= earliest", name="ck_baseline_parent_boot_span_order"),
)

baseline_parent_carry = Table(
    "baseline_parent_carry", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id", ondelete="CASCADE"), nullable=False),
    Column("target", String, nullable=False),
    Column("host", String, nullable=False),
    Column("boot", String, nullable=False),
    Column("pid", Integer, nullable=False),
    Column("exec_ts", DateTime(timezone=True), nullable=False),
    Column("executable", String, nullable=False),
    Column("parent_pid", Integer),
    Column("raw_id", String, nullable=False),
    # Audit serial (orders execs of one instant) and whether the generation is ambiguous (two images at one
    # instant with no order between them), for the latest and the previous generation.
    Column("serial", Integer),
    Column("ambiguous", Integer, nullable=False, server_default="0"),
    Column("previous_exec_ts", DateTime(timezone=True)),
    Column("previous_executable", String),
    Column("previous_parent_pid", Integer),
    Column("previous_raw_id", String),
    Column("previous_serial", Integer),
    Column("previous_ambiguous", Integer, nullable=False, server_default="0"),
    # Bounds over generations displaced from the two exact slots. A lookup may use them only to prove that
    # every evicted exec lies outside an observation-to-child interval; overlap always fails closed.
    Column("evicted_earliest_ts", DateTime(timezone=True)),
    Column("evicted_latest_ts", DateTime(timezone=True)),
    PrimaryKeyConstraint("hunt_id", "target", "host", "boot", "pid", name="pk_baseline_parent_carry"),
    CheckConstraint("pid >= 0", name="ck_baseline_parent_carry_pid"),
    CheckConstraint("executable <> ''", name="ck_baseline_parent_carry_executable"),
)

# Non-exec audit observations can name a long-lived process whose exec predates the retained baseline. Rows stay
# disk-backed and ordered; carry resolution reads only the nearest states around one child instant.
baseline_parent_observation = Table(
    "baseline_parent_observation", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id", ondelete="CASCADE"), nullable=False),
    Column("target", String, nullable=False),
    Column("host", String, nullable=False),
    Column("boot", String, nullable=False),
    Column("pid", Integer, nullable=False),
    Column("observed_ts", DateTime(timezone=True), nullable=False),
    Column("serial", Integer),
    Column("executable", String, nullable=False),
    Column("parent_pid", Integer, nullable=False),
    Column("session", Integer),
    Column("event_id", String, nullable=False),
    PrimaryKeyConstraint(
        "hunt_id", "target", "host", "boot", "pid", "observed_ts", "event_id",
        name="pk_baseline_parent_observation",
    ),
    CheckConstraint("pid >= 0", name="ck_baseline_parent_observation_pid"),
    CheckConstraint("executable <> ''", name="ck_baseline_parent_observation_executable"),
)
Index(
    "ix_baseline_parent_observation_lookup",
    baseline_parent_observation.c.hunt_id,
    baseline_parent_observation.c.target,
    baseline_parent_observation.c.host,
    baseline_parent_observation.c.boot,
    baseline_parent_observation.c.pid,
    baseline_parent_observation.c.observed_ts,
)

# Compact, durable window state for exec-pair resolution after history fill. Full typed events and raw source
# bodies are deliberately absent; first-event source identities live with the observation or Pending body.
baseline_window_cell = Table(
    "baseline_window_cell", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id", ondelete="CASCADE"), nullable=False),
    Column("target", String, nullable=False),
    Column("partition", String, nullable=False),
    Column("spec_version", String, nullable=False),
    Column("start", DateTime(timezone=True), nullable=False),
    Column("end", DateTime(timezone=True), nullable=False),
    Column("target_applicable", Integer, nullable=False),
    Column("source_complete", Integer, nullable=False),
    Column("reasons", JSON, nullable=False),
    Column("task_id", String),
    Column("evaluated", Integer, nullable=False),
    PrimaryKeyConstraint("hunt_id", "target", "partition", name="pk_baseline_window_cell"),
)

baseline_window_exec = Table(
    "baseline_window_exec", metadata,
    Column("hunt_id", String, nullable=False),
    Column("target", String, nullable=False),
    Column("partition", String, nullable=False),
    Column("ordinal", Integer, nullable=False),
    Column("family", String, nullable=False, server_default="process_exec"),
    Column("host", String),
    Column("boot", String),
    Column("pid", Integer),
    Column("ppid", Integer),
    Column("ts", DateTime(timezone=True), nullable=False),
    Column("serial", Integer),
    Column("session", Integer),
    Column("executable", String),
    Column("outcome", String, nullable=False),
    Column("event_id", String, nullable=False),
    PrimaryKeyConstraint("hunt_id", "target", "partition", "ordinal", name="pk_baseline_window_exec"),
    ForeignKeyConstraint(
        ["hunt_id", "target", "partition"],
        ["baseline_window_cell.hunt_id", "baseline_window_cell.target", "baseline_window_cell.partition"],
        ondelete="CASCADE",
    ),
)

baseline_window_observation = Table(
    "baseline_window_observation", metadata,
    Column("hunt_id", String, nullable=False),
    Column("target", String, nullable=False),
    Column("partition", String, nullable=False),
    Column("ordinal", Integer, nullable=False),
    Column("body", JSON, nullable=False),
    PrimaryKeyConstraint("hunt_id", "target", "partition", "ordinal", name="pk_baseline_window_observation"),
    ForeignKeyConstraint(
        ["hunt_id", "target", "partition"],
        ["baseline_window_cell.hunt_id", "baseline_window_cell.target", "baseline_window_cell.partition"],
        ondelete="CASCADE",
    ),
)

baseline_window_pending = Table(
    "baseline_window_pending", metadata,
    Column("hunt_id", String, nullable=False),
    Column("target", String, nullable=False),
    Column("partition", String, nullable=False),
    Column("ordinal", Integer, nullable=False),
    Column("body", JSON, nullable=False),
    PrimaryKeyConstraint("hunt_id", "target", "partition", "ordinal", name="pk_baseline_window_pending"),
    ForeignKeyConstraint(
        ["hunt_id", "target", "partition"],
        ["baseline_window_cell.hunt_id", "baseline_window_cell.target", "baseline_window_cell.partition"],
        ondelete="CASCADE",
    ),
)

# Per-sweep-cell count rows retained for the hunt-derived segment writer. These are compact typed keys, not
# source events; the writer merges them after every finding that can exclude a key has been published.
baseline_window_count = Table(
    "baseline_window_count", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id", ondelete="CASCADE"), nullable=False),
    Column("spec_id", String, nullable=False),
    Column("spec_version", String, nullable=False),
    Column("target", String, nullable=False),
    Column("partition", String, nullable=False),
    Column("ordinal", Integer, nullable=False),
    Column("scope_kind", String, nullable=False),
    Column("scope", String, nullable=False),
    Column("key_id", String, nullable=False),
    Column("key_digest", String, nullable=False),
    Column("key", JSON, nullable=False),
    Column("bucket", DateTime(timezone=True), nullable=False),
    # Null only on material staged before migration 0022; new writers always identify the contributing hour.
    Column("material_hour", DateTime(timezone=True)),
    # A deduplicated key's dedup token (one row per token per hour, count 1); "" for a key counted per record. Null
    # only on material staged before tokens were kept: such material cannot be merged across cells.
    Column("token", String),
    Column("count", Integer, nullable=False),
    Column("first_ts", DateTime(timezone=True), nullable=False),
    Column("last_ts", DateTime(timezone=True), nullable=False),
    PrimaryKeyConstraint(
        "hunt_id", "spec_id", "target", "partition", "ordinal",
        name="pk_baseline_window_count",
    ),
    CheckConstraint("count >= 1", name="ck_baseline_window_count_count"),
)
# The segment writer merges one (hunt, spec, target)'s rows in segment-row order and pages by that order, so each
# page is an index range rather than a re-aggregation of the whole hunt.
Index(
    "ix_baseline_window_count_merge",
    baseline_window_count.c.hunt_id,
    baseline_window_count.c.spec_id,
    baseline_window_count.c.target,
    baseline_window_count.c.scope,
    baseline_window_count.c.key_digest,
    baseline_window_count.c.bucket,
)

baseline_window_event_hour = Table(
    "baseline_window_event_hour", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id", ondelete="CASCADE"), nullable=False),
    Column("spec_id", String, nullable=False),
    Column("spec_version", String, nullable=False),
    Column("target", String, nullable=False),
    Column("partition", String, nullable=False),
    Column("ordinal", Integer, nullable=False),
    Column("hour", DateTime(timezone=True), nullable=False),
    Column("events", Integer, nullable=False),
    PrimaryKeyConstraint(
        "hunt_id", "spec_id", "target", "partition", "ordinal",
        name="pk_baseline_window_event_hour",
    ),
    CheckConstraint("events >= 0", name="ck_baseline_window_event_hour_events"),
)
Index(
    "ix_baseline_window_event_hour_merge",
    baseline_window_event_hour.c.hunt_id,
    baseline_window_event_hour.c.spec_id,
    baseline_window_event_hour.c.target,
    baseline_window_event_hour.c.hour,
    baseline_window_event_hour.c.partition,
)

baseline_window_scope_hour = Table(
    "baseline_window_scope_hour", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id", ondelete="CASCADE"), nullable=False),
    Column("spec_id", String, nullable=False),
    Column("spec_version", String, nullable=False),
    Column("target", String, nullable=False),
    Column("partition", String, nullable=False),
    Column("ordinal", Integer, nullable=False),
    Column("scope_kind", String, nullable=False),
    Column("scope", String, nullable=False),
    Column("hour", DateTime(timezone=True), nullable=False),
    Column("events", Integer, nullable=False),
    Column("first_event_id", String),
    Column("first_event_refs", JSON),
    PrimaryKeyConstraint(
        "hunt_id", "spec_id", "target", "partition", "ordinal",
        name="pk_baseline_window_scope_hour",
    ),
    CheckConstraint("events >= 0", name="ck_baseline_window_scope_hour_events"),
)
Index(
    "ix_baseline_window_scope_rate",
    baseline_window_scope_hour.c.hunt_id,
    baseline_window_scope_hour.c.spec_id,
    baseline_window_scope_hour.c.scope_kind,
    baseline_window_scope_hour.c.scope,
    baseline_window_scope_hour.c.hour,
    baseline_window_scope_hour.c.target,
    baseline_window_scope_hour.c.partition,
)
Index(
    "ix_baseline_window_scope_hour_merge",
    baseline_window_scope_hour.c.hunt_id,
    baseline_window_scope_hour.c.spec_id,
    baseline_window_scope_hour.c.target,
    baseline_window_scope_hour.c.scope,
    baseline_window_scope_hour.c.hour,
)

# A (hunt, spec, target) whose window counter material the segment writer has decided on and released. The marker
# is written before the rows are deleted, so a writer that finds it never writes a segment from a partial remainder.
baseline_window_release = Table(
    "baseline_window_release", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id", ondelete="CASCADE"), nullable=False),
    Column("spec_id", String, nullable=False),
    Column("target", String, nullable=False),
    Column("reason", String, nullable=False),
    PrimaryKeyConstraint("hunt_id", "spec_id", "target", name="pk_baseline_window_release"),
)

# A finished hunt whose window counter material is kept for a resume that may still change its cited keys. Every row
# is charged, by its estimated bytes, to one store-wide disk budget; the oldest are released first when it is full.
baseline_window_retention = Table(
    "baseline_window_retention", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id", ondelete="CASCADE"), nullable=False),
    Column("bytes", Integer, nullable=False),
    Column("retained_at", DateTime(timezone=True), nullable=False),
    Column("reason", String, nullable=False),
    PrimaryKeyConstraint("hunt_id", name="pk_baseline_window_retention"),
    CheckConstraint("bytes >= 0", name="ck_baseline_window_retention_bytes"),
)

# A baseline spec identity catching up on its history at a site: entered by the lookback when the identity had no
# stored hour while another spec had some, and cleared, for good, once it has built its full lookback once. While
# uncleared, hours only it needs are read under the backfill allowance. Site state: no hunt owns it.
baseline_catchup = Table(
    "baseline_catchup", metadata,
    Column("site", String, nullable=False),
    Column("spec_id", String, nullable=False),
    Column("spec_version", String, nullable=False),
    Column("key_version", String, nullable=False),
    Column("since", DateTime(timezone=True), nullable=False),
    Column("cleared", DateTime(timezone=True)),
    PrimaryKeyConstraint("site", "spec_id", "spec_version", "key_version", name="pk_baseline_catchup"),
)

# Durable cited-key facts used to derive each segment's exclusion set. The hunt window is retained on every
# row so a later overlapping hunt can invalidate an older segment without retaining candidate event bodies.
baseline_hunt_exclusion = Table(
    "baseline_hunt_exclusion", metadata,
    # no key to hunt: the cited keys stay excluded from site history after their hunt is deleted
    Column("hunt_id", String, nullable=False),
    Column("site", String, nullable=False),
    Column("target", String, nullable=False),
    Column("spec_id", String, nullable=False),
    Column("spec_version", String, nullable=False),
    Column("key_version", String, nullable=False),
    Column("key_digest", String, nullable=False),
    Column("start", DateTime(timezone=True), nullable=False),
    Column("end", DateTime(timezone=True), nullable=False),
    PrimaryKeyConstraint(
        "hunt_id", "target", "spec_id", "key_digest", name="pk_baseline_hunt_exclusion",
    ),
    CheckConstraint("end > start", name="ck_baseline_hunt_exclusion_span"),
)
# Hours whose finding-associated exclusions are not all known: one row per hunt, target and spec from the hunt's start
# until a finish whose record-citing stages all ran to their end (or the hunt's deletion). No key to hunt, like the
# ledger it qualifies.
baseline_exclusions_incomplete = Table(
    "baseline_exclusions_incomplete", metadata,
    Column("hunt_id", String, nullable=False),
    Column("site", String, nullable=False),
    Column("target", String, nullable=False),
    Column("spec_id", String, nullable=False),
    Column("spec_version", String, nullable=False),
    Column("key_version", String, nullable=False),
    Column("start", DateTime(timezone=True), nullable=False),
    Column("end", DateTime(timezone=True), nullable=False),
    Column("reason", Text, nullable=False),
    Column("marked_at", DateTime(timezone=True), nullable=False),
    PrimaryKeyConstraint("hunt_id", "target", "spec_id", name="pk_baseline_exclusions_incomplete"),
    CheckConstraint("end > start", name="ck_baseline_exclusions_incomplete_span"),
)
Index(
    "ix_baseline_exclusions_incomplete_overlap", baseline_exclusions_incomplete.c.site,
    baseline_exclusions_incomplete.c.target, baseline_exclusions_incomplete.c.spec_id,
    baseline_exclusions_incomplete.c.spec_version, baseline_exclusions_incomplete.c.key_version,
    baseline_exclusions_incomplete.c.start, baseline_exclusions_incomplete.c.end,
)
Index(
    "ix_baseline_hunt_exclusion_overlap", baseline_hunt_exclusion.c.site,
    baseline_hunt_exclusion.c.target, baseline_hunt_exclusion.c.spec_id,
    baseline_hunt_exclusion.c.spec_version, baseline_hunt_exclusion.c.key_version,
    baseline_hunt_exclusion.c.start, baseline_hunt_exclusion.c.end,
)

# Compact history hours whose exec-pair children wait for the whole lookback fill: the hour's counts, scope hours
# and Pendings, held until every older hour has fed the parent carry. Nothing here is a segment until resolved.
baseline_history_cell = Table(
    "baseline_history_cell", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id", ondelete="CASCADE"), nullable=False),
    Column("target", String, nullable=False),
    Column("spec_id", String, nullable=False),
    Column("start", DateTime(timezone=True), nullable=False),
    Column("end", DateTime(timezone=True), nullable=False),
    Column("events_total", Integer, nullable=False),
    PrimaryKeyConstraint("hunt_id", "target", "spec_id", "start", name="pk_baseline_history_cell"),
)

baseline_history_row = Table(
    "baseline_history_row", metadata,
    Column("hunt_id", String, nullable=False),
    Column("target", String, nullable=False),
    Column("spec_id", String, nullable=False),
    Column("start", DateTime(timezone=True), nullable=False),
    Column("kind", String, nullable=False),      # count | scope_hour | pending
    Column("ordinal", Integer, nullable=False),
    Column("body", JSON, nullable=False),
    PrimaryKeyConstraint("hunt_id", "target", "spec_id", "start", "kind", "ordinal",
                         name="pk_baseline_history_row"),
    ForeignKeyConstraint(
        ["hunt_id", "target", "spec_id", "start"],
        ["baseline_history_cell.hunt_id", "baseline_history_cell.target", "baseline_history_cell.spec_id",
         "baseline_history_cell.start"],
        ondelete="CASCADE",
    ),
)

baseline_observation = Table(
    "baseline_observation", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("spec_id", String, nullable=False),
    Column("spec_version", String, nullable=False),
    Column("scope_kind", String, nullable=False),
    Column("scope", String, nullable=False),
    Column("key_id", String, nullable=False),
    Column("key_digest", String, nullable=False),
    Column("key", JSON, nullable=False),
    Column("window_count", Integer, nullable=False),
    Column("first_ts", DateTime(timezone=True)),
    Column("last_ts", DateTime(timezone=True)),
    Column("first_event_id", String),
    Column("first_event_refs", JSON, nullable=False, default=list, server_default="[]"),
    Column("history_count", Integer),
    Column("history_decayed", Float),
    Column("peer_scopes_with_key", Integer),
    Column("peer_scopes", Integer),
    Column("threshold", Float),
    Column("mean", Float),
    Column("sigma", Float),
    Column("n_hours", Integer),
    Column("verdict", String, nullable=False),
    Column("reason", Text),
    Column("candidate_id", String),
    PrimaryKeyConstraint(
        "hunt_id", "spec_id", "spec_version", "scope", "key_digest",
        name="pk_baseline_observation",
    ),
    CheckConstraint("window_count >= 0", name="ck_baseline_observation_window_count"),
    CheckConstraint(
        "verdict IN ('first_seen', 'rare', 'common', 'over_threshold', 'within_threshold', 'unresolved')",
        name="ck_baseline_observation_verdict",
    ),
)
# Deleting a hunt keeps every typed event another hunt's observation cites as its first event.
Index("ix_baseline_observation_first_event", baseline_observation.c.first_event_id)
# Locally imported content is immutable by version; only runtime status changes.
indicator_list = Table(
    "indicator_list", metadata,
    Column("id", String, nullable=False),
    Column("version", Integer, nullable=False),
    Column("name", String, nullable=False),
    Column("source", String, nullable=False),
    Column("author", String, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False),
    Column("digest", String, nullable=False),
    Column("status", String, nullable=False),
    Column("notes", Text, nullable=False, default=""),
    Column("lane", String, nullable=False, default="lead", server_default="lead"),
    Column("severity", String, nullable=False, default="medium", server_default="medium"),
    PrimaryKeyConstraint("id", "version"),
    CheckConstraint("version > 0", name="ck_indicator_list_version"),
    CheckConstraint("status IN ('importing','active','expired','retired')", name="ck_indicator_list_status"),
)

indicator_value = Table(
    "indicator_value", metadata,
    Column("id", String, primary_key=True),
    Column("list_id", String, nullable=False),
    Column("list_version", Integer, nullable=False),
    Column("kind", String, nullable=False),
    Column("value", String, nullable=False),
    Column("label", String, nullable=False),
    Column("attack", JSON, nullable=False),
    Column("lane", String, nullable=False),
    Column("severity", String, nullable=False),
    Column("expires_at", DateTime(timezone=True)),
    ForeignKeyConstraint(
        ["list_id", "list_version"], ["indicator_list.id", "indicator_list.version"],
        ondelete="CASCADE",
    ),
)
Index("ix_indicator_value_lookup", indicator_value.c.kind, indicator_value.c.value,
      indicator_value.c.list_id, indicator_value.c.list_version)
Index("ix_indicator_value_version", indicator_value.c.list_id, indicator_value.c.list_version,
      indicator_value.c.kind, indicator_value.c.value)

sigma_rule = Table(
    "sigma_rule", metadata,
    Column("id", String, primary_key=True),
    Column("rule_id", String, nullable=False),
    Column("upstream", String, nullable=False),
    Column("upstream_commit", String, nullable=False),
    Column("upstream_path", String, nullable=False),
    Column("title", String, nullable=False),
    Column("author", String, nullable=False),
    Column("level", String, nullable=False),
    Column("sigma_status", String, nullable=False),
    Column("tags", JSON, nullable=False),
    Column("ast", JSON, nullable=False),
    Column("mapping", JSON, nullable=False),
    Column("digest", String, nullable=False),
    Column("status", String, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("created_by", String, nullable=False),
    Column("activated_at", DateTime(timezone=True)),
    Column("lane", String, nullable=False, default="lead", server_default="lead"),
    Column("activation_reason", String, nullable=False, default="", server_default=""),
    CheckConstraint("status IN ('draft','reference-only','active','retired')", name="ck_sigma_rule_status"),
)

detection_request = Table(
    "detection_request", metadata,
    Column("id", String, primary_key=True),
    Column("requester", String, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("behavior", Text, nullable=False),
    Column("telemetry_family", String, nullable=False),
    Column("attack_ids", JSON, nullable=False),
    # Durable references deliberately survive deletion of the source hunt, without retaining telemetry.
    Column("example_candidate_id", String),
    Column("example_event_id", String),
    Column("status", String, nullable=False),
    Column("rule_id", String),
    Column("decline_reason", Text),
    Column("status_reason", Text, nullable=False, default="", server_default=""),
    Column("updated_by", String, nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
    CheckConstraint("length(trim(behavior)) BETWEEN 1 AND 4000", name="ck_detection_request_behavior"),
    CheckConstraint("telemetry_family IN ('account_change','address_assignment','app_tx','application_compatibility','asset_observed','audit_config','auth','boot_configuration','database_audit','dcom_access','defender_event','directory_access','directory_change','dns_lookup','dns_query','ese_database','file_change','file_transfer','http_access','http_body','http_tx','ics_tx','image_load','kerberos_tx','ldap_tx','msi_install','net_alert','net_flow','net_session','net_socket','network_filter','ntlm_tx','object_access','pipe_event','privilege_adjustment','privilege_use','process_access','process_exec','process_observed','process_tampering','process_termination','registry_change','remote_access','remote_session','remote_thread','rpc_call','rpc_tx','scheduled_task','script_block','security_enumeration','sensor_health','service_change','share_access','silent_process_exit','smb_tx','ssh_session','system_state','tcp_stream','tls_session','web_error','winsock_catalog','wmi_subscription','x509_certificate','kernel_module','file_access','share_change','mail_message','vpn_session','unknown')",
                    name='ck_detection_request_family'),
    CheckConstraint("status IN ('requested','accepted','in_progress','active','declined')",
                    name="ck_detection_request_status"),
    CheckConstraint("status != 'active' OR (rule_id IS NOT NULL AND length(trim(rule_id)) > 0)",
                    name="ck_detection_request_active"),
    CheckConstraint("status != 'declined' OR (decline_reason IS NOT NULL AND length(trim(decline_reason)) > 0)",
                    name="ck_detection_request_decline"),
    CheckConstraint("example_event_id IS NULL OR example_candidate_id IS NOT NULL",
                    name="ck_detection_request_example"),
)
Index("ix_detection_request_status_id", detection_request.c.status, detection_request.c.id)
Index("ix_detection_request_requester_id", detection_request.c.requester, detection_request.c.id)

detection_request_event = Table(
    "detection_request_event", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("request_id", String, ForeignKey("detection_request.id"), nullable=False),
    Column("actor", String, nullable=False),
    Column("at", DateTime(timezone=True), nullable=False),
    Column("old_status", String),
    Column("new_status", String, nullable=False),
    Column("reason", Text, nullable=False),
    Column("rule_id", String),
)
Index("ix_detection_request_event_request_id", detection_request_event.c.request_id, detection_request_event.c.id)

for _trigger in (
    """CREATE TRIGGER detection_request_no_replace BEFORE INSERT ON detection_request
       WHEN EXISTS(SELECT 1 FROM detection_request WHERE id=NEW.id)
       BEGIN SELECT RAISE(ABORT,'detection request replacement is forbidden'); END""",
    """CREATE TRIGGER detection_request_event_no_replace BEFORE INSERT ON detection_request_event
       WHEN EXISTS(SELECT 1 FROM detection_request_event WHERE id=NEW.id)
       BEGIN SELECT RAISE(ABORT,'detection request history is append-only'); END""",
    """CREATE TRIGGER detection_request_created AFTER INSERT ON detection_request
       BEGIN INSERT INTO detection_request_event(request_id,actor,at,old_status,new_status,reason,rule_id)
       VALUES(NEW.id,NEW.requester,NEW.created_at,NULL,NEW.status,'',NEW.rule_id); END""",
    """CREATE TRIGGER detection_request_status_changed
       AFTER UPDATE OF status ON detection_request WHEN OLD.status != NEW.status
       BEGIN INSERT INTO detection_request_event(request_id,actor,at,old_status,new_status,reason,rule_id)
       VALUES(NEW.id,NEW.updated_by,NEW.updated_at,OLD.status,NEW.status,NEW.status_reason,NEW.rule_id); END""",
    """CREATE TRIGGER detection_request_event_no_update BEFORE UPDATE ON detection_request_event
       BEGIN SELECT RAISE(ABORT,'detection request history is append-only'); END""",
    """CREATE TRIGGER detection_request_event_no_delete BEFORE DELETE ON detection_request_event
       BEGIN SELECT RAISE(ABORT,'detection request history is append-only'); END""",
):
    event.listen(detection_request_event, "after_create", DDL(_trigger).execute_if(dialect="sqlite"))

Index("ix_candidate_catalog_rule_time", candidate.c.rule_id, candidate.c.created_at.desc(),
      candidate.c.id.desc(), candidate.c.hunt_id)
Index("ix_candidate_catalog_rule_hunt", candidate.c.rule_id, candidate.c.hunt_id)
Index("ix_disposition_catalog_candidate_status", disposition_event.c.candidate_id, disposition_event.c.status)
Index("ix_hunt_catalog_created", hunt.c.created_at.desc(), hunt.c.id.desc())
Index("ix_source_profile_catalog_latest", source_profile.c.target, source_profile.c.captured_at.desc(),
      source_profile.c.id.desc())
Index("ix_sigma_catalog_status_id", sigma_rule.c.status, sigma_rule.c.id)
Index("ix_audit_catalog_action_hunt", audit_event.c.action, audit_event.c.hunt_id)

# History can be removed with its hunt, but cannot be overwritten or changed in place.
for _trigger in (
    """CREATE TRIGGER agent_hypothesis_event_no_replace BEFORE INSERT ON agent_hypothesis_event
       WHEN EXISTS(SELECT 1 FROM agent_hypothesis_event WHERE id=NEW.id)
       BEGIN SELECT RAISE(ABORT,'agent hypothesis history is append-only'); END""",
    """CREATE TRIGGER agent_hypothesis_event_no_update BEFORE UPDATE ON agent_hypothesis_event
       BEGIN SELECT RAISE(ABORT,'agent hypothesis history is append-only'); END""",
):
    event.listen(agent_hypothesis_event, "after_create", DDL(_trigger).execute_if(dialect="sqlite"))


candidate_event = Table(
    "candidate_event", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("candidate_id", String, ForeignKey("candidate.id", ondelete="CASCADE"), primary_key=True),
    Column("event_id", String, primary_key=True),
)
Index("ix_candidate_event_lookup", candidate_event.c.hunt_id, candidate_event.c.event_id, candidate_event.c.candidate_id)

agent_change = Table(
    "agent_change", metadata,
    Column("seq", Integer, primary_key=True, autoincrement=True),
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("kind", String, nullable=False),
    Column("row_id", String, nullable=False),
    CheckConstraint("kind IN ('run','hypothesis','session','tool_call','finding')"),
    sqlite_autoincrement=True,
)
Index("ix_agent_change_hunt_seq", agent_change.c.hunt_id, agent_change.c.seq)
Index("ix_agent_change_row_seq", agent_change.c.hunt_id, agent_change.c.kind,
      agent_change.c.row_id, agent_change.c.seq)

# Analyst controls over a running hunt. A stop request is a row the hunt and its agent read at their safe points
# (one indexed lookup); its state records whether the run honoured it, a force stop ended the process, a resume cleared
# it, or the run ended first (unapplied).
hunt_stop_request = Table(
    "hunt_stop_request", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("scope", String, nullable=False),
    Column("requested_by", String, nullable=False),
    Column("requested_at", DateTime(timezone=True), nullable=False),
    Column("state", String, nullable=False),
    Column("honored_at", DateTime(timezone=True)),
    Column("closed_at", DateTime(timezone=True)),
    Column("closed_by", String),
    Column("detail", JSON, nullable=False, default=dict),
    CheckConstraint("scope IN ('hunt','agent')", name="ck_hunt_stop_request_scope"),
    CheckConstraint("state IN ('requested','honored','forced','cleared','unapplied')",
                    name="ck_hunt_stop_request_state"),
)
Index("ix_hunt_stop_request_hunt_state", hunt_stop_request.c.hunt_id, hunt_stop_request.c.state,
      hunt_stop_request.c.id)

# Budget added to a hunt's agent after it was created: its limits are the pinned budget plus every row here.
hunt_budget_extension = Table(
    "hunt_budget_extension", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("hunt_id", String, ForeignKey("hunt.id"), nullable=False),
    Column("added_by", String, nullable=False),
    Column("role", String, nullable=False),
    Column("added_at", DateTime(timezone=True), nullable=False),
    Column("profile", String),
    Column("amounts", JSON, nullable=False),
    Column("above_ceiling", JSON, nullable=False, default=list),
)
Index("ix_hunt_budget_extension_hunt", hunt_budget_extension.c.hunt_id, hunt_budget_extension.c.id)

# The process working a hunt (one row per hunt, replaced by each new worker): its pid with the start marker that
# tells it from a later process given the same pid, and the host it runs on. A force stop targets only this process.
hunt_process = Table(
    "hunt_process", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id"), primary_key=True),
    Column("pid", Integer, nullable=False),
    Column("pgid", Integer),                 # the process group it leads, when it leads one
    Column("start_marker", String, nullable=False),
    Column("host", String, nullable=False),
    Column("command", String, nullable=False),
    Column("recorded_at", DateTime(timezone=True), nullable=False),
    Column("ended_at", DateTime(timezone=True)),
)

# A budget choice the web checked against the requester's role, handed to the hunt process it starts by id: the
# process reads it once (and deletes it), so the choice is the checked one, not anything its command line says.
agent_budget_grant = Table(
    "agent_budget_grant", metadata,
    Column("id", String, primary_key=True),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("created_by", String, nullable=False),
    Column("role", String, nullable=False),
    Column("choice", JSON, nullable=False),
)

# The question engine's per-hunt state (romulus.questions; written by romulus.store.leads). Every table is keyed by
# hunt first and its hunt foreign key cascades, so hunt deletion removes its rows in bounded batches like any other
# per-hunt table. Telemetry values in these rows (key values, exemplar fields, query literals) are untrusted data.
# One question asked on one source: its state, exact counts, why it ended as it did, and what it cost.
question_run = Table(
    "question_run", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id", ondelete="CASCADE"), primary_key=True),
    Column("question_id", String, primary_key=True),
    Column("target", String, primary_key=True),
    Column("seq", Integer, nullable=False),             # the order the engine recorded it in
    Column("rule_ids", JSON, nullable=False),
    Column("family", String, nullable=False),
    Column("strong", Boolean, nullable=False),
    Column("state", String, nullable=False),
    Column("n", Integer),
    Column("u", Integer),
    Column("reason", Text),
    Column("steps", JSON, nullable=False),
    Column("requests", Integer, nullable=False),
    Column("rows_read", Integer, nullable=False),
    Column("records_fetched", Integer, nullable=False),
    Column("stream_records", Integer, nullable=False),
    Column("elapsed_ms", Integer, nullable=False),
)
Index("ix_question_run_seq", question_run.c.hunt_id, question_run.c.seq)

# A hit as a list entry. `sort_key` orders the board (kind tier, severity, fewer hosts, smaller count, earlier time,
# key); `rank` is the position the board assigned when the run finished (null while it runs).
lead_entry = Table(
    "lead_entry", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id", ondelete="CASCADE"), primary_key=True),
    Column("entry_key", String, primary_key=True),
    Column("seq", Integer, nullable=False),
    Column("kind", String, nullable=False),
    Column("question_id", String, nullable=False),
    Column("rule_ids", JSON, nullable=False),
    Column("target", String, nullable=False),
    Column("title", Text, nullable=False),
    Column("strong", Boolean, nullable=False),
    Column("lane", String, nullable=False),
    Column("severity", String, nullable=False),
    Column("n", Integer, nullable=False),
    Column("n_cited", Integer, nullable=False),
    Column("complete", Boolean, nullable=False),
    Column("row_count", Integer, nullable=False),
    Column("rows_total", Integer),
    Column("hosts", Integer),                          # distinct hosts the entry names (null: not known)
    Column("query", JSON),
    Column("first_ts", DateTime(timezone=True)),
    Column("last_ts", DateTime(timezone=True)),
    Column("entities", JSON, nullable=False),
    Column("attack", JSON, nullable=False),
    Column("benign", JSON, nullable=False),
    Column("next_checks", JSON, nullable=False),
    Column("notes", JSON, nullable=False),
    Column("sort_key", String, nullable=False),
    Column("rank", Integer),
)
Index("ix_lead_entry_sort", lead_entry.c.hunt_id, lead_entry.c.sort_key)
Index("ix_lead_entry_rank", lead_entry.c.hunt_id, lead_entry.c.rank)
Index("ix_lead_entry_seq", lead_entry.c.hunt_id, lead_entry.c.seq)

# An entry's answer rows (at most 200 per entry), each with its bounded exemplars.
lead_row = Table(
    "lead_row", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id", ondelete="CASCADE"), primary_key=True),
    Column("entry_key", String, primary_key=True),
    Column("ordinal", Integer, primary_key=True),
    Column("key", JSON, nullable=False),
    Column("count", Integer, nullable=False),
    Column("measure", JSON),
    Column("hosts", JSON, nullable=False),
    Column("hosts_total", Integer),
    Column("first_ts", DateTime(timezone=True)),
    Column("last_ts", DateTime(timezone=True)),
    Column("query", JSON),
    Column("exemplars", JSON, nullable=False),
)

# One per cited record of an entry: where the record is (source index, document id) and its time. Disk-backed: a hunt
# may hold hundreds of thousands; nothing reads them all at once.
lead_locator = Table(
    "lead_locator", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id", ondelete="CASCADE"), primary_key=True),
    Column("entry_key", String, primary_key=True),
    Column("doc_index", String, primary_key=True),
    Column("doc_id", String, primary_key=True),
    Column("ts", DateTime(timezone=True)),
    sqlite_with_rowid=False,
)

# A network view: rows to look at (never a negative), cut at its row limit.
view_result = Table(
    "view_result", metadata,
    Column("hunt_id", String, ForeignKey("hunt.id", ondelete="CASCADE"), primary_key=True),
    Column("view_id", String, primary_key=True),
    Column("target", String, primary_key=True),
    Column("seq", Integer, nullable=False),
    Column("title", Text, nullable=False),
    Column("rows", JSON, nullable=False),
    Column("rows_total", Integer),
    Column("partial", Boolean, nullable=False),
    Column("query", JSON),
)
Index("ix_view_result_seq", view_result.c.hunt_id, view_result.c.seq)

# Deleting a hunt runs in short batches whose cost must not grow with other hunts' data: every column it selects or
# deletes by, and every foreign key SQLite checks when a parent row it removes goes, leads an index.
DELETION_INDEXES = {
    "ix_audit_event_hunt": (audit_event, ("hunt_id",)),
    "ix_hunt_parent": (hunt, ("parent_hunt_id",)),
    "ix_case_hunt": (case, ("hunt_id",)),
    "ix_entity_hunt": (entity, ("hunt_id",)),
    "ix_normalization_error_hunt": (normalization_error, ("hunt_id",)),
    "ix_source_profile_hunt": (source_profile, ("hunt_id",)),
    "ix_expansion_link_hunt": (expansion_link, ("hunt_id",)),
    "ix_raw_record_first_task": (raw_record, ("first_task_id",)),
    "ix_expansion_anchor_candidate": (expansion_anchor, ("candidate_id",)),
    "ix_zeek_link_budget_anchor": (zeek_link_budget, ("anchor_id",)),
    "ix_model_call_session": (model_call, ("session_id",)),
    "ix_candidate_agent_hypothesis": (candidate, ("agent_hypothesis_id",)),
    "ix_agent_hypothesis_event_session": (agent_hypothesis_event, ("session_id",)),
    "ix_agent_tool_call_model_call": (agent_tool_call, ("model_call_id",)),
    "ix_agent_link_hypothesis": (agent_link, ("hypothesis_id",)),
    "ix_agent_link_session": (agent_link, ("session_id",)),
    "ix_agent_note_session": (agent_note, ("session_id",)),
    "ix_agent_rule_request_hypothesis": (agent_rule_request, ("hypothesis_id",)),
    "ix_agent_rule_request_session": (agent_rule_request, ("session_id",)),
    "ix_candidate_event_event": (candidate_event, ("event_id", "hunt_id")),
}
for _name, (_table, _columns) in DELETION_INDEXES.items():
    Index(_name, *(_table.c[_column] for _column in _columns))

# Install only after every source and index table exists, including metadata-only stores.
for _statement in _change_triggers().values():
    event.listen(metadata, "after_create", DDL(_statement.replace("CREATE TRIGGER ", "CREATE TRIGGER IF NOT EXISTS ")).execute_if(dialect="sqlite"))
