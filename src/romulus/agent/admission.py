"""Validation and bounded persistence for model-proposed hypotheses and outputs."""
from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from functools import lru_cache
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from romulus.agent.absence import LABEL as ABSENCE_LABEL
from romulus.agent.absence import WHY as ABSENCE_WHY
from romulus.agent.absence import neutralise
from romulus.agent.aliases import AliasBook, AliasError
from romulus.agent.claims import supports_claim_kind
from romulus.agent.refusals import reason
from romulus.agent.safety import injection_flags
from romulus.agent.toolbox import RegisteredTool, Toolbox, _result
from romulus.catalog.attack import ICS_ATTACK_BUNDLE, ICS_PINNED_JSON_SHA256, load_attack_bundle
from romulus.evidence.raw_citation import RAW_GATE
from romulus.evidence.typed import TypedEvent
from romulus.store.db import digest, utcnow

Alias = Annotated[str, Field(pattern=r"^[FIENLHAQ][1-9][0-9]*$")]
ShortText = Annotated[str, Field(min_length=1, max_length=1000)]
Question = Annotated[str, Field(min_length=1, max_length=300)]


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


Technique = Annotated[str, Field(min_length=2, max_length=16)]
_TECHNIQUES = ("MITRE ATT&CK technique IDs (Enterprise or ICS), such as T1059 or T1059.001; an unknown, revoked or "
               "deprecated ID is refused.")
_SUPPORT = ("Aliases of supporting findings (F...), evidence (E...), raw records (Q...: text a record contains, never "
            "an action), expansion links (L...) or agent links (A...).")
# what a cited alias kind is stored as in a hypothesis's cites
_CITE_KINDS = {"F": "finding", "E": "evidence", "L": "link", "A": "agent_link", "Q": "raw_record"}
# The alias kinds a hypothesis's ATT&CK techniques may rest on: typed evidence, never a raw record or an agent link.
TYPED_CITE_ALIASES = frozenset({"F", "E", "L"})
RAW_ONLY_NOTE = ("rests only on raw records, not normalized: no typed fields were extracted and no detection rule ran "
                 "on them; they show that records with this text exist, not that an action happened")
RAW_ALSO_NOTE = ("also cites raw records, not normalized: they show that records with this text exist, not that an "
                 "action happened")


class OpenHypothesisArgs(_Args):
    statement: Annotated[str, Field(min_length=10, max_length=600)] = Field(
        description="The hypothesis, 10 to 600 characters.")
    techniques: list[Technique] = Field(default_factory=list, max_length=20, description=_TECHNIQUES)
    entities: list[Alias] = Field(default_factory=list, max_length=40,
                                  description="Entity aliases (N...) the hypothesis concerns.")
    supporting: list[Alias] = Field(default_factory=list, max_length=40, description=_SUPPORT)
    questions: list[Question] = Field(default_factory=list, max_length=8, description=(
        "Concrete open questions, each 1 to 300 characters."))


class UpdateHypothesisArgs(_Args):
    hypothesis: Alias = Field(description="The hypothesis alias (H...) to update.")
    status: Literal["open", "supported", "weakened", "refuted", "abandoned"] | None = Field(default=None, description=(
        "The new status; omit (or null) to keep it. supported needs a support citation and refuted a "
        "contradiction citation, on the hypothesis or in this update."))
    confidence: Literal["low", "medium", "high"] | None = Field(
        default=None, description="The new confidence; omit (or null) to keep it.")
    add_support: list[Alias] = Field(default_factory=list, max_length=20, description=_SUPPORT)
    add_contradiction: list[Alias] = Field(default_factory=list, max_length=20, description=(
        "Aliases of contradicting findings (F...), evidence (E...), raw records (Q...), expansion links (L...) or "
        "agent links (A...)."))
    questions: list[Question] | None = Field(default=None, max_length=8, description=(
        "The full new list of open questions (replaces the old one), each 1 to 300 characters; omit (or null) "
        "to keep them."))
    note: Annotated[str, Field(min_length=1, max_length=600)] = Field(
        description="Why the hypothesis changes, 1 to 600 characters.")


class ProposeFindingArgs(_Args):
    claim: Annotated[str, Field(min_length=10, max_length=400)] = Field(
        description="What the cited evidence shows, 10 to 400 characters.")
    claim_kind: Literal["execution", "network", "auth", "file", "account_change", "mention"] = Field(description=(
        "The kind of claim; at least one cited record must be of a family that can show it (mention: a record "
        "that only names something). Raw records (Q...) show only mention: a claim citing no evidence (E...) must "
        "be a mention."))
    cites: list[Alias] = Field(min_length=1, max_length=20, description=(
        "Evidence aliases (E...) or raw record aliases (Q...) the claim rests on."))
    lane: Literal["urgent", "high", "lead", "context"] = Field(description=(
        "The proposed lane. context is refused; urgent is recorded as high, and a mention claim at most as lead."))
    techniques: list[Technique] = Field(default_factory=list, max_length=20, description=_TECHNIQUES)
    rationale: Annotated[str, Field(max_length=1000)] = Field(
        default="", description="Why the evidence supports the claim, at most 1000 characters.")
    hypothesis: Alias | None = Field(default=None, description=(
        "The hypothesis alias (H...) the finding belongs to; omit (or null) for this session's hypothesis."))


class ProposeLinkArgs(_Args):
    from_: Alias = Field(alias="from", description="A finding (F...) or entity (N...) alias.")
    to: Alias = Field(description="A finding (F...) or entity (N...) alias.")
    relation: Literal["same_actor", "precedes", "enabled", "lateral_movement", "same_campaign", "related"] = Field(
        description="The proposed relationship, recorded as a hypothesis.")
    cites: list[Alias] = Field(min_length=1, max_length=20, description=(
        "Aliases of evidence (E...), raw records (Q...), findings (F...) or expansion links (L...) supporting the "
        "link."))
    rationale: Annotated[str, Field(min_length=1, max_length=1000)] = Field(
        description="Why the cited records support the link, 1 to 1000 characters.")


class AddNoteArgs(_Args):
    target: Alias = Field(description=(
        "The finding (F...), incident (I...), entity (N...), hypothesis (H...) or agent link (A...) alias to annotate."))
    text: Annotated[str, Field(min_length=1, max_length=1000)] = Field(description="The note, 1 to 1000 characters.")
    cites: list[Alias] = Field(default_factory=list, max_length=20, description=(
        "Aliases of evidence (E...), raw records (Q...), findings (F...), expansion links (L...), agent links (A...) "
        "or hypotheses (H...)."))


class RequestRuleArgs(_Args):
    pattern_description: Annotated[str, Field(min_length=20, max_length=1000)] = Field(
        description="The detection pattern for an analyst to review, 20 to 1000 characters.")
    cites: list[Alias] = Field(min_length=1, max_length=20, description=(
        "Evidence (E...), raw record (Q...) or finding (F...) aliases that show the pattern."))


SUMMARY_MAX_CHARS = 2000
SUMMARY_TRUNCATED = f"[summary truncated by the product at {SUMMARY_MAX_CHARS} characters]"
_SENTENCE_END = re.compile(r"[.!?](?=\s|$)|\n")


class FinishSessionArgs(_Args):
    summary: Annotated[str, Field(min_length=20, max_length=SUMMARY_MAX_CHARS)] = Field(description=(
        f"What was examined, what changed and what is left, 20 to {SUMMARY_MAX_CHARS} characters."))


# The free-text fields a model's over-length text is kept in, cut to fit and marked, after it was told the limit and
# its length once and wrote one over it again: narrative a session would otherwise lose. Claims, rationales and rule
# descriptions are never cut: a shortened claim could say something the model did not. (A text with an absence
# statement is kept whole behind a label wherever it is written: see `checked_text`.)
CUTTABLE_TEXT = {"finish_session": ("summary", FinishSessionArgs), "update_hypothesis": ("note", UpdateHypothesisArgs),
                 "add_note": ("text", AddNoteArgs)}


def text_limit(model: type[BaseModel], field: str) -> int:
    """The maximum length a text field of an argument model accepts."""
    return next(item.max_length for item in model.model_fields[field].metadata
                if getattr(item, "max_length", None) is not None)


def truncation_marker(field: str, limit: int) -> str:
    return f"[{field} truncated by the product at {limit} characters]"


def truncated_text(text: str, limit: int, field: str) -> str:
    """Over-length text cut to fit `limit` with its truncation marker at the end: at the last sentence end that
    keeps at least half the room, else the last word break, else mid-word."""
    marker = truncation_marker(field, limit)
    room = limit - len(marker) - 1
    text = text.strip()
    if len(text) <= limit:
        return text
    head = text[:room]
    ends = [match.end() for match in _SENTENCE_END.finditer(head)]
    if ends and ends[-1] >= room // 2:
        head = head[:ends[-1]]
    elif head.rfind(" ") >= room // 2:
        head = head[:head.rfind(" ")]
    return f"{head.rstrip()} {marker}"


def overflow_cut(text: str, limit: int, field: str) -> str:
    """Text the label pushed past `limit`, cut by no more than its overflow: at the last word break within the room
    left for the truncation marker (mid-word when there is none close by), so the label never costs more of the
    model's text than its own length, the marker and part of one word."""
    marker = truncation_marker(field, limit)
    room = limit - len(marker) - 1
    if len(text) <= limit:
        return text
    head = text[:room]
    space = head.rfind(" ")
    if space >= room - 40:
        head = head[:space]
    return f"{head.rstrip()} {marker}"


def truncated_summary(text: str) -> str:
    """An over-length session summary cut to fit SUMMARY_MAX_CHARS with SUMMARY_TRUNCATED at its end."""
    return truncated_text(text, SUMMARY_MAX_CHARS, "summary")


ABSENCE_LABELLED = "labelled"
ABSENCE_LABELLED_CUT = "labelled, and cut to fit the field with a truncation marker"


def checked_text(args: BaseModel, field: str, changes: list[dict], *, fit: bool = False) -> str:
    """A free-text argument as it is stored and shown: stripped, and checked for statements that something was
    absent from the telemetry (romulus.agent.absence). A text with one is kept whole, as written, behind a fixed
    label; nothing is ever cut out of it. The action itself is never refused for it, and the text as the model
    wrote it stays what identities and duplicate checks are derived from. Each field labelled is added to
    `changes`, which the tool result returns to the model.

    `fit` is for a field the store holds to the argument's own limit (a hypothesis statement, a session summary):
    a labelled text the label pushes past that limit loses only its overflow, at a word break, and is marked as cut,
    so it keeps its label and never fails the write."""
    limit = text_limit(type(args), field)
    checked = neutralise(getattr(args, field).strip())
    text, action = checked.text, ABSENCE_LABELLED
    if fit and len(text) > limit:
        text, action = overflow_cut(text, limit, field), ABSENCE_LABELLED_CUT
    if checked.labelled:
        changes.append({"field": field, "sentences": list(checked.sentences), "action": action,
                        "stored_text": text})
    return text


def _with_changes(data: dict, changes: list[dict]) -> dict:
    """Tool result data that also tells the model which of its texts were labelled, for which sentences, and
    why."""
    return {**data, "text_changes": {"changed": changes, "why": ABSENCE_WHY}} if changes else data


def absence_notes(changes: list[dict]) -> list[str]:
    """What a finding's notes say about its labelled wording, so the analyst sees why the AI's text carries the
    label."""
    notes = []
    for change in changes:
        count = len(change["sentences"])
        cut = "; cut to fit the field with a truncation marker" if change["action"] == ABSENCE_LABELLED_CUT else ""
        notes.append(f"AI wording labelled: the {change['field']} contains {count} absence statement"
                     f"{'s' if count != 1 else ''}; kept as written and labelled; ROMULUS did not confirm the "
                     f"absence{cut}")
    return notes


def _id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:20]}"


def _aware(moment: datetime) -> datetime:
    """A stored time in UTC (the store keeps times without an offset as UTC)."""
    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment


def _ok(data: dict) -> dict:
    return _result("complete", counts={"returned": 1, "total": 1}, data=data)


class Refusal(ValueError):
    """A refused proposal: the message the model reads, and the field and error type it is recorded by (never a
    value: see romulus.agent.refusals)."""

    def __init__(self, message: str, field: str = "$", kind: str = "validation"):
        super().__init__(message)
        self.field = field
        self.kind = kind


_ALIAS_ERROR_KINDS = {"UnknownAlias": "unknown_alias", "AliasKindMismatch": "alias_kind",
                      "AliasFromOtherHunt": "other_hunt_alias"}


def _reason_of(exc: Exception, field: str = "$") -> str:
    if isinstance(exc, Refusal):
        return reason(exc.field, exc.kind)
    if isinstance(exc, AliasError):
        return reason(field, _ALIAS_ERROR_KINDS.get(type(exc).__name__, "alias"))
    return reason("$", "cap" if "limit reached" in str(exc) else "validation")


def _refused(message: str, *, code: str = "validation", why: str | None = None) -> dict:
    result = _result("refused", data={"error": {"code": code, "message": message,
                                                "reasons": [why or reason("$", code)]}})
    result["errors"] = [message]
    return result


@lru_cache(maxsize=1)
def _technique_index() -> dict[str, tuple[object, object]]:
    enterprise = load_attack_bundle()
    ics = load_attack_bundle(ICS_ATTACK_BUNDLE, expected_sha256=ICS_PINNED_JSON_SHA256)
    return {item.id: (item, enterprise) for item in enterprise.techniques} | {
        item.id: (item, ics) for item in ics.techniques
    }


_ALIAS_VALUE = re.compile(r"^[FIENLHAQ][1-9][0-9]*$")
# These are producer-owned paths, never arbitrary recursively discovered key names.
_FINDING_PATHS = ("alias", "evidence.*", "entities.*.alias", "raw_records.*")
_INCIDENT_PATHS = ("alias", "members.*", "links.*.alias", "links.*.anchor", "links.*.targets.*")
_PIVOT_PATHS = ("result.evidence.*", "result.candidates.*", "result.entities.*.alias",
                "result.event_summaries.*.alias")
_TOOL_ALIAS_PATHS = {
    "list_findings": tuple("findings.*." + p for p in _FINDING_PATHS),
    "get_finding": tuple("finding." + p for p in _FINDING_PATHS),
    "get_evidence": ("evidence.*.alias", "evidence.*.cited_by_findings.*"),
    "list_incidents": ("incidents.*.alias",),
    "get_incident": tuple("incident." + p for p in _INCIDENT_PATHS),
    "entity_profile": ("entity.alias", "entity.events.*.alias"),
    "entity_timeline": _PIVOT_PATHS, "auth_activity": _PIVOT_PATHS,
    "process_tree": _PIVOT_PATHS, "ids_alerts": _PIVOT_PATHS, "follow_link": _PIVOT_PATHS,
    "search_events": _PIVOT_PATHS + ("result.raw_evidence.*.alias",),
    "query_source": _PIVOT_PATHS + ("result.raw_evidence.*.alias",),
    "read_session": _PIVOT_PATHS,
    "open_hypothesis": ("hypothesis",), "update_hypothesis": ("hypothesis",),
    "propose_finding": ("finding", "duplicate"), "propose_link": ("link",),
}
_ARGUMENT_ALIAS_PATHS = {
    "list_findings": ("entity",), "get_finding": ("finding",), "get_evidence": ("evidence.*",),
    "get_incident": ("incident",), "entity_profile": ("entity",),
    "entity_timeline": ("anchor", "entity"), "auth_activity": ("anchor", "entity"),
    "process_tree": ("anchor", "process"), "ids_alerts": ("anchor", "entity"),
    "follow_link": ("anchor",), "search_events": ("anchor",), "query_source": ("anchor",),
    "read_session": ("anchor", "session"),
    "open_hypothesis": ("entities.*", "supporting.*"),
    "update_hypothesis": ("hypothesis", "add_support.*", "add_contradiction.*"),
    "propose_finding": ("cites.*", "hypothesis"), "propose_link": ("from", "to", "cites.*"),
    "add_note": ("target", "cites.*"), "request_rule": ("cites.*",),
}


def _path_aliases(value: object, paths: tuple[str, ...]) -> set[str]:
    def at(item, keys):
        if not keys:
            if isinstance(item, str) and _ALIAS_VALUE.fullmatch(item):
                yield item
        elif keys[0] == "*" and isinstance(item, (list, tuple)):
            for child in item:
                yield from at(child, keys[1:])
        elif isinstance(item, dict) and keys[0] in item:
            yield from at(item[keys[0]], keys[1:])
    return {alias for path in paths for alias in at(value, path.split("."))}


def typed_alias_arguments(tool_name: str, arguments: object) -> set[str]:
    """Read only the registered tools' alias argument positions, never their prose."""
    return _path_aliases(arguments, _ARGUMENT_ALIAS_PATHS.get(tool_name, ()))


def collect_issued_aliases(value: object, *, source: str = "tool", tool_name: str | None = None) -> set[str]:
    """Collect explicitly typed aliases in a prompt or tool payload shown to a session."""
    if source == "hypothesis":
        # the card's leads (romulus.agent.clusters.hypothesis_leads) name its clusters and their findings no
        # hypothesis cites yet: controller-built from stored state, never telemetry or model text
        return _path_aliases(value, ("alias", "entities.*", "cites.*.alias", "leads.clusters.*.incident",
                                     "leads.not_yet_cited.*.alias"))
    if source == "dossier":
        paths = ("findings.*.alias", "entities.*.alias", "expansion.unfinished_anchors.*.anchor",
                 "expansion.link_tiers_not_reached.*.anchor", "expansion.partial_links.*.alias",
                 "expansion.partial_links.*.anchor") + tuple("incidents.*." + p for p in _INCIDENT_PATHS)
        return _path_aliases(value, paths)
    if source != "tool":
        raise ValueError(f"unknown alias source {source}")
    # Direct scalar/root inputs are an explicit controller/test issuance interface.
    if isinstance(value, str):
        return {value} if _ALIAS_VALUE.fullmatch(value) else set()
    if isinstance(value, (list, tuple)):
        return {alias for alias in value if isinstance(alias, str) and _ALIAS_VALUE.fullmatch(alias)}
    if not isinstance(value, dict):
        return set()
    data = value.get("data", value)
    if tool_name is not None:
        return _path_aliases(data, _TOOL_ALIAS_PATHS.get(tool_name, ()))
    paths = tuple(p for values in _TOOL_ALIAS_PATHS.values() for p in values)
    return _path_aliases(data, paths + ("finding", "evidence", "entity", "hypothesis", "link", "duplicate"))


class AgentAdmission:
    """A session-scoped admission boundary; rejected actions have no persistence side effects."""

    def __init__(self, settings, repo, hunt_id: str, session_id: str, *, hypothesis_id: str | None = None,
                 owner_token: str | None = None, purpose: str = "investigate",
                 issued_aliases: set[str] | None = None):
        self.settings = settings
        self.repo = repo
        self.hunt_id = hunt_id
        self.session_id = session_id
        self.hypothesis_id = hypothesis_id
        self.owner_token = owner_token
        self.purpose = purpose
        self.issued_aliases = set(issued_aliases or ())
        self.aliases = AliasBook(repo, hunt_id, owner_token=owner_token)
        self.limits_hit: set[str] = set()

    def register(self, toolbox: Toolbox) -> None:
        tools = (
            ("open_hypothesis", "Open a typed, cited investigation hypothesis.", OpenHypothesisArgs,
             self.open_hypothesis),
            ("update_hypothesis", "Update a hypothesis with cited support or contradiction.", UpdateHypothesisArgs,
             self.update_hypothesis),
            ("propose_finding", "Propose one cited AI finding for review; it cannot alter deterministic findings.",
             ProposeFindingArgs, self.propose_finding),
            ("propose_link", "Propose a non-joining relationship hypothesis between findings or entities.",
             ProposeLinkArgs, self.propose_link),
            ("add_note", "Attach a bounded, cited AI note to a hunt object.", AddNoteArgs, self.add_note),
            ("request_rule", "Describe a detection pattern for analyst review.", RequestRuleArgs, self.request_rule),
            ("finish_session", "Finish this session with a concise summary.", FinishSessionArgs, self.finish_session),
        )
        for name, description, model, handler in tools:
            if self.purpose == "orient" and name not in {"open_hypothesis", "finish_session"}:
                continue
            toolbox.registry[name] = RegisteredTool(name, description, model, handler, strict=True)

    def _check_techniques(self, ids: list[str]) -> list[str]:
        index = _technique_index()
        accepted = []
        for attack_id in ids:
            entry = index.get(attack_id)
            if entry is None:
                raise Refusal(f"unknown ATT&CK technique {attack_id}", "techniques[]", "unknown_technique")
            technique, knowledge = entry
            if technique.revoked or technique.deprecated:
                replacement = knowledge.replacement(attack_id)
                suffix = f"; use replacement {replacement}" if replacement else ""
                raise Refusal(f"ATT&CK technique {attack_id} is revoked or deprecated{suffix}", "techniques[]",
                              "revoked_technique")
            accepted.append(attack_id)
        return list(dict.fromkeys(accepted))

    def _typed_support(self, kind: str, target: str) -> bool:
        """Whether a resolved supporting cite is typed evidence a technique may rest on: a typed event (E), an
        expansion link (L), or a finding (F) that is deterministic or, if the agent proposed it, cites typed events.
        An agent finding resting on raw records only (a mention claim) is not."""
        if kind not in TYPED_CITE_ALIASES:
            return False
        if kind != "F":
            return True
        row = self.repo.candidate(target)
        if row is None:
            return False
        return row.get("provenance", "deterministic") == "deterministic" or bool(row.get("event_ids"))

    def _resolve_many(self, aliases: list[str], kinds: set[str], field: str = "$") -> list[tuple[str, str]]:
        """`field` is the argument the aliases came from, which a refusal is recorded by."""
        resolved = []
        for alias in aliases:
            if alias not in self.issued_aliases:
                raise Refusal(f"alias {alias!r} was not issued to this session", field, "alias_not_issued")
            row = self.repo.agent_alias(self.hunt_id, alias)
            if row is None:
                raise Refusal(f"unknown alias {alias!r} in this hunt", field, "unknown_alias")
            if row["kind"] not in kinds:
                raise Refusal(f"alias {alias!r} has kind {row['kind']}; expected {', '.join(sorted(kinds))}", field,
                              "alias_kind")
            try:
                resolved.append((row["kind"], self.aliases.resolve(alias, {row["kind"]})))
            except AliasError as exc:
                raise Refusal(str(exc), field, _ALIAS_ERROR_KINDS.get(type(exc).__name__, "alias")) from None
        return resolved

    def issue_aliases(self, value: object, *, source: str = "tool", tool_name: str | None = None) -> None:
        """Issue only aliases in trusted producer fields shown to this model session."""
        for alias in collect_issued_aliases(value, source=source, tool_name=tool_name):
            if self.repo.agent_alias(self.hunt_id, alias) is not None:
                self.issued_aliases.add(alias)

    def _count(self, table: str) -> int:
        return self.repo.agent_cap_count(self.hunt_id, table)

    def _hypothesis_id(self, alias: str | None) -> str | None:
        if alias is None:
            return self.hypothesis_id
        if alias not in self.issued_aliases:
            raise Refusal(f"alias {alias!r} was not issued to this session", "hypothesis", "alias_not_issued")
        try:
            return self.aliases.resolve(alias, {"H"})
        except AliasError as exc:
            raise Refusal(str(exc), "hypothesis", _ALIAS_ERROR_KINDS.get(type(exc).__name__, "alias")) from None

    def _event_cites(self, aliases: list[str]) -> tuple[list[str], list[dict], list[dict]]:
        """The cited typed events (ids and rows) and raw records (rows), each retained by this hunt."""
        resolved = self._resolve_many(aliases, {"E", "Q"}, "cites[]")
        ids = list(dict.fromkeys(target for kind, target in resolved if kind == "E"))
        raw_ids = list(dict.fromkeys(target for kind, target in resolved if kind == "Q"))
        rows = self.repo.citation_events(self.hunt_id, ids) if ids else []
        by_id = {row["event"]["id"]: row for row in rows}
        if len(by_id) != len(ids):
            raise Refusal("one or more evidence aliases are not retained by this hunt", "cites[]", "not_retained")
        raws = self.repo.agent_raw_records(self.hunt_id, raw_ids) if raw_ids else []
        if len(raws) != len(raw_ids):
            raise Refusal("one or more raw record aliases are not retained by this hunt", "cites[]", "not_retained")
        return ids, [by_id[item] for item in ids], raws

    def _raw_suspicious(self, raw_ids: list[str]) -> bool:
        """Whether any cited raw record carries instruction-shaped text (flagged when it was kept)."""
        return any(row["suspicious_content"] for row in self.repo.agent_raw_records(self.hunt_id, raw_ids))

    def _save_note(self, target_kind: str, target_id: str, text: str, cites: list[str], suspicious: bool) -> str:
        if self._count("agent_note") >= self.settings.agent_max_notes:
            self.limits_hit.add("cap:notes")
            raise Refusal("agent note limit reached", "$", "cap")
        note_id = _id("an")
        row = {
            "id": note_id, "hunt_id": self.hunt_id, "session_id": self.session_id,
            "target_kind": target_kind, "target_id": target_id, "text": text,
            "cites": cites, "suspicious_content": bool(suspicious), "created_at": utcnow(),
        }
        try:
            if target_kind == "hypothesis":
                self.repo.save_agent_hypothesis_note(row, {
                    "id": _id("he"), "hunt_id": self.hunt_id, "hypothesis_id": target_id,
                    "session_id": self.session_id, "kind": "note",
                    "payload": {"note": text, "cites": cites}, "created_at": utcnow(),
                }, max_count=self.settings.agent_max_notes, owner_token=self.owner_token)
            else:
                self.repo.save_agent_output("agent_note", row, max_count=self.settings.agent_max_notes,
                                            owner_token=self.owner_token)
        except ValueError as exc:
            if "agent note limit reached" in str(exc):
                self.limits_hit.add("cap:notes")
            raise
        return note_id

    def open_hypothesis(self, args: OpenHypothesisArgs) -> dict:
        try:
            if self._count("agent_hypothesis") >= self.settings.agent_max_hypotheses:
                self.limits_hit.add("cap:hypotheses")
                return _refused("hypothesis limit reached; update an existing one", code="cap")
            if self.purpose == "orient":
                opened_here = sum(row.get("created_session_id") == self.session_id
                                  for row in self.repo.agent_hypotheses(self.hunt_id))
                if opened_here >= self.settings.agent_max_initial_hypotheses:
                    self.limits_hit.add("cap:initial_hypotheses")
                    return _refused("initial hypothesis limit reached", code="cap")
            techniques = self._check_techniques(args.techniques)
            entities = self._resolve_many(args.entities, {"N"}, "entities[]")
            supporting = self._resolve_many(args.supporting, {"F", "E", "L", "A", "Q"}, "supporting[]")
            # an ATT&CK technique on a hypothesis rests on typed evidence: a finding, a typed event or an expansion
            # link. A mention-led hypothesis (no cite, or raw records and agent links only) names none, so text a
            # record contains can never put a technique on the hunt's hypotheses
            if techniques and not any(self._typed_support(kind, target) for kind, target in supporting):
                raise Refusal("techniques need at least one typed supporting citation (a finding F, evidence E or "
                              "link L); open the hypothesis without techniques, or cite typed evidence",
                              "techniques", "needs_typed_citation")
            text_changes: list[dict] = []
            written = args.statement.strip()
            statement = checked_text(args, "statement", text_changes, fit=True)
            # A hypothesis is the same one when the model wrote the same statement, or sends a stored statement
            # back; two statements that only read the same once checked stay two.
            written_digest = digest(written.casefold()) if statement != written else None
            support_key = {(kind, target) for kind, target in supporting}
            for existing in self.repo.agent_hypotheses(self.hunt_id):
                stored = existing["statement"].strip().casefold()
                if stored != written.casefold() and not (
                        written_digest and stored == statement.casefold()
                        and self._statement_digest(existing["id"]) == written_digest):
                    continue
                existing_support = {(row["target_kind"], row["target_id"])
                                    for row in self.repo.agent_hypothesis_cites(hypothesis_id=existing["id"])
                                    if row["role"] == "support"}
                mapped_support = {(_CITE_KINDS[kind], target) for kind, target in support_key}
                if mapped_support <= existing_support:
                    alias = self.aliases.alias_for("H", existing["id"])
                    return _ok(_with_changes({"hypothesis": alias, "status": existing["status"],
                                              "duplicate": True}, text_changes))
            now = utcnow()
            hypothesis_id = _id("hyp")
            row = {
                "id": hypothesis_id, "hunt_id": self.hunt_id, "statement": statement,
                "techniques": techniques, "entity_ids": list(dict.fromkeys(value for _, value in entities)),
                "status": "open", "confidence": "low", "questions": [q.strip() for q in args.questions],
                "created_session_id": self.session_id, "sessions_run": 0, "created_at": now, "updated_at": now,
            }
            event = {"id": _id("he"), "hunt_id": self.hunt_id, "hypothesis_id": hypothesis_id,
                     "session_id": self.session_id, "kind": "opened",
                     # the cites it was opened with: the clusters it explains are fixed by them
                     # (romulus.agent.clusters.explanations), whatever it cites later
                     "payload": {"by": "agent", "statement": row["statement"], "techniques": techniques,
                                 "entity_ids": row["entity_ids"], "questions": row["questions"],
                                 "supporting": [{"kind": _CITE_KINDS[kind], "id": value}
                                                for kind, value in supporting],
                                 # what the model wrote, when the stored statement differs from it
                                 **({"statement_digest": written_digest} if written_digest else {})},
                     "created_at": now}
            cites = [{"hunt_id": self.hunt_id, "hypothesis_id": hypothesis_id, "role": "support",
                      "target_kind": _CITE_KINDS[kind], "target_id": value} for kind, value in supporting]
            self.repo.create_agent_hypothesis(row, event, cites,
                                              max_count=self.settings.agent_max_hypotheses,
                                              owner_token=self.owner_token)
            alias = self.aliases.alias_for("H", hypothesis_id)
            return _ok(_with_changes({"hypothesis": alias, "status": "open"}, text_changes))
        except (ValueError, AliasError) as exc:
            if "hypothesis limit reached" in str(exc):
                self.limits_hit.add("cap:hypotheses")
            return _refused(str(exc), why=_reason_of(exc))

    def _statement_digest(self, hypothesis_id: str) -> str | None:
        """The digest of the statement a hypothesis was opened with, kept when the wording check changed it."""
        for event in self.repo.agent_hypothesis_events(hypothesis_id):
            if event["kind"] == "opened":
                return (event.get("payload") or {}).get("statement_digest")
        return None

    def create_controller_hypothesis(self, statement: str, *, finding_id: str, alias: str) -> str:
        now = utcnow()
        hypothesis_id = _id("hyp")
        row = {"id": hypothesis_id, "hunt_id": self.hunt_id, "statement": statement[:600],
               "techniques": [], "entity_ids": [], "status": "open", "confidence": "low", "questions": [],
               "created_session_id": self.session_id, "sessions_run": 0, "created_at": now, "updated_at": now}
        event = {"id": _id("he"), "hunt_id": self.hunt_id, "hypothesis_id": hypothesis_id,
                 "session_id": self.session_id, "kind": "opened",
                 "payload": {"by": "controller", "finding_id": finding_id}, "created_at": now}
        cite = {"hunt_id": self.hunt_id, "hypothesis_id": hypothesis_id, "role": "support",
                "target_kind": "finding", "target_id": finding_id}
        try:
            self.repo.create_agent_hypothesis(row, event, [cite], max_count=self.settings.agent_max_hypotheses,
                                              owner_token=self.owner_token)
        except ValueError:
            self.limits_hit.add("cap:hypotheses")
            raise
        return self.aliases.alias_for("H", hypothesis_id)

    def update_hypothesis(self, args: UpdateHypothesisArgs) -> dict:
        try:
            if not args.note.strip():
                raise Refusal("note must contain non-whitespace text", "note", "blank")
            hypothesis_id = self._hypothesis_id(args.hypothesis)
            current = self.repo.agent_hypothesis(self.hunt_id, hypothesis_id)
            if current is None:
                raise Refusal("hypothesis is not in this hunt", "hypothesis", "unknown_hypothesis")
            support = self._resolve_many(args.add_support, {"F", "E", "L", "A", "Q"}, "add_support[]")
            contradiction = self._resolve_many(args.add_contradiction, {"F", "E", "L", "A", "Q"},
                                               "add_contradiction[]")
            existing = self.repo.agent_hypothesis_cites(hypothesis_id=hypothesis_id)
            status = args.status or current["status"]
            # A raw record shows only that a record with its text exists: it may be attached to any hypothesis, but
            # a decision (supported, refuted) rests on at least one typed cite, never on raw text alone, which
            # telemetry could word to steer it.
            for role, added, wanted, code in (("support", support, "supported", "needs_support_citation"),
                                              ("contradiction", contradiction, "refuted",
                                               "needs_contradiction_citation")):
                if status != wanted:
                    continue
                cites_after = [row["target_kind"] for row in existing if row["role"] == role]
                cites_after += [_CITE_KINDS[kind] for kind, _target in added]
                if not cites_after:
                    raise Refusal(f"{wanted} requires at least one {role} citation", "status", code)
                if all(kind == "raw_record" for kind in cites_after):
                    raise Refusal(f"{wanted} requires at least one {role} citation that is not a raw record: raw "
                                  "records (Q...) show only that records with this text exist, so they cannot "
                                  f"decide a hypothesis on their own; cite a finding (F...), evidence (E...), an "
                                  "expansion link (L...) or an agent link (A...)", "status", code)
            text_changes: list[dict] = []
            changes = {"updated_at": utcnow()}
            payload = {"note": checked_text(args, "note", text_changes)}
            if args.status is not None:
                changes["status"] = status
                payload["status"] = status
            if args.confidence is not None:
                changes["confidence"] = args.confidence
                payload["confidence"] = args.confidence
            if args.questions is not None:
                questions = [item.strip() for item in args.questions]
                changes["questions"] = questions
                payload["questions"] = questions
            new_cites = []
            for role, values in (("support", support), ("contradiction", contradiction)):
                for kind, target_id in values:
                    new_cites.append({"hunt_id": self.hunt_id, "hypothesis_id": hypothesis_id, "role": role,
                                      "target_kind": _CITE_KINDS[kind], "target_id": target_id})
            if support:
                payload["add_support"] = [{"kind": _CITE_KINDS[kind], "id": target} for kind, target in support]
            if contradiction:
                payload["add_contradiction"] = [{"kind": _CITE_KINDS[kind], "id": target}
                                                for kind, target in contradiction]
            if support and not contradiction:
                kind = "support_added"
            elif contradiction and not support:
                kind = "contradiction_added"
            else:
                kind = "updated"
            event = {"id": _id("he"), "hunt_id": self.hunt_id, "hypothesis_id": hypothesis_id,
                     "session_id": self.session_id, "kind": kind, "payload": payload, "created_at": utcnow()}
            self.repo.update_agent_hypothesis(hypothesis_id, self.hunt_id, changes, event, new_cites,
                                              owner_token=self.owner_token)
            return _ok(_with_changes({"hypothesis": args.hypothesis, "status": status,
                                      "added_support": len(support),
                                      "added_contradiction": len(contradiction)}, text_changes))
        except (ValueError, AliasError) as exc:
            return _refused(str(exc), why=_reason_of(exc))

    def propose_finding(self, args: ProposeFindingArgs) -> dict:
        try:
            if args.lane == "context":
                raise Refusal("agent findings cannot be context", "lane", "context_refused")
            if self._count("agent_finding") >= self.settings.agent_max_findings:
                self.limits_hit.add("cap:findings")
                raise Refusal("agent finding limit reached", "$", "cap")
            evidence_ids, rows, raws = self._event_cites(args.cites)
            raw_ids = [row["id"] for row in raws]
            events = [TypedEvent.model_validate(row["event"]) for row in rows]
            # A raw record has no typed fields: it shows that a record with its text exists, so it supports only a
            # mention claim. An action claim needs a cited typed event of a family that can show it.
            if not events and args.claim_kind != "mention":
                raise Refusal(f"raw records (Q...) support only a mention claim, not a {args.claim_kind} claim: no "
                              "typed fields were extracted from them and no detection rule ran on them; cite typed "
                              "evidence (E...) for an action, or propose a mention", "claim_kind",
                              "unsupported_by_cites")
            if events and not any(supports_claim_kind(event.family, args.claim_kind) for event in events):
                raise Refusal(f"cited event families do not support a {args.claim_kind} claim", "claim_kind",
                              "unsupported_by_cites")
            if not events and args.techniques:
                # an ATT&CK technique names a behavior; raw text shows none, so a mention on it maps to no technique
                raise Refusal("a finding citing only raw records (Q...) takes no ATT&CK techniques: raw records show "
                              "that records with this text exist, not a behavior; omit techniques, or cite typed "
                              "evidence (E...) that shows the behavior", "techniques[]", "unsupported_by_cites")
            techniques = self._check_techniques(args.techniques)
            hypothesis_id = self._hypothesis_id(args.hypothesis)
            # The wording is checked before anything is stored, so a proposal recorded as a note on an existing
            # finding is checked too. The checked text is what is stored and shown; the claim as written stays
            # what the finding's identity is derived from, so the check changes no finding's id, and the lane,
            # cites and techniques are untouched.
            text_changes: list[dict] = []
            written = args.claim.strip()
            claim = checked_text(args, "claim", text_changes)
            rationale = checked_text(args, "rationale", text_changes)
            claim_type = {"mention": "mention", "network": "network_observation"}.get(
                args.claim_kind, "observed_action")
            citations = set(evidence_ids)
            def same_claim_kind(candidate: dict) -> bool:
                stored_kind = (candidate.get("gate_results") or {}).get("_agent_claim_kind")
                if stored_kind:
                    return stored_kind == args.claim_kind
                if candidate.get("claim_type") != claim_type:
                    return False
                candidate_rows = self.repo.citation_events(self.hunt_id, candidate.get("event_ids") or [])
                candidate_families = {row["event"].get("family") for row in candidate_rows}
                return any(supports_claim_kind(family, args.claim_kind) for family in candidate_families)

            requested_lane = args.lane
            lane = "high" if requested_lane == "urgent" else requested_lane
            validation_notes = ["agent findings are capped at high"] if requested_lane == "urgent" else []
            if args.claim_kind == "mention" and lane in {"urgent", "high"}:
                lane = "lead"
                validation_notes.append("mention claims are capped at lead")
            if raw_ids:
                validation_notes.append(RAW_ALSO_NOTE if events else RAW_ONLY_NOTE)
            validation_notes.extend(absence_notes(text_changes))
            ranks = {"urgent": 3, "high": 2, "lead": 1}
            eligible_lanes = [value for value, rank in ranks.items() if rank >= ranks[lane]]
            duplicate = None
            # Keep only one bounded batch alive, including when all candidates overlap one cite.
            for batch in self.repo.candidate_duplicate_batches(self.hunt_id, evidence_ids, eligible_lanes):
                duplicate = next((candidate for candidate in batch
                                  if citations <= set(candidate.get("event_ids") or [])
                                  and same_claim_kind(candidate)), None)
                if duplicate is not None:
                    break
                del batch  # Release this batch before the generator fetches another one.
            if duplicate is not None:
                target_alias = self.aliases.alias_for("F", duplicate["id"])
                text = f"Agent proposal: {claim}"
                if rationale:
                    text += f" Rationale: {rationale}"
                note_cites = ([{"kind": "E", "id": item} for item in evidence_ids]
                              + [{"kind": "Q", "id": item} for item in raw_ids])
                suspicious = (any(injection_flags({"event": row["event"]}) for row in rows)
                              or any(row["suspicious_content"] for row in raws))
                note_id = self._save_note("finding", duplicate["id"], truncated_text(text, 1000, "note"),
                                         note_cites, suspicious)
                return _ok(_with_changes({"duplicate": target_alias, "lane": duplicate["lane"], "note_id": note_id,
                                          "message": "proposal recorded as a note on the existing finding"},
                                         text_changes))
            # entities and times come from typed fields only; a raw record never adds an entity, and its source time
            # dates only a finding that cites no typed event
            entity_values = sorted({entity for event in events for entity in event.entities()})
            timestamps = ([_aware(event.ts) for event in events] if events
                          else [_aware(row["ts"]) for row in raws if row["ts"] is not None])
            identity = {"hunt_id": self.hunt_id, "evidence": sorted(citations), "claim": written,
                        "kind": args.claim_kind}
            group = {"evidence": sorted(citations), "kind": args.claim_kind}
            if raw_ids:
                # only a proposal citing raw records names them, so every other finding keeps its id
                identity["raw_records"] = group["raw_records"] = sorted(raw_ids)
            candidate_id = "agent-" + digest(identity)[:20]
            if written.startswith(ABSENCE_LABEL):
                # a stored text sent back (it carries the label): the finding it came from, with
                # the same cites and kind, is the same finding, whatever the model first wrote
                resent = next((row for row in self.repo.candidates(self.hunt_id, provenance="agent")
                               if row["group_key"] == digest(group) and row["claim"] == claim), None)
                if resent is not None:
                    return self._recorded(resent, text_changes, lane)
            gates = {"_attack": techniques, "_agent_claim_kind": args.claim_kind, "_agent_rationale": rationale,
                     "_notes": validation_notes}
            if raw_ids:
                gates[RAW_GATE] = raw_ids
            candidate = {
                "id": candidate_id, "hunt_id": self.hunt_id, "rule_id": "agent.finding", "rule_version": "1",
                "claim": claim, "claim_type": claim_type, "event_ids": evidence_ids,
                "context_event_ids": [], "predicate_fields": [], "entities": [list(item) for item in entity_values],
                "ts": min(timestamps) if timestamps else None, "severity": "high" if lane == "high" else "medium",
                "confidence": "low", "lane": lane, "priority": 1.0 if lane == "high" else 0.25,
                "priority_reasons": ["AI-generated proposal; analyst confirmation required"],
                "gate_results": gates,
                "benign_alternatives": [], "next_checks": [],
                "group_key": digest(group),
                "source_case_id": None, "source_anchor_id": None, "source_link_id": None,
                "provenance": "agent", "agent_hypothesis_id": hypothesis_id,
            }
            if not self.repo.save_candidate(candidate, max_agent_findings=self.settings.agent_max_findings,
                                            owner_token=self.owner_token):
                # the same claim on the same cites is already a finding: nothing was written, so the result
                # reports the stored finding, never the lane this proposal asked for
                return self._recorded(self.repo.candidate(candidate_id), text_changes, lane)
            finding_alias = self.aliases.alias_for("F", candidate_id)
            return _ok(_with_changes({"finding": finding_alias, "lane": lane, "claim_type": claim_type,
                                      "validation_notes": validation_notes, "rationale": rationale},
                                     text_changes))
        except (ValueError, AliasError) as exc:
            if "agent finding limit reached" in str(exc):
                self.limits_hit.add("cap:findings")
            return _refused(str(exc), code="cap" if "limit reached" in str(exc) else "validation",
                            why=_reason_of(exc))

    def _recorded(self, stored: dict, text_changes: list[dict], lane: str) -> dict:
        """The result for a proposal that is already a finding: the stored finding as it is, lane included. An
        agent finding is never revised once stored, so a lane asked for that differs from the stored one is said
        to be not applied."""
        gates = stored.get("gate_results") or {}
        message = "this finding is already recorded; its stored lane and text are unchanged"
        if lane != stored["lane"]:
            message += (f"; the lane asked for ({lane}) was not applied: a stored AI finding's lane is not changed "
                        "by proposing it again")
        return _ok(_with_changes({
            "finding": self.aliases.alias_for("F", stored["id"]), "lane": stored["lane"],
            "claim_type": stored["claim_type"], "validation_notes": list(gates.get("_notes") or []),
            "rationale": gates.get("_agent_rationale", ""), "already_recorded": True, "message": message,
        }, text_changes))

    def propose_link(self, args: ProposeLinkArgs) -> dict:
        try:
            if self._count("agent_link") >= self.settings.agent_max_links:
                self.limits_hit.add("cap:links")
                raise Refusal("agent link limit reached", "$", "cap")
            source_kind, source_id = self._resolve_many([args.from_], {"F", "N"}, "from")[0]
            target_kind, target_id = self._resolve_many([args.to], {"F", "N"}, "to")[0]
            cites = self._resolve_many(args.cites, {"E", "F", "L", "Q"}, "cites[]")
            text_changes: list[dict] = []
            rationale = checked_text(args, "rationale", text_changes)
            hypothesis_id = self.hypothesis_id
            link_id = _id("alink")
            self.repo.save_agent_output("agent_link", {
                "id": link_id, "hunt_id": self.hunt_id, "session_id": self.session_id,
                "hypothesis_id": hypothesis_id, "from_kind": "finding" if source_kind == "F" else "entity",
                "from_id": source_id, "to_kind": "finding" if target_kind == "F" else "entity",
                "to_id": target_id, "relation": args.relation,
                "cites": [{"kind": kind, "id": target} for kind, target in cites],
                "rationale": rationale, "created_at": utcnow(),
            }, max_count=self.settings.agent_max_links, owner_token=self.owner_token)
            alias = self.aliases.alias_for("A", link_id)
            return _ok(_with_changes({"link": alias, "relation": args.relation, "incident_role": "hypothesis"},
                                     text_changes))
        except (ValueError, AliasError) as exc:
            if "agent link limit reached" in str(exc):
                self.limits_hit.add("cap:links")
            return _refused(str(exc), code="cap" if "limit reached" in str(exc) else "validation",
                            why=_reason_of(exc))

    def add_note(self, args: AddNoteArgs) -> dict:
        try:
            target_kind, target_id = self._resolve_many([args.target], {"F", "I", "N", "H", "A"}, "target")[0]
            resolved_cites = self._resolve_many(args.cites, {"E", "F", "L", "A", "H", "Q"}, "cites[]")
            citations = [{"kind": kind, "id": target} for kind, target in resolved_cites]
            evidence_ids = [target for kind, target in resolved_cites if kind == "E"]
            raw_ids = [target for kind, target in resolved_cites if kind == "Q"]
            finding_ids = [target for kind, target in resolved_cites if kind == "F"]
            for finding in self.repo.candidates_by_ids(self.hunt_id, finding_ids):
                evidence_ids.extend(finding.get("event_ids") or [])
                raw_ids.extend((finding.get("gate_results") or {}).get(RAW_GATE) or [])
            evidence_ids = list(dict.fromkeys(evidence_ids))
            evidence_rows = self.repo.citation_events(self.hunt_id, evidence_ids) if evidence_ids else []
            suspicious = (any(injection_flags({"event": row["event"]}) for row in evidence_rows)
                          or (bool(raw_ids) and self._raw_suspicious(list(dict.fromkeys(raw_ids)))))
            text_changes: list[dict] = []
            note_id = self._save_note({"F": "finding", "I": "incident", "N": "entity", "H": "hypothesis",
                                       "A": "agent_link"}[target_kind], target_id,
                                      checked_text(args, "text", text_changes), citations, suspicious)
            return _ok(_with_changes({"note_id": note_id, "suspicious_content": suspicious}, text_changes))
        except (ValueError, AliasError) as exc:
            return _refused(str(exc), code="cap" if "limit reached" in str(exc) else "validation",
                            why=_reason_of(exc))

    def request_rule(self, args: RequestRuleArgs) -> dict:
        try:
            if self._count("agent_rule_request") >= 50:
                self.limits_hit.add("cap:rule_requests")
                raise Refusal("agent rule request limit reached", "$", "cap")
            resolved = self._resolve_many(args.cites, {"E", "F", "Q"}, "cites[]")
            row = {"id": _id("arr"), "hunt_id": self.hunt_id, "session_id": self.session_id,
                   "hypothesis_id": self.hypothesis_id, "pattern_description": args.pattern_description.strip(),
                   "cites": [{"kind": kind, "id": target} for kind, target in resolved], "created_at": utcnow()}
            self.repo.save_agent_output("agent_rule_request", row, max_count=50, owner_token=self.owner_token)
            return _ok({"request_id": row["id"], "status": "analyst review requested"})
        except (ValueError, AliasError) as exc:
            if "agent rule request limit reached" in str(exc):
                self.limits_hit.add("cap:rule_requests")
            return _refused(str(exc), code="cap" if "limit reached" in str(exc) else "validation",
                            why=_reason_of(exc))

    @staticmethod
    def finish_session(args: FinishSessionArgs) -> dict:
        text_changes: list[dict] = []
        summary = checked_text(args, "summary", text_changes, fit=True)
        return _ok(_with_changes({"finished": True, "summary": summary}, text_changes))
