"""Playbook contract: required typed fields, claim wording, evaluation, coverage semantics."""
from __future__ import annotations

import hashlib
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, ClassVar, Literal

from romulus.detect.bounded import Limit
from romulus.evidence.typed import Outcome, TypedEvent, event_os_family

SEVERITIES = ("critical", "high", "medium", "low", "info")
LANES = ("urgent", "high", "lead", "context")
CLAIM_TYPES = ("observed_action", "script_content", "network_observation", "aggregate_observation", "anomaly",
               "correlated_observation", "mention")


@dataclass
class PredicateField:
    field: str
    value: object
    origin: str


@dataclass
class Match:
    playbook_id: str
    claim: str                       # exact, restrained wording supported by the cited fields
    claim_type: str
    events: list[TypedEvent]
    predicate: list[PredicateField]
    ts: datetime | None
    severity: str
    proposed_lane: str
    confidence: str                  # high | medium | low
    entities: list[tuple[str, str, str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    group_key: str = ""              # stable dedupe identity for aggregates
    # Raw copies (target/native id -> source) of cited records a rule kept in its own store rather than the sweep's
    # event stage; saved with the evidence like the stage's.
    raw_copies: dict[str, dict] = field(default_factory=dict)
    # Ids of cited records that only support what the claim states (the records bounding a stated span, the record a
    # named value comes from, an exec ancestor a lineage names) rather than being what the finding is about. Expansion
    # starts from the finding's other records only, so citing more never widens what it reaches.
    context_ids: set[str] = field(default_factory=set)
    # Non-empty when this match is the corrected decision for a finding the same rule already published under the
    # same identity (a later record changed the answer, or a merged finding's final tally): the publication revises
    # that candidate in place, and this is the stated reason. Empty for every ordinary match.
    revision_reason: str = ""
    # A computed positive whose optional source citations could not be retained/retrieved.
    citation_unavailable: bool = False
    # Burst aggregates replace bounded first/latest witnesses rather than accumulating history.
    bounded_revision: bool = False
    # Streamed host membership, persisted separately from the bounded candidate JSON.
    fleet_hosts: Iterable[tuple[str, str]] = ()
    fleet_host_count: int = 0
    fleet_hosts_complete: bool = False
    # What the streamed members are: "host" (the hunt's hosts, by name, that a fleet-grouped finding stands for),
    # "external_address" (outside addresses grouped under one finding) or "internal_address" (internal addresses
    # grouped under one finding). External members are never hosts: ranking stages them as `ip` entities, not as
    # the hunt's host population. Internal members are hosts once named: ranking resolves each through the hunt's
    # address map and stages it as that host, with the finding's tactics.
    fleet_member_kind: str = "host"
    # Native subject identity retained in detection state when the event citation is unavailable.
    identity_key: str = ""
    # Opt-in bounded episode metadata, persisted with the candidate so replay
    # and fresh evaluator instances cannot replace stronger published evidence.
    aggregate_summary: dict[str, int | float] = field(default_factory=dict)
    # Optional validated technique context specific to this finding, rather than every match of its rule.
    attack: tuple[str, ...] = ()
    # True when the rule set its lane from the outcomes of every record it counted (not only those it cites), so the
    # decision policy keeps that lane rather than re-judging the outcome from the cited records.
    outcome_judged: bool = False

    def __post_init__(self) -> None:
        # A positive stays valid on a command line some of whose arguments were lost; the claim says so.
        if any(argv_incomplete(event) for event in self.events) and INCOMPLETE_ARGV_NOTE not in self.claim:
            self.claim = f"{self.claim} {INCOMPLETE_ARGV_NOTE}"


INCOMPLETE_ARGV_NOTE = ("The recorded command line is incomplete (an audit record of it was lost); arguments after "
                        "the gap are unknown.")


def argv_incomplete(event: TypedEvent) -> bool:
    """True when some of the exec's arguments did not arrive (`process.argv` holds only those before the gap)."""
    return event.get("process.argv_complete") is False


@dataclass
class ContextAnchor:
    id: str
    anchor_class: str
    lane: str
    claim: str
    events: list[TypedEvent]
    rule_id: str = ""
    ts: datetime | None = None

    @property
    def identity(self) -> str:
        """A content identity, stable across hunts: the anchor's rule and its records (the id is hunt-scoped)."""
        records = ",".join(sorted(event.id for event in self.events))
        return hashlib.sha256(f"{self.rule_id}|{records}".encode()).hexdigest()[:16]


@dataclass
class ContextLink:
    id: str
    link_type: str
    strength: Literal["observed", "inferred"]
    key: dict[str, Any]
    evidence_events: list[TypedEvent]
    status: str
    reasons: list[str] = field(default_factory=list)
    window_start: datetime | None = None
    window_end: datetime | None = None


def pf(ev: TypedEvent, name: str) -> PredicateField:
    f = ev.fields[name]
    return PredicateField(field=name, value=f.value, origin=f.origin)


class Playbook:
    id: ClassVar[str]
    version: ClassVar[str] = "1"
    title: ClassVar[str]
    families: ClassVar[tuple[str, ...]]
    # Families of `families` the rule reads only as context (process lineage): a partition holding only these is no
    # evaluation of the rule.
    context_families: ClassVar[tuple[str, ...]] = ()
    # Cross-platform by default. OS-specific rules narrow this without relying on dataset or target names.
    os_families: ClassVar[tuple[str, ...]] = ("linux", "windows")
    # An OS-specific rule may narrow the catalog classes needed for a complete Windows negative. Empty means
    # every inventoried class that can produce one of `families`.
    windows_event_classes: ClassVar[tuple[tuple[str, str, int], ...]] = ()
    required_fields: ClassVar[tuple[str, ...]] = ()
    claim_type: ClassVar[str] = "observed_action"
    severity: ClassVar[str] = "medium"
    lane: ClassVar[str] = "lead"
    attack: ClassVar[tuple[str, ...]] = ()
    benign: ClassVar[tuple[str, ...]] = ()
    next_checks: ClassVar[tuple[str, ...]] = ()
    kind: ClassVar[str] = "direct"            # direct | aggregate | context
    anchor_class: ClassVar[str] = "execution"
    # Alternate evidence views of one stable group (such as fragment/joined script blocks) replace their
    # citations in place even when rediscovered through expansion. Empty keeps raw-subject identity semantics.
    evidence_view_field: ClassVar[str] = ""
    # False for rules that read script *text*: text can show intent but can never prove that something
    # did not run, so such rules publish positives only and never write a complete negative.
    assures_negative: ClassVar[bool] = True
    # A positive-only rule carries its own explicit, non-rule-naming reason for assuring no negative (spec
    # §7 catalog detail, §9). The report may also hold a copy; this is the rule's own source of truth.
    positive_only_reason: ClassVar[str] = ""
    # True when the rule's positive predicate only tests for argv tokens being present, so the arguments that
    # arrived before a gap still support it. Otherwise an exec with an incomplete argv is counted as missing a
    # required field and not evaluated: a test for an absent token, or for a last operand, cannot be decided.
    argv_prefix_safe: ClassVar[bool] = False
    # True when the rule skips records, or judges them by another standard, for their direction across the site's
    # boundary. Each such record is counted in `direction_assumed` while the internal-network definition is the
    # default (romulus.detect.netdef.assume_direction), and a cell holding any is never a complete negative.
    direction_dependent: ClassVar[bool] = False

    def __init__(self) -> None:
        self.evaluated = 0
        self.missing_required = 0
        self.os_applicable = 0
        self._events_pre_scoped = False
        self.direction_assumed = 0
        # Records a full state budget kept from evaluation (see romulus.detect.bounded): the sweep makes the
        # partition's coverage partial with the limit named, exactly as for a record missing a required field.
        self.capped = 0
        self.limits: dict[str, Limit] = {}
        self._cov_notes: dict[str, str] = {}       # informational coverage lines, by name (the first text of each)

    def refuse(self, name: str, text: str, records: int = 1) -> None:
        """A state budget is full: `records` record(s) were not evaluated. Coverage becomes partial and says why."""
        self.capped += records
        self.note_limit(name, text, records)

    def note_limit(self, name: str, text: str, records: int = 0) -> None:
        """A state budget was reached. With `records` 0 nothing went unevaluated, but what the rule can state became
        less exact (a count became a lower bound, an older record was released); the window cell is partial."""
        limit = self.limits.get(name)
        if limit is None:
            limit = self.limits[name] = Limit(text)
        limit.records += records
        limit.hits += 1

    def note_coverage(self, name: str, text: str) -> None:
        """Something the rule's window cell should say that does not make it partial: nothing went unevaluated, and
        no stated count or verdict changed."""
        notes = self.__dict__.setdefault("_cov_notes", {})
        notes.setdefault(name, text)

    def coverage_notes(self) -> list[str]:
        """Informational lines for the rule's window cell, set at finalize: what the rule judged out of its scope and
        how much of it there was. Unlike a limit, a note does not make the cell partial."""
        return list(self.__dict__.get("_cov_notes", {}).values())

    def limit_reasons(self) -> list[str]:
        """Every state budget this playbook reached, worded for the coverage ledger."""
        return [self.limits[name].reason() for name in sorted(self.limits)]

    def event_in_os_scope(self, event: TypedEvent) -> bool:
        os_family = event_os_family(event)
        return os_family == "unknown" or os_family in self.os_families

    def scope_partition(self, events: list[TypedEvent]) -> list[TypedEvent]:
        """The records this rule may evaluate in one sweep partition, before required-field checks."""
        return [event for event in events
                if event.family in self.families and self.event_in_os_scope(event)]

    def applicable(self, events: list[TypedEvent]) -> list[TypedEvent]:
        """Events of the right family. Events missing required fields are counted (they make a
        no-match unresolvable for those records) and excluded from evaluation."""
        out = []
        for e in events:
            if e.family not in self.families:
                continue
            if not self._events_pre_scoped:
                if not self.event_in_os_scope(e):
                    continue
                self.os_applicable += 1
            if any(e.get(f) in (None, "", [], {}) for f in self.required_fields):
                self.missing_required += 1
                continue
            if argv_incomplete(e):
                self.missing_required += 1          # never a clean evaluation, even when the prefix is used
                if not self.argv_prefix_safe:
                    continue
            out.append(e)
        self.evaluated += len(out)
        return out

    def consume_partition(self, events: list[TypedEvent]) -> Iterable[Match]:
        """Consume a sweep partition after applying this playbook's OS scope exactly once.

        Direct calls to ``consume`` retain the public playbook behavior used by focused rule tests. The sweep
        uses this wrapper so custom and context ``consume`` implementations receive only in-scope records and
        the common ``applicable`` helper does not repeat the same OS classification.
        """
        return self.consume_scoped_partition(self.scope_partition(events))

    def consume_scoped_partition(self, scoped: list[TypedEvent]) -> Iterable[Match]:
        """Consume an already OS- and family-scoped partition.

        The sweep keeps ``scoped`` so a bounded-state failure can count exactly the records the rule did not
        evaluate; direct callers use :meth:`consume_partition`.
        """
        self.os_applicable += len(scoped)
        if scoped:
            first = min(event.ts for event in scoped)
            self._first_record_time = min(first, getattr(self, "_first_record_time", first))
        self._events_pre_scoped = True
        try:
            matches = self.consume(scoped)
        finally:
            self._events_pre_scoped = False
        if isinstance(matches, (list, tuple)):
            return matches

        def stream():
            self._events_pre_scoped = True
            try:
                yield from matches
            finally:
                self._events_pre_scoped = False
        return stream()

    def consume(self, events: list[TypedEvent]) -> list[Match]:
        """Direct playbooks return matches immediately (publishable before the hunt ends)."""
        return [m for e in self.applicable(events) for m in self.match(e)]

    def match(self, e: TypedEvent) -> list[Match]:
        return []

    def finalize(self) -> list[Match]:
        return []

    # Joining aggregates keep compact keys in memory and hand full events to the sweep's disk stage
    # (romulus.hunt.stage); at finalize they load back only what they cite.
    staged: ClassVar[bool] = False

    def drain_staged(self) -> list[TypedEvent]:
        """Events consumed since the last call that this playbook may cite later (staged playbooks)."""
        return []

    def drain_bounds(self) -> tuple[list[str], list[str]]:
        """After `drain_staged`: (the ids among the events it returned that are only held while they bound an
        interval, one per hold; the ids of earlier holds this playbook releases). The stage keeps every other
        returned event to the end."""
        return [], []

    def bind_loader(self, load) -> None:
        """Give a staged playbook the function that loads staged events back by id."""
        self.load = load

    def bind_raw(self, raw_sources: dict[str, dict], source_target: str | None = None) -> None:
        """The raw copies of the partition being read (target/native id -> source), bound by the sweep while the rule
        consumes it, for a rule that keeps records it may cite in its own disk-backed store. Detection reads typed
        fields only: these are kept for citation, never matched against."""
        self._raw_sources = raw_sources
        self._raw_source_target = source_target

    def raw_target(self) -> str | None:
        """The configured source target that supplied the currently bound raw records."""
        return getattr(self, "_raw_source_target", None)

    def raw_of(self, event: TypedEvent) -> dict[str, dict]:
        """The raw copies of an event's records in the partition being read (empty outside a sweep)."""
        sources = getattr(self, "_raw_sources", None) or {}
        return {r.key: sources[r.key] for r in event.raw if r.key in sources}

    def retained_events(self) -> list[TypedEvent]:
        """Every event an aggregate playbook may still cite at finalize. The sweep keeps raw copies of
        exactly these, so no published citation can point at a raw record that was never retained."""
        groups = getattr(self, "groups", {}) or {}
        return [e for evs in groups.values() for e in evs]

    # Where a playbook that spills rows to disk (romulus.detect.bounded.Spill) puts its private directory: the sweep's
    # stage directory; None (tests, ad hoc runs) uses the system temporary directory.
    spill_dir = None
    _spill = None
    # The hunt's state budget (romulus.detect.bounded.StateBudget), shared by every playbook of a sweep; a playbook
    # outside a sweep makes its own on first use.
    budget = None
    # True once the playbook keeps per-key state (a KeyedStore, SpillList or spill).
    holds_state = False
    # "strong" for strong-indicator rules: below the stage volume's reserve their stores still read keys they hold
    # on disk back into memory (a read is not growth), and the event stage still takes their citations; "routine"
    # otherwise. Every store, strong or routine, has the same guaranteed floor of the hunt's disk budget.
    state_slice: ClassVar[str] = "routine"

    def state_budget(self):
        if self.budget is None:
            from romulus.detect.bounded import StateBudget
            self.budget = StateBudget(self.spill_dir)
        return self.budget

    def spill(self):
        """This playbook's private on-disk tables (created on first use)."""
        if self._spill is None:
            from romulus.detect.bounded import Spill
            self._spill = Spill(self.spill_dir, self.state_budget(), owner=self)
        return self._spill

    def refuse_unevaluated(self, events: list[TypedEvent], evaluated: int, text: str) -> None:
        """A write to the stage volume failed while this rule read a batch: its records of this rule's families that
        were not evaluated before the failure are refused (counted exactly), never counted as evaluated."""
        records = sum(1 for e in events if e.family in self.families) - evaluated
        if records > 0:
            self.refuse("state_disk", text, records)

    def finalize_fallback(self, reason: str) -> list[Match]:
        """Finalize could not get the disk it needs (`StateExhausted`): what can still be published from state that
        is readable without writing to disk. Rules with strong per-record items publish them here; the default is
        nothing. The window cell is partial with the reason either way."""
        return []

    def close_spill(self) -> None:
        """Remove any on-disk spill. The sweep calls it on every exit path it controls."""
        if self._spill is not None:
            self._spill.close()
            self._spill = None

    def release_state(self) -> None:
        """Release aggregate working state after its findings and coverage are persisted."""


class ContextPlaybook(Playbook):
    """A rule that may evaluate only evidence reached through an explicit anchor link."""

    kind: ClassVar[str] = "context"
    anchor_classes: ClassVar[tuple[str, ...]] = ("*",)
    link_types: ClassVar[tuple[str, ...]] = ()
    # Typed fields a record of each family must carry to be evaluated (missing ones are counted, never a clean
    # no-match). The finalize pass reads it to pick the records a rule would see for a link.
    required_by_family: ClassVar[dict[str, tuple[str, ...]]] = {}

    def consume(self, events: list[TypedEvent]) -> list[Match]:
        return []

    def accepts(self, anchor: ContextAnchor | None, link: ContextLink) -> bool:
        """Whether this rule may read records that arrived through this anchor class and link type. A rule only
        ever sees records from a link type it lists, so out-of-scope links never reach it."""
        return (anchor is not None
                and ("*" in self.anchor_classes or anchor.anchor_class in self.anchor_classes)
                and link.link_type in self.link_types)

    def consume_linked(
        self, anchor: ContextAnchor | None, link: ContextLink,
        events: list[TypedEvent],
    ) -> list[Match]:
        if not self.accepts(anchor, link):
            return []
        matches = self.match_linked(anchor, link, events)
        for match in matches:
            if link.strength == "inferred" and match.proposed_lane in ("urgent", "high"):
                match.proposed_lane = "lead"
                match.notes.append("lane capped at lead: the context link is inferred")
            elif link.strength == "observed" and match.proposed_lane == "urgent":
                match.proposed_lane = "high"
                match.notes.append("lane capped at high: a context finding never reaches the urgent lane")
            cited = {event.id: event for event in match.events + anchor.events + link.evidence_events}
            match.events = sorted(cited.values(), key=lambda event: (event.ts, event.id))
        return matches

    def match_linked(
        self, anchor: ContextAnchor, link: ContextLink, events: list[TypedEvent],
    ) -> list[Match]:
        return []

    def eligible_records(self, events: list[TypedEvent]) -> list[TypedEvent]:
        """Eligible records using this rule's declared `required_by_family` (counts evaluated/missing)."""
        return self.eligible(events, self.required_by_family)

    def eligible(
        self, events: list[TypedEvent], required_by_family: dict[str, tuple[str, ...]],
    ) -> list[TypedEvent]:
        """Events of a wanted family that carry that family's required typed fields. A wanted event missing a
        required field is counted (missing_required), so the coverage cell is partial, never a clean no-match;
        an event of an unwanted family is ignored (it is not evidence for or against this rule)."""
        out = []
        for event in events:
            required = required_by_family.get(event.family)
            if required is None:
                continue
            if any(event.get(name) in (None, "", [], {}) for name in required):
                self.missing_required += 1
                continue
            if argv_incomplete(event):
                self.missing_required += 1          # never a clean evaluation, even when the prefix is used
                if not self.argv_prefix_safe:
                    continue
            self.evaluated += 1
            out.append(event)
        return out


def outcome_phrase(e: TypedEvent) -> str:
    if e.outcome == Outcome.success:
        return "the exec call succeeded"
    if e.outcome == Outcome.failure:
        return "the exec call failed"
    return "the exec outcome is unknown"


def basename(path: str) -> str:
    return path.rsplit("/", 1)[-1] if path else ""
