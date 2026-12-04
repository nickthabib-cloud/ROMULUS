"""Technical Markdown report rendered strictly from a ReportManifest."""
from __future__ import annotations

import json
import re
from datetime import UTC, datetime

from romulus.detect.netdef import coverage_shown
from romulus.evidence.mentions import MENTION_LABEL_SHORT
from romulus.report import ai_refs
from romulus.report.mentions import coverage_lines, snippet
from romulus.report.questions import WEB_SOURCES as QUESTION_WEB_SOURCES
from romulus.report.questions import canary_text as question_canary_text
from romulus.report.questions import gap_text as question_gap_text
from romulus.report.questions import more_text as question_more
from romulus.report.questions import non_answer_text as question_non_answer_text
from romulus.report.questions import outcome_text as question_outcome_text
from romulus.report.questions import partial_text as question_partial_text
from romulus.report.questions import pick_entries as question_pick_entries
from romulus.report.questions import pick_text as question_pick_text
from romulus.report.questions import source_fact as question_source_fact
from romulus.report.questions import sources_summary as question_sources_summary
from romulus.report.questions import state_counts as question_state_counts

BANNER = "UNCLASSIFIED // FOR TRAINING USE"
_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]<>#|~])")
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\x1b\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
# a line break, by Markdown's rules or Unicode's: inline text never carries one
_BREAK = re.compile(r"[\n\x85\u2028\u2029]+")
# what makes a line a list item, thematic break or setext underline when the text begins a line
_BLOCK_START = re.compile(r"(?:[-+=]|\d{1,9}[.)])(?=[\s\-+=]|$)")


def esc(text) -> str:
    """Inline-safe text: strip control/ANSI chars, put it on one line, escape Markdown/HTML metacharacters, and
    escape a leading list, rule or underline marker, so the text cannot change the structure of the line it lands
    in, wherever that line starts (a table cell, heading, list item or paragraph)."""
    text = _MD_SPECIAL.sub(r"\\\1", _BREAK.sub(" ", _CTRL.sub("", str(text)))).lstrip(" \t")
    if match := _BLOCK_START.match(text):
        text = text[:match.end() - 1] + "\\" + text[match.end() - 1:]
    return text


def code(text) -> str:
    """An inline code span holding the text as it is: on one line, with a delimiter longer than any backtick run in
    it, so the text cannot close the span. A pipe is escaped, which a table cell needs and GFM renders as a pipe."""
    text = _BREAK.sub(" ", _CTRL.sub("", str(text))).replace("|", "\\|")
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    delimiter = "`" * (longest + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{delimiter}{pad}{text}{pad}{delimiter}"


def cell(text) -> str:
    """A table cell: inline-safe and on one line, so a newline cannot end the row."""
    return " ".join(esc(text).split())


def fence(text: str, lang: str = "text") -> str:
    """Fence longer than any backtick run in the content, so telemetry cannot close it."""
    text = _CTRL.sub("", text)
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    f = "`" * max(3, longest + 1)
    return f"{f}{lang}\n{text}\n{f}"


# a claim that rests on text a record contains says so wherever it is shown, and so does a claim the AI agent proposed
MENTION_CLAIM_PREFIX = MENTION_LABEL_SHORT[:1].upper() + MENTION_LABEL_SHORT[1:] + ": "
AGENT_CLAIM_PREFIX = "Agent finding (AI-proposed, unconfirmed): "
# the characters of a claim a summary table row shows (its labels are added in full after the cut)
SUMMARY_CLAIM_CHARS = 140


def claim_text(finding: dict) -> str:
    """A finding's claim, labelled as a mention when that is what it rests on (never read as an action)."""
    claim = str(finding["claim"])
    return MENTION_CLAIM_PREFIX + claim if finding.get("claim_type") == "mention" else claim


def labelled_claim(finding: dict, limit: int | None = None) -> str:
    """A finding's claim with every label it carries: AI-proposed first, then mention. `limit` cuts the claim's own
    text, never a label."""
    claim = str(finding["claim"])
    if limit is not None and len(claim) > limit:
        claim = claim[:limit - 1] + "…"
    return (AGENT_CLAIM_PREFIX if finding.get("provenance") == "agent" else "") + claim_text({**finding, "claim": claim})


def repaired_text_note(m: dict) -> str:
    """The sentence a report shows when the manifest replaced text that was not valid Unicode (empty when none)."""
    repaired = (m.get("integrity") or {}).get("unencodable_text") or {}
    if not repaired.get("fields"):
        return ""
    return (f"Text repaired: {repaired['fields']} text field(s) of this report held characters that are not valid "
            "Unicode (a lone UTF-16 surrogate, from the model or from telemetry); each was replaced with U+FFFD "
            "(�). The JSON manifest names where.")


# ------------------------------------------------------------------------------------- display wording, every renderer
def plural(count: int, noun: str, many: str | None = None) -> str:
    """A count with its noun in the right number: "1 finding", "3 findings", "1,803 records"."""
    return f"{count:,} {noun if count == 1 else many or noun + 's'}"


_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}")
_FRACTION = re.compile(r"\d{2}:\d{2}:\d{2}[.,]\d")


def display_time(value) -> str:
    """A timestamp as every analyst view shows it: "2024-11-18 14:25:47.456 UTC" (explicit UTC; milliseconds when
    the value has fractional seconds, so no precision is invented). A value without a zone is UTC, as every stored
    time is. Text that is not a timestamp with a time of day (a date alone, a time alone, prose), or a time a UTC
    view cannot hold (its offset moves it out of years 1 to 9999), is returned unchanged; an empty value is "".
    Display only: stored values, exports and digests keep their own form."""
    if value is None or value == "":
        return ""
    if isinstance(value, datetime):
        moment, fraction = value, bool(value.microsecond)
    else:
        text = str(value).strip()
        if not _TIMESTAMP.match(text):
            return str(value)
        try:
            moment = datetime.fromisoformat(text)
        except ValueError:
            return str(value)
        fraction = bool(_FRACTION.search(text))
    try:
        moment = moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment.astimezone(UTC)
    except (OverflowError, ValueError):
        return str(value)
    shown = moment.isoformat(sep=" ", timespec="milliseconds" if fraction else "seconds")
    return shown.removesuffix("+00:00") + " UTC"


def lane_counts_text(counts: dict) -> str:
    """Lane counts as words, strongest lane first: "urgent 7, high 29, lead 127, context 253"."""
    order = ("urgent", "high", "lead", "context")
    keys = [lane for lane in order if lane in counts] + sorted(lane for lane in counts if lane not in order)
    return ", ".join(f"{lane} {counts[lane]:,}" for lane in keys) or "none"


def counts_text(counts: dict) -> str:
    """Counts by name as words: "3,676 unresolved", "2 evaluated partial, 5 evaluated full" ("none" when empty)."""
    return ", ".join(f"{count:,} {str(name).replace('_', ' ')}" if isinstance(count, int) else
                     f"{str(name).replace('_', ' ')} {count}" for name, count in sorted((counts or {}).items())) or "none"


# What the assessment checker did, by its count names; a count it adds later is shown by its own name.
CHECKER_CHANGES = {
    "removed_uncited": lambda n: f"removed {plural(n, 'sentence')} that cited nothing",
    "removed_unknown_alias": lambda n: f"removed {plural(n, 'sentence')} citing an id this hunt never issued",
    "downgraded_observed": lambda n: (f"lowered {plural(n, 'observed claim')} to inferred (the citations show no "
                                      "observed record)"),
    "removed_absence_claim": lambda n: f"removed {plural(n, 'sentence')} asserting that something is absent",
    "labelled_suspicious_only": lambda n: (f"flagged {plural(n, 'sentence')} citing only content flagged as "
                                           "possible prompt injection"),
    "removed_empty": lambda n: f"removed {plural(n, 'empty sentence')}",
    "removed_over_length": lambda n: f"removed {plural(n, 'over-long sentence')}",
    "trimmed_citations": lambda n: f"trimmed {plural(n, 'citation')} past the per-sentence limit",
    "dropped_over_cap": lambda n: f"dropped {plural(n, 'item')} past the section limits",
    "removed_empty_paragraph": lambda n: f"removed {plural(n, 'empty narrative paragraph')}",
    "cleared_narrative_time": lambda n: f"cleared {plural(n, 'narrative time')} that {'was' if n == 1 else 'were'} "
                                        "not a valid time",
    "cleared_key_step_time": lambda n: (f"cleared {plural(n, 'key-step time')} outside the hunt window or not a "
                                        "valid time"),
    "cleared_narrative_phase": lambda n: f"cleared {plural(n, 'narrative phase label')} that "
                                         f"{'was' if n == 1 else 'were'} not valid",
    "removed_narrative_negation": lambda n: f"removed {plural(n, 'narrative sentence')} stating a negative",
    "labelled_uncertain": lambda n: f"labelled {plural(n, 'narrative sentence')} uncertain (stating an unknown)",
    "downgraded_observed_weak_evidence": lambda n: (f"lowered {plural(n, 'observed claim')} to inferred (no "
                                                    "reported finding supports the claim)"),
    "phase_weakly_supported": lambda n: f"marked {plural(n, 'paragraph')} weakly supported (no reported finding cited)",
    "weakly_supported_benign_triage": lambda n: (f"marked {plural(n, 'paragraph')} weakly supported (the activity "
                                                 "cited was triaged likely benign)"),
    "labelled_uncertain_benign_triage": lambda n: (f"labelled {plural(n, 'sentence')} uncertain (citing activity "
                                                   "triaged likely benign)"),
    "weakly_supported_unknown_support": lambda n: (f"marked {plural(n, 'paragraph')} weakly supported (support "
                                                   "unknown at the citation cap)"),
    "model_labelled_context": lambda n: f"showed {plural(n, 'paragraph')} the model labelled context as context",
    "model_context_cites_attack": lambda n: (f"flagged {plural(n, 'paragraph')} the model labelled context that "
                                             "cites confirmed or attack-triaged findings"),
    "weakly_supported_raw_records_only": lambda n: (f"marked {plural(n, 'paragraph')} weakly supported (citing only "
                                                    "raw records)"),
    "context_mostly_benign_support": lambda n: (f"showed {plural(n, 'paragraph')} as context (most of what it "
                                                "cites was triaged likely benign; each attack-associated finding it "
                                                "cites is listed beside it)"),
}


def checker_text(checker: dict) -> str:
    """What the assessment checker changed, as one sentence ("The checker changed nothing." when it changed
    nothing)."""
    parts = []
    for name, value in sorted((checker or {}).items()):
        if isinstance(value, bool) or value in (0, None, "", [], {}):
            continue
        words = CHECKER_CHANGES.get(name)
        parts.append(words(value) if words and isinstance(value, int) else
                     f"recorded {str(name).replace('_', ' ')}: "
                     + (f"{value:,}" if isinstance(value, int) else json.dumps(value, sort_keys=True, default=str)))
    if not parts:
        return "The checker changed nothing."
    listed = parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " and " + parts[-1]
    return f"The checker {listed}."


# Gate results that say nothing more than that a gate held; a finding lists a gate only when its result says more.
GATE_DEFAULTS = ("pass", "n/a")
GATE_LEGEND = ("Admission gates: a finding lists a gate only when its result is other than pass or n/a (the gate "
               "does not apply to its claim). A deterministic finding that lists none passed all six: observation, "
               "provenance, predicate fields, entity and time, claim type and outcome. AI agent findings are not "
               "admitted through these gates; each is labelled as the agent's, unconfirmed.")


def gates_shown(gates: dict) -> list[tuple[str, str]]:
    """A finding's admission gates as an analyst reads them: the public gates whose result is not a plain pass or
    n/a. Keys starting with an underscore are internal records, never gates; what they carry for an analyst is shown
    by `gate_facts`."""
    return [(str(key), str(value)) for key, value in (gates or {}).items()
            if not str(key).startswith("_") and key != "aggregate_summary" and str(value) not in GATE_DEFAULTS]


# Internal gate records, each worded by `gate_facts`, shown by another part of every renderer (notes, ATT&CK
# mappings, raw citations, fleet host lists, discovery origin) or carrying nothing an analyst reads (digests,
# revision history, the fold's own bookkeeping). Any other underscore key is listed as it is.
KNOWN_INTERNAL_GATES = frozenset({
    "_notes", "_attack", "_agent_raw_records", "_context_reaches", "_expansion_fold", "_revision",
    "_finalize_digest", "_fleet_host_count", "_fleet_hosts_complete", "_fleet_hosts_retained", "_fleet_member_kind",
    "_evidence_view_origin", "_citation_unavailable", "_agent_claim_kind", "_agent_rationale"})
# characters of an unknown internal record's JSON a report shows (the JSON manifest holds it whole)
OTHER_FACT_CHARS = 2_000


def gate_facts(gates: dict) -> dict:
    """What a finding's internal gate records say that an analyst needs, as data each renderer words with its own
    links: the expansion reaches that reached it (each anchor, link, link type and strength) and how many there were
    in all, where it was first discovered, whether its records could be cited, and the AI agent's claim kind and
    rationale. The known records that carry nothing more for an analyst (revision history, digests, fleet counts shown
    with the fleet host list, and records every renderer shows elsewhere) stay in the JSON manifest; an internal
    record not known here is listed as it is (`other`, name and compact JSON), so a new one is never hidden."""
    gates = gates or {}
    other = [(str(key), json.dumps(value, sort_keys=True, default=str, ensure_ascii=False))
             for key, value in gates.items() if str(key).startswith("_") and key not in KNOWN_INTERNAL_GATES]
    reaches = [reach for reach in gates.get("_context_reaches") or [] if isinstance(reach, dict)]
    fold = gates.get("_expansion_fold") if isinstance(gates.get("_expansion_fold"), dict) else {}
    total = fold.get("reaches_total")
    origin = gates.get("_evidence_view_origin") if isinstance(gates.get("_evidence_view_origin"), dict) else {}
    return {"reaches": reaches,
            "reaches_total": max(len(reaches), total if isinstance(total, int) else 0),
            "origin": {key: value for key, value in origin.items() if value},
            "citation_unavailable": bool(gates.get("_citation_unavailable")),
            "agent_claim_kind": gates.get("_agent_claim_kind") or "",
            "agent_rationale": gates.get("_agent_rationale") or "",
            "other": other}


def reach_text(reach: dict) -> str:
    """One expansion reach in words, without the anchor (which each renderer links): "by an inferred host after
    anchor link (link-…)"."""
    strength = str(reach.get("strength") or "unknown-strength")
    kind = str(reach.get("link_type") or "link").replace("_", " ")
    article = "an" if strength[:1] in "aeiou" else "a"
    return f"by {article} {strength} {kind} link ({reach.get('link_id') or 'no link id'})"


# --------------------------------------------------------------------------------------------- stop reason and partial
# Where a new recorded reason starts in a hunt's stop reason: a source partition ("<target> <partition>: ..." or
# "<target>: ..."), or a stage's own sentence. Reasons are joined with "; ", which their own text can hold too.
_STAGE_START = (r"sweep |frontier complete|packet stage |baseline stage |network-host join |network_host_join:|"
                r"baseline_stage:|packet_stage:|expansion: |stopped by analyst|state budget|source preflight error|"
                r"the hunt's worker |rule \S+ failed at |PowerShell script-block reassembly |boot placement: |"
                r"(?:at least )?\d+ distinct \S+ address\(es\) in this hunt's host telemetry are outside the "
                r"internal-network definition|the internal-network definition could not be checked")
_INTERNAL_NETWORK = (r"^(?:(?:at least )?\d+ distinct \S+ address\(es\) in this hunt's host telemetry are outside the "
                     r"internal-network definition|the internal-network definition could not be checked)")
_REASON_START = re.compile(r"(?:[^\s:;()]+(?: [^\s;()]+)?: |" + _STAGE_START + ")")
_STAGE_SENTENCE = re.compile(_STAGE_START)


def clauses(text: str) -> list[str]:
    """The text split at each "; " outside parentheses (joined with "; ", they are the text exactly). A reason cut
    short can leave a parenthesis open, so a "; " before a stage's own sentence ends a clause at any depth."""
    items: list[str] = []
    depth, start = 0, 0
    for index, char in enumerate(text):
        if char == "(":
            depth += 1
        elif char == ")":
            depth = max(0, depth - 1)
        elif char == ";" and text.startswith("; ", index) and (depth == 0 or _STAGE_SENTENCE.match(text, index + 2)):
            items.append(text[start:index])
            start, depth = index + 2, 0
    items.append(text[start:])
    return items


def stop_reasons(text: str | None) -> list[str]:
    """A hunt's stop reason as its recorded reasons, one per item. Lossless: the items joined with "; " are the stop
    reason exactly. A "; " inside parentheses, or before text that does not start a new reason, stays inside its
    reason."""
    if not text:
        return []
    items: list[str] = []
    for clause in clauses(text):
        if items and not _REASON_START.match(clause):
            items[-1] += "; " + clause
        else:
            items.append(clause)
    return items


# The clauses a partition's or the expansion's reason carries after its first that its class already accounts for;
# any other clause is counted as a reason of its own.
_CONTINUATION = re.compile(r"(?:text line in no recognized format: |these results are partial|\d+ Reported-set seeds "
                           r"|anchors not fully expanded: |resuming the hunt expands them|budget$|depth_limit$|"
                           r"fixpoint$|source_failure$|not run: )")
# A stage's own sentence: only the clauses that stage writes after its first belong to it.
_NO_CLAUSES = re.compile(r"(?!)")
_FOLLOWS = {
    "sweep summary": re.compile(r"coverage remains conservatively partial$"),
    "state budget": re.compile(r"rules evaluate only records that need no new "),
    "rule failed": re.compile(r"its results from here to the end of the hunt are not computed$"),
    "powershell": re.compile(r"(?:missing parts stated$|script block joined text capped at |ordered prefix retained$|"
                             r"every fragment is evaluated separately|cross-part matches beyond the prefix)"),
    "boot": re.compile(r"a boot-keyed join there may have been refused"),
    "internal network": re.compile(r"direction-dependent rules were searched only in part$"),
    "stopped": re.compile(r"(?:sources not started: |no whole-window answer is complete|these results are partial|"
                          r"resuming the hunt expands them)"),
}
# A source partition's own reason: "<target> <partition>: ..."
_PARTITION = re.compile(r"([^\s:;()]+) ([^\s;()]+): ")
# Markers a partition's reason carries for records no normalizer read
_UNREAD_MARKERS = re.compile(r"normalization_errors=\d+|unsupported_records=\d+")
_NORMALIZATION_ERRORS = re.compile(r"normalization_errors=([1-9]\d*)")
_SEEDS_NOT_ANCHORED = re.compile(r"(\d+) Reported-set seeds not anchored: ([^;()]+)")
_STAGE = re.compile(r"(packet|baseline) stage (\w+)")
_ERROR = re.compile(r"(sweep|expansion|source preflight) error")
_RULE_FAILED = re.compile(r"^rule (\S+) failed at ")
NO_COVERAGE = "no coverage was recorded"


def _were(count: int) -> str:
    return "was" if count == 1 else "were"


def partial_summary(m: dict) -> str:
    """Why the hunt is partial (or how it ended), as one plain sentence in classes with counts, from the manifest's
    coverage and expansion records; any recorded reason it cannot class is counted, never dropped. The technical
    report lists every recorded reason in full."""
    state = str(m.get("execution_state") or "unknown")
    head = {"completed_within_scope": "Completed within scope"}.get(state, state.replace("_", " ").capitalize())
    if m.get("question_coverage") is not None:
        # a question hunt's stop reason is already in plain words: what was left unanswered, by question state
        return question_partial_text(head, stop_reasons(m.get("stop_reason")), m["question_coverage"])
    coverage = m.get("coverage") or {}
    reasons = stop_reasons(m.get("stop_reason"))
    # per reason: the patterns of the clauses after its first that its classes account for (none: not accounted for)
    covered: list[list] = [[] for _ in reasons]
    parts = []

    def claim(pattern, follows=_CONTINUATION) -> list[str]:
        found = []
        for index, item in enumerate(reasons):
            if re.search(pattern, item):
                covered[index].append(follows)
                found.append(item)
        return found

    unreadable = [row for row in coverage.get("not_assessed") or []
                  if "no recognized format" in str(row.get("reason"))
                  and not str(row.get("count_scope") or "").startswith("summary")]
    if unreadable:
        counted = [row["records"] for row in unreadable if isinstance(row.get("records"), int)]
        formats = plural(len({row.get("dataset") or row.get("reason") for row in unreadable}), "format")
        if not counted:
            parts.append(f"records in {formats} were not readable (how many is not known)")
        else:
            least = "at least " if len(counted) < len(unreadable) else ""
            parts.append(f"{least}{plural(sum(counted), 'record')} in {formats} {_were(sum(counted))} not readable")
    # the stop reason keeps only the first reasons of the sweep, so a count read from it is a floor
    errors = sum(int(value) for item in reasons for value in _NORMALIZATION_ERRORS.findall(item))
    if errors:
        parts.append(f"at least {plural(errors, 'record')} failed to normalize")
    gaps = coverage.get("gaps") or []
    none_recorded = [gap for gap in gaps if any(NO_COVERAGE in str(reason) for reason in gap.get("reasons") or [])]
    window_wide = [gap for gap in gaps if gap.get("target") == "*" and gap not in none_recorded]
    partitions = len(gaps) - len(none_recorded) - len(window_wide)
    if none_recorded:
        parts.append(f"no coverage was recorded for {plural(len(none_recorded), 'source')} over the whole window")
    if partitions:
        parts.append(f"{plural(partitions, 'source partition or link', 'source partitions or links')} "
                     f"{_were(partitions)} searched only in part")
    if window_wide:
        parts.append("some rules were searched only in part across the whole window")
    # a partition's own reason is accounted for by its coverage gap, or by the unread-record markers it carries
    gap_keys = {(str(gap.get("target")), str(gap.get("partition"))) for gap in gaps}
    for index, item in enumerate(reasons):
        match = _PARTITION.match(item)
        if (match and match.groups() in gap_keys) or _UNREAD_MARKERS.search(item):
            covered[index].append(_CONTINUATION)
    claim(r"^(?:sweep coverage partial|frontier complete)")
    anchors = (m.get("investigations") or {}).get("anchor_accounting") or {}
    expansion = " ".join(claim(r"^expansion: "))
    if "disabled by --no-expand" in expansion:
        parts.append("expansion from the strongest findings was turned off for this hunt")
    elif re.search(r"^expansion: not run", expansion):
        parts.append("expansion from the strongest findings did not run")
    partial_anchors = [anchor for anchor in anchors.get("anchors") or [] if anchor.get("status") == "expanded_partial"]
    if partial_anchors:
        capped = any("cap" in str(reason) for anchor in partial_anchors for reason in anchor.get("reasons") or [])
        parts.append(f"{plural(len(partial_anchors), 'expansion')} from the strongest findings stopped short"
                     + (" at a record or query cap" if capped else ""))
    for status, words in (("unexpanded", "chosen for expansion were not expanded"),
                          ("pending", "chosen for expansion had not been expanded")):
        count = sum(anchor.get("status") == status for anchor in anchors.get("anchors") or [])
        if count:
            parts.append(f"{plural(count, 'finding')} {words.replace('were', _were(count))}")
    for count, why in _SEEDS_NOT_ANCHORED.findall(expansion):
        parts.append(f"{plural(int(count), 'reported finding')} {_were(int(count))} not expanded ({why.strip()})")
    for item in claim(r"^(?:packet|baseline) stage |^(?:packet|baseline)_stage:", _NO_CLAUSES):
        stage = _STAGE.search(item)
        if stage and stage.group(1) == "packet":
            parts.append(f"packet analysis was {stage.group(2)}")
        elif stage:
            parts.append(f"the baseline stage was {stage.group(2)}")
    if claim(r"^network-host join |^network_host_join:", _NO_CLAUSES):
        parts.append("the network-host join failed")
    if claim(r"^sweep summary missing", _FOLLOWS["sweep summary"]):
        parts.append("the sweep's summary is missing")
    if claim(r"^state budget", _FOLLOWS["state budget"]):
        parts.append("a rule state budget was reached")
    if failed := {_RULE_FAILED.match(item).group(1) for item in claim(_RULE_FAILED, _FOLLOWS["rule failed"])}:
        parts.append(f"{plural(len(failed), 'rule')} failed during the run and {_were(len(failed))} not evaluated "
                     "after that")
    if claim(r"^PowerShell script-block reassembly ", _FOLLOWS["powershell"]):
        parts.append("PowerShell script-block reassembly was incomplete")
    if claim(r"^boot placement: ", _FOLLOWS["boot"]):
        parts.append("boot placements were contradicted by records read later")
    for item in claim(_INTERNAL_NETWORK, _FOLLOWS["internal network"]):
        parts.append("the internal-network definition could not be checked" if "could not be checked" in item else
                     "host addresses in this hunt's telemetry lie outside the internal-network definition")
    stop = (m.get("controls") or {}).get("stop") or {}
    if claim(r"^stopped by analyst|^the hunt's worker stopped", _FOLLOWS["stopped"]) or stop.get("state") not in (
            None, "cleared", "unapplied", "requested"):
        parts.append("the run was stopped before it finished")
    for item in claim(_ERROR, _NO_CLAUSES):
        parts.append(f"the {_ERROR.search(item).group(1)} stage failed with an error")
    if any(clause == "source_failure" for clause in clauses(expansion)):
        parts.append("an expansion source query failed")
    # every reason no class accounts for, and every clause a classed reason carries beyond what its classes say
    other = sum(1 if not follows else
                sum(not any(pattern.match(clause) for pattern in follows) for clause in clauses(item)[1:])
                for item, follows in zip(reasons, covered, strict=True))
    if other:
        parts.append(f"{plural(other, 'other recorded reason')}")
    if not parts:
        return f"{head}." if state == "completed_within_scope" else f"{head}: no reason was recorded."
    return f"{head}: " + "; ".join(parts) + "."


def open_ends_words(incident: dict) -> str:
    """What an incident's expansion left open, in a few words ("none" when nothing is open)."""
    ends = incident.get("open_ends") or {}
    parts = [(len(ends.get("unexpanded_anchors") or []) + len(ends.get("pending_anchors") or []),
              "anchor not expanded", "anchors not expanded"),
             (len(ends.get("partial_anchors") or []), "anchor expanded in part", "anchors expanded in part"),
             (len(ends.get("unresolved_links") or []), "link not resolved", "links not resolved")]
    return "; ".join(plural(count, one, many) for count, one, many in parts if count) or "none"


def _anchor(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_-]+", "-", value)


RECOMMENDATIONS_TITLE = "Recommendations"
INDICATORS_TITLE = "Indicators (IOC export)"
PRIORITY_TITLES = {"immediate": "Immediate", "near_term": "Near-term", "longer_term": "Longer-term"}
REPORT_TECHNIQUES = 200
# the findings, entities and techniques a recommendation names in its row (the JSON manifest holds its bounded lists)
ROW_FINDINGS = 12
ROW_ENTITIES = 8
ROW_TECHNIQUES = 8


def _more(shown: int, total: int) -> str:
    return f" and {total - shown} more" if total > shown else ""


def recommendation_findings(item: dict, limit: int) -> tuple[list[str], int]:
    """The finding ids a recommendation lists (at most `limit`) and how many findings it addresses in all."""
    findings = item.get("findings") or {}
    return list(findings.get("ids") or [])[:limit], int(findings.get("count") or 0)


def recommendation_reasons(view: dict, item: dict) -> str:
    """Why a triage recommendation has no ATT&CK mitigation, with counts."""
    names = view.get("triage_reasons") or {}
    return "; ".join(f"{names.get(key, key)}: {count}" for key, count in (item.get("reasons") or {}).items())


def recommendations_intro(view: dict) -> str:
    counts = view.get("counts") or {}
    return (f"{counts.get('findings', 0)} reportable finding(s): {counts.get('with_mitigation', 0)} addressed by an "
            f"ATT&CK mitigation, {counts.get('triage', 0)} on triage only (no actionable mitigation), "
            f"{counts.get('mentions_not_recommended', 0)} mention(s) with no recommendation. "
            f"{counts.get('items', 0)} recommendation(s).")


def _recommendations_section(m: dict) -> list[str]:
    """Recommendations by priority, each with its ATT&CK mitigation, techniques, findings and entities."""
    view = m.get("recommendations")
    if not view:
        return []
    out = [f"## {RECOMMENDATIONS_TITLE}", "", cell(view.get("label") or "") + ".", ""]
    if view.get("status") != "complete":
        out += [(f"> **Recommendations unavailable:** {cell(view.get('reason') or view.get('status'))}. The "
                 "findings and their recommended checks are listed above."), ""]
    if "counts" in view:
        out += [cell(recommendations_intro(view)), ""]
    for level, title in PRIORITY_TITLES.items():
        chosen = [item for item in view.get("items") or [] if item.get("priority") == level]
        if not chosen:
            continue
        out += [f"### {title}", "", ("| Recommendation | ATT&CK techniques | Findings | Entities | Checks the "
                                      "rules recommend | Priority because |"), "|---|---|---|---|---|---|"]
        for item in chosen:
            if item.get("kind") == "attack_mitigation":
                mitigation = item["mitigation"]
                what = (f"**{cell(mitigation['name'])} ({cell(mitigation['id'])})**: {cell(mitigation['summary'])} "
                        f"<{cell(mitigation['url'])}>" if mitigation.get("url") else
                        f"**{cell(mitigation['name'])} ({cell(mitigation['id'])})**: {cell(mitigation['summary'])}")
                techniques = item.get("techniques") or {}
                listed = (techniques.get("items") or [])[:ROW_TECHNIQUES]
                if item.get("caveat"):
                    what += f" _{cell(item['caveat'])}_"
                technique_text = "; ".join(
                    f"{cell(row['id'])} {cell(row['name'])} ({row['findings']})"
                    + ("" if row.get("basis") == "technique" else f", via {cell(row['basis'])}")
                    for row in listed) + cell(_more(len(listed), techniques.get("count", len(listed))))
            else:
                what = f"**Triage**: {cell(item.get('text') or '')} ({cell(recommendation_reasons(view, item))})"
                technique_text = "none mapped"
            ids, total = recommendation_findings(item, ROW_FINDINGS)
            finding_text = ", ".join(f"[`{cell(fid)}`](#f-{fid})" for fid in ids) + cell(_more(len(ids), total))
            agent = (item.get("findings") or {}).get("agent") or 0
            if agent:
                finding_text += f" ({agent} from the AI agent, unconfirmed)"
            entities = item.get("entities") or {}
            shown = (entities.get("items") or [])[:ROW_ENTITIES]
            entity_text = (", ".join(f"{cell(kind)}:{cell(value)}" for kind, value in shown)
                           + cell(_more(len(shown), entities.get("count", len(shown))))) or "none"
            checks = item.get("next_checks") or {}
            check_text = "; ".join(f"{cell(row['check'])} ({row['findings']})" for row in checks.get("items") or [])
            check_text = (check_text + cell(_more(len(checks.get("items") or []), checks.get("count", 0)))) or "none"
            out.append(f"| {what} | {technique_text} | {total}: {finding_text} | {entity_text} | {check_text} | "
                       f"{cell(item.get('priority_reason') or '')} |")
        out.append("")
    techniques = view.get("techniques") or []
    if techniques:
        out += ["### ATT&CK techniques of the findings", "",
                "| Technique | Domain | Findings | Actionable mitigations | Mapping basis |", "|---|---|---:|---|---|"]
        for row in techniques[:REPORT_TECHNIQUES]:
            out.append(f"| {cell(row['id'])} {cell(row['name'])} | {cell(row['domain'])} | {row['findings']} | "
                       f"{cell(', '.join(row['mitigations']) or 'none')} | {cell(row['basis'])} |")
        if len(techniques) > REPORT_TECHNIQUES:
            out.append(f"| … | | | {len(techniques) - REPORT_TECHNIQUES} more technique(s) in the JSON manifest | |")
        out.append("")
    if unknown := view.get("unknown_techniques"):
        out += ["Technique ids not in the ATT&CK release (their findings are on triage): "
                + cell(", ".join(f"{key} ({count})" for key, count in unknown.items())) + ".", ""]
    mentions = view.get("mentions") or {}
    if mentions.get("count"):
        out += [f"{cell(mentions.get('note') or '')}: {mentions['count']} finding(s), "
                + ", ".join(f"`{cell(fid)}`" for fid in mentions.get("finding_ids") or [])
                + cell(_more(len(mentions.get("finding_ids") or []), mentions["count"])) + ".", ""]
    if (view.get("attack") or {}).get("attribution"):
        out += [f"_{cell(view['attack']['attribution'])}_", ""]
    return out


INDICATOR_SCOPES = ("external", "unknown", "internal", "not_applicable")


def indicator_files(m: dict) -> dict:
    """The names of the revision's indicator export files (empty when the manifest has no complete export)."""
    view = m.get("indicators") or {}
    files = view.get("files") or {}
    if view.get("status") != "complete" or not files:
        return {}
    revision = m.get("revision") or {}
    # a revision's id is `<hunt>-r<number>` (a manifest rendered before publication may carry only the number)
    stem = revision.get("id") or f"{m['hunt']['id']}-r{revision.get('number', 0)}"
    return {"STIX 2.1 bundle": stem + files["stix_suffix"], "CSV": stem + files["csv_suffix"]}


def _indicators_section(m: dict) -> list[str]:
    """The indicator export: what it holds, its files, counts by kind and scope, what was withheld, a preview."""
    view = m.get("indicators")
    if not view:
        return []
    out = [f"## {INDICATORS_TITLE}", "", cell(view.get("label") or "") + ".", ""]
    if view.get("status") != "complete":
        return out + [f"> **No indicator export:** {cell(view.get('reason') or view.get('status'))}.", ""]
    counts = view["counts"]
    files = indicator_files(m)
    out += ["Files: " + ", ".join(f"[{cell(path)}]({path}) ({kind})" for kind, path in files.items()) + ".", "",
            (f"{counts['indicators']} distinct value(s) in {counts['rows']} row(s) (one per value, finding, role and "
             f"field) from {counts['findings_with_indicators']} of {counts['findings']} reportable finding(s). "
             f"Findings whose claim is a mention contribute nothing: {counts['mention_findings_skipped']}. Cited "
             f"events no longer retained: {counts['events_not_retained']}."), "",
            "| Kind | Values | Rows | External | Unknown | Internal | Not an address |", "|---|---:|---:|---:|---:|---:|---:|"]
    for kind, row in (counts.get("by_kind") or {}).items():
        out.append(f"| {cell(kind)} | {row['indicators']} | {row['rows']} | "
                   + " | ".join(str(row.get(scope, 0)) for scope in INDICATOR_SCOPES) + " |")
    networks = view.get("internal_networks") or {}
    out += ["", f"Internal and external are read from the hunt's recorded site networks ({cell(networks.get('source'))}"
            + (f", digest `{cell(networks['digest'][:16])}…`" if networks.get("digest") else "")
            + "); names and paths are not addresses, and a name's address is unknown.", ""]
    withheld = view.get("withheld") or {}
    if withheld:
        out += ["Values withheld from the export (never exported in part), by reason:", "",
                "| Kind | Reason | Values |", "|---|---|---:|"]
        for kind, reasons in withheld.items():
            for reason, count in reasons.items():
                out.append(f"| {cell(kind)} | {cell(reason)} | {count} |")
        out.append("")
    if not view.get("secrets_checked"):
        out += [("Configured secrets were not checked for this revision (it was built without the server "
                 "settings); credential masking was applied."), ""]
    preview = view.get("preview") or []
    if preview:
        out += [f"First {len(preview)} value(s), external first, then by finding count:", "",
                "| Kind | Value | Scope | Findings | First seen (UTC) | Last seen (UTC) | Roles (field) |",
                "|---|---|---|---:|---|---|---|"]
        for row in preview:
            agent = " (AI agent findings only, unconfirmed)" if row.get("agent_only") else ""
            out.append(f"| {cell(row['kind'])} | {cell(row['value'])}{agent} | {cell(row['scope'])} | {row['findings']} | "
                       f"{cell(display_time(row['first_seen']) or 'not recorded')} | "
                       f"{cell(display_time(row['last_seen']) or 'not recorded')} | "
                       f"{cell('; '.join(row['roles']))} |")
        if counts["indicators"] > len(preview):
            out.append(f"| … | {counts['indicators'] - len(preview)} more value(s) in the export files | | | | | |")
        out.append("")
    return out


RAW_SECTION_TITLE = "Raw records cited by the AI agent (not normalized)"
# what the Markdown report shows of each cited raw record's text; the JSON manifest keeps the whole stored text
RAW_EXCERPT_CHARS = 2_000
RAW_CITE_LABEL = "raw record, not normalized"
_RAW_ID_PREFIX = "rr-"


def raw_time(raw: dict) -> str:
    """A raw record's time as shown: UTC when the source's time field held one inside the hunt window, else the
    field's text marked unparsed (its clock is not known), else not recorded."""
    if raw.get("time"):
        return display_time(raw["time"])
    if raw.get("time_text"):
        return f"source time text (unparsed): {raw['time_text']}"
    return "not recorded"


def cite_text(kind, target) -> str:
    """One cited id as shown in a cite list: a raw record says what it is, wherever it is cited."""
    target = str(target)
    if kind in ("Q", "raw_record") or (kind is None and target.startswith(_RAW_ID_PREFIX)):
        return f"{target} ({RAW_CITE_LABEL})"
    return target


def _raw_cites_suffix(cites) -> str:
    """For a cite list that includes raw records, a suffix naming them as such (empty otherwise)."""
    raws = [str(cite.get("id")) for cite in cites or []
            if isinstance(cite, dict) and cite.get("kind") in ("Q", "raw_record")]
    return f" (cites {RAW_CITE_LABEL}: {', '.join(raws)})" if raws else ""


def _raw_citation_table(raws: list[dict]) -> list[str]:
    """A finding's cited raw records: label and source reference, each linked to its text in the raw-record
    section."""
    out = ["**Raw records cited (not normalized)**", "",
           ("Records no normalizer read: no typed fields were extracted and no detection rule ran on them. Each shows "
            "only that a record with this text exists, not that an action happened."), "",
           "| Raw record | Source | Record ID | Time | Digest | Status |", "|---|---|---|---|---|---|"]
    for raw in raws[:25]:
        link = f"[{cell(raw['id'])}](#raw-{_anchor(raw['id'])})" if raw["status"] == "retained" else cell(raw["id"])
        out.append(f"| {link} | {cell(raw.get('target', ''))} | {cell(raw.get('native_id', ''))} | "
                   f"{cell(raw_time(raw))} | "
                   f"{cell((raw.get('digest') or '')[:16])}… | {cell(raw['status'])} |")
    if len(raws) > 25:
        out.append(f"| … | {len(raws) - 25} more raw records in the JSON manifest | | | | |")
    return out + [""]


def _raw_records_section(m: dict) -> list[str]:
    """Every raw record the AI output cites, with its label, source reference, time, digest and text excerpt (fenced:
    telemetry never becomes Markdown or HTML structure), and the hunt's raw-record counts."""
    index = m.get("raw_records")
    if not index:
        return []
    out = [f"## {RAW_SECTION_TITLE}", "", cell(index["label"]) + ".", "",
           (f"Kept for this hunt: {index['stored']}. Returned rows the raw-record cap refused: "
            f"{index['refused_at_cap']}, counted per query (a record two queries returned counts twice); they are "
            "not citable."), ""]
    if omitted := index.get("text_omitted"):
        out += [f"_{cell(omitted['note'])} ({omitted['count']} without text here)._", ""]
    for raw in index["cited"]:
        source = "Arkime session" if raw["source_kind"] == "arkime_session" else "Index record"
        out += [f'<a id="raw-{_anchor(raw["id"])}"></a>', "",
                f"### Raw record `{cell(raw['id'])}`", "",
                f"- {source}: {cell(raw['target'])} / {cell(raw['native_id'])}",
                f"- Time: {cell(raw_time(raw))}",
                f"- Digest of the record as returned: `{cell(raw['digest'])}`",
                (f"- Kept from agent session {cell(raw.get('session_id') or 'unknown')}, query "
                 f"{cell((raw.get('query_digest') or '')[:16])}"),
                *(["- **Contains text flagged as possible prompt injection.**"] if raw.get("suspicious_content") else []),
                ""]
        if "text" not in raw:
            out += ["_Text not carried in this report (see the note above); its digest identifies it._", ""]
            continue
        text = raw.get("text") or ""
        shown = text[:RAW_EXCERPT_CHARS]
        notes = []
        if len(text) > RAW_EXCERPT_CHARS:
            notes.append(f"excerpt: the first {RAW_EXCERPT_CHARS} of {len(text)} characters; the JSON manifest has "
                         "the stored text")
        if raw.get("text_note"):
            notes.append(raw["text_note"])
        out += [fence(shown, "json"), ""]
        if notes:
            out += [f"_{cell('; '.join(notes))}._", ""]
        if raw.get("query"):
            out += ["Query that returned it (redacted):", "", fence(raw["query"], "json"), ""]
    if index["broken"]:
        out += [f"Cited raw records no longer kept: {cell(', '.join(index['broken'][:50]))}.", ""]
    return out


MENTION_SECTION_TITLE = "Mentions (text a record contains, not an action)"
# the mentions the Markdown report lists; the JSON manifest carries more, the web list pages through all
MARKDOWN_MENTIONS = 50
MENTION_LINE_CHARS = 200


def _mentions_section(m: dict) -> list[str]:
    """The mention pool: its label and lane, its coverage, and its top mentions with their lines as inert table text.
    A pattern's ATT&CK tags are shown as the pattern's metadata, never as an observed technique."""
    view = m.get("mentions")
    if not view:
        return []
    out = [f"## {MENTION_SECTION_TITLE}", "", cell(view["label"]) + ".", "", cell(view["lane_note"]) + ".", "",
           "**Mention coverage**", ""]
    out += [f"- {cell(line)}" for line in coverage_lines(view)] + [""]
    items = view.get("items") or []
    if not items:
        out += ["No mention was kept." if view.get("status") != "not_scanned" else
                "Unparsed text was not scanned, so this is not a finding that no mention exists.", ""]
        return out
    out += [f"Order: {cell(view['order'])}.", "",
            ("| # | Strength | Pattern | Pattern ATT&CK (metadata) | Host | Lines | First seen (UTC) | Raw record | "
             "Text around the match |"),
            "|---:|---|---|---|---|---:|---|---|---|"]
    for item in items[:MARKDOWN_MENTIONS]:
        pattern = item["pattern"]
        # the text around the match, never only the head of the line
        line, _at, before, after = snippet(item["line"], item.get("match_at", 0), MENTION_LINE_CHARS)
        line = ("…" if before or item.get("line_from") else "") + line
        cut = "…" if after or (item["line_cut"] and not before) else ""
        flag = " (flagged: possible prompt injection)" if item.get("suspicious_content") else ""
        also = item.get("also_matched") or []
        also_text = f"; also matches {', '.join(other['id'] for other in also)}" if also else ""
        cited = item.get("cited_by") or {}
        if cited.get("count"):
            also_text += (f"; same record cited by {cited['count']} finding(s): "
                          + ", ".join(f"{found['id']} ({found['lane']})" for found in cited["findings"]))
        out.append(f"| {item['rank']} | {cell(pattern['strength'])} | {cell(item['headline'])} "
                   f"(`{cell(pattern['id'])}`{cell(also_text)}) | "
                   f"{cell(', '.join(pattern['attack']['techniques']) or 'none')} | "
                   f"{cell(item['host'] or '(no host)')} | {item['count']} | "
                   f"{cell(display_time(item['first_seen']) or 'not recorded')} | "
                   f"{cell(item['raw_id'])} | {cell(line)}{cut}{flag} |")
    rest = view["total"] - min(len(items), MARKDOWN_MENTIONS)
    if rest > 0:
        out += ["", (f"_{rest} more mention(s): the JSON manifest carries the top {len(items)}, and the web "
                     "Mentions list pages through all of them._")]
    return out + [""]


# the lead entries the Markdown report details (its summary table lists every entry the manifest carries)
MARKDOWN_LEAD_DETAILS = 50
MARKDOWN_VIEW_ROWS = 20


def _json_text(value) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)


def _key_text(key: dict) -> str:
    return ", ".join(f"{name}={value}" for name, value in sorted((key or {}).items())) or "(no key)"


def _measure_text(measure) -> str:
    if not isinstance(measure, dict):
        return ""
    approx = " (approximate)" if measure.get("approximate") else ""
    return f"{measure.get('type')} of {measure.get('field')}: {measure.get('value')}{approx}"


def _hosts_text(hosts, total) -> str:
    hosts = list(hosts or [])
    more = f" (+{total - len(hosts)} more)" if isinstance(total, int) and total > len(hosts) else ""
    return (", ".join(str(host) for host in hosts) or "none named") + more


def _query_block(holder: dict) -> list[str]:
    if holder.get("query") is not None:
        return [fence(_json_text(holder["query"]), "json"), ""]
    if holder.get("query_omitted"):
        return [f"Reproducing query not carried here: {cell(holder['query_omitted'])}.", ""]
    return ["No reproducing query was recorded.", ""]


def _lead_rows_table(rows: list[dict]) -> list[str]:
    out = ["| # | Key | Count | Measure | Hosts | First seen (UTC) | Last seen (UTC) |", "|---:|---|---:|---|---|---|---|"]
    for number, row in enumerate(rows, 1):
        out.append(f"| {number} | {cell(_key_text(row.get('key')))} | {row.get('count')} | "
                   f"{cell(_measure_text(row.get('measure')))} | {cell(_hosts_text(row.get('hosts'), row.get('hosts_total')))} | "
                   f"{cell(display_time(row.get('first_seen')) or 'not recorded')} | "
                   f"{cell(display_time(row.get('last_seen')) or 'not recorded')} |")
    return out + [""]


def _exemplar_lines(rows: list[dict]) -> list[str]:
    out = []
    for number, row in enumerate(rows, 1):
        for exemplar in row.get("exemplars") or []:
            out += [(f"Row {number} exemplar: record {code(exemplar.get('doc_id'))} in {code(exemplar.get('index'))} "
                     f"at {cell(display_time(exemplar.get('ts')) or 'an unrecorded time')} "
                     f"({exemplar.get('fields_total', 0)} field(s) kept; {len(exemplar.get('fields') or {})} shown; "
                     f"{row.get('exemplars_total', 0)} exemplar(s) on the row)."), "",
                    "| Field | Value |", "|---|---|"]
            cut = set(exemplar.get("fields_cut") or [])
            for name, value in (exemplar.get("fields") or {}).items():
                out.append(f"| {cell(name)} | {cell(value)}{' …' if name in cut else ''} |")
            out.append("")
    return out


def _lead_board_section(m: dict) -> list[str]:
    """The question engine's ranked lead board: a summary table, then the top entries in detail. Every key, field
    value and query is untrusted telemetry, shown as inert text."""
    board = m.get("lead_board")
    if board is None:
        return []
    entries = board.get("entries") or []
    # the carried entries are the top of the board unless a floor kept strong answers or mentions ranked below it
    carried = question_pick_text(board, entries)
    out = ["## Lead board", "", cell(board["label"]) + ".", "", f"Order: {cell(board['order'])}.", "",
           (f"{board['total']} entr{'y' if board['total'] == 1 else 'ies'} "
            f"({cell(', '.join(f'{kind} {n}' for kind, n in (board.get('by_kind') or {}).items()) or 'none')}), "
            f"{board['locators']} cited-record locator(s). The JSON manifest carries "
            + (f"{board['shown']} of them with at most {board['limits']['rows_per_entry']} rows each: "
               f"{cell(carried)}. The web Leads tab" if carried else
               f"the top {board['shown']} with at most {board['limits']['rows_per_entry']} rows each; the web Leads "
               "tab")
            + " shows every entry, row, exemplar and locator."), "",
           f"Strong entries: {cell(board['strong_note'])}.", ""]
    if not entries:
        return out + ["No lead entry was kept. Questions not answered are listed under Question coverage.", ""]
    out += ["| Rank | Kind | Entry | Question | Source | N | Cited | Complete | Hosts | First seen (UTC) |",
            "|---:|---|---|---|---|---:|---:|---|---:|---|"]
    for entry in entries:
        out.append(f"| {entry.get('rank') or '-'} | {cell(entry['kind_label'])} | {cell(entry['title'])}"
                   f"{' (strong)' if entry['strong'] else ''} | {code(entry['question_id'])} | "
                   f"{cell(entry['target'])} | {entry['n']} | {entry['n_cited']} | "
                   f"{'yes' if entry['complete'] else 'no'} | {entry['hosts'] if entry['hosts'] is not None else '-'} | "
                   f"{cell(display_time(entry['first_seen']) or 'not recorded')} |")
    out.append("")
    detailed = question_pick_entries(entries, MARKDOWN_LEAD_DETAILS)
    if len(entries) > len(detailed) and (which := question_pick_text(board, detailed)):
        out += [f"_The {len(detailed)} entries detailed below are {cell(which)}._", ""]
    for entry in detailed:
        out += [f"### Lead {entry.get('rank') or '-'}: {esc(entry['title'])}", "",
                (f"- Kind: {cell(entry['kind_label'])}; lane {cell(entry['lane'])}; severity "
                 f"{cell(entry['severity'])}{'; strong question' if entry['strong'] else ''}"),
                f"- Question {code(entry['question_id'])} on {code(entry['target'])}; rules: "
                + (", ".join(code(rule) for rule in entry['rule_ids']) or "none"),
                (f"- {entry['n']} document(s); {entry['n_cited']} cited ({entry.get('locators') or 0} locator(s) "
                 f"stored); rows {entry['rows_shown']} shown of {entry['rows_total'] or 0}; "
                 f"{'complete' if entry['complete'] else 'not complete: members exist beyond the cited ones'}"),
                (f"- Seen {cell(display_time(entry['first_seen']) or 'at an unrecorded time')}"
                 + (f" to {cell(display_time(entry['last_seen']))}" if entry.get('last_seen') else ""))]
        for kind, values in sorted((entry.get("entities") or {}).items()):
            out.append(f"- Entity {cell(kind)}: " + ", ".join(code(value) for value in values))
        if entry.get("attack"):
            out.append(f"- ATT&CK: {cell(', '.join(entry['attack']))}")
        out += [f"- Note: {cell(note)}" for note in entry.get("notes") or []] + ["", "**Reproducing query**", ""]
        out += _query_block(entry)
        if entry.get("rows"):
            out += ["**Rows**", ""] + _lead_rows_table(entry["rows"]) + _exemplar_lines(entry["rows"])
        if entry.get("benign"):
            out += ["**Benign alternatives to rule out**", ""] + [f"- {esc(item)}" for item in entry["benign"]] + [""]
        if entry.get("next_checks"):
            out += ["**Recommended next checks**", ""] + [f"- {esc(item)}" for item in entry["next_checks"]] + [""]
    if len(entries) > MARKDOWN_LEAD_DETAILS:
        out += [(f"_{len(entries) - MARKDOWN_LEAD_DETAILS} more entr(ies) in the table above are detailed in the "
                 "JSON manifest and on the web Leads tab._"), ""]
    return out


def _orient_sources_lines(sources: dict) -> list[str]:
    """What orient measured on each source, as facts in one table. A source with no records in the hunt window is
    asked no question and so has no question run: this table is where the report says so. Source names and errors
    are untrusted text, shown as inert cells. A manifest that carries no such facts adds nothing."""
    if not sources.get("recorded") or not sources.get("total"):
        return []
    out = [f"**Sources at orient** ({sources['total']})", "",
           (f"What orient measured on each source before any question was asked: "
            f"{cell(question_sources_summary(sources))}. A source with 0 records in the hunt window was asked no "
            "question, so it has no row among the question runs below; a source that could not be read is not "
            "counted as searched. An interval without records is stated as measured: why it holds none is not "
            "known."), "",
           ("| Source | Role | What orient found | First record (UTC) | Last record (UTC) | Intervals without "
            "records | Canaries |"), "|---|---|---|---|---|---|---|"]
    for source in sources.get("sources") or []:
        out.append(f"| {cell(source.get('target'))} | {cell(source.get('role') or 'not recorded')} | "
                   f"{cell(question_source_fact(source))} | {cell(display_time(source.get('first')) or '-')} | "
                   f"{cell(display_time(source.get('last')) or '-')} | "
                   f"{cell(question_gap_text(source, display_time))} | {cell(question_canary_text(source))} |")
    out.append("")
    if sources["total"] > len(sources.get("sources") or []):
        out += [(f"_{sources['total'] - len(sources.get('sources') or [])} more source(s) are not listed here; the "
                 f"counts above are of every source, and the web Question coverage page lists up to "
                 f"{QUESTION_WEB_SOURCES} in the same order._"), ""]
    return out


def _question_coverage_section(m: dict) -> list[str]:
    coverage = m.get("question_coverage")
    if coverage is None:
        return []
    out = ["## Question coverage", "", cell(coverage["meaning"]) + ".", "", cell(coverage["not_run_note"]) + ".", "",
           f"{coverage['total']} question run(s) by state: "
           + (cell(", ".join(f"{state} {n}" for state, n in question_state_counts(coverage))) or "none")
           + "; by family: "
           + (cell(", ".join(f"{family} {n}" for family, n in coverage["families"].items())) or "none") + ".", ""]
    out += _orient_sources_lines(coverage.get("sources") or {})
    runs = coverage.get("runs") or []
    if runs:
        out += [("| Question | Source | Family | Strong | State | N | U | Reason | Requests | Rows read | Fetched | "
                 "Stream | ms |"), "|---|---|---|---|---|---:|---:|---|---:|---:|---:|---:|---:|"]
        for run in runs:
            counters = run["counters"]
            out.append(f"| {code(run['question_id'])} | {cell(run['target'])} | {cell(run['family'])} | "
                       f"{'yes' if run['strong'] else 'no'} | {cell(run['state'])} | "
                       f"{'-' if run['n'] is None else run['n']} | {'-' if run['u'] is None else run['u']} | "
                       f"{cell(run['reason'] or '')} | {counters['requests']} | {counters['rows_read']} | "
                       f"{counters['records_fetched']} | {counters['stream_records']} | {counters['elapsed_ms']} |")
        if coverage["total"] > len(runs):
            out.append(f"| … | {coverage['total'] - len(runs)} more run(s) on the web | | | | | | | | | | | |")
        out.append("")
    if coverage.get("not_assessed_yet_total"):
        out += [f"**Not assessed in this engine yet** ({coverage['not_assessed_yet_total']})", "",
                cell(coverage["not_assessed_yet_label"]) + ".", "", "| Question | Rules | Source | Reason |",
                "|---|---|---|---|"]
        out += [f"| {code(item['question_id'])} | {cell(', '.join(item['rule_ids']))} | {cell(item['target'])} | "
                f"{cell(item['reason'] or '')} |" for item in coverage.get("not_assessed_yet") or []]
        out.append("")
        if more := question_more(coverage["not_assessed_yet_total"], len(coverage.get("not_assessed_yet") or []),
                                 "on the web Question coverage page (Not assessed in this engine yet)"):
            out += [f"_{cell(more)}._", ""]
    if coverage.get("not_askable_total"):
        out += [f"**Not askable at orient** ({coverage['not_askable_total']})", ""]
        out += [f"- {code(_json_text(item)[:300])}" for item in coverage.get("not_askable") or []] + [""]
        if more := question_more(coverage["not_askable_total"], len(coverage.get("not_askable") or []),
                                 "on the web Question coverage page (state not_askable)"):
            out += [f"_{cell(more)}._", ""]
    views = m.get("network_views") or {}
    if views:
        out += ["## Network views", "", cell(views["label"]) + ".", "", f"{views['total']} view(s).", ""]
        for view in views.get("views") or []:
            out += [f"### {esc(view['title'])} ({esc(view['target'])})", "",
                    (f"View {code(view['view_id'])}: {view['rows_shown']} row(s) shown of "
                     f"{view['rows_total'] if view['rows_total'] is not None else 'an unrecorded number'}"
                     f"{'; partial (cut at its row limit)' if view['partial'] else ''}."), ""]
            out += _lead_rows_table(view.get("rows") or [])
        if more := question_more(views["total"], len(views.get("views") or []),
                                 "view(s) on the web Network views page"):
            out += [f"_{cell(more)}._", ""]
    cost = m.get("question_cost") or {}
    if cost:
        out += ["## Question engine cost", "", "| Scope | Requests | Rows read | Records fetched | Stream records | ms |",
                "|---|---:|---:|---:|---:|---:|"]
        scopes = [("all questions", cost["totals"])]
        scopes += [(f"source {target}", values) for target, values in (cost.get("by_target") or {}).items()]
        scopes += [(f"family {family}", values) for family, values in (cost.get("by_family") or {}).items()]
        for scope, values in scopes:
            out.append(f"| {cell(scope)} | {values['requests']} | {values['rows_read']} | {values['records_fetched']} | "
                       f"{values['stream_records']} | {values['elapsed_ms']} |")
        out.append("")
    return out


def _agent_note_line(note: dict) -> str:
    marker = " **Cites content flagged as possible prompt injection.**" if note.get("suspicious_content") else ""
    cites = ", ".join(cite_text(cite.get("kind"), cite.get("id")) for cite in note.get("cites") or []
                      if isinstance(cite, dict))
    suffix = f" (cites: {esc(cites)})" if cites else ""
    return f"- {esc(note['text'])}{suffix}{marker}"


NARRATIVE_TITLE = "What likely happened (AI hypothesis, unconfirmed)"
NARRATIVE_NOTE = ("The model's theory of what most plausibly happened, pieced together from the cited findings. It may "
                  "be wrong: each sentence is labelled observed (shown by the cited records), inferred (reasoned "
                  "between them) or uncertain (the evidence is thin or missing). A paragraph marked weakly "
                  "supported cites no confirmed, attack-triaged or reported finding (one triaged likely benign does "
                  "not count), the model labelled it context, or its support could not be determined: read it as "
                  "context, not as a step of the attack. A paragraph shown as context because most of what it cites "
                  "was triaged likely benign lists each attack-associated or Reported finding it cites on its own "
                  "line, and shows each sentence citing one in full: read those as findings in their own right. The support line under each paragraph counts what its "
                  "citations rest on.")
NARRATIVE_EMPTY = ("The assessment has no narrative: the model wrote none, or the checker removed every sentence "
                   "(see the checker changes below).")


# A paragraph the checker found weakly supported keeps every sentence, is shown muted under the label CONTEXT_PHASE,
# and says why (one of these fixed reasons); the model's own label is kept beside it.
CONTEXT_PHASE = "Context"
WEAK_NO_REPORTED = "no_reported_finding"
WEAK_BENIGN = "triaged_likely_benign"
WEAK_UNKNOWN = "support_unknown"
WEAK_MODEL_CONTEXT = "model_labelled_context"
WEAK_RAW_ONLY = "raw_records_only"
WEAK_REASONS = {WEAK_NO_REPORTED: "no reported finding cited",
                WEAK_BENIGN: "cited activity was triaged as likely benign",
                WEAK_UNKNOWN: "support could not be determined (citation cap)",
                WEAK_MODEL_CONTEXT: "labelled context by the model",
                WEAK_RAW_ONLY: "cites only raw records, not normalized (text a record contains, not an action)"}
# A paragraph the model labelled context that cites confirmed or attack-triaged findings: shown as Context, as the
# model asked, but never muted or weakened, with this reason in plain view.
MODEL_CONTEXT_ATTACK = "model_context_cites_attack"
# A paragraph whose strong support is a small minority of what it cites, the rest triaged likely benign: the
# paragraph is shown as Context (muted, except each sentence citing strong support, `strong_support`) and each strong
# finding it cites is lifted out beside it (`attack_steps`), unmuted. The findings themselves are unchanged. A
# paragraph the model labelled context that is weak but cites Reported findings without a verdict lifts those out
# the same way.
MOSTLY_BENIGN = "mostly_benign_support"
CONTEXT_REASONS = {MODEL_CONTEXT_ATTACK: "labelled context by the model, but it cites confirmed or attack-triaged "
                                         "findings",
                   MOSTLY_BENIGN: "shown as context: most of what it cites was triaged as likely benign; each "
                                  "attack-associated or Reported finding it cites is listed with it, and each "
                                  "sentence citing one is shown in full"}
# The context reasons shown muted (the paragraph is context; what it lifts out is not).
MUTED_CONTEXT = (MOSTLY_BENIGN,)
# Lifted findings per paragraph: a paragraph citing more strong findings is never split, and a stored list past it
# (or an entry not of the step's shape) is counted where it is shown, never dropped silently.
ATTACK_STEPS = 10
ATTACK_STEP_LABEL = "Attack-associated step cited here"
REPORTED_STEP_LABEL = "Reported finding cited here"
STRONG_SENTENCE_LABEL = "cites a finding listed with this paragraph"
# A paragraph's support mix: how many of its distinct cites fall in each category, strongest first (the checker
# derives it from stored ranks and triage verdicts only).
SUPPORT_LABELS = {"confirmed": "confirmed", "attack": "triaged possible or likely attack",
                  "reported": "reported, no benign verdict", "unknown": "unknown (citation cap)",
                  "raw": "raw record, not normalized (observed text)",
                  "benign": "triaged likely benign", "other": "not reported"}
SUPPORT_LIMIT = 10_000


def narrative_support(paragraph: dict) -> str:
    """A paragraph's support mix as one line, such as "Support: 1 triaged possible or likely attack, 11 triaged
    likely benign" (empty when none was recorded)."""
    support = paragraph.get("support") if isinstance(paragraph.get("support"), dict) else {}
    parts = [f"{support[name]} {label}" for name, label in SUPPORT_LABELS.items()
             if isinstance(support.get(name), int) and support[name] > 0]
    return "Support: " + ", ".join(parts) + "." if parts else ""


WEAK_LABEL = "weakly supported"


def narrative_context_reason(paragraph: dict) -> str:
    """Why a paragraph the model labelled context is shown unmuted, in words (empty otherwise; unescaped)."""
    reason = CONTEXT_REASONS.get(paragraph.get("context_reason"))
    if not reason or paragraph.get("weakly_supported"):
        return ""
    model_phase = paragraph.get("model_phase")
    return (f"{reason[0].upper()}{reason[1:]}" + (f"; the model labelled it {model_phase}" if model_phase else "")
            + ".")


def narrative_muted(paragraph: dict) -> bool:
    """Whether a paragraph's own text is shown muted: weakly supported, or context by a muted context reason."""
    return bool(paragraph.get("weakly_supported")) or paragraph.get("context_reason") in MUTED_CONTEXT


def narrative_step_text(step: dict) -> str:
    """One lifted attack-associated step as words: its title, finding, lane and triage verdict (unescaped; the
    finding id is given apart for a link)."""
    triage = str(step.get("triage") or "not_triaged").replace("_", " ")
    return (f"{step.get('title') or step.get('rule_id') or 'finding'} · lane {step.get('lane') or 'unknown'} · "
            f"triage: {triage}")


def narrative_step_label(step: dict) -> str:
    """What a lifted finding is called: an attack-associated step when it is confirmed or attack-triaged, a Reported
    finding when it rests only on being Reported without a verdict."""
    return ATTACK_STEP_LABEL if step.get("support") in ("confirmed", "attack") else REPORTED_STEP_LABEL


def narrative_steps_more(paragraph: dict) -> str:
    """How many more lifted findings the paragraph cites than it lists (empty when none; unescaped)."""
    more = paragraph.get("attack_steps_more")
    return (f"{more} more cited finding(s) of this kind could not be listed here; read its citations for every "
            "finding it cites." if isinstance(more, int) and more > 0 else "")


def narrative_label(paragraph: dict) -> str:
    """A narrative paragraph's phase label as shown: "Context (weakly supported)" for a weakly supported one
    (unescaped)."""
    phase = paragraph.get("phase") or ""
    if paragraph.get("weakly_supported"):
        return f"{phase or CONTEXT_PHASE} ({WEAK_LABEL})"
    return phase or "Phase not given"


def narrative_weak_reason(paragraph: dict) -> str:
    """Why a weakly supported paragraph is muted, in words (empty for a supported one; unescaped)."""
    if not paragraph.get("weakly_supported"):
        return ""
    reason = WEAK_REASONS.get(paragraph.get("support_reason"), WEAK_REASONS[WEAK_NO_REPORTED])
    model_phase = paragraph.get("model_phase")
    return (f"Weakly supported: {reason}" + (f"; the model labelled it {model_phase}" if model_phase else "")
            + ".")


def narrative_heading(paragraph: dict) -> str:
    """A narrative paragraph's phase and time span, as one line (unescaped)."""
    span = paragraph.get("time_span") or {}
    start, end = span.get("start") or "", span.get("end") or ""
    return f"{narrative_label(paragraph)} · {narrative_when(start, end)}"


def narrative_when(start: str, end: str, to: str = "to") -> str:
    """A time span as words: one time, a range, an open start or end, or that none was given."""
    start, end = display_time(start), display_time(end)
    if start and end:
        return start if start == end else f"{start} {to} {end}"
    if start:
        return f"from {start}"
    return f"until {end}" if end else "time not given"


def _assessment_section(m: dict) -> list[str]:
    assessment = m.get("ai_assessment")
    if not assessment:
        return []
    body = assessment.get("body") or {}
    out = ["## AI assessment", "", esc(assessment.get("header") or "Template narrative."), ""]
    # each finding alias in the model's text is shown as that finding's number in this report
    refs, numbers = assessment.get("references") or {}, ai_refs.report_numbers(m)

    def sentence(item: dict) -> str:
        cites = ", ".join(code(value) + (f" ({RAW_CITE_LABEL})" if cite_text(None, value) != str(value) else "")
                          for value in item.get("cites") or [])
        suffix = f" ({cites})" if cites else ""
        marker = (" **Cites only content flagged as possible prompt injection.**"
                  if item.get("suspicious_content") else "")
        # in a context paragraph, a sentence citing a lifted finding is set apart from the muted prose
        strong = f" **({STRONG_SENTENCE_LABEL})**" if item.get("strong_support") else ""
        text = ai_refs.markdown(item.get("text", ""), refs, numbers, esc, code)
        return f"- *{esc(item.get('kind', 'inferred'))}:* {text}{suffix}{strong}{marker}"

    visible = {finding["id"] for finding in m.get("findings") or []}

    def step_line(step: dict) -> str:
        finding = str(step.get("finding") or "")
        named = f"[{esc(finding)}](#f-{finding})" if finding in visible else code(finding)
        return f"- **{narrative_step_label(step)}:** {esc(narrative_step_text(step))} (finding {named})"

    if "narrative" in assessment:
        out += [f"### {NARRATIVE_TITLE}", "", NARRATIVE_NOTE, ""]
        for number, paragraph in enumerate(assessment["narrative"], 1):
            weak = narrative_weak_reason(paragraph)
            support = narrative_support(paragraph)
            context = narrative_context_reason(paragraph)
            steps = paragraph.get("attack_steps") or []
            more = narrative_steps_more(paragraph)
            out += [f"**{number}. {esc(narrative_heading(paragraph))}**", "",
                    *([f"*{esc(weak)}*", ""] if weak else []),
                    *([esc(context), ""] if context else []),
                    *([*(step_line(step) for step in steps), *([f"- {esc(more)}"] if more else []), ""]
                      if steps or more else []),
                    *[sentence(item) for item in paragraph["sentences"]], "",
                    *([f"*{esc(support)}*", ""] if support else [])]
        if not assessment["narrative"]:
            out += [NARRATIVE_EMPTY, ""]
        out += ["### Assessment details", ""]
    confidence = (body.get("confidence") or {}).get("overall")
    if confidence:
        out += [f"**Overall confidence: {esc(confidence)}**", ""]
    key_steps = []
    for step in body.get("key_steps") or []:
        item = dict(step.get("sentence") or {})
        prefix = " · ".join(str(value) for value in (display_time(step.get("time")), step.get("tactic")) if value)
        if prefix:
            item["text"] = f"{prefix}: {item.get('text', '')}"
        key_steps.append(item)
    for title, values in (("Overall", body.get("overall") or []),
                          ("Key steps", key_steps),
                          ("Confidence", (body.get("confidence") or {}).get("reasons") or []),
                          ("Alternatives", body.get("alternatives") or []),
                          ("Gaps", body.get("gaps") or []),
                          ("Next checks", body.get("next_checks") or [])):
        if not values:
            continue
        out += [f"**{title}**", "", *[sentence(item) for item in values], ""]
    out += [esc(checker_text(assessment.get("checker") or {})), ""]
    return out


def _hypotheses_section(m: dict) -> list[str]:
    ai = m.get("ai_agent") or {}
    hypotheses = ai.get("hypotheses") or []
    notes = {(item["target_kind"], item["target_id"]): item.get("notes") or []
             for item in ai.get("agent_notes") or []}
    out = ["## Hypotheses", ""]
    refs, numbers = (m.get("ai_assessment") or {}).get("references") or {}, ai_refs.report_numbers(m)
    if not hypotheses:
        out += ["No agent hypotheses were recorded.", ""]
    for hypothesis in hypotheses:
        hid = hypothesis["id"]
        out += [f"### {esc(hid)} · {esc(hypothesis['status'])} · {esc(hypothesis['confidence'])}", "",
                ai_refs.markdown(hypothesis["statement"], refs, numbers, esc, code), "",
                f"- Techniques: {esc(', '.join(hypothesis.get('techniques') or []) or 'none')}",
                f"- Entities: {esc(', '.join(hypothesis.get('entity_ids') or []) or 'none')}",
                f"- Sessions run: {hypothesis.get('sessions_run', 0)}",
                f"- Open questions: {esc('; '.join(hypothesis.get('questions') or []) or 'none')}",
                f"- Cites: {esc(', '.join(cite_text(cite.get('kind'), cite['id']) for cite in hypothesis.get('cites') or []) or 'none')}"]
        for note in notes.get(("hypothesis", hid), []):
            out.append("- AI note: " + _agent_note_line(note)[2:])
        out.append("")
    return out


def _other_agent_notes_section(m: dict) -> list[str]:
    visible = {finding["id"] for finding in m.get("findings", [])}
    notes = [item for item in (m.get("ai_agent") or {}).get("agent_notes") or []
             if item.get("target_kind") not in {"finding", "hypothesis"}
             or (item.get("target_kind") == "finding" and item.get("target_id") not in visible)]
    if not notes:
        return []
    out = ["## Other AI notes", ""]
    for group in notes:
        out += [f"### {esc(group['target_kind'])} {code(group['target_id'])}", ""]
        for note in group.get("notes") or []:
            out.append(_agent_note_line(note))
        out.append("")
    return out


def is_ranked(m: dict) -> bool:
    """Whether the manifest carries an evidence ranking to lay the findings out by."""
    return (m.get("ranking") or {}).get("status") == "complete" and "entities" in m


def ranked_sections(m: dict) -> tuple[list[dict], list[dict], list[dict]]:
    """The findings in report order: confirmed, then the other reported ones, then the ranked pool not reported, each
    in rank order (score descending, then time, then id). Every finding is in exactly one section."""
    def order(finding):
        rank = finding.get("rank")
        return (rank is None, -(rank or 0.0), finding["observed_at"] is None, finding["observed_at"] or "",
                finding["id"])

    findings = sorted(m["findings"], key=order)
    confirmed = [finding for finding in findings if finding["lane"] == "urgent"]
    reported = [finding for finding in findings if finding["lane"] != "urgent" and finding.get("reported")]
    pool = [finding for finding in findings if finding["lane"] != "urgent" and not finding.get("reported")]
    return confirmed, reported, pool


def outcome_sentence(m: dict) -> str:
    deterministic = [finding for finding in m["findings"] if finding.get("provenance", "deterministic") != "agent"]
    n = len(deterministic)
    urgent_high = sum(1 for f in deterministic if f["lane"] in ("urgent", "high"))
    partial = m["execution_state"] != "completed_within_scope"
    if n and is_ranked(m):
        confirmed, reported, pool = ranked_sections({**m, "findings": deterministic})
        entities = sum(entity["reported"] for entity in m["entities"])
        s = (f"ROMULUS reports {plural(len(confirmed), 'confirmed finding')} and {plural(len(reported), 'finding')} "
             f"on {plural(entities, 'reported entity', 'reported entities')}; {plural(len(pool), 'more finding')} "
             f"{'is' if len(pool) == 1 else 'are'} ranked for review.")
    elif n:
        s = (f"ROMULUS reports {plural(urgent_high, 'urgent/high finding')} and "
             f"{plural(n - urgent_high, 'investigative lead')} for review.")
    elif m.get("lead_board") is not None:
        s = question_outcome_text(m["lead_board"])
    else:
        s = ("ROMULUS found no qualifying behavior in what it searched, listed below. That does not mean nothing "
             "is there.")
    agent_count = sum(finding.get("provenance") == "agent" for finding in m["findings"])
    if agent_count:
        s += f" The AI agent added {plural(agent_count, 'unconfirmed finding')}."
    stopped = stop_sentence(m)
    if stopped:
        s += " " + stopped
    if partial:
        s += f" The hunt is {m['execution_state']}: some sources, windows or tasks were not fully searched."
    unresolved = {rule for gap in (m.get("coverage") or {}).get("gaps") or [] for rule in gap["rules"]}
    if unresolved:
        s += (f" {plural(len(unresolved), 'rule')} searched only part of "
              f"{'its' if len(unresolved) == 1 else 'their'} scope; see Coverage gaps.")
    return s


def stop_sentence(m: dict) -> str:
    """What an analyst's stop did to this hunt, in plain words; empty when none applies."""
    stop = (m.get("controls") or {}).get("stop")
    if not stop or stop.get("state") in ("cleared", "unapplied"):
        return ""
    who = f"{stop.get('requested_by')} at {display_time(stop.get('requested_at')) or 'an unrecorded time'}"
    if stop.get("state") == "requested":
        return (f"A stop of the {'AI agent' if stop.get('scope') == 'agent' else 'hunt'} was requested by {who} "
                "and had not taken effect when this revision was published.")
    if stop.get("state") == "forced":
        return (f"An analyst stopped this hunt (requested by {who}) and, when it did not stop in time, "
                f"{stop.get('forced_by')} force-stopped its worker process. The run was interrupted: its results are "
                "partial, and what it had not searched is unknown, not absent.")
    if stop.get("scope") == "agent" or (stop.get("honored_in") or []) == ["agent"]:
        # an agent stop, or a hunt stop that reached the run only in its agent phase: detection had ended
        complete = m.get("execution_state") == "completed_within_scope"
        return (f"An analyst stopped the AI agent (requested by {who}). Its investigation is partial; "
                + ("the deterministic detection results are complete within scope and do not depend on it."
                   if complete else "the deterministic results do not depend on it."))
    where = ", ".join(stop.get("honored_in") or []) or "a safe point"
    return (f"An analyst stopped this hunt (requested by {who}; it stopped at: {where}). Everything it found is "
            "reported; what it did not run is named in the stop reason, and what it did not search is unknown, "
            "not absent. These results are partial.")


def _agent_budget_cell(m: dict) -> str:
    budget = (m.get("controls") or {}).get("agent_budget") or {}
    # only for a hunt that asked for the agent, and that pinned its budget or was given more
    if not budget or not (m.get("ai_agent") or {}).get("requested") or not (
            budget.get("pinned") or budget.get("extensions")):
        return ""
    limits = budget.get("limits") or {}
    text = (f"{budget.get('profile') or 'recorded'} profile" if budget.get("pinned")
            else "created before budgets were pinned; limits it did not record were read from the settings")
    shown = ", ".join(f"{key.removeprefix('max_')} {value}" for key, value in limits.items() if value is not None)
    if shown:
        text += f": {shown}"
    if budget.get("above_ceiling"):
        text += f"; chosen above the site ceiling for {', '.join(budget['above_ceiling'])}"
    extensions = budget.get("extensions") or []
    if extensions:
        text += f"; {len(extensions)} extension(s), the latest by {extensions[-1]['added_by']}"
    return text


def _ai_agent_cell(m: dict) -> str:
    ai = m.get("ai_agent") or {}
    phase, configured = ai.get("phase") or {}, ai.get("configured") or {}
    text = f"{phase.get('status', 'unknown')}: {phase.get('reason', '')}".rstrip(": ")
    if configured.get("model"):
        text += f" (provider {configured.get('provider')}, model {configured.get('model')}, "                 f"{configured.get('egress') or 'unknown'} endpoint)"
    others = [r for r in (ai.get("usage") or {}).get("models_reported") or [] if r["model_reported"] != r["model"]]
    if others:
        text += "; answered by " + ", ".join(f"{r['model_reported']} ({r['calls']} calls, configured {r['model']})"
                                             for r in others)
    if any(str(item).startswith("cap:source_queries:") for item in ai.get("limits_hit") or []):
        text += ("; the investigation was budget-limited: source-query caps stopped some of its pivots, so what they "
                 "did not search is unknown")
    fallbacks = (ai.get("usage") or {}).get("fallbacks") or {}
    if fallbacks.get("note"):
        text += "; " + fallbacks["note"]
    if fallbacks.get("refusals"):
        text += (f"; {fallbacks['refusals']} call(s) ended declined (by category: "
                 + ", ".join(f"{name} {count}" for name, count in sorted(fallbacks["refusals_by_category"].items()))
                 + ")")
    return text


def _internal_networks_cell(m: dict) -> str:
    """Which addresses the hunt treated as the site's, in one line."""
    view = m.get("internal_networks") or {}
    return str(view.get("line") or view.get("summary") or "Internal networks: not recorded").removeprefix("Internal networks: ")


def _entity_text(entity: dict | None) -> str:
    if not entity or entity.get("value") is None:
        return "unattributed"
    return f"{entity['kind']}:{entity['value']}"


def _rank_line(f: dict) -> str:
    if f.get("rank") is None:
        return f"- Rank: not ranked ({esc('; '.join(f.get('rank_reasons') or []))})"
    position = f" (position {f['rank_position']})" if f.get("rank_position") else ""
    return (f"- Rank: score {f['rank']:g}{position} · {'reported' if f.get('reported') else 'not reported'} · "
            f"entity {esc(_entity_text(f.get('entity')))} · {esc('; '.join(f.get('rank_reasons') or []))}")


def _ranked_summary(m: dict, out: list[str]) -> list[dict]:
    """The headline for a ranked report: Confirmed, then Reported entities with their findings, then the ranked
    findings not reported. Returns every finding in report order, for the detail sections."""
    confirmed, reported, pool = ranked_sections(m)
    ordered = [*confirmed, *reported, *pool]
    number = {f["id"]: i for i, f in enumerate(ordered, 1)}
    by_id = {f["id"]: f for f in ordered}

    def table(rows: list[dict]) -> list[str]:
        lines = ["| # | Rank | Rule estimate | Severity | Time (UTC) | Entity | Rule | Claim |",
                 "|---|---:|---|---|---|---|---|---|"]
        for f in rows:
            rank = "not ranked" if f.get("rank") is None else f"{f['rank']:g}"
            lines.append(f"| [{number[f['id']]}](#f-{f['id']}) | {rank} | {f['lane']} | {f['severity']} | "
                         f"{esc(display_time(f['observed_at']) or 'Not recorded')} | "
                         f"{cell(_entity_text(f.get('entity')))} | {esc(f.get('rule_title') or f['rule_id'])} | "
                         f"{esc(labelled_claim(f, SUMMARY_CLAIM_CHARS))} |")
        if not rows:
            lines.append("| none | | | | | | | |")
        return lines

    out += ["## Findings", "",
            ("Findings are ordered by the evidence in this hunt, not by each rule's own opinion: an entity (host, "
             "account or network endpoint) is reported when it has a confirmed finding, findings in two or more "
             "ATT&CK tactics (one per rule), or three or more rules of which two fire within an hour of each other. "
             "Rules that recur on at least half the hosts across at least half the window count toward no entity. "
             "The rule estimate is each "
             "rule's own lane. Every finding is listed; none is left out."), "",
            "### Confirmed", "", "Confirmed findings are reported on their own, whatever their entity.", "",
            *table(confirmed), "", "### Reported entities", ""]
    reported_entities = [entity for entity in m["entities"] if entity["reported"]]
    for entity in reported_entities:
        out += [(f"**{entity['position']}. {esc(entity['kind'])} {code(entity['value'])}** · score "
                 f"{entity['score']:g} · confirmed {entity['confirmed']} · tactics {len(entity['tactics'])} · "
                 f"rules {entity['rules']} · co-occurring pairs {entity['cooccurrence']}"), "",
                f"- {esc('; '.join(entity['reasons']))}", "",
                *table([by_id[item] for item in entity["finding_ids"] if item in by_id]), ""]
    if not reported_entities:
        out += ["No entity meets the evidence bar.", ""]
    fleet = (m.get("ranking") or {}).get("fleet_recurring_rules") or []
    if fleet:
        out += ["Recurring fleet-wide rules (ranked lower, never removed): "
                + esc(", ".join(f"{item['rule_id']} ({item['hosts']} hosts)" for item in fleet)), ""]
    out += ["### Ranked findings (not reported)", "",
            "Findings on entities below the evidence bar, in rank order. They remain leads for review.", "",
            *table(pool), "", "## Finding details", ""]
    return ordered


def _triage_section(m: dict) -> list[str]:
    """The AI triage order: its own labelled section after the deterministic findings, which it never reorders."""
    view = m.get("ai_triage")
    if not view:
        return []
    groups = view.get("groups") or {}
    out = [f"## {esc(view['label'])}", "",
           ("A model read deterministic group cards (one per rule and primary target in a report section) and "
            "proposed which groups an analyst should see first. Within each section at most "
            f"{esc((view.get('settings') or {}).get('promote_per_lane', 'the configured number of'))} groups it "
            "assessed as likely or possible attack are listed here, likely before possible and the most buried first: "
            "triage exists to surface what the deterministic order buried. In the triage order only the findings "
            "it cited for each (at most three) move ahead; the rest of each group and every other finding keep "
            "their deterministic place. Lanes, ranks, the Reported set and citations are unchanged. This is "
            "AI-generated and unconfirmed."), "",
           f"- Status: {esc(view.get('status') or 'unknown')}"
           + (f" ({esc(view['reason'])})" if view.get("reason") else ""),
           (f"- Groups: {groups.get('total', 0)} in total, {groups.get('eligible', 0)} eligible, "
            f"{groups.get('triaged', 0)} triaged, {groups.get('not_triaged', 0)} not triaged (deterministic order "
            f"kept), {groups.get('excluded_agent', 0)} of agent proposals not triaged"),
           f"- Assessments: {esc(counts_text(groups.get('by_assessment') or {}))}",
           f"- Dropped model output: {esc(counts_text(view.get('dropped') or {}))}",
           (f"- Model: {esc((view.get('provider') or {}).get('provider') or 'unknown')}/"
            f"{esc(view.get('model') or 'unknown')} · pass {esc(view.get('pass'))} · prompt digest "
            f"`{esc(str(view.get('prompt_digest') or '')[:16])}`"), ""]
    if view.get("stale"):
        out += ["> **Stale:** the hunt's findings or order changed after this triage pass.", ""]
    if view.get("verification_error"):
        out += [(f"> **Unverified:** this view could not be checked against the hunt "
                 f"({cell(view['verification_error'])}); the deterministic order above is authoritative."), ""]
    if (view.get("last_attempt") or {}).get("status") == "failed":
        out += [f"> **A later triage attempt failed:** {cell(view['last_attempt'].get('reason') or '')}", ""]
    for section in view.get("sections") or []:
        out += [f"### {esc(section['title'])}", ""]
        if not section["promoted"]:
            out += ["No group promoted; the deterministic order stands.", ""]
            continue
        out += [("| Triage # | Group | Rule | Target | Findings | Deterministic position | Assessment | "
                 "Incident label | Rationale | Cites |"), "|---:|---|---|---|---|---:|---|---|---|---|"]
        for group in section["promoted"]:
            entity = group.get("entity") or {}
            cites = ", ".join(f"[{esc(c)}](#f-{c})" for c in group.get("cites") or [])
            out.append(f"| {group['position']} | {esc(group['group_id'])} | {esc(group['rule_id'])} | "
                       f"{cell(_entity_text(entity) if entity.get('value') else entity.get('kind') or 'unattributed')} | "
                       f"{'promoted, nothing cited' if group.get('nothing_cited') else str(group.get('moved', 0)) + ' moved'}, "
                       f"{group.get('in_deterministic_place', 0)} in deterministic place | {group['best_position']} | "
                       f"{esc(group.get('assessment'))} | "
                       f"{esc(group.get('incident_label') or '')} | {cell(group.get('rationale') or '')} | {cites} |")
        out.append("")
    return out


def _open_ends_line(incident: dict, visible: set) -> str:
    """What an incident's expansion left open, in words: each anchor (linked when shown; its reasons are under
    Investigations, Anchor accounting) and each link not fully resolved, with its status and reasons."""
    ends = incident.get("open_ends") or {}

    def anchors(key: str, words: tuple[str, str]) -> str:
        items = [str(item.get("anchor_id")) for item in ends.get(key) or []]
        if not items:
            return ""
        named = ", ".join(f"[{esc(item)}](#f-{item})" if item in visible else code(item) for item in items)
        return f"{len(items):,} {words[0] if len(items) == 1 else words[1]} ({named})"

    parts = [anchors("unexpanded_anchors", ("anchor not expanded", "anchors not expanded")),
             anchors("pending_anchors", ("anchor not yet expanded", "anchors not yet expanded")),
             anchors("partial_anchors", ("anchor expanded only in part", "anchors expanded only in part"))]
    parts = ["; ".join(part for part in parts if part)]
    if parts[0]:
        parts[0] += " (the reasons for each anchor are under Investigations, Anchor accounting)"
    else:
        parts = []
    links = ends.get("unresolved_links") or []
    if links:
        listed = "; ".join(f"{code(link.get('link_id'))} ({esc(link.get('status') or 'unresolved')}: "
                           f"{esc('; '.join(str(reason) for reason in link.get('reasons') or []) or 'no reason recorded')})"
                           for link in links)
        parts.append(f"{plural(len(links), 'link')} not fully resolved: {listed}")
    return ". ".join(parts) + "." if parts else "none"


def _gate_fact_lines(facts: dict, visible: set) -> list[str]:
    """A finding's internal gate records, as the sentences an analyst needs (see `gate_facts`), each anchor linked
    to its finding when the report shows it."""
    def finding(value) -> str:
        value = str(value)
        return f"[{esc(value)}](#f-{value})" if value in visible else code(value)

    lines = []
    reaches, total = facts["reaches"], facts["reaches_total"]
    if reaches:
        listed = "; ".join(f"from {finding(reach.get('anchor_id'))} {esc(reach_text(reach))}" for reach in reaches)
        counted = (f" ({len(reaches)} of {total} reaches listed; the JSON manifest counts them all)"
                   if total > len(reaches) else "")
        inferred = (" An inferred link is a hypothesis, not proof that the activity is the same actor's."
                    if any(reach.get("strength") != "observed" for reach in reaches) else "")
        lines.append(f"- Reached by expansion: {listed}{counted}.{inferred}")
    origin = facts["origin"]
    if origin:
        named = [f"case {code(origin['source_case_id'])}" if origin.get("source_case_id") else "",
                 f"anchor {finding(origin['source_anchor_id'])}" if origin.get("source_anchor_id") else "",
                 f"link {code(origin['source_link_id'])}" if origin.get("source_link_id") else ""]
        lines.append("- First discovered through: " + ", ".join(item for item in named if item))
    if facts["citation_unavailable"]:
        lines.append("- Citation unavailable: the records this finding rests on could not be cited.")
    if facts["agent_claim_kind"]:
        lines.append(f"- AI agent's claim kind: {esc(facts['agent_claim_kind'])}")
    if facts["agent_rationale"]:
        lines.append(f"- AI agent's rationale (AI-generated, unconfirmed): {esc(facts['agent_rationale'])}")
    for name, value in facts["other"]:
        cut = (f" … [{len(value) - OTHER_FACT_CHARS:,} more characters in the JSON manifest]"
               if len(value) > OTHER_FACT_CHARS else "")
        lines.append(f"- Other recorded fact, {esc(name.lstrip('_').replace('_', ' '))}: "
                     f"{code(value[:OTHER_FACT_CHARS])}{cut}")
    return [*lines, ""] if lines else []


def _render_body(m: dict, banner: str = BANNER) -> str:
    h = m["hunt"]
    graph = m.get("incident_graph") or {"incidents": [], "links": [], "nodes": [], "edges": []}
    link_strength = {link["id"]: link["style"] for link in graph["links"]}
    link_strength.update({
        link["id"]: link["strength"]
        for link in (m.get("investigations") or {}).get("link_accounting", [])
    })
    out = [banner, "", f"# ROMULUS technical report: hunt `{h['id']}`", "",
           f"Revision {m['revision']['number']} (`{m['revision']['id']}`)"
           + (f", supersedes `{m['revision']['supersedes']}`" if m["revision"]["supersedes"] else ""), ""]
    out += _assessment_section(m)
    out += _hypotheses_section(m) if m.get("ai_assessment") else []
    out += _other_agent_notes_section(m) if m.get("ai_assessment") else []
    out += [
           "## Outcome", "", outcome_sentence(m), "",
           "| Item | Value |", "|---|---|",
           f"| Execution state | {esc(m['execution_state'])} |",
           f"| Detection result | {esc(m['detection_result'])} |",
           (f"| Window (UTC, half-open) | {esc(display_time(h['window']['start']))} → "
            f"{esc(display_time(h['window']['end']))} |"),
           f"| Sources | {esc(', '.join(h['targets']))} |",
           f"| Internal networks | {cell(_internal_networks_cell(m))} |",
           f"| Lane counts | {esc(lane_counts_text(m['lane_counts']))} |",
           *([f"| Model investigator | {esc(m['agent'].get('status'))}: {esc(m['agent'].get('stop_reason', ''))} |"]
             if m["agent"].get("stop_reason") or m["agent"].get("status") not in (None, "disabled") else []),
           f"| AI agent | {cell(_ai_agent_cell(m))} |",
           *([f"| AI agent budget | {cell(_agent_budget_cell(m))} |"] if _agent_budget_cell(m) else []),
           *([f"| Analyst stop | {cell(stop_sentence(m))} |"] if stop_sentence(m) else []),
           (f"| Stop reason | {esc(partial_summary(m))}"
            + (" Each recorded reason is listed below. |" if m.get("stop_reason") else " |")),
           f"| Broken citations | {m['integrity']['broken_citations']} |",
           f"| Broken investigation citations | {m['integrity'].get('broken_investigation_citations', 0)} |", ""]
    if m.get("stop_reason"):
        out += ["**Stop reason, as recorded**", "", *(f"- {esc(item)}" for item in stop_reasons(m["stop_reason"])),
                ""]
    for egress in m.get("banners") or []:
        out += [f"> **Model egress:** {cell(egress)}", ""]
    if m.get("ranking") and not is_ranked(m):
        out += [(f"> **Evidence ranking unavailable:** {cell(m['ranking'].get('reason') or 'not computed')}. "
                 "Findings are ordered by each rule's own lane."), ""]
    if (m.get("internal_networks") or {}).get("warning"):
        out += [f"> **Internal networks:** {cell(m['internal_networks']['warning'])}", ""]
    if not m["integrity"]["finalizable"]:
        out += [("> **Degraded report:** one or more citations could not be resolved to retained evidence. "
                 "Those findings are listed with the broken citation marked."), ""]
    if repaired := repaired_text_note(m):
        out += [f"> {esc(repaired)}", ""]

    ranked = is_ranked(m)
    if ranked:
        ordered = _ranked_summary(m, out)
    else:
        ordered = m["findings"]
        out += ["## Findings and leads", "", "Ranked: urgent, then high, then investigative leads; by priority within a lane.", "",
                "| # | Lane | Severity | Confidence | Time (UTC) | Rule | Claim |", "|---|---|---|---|---|---|---|"]
        for i, f in enumerate(m["findings"], 1):
            out.append(f"| [{i}](#f-{f['id']}) | {f['lane']} | {f['severity']} | {f['confidence']} | "
                       f"{esc(display_time(f['observed_at']) or 'Not recorded')} | {esc(f.get('rule_title') or f['rule_id'])} | "
                       f"{esc(labelled_claim(f, SUMMARY_CLAIM_CHARS))} |")
        out.append("")

    visible = {f["id"] for f in ordered}
    if ordered:
        out += [GATE_LEGEND, ""]
    for i, f in enumerate(ordered, 1):
        heading = f"rule estimate: {f['lane']}" if ranked else f["lane"]
        out += [f'<a id="f-{f["id"]}"></a>', "", f"### {i}. {esc(f.get('rule_title') or f['rule_id'])} ({heading})", ""]
        if ranked:
            out += [_rank_line(f), ""]
        out += [
                f"**Claim.** {esc(labelled_claim(f))}", "",
                f"- Finding ID: `{f['id']}` · rule version {esc(f['rule_version'])} · claim type {esc(f['claim_type'])}",
                f"- Observed at: {esc(display_time(f['observed_at'])) if f['observed_at'] else 'Not recorded'}",
                (f"- Severity **{f['severity']}**, confidence **{f['confidence']}**, priority {f['priority']:.0f} "
                 f"({esc('; '.join(f['priority_reasons']))})"),
                f"- Analyst status: {esc(f['analyst_status'])}"]
        if f.get("provenance") == "agent":
            out.append("- Provenance: **Agent finding**, AI-generated and unconfirmed.")
        out += [f"- Entities: {esc(', '.join(f'{k}:{v} ({r})' for k, v, r in f['entities']))}", ""]
        if f.get("source_case_id"):
            # Compatibility for discovery origins stored by the earlier case investigator.
            out += [(f"- Investigator chain: [case `{esc(f['source_case_id'])}`]"
                     f"(#case-{_anchor(f['source_case_id'])})"), ""]
        if f.get("source_anchor_id"):
            strength = link_strength.get(f.get("source_link_id"), "unknown-strength")
            out += [(f"- Expansion chain: anchor `{esc(f['source_anchor_id'])}` via {esc(strength)} link "
                     f"`{esc(f.get('source_link_id') or '')}`"), ""]
        out += ["**Predicate fields (what the claim rests on)**", "", "| Field | Value | Origin |", "|---|---|---|"]
        for p in f["predicate_fields"]:
            v = json.dumps(p["value"], ensure_ascii=False)
            v = v if len(v) <= 200 else v[:199] + "…"
            out.append(f"| {esc(p['field'])} | {esc(v)} | {esc(p['origin'])} |")
        if shown := gates_shown(f["gates"]):
            out += ["", "**Admission gates**", "", ", ".join(f"{esc(k)}: {esc(v)}" for k, v in shown)]
        out += ["", *_gate_fact_lines(gate_facts(f["gates"]), visible)]
        if f["notes"]:
            out += ["**Notes**", ""] + [f"- {esc(n)}" for n in f["notes"]] + [""]
        for group in (m.get("ai_agent") or {}).get("agent_notes") or []:
            if group.get("target_kind") == "finding" and group.get("target_id") == f["id"]:
                out += ["**AI notes**", ""]
                for note in group.get("notes") or []:
                    out.append(_agent_note_line(note))
                out.append("")
        out += ["**Benign alternatives to rule out**", ""] + [f"- {esc(b)}" for b in f["benign_alternatives"]] + [""]
        out += ["**Recommended next checks**", ""] + [f"- {esc(c)}" for c in f["next_checks"]] + [""]
        out += ["**Citations**", "", "| Event | Source | Native ID | Digest | Status |", "|---|---|---|---|---|"]
        for c in f["citations"][:25]:
            out.append(f"| {esc(c['event_id'])} | {esc(c.get('target', ''))} | {esc(c.get('native_id', ''))} | "
                       f"{esc(c.get('digest', '')[:16])}… | {esc(c['status'])} |")
        if len(f["citations"]) > 25:
            out.append(f"| … | {len(f['citations']) - 25} more citations in the JSON manifest | | | |")
        out.append("")
        if f.get("raw_citations"):
            out += _raw_citation_table(f["raw_citations"])

    out += _raw_records_section(m)
    out += _mentions_section(m)
    out += _lead_board_section(m)
    out += _question_coverage_section(m)
    out += _triage_section(m)
    out += ["## Incidents", "",
            ("Incidents are connected only by observed typed links. Inferred links remain visible hypotheses and "
             "never merge incident counts."), "",
            "| Incident | Entry point | Findings | Hosts | Accounts | ATT&CK tactics | Observed edges | Inferred edges |",
            "|---|---|---:|---|---|---|---:|---:|"]
    for incident in graph["incidents"]:
        out.append(
            f"| {esc(incident['id'])} | {esc(incident['entry_point'])} | {len(incident['finding_ids'])} | "
            f"{esc(', '.join(incident['hosts']) or 'none')} | {esc(', '.join(incident['accounts']) or 'none')} | "
            f"{esc(', '.join(incident['attack_tactics']) or 'none')} | {incident['observed_edges']} | "
            f"{incident['inferred_edges']} |"
        )
    if not graph["incidents"]:
        out.append("| none | none | 0 | none | none | none | 0 | 0 |")
    multi = [incident for incident in graph["incidents"] if len(incident["finding_ids"]) > 1]
    out += ["", "**Incident narratives**", "",
            ("Template narratives built from typed fields only. Inferred links are hypotheses; gaps say what is "
             "not known."), ""]
    for incident in multi:
        out.append(f"- `{esc(incident['id'])}`")
        for sentence in incident.get("narrative", []):
            cites = " ".join(f"[{esc(c)}](#f-{c})" for c in sentence["cites"][:12])
            tag = "" if sentence["kind"] == "observed" else f"*{esc(sentence['kind'])}:* "
            out.append(f"  - {tag}{esc(sentence['text'])}" + (f" ({cites})" if cites else ""))
    if not multi:
        out.append("- No incident has more than one finding.")
    analyst = m.get("analyst_links") or []
    if analyst:
        out += ["", "**Analyst-asserted links (not proven)**", "",
                "| From | To | Relation | By | Note |", "|---|---|---|---|---|"]
        out += [f"| [{esc(a['from_finding'])}](#f-{a['from_finding']}) | [{esc(a['to_finding'])}](#f-{a['to_finding']}) "
                f"| {cell(a['relation'])} | {cell(a['actor'])} | {cell(a.get('note') or '')} |" for a in analyst]
    out += ["", "**Attack-path timelines**", ""]
    for incident in graph["incidents"]:
        timeline = " → ".join(f"[{esc(item)}](#f-{item})" for item in incident["timeline"])
        out += [f"- `{esc(incident['id'])}`: {timeline}",
                f"  - Open ends: {_open_ends_line(incident, visible)}"]
    if not graph["incidents"]:
        out.append("- No reportable findings or leads formed an incident.")
    out += ["", "**Expansion links**", "",
            "| Link | Anchor | Targets | Type | Style | Status | Key | Evidence |",
            "|---|---|---|---|---|---|---|---|"]
    for link in graph["links"]:
        out.append(
            f"| {esc(link['id'])} | {esc(link['anchor_finding_id'])} | "
            f"{esc(', '.join(link['target_finding_ids']) or 'none')} | {esc(link['link_type'])} | "
            f"{esc(link['style'])} | {esc(link['status'])} | "
            f"{esc(json.dumps(link['key'], ensure_ascii=False, sort_keys=True))} | "
            f"{esc(', '.join(link['evidence_ids']) or 'none')} |"
        )
    if not graph["links"]:
        out.append("| none | none | none | none | none | none | none | none |")
    out.append("")
    if graph.get("agent_links"):
        out += ["**Agent hypothesis edges**", "",
                "These proposed relationships are hypotheses; they never join or alter incidents.", "",
                "| From | To | Relation | Style | Rationale |", "|---|---|---|---|---|"]
        refs, numbers = (m.get("ai_assessment") or {}).get("references") or {}, ai_refs.report_numbers(m)
        out += [f"| `{esc(link['from'])}` | `{esc(link['to'])}` | {esc(link['relation'])} | "
                f"Agent hypothesis | {ai_refs.markdown(link['rationale'], refs, numbers, cell, code)}"
                f"{cell(_raw_cites_suffix(link.get('cites')))} |"
                for link in graph["agent_links"]]
        out.append("")

    investigations = m.get("investigations") or {
        "summary": {}, "seed_partition": {}, "cases": [], "unworked_seed_ids": [],
        "model_contribution": {}, "incomplete_case_ids": [], "analyst_flags": [],
    }
    inv_summary = investigations["summary"]
    partitions = investigations["seed_partition"]
    contributions = investigations["model_contribution"]
    expansion_accounting = investigations.get("anchor_accounting")
    intro = (("Deterministic expansion records every anchor and link without model judgment.")
             if expansion_accounting else
             ("Model conclusions are recorded as cited analyst guidance. They remain separate from deterministic "
              "machine claims, lanes, and coverage results."))
    out += [
        "## Investigations", "", intro, "",
        "| Item | Value |", "|---|---|",
        f"| Status | {esc(inv_summary.get('status', 'unknown'))} |",
        f"| Agent mode | {esc(inv_summary.get('mode', 'model'))} |",
        f"| Cases | {inv_summary.get('cases', 0)} |",
        f"| Model calls | {contributions.get('model_calls', 0)} |",
        f"| Pivot steps | {contributions.get('pivot_steps', 0)} |",
        f"| Partial pivot steps | {inv_summary.get('partial_pivots', 0)} |",
        f"| Rejected pivot proposals | {max(0, contributions.get('pivot_proposals', 0) - contributions.get('pivot_steps', 0))} |",
        f"| Pivot-discovered candidates | {contributions.get('contributed_candidates', inv_summary.get('contributed_candidates', 0))} |",
        f"| Unworked seeds | {inv_summary.get('unworked_count', 0)} |",
        f"| Analyst flags | {inv_summary.get('analyst_flags', 0)} |",
        f"| Deterministic fallbacks | {inv_summary.get('deterministic_fallbacks', 0)} |",
        f"| Constraint defects | {inv_summary.get('constraint_defects', 0)} |",
        f"| Menu options hidden by cap | {inv_summary.get('menu_hidden_options', 0)} |", "",
    ]
    if expansion_accounting:
        out += ["**Anchor accounting**", "",
                f"- Expanded complete: {esc(', '.join(expansion_accounting['expanded_complete']) or 'none')}",
                f"- Expanded partial: {esc(', '.join(expansion_accounting['expanded_partial']) or 'none')}",
                f"- Unexpanded: {esc(', '.join(expansion_accounting['unexpanded']) or 'none')}",
                f"- Pending: {esc(', '.join(expansion_accounting['pending']) or 'none')}", ""]
        for anchor in expansion_accounting["anchors"]:
            out.append(
                f"- `{esc(anchor['id'])}` depth {anchor['depth']} · **{esc(anchor['status'])}** · "
                f"{esc('; '.join(anchor['reasons']) or 'no gaps')}"
            )
        out.append("")
    else:
        out += ["**Seed accounting**", "",
                f"- Concluded: {esc(', '.join(partitions.get('concluded', [])) or 'none')}",
                f"- Assigned but unfinished: {esc(', '.join(partitions.get('assigned_unfinished', [])) or 'none')}",
                f"- Unassigned: {esc(', '.join(partitions.get('unassigned', [])) or 'none')}", ""]
    analyst_flags = investigations.get("analyst_flags") or []
    if analyst_flags:
        out += ["**Analyst review required**", ""]
        for flag in analyst_flags:
            out.append(
                f"- Case {esc(flag.get('case_id', 'unknown'))}: {esc(flag.get('message', ''))}"
            )
        out.append("")
    for case in investigations["cases"]:
        out += [
            f'<a id="case-{_anchor(case["id"])}"></a>', "",
            f"### Case {esc(case['id'])}: {esc(case['title'])}", "",
            f"- Status: **{esc(case['status'])}** · steps {case['steps_used']}/{case['step_budget']}",
            f"- Seeds: {esc(', '.join(case['seed_candidate_ids']) or 'none (spawned case)')}",
            f"- Entities: {esc(json.dumps(case['entities'], ensure_ascii=False, sort_keys=True))}",
            f"- Hypotheses: {esc('; '.join(case['hypotheses']) or 'none')}",
            (f"- Menu cap: {case.get('menu_cap', {}).get('hidden_options', 0)} hidden option(s) across "
             f"{case.get('menu_cap', {}).get('steps_capped', 0)} capped step(s)"),
        ]
        chosen_options = case.get("chosen_options") or []
        if chosen_options:
            out += ["", "**Chosen option chain**", ""]
            for choice in chosen_options:
                suffix = " · deterministic fallback" if choice.get("deterministic_fallback") else ""
                out.append(
                    f"- Step {choice['n']}: `{esc(choice['id'])}` — {esc(choice['description'])}{suffix}"
                )
                if choice.get("fallback_note"):
                    out.append(f"  - Fallback note: {esc(choice['fallback_note'])}")
        contributed = case.get("contributed_candidate_ids") or []
        if contributed:
            links = ", ".join(f"[{esc(candidate)}](#f-{candidate})" for candidate in contributed)
            out.append(f"- Pivot-discovered machine candidates: {links}")
        conclusion = case.get("conclusion")
        if conclusion:
            out += ["", "**Model conclusion (separate from machine decision)**", "",
                    f"- Conclusion: {esc(conclusion.get('model_conclusion', ''))}",
                    f"- Reasoning: {esc(conclusion.get('reasoning', ''))}",
                    f"- Cited evidence: {esc(', '.join(conclusion.get('evidence_ids') or []) or 'none')}",
                    f"- Benign alternatives: {esc('; '.join(conclusion.get('benign_alternatives') or []) or 'none')}",
                    "- This is a model assessment; it does not alter any deterministic claim or lane."]
        out += ["", "**Pivot chain**", ""]
        if not case["pivot_steps"]:
            out.append("- No pivot steps recorded.")
        for step in case["pivot_steps"]:
            result = step.get("result") or {}
            out += [
                (f"- Step {step['n']}: `{esc(step.get('tool') or 'unknown')}` · "
                 f"{'accepted' if step['accepted'] else 'rejected'}"),
                f"  - Hypothesis: {esc(step.get('hypothesis') or '')}",
                f"  - Cited evidence: {esc(', '.join(step.get('evidence_ids') or []) or 'none')}",
                f"  - Arguments: {esc(json.dumps(step.get('arguments') or {}, ensure_ascii=False, sort_keys=True))}",
                f"  - Result: {esc(json.dumps(result, ensure_ascii=False, sort_keys=True))}",
            ]
            coverage = result.get("coverage") or []
            if coverage:
                out.append("  - Covered/partial ranges (UTC; outer bounds are attempted ranges):")
                for segment in coverage:
                    reasons = "; ".join(segment.get("reasons") or []) or "none"
                    out.append(
                        f"    - {esc(segment.get('target', 'unknown'))}: "
                        f"{esc(segment.get('start', ''))} → {esc(segment.get('end', ''))} · "
                        f"**{esc(segment.get('status', 'unknown'))}** · "
                        f"returned {segment.get('returned', 0)}/{esc(segment.get('total'))} · "
                        f"reasons: {esc(reasons)}"
                    )
                    covered = segment.get("covered_ranges") or []
                    if covered:
                        out.append("      - Fully covered subranges:")
                        for item in covered:
                            left = "[" if item.get("start_inclusive", True) else "("
                            right = "]" if item.get("end_inclusive", False) else ")"
                            out.append(
                                f"        - {left}{esc(item.get('start', ''))}, "
                                f"{esc(item.get('end', ''))}{right}: {esc(item.get('reason', ''))}"
                            )
                    unresolved = segment.get("unresolved_ranges") or []
                    if unresolved:
                        out.append("      - Unresolved subranges:")
                        for item in unresolved:
                            left = "[" if item.get("start_inclusive", True) else "("
                            right = "]" if item.get("end_inclusive", False) else ")"
                            out.append(
                                f"        - {left}{esc(item.get('start', ''))}, "
                                f"{esc(item.get('end', ''))}{right}: {esc(item.get('reason', ''))}"
                            )
            if step.get("rejection"):
                out.append(f"  - Rejection: {esc(step['rejection'])}")
        out.append("")

    out += _recommendations_section(m)
    out += _indicators_section(m)
    questions = m.get("question_coverage")
    if questions is not None:
        # a question hunt records no rule cells: an empty rule table, an empty gap table and an empty table of
        # data not assessed would read as a search with no blind spot. Its coverage is its question runs,
        # counted here; the internal-network and baseline blocks below are printed as for any hunt
        out += ["## Coverage", "",
                *[line for item in m["coverage"].get("notes") or [] for line in (esc(item["note"]) + ".", "")],
                (f"{cell(question_non_answer_text(questions))}. Question coverage lists the runs with their "
                 "source, state, N, U and reason. ROMULUS reports what it finds and never claims that nothing "
                 "is there: a question it did not ask, or asked and could not answer, is a blind spot, and what "
                 "it would have found is unknown, not absent.")]
    else:
        out += ["## Coverage", "",
                ("What each rule searched. ROMULUS reports what it finds and never claims that nothing is there. "
                 "`searched in full` says every partition in scope was evaluated and none matched; it is a statement "
                 "about the search, not about the network, and data no rule could read is listed under Data not "
                 "assessed. `searched in part` means at least one partition was partial, "
                 "failed, or had records missing required fields: those blind spots are listed under Coverage gaps. "
                 "`not assessable by design` marks rules that identify behaviour from text (argv, script content, log "
                 "messages, self-reported user agents): they flag what they find and cannot show absence. Each rule row "
                 "states what, if any, complementary assurance exists."), "",
                "| Rule | Records evaluated | Search result | Cell states |", "|---|---|---|---|"]
        for r in m["coverage"]["rules"]:
            out.append(f"| {esc(r['rule_id'])} | {r['records_evaluated']} | {esc(r['search_result'])} | "
                       f"{esc(counts_text(r['states']))} |")
    network_coverage = m["coverage"].get("internal_networks") or {}
    if coverage_shown(network_coverage):
        out +=["", "### Internal-network coverage", "", esc(network_coverage["summary"])]
    baseline = m["coverage"].get("baseline") or {}
    baseline_specs = baseline.get("specs") or []
    if baseline_specs:
        out += ["", "### Baseline snapshot", "",
                (f"Snapshot digest: `{esc(baseline.get('snapshot_digest') or 'not frozen')}`; "
                 f"snapshot status: **{esc(baseline.get('snapshot_status', 'unknown'))}**; "
                 f"stage status: **{esc(baseline.get('stage_status', 'unknown'))}**."), "",
                "| Spec | Status | Unresolved observations | Verdict counts |",
                "|---|---|---:|---|"]
        for spec in baseline_specs:
            out.append(
                f"| {esc(spec['id'])} | {esc(spec['status'])} | {spec['unresolved_count']} | "
                f"{esc(counts_text(spec['verdicts']))} |"
            )
    if baseline.get("history_held"):
        out += ["", f"**Baseline history held back:** {esc(baseline['history_held'])}"]
    if questions is None:
        gaps = m["coverage"].get("gaps") or []
        out += ["", "### Coverage gaps", "",
                ("Every source partition or link where at least one rule was not fully searched, and why. These are the "
                 "hunt's blind spots."), "",
                "| Target | Partition | Rules searched in part | Reasons |", "|---|---|---|---|"]
        for gap in gaps:
            rules = gap["rules"]
            named = (f"every rule evaluated there ({len(rules)})" if gap.get("every_rule_there")
                     else ", ".join(f"{rule} ({state})" for rule, state in rules.items()))
            out.append(f"| {cell(gap['target'])} | {cell(gap['partition'])} | {cell(named)} | "
                       f"{cell('; '.join(gap['reasons']))} |")
        if not gaps:
            out.append("| none | none | none | none |")
        unassessed = m["coverage"].get("not_assessed") or []
        out += ["", "### Data not assessed", "",
                "Data in scope that no rule evaluated. It was not searched and is not counted as evaluated.", "",
                "| Target | Dataset | Records | Count scope | Reason |", "|---|---|---|---|---|"]
        for item in unassessed:
            records = "unknown" if item.get("records") is None else item["records"]
            out.append(f"| {cell(item['target'])} | {cell(item.get('dataset') or 'any')} | {cell(records)} | "
                       f"{cell(item['count_scope'])} | {cell(item['reason'])} |")
        if not unassessed:
            out.append("| none | none | 0 | none | none |")
        if notes := m["coverage"].get("notes"):
            out += ["", "### Coverage notes", "",
                    "About records that were retrieved and evaluated. These are not gaps.", ""]
            out += [f"- {esc(item['target'])}: {esc(item['note'])}" for item in notes]
    out += ["", (f"Context-only items (not listed above): {m['context_items']}. They remain in the JSON manifest "
                 "and the database."), "",
            "## Versions", "", fence(json.dumps(m["versions"], indent=2, sort_keys=True), "json"), ""]
    return "\n".join(out)


def iter_render(m: dict, banner: str = BANNER, *, host_rows=None, visibility_rows=None):
    """Render host appendices incrementally; the resolver reads the manifest's immutable references."""
    yield _render_body(m, banner)
    zeek_links = [link for link in (m.get("investigations") or {}).get("link_accounting", [])
                  if link.get("link_type") in {"zeek_uid", "zeek_file", "certificate", "address_host"}]
    if zeek_links:
        yield "\n## Zeek evidence links\n\n"
        for link in zeek_links:
            yield f"- {cell(link['link_type'])} ({cell(link['strength'])}), {cell(link['status'])}: "                   f"{cell('; '.join(link.get('reasons', [])))}. Evidence: {cell(', '.join(link['evidence_ids']))}\n"
    if visibility := m["coverage"].get("zeek_visibility"):
        ref = visibility["snapshot"]
        if ref.get("published") is False:
            yield ("\n## Zeek sensor visibility\n\nNo visibility appendix was published for this hunt: sensor visibility "
                   "is unresolved.\n\n")
        else:
            yield f"\n## Zeek sensor visibility\n\nComplete immutable appendix: [{ref['filename']}]({ref['filename']}) "               f"({ref['count']} statements).\n\n"
        for note in [*visibility.get("notes", []), *visibility.get("unresolved", [])]:
            yield f"- {cell(note)}\n"
        if visibility_rows is not None:
            count = 0
            for row in visibility_rows(ref):
                yield f"- {cell(row['reason'])}\n"
                count += 1
            if count != ref["count"]:
                raise ValueError("Zeek visibility appendix differs from its manifest")
        else:
            yield "\nPreview only; the complete statements are in the referenced appendix.\n\n"
            for row in visibility.get("preview", []):
                yield f"- {cell(row['reason'])}\n"
    fleets = [finding for finding in m["findings"] if "fleet_hosts" in finding]
    if not fleets:
        yield "\n"+banner+"\n"
        return
    if host_rows is None:
        raise ValueError("This manifest references fleet host appendices; a host-stream resolver is required")
    yield "\n## Fleet host appendix\n\n"
    for finding in fleets:
        ref = finding["fleet_hosts"]
        members, column = {"external_address": ("outside addresses", "Outside address"),
                           "internal_address": ("internal addresses", "Internal address"),
                           }.get(finding.get("fleet_member_kind"), ("reporting hosts", "Host"))
        yield (f"### Finding {cell(finding['id'])}\n\n"
               f"{ref['count']} of {ref['expected_count']} {members} retained. "
               f"{column} list {'complete' if ref['complete'] else 'partial'}. "
               f"Manifest appendix: `{ref['filename']}`.\n\n"
               f"| {column} | First recorded event ID |\n|---|---|\n")
        count = 0
        for row in host_rows(ref):
            yield f"| {cell(row['host'])} | {cell(row['first_event_id'])} |\n"
            count += 1
        if count != ref["count"]:
            raise ValueError("Fleet host appendix is incomplete or differs from its manifest")
        yield "\n"
    yield banner+"\n"


def render(m: dict, banner: str = BANNER, *, host_rows=None, visibility_rows=None) -> str:
    """Convenience renderer; file/download callers use iter_render to stream large appendices."""
    return "".join(iter_render(m, banner, host_rows=host_rows, visibility_rows=visibility_rows))
