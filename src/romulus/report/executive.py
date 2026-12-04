"""Executive Word document rendered from the same immutable report manifest.

Layout: a title page, the bottom line, the hunt's scope, key findings (confirmed or urgent ones first, on their own),
the attack-path picture, the AI assessment and the AI triage view (each labelled as AI output), the mention pool
(labelled as mentions, never as findings), recommendations, coverage limitations (summarised by class; the technical
report lists every gap and row), and an index of every finding.

It formats the manifest and never re-evaluates it. Nothing reportable is left out: sections that show a bounded
selection say how many items they do not show and where those are, and the finding index lists every finding. All
manifest text is untrusted and is written only as escaped text nodes (see `romulus.report.ooxml`).
"""
import json
import re
from collections import Counter
from typing import NamedTuple
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from romulus.detect.netdef import coverage_shown
from romulus.evidence.raw_citation import RAW_LABEL_PLURAL
from romulus.report import ai_refs, attack_path, ooxml
from romulus.report.markdown import (
    BANNER,
    MENTION_SECTION_TITLE,
    NARRATIVE_EMPTY,
    NARRATIVE_NOTE,
    NARRATIVE_TITLE,
    PRIORITY_TITLES,
    checker_text,
    cite_text,
    claim_text,
    clauses,
    counts_text,
    display_time,
    indicator_files,
    is_ranked,
    labelled_claim,
    narrative_context_reason,
    narrative_heading,
    narrative_muted,
    narrative_step_label,
    narrative_step_text,
    narrative_steps_more,
    narrative_support,
    narrative_weak_reason,
    open_ends_words,
    outcome_sentence,
    partial_summary,
    plural,
    ranked_sections,
    recommendation_findings,
    recommendation_reasons,
    recommendations_intro,
    repaired_text_note,
)
from romulus.report.mentions import coverage_lines, snippet
from romulus.report.ooxml import LANE_COLORS, MUTED_COLOR, cell, paragraph, run
from romulus.report.questions import non_answer_text as question_non_answer_text
from romulus.report.questions import non_answer_total as question_non_answer_total
from romulus.report.questions import pick_entries as question_pick_entries
from romulus.report.questions import pick_text as question_pick_text
from romulus.report.questions import state_counts as question_state_counts

_WORD = ooxml.W_NS
# the findings described in full under Key findings, in report order (confirmed or urgent first); every finding is
# listed in the finding index whatever this is
KEY_FINDING_DETAILS = 40
# the top of the mention pool the executive report lists, and the characters of text shown around each match
EXECUTIVE_MENTIONS = 25
EXECUTIVE_MENTION_CHARS = 160
# the top of a question hunt's lead board the executive report lists, and the characters of a row key shown
EXECUTIVE_LEADS = 25
EXECUTIVE_LEAD_KEY_CHARS = 160
# sources named per sentence about what orient found on them (the rest are counted)
EXECUTIVE_SOURCES_NAMED = 10
# recommended checks gathered from the findings when no recommendation set is in the manifest
EXECUTIVE_CHECKS = 25
# findings named per recommendation (the rest are counted; the technical report lists more)
EXECUTIVE_RECOMMENDATION_FINDINGS = 8
# narrative sentences shown per drawn incident, hypothesis links listed, analyst links listed
INCIDENT_SENTENCES = 12
HYPOTHESIS_LINKS = 40
ANALYST_LINKS = 20
# agent hypotheses listed, analyst review flags listed, notes shown per described finding
AGENT_HYPOTHESES = 25
ANALYST_FLAGS = 20
FINDING_NOTES = 5
# characters of a structured version value shown (the technical report holds it whole)
VERSION_CHARS = 600
# Coverage gaps and data not assessed are summarised here: counts by class (at most COVERAGE_CLASSES, the rest
# counted together), then COVERAGE_ROWS example rows, each cell cut at COVERAGE_CELL_CHARS. The technical report
# lists every row in full.
COVERAGE_CLASSES = 8
COVERAGE_ROWS = 5
COVERAGE_CELL_CHARS = 300
ANCHOR_STATUS = {"expanded_complete": "expanded in full", "expanded_partial": "expanded in part",
                 "unexpanded": "not expanded", "pending": "not yet expanded"}
FINDING_INDEX_TITLE = "Appendix A: every finding"
ATTACK_PATH_TITLE = "Attack path"
NO_ATTACK_PATH = "No reportable finding formed an incident, so there is no attack path to draw."
AI_LABEL = ("AI-generated: a model's reading of the cited evidence, not confirmed by an analyst. The deterministic "
            "findings above do not depend on it.")
NO_AI_ASSESSMENT = ("This report carries no AI assessment: none is stored for this hunt. The incident accounts under "
                    "Attack path are template narratives built from typed fields only.")
LANE_TITLES = {"urgent": "Urgent findings", "high": "High findings", "lead": "Investigative leads"}
_FIXED_TIME = (1980, 1, 1, 0, 0, 0)
_FLUSH_BYTES = 1 << 16
_PICTURE_WIDTH_EMU = int(6.5 * ooxml.EMU_PER_INCH)


class _Body:
    """The document body, streamed into its package part in chunks."""

    def __init__(self, stream):
        self.stream, self.chunks, self.size = stream, [], 0

    def add(self, xml: str) -> None:
        self.chunks.append(xml)
        self.size += len(xml)
        if self.size >= _FLUSH_BYTES:
            self.flush()

    def flush(self) -> None:
        self.stream.write("".join(self.chunks).encode("utf-8"))
        self.chunks, self.size = [], 0

    def p(self, value, *, style=None, bold=False, italic=False, color=None, keep_next=False, page_break=False,
          align=None):
        self.add(paragraph(run(value, bold=bold, italic=italic, color=color), style=style, keep_next=keep_next,
                           page_break_before=page_break, align=align))

    def runs(self, runs: str, *, style=None, keep_next=False):
        self.add(paragraph(runs, style=style, keep_next=keep_next))

    def heading(self, value, level: int = 1, *, page_break=False):
        self.add(paragraph(run(value), style=f"Heading{level}", page_break_before=page_break))

    def table(self, header: list[str], widths: list[int], rows) -> int:
        """A grid table; each cell value is text (from the manifest, escaped) or a renderer `Badge`. Returns the row
        count."""
        self.add(ooxml.table_start(widths, header))
        count = 0
        for values in rows:
            cells = []
            for value, width in zip(values, widths, strict=True):
                if isinstance(value, Badge):
                    cells.append(cell(paragraph(run(value.text, bold=True, color=value.color), style="TableText"),
                                      width, fill=value.fill))
                else:
                    cells.append(cell(paragraph(run(value), style="TableText"), width))
            self.add(ooxml.table_row(cells))
            count += 1
        if not count:
            self.add(ooxml.table_row([cell(paragraph(run("none"), style="TableText"), width) for width in widths]))
        self.add(ooxml.TABLE_END)
        # a paragraph after every table keeps two tables from merging and gives Word a place for the cursor
        self.add(paragraph(style="TableText"))
        return count


class Badge(NamedTuple):
    """A coloured table cell. Its colours come from the renderer's palette, never from the manifest, and the writer
    accepts only six-digit colours in attributes."""
    text: str
    fill: str
    color: str = "FFFFFF"


def _lane_badge(lane) -> Badge | str:
    color = LANE_COLORS.get(str(lane))
    return Badge(str(lane), color) if color else str(lane)


def _time(value) -> str:
    return display_time(value) or "not recorded"


def _where(finding: dict, ranked: bool) -> str:
    if ranked:
        entity = finding.get("entity") or {}
        return f"{entity.get('kind')}:{entity.get('value')}" if entity.get("value") is not None else "unattributed"
    entities = finding.get("entities") or []
    hosts = [str(item[1]) for item in entities if len(item) > 1 and item[0] == "host"]
    if hosts:
        return ", ".join(hosts[:3]) + (f" and {len(hosts) - 3} more" if len(hosts) > 3 else "")
    if entities and len(entities[0]) > 1:
        return f"{entities[0][0]}:{entities[0][1]}"
    return "no entity recorded"


def report_order(m: dict) -> list[tuple[str, str, list[dict]]]:
    """The findings in report order, as (section title, section intro, findings). Every finding is in exactly one
    section: confirmed, reported and ranked-pool sections for a ranked report, lanes otherwise."""
    if is_ranked(m):
        confirmed, reported, pool = ranked_sections(m)
        return [("Confirmed", "Confirmed findings, reported on their own whatever their entity.", confirmed),
                ("Reported entities", "Findings on entities that meet the evidence bar, in rank order.", reported),
                ("Ranked findings (not reported)", "Leads below the evidence bar, in rank order.", pool)]
    by_lane: dict[str, list[dict]] = {}
    for finding in m["findings"]:
        by_lane.setdefault(finding["lane"], []).append(finding)
    sections = []
    for lane, findings in by_lane.items():
        intro = ("Strong indicators, reported on their own." if lane == "urgent" else
                 "Findings an analyst should review." if lane == "high" else
                 "Investigative leads for review." if lane == "lead" else "")
        sections.append((LANE_TITLES.get(lane, f"Findings in lane {lane}"), intro, findings))
    return sections


def _numbers(sections) -> dict[str, int]:
    numbers, index = {}, 0
    for _title, _intro, findings in sections:
        for finding in findings:
            index += 1
            numbers[finding["id"]] = index
    return numbers


def _title_page(body: _Body, m: dict, technical_name: str) -> None:
    hunt, revision = m["hunt"], m.get("revision") or {}
    body.p(BANNER, style="Banner")
    body.p("ROMULUS executive report", style="Title")
    body.p(f"Hunt {hunt['id']} — revision {revision.get('number')}", style="Subtitle")
    window = hunt.get("window") or {}
    rows = [("Hunt window (UTC)", f"{_time(window.get('start'))} to {_time(window.get('end'))}"),
            ("Sources", ", ".join(str(target) for target in hunt.get("targets") or []) or "none recorded"),
            ("Execution state", m.get("execution_state")), ("Detection result", m.get("detection_result")),
            ("Report revision", revision.get("id") or revision.get("number")),
            ("Generated by", m.get("generated_by")),
            ("Technical report", technical_name)]
    body.table(["Item", "Value"], [2600, 6760], ([label, "" if value is None else str(value)] for label, value in rows))
    body.p("This report summarises the hunt for leadership. The technical report holds every finding's evidence, "
           "citations and the full coverage tables.", style="Muted")


def _board_mentions(board: dict | None) -> str:
    """The bottom line's mentions value when the mention sweep kept none. A question hunt asks mention questions
    instead, and their hits are entries on its lead board: the row says so and counts them."""
    if board is None:
        return "not part of this report"
    count = int((board.get("by_kind") or {}).get("mention", 0))
    return (f"{count} mention entr{'y' if count == 1 else 'ies'} on the lead board; the mention sweep did not run "
            "for this hunt (Question coverage lists the mention questions asked)")


def _bottom_line(body: _Body, m: dict, technical_name: str, sections, plan: dict) -> None:
    body.heading("Bottom line up front", page_break=True)
    body.p(outcome_sentence(m), style="Callout")
    deterministic = [finding for finding in m["findings"] if finding.get("provenance", "deterministic") != "agent"]
    lanes = Counter(finding["lane"] for finding in deterministic)
    agent = len(m["findings"]) - len(deterministic)
    mentions = m.get("mentions")
    coverage = m.get("coverage") or {}
    assessment = m.get("ai_assessment") or {}
    counts = plan["counts"]
    multi_step = sum(len(item.get("finding_ids") or []) > 1
                     for item in (m.get("incident_graph") or {}).get("incidents") or [])
    rows = [[_lane_badge(lane), str(lanes[lane])] for lane in ("urgent", "high", "lead")]
    rows += [[_lane_badge(lane), str(count)] for lane, count in sorted(lanes.items())
             if lane not in ("urgent", "high", "lead")]
    rows += [["Findings the AI agent added (unconfirmed)", str(agent)],
             ["Incidents (linked by observed evidence)",
              f"{counts['incidents']} ({multi_step} with more than one finding)"],
             ["Mentions kept (text records contain, not findings)",
              f"{mentions['total']} ({mentions.get('status_text') or mentions.get('status')})" if mentions
              else _board_mentions(m.get("lead_board"))]]
    if (questions := m.get("question_coverage")) is not None:
        # a question hunt records no rule cells, so partitions searched in part and rows no rule read are not
        # what it left unexamined: the question runs that are not negatives are
        rows += [["Question runs that are not negatives (see Question coverage)",
                  f"{question_non_answer_total(questions)} of {questions.get('total', 0)}"]]
    else:
        rows += [["Coverage gaps (partitions not fully searched)", str(len(coverage.get("gaps") or []))],
                 ["Data not assessed (rows)", str(len(coverage.get("not_assessed") or []))]]
    rows += [["AI assessment status", "AI-generated, unconfirmed" if assessment.get("source") == "agent" else
              "template narrative" if assessment else "none"],
             ["Report integrity", "complete" if m["integrity"]["finalizable"] else "degraded"]]
    if (board := m.get("lead_board")) is not None:
        # a question hunt's hits are lead entries, not findings
        rows.insert(0, ["Lead entries (question engine; leads, not judged findings)", str(board["total"])])
    body.table(["Measure", "Count"], [6200, 3160], rows)
    if not m["integrity"]["finalizable"]:
        body.p("Degraded report: incomplete evidence or host lists are identified in the technical report.",
               style="Callout")
    if repaired := repaired_text_note(m):
        body.p(repaired, style="Callout")
    first = next((findings for _title, _intro, findings in sections if findings), [])
    urgent = sum(finding["lane"] == "urgent" for finding in m["findings"])
    if urgent:
        body.p(f"Act first on the {plural(urgent, 'urgent or confirmed finding')} under Key findings; each lists the "
               "checks its rule recommends.")
    elif first:
        body.p("Review the findings under Key findings in the order shown; each lists the checks its rule "
               "recommends.")
    if m.get("question_coverage") is not None:
        body.p(f"Technical report: {technical_name}. This contains the lead entries the report carries, with their "
               "rows and reproducing queries, and the question runs with their states.")
    else:
        body.p(f"Technical report: {technical_name}. This contains the full findings, citations and coverage gaps.")


def _scope(body: _Body, m: dict, technical_name: str) -> None:
    hunt = m["hunt"]
    body.heading("Hunt scope")
    window = hunt.get("window") or {}
    body.p(f"ROMULUS searched {', '.join(str(target) for target in hunt.get('targets') or []) or 'no recorded source'} "
           f"from {_time(window.get('start'))} to {_time(window.get('end'))} (half-open window).")
    if hunt.get("hypothesis"):
        body.p(f"Hunt hypothesis: {hunt['hypothesis']}")
    questions = m.get("question_coverage")
    if m.get("stop_reason") or m.get("execution_state") != "completed_within_scope":
        # the summary in classes with counts; the technical report lists every recorded reason in full
        body.p(partial_summary(m) + f" {technical_name} lists every recorded reason under Outcome and "
               + ("the question runs by state under Question coverage." if questions is not None
                  else "every gap under Coverage."))
    for egress in m.get("banners") or []:
        body.p(f"Model egress: {egress}", style="Muted")
    network = (m.get("internal_networks") or {})
    if network.get("warning"):
        body.p(f"Internal networks: {network['warning']}", style="Callout")
    network_coverage = (m.get("coverage") or {}).get("internal_networks") or {}
    if coverage_shown(network_coverage):
        body.heading("Internal-network coverage", 2)
        body.p(network_coverage["summary"])
    if questions is not None:
        # a question hunt's coverage is by question and source: what it did not answer is counted by run state
        body.p(f"Not asked, or asked and not answered: {question_non_answer_text(questions)}. Question coverage, "
               f"under Lead board, counts them by state and {technical_name} lists the runs; what a question did "
               "not answer is unknown, not absent.")
        return
    coverage = m.get("coverage") or {}
    body.p(f"Not examined, or examined only in part: {plural(len(coverage.get('gaps') or []), 'coverage gap')} and "
           f"{plural(len(coverage.get('not_assessed') or []), 'row')} of data not assessed. Coverage limitations "
           f"summarises them and {technical_name} lists every one; what was not searched is unknown, not absent.")


def _finding_card(body: _Body, finding: dict, number: int, ranked: bool, technical_name: str) -> None:
    body.add(paragraph(run(f"{number}. {finding.get('rule_title') or finding['rule_id']}"), style="Heading3"))
    lane = finding["lane"]
    badge = run(str(lane).upper(), bold=True, color=LANE_COLORS.get(str(lane)))
    estimate = "rule estimate" if ranked else "lane"
    body.runs(badge + run(f" ({estimate}) · severity {finding.get('severity')} · confidence "
                          f"{finding.get('confidence')} · {_where(finding, ranked)} · observed "
                          f"{_time(finding.get('observed_at'))} · finding {finding['id']} · rule {finding['rule_id']}",
                          color=MUTED_COLOR))
    if finding.get("provenance") == "agent":
        body.p(f"{finding.get('label') or 'Agent finding'}: proposed by the AI agent, not confirmed.",
               style="AiCallout")
    body.p(claim_text(finding))
    if raws := finding.get("raw_citations"):
        # source references only: the record text stays in the technical report, fenced
        shown = ", ".join(f"{raw.get('target', '')}/{raw.get('native_id', '')}" if raw["status"] == "retained"
                          else f"{raw['id']} ({raw['status']})" for raw in raws[:5])
        more = f", and {len(raws) - 5} more" if len(raws) > 5 else ""
        body.p(f"Cites {len(raws)} {RAW_LABEL_PLURAL}. Sources: {shown}{more}. Their text is in {technical_name}.",
               style="Muted")
    if ref := finding.get("fleet_hosts"):
        amount = str(ref["count"]) if ref["complete"] else f"{ref['count']} of {ref['expected_count']}"
        side = {"external_address": "outside", "internal_address": "internal"}.get(finding.get("fleet_member_kind"))
        if side:
            body.p(f"{amount} {side} addresses retained; {side} address list "
                   f"{'complete' if ref['complete'] else 'partial'}. See {technical_name}, Fleet host "
                   f"appendix, finding {finding['id']}, for every retained {side} address.")
        else:
            body.p(f"{amount} reporting hosts retained; host list {'complete' if ref['complete'] else 'partial'}. "
                   f"See {technical_name}, Fleet host appendix, finding {finding['id']}, for every retained host.")
    for check in finding.get("next_checks") or []:
        body.p("Recommended check: " + str(check), style="ListLine")
    notes = finding.get("notes") or []
    for note in notes[:FINDING_NOTES]:
        body.p("Note: " + str(note), style="ListLine")
    if len(notes) > FINDING_NOTES:
        body.p(f"{len(notes) - FINDING_NOTES} more note(s) on this finding are in {technical_name}.", style="Muted")


def _key_findings(body: _Body, m: dict, sections, numbers: dict, technical_name: str) -> None:
    ranked = is_ranked(m)
    body.heading("Key findings")
    if ranked:
        body.p("Findings are ordered by the evidence in this hunt. The lane shown is each rule's own estimate; "
               "ranking orders and groups findings and leaves none out.")
    else:
        body.p("Urgent findings come first and are reported on their own; then high findings, then investigative "
               "leads, by priority within a lane.")
        if m.get("ranking"):
            body.p(f"Evidence ranking unavailable: {m['ranking'].get('reason') or 'not computed'}. Findings are "
                   "ordered by each rule's own lane.", style="Callout")
    budget = KEY_FINDING_DETAILS
    for title, intro, findings in sections:
        body.heading(title, 2)
        if intro:
            body.p(intro)
        if not findings:
            body.p("None.")
            continue
        shown = findings[:max(0, budget)]
        budget -= len(shown)
        for finding in shown:
            _finding_card(body, finding, numbers[finding["id"]], ranked, technical_name)
        if len(shown) < len(findings):
            rest = findings[len(shown):]
            noted = sum(bool(finding.get("notes")) for finding in rest)
            body.p(f"{len(shown)} of {len(findings)} finding(s) in this section are described here; the other "
                   f"{len(rest)} are listed in {FINDING_INDEX_TITLE} with their lane and claim, and in full in "
                   f"{technical_name}" + (f", where the notes of the {noted} of them that carry notes are"
                                          if noted else "") + ".", style="Callout")


def _attack_path(body: _Body, m: dict, plan: dict, technical_name: str, image_rel: str | None) -> None:
    body.heading(ATTACK_PATH_TITLE)
    counts = plan["counts"]
    if not plan["rows"]:
        body.p(NO_ATTACK_PATH)
        return
    body.p("Incidents join findings only through observed typed links. Each row is one incident; each box is a "
           "finding, numbered by its row in the finding index and coloured by lane. Solid arrows are observed links. "
           "Dashed arrows marked H are hypotheses: inferred links that are not shown to be the same actor.")
    if image_rel:
        body.add(paragraph(ooxml.inline_image(image_rel, _PICTURE_WIDTH_EMU, plan["height_emu"], 1,
                                              "attack-path.png", "Attack path diagram"), align="center"))
    body.p("Figure 1. Attack path: incidents in rows, steps in time order. Solid = observed link; dashed with H = "
           "hypothesis (inferred, not proven); grey = time order only.", style="Caption")
    if attack_path.everything_drawn(counts):
        # drawn in full is a statement about the picture, not about the attack: what was linked, not all that happened
        body.p("The picture draws every incident, finding and link the incident graph records. It shows what was "
               "linked, not a complete account of the activity.", style="Muted")
    else:
        body.p(f"Drawn: {counts['incidents_drawn']} of {counts['incidents']} incident(s), "
               f"{counts['findings_drawn']} of {counts['findings']} finding(s) in incidents, "
               f"{counts['observed_drawn']} of {counts['observed_links']} observed link(s) and "
               f"{counts['hypothesis_drawn']} of {counts['hypothesis_links']} hypothesis link(s). Every finding is "
               f"in {FINDING_INDEX_TITLE}; incidents not drawn are in {technical_name} (Incidents).", style="Callout")
        not_drawn = counts["not_drawn"]
        for key, text in (
                ("listed_here", ("link(s) between drawn boxes are not drawn, because their rows are not adjacent "
                                 "or a box has no free connection point; they are listed under Links not drawn below")),
                ("beyond_picture", (f"link(s) reach an incident or step that is not drawn; they are in "
                                    f"{technical_name} (Incidents and Expansion links)")),
                ("outside_incidents", ("AI-agent link(s) join a finding to an entity, or to a finding in no "
                                       f"incident; they are in {technical_name} (Agent hypothesis edges)")),
                ("agent_cites", ("AI-agent citation(s): an agent finding cites the evidence of another finding; "
                                 f"each agent finding and what it cites are in {technical_name} (Finding details)"))):
            if not_drawn.get(key):
                body.p(f"{not_drawn[key]} {text}.", style="ListLine")
    by_id, numbers = plan["by_id"], plan["numbers"]
    open_rows = [row for row in plan["rows"] if open_ends_words(row["incident"]) != "none"]
    if open_rows:
        body.p(f"{plural(len(open_rows), 'drawn incident')} {'has' if len(open_rows) == 1 else 'have'} open ends: "
               "anchors not expanded, expanded only in part, or links not fully resolved. "
               f"{'Its account' if len(open_rows) == 1 else 'Their accounts'} may be incomplete (Open ends column).",
               style="Callout")
    body.heading("Incidents drawn", 2)
    body.table(["Row", "Incident", "Steps drawn", "Hosts", "Accounts", "ATT&CK tactics", "Observed / inferred links",
                "Open ends"],
               [550, 1300, 800, 1500, 1100, 1400, 1110, 1600],
               ([row["label"], row["incident"].get("id"), f"{len(row['steps'])} of {row['total_steps']}",
                 ", ".join(row["incident"].get("hosts") or []) or "none",
                 ", ".join(row["incident"].get("accounts") or []) or "none",
                 ", ".join(row["incident"].get("attack_tactics") or []) or "none",
                 f"{row['incident'].get('observed_edges', 0)} / {row['incident'].get('inferred_edges', 0)}",
                 open_ends_words(row["incident"])]
                for row in plan["rows"]))
    body.heading("Steps drawn", 2)
    body.table(["Box", "Row", "Finding", "Lane", "Rule", "Time (UTC)"], [700, 600, 2000, 1000, 3260, 1800],
               ([f"F{numbers.get(item, '?')}", row["label"], item, _lane_badge(by_id.get(item, {}).get("lane")),
                 by_id.get(item, {}).get("rule_title") or by_id.get(item, {}).get("rule_id") or "not in this report",
                 _time(by_id.get(item, {}).get("observed_at"))]
                for row in plan["rows"] for item in row["steps"]))
    hypotheses = [edge for edge in plan["edges"] if edge["style"] == "hypothesis"]
    if hypotheses:
        body.heading("Hypothesis links drawn", 2)
        for edge in hypotheses[:HYPOTHESIS_LINKS]:
            body.p(f"H: F{numbers.get(edge['from'], '?')} to F{numbers.get(edge['to'], '?')} "
                   f"({str(edge['link_type']).replace('_', ' ') or 'link'}): a hypothesis, not proven "
                   f"(findings {edge['from']} and {edge['to']}).", style="ListLine")
        if len(hypotheses) > HYPOTHESIS_LINKS:
            body.p(f"{len(hypotheses) - HYPOTHESIS_LINKS} more drawn hypothesis link(s) are listed in "
                   f"{technical_name}.", style="Muted")
    if unrouted := plan["unrouted"]:
        body.heading("Links not drawn", 2)
        for link in unrouted[:HYPOTHESIS_LINKS]:
            kind = "observed link" if link["style"] == "observed" else "hypothesis, not proven"
            repeat = f", {link['count']} stored links" if link["count"] > 1 else ""
            body.p(f"F{numbers.get(link['from'], '?')} to F{numbers.get(link['to'], '?')} "
                   f"({str(link['link_type']).replace('_', ' ') or 'link'}): {kind}{repeat} "
                   f"(findings {link['from']} and {link['to']}).", style="ListLine")
        if len(unrouted) > HYPOTHESIS_LINKS:
            body.p(f"{len(unrouted) - HYPOTHESIS_LINKS} more link(s) between drawn boxes are not drawn; they are in "
                   f"{technical_name} (Expansion links, Agent hypothesis edges).", style="Muted")
    narrated = [row["incident"] for row in plan["rows"] if len(row["incident"].get("finding_ids") or []) > 1]
    if narrated:
        body.heading("Incident accounts (template, from typed fields)", 2)
        for row in plan["rows"]:
            incident = row["incident"]
            if len(incident.get("finding_ids") or []) < 2:
                continue
            body.p(f"{row['label']} ({incident.get('id')})", bold=True, keep_next=True)
            # only the observed step sentences are bounded: the mapping, hypothesis and gap sentences (one each,
            # bounded where they are built) always show, so an account never reads as complete when it is not
            observed_shown = 0
            for sentence in incident.get("narrative") or []:
                kind = sentence.get("kind", "observed")
                if kind == "observed":
                    observed_shown += 1
                    if observed_shown > INCIDENT_SENTENCES:
                        continue
                prefix = "" if kind == "observed" else f"{kind}: "
                body.p(prefix + str(sentence.get("text", "")), style="ListLine",
                       color=ooxml.HYPOTHESIS_COLOR if kind == "hypothesis" else None)
            if observed_shown > INCIDENT_SENTENCES:
                body.p(f"{observed_shown - INCIDENT_SENTENCES} more observed step sentence(s) of this account are in "
                       f"{technical_name}.", style="Muted")
    analyst = m.get("analyst_links") or []
    if analyst:
        body.heading("Analyst-asserted links (not proven)", 2)
        for link in analyst[:ANALYST_LINKS]:
            body.p(f"{link.get('from_finding')} to {link.get('to_finding')}: {link.get('relation')}, asserted by "
                   f"{link.get('actor')}; {link.get('status') or 'analyst assertion, not proven'}.", style="ListLine")
        if len(analyst) > ANALYST_LINKS:
            body.p(f"{len(analyst) - ANALYST_LINKS} more analyst link(s) are listed in {technical_name}.",
                   style="Muted")


def _agent_records(body: _Body, m: dict, technical_name: str) -> None:
    """The agent's hypotheses (AI-generated, labelled), a count of its notes and the cases flagged for analyst
    review, each bounded with an exact pointer to the technical report."""
    ai = m.get("ai_agent") or {}
    hypotheses = ai.get("hypotheses") or []
    if hypotheses:
        body.heading("Agent hypotheses (AI-generated, unconfirmed)", 3)
        shown = hypotheses[:AGENT_HYPOTHESES]
        # each finding alias in a statement as that finding's number in this report's finding index
        refs, numbers = (m.get("ai_assessment") or {}).get("references") or {}, _numbers(report_order(m))
        body.table(["Hypothesis", "Status", "Confidence", "Statement (AI)"], [1500, 1300, 1200, 5360],
                   ([str(item.get("id")), str(item.get("status")), str(item.get("confidence")),
                     ai_refs.plain(str(item.get("statement") or ""), refs, numbers)] for item in shown))
        if len(hypotheses) > len(shown):
            body.p(f"{len(hypotheses) - len(shown)} more agent hypothesis(es) are in {technical_name} (Hypotheses).",
                   style="Muted")
    groups = ai.get("agent_notes") or []
    notes = sum(len(group.get("notes") or []) for group in groups)
    if notes:
        body.p(f"{notes} AI note(s) on {len(groups)} item(s) (findings, hypotheses and others) are in "
               f"{technical_name} (Hypotheses, Finding details and Other AI notes). They are AI-generated and "
               "unconfirmed.", style="Muted")
    flags = (m.get("investigations") or {}).get("analyst_flags") or []
    if flags:
        body.heading("Analyst review required", 3)
        for flag in flags[:ANALYST_FLAGS]:
            body.p(f"Case {flag.get('case_id', 'unknown')}: {flag.get('message', '')}", style="ListLine")
        if len(flags) > ANALYST_FLAGS:
            body.p(f"{len(flags) - ANALYST_FLAGS} more case(s) flagged for analyst review are in {technical_name} "
                   "(Investigations).", style="Muted")


def _assessment(body: _Body, m: dict, technical_name: str) -> None:
    assessment = m.get("ai_assessment")
    body.heading("AI assessment")
    if not assessment:
        body.p(NO_AI_ASSESSMENT)
        _agent_records(body, m, technical_name)
        return
    body.p(assessment.get("header") or "Template narrative.", style="AiCallout")
    if assessment.get("source") == "agent":
        body.p(AI_LABEL, style="Muted")
    # each finding alias in the model's text is shown as that finding's number in this report's finding index
    refs, numbers = assessment.get("references") or {}, _numbers(report_order(m))

    def statement(sentence, *, muted=False):
        cites = ", ".join(cite_text(None, cite) for cite in sentence.get("cites") or [])
        suffix = f" [{cites}]" if cites else ""
        marker = " Cites only content flagged as possible prompt injection." if sentence.get("suspicious_content") else ""
        text = ai_refs.plain(sentence.get("text", ""), refs, numbers)
        body.p(f"{sentence.get('kind', 'inferred')}: {text}{suffix}{marker}", style="ListLine",
               italic=muted, color=MUTED_COLOR if muted else None)

    if "narrative" in assessment:
        body.heading(NARRATIVE_TITLE, 2)
        body.p(NARRATIVE_NOTE)
        for number, story in enumerate(assessment["narrative"], 1):
            weak = narrative_weak_reason(story)
            muted = narrative_muted(story)
            body.p(f"{number}. {narrative_heading(story)}", bold=True, italic=muted,
                   color=MUTED_COLOR if muted else None, keep_next=True)
            if weak:
                body.p(weak, italic=True, color=MUTED_COLOR)
            if context := narrative_context_reason(story):
                body.p(context)
            # each finding a context paragraph lifts out: bold and never muted
            for step in story.get("attack_steps") or []:
                body.p(f"{narrative_step_label(step)}: {narrative_step_text(step)} (finding {step.get('finding')})",
                       bold=True, style="ListLine")
            if more := narrative_steps_more(story):
                body.p(more, bold=True)
            # a sentence citing a lifted finding stays in full ink
            for sentence in story["sentences"]:
                statement(sentence, muted=muted and not sentence.get("strong_support"))
            if support := narrative_support(story):
                body.p(support, italic=True, color=MUTED_COLOR)
        if not assessment["narrative"]:
            body.p(NARRATIVE_EMPTY)
        body.heading("Assessment details", 2)
    assessment_body = assessment.get("body") or {}
    confidence = assessment_body.get("confidence") or {}
    if confidence.get("overall"):
        body.p(f"Overall confidence: {confidence['overall']}", bold=True)
    steps = []
    for step in assessment_body.get("key_steps") or []:
        sentence = dict(step.get("sentence") or {})
        prefix = " · ".join(str(value) for value in (display_time(step.get("time")), step.get("tactic")) if value)
        if prefix:
            sentence["text"] = f"{prefix}: {sentence.get('text', '')}"
        steps.append(sentence)
    for title, sentences in (
        ("Overall", assessment_body.get("overall") or []), ("Key steps", steps),
        ("Confidence", confidence.get("reasons") or []),
        ("Alternatives", assessment_body.get("alternatives") or []),
        ("Gaps", assessment_body.get("gaps") or []),
        ("Next checks", assessment_body.get("next_checks") or []),
    ):
        if sentences:
            body.heading(title, 3)
        for sentence in sentences:
            statement(sentence)
    body.p(checker_text(assessment.get("checker") or {}), style="Muted")
    _agent_records(body, m, technical_name)


def _triage(body: _Body, m: dict) -> None:
    view = m.get("ai_triage")
    if not view:
        return
    body.heading(view.get("label") or "AI triage order")
    body.p("AI-generated and unconfirmed. A model read one card per rule and primary target and proposed which groups "
           "an analyst should see first. It never reorders, hides or relabels the deterministic findings above: "
           "lanes, ranks, the reported set and citations are unchanged.", style="AiCallout")
    groups = view.get("groups") or {}
    body.p(f"Status: {view.get('status') or 'unknown'}" + (f" ({view['reason']})" if view.get("reason") else "")
           + f". Groups: {groups.get('total', 0)} in total, {groups.get('eligible', 0)} eligible, "
           f"{groups.get('triaged', 0)} triaged, {groups.get('not_triaged', 0)} not triaged (deterministic order "
           f"kept). Assessments: {counts_text(groups.get('by_assessment') or {})}. Model: "
           f"{(view.get('provider') or {}).get('provider') or 'unknown'}/{view.get('model') or 'unknown'}.")
    if view.get("stale"):
        body.p("Stale: the hunt's findings or order changed after this triage pass.", style="Callout")
    if view.get("verification_error"):
        body.p(f"Unverified: this view could not be checked against the hunt ({view['verification_error']}); the "
               "deterministic order above is authoritative.", style="Callout")
    if (view.get("last_attempt") or {}).get("status") == "failed":
        body.p(f"A later triage attempt failed: {view['last_attempt'].get('reason') or ''}", style="Callout")
    for section in view.get("sections") or []:
        body.heading(section.get("title") or "Section", 2)
        if not section.get("promoted"):
            body.p("No group promoted; the deterministic order stands.")
            continue
        body.table(["Triage #", "Rule", "Target", "Findings moved", "Deterministic position", "Assessment",
                    "Incident label", "Rationale (AI)", "Cites"],
                   [700, 1200, 1100, 1000, 900, 900, 1000, 1660, 900],
                   ([str(group.get("position")), group.get("rule_id"),
                     (f"{(group.get('entity') or {}).get('kind')}:{(group.get('entity') or {}).get('value')}"
                      if (group.get("entity") or {}).get("value") is not None else
                      (group.get("entity") or {}).get("kind") or "unattributed"),
                     ("promoted, nothing cited" if group.get("nothing_cited") else f"{group.get('moved', 0)} moved")
                     + f", {group.get('in_deterministic_place', 0)} in deterministic place",
                     str(group.get("best_position")), group.get("assessment") or "",
                     group.get("incident_label") or "", group.get("rationale") or "",
                     ", ".join(str(item) for item in group.get("cites") or [])]
                    for group in section["promoted"]))


def _mentions(body: _Body, m: dict, technical_name: str) -> None:
    view = m.get("mentions")
    if not view:
        return
    body.heading(MENTION_SECTION_TITLE)
    body.p(f"{view['label']}.", style="Muted")
    body.p(f"{view['lane_note']}.", style="Muted")
    items = view.get("items") or []
    shown = items[:EXECUTIVE_MENTIONS]
    body.p(f"{view['total']} mention(s) kept; coverage {view.get('status_text') or view['status']}. {len(shown)} "
           f"listed here; the other {view['total'] - len(shown)} are in {technical_name} (its top mentions) and on "
           "the web Mentions list, which pages through all of them.")
    body.heading("Mention coverage", 2)
    for line in coverage_lines(view):
        body.p(line, style="ListLine")
    if not items:
        body.p("No mention was kept." if view.get("status") != "not_scanned" else
               "Unparsed text was not scanned, so this is not a finding that no mention exists.")
        return
    body.p(f"Order: {view.get('order')}. Each row is text a record contains, matched by a curated pattern: a mention, "
           "not an action and not a finding. The text is untrusted telemetry, shown as data; text flagged as "
           "possible prompt injection is withheld here.", style="Muted")

    def text_of(item):
        if item.get("suspicious_content"):
            return (f"(withheld: flagged as possible prompt injection; raw record {item.get('raw_id')} in "
                    f"{technical_name})")
        line, _at, before, after = snippet(item.get("line") or "", int(item.get("match_at") or 0),
                                           EXECUTIVE_MENTION_CHARS)
        return ("…" if before or item.get("line_from") else "") + line + ("…" if after or item.get("line_cut") else "")

    def pattern_source(item):
        source = (item.get("pattern") or {}).get("source")
        return str((source.get("name") if isinstance(source, dict) else source) or "not recorded")

    def record(item):
        ref = item.get("source_ref") or {}
        cited = item.get("cited_by") or {}
        also = (f"; same record cited by {cited['count']} finding(s): "
                + ", ".join(f"{found['id']} ({found['lane']})" for found in cited.get("findings") or [])
                if cited.get("count") else "")
        return f"{item.get('raw_id')} ({ref.get('target')}/{ref.get('native_id')}){also}"

    body.table(["#", "Mention (pattern)", "Strength", "Pattern source", "Host", "Record (source)", "Lines",
                "First seen (UTC)", "Text around the match"],
               [400, 1500, 700, 1000, 1000, 1300, 500, 1100, 1860],
               ([str(item.get("rank")), f"{item.get('headline')} [{(item.get('pattern') or {}).get('id')}]",
                 (item.get("pattern") or {}).get("strength") or "", pattern_source(item),
                 item.get("host") or "no host", record(item), str(item.get("count")),
                 _time(item.get("first_seen")), text_of(item)] for item in shown))
    if view["total"] > len(shown):
        body.p(f"{view['total'] - len(shown)} more mention(s) not listed here.", style="Muted")


def _key_text(key) -> str:
    return ", ".join(f"{name}={value}" for name, value in sorted((key or {}).items())) or "(no key)"


def _source_sentences(sources: dict, technical_name: str) -> list[str]:
    """What orient found on the hunt's sources that a reader of the scope must know, as facts: the sources with no
    records in the hunt window (no question was asked on them) and the sources that could not be read. Intervals
    without records are ordinary on a quiet source and stay in the technical report's table. Nothing for a
    manifest that carries no such facts."""
    if not sources.get("recorded") or not sources.get("total"):
        return []
    total, rows = sources["total"], sources.get("sources") or []
    of = f"of {total} source{'' if total == 1 else 's'}"

    def named(state: str) -> str:
        names = [_short(row.get("target")) for row in rows if row.get("state") == state][:EXECUTIVE_SOURCES_NAMED]
        rest = int(sources.get(state) or 0) - len(names)
        return ", ".join(names) + (f", and {rest} more" if rest > 0 else "")

    out = []
    if count := sources.get("no_records"):
        out.append(f"{count} {of} held no records in the hunt window, so no question was asked on "
                   f"{'it' if count == 1 else 'them'}: {named('no_records')}.")
    if count := sources.get("not_read"):
        out.append(f"{count} {of} could not be read at orient and {'is' if count == 1 else 'are'} not counted as "
                   f"searched: {named('not_read')}.")
    if out:
        out.append(f"{technical_name} lists every source's records under Question coverage, Sources at orient.")
    return out


def _lead_board(body: _Body, m: dict, technical_name: str) -> None:
    """A question hunt's ranked lead board, its question coverage, views and cost, summarised; the technical report
    and the web Leads tab hold every entry in full."""
    board = m.get("lead_board")
    if board is None:
        return
    body.heading("Lead board")
    body.p(f"{board['label']}.", style="Muted")
    entries = board.get("entries") or []
    # the same pick as the manifest's: strong answers and mentions are listed even when alerts alone fill the list
    shown = question_pick_entries(entries, EXECUTIVE_LEADS)
    kinds = ", ".join(f"{kind} {count}" for kind, count in (board.get("by_kind") or {}).items()) or "none"
    which = question_pick_text(board, shown)
    body.p(f"{board['total']} lead entr{'y' if board['total'] == 1 else 'ies'} ({kinds}); {len(shown)} listed here "
           f"in rank order ({board['order']})"
           + (f"; these are not the board's first {len(shown)}: {which}. {technical_name} details more of the "
              "board's entries, picked the same way," if which else f". {technical_name} details the top entries")
           + " with their rows, exemplars and reproducing queries; the web Leads tab shows every entry.")
    body.p(f"Strong entries: {board['strong_note']}. A mention names a tool in text a record contains; it is not "
           "evidence that the tool ran. A broad entry is unresolved for negatives.", style="Muted")
    if shown:
        body.table(["Rank", "Kind", "Entry", "Source", "N", "Hosts", "First seen (UTC)", "Top row"],
                   [500, 1300, 2600, 1300, 600, 600, 1200, 1260],
                   ([str(entry.get("rank") or "-"), entry["kind_label"] + (" (strong)" if entry["strong"] else ""),
                     entry["title"], entry["target"], str(entry["n"]),
                     "-" if entry.get("hosts") is None else str(entry["hosts"]), _time(entry.get("first_seen")),
                     (_key_text(entry["rows"][0].get("key"))[:EXECUTIVE_LEAD_KEY_CHARS]
                      + f" ({entry['rows'][0].get('count')})") if entry.get("rows") else "no rows"]
                    for entry in shown))
    else:
        body.p("No lead entry was kept. Questions not answered are listed under Question coverage in "
               f"{technical_name}.")
    if len(entries) > len(shown) or board["total"] > len(entries):
        body.p(f"{board['total'] - len(shown)} more lead entr(ies) not listed here.", style="Muted")
    coverage = m.get("question_coverage") or {}
    if coverage:
        body.heading("Question coverage", 2)
        body.p(f"{coverage['meaning']}.", style="Muted")
        body.table(["Question state", "Runs"], [6200, 3160],
                   ([state, str(count)] for state, count in question_state_counts(coverage)))
        if coverage.get("not_assessed_yet_total"):
            body.p(f"{coverage['not_assessed_yet_total']} question(s) are not assessed in this engine yet (they need "
                   f"pivot questions or history, or are not written yet); {technical_name} lists them with their "
                   "reasons. Their behaviour was not searched; that is not a negative.")
        if coverage.get("not_askable_total"):
            body.p(f"{coverage['not_askable_total']} question(s) could not be asked on a source at orient; "
                   f"{technical_name} lists them and the web Question coverage page lists every one.")
        for sentence in _source_sentences(coverage.get("sources") or {}, technical_name):
            body.p(sentence)
        body.p(f"{coverage['not_run_note']}.", style="Muted")
    views = m.get("network_views") or {}
    if views:
        partial = views.get("partial_total", sum(view.get("partial") for view in views.get("views") or []))
        body.p(f"Network views: {views['total']} ({partial} cut at their row limit); {technical_name} shows the "
               f"first {len(views.get('views') or [])} and the web Network views page every one. {views['label']}.")
    cost = (m.get("question_cost") or {}).get("totals") or {}
    if cost:
        body.p(f"Cost: {cost.get('requests', 0)} requests, {cost.get('rows_read', 0)} stack rows read, "
               f"{cost.get('records_fetched', 0)} records fetched, {cost.get('stream_records', 0)} stream records, "
               f"{cost.get('elapsed_ms', 0)} ms of question time.", style="Muted")


def _recommendations(body: _Body, m: dict, sections, numbers: dict, technical_name: str) -> None:
    """Recommendations from the manifest when it carries them; until then, the checks the rules recommend."""
    body.heading("Recommendations")
    body.p("Suggestions for human decision, never automated actions.", style="Muted")
    view = m.get("recommendations") or {}
    items = view.get("items") if isinstance(view, dict) else None
    if items:
        body.p(recommendations_intro(view), style="Muted")
        for priority, title in PRIORITY_TITLES.items():
            chosen = [item for item in items if item.get("priority") == priority]
            if not chosen:
                continue
            body.heading(title, 2)
            for item in chosen:
                ids, total = recommendation_findings(item, EXECUTIVE_RECOMMENDATION_FINDINGS)
                addressed = ", ".join(f"F{numbers[f]}" if f in numbers else str(f) for f in ids)
                addressed += f" and {total - len(ids)} more" if total > len(ids) else ""
                agent = (item.get("findings") or {}).get("agent") or 0
                if item.get("kind") == "attack_mitigation":
                    techniques = (item.get("techniques") or {}).get("items") or []
                    named = ", ".join(row["id"] for row in techniques[:6])
                    named += (f" and {(item.get('techniques') or {}).get('count', 0) - min(6, len(techniques))} more"
                              if (item.get("techniques") or {}).get("count", 0) > min(6, len(techniques)) else "")
                    text = (f"{item['text']} Addresses {total} finding(s) ({addressed}) through ATT&CK technique(s) "
                            f"{named}.")
                else:
                    text = (f"{item.get('text') or ''} {total} finding(s): {addressed} "
                            f"({recommendation_reasons(view, item)}).")
                if agent:
                    text += f" {agent} of them from the AI agent, unconfirmed."
                body.p(text, style="ListLine")
        mentions = view.get("mentions") or {}
        if mentions.get("count"):
            body.p(f"{mentions.get('note')}: {mentions['count']} finding(s).", style="Muted")
        if (view.get("attack") or {}).get("attribution"):
            body.p(view["attack"]["attribution"], style="Muted")
        body.p(f"Each recommendation's techniques, findings, entities and checks are listed in {technical_name}.",
               style="Muted")
        return
    if isinstance(view, dict) and view.get("status") == "unavailable":
        body.p(f"Recommendations were not built for this revision: {view.get('reason') or 'unavailable'}.",
               style="Callout")
    body.p("No recommendation set is part of this report revision. The checks the rules recommend for the findings "
           "follow, most common first within report order; each is listed with its finding under Key findings and "
           f"in {technical_name}.")
    checks: dict[str, list[int]] = {}
    for _title, _intro, findings in sections:
        for finding in findings:
            for check in finding.get("next_checks") or []:
                checks.setdefault(str(check), []).append(numbers[finding["id"]])
    ordered = sorted(checks.items(), key=lambda pair: (-len(pair[1]), pair[1][0]))
    for check, rows in ordered[:EXECUTIVE_CHECKS]:
        where = ", ".join(f"F{row}" for row in rows[:6]) + (f" and {len(rows) - 6} more" if len(rows) > 6 else "")
        body.p(f"{check} ({len(rows)} finding(s): {where})", style="ListLine")
    if not ordered:
        body.p("The findings in this report carry no recommended checks.")
    elif len(ordered) > EXECUTIVE_CHECKS:
        body.p(f"{len(ordered) - EXECUTIVE_CHECKS} more distinct check(s) are listed with their findings in "
               f"{technical_name}.", style="Muted")


def _indicators(body: _Body, m: dict, technical_name: str) -> None:
    """One paragraph on the indicator export: what it holds and where it is."""
    view = m.get("indicators")
    if not view:
        return
    body.heading("Indicator export", 2)
    body.p(view.get("label", "") + ".", style="Muted")
    if view.get("status") != "complete":
        body.p(f"No indicator export was written for this revision: {view.get('reason') or view.get('status')}.",
               style="Callout")
        return
    counts = view["counts"]
    scopes = Counter()
    for row in (counts.get("by_kind") or {}).values():
        scopes.update({scope: row.get(scope, 0) for scope in ("external", "internal", "unknown")})
    files = " and ".join(indicator_files(m).values())
    body.p(f"{counts['indicators']} distinct value(s) seen in the typed evidence of {counts['findings_with_indicators']} "
           f"finding(s): {scopes['external']} external address(es), {scopes['internal']} internal address(es) or "
           f"host(s), {scopes['unknown']} name(s) or address(es) of unknown scope, and file, account and fingerprint "
           f"values. Files: {files}. The preview and the counts by kind are in {technical_name}.")


def search_result_class(result) -> str:
    """A rule's search result by kind: the head of each of its clauses, without the detail after a colon ("none
    (rule matched); coverage incomplete", "searched in part")."""
    return "; ".join(clause.split(":", 1)[0].strip() for clause in clauses(str(result)) if clause.strip())


def _short(value) -> str:
    text = "" if value is None else str(value)
    return text if len(text) <= COVERAGE_CELL_CHARS else text[:COVERAGE_CELL_CHARS - 1] + "…"


def gap_class(gap: dict) -> str:
    """What kind of place a coverage gap is, from its target: the whole window, a source partition, an expansion
    link of one type, baseline history or a packet stream."""
    target = str(gap.get("target") or "")
    if target == "*":
        return "Whole hunt window"
    kind, separator, rest = target.partition(":")
    if not separator:
        return "Source partitions"
    return {"link": f"Expansion links ({rest.replace('_', ' ')})", "baseline": "Baseline history",
            "arkime-pcap": "Packet capture streams"}.get(kind, f"{kind} partitions")


def _gap_rules(gap: dict) -> str:
    rules = gap.get("rules") or {}
    if gap.get("every_rule_there"):
        return f"every rule evaluated there ({len(rules)})"
    return ", ".join(f"{rule} ({state})" for rule, state in rules.items())


def _coverage_gaps(body: _Body, gaps: list[dict], technical_name: str) -> None:
    """Coverage gaps as a summary: counts by class, the gaps that leave the most rules searched in part, and where
    every gap is listed. The technical report lists each gap with every rule and reason."""
    body.heading("Coverage gaps", 2)
    body.p(f"{plural(len(gaps), 'source partition or link', 'source partitions or links')} where at least one rule "
           f"was not fully searched. {technical_name} lists every one, with each rule and reason, under Coverage, "
           "Coverage gaps.")
    if not gaps:
        return
    if len(gaps) > COVERAGE_ROWS:
        _gap_classes(body, gaps)
    widest = sorted(range(len(gaps)), key=lambda index: (-len(gaps[index].get("rules") or {}), index))
    shown = [gaps[index] for index in widest[:COVERAGE_ROWS]]
    if len(gaps) > len(shown):
        body.p(f"The {plural(len(shown), 'gap')} that leave the most rules searched in part ({len(gaps) - len(shown)} "
               f"more in {technical_name}):", style="Muted")
    body.table(["Target", "Partition", "Rules searched in part", "Reasons"], [1700, 1700, 2960, 3000],
               ([_short(gap.get("target")), _short(gap.get("partition")), _short(_gap_rules(gap)),
                 _short("; ".join(gap.get("reasons") or []))] for gap in shown))


def _gap_classes(body: _Body, gaps: list[dict]) -> None:
    classes: dict[str, list] = {}
    for gap in gaps:
        entry = classes.setdefault(gap_class(gap), [0, set()])
        entry[0] += 1
        entry[1].update(gap.get("rules") or {})
    ordered = sorted(classes.items(), key=lambda item: (-item[1][0], item[0]))
    rows = [[name, str(count), str(len(rules))] for name, (count, rules) in ordered[:COVERAGE_CLASSES]]
    if len(ordered) > COVERAGE_CLASSES:
        rest = ordered[COVERAGE_CLASSES:]
        rows.append([f"{plural(len(rest), 'other class', 'other classes')}", str(sum(item[1][0] for item in rest)),
                     ""])
    body.table(["Where", "Gaps", "Rules searched in part"], [5360, 2000, 2000], rows)


def _summary_row(row: dict) -> bool:
    """A row that restates the counts of the rows above it (not additional records)."""
    return str(row.get("count_scope") or "").startswith("summary")


def not_assessed_class(row: dict) -> str:
    """The kind of reason a not-assessed row has: its reason with quoted names folded ("journal identifier '…' is not
    normalized") and, past a second clause, the last clause's name dropped ("…: text line in no recognized
    format")."""
    if _summary_row(row):
        return "Summaries of the rows above (not additional records)"
    reason = re.sub(r"'[^']*'", "'…'", str(row.get("reason") or "no reason recorded"))
    clauses = reason.split(": ")
    return ": ".join(clauses[:-1]) if len(clauses) > 2 else reason


def _not_assessed(body: _Body, rows: list[dict], technical_name: str) -> None:
    """Data not assessed as a summary: rows and counted records by reason class, the largest rows, and where every
    row is listed."""
    body.heading("Data not assessed", 2)
    body.p(f"{plural(len(rows), 'row')} of data in scope that no rule evaluated. It was not searched and is not "
           f"counted as evaluated. {technical_name} lists every row under Coverage, Data not assessed.")
    if not rows:
        return
    if len(rows) > COVERAGE_ROWS:
        _not_assessed_classes(body, rows)
    largest = sorted(range(len(rows)), key=lambda index: (
        _summary_row(rows[index]), not isinstance(rows[index].get("records"), int),
        -(rows[index]["records"] if isinstance(rows[index].get("records"), int) else 0), index))
    shown = [rows[index] for index in largest[:COVERAGE_ROWS]]
    if len(rows) > len(shown):
        body.p(f"The {plural(len(shown), 'largest row')} ({len(rows) - len(shown)} more in {technical_name}):",
               style="Muted")
    body.table(["Target", "Dataset", "Records", "Count scope", "Reason"], [1500, 1700, 1000, 2400, 2760],
               ([_short(item.get("target")), _short(item.get("dataset") or "any"),
                 "unknown" if item.get("records") is None else f"{item['records']:,}"
                 if isinstance(item["records"], int) else str(item["records"]),
                 _short(item.get("count_scope")), _short(item.get("reason"))] for item in shown))


def _not_assessed_classes(body: _Body, rows: list[dict]) -> None:
    # per class: rows, records counted, rows whose count is not known
    classes: dict[str, list[int]] = {}
    for row in rows:
        entry = classes.setdefault(not_assessed_class(row), [0, 0, 0])
        entry[0] += 1
        if _summary_row(row):
            continue
        if isinstance(row.get("records"), int):
            entry[1] += row["records"]
        else:
            entry[2] += 1

    def records(name: str, counted: int, unknown: int, rows_in: int) -> str:
        if name.startswith("Summaries"):
            return "not additional"
        if unknown == rows_in:
            return "unknown"
        return f"at least {counted:,}" if unknown else f"{counted:,}"

    ordered = sorted(classes.items(), key=lambda item: (-item[1][1], -item[1][0], item[0]))
    table = [[_short(name), str(count), records(name, counted, unknown, count)]
             for name, (count, counted, unknown) in ordered[:COVERAGE_CLASSES]]
    if len(ordered) > COVERAGE_CLASSES:
        rest = ordered[COVERAGE_CLASSES:]
        total = [sum(item[1][index] for item in rest) for index in range(3)]
        table.append([plural(len(rest), "other class", "other classes"), str(total[0]),
                      records("", total[1], total[2], total[0])])
    body.table(["Reason", "Rows", "Records"], [5360, 1500, 2500], table)


def _coverage(body: _Body, m: dict, technical_name: str) -> None:
    coverage = m.get("coverage") or {}
    questions = m.get("question_coverage")
    body.heading("Coverage limitations")
    if questions is not None:
        body.p("ROMULUS reports what it finds and never claims that nothing is there. A question it did not ask, or "
               "asked and could not answer, is a blind spot: what it would have found is unknown, not absent.")
    else:
        body.p("ROMULUS reports what it finds and never claims that nothing is there. Partitions it searched only in "
               "part, and data no rule read, are its blind spots: what they hold is unknown, not absent.")
    if m.get("execution_state") != "completed_within_scope":
        body.p(f"The hunt is {m.get('execution_state')}: some sources, windows or tasks were not fully searched.",
               style="Callout")
    if held := (coverage.get("baseline") or {}).get("history_held"):
        body.p(held, style="Callout")
    integrity = m.get("integrity") or {}
    if not integrity.get("finalizable", True):
        body.p("Report integrity: " + ", ".join(f"{key.replace('_', ' ')} {value}" for key, value in integrity.items()
                                                if isinstance(value, int) and not isinstance(value, bool) and value),
               style="Callout")
    if questions is not None:
        # no rule table, partition gaps or unread-data rows exist for a question hunt, and an empty one of each
        # would read as a search with no blind spot: its coverage is the question runs, counted here
        for item in coverage.get("notes") or []:
            body.p(f"{item.get('note')}.")
        body.p(f"{question_non_answer_text(questions)}. Question coverage, under Lead board, counts every run by "
               f"state, and {technical_name} lists the runs with their source, N, U and reason under Question "
               "coverage.")
    else:
        results = Counter(search_result_class(row.get("search_result")) for row in coverage.get("rules") or [])
        body.heading("Rules by search result", 2)
        body.p(f"Rules counted by the kind of result they had; {technical_name} gives each rule's full result under "
               "Coverage.", style="Muted")
        body.table(["Search result", "Rules"], [7360, 2000], ([result, str(count)] for result, count in
                                                             sorted(results.items())))
        _coverage_gaps(body, coverage.get("gaps") or [], technical_name)
        _not_assessed(body, coverage.get("not_assessed") or [], technical_name)
        if notes := coverage.get("notes"):
            body.heading("Coverage notes", 2)
            body.p("About records that were retrieved and evaluated. These are not gaps.", style="Muted")
            for item in notes:
                body.p(f"{item.get('target')}: {item.get('note')}", style="ListLine")
    baseline = (coverage.get("baseline") or {}).get("specs") or []
    if baseline:
        body.heading("Baseline snapshot", 2)
        body.table(["Spec", "Status", "Unresolved observations"], [4360, 3000, 2000],
                   ([spec.get("id"), spec.get("status"), str(spec.get("unresolved_count"))] for spec in baseline))
    if visibility := coverage.get("zeek_visibility"):
        ref = visibility["snapshot"]
        body.heading("Zeek sensor visibility", 2)
        shown = len(visibility.get("preview", []))
        body.p(f"Preview of {shown} of {ref['count']} statements; {ref['count'] - shown} omitted from this preview. "
               f"Full text also in {technical_name}.")
        body.add(f'<w:p><w:hyperlink r:id="visibility">{run(ref["filename"], color="1D4ED8")}</w:hyperlink></w:p>')
        for note in [*visibility.get("notes", []), *visibility.get("unresolved", [])]:
            body.p(note, style="ListLine")
        for row in visibility.get("preview", []):
            body.p(row["reason"], style="ListLine")
    links = [link for link in (m.get("investigations") or {}).get("link_accounting", [])
             if link.get("link_type") in {"zeek_uid", "zeek_file", "certificate", "address_host"}]
    if links:
        body.heading("Network link resolution", 2)
        for link in links:
            body.p(f"{link['link_type']}: {link.get('status', 'unresolved')}; " + "; ".join(link.get("reasons", [])),
                   style="ListLine")
    anchors = ((m.get("investigations") or {}).get("anchor_accounting") or {}).get("anchors") or []
    if anchors:
        body.heading("Expansion from the strongest findings", 2)
        body.p(f"{plural(len(anchors), 'finding')} {'was' if len(anchors) == 1 else 'were'} chosen to be expanded "
               "along typed links. An anchor not expanded, or expanded in part, leaves what it links to unknown. Each "
               f"anchor and its reasons are in {technical_name} (Investigations).")
        body.table(["Anchor status", "Anchors"], [7360, 2000],
                   ([ANCHOR_STATUS.get(status, status.replace("_", " ")), str(count)]
                    for status, count in sorted(Counter(str(anchor.get("status")) for anchor in anchors).items())))
    if raw := m.get("raw_records"):
        body.p(f"Raw records kept for citation: {raw.get('stored', 0)} stored, {raw.get('refused_at_cap', 0)} not "
               f"stored at the cap, {len(raw.get('broken') or [])} cited but no longer kept.", style="Muted")
    body.p(f"Context-only items (not listed in this report): {m.get('context_items', 0)}. They remain in the JSON "
           "manifest and the database.", style="Muted")


def _finding_index(body: _Body, m: dict, sections, numbers: dict, technical_name: str) -> None:
    ranked = is_ranked(m)
    body.heading(FINDING_INDEX_TITLE, page_break=True)
    body.p(f"Every finding in this report, {len(numbers)} in all, in report order. The number is the F-number used in "
           f"the attack path. Full evidence for each is in {technical_name}.")
    lane_title = "Lane (rule estimate)" if ranked else "Lane"
    # the section says where each finding stands in the report (for a ranked report: confirmed, reported or not)
    body.table(["#", "Finding", "Section", lane_title, "Severity / confidence", "Time (UTC)", "Rule",
                "Entity or host", "Claim"],
               [450, 1200, 1000, 700, 650, 1000, 1200, 1000, 2160],
               ([str(numbers[finding["id"]]), finding["id"], title, _lane_badge(finding["lane"]),
                 f"{finding.get('severity')} / {finding.get('confidence')}", _time(finding.get("observed_at")),
                 finding.get("rule_title") or finding["rule_id"], _where(finding, ranked),
                 labelled_claim(finding)]
                for title, _intro, findings in sections for finding in findings))


def _version_text(value, technical_name: str) -> str:
    """A version value as text; a structured one (applied lists, rule sets, pattern files) as compact JSON, cut at
    VERSION_CHARS with a pointer to the technical report's Versions block, which holds it whole."""
    if not isinstance(value, (dict, list)):
        return str(value)
    text = json.dumps(value, sort_keys=True, separators=(",", ":"))
    if len(text) <= VERSION_CHARS:
        return text
    return f"{text[:VERSION_CHARS]}… ({len(text) - VERSION_CHARS} more characters in {technical_name}, Versions)"


def _versions(body: _Body, m: dict, technical_name: str) -> None:
    versions = m.get("versions") or {}
    body.heading("Versions", 2)
    body.table(["Component", "Version"], [3000, 6360],
               ([key, _version_text(value, technical_name)] for key, value in sorted(versions.items())))


def write(m, path, technical_name):
    """Write the executive DOCX for manifest `m` to `path`; `technical_name` names the technical report beside it."""
    sections = report_order(m)
    numbers = _numbers(sections)
    plan = attack_path.layout(m, numbers)
    image = attack_path.render_png(plan) if plan["rows"] else None
    if image is not None:
        width, height = int.from_bytes(image[16:20], "big"), int.from_bytes(image[20:24], "big")
        plan["height_emu"] = _PICTURE_WIDTH_EMU * height // width
    visibility = (m.get("coverage") or {}).get("zeek_visibility")
    relationships = [("rIdStyles", "styles", "styles.xml", False), ("rIdSettings", "settings", "settings.xml", False),
                     ("rIdHeader", "header", "header1.xml", False), ("rIdFooter", "footer", "footer1.xml", False)]
    if image is not None:
        relationships.append(("rIdAttackPath", "image", "media/attack-path.png", False))
    if visibility:
        # the appendix filename is the visibility snapshot's content digest, checked by the bundle writer
        relationships.append(("visibility", "hyperlink", visibility["snapshot"]["filename"], True))
    title = f"ROMULUS executive report: hunt {m['hunt']['id']}"

    def part(name):
        info = ZipInfo(name, date_time=_FIXED_TIME)
        info.compress_type = ZIP_DEFLATED
        return info

    with ZipFile(path, "w", compression=ZIP_DEFLATED) as archive:
        archive.writestr(part("[Content_Types].xml"), ooxml.content_types(image=image is not None))
        archive.writestr(part("_rels/.rels"), ooxml.PACKAGE_RELS)
        archive.writestr(part("docProps/core.xml"), ooxml.core_properties(title))
        # the body's size is not known before it is written, and a mission-scale report can pass the 2 GiB a plain
        # zip entry can hold, so its entry always carries the zip64 sizes (Word and LibreOffice read them)
        with archive.open(part("word/document.xml"), "w", force_zip64=True) as stream:
            body = _Body(stream)
            body.add(ooxml.DOCUMENT_START)
            _title_page(body, m, technical_name)
            _bottom_line(body, m, technical_name, sections, plan)
            _scope(body, m, technical_name)
            _key_findings(body, m, sections, numbers, technical_name)
            _attack_path(body, m, plan, technical_name, "rIdAttackPath" if image is not None else None)
            _assessment(body, m, technical_name)
            _triage(body, m)
            _mentions(body, m, technical_name)
            _lead_board(body, m, technical_name)
            _recommendations(body, m, sections, numbers, technical_name)
            _indicators(body, m, technical_name)
            _coverage(body, m, technical_name)
            _finding_index(body, m, sections, numbers, technical_name)
            _versions(body, m, technical_name)
            body.p(BANNER, style="Banner")
            body.add(ooxml.document_end("rIdHeader", "rIdFooter"))
            body.flush()
        archive.writestr(part("word/_rels/document.xml.rels"), ooxml.document_rels(relationships))
        archive.writestr(part("word/styles.xml"), ooxml.styles_part())
        archive.writestr(part("word/settings.xml"), ooxml.SETTINGS_PART)
        archive.writestr(part("word/header1.xml"), ooxml.header_part(BANNER))
        archive.writestr(part("word/footer1.xml"), ooxml.footer_part(BANNER, "ROMULUS executive report"))
        if image is not None:
            archive.writestr(part("word/media/attack-path.png"), image)
