"""Analyst-facing report text: stop reasons, checker changes, gate records, lane and verdict counts and times read as
plain words in every renderer, the executive summary of coverage keeps a pointer to the technical report, and the
technical report keeps every row. Stored values and the JSON manifest are untouched."""
import json
from datetime import UTC, datetime, timedelta, timezone
from zipfile import ZipFile

from romulus.report import executive
from romulus.report.manifest import build_manifest
from romulus.report.markdown import (
    GATE_LEGEND,
    checker_text,
    counts_text,
    display_time,
    gates_shown,
    lane_counts_text,
    partial_summary,
    render,
    stop_reasons,
)
from tests.test_executive_docx import _paragraphs, read_back
from tests.test_report import _repo_with_finding

REAL_STOP = (
    "logs 2024-11-18T14:05:00+00:00/2024-11-18T14:30:00+00:00:  normalization_errors=0 unsupported_records=1803; "
    "logs 2024-11-18T14:05:00+00:00/2024-11-18T14:30:00+00:00: unsupported_records=1803 (records of a log no "
    "normalizer read here; they could hold auth, dns_query records): text line in no recognized format: ghosts; "
    "text line in no recognized format: zoneminder; sweep coverage partial; packet stage partial: sessions-1: streams: "
    "1 connection(s) judged on the first bytes of a direction only; expansion: anchors not fully expanded: 0 "
    "unexpanded, 2 partial (cap:10000<total:10528; cap:10000<total:10777); 38 Reported-set seeds not anchored: "
    "per-host limit")


def _manifest() -> dict:
    repo, _ = _repo_with_finding()
    manifest = build_manifest(repo, "h1", "test")
    manifest["revision"] = {"number": 1, "id": "h1-r1", "supersedes": None}
    return manifest


def _demo(manifest: dict) -> dict:
    """The manifest with a stop reason, coverage and expansion records shaped like a real partial hunt's."""
    finding = manifest["findings"][0]["id"]
    manifest["stop_reason"] = REAL_STOP
    manifest["coverage"]["gaps"] = [
        {"target": "link:process_lineage","partition": f"anchor:a|link:l{n}", "rules": {"ctx.rule": "partial"},
         "reasons": [f"expansion_link_query_cap:{n}"]} for n in range(30)] + [
        {"target": "logs", "partition": "p1", "rules": {"r1": "evaluated_partial", "r2": "evaluated_partial"},
         "reasons": ["unsupported_records=1803 (records of a log no normalizer read here)"]}]
    manifest["coverage"]["not_assessed"] = [
        {"target": "all", "dataset": name, "records": count, "count_scope": "records retrieved in the hunt window",
         "reason": f"retrieved but not turned into a typed event: text line in no recognized format: {name}"}
        for name, count in (("ghosts", 14867), ("zoneminder", 6197))] + [
        {"target": "all", "dataset": "any", "records": None,
         "count_scope": "summary of the per-dataset rows above; not additional records",
         "reason": "21,064 lines in 2 datasets in no recognized format"}]
    manifest["investigations"] = {**(manifest.get("investigations") or {}), "anchor_accounting": {
        "expanded_complete": [], "expanded_partial": [finding, "other"], "unexpanded": [], "pending": [],
        "anchors": [{"id": item, "depth": 0, "status": "expanded_partial", "reasons": ["cap:10000<total:10528"]}
                    for item in (finding, "other")]}}
    return manifest


def test_display_time_is_one_form_with_milliseconds_and_utc():
    expected = "2024-11-18 14:25:47.456 UTC"
    for value in ("2024-11-18 14:25:47.456000", "2024-11-18T14:25:47.456789Z", "2024-11-18T14:25:47.456+00:00",
                  "2024-11-18T15:25:47.456+01:00", datetime(2024, 11, 18, 14, 25, 47, 456999, tzinfo=UTC),
                  datetime(2024, 11, 18, 14, 25, 47, 456000),
                  datetime(2024, 11, 18, 9, 25, 47, 456000, tzinfo=timezone(timedelta(hours=-5)))):
        assert display_time(value) == expected, value
    assert display_time("2024-11-18 14:25:47") == "2024-11-18 14:25:47.000 UTC"
    # text that is not a timestamp with a time of day is shown as it is (no precision invented); empty is empty
    for value in ("around 14:00", "2024-11-18", "20241118", "14:25"):
        assert display_time(value) == value
    assert display_time(None) == "" and display_time("") == ""


def test_a_reason_cut_inside_a_parenthesis_does_not_swallow_the_next_stage():
    # the packet stage's reason is cut at 200 characters, here inside its parenthesis; the expansion reason follows
    cut = ("logs p1:  normalization_errors=0 unsupported_records=4; sweep coverage partial; packet stage partial: "
           "s1: streams: 1 connection(s) with holes (retransmissions that disagree; segm")
    text = cut + "; expansion: anchors not fully expanded: 0 unexpanded, 1 partial (cap:1<total:2); 3 Reported-set " \
                 "seeds not anchored: per-host limit"
    items = stop_reasons(text)
    assert "; ".join(items) == text
    assert items[-1].startswith("expansion: ") and items[-2].startswith("packet stage partial")
    manifest = {"execution_state": "partial", "stop_reason": text,
                "coverage": {"gaps": [{"target": "logs", "partition": "p1", "rules": {}, "reasons": []}]}}
    assert "3 reported findings were not expanded (per-host limit)" in partial_summary(manifest)


def test_stop_reasons_are_split_losslessly_and_only_where_a_reason_starts():
    items = stop_reasons(REAL_STOP)
    assert "; ".join(items) == REAL_STOP
    assert items[1].endswith("text line in no recognized format: ghosts; text line in no recognized format: zoneminder")
    assert "they could hold" in items[1]                    # a "; " inside parentheses stays in its reason
    assert items[2] == "sweep coverage partial" and items[3].startswith("packet stage partial")
    assert items[-1].startswith("expansion: ") and items[-1].endswith("per-host limit")
    assert stop_reasons("") == [] and stop_reasons("done") == ["done"]


def test_partial_summary_reads_in_classes_with_counts_from_the_manifest():
    manifest = _demo(_manifest())
    summary = partial_summary(manifest)
    # counts come from the coverage and expansion records, not from the stop reason's own (capped) text
    assert summary == ("Partial: 21,064 records in 2 formats were not readable; 31 source partitions or links were "
                       "searched only in part; 2 expansions from the strongest findings stopped short at a record or "
                       "query cap; 38 reported findings were not expanded (per-host limit); packet analysis was "
                       "partial.")
    # a reason it cannot class is counted, never dropped
    manifest["stop_reason"] += "; something new happened"
    assert partial_summary(manifest).endswith("; 1 other recorded reason.")
    assert partial_summary({"execution_state": "partial", "stop_reason": "done"}) == "Partial: 1 other recorded reason."
    assert partial_summary({"execution_state": "completed_within_scope",
                            "stop_reason": "frontier complete"}) == "Completed within scope."
    failed = partial_summary({"execution_state": "failed", "stop_reason": "sweep error: boom"})
    assert failed == "Failed: the sweep stage failed with an error."


def test_checker_changes_read_as_words():
    assert checker_text({}) == "The checker changed nothing."
    assert checker_text({"downgraded_observed": 3, "model_context_cites_attack": 1, "removed_uncited": 0}) == (
        "The checker lowered 3 observed claims to inferred (the citations show no observed record) and flagged 1 "
        "paragraph the model labelled context that cites confirmed or attack-triaged findings.")
    assert checker_text({"removed_uncited": 1}) == "The checker removed 1 sentence that cited nothing."
    # a change it has no words for keeps its name and value
    assert "recorded something new: 2" in checker_text({"something_new": 2})


def test_counts_read_as_words():
    assert lane_counts_text({"context": 253, "high": 29, "lead": 127, "urgent": 7}) == (
        "urgent 7, high 29, lead 127, context 253")
    assert counts_text({"unresolved": 3676}) == "3,676 unresolved" and counts_text({}) == "none"


def test_gates_show_only_what_says_more_than_pass_and_never_internal_records():
    gates = {"observation": "pass", "outcome": "n/a", "claim_type": "pass:mention (capped at lead, not an action)",
             "_context_reaches": [{"anchor_id": "A1"}], "_revision": {"count": 2}, "aggregate_summary": {}}
    assert gates_shown(gates) == [("claim_type", "pass:mention (capped at lead, not an action)")]


def test_markdown_words_the_outcome_gates_reaches_open_ends_and_checker():
    manifest = _demo(_manifest())
    finding = manifest["findings"][0]
    manifest["lane_counts"] = {"context": 253, "high": 29, "lead": 127, "urgent": 7}
    finding["gates"].update({
        "_context_reaches": [{"anchor_id": finding["id"], "link_id": "link-1", "link_type": "host_after_anchor",
                              "strength": "inferred"}, {"anchor_id": "gone", "link_id": "link-2",
                                                        "link_type": "same_process", "strength": "observed"}],
        "_expansion_fold": {"reaches_total": 5}, "_revision": {"digest": "d" * 64, "count": 3},
        "_finalize_digest": "e" * 64, "_agent_rationale": "E84 and E85 are typed records."})
    manifest["incident_graph"]["incidents"] = [{
        "id": "I-1", "finding_ids": [finding["id"]], "timeline": [finding["id"]], "entry_point": finding["id"],
        "hosts": [], "accounts": [], "attack_tactics": [], "observed_edges": 0, "inferred_edges": 0,
        "open_ends": {"unexpanded_anchors": [], "pending_anchors": [],
                      "partial_anchors": [{"anchor_id": finding["id"], "reasons": ["cap"]}],
                      "unresolved_links": [{"link_id": "link-9", "status": "partial", "reasons": ["timeout"]}]}}]
    manifest["ai_assessment"] = {"source": "agent", "header": "AI.", "body": {}, "checker": {"downgraded_observed": 3}}
    manifest["coverage"]["baseline"] = {"specs": [{"id": "bl.cmd_shape", "status": "unresolved",
                                                   "unresolved_count": 3676, "verdicts": {"unresolved": 3676}}]}
    report = render(manifest)
    assert "| Lane counts | urgent 7, high 29, lead 127, context 253 |" in report
    assert f"| Stop reason | {partial_summary(manifest).replace('_', chr(92) + '_')} Each recorded reason" in report
    assert "**Stop reason, as recorded**" in report and "- sweep coverage partial" in report
    assert "The checker lowered 3 observed claims to inferred" in report and "Checker changes" not in report
    assert "| bl.cmd\\_shape | unresolved | 3676 | 3,676 unresolved |" in report
    # internal gate records are never printed; what they say is
    assert "\\_context\\_reaches" not in report and "\\_revision" not in report and "\\_finalize" not in report
    assert report.count(GATE_LEGEND) == 1 and "observation: pass" not in report
    assert (f"- Reached by expansion: from [{finding['id']}](#f-{finding['id']}) by an inferred host after anchor "
            "link (link-1); from `gone` by an observed same process link (link-2) (2 of 5 reaches listed") in report
    assert "AI agent's rationale (AI-generated, unconfirmed): E84 and E85 are typed records." in report
    assert (f"  - Open ends: 1 anchor expanded only in part ([{finding['id']}](#f-{finding['id']})) (the reasons for "
            "each anchor are under Investigations, Anchor accounting). 1 link not fully resolved: `link-9` (partial: "
            "timeout).") in report
    assert "UTC" in report and "+00:00 UTC" not in report


def test_the_gate_legend_never_says_an_agent_finding_passed_gates_and_a_failed_gate_shows():
    manifest = _manifest()
    agent = {**manifest["findings"][0], "id": "agent-1", "provenance": "agent", "label": "Agent finding",
             "gates": {"_agent_claim_kind": "execution", "_agent_rationale": "E84 is typed."}}
    failed = {**manifest["findings"][0], "id": "failed-1",
              "gates": {**manifest["findings"][0]["gates"], "provenance": "fail:missing raw reference"}}
    manifest["findings"] += [agent, failed]
    report = render(manifest)
    assert "AI agent findings are not admitted through these gates" in report
    assert "passed all six" in report and "every finding below passed" not in report
    details = report.split('<a id="f-failed-1"></a>', 1)[1]
    assert "provenance: fail:missing raw reference" in details.split("**Citations**", 1)[0]
    agent_details = report.split('<a id="f-agent-1"></a>', 1)[1].split("**Citations**", 1)[0]
    assert "**Admission gates**" not in agent_details and "AI agent's claim kind: execution" in agent_details


def test_executive_rules_by_search_result_keep_each_clause_head():
    assert executive.search_result_class(
        "none (rule matched); coverage incomplete: partial, failed or unexecuted partitions evaluated_partial=1") == (
        "none (rule matched); coverage incomplete")
    assert executive.search_result_class(
        "not assessable by design: positive-only rule (grammars may be incomplete; no rule can show absence)") == (
        "not assessable by design")
    assert executive.search_result_class("searched in full") == "searched in full"


def test_the_technical_report_keeps_every_coverage_row_the_executive_summarises(tmp_path):
    manifest = _demo(_manifest())
    manifest["coverage"]["gaps"] += [{"target": f"baseline:idx{n}", "partition": "history", "rules": {"bl": "partial"},
                                      "reasons": [f"distinct reason {n}"]} for n in range(40)]
    before = json.dumps(manifest, sort_keys=True, default=str)
    report = render(manifest)
    path = tmp_path / "executive.docx"
    executive.write(manifest, path, "h1-r1.md")
    # rendering never changes the manifest that feeds every renderer
    assert json.dumps(manifest, sort_keys=True, default=str) == before
    for gap in manifest["coverage"]["gaps"]:
        assert gap["reasons"][0].replace("_", "\\_").replace("<", "\\<") in report
    for row in manifest["coverage"]["not_assessed"]:
        assert row["reason"].replace("_", "\\_") in report
    blocks = read_back(path)
    text = _paragraphs(blocks)
    executive_text = "\n".join(text) + "\n".join(cell for block in blocks if block[0] == "tbl"
                                                  for row in block[1] for cell in row)
    assert "distinct reason 39" not in executive_text          # summarised, not listed
    assert any("h1-r1.md lists every one, with each rule and reason, under Coverage, Coverage gaps." in value
               for value in text)
    scope = next(value for value in text if value.startswith("Partial: "))
    assert scope.endswith("h1-r1.md lists every recorded reason under Outcome and every gap under Coverage.")
    assert not any(value.startswith("Stop reason:") for value in text)
    with ZipFile(path) as archive:
        assert "normalization_errors=0" not in archive.read("word/document.xml").decode()
