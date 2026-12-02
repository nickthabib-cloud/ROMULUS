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


def test_display_time_is_one_form_in_utc_with_the_precision_the_value_has():
    expected = "2024-11-18 14:25:47.456 UTC"
    for value in ("2024-11-18 14:25:47.456000", "2024-11-18T14:25:47.456789Z", "2024-11-18T14:25:47.456+00:00",
                  "2024-11-18T15:25:47.456+01:00", datetime(2024, 11, 18, 14, 25, 47, 456999, tzinfo=UTC),
                  datetime(2024, 11, 18, 14, 25, 47, 456000),
                  datetime(2024, 11, 18, 9, 25, 47, 456000, tzinfo=timezone(timedelta(hours=-5)))):
        assert display_time(value) == expected, value
    # milliseconds only where the value has fractional seconds: no precision is invented
    assert display_time("2024-11-18 14:25:47") == "2024-11-18 14:25:47 UTC"
    assert display_time("2024-11-18T14:25:47.000Z") == "2024-11-18 14:25:47.000 UTC"
    assert display_time(datetime(2024, 11, 18, 14, 25, 47, tzinfo=UTC)) == "2024-11-18 14:25:47 UTC"
    # text that is not a timestamp with a time of day is shown as it is; empty is empty
    for value in ("around 14:00", "2024-11-18", "20241118", "14:25"):
        assert display_time(value) == value
    assert display_time(None) == "" and display_time("") == ""
    # a time whose offset moves it out of the years a UTC view holds is shown as written, never raised
    for value in ("0001-01-01T00:30:00+01:00", "9999-12-31T23:30:00-01:00"):
        assert display_time(value) == value


def test_a_key_step_time_out_of_range_renders_and_the_checker_clears_one_outside_the_window(tmp_path):
    from romulus.agent.aliases import AliasBook
    from romulus.agent.assessment import check_assessment
    for value in ("0001-01-01T00:30:00+01:00", "9999-12-31T23:30:00-01:00"):
        manifest = _manifest()
        manifest["ai_assessment"] = {"source": "agent", "header": "AI.", "checker": {}, "body": {"key_steps": [
            {"time": value, "tactic": "Execution", "sentence": {"text": "step", "cites": [], "kind": "observed"}}]}}
        assert f"{value} · Execution: step" in render(manifest)
        executive.write(manifest, tmp_path / "x.docx", "t.md")
        assert f"{value} · Execution: step" in "\n".join(_paragraphs(read_back(tmp_path / "x.docx")))
    repo, cid = _repo_with_finding()
    alias = AliasBook(repo, "h1").alias_for("F", cid)
    sentence = {"text": "The read is recorded.", "cites": [alias], "kind": "inferred"}
    body = {"overall": [sentence], "narrative": [], "confidence": {"overall": "low", "reasons": []},
            "alternatives": [], "gaps": [], "next_checks": [],
            "key_steps": [{"time": time, "tactic": None, "sentence": sentence}
                          for time in ("0001-01-01T00:30:00+01:00", "2030-01-01T00:00:00Z", "2024-11-18T12:00:00Z",
                                       None)]}
    checked, counts = check_assessment(repo, "h1", body)
    # inside the hunt window (2024-11-18 10:00 to 17:30) it is kept; outside, or out of range, it is cleared
    assert [step["time"] for step in checked["key_steps"]] == [None, None, "2024-11-18T12:00:00Z", None]
    assert counts["cleared_key_step_time"] == 2
    assert "cleared 2 key-step times" in checker_text(counts)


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


def test_a_reason_is_a_gap_only_when_its_partition_is_a_recorded_gap():
    gaps = [{"target": "logs", "partition": "p1", "rules": {}, "reasons": []}] * 2
    for text, other in (("agent: budget exhausted; frontier complete", 1),
                        ("logs: dataset reconciliation not performed: no count; frontier complete", 1),
                        ("logs p9: eCAR object/action inventory truncated", 1),
                        ("logs p1: a partition reason; sweep coverage partial", 0),
                        ("logs p2:  normalization_errors=0 unsupported_records=4", 0)):
        summary = partial_summary({"execution_state": "partial", "stop_reason": text, "coverage": {"gaps": gaps}})
        assert summary.endswith(f"; {other} other recorded reason.") == bool(other), (text, summary)
    named = {"rule sigma.abc failed at batch: ValueError: bad; its results from here to the end of the hunt are not "
             "computed": "1 rule failed during the run and was not evaluated after that",
             "boot placement: 3 ranges on 2 hosts placed during the sweep were contradicted by records read later (a); "
             "a boot-keyed join there may have been refused": "boot placements were contradicted",
             "PowerShell script-block reassembly incomplete for 3 block(s); missing parts stated; script block joined "
             "text capped at 1000 characters; ordered prefix retained; every fragment is evaluated separately and "
             "cited by script.part_event_ids; cross-part matches beyond the prefix are unresolved":
                 "PowerShell script-block reassembly was incomplete",
             "frontier complete; expansion: disabled by --no-expand": "expansion from the strongest findings was "
                                                                     "turned off"}
    for text, words in named.items():
        summary = partial_summary({"execution_state": "partial", "stop_reason": text})
        assert words in summary and "other recorded" not in summary, (text, summary)
    completed = partial_summary({"execution_state": "completed_within_scope",
                                 "stop_reason": "frontier complete; expansion: disabled by --no-expand"})
    assert completed == ("Completed within scope: expansion from the strongest findings was turned off for this "
                         "hunt.")


CONTRA = ("3 distinct host.ip address(es) in this hunt's host telemetry are outside the internal-network definition "
          "(10.9.9.9, 172.31.0.1 and more); direction-dependent rules were searched only in part")
CONTRA_AT_LEAST = "at least " + CONTRA
CONTRA_FAILED = ("the internal-network definition could not be checked against this hunt's host addresses (timeout); "
                 "direction-dependent rules were searched only in part")
BEFORE_CONTRA = ("PowerShell script-block reassembly incomplete for 2 block(s); missing parts stated",
                 ("boot placement: 1 range on 1 host placed during the sweep was contradicted by records read later "
                  "(h1); a boot-keyed join there may have been refused (see the hunt's boot-interval map)"),
                 "logs p: normalization_errors=0", None)
OUTSIDE = "host addresses in this hunt's telemetry lie outside the internal-network definition"


def test_an_internal_network_contradiction_is_its_own_reason_after_any_other():
    gaps = [{"target": "logs", "partition": "p", "rules": {}}] * 2
    for previous in BEFORE_CONTRA:
        for contra, words in ((CONTRA, OUTSIDE), (CONTRA_AT_LEAST, OUTSIDE),
                              (CONTRA_FAILED, "the internal-network definition could not be checked")):
            text = "; ".join(item for item in (previous, contra, "sweep coverage partial") if item)
            assert contra in stop_reasons(text)
            summary = partial_summary({"execution_state": "partial", "stop_reason": text, "coverage": {"gaps": gaps}})
            assert words in summary and "other recorded" not in summary, (previous, summary)


def test_a_stage_sentence_keeps_only_its_own_clauses():
    for text in ("packet stage partial: s1: streams: 1 connection(s) cut; unrelated clause here",
                 ("boot placement: 1 range on 1 host placed during the sweep was contradicted by records read later "
                  "(h1); mystery reason"),
                 "PowerShell script-block reassembly incomplete for 2 block(s); missing parts stated; mystery reason",
                 ("rule r1 failed at batch: E: x; its results from here to the end of the hunt are not computed; "
                  "mystery reason")):
        summary = partial_summary({"execution_state": "partial", "stop_reason": text})
        assert summary.endswith("; 1 other recorded reason."), (text, summary)
    # the joined-text caveat belongs to the PowerShell reassembly reason only
    stray = partial_summary({"execution_state": "partial",
                             "stop_reason": "boot placement: x; script block joined text capped at 10 characters"})
    assert stray.endswith("; 1 other recorded reason.")


def test_unknown_and_floor_counts_are_never_shown_as_exact():
    row = {"target": "all", "count_scope": "records retrieved in the hunt window",
           "reason": "retrieved but not turned into a typed event: text line in no recognized format: x"}
    coverage = {"not_assessed": [{**row, "dataset": "a", "records": None}]}
    assert partial_summary({"execution_state": "partial", "coverage": coverage}) == (
        "Partial: records in 1 format were not readable (how many is not known).")
    coverage["not_assessed"].append({**row, "dataset": "b", "records": 7})
    assert "at least 7 records in 2 formats were not readable" in partial_summary(
        {"execution_state": "partial", "coverage": coverage})
    text = "logs p1:  normalization_errors=3 unsupported_records=0"
    assert "at least 3 records failed to normalize" in partial_summary({"execution_state": "partial",
                                                                        "stop_reason": text})
    # a target with no coverage at all is named as such, not counted as a partition searched in part
    gaps = [{"target": "arkime", "partition": "whole hunt window", "rules": {"r": "not evaluated"},
             "reasons": ["no coverage was recorded for this target"]},
            {"target": "*", "partition": "window", "rules": {"r": "partial"}, "reasons": ["3 unresolved scope keys"]}]
    summary = partial_summary({"execution_state": "partial", "coverage": {"gaps": gaps}})
    assert summary == ("Partial: no coverage was recorded for 1 source over the whole window; some rules were searched "
                       "only in part across the whole window.")


def test_an_internal_gate_record_not_known_is_listed_not_hidden():
    manifest = _manifest()
    manifest["findings"][0]["gates"]["_new_record"] = {"why": "x"}
    manifest["findings"][0]["gates"]["_long_record"] = "y" * 5000
    report = render(manifest)
    assert 'Other recorded fact, new record: `{"why": "x"}`' in report
    long_line = next(line for line in report.splitlines() if "long record" in line)
    assert "more characters in the JSON manifest]" in long_line and len(long_line) < 2200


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
