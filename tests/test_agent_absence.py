"""A model's statement that something was absent from the telemetry is never published as written, and never costs
the finding, note, hypothesis, link or summary it was written in."""
from __future__ import annotations

from datetime import timedelta

import pytest

from romulus.agent.absence import LABEL, MARKER, neutralise, states_absence
from romulus.agent.admission import (
    AddNoteArgs,
    FinishSessionArgs,
    OpenHypothesisArgs,
    ProposeFindingArgs,
    ProposeLinkArgs,
    UpdateHypothesisArgs,
    text_limit,
)
from romulus.agent.aliases import AliasBook
from romulus.evidence.typed import Outcome, TypedEvent, fv
from romulus.report.manifest import build_manifest
from tests.test_agent_admission import T, _fixture

# Four shapes of absence statement a model writes inside an otherwise true finding, with made-up subjects.
SEEN = "No successful session to that host was seen."
FOUND = "No typed process record was found for these log lines, so this stays a mention."
LINK = "No recorded link ties the upload to the service."
ANALYSIS = "The stream analysis found no shell indicators."
SHAPES = (SEEN, FOUND, LINK, ANALYSIS)

ABSENCE = SHAPES + (
    "no outbound flow seen.",
    "No lineage from the service account to the admin shell was observed;",
    "No login from that address has been identified.",
    "No successful session to the cited address was seen.",
    "The cited record shows the upload and no outbound connection was seen.",
    "The lines are plain text only, with no typed process record found.",
    "The host had no outbound connections recorded.",
    "None were found.",
    "Nothing was logged for the account.",
    "The search found nothing.",
    "There is no record of a login from that address.",
    "There were no outbound connections.",
    "The auth log shows no logins after the change.",
    "No evidence of data leaving the host.",
    "No sign of lateral movement.",
    "Nothing suspicious on the host.",
    "No such session exists.",
    "No transfer occurred after the read.",
    "A successful login was not seen.",
    "Outbound traffic was never observed.",
    "The session hasn't been logged.",
    "A second connection did not occur.",
    "The search could not find a parent process.",
    "The lookup didn't find any session.",
    "No observed link joins the two hosts.",
    "no typed link joins the two events, and the parent stayed unresolved.",
    "The file kept its owner, but no content change was observed.",
    "NO SESSION WAS SEEN.",
    "No\u00a0session was seen.",
)

# What the model writes that is not an absence statement: uncertainty, the hunt's own findings and citations,
# contrasts, labels of an inference, what one record lacks, what a lookup returned, and quoted record text.
NOT_ABSENCE = (
    "destination not resolved",
    "the purpose is not established",
    "Its tty means it was attached to a terminal, not a daemon",
    "Not cited by any finding",
    "Not covered by any existing finding",
    "No deterministic finding cites this record",
    "Agent output, not a deterministic finding",
    "Agent-proposed, not deterministic",
    "No finding covers the exec recorded at 09:15.",
    "Another exec follows a minute later with no finding citing it.",
    "No rule was found for this pattern.",
    "None of the cited records is cited by any finding.",
    "No technique is claimed for it.",
    "The link is inferred from timing and the shared address, not observed.",
    "Inferred, not recorded: the service started the shell.",
    "Whether it completed is not recorded.",
    "Its outcome is not recorded.",
    "The outcome of the connection is not recorded.",
    "The cited request logs no referrer.",
    "The cited record does not carry the target address.",
    "The event has no path entry, so which file was read is unknown.",
    "The lookup returned no records.",
    "No parent link was returned (the tree lookup gave 0 records), so the cause is unproven.",
    "The lookups returned nothing because the budget was spent.",
    "no further hosts searched (the budget ran out).",
    "No log content was read, although the exec was recorded.",
    "Whether the upload led to the shell is not established.",
    "The records kept are partial, so the absence of other connections is not established.",
    "A search with zero results is unresolved, not an absence.",
    "A gap in the records does not show that the login did not occur.",
    "It is unknown whether no session was seen.",
    "The rule was no longer loaded after the change.",
    "The flow had no identified protocol.",
    "It ran without an observed parent.",
    "The parent was not resolved because the lookup was refused.",
    "The failed read does not show what the file held.",
    "A request with no user agent was logged at 14:00.",
    "A request with no referrer logged at 14:00 came from the same address.",
    "A session that returned no data was recorded a minute later.",
    "The shell printed `nc: command not found` and exited.",
    'The record text reads "no session was found for user" and nothing else.',
    "The reply body was 'No such user was found' with status 404.",
    "A syscall record with success=no was observed for pid 4242.",
    "The record (uid 1001, tty none) was logged at 14:00.",
    "The server answered 404 Not Found and the request was logged.",
    "The account ran the id command on web01 at 14:00:01.250 from 10.1.2.3.",
    "The request was seen at 14:00 and the exec was recorded a second later.",
    "No.",
)


@pytest.mark.parametrize("sentence", ABSENCE)
def test_a_statement_that_something_was_absent_from_the_telemetry_is_recognised(sentence):
    assert states_absence(sentence)


@pytest.mark.parametrize("sentence", NOT_ABSENCE)
def test_uncertainty_hunt_bookkeeping_contrasts_and_quotes_are_not_absence_statements(sentence):
    assert not states_absence(sentence)
    assert neutralise(sentence, limit=400, floor=10).text is sentence


def test_only_the_absence_sentence_is_replaced_and_every_other_character_is_kept():
    text = f"The account ran id on web01 at 14:00:01.250 from 10.1.2.3 (e.g. a probe); {SEEN}  It then read b.txt."
    result = neutralise(text, limit=400)
    assert result.text == ("The account ran id on web01 at 14:00:01.250 from 10.1.2.3 (e.g. a probe); "
                           f"{MARKER}  It then read b.txt.")
    assert result.removed == (SEEN,) and result.changed and not result.labelled
    # a sentence ends where the next begins, so an absence statement never takes its neighbour with it
    assert neutralise(f"It ran on host A. {SEEN} It read b.txt, c.txt, etc. {LINK}", limit=400).text == (
        f"It ran on host A. {MARKER} It read b.txt, c.txt, etc. {MARKER}")
    # a run of absence sentences leaves one marker, and separate runs one each
    run = neutralise(f"First fact. {SEEN} {LINK}\nSecond fact. {ANALYSIS}", limit=400)
    assert run.text == f"First fact. {MARKER}\nSecond fact. {MARKER}"
    assert run.removed == (SEEN, LINK, ANALYSIS)


def test_neutralised_text_is_unchanged_when_it_is_checked_again():
    for text in (f"First fact. {SEEN} Second fact.", f"{SEEN} Second fact here.", f"First fact here. {SEEN}",
                 SEEN, f"{SEEN} {LINK}", f"First fact;{ANALYSIS}"):
        for floor in (1, 10):
            once = neutralise(text, limit=400, floor=floor)
            assert once.changed
            again = neutralise(once.text, limit=400, floor=floor)
            assert again.text == once.text and not again.changed, text
    assert not states_absence(MARKER) and not states_absence(LABEL)


def test_a_text_that_is_only_an_absence_statement_is_kept_whole_and_labelled():
    result = neutralise(SEEN, limit=400, floor=10)
    assert result.text == f"{LABEL} {SEEN}" and result.labelled and result.removed == (SEEN,)
    # too little of the model's own text would be left: labelled, not cut down to a stub
    short = neutralise(f"On web01. {SEEN}", limit=400, floor=10)
    assert short.text == f"{LABEL} On web01. {SEEN}" and short.labelled
    # a note has no minimum beyond not being empty
    assert neutralise(f"On web01. {SEEN}", limit=400).text == f"On web01. {MARKER}"
    assert neutralise(SEEN, limit=400).text == f"{LABEL} {SEEN}"


def test_the_marker_never_takes_a_field_past_its_limit():
    short = "No login was seen."
    assert len(MARKER) > len(short)
    fact = "The account ran the id command on web01. " * 9
    text = (fact + short).strip()
    assert len(text) <= 400
    result = neutralise(text, limit=len(text))
    assert result.text == fact.strip() and result.removed == (short,) and MARKER not in result.text
    assert neutralise(text, limit=len(text) + len(MARKER)).text == fact + MARKER


PATHOLOGICAL = {
    "no_run": "no " * 40_000, "not_run": "not " * 40_000, "no_was_run": "no was " * 20_000,
    "late_predicate": "no x " * 20_000 + "seen", "there_run": "there is no " * 10_000,
    "found_no_run": "found no " * 12_000, "apostrophes": "'" * 100_000, "double_quotes": '"' * 100_000,
    "backticks": "`" * 100_000, "open_quotes": "' no session was seen " * 5_000, "full_stops": "." * 100_000,
    "stops_then_word": "." * 100_000 + "x", "marks_then_word": "?!." * 30_000 + "x no login was seen",
    "equals_and_spaces": ("=" + " " * 50) * 2_000, "none_and_spaces": ("none" + " " * 50) * 2_000,
    "spaced_stops": ". " * 50_000, "semicolons": ";" * 100_000, "line_breaks": "\n" * 100_000,
    "one_letter_words": "a." * 50_000, "abbreviations": "e.g. " * 20_000, "contractions": "n't" * 30_000,
    "long_word": "no" + "x" * 100_000 + " was seen", "one_word": "x" * 100_000,
    "odd_spaces": "no \u00a0\u200b" * 20_000, "all_absence": "No session was seen. " * 5_000,
    "full_reach": ("no " * 13 + "was seen; ") * 2_000, "curly_quotes": "\u2018" * 50_000 + "no login was seen",
}


@pytest.mark.parametrize("name", sorted(PATHOLOGICAL))
def test_the_check_ends_on_pathological_input(name):
    text = PATHOLOGICAL[name]
    result = neutralise(text, limit=len(text) + 100)
    assert isinstance(result.text, str)
    assert isinstance(states_absence(text), bool)
    assert neutralise(result.text, limit=len(text) + 200).text == result.text


def _second_event(repo, admission, event_id="ev2", argv=("whoami",)):
    event = TypedEvent(id=event_id, family="process_exec", ts=T + timedelta(seconds=1), host="web01",
                       outcome=Outcome.success, fields={"process.argv": fv(list(argv), f"fixture:{event_id}")},
                       raw=[], normalizer="test@1")
    repo.save_evidence("h1", [event], {}, None)
    alias = AliasBook(repo, "h1").alias_for("E", event.id)
    admission.issue_aliases(alias)
    return alias


FACT = "The web account ran whoami on web01 right after the upload."


@pytest.mark.parametrize("sentence", SHAPES)
def test_a_finding_is_admitted_without_its_absence_statement_and_is_otherwise_unchanged(tmp_path, sentence):
    repo, toolbox, admission, _finding, _evidence, _entity = _fixture(tmp_path)
    cited = _second_event(repo, admission)
    proposal = {"claim": f"{FACT} {sentence}", "claim_kind": "execution", "cites": [cited], "lane": "high",
                "techniques": ["T1059"], "rationale": f"The cited record shows the command. {sentence}"}
    result = toolbox.execute("propose_finding", proposal)
    assert result["status"] == "complete", result
    data = result["data"]
    stored = repo.candidate(AliasBook(repo, "h1").resolve(data["finding"], {"F"}))
    # the finding is there, with its lane, cites and techniques as proposed
    assert (stored["lane"], stored["event_ids"], stored["gate_results"]["_attack"]) == ("high", ["ev2"], ["T1059"])
    assert stored["provenance"] == "agent" and stored["gate_results"]["_agent_claim_kind"] == "execution"
    # neither published text states the absence, and both say that a sentence was taken out
    assert stored["claim"] == f"{FACT} {MARKER}"
    assert stored["gate_results"]["_agent_rationale"] == f"The cited record shows the command. {MARKER}"
    assert sentence not in str(stored)
    # the stored finding records that its wording was edited (its notes are shown on its page and in the reports)
    notes = stored["gate_results"]["_notes"]
    why = "zero hits or unread records do not confirm an absence"
    assert notes == [f"AI wording edited: 1 absence statement removed from the claim; {why}",
                     f"AI wording edited: 1 absence statement removed from the rationale; {why}"]
    # the model is told what was taken out of which field, why, and what was stored
    changes = data["text_changes"]
    assert [(item["field"], item["sentences"], item["action"]) for item in changes["changed"]] == [
        ("claim", [sentence], "removed"), ("rationale", [sentence], "removed")]
    assert changes["changed"][0]["stored_text"] == stored["claim"]
    assert "do not confirm an absence" in changes["why"] and "nothing was refused" in changes["why"]
    assert "safety_flags" not in data
    assert data["rationale"] == stored["gate_results"]["_agent_rationale"] and data["validation_notes"] == notes


def test_the_reports_show_the_edited_finding_and_the_note_that_its_wording_was_changed(tmp_path):
    from romulus.agent.admission import AgentAdmission
    from romulus.agent.toolbox import Toolbox
    from romulus.config import Settings
    from romulus.report import markdown
    from tests.test_report import _repo_with_finding

    repo, _cid = _repo_with_finding()
    repo.save_agent_session({"id": "as-test", "hunt_id": "h1", "hypothesis_id": None, "purpose": "investigate",
                             "state": "running", "tool_calls": 0, "summary": "", "started_at": T, "ended_at": None})
    toolbox = Toolbox(repo, "h1", session_id="as-test")
    admission = AgentAdmission(Settings(home=tmp_path), repo, "h1", "as-test")
    admission.register(toolbox)
    cited = _second_event(repo, admission)
    result = toolbox.execute("propose_finding", {
        "claim": f"{FACT} {SEEN}", "claim_kind": "execution", "cites": [cited], "lane": "high",
        "rationale": f"The cited record shows the command. {ANALYSIS}"})
    assert result["status"] == "complete", result
    finding_id = AliasBook(repo, "h1").resolve(result["data"]["finding"], {"F"})
    manifest = build_manifest(repo, "h1", "test")
    reported = next(item for item in manifest["findings"] if item["id"] == finding_id)
    assert reported["claim"] == f"{FACT} {MARKER}"
    assert reported["notes"] == result["data"]["validation_notes"] and len(reported["notes"]) == 2
    manifest["revision"] = {"number": 1, "id": "h1-r1", "supersedes": None}
    rendered = markdown.render(manifest)
    assert "AI wording edited: 1 absence statement removed from the claim" in rendered
    assert "AI absence statement removed: not confirmed by ROMULUS" in rendered
    assert "No successful session" not in rendered and "found no shell indicators" not in rendered


def test_the_same_finding_without_an_absence_statement_is_stored_as_written(tmp_path):
    repo, toolbox, admission, _finding, _evidence, _entity = _fixture(tmp_path)
    cited = _second_event(repo, admission)
    result = toolbox.execute("propose_finding", {
        "claim": f"{FACT} The purpose is not established; destination not resolved.", "claim_kind": "execution",
        "cites": [cited], "lane": "high", "techniques": ["T1059"],
        "rationale": "Agent output, not a deterministic finding. No deterministic finding cites this record."})
    assert result["status"] == "complete", result
    stored = repo.candidate(AliasBook(repo, "h1").resolve(result["data"]["finding"], {"F"}))
    assert stored["claim"] == f"{FACT} The purpose is not established; destination not resolved."
    assert stored["gate_results"]["_agent_rationale"] == (
        "Agent output, not a deterministic finding. No deterministic finding cites this record.")
    assert stored["gate_results"]["_notes"] == [] and "text_changes" not in result["data"]
    assert (stored["lane"], stored["event_ids"], stored["gate_results"]["_attack"]) == ("high", ["ev2"], ["T1059"])


def test_a_claim_that_is_only_an_absence_statement_is_admitted_labelled_not_emptied(tmp_path):
    repo, toolbox, admission, _finding, _evidence, _entity = _fixture(tmp_path)
    cited = _second_event(repo, admission)
    result = toolbox.execute("propose_finding", {"claim": SEEN, "claim_kind": "execution", "cites": [cited],
                                                 "lane": "lead", "techniques": ["T1059"]})
    assert result["status"] == "complete", result
    stored = repo.candidate(AliasBook(repo, "h1").resolve(result["data"]["finding"], {"F"}))
    assert stored["claim"] == f"{LABEL} {SEEN}"
    assert (stored["lane"], stored["event_ids"], stored["gate_results"]["_attack"]) == ("lead", ["ev2"], ["T1059"])
    assert stored["gate_results"]["_notes"] == [
        "AI wording labelled: the claim states only an absence, which ROMULUS did not confirm"]
    change = result["data"]["text_changes"]["changed"][0]
    assert (change["field"], change["action"]) == ("claim", "kept whole and labelled as unconfirmed")


def test_a_proposal_recorded_as_a_note_on_an_existing_finding_loses_its_absence_statement_too(tmp_path):
    repo, toolbox, _admission, finding, evidence, _entity = _fixture(tmp_path)
    result = toolbox.execute("propose_finding", {
        "claim": f"A process execution was observed on web01. {SEEN}", "claim_kind": "execution",
        "cites": [evidence], "lane": "high", "rationale": f"The record shows the exec. {ANALYSIS}"})
    assert result["status"] == "complete" and result["data"]["duplicate"] == finding
    note = repo.agent_notes("h1")[0]
    assert note["text"] == (f"Agent proposal: A process execution was observed on web01. {MARKER} "
                            f"Rationale: The record shows the exec. {MARKER}")
    assert [item["field"] for item in result["data"]["text_changes"]["changed"]] == ["claim", "rationale"]


def test_notes_hypotheses_links_and_summaries_are_kept_without_their_absence_statements(tmp_path):
    repo, toolbox, admission, finding, evidence, entity = _fixture(tmp_path)

    opened = toolbox.execute("open_hypothesis", {
        "statement": f"The web account was used for discovery on web01. {SEEN}", "supporting": [finding]})
    assert opened["status"] == "complete", opened
    admission.issue_aliases(opened)
    hypothesis = repo.agent_hypotheses("h1")[0]
    assert hypothesis["statement"] == f"The web account was used for discovery on web01. {MARKER}"
    assert opened["data"]["text_changes"]["changed"][0]["sentences"] == [SEEN]
    # the same statement proposed again is still recognised as the same hypothesis
    again = toolbox.execute("open_hypothesis", {
        "statement": f"The web account was used for discovery on web01. {SEEN}", "supporting": [finding]})
    assert again["data"].get("duplicate") is True and len(repo.agent_hypotheses("h1")) == 1

    updated = toolbox.execute("update_hypothesis", {
        "hypothesis": opened["data"]["hypothesis"], "add_support": [evidence],
        "note": f"The cited exec supports it. {LINK}"})
    assert updated["status"] == "complete", updated
    assert updated["data"]["text_changes"]["changed"][0]["field"] == "note"
    # a note that is nothing but an absence statement is kept and labelled, never refused as blank
    only = toolbox.execute("update_hypothesis", {"hypothesis": opened["data"]["hypothesis"],
                                                 "note": "No opposing record was seen."})
    assert only["status"] == "complete", only
    history = [event["payload"].get("note") for event in repo.agent_hypothesis_events(hypothesis["id"])]
    assert sorted(note for note in history if note) == sorted([
        f"The cited exec supports it. {MARKER}", f"{LABEL} No opposing record was seen."])

    def note_text(result: dict) -> str:
        return next(row["text"] for row in repo.agent_notes("h1") if row["id"] == result["data"]["note_id"])

    noted = toolbox.execute("add_note", {"target": finding, "cites": [evidence],
                                         "text": f"{ANALYSIS} The exec is the only record read."})
    assert noted["status"] == "complete", noted
    assert note_text(noted) == f"{MARKER} The exec is the only record read."
    assert noted["data"]["text_changes"]["changed"][0]["sentences"] == [ANALYSIS]

    linked = toolbox.execute("propose_link", {"from": finding, "to": entity, "relation": "related",
                                              "cites": [evidence],
                                              "rationale": f"The exec ran on this host. {LINK}"})
    assert linked["status"] == "complete", linked
    assert repo.agent_links("h1")[0]["rationale"] == f"The exec ran on this host. {MARKER}"
    assert linked["data"]["text_changes"]["changed"][0]["field"] == "rationale"

    finished = toolbox.execute("finish_session", {
        "summary": f"Examined the exec on web01 and its parent. {FOUND} Left: the request that led to it."})
    assert finished["status"] == "complete", finished
    assert finished["data"]["summary"] == (
        f"Examined the exec on web01 and its parent. {MARKER} Left: the request that led to it.")
    assert finished["data"]["text_changes"]["changed"][0]["sentences"] == [FOUND]

    # text without an absence statement is stored as written and the result carries no change
    plain = toolbox.execute("add_note", {"target": finding, "cites": [evidence],
                                         "text": "The parent was not resolved; the lookup returned no records."})
    assert note_text(plain) == "The parent was not resolved; the lookup returned no records."
    assert "text_changes" not in plain["data"]


def test_a_triage_rationale_keeps_its_verdict_without_its_absence_statement():
    from romulus.agent.triage import validate

    answer = {"groups": [
        {"group_id": "g1", "assessment": "likely_benign", "incident_label": "",
         "rationale": f"Routine package setup by the installer. {SEEN}", "cites": ["f1"]},
        {"group_id": "g2", "assessment": "possible_attack", "incident_label": "web-shell",
         "rationale": "No outbound connection was seen.", "cites": []},
        {"group_id": "g3", "assessment": "likely_attack", "incident_label": "",
         "rationale": "The web account ran a shell, not a scheduled job.", "cites": ["f3"]}]}
    verdicts, drops = validate(answer, {"g1": ["f1"], "g2": ["f2"], "g3": ["f3"]})
    # no verdict is dropped or counted as dropped for its wording
    assert not drops and {key: value["assessment"] for key, value in verdicts.items()} == {
        "g1": "likely_benign", "g2": "possible_attack", "g3": "likely_attack"}
    assert verdicts["g1"]["rationale"] == f"Routine package setup by the installer. {MARKER}"
    assert verdicts["g2"]["rationale"] == f"{LABEL} No outbound connection was seen."
    assert verdicts["g3"]["rationale"] == "The web account ran a shell, not a scheduled job."
    assert (verdicts["g1"]["cites"], verdicts["g2"]["incident_label"]) == (["f1"], "web-shell")


def test_every_checked_field_has_a_length_limit_the_check_can_respect():
    for model, field in ((ProposeFindingArgs, "claim"), (ProposeFindingArgs, "rationale"),
                         (OpenHypothesisArgs, "statement"), (UpdateHypothesisArgs, "note"), (AddNoteArgs, "text"),
                         (ProposeLinkArgs, "rationale"), (FinishSessionArgs, "summary")):
        assert text_limit(model, field) >= 400
