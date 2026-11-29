"""The decision policy judges an observed action on the operation the claim is about: a cited refusal, earlier failed
attempt or failed supporting record never lowers an action that succeeded. Judged through decide(), the call that sets
a published finding's lane, not only through the rule's proposed lane."""
from datetime import UTC, datetime, timedelta

import pytest

from romulus.decide.policy import POLICY_VERSION, decide
from romulus.detect.base import Match, PredicateField
from romulus.detect.correlation import InterpreterExternalConnection
from romulus.detect.privilege_brokers import PrivilegeBrokerSuspiciousSuccess
from romulus.evidence.typed import Outcome, RawRef, TypedEvent, fv
from tests.lineage_citation_fixture import bind_lineage
from tests.test_linux_text_breadth_review import allowed, refused, run, sudo_line
from tests.test_network_correlation import T0, iec
from tests.test_network_correlation import _sock as sock

T = datetime(2026, 11, 9, 12, tzinfo=UTC)


def test_the_policy_version_moved():
    assert POLICY_VERSION == "decide@3"


# ---- the rules the defect was found on ------------------------------------------------------------------------
def test_a_web_account_sudo_success_after_a_refusal_is_stored_high():
    refusal = sudo_line(0, "www-data : command not allowed ; TTY=unknown ; PWD=/var/www ; USER=root ; "
                           "COMMAND=/bin/bash", nid="w-r")
    success = sudo_line(30, "www-data : TTY=unknown ; PWD=/var/www ; USER=root ; COMMAND=/bin/bash", nid="w-s")
    _rule, [match] = run(PrivilegeBrokerSuspiciousSuccess, [refusal, success])
    assert match.proposed_lane == "high" and {e.outcome for e in match.events} == {Outcome.failure, Outcome.success}
    decision = decide(match, "h1")
    assert decision.lane == "high" and decision.confidence == "medium"     # the cited refusal still counts
    assert "lane lowered: the recorded operation failed" not in decision.notes
    assert any("the operation this finding is about succeeded" in note for note in decision.notes)


def test_a_success_after_three_incorrect_password_attempts_is_stored_high():
    _rule, [match] = run(PrivilegeBrokerSuspiciousSuccess, [refused(0, actor="alice"), allowed(120, actor="alice")])
    assert match.proposed_lane == "high"
    assert decide(match, "h1").lane == "high"


def test_a_web_account_sudo_success_without_refusals_reads_as_before():
    success = sudo_line(30, "www-data : TTY=unknown ; PWD=/var/www ; USER=root ; COMMAND=/bin/bash", nid="w-s")
    _rule, [match] = run(PrivilegeBrokerSuspiciousSuccess, [success])
    decision = decide(match, "h1")
    assert decision.lane == "high" and not any("failed operation" in n for n in decision.notes)


def test_a_reverse_shell_retry_after_a_refused_connect_is_stored_high():
    [match] = iec(sock(1, success="no", exit_code="-111"), sock(2, t0=T0 + 300))
    assert match.proposed_lane == "high" and match.outcome_judged
    assert decide(match, "h1").lane == "high"


def test_a_success_beyond_the_cited_connect_calls_keeps_the_high_lane():
    # 25 refused connects, then one that succeeds: the group cites its first 20 calls (all refused) and the success
    # only as the record bounding its span; the rule counted the success and its lane stands
    socks = [sock(i, success="no", exit_code="-111", t0=T0 + i) for i in range(1, 26)] + [sock(26, t0=T0 + 60)]
    by_id = {e.id: e for e in socks}
    rule = InterpreterExternalConnection()
    bind_lineage(rule, socks)
    rule.load = lambda ids: [by_id[i] for i in ids if i in by_id]       # the sweep's event stage
    rule.consume(socks)
    rule.bind_raw({})
    [match] = rule.finalize()
    assert {e.outcome for e in match.events if e.id not in match.context_ids} == {Outcome.failure}
    assert match.proposed_lane == "high" and "1 succeeded, 25 failed" in match.claim
    assert decide(match, "h1").lane == "high"


def test_every_connect_refused_is_still_a_lead():
    [match] = iec(sock(1, success="no", exit_code="-111"), sock(2, success="no", exit_code="-111", t0=T0 + 5))
    assert match.proposed_lane == "lead" and decide(match, "h1").lane == "lead"


# ---- the policy on its own --------------------------------------------------------------------------------------
def ev(_id, outcome, seconds=0):
    return TypedEvent(id=_id, family="process_exec", ts=T + timedelta(seconds=seconds), host="app01",
                      outcome=outcome, fields={"process.executable": fv("/tmp/x", f"{_id}:exe")},
                      raw=[RawRef(target="host", native_id=_id)], normalizer="fixture")


def match(events, *, lane="high", context=(), judged=False):
    m = Match("test.rule", "claim", "observed_action", events,
              [PredicateField("process.executable", "/tmp/x", f"{events[-1].id}:exe")], events[-1].ts, "high", lane,
              "high", [("host", "app01", "observer")], context_ids=set(context))
    m.outcome_judged = judged
    return m


@pytest.mark.parametrize("lane", ["urgent", "high"])
def test_an_operation_that_only_failed_is_lowered_to_lead(lane):
    decision = decide(match([ev("a", Outcome.failure), ev("b", Outcome.failure, 5)], lane=lane), "h1")
    assert decision.lane == "lead" and decision.confidence == "medium"
    assert "lane lowered: the recorded operation failed" in decision.notes


def test_a_failed_context_record_never_lowers_a_succeeded_subject():
    decision = decide(match([ev("ctx", Outcome.failure), ev("op", Outcome.success, 5)], context={"ctx"}), "h1")
    assert (decision.lane, decision.confidence) == ("high", "medium")


def test_a_succeeded_context_record_never_raises_a_failed_subject():
    decision = decide(match([ev("ctx", Outcome.success), ev("op", Outcome.failure, 5)], context={"ctx"}), "h1")
    assert decision.lane == "lead" and decision.gates["outcome"].startswith("pass:failed operation")


def test_an_unknown_outcome_with_no_success_still_lowers_urgent_to_high():
    decision = decide(match([ev("a", Outcome.unknown)], lane="urgent"), "h1")
    assert decision.lane == "high"


def test_failure_and_unknown_with_no_success_is_an_attempt():
    decision = decide(match([ev("a", Outcome.unknown), ev("b", Outcome.failure, 5)]), "h1")
    assert decision.lane == "lead"


def test_a_rule_that_judged_the_outcome_itself_keeps_its_lane():
    decision = decide(match([ev("a", Outcome.failure)], judged=True), "h1")
    assert decision.lane == "high" and decision.gates["outcome"].startswith("pass:outcome judged by the rule")
    assert decision.confidence == "medium"          # every cited record failed
    assert decide(match([ev("a", Outcome.failure)], lane="lead", judged=True), "h1").lane == "lead"


def test_mixed_outcomes_at_volume_follow_the_subject_records():
    # 10,000 failed attempts and one success among the finding's own records
    events = [ev(f"f{i}", Outcome.failure, i) for i in range(10_000)] + [ev("s", Outcome.success, 10_001)]
    assert decide(match(events), "h1").lane == "high"
    assert decide(match(events[:-1]), "h1").lane == "lead"


def test_a_lead_connect_group_with_mixed_outcomes_keeps_the_earlier_priority():
    # the earlier policy lowered confidence for any failed cited record; a finding whose lane is unchanged keeps the
    # same confidence and priority (severity high 30 + confidence medium 10 + observed action 10 = 50)
    m = match([ev("f", Outcome.failure), ev("s", Outcome.success, 5)], lane="lead", judged=True)
    m.playbook_id = "host.interpreter_external_connection"
    decision = decide(m, "h1")
    assert (decision.lane, decision.confidence, decision.priority) == ("lead", "medium", 50.0)
    assert decide(match([ev("s", Outcome.success)], lane="lead", judged=True), "h1").priority == 60.0


def test_confidence_follows_any_failed_cited_record_as_before_whatever_the_lane():
    unknown_subject = match([ev("ctx", Outcome.failure), ev("op", Outcome.unknown, 5)], context={"ctx"}, judged=True)
    assert (decide(unknown_subject, "h1").lane, decide(unknown_subject, "h1").confidence) == ("high", "medium")
    assert decide(match([ev("op", Outcome.success)]), "h1").confidence == "high"
