"""A question hunt is created like any hunt with the engine pinned, runs the question engine under the hunt's lease
with stop and heartbeat, ends honestly (partial when anything was left unanswered), resumes from the start, and the
command line dispatches on the pinned engine. The engine itself is a stub here."""
from __future__ import annotations

import sys
import types
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from romulus import cli
from romulus.config import Settings
from romulus.hunt import run as hunt_run
from romulus.hunt.controls import HuntStopped, request_stop
from romulus.questions import hunt as qhunt
from romulus.questions.entries import Counters, LeadEntry, Locator, QuestionRun, ViewResult
from romulus.sources import es as es_module
from romulus.sources.profile import SourceProfile
from romulus.store import db
from romulus.store.leads import LeadStore
from romulus.store.repo import Repo

START = datetime(2024, 11, 18, 10, 0, tzinfo=UTC)
END = START + timedelta(hours=7, minutes=30)


class _Client:
    def __init__(self, _settings):
        pass

    def resolve(self, _pattern):
        return ["idx"]


def _settings(tmp_path) -> Settings:
    return Settings(home=tmp_path, es_index_patterns=["idx"])


@pytest.fixture
def env(tmp_path, monkeypatch):
    engine = db.make_engine(tmp_path / "romulus.db")
    db.migrate(engine)
    repo = Repo(engine)
    profile = SourceProfile(id="profile", target="idx", kind="suricata", role="network", os_family="unknown",
                            backend="elasticsearch", backend_version="8", captured_at=START,
                            field_types={"@timestamp": "date"}, doc_count=1)
    monkeypatch.setattr(hunt_run, "open_repo", lambda _s: repo)
    contract = SimpleNamespace(os_family="unknown", time_field="@timestamp")
    monkeypatch.setattr(hunt_run, "build_profile", lambda *_a, **_k: (profile, contract))
    monkeypatch.setattr(hunt_run, "ai_agent_entry", lambda *_a: {"requested": False})
    monkeypatch.setattr(es_module, "ElasticClient", _Client)
    monkeypatch.setattr(hunt_run, "ElasticClient", _Client)
    monkeypatch.setattr("romulus.sources.profile.build_profile", lambda *_a, **_k: (profile, contract))
    return SimpleNamespace(repo=repo, settings=_settings(tmp_path))


def _engine(monkeypatch, run):
    """Install a stub `romulus.questions.engine` whose run_questions is `run`."""
    module = types.ModuleType("romulus.questions.engine")
    module.run_questions = run
    monkeypatch.setitem(sys.modules, "romulus.questions.engine", module)


def _entry(key: str, kind: str = "answer") -> LeadEntry:
    return LeadEntry(key=key, kind=kind, question_id=f"q.{key}", rule_ids=("r",), target="idx", title=key,
                     strong=False, n=2, n_cited=2, entities={"host": ("web01",)}, first_ts=START)


def _answering(states=("small",), summary=None, keys=("e1",), calls=None):
    def run(client, manifest, targets, contracts, window, sink, *, stop_check=None, heartbeat=None):
        if calls is not None:
            calls.append({"targets": targets, "window": window, "engine": manifest["engine"],
                          "contracts": sorted(contracts)})
        heartbeat()
        sink.orient({"not_askable": [{"question": "q.x", "target": "idx", "reason": "field missing"}]})
        for key in keys:
            sink.entry(_entry(key))
            sink.locators(key, (Locator("idx", f"{key}-{i}", START) for i in range(3)))
        for number, state in enumerate(states):
            sink.question_run(QuestionRun(f"q{number}", ("r",), "idx", "network", False, state, n=3, u=0,
                                          reason=None if state == "small" else "too broad",
                                          counters=Counters(requests=1, rows_read=2)))
        sink.view(ViewResult("talkers", "idx", "Talkers", rows=(), rows_total=0, partial=False))
        return dict(summary or {"questions": len(states)})
    return run


def test_a_question_hunt_has_every_manifest_key_a_sweep_hunt_has_plus_the_engine(env):
    sweep_id = hunt_run.create_hunt(env.settings, START, END, created_by="t", ai_agent=False)
    question_id = qhunt.create_question_hunt(env.settings, START, END, created_by="t")
    sweep, question = env.repo.get_hunt(sweep_id)["manifest"], env.repo.get_hunt(question_id)["manifest"]
    assert set(question) == set(sweep) | {"engine"}
    assert question["engine"] == {"name": "questions", "version": "1"}
    for key in ("ai_agent", "baseline", "internal_networks", "window", "pack"):
        assert set(question[key]) >= set(sweep[key]) - {"budgets"}, key
    assert question["expansion"]["enabled"] is False and set(question["expansion"]) == set(sweep["expansion"])
    for pin in ("indicator_lists", "sigma_rules", "mention_patterns"):
        # the same pins as a sweep hunt's (each records when it was read)
        assert ({k: v for k, v in question[pin].items() if k != "as_of"}
                == {k: v for k, v in sweep[pin].items() if k != "as_of"}), pin
    assert env.repo.get_hunt(question_id)["execution_state"] == "planned"


def test_a_question_hunt_refuses_the_agent(env):
    with pytest.raises(ValueError, match="without the AI agent"):
        qhunt.create_question_hunt(env.settings, START, END, created_by="t", ai_agent=True)


def test_a_run_that_answers_every_question_completes_with_a_ranked_board(env, monkeypatch):
    calls = []
    _engine(monkeypatch, _answering(calls=calls, keys=("e1", "e2")))
    hid = qhunt.create_question_hunt(env.settings, START, END, created_by="t")
    result = qhunt.run_question_hunt(env.settings, hid)
    assert result["execution_state"] == "completed_within_scope" and result["detection_result"] == "leads_only"
    assert calls[0]["targets"] == ["idx"] and calls[0]["engine"]["name"] == "questions"
    assert calls[0]["window"].start == START and calls[0]["contracts"] == ["idx"]
    hunt = env.repo.get_hunt(hid)
    assert hunt["execution_state"] == "completed_within_scope" and hunt["lease_owner"] is None
    store = LeadStore(env.repo.engine)
    assert [store.entry(hid, rank=rank)["entry_key"] for rank in (1, 2)] == ["e1", "e2"]
    summary = env.repo.latest_audit(hid, qhunt.SUMMARY_ACTION)["detail"]
    assert summary["question_runs"] == {"total": 1, "states": {"small": 1}}
    assert summary["questions"] == 1                # the engine's own summary is kept as it returned it
    assert summary["board"]["entries"] == 2 and summary["board"]["locators"] == 6
    assert summary["run"] == {"finished": True, "stopped": None, "partial_reasons": []}
    assert env.repo.latest_audit(hid, "hunt.agent_summary")["detail"]["status"] == "disabled"
    assert env.repo.latest_audit(hid, "hunt.questions_orient")["detail"]["not_askable"][0]["question"] == "q.x"


@pytest.mark.parametrize("states, summary, reason", [
    (("small", "unresolved"), None, "1 question(s) unresolved"),
    (("small", "not_asked", "not_asked"), None, "2 question(s) not asked"),
    (("stream_partial",), None, "1 question(s) stream partial"),
    (("small",), {"caps_reached": ["stream_records"]}, "hunt cap reached: stream_records"),
])
def test_a_run_with_anything_unanswered_is_partial_and_says_why(env, monkeypatch, states, summary, reason):
    _engine(monkeypatch, _answering(states=states, summary=summary))
    hid = qhunt.create_question_hunt(env.settings, START, END, created_by="t")
    result = qhunt.run_question_hunt(env.settings, hid)
    assert result["execution_state"] == "partial"
    assert reason in env.repo.get_hunt(hid)["stop_reason"]


def test_a_run_with_no_entry_says_so_without_claiming_absence(env, monkeypatch):
    _engine(monkeypatch, _answering(keys=()))
    hid = qhunt.create_question_hunt(env.settings, START, END, created_by="t")
    result = qhunt.run_question_hunt(env.settings, hid)
    assert result["detection_result"] == "no_qualifying_observation_in_assessed_scope"


def test_a_stop_ends_the_run_partial_honours_the_request_and_a_resume_asks_again(env, monkeypatch):
    def stopping(client, manifest, targets, contracts, window, sink, *, stop_check=None, heartbeat=None):
        sink.entry(_entry("before-stop"))
        request_stop(env.repo, hid, scope="hunt", actor="cli:t", role="lead")
        stopped = stop_check()
        assert stopped
        raise HuntStopped(stopped)
    _engine(monkeypatch, stopping)
    hid = qhunt.create_question_hunt(env.settings, START, END, created_by="t")
    result = qhunt.run_question_hunt(env.settings, hid)
    assert result["execution_state"] == "partial" and "stopped by an analyst" in result["partial_reasons"][0]
    assert env.repo.latest_stop(hid)["state"] == "honored"
    assert LeadStore(env.repo.engine).entry_counts(hid) == {"answer": 1}
    # a resume clears the stop, clears the earlier answers and asks every question again
    _engine(monkeypatch, _answering(keys=("after-resume",)))
    resumed = qhunt.resume_question_hunt(env.settings, hid, actor="cli:t")
    assert resumed["execution_state"] == "completed_within_scope"
    store = LeadStore(env.repo.engine)
    assert store.entry(hid, entry_key="before-stop") is None
    assert store.entry(hid, rank=1)["entry_key"] == "after-resume"
    with pytest.raises(ValueError, match="complete"):
        qhunt.resume_question_hunt(env.settings, hid)


def test_an_engine_error_fails_the_hunt_and_records_it(env, monkeypatch):
    def broken(*_args, **_kwargs):
        raise RuntimeError("cluster said no")
    _engine(monkeypatch, broken)
    hid = qhunt.create_question_hunt(env.settings, START, END, created_by="t")
    with pytest.raises(RuntimeError, match="cluster said no"):
        qhunt.run_question_hunt(env.settings, hid)
    hunt = env.repo.get_hunt(hid)
    assert hunt["execution_state"] == "failed" and "cluster said no" in hunt["stop_reason"]
    assert "cluster said no" in env.repo.latest_audit(hid, qhunt.SUMMARY_ACTION)["detail"]["run"]["error"]
    # a failed question hunt resumes
    _engine(monkeypatch, _answering())
    assert qhunt.resume_question_hunt(env.settings, hid)["execution_state"] == "completed_within_scope"


def test_a_sweep_hunt_is_never_run_or_resumed_by_the_question_engine(env):
    sweep_id = hunt_run.create_hunt(env.settings, START, END, created_by="t", ai_agent=False)
    with pytest.raises(ValueError, match="not a question hunt"):
        qhunt.run_question_hunt(env.settings, sweep_id)
    with pytest.raises(ValueError, match="not a question hunt"):
        qhunt.resume_question_hunt(env.settings, sweep_id)


# ------------------------------------------------------------------------------------------------------ command line
def _args(tmp_path, action, **extra):
    base = {"action": action, "hunt_id": None, "agent": False, "no_agent": False, "agent_only": False, "start": None,
            "end": None, "style": "broad", "hypothesis": None, "no_expand": False,
            "env_file": str(tmp_path / ".env"), "json": False, "engine": None, "force_model": False, "force": False,
            "effort": None, "calls": None, "tokens": None, "minutes": None, "source_queries": None,
            "cost_usd": None, "no_continue": False, "user": None, "agent_model": None}
    return SimpleNamespace(**{**base, **extra})


@pytest.fixture
def cli_env(env, monkeypatch):
    monkeypatch.setattr(cli, "load_settings", lambda _path: env.settings)
    return env


def test_start_with_the_question_engine_creates_claims_and_runs_it(cli_env, monkeypatch, tmp_path, capsys):
    _engine(monkeypatch, _answering())
    code = cli.cmd_hunt(_args(tmp_path, "start", start=START.isoformat(), end=END.isoformat(), engine="questions"))
    assert code == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "engine=questions" in out and "done: completed_within_scope leads_only entries=1" in out
    hid = cli_env.repo.list_hunts()[0]["id"]
    assert qhunt.is_question_hunt(cli_env.repo.get_hunt(hid))


def test_start_with_the_question_engine_refuses_the_agent(cli_env, tmp_path, capsys):
    code = cli.cmd_hunt(_args(tmp_path, "start", start=START.isoformat(), end=END.isoformat(), engine="questions",
                              agent=True))
    assert code == cli.EXIT_USAGE and "without the AI agent" in capsys.readouterr().err
    assert cli_env.repo.list_hunts() == []


def test_the_default_engine_start_is_unchanged(cli_env, monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(hunt_run, "create_hunt", lambda *a, **k: (seen.append("sweep"), cli_env.repo.create_hunt(
        "h-sweep", {}, "d", "t"))[1] or "h-sweep")
    monkeypatch.setattr(hunt_run, "run_hunt", lambda *a, **k: {"execution_state": "completed_within_scope",
                                                               "detection_result": "x", "lanes": {}, "stats": {}})
    monkeypatch.setattr(qhunt, "create_question_hunt", lambda *a, **k: pytest.fail("question engine used"))
    assert cli.cmd_hunt(_args(tmp_path, "start", start=START.isoformat(), end=END.isoformat(),
                              no_agent=True)) == cli.EXIT_OK
    assert seen == ["sweep"]


def test_resume_status_and_extend_dispatch_on_the_pinned_engine(cli_env, monkeypatch, tmp_path, capsys):
    _engine(monkeypatch, _answering(states=("unresolved",)))
    hid = qhunt.create_question_hunt(cli_env.settings, START, END, created_by="t")
    qhunt.run_question_hunt(cli_env.settings, hid)
    monkeypatch.setattr(hunt_run, "resume_hunt", lambda *a, **k: pytest.fail("sweep resume used"))
    _engine(monkeypatch, _answering())
    assert cli.cmd_hunt(_args(tmp_path, "resume", hunt_id=hid)) == cli.EXIT_OK
    assert "resumed: completed_within_scope" in capsys.readouterr().out
    assert cli.cmd_hunt(_args(tmp_path, "status", hunt_id=hid)) == cli.EXIT_OK
    assert "engine=questions entries=1 (answer:1) questions=small:1 locators=3" in capsys.readouterr().out
    assert cli.cmd_hunt(_args(tmp_path, "resume", hunt_id=hid, agent_only=True)) == cli.EXIT_FAIL
    assert "no agent" in capsys.readouterr().err
    assert cli.cmd_hunt(_args(tmp_path, "extend", hunt_id=hid, calls=5)) == cli.EXIT_FAIL
    assert "no agent budget" in capsys.readouterr().err
    assert cli.cmd_hunt(_args(tmp_path, "resume", hunt_id=hid, engine="questions")) == cli.EXIT_USAGE


def test_resume_of_a_sweep_hunt_still_goes_to_the_sweep_engine(cli_env, monkeypatch, tmp_path):
    cli_env.repo.create_hunt("h-sweep", {"targets": []}, "d", "t")
    seen = []
    monkeypatch.setattr(hunt_run, "resume_hunt", lambda _s, hunt_id, **_k: seen.append(hunt_id) or {
        "execution_state": "partial", "ai_agent": {}, "agent": {}})
    cli.cmd_hunt(_args(tmp_path, "resume", hunt_id="h-sweep"))
    assert seen == ["h-sweep"]


def test_the_parser_offers_the_engine_option():
    with pytest.raises(SystemExit):
        cli.main(["hunt", "start", "--start", "a", "--end", "b", "--engine", "other"])


def test_an_engine_that_returns_on_a_stop_leaves_the_hunt_partial_with_the_stop_honoured(env, monkeypatch):
    def returns_on_stop(client, manifest, targets, contracts, window, sink, *, stop_check=None, heartbeat=None):
        request_stop(env.repo, hid, scope="hunt", actor="cli:t", role="lead")
        return {"stopped": stop_check(), "partial": True, "partial_reasons": ["stopped before the mentions"]}
    _engine(monkeypatch, returns_on_stop)
    hid = qhunt.create_question_hunt(env.settings, START, END, created_by="t")
    result = qhunt.run_question_hunt(env.settings, hid)
    assert result["execution_state"] == "partial" and result["stopped"]
    assert "stopped before the mentions" in env.repo.get_hunt(hid)["stop_reason"]
    assert env.repo.latest_stop(hid)["state"] == "honored"
