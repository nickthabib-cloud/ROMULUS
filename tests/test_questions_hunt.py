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


def _answering(states=("small",), summary=None, keys=("e1",), calls=None, reasons=None, cut_view=False):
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
                                          reason=(reasons or {}).get(state, None if state == "small" else
                                                                     "too broad"),
                                          counters=Counters(requests=1, rows_read=2)))
        sink.view(ViewResult("talkers", "idx", "Talkers", rows=(), rows_total=500 if cut_view else 0,
                             partial=cut_view))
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
    (("small", "not_asked", "not_asked"), None, "2 question(s) not asked: a hunt cap or a stop left them"),
    (("stream_partial",), None, "1 question(s) stream partial"),
    (("small",), {"caps_reached": ["stream_records"]}, "hunt cap reached: stream_records"),
])
def test_a_run_with_anything_unanswered_is_partial_and_says_why(env, monkeypatch, states, summary, reason):
    _engine(monkeypatch, _answering(states=states, summary=summary,
                                    reasons={"not_asked": "hunt cap reached: questions"}))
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


def test_a_question_hunt_runs_the_real_engine_end_to_end_on_a_fake_cluster(env, monkeypatch):
    """The real engine, through the lead board into the store and the report: ranked entries with their locators,
    every question run recorded, catalog deferrals listed as not assessed (never a reason for partial)."""
    from romulus.report.manifest import build_manifest
    from romulus.report.markdown import render
    from tests.questions_fake import WINDOW, FakeES
    from tests.test_questions_engine import hunt_docs
    docs, contracts = hunt_docs()

    class Resolving(_Client):
        def resolve(self, _pattern):
            return sorted(docs)
    monkeypatch.setattr(hunt_run, "ElasticClient", Resolving)
    monkeypatch.setattr(es_module, "ElasticClient", Resolving)
    hid = qhunt.create_question_hunt(env.settings, *WINDOW, created_by="t")
    monkeypatch.setattr(es_module, "ElasticClient", lambda _s: FakeES(docs))
    monkeypatch.setattr(hunt_run, "_contracts", lambda *_a, **_k: contracts)
    result = qhunt.run_question_hunt(env.settings, hid)
    store = LeadStore(env.repo.engine)
    states = result["questions"]["states"]
    assert result["board"]["entries"] > 0 and result["board"]["locators"] > 0
    assert store.entry(hid, rank=1) is not None and states.get("not_asked")
    sweep = store.entry(hid, entry_key="net.horizontal_sweep/strong-tcp/arkime|sess-1,sess-2|answer")
    assert sweep is not None and sweep["n_cited"] == 80 and sweep["entities"]
    assert store.locator_count(hid, sweep["entry_key"]) == 80
    undone, deferred = store.not_asked_split(hid, qhunt.UNDONE_REASON_PREFIXES)
    assert undone == 0 and deferred == states["not_asked"]
    # deferrals alone never make the hunt partial; anything left partial says why
    expected = "partial" if (states.get("unresolved") or states.get("stream_partial")
                             or store.partial_view_count(hid)) else "completed_within_scope"
    assert result["execution_state"] == expected
    assert not any("not asked" in reason for reason in result["partial_reasons"])
    m = build_manifest(env.repo, hid, "test")
    m["revision"] = {"number": 1, "id": f"{hid}-r1", "supersedes": None}
    coverage = m["question_coverage"]
    assert coverage["not_assessed_yet_total"] == deferred and coverage["not_asked_undone"] == 0
    assert m["lead_board"]["entries"][0]["rank"] == 1 and m["integrity"]["finalizable"]
    assert "Not assessed in this engine yet" in render(m)


def test_questions_the_engine_does_not_ask_yet_never_make_the_hunt_partial(env, monkeypatch):
    _engine(monkeypatch, _answering(states=("small", "not_asked", "not_asked"),
                                    reasons={"not_asked": "needs pivot questions"}))
    hid = qhunt.create_question_hunt(env.settings, START, END, created_by="t")
    assert qhunt.run_question_hunt(env.settings, hid)["execution_state"] == "completed_within_scope"
    assert LeadStore(env.repo.engine).not_asked_split(hid, qhunt.UNDONE_REASON_PREFIXES) == (0, 2)


def test_a_not_asked_run_with_no_reason_and_a_cut_view_each_leave_the_hunt_partial(env, monkeypatch):
    _engine(monkeypatch, _answering(states=("not_asked",), reasons={"not_asked": None}, cut_view=True))
    hid = qhunt.create_question_hunt(env.settings, START, END, created_by="t")
    result = qhunt.run_question_hunt(env.settings, hid)
    assert result["execution_state"] == "partial"
    assert "1 network view(s) cut at their row limit" in result["partial_reasons"]
    assert any(reason.startswith("1 question(s) not asked") for reason in result["partial_reasons"])


@pytest.mark.parametrize("stage, broken", [
    ("clearing the earlier run", "romulus.store.leads.LeadStore.clear"),
    ("ranking and recording the board", "romulus.store.leads.LeadStore.assign_ranks"),
])
def test_a_failure_outside_the_engine_ends_the_hunt_failed_with_its_stage(env, monkeypatch, stage, broken):
    def boom(*_args, **_kwargs):
        raise RuntimeError("disk full")
    _engine(monkeypatch, _answering())
    hid = qhunt.create_question_hunt(env.settings, START, END, created_by="t")
    monkeypatch.setattr(broken, boom)
    with pytest.raises(RuntimeError, match="disk full"):
        qhunt.run_question_hunt(env.settings, hid)
    hunt = env.repo.get_hunt(hid)
    assert hunt["execution_state"] == "failed" and hunt["lease_owner"] is None
    assert hunt["stop_reason"].startswith(f"{stage} error: disk full")
    assert env.repo.latest_audit(hid, qhunt.SUMMARY_ACTION)["detail"]["run"]["stage"] == stage


def test_clearing_and_ranking_heartbeat_between_batches(env, monkeypatch):
    from romulus.store.leads import LeadStore as Store
    _engine(monkeypatch, _answering(keys=tuple(f"e{i}" for i in range(7))))
    hid = qhunt.create_question_hunt(env.settings, START, END, created_by="t")
    ranks = Store.assign_ranks
    monkeypatch.setattr(Store, "assign_ranks", lambda self, hunt_id, **k: ranks(self, hunt_id, **{**k, "batch": 2}))
    beats = []
    real = env.repo.heartbeat_hunt
    monkeypatch.setattr(env.repo, "heartbeat_hunt", lambda *a, **k: (beats.append(1), real(*a, **k))[1])
    qhunt.run_question_hunt(env.settings, hid)
    assert len(beats) >= 5 + 1 + 4          # one per table cleared, the engine's, one per ranking batch


# ------------------------------------------------------------------------------------- protected index patterns
def _profiler(monkeypatch, contracts: dict):
    """Replace the source profiler with one that records each target it is asked to profile. `contracts` (filled by
    the test once the hunt exists) holds the contracts a run needs."""
    seen: list[str] = []

    def build(_client, target, **_options):
        seen.append(target)
        profile = SourceProfile(id=f"profile-{target}", target=target, kind="suricata", role="network",
                                os_family="unknown", backend="elasticsearch", backend_version="8", captured_at=START,
                                field_types={"@timestamp": "date"}, doc_count=1)
        return profile, contracts.get(target) or SimpleNamespace(os_family="unknown", time_field="@timestamp")
    monkeypatch.setattr(hunt_run, "build_profile", build)
    monkeypatch.setattr("romulus.sources.profile.build_profile", build)
    return seen


def _resolving(monkeypatch, names, asked: list | None = None):
    """A cluster whose every source pattern resolves to `names`; `asked` collects the patterns it was sent."""
    class Resolving(_Client):
        def resolve(self, pattern):
            if asked is not None:
                asked.append(pattern)
            return sorted(names)
    monkeypatch.setattr(hunt_run, "ElasticClient", Resolving)
    monkeypatch.setattr(es_module, "ElasticClient", Resolving)


def _cluster(monkeypatch, docs):
    """The run's cluster: an in-memory one that logs every request it is sent."""
    from tests.questions_fake import FakeES
    fake = FakeES(docs)
    monkeypatch.setattr(es_module, "ElasticClient", lambda _s: fake)
    return fake


def _protecting(env, monkeypatch, pattern: str = "vault-*", **update) -> Settings:
    # the in-memory cluster's own guard reads the process environment; the hunt reads its settings
    monkeypatch.setenv("ROMULUS_PROTECTED_INDEX_PATTERNS", pattern)
    return env.settings.model_copy(update={"protected_index_patterns": pattern, **update})


def _runs(env, hid) -> list[dict]:
    return LeadStore(env.repo.engine).question_runs(hid, limit=100_000)


def _named(fake, text: str = "vault") -> list:
    return [(kind, target) for kind, target, _body in fake.log if text in (target or "")]


def test_a_hunt_whose_every_source_is_protected_is_not_created(env, monkeypatch):
    seen = _profiler(monkeypatch, {})
    _resolving(monkeypatch, ["vault-a", "vault-b"])
    with pytest.raises(ValueError, match="every configured source matches a protected index pattern"):
        qhunt.create_question_hunt(_protecting(env, monkeypatch), START, END, created_by="t")
    assert seen == [] and env.repo.list_hunts() == []


def test_a_source_pattern_that_is_protected_itself_is_not_resolved(env, monkeypatch):
    seen, asked = _profiler(monkeypatch, {}), []
    _resolving(monkeypatch, ["idx"], asked)
    settings = _protecting(env, monkeypatch, es_index_patterns=["vault-*", "idx"])
    hid = qhunt.create_question_hunt(settings, START, END, created_by="t")
    manifest = env.repo.get_hunt(hid)["manifest"]
    assert asked == ["idx"] and seen == ["idx"] and manifest["targets"] == ["idx"]
    assert manifest["engine"]["protected_targets"] == ["vault-*"]


def test_the_engine_is_handed_a_protected_source_by_name_only(env, monkeypatch):
    calls = []
    _engine(monkeypatch, _answering(calls=calls))
    seen = _profiler(monkeypatch, {})
    _resolving(monkeypatch, ["idx", "vault-1"])
    settings = _protecting(env, monkeypatch)
    hid = qhunt.create_question_hunt(settings, START, END, created_by="t")
    qhunt.run_question_hunt(settings, hid)
    assert calls[0]["targets"] == ["idx", "vault-1"] and calls[0]["contracts"] == ["idx"]
    assert seen == ["idx", "idx"]                    # profiled when created and again before the run, never the other


def test_a_protected_source_is_left_out_when_the_hunt_is_created_and_never_requested(env, monkeypatch):
    """One protected source beside the hunt's others, through the real engine: only the others are profiled, no
    request names the protected one at creation, run or resume, the hunt ends partial with the source's one
    unresolved record, and the other sources' questions are asked and answered as without it."""
    from tests.questions_fake import WINDOW
    from tests.test_questions_engine import hunt_docs
    docs, contracts = hunt_docs()
    with_vault = {**docs, "vault-net-1": docs["net-eve"][:5]}
    live: dict = {}
    seen = _profiler(monkeypatch, live)
    _resolving(monkeypatch, docs)
    plain_id = qhunt.create_question_hunt(env.settings, *WINDOW, created_by="t")
    settings = _protecting(env, monkeypatch)
    seen.clear()
    _resolving(monkeypatch, with_vault)
    hid = qhunt.create_question_hunt(settings, *WINDOW, created_by="t")
    assert seen == sorted(docs)
    manifest = env.repo.get_hunt(hid)["manifest"]
    assert manifest["targets"] == sorted(docs) and sorted(manifest["source_profiles"]) == sorted(docs)
    assert manifest["engine"] == {"name": "questions", "version": "1", "protected_targets": ["vault-net-1"]}
    # a hunt none of whose sources is protected records nothing more than before
    assert env.repo.get_hunt(plain_id)["manifest"]["engine"] == {"name": "questions", "version": "1"}

    live.update(contracts)
    _cluster(monkeypatch, docs)
    plain = qhunt.run_question_hunt(env.settings, plain_id)
    seen.clear()
    fake = _cluster(monkeypatch, with_vault)
    result = qhunt.run_question_hunt(settings, hid)
    assert seen == sorted(docs) and fake.log and not _named(fake)
    assert result["execution_state"] == "partial"
    assert any("unresolved" in reason for reason in result["partial_reasons"])
    rows = _runs(env, hid)
    unread = [r for r in rows if r["target"] == "vault-net-1"]
    assert [(r["question_id"], r["state"]) for r in unread] == [("orient", "unresolved")]
    assert unread[0]["reason"] == ("the source was not read: the target matches a protected index pattern the "
                                   "engine never reads")
    asked = lambda found: {(r["question_id"], r["target"], r["state"]) for r in found
                           if r["target"] not in ("*", "vault-net-1")}
    assert asked(rows) == asked(_runs(env, plain_id)) and asked(rows)
    assert result["board"]["entries"] == plain["board"]["entries"] > 0

    seen.clear()
    fake = _cluster(monkeypatch, with_vault)
    resumed = qhunt.resume_question_hunt(settings, hid)
    assert seen == sorted(docs) and fake.log and not _named(fake)
    assert resumed["execution_state"] == "partial"
    assert [(r["question_id"], r["state"]) for r in _runs(env, hid) if r["target"] == "vault-net-1"] == [
        ("orient", "unresolved")]


def test_a_pattern_protected_after_the_hunt_was_created_is_honoured_at_run_and_resume(env, monkeypatch):
    from tests.questions_fake import WINDOW
    from tests.test_questions_engine import hunt_docs
    docs, contracts = hunt_docs()
    with_vault = {**docs, "vault-net-1": docs["net-eve"][:5]}
    live: dict = {}
    seen = _profiler(monkeypatch, live)
    _resolving(monkeypatch, with_vault)
    hid = qhunt.create_question_hunt(env.settings, *WINDOW, created_by="t")
    manifest = env.repo.get_hunt(hid)["manifest"]
    assert "vault-net-1" in manifest["targets"] and "protected_targets" not in manifest["engine"]
    live.update(contracts)
    settings = _protecting(env, monkeypatch)
    for again in (False, True):
        seen.clear()
        fake = _cluster(monkeypatch, with_vault)
        result = (qhunt.resume_question_hunt(settings, hid) if again else qhunt.run_question_hunt(settings, hid))
        assert seen == sorted(docs) and fake.log and not _named(fake)
        assert result["execution_state"] == "partial"
        unread = [r for r in _runs(env, hid) if r["target"] == "vault-net-1"]
        assert [(r["question_id"], r["state"]) for r in unread] == [("orient", "unresolved")]
        assert "protected index pattern" in unread[0]["reason"]


# ---------------------------------------------------------------------------- a small hunt through the real engine
MENTION_PATTERN = """\
- id: mention.tool_linpeas
  title: LinPEAS
  match: {literal: [linpeas]}
  case_sensitive: false
  strength: strong
  attack: [T1082]
  telemetry: [any]
  source: {name: test, url: "https://example.invalid", license: MIT}
  rationale: test
  examples: {positive: ["./linpeas.sh"]}
"""


def _small_hunt(env, monkeypatch, tmp_path, *, network: list | None = None):
    """A question hunt over one source, with the mention patterns in a directory only the settings name: a Linux host
    source whose records name a tool, or a network source holding the `network` records. Returns (the pattern file,
    create, run): `run(hunt_id=None, fail=None, resume=False)` creates a hunt when given none and runs (or resumes)
    it on a new in-memory cluster carrying the settings, whose reads `fail` may break."""
    from tests.questions_fake import WINDOW, FakeES, T
    from tests.questions_fake import contract as source_contract
    patterns = tmp_path / "site-mentions"
    patterns.mkdir()
    (patterns / "p.yaml").write_text(MENTION_PATTERN, encoding="utf-8")
    monkeypatch.delenv("ROMULUS_MENTION_DIR", raising=False)
    settings = env.settings.model_copy(update={"mention_dir": patterns})
    if network is None:
        docs = {"host-a": [{"_id": f"m{i}", "@timestamp": T(i), "host.name": "web-1", "process.name": "sh",
                            "message": f"GET /tools/linpeas.sh HTTP/1.1 {i}"} for i in range(4)]}
        contracts = {"host-a": source_contract("host-a", role="host", os_family="linux")}
    else:
        docs, contracts = {"net-a": network}, {"net-a": source_contract("net-a")}
    live: dict = {}
    _profiler(monkeypatch, live)

    def create():
        live.clear()
        _resolving(monkeypatch, docs)
        return qhunt.create_question_hunt(settings, *WINDOW, created_by="t")

    def run(hunt_id=None, fail=None, resume=False):
        hunt_id = hunt_id or create()
        live.update(contracts)
        fake = FakeES(docs, text_fields=("message",), fail=fail)
        fake.settings = settings
        monkeypatch.setattr(es_module, "ElasticClient", lambda _s: fake)
        result = (qhunt.resume_question_hunt if resume else qhunt.run_question_hunt)(settings, hunt_id)
        return hunt_id, result, fake
    return patterns / "p.yaml", create, run


def test_the_mention_patterns_of_the_settings_are_asked_and_a_changed_set_leaves_the_hunt_partial(env, monkeypatch,
                                                                                                tmp_path):
    pattern_file, create, run = _small_hunt(env, monkeypatch, tmp_path)
    hid, result, _fake = run()
    store = LeadStore(env.repo.engine)
    assert store.entry(hid, entry_key="mention.tool_linpeas/text|host-a|mention")["n"] == 4
    assert result["execution_state"] == "completed_within_scope", result["partial_reasons"]
    assert not [r for r in _runs(env, hid) if r["question_id"] == "mention/all"]
    # the pattern file changes between the hunt's creation and its run
    hid = create()
    pattern_file.write_text(MENTION_PATTERN.replace("title: LinPEAS", "title: LinPEAS script"), encoding="utf-8")
    hid, result, _fake = run(hid)
    assert result["execution_state"] == "partial" and result["partial_reasons"] == ["1 question(s) unresolved"]
    changed = [r for r in _runs(env, hid) if r["question_id"] == "mention/all"]
    assert [(r["target"], r["state"]) for r in changed] == [("*", "unresolved")]
    assert changed[0]["reason"].endswith("asked as they are now: p.yaml")
    assert store.entry(hid, entry_key="mention.tool_linpeas/text|host-a|mention")["n"] == 4


@pytest.mark.parametrize("canary, question", [
    ("field", "net.dns_nxdomain_burst/view/eve-typed"),
    ("unindexed values", "net.horizontal_sweep/strong-tcp/eve-typed"),
])
def test_a_canary_that_timed_out_leaves_the_hunt_partial_and_one_the_cluster_refused_does_not(env, monkeypatch,
                                                                                             tmp_path, canary,
                                                                                             question):
    from tests.questions_fake import TIMED_OUT, fault
    from tests.test_questions_orient import IGNORED_CANARY, WILDCARD_CANARY, dns_answers, flows
    text, records = (WILDCARD_CANARY, dns_answers()) if canary == "field" else (IGNORED_CANARY, flows(5))
    _file, _create, run = _small_hunt(env, monkeypatch, tmp_path, network=records)
    row = lambda hunt_id: [(r["state"], r["reason"]) for r in _runs(env, hunt_id) if r["question_id"] == question]
    # the cluster answers every read: the question is asked and the hunt is complete
    hid, result, _fake = run()
    assert result["execution_state"] == "completed_within_scope", result["partial_reasons"]
    assert [state for state, _reason in row(hid)] == ["small"]
    # the cluster refuses the canary's form: a failed form, not askable, and nothing is left to ask again
    hid, result, _fake = run(fail=fault(text, 400))
    assert result["execution_state"] == "completed_within_scope", result["partial_reasons"]
    assert [state for state, _reason in row(hid)] == ["not_askable"]
    # the canary timed out: nothing is known about the form, so the question is unresolved and the hunt partial
    hid, result, _fake = run(fail=fault(text, TIMED_OUT))
    assert result["execution_state"] == "partial"
    assert any(reason.endswith("question(s) unresolved") for reason in result["partial_reasons"])
    (state, reason), = row(hid)
    assert state == "unresolved" and "canary" in reason and reason.endswith("could not run: timed out")
    # so the hunt can be resumed, and asks the question once the cluster answers
    hid, result, _fake = run(hid, resume=True)
    assert result["execution_state"] == "completed_within_scope", result["partial_reasons"]
    assert [state for state, _reason in row(hid)] == ["small"]
