"""Root runs in login sessions are held one series per (host, file, login session) apart from the file's state, so a
file that root runs in every login session (a shell, a sudo target, a job started by hand) keeps a state of fixed
size, and a run reads and updates only its own session's series and the file's writes.

The findings are those of the rule that held every series inside the file's state: randomized sequences of writes,
kernel file changes, login-session, cron, service and daemon runs, failed execs, missing fields, reboots, re-read
batches and writes arriving after later runs give the same published matches, staged records, findings (claims,
lanes, citations, predicates, notes) and coverage counts, with every state in memory and with nearly every state
spilled to disk, and with a loader that withholds some citations. The reference digests below were computed by the
implementation that holds every series inside the file's state, on these same sequences.

Hosts, accounts, paths and boot ids are invented."""
from __future__ import annotations

import functools
import hashlib
import json
import pickle
import random
from datetime import UTC, datetime, timedelta

import pytest

from romulus.detect.hijack import NonRootWriteRootExecutedFile
from romulus.evidence.typed import Outcome, RawRef, TypedEvent, fv

T0 = datetime(2030, 3, 4, 8, 0, tzinfo=UTC)
HOSTS = ("app01", "app02", "db01")
FILES = ("/srv/tasks/rotate.sh", "/opt/app/run.sh", "/usr/local/bin/backup", "/bin/helper", "/usr/bin/helper",
         "/etc/cron.d/sync", "/etc/cron.daily/logrotate")
WRITERS = {"www-data": "33", "alice": "1000", "bob": "1001", "deploy": "1002"}
ROOT_AUIDS = ("0", "1000", "1001", "1002", "33")
SEEDS = range(160)
# Digest of every seed's outcome (see `outcomes_digest`), from the implementation that held each file's login-session
# series inside the file's state, with every state in memory and a loader that returns every staged record.
REFERENCE_DIGEST = "c2118d7278a00cdd234751a5d7d146254541cb6f59df08ee0b347d4066180c19"
# The same with a loader that withholds every record whose id hashes to 0 mod 5 (the uncited-positive path).
REFERENCE_WITHHELD_DIGEST = "671a8e0fa5cebfa4e8d06cf2d7a03bfac2e7cd2a8bb74110b668deac5df72c6f"


class _Events:
    """TypedEvent factory with ids unique to one seed's scenario."""

    def __init__(self, seed: int):
        self.seed = seed
        self.n = 0

    def __call__(self, family, ts, host, outcome=Outcome.success, boot=None, **fields):
        self.n += 1
        if boot is not None:
            fields["host__boot__id"] = boot
        typed = {k.replace("__", "."): fv(v, f"s{self.seed}:{self.n}:{k}") for k, v in fields.items() if v is not None}
        return TypedEvent(id=f"s{self.seed}-{self.n:05d}", family=family, ts=ts, host=host, outcome=outcome,
                          fields=typed, raw=[RawRef(target="fx", native_id=f"s{self.seed}r{self.n}")],
                          normalizer="fixture")


def _exec(ev, ts, host, boot, argv, exe, uid, *, user=None, auid=None, ses=None, pid=None, ppid=None, cwd=None,
          euid=None, outcome=Outcome.success):
    names = {"0": "root", **{v: k for k, v in WRITERS.items()}}
    if user is None and uid is not None:
        user = names.get(str(uid))
    return ev("process_exec", ts, host, outcome=outcome, boot=boot, process__argv=argv, process__executable=exe,
              process__uid=uid, process__user=user, process__auid=auid, process__session_id=ses, process__pid=pid,
              process__ppid=ppid, process__cwd=cwd, process__euid=euid)


def scenario(seed: int) -> list[list[TypedEvent]]:
    """One randomized sequence of batches (sweep partitions) for the rule."""
    rng = random.Random(seed)
    ev = _Events(seed)
    reboot = {host: (T0 + timedelta(hours=rng.uniform(1, 30)) if rng.random() < 0.5 else None) for host in HOSTS}
    recorded = {host: rng.random() < 0.8 for host in HOSTS}      # hosts whose records carry a boot id
    files = list(FILES) + [f"/home/deploy/.ansible/tmp/run-{k}/mod.py" for k in range(rng.randint(1, 4))]
    hosts = HOSTS[:rng.randint(1, 3)]
    sessions = {(host, name): [rng.randint(1, 40) for _ in range(rng.randint(1, 3))]
                for host in HOSTS for name in WRITERS}
    pid = [10_000]

    def boot(host, ts):
        if not recorded[host] or rng.random() < 0.05:
            return None
        return "bt-2" if reboot[host] is not None and ts >= reboot[host] else "bt-1"

    def next_pid():
        pid[0] += rng.randint(1, 9)
        return pid[0]

    def outcome(fail=0.12, unknown=0.06):
        roll = rng.random()
        return Outcome.failure if roll < fail else Outcome.unknown if roll < fail + unknown else Outcome.success

    def run_argv(path):
        form = rng.randrange(5)
        if form == 0:
            return [path], path
        if form == 1:
            return ["/bin/sh", path], "/usr/bin/dash"
        if form == 2:
            return ["bash", "-c", f"{path} --now"], "/usr/bin/bash"
        if form == 3:
            return ["python3", "-u", path], "/usr/bin/python3.12"
        return ["sh", "-c", f". {path}"], "/usr/bin/dash"

    def write_argv(path):
        form = rng.randrange(6)
        return [(["vi", path], "/usr/bin/vim.basic"), (["tee", "-a", path], "/usr/bin/tee"),
                (["cp", "/tmp/x", path], "/usr/bin/cp"), (["sh", "-c", f"echo x >> {path}"], "/usr/bin/dash"),
                (["sed", "-i", "s/a/b/", path], "/usr/bin/sed"), (["chmod", "o+w", path], "/usr/bin/chmod")][form]

    events: list[TypedEvent] = []
    late: list[tuple[int, TypedEvent]] = []     # (records read before it, a write that arrives after later runs)
    t = T0
    for _ in range(rng.randint(40, 220)):
        t += timedelta(seconds=rng.choice((0, 0, 1, 7, 45, 300, 900, 3600)))
        host = rng.choice(hosts)
        path = rng.choice(files)
        b = boot(host, t)
        roll = rng.random()
        if roll < 0.05:                                     # a deployment account runs its own module as root
            ses = rng.choice(sessions[(host, "deploy")])
            module = f"/home/deploy/.ansible/tmp/run-{rng.randrange(1000)}/mod.py"
            events.append(_exec(ev, t, host, b, ["cp", "/tmp/m", module], "/usr/bin/cp", "1002", auid="1002",
                                ses=ses, pid=next_pid(), ppid=3100, cwd="/home/deploy"))
            events.append(_exec(ev, t + timedelta(seconds=1), host, b, ["/usr/bin/python3", module],
                                "/usr/bin/python3.12", "0", auid="1002" if rng.random() < 0.8 else "0", ses=ses,
                                pid=next_pid(), ppid=3101, cwd="/home/deploy"))
        elif roll < 0.18:                                   # a non-root write-capable command
            name = rng.choice(list(WRITERS))
            argv, exe = write_argv(path)
            ses = rng.choice(sessions[(host, name)]) if rng.random() < 0.85 else None
            count = rng.randint(11, 14) if rng.random() < 0.05 else 1       # past WRITE_CITE for one account
            for k in range(count):
                events.append(_exec(ev, t + timedelta(seconds=k), host, b, argv, exe, WRITERS[name],
                                    auid=WRITERS[name] if name != "www-data" else None, ses=ses, pid=next_pid(),
                                    ppid=4000, cwd="/var/www/html" if name == "www-data" else f"/home/{name}",
                                    outcome=outcome()))
        elif roll < 0.25:                                   # a kernel file-change record
            name = rng.choice(list(WRITERS))
            uid = "0" if rng.random() < 0.1 else WRITERS[name]
            change = rng.choice(("content", "content", "create", "attributes", "rename_target", "link", "delete",
                                 "rename_source"))
            events.append(ev("file_change", t, host, outcome=outcome(0.08, 0.0), boot=b, file__path=path,
                             file__change=change, process__uid=uid, process__user=name if uid != "0" else "root",
                             process__session_id=rng.choice(sessions[(host, name)]), process__pid=next_pid(),
                             process__euid="0" if rng.random() < 0.05 else None))
        elif roll < 0.58:                                   # a root run in a login session
            auid = rng.choice(ROOT_AUIDS)
            owner = rng.choice(list(WRITERS))
            ses = (rng.choice(sessions[(host, owner)]) if rng.random() < 0.4
                   else rng.randint(1, 400) if rng.random() < 0.9 else None)
            argv, exe = run_argv(path)
            burst = rng.random() < 0.06
            count = rng.randint(66, 72) if burst else rng.randint(1, 3)                 # past the kept run times
            for k in range(count):
                events.append(_exec(ev, t + timedelta(seconds=k), host, b, argv, exe, "0", auid=auid, ses=ses,
                                    pid=next_pid(), ppid=rng.randint(2000, 2100), cwd="/root",
                                    outcome=outcome(0.08, 0.04)))
            if burst and rng.random() < 0.7:                # a write recorded before the burst, read after it
                name = rng.choice(list(WRITERS))
                argv, exe = write_argv(path)
                late.append((len(events), _exec(ev, t - timedelta(seconds=10), host, b, argv, exe, WRITERS[name],
                                                ses=rng.choice(sessions[(host, name)]), pid=next_pid(), ppid=4000,
                                                cwd="/tmp")))
        elif roll < 0.72:                                   # a cron session and its run
            ses, cron_pid = rng.randint(500, 900), next_pid()
            events.append(ev("auth", t, host, boot=b, auth__service=rng.choice(("cron", "cron", "atd", "anacron")),
                             auth__phase="session_open", process__session_id=ses, process__pid=cron_pid,
                             user__name="root", process__auid="0"))
            argv, exe = run_argv(path)
            joined = rng.random()
            events.append(_exec(ev, t + timedelta(seconds=1), host, b, argv, exe, "0",
                                auid=rng.choice(("0", "1000")) if joined < 0.8 else None,
                                ses=ses if joined < 0.6 else None, pid=next_pid(), ppid=cron_pid, cwd="/root",
                                outcome=outcome(0.05, 0.0)))
        elif roll < 0.84:                                   # a service unit or a daemon outside any login
            parent = next_pid()
            if rng.random() < 0.5:
                events.append(_exec(ev, t, host, b, ["/usr/bin/runner"], "/usr/bin/runner", "0", pid=parent, ppid=1))
            argv, exe = run_argv(path)
            events.append(_exec(ev, t + timedelta(seconds=1), host, b, argv, exe, "0", pid=next_pid(),
                                ppid=rng.choice((1, parent, 77)), cwd="/"))
        elif roll < 0.9:                                    # records the rule cannot decide
            kind = rng.randrange(4)
            if kind == 0:
                events.append(_exec(ev, t, host, b, ["vi", path], "/usr/bin/vim.basic", None))
            elif kind == 1:
                events.append(_exec(ev, t, host, b, [], path, "0"))
            elif kind == 2:
                events.append(ev("auth", t, host, boot=b, auth__phase="session_open", process__session_id=5))
            else:
                events.append(ev("file_change", t, host, boot=b, file__change="content", process__uid="33"))
        else:                                               # unrelated activity
            events.append(_exec(ev, t, host, b, ["ls", "-la"], "/usr/bin/ls", rng.choice(("0", "1000")),
                                auid="1000", ses=rng.randint(1, 40), pid=next_pid(), ppid=3000))

    batches: list[list[TypedEvent]] = []
    ends: list[int] = []
    i = 0
    while i < len(events):
        size = rng.randint(1, 40)
        batches.append(events[i:i + size])
        i += size
        ends.append(i)
    for read, event in late:                                # in the batch after the one holding the burst's end
        after = next(n for n, end in enumerate(ends) if end >= read)
        if after + 1 < len(batches):
            batches[after + 1].append(event)
        else:
            batches.append([event])
    # writes that arrive in a later batch than runs recorded after them (a late partition, a re-read)
    for _ in range(rng.randint(0, 3)):
        if len(batches) < 2:
            break
        src = rng.randrange(len(batches) - 1)
        writes = [e for e in batches[src] if e.family in ("process_exec", "file_change")
                  and e.get("process.uid") not in (None, "0")]
        if writes:
            moved = rng.choice(writes)
            batches[src].remove(moved)
            batches[rng.randrange(src + 1, len(batches))].append(moved)
    if batches and rng.random() < 0.3:
        batches.insert(rng.randrange(len(batches)), list(rng.choice(batches)))          # a batch read twice
    return batches


def _shape(match) -> dict:
    return {"group_key": match.group_key, "claim": match.claim, "claim_type": match.claim_type,
            "lane": match.proposed_lane, "severity": match.severity, "confidence": match.confidence,
            "ts": match.ts.isoformat() if match.ts else None, "events": [e.id for e in match.events],
            "predicate": [[p.field, repr(p.value), p.origin] for p in match.predicate],
            "entities": [list(entity) for entity in match.entities], "notes": list(match.notes),
            "citation_unavailable": match.citation_unavailable, "context_ids": sorted(match.context_ids),
            "own_path": getattr(match, "own_path", None)}


def _withheld(event_id: str) -> bool:
    return int(hashlib.sha256(event_id.encode()).hexdigest(), 16) % 5 == 0


def outcome(seed: int, *, withhold: bool = False, spill_dir=None, hot: int | None = None,
            login_full: bool = False) -> dict:
    """Everything the rule gives for one scenario: per batch the matches it published and the records it staged,
    then the findings in order and its coverage counts. `login_full`: the login-session store takes no new key."""
    rule = NonRootWriteRootExecutedFile()
    if login_full:
        from romulus.detect.bounded import StateBudget

        rule.spill_dir = spill_dir
        rule.budget = StateBudget(spill_dir, disk_total=2**40, reserve=0)
        rule.budget.force_full("login runs forced full (test)",
                               lambda account: account.name.endswith(":hijack_login_runs"))
    if hot is not None:
        rule.files.hot_size = rule.sessions.hot_size = rule.session_pids.hot_size = hot
        for name in ("login_runs",):
            store = getattr(rule, name, None)
            if store is not None:
                store.hot_size = hot
    if spill_dir is not None:
        rule.spill_dir = spill_dir
    staged: dict[str, TypedEvent] = {}
    batches = []
    for batch in scenario(seed):
        published = rule.consume(list(batch))
        drained = rule.drain_staged()
        staged.update({e.id: e for e in drained})
        batches.append({"published": [_shape(m) for m in published], "staged": [e.id for e in drained]})
    rule.bind_loader(lambda ids: [staged[i] for i in ids if i in staged and not (withhold and _withheld(i))])
    final = rule.finalize()
    result = {"batches": batches, "final": [_shape(m) for m in final], "evaluated": rule.evaluated,
              "missing_required": rule.missing_required, "capped": rule.capped, "limits": rule.limit_reasons()}
    rule.close_spill()
    return result


def outcome_digest(result: dict) -> str:
    return hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest()


def outcomes_digest(seeds, **kwargs) -> str:
    """One digest over every seed's outcome digest, in seed order."""
    return hashlib.sha256("".join(outcome_digest(outcome(seed, **kwargs)) for seed in seeds).encode()).hexdigest()


@functools.cache
def _held_outcome(seed: int, withhold: bool) -> dict:
    """`outcome` with every state in memory, computed once per module run (read only)."""
    return outcome(seed, withhold=withhold)


# ---------------------------------------------------------------- equality with the reference implementation
def test_randomized_sequences_give_the_reference_findings_with_every_state_in_memory():
    digest = hashlib.sha256("".join(outcome_digest(_held_outcome(seed, False)) for seed in SEEDS).encode())
    assert digest.hexdigest() == REFERENCE_DIGEST


def test_randomized_sequences_give_the_reference_findings_when_citations_are_withheld():
    digest = hashlib.sha256("".join(outcome_digest(_held_outcome(seed, True)) for seed in SEEDS).encode())
    assert digest.hexdigest() == REFERENCE_WITHHELD_DIGEST


@pytest.mark.slow
def test_randomized_sequences_give_the_same_findings_with_nearly_every_state_on_disk(tmp_path):
    for seed in SEEDS[::4]:
        spilled = outcome(seed, spill_dir=tmp_path / str(seed), hot=2)
        assert spilled == _held_outcome(seed, False), seed


def test_randomized_sequences_give_the_reference_findings_when_the_login_store_takes_no_key(tmp_path):
    """With the login-session store refusing every new key, every login series is held with its file's state (as the
    reference implementation held them all): the outcome of every seed is the reference."""
    digest = hashlib.sha256("".join(outcome_digest(outcome(seed, spill_dir=tmp_path / str(seed), login_full=True))
                                    for seed in SEEDS).encode())
    assert digest.hexdigest() == REFERENCE_DIGEST


def test_the_randomized_sequences_reach_every_lane_and_reporting_path():
    """The equality above is not vacuous: the sequences reach every lane, own-elevation leads (per file, per host and
    across hosts), lower-bound counts, uncited findings, schedule writes and refused-free coverage."""
    claims, lanes, uncited = [], set(), 0
    for seed in SEEDS:
        for withhold in (False, True):
            result = _held_outcome(seed, withhold)
            for match in result["final"]:
                claims += [match["claim"], *match["notes"]]
                lanes.add(match["lane"])
                uncited += match["citation_unavailable"]
    text = "\n".join(claims)
    assert lanes == {"urgent", "high", "lead"}
    assert uncited
    for phrase in ("Every root run is the writer's own elevation", "files in", "Across", "at least",
                   "in a login session (audit session", "the scheduler 'cron'", "started by the service manager",
                   "outside any login session (no audit login uid)", "which root's scheduler or service manager reads",
                   "A kernel file-change record shows this account", "recorded a failed exec",
                   "The earliest 10 of these records are cited", "lane lowered: every recorded exec",
                   "no root run of the file began after the write"):
        assert phrase in text, phrase


# ---------------------------------------------------------------- bounded state and per-touch work
def _login_heavy(sessions: int) -> list[list[TypedEvent]]:
    """A web account edits a job; root then runs it in `sessions` login sessions (three runs each, a new session
    every ten minutes), and cron runs it 100 times; a second account edits it half way through."""
    ev = _Events(10_000 + sessions)
    job = "/srv/tasks/rotate.sh"
    batches = [[_exec(ev, T0, "app01", "bt-1", ["vi", job], "/usr/bin/vim.basic", "33", ses=4, pid=4000, ppid=3999,
                      cwd="/var/www/html")]]
    for k in range(100):
        ts = T0 + timedelta(minutes=k)
        batches[0] += [ev("auth", ts, "app01", boot="bt-1", auth__service="cron", auth__phase="session_open",
                          process__session_id=900 + k, process__pid=50_000 + 2 * k, user__name="root",
                          process__auid="0"),
                       _exec(ev, ts + timedelta(seconds=1), "app01", "bt-1", ["/bin/sh", job], "/usr/bin/dash", "0",
                             auid="0", ses=900 + k, pid=50_001 + 2 * k, ppid=50_000 + 2 * k, cwd="/root")]
    for s in range(sessions):
        start = T0 + timedelta(hours=2, minutes=10 * s)
        batch = [_exec(ev, start + timedelta(seconds=k), "app01", "bt-1", ["bash", "-c", f"{job} --now"],
                       "/usr/bin/bash", "0", auid="1000", ses=2000 + s, pid=60_000 + 3 * s + k, ppid=59_000,
                       cwd="/root") for k in range(3)]
        if s == sessions // 2:
            batch.append(_exec(ev, start, "app01", "bt-1", ["tee", "-a", job], "/usr/bin/tee", "1001", auid="1001",
                               ses=7, pid=70_000, ppid=69_999, cwd="/home/bob"))
        batches.append(batch)
    return batches


def _measure(batches, tmp_path, hot: int) -> dict:
    from romulus.detect.bounded import StateBudget
    from romulus.detect.citing import state_citation_ids

    rule = NonRootWriteRootExecutedFile()
    rule.files.hot_size = rule.login_runs.hot_size = hot
    rule.spill_dir = tmp_path
    rule.budget = StateBudget(tmp_path, disk_total=2**40, reserve=0)
    per_touch: dict[str, int] = {}

    def protect(store, _key, state):
        per_touch[store.name] = max(per_touch.get(store.name, 0), sum(1 for _ in state_citation_ids(state)))

    rule.budget.protect_references = protect
    staged: dict[str, TypedEvent] = {}
    hot_seen = 0
    for batch in batches:
        rule.consume(batch)
        staged.update({e.id: e for e in rule.drain_staged()})
        hot_seen = max(hot_seen, len(rule.files.hot), len(rule.login_runs.hot))
    largest = max(len(pickle.dumps(state, protocol=4))
                  for store in (rule.files, rule.login_runs) for _key, state in store.items())
    rule.bind_loader(lambda ids: [staged[i] for i in ids if i in staged])
    findings = rule.finalize()
    shape = {"per_touch": per_touch, "largest": largest, "hot": hot_seen, "series": len(rule.login_runs),
             "on_disk": rule.login_runs.on_disk, "findings": findings, "limits": rule.limit_reasons()}
    rule.close_spill()
    return shape


@pytest.mark.slow
def test_ten_times_the_login_sessions_keep_each_state_and_each_touch_the_same_size(tmp_path):
    small = _measure(_login_heavy(60), tmp_path / "small", hot=16)
    large = _measure(_login_heavy(600), tmp_path / "large", hot=16)
    # one series per session for the job and one for /usr/bin/bash, which runs it
    assert (small["series"], large["series"]) == (2 * 60, 2 * 600)
    assert large["on_disk"] >= 2 * 600 - 16 and large["hot"] <= 16 and large["limits"] == []
    # the references a touch walks and the largest state held do not grow with the sessions
    assert large["per_touch"] == small["per_touch"] and {"hijack_files", "hijack_login_runs"} <= set(large["per_touch"])
    assert large["largest"] == small["largest"]
    bob, web = large["findings"]
    assert (bob.group_key, web.group_key) == ("app01|bob|/srv/tasks/rotate.sh", "app01|www-data|/srv/tasks/rotate.sh")
    for m in (bob, web):            # every login session is still stated, each with its runs
        assert m.claim.count("3 root exec record(s) in the window execute") == 600
        assert m.claim.count("in a login session (audit session") == 600
    assert (bob.proposed_lane, web.proposed_lane) == ("lead", "high")


def test_a_spilled_login_series_reads_back_to_the_finding_it_gave_in_memory(tmp_path):
    batches = _login_heavy(40)
    held = _measure(batches, tmp_path / "held", hot=10**6)
    spilled = _measure(batches, tmp_path / "spilled", hot=16)
    assert held["on_disk"] == 0 and spilled["on_disk"] > 0
    assert [_shape(m) for m in held["findings"]] == [_shape(m) for m in spilled["findings"]]


def _store_full_probe(tmp_path, refuse, spilled: bool = False) -> dict:
    """A web account edits a job and root runs it in login session 21; then `refuse(rule)` stops the login-session
    store from taking new keys; the web account changes the file (a kernel record), root runs it again in session
    21, in a new login session 22 (another account's login) and from the service manager. `refuse` None: no
    refusal (the reference). `spilled`: the stores hold two keys in memory, and root runs the job in ten more login
    sessions before the refusal, so session 21's series is on disk when the refusal comes."""
    from romulus.detect.bounded import StateBudget

    ev = _Events(77)
    job = "/srv/tasks/rotate.sh"
    rule = NonRootWriteRootExecutedFile()
    rule.spill_dir = tmp_path
    rule.budget = StateBudget(tmp_path, disk_total=2**40, reserve=0)
    first = [_exec(ev, T0, "app01", "bt-1", ["vi", job], "/usr/bin/vim.basic", "33", ses=4, pid=4000, ppid=3999,
                   cwd="/var/www/html"),
             _exec(ev, T0 + timedelta(minutes=1), "app01", "bt-1", [job], job, "0", auid="1000", ses=21, pid=5000,
                   ppid=4999, cwd="/root")]
    if spilled:
        rule.files.hot_size = rule.login_runs.hot_size = 2
    published = [_shape(m) for m in rule.consume(first)]
    staged = {e.id: e for e in rule.drain_staged()}
    if spilled:
        for s in range(10):
            published += [_shape(m) for m in rule.consume([
                _exec(ev, T0 + timedelta(minutes=1, seconds=s + 1), "app01", "bt-1", [job], job, "0", auid="1000",
                      ses=30 + s, pid=5100 + s, ppid=4999, cwd="/root")])]
        staged.update({e.id: e for e in rule.drain_staged()})
        assert ("app01", job, ("bt-1", 21), "1000") not in rule.login_runs.hot and rule.login_runs.on_disk >= 9
    if refuse is not None:
        refuse(rule)
        assert not rule.budget.calm
    later = [ev("file_change", T0 + timedelta(minutes=2), "app01", boot="bt-1", file__path=job,
                file__change="content", process__uid="33", process__user="www-data", process__session_id=4,
                process__pid=4001),
             _exec(ev, T0 + timedelta(minutes=3), "app01", "bt-1", [job], job, "0", auid="1000", ses=21, pid=5001,
                   ppid=4999, cwd="/root"),
             _exec(ev, T0 + timedelta(minutes=4), "app01", "bt-1", [job], job, "0", auid="1001", ses=22, pid=5002,
                   ppid=4998, cwd="/root"),
             _exec(ev, T0 + timedelta(minutes=5), "app01", "bt-1", [job], job, "0", pid=5003, ppid=1, cwd="/")]
    published += [_shape(m) for m in rule.consume(later)]
    drained = rule.drain_staged()
    staged.update({e.id: e for e in drained})
    rule.bind_loader(lambda ids: [staged[i] for i in ids if i in staged])
    final = rule.finalize()
    result = {"published": published, "staged": sorted(staged), "final": [_shape(m) for m in final],
              "evaluated": rule.evaluated, "capped": rule.capped, "missing_required": rule.missing_required,
              "limits": rule.limit_reasons(), "login_held": len(rule.login_runs)}
    rule.close_spill()
    return result


def _low_space(rule):
    rule.budget.low_space = "test: the stage volume is at its reserve"


def _broken(rule):
    rule.budget.fail("test: a write to the stage volume failed")


def _over_total(rule):
    rule.budget.over_total = "test: the hunt's disk total is spent"


def _capacity_refused(rule):
    rule.budget.refuse_capacity(rule.login_runs.account(), "test: a write to the login-session store failed")


def _forced(rule):
    rule.budget.force_full("login runs forced full (test)", lambda account: account.name.endswith(":hijack_login_runs"))


@pytest.mark.parametrize("refuse", [_low_space, _broken, _over_total, _capacity_refused, _forced],
                         ids=["low_space", "broken", "over_total", "capacity_refused", "forced"])
def test_a_new_login_session_the_store_cannot_take_is_held_with_the_file_and_evaluated(tmp_path, refuse):
    """When the login-session store takes no new key (the stage volume at its reserve, a failed write to it, the
    hunt's disk total spent, a failed write to that store), a run in a login session new to its file is held with the file's own state, as
    the file's other runs are, and evaluates: the same published matches, staged records, findings (lane, claim,
    citations) and counts as with no refusal, and no limit says a record went unevaluated. The run in session 22 is
    the only one after the web account's change by another account's login: without it the finding is not urgent."""
    reference = _store_full_probe(tmp_path / "calm", None)
    refused = _store_full_probe(tmp_path / "refused", refuse)
    [web] = reference["final"]
    assert web["lane"] == "urgent" and "audit session 22" in web["claim"]
    assert reference["capped"] == 0 and reference["login_held"] == 2 and reference["limits"] == []
    assert refused["login_held"] == 1                       # session 22 is held with the file, not in the store
    _same_as_reference(refused, reference, refuse)


def _same_as_reference(refused: dict, reference: dict, refuse) -> None:
    for name in ("published", "staged", "final", "evaluated", "capped", "missing_required"):
        assert refused[name] == reference[name], name
    if refuse in (_forced, _capacity_refused):          # a refusal of the login-session store alone
        assert refused["limits"] == reference["limits"] == []
    else:
        # A budget-wide refusal also reaches the process-lineage store every rule of this kind keeps (a later
        # process's ancestry is not recorded); no other limit is added.
        lineage = [reason for reason in refused["limits"]
                   if "exec_lineage" in reason or "the exec store took no new process" in reason]
        assert [reason for reason in refused["limits"] if reason not in lineage] == reference["limits"]
        assert not any("login" in reason for reason in refused["limits"])


@pytest.mark.parametrize("refuse", [_low_space, _broken, _over_total, _capacity_refused, _forced],
                         ids=["low_space", "broken", "over_total", "capacity_refused", "forced"])
def test_a_new_login_session_is_evaluated_when_the_refusal_finds_the_login_store_on_disk(tmp_path, refuse):
    """The same when the login-session store has moved its series to disk before the refusal: a run in a session
    held on disk is read back (in place below the reserve) and joins that series, a run in a new session is held with
    the file, and finalize reads both kinds together; each session is stated once."""
    reference = _store_full_probe(tmp_path / "calm", None, spilled=True)
    refused = _store_full_probe(tmp_path / "refused", refuse, spilled=True)
    [web] = reference["final"]
    assert web["lane"] == "urgent" and "audit session 22" in web["claim"]
    assert reference["capped"] == 0 and reference["login_held"] == 12 and reference["limits"] == []
    assert refused["login_held"] == 11
    for session in (21, 22, 30, 39):
        assert web["claim"].count(f"(audit session {session}") == 1, session
    _same_as_reference(refused, reference, refuse)


def test_a_login_session_held_with_the_file_keeps_its_later_runs_there_after_the_budget_recovers(tmp_path):
    """A session first held with the file (the store took no new key) keeps every later run in that one series once
    the store takes keys again; it is never split into two series of the same session."""
    from romulus.detect.bounded import StateBudget

    ev = _Events(78)
    job = "/srv/tasks/rotate.sh"
    rule = NonRootWriteRootExecutedFile()
    rule.spill_dir = tmp_path
    rule.budget = StateBudget(tmp_path, disk_total=2**40, reserve=0)
    rule.consume([_exec(ev, T0, "app01", "bt-1", ["vi", job], "/usr/bin/vim.basic", "33", ses=4, pid=4000,
                        ppid=3999, cwd="/var/www/html")])
    rule.budget.low_space = "test: the stage volume is at its reserve"
    rule.consume([_exec(ev, T0 + timedelta(minutes=1), "app01", "bt-1", [job], job, "0", auid="1000", ses=21,
                        pid=5000, ppid=4999, cwd="/root")])
    rule.budget.low_space = ""
    assert rule.budget.calm
    rule.consume([_exec(ev, T0 + timedelta(minutes=2), "app01", "bt-1", [job], job, "0", auid="1000", ses=21,
                        pid=5001, ppid=4999, cwd="/root")])
    state = rule.files.peek(("app01", job))
    assert len(rule.login_runs) == 0
    [series] = [s for k, s in state.runs.items() if k[0] == "login"]
    assert len(series.ok_ts) == 2
    staged = {e.id: e for e in rule.drain_staged()}
    rule.bind_loader(lambda ids: [staged[i] for i in ids if i in staged])
    [m] = rule.finalize()
    assert m.claim.count("in a login session (audit session") == 1
    assert "2 root exec record(s) in the window execute" in m.claim
    rule.close_spill()


# ---------------------------------------------------------------------------------------------- finalize reads
def test_an_uncited_finding_keeps_its_login_session_runs_and_its_lane():
    """When no citation can be kept, the published positive's lane is computed from every series of the file, its
    login-session series included: a web account's change followed by a root run in another account's login is
    urgent, never lowered to an own-elevation lead because the login series were left out."""
    ev = _Events(91)
    job = "/srv/tasks/rotate.sh"
    rule = NonRootWriteRootExecutedFile()
    batch = [_exec(ev, T0, "app01", "bt-1", ["vi", job], "/usr/bin/vim.basic", "33", ses=4, pid=4000, ppid=3999,
                   cwd="/var/www/html"),
             ev("file_change", T0 + timedelta(seconds=5), "app01", boot="bt-1", file__path=job,
                file__change="content", process__uid="33", process__user="www-data", process__session_id=4,
                process__pid=4001),
             _exec(ev, T0 + timedelta(minutes=5), "app01", "bt-1", [job], job, "0", auid="1000", ses=21, pid=5000,
                   ppid=4999, cwd="/root")]
    rule.consume(batch)
    rule.drain_staged()
    rule.bind_loader(lambda ids: [])                    # every citation withheld
    [m] = rule.finalize()
    assert m.citation_unavailable and m.group_key == f"app01|www-data|{job}"
    assert m.proposed_lane == "urgent"
    rule.close_spill()


def test_finalize_reads_each_files_login_series_in_key_order_without_writing(tmp_path, monkeypatch):
    """Login series are read file by file in the order of the file keys, from memory and disk together, even for
    hosts that are prefixes of each other or carry non-ASCII names, and finalize writes nothing to the spill."""
    from romulus.detect import bounded
    from romulus.detect.hijack import _file_group

    hosts = ("web1", "web10", "web1é", "web", "é", "Web1", "web1-")
    paths = ("/srv/a.sh", "/srv/a.sh-old", "/opt/über.sh")
    rng = random.Random(5)
    ev = _Events(92)
    rule = NonRootWriteRootExecutedFile()
    rule.files.hot_size = rule.login_runs.hot_size = 3
    rule.spill_dir = tmp_path
    t = T0
    for _ in range(12):
        batch = []
        for host in rng.sample(hosts, 4):
            path = rng.choice(paths)
            t += timedelta(seconds=30)
            batch.append(_exec(ev, t, host, "bt-1", ["tee", "-a", path], "/usr/bin/tee", "33", ses=3, pid=100,
                               ppid=99, cwd="/var/www/html"))
            for ses in rng.sample(range(10, 60), 3):
                t += timedelta(seconds=1)
                batch.append(_exec(ev, t, host, "bt-1", [path], path, "0", auid="1000", ses=ses, pid=200 + ses,
                                   ppid=199, cwd="/root"))
        rule.consume(batch)
    keys = [key for key, _state in rule.login_runs.items()]
    assert rule.login_runs.on_disk and rule.login_runs.hot
    order = [key for key, _state in rule.login_runs.grouped_read()]
    assert [key[:2] for key in order] == sorted(key[:2] for key in keys)
    assert sorted(order, key=repr) == sorted(keys, key=repr)            # every series, once
    staged = {e.id: e for e in rule.drain_staged()}
    rule.bind_loader(lambda ids: [staged[i] for i in ids if i in staged])

    def refuse(*_args, **_kwargs):
        raise AssertionError("finalize wrote to the spill")

    monkeypatch.setattr(bounded.Spill, "write", refuse)
    findings = rule.finalize()
    monkeypatch.undo()
    assert {m.group_key.split("|")[0] for m in findings} == {key[0] for key in keys}
    for m in findings:
        host, _account, path = m.group_key.split("|")
        sessions = {key[2] for key in keys if key[:2] == (host, path)}
        assert m.claim.count("in a login session (audit session") == len(sessions) > 0
    assert [_file_group(key) for key in order] == sorted(_file_group(key) for key in order)
    rule.close_spill()


def test_the_group_text_sorts_as_the_file_key_does():
    """The login series' group text orders files as their keys sort in Python, so finalize can read the series of
    each file in step with the sorted file keys; distinct keys never share a text."""
    from romulus.detect.hijack import _file_group

    rng = random.Random(11)
    alphabet = "a-/.\x00\x01 é中\U0001f600\ud800"
    keys = {("".join(rng.choice(alphabet) for _ in range(rng.randint(0, 5))),
             "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 5)))) for _ in range(3000)}
    assert sorted(keys, key=_file_group) == sorted(keys)
    assert len({_file_group(key) for key in keys}) == len(keys)


# ------------------------------------------------------------------------- failures of the login-session store
_JOB = "/srv/tasks/rotate.sh"


def _failure_probe(tmp_path, inject, monkeypatch=None) -> dict:
    """A web account edits a job and the kernel records the change; root runs it in ten login sessions (auid 1000),
    which the login-session store (two states in memory) moves to disk. `inject(rule, phase)` is called with "spilled"
    then; a later batch runs the job in session 30 again (held on disk) and in a new session 22 of another account's
    login; `inject` is called with "end" before the sweep's finalize of the rule. `inject` None: no failure."""
    from romulus.detect.bounded import StateBudget
    from romulus.hunt.sweep import Sweep

    ev = _Events(93)
    rule = NonRootWriteRootExecutedFile()
    rule.spill_dir = tmp_path
    rule.budget = StateBudget(tmp_path, disk_total=2**40, reserve=0)
    rule.files.hot_size = rule.login_runs.hot_size = 2
    staged: dict[str, TypedEvent] = {}
    published = []

    def feed(batch):
        published.extend(_shape(m) for m in rule.consume(batch))
        staged.update({e.id: e for e in rule.drain_staged()})

    feed([_exec(ev, T0, "app01", "bt-1", ["vi", _JOB], "/usr/bin/vim.basic", "33", ses=4, pid=4000, ppid=3999,
                cwd="/var/www/html"),
          ev("file_change", T0 + timedelta(seconds=10), "app01", boot="bt-1", file__path=_JOB,
             file__change="content", process__uid="33", process__user="www-data", process__session_id=4,
             process__pid=4001)])
    for s in range(10):
        feed([_exec(ev, T0 + timedelta(minutes=1, seconds=s), "app01", "bt-1", [_JOB], _JOB, "0", auid="1000",
                    ses=30 + s, pid=5100 + s, ppid=4999, cwd="/root")])
    assert rule.login_runs.on_disk >= 8 and ("app01", _JOB, ("bt-1", 30), "1000") not in rule.login_runs.hot
    if inject is not None:
        inject(rule, "spilled", monkeypatch)
    feed([_exec(ev, T0 + timedelta(minutes=2), "app01", "bt-1", [_JOB], _JOB, "0", auid="1000", ses=30, pid=5200,
                ppid=4999, cwd="/root"),
          _exec(ev, T0 + timedelta(minutes=3), "app01", "bt-1", [_JOB], _JOB, "0", auid="1001", ses=22, pid=5201,
                ppid=4998, cwd="/root")])
    if inject is not None:
        inject(rule, "end", monkeypatch)
    rule.bind_loader(lambda ids: [staged[i] for i in ids if i in staged])
    final = [_shape(m) for m in Sweep._finalize_rule(rule)]
    result = {"published": published, "final": final, "evaluated": rule.evaluated, "capped": rule.capped,
              "limits": dict(rule.limits)}
    rule.close_spill()
    return result


def _login_write_fails(rule, phase, monkeypatch):
    """Every write to the login-session table fails as a full or failing disk does (through the spill's own
    failure path, so the budget and the store are marked broken as a real failure marks them)."""
    import sqlite3

    from romulus.detect import bounded

    if phase != "spilled":
        return
    original = bounded.Spill.write

    def write(self, sql, rows, *, account=None):
        if "hijack_login_runs" in sql:
            raise self.failed(sqlite3.OperationalError("disk I/O error"), account=account)
        return original(self, sql, rows, account=account)

    monkeypatch.setattr(bounded.Spill, "write", write)


def _login_read_fails_in_consume(rule, phase, _monkeypatch):
    """Reading a login session's series back from disk fails while the later batch runs (and stays failing)."""
    import sqlite3

    def fail(*_args, **_kwargs):
        raise sqlite3.OperationalError("disk I/O error")

    if phase == "spilled":
        rule.login_runs._load = fail
        rule.login_runs._rows = fail


def _login_read_fails_at_finalize(rule, phase, _monkeypatch):
    """Finalize's first read of the login-session table fails."""
    import sqlite3

    def rows(_sql):
        raise sqlite3.OperationalError("disk I/O error")
        yield  # pragma: no cover

    if phase == "end":
        rule.login_runs._rows = rows


def _login_read_fails_mid_finalize(rule, phase, _monkeypatch):
    """Finalize reads two series from the login-session table, then the read fails."""
    import sqlite3

    if phase != "end":
        return
    original = rule.login_runs._rows

    def rows(sql):
        for n, row in enumerate(original(sql)):
            if n == 2:
                raise sqlite3.OperationalError("disk I/O error")
            yield row

    rule.login_runs._rows = rows


@pytest.mark.parametrize("inject", [_login_write_fails, _login_read_fails_in_consume, _login_read_fails_at_finalize,
                                    _login_read_fails_mid_finalize],
                         ids=["write", "read_in_consume", "read_at_finalize", "read_mid_finalize"])
def test_a_failing_login_session_store_still_publishes_the_finding_and_names_the_partial(tmp_path, inject,
                                                                                         monkeypatch):
    """A write or a read of the login-session store that fails, while the rule reads its records or at finalize, never
    stops the rule: every record is still evaluated, the file's finding is still published from what can be read
    (here the run in session 22, another account's login after the web account's change, keeps it urgent), the
    finding says its login-session runs may be incomplete, and the rule's window cell names the partial."""
    reference = _failure_probe(tmp_path / "calm", None)
    failed = _failure_probe(tmp_path / "failed", inject, monkeypatch)
    monkeypatch.undo()
    [web] = reference["final"]
    assert web["lane"] == "urgent" and "audit session 22" in web["claim"] and reference["limits"] == {}
    assert len(failed["final"]) == 1, failed["limits"]
    [found] = failed["final"]
    assert found["group_key"] == web["group_key"] and found["lane"] == "urgent"
    assert "audit session 22" in found["claim"]
    assert any("login-session runs" in note for note in found["notes"])
    assert "login_runs_disk" in failed["limits"]
    assert not any("finalize stopped" in limit.text for limit in failed["limits"].values())
    assert failed["evaluated"] == reference["evaluated"] and failed["capped"] == reference["capped"] == 0
    assert failed["published"] == reference["published"]


def test_an_own_elevation_file_whose_login_sessions_were_not_all_read_is_not_rolled_up(tmp_path):
    """A file that looks run only by its writer's own elevation is rolled up with the writer's other such files into
    one lead. When the login-session store could not be read, an unread session may be another account's, so each
    such file judged from what memory holds is published on its own, saying its runs may be incomplete; a file whose
    only root runs were in unread sessions is not reported, and the window cell names that."""
    import sqlite3

    from romulus.detect.bounded import StateBudget
    from romulus.hunt.sweep import Sweep

    def probe(fail: bool) -> tuple[list, dict]:
        ev = _Events(94)
        rule = NonRootWriteRootExecutedFile()
        rule.spill_dir = tmp_path / ("failed" if fail else "calm")
        rule.budget = StateBudget(rule.spill_dir, disk_total=2**40, reserve=0)
        rule.login_runs.hot_size = 2
        staged: dict[str, TypedEvent] = {}
        for n, path in enumerate(("/home/alice/run1/x.sh", "/home/alice/run2/y.sh", "/home/alice/run3/z.sh")):
            t = T0 + timedelta(minutes=n)
            rule.consume([_exec(ev, t, "app01", "bt-1", ["tee", path], "/usr/bin/tee", "1000", ses=5, pid=600 + n,
                                ppid=599, cwd="/home/alice"),
                          _exec(ev, t + timedelta(seconds=5), "app01", "bt-1", [path], path, "0", auid="1000", ses=5,
                                pid=700 + n, ppid=599, cwd="/home/alice")])
            staged.update({e.id: e for e in rule.drain_staged()})
        assert rule.login_runs.on_disk == 1
        if fail:
            def rows(_sql):
                raise sqlite3.OperationalError("disk I/O error")
                yield  # pragma: no cover
            rule.login_runs._rows = rows
        rule.bind_loader(lambda ids: [staged[i] for i in ids if i in staged])
        final = list(Sweep._finalize_rule(rule))
        limits = dict(rule.limits)
        rule.close_spill()
        return final, limits

    [group], calm_limits = probe(False)
    assert group.group_key == "app01|alice|own-elevation" and group.proposed_lane == "lead" and calm_limits == {}
    failed, limits = probe(True)
    assert sorted(m.group_key for m in failed) == ["app01|alice|/home/alice/run2/y.sh",
                                                   "app01|alice|/home/alice/run3/z.sh"]
    assert all(any("login-session runs" in note for note in m.notes) for m in failed)
    assert "login_runs_disk" in limits and "not reported" in limits["login_runs_disk"].text


def test_a_read_failing_part_way_through_many_files_keeps_every_file_read_before_it(tmp_path):
    """Finalize reads the login series file by file; when the read fails part way, every file read before the failure
    gives the finding it gives with no failure, and every later file is judged from the series held in memory, says
    so, and is still published when a series in memory runs it."""
    import sqlite3

    from romulus.detect.bounded import StateBudget

    hosts = ("web1", "web10", "web1é", "db")
    paths = ("/srv/a.sh", "/srv/a.sh-old", "/opt/über.sh")

    def probe(fail_after: int | None, spill_dir):
        rng = random.Random(7)
        ev = _Events(95)
        rule = NonRootWriteRootExecutedFile()
        rule.files.hot_size = rule.login_runs.hot_size = 4
        rule.spill_dir = spill_dir
        rule.budget = StateBudget(spill_dir, disk_total=2**40, reserve=0)
        t = T0
        staged: dict[str, TypedEvent] = {}
        for _ in range(10):
            batch = []
            for host in rng.sample(hosts, 3):
                path = rng.choice(paths)
                t += timedelta(seconds=30)
                batch.append(_exec(ev, t, host, "bt-1", ["tee", "-a", path], "/usr/bin/tee", "33", ses=3, pid=100,
                                   ppid=99, cwd="/var/www/html"))
                for ses in rng.sample(range(10, 60), 3):
                    t += timedelta(seconds=1)
                    batch.append(_exec(ev, t, host, "bt-1", [path], path, "0", auid="1000", ses=ses,
                                       pid=200 + ses, ppid=199, cwd="/root"))
            rule.consume(batch)
            staged.update({e.id: e for e in rule.drain_staged()})
        assert rule.login_runs.on_disk > 20
        if fail_after is not None:
            original = rule.login_runs._rows

            def rows(sql):
                for n, row in enumerate(original(sql)):
                    if n == fail_after:
                        raise sqlite3.OperationalError("disk I/O error")
                    yield row

            rule.login_runs._rows = rows
        rule.bind_loader(lambda ids: [staged[i] for i in ids if i in staged])
        findings = [_shape(m) for m in rule.finalize()]
        limits = dict(rule.limits)
        rule.close_spill()
        return findings, limits

    reference, calm = probe(None, tmp_path / "calm")
    assert calm == {} and len(reference) > 4
    failed, limits = probe(len(reference) * 2, tmp_path / "failed")
    assert "login_runs_disk" in limits
    noted = [any("login-session runs" in n for n in m["notes"]) for m in failed]
    first = noted.index(True)
    assert first > 0 and all(noted[first:])
    assert failed[:first] == reference[:first]
    assert {m["group_key"] for m in failed} <= {m["group_key"] for m in reference}


class _FailingDb:
    """The spill's connection, except that a write to one table raises `exc` (a locked or damaged database)."""

    def __init__(self, db, table, exc):
        self._db, self._table, self._exc = db, table, exc

    def executemany(self, sql, rows):
        if self._table in sql:
            raise self._exc
        return self._db.executemany(sql, rows)

    def __getattr__(self, name):
        return getattr(self._db, name)


def _first_spill_probe(tmp_path, exc) -> tuple[list, dict, object]:
    """A web account edits a job; root runs it in five login sessions of another account, one batch each, and the
    login-session store (two states in memory) first moves series to disk, where the write raises `exc`."""
    from romulus.detect.bounded import StateBudget
    from romulus.hunt.sweep import Sweep

    ev = _Events(96)
    rule = NonRootWriteRootExecutedFile()
    rule.spill_dir = tmp_path
    rule.budget = StateBudget(tmp_path, disk_total=2**40, reserve=0)
    rule.login_runs.hot_size = 2
    if exc is not None:
        spill = rule.spill()
        spill.db = _FailingDb(spill.db, "hijack_login_runs", exc)
    staged: dict[str, TypedEvent] = {}

    def feed(batch):
        rule.consume(batch)
        staged.update({e.id: e for e in rule.drain_staged()})

    feed([_exec(ev, T0, "app01", "bt-1", ["vi", _JOB], "/usr/bin/vim.basic", "33", ses=4, pid=4000, ppid=3999,
                cwd="/var/www/html")])
    for s in range(5):
        feed([_exec(ev, T0 + timedelta(minutes=1, seconds=s), "app01", "bt-1", [_JOB], _JOB, "0", auid="1001",
                    ses=30 + s, pid=5100 + s, ppid=4999, cwd="/root")])
    on_disk = rule.login_runs.on_disk
    rule.bind_loader(lambda ids: [staged[i] for i in ids if i in staged])
    final = list(Sweep._finalize_rule(rule))
    limits = dict(rule.limits)
    rule.close_spill()
    return final, limits, on_disk


@pytest.mark.parametrize("exc", [lambda: __import__("sqlite3").OperationalError("database is locked"),
                                 lambda: __import__("sqlite3").DatabaseError("database disk image is malformed")],
                         ids=["locked", "malformed"])
def test_a_first_spill_failing_with_another_database_error_keeps_every_session(tmp_path, exc):
    """A write of the login-session store's first spill that fails with an error that is neither a full volume nor
    an I/O error (a locked or damaged database) drops no series: every session's runs are still in the finding, the
    finding never says no run began after the write, and the partial is named on the finding and the window cell."""
    [reference], calm, _ = _first_spill_probe(tmp_path / "calm", None)
    assert calm == {} and all(f"(audit session {30 + s}" in reference.claim for s in range(5))
    [found], limits, on_disk = _first_spill_probe(tmp_path / "failed", exc())
    assert on_disk == 0
    for s in range(5):
        assert f"(audit session {30 + s}" in found.claim, s
    assert found.proposed_lane == reference.proposed_lane
    assert not any(note.startswith("no root run of the file began") for note in found.notes)
    assert any("login-session runs" in note for note in found.notes)
    assert "login_runs_disk" in limits


@pytest.mark.parametrize("exc", [lambda: __import__("sqlite3").OperationalError("database is locked"),
                                 lambda: __import__("sqlite3").DatabaseError("database disk image is malformed"),
                                 lambda: OSError("stage volume gone")],
                         ids=["locked", "malformed", "os"])
def test_a_store_write_that_raises_any_error_keeps_every_evicted_state_in_memory(tmp_path, exc):
    """Any error from the write of evicted states reaches the caller, and every evicted state is back in memory in its
    order: no store drops state on a write error."""
    from romulus.detect.bounded import KeyedStore, StateBudget

    rule = NonRootWriteRootExecutedFile()
    rule.spill_dir = tmp_path
    rule.budget = StateBudget(tmp_path, disk_total=2**40, reserve=0)
    store = KeyedStore(rule, "probe_states", 2)
    for n in range(6):
        store.put(("k", n), {"n": n})
    spill = rule.spill()
    spill.db = _FailingDb(spill.db, "probe_states", exc())
    with pytest.raises(type(exc())):
        store.trim()
    assert list(store.hot) == [("k", n) for n in range(6)] and store.on_disk == 0
    assert [store.peek(("k", n)) for n in range(6)] == [{"n": n} for n in range(6)]
    rule.close_spill()
