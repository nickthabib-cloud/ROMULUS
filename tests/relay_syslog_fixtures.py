"""Relayed syslog documents as a relay indexes them: one flat JSON object per line, naming no dataset.

Written for ROMULUS from the public sources of the shippers: Logstash's syslog input and syslog_pri filter and the
legacy grok patterns they use (field names and types), rsyslog's control-character escape (`#011` for a tab), and
Suricata's syslog alert output (src/alert-syslog.c). Every host, account, address, program line and signature here is
made up; addresses are from the documentation ranges (RFC 5737, RFC 3849).

Two variants of the envelope are built, as two pipelines of one site type the same fields:
- `text`: `@timestamp` an ISO string, `timestamp` and `timestamp8601` strings, `pid` a string of digits, `@version`
  a string;
- `numeric`: the three times as epoch-millisecond integers, `pid` and `@version` integers.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

from romulus.sources.profile import flatten_mapping

T0 = datetime(2024, 11, 18, 14, 0, tzinfo=UTC)
SYSLOG_INDEX = "relay-syslog-x"
ALERT_INDEX = "relay-alerts-x"
HOST, ADDRESS = "host1", "192.0.2.10"
SENSOR, SENSOR_ADDRESS = "sensor1", "192.0.2.5"
FACILITY_LABELS = {0: "kernel", 1: "user-level", 2: "mail", 3: "system", 4: "security/authorization", 9: "clock",
                   10: "security/authorization", 21: "local5"}
SEVERITY_LABELS = ("Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Informational", "Debug")


def iso(when: datetime) -> str:
    return when.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def epoch_ms(when: datetime) -> int:
    return int(when.timestamp() * 1000)


def relay_doc(program: str, body: str, *, when: datetime = T0, native_id: str = "r1", index: str = SYSLOG_INDEX,
              pid: int | str | None = 123, logsource: str = HOST, address: str | None = ADDRESS, facility: int = 4,
              severity: int = 6, variant: str = "text", newline: str = "\n", **extra) -> dict:
    """One relayed line as a search hit. `variant` picks how the pipeline typed the times and the pid."""
    numeric = variant == "numeric"
    stamp = epoch_ms(when) if numeric else iso(when)
    long_stamp = stamp if numeric else when.astimezone(UTC).isoformat(timespec="microseconds")
    source = {"@timestamp": stamp, "@version": 1 if numeric else "1", "timestamp": long_stamp,
              "timestamp8601": long_stamp, "logsource": logsource, "program": program, "message": body + newline,
              "facility": facility, "facility_label": FACILITY_LABELS.get(facility, f"local{facility - 16}"),
              "severity": severity, "severity_label": SEVERITY_LABELS[severity],
              "priority": facility * 8 + severity, "type": "relayed-syslog"}
    if address is not None:
        source["host"] = address
    if pid is not None:
        source["pid"] = int(pid) if numeric else str(pid)
    source.update(extra)
    return {"_index": index, "_id": native_id, "_source": source}


def alert_line(sid: int = 2000001, *, gid: int = 1, rev: int = 3, msg: str = "TEST made-up scan of a made-up service",
               cls: str | None = "Made Up Classification", prio: int = 2, proto: str = "TCP",
               src: str = "203.0.113.9:4444", dst: str = "192.0.2.20:80", action: str = "") -> str:
    """One alert line in the syslog alert output's form (no time, no `[**]` markers)."""
    classification = "" if cls is None else f" [Classification: {cls}]"
    return f"{action}[{gid}:{sid}:{rev}] {msg}{classification} [Priority: {prio}] {{{proto}}} {src} -> {dst}"


def alert_doc(line: str | None = None, *, when: datetime = T0, native_id: str = "a1", index: str = ALERT_INDEX,
              variant: str = "numeric", pid: int | None = 777, logsource: str = SENSOR,
              address: str | None = SENSOR_ADDRESS, **extra) -> dict:
    """A sensor's alert line as relayed: program `suricata`, facility local5, severity Error."""
    return relay_doc("suricata", alert_line() if line is None else line, when=when, native_id=native_id, index=index,
                     pid=pid, logsource=logsource, address=address, facility=21, severity=3, variant=variant,
                     **extra)


def _string() -> dict:
    return {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 256}}}


def relay_mapping_body(variant: str = "text") -> dict:
    """The dynamic mapping Elasticsearch builds for the envelope: every string a text field with a keyword
    subfield, every integer a long, `@timestamp` a date."""
    numeric = variant == "numeric"
    time_kind = {"type": "long"} if numeric else _string()
    return {"properties": {
        "@timestamp": {"type": "date"}, "@version": {"type": "long"} if numeric else _string(),
        "timestamp": time_kind, "timestamp8601": time_kind, "host": _string(), "logsource": _string(),
        "program": _string(), "pid": {"type": "long"} if numeric else _string(), "message": _string(),
        "facility": {"type": "long"}, "facility_label": _string(), "severity": {"type": "long"},
        "severity_label": _string(), "priority": {"type": "long"}, "type": _string()}}


def relay_types(variant: str = "text") -> dict[str, str]:
    return flatten_mapping({"index": {"mappings": relay_mapping_body(variant)}})


# One line of each program family a reader types, and what it becomes: (program, body, family, typed values).
ROUTED_LINES = {
    "sshd_accepted": ("sshd", "Accepted publickey for user1 from 203.0.113.9 port 40001 ssh2: RSA SHA256:abcDEF",
                      "auth", {"auth.service": "sshd", "auth.method": "publickey", "user.name": "user1",
                               "source.ip": "203.0.113.9", "source.port": 40001}),
    "sshd_failed": ("sshd", "Failed password for invalid user user2 from 203.0.113.9 port 40002 ssh2",
                    "auth", {"auth.service": "sshd", "auth.method": "password", "auth.user_valid": False,
                             "user.name": "user2", "source.ip": "203.0.113.9"}),
    "sudo_command": ("sudo", "   user1 : TTY=pts/0 ; PWD=/home/user1 ; USER=root ; COMMAND=/usr/bin/id",
                     "privilege_use", {"auth.service": "sudo", "user.name": "user1", "auth.target_user": "root",
                                       "sudo.command": "/usr/bin/id", "process.cwd": "/home/user1"}),
    "cron_session": ("CRON", "pam_unix(cron:session): session opened for user user1 by (uid=0)",
                     "auth", {"auth.service": "cron", "auth.phase": "session_open", "user.name": "user1"}),
    "logind_session": ("systemd-logind", "New session 12 of user user1.",
                       "auth", {"auth.service": "systemd-logind", "auth.phase": "session_open", "user.name": "user1"}),
    "systemd_unit": ("systemd", "Started made-up.service.",
                     "service_change", {"service.unit": "made-up.service", "service.job": "start",
                                        "service.job_phase": "done"}),
    "kernel_module": ("kernel", "[12345.123456] madeup_mod: loading out-of-tree module taints kernel.",
                      "kernel_module", {"module.name": "madeup_mod", "module.op": "load",
                                        "module.taint": "out_of_tree"}),
    "useradd": ("useradd", "new user: name=user9, UID=1009, GID=1009, home=/home/user9, shell=/bin/bash",
                "account_change", {"account.action": "create_user", "account.name": "user9", "account.id": "1009"}),
    "su": ("su", "(to root) user1 on pts/0", "privilege_use",
           {"auth.service": "su", "user.name": "user1", "auth.target_user": "root"}),
    "postfix_client": ("postfix/smtpd", "ABCD1234EF: client=unknown[203.0.113.9]", "mail_message",
                       {"mail.service": "postfix", "mail.message_id": "ABCD1234EF", "source.ip": "203.0.113.9"}),
}

# Lines that only mention what a reader types: the words sit in another program's body, a search, a path or a
# message about a failure. None may become the event its words describe.
MENTION_LINES = {
    "sshd_text_from_a_shell": ("bash", "grep 'Accepted password for root from 203.0.113.9 port 22 ssh2' /var/log/auth.log"),
    "sshd_text_from_logger": ("logger", "Accepted password for root from 203.0.113.9 port 22 ssh2"),
    "sudo_text_from_logger": ("logger", "user1 : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh"),
    "sshd_preauth_noise": ("sshd", "Received disconnect from 203.0.113.9 port 40003:11: Bye Bye [preauth]"),
    "sudo_usage_text": ("sudo", "pam_env(sudo:session): Unable to open env file: /etc/default/locale"),
    "cron_job_line": ("CRON", "(user1) INFO (No MTA installed, discarding output)"),
    "systemd_description": ("systemd", "Started Session 123 of user user1."),
    "kernel_audit_notice": ("kernel", "[12345.123456] audit: audit_backlog=123 > audit_backlog_limit=123"),
    "alert_text_from_a_shell": ("bash", ("[1:2000001:3] TEST quoted alert [Classification: x] [Priority: 1] {TCP} "
                                         "203.0.113.9:1 -> 192.0.2.20:2")),
}


def paired_contract(target: str = SYSLOG_INDEX, variant: str = "text", **extra):
    """A relay target's contract as a preflight gives it when every peer address sends under one header name (no
    forwarding relay among the senders): the peer address is then the host's own."""
    from romulus.sources.profile import contract_from_types

    return contract_from_types(target, relay_types(variant), relay_shared_peers=(), **extra)


def window(minutes: int = 60) -> tuple[datetime, datetime]:
    return T0 - timedelta(minutes=minutes), T0 + timedelta(minutes=minutes)


def run_sweep(stage_dir, docs: dict[str, list[dict]], contracts: dict, *, profiles: dict | None = None,
              start: datetime | None = None, end: datetime | None = None, before=None) -> dict:
    """Sweep the given targets in the order given and finalize, as a hunt does, over an in-memory source that
    evaluates the sweep's own queries. Returns the sweep, its store and what it wrote. `before(sweep)` runs after
    the sweep is built and before any target is read."""
    from sqlalchemy import select

    from romulus.config import Settings
    from romulus.hunt.sweep import Sweep
    from romulus.sources.es import ElasticClient
    from romulus.sources.models import Window
    from romulus.store import schema as t
    from romulus.store.db import make_engine, migrate
    from romulus.store.repo import Repo
    from tests import throughput_fixture as tf

    low, high = window()
    span = Window(start=start or low, end=end or high)
    es = tf.MiniES(docs, {target: contract.time_field for target, contract in contracts.items()})
    client = ElasticClient(Settings(es_url="http://es.invalid"), transport=es.transport())
    engine = make_engine(":memory:")
    migrate(engine)
    repo = Repo(engine)
    targets = list(docs)
    repo.create_hunt("h1", {
        "window": {"start": span.start.isoformat(), "end": span.end.isoformat()},
        "style": "broad", "hypothesis": "", "original_input": {}, "targets": targets,
        "pack": {"version": "test", "playbooks": []}, "normalizer": "test", "policy": "test",
        "model": {}, "romulus_version": "test", "ai_agent": {"requested": False},
        "source_profiles": profiles or {}, "budgets": {"wall_clock_minutes": 120}}, "digest", "test")
    for profile in (profiles or {}).values():
        repo.save_profile("h1", profile)
    repo.set_hunt_state("h1", "running")
    sweep = Sweep(repo, client, "h1", span, contracts, stage_dir=stage_dir)
    # these sweeps hold a few kilobytes of state: the share of the test machine's volume the budget keeps free by
    # default says nothing about them, and a nearly full disk must not turn them partial
    sweep.budget.reserve = 0
    sweep.budget.low_space = ""
    sweep.partial_reasons[:] = [reason for reason in sweep.partial_reasons if not reason.startswith("state budget:")]
    if before is not None:
        before(sweep)
    for target in targets:
        sweep.run_target(target)
        # the records outside the target's selection, read for the mention scan only (as a hunt does)
        sweep.mention_residue(target)
    sweep.finalize()

    def table(name, order):
        tab = getattr(t, name)
        with engine.connect() as connection:
            return [dict(row) for row in connection.execute(
                select(tab).order_by(*[tab.c[column] for column in order])).mappings()]

    return {"sweep": sweep, "repo": repo, "stats": sweep.stats, "partial": list(sweep.partial_reasons),
            "candidates": table("candidate", ["id"]), "cells": table("rule_run", ["id"]),
            "events": table("typed_event", ["id"]), "raw": table("raw_record", ["id"]), "requests": es.requests}
