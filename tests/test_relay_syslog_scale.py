"""Relayed syslog at mission volume: three million lines streamed in batches, with bounded memory and state.

A site's two relay indices are read as a hunt reads them: the syslog index first (machine chatter no reader types,
host program lines, and every alert line), then the alert index (the same alert lines again). Nothing is kept between
batches except the stage's id store for relayed alerts, which is on disk, holds one short id per alert and is charged
to the hunt's state budget. All records are synthetic.
"""
from __future__ import annotations

import gc
import sys
from datetime import UTC, datetime

from romulus.detect.bounded import StateBudget
from romulus.evidence.normalize import normalize_hits
from romulus.evidence.syslog_relay import RELAY_ALERT_NORMALIZER, RELAY_SHAPE
from romulus.hunt import stage as stage_mod
from tests import relay_syslog_fixtures as rf

BATCH = 25_000
SYSLOG_LINES = 2_300_000           # one line a millisecond: about 38 minutes of a busy relay
START_MS = int(datetime(2024, 11, 18, 14, tzinfo=UTC).timestamp() * 1000)
BEAT = ("2025-01-01T00:00:00.000Z#011INFO#011[monitoring]#011log/log.go:123#011Non-zero metrics in the last 30s#011"
        '{"key1": {"key2": {"key3": 123}}}')
# of every 100 lines: 36 agent metrics lines and 9 other lines no reader types, 31 alert lines, 24 host lines
KINDS = (["beat"] * 36 + ["alert"] * 31 + ["postfix"] * 9 + ["sshd"] * 12 + ["cron"] * 8 + ["sudo"] * 4)
ALERTS_PER_HUNDRED = KINDS.count("alert")
TYPED_PER_HUNDRED = sum(KINDS.count(kind) for kind in ("sshd", "cron", "sudo"))


def _iso(ms: int) -> str:
    seconds, millis = divmod(ms, 1000)
    return f"{datetime.fromtimestamp(seconds, UTC):%Y-%m-%dT%H:%M:%S}.{millis:03d}Z"


def _syslog_doc(n: int) -> dict:
    """Line `n` of the syslog index (the text envelope: string times and pid)."""
    kind = KINDS[n % 100]
    ms = START_MS + n
    stamp = _iso(ms)
    host, address, facility, severity, pid = f"host{n % 6}", f"192.0.2.{10 + n % 6}", 3, 6, str(1000 + n % 500)
    if kind == "beat":
        program, body = "auditbeat", BEAT
    elif kind == "alert":
        program, body = "suricata", _alert_body(n)
        host, address, facility, severity, pid = rf.SENSOR, rf.SENSOR_ADDRESS, 21, 3, "777"
    elif kind == "postfix":
        program, body, facility = "postfix/qmgr", "ABCD1234EF: removed", 2
    elif kind == "sshd":
        program, facility = "sshd", 4
        body = f"Failed password for invalid user user{n % 50} from 203.0.113.{n % 250} port {1024 + n % 60000} ssh2"
    elif kind == "cron":
        program, body, facility = "CRON", "pam_unix(cron:session): session closed for user user1", 10
    else:
        program, facility = "sudo", 10
        body = f"   user{n % 9} : TTY=pts/0 ; PWD=/home/user{n % 9} ; USER=root ; COMMAND=/usr/bin/id"
    return {"_index": rf.SYSLOG_INDEX, "_id": f"s{n}", "_source": {
        "@timestamp": stamp, "@version": "1", "timestamp": stamp, "timestamp8601": stamp, "host": address,
        "logsource": host, "program": program, "pid": pid, "message": body + "\n", "facility": facility,
        "facility_label": "x", "severity": severity, "severity_label": "x", "priority": facility * 8 + severity,
        "type": "relayed-syslog"}}


def _alert_body(n: int) -> str:
    return (f"[1:{2_000_001 + n % 15}:{1 + n % 9}] TEST made-up signature {n % 15} [Classification: Made Up Class "
            f"{n % 7}] [Priority: {1 + n % 3}] {{TCP}} 203.0.113.{n % 250}:{1024 + n % 60000} -> 192.0.2.20:80")


def _alert_doc(n: int) -> dict:
    """The alert index's copy of syslog line `n` (the numeric envelope: integer times and pid)."""
    ms = START_MS + n
    return {"_index": rf.ALERT_INDEX, "_id": f"a{n}", "_source": {
        "@timestamp": ms, "@version": 1, "timestamp": ms, "timestamp8601": ms, "host": rf.SENSOR_ADDRESS,
        "logsource": rf.SENSOR, "program": "suricata", "pid": 777, "message": _alert_body(n) + "\n", "facility": 21,
        "facility_label": "local5", "severity": 3, "severity_label": "Error", "priority": 171, "type": "relayed-syslog"}}


def _blocks() -> int:
    gc.collect()
    return sys.getallocatedblocks()


def test_three_million_relayed_lines_stream_with_bounded_memory_and_a_disk_backed_alert_store(tmp_path):
    budget = StateBudget(tmp_path, disk_total=2 * 2**30, reserve=0)
    budget.plan(2)
    account = budget.account("windows_seen")
    stage = stage_mod.EventStage(tmp_path, budget=budget, windows_account=account)
    alert_numbers = [n for n in range(SYSLOG_LINES) if KINDS[n % 100] == "alert"]
    totals = {"lines": 0, "typed": 0, "alerts": 0, "unread": 0, "copies": 0, "shape": 0}
    marks: list[int] = []
    try:
        def read(batch):
            shapes: dict = {}
            events, skips, errors = normalize_hits(batch, surrogate_free=True, shapes=shapes)
            assert not errors
            # as the sweep does: a record read again is known by its event id, a copy in another target by its line
            fresh, again = stage.unique_windows(events, producers=(RELAY_ALERT_NORMALIZER,))
            relayed = [event for event in fresh if event.family == "net_alert"]
            found, refused, _why = stage.relay_alert_copies(
                [(event.get("alert.line_identity"), batch[0]["_index"], event.id) for event in relayed])
            assert not stage.windows_refused and not refused and not again
            totals["lines"] += len(batch)
            totals["shape"] += shapes.get(RELAY_SHAPE, 0)
            totals["alerts"] += len(relayed) - len(found)
            totals["typed"] += len(fresh) - len(relayed)
            totals["copies"] += len(found)
            totals["unread"] += sum(skips.values())

        # the syslog index, every line once
        for start in range(0, SYSLOG_LINES, BATCH):
            read([_syslog_doc(n) for n in range(start, min(start + BATCH, SYSLOG_LINES))])
            marks.append(_blocks())
        after_syslog = dict(totals)
        # the alert index: every alert line again, read much later and in other batches
        for start in range(0, len(alert_numbers), BATCH):
            read([_alert_doc(n) for n in alert_numbers[start:start + BATCH]])
            marks.append(_blocks())
        stored = stage.windows_db.execute("SELECT count(*) FROM relay_alert").fetchone()[0]
        store_bytes = (stage.windows_db.execute("PRAGMA page_count").fetchone()[0]
                       * stage.windows_db.execute("PRAGMA page_size").fetchone()[0])
        staged = stage.db.execute("SELECT count(*) FROM event").fetchone()[0]
        charged, refusal = account.used, budget.new_key_reason(account)
    finally:
        stage.close()
    alerts = SYSLOG_LINES // 100 * ALERTS_PER_HUNDRED
    assert totals["lines"] == SYSLOG_LINES + alerts >= 3_000_000 and totals["shape"] == totals["lines"]
    # every line is accounted for: typed, an alert, or a counted skip by program; none silently dropped
    assert after_syslog["alerts"] == alerts and after_syslog["copies"] == 0
    assert after_syslog["typed"] == SYSLOG_LINES // 100 * TYPED_PER_HUNDRED
    assert after_syslog["typed"] + after_syslog["alerts"] + after_syslog["unread"] == SYSLOG_LINES
    # the second index added no alert: each of its lines is the copy of one already read
    assert totals["alerts"] == alerts and totals["copies"] == alerts and stored == alerts
    # state: one short row per alert line and one short id per alert document on disk, charged to the budget; no
    # event or record body is held
    assert staged == 0 and store_bytes <= 400 * alerts
    assert 0 < charged <= store_bytes < budget.disk_total and refusal == ""
    # memory: what is allocated after a batch does not grow with the lines read
    assert max(marks[2:]) <= marks[1] + 20_000, (marks[1], max(marks))
