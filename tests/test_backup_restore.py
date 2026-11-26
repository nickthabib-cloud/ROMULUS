"""`romulus db backup` and `romulus db restore`: one consistent database snapshot taken while the store is written,
streamed copying and hashing, what a backup holds, and every refusal of a restore."""
import hashlib
import json
import os
import secrets
import sqlite3
import stat
import subprocess
import sys
import threading
import tracemalloc
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from pathlib import Path

import pytest
from sqlalchemy import func, select

from romulus import cli
from romulus.config import Settings
from romulus.hunt.run import open_repo
from romulus.store import backup
from romulus.store import schema as t
from romulus.store.db import integrity_check, make_engine, make_read_only_engine, write_txn
from romulus.web import auth

POSIX = os.name == "posix"
MIB = 1024 * 1024


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _pair(engine, number: int) -> None:
    """Two audit rows in one transaction: a consistent copy holds both or neither."""
    with write_txn(engine) as connection:
        for action in ("pair.first", "pair.second"):
            connection.execute(t.audit_event.insert().values(at=datetime.now(UTC), actor="test", action=action,
                                                             detail={"n": number, "pad": "x" * 2000}))


def _count(engine, action: str) -> int:
    with engine.connect() as connection:
        return int(connection.execute(select(func.count()).select_from(t.audit_event).where(
            t.audit_event.c.action == action)).scalar_one())


@pytest.fixture()
def home(tmp_path):
    """A home with a store (an account, paired audit rows), two reports and a site file. Yields
    (home, repo, the account's password)."""
    root = tmp_path / "home"
    repo = open_repo(Settings(home=root))
    password = secrets.token_urlsafe(18)
    auth.create_user(repo.engine, "lead1", password, "lead")
    for number in range(150):
        _pair(repo.engine, number)
    (root / "reports" / "h1").mkdir(parents=True)
    (root / "reports" / "h1" / "1.json").write_bytes(b'{"revision": 1}' + os.urandom(5000))
    (root / "reports" / "h1" / "1.md").write_text("# report\n", encoding="utf-8")
    (root / "site").mkdir()
    (root / "site" / "collection.yaml").write_text("version: 1\n", encoding="utf-8")
    (root / "logs").mkdir()
    (root / "logs" / "web.log").write_text("not part of a backup\n", encoding="utf-8")
    yield root, repo, password
    repo.engine.dispose()


def _sums(directory: Path) -> dict[str, str]:
    out = {}
    for line in (directory / backup.SUMS_NAME).read_text(encoding="utf-8").splitlines():
        digest, name = line.split("  ", 1)
        out[name] = digest
    return out


def _write_sums(directory: Path, sums: dict[str, str]) -> None:
    (directory / backup.SUMS_NAME).write_text("".join(f"{digest}  {name}\n" for name, digest in sums.items()),
                                              encoding="utf-8", newline="\n")


def _files(root: Path) -> set[str]:
    return {path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file()}


# ---------------------------------------------------------------- the snapshot

def _two_tables(path: Path, rows: int) -> sqlite3.Connection:
    writer = sqlite3.connect(path, isolation_level=None)
    writer.execute("PRAGMA journal_mode=WAL")
    writer.execute("CREATE TABLE first(n INTEGER, pad TEXT)")
    writer.execute("CREATE TABLE second(n INTEGER)")
    writer.execute("BEGIN")
    for number in range(rows):
        writer.execute("INSERT INTO first VALUES (?, ?)", (number, "p" * 1000))
        writer.execute("INSERT INTO second VALUES (?)", (number,))
    writer.execute("COMMIT")
    return writer


def test_a_paged_snapshot_is_the_store_at_its_start_while_another_connection_commits(tmp_path):
    source, copy = tmp_path / "source.db", tmp_path / "copy.db"
    writer = _two_tables(source, 3000)
    progress = []

    def commit_between_steps(done, total, page_size):
        progress.append((done, total, page_size))
        writer.execute("BEGIN")
        number = writer.execute("SELECT count(*) FROM first").fetchone()[0]
        writer.execute("INSERT INTO first VALUES (?, ?)", (number, "q" * 1000))
        writer.execute("INSERT INTO second VALUES (?)", (number,))
        writer.execute("COMMIT")

    result = backup.snapshot_database(source, copy, step_pages=8, progress=commit_between_steps)
    # many steps, each of at most the step size, and never a restart: a commit by another connection between two
    # steps would otherwise send the copy back to its first page (and with a writer that never pauses, for ever)
    assert result["steps"] == len(progress) >= 50
    assert result["steps"] <= result["pages"] // 8 + 2
    done = [0] + [step[0] for step in progress]
    assert all(0 < later - earlier <= 8 for earlier, later in pairwise(done))
    assert len({step[1] for step in progress}) == 1 and done[-1] == progress[-1][1] == result["pages"]
    assert result["bytes"] == result["pages"] * result["page_size"] == copy.stat().st_size
    with backup._closing(backup._immutable(copy)) as reader:
        counts = [reader.execute(f"SELECT count(*) FROM {table}").fetchone()[0] for table in ("first", "second")]
    assert counts == [3000, 3000]                    # the snapshot, not one row of the writes made during the copy
    assert writer.execute("SELECT count(*) FROM first").fetchone()[0] == 3000 + len(progress)
    writer.close()
    assert backup.quick_check(copy) == "ok"
    assert sorted(path.name for path in tmp_path.iterdir() if path.name.startswith("copy")) == ["copy.db"]
    if POSIX:
        assert _mode(copy) == 0o600


def test_the_snapshot_never_overwrites_an_existing_file(tmp_path):
    source = tmp_path / "source.db"
    _two_tables(source, 10).close()
    (tmp_path / "copy.db").write_bytes(b"something else")
    with pytest.raises(FileExistsError):
        backup.snapshot_database(source, tmp_path / "copy.db")
    assert (tmp_path / "copy.db").read_bytes() == b"something else"


# ---------------------------------------------------------------- streaming

def test_hashing_and_copying_read_a_large_file_in_chunks(tmp_path):
    big = tmp_path / "big.bin"
    size = 48 * MIB
    with big.open("wb") as handle:
        handle.write(b"head")
        handle.seek(size - 4)
        handle.write(b"tail")
    expected = hashlib.sha256()
    expected.update(b"head")
    for _ in range(size // MIB - 1):
        expected.update(bytes(MIB))
    expected.update(bytes(MIB - 8) + b"tail")
    tracemalloc.start()
    try:
        hashed = backup.hash_file(big)
        copied = backup.copy_file(big, tmp_path / "copy.bin")
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert hashed == copied == (expected.hexdigest(), size)
    assert (tmp_path / "copy.bin").stat().st_size == size
    # one megabyte at a time: reading the file whole would hold all 48
    assert peak < 8 * MIB


def test_a_database_backup_of_many_steps_reports_every_step_and_holds_the_whole_store(home, tmp_path):
    root, _repo, _password = home
    said = []
    done = backup.create_backup(root, tmp_path / "out", say=said.append, step_pages=2)
    assert done["database"]["steps"] >= 50 and done["database"]["pages"] <= done["database"]["steps"] * 2
    assert any("of" in line and "pages" in line for line in said)
    engine = make_read_only_engine(tmp_path / "out" / "db" / "romulus.db", immutable=True)
    assert _count(engine, "pair.first") == _count(engine, "pair.second") == 150
    engine.dispose()


# ---------------------------------------------------------------- backup, then restore

def test_a_backup_taken_while_the_store_is_written_restores_whole(home, tmp_path):
    root, repo, password = home
    before_files = _files(root)
    before = _count(repo.engine, "pair.first")
    stop = threading.Event()
    written = []

    def keep_writing():
        number = 1000
        while not stop.is_set():
            _pair(repo.engine, number)
            written.append(number)
            number += 1

    writer = threading.Thread(target=keep_writing)
    writer.start()
    try:
        while not written:                           # the writer is committing before the backup starts
            stop.wait(0.01)
        done = backup.create_backup(root, tmp_path / "out", step_pages=2)
    finally:
        stop.set()
        writer.join()
    after = _count(repo.engine, "pair.first")
    out = tmp_path / "out"
    assert after > before and done["hunts_running"] == []
    # the home was only read: no file appeared in it and no row records the backup
    assert _files(root) - before_files <= {"db/romulus.db-wal", "db/romulus.db-shm"}
    assert _count(repo.engine, "db.backup") == 0
    assert _files(out) == {"BUILD", "SHA256SUMS", "db/romulus.db", "reports/h1/1.json", "reports/h1/1.md",
                           "site/collection.yaml"}
    assert set(_sums(out)) == _files(out) - {"SHA256SUMS"}
    assert _sums(out)["db/romulus.db"] == hashlib.sha256((out / "db" / "romulus.db").read_bytes()).hexdigest()
    build = dict(line.split(": ", 1) for line in (out / "BUILD").read_text(encoding="utf-8").splitlines())
    assert build["romulus_backup"] == "1" and build["hunts_running"] == "none" and build["env_included"] == "no"
    assert build["schema"] and build["schema"] != "unreadable" and build["build_commit"]
    assert any(".env file" in note and "not in this backup" in note for note in done["notes"])

    new = tmp_path / "restored"
    restored = backup.restore_backup(out, new)
    assert restored["integrity_check"] == "ok" and not restored["replaced_database"]
    assert restored["unfinished_hunts"] == [] and not restored["env_present"]
    assert _files(new) - {"db/romulus.db.maintenance.lock"} == _files(out) - {"BUILD", "SHA256SUMS"}
    for name in ("reports/h1/1.json", "reports/h1/1.md", "site/collection.yaml"):
        assert (new / name).read_bytes() == (root / name).read_bytes()
    engine = make_engine(new / "db" / "romulus.db")
    try:
        assert integrity_check(engine) == "ok"
        first, second = _count(engine, "pair.first"), _count(engine, "pair.second")
        assert first == second and before <= first <= after          # whole transactions, of one moment
        # the account came over with its password
        assert auth.verify(engine, "lead1", password, "test", auth.RateLimiter())["role"] == "lead"
        assert auth.verify(engine, "lead1", password + "x", "test", auth.RateLimiter()) is None
    finally:
        engine.dispose()
    if POSIX:
        for directory in (out, out / "db", out / "reports" / "h1", new / "db", new / "reports" / "h1"):
            assert _mode(directory) == 0o700, directory
        for path in (*(out / name for name in _files(out)), new / "db" / "romulus.db", new / "reports/h1/1.json"):
            assert _mode(path) == 0o600, path


def test_a_backup_during_a_running_hunt_says_what_it_does_not_hold(home, tmp_path, monkeypatch, capsys):
    root, repo, _password = home
    repo.create_hunt("h1", {}, "d", "t")
    repo.set_hunt_state("h1", "running")
    with repo.engine.begin() as connection:
        connection.exec_driver_sql("UPDATE hunt SET lease_until = ? WHERE id = 'h1'",
                                   ((datetime.now(UTC) + timedelta(minutes=5)).replace(tzinfo=None),))
    env = tmp_path / "home.env"
    env.write_text(f"ROMULUS_HOME={root.as_posix()}\n", encoding="utf-8")
    monkeypatch.delenv("ROMULUS_HOME", raising=False)
    assert cli.main(["--env-file", str(env), "db", "backup", str(tmp_path / "out")]) == cli.EXIT_OK
    printed = capsys.readouterr()
    assert "h1" in printed.out and "stage directory" in printed.out and "unfinished" in printed.out
    assert "quick_check" in printed.out and "copying the database" in printed.err
    assert "hunts_running: h1" in (tmp_path / "out" / "BUILD").read_text(encoding="utf-8")

    assert cli.main(["db", "restore", str(tmp_path / "out"), "--home", str(tmp_path / "new")]) == cli.EXIT_OK
    printed = capsys.readouterr().out
    assert "integrity_check" in printed and "Next steps:" in printed and "doctor" in printed
    assert "h1" in printed and "do not rely on resuming" in printed and "still hold the worker lease" in printed
    assert "ROMULUS_SECRET_KEY" in printed and "not restored" in printed
    assert "stopped or ended partial" in printed and "rather than resuming it" in printed


def test_json_output_of_a_backup_and_a_restore_is_one_document(home, tmp_path, monkeypatch, capsys):
    root, _repo, _password = home
    env = tmp_path / "home.env"
    env.write_text(f"ROMULUS_HOME={root.as_posix()}\n", encoding="utf-8")
    monkeypatch.delenv("ROMULUS_HOME", raising=False)
    assert cli.main(["--env-file", str(env), "--json", "db", "backup", str(tmp_path / "out")]) == cli.EXIT_OK
    done = json.loads(capsys.readouterr().out)
    assert done["files"] == 5 and done["database"]["pages"] > 0 and done["hunts_running"] == []
    assert cli.main(["--json", "db", "restore", str(tmp_path / "out"), "--home", str(tmp_path / "new")]) == cli.EXIT_OK
    assert json.loads(capsys.readouterr().out)["integrity_check"] == "ok"


# ---------------------------------------------------------------- .env

def test_the_env_file_is_copied_only_on_request(home, tmp_path):
    root, _repo, _password = home
    env = root / ".env"
    env.write_text(f"ROMULUS_HOME={root.as_posix()}\nROMULUS_SECRET_KEY={secrets.token_urlsafe(32)}\n",
                   encoding="utf-8")
    plain = backup.create_backup(root, tmp_path / "plain", env_file=env)
    assert not (tmp_path / "plain" / ".env").exists() and not plain["env_included"]
    assert ".env" not in _sums(tmp_path / "plain")

    with_env = backup.create_backup(root, tmp_path / "with", env_file=env, with_env=True)
    copy = tmp_path / "with" / ".env"
    assert copy.read_bytes() == env.read_bytes() and with_env["env_included"]
    assert any("secret key" in note and "credential" in note for note in with_env["notes"])
    assert "env_included: yes" in (tmp_path / "with" / "BUILD").read_text(encoding="utf-8")
    if POSIX:
        assert _mode(copy) == 0o600

    with pytest.raises(backup.BackupRefused, match="no .env file"):
        backup.create_backup(root, tmp_path / "missing", env_file=tmp_path / "absent.env", with_env=True)
    assert not (tmp_path / "missing").exists()

    # a home without a .env takes the backup's; a home that has one keeps it
    fresh = backup.restore_backup(tmp_path / "with", tmp_path / "fresh")
    assert fresh["env_restored"] and (tmp_path / "fresh" / ".env").read_bytes() == env.read_bytes()
    if POSIX:
        assert _mode(tmp_path / "fresh" / ".env") == 0o600
    (tmp_path / "kept").mkdir()
    (tmp_path / "kept" / ".env").write_text("ROMULUS_HOME=/its/own\n", encoding="utf-8")
    kept = backup.restore_backup(tmp_path / "with", tmp_path / "kept")
    assert not kept["env_restored"] and kept["env_present"]
    assert (tmp_path / "kept" / ".env").read_text(encoding="utf-8") == "ROMULUS_HOME=/its/own\n"
    assert any("was kept" in note for note in kept["notes"])


def test_the_command_warns_that_a_backup_with_the_env_file_holds_secrets(home, tmp_path, monkeypatch, capsys):
    root, _repo, _password = home
    env = root / ".env"
    env.write_text(f"ROMULUS_HOME={root.as_posix()}\n", encoding="utf-8")
    monkeypatch.delenv("ROMULUS_HOME", raising=False)
    assert cli.main(["--env-file", str(env), "db", "backup", str(tmp_path / "out"), "--with-env"]) == cli.EXIT_OK
    printed = capsys.readouterr()
    assert "WARNING: this backup holds secrets" in printed.err and "Keep this backup as private" in printed.out


# ---------------------------------------------------------------- refusals of a backup

def test_a_backup_refuses_a_target_it_could_damage_or_that_is_not_empty(home, tmp_path):
    root, _repo, _password = home
    occupied = tmp_path / "occupied"
    occupied.mkdir()
    (occupied / "note.txt").write_text("mine\n", encoding="utf-8")
    with pytest.raises(backup.BackupRefused, match="not an empty directory"):
        backup.create_backup(root, occupied)
    assert _files(occupied) == {"note.txt"}
    with pytest.raises(backup.BackupRefused, match="not an empty directory"):
        backup.create_backup(root, occupied / "note.txt")
    for inside in (root / "reports" / "backup", root / "db" / "backup", root):
        with pytest.raises(backup.BackupRefused):
            backup.create_backup(root, inside)
    with pytest.raises(backup.BackupRefused, match="nothing to back up"):
        backup.create_backup(tmp_path / "no-such-home", tmp_path / "out")
    empty = tmp_path / "empty"
    empty.mkdir()
    assert backup.create_backup(root, empty)["files"] == 5


def test_a_backup_names_what_it_did_not_copy(home, tmp_path):
    root, _repo, _password = home
    try:
        (root / "reports" / "link.json").symlink_to(root / "logs" / "web.log")
    except OSError:
        pytest.skip("symbolic links cannot be created here")
    done = backup.create_backup(root, tmp_path / "out")
    assert done["not_copied"] == 1 and not (tmp_path / "out" / "reports" / "link.json").exists()
    assert any("link.json" in note and "symbolic link" in note for note in done["notes"])
    assert "files_not_copied: 1" in (tmp_path / "out" / "BUILD").read_text(encoding="utf-8")


def test_a_failed_copy_check_leaves_no_finished_backup(home, tmp_path, monkeypatch):
    root, _repo, _password = home
    monkeypatch.setattr(backup, "quick_check", lambda path: "row 3 missing from index")
    with pytest.raises(backup.BackupRefused, match="failed its check"):
        backup.create_backup(root, tmp_path / "out")
    assert not (tmp_path / "out" / backup.SUMS_NAME).exists()
    with pytest.raises(backup.BackupRefused, match="not a finished ROMULUS backup"):
        backup.restore_backup(tmp_path / "out", tmp_path / "new")


# ---------------------------------------------------------------- refusals of a restore

@pytest.fixture()
def taken(home, tmp_path):
    """(the backup directory, the source home's repo) of a finished backup."""
    root, repo, _password = home
    backup.create_backup(root, tmp_path / "out")
    return tmp_path / "out", repo


def _existing_home(path: Path):
    repo = open_repo(Settings(home=path))
    repo.audit("test", "older.store")
    return repo


def test_a_restore_replaces_an_existing_database_only_with_force(taken, tmp_path, capsys):
    out, _source = taken
    target = tmp_path / "target"
    repo = _existing_home(target)
    repo.engine.dispose()
    database = target / "db" / "romulus.db"
    kept = database.read_bytes()
    with pytest.raises(backup.BackupRefused, match="--force"):
        backup.restore_backup(out, target)
    assert database.read_bytes() == kept
    assert cli.main(["db", "restore", str(out), "--home", str(target)]) == cli.EXIT_FAIL
    assert "romulus db restore:" in capsys.readouterr().err and database.read_bytes() == kept

    # a write-ahead log of the replaced database must not survive beside the new one
    for suffix in ("-wal", "-shm"):
        database.with_name(database.name + suffix).write_bytes(b"left by the old database" * 100)
    done = backup.restore_backup(out, target, force=True)
    assert done["replaced_database"] and done["integrity_check"] == "ok"
    assert not database.with_name(database.name + "-wal").exists()
    assert not database.with_name(database.name + backup.PARTIAL_SUFFIX).exists()
    engine = make_engine(database)
    try:
        assert integrity_check(engine) == "ok"
        assert _count(engine, "older.store") == 0 and _count(engine, "pair.first") == 150
    finally:
        engine.dispose()


def test_a_restore_refuses_while_a_hunt_holds_a_lease_in_the_home(taken, tmp_path):
    out, _source = taken
    target = tmp_path / "target"
    repo = _existing_home(target)
    repo.create_hunt("h9", {}, "d", "t")
    with repo.engine.begin() as connection:
        connection.exec_driver_sql("UPDATE hunt SET lease_until = ? WHERE id = 'h9'",
                                   ((datetime.now(UTC) + timedelta(minutes=5)).replace(tzinfo=None),))
    for force in (False, True):
        with pytest.raises(backup.BackupRefused, match="active lease.*h9"):
            backup.restore_backup(out, target, force=force)
    assert _count(repo.engine, "older.store") == 1
    with repo.engine.begin() as connection:
        connection.exec_driver_sql("UPDATE hunt SET lease_until = NULL WHERE id = 'h9'")
    repo.engine.dispose()
    assert backup.restore_backup(out, target, force=True)["replaced_database"]


def test_a_restore_refuses_a_home_whose_database_cannot_be_read(taken, tmp_path):
    out, _source = taken
    target = tmp_path / "target"
    (target / "db").mkdir(parents=True)
    (target / "db" / "romulus.db").write_bytes(b"this is not a database, " * 200)
    with pytest.raises(backup.BackupRefused, match="could not be read"):
        backup.restore_backup(out, target, force=True)
    assert (target / "db" / "romulus.db").read_bytes().startswith(b"this is not a database")


def test_a_restore_refuses_while_the_homes_web_ui_is_running(taken, tmp_path):
    out, _source = taken
    target = tmp_path / "target"
    target.mkdir()
    (target / backup.WEB_PID_FILE).write_text(f"{os.getpid()}\n", encoding="ascii")
    with pytest.raises(backup.BackupRefused, match=f"web UI.*pid {os.getpid()}"):
        backup.restore_backup(out, target, force=True)
    assert not (target / "db").exists()
    # a pid file left by a web UI that has ended does not block
    ended = subprocess.Popen([sys.executable, "-c", "pass"])
    ended.wait()
    (target / backup.WEB_PID_FILE).write_text(f"{ended.pid}\n", encoding="ascii")
    assert backup.live_web_pid(target) is None
    (target / backup.WEB_PID_FILE).write_text("not a pid\n", encoding="ascii")
    assert backup.live_web_pid(target) is None
    assert backup.live_web_pid(target, alive=lambda pid: True) is None
    assert backup.restore_backup(out, target)["integrity_check"] == "ok"


def test_pid_liveness_never_signals_the_process_it_asks_about():
    assert backup.pid_alive(os.getpid()) is True
    child = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE)
    try:
        assert backup.pid_alive(child.pid) is True
        assert child.poll() is None                  # asked about, and still running
    finally:
        child.communicate(b"")
    assert backup.pid_alive(child.pid) is False and backup.pid_alive(0) is False and backup.pid_alive(-1) is False


def test_a_restore_verifies_every_checksum_before_it_writes(taken, tmp_path):
    out, _source = taken
    report = out / "reports" / "h1" / "1.json"
    report.write_bytes(report.read_bytes()[:-1] + b"!")
    with pytest.raises(backup.BackupRefused, match=r"reports/h1/1\.json \(checksum differs\).*Nothing was restored"):
        backup.restore_backup(out, tmp_path / "new")
    assert not (tmp_path / "new").exists()
    (out / "reports" / "h1" / "1.md").unlink()
    with pytest.raises(backup.BackupRefused, match=r"2 file\(s\).*1\.md \(cannot be read"):
        backup.restore_backup(out, tmp_path / "new")
    assert not (tmp_path / "new").exists()


def test_a_restore_refuses_a_changed_database_copy(taken, tmp_path):
    out, _source = taken
    database = out / "db" / "romulus.db"
    with database.open("r+b") as handle:
        handle.seek(database.stat().st_size // 2)
        handle.write(b"\xff" * 64)
    with pytest.raises(backup.BackupRefused, match=r"db/romulus\.db \(checksum differs\)"):
        backup.restore_backup(out, tmp_path / "new")
    assert not (tmp_path / "new").exists()


@pytest.mark.parametrize("name", ["../outside.txt", "reports/../../outside.txt", "/etc/passwd", "reports//x.json",
                                  "C:/Windows/win.ini", "reports\\..\\..\\outside.txt", "./BUILD", "db/other.db",
                                  "venv/bin/python", "app/src/romulus/cli.py", "web.pid", "reports"])
def test_a_restore_refuses_a_checksum_list_that_names_anything_but_backup_files(taken, tmp_path, name):
    out, _source = taken
    (tmp_path / "outside.txt").write_text("outside the backup\n", encoding="utf-8")
    sums = _sums(out)
    sums[name] = hashlib.sha256(b"outside the backup\n").hexdigest()
    _write_sums(out, sums)
    with pytest.raises(backup.BackupRefused, match="not a file a ROMULUS backup holds"):
        backup.restore_backup(out, tmp_path / "new")
    assert not (tmp_path / "new").exists()


def test_a_restore_refuses_a_listed_file_that_leads_outside_the_backup(taken, tmp_path):
    out, _source = taken
    outside = tmp_path / "outside.txt"
    outside.write_text("outside the backup\n", encoding="utf-8")
    sums = _sums(out)
    try:
        (out / "reports" / "h1" / "link.json").symlink_to(outside)
    except OSError:
        pytest.skip("symbolic links cannot be created here")
    # a listed file that is a link to a file outside
    _write_sums(out, {**sums, "reports/h1/link.json": hashlib.sha256(outside.read_bytes()).hexdigest()})
    with pytest.raises(backup.BackupRefused, match=r"'reports/h1/link\.json', which leads outside the backup"):
        backup.restore_backup(out, tmp_path / "new")
    assert not (tmp_path / "new").exists()
    # a listed file reached through a directory that is a link to one outside
    (out / "reports" / "h1" / "link.json").unlink()
    (out / "site").rename(tmp_path / "moved-site")
    (out / "site").symlink_to(tmp_path / "moved-site", target_is_directory=True)
    _write_sums(out, sums)
    with pytest.raises(backup.BackupRefused, match=r"'site/collection\.yaml', which leads outside the backup"):
        backup.restore_backup(out, tmp_path / "new")
    assert not (tmp_path / "new").exists()


def test_a_restore_refuses_what_is_not_a_finished_backup(taken, tmp_path):
    out, _source = taken
    sums = _sums(out)
    for missing in ("db/romulus.db", "BUILD"):
        _write_sums(out, {name: digest for name, digest in sums.items() if name != missing})
        with pytest.raises(backup.BackupRefused, match=f"does not list {missing}"):
            backup.restore_backup(out, tmp_path / "new")
    (out / backup.SUMS_NAME).write_text("this is not a checksum line\n", encoding="utf-8")
    with pytest.raises(backup.BackupRefused, match="line 1 is not a checksum line"):
        backup.restore_backup(out, tmp_path / "new")
    (out / backup.SUMS_NAME).write_text("", encoding="utf-8")
    with pytest.raises(backup.BackupRefused, match="lists no files"):
        backup.restore_backup(out, tmp_path / "new")
    (out / backup.SUMS_NAME).unlink()
    with pytest.raises(backup.BackupRefused, match="not a finished ROMULUS backup"):
        backup.restore_backup(out, tmp_path / "new")
    with pytest.raises(backup.BackupRefused, match="overlap"):
        backup.restore_backup(out, out)
    assert not (tmp_path / "new").exists()


def test_a_restore_refuses_a_backup_from_a_newer_build_and_notes_an_older_one(taken, tmp_path):
    out, _source = taken
    database = out / "db" / "romulus.db"

    def set_schema(version: str) -> None:
        connection = sqlite3.connect(database)
        connection.execute("PRAGMA journal_mode=DELETE")
        connection.execute("UPDATE alembic_version SET version_num = ?", (version,))
        connection.commit()
        connection.close()
        _write_sums(out, {**_sums(out), "db/romulus.db": backup.hash_file(database)[0]})

    set_schema("9999_from_a_later_build")
    with pytest.raises(backup.BackupRefused, match="made by a newer build"):
        backup.restore_backup(out, tmp_path / "new")
    assert not (tmp_path / "new").exists()
    set_schema("0001")
    done = backup.restore_backup(out, tmp_path / "new")
    assert any("migrates it" in note for note in done["notes"])


def test_a_restore_waits_for_no_one_and_refuses_during_maintenance(taken, tmp_path):
    from romulus.store.db import maintenance_lease
    out, _source = taken
    target = tmp_path / "target"
    (target / "db").mkdir(parents=True)
    lock = make_engine(target / "db" / "romulus.db")
    (target / "db" / "romulus.db").unlink()          # only the lease is held: there is no database yet
    held = threading.Event()
    release = threading.Event()

    def hold():
        with maintenance_lease(lock):
            held.set()
            release.wait(30)

    thread = threading.Thread(target=hold)
    thread.start()
    try:
        assert held.wait(10)
        with pytest.raises(backup.BackupRefused, match="database maintenance"):
            backup.restore_backup(out, target)
        assert not (target / "db" / "romulus.db").exists()
    finally:
        release.set()
        thread.join()
        lock.dispose()
    assert backup.restore_backup(out, target)["integrity_check"] == "ok"


# ---------------------------------------------------------------- the command line

@pytest.mark.parametrize("argv", [["db", "backup"], ["db", "restore", "x"], ["db", "restore", "--home", "h"],
                                  ["db", "backup", "x", "--force"], ["db", "backup", "x", "--home", "h"],
                                  ["db", "restore", "x", "--home", "h", "--with-env"], ["db", "compact", "x"],
                                  ["db", "compact", "--force"]])
def test_db_commands_refuse_arguments_that_do_not_belong_to_them(argv, capsys):
    with pytest.raises(SystemExit) as stopped:
        cli.main(argv)
    assert stopped.value.code == cli.EXIT_USAGE and "db " in capsys.readouterr().err


def test_a_refused_backup_is_a_message_and_exit_1(home, tmp_path, monkeypatch, capsys):
    root, _repo, _password = home
    env = tmp_path / "home.env"
    env.write_text(f"ROMULUS_HOME={root.as_posix()}\n", encoding="utf-8")
    monkeypatch.delenv("ROMULUS_HOME", raising=False)
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / "x").write_text("x", encoding="utf-8")
    assert cli.main(["--env-file", str(env), "db", "backup", str(tmp_path / "out")]) == cli.EXIT_FAIL
    error = capsys.readouterr().err
    assert error.startswith("romulus db backup: ") and "Traceback" not in error


@pytest.mark.skipif(not POSIX, reason="POSIX permission bits")
def test_the_commands_leave_the_process_umask_as_it_was():
    previous = os.umask(0o022)
    try:
        with backup.private_umask():
            inside = os.umask(0o077)
        after = os.umask(0o022)
    finally:
        os.umask(previous)
    assert inside == 0o077 and after == 0o022


# ---------------------------------------------------------------- the store's own file

@pytest.mark.skipif(not POSIX, reason="POSIX permission bits")
def test_a_new_database_and_its_side_files_are_private_to_their_owner(tmp_path):
    previous = os.umask(0o022)
    try:
        repo = open_repo(Settings(home=tmp_path / "home"))
        repo.audit("test", "first.write")
    finally:
        os.umask(previous)
    database = tmp_path / "home" / "db" / "romulus.db"
    assert _mode(database) == 0o600
    for suffix in ("-wal", "-shm"):
        side = database.with_name(database.name + suffix)
        assert not side.exists() or _mode(side) == 0o600
    repo.engine.dispose()


def test_opening_an_existing_database_keeps_its_content(tmp_path):
    repo = open_repo(Settings(home=tmp_path))
    repo.audit("test", "kept")
    repo.engine.dispose()
    again = open_repo(Settings(home=tmp_path))
    assert _count(again.engine, "kept") == 1
    again.engine.dispose()
