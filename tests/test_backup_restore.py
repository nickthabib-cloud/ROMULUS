"""`romulus db backup` and `romulus db restore`: one consistent database snapshot taken while the store is written,
streamed copying and hashing, what a backup holds, the watch on the source's write-ahead log, and every refusal of a
restore (a store in use, a damaged copy, a changed or foreign checksum list)."""
import errno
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
        # a copy that does not hold its snapshot starts again at every commit: it must fail, never run on
        assert len(progress) <= 1000, "the copy does not end"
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
    assert backup.integrity_verdict(copy) == "ok"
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
        while not stop.is_set() and number < 6000:   # bounded, so a copy that kept restarting would still end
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
    assert "full integrity check" in printed.out and "copying the database" in printed.err
    # said before the copy, because a running hunt's writes pile up in the write-ahead log until it ends
    assert "a hunt is running: the store's write-ahead log" in printed.err and "GB free" in printed.err
    assert "write-ahead log was" in printed.out and "when the copy began" in printed.out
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


def _damaged_index(path: Path) -> None:
    """Give the database a table whose index disagrees with it: `quick_check` passes it, `integrity_check` does
    not. (An index is declared over another column after it was built.)"""
    connection = sqlite3.connect(path, isolation_level=None)
    connection.execute("CREATE TABLE damaged(n INTEGER PRIMARY KEY, v TEXT)")
    connection.execute("CREATE INDEX damaged_v ON damaged(v)")
    connection.executemany("INSERT INTO damaged VALUES (?, ?)", [(number, f"v{number}") for number in range(500)])
    connection.execute("PRAGMA writable_schema=ON")
    connection.execute("UPDATE sqlite_schema SET sql = 'CREATE INDEX damaged_v ON damaged(n)' WHERE name = 'damaged_v'")
    connection.close()
    check = sqlite3.connect(path)
    try:
        assert check.execute("PRAGMA quick_check").fetchall() == [("ok",)]
        assert "missing from index" in check.execute("PRAGMA integrity_check(1)").fetchone()[0]
    finally:
        check.close()


def test_a_backup_fails_when_its_copy_would_fail_the_check_restore_runs(tmp_path, monkeypatch, capsys):
    root = tmp_path / "home"
    (root / "db").mkdir(parents=True)
    database = root / "db" / "romulus.db"
    setup = sqlite3.connect(database)
    setup.execute("PRAGMA journal_mode=WAL")
    setup.close()
    _damaged_index(database)
    said = []
    with pytest.raises(backup.BackupRefused, match="NOT BACKED UP.*integrity check.*missing from index") as refused:
        backup.create_backup(root, tmp_path / "out", say=said.append)
    kept = tmp_path / "out" / "db" / ("romulus.db" + backup.FAILED_SUFFIX)
    assert str(kept) in str(refused.value) and "not a backup" in str(refused.value)
    # nothing that could be taken for a backup is left: no checksum list, no database under its real name
    assert _files(tmp_path / "out") == {"db/romulus.db" + backup.FAILED_SUFFIX}
    assert any("full integrity check" in line and "minutes" in line for line in said)
    with pytest.raises(backup.BackupRefused, match="not a finished ROMULUS backup"):
        backup.restore_backup(tmp_path / "out", tmp_path / "new")
    env = tmp_path / "home.env"
    env.write_text(f"ROMULUS_HOME={root.as_posix()}\n", encoding="utf-8")
    monkeypatch.delenv("ROMULUS_HOME", raising=False)
    assert cli.main(["--env-file", str(env), "db", "backup", str(tmp_path / "out2")]) == cli.EXIT_FAIL
    assert "romulus db backup: NOT BACKED UP" in capsys.readouterr().err


def test_a_restore_refuses_a_copy_that_fails_the_integrity_check(taken, tmp_path):
    out, _source = taken
    database = out / "db" / "romulus.db"
    setup = sqlite3.connect(database)
    setup.execute("PRAGMA journal_mode=DELETE")
    setup.close()
    _damaged_index(database)                          # damaged after the backup was taken, checksum list updated
    _write_sums(out, {**_sums(out), "db/romulus.db": backup.hash_file(database)[0]})
    backup.verify_backup(out)                         # the checksums agree: only the integrity check can refuse it
    target = tmp_path / "target"
    repo = _existing_home(target)
    repo.engine.dispose()
    for home, force in ((tmp_path / "new", False), (target, True)):
        with pytest.raises(backup.BackupRefused, match="failed its integrity check.*missing from index.*nothing in"):
            backup.restore_backup(out, home, force=force)
    assert _files(tmp_path / "new") <= {"db/romulus.db.maintenance.lock"}
    engine = make_engine(target / "db" / "romulus.db")
    try:
        assert _count(engine, "older.store") == 1     # the home's own database is still the one in place
    finally:
        engine.dispose()
    assert not (target / "db" / ("romulus.db" + backup.PARTIAL_SUFFIX)).exists()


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
    with pytest.raises(backup.BackupRefused, match=r"back this home up first.*--force"):
        backup.restore_backup(out, target)
    assert database.read_bytes() == kept
    assert cli.main(["db", "restore", str(out), "--home", str(target)]) == cli.EXIT_FAIL
    assert "romulus db restore:" in capsys.readouterr().err and database.read_bytes() == kept

    # a write-ahead log of the replaced database must not survive beside the new one
    for suffix in ("-wal", "-shm"):
        database.with_name(database.name + suffix).write_bytes(b"left by the old database" * 100)
    (target / "reports" / "old-hunt").mkdir(parents=True)
    (target / "reports" / "old-hunt" / "1.json").write_text("{}", encoding="utf-8")
    done = backup.restore_backup(out, target, force=True)
    assert done["replaced_database"] and done["integrity_check"] == "ok"
    # what the replaced store left behind is not removed, and restore says so
    assert (target / "reports" / "old-hunt" / "1.json").exists()
    assert any("left where they are" in note and "stage directory" in note for note in done["notes"])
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
    with pytest.raises(backup.BackupRefused, match=f"web UI.*pid {os.getpid()}.*remove .*web.pid"):
        backup.restore_backup(out, target, force=True)
    assert not (target / "db").exists()
    # anything but one process id names no process, and never raises
    for content in ("99999999999999999999", "4294967297", "2147483648", "-5", "0", " 12 34", "", "1e3", "\x00",
                    "0x10", "\u0661\u0662"):
        (target / backup.WEB_PID_FILE).write_bytes(content.encode("utf-8"))
        assert backup.live_web_pid(target, alive=lambda pid: True) is None, content
        assert backup.live_web_pid(target) is None, content
    assert backup.pid_alive(2**63) is False and backup.pid_alive(2**31) is False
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
                                  "venv/bin/python", "app/src/romulus/cli.py", "web.pid", "reports",
                                  "reports/a\x00b", "reports/h1/\x01.json", "site/\x7f", "reports/h1/x\ty"])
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
    (out / backup.SUMS_NAME).write_bytes(b"this is not a checksum line\n")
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


# ---------------------------------------------------------------- a store another process has open

HOLDER = ("import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.execute('PRAGMA journal_mode=WAL'); "
          "c.execute('SELECT count(*) FROM sqlite_schema').fetchone(); print('idle', flush=True); sys.stdin.read()")


class _Holder:
    """Another process with an idle connection to a database: no pid file, no lease, no transaction."""

    def __init__(self, database: Path):
        self.process = subprocess.Popen([sys.executable, "-c", HOLDER, str(database)], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, text=True)
        assert self.process.stdout.readline().strip() == "idle"

    def end(self) -> None:
        if self.process.poll() is None:
            self.process.communicate("", timeout=30)


def test_a_restore_refuses_while_another_process_has_the_database_open(taken, tmp_path, monkeypatch):
    out, _source = taken
    target = tmp_path / "target"
    repo = _existing_home(target)
    repo.engine.dispose()
    database = target / "db" / "romulus.db"
    assert backup.open_elsewhere(database) is None
    verified = []
    verify = backup.verify_backup
    monkeypatch.setattr(backup, "verify_backup", lambda directory, say=None: verified.append(directory) or verify(directory))
    holder = _Holder(database)
    try:
        assert backup.open_elsewhere(database)
        with pytest.raises(backup.BackupRefused, match="another process has .*romulus.db open.*service manager"):
            backup.restore_backup(out, target, force=True)
        # refused at the first look, before the long verification of the backup was begun
        assert verified == []
        assert not database.with_name(database.name + backup.PARTIAL_SUFFIX).exists()
    finally:
        holder.end()
    engine = make_engine(database)
    try:
        assert _count(engine, "older.store") == 1 and _count(engine, "pair.first") == 0      # nothing was replaced
    finally:
        engine.dispose()
    assert backup.restore_backup(out, target, force=True)["replaced_database"]


def test_a_restore_looks_again_for_another_process_at_the_moment_it_replaces(taken, tmp_path, monkeypatch):
    out, _source = taken
    target = tmp_path / "target"
    repo = _existing_home(target)
    repo.engine.dispose()
    database = target / "db" / "romulus.db"
    holders = []
    verify = backup.verify_backup

    def opened_during_verification(directory, say=None):
        holders.append(_Holder(database))            # the first look has passed: the store is opened only now
        return verify(directory)

    monkeypatch.setattr(backup, "verify_backup", opened_during_verification)
    try:
        with pytest.raises(backup.BackupRefused, match="another process has .*open.*nothing in .* was replaced"):
            backup.restore_backup(out, target, force=True)
        assert len(holders) == 1
        assert not database.with_name(database.name + backup.PARTIAL_SUFFIX).exists()
    finally:
        for holder in holders:
            holder.end()
    monkeypatch.setattr(backup, "verify_backup", verify)
    engine = make_engine(database)
    try:
        assert _count(engine, "older.store") == 1 and _count(engine, "pair.first") == 0
    finally:
        engine.dispose()
    assert backup.restore_backup(out, target, force=True)["replaced_database"]


def test_a_restore_asks_about_the_web_ui_and_leases_again_before_it_replaces(taken, tmp_path, monkeypatch):
    out, _source = taken
    target = tmp_path / "target"
    repo = _existing_home(target)
    repo.engine.dispose()
    verify = backup.verify_backup

    def web_ui_started_during_verification(directory, say=None):
        (target / backup.WEB_PID_FILE).write_text(f"{os.getpid()}\n", encoding="ascii")
        return verify(directory)

    monkeypatch.setattr(backup, "verify_backup", web_ui_started_during_verification)
    with pytest.raises(backup.BackupRefused,
                       match=f"web UI.*pid {os.getpid()}.*remove that file.*nothing in .* was replaced"):
        backup.restore_backup(out, target, force=True)
    (target / backup.WEB_PID_FILE).unlink()

    def hunt_started_during_verification(directory, say=None):
        started = open_repo(Settings(home=target))
        started.create_hunt("h7", {}, "d", "t")
        with started.engine.begin() as connection:
            connection.exec_driver_sql("UPDATE hunt SET lease_until = ? WHERE id = 'h7'",
                                       ((datetime.now(UTC) + timedelta(minutes=5)).replace(tzinfo=None),))
        started.engine.dispose()
        return verify(directory)

    monkeypatch.setattr(backup, "verify_backup", hunt_started_during_verification)
    with pytest.raises(backup.BackupRefused, match="active lease.*h7.*nothing in .* was replaced"):
        backup.restore_backup(out, target, force=True)
    engine = make_engine(target / "db" / "romulus.db")
    try:
        assert _count(engine, "older.store") == 1
    finally:
        engine.dispose()


def test_a_database_that_cannot_be_copied_in_is_a_refusal_that_replaces_nothing(taken, tmp_path, monkeypatch, capsys):
    out, _source = taken
    target = tmp_path / "target"
    repo = _existing_home(target)
    repo.engine.dispose()
    copy = backup.copy_file

    def no_room(source, destination, chunk_bytes=backup.CHUNK_BYTES):
        if destination.name.startswith("romulus.db"):
            Path(destination).write_bytes(b"partial")
            raise backup.TargetWriteError(errno.ENOSPC, "No space left on device", str(destination))
        return copy(source, destination, chunk_bytes)

    monkeypatch.setattr(backup, "copy_file", no_room)
    assert cli.main(["db", "restore", str(out), "--home", str(target), "--force"]) == cli.EXIT_FAIL
    error = capsys.readouterr().err
    assert "could not be copied into" in error and "No space left" in error and "Traceback" not in error
    assert not (target / "db" / ("romulus.db" + backup.PARTIAL_SUFFIX)).exists()
    monkeypatch.setattr(backup, "copy_file", copy)
    engine = make_engine(target / "db" / "romulus.db")
    try:
        assert _count(engine, "older.store") == 1
    finally:
        engine.dispose()


# ---------------------------------------------------------------- the source's write-ahead log

def _writes_between_steps(monkeypatch, engine, limit=2000):
    """Make every step of the database copy be followed by a commit to the source, as a busy hunt would."""
    snapshot = backup.snapshot_database
    commits = []

    def with_a_writer(source, target, *, step_pages, progress=None):
        def step(done, total, page_size):
            assert len(commits) < limit, "the copy does not end"
            _pair(engine, 100_000 + len(commits))
            commits.append(done)
            if progress is not None:
                progress(done, total, page_size)
        return snapshot(source, target, step_pages=step_pages, progress=step)

    monkeypatch.setattr(backup, "snapshot_database", with_a_writer)
    return commits


def _low_source_volume(monkeypatch, root, free=0):
    """The volume of the home's database reports `free` bytes free; every other volume its real figure."""
    real = backup._free_bytes
    monkeypatch.setattr(backup, "_free_bytes",
                        lambda path: free if Path(path) == (root / "db").resolve() else real(path))
    monkeypatch.setattr(backup, "SOURCE_HEADROOM", 0)
    monkeypatch.setattr(backup, "_same_volume", lambda first, second: False)     # the target is another volume


def test_a_backup_stops_itself_when_the_write_ahead_log_grows_on_a_volume_at_its_reserve(home, tmp_path, monkeypatch):
    root, repo, _password = home
    with repo.engine.connect() as connection:
        connection.exec_driver_sql("PRAGMA wal_checkpoint(TRUNCATE)")
    commits = _writes_between_steps(monkeypatch, repo.engine)
    _low_source_volume(monkeypatch, root)
    before = _count(repo.engine, "pair.first")
    with pytest.raises(backup.BackupRefused, match="write-ahead log grew from .* MB to .* MB.*cut back") as stopped:
        backup.create_backup(root, tmp_path / "out", step_pages=2, source_reserve=1024 * 1024,
                             wal_allowance=64 * 1024)
    assert "0.0 GB free" in str(stopped.value)
    assert 0 < len(commits) < 200                    # stopped soon after the log outgrew its allowance
    assert not (tmp_path / "out").exists()           # what the stopped backup wrote is gone
    # the source is as usable as before: the copy's snapshot is released (a checkpoint runs to the end, the log is
    # emptied), writes go on, and nothing is damaged
    with repo.engine.connect() as connection:
        busy, _log, _checkpointed = connection.exec_driver_sql("PRAGMA wal_checkpoint(TRUNCATE)").one()
    assert busy == 0 and (root / "db" / "romulus.db-wal").stat().st_size == 0
    _pair(repo.engine, 999_999)
    assert _count(repo.engine, "pair.first") == before + len(commits) + 1
    assert integrity_check(repo.engine) == "ok"

    # an empty directory the operator made is emptied again, not removed
    (tmp_path / "made").mkdir()
    with pytest.raises(backup.BackupRefused, match="write-ahead log grew"):
        backup.create_backup(root, tmp_path / "made", step_pages=2, source_reserve=1024 * 1024,
                             wal_allowance=64 * 1024)
    assert (tmp_path / "made").is_dir() and not any((tmp_path / "made").iterdir())


def test_a_low_volume_does_not_stop_a_backup_that_adds_nothing_to_it(home, tmp_path, monkeypatch):
    root, repo, _password = home
    _low_source_volume(monkeypatch, root)
    # no writer: the log does not grow, so a store on a full volume can still be backed up to another one
    done = backup.create_backup(root, tmp_path / "idle", step_pages=2, source_reserve=1024 * 1024,
                                wal_allowance=64 * 1024)
    assert done["source_wal_bytes"]["peak"] - done["source_wal_bytes"]["start"] <= 64 * 1024
    # a writer, but growth within the allowance (the log's own usual size) is not the backup's doing
    commits = _writes_between_steps(monkeypatch, repo.engine)
    done = backup.create_backup(root, tmp_path / "busy", step_pages=2, source_reserve=1024 * 1024)
    assert commits and done["source_wal_bytes"]["peak"] > done["source_wal_bytes"]["start"]
    build = (tmp_path / "busy" / "BUILD").read_text(encoding="utf-8")
    for key in ("source_wal_bytes_start", "source_wal_bytes_peak", "source_wal_bytes_end"):
        assert f"{key}: " in build
    assert f"source_wal_bytes_peak: {done['source_wal_bytes']['peak']}" in build


def test_room_on_the_source_volume_does_not_stop_a_backup_under_a_writer(home, tmp_path, monkeypatch):
    root, repo, _password = home
    commits = _writes_between_steps(monkeypatch, repo.engine)
    real = backup._free_bytes
    monkeypatch.setattr(backup, "_free_bytes",
                        lambda path: 2**50 if Path(path) == (root / "db").resolve() else real(path))
    done = backup.create_backup(root, tmp_path / "out", step_pages=2, source_reserve=2**30, wal_allowance=1024)
    assert len(commits) >= 50 and done["source_wal_bytes"]["peak"] - done["source_wal_bytes"]["start"] > 1024


def test_a_backup_onto_the_stores_own_volume_must_leave_the_reserve_free(home, tmp_path):
    root, _repo, _password = home
    with pytest.raises(backup.BackupRefused, match="on the volume of the store itself.*another volume"):
        backup.create_backup(root, tmp_path / "out", source_reserve=2**60)
    assert not (tmp_path / "out").exists()
    assert backup.create_backup(root, tmp_path / "out", source_reserve=1)["files"] == 5


# ---------------------------------------------------------------- what is written, and what is left out

def test_a_target_that_cannot_be_written_stops_the_backup(home, tmp_path, monkeypatch, capsys):
    root, _repo, _password = home
    copy = backup.copy_file

    def target_full(source, destination, chunk_bytes=backup.CHUNK_BYTES):
        if source.name == "1.md":
            raise backup.TargetWriteError(errno.ENOSPC, "No space left on device", str(destination))
        return copy(source, destination, chunk_bytes)

    monkeypatch.setattr(backup, "copy_file", target_full)
    with pytest.raises(backup.BackupRefused, match=r"1\.md could not be written \(No space left on device\).*removed"):
        backup.create_backup(root, tmp_path / "out")
    assert not (tmp_path / "out").exists()
    env = tmp_path / "home.env"
    env.write_text(f"ROMULUS_HOME={root.as_posix()}\n", encoding="utf-8")
    monkeypatch.delenv("ROMULUS_HOME", raising=False)
    assert cli.main(["--env-file", str(env), "db", "backup", str(tmp_path / "out")]) == cli.EXIT_FAIL
    assert "could not be written" in capsys.readouterr().err and not (tmp_path / "out").exists()


def test_a_source_file_that_cannot_be_read_is_named_by_the_backup_and_by_the_restore(home, tmp_path, monkeypatch):
    root, _repo, _password = home
    copy = backup.copy_file

    def unreadable(source, destination, chunk_bytes=backup.CHUNK_BYTES):
        if source.name == "1.md":
            raise OSError(errno.EIO, "Input/output error", str(source))
        return copy(source, destination, chunk_bytes)

    monkeypatch.setattr(backup, "copy_file", unreadable)
    done = backup.create_backup(root, tmp_path / "out")
    monkeypatch.setattr(backup, "copy_file", copy)
    assert done["not_copied"] == 1 and done["files"] == 4
    assert any("1.md" in note and "cannot be read: Input/output error" in note for note in done["notes"])
    build = (tmp_path / "out" / "BUILD").read_text(encoding="utf-8")
    assert "files_not_copied: 1\n" in build and "not_copied: " in build and "1.md (cannot be read" in build
    assert not (tmp_path / "out" / "reports" / "h1" / "1.md").exists()
    restored = backup.restore_backup(tmp_path / "out", tmp_path / "new")
    assert any("taken without 1 file(s)" in note and "1.md (cannot be read" in note for note in restored["notes"])


class _ShortWrites:
    """A file that takes at most a third of what it is given in one call, as a pipe or a full disk may."""

    def __init__(self, raw):
        self.raw = raw

    def write(self, data):
        return self.raw.write(bytes(data[:max(1, len(data) // 3)]))

    def fileno(self):
        return self.raw.fileno()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.raw.close()


def test_a_short_write_never_leaves_a_shorter_copy_under_the_sources_checksum(tmp_path, monkeypatch):
    source = tmp_path / "source.bin"
    source.write_bytes(os.urandom(300_000))
    fdopen = os.fdopen
    monkeypatch.setattr(backup.os, "fdopen", lambda descriptor, *args, **kw: _ShortWrites(fdopen(descriptor, *args, **kw)))
    digest, size = backup.copy_file(source, tmp_path / "copy.bin", chunk_bytes=65536)
    monkeypatch.undo()
    assert (tmp_path / "copy.bin").read_bytes() == source.read_bytes()
    assert (digest, size) == (hashlib.sha256(source.read_bytes()).hexdigest(), 300_000)


def test_a_write_failure_and_a_read_failure_are_told_apart(tmp_path):
    source = tmp_path / "source.bin"
    source.write_bytes(b"x" * 10)
    with pytest.raises(backup.TargetWriteError):
        backup.copy_file(source, tmp_path / "no-such-directory" / "copy.bin")
    with pytest.raises(OSError) as missing:
        backup.copy_file(tmp_path / "absent.bin", tmp_path / "copy.bin")
    assert not isinstance(missing.value, backup.TargetWriteError)


def test_files_the_report_writer_has_not_finished_are_left_out(home, tmp_path):
    root, _repo, _password = home
    reports = root / "reports" / "h1"
    for name in (".report-k3j2.tmp", ".fleet-9x.tmp", ".visibility-ab.tmp"):
        (reports / name).write_bytes(b"half a file")
    (reports / "notes.tmp").write_bytes(b"an operator's own file")
    done = backup.create_backup(root, tmp_path / "out")
    copied = _files(tmp_path / "out" / "reports")
    assert copied == {"h1/1.json", "h1/1.md", "h1/notes.tmp"}
    assert done["in_flight_left_out"] == 3 and done["not_copied"] == 0
    assert any("3 report file(s) were still being written" in note for note in done["notes"])
    assert "files_in_flight_left_out: 3" in (tmp_path / "out" / "BUILD").read_text(encoding="utf-8")
    restored = backup.restore_backup(tmp_path / "out", tmp_path / "new")
    assert any("3 report file(s) were still being written" in note for note in restored["notes"])


@pytest.mark.skipif(not POSIX, reason="POSIX permission bits")
def test_an_empty_target_directory_that_exists_is_made_private(home, tmp_path):
    root, _repo, _password = home
    target = tmp_path / "out"
    target.mkdir()
    os.chmod(target, 0o755)
    backup.create_backup(root, target)
    assert _mode(target) == 0o700


def test_a_checksum_list_that_is_not_text_of_lines_is_refused_with_a_message(taken, tmp_path):
    out, _source = taken
    listing = out / backup.SUMS_NAME
    original = listing.read_bytes()
    for content, message in ((original.replace(b"\n", b"\r\n"), "carriage return"),
                             (original + b"\xff\xfe not text\n", "not UTF-8 text"),
                             (original + b"0" * 64 + b"  reports/" + b"a" * 9000 + b"\n", "longer than a checksum line"),
                             (original + b"0" * 64 + b"  reports/a\x00b\n", "not a file a ROMULUS backup holds")):
        listing.write_bytes(content)
        with pytest.raises(backup.BackupRefused, match=message):
            backup.restore_backup(out, tmp_path / "new")
        assert not (tmp_path / "new").exists()
    listing.write_bytes(original)
    assert backup.restore_backup(out, tmp_path / "new")["integrity_check"] == "ok"


def test_side_files_left_in_a_home_without_a_database_are_not_read_against_the_restored_one(taken, tmp_path):
    out, _source = taken
    target = tmp_path / "target"
    (target / "db").mkdir(parents=True)
    database = target / "db" / "romulus.db"
    for suffix in ("-wal", "-shm"):
        database.with_name(database.name + suffix).write_bytes(b"left by a database that is gone" * 100)
    done = backup.restore_backup(out, target)
    assert not done["replaced_database"]
    assert not database.with_name(database.name + "-wal").exists()
    assert not database.with_name(database.name + "-shm").exists()
    engine = make_engine(database)
    try:
        assert integrity_check(engine) == "ok" and _count(engine, "pair.first") == 150
    finally:
        engine.dispose()


def test_a_copy_onto_the_stores_own_volume_stops_when_that_volume_reaches_the_reserve(home, tmp_path, monkeypatch):
    root, repo, _password = home
    # no writer at all: the write-ahead log does not grow, the copy itself is what takes the room
    looked = []
    real = backup._free_bytes
    source = (root / "db").resolve()

    def falling(path):
        if Path(path) != source:
            return real(path)
        looked.append(path)
        return 10 * MIB - 256 * 1024 * len(looked)      # each look finds less: under 8 MiB after eight steps

    monkeypatch.setattr(backup, "_free_bytes", falling)
    monkeypatch.setattr(backup, "SOURCE_HEADROOM", 0)
    assert backup._same_volume(tmp_path / "out", source)
    with pytest.raises(backup.BackupRefused, match="volume has 0.0 GB free.*copy itself had written .* MB") as stopped:
        backup.create_backup(root, tmp_path / "out", step_pages=2, source_reserve=8 * MIB, wal_allowance=1024)
    assert "grew from" in str(stopped.value)
    assert 8 <= len(looked) <= 12                     # free space is read at every step, and the copy stops at once
    assert not (tmp_path / "out").exists()
    _pair(repo.engine, 999_998)                       # the store is as usable as before
    # with room above the reserve the same backup finishes, having looked at every step
    looked.clear()
    monkeypatch.setattr(backup, "_free_bytes", lambda path: (looked.append(path), 2**50)[1]
                        if Path(path) == source else real(path))
    done = backup.create_backup(root, tmp_path / "out", step_pages=2, source_reserve=8 * MIB, wal_allowance=1024)
    assert len(looked) >= done["database"]["steps"] >= 50


def test_the_integrity_check_says_how_long_it_has_run_and_uses_a_cache_sized_to_the_database(tmp_path, monkeypatch):
    statements = []

    class Slow:
        def execute(self, statement):
            statements.append(statement)
            if "integrity_check" in statement:
                threading.Event().wait(0.4)
                return [("ok",)]
            return []

        def close(self):
            statements.append("closed")

    database = tmp_path / "x.db"
    database.write_bytes(b"\0" * (5 * MIB))
    monkeypatch.setattr(backup, "_immutable", lambda path: Slow())
    monkeypatch.setattr(backup, "CHECK_SECONDS", 0.05)
    said = []
    assert backup.integrity_verdict(database, said.append) == "ok"
    assert len(said) >= 2 and all(line.startswith("still checking (") for line in said)
    assert statements == [f"PRAGMA cache_size=-{5 * 1024}", f"PRAGMA integrity_check({backup.NAMED})", "closed"]
    count = len(said)
    threading.Event().wait(0.2)
    assert len(said) == count                         # the clock stopped with the check
    monkeypatch.setattr(backup, "CHECK_CACHE_BYTES", 3 * MIB)
    statements.clear()
    backup.integrity_verdict(database)
    assert statements[0] == f"PRAGMA cache_size=-{3 * 1024}"
    (tmp_path / "small.db").write_bytes(b"\0" * 4096)
    statements.clear()
    backup.integrity_verdict(tmp_path / "small.db")
    assert statements[0] == "PRAGMA cache_size=-2048"


def test_a_write_that_makes_no_progress_is_an_error_not_a_loop(tmp_path, monkeypatch):
    class Stuck(_ShortWrites):
        def write(self, data):
            return 0

    source = tmp_path / "source.bin"
    source.write_bytes(b"x" * 100)
    fdopen = os.fdopen
    monkeypatch.setattr(backup.os, "fdopen", lambda descriptor, *args, **kw: Stuck(fdopen(descriptor, *args, **kw)))
    with pytest.raises(backup.TargetWriteError, match="no progress"):
        backup.copy_file(source, tmp_path / "copy.bin")
