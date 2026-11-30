"""File deletions roll up by behavior and name class, not by each generated file name or hash."""
import json

import pytest

from romulus.detect.windows_file_events import WritableExecutableDeletion, name_class
from tests.test_windows_b_round3 import fold, native

_POWERSHELL = r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
_EXPLORER = r'C:\Windows\explorer.exe'
_CMD = r'C:\Windows\System32\cmd.exe'
_TEMP = r'C:\Users\alice\AppData\Local\Temp'
_STARTUP = r'C:\Users\alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'


def _random_83(i):
    alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789'
    digits = [alphabet[(i * 7 + k * 13) % 36] for k in range(11)]
    return ''.join(digits[:8]) + '.' + ''.join(digits[8:])


def _policy_test(i, host):
    # PowerShell writes and deletes a uniquely named policy-test script on every start.
    return native(23, {'Image': _POWERSHELL, 'Hashes': f'SHA256={i:064x}',
                       'TargetFilename': fr'{_TEMP}\__PSScriptPolicyTest_{_random_83(i)}.ps1'}, host)


def _own(matches, event):
    return [m for m in matches if not m.group_key and m.events[0].id == event.id]


@pytest.mark.parametrize('name,expected', [
    ('__PSScriptPolicyTest_lfx0wb3i.ldq.ps1', '__psscriptpolicytest_<random>.ps1'),
    ('setup_{0b4f6b1e-3c2d-4e5f-8a9b-1c2d3e4f5a6b}.exe', 'setup_<guid>.exe'),
    ('tmp7f3a9c21.dll', 'tmp<hex>.dll'),
    ('install_20250107.msi', 'install_<n>.msi'),
    ('evil.ps1', 'evil.ps1'),
    ('document.pdf.exe', 'document.pdf.exe'),
    ('Decade.ps1', 'decade.ps1'),
])
def test_name_class_collapses_generated_tokens_only(name, expected):
    assert name_class(fr'{_TEMP}\{name}') == expected


@pytest.mark.parametrize('count', [50, 2000])
def test_generated_names_of_one_class_do_not_make_one_finding_each(count):
    matches, _ = fold(WritableExecutableDeletion(), [_policy_test(i, 'ws01') for i in range(count)])
    assert len(matches) <= 2
    assert any(f'{count} Windows event record(s)' in match.claim for match in matches)


def test_same_writer_and_folder_deleting_a_differently_named_script_keeps_its_own_finding():
    noise = [_policy_test(i, f'ws{i % 3}') for i in range(300)]
    evil = native(23, {'Image': _POWERSHELL, 'Hashes': 'SHA256=' + 'e' * 64,
                       'TargetFilename': fr'{_TEMP}\evil.ps1'}, 'ws1')
    matches, staged = fold(WritableExecutableDeletion(), [*noise, evil])
    [own] = _own(matches, evil)
    assert 'evil.ps1' in own.claim and 'ws1' in own.claim
    assert {'file.path', 'file.hashes'} <= {item.field for item in own.predicate}
    assert {m.events[0].host for m in matches if not m.group_key} >= {'ws0', 'ws1', 'ws2'}
    assert len(matches) <= 8


def test_a_different_deleting_program_keeps_its_own_finding():
    noise = [_policy_test(i, 'ws01') for i in range(300)]
    payload = native(23, {'Image': _CMD, 'Hashes': 'SHA256=' + 'b' * 64, 'IsExecutable': 'true',
                          'TargetFilename': fr'{_TEMP}\stage2.exe'}, 'ws01')
    matches, _ = fold(WritableExecutableDeletion(), [*noise, payload])
    [own] = _own(matches, payload)
    assert 'stage2.exe' in own.claim


def test_each_startup_entry_deletion_keeps_its_own_finding():
    entries = [native(23, {'Image': _EXPLORER, 'TargetFilename': fr'{_STARTUP}\app{i}.lnk'}, 'ws1') for i in range(10)]
    evil = native(23, {'Image': _EXPLORER, 'TargetFilename': fr'{_STARTUP}\evil.lnk'}, 'ws1')
    matches, _ = fold(WritableExecutableDeletion(), [*entries, evil])
    [own] = _own(matches, evil)
    assert 'evil.lnk' in own.claim
    assert len([m for m in matches if not m.group_key]) == 11


def test_exact_path_and_hash_stay_in_the_predicate_while_the_class_drops_them():
    event = _policy_test(7, 'ws01')
    [hit] = WritableExecutableDeletion().judge(event)
    shape = json.loads(hit.content)
    assert '__psscriptpolicytest_<random>.ps1' in shape and not any('SHA256' in str(item) for item in shape)
    assert {'file.path', 'file.hashes'} <= {item.field for item in hit.predicate}


def test_chunked_id_reads_return_every_row_and_the_hunt_citation_override(tmp_path):
    # The baseline writer reads every cited record of a hunt at once; a large hunt cites far more
    # records than SQLite accepts as bound variables in one IN list.
    from datetime import UTC, datetime

    from sqlalchemy import insert

    from romulus.store import schema as t
    from romulus.store.db import make_engine, migrate
    from romulus.store.repo import ID_CHUNK, Repo
    repo = Repo(make_engine(tmp_path / "ids.sqlite"))
    migrate(repo.engine)
    repo.create_hunt("h1", {"window": {"start": "2026-01-02T00:00:00+00:00", "end": "2026-01-03T00:00:00+00:00"},
                            "targets": ["host-index"]}, "d", "test")
    count = ID_CHUNK * 3 + 7
    template = _policy_test(1, 'ws01').model_dump(mode="json")
    ts = datetime(2026, 1, 2, 3, tzinfo=UTC)
    rows = [{"id": f"ev{i:05d}", "hunt_id": "h1", "family": "file_change", "ts": ts, "host": "ws01",
             "event": {**template, "id": f"ev{i:05d}"}, "raw_ids": [f"raw{i:05d}"], "normalizer": "test@1"}
            for i in range(count)]
    with repo.engine.begin() as c:
        c.execute(insert(t.typed_event), rows)
        c.execute(insert(t.event_citation), [{"hunt_id": "h1", "event_id": "ev00600",
                                              "event": {**template, "id": "ev00600"}, "raw_ids": ["cited"]}])
    ids = [row["id"] for row in rows] + [f"missing{i}" for i in range(40_000)]
    cited = repo.citation_events("h1", ids)
    assert len(cited) == count
    assert next(row for row in cited if row["id"] == "ev00600")["raw_ids"] == ["cited"]
    assert len(repo.events_by_ids(ids)) == count
    repo.engine.dispose()
