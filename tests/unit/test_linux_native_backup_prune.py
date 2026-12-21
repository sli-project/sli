"""Portable retention regressions: real files/hashes, no host or database access."""
import json
import sys
from contextlib import nullcontext
from datetime import datetime, timezone
from errno import ENOSPC
from pathlib import Path
from types import SimpleNamespace

import pytest

from deploy.linux import backup, native_backup as native, native_backup_settings, native_host, native_runtime


def write_set(root, stamp):
    path = root / stamp
    data = path / 'data' / stamp
    data.mkdir(parents=True)
    (data / 'payload').write_bytes(b'synthetic')
    backup.write_json(data / 'manifest.json', {
        'status': 'success', 'components': {name: {} for name in backup.COMPONENTS},
        'content_checksums': backup.content_inventory(data),
    })
    backup.write_json(path / 'manifest.json', {
        'schema_version': 1, 'status': 'backup_created', 'backup_id': stamp,
        'data_path': 'data/' + stamp, 'content_checksums': backup.content_inventory(path),
    })
    return path


def test_copy_limit_keeps_newest_and_last_verified(tmp_path, monkeypatch):
    oldest = write_set(tmp_path, '20261025T000000.000000Z')
    verified = write_set(tmp_path, '20261026T000000.000000Z')
    previous = write_set(tmp_path, '20261027T000000.000000Z')
    latest = write_set(tmp_path, '20261027T050000.000000Z')
    backup.write_json(tmp_path / 'restore-verified.json', {'backup_id': verified.name})
    monkeypatch.setattr(native, 'verify', lambda path: None)
    assert native.prune(latest, copies=2) == []
    assert latest.is_dir() and verified.is_dir()
    assert not oldest.exists() and not previous.exists()


@pytest.mark.parametrize('copies', [3, 4])
def test_copy_limit_rechecks_integrity_and_protects_last_verified(tmp_path, copies):
    protected, oldest, previous, damaged, newer = [
        write_set(tmp_path, f'20261027T0{hour}0000.000000Z') for hour in range(1, 6)]
    backup.write_json(tmp_path / 'restore-verified.json', {'backup_id': protected.name})
    native.prune(newer, copies=5)
    # All three copies passed their previous check before their payload changed.
    for path in (protected, damaged, newer):
        result = json.loads((tmp_path / f'.{path.name}.integrity.json').read_text())
        assert result['status'] == 'passed'
        (path / 'data' / path.name / 'payload').write_bytes(b'synthetic-corruption')
    latest_good = write_set(tmp_path, '20261027T060000.000000Z')

    warnings = native.prune(latest_good, copies=copies)

    assert all(path.is_dir() for path in (oldest, previous, latest_good, protected))
    assert damaged.exists() == newer.exists() == (copies == 4)
    assert {warning['backup_id'] for warning in warnings} == (
        {protected.name} if copies == 3 else {protected.name, damaged.name, newer.name})
    result = json.loads((tmp_path / f'.{protected.name}.integrity.json').read_text())
    assert result['backup_id'] == protected.name and result['status'] == 'failed'


@pytest.fixture
def capture_host(tmp_path, monkeypatch):
    root, data = tmp_path / 'backups', tmp_path / 'data'
    root.mkdir()
    data.mkdir()
    monkeypatch.setattr(native, 'ROOT', root)
    monkeypatch.setattr(native, 'DATA', data)
    monkeypatch.setattr(native, 'settings', lambda: {})
    monkeypatch.setattr(native, 'ensure_directory', lambda path, mode, **kw:
                        path.mkdir(parents=True, exist_ok=kw.get('exist_ok', True)))
    monkeypatch.setattr(backup, 'backup_lock', lambda root: nullcontext())
    monkeypatch.setattr(native_backup_settings, 'capture_activity', nullcontext)
    monkeypatch.setattr(backup, 'capture_admission', lambda root, *, regular: None)
    monkeypatch.setattr(native_backup_settings, 'read_policy',
                        lambda: {'enabled': True, 'identity': {'uuid': 'test-volume'}})
    monkeypatch.setattr(native_backup_settings, 'selected_storage',
                        lambda state, *, create: nullcontext((root, lambda: None)))
    monkeypatch.setattr(backup, 'utc_now', lambda: datetime(2026, 10, 31, tzinfo=timezone.utc))
    monkeypatch.setattr(native_host, 'administrative_lock', lambda **kw: nullcontext())
    monkeypatch.setattr(native_host, 'Host', lambda: SimpleNamespace(
        receipt=lambda: None, require_backup_mount=lambda: None, backup_machine_id=lambda: 'synthetic-machine',
        backup_trusted=lambda path: None))
    monkeypatch.setattr(native_runtime, 'no_transaction', lambda: None)
    release = tmp_path / 'release'
    monkeypatch.setattr(native_runtime, 'release', lambda: (release, {}, 'synthetic-digest'))
    monkeypatch.setattr(native_runtime, 'document', lambda path: {
        'release': str(release), 'manifest_sha256': 'synthetic-digest'})

    def capture(data_root, retention, *, components, writers_fenced):
        assert writers_fenced is False
        source = write_set(data_root.parent / 'fake', '20261031T000000.000000Z')
        target = data_root / source.name
        (source / 'data' / source.name).rename(target)
        native.shutil.rmtree(source.parent)
        return target

    def list_archive(argv, **kwargs):
        # The synthetic capture has no PostgreSQL dump. Keep the real listing check.
        assert argv[:3] == ['pg_restore', '--list', '--format=directory']
        archive = Path(argv[3])
        assert archive.name == 'postgres'
        assert (archive.parent / 'payload').read_bytes() == b'synthetic'
        assert kwargs['stdout'] == kwargs['stderr'] == native.subprocess.DEVNULL
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(backup, 'run_backup', capture)
    monkeypatch.setattr(native.subprocess, 'run', list_archive)
    monkeypatch.setattr(native, 'companion', lambda path: path.mkdir())
    # Fake CLI privileges without changing the history reader's actual file owner.
    monkeypatch.setattr(native, 'os', SimpleNamespace(**(vars(native.os) | {
        'geteuid': lambda: 0, 'umask': lambda mode: None})))
    monkeypatch.setattr(native.signal, 'signal', lambda *args: None)
    monkeypatch.setenv('SLI_BACKUP_RETENTION', '1')
    monkeypatch.setenv('SLI_BACKUP_WEEKLY_RETENTION', '0')
    journal = []
    monkeypatch.setitem(sys.modules, 'syslog', SimpleNamespace(
        openlog=lambda name: None, LOG_WARNING=4,
        syslog=lambda priority, message: journal.append((priority, message))))
    return root, data, journal


def test_capture_removes_crash_staging_before_disk_admission(capture_host, monkeypatch):
    root, _, _ = capture_host
    leftover = root / '.20261030T000000.000000Z.partial'
    leftover.mkdir()
    (leftover / 'payload').write_bytes(b'synthetic-leftover')
    unrelated = root / '.unrecognized.partial'
    unrelated.mkdir()
    checks = []
    monkeypatch.setattr(native_backup_settings, 'selected_storage', lambda state, *, create:
                        nullcontext((root, lambda: checks.append(leftover.exists()))))

    def admit(path, *, regular):
        assert checks and checks[0]
        assert not leftover.exists()
        assert unrelated.is_dir()

    monkeypatch.setattr(backup, 'capture_admission', admit)
    path = native.capture()
    manifest, _, _ = native.verify(path)
    assert datetime.fromisoformat(manifest['archive_checked_at_utc']) == backup.utc_now()
    result = json.loads((root / f'.{path.name}.integrity.json').read_text())
    assert result['backup_id'] == path.name and result['status'] == 'passed'


def test_failed_captures_release_space_to_write_receipts(capture_host, monkeypatch):
    root, _, _ = capture_host
    write_json = backup.write_json

    def write(path, result):
        if path == root / 'last-result.json' and list(root.glob('.*.partial')):
            raise OSError(ENOSPC, 'synthetic-full-volume')
        write_json(path, result)

    monkeypatch.setattr(backup, 'write_json', write)
    monkeypatch.setattr(native, 'companion', lambda path: native.require(False, 'native_backup_data_mismatch'))

    for hour in (0, 1):
        stamp = datetime(2026, 10, 31, hour, tzinfo=timezone.utc)
        monkeypatch.setattr(backup, 'utc_now', lambda stamp=stamp: stamp)
        with pytest.raises(RuntimeError, match='native_backup_data_mismatch'):
            native.capture()
        assert not list(root.glob('.*.partial'))

    for stamp in ('20261031T000000.000000Z', '20261031T010000.000000Z'):
        result = json.loads((root / f'.{stamp}.failed.json').read_text())
        assert result['terminal'] and result['reason_code'] == 'native_backup_data_mismatch'


def test_failed_capture_leaves_staging_on_volume_mismatch(capture_host, monkeypatch):
    root, _, _ = capture_host
    volume_changed = False

    def check():
        if volume_changed:
            raise RuntimeError('native_backup_root_mount_mismatch')

    def fail(destination):
        nonlocal volume_changed
        volume_changed = True
        native.require(False, 'native_backup_data_mismatch')

    monkeypatch.setattr(native_backup_settings, 'selected_storage', lambda state, *, create:
                        nullcontext((root, check)))
    monkeypatch.setattr(native, 'companion', fail)

    with pytest.raises(RuntimeError, match='native_backup_data_mismatch'):
        native.capture()

    assert (root / '.20261031T000000.000000Z.partial/data').is_dir()
    assert not (root / 'last-result.json').exists()


@pytest.mark.parametrize('corruption', ['payload', 'json', 'missing_manifest', 'structure', 'hardlink'])
def test_capture_preserves_untrusted_old_set_and_reports_warning(capture_host, capsys, corruption):
    root, data, journal = capture_host
    old = write_set(root, '20261029T141917.000000Z')
    disposable = write_set(root, '20261030T010000.000000Z')
    if corruption == 'payload':
        (old / 'data' / old.name / 'payload').write_bytes(b'private-corruption-canary')
    elif corruption == 'json':
        (old / 'manifest.json').write_text('private-corruption-canary')
    elif corruption == 'missing_manifest':
        (old / 'manifest.json').unlink()
    elif corruption == 'structure':
        (old / 'manifest.json').write_text('[]')
    else:
        native.os.link(old / 'manifest.json', old / 'linked-manifest')
    before = {p.relative_to(old): p.read_bytes() for p in old.rglob('*') if p.is_file()}

    assert native.main(['capture']) == 0

    result = json.loads((root / 'last-result.json').read_text())
    assert result['status'] == 'backup_created' and result['terminal'] is True
    native.verify(root / result['backup_id'])
    assert {p.relative_to(old): p.read_bytes() for p in old.rglob('*') if p.is_file()} == before
    assert old.is_dir() and not disposable.exists()
    warning = {'reason_code': 'native_backup_old_set_untrusted', 'backup_id': old.name}
    assert result['warnings'] == [warning]
    summary = json.loads((data / 'backup-status/summary.json').read_text())
    assert summary['warnings'] == [warning]
    assert summary['last_backup_at_utc'] == '2026-10-31T00:00:00+00:00'
    output = capsys.readouterr()
    assert 'native_backup_complete' in output.out and not output.err
    assert 'reason_code=native_backup_old_set_untrusted' in output.out and old.name in output.out
    assert len(journal) == 1 and journal[0][0] == 4
    assert 'native_backup_old_set_untrusted' in journal[0][1] and old.name in journal[0][1]
    assert 'private-corruption-canary' not in output.out + output.err + journal[0][1]


def test_unreadable_archive_cannot_replace_previous_backup(capture_host, monkeypatch):
    root, _, _ = capture_host
    old = write_set(root, '20261029T141917.000000Z')
    monkeypatch.setattr(native.subprocess, 'run', lambda *a, **kw: SimpleNamespace(returncode=1))

    with pytest.raises(RuntimeError, match='^native_backup_data_mismatch$'):
        native.capture()

    assert [path for path in root.iterdir() if path.is_dir()] == [old]
    native.verify(old)


def test_capture_rejects_corrupt_new_set_before_pruning(capture_host, monkeypatch, capsys):
    root, _, journal = capture_host
    old = write_set(root, '20261029T141917.000000Z')
    write_json = backup.write_json

    def corrupt_after_manifest(path, value):
        write_json(path, value)
        if path.name == 'manifest.json' and value.get('status') == 'backup_created':
            (path.parent / 'unexpected').write_text('synthetic-corruption')

    monkeypatch.setattr(backup, 'write_json', corrupt_after_manifest)
    assert native.main(['capture']) == 1
    assert json.loads((root / 'last-result.json').read_text())['status'] == 'failed'
    assert old.exists() and not journal
    assert 'reason_code=native_backup_hash_mismatch' in capsys.readouterr().err


@pytest.mark.parametrize('action', ['capture', 'drill'])
@pytest.mark.parametrize('code', ['native_backup_hash_mismatch', 'native_drill_ledger_mismatch',
                                 'native_future_failure_123'])
def test_cli_preserves_native_reason_codes(capture_host, monkeypatch, capsys, action, code):
    def fail():
        raise RuntimeError(code)

    monkeypatch.setattr(native, action, fail)
    assert native.main([action]) == 1
    assert f'reason_code={code}' in capsys.readouterr().err


@pytest.mark.parametrize('message', ['private-credential-value', 'native_error\nprivate-credential-value',
                                    'native_error private-credential-value', 'native_error;' + 'x' * 200])
def test_cli_does_not_disclose_arbitrary_exception_text(capture_host, monkeypatch, capsys, message):
    def fail():
        raise RuntimeError(message)

    monkeypatch.setattr(native, 'capture', fail)
    assert native.main(['capture']) == 1
    assert capsys.readouterr().err == 'native_backup_failed\n'
