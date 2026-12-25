"""Unit tests for boot-time resumption of interrupted native SLI upgrades."""
from __future__ import annotations

import json
import sys
from types import SimpleNamespace

import pytest

from deploy.linux import native_resume as resume

OLD_VERSION = '1.0-1~deb13'
NEW_VERSION = '2.0-1~deb13'


@pytest.fixture
def resume_env(tmp_path, monkeypatch):
    transactions = tmp_path / 'transactions'
    transactions.mkdir()
    upgrade_helper = tmp_path / 'usr/lib/sli/native_upgrade.py'
    dpkg_lock = tmp_path / 'lock-frontend'
    kit_lock = tmp_path / 'sli-beta-kit.lock'
    operation_lock = tmp_path / 'backups/.backup.lock'
    operation_lock.parent.mkdir()
    monkeypatch.setattr(resume, 'TRANSACTIONS', transactions)
    monkeypatch.setattr(resume, 'UPGRADE', upgrade_helper)
    monkeypatch.setattr(resume, 'DPKG_LOCK', dpkg_lock)
    monkeypatch.setattr(resume, 'KIT_LOCK', kit_lock)
    monkeypatch.setattr(resume, 'OPERATION_LOCK', operation_lock)
    monkeypatch.setattr(
        resume,
        'load_runtime',
        lambda: SimpleNamespace(document=lambda path: json.loads(path.read_bytes())),
    )

    state = SimpleNamespace(kit_busy=False, locks=[], commands=[], pkg_state=(None, None),
                            handler=None, op_lock_hook=None)

    def fake_flock(stream, flags):
        state.locks.append(('flock', stream.name, flags))
        if stream.name == str(kit_lock) and state.kit_busy:
            raise BlockingIOError('busy')
        if stream.name == str(operation_lock) and state.op_lock_hook is not None:
            state.op_lock_hook(flags)

    def fake_lockf(stream, flags):
        state.locks.append(('lockf', stream.name, flags))

    fake_fcntl = SimpleNamespace(LOCK_EX=2, LOCK_NB=4, LOCK_UN=8, flock=fake_flock, lockf=fake_lockf)
    monkeypatch.setitem(sys.modules, 'fcntl', fake_fcntl)

    def fake_run(argv, **kwargs):
        if argv[0] == '/usr/bin/dpkg-query':
            pkg_status, pkg_version = state.pkg_state
            if pkg_status is None:
                return SimpleNamespace(returncode=1, stdout='', stderr='')
            return SimpleNamespace(returncode=0, stdout=f'{pkg_status}\t{pkg_version}\n', stderr='')
        state.commands.append((list(argv), kwargs.get('env')))
        if state.handler is not None:
            return state.handler(list(argv), kwargs)
        return SimpleNamespace(returncode=0, stdout='', stderr='')

    monkeypatch.setattr(resume.subprocess, 'run', fake_run)

    def write_tx(tx_id, journal, result=None):
        directory = transactions / tx_id
        directory.mkdir(parents=True, exist_ok=True)
        (directory / 'journal.json').write_text(json.dumps(journal), encoding='utf-8')
        if result is not None:
            (directory / 'result.json').write_text(json.dumps(result), encoding='utf-8')
        return directory

    state.transactions = transactions
    state.upgrade_helper = upgrade_helper
    state.dpkg_lock = dpkg_lock
    state.kit_lock = kit_lock
    state.operation_lock = operation_lock
    state.write_tx = write_tx
    return state


def test_candidate_testing_half_configured_finishes_with_dpkg_only(resume_env):
    tx = 'a' * 32
    journal = {
        'schema_version': 1, 'transaction': tx, 'status': 'candidate_testing', 'step': 'before',
        'target_version': NEW_VERSION, 'created_at_utc': '2026-12-25T10:00:00+00:00',
    }
    resume_env.write_tx(tx, journal)
    resume_env.pkg_state = ('half-configured', NEW_VERSION)

    def handle(argv, kwargs):
        assert kwargs['env']['DEBIAN_FRONTEND'] == 'noninteractive'
        resume_env.pkg_state = ('installed', NEW_VERSION)
        resume_env.write_tx(
            tx,
            dict(journal, status='committed', step='after', services_restored=True),
            {'schema_version': 1, 'status': 'committed', 'terminal': True},
        )
        return SimpleNamespace(returncode=0)

    resume_env.handler = handle
    assert resume.resume() == 0
    assert [argv for argv, _ in resume_env.commands] == [
        ['/usr/bin/dpkg', '--force-confdef', '--force-confold', '--configure', '-a'],
    ]
    assert ('lockf', str(resume_env.dpkg_lock), 2) in resume_env.locks
    assert ('lockf', str(resume_env.dpkg_lock), 8) in resume_env.locks
    assert ('flock', str(resume_env.operation_lock), 2) in resume_env.locks
    assert ('flock', str(resume_env.operation_lock), 8) in resume_env.locks


def test_migrating_before_rolls_back_via_dpkg_then_recovers_packages(resume_env):
    tx = 'b' * 32
    journal = {
        'schema_version': 1, 'transaction': tx, 'status': 'migrating', 'step': 'before',
        'target_version': NEW_VERSION, 'created_at_utc': '2026-12-25T10:00:00+00:00',
    }
    resume_env.write_tx(tx, journal)
    resume_env.pkg_state = ('half-configured', NEW_VERSION)

    def handle(argv, kwargs):
        if argv[0] == '/usr/bin/dpkg':
            resume_env.write_tx(
                tx,
                dict(journal, status='rolled_back', step='after', services_restored=True),
                {'schema_version': 1, 'status': 'rolled_back', 'terminal': True,
                 'package_reconciliation_required': True},
            )
            return SimpleNamespace(returncode=0)
        resume_env.pkg_state = ('installed', OLD_VERSION)
        resume_env.write_tx(
            tx,
            dict(journal, status='rolled_back', step='after', services_restored=True),
            {'schema_version': 1, 'status': 'rolled_back', 'terminal': True,
             'package_reconciliation_required': False},
        )
        return SimpleNamespace(returncode=0)

    resume_env.handler = handle
    assert resume.resume() == 0
    assert [argv for argv, _ in resume_env.commands] == [
        ['/usr/bin/dpkg', '--force-confdef', '--force-confold', '--configure', '-a'],
        ['/usr/bin/python3', '-I', '-B', str(resume_env.upgrade_helper),
         'launch', 'recover-package-install', NEW_VERSION],
    ]


@pytest.mark.parametrize('status', ['checkpoint_verified', 'fenced'])
def test_checkpoint_verified_and_fenced_skip_dpkg_and_recover_previous_release(resume_env, status):
    tx = 'c' * 32
    journal = {
        'schema_version': 1, 'transaction': tx, 'status': status, 'step': 'after',
        'target_version': NEW_VERSION, 'created_at_utc': '2026-12-25T10:00:00+00:00',
    }
    resume_env.write_tx(tx, journal)
    resume_env.pkg_state = ('installed', OLD_VERSION)

    def handle(argv, kwargs):
        resume_env.write_tx(
            tx,
            dict(journal, status='rolled_back', step='after', services_restored=True),
            {'schema_version': 1, 'status': 'rolled_back', 'terminal': True,
             'package_reconciliation_required': False},
        )
        return SimpleNamespace(returncode=0)

    resume_env.handler = handle
    assert resume.resume() == 0
    assert [argv for argv, _ in resume_env.commands] == [
        ['/usr/bin/python3', '-I', '-B', str(resume_env.upgrade_helper),
         'launch', 'recover-package-install', NEW_VERSION],
    ]


def test_committed_without_services_restored_runs_resume_package(resume_env):
    tx = 'd' * 32
    journal = {
        'schema_version': 1, 'transaction': tx, 'status': 'committed', 'step': 'after',
        'services_restored': False, 'target_version': NEW_VERSION,
        'created_at_utc': '2026-12-25T10:00:00+00:00',
    }
    resume_env.write_tx(tx, journal, {'schema_version': 1, 'status': 'committed', 'terminal': True})
    resume_env.pkg_state = ('half-configured', NEW_VERSION)

    def handle(argv, kwargs):
        if argv[0] == '/usr/bin/dpkg':
            return SimpleNamespace(returncode=1)
        resume_env.write_tx(
            tx,
            dict(journal, services_restored=True),
            {'schema_version': 1, 'status': 'committed', 'terminal': True},
        )
        return SimpleNamespace(returncode=0)

    resume_env.handler = handle
    # dpkg failed, so the package remains half-configured even after services return.
    assert resume.resume() == 1
    assert [argv for argv, _ in resume_env.commands] == [
        ['/usr/bin/dpkg', '--force-confdef', '--force-confold', '--configure', '-a'],
        ['/usr/bin/python3', '-I', '-B', str(resume_env.upgrade_helper),
         'launch', 'resume-package', NEW_VERSION],
    ]


@pytest.mark.parametrize('case', ['finished', 'none', 'restore', 'reuse_existing'])
def test_noop_for_finished_absent_restore_and_reuse_existing(resume_env, capsys, case):
    tx = 'e' * 32
    if case == 'finished':
        resume_env.write_tx(
            tx,
            {'schema_version': 1, 'transaction': tx, 'status': 'committed', 'step': 'after',
             'services_restored': True, 'target_version': NEW_VERSION,
             'created_at_utc': '2026-12-25T10:00:00+00:00'},
            {'schema_version': 1, 'status': 'committed', 'terminal': True},
        )
    elif case == 'restore':
        resume_env.write_tx(
            tx,
            {'schema_version': 1, 'transaction': tx, 'kind': 'restore', 'status': 'recovering',
             'step': 'before', 'target_version': NEW_VERSION,
             'created_at_utc': '2026-12-25T10:00:00+00:00'},
        )
    elif case == 'reuse_existing':
        resume_env.write_tx(
            tx,
            {'schema_version': 1, 'transaction': tx, 'reuse_existing': True, 'status': 'migrating',
             'step': 'before', 'target_version': NEW_VERSION,
             'created_at_utc': '2026-12-25T10:00:00+00:00'},
        )

    assert resume.resume() == 0
    assert resume_env.commands == []
    assert resume_env.locks == []
    captured = capsys.readouterr()
    assert captured.out == '' and captured.err == ''


def test_busy_kit_lock_returns_zero_without_commands(resume_env, capsys):
    tx = 'f' * 32
    resume_env.write_tx(
        tx,
        {'schema_version': 1, 'transaction': tx, 'status': 'candidate_testing', 'step': 'before',
         'target_version': NEW_VERSION, 'created_at_utc': '2026-12-25T10:00:00+00:00'},
    )
    resume_env.kit_busy = True

    assert resume.resume() == 0
    assert resume_env.commands == []
    captured = capsys.readouterr()
    assert captured.out == '' and captured.err == ''


def test_still_unfinished_returns_one(resume_env, capsys):
    tx = '1' * 32
    resume_env.write_tx(
        tx,
        {'schema_version': 1, 'transaction': tx, 'status': 'recovering', 'step': 'before',
         'target_version': NEW_VERSION, 'created_at_utc': '2026-12-25T10:00:00+00:00'},
    )
    resume_env.pkg_state = ('installed', OLD_VERSION)

    assert resume.resume() == 1
    assert [argv for argv, _ in resume_env.commands] == [
        ['/usr/bin/python3', '-I', '-B', str(resume_env.upgrade_helper),
         'launch', 'recover-package-install', NEW_VERSION],
    ]
    out = capsys.readouterr().out
    assert 'Continuing the interrupted SLI upgrade.' in out
    assert 'status=recovering' in out


def test_uses_only_latest_transaction_by_created_at_utc(resume_env):
    older = '2' * 32
    newer = '3' * 32
    resume_env.write_tx(
        older,
        {'schema_version': 1, 'transaction': older, 'status': 'migrating', 'step': 'before',
         'target_version': OLD_VERSION, 'created_at_utc': '2026-12-20T00:00:00+00:00'},
    )
    resume_env.write_tx(
        newer,
        {'schema_version': 1, 'transaction': newer, 'status': 'committed', 'step': 'after',
         'services_restored': True, 'target_version': NEW_VERSION,
         'created_at_utc': '2026-12-25T00:00:00+00:00'},
        {'schema_version': 1, 'status': 'committed', 'terminal': True},
    )
    assert resume.resume() == 0
    assert resume_env.commands == []

    # When the latest transaction is unfinished, only its target_version is used.
    newest = '4' * 32
    target = '3.0-1~deb13'
    newest_journal = {
        'schema_version': 1, 'transaction': newest, 'status': 'checkpoint_verified', 'step': 'after',
        'target_version': target, 'created_at_utc': '2026-12-26T00:00:00+00:00',
    }
    resume_env.write_tx(newest, newest_journal)
    resume_env.pkg_state = ('installed', NEW_VERSION)

    def handle(argv, kwargs):
        resume_env.write_tx(
            newest,
            dict(newest_journal, status='rolled_back', step='after', services_restored=True),
            {'schema_version': 1, 'status': 'rolled_back', 'terminal': True,
             'package_reconciliation_required': False},
        )
        return SimpleNamespace(returncode=0)

    resume_env.handler = handle
    assert resume.resume() == 0
    assert [argv for argv, _ in resume_env.commands] == [
        ['/usr/bin/python3', '-I', '-B', str(resume_env.upgrade_helper),
         'launch', 'recover-package-install', target],
    ]


def test_main_requires_root_and_maps_exceptions_to_safe_codes(resume_env, monkeypatch, capsys):
    monkeypatch.setattr(resume.os, 'geteuid', lambda: 1000, raising=False)
    assert resume.main() == 1
    assert capsys.readouterr().err.strip() == 'native_root_required'

    monkeypatch.setattr(resume.os, 'geteuid', lambda: 0, raising=False)
    monkeypatch.setattr(resume.os, 'umask', lambda mode: 0)
    monkeypatch.setattr(resume, 'resume', lambda: (_ for _ in ()).throw(OSError('private/path')))
    assert resume.main() == 1
    err = capsys.readouterr().err.strip()
    assert err == 'native_upgrade_resume_failed' and 'private/path' not in err


@pytest.mark.parametrize('pkg_status', ['unpacked', 'half-configured'])
@pytest.mark.parametrize('tx_status,expected_ver', [
    ('committed', NEW_VERSION),
    ('rolled_back', OLD_VERSION),
])
def test_finished_journal_with_unconfigured_expected_package_runs_dpkg_once(
        resume_env, pkg_status, tx_status, expected_ver):
    tx = '5' * 32
    journal = {
        'schema_version': 1, 'transaction': tx, 'status': tx_status, 'step': 'after',
        'services_restored': True, 'target_version': NEW_VERSION, 'previous_version': OLD_VERSION,
        'created_at_utc': '2026-12-26T00:00:00+00:00',
    }
    result = {'schema_version': 1, 'status': tx_status, 'terminal': True}
    if tx_status == 'rolled_back':
        result['package_reconciliation_required'] = False
    resume_env.write_tx(tx, journal, result)
    resume_env.pkg_state = (pkg_status, expected_ver)

    def handle(argv, kwargs):
        assert kwargs['env']['DEBIAN_FRONTEND'] == 'noninteractive'
        resume_env.pkg_state = ('installed', expected_ver)
        return SimpleNamespace(returncode=0)

    resume_env.handler = handle
    assert resume.resume() == 0
    assert [argv for argv, _ in resume_env.commands] == [
        ['/usr/bin/dpkg', '--force-confdef', '--force-confold', '--configure', '-a'],
    ]


@pytest.mark.parametrize('pkg_state', [
    ('half-configured', '3.0-1~deb13'),
    ('unpacked', OLD_VERSION),
    ('half-installed', NEW_VERSION),
    ('installed', OLD_VERSION),
])
def test_finished_journal_with_other_version_or_state_refuses_without_dpkg(resume_env, pkg_state):
    tx = '6' * 32
    resume_env.write_tx(
        tx,
        {'schema_version': 1, 'transaction': tx, 'status': 'committed', 'step': 'after',
         'services_restored': True, 'target_version': NEW_VERSION, 'previous_version': OLD_VERSION,
         'created_at_utc': '2026-12-26T00:00:00+00:00'},
        {'schema_version': 1, 'status': 'committed', 'terminal': True},
    )
    resume_env.pkg_state = pkg_state

    assert resume.resume() == 1
    assert resume_env.commands == []


def test_package_reconciled_treats_missing_result_as_false_and_malformed_as_error(tmp_path, monkeypatch):
    from deploy.linux import native_runtime as runtime, native_upgrade as upgrade

    monkeypatch.setattr(runtime, 'trusted', lambda path: path.read_bytes())
    tx_dir = tmp_path / ('7' * 32)
    tx_dir.mkdir()
    journal = SimpleNamespace(
        path=tx_dir,
        value={'status': 'rolled_back', 'step': 'before', 'services_restored': True},
    )

    assert upgrade.package_reconciled(journal) is False

    (tx_dir / 'result.json').write_text('{malformed', encoding='utf-8')
    with pytest.raises(ValueError):
        upgrade.package_reconciled(journal)

    (tx_dir / 'result.json').write_text('{"status": "rolled_back"}', encoding='utf-8')
    with pytest.raises(RuntimeError, match='native_document_invalid'):
        upgrade.package_reconciled(journal)

    (tx_dir / 'result.json').write_text(
        json.dumps({'schema_version': 1, 'status': 'rolled_back', 'terminal': True,
                    'package_reconciliation_required': False}),
        encoding='utf-8',
    )
    assert upgrade.package_reconciled(journal) is True


def test_resume_waits_for_live_operation_lock_without_fixed_sleep(resume_env):
    import threading

    tx = '8' * 32
    journal = {
        'schema_version': 1, 'transaction': tx, 'status': 'committed', 'step': 'after',
        'services_restored': True, 'target_version': NEW_VERSION,
        'created_at_utc': '2026-12-26T00:00:00+00:00',
    }
    resume_env.write_tx(tx, journal, {'schema_version': 1, 'status': 'committed', 'terminal': True})
    resume_env.pkg_state = ('half-configured', NEW_VERSION)

    holder_entered = threading.Event()
    holder_released = threading.Event()
    events = []

    def op_lock_hook(flags):
        if flags == 2:  # LOCK_EX (blocking, without LOCK_NB)
            events.append('waiting-lock')
            holder_entered.set()
            assert holder_released.wait(timeout=5)
            events.append('lock-acquired')
        else:
            events.append('lock-released')

    def live_holder():
        assert holder_entered.wait(timeout=5)
        events.append('holder-releasing')
        holder_released.set()

    def handle(argv, kwargs):
        events.append('dpkg')
        resume_env.pkg_state = ('installed', NEW_VERSION)
        return SimpleNamespace(returncode=0)

    resume_env.op_lock_hook = op_lock_hook
    resume_env.handler = handle
    holder = threading.Thread(target=live_holder)
    holder.start()
    try:
        assert resume.resume() == 0
    finally:
        holder.join(timeout=5)

    assert events == ['waiting-lock', 'holder-releasing', 'lock-acquired', 'lock-released', 'dpkg']
    assert ('flock', str(resume_env.operation_lock), 2) in resume_env.locks
    assert ('flock', str(resume_env.operation_lock), 6) not in resume_env.locks


@pytest.mark.parametrize('sli_holder', [True, False])
def test_configure_package_waits_for_live_sli_operation_lock(tmp_path, monkeypatch, sli_holder):
    import os
    from contextlib import nullcontext
    from deploy.linux import native_backup as native, native_host as host
    from deploy.linux import native_install as install, native_upgrade as upgrade

    tx = '9' * 32
    transactions = tmp_path / 'transactions'
    tx_dir = transactions / tx
    tx_dir.mkdir(parents=True)
    backup_root = tmp_path / 'backups'
    backup_root.mkdir()
    (tx_dir / 'journal.json').write_text(json.dumps({
        'schema_version': 1, 'transaction': tx, 'status': 'committed', 'step': 'after',
        'target_version': NEW_VERSION, 'created_at_utc': '2026-12-26T00:00:00+00:00',
    }), encoding='utf-8')

    proc = tmp_path / 'proc/4321'
    proc.mkdir(parents=True)
    cmdline = (
        b'/opt/sli/runtimes/beta-fixture/bin/python3.14\0-B\0-m\0deploy.linux.native_backup\0capture\0'
        if sli_holder else b'/usr/bin/flock\0/var/backups/sli/native/.backup.lock\0'
    )
    (proc / 'cmdline').write_bytes(cmdline)

    attempts = iter((False, False, True))
    waits = []
    configured = []

    def fake_flock(fd, flags):
        if not next(attempts):
            raise BlockingIOError

    fake_fcntl = SimpleNamespace(LOCK_EX=2, LOCK_NB=4, flock=fake_flock)
    monkeypatch.setitem(sys.modules, 'fcntl', fake_fcntl)
    monkeypatch.setattr(host, 'fcntl', fake_fcntl)
    monkeypatch.setattr(host, 'PROC', proc.parent)
    monkeypatch.setattr(host, 'ROOT_UID', proc.stat().st_uid)
    monkeypatch.setattr(host, 'flock_owner', lambda info: 4321)
    monkeypatch.setattr(host.time, 'sleep', lambda seconds: waits.append(seconds))
    monkeypatch.setattr(upgrade, 'TRANSACTIONS', transactions)
    monkeypatch.setattr(upgrade, 'systemd_available', lambda: False)
    monkeypatch.setattr(upgrade, 'os', SimpleNamespace(
        O_WRONLY=os.O_WRONLY, O_CREAT=os.O_CREAT, O_NOFOLLOW=getattr(os, 'O_NOFOLLOW', 0),
        open=lambda path, flags, mode=0o600: os.open(path, flags, mode), close=os.close,
    ))
    monkeypatch.setattr(native, 'ROOT', backup_root)
    monkeypatch.setattr(install, 'trusted', lambda path: path.read_bytes())
    monkeypatch.setattr(install, 'setup_deadline', nullcontext)
    monkeypatch.setattr(upgrade, '_configure_package', lambda journal, release: configured.append((journal.path.name, release)))
    monkeypatch.setattr(upgrade, 'record_failure', lambda *a, **k: None)

    if sli_holder:
        upgrade.configure_package('new', NEW_VERSION)
        assert len(waits) == 2
        assert configured == [(tx, 'new')]
    else:
        with pytest.raises(RuntimeError, match='^native_upgrade_operation_busy$'):
            upgrade.configure_package('new', NEW_VERSION)
        assert configured == []
