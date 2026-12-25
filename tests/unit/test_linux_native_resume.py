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
    monkeypatch.setattr(resume, 'TRANSACTIONS', transactions)
    monkeypatch.setattr(resume, 'UPGRADE', upgrade_helper)
    monkeypatch.setattr(resume, 'DPKG_LOCK', dpkg_lock)
    monkeypatch.setattr(resume, 'KIT_LOCK', kit_lock)
    monkeypatch.setattr(
        resume,
        'load_runtime',
        lambda: SimpleNamespace(document=lambda path: json.loads(path.read_bytes())),
    )

    state = SimpleNamespace(kit_busy=False, locks=[], commands=[], pkg_state=(None, None), handler=None)

    def fake_flock(stream, flags):
        state.locks.append(('flock', stream.name, flags))
        if state.kit_busy:
            raise BlockingIOError('busy')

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
    assert resume.resume() == 0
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
