"""No host access: exercise the request, signed metadata and transaction boundaries."""
import json
from types import SimpleNamespace

import pytest

from deploy.linux import native_update as update


VERSION = '2-1~deb13'


def test_no_candidate_is_not_an_install():
    policy = 'sli:\n  Installed: 1-1~deb13\n  Candidate: (none)\n'
    assert update.candidate(policy) is None
    with pytest.raises(update.Refused, match='missing'):
        update.candidate(policy, VERSION)


def test_changed_candidate_and_downgrade_are_refused(monkeypatch):
    monkeypatch.setattr(update.subprocess, 'run', lambda args, **kw: SimpleNamespace(returncode=int(args[2] < args[4])))
    policy = 'sli:\n  Installed: 1-1~deb13\n  Candidate: 2-1~deb13\n'
    assert update.candidate(policy, VERSION) == VERSION
    with pytest.raises(update.Refused, match='changed'):
        update.candidate(policy, '3-1~deb13')
    with pytest.raises(update.Refused, match='missing'):
        update.candidate(policy.replace(VERSION, '0-1~deb13'), VERSION)


def transaction():
    return dict(transaction='a' * 32, status='committed', step='after', services_restored=True,
                events=[dict(phase='committed')], target_version=VERSION, previous='beta1-a',
                activation_release='beta1-b', created_at_utc='2026-12-19T01:00:00+00:00',
                updated_at_utc='2026-12-19T01:04:12+00:00')


def test_console_history_from_install_journals_does_not_duplicate_button_attempts(tmp_path, monkeypatch):
    monkeypatch.setattr(update, 'TRANSACTIONS', tmp_path)
    value = transaction()
    path = tmp_path / value['transaction']
    path.mkdir()
    (path / 'journal.json').write_text(json.dumps(value))
    row, = update.history([], update.transactions())
    assert row['who'] is None and row['target'] == 'beta1-b' and row['duration'] == 252
    row['who'] = 'admin'
    assert update.history([row], update.transactions()) == [row]


@pytest.mark.parametrize('failure', ['busy', 'missing', 'backup'])
def test_refusal_stops_before_install_and_omits_raw_errors(tmp_path, monkeypatch, failure):
    request = tmp_path / 'request.json'
    request.touch()
    monkeypatch.setattr(update, 'REQUEST', request)
    monkeypatch.setattr(update, 'CURRENT', tmp_path / 'beta1-a')
    monkeypatch.setattr(update, 'transactions', lambda: [dict(transaction(), status='migrating')] if failure == 'busy' else [])
    seen = []
    monkeypatch.setattr(update, 'publish', lambda state: seen.append(json.dumps(state)))

    def refresh(expected):
        assert failure != 'busy'
        if failure == 'missing':
            raise update.Refused('missing')
        return VERSION, 'beta1-b', []

    def command(*args, **kwargs):
        if args[0] == '/usr/sbin/sli-backup':
            raise RuntimeError('private-output')
        if '--simulate' in args:
            return 'Inst sli [1-1~deb13] (2-1~deb13 SLI:sli-debian13 [amd64])'
        assert 'download' in args

    monkeypatch.setattr(update, 'refresh', refresh)
    monkeypatch.setattr(update, 'STATE', tmp_path)
    monkeypatch.setattr(update, 'run', command)
    monkeypatch.setattr(update, 'verify', lambda *args: ('./release.deb', ['./release.deb']))
    monkeypatch.setattr(update.subprocess, 'Popen', lambda *args, **kw: pytest.fail('installer called'))
    state = dict(installed='beta1-a', requested='beta1-b')
    update.execute(state, dict(who='admin', expected=VERSION))
    assert not state['running'] and state['result'] == 'failed'
    assert state['reason'] == ('command' if failure == 'backup' else failure)
    assert state['step'] == ('backup' if failure == 'backup' else 'download')
    assert 'private-output' not in ''.join(seen)


@pytest.mark.parametrize("terminal,restored,expected", [
    ("committed", True, "success"), ("rolled_back", True, "rollback"), ("rolled_back", False, "failed"),
])
def test_install_requires_terminal_service_receipt(tmp_path, monkeypatch, terminal, restored, expected):
    import hashlib

    journal = transaction()
    journal.update(status=terminal, services_restored=restored, created_at_utc='2026-12-19T01:00:00+00:00')
    phases = ['preflight', 'checkpoint_verified', 'migrating']
    phases += ['candidate_testing', 'committed'] if terminal == 'committed' else ['recovering', 'candidate_testing', 'recovering', 'rolled_back']
    journal['events'] = [dict(phase=phase, utc=journal['created_at_utc']) for phase in phases]
    monkeypatch.setattr(update, 'STATE', tmp_path)
    monkeypatch.setattr(update, 'CURRENT', tmp_path / 'beta1-a')
    monkeypatch.setattr(update, 'REQUEST', tmp_path / 'request.json')
    update.REQUEST.touch()
    monkeypatch.setattr(update, 'now', lambda: journal['created_at_utc'])
    monkeypatch.setattr(update, 'refresh', lambda expected: (VERSION, 'beta1-b', []))
    monkeypatch.setattr(update, 'publish', lambda state: None)
    calls = []
    monkeypatch.setattr(update, 'transactions', lambda: [journal] if 'install' in calls else [])

    def command(*args, cwd=None):
        if args[0] == '/usr/sbin/sli-backup':
            calls.append('backup')
        elif '--simulate' in args:
            return 'Inst sli [1-1~deb13] (2-1~deb13 SLI [amd64])\nInst sli-release-beta1-b (2-1~deb13 SLI [amd64])'
        elif 'download' in args:
            for name in ('sli', 'sli-release-beta1-b'):
                (update.Path(cwd) / (name + '.deb')).write_bytes(b'signed-package')
        elif args[0] == '/usr/bin/dpkg-deb':
            return VERSION if args[-1] == 'Version' else update.Path(args[2]).stem
        elif 'show' in args:
            return 'SHA256: ' + hashlib.sha256(b'signed-package').hexdigest()
        else:
            pytest.fail('unexpected command')

    class Installer:
        def __init__(self, args, **kwargs):
            assert calls == ['backup']
            assert 'install-repository-upgrade' in args and 'admin' not in args
            calls.append('install')
            if terminal == 'committed':
                monkeypatch.setattr(update, 'CURRENT', tmp_path / 'beta1-b')

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def wait(self, timeout):
            return 0 if terminal == 'committed' else 1

    monkeypatch.setattr(update, 'run', command)
    monkeypatch.setattr(update.subprocess, 'Popen', Installer)
    state = dict(installed='beta1-a', requested='beta1-b')
    update.execute(state, dict(who='admin', expected=VERSION))
    assert state['result'] == expected and state['history'][0]['who'] == 'admin'
    assert state['log'][-1]['event'] == expected
    if terminal == 'committed':
        assert state['step'] == 'verify'
    else:
        assert state['step'] == 'database'
        if restored:
            assert update.history([], [journal])[0]['step'] == 'database'
        else:
            assert not update.history([], [journal])
        assert any(line['event'] == 'recovering' for line in state['log'])
