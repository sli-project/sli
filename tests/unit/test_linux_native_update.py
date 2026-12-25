"""Exercise the request, signed metadata and transaction boundaries in private directories."""
import hashlib
import json
from contextlib import nullcontext
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import re
import shutil
import ssl
import stat
import subprocess
from threading import Thread
from types import SimpleNamespace

import pytest

from deploy.linux import native_package, native_update as update


VERSION = '2-1~deb13'
ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def source(tmp_path, monkeypatch):
    document = (ROOT / 'docs/install/SERVER_INSTALL.en.md').read_text(encoding='utf-8')
    line, = re.findall(r'^echo "(deb .+)" \| sudo tee ' + re.escape(update.SOURCE.as_posix()) + '(?: &&)?$',
                       document, re.MULTILINE)
    path = tmp_path / update.SOURCE.name
    path.write_text(line + '\n')
    # Only the source file needs simulated root ownership on an unprivileged test runner.
    info = SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o644)
    lstat = Path.lstat
    monkeypatch.setattr(Path, 'lstat', lambda self: info if self == path else lstat(self))
    monkeypatch.setattr(update, 'SOURCE', path)
    monkeypatch.setattr(update, 'STATE', tmp_path / update.STATE.name)
    return info


def test_documented_source_and_https_mirror(source, tmp_path):
    native_package.update_units(tmp_path)
    unit = (tmp_path / 'usr/lib/systemd/system/sli-upgrade.service').read_text()
    assert 'StateDirectory=' + update.STATE.name in unit.splitlines()
    assert 'PrivateNetwork=yes' not in unit and 'IPAddressDeny=any' not in unit
    assert not any(line.startswith('InaccessiblePaths=') and '/usr' in line for line in unit.splitlines())
    options = update.repository_options()
    assert 'Dir::Etc::sourcelist=' + str(update.SOURCE) in options
    assert 'Dir::Etc::sourceparts=-' in options
    assert 'Dir::State::lists=' + str(update.STATE / 'lists') in options
    update.SOURCE.write_text(update.SOURCE.read_text().replace('github.com', 'mirror.example.test:8443'))
    assert update.repository_options() == options


@pytest.mark.parametrize('bad', ['trusted=yes', 'arch=amd64', 'http', 'second', 'other-key',
                                 'suite', 'no-host', 'owner', 'group-write', 'world-write', 'symlink'])
def test_invalid_repository_is_refused_before_apt(source, bad, monkeypatch):
    line = update.SOURCE.read_text()
    if bad == 'owner':
        source.st_uid = 1000
    elif bad == 'group-write':
        source.st_mode |= 0o020
    elif bad == 'world-write':
        source.st_mode |= 0o002
    elif bad == 'symlink':
        source.st_mode = stat.S_IFLNK | 0o644
    elif bad == 'second':
        line += line
    elif bad == 'other-key':
        line = line.replace(update.KEYRING, '/usr/share/keyrings/other.gpg')
    elif bad == 'http':
        line = line.replace('https:', 'http:')
    elif bad == 'suite':
        line = line.replace(' ./', ' sli-debian13 main')
    elif bad == 'no-host':
        line = line.replace('github.com', '')
    else:
        line = line.replace(']', ' ' + bad + ']')
    update.SOURCE.write_text(line)
    monkeypatch.setattr(update, 'run', lambda *a: pytest.fail('APT called'))
    with pytest.raises(update.Refused, match='repository'):
        update.refresh(None)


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
def test_refusal_stops_before_install_and_omits_raw_errors(tmp_path, monkeypatch, failure, source):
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
            return 'Inst sli [1-1~deb13] (2-1~deb13 SLI:trixie [amd64])'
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
def test_install_requires_terminal_service_receipt(tmp_path, monkeypatch, terminal, restored, expected, source):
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
    packages = {'sli': VERSION, 'sli-release-beta1-b': VERSION, 'libexample1': '1:2.0-3+deb13u1~test'}

    def command(*args, cwd=None):
        if args[0] == '/usr/sbin/sli-backup':
            calls.append('backup')
        elif '--simulate' in args:
            assert '--no-remove' in args
            return ('Inst sli [1-1~deb13] (2-1~deb13 SLI [amd64])\nInst sli-release-beta1-b (2-1~deb13 SLI [amd64])\n'
                    'Inst libexample1:amd64 (1:2.0-3+deb13u1~test SLI [amd64])')
        elif 'download' in args:
            assert set(args[args.index('download') + 1:]) == {k + '=' + v for k, v in packages.items()}
            for name in packages:
                (Path(cwd) / (name + '_1%3a2_amd64.deb')).write_bytes(name.encode())
        elif args[0] == '/usr/bin/dpkg-deb':
            package = Path(args[2]).read_text()
            return packages[package] if args[-1] == 'Version' else package
        elif 'show' in args:
            package, version = args[-1].split('=')
            assert version == packages[package]
            return 'SHA256: ' + hashlib.sha256(package.encode()).hexdigest()
        else:
            pytest.fail('unexpected command')

    class Installer:
        def __init__(self, args, **kwargs):
            assert calls == ['backup']
            assert 'install-repository-upgrade' in args and 'admin' not in args
            assert args[args.index(VERSION) + 1] == './sli-release-beta1-b.deb'
            assert './libexample1.deb' in args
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


@pytest.mark.parametrize('entry', ['sli-host (1.0-1 SLI [amd64])', '--option (1.0-1 SLI [amd64])',
                                   'libexample1 (1.0/other SLI [amd64])'])
def test_invalid_plan_stops_before_download(source, monkeypatch, entry):
    update.STATE.mkdir()

    def simulate(*args, **kwargs):
        assert '--simulate' in args
        return f'Inst sli ({VERSION} SLI [amd64])\nInst {entry}'

    monkeypatch.setattr(update, 'run', simulate)
    with pytest.raises(update.Refused, match='metadata'):
        update.install({}, {}, VERSION)


@pytest.mark.parametrize('failure', ['missing', 'changed', 'wrong-version'])
def test_dependency_must_match_complete_signed_plan(tmp_path, monkeypatch, failure):
    planned = ['sli-release-beta1-b=' + VERSION, 'libexample1=1.0-1']
    (tmp_path / 'release.deb').write_bytes(b'release')
    if failure != 'missing':
        (tmp_path / 'other.deb').write_bytes(b'changed')

    def command(*args):
        if 'show' in args:
            content = b'release' if args[-1] == planned[0] else b'original'
            return 'SHA256: ' + hashlib.sha256(content).hexdigest()
        if Path(args[2]).name == 'release.deb':
            return VERSION if args[-1] == 'Version' else 'sli-release-beta1-b'
        version = '1.0-2' if failure == 'wrong-version' else '1.0-1'
        return version if args[-1] == 'Version' else 'libexample1'

    monkeypatch.setattr(update, 'run', command)
    with pytest.raises(update.Refused, match='signature' if failure == 'changed' else 'metadata'):
        update.verify(tmp_path, VERSION, 'beta1-b', planned, [])


def test_repository_handoff_only_installs_local_archives(source, monkeypatch):
    from deploy.linux import native_preinstall, native_runtime, native_upgrade

    monkeypatch.setattr(native_upgrade, 'operation_lock', lambda *a, **kw: nullcontext())
    monkeypatch.setattr(native_preinstall, 'recovery_required', lambda: True)
    monkeypatch.setattr(native_runtime, 'release', lambda: (Path('old'),))
    monkeypatch.setattr(native_upgrade, 'package_metadata', lambda root: {'version': '1-1~deb13'})
    monkeypatch.setattr(native_upgrade, 'run_kit_coordinator', lambda *args: 0)

    def apt(argv, **kwargs):
        assert argv[:1 + len(options)] == ['/usr/bin/apt-get', *options]
        assert '--no-remove' in argv and '--no-download' in argv
        assert argv[-3:] == ['./sli.deb', './release.deb', './libexample1.deb']
        return SimpleNamespace(returncode=0)

    options = update.repository_options()
    monkeypatch.setattr(native_upgrade.subprocess, 'run', apt)
    install = native_upgrade.install_kit_upgrade
    assert install(VERSION, './release.deb', './sli.deb', './release.deb', './libexample1.deb', repository=True) == 0
    with pytest.raises(RuntimeError, match='package_invalid'):
        install(VERSION, './release.deb', './release.deb', 'libexample1=1.0-1', repository=True)


@pytest.fixture
def https_repo(tmp_path, monkeypatch):
    repo = tmp_path / 'repo'
    cert, key = tmp_path / 'ca.crt', tmp_path / 'tls.key'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                    '-keyout', key, '-out', cert], check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    # Isolate dpkg status, caches, configuration hooks and proxy settings from the host.
    config = tmp_path / 'apt.conf'
    config.write_text(f'''Dir::Etc::parts "-";
Dir::Etc::main "-";
Dir::Etc::preferences "-";
Dir::Etc::preferencesparts "-";
Dir::State "{tmp_path}";
Dir::State::status "{tmp_path}/status";
Dir::Cache "{tmp_path}";
Dir::Log "{tmp_path}";
Acquire::https::Proxy "DIRECT";
Acquire::https::CaInfo "{cert}";
Acquire::Languages "none";
APT::Architecture "amd64";
''')
    monkeypatch.setenv('APT_CONFIG', str(config))
    monkeypatch.setenv('LC_ALL', 'C.UTF-8')
    with ThreadingHTTPServer(('localhost', 0), partial(SimpleHTTPRequestHandler, directory=str(repo))) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield repo, f'https://localhost:{server.server_port}'
        finally:
            server.shutdown()
            thread.join()


@pytest.mark.skipif(not all(shutil.which(name) for name in
                            ('apt-get', 'apt-ftparchive', 'dpkg-deb', 'bash', 'openssl', 'gpg')),
                    reason='Requires Debian APT, apt-utils, dpkg, OpenSSL and GnuPG')
def test_flat_repository_refresh_and_install_plan(tmp_path, source, https_repo, monkeypatch):
    repo, url = https_repo
    debs = tmp_path / 'debs'
    debs.mkdir()
    control = ('Package: {0}\nVersion: {1}\nArchitecture: amd64\n'
               'Maintainer: Fixture <fixture@example.test>\nDescription: Fixture\n')
    dependency = '1:2.0-3+deb13u1~test'
    for name, version, depends in (
        ('sli', VERSION, f'Depends: sli-release-beta1-b (= {VERSION})\n'),
        ('sli-release-beta1-b', VERSION, 'Depends: libexample1\n'),
        ('libexample1', dependency, ''),
    ):
        staging = tmp_path / name / 'DEBIAN'
        staging.mkdir(parents=True)
        (staging / 'control').write_text(control.format(name, version) + depends)
        asset = f'{name}_{version.split(":")[-1]}_amd64.deb'.replace('+', '_').replace('~', '-')
        subprocess.run(['dpkg-deb', '--root-owner-group', '--build', staging.parent, debs / asset], check=True)
    subprocess.run(['bash', ROOT / 'deploy/apt/build-repo.sh', debs, repo], check=True)

    home = tmp_path / 'gnupg'
    home.mkdir(mode=0o700)
    gpg = ['gpg', '--no-options', '--homedir', str(home), '--batch', '--pinentry-mode', 'loopback', '--passphrase', '']
    keyring = tmp_path / 'sli-archive-keyring.gpg'
    monkeypatch.setattr(update, 'KEYRING', str(keyring))
    update.SOURCE.write_text(f'deb [signed-by={keyring}] {url} ./\n')
    status = tmp_path / 'status'
    status.write_text(control.format('sli', '1-1~deb13') + 'Status: install ok installed\n\n')
    for identity in ('publisher@example.test', 'other@example.test'):
        subprocess.run([*gpg, '--quick-generate-key', identity, 'rsa2048', 'sign', '0'], check=True)
    keyring.write_bytes(subprocess.check_output([*gpg, '--export', 'publisher@example.test']))
    for signer in (None, 'other@example.test', 'publisher@example.test'):
        if signer:
            subprocess.run([*gpg, '--local-user', signer, '--yes', '--output', repo / 'InRelease',
                            '--clearsign', repo / 'Release'], check=True)
        if signer != 'publisher@example.test':
            with pytest.raises(subprocess.CalledProcessError) as error:
                update.refresh(None)
            assert error.value.cmd[-1] == 'update'
    assert update.refresh(None) == (VERSION, 'beta1-b', [])
    status.write_text(control.format('sli', VERSION) + 'Status: install ok installed\n\n')
    assert update.refresh(None) == (None, None, [])
    status.write_text(control.format('sli', '1-1~deb13') + 'Status: install ok installed\n\n')
    assert update.refresh(VERSION)[0] == VERSION

    class StopBeforeBackup(Exception):
        pass

    real_run = update.run
    verified = []

    def command(*args, cwd=None):
        if args[0] == '/usr/sbin/sli-backup':
            raise StopBeforeBackup
        if 'show' in args:
            verified.append(args[-1])
        return real_run(*args, cwd=cwd)

    monkeypatch.setattr(update, 'run', command)
    monkeypatch.setattr(update, 'publish', lambda state: None)
    row = {'target': 'beta1-b'}
    with pytest.raises(StopBeforeBackup):
        update.install(dict(steps={}, log=[]), row, VERSION)
    assert set(verified) == {'sli=' + VERSION, 'sli-release-beta1-b=' + VERSION, 'libexample1=' + dependency}
    archive, = repo.glob('libexample1_*.deb')
    data = bytearray(archive.read_bytes())
    data[-1] ^= 1
    archive.write_bytes(data)
    with pytest.raises(subprocess.CalledProcessError) as error:
        update.install(dict(steps={}, log=[]), row, VERSION)
    assert 'download' in error.value.cmd
