"""Exercise native restores with private files and real certificates."""
from contextlib import nullcontext
import json
import os
from pathlib import Path
import shutil
from types import SimpleNamespace

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
import pytest

from deploy.linux import native_restore as restore, sli_secrets
from deploy.linux.sli_core.ca import IssuingCA


def test_rollback_uses_complete_cached_kit_or_exact_repository_versions(tmp_path, monkeypatch):
    packages = ('sli', 'sli-host', 'sli-rollback-hold', 'sli-server-dotnet')
    version = '1.0-1~deb13'
    archives = {name: tmp_path / f'{name}_{version}_amd64.deb' for name in packages}
    monkeypatch.setattr(restore, 'APT_ARCHIVES', tmp_path)
    monkeypatch.setattr(restore.install, 'trusted_path', lambda path: path)

    def metadata(argv):
        name = Path(argv[2]).name.split('_')[0]
        return f'Package: {name}\nVersion: {version}\nArchitecture: amd64\n'.encode()

    monkeypatch.setattr(restore.native, 'command', metadata)
    for path in list(archives.values())[:-1]:
        path.touch()
    assert restore.rollback_packages(version, None) == {name: f'{name}={version}' for name in packages}
    archives['sli-server-dotnet'].touch()
    assert restore.rollback_packages(version, None) == {name: str(path) for name, path in archives.items()}


def issuing_ca(material):
    return IssuingCA(x509.load_pem_x509_certificate(material['agent_root_certificate']),
                     x509.load_pem_x509_certificate(material['agent_issuer_certificate']),
                     serialization.load_pem_private_key(material['agent_issuer_key'], password=None))


@pytest.mark.parametrize('interrupted', [None, 'host', 'bootstrap', 'postgres', 'workers', 'files',
                                        'migrate', 'pointer', 'receipt', 'recovery', 'accept', 'epoch', 'start', 'result'])
def test_clean_restore_retries_in_order(tmp_path, monkeypatch, interrupted):
    release = tmp_path / 'releases' / 'beta1-aaaaaaaaaaaa'
    release.mkdir(parents=True)
    manifest = {'schema_version': 1, 'migration_ledger': [1], 'postgres_version': 18}
    state = tmp_path / 'data' / 'state'
    state.mkdir(parents=True)
    installed = state / 'installed.json'
    (state / 'pending-release.json').write_text(json.dumps({'schema_version': 1, 'release': release.name}))
    transactions = state.parent / 'transactions'
    transactions.mkdir()
    current = tmp_path / 'current'
    private = tmp_path / 'archive'
    companion = private / 'companion'
    (companion / 'state').mkdir(parents=True)
    captured = dict(manifest, release='/opt/sli/releases/' + release.name, manifest_sha256='verified-digest')
    (companion / 'state/installed.json').write_text(json.dumps(captured))
    (companion / 'site.toml').write_text('server_name = "example.test"\n')
    (companion / 'runtime.json').write_text('{}')
    (private / 'manifest.json').write_text('{}')
    captured_at = '2026-11-30T22:20:00+00:00'
    data_manifest = {'components': {'postgres': {'consistency_point': {'snapshot_at_utc': captured_at}}, 'files': {}}}
    roles = set()
    steps = []
    timestamps = set()
    epochs = set()

    def step(name):
        steps.append(name)
        if name == interrupted and steps.count(name) == 1:
            raise RuntimeError('interrupted')

    def atomic(path, value):
        if path == installed:
            step('pointer')
        path.write_text(json.dumps(value))
        if path == installed:
            timestamps.add(value['installed_at_utc'])
            step('receipt')
        if path.name == 'result.json' and value.get('services_restored'):
            step('result')

    def systemctl(argv, **kwargs):
        if argv == ['systemctl', 'start', 'sli-bootstrap-pg.service']:
            roles.update({'sli_migration', 'adlog_user'})
            step('bootstrap')
        if argv[-1] == 'migrate':
            assert 'sli_storage_login' in roles
            step('migrate')

    def restore_postgres(*args, **kwargs):
        assert {'sli_migration', 'adlog_user'} <= roles
        roles.add('adlog_storage_worker')
        step('postgres')

    def configure(_):
        assert 'adlog_storage_worker' in roles
        roles.add('sli_storage_login')
        step('workers')

    def start_checked(_):
        assert installed.is_file() and 'migrate' in steps
        assert Path(restore.upgrade.os.readlink(current)) == release
        result = json.loads(next(transactions.glob('*/result.json')).read_text())
        if result['status'] == 'committed':
            assert len(epochs) == 1
        step('start' if result['status'] == 'committed' else 'accept')

    def record_epoch(transaction, capture):
        assert capture.isoformat() == captured_at
        epochs.add(transaction)
        step('epoch')

    monkeypatch.setattr(restore.install, 'STATE', state)
    monkeypatch.setattr(restore.install, 'CURRENT', current)
    monkeypatch.setattr(restore.install, 'SITE', tmp_path / 'site.toml')
    monkeypatch.setattr(restore.install, 'SECRETS', tmp_path / 'credentials')
    monkeypatch.setattr(restore.install, 'inventory', lambda name: (release, manifest, 'verified-digest'))
    monkeypatch.setattr(restore.install, 'trusted', Path.read_bytes)
    monkeypatch.setattr(restore.install, 'atomic', atomic)
    monkeypatch.setattr(restore.install, 'command', systemctl)
    monkeypatch.setattr(restore.install, 'start_backup_schedule', lambda schedule: None)
    monkeypatch.setattr(restore.install, 'preserve_recovery', lambda *args, **kwargs: step('recovery'))
    monkeypatch.setattr(restore.host, 'administrative_lock', nullcontext)
    monkeypatch.setattr(restore.host, 'Host', lambda: SimpleNamespace(prepare=lambda: None,
                        write=lambda path, body: Path(path).write_text(body), configure=lambda: step('host')))
    monkeypatch.setattr(restore.runtime, 'no_transaction', lambda: None)
    monkeypatch.setattr(restore.runtime, 'document', lambda path: json.loads(path.read_text()))
    monkeypatch.setattr(restore.runtime, 'configure', configure)
    monkeypatch.setattr(restore.runtime, 'release', lambda: pytest.fail('clean retry uses its staged release'))
    monkeypatch.setattr(restore.upgrade, 'TRANSACTIONS', transactions)
    monkeypatch.setattr(restore.upgrade, 'sync_tree', lambda *args, **kwargs: None)
    monkeypatch.setattr(restore.upgrade, 'fence', lambda: None)
    monkeypatch.setattr(restore.upgrade, 'testing_units', lambda *args: None)
    monkeypatch.setattr(restore.upgrade, 'start_checked', start_checked)
    monkeypatch.setattr(restore.native, 'DATA', state.parent)
    monkeypatch.setattr(restore.native, 'ensure_directory', lambda path, *_: path.mkdir())
    monkeypatch.setattr(restore.native, 'verify', lambda *args: ({}, private, data_manifest))
    monkeypatch.setattr(restore.native, 'configure', lambda: None)
    monkeypatch.setattr(restore, 'secret_material', lambda *args: {})
    monkeypatch.setattr(restore, 'record_agent_restore', record_epoch)
    monkeypatch.setattr(restore.sli_secrets, 'tls_rollover_pending', lambda *args: False)
    monkeypatch.setattr(restore.restore_existing, 'restore_postgres', restore_postgres)
    monkeypatch.setattr(restore.restore_existing, 'restore_files', lambda *args, **kwargs: step('files'))
    if os.name == 'nt':
        # Preserve pointer replacement and receipt handling on hosts without symlink privileges.
        monkeypatch.setattr(Path, 'symlink_to', lambda path, target: path.write_text(str(target)))
        monkeypatch.setattr(restore.upgrade, 'os', SimpleNamespace(
            readlink=Path.read_text, replace=os.replace, O_RDONLY=os.O_RDONLY, O_DIRECTORY=0,
            open=lambda path, flags: os.open(os.devnull, flags), fsync=lambda fd: None, close=os.close))

    if interrupted:
        with pytest.raises(RuntimeError, match='^interrupted$'):
            restore.restore_verified(private, private.name, True)
    restore.restore_verified(private, private.name, not installed.exists())

    assert list(dict.fromkeys(steps)) == ['host', 'bootstrap', 'postgres', 'workers', 'files',
                                         'migrate', 'pointer', 'receipt', 'recovery', 'accept', 'epoch', 'start', 'result']
    assert steps.count('postgres') == (2 if interrupted == 'postgres' else 1)
    receipt = json.loads(installed.read_text())
    assert timestamps == {receipt.pop('installed_at_utc')}
    assert receipt == dict(captured, release=str(release))
    assert 'sli_storage_login' in roles
    assert json.loads(next(transactions.glob('*/journal.json')).read_text())['services_restored'] is True


def test_clean_restore_retries_an_interrupted_recovery_seal(tmp_path, monkeypatch):
    release = tmp_path / 'releases' / 'beta1-aaaaaaaaaaaa'
    release.mkdir(parents=True)
    runtimes = tmp_path / 'runtimes'
    python = runtimes / 'test' / 'bin' / 'python3.14'
    python.parent.mkdir(parents=True)
    python.write_bytes(b'synthetic executable')
    python.chmod(0o755)
    manifest = {'schema_version': 1, 'python': str(python)}
    units = tmp_path / 'units'
    units.mkdir()
    (units / 'sli-test.service').write_text('synthetic unit')
    recovery = tmp_path / 'recovery'
    staging = recovery / '.restore-test'
    state = tmp_path / 'state'
    state.mkdir()
    (state / 'installed.json').write_text(json.dumps({'installed_at_utc': '2026-12-06T00:00:00+00:00'}))

    def trusted(path):
        if path.is_relative_to(release / 'deploy/linux'):
            return b'synthetic helper'
        return path.read_bytes()

    def directory(path, *args, exist_ok=True):
        path.mkdir(parents=True, exist_ok=exist_ok)

    monkeypatch.setattr(restore.install, 'trusted', trusted)
    monkeypatch.setattr(restore.install, 'ensure_directory', directory)
    monkeypatch.setattr(restore.upgrade, 'ensure_directory', directory)
    monkeypatch.setattr(restore.install, 'atomic', lambda path, value: path.write_text(json.dumps(value)))
    monkeypatch.setattr(restore.install, 'STATE', state)
    monkeypatch.setattr(restore.install, 'RUNTIMES', runtimes)
    monkeypatch.setattr(restore.install, 'RECOVERY', recovery)
    monkeypatch.setattr(restore.upgrade, 'RECOVERY', recovery)
    monkeypatch.setattr(restore.upgrade, 'UNITS', units)
    monkeypatch.setattr(restore.upgrade, 'OVERRIDES', tmp_path / 'no-overrides')
    monkeypatch.setattr(restore.upgrade, 'sync_tree', lambda *args, **kwargs: None)
    manifest['python_sha256'] = restore.upgrade.digest(python)
    inventory = release / 'native-runtime.json'
    inventory.write_text(json.dumps(manifest))
    digest = restore.upgrade.digest(inventory)

    def interrupted_copy(source, destination):
        shutil.copytree(source, destination)
        raise RuntimeError('interrupted')

    monkeypatch.setattr(restore.native, 'copy_private', interrupted_copy)
    with pytest.raises(RuntimeError, match='^interrupted$'):
        restore.install.preserve_recovery(release, manifest, digest, staging=staging)
    assert (staging / release.name / 'release').is_dir()
    assert not (recovery / release.name).exists()

    monkeypatch.setattr(restore.native, 'copy_private', shutil.copytree)
    restore.install.preserve_recovery(release, manifest, digest, staging=staging)

    saved, seal = restore.upgrade.verify_recovery(release.name)
    assert seal['manifest_sha256'] == digest
    assert (saved / 'units/sli-test.service').read_text() == 'synthetic unit'
    assert not staging.exists()


@pytest.mark.parametrize('fresh, staged', [(True, False), (False, False), (True, True), (False, True)])
def test_restore_returns_files_settings_and_original_agent_trust(tmp_path, monkeypatch, fresh, staged):
    companion = tmp_path / 'companion'
    source = companion / 'secrets'
    source.mkdir(parents=True)
    agents, _ = sli_secrets._agent_bundle()
    tls = sli_secrets._tls_bundle(['example.test'])
    credentials = agents | tls | {'platform_owner_password': b'fixture-owner-password'}
    if staged:
        credentials['tls_ca_next'] = sli_secrets._tls_bundle(['sli'])['tls_ca']
    for name, body in credentials.items():
        (source / name).write_bytes(body)
    agent = '00000000-0000-4000-8000-000000000001'
    host = '00000000-0000-4000-8000-000000000002'
    key = ec.generate_private_key(ec.SECP256R1())
    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).sign(key, sli_secrets.hashes.SHA256())
    registered = issuing_ca(agents).issue(csr, agent, host).public_bytes(serialization.Encoding.DER)
    data = tmp_path / 'backup' / 'data'
    (data / 'files' / 'spool').mkdir(parents=True)
    (data / 'files' / 'spool' / 'packet').write_text('saved packet')
    live = tmp_path / 'live'
    live.mkdir()
    if not fresh:
        (live / 'superseded').write_text('later packet')
    monkeypatch.setattr(restore.native, 'DATA', live)
    monkeypatch.setattr(restore.restore_existing, 'native_files_destination', lambda path: False)
    site = {'server_name': 'example.test', 'bind': '192.0.2.17', 'https_port': 443, 'agents': True}
    config = {'agents': True, 'profiles': ['light'], 'bind': '192.0.2.17'}
    local_site = tmp_path / 'site.toml'
    if fresh:
        local_site.write_text(restore.render_site(site))
    local_runtime = tmp_path / 'runtime.json'
    local_secrets = tmp_path / 'live-secrets'
    local_secrets.mkdir()
    monkeypatch.setattr(restore.install, 'SITE', local_site)
    monkeypatch.setattr(restore.install, 'SECRETS', local_secrets)
    offline = tmp_path / 'offline-ca'
    monkeypatch.setattr(restore.install, 'OFFLINE_CA_DIRECTORY', offline)
    monkeypatch.setattr(restore.install, 'trusted', Path.read_bytes)
    monkeypatch.setattr(restore.host, 'administrative_lock', nullcontext)
    if os.name == 'nt':
        monkeypatch.setattr(sli_secrets, '_windows_acl', lambda *args, **kwargs: None)
    else:
        monkeypatch.setattr(sli_secrets.os, 'geteuid', lambda: 0)
        monkeypatch.setattr(sli_secrets.os, 'chown', lambda *args: None)
    monkeypatch.setattr(restore.runtime, 'CONFIG', local_runtime)
    monkeypatch.setattr(restore, 'write_secret', Path.write_bytes)
    monkeypatch.setattr(restore, 'replace_text', lambda path, body, **kw: path.write_text(body))
    monkeypatch.setattr('deploy.linux.native_setup.replace_text', restore.replace_text)
    configure = []
    monkeypatch.setattr(restore.runtime, 'configure', configure.append)
    monkeypatch.setattr(sli_secrets, '_check_path', lambda path, **kw: None)
    postgres = []
    monkeypatch.setattr(restore.restore_existing, 'restore_postgres', lambda *args, **kw: postgres.append((args, kw)))
    monkeypatch.setattr(restore.install, 'command', lambda *args, **kw: None)

    material = restore.secret_material(companion, config)
    postgres_manifest = {'components': {'postgres': {'row_counts': {'agents': 1}}}}
    journal = SimpleNamespace(value={'fresh': fresh}, write=lambda: None)
    restore.apply_data(data, postgres_manifest, config, site, material, journal)

    assert (live / 'spool' / 'packet').read_text() == 'saved packet'
    assert not (live / 'superseded').exists()
    assert configure == [config]
    assert postgres == [((data, postgres_manifest), {'replace_existing': True, 'use_default_tablespace': True})]
    if not fresh:
        assert restore.parse_site(local_site.read_text())['server_name'] == 'example.test'
        assert json.loads(local_runtime.read_text())['agents'] is True
    restored = {path.name: path.read_bytes() for path in local_secrets.iterdir()}
    assert restored['tls_ca'] == tls['tls_ca']
    assert issuing_ca(restored).verify_client(registered).public_bytes(serialization.Encoding.DER) == registered
    if staged:
        assert restored['tls_ca_next'] != credentials['tls_ca_next']
        assert (offline / 'tls_ca_next_key').is_file()
        assert restore.parse_site(local_site.read_text())['extra_names'] == ['sli']


@pytest.mark.parametrize('purge', ['success', 'failure', 'unverified', 'missing_rollback'])
def test_upgrade_package_cleanup_keeps_the_rollback_target(tmp_path, monkeypatch, capsys, purge):
    commands = []
    timer = SimpleNamespace(state='disabled')
    releases = ['beta1-' + digit * 12 for digit in 'abcde']
    old, current = releases[-2:]
    obsolete = {'sli-release-' + name for name in releases[:3]}
    kept = {'sli-release-' + name for name in (old, current)}
    unrelated = {'sli', 'sli-host', 'sli-release-other', 'sli-release-' + releases[0] + '-extra'}
    installed = obsolete | kept | unrelated
    if purge == 'missing_rollback':
        installed.remove('sli-release-' + old)
    transactions = tmp_path / 'transactions'
    source = transactions / ('a' * 32)
    source.mkdir(parents=True)
    verified = purge != 'unverified'
    version = '2.0-1~deb13'
    (source / 'journal.json').write_text(json.dumps({
        'schema_version': 1, 'transaction': source.name, 'status': 'committed', 'step': 'after',
        'created_at_utc': '2026-11-26T00:00:00+00:00', 'target_version': version,
        'accepted_release': current, 'previous': old, 'previous_version': '1.0-1~deb13',
        'checkpoint': 'backup', 'services_restored': verified,
    }), encoding='utf-8')
    (source / 'result.json').write_text(json.dumps({'status': 'committed', 'terminal': True}), encoding='utf-8')
    journal = SimpleNamespace(path=tmp_path / 'rollback', value={'status': 'recovering'}, write=lambda: None)
    monkeypatch.setattr(restore, 'setup_lock', nullcontext)
    monkeypatch.setattr('deploy.linux.native_setup.setup_lock', nullcontext)
    monkeypatch.setattr(restore.host, 'Host', lambda: SimpleNamespace(require_backup_mount=lambda: None))
    monkeypatch.setattr(restore.upgrade, 'operation_lock', lambda _: nullcontext())
    monkeypatch.setattr(restore.upgrade, 'TRANSACTIONS', transactions)
    monkeypatch.setattr(restore.install, 'trusted', Path.read_bytes)
    monkeypatch.setattr(restore.upgrade.os, 'geteuid', lambda: 0, raising=False)
    monkeypatch.setattr(restore.upgrade.os, 'umask', lambda _: None)
    monkeypatch.setattr(restore, 'pending', lambda _: None)
    monkeypatch.setattr(restore.runtime, 'no_transaction', lambda: None)
    monkeypatch.setattr(restore.runtime, 'release', lambda: (tmp_path / current, {}, 'digest'))
    monkeypatch.setattr(restore.upgrade, 'package_metadata', lambda _: {'version': version})

    def inventory(release):
        assert 'sli-release-' + release in installed
        return tmp_path / release, {}, 'digest'

    def package_manager(argv, **kwargs):
        if Path(argv[0]).name == 'dpkg-query':
            return SimpleNamespace(stdout=''.join(f'{name}\tinstalled\n' for name in sorted(installed))
                                   + f'sli-release-beta1-{"f" * 12}\tconfig-files\n')
        assert Path(argv[0]).name == 'dpkg' and argv[1] == '--purge'
        assert set(argv[2:]) == obsolete
        commands.append('purge')
        if purge == 'failure' and commands == ['purge']:
            raise restore.upgrade.subprocess.CalledProcessError(1, argv)
        installed.difference_update(argv[2:])
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(restore.install, 'inventory', inventory)
    monkeypatch.setattr(restore.upgrade.subprocess, 'run', package_manager)
    assert restore.upgrade.main(['purge-old-release-packages', version]) == 0
    warning = capsys.readouterr().err
    if purge == 'failure':
        assert commands == ['purge']
        assert installed == obsolete | kept | unrelated
        assert len(warning.splitlines()) == 1 and 'exit status 1' in warning
        assert all(name in warning for name in obsolete)
        assert restore.upgrade.finished_transaction(restore.upgrade.Journal(source))
        assert restore.upgrade.main(['purge-old-release-packages', version]) == 0
        assert commands == ['purge', 'purge']
        assert installed == kept | unrelated
        assert not capsys.readouterr().err
        return
    if purge in {'unverified', 'missing_rollback'}:
        assert commands == []
        assert obsolete <= installed
        return
    assert commands == ['purge']
    assert installed == kept | unrelated
    assert not warning

    monkeypatch.setattr(restore.upgrade, 'verify_recovery', lambda _: ('recovery', None))
    monkeypatch.setattr(restore.upgrade, 'checkpoint_receipt', lambda _: commands.append('verify'))
    monkeypatch.setattr(restore.upgrade, 'checkpoint_root', lambda _: tmp_path)
    monkeypatch.setattr(restore.native, 'verify', lambda _: None)
    def apt(*args, download_only=False):
        commands.append('download' if download_only else 'downgrade')
        if not download_only:
            timer.state = 'enabled'  # Old package postinst did this during downgrade.

    def systemctl(argv, **kwargs):
        assert argv == ['systemctl', 'disable', '--now', 'sli-backup.timer']
        commands.append('disable-backup')
        timer.state = 'disabled'

    monkeypatch.setattr(restore, 'apt_rollback', apt)
    monkeypatch.setattr(restore.install, 'command', systemctl)
    monkeypatch.setattr(restore.install, 'backup_schedule', lambda: timer.state)
    monkeypatch.setattr(restore, 'begin', lambda *args, **kw: journal)
    monkeypatch.setattr(restore.upgrade, 'fence', lambda: commands.append('fence'))
    monkeypatch.setattr(restore, 'save_current', lambda _: commands.append('preserve'))
    monkeypatch.setattr(restore.upgrade, 'restore_checkpoint', lambda _, committed_source: commands.append(committed_source.path.name))
    monkeypatch.setattr(restore.upgrade, 'switch', lambda root, *_: commands.append(root.name))
    monkeypatch.setattr(restore.upgrade, 'testing_units', lambda: None)
    monkeypatch.setattr(restore.upgrade, 'publish', lambda *args, **kw: None)
    monkeypatch.setattr(restore.upgrade, 'retained_runtime', lambda recovery: recovery)
    monkeypatch.setattr(restore, 'finish', lambda *args: commands.append('start'))

    restore.rollback()

    assert commands == ['purge', 'verify', 'download', 'fence', 'preserve', source.name, old,
                        'downgrade', 'disable-backup', 'start']
    assert journal.value['accepted_release'] == old
    assert journal.value['backup_schedule'] == timer.state == 'disabled'
