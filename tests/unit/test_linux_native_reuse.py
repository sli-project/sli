"""Retained-data setup: synthetic inventories only, no host services or secrets."""
import hashlib
import importlib.util
import json
import shutil
import sys
from contextlib import ExitStack, contextmanager, nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest

from deploy.linux import native_host as host
from deploy.linux import native_install as install
from deploy.linux import native_package as package
from deploy.linux import native_preinstall as preinstall
from deploy.linux import native_runtime as runtime
from deploy.linux import native_setup as setup
from deploy.linux import native_upgrade as upgrade


@pytest.fixture
def removed_kit(tmp_path, monkeypatch):
    from deploy.linux import native_backup as backup

    version, release = '1.0-1~deb13', 'beta1-0123456789ab'
    state, recovery = tmp_path / 'var/lib/sli/state', tmp_path / 'var/lib/sli/recovery'
    current = tmp_path / 'opt/sli/current'
    target = current.parent / 'releases' / release
    target.parent.mkdir(parents=True)
    units = state / 'removed-units/saved/local'
    units.mkdir(parents=True)
    archive = recovery / release / 'release'
    archive.mkdir(parents=True)
    site = tmp_path / 'etc/sli/site.toml'
    site.parent.mkdir(parents=True)
    site.write_text('server_name = "192.0.2.10"\nagents = false\n')
    transactions = state.parent / 'transactions'
    transactions.mkdir()
    database = tmp_path / 'var/lib/sli-db'
    pg = database / 'pgdata/18/main'
    pg.mkdir(parents=True)
    (pg / 'PG_VERSION').write_text('18\n')
    (pg / 'data').write_bytes(b'x' * 8192)
    (units / 'sli-postgresql.service').write_text('[Service]\n')
    if sys.platform == 'win32':
        # Windows uses backslash as a path separator and restricts creating links.
        monkeypatch.setattr(host, 'MOUNT_UNIT', 'srv-sli-db.mount')
    (units / host.MOUNT_UNIT).write_text(host.directory_mount_unit('/var/lib/sli-db'), newline='\n')
    receipt = state / 'host-prepared.json'
    receipt.write_text(json.dumps({'version': 1, 'mount': host.MOUNT, 'storage_mode': 'directory',
                                   'directory': '/var/lib/sli-db', 'filesystem_uuid': 'disk-a'}))
    info = SimpleNamespace(version=version, package='./release.deb', calls=[], packages='', current=current,
                           target=target, uid=0, state=state, archive=archive, units=units, pg=pg, volume='disk-a',
                           free=10**12, candidate=release)
    if sys.platform == 'win32':
        is_link, readlink, resolve = Path.is_symlink, Path.readlink, Path.resolve
        monkeypatch.setattr(Path, 'is_symlink', lambda p: p == current or is_link(p))
        monkeypatch.setattr(Path, 'readlink', lambda p: info.target if p == current else readlink(p))
        monkeypatch.setattr(Path, 'resolve', lambda p, strict=False: resolve(info.target if p == current else p, strict=strict))
    else:
        current.symlink_to(target)

    # Model root-owned administrative paths without changing ownership on the test machine.
    lstat, stat = Path.lstat, Path.stat

    def metadata(path):
        if path == current:
            return SimpleNamespace(st_uid=info.uid, st_mode=0o120777)
        entry = lstat(path)
        if path.is_relative_to(tmp_path) or path in tmp_path.parents:
            return SimpleNamespace(st_uid=0, st_mode=entry.st_mode & ~0o022,
                                   st_size=entry.st_size, st_mtime_ns=entry.st_mtime_ns)
        return entry

    def prepared_stat(path, **kwargs):
        entry = stat(path, **kwargs)
        if path == receipt:
            return SimpleNamespace(st_uid=0, st_mode=0o100600, st_size=entry.st_size, st_mtime_ns=entry.st_mtime_ns)
        return entry

    monkeypatch.setattr(Path, 'lstat', metadata)
    monkeypatch.setattr(Path, 'stat', prepared_stat)
    for module in (runtime, install):
        monkeypatch.setattr(module, 'STATE', state)
        monkeypatch.setattr(module, 'RECOVERY', recovery)
        monkeypatch.setattr(module, 'CURRENT', current)
        monkeypatch.setattr(module, 'RELEASES', target.parent)
    monkeypatch.setattr(install, 'SITE', site)
    monkeypatch.setattr(upgrade, 'RUNTIME_HELPER', tmp_path / 'usr/lib/sli/native_runtime.py')
    monkeypatch.setattr(upgrade, 'RECOVERY', recovery)
    monkeypatch.setattr(backup, 'ROOT', tmp_path / 'var/backups/sli/native')
    for module in (runtime, upgrade):
        monkeypatch.setattr(module, 'TRANSACTIONS', transactions)
    real_recovery = preinstall.recovery_required
    monkeypatch.setattr(preinstall, 'recovery_required', lambda *, root=tmp_path: real_recovery(root=root))
    monkeypatch.setattr(upgrade, 'operation_lock', lambda *a, **kw: nullcontext())
    machine = host.Host(tmp_path)
    monkeypatch.setattr(host, 'Host', lambda: machine)
    monkeypatch.setattr(host, 'validate_identity', lambda: None)

    # Run the real filesystem checks on independent source and bind observations.
    info.bind = {'target': str(machine.path(host.MOUNT)), 'fstype': 'ext4', 'uuid': info.volume,
                 'options': 'rw,relatime,errors=remount-ro'}

    def filesystem(argv):
        assert argv[:3] == ['findmnt', '--json', '--target'] and argv[4:] == ['--output', 'TARGET,FSTYPE,OPTIONS,UUID']
        if argv[3] == str(database):
            row = {'target': '/', 'fstype': 'ext4', 'uuid': info.volume, 'options': 'rw,relatime'}
        else:
            assert argv[3] == str(machine.path(host.MOUNT))
            row = info.bind
        return json.dumps({'filesystems': [row]})

    monkeypatch.setattr(host, 'run', filesystem)
    monkeypatch.setattr(shutil, 'disk_usage', lambda path: SimpleNamespace(free=info.free))

    def command(argv, **kwargs):
        if Path(argv[0]).name == 'dpkg-query':
            return SimpleNamespace(stdout=info.packages, returncode=0)
        if Path(argv[0]).name == 'dpkg-deb' and '--show' in argv:
            assert argv[-1] == info.package
            return SimpleNamespace(stdout=f'sli-release-{info.candidate}\n{info.version}\n', returncode=0)
        if argv[0] == '/usr/bin/apt-get':
            info.calls.append(argv)
            return SimpleNamespace(returncode=0)
        pytest.fail('unexpected external command')

    monkeypatch.setattr(upgrade.subprocess, 'run', command)
    manifest = b'{"schema_version": 1}'
    digest = hashlib.sha256(manifest).hexdigest()
    (archive / 'native-runtime.json').write_bytes(manifest)
    meta = json.dumps({'schema_version': 1, 'release': release, 'version': version}).encode()
    (archive / 'native-package.json').write_bytes(meta)
    (archive.parent / 'recovery.json').write_text(json.dumps({
        'schema_version': 1, 'release': release, 'manifest_sha256': digest,
        'content_checksums': {'release/native-package.json': {'sha256': hashlib.sha256(meta).hexdigest(), 'size': len(meta)}},
    }))
    (state / 'installed.json').write_text(json.dumps({
        'schema_version': 1, 'release': str(target), 'manifest_sha256': digest,
    }))
    (state / 'package-install.json').write_text(json.dumps({
        'schema_version': 1, 'release': release, 'status': 'configured', 'first_start_pending': False,
        'site_sha256': install.site_digest(install.site_configuration()),
    }))
    return info


@pytest.mark.parametrize('phase', ['space', 'install'])
def test_removed_kit_accepts_only_the_same_release_with_retained_data(removed_kit, phase):
    kit = removed_kit
    assert preinstall.recovery_required()
    assert kit.current.is_symlink() and not kit.target.exists()
    before = (kit.state / 'installed.json').read_bytes()
    if phase == 'space':
        upgrade.check_package_space(kit.version, kit.package)
        assert not kit.calls
    else:
        assert upgrade.install_kit_upgrade(kit.version, kit.package, kit.package) == 0
        assert len(kit.calls) == 1 and kit.calls[0][-1] == kit.package
    assert kit.current.readlink() == kit.target
    assert (kit.state / 'installed.json').read_bytes() == before
    assert (kit.pg / 'data').read_bytes() == b'x' * 8192


@pytest.mark.parametrize('fault,reason', [
    ('partial', 'native_reuse_installation_required'),
    ('unpacked', 'native_reuse_installation_required'),
    ('unknown-owner', 'native_upgrade_registry_mismatch'),
    ('service-owner', 'native_service_user_conflict'),
    ('missing-site', 'native_reuse_installation_required'),
    ('live-unit', 'native_reuse_installation_required'),
    ('other-target', 'native_upgrade_registry_mismatch'),
    ('other-release', 'native_upgrade_package_mismatch'),
    ('other-version', 'native_upgrade_package_mismatch'),
    ('changed-archive', 'native_upgrade_recovery_mismatch'),
    ('changed-manifest', 'native_upgrade_recovery_mismatch'),
    ('incomplete', 'native_install_interrupted_requires_recovery'),
    ('different-site', 'native_setup_configuration_conflict'),
    ('no-archive', 'native_reuse_installation_required'),
    ('wrong-bind', 'native_removed_units_untrusted'),
    ('wrong-volume', 'native_database_mount_mismatch'),
    ('missing-data', 'native_database_mount_mismatch'),
    ('low-space', 'native_upgrade_insufficient_space'),
])
def test_removed_kit_refuses_inconsistent_state_before_apt(removed_kit, monkeypatch, fault, reason):
    kit = removed_kit
    if fault == 'partial':
        kit.packages = 'sli-host installed no\n'
    elif fault == 'unpacked':
        kit.packages = 'sli-runtime-old unpacked no\n'
    elif fault == 'unknown-owner':
        kit.uid = 1001
    elif fault == 'service-owner':
        def refuse():
            raise host.HostError('native_service_user_conflict')

        monkeypatch.setattr(host, 'validate_identity', refuse)
    elif fault == 'missing-site':
        install.SITE.unlink()
    elif fault == 'live-unit':
        unit = host.Host().path(host.SYSTEMD_DIRECTORY + '/sli-postgresql.service')
        unit.parent.mkdir(parents=True)
        unit.write_text('[Service]')
    elif fault == 'other-target':
        readlink = Path.readlink
        monkeypatch.setattr(Path, 'readlink', lambda p: kit.state if p == kit.current else readlink(p))
    elif fault == 'other-release':
        kit.candidate = 'other'
    elif fault == 'other-version':
        kit.version = '2.0-1~deb13'
    elif fault == 'changed-archive':
        (kit.archive / 'native-package.json').write_bytes(b'{}')
    elif fault == 'changed-manifest':
        (kit.archive / 'native-runtime.json').write_bytes(b'{}')
    elif fault == 'incomplete':
        receipt = kit.state / 'package-install.json'
        receipt.write_text(json.dumps(dict(json.loads(receipt.read_bytes()), status='failed')))
    elif fault == 'different-site':
        install.SITE.write_text('server_name = "192.0.2.11"\nagents = false\n')
    elif fault == 'no-archive':
        (kit.units / 'sli-postgresql.service').unlink()
    elif fault == 'wrong-bind':
        (kit.units / host.MOUNT_UNIT).write_text('What=/srv/other')
    elif fault == 'wrong-volume':
        kit.volume = 'disk-b'
    elif fault == 'missing-data':
        (kit.pg / 'PG_VERSION').unlink()
    elif fault == 'low-space':
        # Enough for the empty mount point, insufficient for the retained DB.
        from deploy.linux import native_backup as backup

        kit.free = host.Host().backup_space_estimate(backup.ROOT, pg_bytes=0)['capture_bytes']
    with pytest.raises(RuntimeError, match=reason):
        upgrade.check_package_space(kit.version, kit.package)
    with pytest.raises(RuntimeError, match=reason):
        upgrade.install_kit_upgrade(kit.version, kit.package, kit.package)
    assert not kit.calls
    assert (kit.pg / 'data').read_bytes() == b'x' * 8192


@pytest.mark.parametrize('phase', ['space', 'install'])
@pytest.mark.parametrize('case,reason', [
    ('conflicting_local_unit', 'native_existing_configuration_conflict'),
    ('foreign_bind_same_fs', 'native_database_mount_mismatch'),
    ('normal', None),
    ('bad_archive', 'native_removed_units_untrusted'),
    ('visible_mount', 'native_database_mount_mismatch'),
    ('matching_local_unit', None),
    ('own_bind', None),
    ('own_visible_mount', None),
    ('no_mount_info', 'native_database_mount_mismatch'),
    ('ambiguous_mount', 'native_database_mount_mismatch'),
    ('unrelated_mount', 'native_database_mount_mismatch'),
    ('unknown_mount', 'native_command_failed'),
    ('local_link', 'native_symlink_forbidden'),
    ('target_link', 'native_symlink_forbidden'),
    ('occupied', 'native_database_mount_mismatch'),
])
def test_removed_kit_mount_before_apt(removed_kit, monkeypatch, capsys, phase, case, reason):
    kit, machine = removed_kit, host.Host()
    target = machine.path(host.MOUNT)
    target.mkdir(parents=True)
    source = machine.path('/var/lib/sli-db')
    local = machine.path(host.SYSTEMD_DIRECTORY + '/' + host.MOUNT_UNIT)
    local.parent.mkdir(parents=True)
    archived = kit.units / host.MOUNT_UNIT
    own = case in {'own_bind', 'own_visible_mount'}
    checked = []
    is_link = Path.is_symlink

    def samefile(left, right):
        assert (left, right) == (source, target)
        checked.append('identity')
        return own

    filesystem = host.run

    def findmnt(argv):
        if '--json' in argv:
            return filesystem(argv)
        assert argv[0] == 'findmnt' and argv[argv.index('--target') + 1] == str(target)
        assert argv[argv.index('--output') + 1] == 'TARGET'
        checked.append('mount')
        if case == 'unknown_mount':
            raise host.HostError('native_command_failed')
        if case == 'no_mount_info':
            return ''
        if case == 'ambiguous_mount':
            return f'{target.parent}\n{target}\n'
        if case == 'unrelated_mount':
            return f'{source}\n'
        # Same device and ismount=False do not imply that the target is free.
        return str(target if own or case in {'foreign_bind_same_fs', 'visible_mount'} else target.parent) + '\n'

    def arm():
        if case == 'conflicting_local_unit':
            local.write_text(host.directory_mount_unit('/srv/other'), newline='\n')
        elif case in {'matching_local_unit', 'own_bind', 'own_visible_mount'}:
            local.write_bytes(archived.read_bytes())
        elif case == 'bad_archive':
            archived.write_text(host.directory_mount_unit('/srv/other'), newline='\n')
        elif case in {'local_link', 'target_link'}:
            link = local if case == 'local_link' else target
            monkeypatch.setattr(Path, 'is_symlink', lambda path: path == link or is_link(path))
        elif case == 'occupied' or own:
            (target / 'data').write_bytes(b'occupied')

    @contextmanager
    def lock(root, *, name):
        assert name == 'sli-beta-kit.lock'
        checked.append('lock')
        arm()  # The local unit or bind may change between the two checks.
        yield

    monkeypatch.setattr(host, 'run', findmnt)
    monkeypatch.setattr(Path, 'samefile', samefile)
    monkeypatch.setattr(upgrade.os.path, 'ismount', lambda path: case in {'visible_mount', 'own_visible_mount'})
    monkeypatch.setattr(upgrade, 'operation_lock', lock)

    def invoke():
        if phase == 'space':
            arm()
            return upgrade.check_package_space(kit.version, kit.package)
        return upgrade.install_kit_upgrade(kit.version, kit.package, kit.package)

    if reason is None:
        assert invoke() == (None if phase == 'space' else 0)
        assert len(kit.calls) == int(phase == 'install')
        if own:
            assert 'mount' in checked and 'identity' in checked
            if phase == 'space':
                assert _kit_cli(monkeypatch, 'check-package-space', kit.version, kit.package) == 0
                assert capsys.readouterr() == ('', '')
                assert not kit.calls
    else:
        with pytest.raises(RuntimeError, match=reason):
            invoke()
        assert not kit.calls
    assert ('lock' in checked) == (phase == 'install')
    assert (kit.pg / 'data').read_bytes() == b'x' * 8192


def _kit_cli(monkeypatch, *args):
    monkeypatch.setattr(upgrade.os, 'geteuid', lambda: 0, raising=False)
    monkeypatch.setattr(upgrade.os, 'umask', lambda mode: 0o022)
    monkeypatch.setattr(upgrade.sys, 'path', list(sys.path))
    return upgrade.main(list(args))


@pytest.mark.parametrize('phase', ['space', 'install', 'recheck', 'attach'])
@pytest.mark.parametrize('change,reason', [
    ({}, None),
    ({'options': 'ro,relatime'}, 'native_database_filesystem_readonly'),
    ({'options': 'relatime'}, 'native_database_filesystem_readonly'),
    ({'options': 'rw,ro,relatime'}, 'native_database_filesystem_readonly'),
    ({'target': '/'}, 'native_database_mount_mismatch'),
    ({'uuid': 'disk-b'}, 'native_database_mount_mismatch'),
], ids=['rw', 'ro', 'unknown', 'rw-and-ro', 'wrong-target', 'wrong-uuid'])
def test_removed_kit_active_bind_before_apt(removed_kit, monkeypatch, capsys, phase, change, reason):
    kit, machine = removed_kit, host.Host()
    source, target = machine.path('/var/lib/sli-db'), machine.path(host.MOUNT)
    target.mkdir(parents=True)
    local = machine.path(host.SYSTEMD_DIRECTORY + '/' + host.MOUNT_UNIT)
    local.parent.mkdir(parents=True)
    local.write_bytes((kit.units / host.MOUNT_UNIT).read_bytes())
    mounted = phase != 'attach'
    filesystem = host.run

    def findmnt(argv):
        if '--json' in argv:
            return filesystem(argv)
        assert argv == ['findmnt', '--noheadings', '--list', '--target', str(target), '--output', 'TARGET']
        return str(target if mounted else target.parent) + '\n'

    @contextmanager
    def lock(root, *, name):
        nonlocal mounted
        assert name == 'sli-beta-kit.lock'
        mounted = True
        kit.bind.update(change)
        yield

    monkeypatch.setattr(host, 'run', findmnt)
    monkeypatch.setattr(Path, 'samefile', lambda left, right: mounted and (left, right) == (source, target))
    monkeypatch.setattr(upgrade.os.path, 'ismount', lambda path: False)
    monkeypatch.setattr(upgrade, 'operation_lock', lock)
    if phase in {'recheck', 'attach'}:
        upgrade.check_package_space(kit.version, kit.package)
        assert not kit.calls
    else:
        kit.bind.update(change)

    def invoke():
        if phase == 'space':
            return upgrade.check_package_space(kit.version, kit.package)
        return upgrade.install_kit_upgrade(kit.version, kit.package, kit.package)

    if reason:
        with pytest.raises(RuntimeError, match=reason):
            invoke()
        if phase in {'space', 'install'} and reason == 'native_database_filesystem_readonly':
            args = (['check-package-space', kit.version, kit.package] if phase == 'space'
                    else ['install-kit-upgrade', kit.version, kit.package, kit.package])
            assert _kit_cli(monkeypatch, *args) == 1
            out, err = capsys.readouterr()
            assert not out and f'reason_code={reason}' in err
            assert str(target) not in err and str(source) not in err
        assert not kit.calls
    else:
        assert invoke() == (None if phase == 'space' else 0)
        assert len(kit.calls) == int(phase != 'space')
    assert (kit.pg / 'data').read_bytes() == b'x' * 8192


def test_removed_kit_rechecks_package_inventory_under_lock(removed_kit):
    kit = removed_kit
    upgrade.check_package_space(kit.version, kit.package)
    kit.packages = 'sli-server-dotnet half-configured no\n'
    with pytest.raises(RuntimeError, match='native_reuse_installation_required'):
        upgrade.install_kit_upgrade(kit.version, kit.package, kit.package)
    assert not kit.calls


@pytest.mark.parametrize('installed,version', [(False, '1.0-1~deb13'), (True, '1.0-1~deb13'), (True, '2.0-1~deb13')])
def test_removed_kit_keeps_normal_install_and_upgrade_paths(removed_kit, monkeypatch, installed, version):
    kit = removed_kit
    steps = []
    if installed:
        kit.target.mkdir()
        shutil.copyfile(kit.archive / 'native-package.json', kit.target / 'native-package.json')
        monkeypatch.setattr(runtime, 'release', lambda: (kit.target, {}, 'accepted'))
        kit.packages = 'sli-host installed no\n'
    else:
        monkeypatch.setattr(preinstall, 'recovery_required', lambda: False)
        monkeypatch.setattr(runtime, 'release', lambda: pytest.fail('no prior release'))
    monkeypatch.setattr(upgrade, 'check_checkpoint_space', lambda: steps.append('space'))
    monkeypatch.setattr(upgrade, 'run_kit_coordinator', lambda *args: steps.append(args[-1]) or 0)
    upgrade.check_package_space(version, kit.package)
    assert upgrade.install_kit_upgrade(version, kit.package, kit.package) == 0
    assert steps == (['space', 'prepare-package'] if installed and version != kit.version else [])
    assert len(kit.calls) == 1


@pytest.fixture
def same_release_setup(removed_kit, monkeypatch, tmp_path):
    """Real setup handoff, preflight, guarded acceptance, health and backup checks on disposable files."""
    from deploy.linux import native_backup as backup

    kit = removed_kit
    root, state = kit.target, kit.state
    script = root / 'deploy/linux/native_upgrade.py'
    script.parent.mkdir(parents=True)
    script.write_text('# synthetic staged release')
    release = root.name
    monkeypatch.setattr(install, 'RUNTIMES', tmp_path / 'runtimes')
    python = install.RUNTIMES / 'synthetic/bin/python3.14'
    python.parent.mkdir(parents=True)
    python.write_bytes(b'not executable')
    monkeypatch.setattr(install.os, 'access', lambda path, mode: path == python and mode == install.os.X_OK)
    manifest = {'schema_version': 1, 'migration_ledger': [1], 'roles': ['worker'], 'plugins': ['synthetic'],
                'python': str(python), 'python_sha256': upgrade.digest(python)}
    (root / 'native-runtime.json').write_text(json.dumps(manifest))
    shutil.copyfile(root / 'native-runtime.json', kit.archive / 'native-runtime.json')
    digest = upgrade.digest(root / 'native-runtime.json')
    (state / 'installed.json').write_text(json.dumps(dict(manifest, release=str(root), manifest_sha256=digest)))
    kit.seal = kit.archive.parent / 'recovery.json'

    def contents(directory, **kw):
        assert directory == kit.archive.parent
        return {'release/' + p.name: {'sha256': upgrade.digest(p), 'size': p.stat().st_size}
                for p in kit.archive.iterdir()}

    kit.seal.write_text(json.dumps(dict(manifest, release=release, manifest_sha256=digest,
                                        runtime_inventory=upgrade.runtime_inventory(python.parent.parent),
                                        content_checksums=contents(kit.archive.parent))))
    monkeypatch.setattr(upgrade, 'cleanup_bytecode', lambda *args: None)
    monkeypatch.setattr('deploy.linux.backup', SimpleNamespace(content_inventory=contents), raising=False)
    monkeypatch.setattr('deploy.linux.operation_wait', SimpleNamespace(InventoryProgress=object), raising=False)
    kit.marker, kit.receipt = state / 'reuse-package.json', state / 'package-install.json'
    for path in (kit.marker, state / 'pending-release.json'):
        path.write_text(json.dumps({'schema_version': 1, 'release': release}))
    site = setup.settings(server='192.0.2.10', port=443)
    site['agents'] = False
    install.SITE.write_text(setup.render_site(site))
    kit.receipt.write_text(json.dumps(dict(json.loads(kit.receipt.read_bytes()),
                                             site_sha256=install.site_digest(install.site_configuration()))))
    kit.earlier = runtime.TRANSACTIONS / ('a' * 32) / 'result.json'
    kit.earlier.parent.mkdir()
    completed = dict(schema_version=1, transaction=kit.earlier.parent.name, status='committed',
                     accepted_release=release, services_restored=True)
    kit.earlier.write_text(json.dumps(dict(completed, terminal=True)))
    kit.journal = kit.earlier.with_name('journal.json')
    kit.journal.write_text(json.dumps(dict(completed, step='after')))
    kit.events, kit.fault, kit.schedule, kit.retention = [], None, 'enabled', 7

    def step(name):
        kit.events.append(name)
        if kit.fault == 'timeout' and name == 'start':
            raise Deadline('operation_deadline_exceeded')
        if kit.fault == 'unit' and name == 'start':
            raise install.UnitCommandFailure('sli.target', 1, 'synthetic-private-detail')
        if kit.fault in {'stop sli-backup.service', 'disable sli.target'} and name == 'start':
            raise RuntimeError('synthetic-private-detail')
        if kit.fault == name:
            raise RuntimeError('synthetic-private-detail')

    verify_recovery = upgrade.verify_recovery

    def verify(candidate):
        assert candidate == release
        step('verify')
        return verify_recovery(candidate)

    def publish(path, value):
        assert path == kit.receipt
        if value['status'] == 'configured':
            step('configured')
        path.write_text(json.dumps(value))
        kit.events.append('published:' + value['status'])

    def command(argv, **kwargs):
        assert argv[0] == 'systemctl'
        action = {('start', 'sli-health.service'): 'health', ('enable', 'sli.target'): 'enable',
                  ('start', 'sli.target'): 'start', ('enable', 'sli-upgrade-resume.timer'): 'resume',
                  ('start', install.BACKUP_TIMER): 'schedule'}
        step(action.get(tuple(argv[1:]), ' '.join(argv[1:])))

    class Deadline(RuntimeError):
        pass

    def unhealthy(*args, **kwargs):
        raise RuntimeError('synthetic worker did not become ready')

    watch = SimpleNamespace(success=lambda: None, check=unhealthy)
    monkeypatch.setattr(install, 'operations', lambda: SimpleNamespace(
        OperationTimeout=Deadline, Watch=lambda *a, **kw: watch, readiness_history=lambda: None))
    monkeypatch.setattr(install, 'setup_deadline', nullcontext)
    monkeypatch.setattr(install, 'worker_health_failures', lambda rt: {'worker': 'failed'})
    monkeypatch.setattr(install, 'atomic', publish)
    monkeypatch.setattr(install, 'environment', dict)
    monkeypatch.setattr(install, 'command', command)
    monkeypatch.setattr(install, 'refresh_tls', lambda: 'current')
    monkeypatch.setattr(install, 'backup_schedule', lambda: kit.schedule)
    monkeypatch.setattr(install, 'wait_api', lambda config: step('api'))
    monkeypatch.setattr(install, 'preserve_recovery', lambda *a: step('preserve_recovery'))
    monkeypatch.setattr(install.platform, 'freedesktop_os_release', lambda: {'ID': 'debian', 'VERSION_ID': '13'})
    monkeypatch.setattr(install.platform, 'machine', lambda: 'x86_64')
    monkeypatch.setattr(upgrade, 'verify_recovery', verify)
    monkeypatch.setattr(runtime, 'release', lambda: install.inventory(release))
    monkeypatch.setattr(runtime, 'configuration', dict)
    monkeypatch.setattr(runtime, 'selected', lambda config: ['synthetic'])
    monkeypatch.setattr(runtime, 'systemd', lambda name: {'ActiveState': 'active', 'MainPID': '123'})
    monkeypatch.setattr(runtime, 'stop_writers', lambda: step('stop-writers'))
    monkeypatch.setattr(host, 'administrative_lock', lambda **kw: nullcontext())
    machine = host.Host()
    monkeypatch.setattr(machine, 'receipt', lambda: step('storage'))
    monkeypatch.setattr(machine, 'restore_removed_units', lambda *, verify_only: False)
    kit.pg_unit = machine.path(host.SYSTEMD_DIRECTORY + '/sli-postgresql.service')
    kit.mount_unit = machine.path(host.SYSTEMD_DIRECTORY + '/' + host.MOUNT_UNIT)
    kit.pg_unit.parent.mkdir(parents=True)
    kit.pg_unit.write_bytes((kit.units / 'sli-postgresql.service').read_bytes())
    kit.mount_unit.write_bytes((kit.units / host.MOUNT_UNIT).read_bytes())
    monkeypatch.setattr(backup, 'secret_sources', lambda: None)

    # Exercise the actual conflict check, with a restored service and unchanged policy by default.
    unit = 'sli-backup.service'
    kit.unit = machine.path('/usr/lib/systemd/system/' + unit)
    kit.unit.parent.mkdir(parents=True)
    kit.unit.write_text('[Service]\nEnvironment="SLI_RESTORE_CHECK_ROOT=/synthetic"\n'
                        'Environment="SLI_BACKUP_RETENTION=7"\nEnvironment="SLI_BACKUP_WEEKLY_RETENTION=4"\n'
                        'TimeoutStartSec=300\n', newline='\n')
    policy = SimpleNamespace(filesystem=lambda path: 'fake', retention_settings=lambda: (kit.retention, 4))
    monkeypatch.setitem(sys.modules, 'deploy.linux.backup_policy', policy)
    monkeypatch.setattr('deploy.linux.backup_policy', policy, raising=False)
    # Load the real settings reader with this fixture's isolated backup modules.
    name = 'deploy.linux.native_backup_settings'
    spec = importlib.util.spec_from_file_location(name, Path(install.__file__).with_name('native_backup_settings.py'))
    backup_settings = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, name, backup_settings)
    monkeypatch.setattr(name, backup_settings, raising=False)
    spec.loader.exec_module(backup_settings)
    kit.policy = install.SITE.with_name('backup-settings.json')
    kit.policy_mode = 0o100600
    kit.valid_policy = dict(backup_settings.initial_policy(), enabled=True, path=backup_settings.DEFAULT_PATH,
                            identity={'uuid': 'synthetic', 'target': '/backup', 'fsroot': '/'})
    kit.policy.write_text(json.dumps(kit.valid_policy))
    monkeypatch.setattr(backup_settings, 'POLICY', kit.policy)
    monkeypatch.setattr(backup, 'DRILLS', '/synthetic')
    monkeypatch.setattr(backup, 'units', lambda: {unit: '[Service]\nTimeoutStartSec=12h\n'})
    monkeypatch.setattr(backup, 'systemd_budget', lambda path: 300)
    monkeypatch.setattr(backup, 'capture_volume_admission', lambda *a, **kw: {'status': 'admitted'})
    monkeypatch.setattr(backup, 'command', command)
    monkeypatch.setattr(machine, 'require_backup_mount', lambda: step('backup.configure'))
    monkeypatch.setattr(machine, 'backup_space_estimate', lambda path: {'capture_bytes': 1})
    monkeypatch.setattr(machine, 'directory', lambda *a: None)
    monkeypatch.setattr(host, 'ensure_directory', lambda path: None)
    monkeypatch.setattr(host, 'grp', SimpleNamespace(getgrnam=lambda group: SimpleNamespace(gr_gid=0)))
    stat, write = Path.stat, machine.write

    def unit_stat(path, **kw):
        entry = stat(path, **kw)
        if path in (kit.unit, kit.policy):
            return SimpleNamespace(st_uid=0, st_gid=0, st_mode=kit.policy_mode if path == kit.policy else 0o100644,
                                   st_size=entry.st_size, st_mtime_ns=entry.st_mtime_ns)
        return entry

    monkeypatch.setattr(Path, 'stat', unit_stat)
    monkeypatch.setattr(machine, 'write', lambda name, *a: None if name == backup.HELPER else write(name, *a))

    def handoff(python, argv, env):
        assert argv == [manifest['python'], '-I', '-B', str(script), 'reuse-existing', release]
        with ExitStack() as stack:
            received = upgrade.receive_retained_marker(stack, env.get('SLI_RETAINED_MARKER'), release)
            upgrade.reuse_existing(release, retained_release=env.get('SLI_RETAINED_RELEASE'),
                                   retained_destination=env.get('SLI_RETAINED_DESTINATION'), received_marker=received)

    monkeypatch.setattr(setup.os, 'chdir', lambda path: None)
    monkeypatch.setattr(setup.os, 'execve', handoff)
    args = SimpleNamespace(reuse_existing=False, server=None, bind=None, port=None, uuid=None,
                           directory=None, backup_root=None)
    _prepared_retained_directory(kit, monkeypatch, tmp_path / 'original-directory', system=True)
    _synthetic_retained_lock(kit, monkeypatch)
    original_run = host.run
    target = machine.path(host.MOUNT)
    target.mkdir(parents=True)

    def mounted(argv):
        if '--target' in argv:
            location = Path(argv[argv.index('--target') + 1])
            if '--json' not in argv:
                assert location == target
                return str(target)
            row = {'target': str(target if location == target else machine.root),
                   'fstype': 'ext4', 'uuid': kit.volume, 'options': 'rw'}
            return json.dumps({'filesystems': [row]})
        if argv[:3] == ['findmnt', '--json', '--list']:
            row = {'target': str(machine.root), 'fstype': 'ext4', 'uuid': kit.volume, 'options': 'rw', 'fsroot': '/'}
            return json.dumps({'filesystems': [row, dict(row, target=str(machine.path(host.MOUNT)), fsroot='/var/lib/sli-db')]})
        return original_run(argv)

    monkeypatch.setattr(host, 'run', mounted)
    monkeypatch.setattr(Path, 'samefile', lambda source, other: source == kit.pg.parents[2] and other == target)

    kit.attempt = 0

    def run_setup():
        kit.attempt += 1
        if 'backup_root' not in install.site_configuration():
            kit.native.mkdir(parents=True, exist_ok=True)
        setup.configure(args)

    kit.run = run_setup
    kit.args = args
    return kit


@pytest.mark.parametrize('fault', [
    'backup.configure', 'preserve_recovery', 'configured', 'enable', 'start', 'resume', 'schedule', 'retention',
])
def test_same_release_setup_retries_after_health(same_release_setup, fault, capsys):
    kit = same_release_setup
    prior = [kit.unit, kit.seal, kit.pg / 'data', kit.earlier, kit.journal, install.SITE, kit.state / 'installed.json']
    expected = [p.read_bytes() for p in prior]
    kit.fault = fault
    if fault == 'retention':
        kit.retention = 8
    reason = 'native_existing_configuration_conflict' if fault == 'retention' else 'synthetic-private-detail'
    with pytest.raises(RuntimeError, match=reason):
        kit.run()
    assert kit.events.index('health') < kit.events.index('backup.configure')
    assert ('published:configured' in kit.events) == (fault in {'enable', 'start', 'resume', 'schedule'})
    assert kit.events[-3:] == ['stop-writers', 'disable sli.target', 'published:failed']
    failed = json.loads(kit.receipt.read_bytes())
    assert failed['status'] == 'failed' and failed['first_start_pending'] is False and kit.marker.exists()
    assert [p.read_bytes() for p in prior] == expected
    diagnostic = capsys.readouterr().err
    if fault == 'retention':
        with pytest.raises(RuntimeError, match=reason):
            kit.run()
        assert kit.events.count('backup.configure') == 2 and 'published:configured' not in kit.events
        assert [p.read_bytes() for p in prior] == expected
    kit.fault, kit.retention = None, 7
    kit.events.clear()
    kit.run()
    assert kit.events.count('verify') == kit.events.count('health') == 1
    assert kit.events[-5:] == ['published:configured', 'enable', 'start', 'resume', 'schedule']
    assert not kit.marker.exists() and json.loads(kit.receipt.read_bytes())['status'] == 'configured'
    assert [p.read_bytes() for p in prior] == expected
    assert 'stage=' + ('backup.configure' if fault == 'retention' else fault) in diagnostic
    assert 'synthetic-private-detail' not in diagnostic and str(kit.state) not in diagnostic
    if fault == 'retention':
        assert reason in diagnostic


def test_same_release_setup_without_upgrade_history(same_release_setup, capsys):
    kit = same_release_setup
    kit.earlier.unlink()
    kit.journal.unlink()
    kit.earlier.parent.rmdir()
    kit.fault = 'unit'
    with pytest.raises(install.UnitCommandFailure):
        kit.run()
    diagnostic = capsys.readouterr().err
    assert 'stage=start reason_code=native_install_command_failed' in diagnostic
    assert 'synthetic-private-detail' not in diagnostic
    kit.fault = None
    kit.run()
    assert kit.events.count('health') == 2 and not kit.marker.exists()
    assert not list(runtime.TRANSACTIONS.iterdir())


def test_same_release_setup_changed_retention_in_restored_unit(same_release_setup):
    kit = same_release_setup
    accepted = kit.unit.read_bytes()
    changed = accepted.replace(b'SLI_BACKUP_RETENTION=7', b'SLI_BACKUP_RETENTION=8')
    kit.unit.write_bytes(changed)
    for _ in range(2):
        with pytest.raises(RuntimeError, match='native_existing_configuration_conflict'):
            kit.run()
        assert kit.unit.read_bytes() == changed and kit.marker.exists()
        assert kit.events[-3:] == ['stop-writers', 'disable sli.target', 'published:failed']
    kit.unit.write_bytes(accepted)
    kit.run()
    assert kit.unit.read_bytes() == accepted and not kit.marker.exists()


@pytest.mark.parametrize('fault', ['stop sli-backup.service', 'disable sli.target'])
def test_same_release_setup_incomplete_cleanup_cannot_retry(same_release_setup, fault):
    kit = same_release_setup
    kit.fault = fault
    with pytest.raises(RuntimeError, match='synthetic-private-detail'):
        kit.run()
    assert kit.events[-3:] == ['stop-writers', 'disable sli.target', 'published:failed']
    kit.fault = None
    with pytest.raises(RuntimeError, match='native_install_interrupted_requires_recovery'):
        kit.run()
    assert kit.events.count('health') == 1 and kit.marker.exists()


@pytest.fixture
def scheduled_setup(same_release_setup, monkeypatch):
    from deploy.linux import native_backup_settings as backup_settings

    kit = same_release_setup
    kit.reads = []
    kit.read_log, kit.read_sources = [], []
    kit.read_purpose = 'schedule'
    kit.read_source = 'direct'
    kit.at_choice = None
    machine = host.Host()
    validate = machine.validate_retained_storage

    def observe_storage(*args, **kwargs):
        previous = kit.read_purpose
        kit.read_purpose = 'archive' if kwargs.get('archive') is not None else 'active'
        try:
            return validate(*args, **kwargs)
        finally:
            kit.read_purpose = previous

    monkeypatch.setattr(machine, 'validate_retained_storage', observe_storage)
    read = backup_settings.read_policy

    def observe_policy():
        kit.read_sources.append((kit.attempt, kit.read_source))
        if kit.at_choice is not None and kit.read_purpose == 'schedule':
            kit.at_choice()
        try:
            value = read()
        except backup_settings.SettingsError as error:
            kit.reads.append(str(error))
            kit.read_log.append((kit.read_purpose, None, None))
            raise
        kit.read_log.append((kit.read_purpose, value and value['path'], value and value['identity']))
        kit.reads.append(None if value is None else value['enabled'])
        return value

    monkeypatch.setattr(backup_settings, 'read_policy', observe_policy)
    return kit


def _attempt(archive=0, *, active=0, restore='skip', after_restore=0, receiver=0,
             start='skip', after_start=0, policy=True):
    """Expected calls from the planned interruption and mount state, not the observed log."""
    steps = [('setup', 'archive', policy)] * archive + [('setup', 'active', policy)] * active
    if restore != 'skip':
        steps.append(('setup', 'schedule', restore))
    steps += [('setup', 'active', policy)] * after_restore
    steps += [('receiver', 'active', policy)] * receiver
    if start != 'skip':
        steps.append(('receiver', 'schedule', start))
    return steps + [('receiver', 'active', policy)] * after_start


def _complete(archive=0, *, policy=True, masked=False, timer=True):
    # Missing units: one confirmation before policy, two across marker publication.
    # Existing units: three confirmations, no schedule restoration. The recipient
    # verifies five times through preflight, eleven around backup configuration.
    return _attempt(archive, active=1 if archive else 3, restore=policy if archive and not masked else 'skip',
                    after_restore=2 if archive else 0, receiver=5 + 11, start=policy if timer else 'skip',
                    after_start=3 if timer and policy is not False else 2, policy=policy)


def _assert_local_policy(kit, *attempts):
    expected = []
    for number, calls in enumerate(attempts, 1):
        for phase, purpose, value in calls:
            origin = 'isolated' if phase == 'setup' and getattr(kit, 'isolated', False) else 'direct'
            location = (kit.valid_policy['path'], kit.valid_policy['identity']) if isinstance(value, bool) else (None, None)
            expected.append((number, origin, purpose, value, *location))
    assert kit.reads == [entry[3] for entry in expected]
    assert kit.read_log == [(entry[2], entry[4], entry[5]) for entry in expected]
    assert kit.read_sources == [(entry[0], entry[1]) for entry in expected]
    assert len(getattr(kit, 'isolated_reads', [])) == sum(entry[1] == 'isolated' for entry in expected)


def _damage_policy(kit, fault):
    if fault == 'json':
        kit.policy.write_bytes(b'{"synthetic-private-detail":')
    elif fault == 'copies':
        kit.policy.write_text(json.dumps(dict(kit.valid_policy, copies=0)))
    elif fault == 'mode':
        kit.policy_mode = 0o100640
    else:
        assert fault == 'io'
        kit.fail_policy_io = True


def _policy_io(kit, monkeypatch):
    original = Path.open
    kit.fail_policy_io = False

    def fail_read(path, *args, **kwargs):
        if path == kit.policy and args == ('rb',) and kit.fail_policy_io:
            raise OSError('synthetic-private-detail')
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, 'open', fail_read)


@pytest.mark.parametrize('fault', ['json', 'copies', 'mode', 'io'])
@pytest.mark.parametrize('plain', [False, True])
def test_two_conditions_invalid_policy_before_first_action(restoring_schedule, monkeypatch, fault, plain):
    kit = restoring_schedule
    if plain:
        kit.pg_unit.write_bytes((kit.units / 'sli-postgresql.service').read_bytes())
        kit.mount_unit.write_bytes((kit.units / host.MOUNT_UNIT).read_bytes())
    original = kit.policy.read_bytes()
    before = kit.marker.read_bytes(), kit.receipt.read_bytes()
    _policy_io(kit, monkeypatch)
    _damage_policy(kit, fault)
    locks = []
    monkeypatch.setattr(host, 'administrative_lock', lambda **kw: locks.append('admin') or nullcontext())
    with pytest.raises(RuntimeError, match='^native_backup_schedule_unconfirmed$'):
        kit.run()
    unavailable = _attempt(int(not plain), active=int(plain), policy='backup_settings_unavailable')
    _assert_local_policy(kit, unavailable)
    assert not locks and not kit.transitions and not kit.ops and not kit.writes and not kit.links
    assert not kit.events and not kit.handoffs and not kit.opens and not kit.rights
    assert (kit.marker.read_bytes(), kit.receipt.read_bytes()) == before
    kit.policy_mode, kit.fail_policy_io = 0o100600, False
    kit.policy.write_bytes(original)
    kit.run()
    _assert_local_policy(kit, unavailable, _complete(0 if plain else 4, timer=not plain))
    assert kit.events.count('schedule') == int(not plain) and kit.events.count('start') == 1
    assert not kit.marker.exists() and kit.policy.read_bytes() == original


@pytest.mark.parametrize('schedule,fault,after_start', [
    ('enabled', 'json', False),
    ('enabled', 'json', True),
    ('enabled-runtime', 'json', True),
    ('enabled', 'copies', True),
    ('enabled', 'mode', True),
    ('enabled', 'io', True),
])
def test_retained_schedule_failure_keeps_retry(scheduled_setup, monkeypatch, capsys, schedule, fault, after_start):
    kit = scheduled_setup
    kit.schedule = schedule
    original = kit.policy.read_bytes()
    _policy_io(kit, monkeypatch)
    expected = []
    if after_start:
        kit.fault = 'unit'
        with pytest.raises(install.UnitCommandFailure):
            kit.run()
        expected.append(_attempt(active=3, receiver=16))
        _assert_local_policy(kit, *expected)
        assert kit.marker.exists()
        assert 'stage=start reason_code=native_install_command_failed' in capsys.readouterr().err
        kit.fault = None

    # Corrupt only after a successful destination check at the start stage.
    kit.at_choice = lambda: _damage_policy(kit, fault)
    for attempt in (1, 2):
        kit.policy_mode, kit.fail_policy_io = 0o100600, False
        kit.policy.write_bytes(original)
        kit.events.clear()
        with pytest.raises(RuntimeError, match='^native_backup_schedule_unconfirmed$'):
            kit.run()
        expected.append(_attempt(active=3, receiver=16, start='backup_settings_unavailable'))
        _assert_local_policy(kit, *expected)
        assert kit.reads.count('backup_settings_unavailable') == attempt
        assert capsys.readouterr().err.strip() == (
            'native_reinstall_failed stage=schedule reason_code=native_backup_schedule_unconfirmed')
        assert kit.events[-8:] == ['start', 'resume', 'stop sli-backup.timer', 'stop sli-backup.service',
                                   'stop sli-backup-drill.service', 'stop-writers', 'disable sli.target',
                                   'published:failed']
        receipt = json.loads(kit.receipt.read_bytes())
        assert receipt['status'] == 'failed' and receipt['first_start_pending'] is False
        assert receipt['failure_stage'] == 'schedule' and kit.marker.exists()
        assert receipt['accepted_reinstall']['backup_schedule'] == schedule

    kit.at_choice = None
    kit.policy_mode, kit.fail_policy_io = 0o100600, False
    kit.policy.write_bytes(original)
    kit.events.clear()
    kit.run()
    _assert_local_policy(kit, *expected, _complete())
    assert kit.reads[-1] is True and kit.events.count('schedule') == 1
    assert kit.events[-5:] == ['published:configured', 'enable', 'start', 'resume', 'schedule']
    assert json.loads(kit.receipt.read_bytes())['status'] == 'configured' and not kit.marker.exists()
    assert kit.policy.read_bytes() == original


@pytest.mark.parametrize('schedule,policy,reads,starts', [
    ('disabled', 'unreadable', [], 0),
    ('enabled', 'off', [False], 0),
    ('enabled', 'legacy', [None], 1),
    ('enabled', 'on', [True], 1),
    ('enabled-runtime', 'on', [True], 1),
])
def test_retained_schedule_preserves_choice(scheduled_setup, schedule, policy, reads, starts):
    kit = scheduled_setup
    kit.schedule, kit.fault = schedule, 'unit'
    with pytest.raises(install.UnitCommandFailure):
        kit.run()
    expected = [_attempt(active=3, receiver=16)]
    _assert_local_policy(kit, *expected)
    assert kit.marker.exists()
    if policy == 'legacy':
        kit.policy.unlink()
    elif policy == 'off':
        kit.policy.write_text(json.dumps(dict(kit.valid_policy, enabled=False)))
    elif policy == 'unreadable':
        original = kit.policy.read_bytes()
        receipt = kit.receipt.read_bytes()
        kit.policy.write_bytes(b'{')
        with pytest.raises(RuntimeError, match='^native_backup_schedule_unconfirmed$'):
            kit.run()
        expected.append(_attempt(active=1, policy='backup_settings_unavailable'))
        _assert_local_policy(kit, *expected)
        assert kit.marker.exists() and kit.receipt.read_bytes() == receipt and 'schedule' not in kit.events
        kit.policy.write_bytes(original)
    kit.fault = None
    kit.run()
    value = {'legacy': None, 'off': False}.get(policy, True)
    _assert_local_policy(kit, *expected, _complete(policy=value, timer=schedule != 'disabled'))
    assert [value for value, (purpose, _, _) in zip(kit.reads, kit.read_log, strict=True)
            if purpose == 'schedule'] == reads
    assert kit.events.count('schedule') == starts
    assert not kit.marker.exists() and json.loads(kit.receipt.read_bytes())['status'] == 'configured'


def test_retained_schedule_failed_stop_denies_retry(scheduled_setup):
    kit = scheduled_setup
    kit.at_choice = lambda: _damage_policy(kit, 'json')
    kit.fault = 'stop sli-backup.timer'
    with pytest.raises(RuntimeError, match='native_backup_schedule_unconfirmed'):
        kit.run()
    failed = json.loads(kit.receipt.read_bytes())
    assert failed['status'] == 'failed' and 'accepted_reinstall' not in failed and kit.marker.exists()
    kit.fault = kit.at_choice = None
    kit.policy.write_text(json.dumps(kit.valid_policy))
    with pytest.raises(RuntimeError, match='native_install_interrupted_requires_recovery'):
        kit.run()
    _assert_local_policy(kit, _attempt(active=3, receiver=16, start='backup_settings_unavailable'),
                         _attempt(active=3, receiver=5))
    assert kit.reads.count('backup_settings_unavailable') == 1 and 'schedule' not in kit.events


def test_other_schedule_callers_keep_existing_settings_error_behavior(scheduled_setup):
    kit = scheduled_setup
    kit.policy.write_bytes(b'{')
    install.start_backup_schedule('enabled')
    assert kit.reads == ['backup_settings_unavailable'] and not kit.events


class SetupInterrupted(BaseException):
    """Simulated loss of the setup process without an exception handler."""


@pytest.fixture(params=['direct', 'isolated'])
def restoring_schedule(scheduled_setup, monkeypatch, request):
    """Real one-shot unit restoration and setup. No processes, mounts or system units."""
    import builtins

    kit = scheduled_setup
    machine = host.Host()
    kit.schedule = 'disabled'
    kit.restores, kit.links, kit.handoffs = [], [], []
    kit.transitions = []
    kit.link_error = kit.no_link = False
    kit.cut = None
    kit.pg_unit.unlink()
    kit.mount_unit.unlink()
    original_write = machine.write

    def write_unit(name, body, *args):
        dest = machine.path(name)
        if dest in (kit.pg_unit, kit.mount_unit, kit.backup_unit):
            kit.writes.append(dest)
            dest.write_text(body, newline='\n')
        else:
            original_write(name, body, *args)

    def restore(**kwargs):
        restored = type(machine).restore_removed_units(machine, **kwargs)
        kit.restores.append(restored)
        if kit.cut == 'files':
            raise SetupInterrupted('cut')
        return restored

    # Keep Host.receipt, backup_mounted and directory validation real.
    guard = machine.path('/etc/postgresql-common/createcluster.conf')
    guard.parent.mkdir(parents=True)
    guard.write_text('create_main_cluster = false\n')
    kit.ops, kit.writes = [], []
    kit.db = SimpleNamespace(source=kit.pg.parents[2], target=machine.path(host.MOUNT),
                             unit=host.MOUNT_UNIT, state='own', uuid=kit.volume, options='rw')
    assert kit.db.target.is_dir()
    kit.mounts = [kit.db]
    kit.backup_unit = kit.pg_unit.with_name('var-backups-sli.mount')
    kit.start_failure = kit.on_reload = None
    kit.db.volume_parent, kit.db.location_fault, kit.db.change_on_start = machine.root, None, None

    def samefile(source, target):
        bind = next(b for b in kit.mounts if b.target == target)
        assert source == bind.source
        return bind.state == 'own'

    def mount_table():
        db = kit.db
        fault = db.location_fault
        parent = db.volume_parent
        source = {'target': str(parent), 'fstype': 'ext4', 'uuid': db.uuid, 'fsroot': '/', 'options': 'rw'}
        rows = [source]
        if parent != machine.root:
            rows.append(dict(source, target=str(machine.root), uuid='system'))
        if fault == 'source_bind':
            rows.append(dict(source, target=str(db.source), fsroot='/other'))
        elif fault == 'source_mount':
            rows.append(dict(source, target=str(db.source)))
        elif fault == 'parent_bind':
            rows.append(dict(source, target=str(db.source.parent), fsroot='/other'))
        elif fault == 'parent_hidden':
            rows.append(dict(source, target=str(db.source.parent.parent), fsroot='/other', uuid='external'))
        elif fault == 'duplicate':
            rows.append(source.copy())
        elif fault == 'missing':
            rows.clear()
        elif fault == 'unknown_root':
            del source['fsroot']
        elif fault == 'wrong_disk':
            source['uuid'] = 'other'
        elif fault == 'readonly':
            source['options'] = 'rw,ro'
        elif fault == 'pgdata':
            rows.append(dict(source, target=str(db.source / 'pgdata'), fsroot='/other/pgdata'))
        elif fault == 'pg_version':
            rows.append(dict(source, target=str(kit.pg / 'PG_VERSION'), fsroot='/other/PG_VERSION'))
        elif fault == 'target_pgdata':
            rows.append(dict(source, target=str(db.target / 'pgdata/18/main'), fsroot='/other'))
        if db.state != 'off':
            root = '/' + db.source.relative_to(parent).as_posix()
            active = dict(source, target=str(db.target), fsroot=root, options=db.options)
            if fault in {'wrong_bind_root', 'source_bind'}:
                active['fsroot'] = '/other'
            elif fault == 'no_bind_root':
                del active['fsroot']
            elif fault == 'duplicate_bind':
                rows.append(active.copy())
            elif fault == 'bind_wrong_disk':
                active['uuid'] = 'other'
            elif fault == 'bind_readonly':
                active['options'] = 'ro'
            if fault != 'no_bind':
                rows.append(active)
        # Irrelevant mounts are not evidence about the database volume.
        rows.append({'target': str(machine.root / 'unrelated'), 'fsroot': '/elsewhere', 'options': 'ro'})
        return json.dumps({'filesystems': rows})

    def host_command(argv):
        if argv[0] == 'findmnt':
            if '--target' not in argv and '--mountpoint' not in argv:
                assert '--list' in argv and '--json' in argv and 'FSROOT' in argv[-1].split(',')
                if not hasattr(kit.db, 'ambiguous'):
                    return mount_table()
            if '--target' not in argv:  # Old UUID receipt, not a managed bind.
                if '--mountpoint' in argv:
                    assert argv[argv.index('--mountpoint') + 1] == host.MOUNT
                row = {'target': host.MOUNT, 'fstype': 'ext4', 'uuid': kit.db.uuid, 'options': kit.db.options}
                rows = [] if kit.db.state == 'off' else [row]
                if 'FSROOT' in argv[-1].split(','):
                    if kit.db.fsroot is not None:
                        row['fsroot'] = kit.db.fsroot
                    if kit.db.ambiguous:
                        rows.append(dict(row, fsroot='/other'))
                if '--mountpoint' not in argv:
                    fault = kit.db.location_fault
                    if fault == 'missing':
                        rows.clear()
                    elif fault == 'duplicate':
                        rows.append(row.copy())
                    elif fault in {'pgdata', 'pgdata/18/main'}:
                        rows.append(dict(row, target=host.MOUNT + '/' + fault, fsroot='/other'))
                    rows.append(dict(row, target=host.MOUNT + '/pgdata-copy', fsroot='/sibling'))
                    rows.append(dict(row, target=str(machine.root), uuid='system', options='rw', fsroot='/'))
                return json.dumps({'filesystems': rows})
            path = Path(argv[argv.index('--target') + 1])
            bind = next(b for b in kit.mounts if path in (b.source, b.target))
            if '--json' not in argv:
                assert path == bind.target and argv[-1] == 'TARGET'
                if bind.state == 'unknown':
                    return ''
                if bind.state == 'ambiguous':
                    return f'{path.parent}\n{path}\n'
                return str(path.parent if bind.state == 'off' else path) + '\n'
            row = {'target': str(path if path == bind.target else path.parent), 'fstype': 'ext4',
                   'uuid': bind.uuid, 'options': bind.options if path == bind.target else 'rw'}
            if path == kit.db.source:
                row['target'] = str(path if kit.db.location_fault == 'source_bind' else kit.db.volume_parent)
            return json.dumps({'filesystems': [row]})
        if argv == ['systemctl', 'daemon-reload']:
            if kit.cut == 'before_reload':
                raise SetupInterrupted('cut')
            kit.ops.append('reload')
            if kit.on_reload:
                kit.on_reload()
            return
        assert argv[:2] == ['systemctl', 'start']
        bind = next(b for b in kit.mounts if b.unit == argv[2])
        if kit.cut == 'before_mount':
            raise SetupInterrupted('cut')
        kit.ops.append(bind.unit)
        if kit.start_failure == bind.unit:
            raise host.HostError('native_command_failed')
        if bind.state == 'off':
            bind.state = getattr(bind, 'on_start', 'own')
        if bind is kit.db and bind.change_on_start:
            bind.location_fault = bind.change_on_start
        if getattr(bind, 'db_readonly_on_start', False):
            kit.db.options = 'ro'
        if kit.cut == 'after_mount':
            raise SetupInterrupted('cut')

    monkeypatch.setattr(machine, 'write', write_unit)
    monkeypatch.setattr(machine, 'directory', lambda name, _mode: (
        kit.native.mkdir(exist_ok=True) if Path(name) == kit.native else machine.path(name).mkdir(parents=True)))
    monkeypatch.setattr(machine, 'restore_removed_units', restore)
    monkeypatch.setattr(machine, 'receipt', type(machine).receipt.__get__(machine))
    monkeypatch.setattr(host.os.path, 'ismount', lambda path: False)
    monkeypatch.setattr(Path, 'samefile', samefile)
    monkeypatch.setattr(host, 'run', host_command)
    publish = install.atomic

    def save(path, value):
        if path == kit.state / '.reuse-package-completing' / 'next':
            path.write_text(json.dumps(value))
        else:
            publish(path, value)

    transition = setup.publish_retained_marker

    def replace_marker(marker, observed, before, after):
        result = transition(marker, observed, before, after)
        assert marker == kit.marker and json.loads(marker.read_bytes()) == after
        kit.transitions.append((dict(after), tuple(kit.ops)))
        if kit.cut == 'intent':
            raise SetupInterrupted('cut')
        return result

    monkeypatch.setattr(setup, 'publish_retained_marker', replace_marker)
    monkeypatch.setattr(install, 'atomic', save)
    handoff = setup.os.execve

    def transfer(*args):
        assert json.loads(kit.marker.read_bytes()) == {'schema_version': 1, 'release': kit.target.name}
        kit.handoffs.append(kit.schedule)
        handoff(*args)

    monkeypatch.setattr(setup.os, 'execve', transfer)
    if request.param == 'isolated':
        original_import = builtins.__import__

        def isolated_import(name, globals=None, locals=None, fromlist=(), level=0):
            if globals is vars(setup) and name == 'deploy.linux' and fromlist == ('native_backup_settings',):
                raise ModuleNotFoundError(name)
            return original_import(name, globals, locals, fromlist, level)

        monkeypatch.setattr(builtins, '__import__', isolated_import)
    kit.isolated_reads = []

    def run(argv, **kwargs):
        if argv == ['systemctl', 'enable', install.BACKUP_TIMER]:
            kit.links.append(kit.schedule)
            if not kit.link_error and not kit.no_link:
                kit.schedule = 'enabled'
                if kit.cut == 'enabled':
                    raise SetupInterrupted('cut')
            return SimpleNamespace(returncode=int(kit.link_error), stdout='')
        assert request.param == 'isolated' and argv[1:4] == ['-I', '-B', '-c'] and argv[5] == str(kit.target)
        # Run only the installed helper's embedded policy reader in this fixture.
        output = []
        kit.isolated_reads.append(True)
        with monkeypatch.context() as patch:
            patch.setattr(kit, 'read_source', 'isolated')
            patch.setattr(sys, 'argv', ['-c', argv[5]])
            patch.setattr(sys, 'path', list(sys.path))
            try:
                exec(argv[4], {'print': output.append})
            except SystemExit as error:
                return SimpleNamespace(returncode=error.code, stdout='')
        return SimpleNamespace(returncode=0, stdout=''.join(output))

    monkeypatch.setattr(setup.subprocess, 'run', run)
    kit.isolated = request.param == 'isolated'
    return kit


@pytest.mark.parametrize('point', ['before_reload', 'before_mount', 'after_mount'])
def test_retained_bind_interruption(restoring_schedule, point):
    kit = restoring_schedule
    kit.db.state = 'off'
    kit.cut = point
    receipt = kit.receipt.read_bytes()
    with pytest.raises(SetupInterrupted, match='cut'):
        kit.run()
    assert kit.ops == {'before_reload': [], 'before_mount': ['reload'],
                       'after_mount': ['reload', host.MOUNT_UNIT]}[point]
    assert kit.writes == [kit.pg_unit, kit.mount_unit]
    assert 'restore_schedule_sha256' in json.loads(kit.marker.read_bytes())
    interrupted = _attempt(3 if point == 'before_reload' else 5)
    _assert_local_policy(kit, interrupted)
    assert kit.receipt.read_bytes() == receipt and not kit.handoffs and not kit.links
    assert kit.db.state == ('own' if point == 'after_mount' else 'off')
    kit.cut = None
    kit.run()
    assert kit.db.state == 'own' and kit.ops.count(host.MOUNT_UNIT) == 1
    assert kit.writes == [kit.pg_unit, kit.mount_unit]
    assert kit.handoffs == ['enabled'] and kit.events.count('schedule') == 1
    assert not kit.marker.exists() and json.loads(kit.receipt.read_bytes())['status'] == 'configured'
    _assert_local_policy(kit, interrupted, _complete(4 if point == 'after_mount' else 5))


@pytest.mark.parametrize('choice', ['off', 'masked', 'masked-runtime'])
def test_retained_bind_lost_between_attempts_preserves_schedule(restoring_schedule, choice):
    kit = restoring_schedule
    if choice == 'off':
        kit.policy.write_text(json.dumps(dict(kit.valid_policy, enabled=False)))
    else:
        kit.schedule = choice
    kit.cut = 'files'
    with pytest.raises(SetupInterrupted):
        kit.run()
    assert kit.ops == ['reload'] and kit.db.state == 'own'
    kit.cut = None
    kit.db.state = 'off'
    kit.run()
    assert kit.ops == ['reload', 'reload', host.MOUNT_UNIT] and kit.db.state == 'own'
    assert kit.writes == [kit.pg_unit, kit.mount_unit] and not kit.links
    assert kit.handoffs == [kit.schedule] and 'schedule' not in kit.events and not kit.marker.exists()


@pytest.mark.parametrize('fault', [
    'foreign', 'foreign_on_reload', 'unknown', 'ambiguous', 'occupied', 'ro', 'mixed', 'no_mode',
    'wrong_disk', 'pg_version', 'start', 'wrong_after_start', 'ro_after_start', 'guard',
])
def test_retained_bind_refuses_before_schedule_then_recovers(restoring_schedule, fault):
    kit = restoring_schedule
    kit.db.state, kit.cut = 'off', 'before_reload'
    with pytest.raises(SetupInterrupted):
        kit.run()
    kit.cut = None
    marker, receipt = kit.marker.read_bytes(), kit.receipt.read_bytes()
    pg_version = kit.pg / 'PG_VERSION'
    guard = host.Host().path('/etc/postgresql-common/createcluster.conf')
    if fault in {'foreign', 'unknown', 'ambiguous'}:
        kit.db.state = fault
    elif fault == 'foreign_on_reload':
        kit.on_reload = lambda: setattr(kit.db, 'state', 'foreign')
    elif fault == 'occupied':
        (kit.db.target / 'unrelated').write_bytes(b'unchanged')
    elif fault in {'ro', 'mixed', 'no_mode'}:
        kit.db.state = 'own'
        kit.db.options = {'ro': 'ro', 'mixed': 'ro,rw', 'no_mode': 'relatime'}[fault]
    elif fault == 'wrong_disk':
        kit.db.uuid = 'foreign'
    elif fault == 'pg_version':
        pg_version.write_text('17\n')
    elif fault == 'start':
        kit.start_failure = host.MOUNT_UNIT
    elif fault == 'wrong_after_start':
        kit.db.on_start = 'foreign'
    elif fault == 'ro_after_start':
        kit.db.options = 'ro'
    elif fault == 'guard':
        guard.write_text('create_main_cluster = true\n')
    with pytest.raises(host.HostError):
        kit.run()
    assert kit.marker.read_bytes() == marker and kit.receipt.read_bytes() == receipt
    blocked = _attempt({'foreign_on_reload': 3, 'start': 5, 'wrong_after_start': 5,
                        'ro_after_start': 5, 'guard': 5}.get(fault, 0))
    _assert_local_policy(kit, _attempt(3), blocked)
    assert not kit.links and not kit.handoffs and not kit.events
    assert kit.writes == [kit.pg_unit, kit.mount_unit]
    if fault not in {'start', 'wrong_after_start', 'ro_after_start', 'guard'}:
        assert host.MOUNT_UNIT not in kit.ops
    if fault == 'occupied':
        unrelated = kit.db.target / 'unrelated'
        assert unrelated.read_bytes() == b'unchanged'
        unrelated.unlink()
    if fault == 'pg_version':
        pg_version.write_text('18\n')
    if fault == 'guard':
        guard.write_text('create_main_cluster = false\n')
    kit.on_reload = kit.start_failure = None
    kit.db.options, kit.db.uuid, kit.db.on_start = 'rw', kit.volume, 'own'
    kit.db.state = 'own' if kit.db.state == 'own' else 'off'
    count = kit.ops.count(host.MOUNT_UNIT) + int(kit.db.state == 'off')
    kit.run()
    assert kit.db.state == 'own' and kit.ops.count(host.MOUNT_UNIT) == count
    assert kit.handoffs == ['enabled'] and not kit.marker.exists()
    assert kit.writes == [kit.pg_unit, kit.mount_unit]
    active = fault in {'ro', 'mixed', 'no_mode', 'ro_after_start', 'guard'}
    _assert_local_policy(kit, _attempt(3), blocked, _complete(4 if active else 5))


@pytest.mark.parametrize('fault', [
    'source_bind', 'source_mount', 'parent_bind', 'parent_hidden', 'duplicate', 'missing', 'unknown_root',
    'wrong_disk', 'readonly', 'pgdata', 'pg_version', 'target_pgdata', 'wrong_bind_root', 'no_bind_root',
    'duplicate_bind', 'bind_wrong_disk', 'bind_readonly', 'no_bind', 'change_on_reload', 'change_on_start',
    'moved_volume',
])
def test_retained_directory_location_rechecked(restoring_schedule, monkeypatch, fault):
    kit = restoring_schedule
    db = kit.db
    # Keep the same PG_VERSION, UUID and samefile result even for /other.
    db.state = 'off' if fault in {'change_on_reload', 'change_on_start'} else 'own'
    if fault == 'parent_hidden':
        _prepared_retained_directory(kit, monkeypatch, host.Host().root / 'initial-parent', system=False)
        db.volume_parent = db.source.parent
    kit.cut = 'before_reload'
    with pytest.raises(SetupInterrupted):
        kit.run()
    kit.cut = None
    marker, receipt = kit.marker.read_bytes(), kit.receipt.read_bytes()
    assert 'restore_schedule_sha256' in json.loads(marker)
    if fault == 'moved_volume':
        kit.on_reload = lambda: setattr(db, 'volume_parent', db.source.parent)
    elif fault == 'change_on_reload':
        kit.on_reload = lambda: setattr(db, 'location_fault', 'source_bind')
    elif fault == 'change_on_start':
        db.change_on_start = 'source_bind'
    else:
        db.location_fault = fault
    with pytest.raises(host.HostError, match='native_database_'):
        kit.run()
    assert kit.marker.read_bytes() == marker and kit.receipt.read_bytes() == receipt
    blocked = _attempt({'change_on_reload': 3, 'moved_volume': 3, 'change_on_start': 5}.get(fault, 0))
    _assert_local_policy(kit, _attempt(3), blocked)
    assert not kit.links and not kit.handoffs and not kit.events
    assert kit.ops == {'change_on_reload': ['reload'], 'moved_volume': ['reload'],
                       'change_on_start': ['reload', host.MOUNT_UNIT]}.get(fault, [])
    assert (kit.pg / 'PG_VERSION').read_bytes().strip() == b'18'
    db.location_fault = db.change_on_start = kit.on_reload = None
    if fault == 'moved_volume':
        db.volume_parent = host.Host().root
    kit.run()
    assert kit.ops.count(host.MOUNT_UNIT) == int(fault in {'change_on_reload', 'change_on_start'})
    assert kit.writes == [kit.pg_unit, kit.mount_unit] and kit.handoffs == ['enabled'] and not kit.marker.exists()
    _assert_local_policy(kit, _attempt(3), blocked, _complete(5 if fault == 'change_on_reload' else 4))


def _retained_uuid_source(kit, monkeypatch, uuid, *, mixed=False):
    """Prepare a separate synthetic UUID install, without directory proof from its neighbour."""
    machine = host.Host()
    root = machine.root / 'initial-uuid'
    with monkeypatch.context() as patch:
        initial = _synthetic_preparation(root, patch, type(machine)(root))
        initial.uuid = uuid
        initial.machine.prepare(uuid)
        assert not initial.proof.exists() and not initial.pending.exists()
        assert json.loads(initial.receipt.read_bytes()) == {'version': 1, 'mount': host.MOUNT, 'uuid': uuid}
        (kit.state / 'host-prepared.json').write_bytes(initial.receipt.read_bytes())
    kit.valid_policy['identity']['uuid'] = 'system'
    kit.policy.write_text(json.dumps(kit.valid_policy))
    if not mixed:
        kit.origin.unlink()
        kit.choice.unlink()


@pytest.mark.parametrize('fault', ['off', 'source_bind', 'pgdata', 'wrong_bind_root', 'uuid'])
def test_plain_retained_marker_only_confirms_existing_mount(restoring_schedule, monkeypatch, fault):
    kit = restoring_schedule
    db = kit.db
    kit.pg_unit.write_bytes((kit.units / 'sli-postgresql.service').read_bytes())
    if fault == 'uuid':
        db.uuid, db.fsroot, db.ambiguous = '57d03e4e-cd41-4f8b-a2a5-78696c6955ba', '/other', False
        _retained_uuid_source(kit, monkeypatch, db.uuid)
        pg = db.target / 'pgdata/18/main/PG_VERSION'
        pg.parent.mkdir(parents=True)
        pg.write_bytes(b'18\n')
    else:
        kit.mount_unit.write_bytes((kit.units / host.MOUNT_UNIT).read_bytes())
        if fault == 'off':
            db.state = 'off'
        else:
            db.location_fault = fault
    marker, receipt = kit.marker.read_bytes(), kit.receipt.read_bytes()
    with pytest.raises(host.HostError):
        kit.run()
    assert kit.marker.read_bytes() == marker and kit.receipt.read_bytes() == receipt
    assert not kit.writes and not kit.ops and not kit.events and not kit.reads and not kit.links and not kit.handoffs
    db.state, db.location_fault, db.fsroot = 'own', None, '/'
    kit.run()
    _assert_local_policy(kit, [], _complete(timer=False))
    assert not kit.writes and not kit.ops and not kit.links
    assert kit.handoffs == ['disabled'] and 'schedule' not in kit.events and not kit.marker.exists()


@pytest.mark.parametrize('state', ['off', 'own'])
def test_retained_directory_moved_between_attempts(confirmed_retained, state, capsys):
    """A different cluster can occupy the same absolute name on the same UUID."""
    kit = confirmed_retained
    db = kit.db
    db.volume_parent, db.state = db.source.parent, state
    assert db.source.relative_to(db.volume_parent).as_posix() == 'sli-db'
    kit.cut = 'before_reload'
    with pytest.raises(SetupInterrupted):
        kit.run()
    kit.cut = None
    assert not kit.ops and not kit.handoffs and not kit.events
    paths = [kit.marker, kit.receipt, kit.state / 'pending-release.json', kit.state / 'installed.json',
             kit.state / 'host-prepared.json', install.SITE, kit.units / 'sli-postgresql.service',
             kit.units / host.MOUNT_UNIT, kit.pg_unit, kit.mount_unit]
    before = [path.read_bytes() for path in paths]
    assert 'restore_schedule_sha256' in json.loads(before[0])
    # Model the volume formerly at /var/lib now visible at /var. The trusted
    # state files are still available, and the previous cluster is untouched.
    db.volume_parent = db.source.parent.parent
    old_source = db.volume_parent / 'sli-db'
    db.source.rename(old_source)
    kit.pg.mkdir(parents=True)
    (kit.pg / 'PG_VERSION').write_bytes(b'18\n')
    (kit.pg / 'data').write_bytes(b'y' * 8192)
    assert db.source.relative_to(db.volume_parent).as_posix() == 'lib/sli-db'
    assert db.uuid == json.loads((kit.state / 'host-prepared.json').read_bytes())['filesystem_uuid']
    assert (old_source / 'pgdata/18/main/data').read_bytes() == b'x' * 8192
    assert [path.read_bytes() for path in paths] == before
    for attempt in (1, 2):
        with pytest.raises(host.HostError, match='^native_database_location_unconfirmed$'):
            kit.run()
        assert capsys.readouterr().err.splitlines() == [
            'native_reinstall_failed stage=storage reason_code=native_database_location_unconfirmed',
            'Прежнее расположение базы не подтверждено. Верните исходное подключение тома и сверьте путь к базе внутри тома с записями до прерывания.',
        ]
        assert [path.read_bytes() for path in paths] == before
        assert kit.writes == [kit.pg_unit, kit.mount_unit]
        _assert_local_policy(kit, _attempt(3), *([[]] * attempt))
        assert not kit.ops and not kit.links and not kit.handoffs and not kit.events
    assert (kit.pg / 'data').read_bytes() == b'y' * 8192
    assert (old_source / 'pgdata/18/main/data').read_bytes() == b'x' * 8192


def test_retained_first_attempt_does_not_start_over_foreign_empty_bind(restoring_schedule):
    kit = restoring_schedule
    marker = kit.marker.read_bytes()
    receipt = kit.receipt.read_bytes()
    kit.db.state = 'foreign'  # Empty, same filesystem, ismount() is False.
    with pytest.raises(host.HostError):
        kit.run()
    assert kit.marker.read_bytes() == marker and kit.receipt.read_bytes() == receipt
    assert not kit.ops and not kit.writes and not kit.handoffs and not kit.transitions
    assert not kit.links and not kit.reads and not kit.opens and not kit.events and kit.schedule == 'disabled'
    kit.db.state = 'off'
    kit.run()
    assert kit.ops == ['reload', host.MOUNT_UNIT] and kit.handoffs == ['enabled']
    assert kit.links == ['disabled'] and kit.schedule == 'enabled' and kit.events.count('schedule') == 1
    (pending, before), (plain, after) = kit.transitions
    assert not before and after == tuple(kit.ops)
    assert plain == json.loads(marker) and set(pending) == set(plain) | {'restore_schedule_sha256'}
    assert len(pending['restore_schedule_sha256']) == 64 and not kit.marker.exists()


@pytest.mark.parametrize('phase,fault', [
    ('plain', 'pgdata/18/main'), ('pending', 'pgdata/18/main'), ('after_reload', 'pgdata/18/main'),
    ('pending', 'pgdata'), ('plain', 'missing'), ('after_reload', 'missing'),
    ('plain', 'duplicate'), ('after_reload', 'duplicate'),
])
def test_retained_uuid_nested_mount(restoring_schedule, monkeypatch, phase, fault):
    kit = restoring_schedule
    db = kit.db
    db.uuid, db.fsroot, db.ambiguous = '57d03e4e-cd41-4f8b-a2a5-78696c6955ba', '/', False
    _retained_uuid_source(kit, monkeypatch, db.uuid)
    (kit.units / host.MOUNT_UNIT).unlink()
    pg = db.target / 'pgdata/18/main/PG_VERSION'
    pg.parent.mkdir(parents=True)
    pg.write_bytes(b'18\n')
    if phase == 'plain':
        kit.pg_unit.write_bytes((kit.units / 'sli-postgresql.service').read_bytes())
    else:
        kit.cut = 'before_reload'
        with pytest.raises(SetupInterrupted):
            kit.run()
        kit.cut = None
    if phase == 'after_reload':
        kit.on_reload = lambda: setattr(db, 'location_fault', fault)
    else:
        db.location_fault = fault
    marker, receipt = kit.marker.read_bytes(), kit.receipt.read_bytes()
    assert ('restore_schedule_sha256' in json.loads(marker)) == (phase != 'plain')
    with pytest.raises(host.HostError, match='native_database_mount_mismatch'):
        kit.run()
    assert kit.marker.read_bytes() == marker and kit.receipt.read_bytes() == receipt
    prior = [] if phase == 'plain' else [_attempt(3)]
    blocked = _attempt(3 if phase == 'after_reload' else 0)
    _assert_local_policy(kit, *prior, blocked)
    assert not kit.links and not kit.handoffs and not kit.events
    assert kit.ops == (['reload'] if phase == 'after_reload' else [])
    assert pg.read_bytes() == b'18\n' and db.fsroot == '/'
    db.location_fault = kit.on_reload = None
    kit.run()
    assert kit.ops == ['reload'] * {'plain': 0, 'pending': 1, 'after_reload': 2}[phase]
    assert kit.writes == ([] if phase == 'plain' else [kit.pg_unit])
    assert kit.handoffs == (['disabled'] if phase == 'plain' else ['enabled'])
    assert kit.events.count('schedule') == int(phase != 'plain') and not kit.marker.exists()
    _assert_local_policy(kit, *prior, blocked, _complete(timer=False) if phase == 'plain' else _complete(3))


@pytest.mark.parametrize('fault', [
    'off', 'wrong_uuid', 'readonly', 'pg_version', 'managed_unit',
    'subdir', 'missing_root', 'ambiguous_root', 'subdir_after_reload',
])
def test_retained_previous_uuid_after_interruption(restoring_schedule, monkeypatch, fault):
    kit = restoring_schedule
    uuid = '57d03e4e-cd41-4f8b-a2a5-78696c6955ba'
    _retained_uuid_source(kit, monkeypatch, uuid)
    (kit.units / host.MOUNT_UNIT).unlink()
    kit.db.uuid, kit.db.fsroot, kit.db.ambiguous = uuid, '/', False
    pg = kit.db.target / 'pgdata/18/main/PG_VERSION'
    pg.parent.mkdir(parents=True)
    pg.write_bytes(b'18\n')
    kit.cut = 'before_reload'
    with pytest.raises(SetupInterrupted):
        kit.run()
    kit.cut = None
    marker, receipt = kit.marker.read_bytes(), kit.receipt.read_bytes()
    if fault == 'off':
        kit.db.state = 'off'
    elif fault == 'wrong_uuid':
        kit.db.uuid = 'foreign'
    elif fault == 'readonly':
        kit.db.options = 'ro'
    elif fault == 'pg_version':
        pg.write_bytes(b'17\n')
    elif fault == 'subdir':
        kit.db.fsroot = '/other'
    elif fault == 'missing_root':
        kit.db.fsroot = None
    elif fault == 'ambiguous_root':
        kit.db.ambiguous = True
    elif fault == 'subdir_after_reload':
        kit.on_reload = lambda: setattr(kit.db, 'fsroot', '/other')
    else:
        kit.mount_unit.write_bytes(b'foreign')
    with pytest.raises(RuntimeError):
        kit.run()
    assert not kit.handoffs and not kit.links and not kit.events
    assert kit.marker.read_bytes() == marker and kit.receipt.read_bytes() == receipt
    assert kit.ops == (['reload'] if fault == 'subdir_after_reload' else [])
    kit.db.fsroot, kit.db.ambiguous, kit.on_reload = '/', False, None
    kit.db.state, kit.db.uuid, kit.db.options = 'own', uuid, 'rw'
    if fault == 'pg_version':
        pg.write_bytes(b'18\n')
    if fault == 'managed_unit':
        assert kit.mount_unit.read_bytes() == b'foreign'
        kit.mount_unit.unlink()
    kit.run()
    assert kit.ops == ['reload'] * (2 if fault == 'subdir_after_reload' else 1)
    assert kit.writes == [kit.pg_unit]
    assert kit.handoffs == ['enabled'] and not kit.marker.exists()


def _prepare_external_storage(kit, backup, monkeypatch):
    """The source existed before removal. The synthetic target tracks bind changes."""
    (backup.source / 'native').mkdir()
    identity = {'target': '/mnt/backup', 'uuid': backup.uuid, 'fsroot': '/'}
    kit.policy.write_text(json.dumps(dict(kit.valid_policy, path=identity['target'], identity=identity)))
    previous = host.run

    def observe(argv):
        raw = previous(argv)
        if argv[0] == 'findmnt' and '--list' in argv and '--json' in argv:
            rows = json.loads(raw)['filesystems']
            source = {'target': str(backup.source), 'fstype': 'ext4', 'uuid': backup.uuid, 'fsroot': '/', 'options': 'rw'}
            rows.append(source)
            if backup.state != 'off':
                rows.append(dict(source, target=str(backup.target), options=backup.options,
                                 fsroot='/' if backup.state == 'own' else '/other'))
            return json.dumps({'filesystems': rows})
        if argv == ['systemctl', 'start', backup.unit] and backup.state == 'own':
            kit.native.mkdir(exist_ok=True)
        return raw

    monkeypatch.setattr(host, 'run', observe)


def _begin_external_recovery(kit, monkeypatch):
    machine = host.Host()
    source = '/mnt/backup'
    site = dict(install.site_configuration(), backup_root=source)
    install.SITE.write_text(setup.render_site(site))
    kit.receipt.write_text(json.dumps(dict(json.loads(kit.receipt.read_bytes()), site_sha256=install.site_digest(site))))
    backup = SimpleNamespace(source=machine.path(source), target=machine.path('/var/backups/sli'),
                             unit=kit.backup_unit.name, state='off', uuid='disk-b', options='rw')
    backup.source.mkdir(parents=True)
    kit.local_archive.rmdir()
    assert backup.target.is_dir() and not list(backup.target.iterdir())
    kit.mounts.append(backup)
    body = ('[Unit]\nDescription=SLI backup volume\nRequiresMountsFor=/mnt/backup\n'
            'Before=sli.target\n[Mount]\nWhat=/mnt/backup\nWhere=/var/backups/sli\nType=none\nOptions=bind\n')
    (kit.units / backup.unit).write_text(body, newline='\n')
    monkeypatch.setattr(machine, 'backup_device', lambda path: backup.uuid if path == backup.source else kit.db.uuid)
    monkeypatch.setattr(machine, 'require_backup_capacity', lambda *args: None)
    monkeypatch.setattr(machine, 'require_backup_mount', type(machine).require_backup_mount.__get__(machine))
    _prepare_external_storage(kit, backup, monkeypatch)
    kit.cut = 'before_mount'
    with pytest.raises(SetupInterrupted):
        kit.run()
    kit.cut = None
    assert kit.ops == ['reload'] and kit.writes == [kit.backup_unit, kit.pg_unit, kit.mount_unit]
    return backup, body


@pytest.mark.parametrize('fault', [
    'foreign', 'unknown', 'ro', 'wrong_after_start', 'start', 'unit', 'same_disk', 'archive', 'ro_during_backup',
])
def test_retained_backup_bind_required_before_schedule(restoring_schedule, monkeypatch, fault):
    kit = restoring_schedule
    backup, body = _begin_external_recovery(kit, monkeypatch)
    marker, receipt = kit.marker.read_bytes(), kit.receipt.read_bytes()
    policy = kit.policy.read_bytes()
    identity = {'target': '/mnt/backup', 'uuid': 'disk-b', 'fsroot': '/'}
    archive = ('archive', '/mnt/backup', identity)
    active = ('active', '/mnt/backup', identity)
    schedule = ('schedule', '/mnt/backup', identity)
    assert kit.read_log == [archive] * 6
    if fault in {'foreign', 'unknown'}:
        backup.state = fault
    elif fault == 'ro':
        assert (backup.source / 'native').is_dir()
        kit.native.mkdir()
        backup.state, backup.options = 'own', 'ro'
    elif fault == 'wrong_after_start':
        backup.on_start = 'foreign'
    elif fault == 'start':
        kit.start_failure = backup.unit
    elif fault in {'unit', 'archive'}:
        kit.backup_unit.write_bytes(b'foreign')
        if fault == 'archive':
            (kit.units / backup.unit).write_bytes(b'foreign')
    elif fault == 'ro_during_backup':
        backup.db_readonly_on_start = True
    else:
        backup.uuid = kit.db.uuid
    with pytest.raises(RuntimeError):
        kit.run()
    assert kit.marker.read_bytes() == marker and kit.receipt.read_bytes() == receipt
    failed_reads = {'start': 6, 'wrong_after_start': 6, 'ro_during_backup': 6, 'unit': 2, 'archive': 2}.get(fault, 1)
    assert kit.read_log == [archive] * (6 + failed_reads)
    assert kit.reads == [True] * len(kit.read_log) and kit.policy.read_bytes() == policy
    assert not kit.links and not kit.handoffs and not kit.events and not kit.opens and not kit.rights
    assert kit.writes == [kit.backup_unit, kit.pg_unit, kit.mount_unit]
    assert host.MOUNT_UNIT not in kit.ops
    assert kit.ops.count(backup.unit) == int(fault in {'start', 'wrong_after_start', 'ro_during_backup'})
    if fault in {'unit', 'archive'}:
        assert kit.backup_unit.read_bytes() == b'foreign'
        kit.backup_unit.write_text(body, newline='\n')
        if fault == 'archive':
            (kit.units / backup.unit).write_text(body, newline='\n')
    if fault == 'ro_during_backup':
        assert kit.db.options == 'ro' and backup.state == 'own'
        kit.db.options = 'rw'
    kit.start_failure = None
    backup.uuid, backup.options, backup.on_start = 'disk-b', 'rw', 'own'
    backup.state = 'own' if fault in {'ro', 'ro_during_backup'} else 'off'
    count = kit.ops.count(backup.unit) + int(backup.state == 'off')
    kit.run()
    assert backup.state == 'own' and kit.ops.count(backup.unit) == count and host.MOUNT_UNIT not in kit.ops
    assert kit.handoffs == ['enabled'] and not kit.marker.exists()
    assert kit.writes == [kit.backup_unit, kit.pg_unit, kit.mount_unit]
    assert kit.policy.read_bytes() == policy and kit.events.count('schedule') == 1 and kit.links == ['disabled']
    archived = 6 + failed_reads + (5 if fault in {'ro', 'ro_during_backup'} else 6)
    assert kit.read_log == [archive] * archived + [active, schedule] + [active] * 18 + [schedule] + [active] * 3
    assert kit.reads == [True] * len(kit.read_log)
    assert len(kit.isolated_reads) == (archived + 4 if kit.isolated else 0)


@pytest.mark.parametrize('fault', ['json', 'enable', 'unconfirmed'])
def test_restored_schedule_retry_requires_confirmation(restoring_schedule, fault, capsys):
    kit = restoring_schedule
    original = kit.policy.read_bytes()
    before = kit.receipt.read_bytes()
    if fault == 'json':
        kit.at_choice = lambda: _damage_policy(kit, 'json')
    else:
        kit.link_error = fault == 'enable'
        kit.no_link = fault == 'unconfirmed'

    failure = _attempt(4, active=1, restore='backup_settings_unavailable' if fault == 'json' else True)
    for attempt in (1, 2):
        kit.policy.write_bytes(original)
        with pytest.raises(RuntimeError, match='^native_backup_schedule_unconfirmed$'):
            kit.run()
        assert capsys.readouterr().err.strip() == (
            'native_reinstall_failed stage=schedule reason_code=native_backup_schedule_unconfirmed')
        assert kit.restores == [True] + [False] * (attempt - 1)
        _assert_local_policy(kit, *([failure] * attempt))
        assert len(kit.isolated_reads) == (6 * attempt if kit.isolated else 0)
        assert len(kit.links) == (0 if fault == 'json' else attempt)
        assert kit.marker.exists() and kit.receipt.read_bytes() == before
        assert not kit.handoffs and 'schedule' not in kit.events
    kit.at_choice = None
    kit.policy.write_bytes(original)
    kit.link_error = kit.no_link = False
    kit.run()
    assert kit.restores == [True, False, False]
    _assert_local_policy(kit, failure, failure, _complete(4))
    assert kit.reads[-2:] == [True, True] and kit.links[-1] == 'disabled'
    assert kit.handoffs == ['enabled'] and kit.events.count('schedule') == 1
    assert not kit.marker.exists() and json.loads(kit.receipt.read_bytes())['status'] == 'configured'


@pytest.mark.parametrize('choice', ['existing', 'masked', 'masked-runtime', 'off', 'legacy', 'enabled'])
def test_restored_schedule_respects_choice(restoring_schedule, choice):
    kit = restoring_schedule
    if choice == 'existing':
        kit.pg_unit.write_bytes((kit.units / 'sli-postgresql.service').read_bytes())
        kit.mount_unit.write_bytes((kit.units / host.MOUNT_UNIT).read_bytes())
    elif choice in ('masked', 'masked-runtime'):
        kit.schedule = choice
    elif choice == 'off':
        kit.policy.write_text(json.dumps(dict(kit.valid_policy, enabled=False)))
    elif choice == 'legacy':
        kit.policy.unlink()
    kit.run()
    assert kit.restores == [choice != 'existing']
    resume = choice in ('legacy', 'enabled')
    assert kit.links == (['disabled'] if resume else [])
    assert kit.handoffs == [kit.schedule] and kit.events.count('schedule') == int(resume)
    value = {'off': False, 'legacy': None}.get(choice, True)
    _assert_local_policy(kit, _complete(0 if choice == 'existing' else 4, policy=value,
                                        masked=choice.startswith('masked'), timer=resume))
    decisions = [result for result, (purpose, _, _) in zip(kit.reads, kit.read_log, strict=True)
                 if purpose == 'schedule']
    assert decisions == {'off': [False], 'legacy': [None, None], 'enabled': [True, True]}.get(choice, [])
    assert not kit.marker.exists()


def test_restored_schedule_retry_rechecks_current_choice(restoring_schedule):
    kit = restoring_schedule
    kit.link_error = True
    with pytest.raises(RuntimeError):
        kit.run()
    kit.link_error = False
    kit.policy.write_text(json.dumps(dict(kit.valid_policy, enabled=False)))
    kit.run()
    _assert_local_policy(kit, _attempt(4, active=1, restore=True), _complete(4, policy=False, timer=False))
    decisions = [result for result, (purpose, _, _) in zip(kit.reads, kit.read_log, strict=True)
                 if purpose == 'schedule']
    assert kit.restores == [True, False] and decisions == [True, False]
    assert kit.links == ['disabled'] and kit.handoffs == ['disabled']
    assert 'schedule' not in kit.events and not kit.marker.exists()


@pytest.mark.parametrize('point', ['intent', 'files', 'enabled'])
def test_restored_schedule_after_interruption(restoring_schedule, point):
    kit = restoring_schedule
    kit.cut = point
    before = kit.receipt.read_bytes()
    with pytest.raises(SetupInterrupted, match='cut'):
        kit.run()
    assert not kit.handoffs and kit.marker.exists() and kit.receipt.read_bytes() == before
    # The plain coordinator must reject the transient marker, even after enable.
    with pytest.raises(RuntimeError, match='native_install_interrupted_requires_recovery'):
        upgrade.reuse_existing(kit.target.name)
    assert kit.marker.exists() and 'start' not in kit.events
    kit.cut = None
    kit.run()
    assert kit.restores == ([True] if point == 'intent' else [True, False])
    assert kit.links == ['disabled'] and kit.handoffs == ['enabled']
    assert kit.events.count('schedule') == 1 and not kit.marker.exists()


@pytest.mark.parametrize('change', ['release', 'unknown', 'storage', 'files'])
def test_restored_schedule_refuses_unproven_intent(restoring_schedule, change):
    kit = restoring_schedule
    kit.link_error = True
    with pytest.raises(RuntimeError, match='native_backup_schedule_unconfirmed'):
        kit.run()
    kit.link_error = False
    if change == 'storage':
        path = kit.state / 'host-prepared.json'
        path.write_text(json.dumps(dict(json.loads(path.read_bytes()), filesystem_uuid='other')))
    elif change == 'files':
        kit.pg_unit.write_text('[Service]\n# foreign\n')
    else:
        marker = json.loads(kit.marker.read_bytes())
        marker.update({'release': 'other'} if change == 'release' else {'unknown': True})
        kit.marker.write_text(json.dumps(marker))
    saved = kit.marker.read_bytes()
    with pytest.raises(RuntimeError, match='native_install_interrupted_requires_recovery'):
        kit.run()
    assert not kit.handoffs and kit.marker.read_bytes() == saved and kit.links == ['disabled']


@pytest.mark.parametrize('stage_again', [False, True])
def test_restored_schedule_survives_same_kit_without_unpack(restoring_schedule, monkeypatch, stage_again):
    """The same-version command without preinst, with an optional repeated postinst stage."""
    kit = restoring_schedule
    kit.link_error = True
    with pytest.raises(RuntimeError, match='native_backup_schedule_unconfirmed'):
        kit.run()
    intent = kit.marker.read_bytes()
    kit.link_error = False
    shutil.copyfile(kit.archive / 'native-package.json', kit.target / 'native-package.json')
    previous_run = upgrade.subprocess.run

    def apt(argv, **kw):
        if argv[0] != '/usr/bin/apt-get':
            return previous_run(argv, **kw)
        assert '--reinstall' not in argv and '--fix-broken' in argv and 'install' in argv
        kit.calls.append(argv)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(upgrade.subprocess, 'run', apt)
    assert upgrade.install_kit_upgrade(kit.version, kit.package, kit.package) == 0
    assert len(kit.calls) == 1
    if stage_again:
        save = install.atomic

        def publish(path, value):
            if path == kit.state / 'pending-release.json':
                path.write_text(json.dumps(value))
            else:
                save(path, value)

        monkeypatch.setattr(install, 'atomic', publish)
        monkeypatch.setattr(install.os, 'geteuid', lambda: 0, raising=False)
        monkeypatch.setattr(install.os, 'umask', lambda mode: None)
        assert install.main(['stage', kit.target.name]) == 0
    assert kit.marker.read_bytes() == intent
    kit.run()
    assert kit.restores == [True, False] and kit.handoffs == ['enabled']
    assert kit.links == ['disabled', 'disabled'] and kit.events.count('schedule') == 1


@pytest.mark.parametrize('action', ['install', 'upgrade'])
@pytest.mark.parametrize('same_release', [True, False])
def test_preinst_preserves_pending_schedule(restoring_schedule, tmp_path, action, same_release):
    kit = restoring_schedule
    kit.link_error = True
    with pytest.raises(RuntimeError, match='native_backup_schedule_unconfirmed'):
        kit.run()
    pending = kit.marker.read_bytes()
    assert 'restore_schedule_sha256' in json.loads(pending)
    release = kit.target.name if same_release else 'other'
    try:
        with pytest.raises(preinstall.GuardError, match='native_install_interrupted_requires_recovery') as error:
            preinstall.package_install(action, release, root=tmp_path)
    finally:
        assert kit.marker.exists(), 'preinst removed a pending schedule'
        assert kit.marker.read_bytes() == pending, 'preinst replaced a pending schedule'
    diagnostic = preinstall.diagnostic(error.value)
    assert 'sudo sli-setup' in diagnostic and str(tmp_path) not in diagnostic
    assert not kit.handoffs and kit.links == ['disabled']
    with pytest.raises(RuntimeError, match='native_install_interrupted_requires_recovery'):
        upgrade.reuse_existing(kit.target.name)
    kit.link_error = False
    kit.run()
    assert kit.restores == [True, False] and kit.handoffs == ['enabled']
    assert kit.events.count('schedule') == 1 and not kit.marker.exists()


@pytest.mark.parametrize('action', ['install', 'upgrade'])
@pytest.mark.parametrize('invalid', [
    b'{"private-detail":', b'[]', b'{"schema_version":true,"release":"old"}',
    b'{"schema_version":1,"release":"old","unknown":0}',
    b'{"schema_version":1,"release":"old","release":"other"}',
    b'{"schema_version":1,"release":"../other"}',
])
def test_preinst_rejects_unknown_reuse_marker(removed_kit, tmp_path, action, invalid):
    marker = removed_kit.state / 'reuse-package.json'
    marker.write_bytes(invalid)
    with pytest.raises(preinstall.GuardError, match='native_install_interrupted_requires_recovery') as error:
        preinstall.package_install(action, 'new', root=tmp_path)
    assert marker.read_bytes() == invalid
    assert 'private-detail' not in preinstall.diagnostic(error.value)


@pytest.mark.parametrize('action', ['install', 'upgrade'])
@pytest.mark.parametrize('release', ['old', 'new'])
def test_preinst_keeps_plain_marker_semantics(removed_kit, tmp_path, action, release):
    marker = removed_kit.state / 'reuse-package.json'
    marker.write_text('{"schema_version":1,"release":"old"}')
    preinstall.package_install(action, release, root=tmp_path)
    if action == 'install':
        assert json.loads(marker.read_bytes()) == {'schema_version': 1, 'release': release}
    else:
        assert not marker.exists()


def test_same_release_setup_disabled_schedule(same_release_setup):
    kit = same_release_setup
    kit.schedule, kit.fault = 'disabled', 'start'
    with pytest.raises(RuntimeError, match='synthetic-private-detail'):
        kit.run()
    kit.fault = None
    kit.run()
    assert kit.events[-4:] == ['published:configured', 'enable', 'start', 'resume']
    assert 'schedule' not in kit.events and not kit.marker.exists()


def test_same_release_setup_unhealthy_cannot_retry(same_release_setup, capsys):
    kit = same_release_setup
    kit.fault = 'health'
    with pytest.raises(RuntimeError, match='native_install_workers_unhealthy'):
        kit.run()
    assert 'backup.configure' not in kit.events
    assert kit.events[-3:] == ['stop-writers', 'disable sli.target', 'published:failed']
    assert 'stage=health reason_code=native_install_workers_unhealthy' in capsys.readouterr().err
    failed = json.loads(kit.receipt.read_bytes())
    assert failed['first_start_pending'] is False and 'accepted_reinstall' not in failed
    kit.fault = None
    with pytest.raises(RuntimeError, match='native_install_interrupted_requires_recovery'):
        kit.run()
    assert kit.events.count('health') == 1 and kit.marker.exists()


@pytest.mark.parametrize('fault,reason', [
    ('legacy', 'native_install_interrupted_requires_recovery'),
    ('first-start', 'native_install_interrupted_requires_recovery'),
    ('configuring', 'native_install_interrupted_requires_recovery'),
    ('stage', 'native_install_interrupted_requires_recovery'),
    ('marker', 'native_install_interrupted_requires_recovery'),
    ('unlocked', 'native_install_interrupted_requires_recovery'),
    ('schedule', 'native_install_interrupted_requires_recovery'),
    ('storage', 'native_install_interrupted_requires_recovery'),
    ('archive', 'native_install_interrupted_requires_recovery'),
    ('manifest', 'native_recovery_manifest_mismatch'),
    ('archived-file', 'native_recovery_hash_mismatch'),
    ('partial-commit', 'native_transaction_pending'),
    ('unreconciled', 'native_transaction_pending'),
    ('site', 'native_site_reconfigure_requires_coordinator'),
    ('upgrade', 'native_transaction_pending'),
])
def test_same_release_setup_refuses_unsafe_retry(same_release_setup, fault, reason):
    kit = same_release_setup
    kit.fault = 'enable'
    with pytest.raises(RuntimeError, match='synthetic-private-detail'):
        kit.run()
    failed = json.loads(kit.receipt.read_bytes())
    if fault == 'legacy':
        failed.pop('accepted_reinstall')
        failed.pop('failure_stage')
    elif fault == 'first-start':
        failed['first_start_pending'] = True
    elif fault == 'configuring':
        failed['status'] = 'configuring'
    elif fault == 'stage':
        failed['failure_stage'] = 'health'
    elif fault == 'marker':
        kit.marker.write_text('{"schema_version":1,"release":"other"}')
    elif fault == 'schedule':
        kit.schedule = 'disabled'
    elif fault == 'storage':
        storage = kit.state / 'host-prepared.json'
        storage.write_text(json.dumps(dict(json.loads(storage.read_bytes()), filesystem_uuid='disk-b')))
    elif fault in {'archive', 'manifest'}:
        changes = {'masked_units': ['changed']} if fault == 'archive' else {'manifest_sha256': '0' * 64}
        kit.seal.write_text(json.dumps(dict(json.loads(kit.seal.read_bytes()), **changes)))
    elif fault == 'site':
        install.SITE.write_text(install.SITE.read_text().replace('192.0.2.10', '192.0.2.11'))
    elif fault == 'upgrade':
        kit.earlier.unlink()
    elif fault == 'archived-file':
        (kit.archive / 'native-package.json').write_bytes(b'changed')
    elif fault == 'partial-commit':
        for path in (kit.earlier, kit.journal):
            value = json.loads(path.read_bytes())
            value.pop('services_restored')
            path.write_text(json.dumps(value))
    elif fault == 'unreconciled':
        kit.journal.write_text(json.dumps(dict(json.loads(kit.journal.read_bytes()), status='rolled_back')))
        kit.earlier.write_text(json.dumps(dict(json.loads(kit.earlier.read_bytes()), status='rolled_back',
                                              package_reconciliation_required=True)))
    kit.receipt.write_text(json.dumps(failed))
    kit.fault = None
    kit.events.clear()
    with pytest.raises(RuntimeError, match=reason):
        if fault == 'unlocked':
            install.configure_guarded(kit.target.name)
        else:
            kit.run()
    assert set(kit.events) <= {'storage', 'verify'}
    assert kit.marker.exists() and json.loads(kit.receipt.read_bytes()) == failed


def test_timeout_outside_retained_setup_keeps_previous_recovery(same_release_setup, monkeypatch):
    kit = same_release_setup
    kit.marker.unlink()
    monkeypatch.setattr(upgrade, 'start_checked', lambda: kit.events.append('restart'))
    previous = kit.receipt.read_bytes()
    kit.fault = 'timeout'
    with pytest.raises(install.operations().OperationTimeout):
        install.configure_guarded(kit.target.name, operation_locked=True)
    assert kit.events[-3:] == ['restart', 'enable --now sli.target', 'schedule']
    assert kit.receipt.read_bytes() == previous


def test_same_release_setup_timeout_does_not_restart(same_release_setup, monkeypatch, capsys):
    kit = same_release_setup
    monkeypatch.setattr(upgrade, 'start_checked', lambda: pytest.fail('unexpected service restart'))
    kit.fault = 'timeout'
    with pytest.raises(install.operations().OperationTimeout):
        kit.run()
    assert kit.events[-3:] == ['stop-writers', 'disable sli.target', 'published:failed']
    assert 'stage=start reason_code=operation_deadline_exceeded' in capsys.readouterr().err
    kit.fault = None
    kit.run()
    assert not kit.marker.exists()


@pytest.fixture
def retained(tmp_path, monkeypatch):
    state = tmp_path / 'state'
    state.mkdir()
    old, new = tmp_path / 'old', tmp_path / 'new'
    for root in (old, new):
        root.mkdir()
        (root / 'deploy/linux').mkdir(parents=True)
        (root / 'deploy/linux/native_upgrade.py').write_text('# synthetic coordinator')
    site = setup.settings(server='192.0.2.10', port=443, mode='docker')
    site_path = tmp_path / 'site.toml'
    site_path.write_text(setup.render_site(site))
    for name, value in {
        'installed.json': {'release': str(old), 'manifest_sha256': 'old-digest'},
        'pending-release.json': {'schema_version': 1, 'release': 'new'},
        'host-prepared.json': {'directory': '/retained/db'},
        'package-install.json': {'release': 'old', 'status': 'configured',
                                 'site_sha256': install.site_digest(site)},
    }.items():
        (state / name).write_text(json.dumps(value))
    calls = []
    monkeypatch.setattr(install, 'STATE', state)
    monkeypatch.setattr(install, 'SITE', site_path)
    monkeypatch.setattr(install, 'trusted', lambda path: b'docker' if path.name == 'clickhouse-package-mode' else path.read_bytes())
    monkeypatch.setattr(install, 'inventory', lambda release: (
        old if release == 'old' else new, {'python': '/verified/python'}, release + '-digest'))
    monkeypatch.setattr(install, 'environment', dict)
    monkeypatch.setattr(setup.platform, 'freedesktop_os_release', lambda: {'ID': 'debian', 'VERSION_ID': '13'})
    monkeypatch.setattr(setup.platform, 'machine', lambda: 'x86_64')
    monkeypatch.setattr(setup, 'wait_api', lambda: None)
    local = tmp_path / host.SYSTEMD_DIRECTORY.lstrip('/')
    local.mkdir(parents=True)
    (local / 'sli-postgresql.service').write_text('[Service]\n')
    monkeypatch.setattr(host, 'Host', lambda: SimpleNamespace(
        path=lambda name: tmp_path / name.lstrip('/'),
        receipt=lambda: calls.append('receipt'),
        restore_removed_units=lambda *, verify_only: calls.append('restore') or False,
        prepare=lambda *a, **kw: pytest.fail('must not prepare storage'),
        configure=lambda: pytest.fail('must not bootstrap'),
        write=lambda *a: pytest.fail('must not publish fresh configuration or CA')))
    monkeypatch.setattr(host, 'administrative_lock', lambda *, wait=False: nullcontext())
    monkeypatch.setattr(upgrade, 'operation_lock', lambda root: nullcontext())
    transactions = tmp_path / 'transactions'
    transactions.mkdir()
    monkeypatch.setattr(upgrade, 'TRANSACTIONS', transactions)
    monkeypatch.setattr(upgrade, 'preflight', lambda: (old, tmp_path / 'recovery'))
    monkeypatch.setattr(runtime, 'no_transaction', lambda: None)
    monkeypatch.setattr(upgrade, 'package_metadata', lambda root: {'version': '1.0-1~deb13' if root == old else '2.0-1~deb13'})
    args = SimpleNamespace(reuse_existing=True, server=None, bind=None, port=None, clickhouse_mode=None,
                           uuid=None, directory=None, backup_root=None, non_interactive=True, new_owner_code=False)
    return SimpleNamespace(state=state, old=old, new=new, calls=calls, args=args)


def test_setup_reuse_selects_staged_candidate_and_only_new_coordinator(retained, monkeypatch):
    monkeypatch.setattr(setup.os, 'chdir', lambda root: retained.calls.append(('cwd', root)))
    monkeypatch.setattr(setup.os, 'execve', lambda *args: retained.calls.append(args))
    setup.configure(retained.args)
    executable, argv, env = retained.calls[1]
    assert executable == '/verified/python' and env == {}
    assert argv == ['/verified/python', '-I', '-B', str(retained.new / 'deploy/linux/native_upgrade.py'),
                    'reuse-existing', 'new']
    assert retained.calls[0] == ('cwd', retained.new)
    assert json.loads((retained.state / 'installed.json').read_text())['release'] == str(retained.old)


def test_setup_without_flag_reuses_an_installation_kept_by_removal(same_release_setup, monkeypatch):
    kit = same_release_setup
    machine = host.Host()
    kit.native.mkdir()
    assert not kit.args.reuse_existing
    manifest = json.loads((kit.target / 'native-runtime.json').read_bytes())
    marker = kit.marker.read_bytes()
    calls = []
    verify = machine.restore_removed_units

    def restore(**kwargs):
        calls.append('restore')
        return verify(**kwargs)

    monkeypatch.setattr(machine, 'restore_removed_units', restore)
    monkeypatch.setattr(setup.os, 'chdir', lambda root: calls.append(('cwd', root)))
    monkeypatch.setattr(setup.os, 'execve', lambda *args: calls.append(args))
    original = kit.origin.read_bytes()
    kit.origin.write_bytes(b'not-the-original')
    with pytest.raises(host.HostError, match='native_database_location_unconfirmed'):
        setup.configure(kit.args)
    assert not calls and not kit.events and not kit.opens and kit.marker.read_bytes() == marker
    kit.origin.write_bytes(original)
    setup.configure(kit.args)
    assert len(calls) == 3 and calls[:2] == ['restore', ('cwd', kit.target)]
    executable, argv, env = calls[2]
    decision = [True, kit.valid_policy['path'], kit.valid_policy['identity']]
    fingerprint = hashlib.sha256(json.dumps(decision, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    assert executable == manifest['python'] and env == {
        'SLI_RETAINED_RELEASE': kit.target.name, 'SLI_RETAINED_DESTINATION': fingerprint,
        'SLI_RETAINED_MARKER': _expected_marker_descriptor(kit.marker),
    }
    assert argv == [manifest['python'], '-I', '-B', str(kit.target / 'deploy/linux/native_upgrade.py'),
                    'reuse-existing', kit.target.name]
    assert kit.marker.read_bytes() == marker


def test_setup_without_marker_keeps_the_ordinary_path(retained, monkeypatch):
    retained.args.reuse_existing = False
    commands = []
    monkeypatch.setattr(setup.os, 'execve', lambda *args: pytest.fail('must not execve without marker'))
    monkeypatch.setattr(setup, 'command', lambda argv, **kw: commands.append(argv) or (
        'current' if kw.get('code') == 'native_setup_tls_refresh_failed' else ''))
    monkeypatch.setattr(setup, 'run_initial_admin', lambda *a: None)
    monkeypatch.setattr(setup.ssl, 'PEM_cert_to_DER_cert', lambda text: b'synthetic DER certificate')
    original_trusted = install.trusted
    monkeypatch.setattr(install, 'trusted', lambda path: b'synthetic public CA' if path.name == 'tls_ca'
                        else original_trusted(path))
    monkeypatch.setattr(host, 'Host', lambda: SimpleNamespace(
        receipt=lambda: retained.calls.append('receipt'),
        restore_removed_units=lambda: pytest.fail('must not restore units without marker'),
        write=lambda path, *a: retained.calls.append(('write', path)) if path.endswith('/tls-ca.crt')
        else pytest.fail('must not publish fresh configuration')))
    setup.configure(retained.args)
    assert 'receipt' in retained.calls
    assert 'restore' not in retained.calls
    assert ['systemctl', 'start', 'sli.target'] in commands


def test_reuse_of_another_version_names_the_missing_release(retained, monkeypatch, capsys):
    (retained.state / 'reuse-package.json').write_text(json.dumps({'schema_version': 1, 'release': 'new'}))
    retained.args.reuse_existing = False
    shutil.rmtree(retained.old)
    monkeypatch.setattr(setup.os, 'execve', lambda *args: pytest.fail('must not execve'))
    with pytest.raises(RuntimeError, match='native_reuse_previous_version_required'):
        setup.configure(retained.args)
    assert 'old' in capsys.readouterr().err
    assert retained.calls == []


def test_successful_reuse_clears_the_marker(same_release_setup, monkeypatch):
    kit = same_release_setup
    kit.native.mkdir()
    calls = []
    configure = install.configure_guarded

    def accept(release, *, operation_locked, retained_check):
        calls.append(('accept', release, operation_locked))
        return configure(release, operation_locked=operation_locked, retained_check=retained_check)

    monkeypatch.setattr(install, 'configure_guarded', accept)
    upgrade.reuse_existing(kit.target.name)
    assert not kit.marker.exists()
    assert calls == [('accept', kit.target.name, True)]
    assert kit.events.count('start') == 1 and not kit.handles


def test_failed_reuse_keeps_the_marker(same_release_setup, monkeypatch):
    kit = same_release_setup
    kit.native.mkdir()
    marker = kit.marker.read_bytes()
    calls = []

    def fail(release, *, operation_locked, retained_check):
        calls.append(('accept', release, operation_locked))
        retained_check()
        raise RuntimeError('native_install_api_unready')

    monkeypatch.setattr(install, 'configure_guarded', fail)
    with pytest.raises(RuntimeError, match='^native_install_api_unready$'):
        upgrade.reuse_existing(kit.target.name)
    assert kit.marker.read_bytes() == marker and not kit.handles
    assert calls == [('accept', kit.target.name, True)]


def test_two_conditions_mismatched_release_cannot_reach_acceptance(same_release_setup, monkeypatch):
    kit = same_release_setup
    installed = kit.state / 'installed.json'
    installed.write_text(json.dumps(dict(json.loads(installed.read_bytes()), release='other')))
    paths = (installed, kit.receipt, kit.marker, kit.state / 'pending-release.json')
    expected = [path.read_bytes() for path in paths]
    monkeypatch.setattr(install, 'configure_guarded', lambda *a, **kw: pytest.fail('unexpected acceptance'))
    with pytest.raises(RuntimeError, match='^native_install_interrupted_requires_recovery$'):
        upgrade.reuse_existing(kit.target.name)
    assert [path.read_bytes() for path in paths] == expected
    assert not kit.events and not kit.opens and not kit.rights


@pytest.mark.parametrize('policy, expected', [(None, True), ({'enabled': True}, True), ({'enabled': False}, False)])
def test_restore_backup_schedule_follows_policy(monkeypatch, policy, expected):
    calls = []
    fake_settings = SimpleNamespace(read_policy=lambda: policy, SettingsError=RuntimeError)
    monkeypatch.setitem(sys.modules, 'deploy.linux.native_backup_settings', fake_settings)
    monkeypatch.setattr('deploy.linux.native_backup_settings', fake_settings, raising=False)
    monkeypatch.setattr(install, 'backup_schedule', lambda: 'disabled')
    monkeypatch.setattr(setup, 'command', lambda argv, **kw: calls.append(argv) or '')
    assert setup.restore_backup_schedule() is expected
    assert calls == ([['systemctl', 'enable', 'sli-backup.timer']] if expected else [])


def test_restore_backup_schedule_skips_missing_timer(monkeypatch):
    calls = []
    monkeypatch.setattr(install, 'backup_schedule', lambda: 'not-found')
    monkeypatch.setattr(setup, 'read_backup_policy', lambda *a: pytest.fail('must not read policy without timer'))
    monkeypatch.setattr(setup, 'command', lambda argv, **kw: calls.append(argv) or '')
    assert setup.restore_backup_schedule() is False
    assert calls == []


def test_reuse_without_saved_installation_never_enters_fresh_setup(retained):
    (retained.state / 'installed.json').unlink()
    with pytest.raises(RuntimeError, match='native_reuse_installation_required'):
        setup.configure(retained.args)


def test_reuse_missing_site_refuses_before_fresh_interactive_questions(retained, monkeypatch):
    install.SITE.unlink()
    retained.args.non_interactive = False
    monkeypatch.setattr('builtins.input', lambda prompt: pytest.fail('reuse must never ask fresh setup questions'))
    with pytest.raises(RuntimeError, match='native_reuse_installation_required'):
        setup.configure(retained.args)


def test_stage_retained_installation_keeps_accepted_registry(retained, monkeypatch, capsys):
    monkeypatch.setattr(install.os, 'geteuid', lambda: 0, raising=False)
    monkeypatch.setattr(install, 'atomic', lambda path, value: path.write_text(json.dumps(value)))
    (retained.state / 'reuse-package.json').write_text(json.dumps({'schema_version': 1, 'release': 'new'}))
    before = (retained.state / 'installed.json').read_bytes()
    assert install.main(['stage', 'new']) == 0
    assert (retained.state / 'installed.json').read_bytes() == before
    assert json.loads((retained.state / 'pending-release.json').read_text())['release'] == 'new'
    output = capsys.readouterr().out
    assert 'sudo sli-setup' in output
    assert '--reuse-existing' not in output
    assert 'запустите' in output.lower()


def test_postinst_stages_removed_install_before_legacy_dispatch():
    body = package.scripts('new', '2.0-1~deb13')['postinst']
    assert body.index('test -e /var/lib/sli/state/reuse-package.json') < body.index('dispatch configure-package')
    assert body.index('sli-native-install stage new') < body.index('dispatch configure-package')


@pytest.mark.parametrize('action,installed,expected', [('install', True, True), ('install', False, False),
                                                      ('upgrade', True, False)])
def test_preinst_records_retained_install_independently_of_old_dpkg_version(tmp_path, monkeypatch, action, installed, expected):
    state = tmp_path / 'var/lib/sli/state'
    state.mkdir(parents=True)
    if installed:
        (state / 'installed.json').write_text('{}')
    monkeypatch.setattr(preinstall, 'trusted', lambda path: None)
    preinstall.package_install(action, 'new', root=tmp_path)
    marker = state / 'reuse-package.json'
    assert marker.exists() == expected
    if expected:
        assert json.loads(marker.read_text()) == {'schema_version': 1, 'release': 'new'}
        preinstall.package_install('upgrade', 'next', root=tmp_path)
        assert not marker.exists()


def test_reuse_enters_normal_transaction_with_new_candidate(retained, monkeypatch):
    monkeypatch.setattr(upgrade, 'prepare', lambda *a, **kw: retained.calls.append(('prepare', a, kw)))
    monkeypatch.setattr(upgrade, 'configure_package', lambda *a: retained.calls.append(('activate', a)))
    upgrade.reuse_existing('new')
    preparation, activation = retained.calls
    assert preparation[0] == 'prepare' and preparation[1][0] == 'new'
    assert preparation[2] == {'target_version': '2.0-1~deb13', 'previous_version': '1.0-1~deb13',
                              'reuse_existing': True}
    assert activation == ('activate', ('new', '2.0-1~deb13'))


@pytest.mark.parametrize('reason', ['native_transaction_pending', 'native_service_user_conflict'])
def test_reuse_refuses_unfinished_transaction_or_foreign_identity_before_changes(retained, monkeypatch, reason):
    def refuse():
        raise RuntimeError(reason)
    if reason == 'native_transaction_pending':
        monkeypatch.setattr(runtime, 'no_transaction', refuse)
    else:
        monkeypatch.setattr(upgrade, 'preflight', refuse)
    monkeypatch.setattr(upgrade, 'prepare', lambda *a, **kw: pytest.fail('must refuse before preparation'))
    with pytest.raises(RuntimeError, match=reason):
        upgrade.reuse_existing('new')
    assert not retained.calls


def test_reuse_same_accepted_release_is_idempotent(retained, monkeypatch):
    monkeypatch.setattr(upgrade, 'preflight', lambda: (retained.new, Path('/saved/recovery')))
    monkeypatch.setattr(install, 'configure_guarded',
                        lambda release, *, operation_locked: retained.calls.append(('accept', release, operation_locked)))
    monkeypatch.setattr(upgrade, 'prepare', lambda *a, **kw: pytest.fail('no second checkpoint or migrations'))
    upgrade.reuse_existing('new')
    upgrade.reuse_existing('new')
    assert retained.calls == [('accept', 'new', True), ('accept', 'new', True)]


def test_reuse_candidate_failure_uses_normal_rollback_entry(retained, monkeypatch):
    monkeypatch.setattr(upgrade, 'prepare', lambda *a, **kw: None)
    def activate(*args):
        raise RuntimeError('native_install_api_unready')
    monkeypatch.setattr(upgrade, 'configure_package', activate)
    with pytest.raises(RuntimeError, match='native_install_api_unready'):
        upgrade.reuse_existing('new')


def test_retained_readiness_uses_new_code_and_only_credential_paths(retained, monkeypatch):
    calls = []
    monkeypatch.setattr(install, 'command', lambda argv, **kw: calls.append((argv, kw)))
    upgrade.check_reused_databases('new')
    argv, options = calls[0]
    assert argv[:6] == ['systemd-run', '--quiet', '--wait', '--pipe', '--collect', '--unit=sli-reuse-check']
    assert argv[-5:] == ['-I', '-B', str(retained.new / 'deploy/linux/native_upgrade.py'), 'check-reuse', 'new']
    for name in ('postgres_password',):
        assert f'--property=LoadCredential={name}:{install.SECRETS / name}' in argv
    assert options['timeout'] is None  # Inner ready adapter owns the progress watch.


@pytest.mark.parametrize('reason', ['native_service_user_conflict', 'native_transaction_pending'])
def test_reuse_cli_preserves_public_refusal_code(retained, monkeypatch, capsys, reason):
    monkeypatch.setattr(upgrade, '__file__', str(retained.new / 'deploy/linux/native_upgrade.py'))
    monkeypatch.setattr(upgrade.sys, 'executable', '/verified/python')
    monkeypatch.setattr(upgrade.sys, 'path', list(upgrade.sys.path))
    monkeypatch.setattr(upgrade.os, 'geteuid', lambda: 0, raising=False)
    def refuse():
        raise RuntimeError(reason)
    monkeypatch.setattr(upgrade, 'preflight', refuse)
    assert upgrade.main(['reuse-existing', 'new']) == 1
    assert f'reason_code={reason}' in capsys.readouterr().err


@pytest.mark.parametrize('tampered', [False, True])
def test_resume_launcher_selects_hash_bound_new_coordinator(tmp_path, monkeypatch, tampered):
    helper = tmp_path / 'helpers/native_runtime.py'
    helper.parent.mkdir()
    helper.write_text('import json\n'
                      'def trusted(path): return path.read_bytes()\n'
                      'def document(path): return json.loads(trusted(path))\n')
    candidate = tmp_path / 'new'
    script = candidate / 'deploy/linux/native_upgrade.py'
    script.parent.mkdir(parents=True)
    script.write_bytes(b'# verified candidate')
    helper.with_name('native_install.py').write_text(
        'from pathlib import Path\n'
        f'def inventory(release):\n assert release == "new"\n return Path({str(candidate)!r}), '
        '{"python": "/verified/new-python"}, "new-digest"\n'
        'def environment(): return {"PATH": "/usr/bin"}\n')
    transactions = tmp_path / 'transactions'
    journal = transactions / ('a' * 32) / 'journal.json'
    journal.parent.mkdir(parents=True)
    journal.write_text(json.dumps({'target_version': '2.0-1~deb13', 'created_at_utc': '2026-11-01',
                                   'reuse_existing': True, 'coordinator_release': 'new',
                                   'coordinator_manifest_sha256': 'new-digest',
                                   'coordinator_sha256': hashlib.sha256(script.read_bytes()).hexdigest()}))
    if tampered:
        script.write_bytes(b'# modified after checkpoint')
    monkeypatch.setattr(upgrade, 'RUNTIME_HELPER', helper)
    monkeypatch.setattr(upgrade, 'TRANSACTIONS', transactions)
    monkeypatch.setattr(Path, 'lstat', lambda path: SimpleNamespace(st_uid=0, st_mode=0o755))
    calls = []
    monkeypatch.setattr(upgrade.os, 'execve', lambda *args: calls.append(args))
    if tampered:
        with pytest.raises(RuntimeError, match='native_reuse_coordinator_mismatch'):
            upgrade.launch(None, None, action='resume-package', arguments=['2.0-1~deb13'])
        assert calls == []
    else:
        upgrade.launch(None, None, action='resume-package', arguments=['2.0-1~deb13'])
        assert calls == [('/verified/new-python', ['/verified/new-python', '-I', '-B', str(script),
                                                  'resume-package', '2.0-1~deb13'], {'PATH': '/usr/bin'})]


@pytest.fixture
def directory_origin(tmp_path, monkeypatch):
    return _synthetic_preparation(tmp_path, monkeypatch, host.Host(tmp_path))


def _synthetic_preparation(tmp_path, monkeypatch, machine):
    """Only synthetic paths. Host.prepare and all origin checks are real."""
    import stat

    if sys.platform == 'win32':
        monkeypatch.setattr(host, 'MOUNT_UNIT', 'srv-sli-db.mount')
    source, target = machine.path(host.DIRECTORY), machine.path(host.MOUNT)
    source.parent.mkdir(parents=True)
    target.mkdir(parents=True)
    proof = machine.path(host.DATABASE_ORIGIN)
    state = SimpleNamespace(machine=machine, proof=proof, receipt=machine.path(host.STATE + '/host-prepared.json'),
                            pending=machine.path(host.DATABASE_CHOICE), cut_choice=None, extra_mount=None, target_override=None,
                            unit=machine.path(host.SYSTEMD_DIRECTORY + '/' + host.MOUNT_UNIT), source=source,
                            parent=source.parent, uuid='57d03e4e-cd41-4f8b-a2a5-78696c6955ba', mounted=False,
                            root='/', options='rw', writes=[], ops=[], modes={}, cut=False, change=None, link=None,
                            untrusted=None, active_root=None, fstype='ext4')
    original_stat = Path.stat

    def metadata(path, **kwargs):
        entry = original_stat(path, **kwargs)
        if path.is_relative_to(tmp_path) or path in tmp_path.parents:
            mode = stat.S_IFMT(entry.st_mode) | state.modes.get(path, stat.S_IMODE(entry.st_mode) & ~0o022)
            return SimpleNamespace(st_uid=1 if path == state.untrusted else 0, st_gid=0, st_mode=mode,
                                   st_size=entry.st_size, st_mtime_ns=entry.st_mtime_ns)
        return entry

    def publish(name, body, mode=0o640, *args, **kwargs):
        path = machine.path(name)
        assert path.is_relative_to(tmp_path)
        if path.exists():
            assert path.read_bytes() == body.encode() and state.modes[path] == mode
            return
        if path == state.pending and state.cut_choice == 'before':
            raise SetupInterrupted('before choice publication')
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body.encode())
        state.writes.append(path)
        state.modes[path] = mode
        if path == state.pending and state.cut_choice == 'after':
            raise SetupInterrupted('after choice publication')
        if path == proof and state.cut:
            raise SetupInterrupted('after origin publication')

    def command(argv):
        source = state.source
        if argv[0] == 'findmnt':
            if state.change == 'before_start' and state.ops == ['reload'] and '--target' in argv:
                state.parent = source.parent.parent
            volume = {'target': str(state.parent), 'fstype': state.fstype, 'uuid': state.uuid,
                      'fsroot': state.root, 'options': state.options}
            relative = '/' if source == state.parent else '/' + source.relative_to(state.parent).as_posix()
            active = dict(volume, target=str(target), fsroot=state.active_root or relative)
            if '--mountpoint' in argv:
                rows = [dict(volume, target=host.MOUNT)]
            elif '--target' in argv:
                path = Path(argv[argv.index('--target') + 1])
                assert path in {source, source.parent, target}
                reported = dict(volume, target=str(state.target_override)) if state.target_override else volume
                rows = [active if path == target and state.mounted else reported]
            else:
                assert '--list' in argv and 'FSROOT' in argv[-1].split(',')
                rows = [volume, active] if state.mounted else [volume]
                if state.extra_mount:
                    rows.append(dict(volume, target=str(state.extra_mount)))
            return json.dumps({'filesystems': rows})
        if argv == ['systemctl', 'daemon-reload']:
            state.ops.append('reload')
            if state.change == 'reload':
                state.parent = source.parent.parent
        else:
            assert argv == ['systemctl', 'start', host.MOUNT_UNIT]
            state.ops.append('start')
            if state.change != 'start_failed':
                state.mounted = True
            if state.change == 'start':
                state.parent = source.parent.parent
        return ''

    def guard(path, body, mode):
        assert path == machine.path('/etc/postgresql-common/createcluster.conf')
        path.write_text(body, newline='\n')

    monkeypatch.setattr(Path, 'stat', metadata)
    monkeypatch.setattr(Path, 'lstat', metadata)
    monkeypatch.setattr(Path, 'is_symlink', lambda path: path == state.link)
    monkeypatch.setattr(Path, 'samefile', lambda a, b: state.mounted and a == state.source and b == target)
    monkeypatch.setattr(host.os.path, 'ismount', lambda path: False)
    monkeypatch.setattr(host, 'validate_identity', lambda: None)
    monkeypatch.setattr(host, 'check_ports', lambda: None)
    monkeypatch.setattr(host, 'account', lambda name: True)
    monkeypatch.setattr(host, 'group', lambda name: True)
    monkeypatch.setattr(host, 'cluster_guard', lambda *args: ('', '', 'create_main_cluster = false\n'))
    monkeypatch.setattr(host, 'write_guard', guard)
    monkeypatch.setattr(host, 'ensure_directory', lambda path: path.mkdir(parents=True, exist_ok=True))
    monkeypatch.setattr(host, 'run', command)
    monkeypatch.setattr(machine, 'backup_free', lambda path: 64 * 1024**3)
    monkeypatch.setattr(machine, 'directory', lambda name, mode, **kwargs: machine.path(name).mkdir(parents=True, exist_ok=True))
    monkeypatch.setattr(machine, 'write', publish)
    return state


def _expected_marker_descriptor(path):
    info = path.stat(follow_symlinks=False)
    return f'63:{info.st_dev}:{info.st_ino}:{hashlib.sha256(path.read_bytes()).hexdigest()}'


def _synthetic_retained_lock(kit, monkeypatch):
    """Observe descriptor identity and relative opens. Never acquire an OS lock."""
    machine = host.Host()
    kit.native = machine.path('/var/backups/sli/native')
    kit.local_archive = kit.native.parent / 'sli-regular-backups'
    kit.local_archive.mkdir(parents=True)
    kit.lock = kit.native / '.backup.lock'
    kit.handles, kit.opens = {}, []
    kit.on_directory = kit.on_open = None
    kit.lock_links = 1
    kit.rights = []
    kit.at_chown = kit.at_chmod = None
    previous = Path.stat

    def metadata(path, **kwargs):
        result = previous(path, **kwargs)
        if path == kit.local_archive:
            return SimpleNamespace(st_mode=0o40700, st_uid=0, st_dev=result.st_dev, st_ino=result.st_ino,
                                   st_size=result.st_size, st_mtime_ns=result.st_mtime_ns)
        if path == kit.lock:
            return SimpleNamespace(st_mode=0o100600, st_nlink=kit.lock_links, st_uid=0, st_dev=result.st_dev,
                                   st_ino=result.st_ino, st_size=result.st_size, st_mtime_ns=result.st_mtime_ns)
        return result

    monkeypatch.setattr(Path, 'stat', metadata)
    original = upgrade.os

    kit.sender_fds, kit.fd_log, kit.unrelated = {}, [], {}
    kit.inherited, kit.fd_flags = False, original.O_RDONLY

    def snapshot(path):
        entry = path.stat(follow_symlinks=False)
        return SimpleNamespace(st_mode=0o100600, st_nlink=1, st_uid=0, st_dev=entry.st_dev,
                               st_ino=entry.st_ino, st_size=entry.st_size)

    class Sender:
        name = 'posix'
        O_DIRECTORY = 0x1000000
        O_NOFOLLOW = 0x2000000
        O_NONBLOCK = 0x4000000

        def __getattr__(self, name):
            return getattr(original, name)

        def open(self, path, flags):
            if flags & self.O_DIRECTORY:
                assert flags == self.O_RDONLY | self.O_NOFOLLOW | self.O_DIRECTORY
                assert path in (kit.state, kit.state / '.reuse-package-completing') and path.is_dir()
                assert not kit.sender_fds and not kit.inherited
                kit.sender_fds[62] = path
                return 62
            assert path == kit.marker and flags == self.O_RDONLY | self.O_NOFOLLOW | self.O_NONBLOCK
            assert not kit.sender_fds and not kit.inherited
            kit.sender_fds[63] = (snapshot(path), path.read_bytes())
            kit.fd_log.append(('sender.open', 63))
            return 63

        def fstat(self, fd):
            return kit.sender_fds[fd][0]

        def pread(self, fd, size, offset):
            assert offset == 0
            return kit.sender_fds[fd][1][:size]

        def set_inheritable(self, fd, value):
            assert fd == 63 and fd in kit.sender_fds and value is True
            kit.inherited = value
            kit.fd_log.append(('sender.inherit', fd))

        def fsync(self, fd):
            assert fd == 62 and kit.sender_fds[fd].is_dir()

        def close(self, fd):
            if fd == 62:
                del kit.sender_fds[fd]
                return
            del kit.sender_fds[fd]
            kit.inherited = False
            kit.fd_log.append(('sender.close', fd))

    def get_flags(fd, operation):
        assert operation == 3 and fd in (63, 79)
        return kit.fd_flags

    monkeypatch.setattr(setup, 'os', Sender())
    monkeypatch.setitem(sys.modules, 'fcntl', SimpleNamespace(F_GETFL=3, fcntl=get_flags))

    class SyntheticOS:
        O_DIRECTORY = 0x1000000
        O_NOFOLLOW = 0x2000000
        O_NONBLOCK = 0x4000000

        def __getattr__(self, name):
            return getattr(original, name)

        def open(self, path, flags, mode=None, *, dir_fd=None):
            if path == kit.marker and dir_fd is None:
                assert flags == self.O_RDONLY | self.O_NOFOLLOW | self.O_NONBLOCK
                assert 63 not in kit.handles
                kit.handles[63] = path.stat(follow_symlinks=False)
                return 63
            if path in (kit.state, kit.state / '.reuse-package-completing') and dir_fd is None:
                assert flags == self.O_RDONLY | self.O_NOFOLLOW | self.O_DIRECTORY
                assert 64 not in kit.handles and path.is_dir()
                kit.handles[64] = path.stat()
                return 64
            if dir_fd is None:
                assert path == kit.native and flags == self.O_RDONLY | self.O_DIRECTORY | self.O_NOFOLLOW
                kit.handles[61] = path.stat()
                kit.opens.append('directory')
                if kit.on_directory:
                    kit.on_directory()
                return 61
            assert dir_fd == 61 and 61 in kit.handles and path == '.backup.lock'
            if kit.on_open:
                kit.on_open()
            # Resolve the synthetic descriptor's held directory by identity,
            # even if the name now refers to a different directory.
            held, = [item for item in kit.native.parent.iterdir()
                     if item.is_dir() and original.path.samestat(item.stat(), kit.handles[dir_fd])]
            destination = held / path
            if flags & self.O_CREAT:
                assert flags == self.O_WRONLY | self.O_CREAT | self.O_EXCL | self.O_NOFOLLOW and mode == 0o600
                kit.opens.append('exclusive')
                with destination.open('xb'):
                    pass
            else:
                assert flags == self.O_RDONLY | self.O_NONBLOCK | self.O_NOFOLLOW
                kit.opens.append('read')
            kit.handles[62] = destination.stat()
            return 62

        O_ACCMODE = 3
        O_PATH = 0x8000000

        def get_inheritable(self, fd):
            assert fd in (63, 79)
            return kit.inherited

        def set_inheritable(self, fd, value):
            kit.fd_log.append(('receiver.seal', fd))
            assert fd == 63 and fd not in kit.handles and kit.inherited and value is False
            kit.inherited = False
            kit.handles[fd] = kit.sender_fds[fd][0]

        def pread(self, fd, size, offset):
            assert offset == 0
            return (kit.unrelated if fd == 79 else kit.sender_fds)[fd][1][:size]

        def fstat(self, descriptor):
            if descriptor not in kit.handles:
                if descriptor in kit.unrelated:
                    return kit.unrelated[descriptor][0]
                if descriptor in kit.sender_fds:
                    return kit.sender_fds[descriptor][0]
                raise OSError('synthetic invalid descriptor')
            return kit.handles[descriptor]

        def fsync(self, descriptor):
            assert descriptor == 64 and descriptor in kit.handles

        def fchown(self, descriptor, uid, gid):
            assert descriptor == 61 and uid == gid == 0
            if kit.at_chown:
                kit.at_chown()
            kit.rights.append(('fchown', self.fstat(descriptor).st_ino))

        def fchmod(self, descriptor, mode):
            assert descriptor == 61 and mode == 0o700
            if kit.at_chmod:
                kit.at_chmod()
            kit.rights.append(('fchmod', self.fstat(descriptor).st_ino))

        def close(self, descriptor):
            if descriptor in (63, 79):
                kit.fd_log.append(('receiver.close', descriptor))
            del kit.handles[descriptor]

    from deploy.linux import native_backup as backup

    synthetic = SyntheticOS()
    monkeypatch.setattr(upgrade, 'os', synthetic)
    monkeypatch.setattr(backup, 'os', synthetic)


def _prepared_retained_directory(kit, monkeypatch, root, *, system):
    """Carry only state from a real, completed directory preparation into the retained fixture."""
    machine = host.Host()
    with monkeypatch.context() as patch:
        initial = _synthetic_preparation(root, patch, type(machine)(root))
        if system:
            initial.parent = root
        initial.machine.prepare()
        initial.machine.validate_directory_origin()
        assert initial.unit.read_bytes() == (kit.units / host.MOUNT_UNIT).read_bytes()
        for path in (initial.proof, initial.pending, initial.receipt):
            (kit.state / path.name).write_bytes(path.read_bytes())
        kit.volume = initial.uuid
    kit.valid_policy['identity'] = {'target': '/', 'fsroot': '/', 'uuid': kit.volume if system else 'system'}
    kit.policy.write_text(json.dumps(kit.valid_policy))
    kit.origin, kit.choice = machine.path(host.DATABASE_ORIGIN), machine.path(host.DATABASE_CHOICE)
    previous = Path.stat

    def metadata(path, **kwargs):
        entry = previous(path, **kwargs)
        if path in (kit.origin, kit.choice):
            return SimpleNamespace(st_uid=0, st_gid=0, st_mode=0o100600, st_size=entry.st_size,
                                   st_mtime_ns=entry.st_mtime_ns)
        return entry

    monkeypatch.setattr(Path, 'stat', metadata)


@pytest.fixture
def confirmed_retained(restoring_schedule, monkeypatch, tmp_path):
    kit = restoring_schedule
    _prepared_retained_directory(kit, monkeypatch, tmp_path / 'initial-preparation', system=False)
    kit.db.uuid = kit.volume
    kit.db.volume_parent = kit.db.source.parent
    return kit


def _move_confirmed_source(kit):
    db = kit.db
    db.volume_parent = db.source.parent.parent
    original = db.volume_parent / 'sli-db'
    assert original.is_relative_to(host.Host().root) and db.source.is_relative_to(host.Host().root)
    db.source.rename(original)
    kit.pg.mkdir(parents=True)
    (kit.pg / 'PG_VERSION').write_bytes(b'18\n')
    (kit.pg / 'data').write_bytes(b'y' * 8192)
    assert (original / 'pgdata/18/main/data').read_bytes() == b'x' * 8192
    assert db.uuid == json.loads(kit.origin.read_bytes())['filesystem_uuid']
    assert db.source.relative_to(db.volume_parent).as_posix() == 'lib/sli-db'
    with pytest.raises(host.HostError, match='native_database_location_unconfirmed'):
        host.Host().validate_directory_origin(require_active=db.state == 'own')
    return original


@pytest.mark.parametrize('state', ['off', 'own'])
@pytest.mark.parametrize('move', [False, True])
def test_confirmed_consumer_retries_only_at_the_original_location(confirmed_retained, state, move):
    kit = confirmed_retained
    db = kit.db
    db.state = state
    kit.cut = 'before_reload'
    with pytest.raises(SetupInterrupted):
        kit.run()
    kit.cut = None
    host.Host().validate_directory_origin(require_active=state == 'own')
    marker = kit.marker.read_bytes()
    assert 'restore_schedule_sha256' in json.loads(marker)
    if move:
        original = _move_confirmed_source(kit)
        for _ in range(2):
            with pytest.raises(host.HostError, match='native_database_location_unconfirmed'):
                kit.run()
            assert kit.marker.read_bytes() == marker and not kit.ops and not kit.handoffs and not kit.links
        misplaced = db.source.with_name('other-cluster')
        assert misplaced.is_relative_to(host.Host().root)
        db.source.rename(misplaced)
        original.rename(db.source)
        db.volume_parent = db.source.parent
        assert (kit.pg / 'data').read_bytes() == b'x' * 8192
    host.Host().validate_directory_origin(require_active=state == 'own')
    kit.run()
    assert kit.ops.count(host.MOUNT_UNIT) == int(state == 'off')
    assert kit.handoffs == ['enabled'] and kit.events.count('schedule') == 1
    assert not kit.marker.exists() and json.loads(kit.receipt.read_bytes())['status'] == 'configured'


@pytest.mark.parametrize('point', ['plain_retry', 'receiver'])
def test_confirmed_consumer_never_accepts_a_moved_location_after_return_to_plain_marker(
        confirmed_retained, point, monkeypatch):
    kit = confirmed_retained
    kit.db.state = 'off'
    transfer = setup.os.execve
    base = json.loads(kit.marker.read_bytes())
    receipt = kit.receipt.read_bytes()
    locks = []

    def observe_lock(*args, **kwargs):
        locks.append('lock')
        return nullcontext()

    def dispatch(*args):
        assert json.loads(kit.marker.read_bytes()) == base
        host.Host().validate_directory_origin()
        if point == 'plain_retry':
            raise SetupInterrupted('plain marker')
        _move_confirmed_source(kit)
        return transfer(*args)

    monkeypatch.setattr(upgrade, 'operation_lock', observe_lock)
    monkeypatch.setattr(setup.os, 'execve', dispatch)
    if point == 'plain_retry':
        with pytest.raises(SetupInterrupted, match='plain marker'):
            kit.run()
        assert not kit.events and not kit.handoffs and not locks
        monkeypatch.setattr(setup.os, 'execve', transfer)
        _move_confirmed_source(kit)
    try:
        kit.run()
    except host.HostError as error:
        assert str(error) == 'native_database_location_unconfirmed'
    else:
        pytest.fail(f'{point}: {locks=}, events={kit.events}, marker_present={kit.marker.exists()}')
    assert not locks and not kit.events and kit.receipt.read_bytes() == receipt
    assert json.loads(kit.marker.read_bytes()) == base
    assert (kit.pg / 'data').read_bytes() == b'y' * 8192


@pytest.fixture
def linked_retained(confirmed_retained, monkeypatch):
    from deploy.linux import native_backup as backup

    kit = confirmed_retained
    machine = host.Host()
    kit.native = machine.path('/var/backups/sli/native')
    assert kit.native == backup.ROOT
    kit.native.mkdir(parents=True, exist_ok=True)
    assert kit.lock == kit.native / '.backup.lock'
    kit.observed, kit.volumes = [], []
    kit.enter = kit.inside = None
    original_run = host.run
    receive = upgrade.reuse_existing

    def run(argv):
        result = original_run(argv)
        if argv[0] == 'findmnt' and '--json' in argv and '--list' in argv:
            rows = json.loads(result)['filesystems']
            return json.dumps({'filesystems': rows + kit.volumes})
        return result

    def receiver(*args, **kwargs):
        if kit.enter:
            kit.enter()
        return receive(*args, **kwargs)

    @contextmanager
    def lock(*args, **kwargs):
        kit.observed.append('lock')
        if kit.inside:
            kit.inside()
        yield

    monkeypatch.setattr(host, 'run', run)
    monkeypatch.setattr(upgrade, 'reuse_existing', receiver)
    monkeypatch.setattr(upgrade, 'operation_lock', lock)
    return kit


def _linked_backup(kit, monkeypatch, policy='direct'):
    machine = host.Host()
    source = '/mnt/backup'
    site = dict(install.site_configuration(), backup_root=source)
    install.SITE.write_text(setup.render_site(site))
    kit.receipt.write_text(json.dumps(dict(json.loads(kit.receipt.read_bytes()), site_sha256=install.site_digest(site))))
    volume = SimpleNamespace(source=machine.path(source), target=kit.native.parent, unit=kit.backup_unit.name,
                             state='own', uuid='disk-b', options='rw')
    volume.source.mkdir(parents=True)
    (volume.source / 'native').mkdir()
    kit.local_archive.rmdir()
    kit.mounts.append(volume)
    (kit.units / volume.unit).write_text(host.backup_mount_unit(source), newline='\n')
    monkeypatch.setattr(machine, 'backup_device', lambda path: volume.uuid if path == volume.source else kit.db.uuid)
    monkeypatch.setattr(machine, 'require_backup_capacity', lambda *args: None)
    monkeypatch.setattr(machine, 'require_backup_mount', type(machine).require_backup_mount.__get__(machine))
    row = {'target': str(volume.source), 'fstype': 'ext4', 'uuid': volume.uuid, 'options': 'rw', 'fsroot': '/'}
    kit.volumes.extend([row, dict(row, target=str(volume.target))])
    default = policy == 'default'
    if default or policy == 'direct_archive':
        archive = volume.source / 'sli-regular-backups'
        location = volume.target / 'sli-regular-backups'
        archive.mkdir()
        location.mkdir()
        kit.other_archive = False
        kit.archive_mode = 0o40700
        previous = Path.samefile
        original_stat = Path.stat

        def protected(path, **kwargs):
            info = original_stat(path, **kwargs)
            if path in {archive, location}:
                return SimpleNamespace(st_uid=0, st_mode=kit.archive_mode, st_dev=info.st_dev,
                                       st_ino=info.st_ino, st_mtime_ns=info.st_mtime_ns, st_size=info.st_size)
            return info

        def samefile(path, other):
            if path == archive and other == location:
                return volume.state == 'own' and not kit.other_archive
            return previous(path, other)

        monkeypatch.setattr(Path, 'stat', protected)
        monkeypatch.setattr(Path, 'samefile', samefile)
    path = kit.valid_policy['path'] if default else '/mnt/unrelated' if policy == 'unrelated' else source
    identity = {'target': '/var/backups/sli' if default else path, 'uuid': volume.uuid, 'fsroot': '/'}
    kit.policy.write_text(json.dumps(dict(kit.valid_policy, path=path, identity=identity)))
    return volume


@pytest.mark.parametrize('fault', [
    'foreign', 'unknown', 'ro', 'wrong_after_start', 'start', 'unit', 'same_disk', 'archive', 'ro_during_backup',
])
def test_followup_external_recovery_reads_destination_without_enabling_schedule(restoring_schedule, monkeypatch, fault):
    kit = restoring_schedule
    backup, body = _begin_external_recovery(kit, monkeypatch)
    marker = kit.marker.read_bytes()
    receipt = kit.receipt.read_bytes()
    policy = kit.policy.read_bytes()
    assert kit.reads and all(kit.reads) and not kit.links
    if fault in {'foreign', 'unknown'}:
        backup.state = fault
    elif fault == 'ro':
        # Model an already active bind, including the pre-existing native tree.
        assert (backup.source / 'native').is_dir()
        kit.native.mkdir()
        backup.state, backup.options = 'own', 'ro'
    elif fault == 'wrong_after_start':
        backup.on_start = 'foreign'
    elif fault == 'start':
        kit.start_failure = backup.unit
    elif fault in {'unit', 'archive'}:
        kit.backup_unit.write_bytes(b'foreign')
        if fault == 'archive':
            (kit.units / backup.unit).write_bytes(b'foreign')
    elif fault == 'ro_during_backup':
        backup.db_readonly_on_start = True
    else:
        backup.uuid = kit.db.uuid
    with pytest.raises(RuntimeError):
        kit.run()
    assert kit.marker.read_bytes() == marker and kit.receipt.read_bytes() == receipt
    assert kit.policy.read_bytes() == policy and kit.reads and all(kit.reads)
    assert not kit.links and not kit.handoffs and not kit.events and not kit.opens and not kit.rights
    assert host.MOUNT_UNIT not in kit.ops
    assert kit.ops.count(backup.unit) == int(fault in {'start', 'wrong_after_start', 'ro_during_backup'})
    if fault in {'unit', 'archive'}:
        assert kit.backup_unit.read_bytes() == b'foreign'
        kit.backup_unit.write_text(body, newline='\n')
        if fault == 'archive':
            (kit.units / backup.unit).write_text(body, newline='\n')
    if fault == 'ro_during_backup':
        assert kit.db.options == 'ro' and backup.state == 'own'
        kit.db.options = 'rw'
    kit.start_failure = None
    backup.uuid, backup.options, backup.on_start = 'disk-b', 'rw', 'own'
    backup.state = 'own' if fault in {'ro', 'ro_during_backup'} else 'off'
    count = kit.ops.count(backup.unit) + int(backup.state == 'off')
    kit.run()
    assert backup.state == 'own' and kit.ops.count(backup.unit) == count and host.MOUNT_UNIT not in kit.ops
    assert kit.handoffs == ['enabled'] and not kit.marker.exists()
    assert kit.writes == [kit.backup_unit, kit.pg_unit, kit.mount_unit]
    assert kit.links == ['disabled'] and kit.events.count('schedule') == 1 and kit.policy.read_bytes() == policy


@pytest.mark.parametrize('fault', ['lost', 'replaced', 'inside_unlink', 'unchanged'])
def test_two_conditions_marker_at_completion(linked_retained, monkeypatch, fault):
    kit = linked_retained
    machine = host.Host()
    finish = install.configure_guarded
    storage = machine.validate_retained_storage
    remove = Path.unlink
    take = Path.rename
    claim = kit.state / '.reuse-package-completing' / kit.marker.name
    marker = kit.marker.read_bytes()
    foreign = json.dumps({'schema_version': 1, 'release': 'unrelated'}).encode()
    timeline = []

    def configured(*args, **kwargs):
        result = finish(*args, **kwargs)
        timeline.append('configured')
        return result

    def replace():
        assert kit.marker.read_bytes() == marker
        kit.marker.rename(kit.marker.with_name('displaced'))
        kit.marker.write_bytes(foreign)
        timeline.append('replaced')

    def checked(*args, **kwargs):
        result = storage(*args, **kwargs)
        if timeline == ['configured']:
            timeline.append('storage')
            if fault == 'lost':
                remove(kit.marker)
                timeline.append('lost')
            elif fault == 'replaced':
                replace()
        return result

    def capture(path, target):
        if path == kit.marker and target == claim and fault == 'inside_unlink':
            replace()
        return take(path, target)

    def unlink(path, *args, **kwargs):
        if path == claim and timeline:
            timeline.append('unlink')
        if path == kit.marker and timeline:
            if fault == 'inside_unlink':
                replace()
            timeline.append('unlink')
        return remove(path, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(install, 'configure_guarded', configured)
        patch.setattr(machine, 'validate_retained_storage', checked)
        patch.setattr(Path, 'unlink', unlink)
        patch.setattr(Path, 'rename', capture)
        if fault == 'unchanged':
            kit.run()
            assert timeline == ['configured', 'storage', 'unlink']
            assert not kit.marker.exists() and not kit.handles
            return
        refused = False
        try:
            kit.run()
        except (RuntimeError, FileNotFoundError):
            refused = True
        evidence = claim if claim.exists() else kit.marker
        actual = evidence.read_bytes() if evidence.exists() else None
        assert refused and actual == (None if fault == 'lost' else foreign), (timeline, refused, actual)
        if fault == 'inside_unlink':
            assert timeline == ['configured', 'storage', 'replaced'] and not kit.marker.exists()
            assert claim.read_bytes() == foreign
    if claim.exists():
        with pytest.raises(RuntimeError, match='^native_install_interrupted_requires_recovery$'):
            kit.run()
        assert claim.read_bytes() == foreign and not kit.marker.exists()
        # Model explicit resolution in the fixture. No automatic repair or cleanup.
        take(claim.parent, kit.state / 'resolved-evidence')
    kit.marker.write_bytes(marker)
    kit.run()
    assert not kit.marker.exists() and kit.events.count('start') == 2


@pytest.mark.parametrize('same', [True, False])
def test_two_conditions_explicit_must_not_remove_new_intent(retained, monkeypatch, same):
    marker = retained.state / 'reuse-package.json'
    foreign = json.dumps({'schema_version': 1, 'release': 'unrelated'}).encode()
    assert not marker.exists()
    if same:
        monkeypatch.setattr(upgrade, 'preflight', lambda: (retained.new, retained.state))
        monkeypatch.setattr(install, 'configure_guarded', lambda *a, **kw: marker.write_bytes(foreign))
    else:
        monkeypatch.setattr(upgrade, 'prepare', lambda *a, **kw: None)
        monkeypatch.setattr(upgrade, 'configure_package', lambda *a, **kw: marker.write_bytes(foreign))
    upgrade.reuse_existing('new')
    assert marker.exists() and marker.read_bytes() == foreign


@pytest.mark.parametrize('case', [
    'missing', 'wrong_uuid', 'after_health', 'valid', 'disabled', 'absent', 'default',
])
def test_two_conditions_independent_external_destination(linked_retained, monkeypatch, case):
    kit = linked_retained
    assert 'backup_root' not in install.site_configuration()
    source = host.Host().path('/mnt/separate')
    source.mkdir(parents=True)
    volume = {'target': str(source), 'fstype': 'ext4', 'uuid': 'disk-c', 'fsroot': '/', 'options': 'rw'}
    if case == 'absent':
        kit.policy.unlink()
    elif case != 'default':
        identity = {'target': '/mnt/separate', 'fsroot': '/', 'uuid': 'disk-c'}
        kit.policy.write_text(json.dumps(dict(kit.valid_policy, path='/mnt/separate', identity=identity,
                                              enabled=case != 'disabled')))
        if case not in {'missing', 'disabled'}:
            kit.volumes.append(volume)
        if case == 'wrong_uuid':
            volume['uuid'] = 'other'
    marker = kit.marker.read_bytes()
    original = kit.receipt.read_bytes()
    policy = kit.policy.read_bytes() if kit.policy.exists() else None
    accesses = []
    health = install.wait_health

    def after_health():
        health()
        volume['uuid'] = 'other'

    monkeypatch.setattr(host, 'administrative_lock', lambda **kw: accesses.append('admin') or nullcontext())
    if case == 'after_health':
        monkeypatch.setattr(install, 'wait_health', after_health)
    if case in {'missing', 'wrong_uuid', 'after_health'}:
        refused = False
        try:
            kit.run()
        except RuntimeError:
            refused = True
        assert refused, (accesses, kit.ops, kit.opens, kit.rights, kit.events[-4:])
        assert kit.marker.exists() and not kit.rights and 'start' not in kit.events
        if case == 'after_health':
            assert 'health' in kit.events and kit.events[-1] == 'published:failed'
        else:
            assert not accesses and not kit.ops and not kit.opens and not kit.links and not kit.writes
            assert not kit.events and kit.receipt.read_bytes() == original and kit.marker.read_bytes() == marker
        volume['uuid'] = 'disk-c'
        if case == 'missing':
            kit.volumes.append(volume)
        monkeypatch.setattr(install, 'wait_health', health)
    kit.run()
    assert kit.events.count('start') == 1 and not kit.marker.exists()
    assert kit.events.count('schedule') == int(case != 'disabled')
    assert not list(source.iterdir())
    assert (kit.policy.read_bytes() if kit.policy.exists() else None) == policy


def _standalone_policy(kit, name, uuid, *, enabled=True):
    path = '/mnt/' + name
    source = host.Host().path(path)
    source.mkdir(parents=True)
    kit.volumes.append({'target': str(source), 'fstype': 'ext4', 'uuid': uuid, 'fsroot': '/', 'options': 'rw'})
    identity = {'target': path, 'fsroot': '/', 'uuid': uuid}
    return dict(kit.valid_policy, path=path, identity=identity, enabled=enabled)


@pytest.mark.parametrize('phase', ['handoff', 'health', 'schedule'])
@pytest.mark.parametrize('change', ['missing', 'other'])
def test_two_conditions_changed_policy_during_attempt(linked_retained, monkeypatch, phase, change):
    kit = linked_retained
    assert 'backup_root' not in install.site_configuration()
    chosen = _standalone_policy(kit, 'separate', 'disk-c')
    alternative = _standalone_policy(kit, 'alternative', 'disk-d')
    kit.policy.write_text(json.dumps(chosen))
    marker = kit.marker.read_bytes()
    switched = []
    health = install.wait_health

    def switch():
        assert kit.read_log.count(('schedule', chosen['path'], chosen['identity'])) == 1
        assert ('active', chosen['path'], chosen['identity']) in kit.read_log
        assert kit.links == ['disabled'] and 'schedule' not in kit.events
        assert not switched
        switched.append(len(kit.read_log))
        if change == 'missing':
            kit.policy.unlink()
        else:
            kit.policy.write_text(json.dumps(alternative))

    def ready():
        health()
        switch()

    def at_start():
        if 'start' in kit.events:
            switch()

    if phase == 'handoff':
        kit.enter = switch
    elif phase == 'health':
        monkeypatch.setattr(install, 'wait_health', ready)
    else:
        kit.at_choice = at_start
    refused = False
    try:
        kit.run()
    except RuntimeError:
        refused = True
    assert switched and not kit.handles
    assert refused and kit.marker.exists() and 'schedule' not in kit.events, (
        kit.read_log[switched[0]:][:2], kit.events[-4:], kit.marker.exists())
    assert kit.marker.read_bytes() == marker
    if phase == 'handoff':
        assert not kit.opens and not kit.rights and not kit.events
    else:
        assert kit.events[-1] == 'published:failed'
        if phase == 'health':
            assert not kit.rights and 'start' not in kit.events
    kit.enter = kit.at_choice = None
    monkeypatch.setattr(install, 'wait_health', health)
    kit.policy.write_text(json.dumps(chosen))
    kit.run()
    assert not kit.marker.exists() and kit.events.count('schedule') == 1
    assert kit.read_log[-1] == ('active', chosen['path'], chosen['identity'])


@pytest.mark.parametrize('choice', ['disabled', 'other'])
def test_two_conditions_new_policy_between_attempts(linked_retained, choice):
    kit = linked_retained
    initial = _standalone_policy(kit, 'separate', 'disk-c')
    replacement = _standalone_policy(kit, 'alternative', 'disk-d', enabled=choice == 'other')
    kit.policy.write_text(json.dumps(initial))
    marker = kit.marker.read_bytes()
    kit.fault = 'unit'
    with pytest.raises(install.UnitCommandFailure):
        kit.run()
    assert kit.marker.read_bytes() == marker and kit.events[-1] == 'published:failed'
    assert kit.links == ['disabled'] and 'schedule' not in kit.events
    assert all(row[1:] == (initial['path'], initial['identity']) for row in kit.read_log)
    prior = len(kit.read_log)
    kit.policy.write_text(json.dumps(replacement))
    kit.fault = None
    kit.run()
    assert len(kit.read_log) > prior and all(
        row[1:] == (replacement['path'], replacement['identity']) for row in kit.read_log[prior:])
    assert kit.events.count('schedule') == int(choice == 'other') and not kit.marker.exists()
    assert json.loads(kit.policy.read_bytes()) == replacement and not kit.handles


@pytest.mark.parametrize('other', [False, True], ids=['interrupted', 'legacy_c'])
@pytest.mark.parametrize('entry', [
    'preinstall', 'preupgrade', 'stage', 'configure', 'configure_guarded', 'configure_package',
    'configure_journal', 'menu', 'terminal', 'setup_check', 'setup', 'reuse', 'kit', 'space',
])
def test_two_conditions_interrupted_claim_blocks_new_entry(same_release_setup, monkeypatch, tmp_path, entry, other):
    kit = same_release_setup
    release = kit.target.name
    (kit.target / 'deploy/linux/native_install.py').write_text('# synthetic configure helper')
    # B is already captured, but ownership was not verified. The previous
    # preinstaller can create C without knowing about the protected name.
    owner = kit.state / '.reuse-package-completing'
    owner.mkdir()
    reserved = owner / kit.marker.name
    kit.marker.rename(reserved)
    if other:
        kit.marker.write_text(json.dumps({'schema_version': 1, 'release': 'late-c'}))
    paths = [reserved, kit.marker, kit.state / 'pending-release.json', kit.state / 'installed.json',
             kit.state / 'host-prepared.json', kit.receipt, kit.seal, kit.earlier, kit.journal,
             kit.pg / 'data', install.SITE]

    def snapshot():
        return kit.current.readlink(), [p.read_bytes() if p.exists() else None for p in paths]

    before = snapshot()
    effects, diagnostics = [], []

    def block(name):
        effects.append(name)
        raise RuntimeError('synthetic_effect')

    def publish(path, value):
        effects.append(path.name)
        path.write_text(json.dumps(value))

    def report(error, **kwargs):
        diagnostics.append(str(error))

    # Only the exception reporter is simulated. The real CLI selects the action.
    fake = SimpleNamespace(failure=report)
    spec = SimpleNamespace(loader=SimpleNamespace(exec_module=lambda module: None))
    monkeypatch.setattr(importlib.util, 'spec_from_file_location', lambda *a: spec)
    monkeypatch.setattr(importlib.util, 'module_from_spec', lambda *a: fake)
    monkeypatch.setattr(install.os, 'geteuid', lambda: 0, raising=False)
    monkeypatch.setattr(install.os, 'umask', lambda mode: None)
    monkeypatch.setattr(install.os, 'execve', lambda *a: block('handoff'))
    monkeypatch.setattr(install, 'atomic', publish)
    monkeypatch.setattr(install, 'configure', lambda *a, **kw: block('configure'))
    monkeypatch.setattr(preinstall, 'write_guard', lambda *a: block('preinstall'))
    monkeypatch.setattr(host, 'administrative_lock', lambda *a, **kw: block('admin_lock'))
    monkeypatch.setattr(upgrade, 'operation_lock', lambda *a, **kw: block('operation_lock'))
    monkeypatch.setattr(upgrade, 'pending_package_recovery', lambda *a: block('package_recovery'))
    monkeypatch.setattr(upgrade, 'package_metadata', lambda root: {'version': kit.version})
    monkeypatch.setattr(upgrade, 'run_service', lambda *a: block('run_service'))
    monkeypatch.setattr(upgrade, '__file__', str(kit.target / 'deploy/linux/native_upgrade.py'))
    journal = SimpleNamespace(
        path=kit.journal.parent, write=lambda: effects.append('journal.write'),
        value={'status': 'checkpoint_verified', 'target_version': kit.version if entry == 'configure_journal' else '',
               'created_at_utc': '2026-01-01T00:00:00Z'})
    monkeypatch.setattr(upgrade, 'Journal', lambda path: journal)
    if entry in ('menu', 'terminal'):
        tty = SimpleNamespace(isatty=lambda: True)
        monkeypatch.setattr(setup, 'sys', SimpleNamespace(stdin=tty, stdout=tty))
        monkeypatch.setattr(setup, 'diagnostics', SimpleNamespace(failure=report))
        monkeypatch.setattr(setup, 'ensure_whiptail', lambda: block('ensure_whiptail'))
        monkeypatch.setattr(setup, 'setup_menu', lambda: block('setup_menu'))
        monkeypatch.setattr(setup, 'setup_lock', lambda: block('setup_lock'))
    kit.args.reuse_existing = True

    def invoke():
        if entry in ('preinstall', 'preupgrade'):
            return preinstall.package_install(entry[3:], 'next', root=tmp_path)
        if entry in ('stage', 'configure'):
            return install.main([entry, release])
        if entry == 'configure_guarded':
            return install.configure_guarded(release)
        if entry in ('configure_package', 'configure_journal'):
            return upgrade.configure_package(release, kit.version)
        if entry in ('menu', 'terminal'):
            return setup.main(['--menu'] if entry == 'menu' else [])
        if entry == 'setup_check':
            return setup.inspect_retained_setup()
        if entry == 'setup':
            return setup.configure(kit.args)
        if entry == 'reuse':
            return upgrade.reuse_existing(release)
        if entry == 'kit':
            return upgrade.install_kit_upgrade(kit.version, kit.package, kit.package)
        assert entry == 'space'
        return upgrade.check_package_space(kit.version, kit.package)

    for number in (1, 2):
        try:
            status = invoke()
        except RuntimeError as error:
            status = 1
            diagnostics.append(str(error))
        assert not effects and not kit.events and not kit.calls and not kit.opens and not kit.rights, effects
        assert status == 1 and diagnostics == ['native_install_interrupted_requires_recovery'] * number, diagnostics
        assert snapshot() == before


@pytest.mark.parametrize('point', [
    'before', 'replaced', 'same_release', 'lost', 'captured', 'late_c', 'b_and_c', 'cleanup', 'after',
])
def test_two_conditions_claim_identity_and_restart(linked_retained, monkeypatch, point):
    kit = linked_retained
    owner = kit.state / '.reuse-package-completing'
    reserved = owner / kit.marker.name
    displaced = kit.state / 'displaced'
    initial = kit.marker.read_bytes()
    other = initial if point == 'same_release' else b'{"schema_version":1,"release":"b"}'
    latest = b'{"schema_version":1,"release":"late-c"}'
    take, remove = Path.rename, Path.unlink
    attempts = []

    def capture(path, target):
        if path != kit.marker:
            return take(path, target)
        # The two setup transitions precede the coordinator's final claim.
        if target == owner / 'previous':
            assert (owner / 'next').is_file() and not reserved.exists() and not kit.handles
            return take(path, target)
        assert target == reserved and not reserved.exists() and owner.is_dir()
        assert kit.marker.read_bytes() == initial and 63 in kit.handles
        attempts.append('capture')
        if point == 'before':
            raise SetupInterrupted('before')
        if point in {'lost', 'same_release', 'replaced', 'b_and_c'}:
            take(path, displaced)
            if point != 'lost':
                path.write_bytes(other)
        result = take(path, target)
        if point == 'captured':
            raise SetupInterrupted('captured')
        if point in {'b_and_c', 'late_c'}:
            kit.marker.write_bytes(latest)
        return result

    def cleanup(path, *args, **kwargs):
        if path == reserved:
            assert 63 in kit.handles and reserved.read_bytes() == initial and not kit.marker.exists()
            attempts.append('cleanup')
            if point == 'cleanup':
                raise SetupInterrupted('cleanup')
            if point == 'after':
                kit.marker.write_bytes(latest)
        return remove(path, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(Path, 'rename', capture)
        patch.setattr(Path, 'unlink', cleanup)
        if point == 'after':
            kit.run()
            assert attempts == ['capture', 'cleanup']
            assert kit.marker.read_bytes() == latest and not owner.exists()
            assert not kit.handles and kit.events.count('start') == 1
            return
        with pytest.raises((RuntimeError, SetupInterrupted)):
            kit.run()
    assert attempts == (['capture', 'cleanup'] if point == 'cleanup' else ['capture'])
    assert not kit.handles and owner.is_dir() and kit.events.count('start') == 1
    if point in {'before', 'lost'}:
        assert not reserved.exists()
    else:
        assert reserved.read_bytes() == (other if point in {'replaced', 'same_release', 'b_and_c'} else initial)
    if point in {'b_and_c', 'late_c'}:
        assert kit.marker.read_bytes() == latest
    elif point == 'before':
        assert kit.marker.read_bytes() == initial
    else:
        assert not kit.marker.exists()
    if point in {'lost', 'same_release', 'replaced', 'b_and_c'}:
        assert displaced.read_bytes() == initial
    paths = [kit.marker, reserved, displaced, kit.state / 'pending-release.json', kit.state / 'installed.json',
             kit.receipt, kit.seal, kit.journal, kit.earlier, kit.pg / 'data']

    def snapshot():
        return ([p.read_bytes() if p.exists() else None for p in paths], kit.current.readlink(),
                kit.events.copy(), kit.ops.copy(), kit.links.copy(), kit.opens.copy(), kit.reads.copy())

    original = snapshot()
    for _ in range(2):
        with pytest.raises(RuntimeError, match='^native_install_interrupted_requires_recovery$'):
            kit.run()
        assert snapshot() == original


@pytest.mark.parametrize('fault', ['missing', 'malformed', 'different', 'orphan'])
def test_two_conditions_handoff_destination_evidence(linked_retained, monkeypatch, capsys, fault):
    kit = linked_retained
    policy = _standalone_policy(kit, 'separate', 'disk-c')
    kit.policy.write_text(json.dumps(policy))
    marker = kit.marker.read_bytes()
    receipt = kit.receipt.read_bytes()
    expected = hashlib.sha256(json.dumps(
        [True, policy['path'], policy['identity']], sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    sent = []

    def intercept(python, argv, env):
        sent.append(dict(env))
        supplied = {'missing': None, 'malformed': 'x', 'different': '0' * 64, 'orphan': expected}[fault]
        with ExitStack() as stack:
            received = upgrade.receive_retained_marker(stack, env.get('SLI_RETAINED_MARKER'), argv[-1])
            upgrade.reuse_existing(argv[-1], retained_release=None if fault == 'orphan' else env['SLI_RETAINED_RELEASE'],
                                   retained_destination=supplied, received_marker=received)

    with monkeypatch.context() as patch:
        patch.setattr(setup.os, 'execve', intercept)
        with pytest.raises(RuntimeError, match='^native_install_interrupted_requires_recovery$'):
            kit.run()
    assert sent == [{'SLI_RETAINED_RELEASE': kit.target.name, 'SLI_RETAINED_DESTINATION': expected,
                     'SLI_RETAINED_MARKER': _expected_marker_descriptor(kit.marker)}]
    assert not kit.events and not kit.opens and not kit.observed and not kit.handles and not kit.rights
    assert kit.receipt.read_bytes() == receipt and kit.marker.read_bytes() == marker
    output = capsys.readouterr()
    assert all(value not in output.out + output.err for value in (expected, policy['path'], 'disk-c'))
    kit.run()
    assert not kit.marker.exists() and kit.events.count('schedule') == 1 and not kit.handles


def test_two_conditions_same_bytes_at_handoff(linked_retained):
    kit = linked_retained
    saved = kit.state / 'pre-handoff'
    marker = kit.marker.read_bytes()
    identities = []

    def replace():
        kit.marker.rename(saved)
        kit.marker.write_bytes(saved.read_bytes())
        assert saved.read_bytes() == kit.marker.read_bytes() == marker
        assert not upgrade.os.path.samestat(saved.stat(), kit.marker.stat())
        identities.append((saved.stat().st_ino, kit.marker.stat().st_ino))

    kit.enter = replace
    refused = False
    try:
        kit.run()
    except RuntimeError:
        refused = True
    assert identities and saved.read_bytes() == marker
    assert refused and kit.marker.exists() and not kit.events and not kit.opens, (
        kit.marker.exists(), kit.events[-4:], kit.opens)


@pytest.mark.parametrize('case', [
    'normal', 'absent', 'lost', 'same_bytes', 'malformed', 'stdin', 'stdout', 'stderr', 'bogus', 'foreign',
    'foreign_same_bytes', 'mismatched', 'writable', 'exec_failure', 'failed_acceptance',
])
def test_two_conditions_cli_descriptor_handoff(same_release_setup, monkeypatch, capsys, case):
    kit = same_release_setup
    decision = [True, kit.valid_policy['path'], kit.valid_policy['identity']]
    fingerprint = hashlib.sha256(json.dumps(decision, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    receiver = upgrade.reuse_existing
    original = kit.marker.read_bytes()
    reference = _expected_marker_descriptor(kit.marker)
    sent, children = [], []
    verified = case in {'normal', 'failed_acceptance'}

    def external(*args, **kwargs):
        children.append(True)
        pytest.fail('unexpected child on the retained command line')

    def checked(*args, **kwargs):
        assert upgrade.os.environ == {}
        assert kwargs['retained_release'] == kit.target.name and kwargs['retained_destination'] == fingerprint
        assert kwargs['received_marker'] == (63, original) and not kit.inherited
        assert ('receiver.seal', 63) in kit.fd_log
        sent.append(args)
        return receiver(*args, **kwargs)

    def invoke(python, argv, env):
        assert env == {'SLI_RETAINED_RELEASE': kit.target.name, 'SLI_RETAINED_DESTINATION': fingerprint,
                       'SLI_RETAINED_MARKER': reference}
        assert kit.inherited and 63 in kit.sender_fds
        if case == 'exec_failure':
            raise OSError('fake exec failed')
        if case in {'same_bytes', 'lost'}:
            saved = kit.state / 'original'
            kit.marker.rename(saved)
            if case == 'same_bytes':
                kit.marker.write_bytes(saved.read_bytes())
                assert not upgrade.os.path.samestat(saved.stat(), kit.marker.stat())
        if case == 'writable':
            kit.fd_flags = upgrade.os.O_RDWR
        if case == 'absent':
            env.clear()
        elif case == 'malformed':
            env['SLI_RETAINED_MARKER'] = 'not-a-descriptor'
        elif case == 'mismatched':
            env['SLI_RETAINED_MARKER'] = reference[:-64] + '0' * 64
        elif case in {'stdin', 'stdout', 'stderr', 'bogus'}:
            number = {'stdin': 0, 'stdout': 1, 'stderr': 2, 'bogus': 99}[case]
            env['SLI_RETAINED_MARKER'] = str(number) + reference[2:]
        elif case in {'foreign', 'foreign_same_bytes'}:
            info, data = kit.sender_fds[63]
            item = SimpleNamespace(**vars(info))
            item.st_ino += 1
            kit.unrelated[79] = (item, data)
            ref = f'79:{item.st_dev}:{item.st_ino}:{hashlib.sha256(data).hexdigest()}'
            env['SLI_RETAINED_MARKER'] = ref if case == 'foreign_same_bytes' else '79' + reference[2:]
        monkeypatch.setattr(upgrade.os, 'environ', dict(env))
        monkeypatch.setattr(upgrade, '__file__', argv[3])
        monkeypatch.setattr(upgrade.sys, 'executable', python)
        assert upgrade.main(argv[4:]) == int(case != 'normal')
        assert upgrade.os.environ == {}

    monkeypatch.setattr(upgrade.os, 'geteuid', lambda: 0, raising=False)
    monkeypatch.setattr(upgrade.os, 'umask', lambda value: None)
    monkeypatch.setattr(upgrade.sys, 'path', list(upgrade.sys.path))
    monkeypatch.setattr(upgrade, 'reuse_existing', checked)
    monkeypatch.setattr(upgrade.subprocess, 'run', external)
    monkeypatch.setattr(upgrade.subprocess, 'Popen', external)
    monkeypatch.setattr(upgrade, 'package_metadata', lambda path: {'version': kit.version})
    monkeypatch.setattr(setup.os, 'execve', invoke)
    if case == 'failed_acceptance':
        kit.fault = 'unit'
    if case == 'exec_failure':
        with pytest.raises(OSError, match='fake exec failed'):
            kit.run()
    else:
        kit.run()
    output = capsys.readouterr()
    assert all(value not in output.out + output.err for value in (fingerprint, reference, kit.valid_policy['path']))
    assert not kit.inherited and not kit.sender_fds and not kit.handles and not children
    expected = [('sender.open', 63), ('sender.inherit', 63)]
    if verified:
        expected += [('receiver.seal', 63), ('receiver.close', 63)]
    assert kit.fd_log == [*expected, ('sender.close', 63)]
    if case == 'normal':
        assert sent == [(kit.target.name,)] and not kit.marker.exists() and kit.events.count('schedule') == 1
    elif case == 'failed_acceptance':
        assert sent == [(kit.target.name,)] and kit.marker.read_bytes() == original and 'schedule' not in kit.events
    else:
        assert not sent and not kit.opens and not kit.events
        if case == 'lost':
            assert not kit.marker.exists()
        else:
            assert kit.marker.read_bytes() == original
        if case != 'exec_failure':
            assert 'native_install_interrupted_requires_recovery' in output.err
        if case.startswith('foreign'):
            assert kit.unrelated[79][1] == original


@pytest.mark.parametrize('args', [[], ['--menu']])
def test_two_conditions_ordinary_terminal_menu_without_claim(same_release_setup, monkeypatch, args):
    tty = SimpleNamespace(isatty=lambda: True)
    calls = []

    def cancel():
        calls.append('menu')
        raise setup.MenuCancelled

    monkeypatch.setattr(setup, 'sys', SimpleNamespace(stdin=tty, stdout=tty))
    monkeypatch.setattr(setup.os, 'geteuid', lambda: 0, raising=False)
    monkeypatch.setattr(setup.os, 'umask', lambda mode: None)
    monkeypatch.setattr(setup, 'ensure_whiptail', lambda: calls.append('ensure'))
    monkeypatch.setattr(setup, 'setup_menu', cancel)
    assert setup.main(args) == 0
    assert calls == ['ensure', 'menu'] and not same_release_setup.events


@pytest.mark.parametrize('entry', ['cli', 'setup'])
def test_two_conditions_first_mode_is_not_reselected(same_release_setup, monkeypatch, entry):
    kit = same_release_setup
    release = kit.target.name
    pending = kit.marker.read_bytes()
    kit.marker.unlink()
    kit.native.mkdir()
    original = kit.receipt.read_bytes()
    attempts = []

    def write_later():
        assert not kit.marker.exists()
        kit.marker.write_bytes(pending)
        attempts.append(entry)

    if entry == 'cli':
        dispatch = upgrade.reuse_existing

        def receive(*args, **kwargs):
            write_later()
            return dispatch(*args, **kwargs)

        monkeypatch.setattr(upgrade, 'reuse_existing', receive)
        monkeypatch.setattr(upgrade.os, 'geteuid', lambda: 0, raising=False)
        monkeypatch.setattr(upgrade.os, 'umask', lambda mode: None)
        monkeypatch.setattr(upgrade.os, 'environ', {})
        monkeypatch.setattr(upgrade, '__file__', str(kit.target / 'deploy/linux/native_upgrade.py'))
        monkeypatch.setattr(upgrade.sys, 'path', list(upgrade.sys.path))
        monkeypatch.setattr(upgrade.sys, 'executable', json.loads((kit.target / 'native-runtime.json').read_bytes())['python'])
        status = upgrade.main(['reuse-existing', release])
    else:
        @contextmanager
        def lock():
            write_later()
            yield

        monkeypatch.setattr(setup.os, 'geteuid', lambda: 0, raising=False)
        monkeypatch.setattr(setup.os, 'umask', lambda mode: None)
        monkeypatch.setattr(setup, 'setup_lock', lock)
        monkeypatch.setattr(setup, 'diagnostics', SimpleNamespace(failure=lambda error: None))
        status = setup.main(['--reuse-existing'])
    assert attempts == [entry]
    assert status == 1 and kit.marker.exists(), (status, kit.marker.exists(), kit.events[-4:])
    assert kit.marker.read_bytes() == pending and kit.receipt.read_bytes() == original
    assert not kit.opens and not kit.events and not kit.sender_fds and not kit.handles


def test_two_conditions_before_initial_marker_open(same_release_setup, monkeypatch):
    kit = same_release_setup
    initial = kit.marker.read_bytes()
    receipt = kit.receipt.read_bytes()
    displaced = kit.state / 'displaced'
    read = setup.os.open
    attempts = []

    def swap(path, *args, **kwargs):
        if path == kit.marker and not attempts:
            path.rename(displaced)
            path.write_bytes(initial)
            assert not upgrade.os.path.samestat(displaced.stat(), path.stat())
            attempts.append('before_open')
        return read(path, *args, **kwargs)

    monkeypatch.setattr(setup.os, 'open', swap)
    refused = False
    try:
        kit.run()
    except RuntimeError:
        refused = True
    assert attempts == ['before_open']
    assert refused and kit.marker.exists(), (kit.marker.exists(), kit.events[-4:])
    assert displaced.read_bytes() == kit.marker.read_bytes() == initial and kit.receipt.read_bytes() == receipt
    assert not kit.events and not kit.opens and not kit.sender_fds and not kit.handles


@pytest.mark.parametrize('pending', [True, False], ids=['plain_to_pending', 'pending_to_plain'])
def test_two_conditions_publish_does_not_replace_foreign(restoring_schedule, monkeypatch, pending):
    kit = restoring_schedule
    foreign = b'{"schema_version":1,"release":"late-c"}'
    displaced = kit.state / 'displaced'
    receipt = kit.receipt.read_bytes()
    publish = install.atomic
    attempts = []

    def interfere():
        assert not attempts
        attempts.append('publish')
        kit.marker.rename(displaced)
        kit.marker.write_bytes(foreign)

    def race(path, value):
        if path in (kit.marker, kit.state / '.reuse-package-completing' / 'next') and (
                'restore_schedule_sha256' in value) == pending:
            interfere()
        return publish(path, value)

    monkeypatch.setattr(install, 'atomic', race)
    refused = False
    try:
        kit.run()
    except RuntimeError:
        refused = True
    assert attempts == ['publish']
    assert refused and kit.marker.exists() and kit.marker.read_bytes() == foreign, (
        kit.marker.exists(), kit.handoffs, kit.events[-4:])
    assert ('restore_schedule_sha256' in json.loads(displaced.read_bytes())) != pending
    assert kit.receipt.read_bytes() == receipt and not kit.events and not kit.handoffs and not kit.opens
    assert not kit.sender_fds and not kit.handles
    if pending:
        assert not kit.ops and not kit.writes and not kit.links


@pytest.mark.parametrize('pending', [True, False], ids=['plain_to_pending', 'pending_to_plain'])
def test_two_conditions_new_request_after_claim_is_preserved(restoring_schedule, monkeypatch, pending):
    kit = restoring_schedule
    owner = kit.state / '.reuse-package-completing'
    foreign = b'{"schema_version":1,"release":"late-c"}'
    receipt = kit.receipt.read_bytes()
    publish = Path.hardlink_to
    attempts = []

    def race(path, source):
        if path == kit.marker and ('restore_schedule_sha256' in json.loads(source.read_bytes())) == pending:
            assert not path.exists()
            attempts.append((owner / 'previous').read_bytes())
            path.write_bytes(foreign)
        return publish(path, source)

    monkeypatch.setattr(Path, 'hardlink_to', race)
    with pytest.raises(RuntimeError, match='native_install_interrupted_requires_recovery'):
        kit.run()
    assert len(attempts) == 1 and kit.marker.read_bytes() == foreign
    assert (owner / 'previous').read_bytes() == attempts[0]
    assert ('restore_schedule_sha256' in json.loads(attempts[0])) != pending
    assert kit.receipt.read_bytes() == receipt and not kit.handoffs and not kit.events
    assert not kit.opens and not kit.handles and not kit.sender_fds
    with pytest.raises(preinstall.GuardError):
        kit.run()
    assert kit.marker.read_bytes() == foreign and (owner / 'previous').read_bytes() == attempts[0]


def test_followup_archive_loss_on_handoff_blocks_lock(linked_retained, monkeypatch):
    kit = linked_retained
    volume = _linked_backup(kit, monkeypatch, 'default')
    archive = volume.target / 'sli-regular-backups'
    saved = archive.with_name('previous')
    kit.enter = lambda: archive.rename(saved)
    with pytest.raises(RuntimeError):
        kit.run()
    assert kit.reads and not kit.opens and not kit.observed and not kit.events and kit.marker.exists()
    assert not archive.exists() and saved.is_dir()
    saved.rename(archive)
    kit.enter = None
    kit.run()
    assert not kit.marker.exists() and kit.events.count('start') == 1


def test_followup_intent_lost_during_schedule_policy_read(confirmed_retained, monkeypatch):
    from deploy.linux import native_backup_settings as settings

    kit = confirmed_retained
    marker = kit.marker.read_bytes()
    read = settings.read_policy

    def lose_marker():
        result = read()
        if 'start' in kit.events:
            kit.marker.unlink()
        return result

    monkeypatch.setattr(settings, 'read_policy', lose_marker)
    with pytest.raises(RuntimeError, match='native_install_interrupted_requires_recovery'):
        kit.run()
    assert 'schedule' not in kit.events and kit.events[-3:] == ['stop-writers', 'disable sli.target', 'published:failed']
    assert json.loads(kit.receipt.read_bytes())['failure_stage'] == 'schedule'
    monkeypatch.setattr(settings, 'read_policy', read)
    kit.marker.write_bytes(marker)
    kit.run()
    assert kit.events.count('schedule') == 1 and not kit.marker.exists()


def test_followup_foreign_first_attempt_preserves_plain_marker(confirmed_retained):
    kit = confirmed_retained
    before = kit.marker.read_bytes()
    kit.db.state = 'foreign'
    with pytest.raises(host.HostError):
        kit.run()
    assert kit.marker.read_bytes() == before and not kit.ops and not kit.writes and not kit.handoffs
    assert not kit.links and not kit.opens and not kit.events
    kit.db.state = 'off'
    kit.run()
    assert kit.ops == ['reload', host.MOUNT_UNIT] and kit.handoffs == ['enabled']
    assert not kit.marker.exists() and kit.events.count('start') == 1


def test_followup_uuid_mixed_with_directory_proof_refused(restoring_schedule, monkeypatch):
    kit = restoring_schedule
    uuid = '57d03e4e-cd41-4f8b-a2a5-78696c6955ba'
    _retained_uuid_source(kit, monkeypatch, uuid, mixed=True)
    (kit.units / host.MOUNT_UNIT).unlink()
    kit.db.uuid, kit.db.fsroot, kit.db.ambiguous = uuid, '/', False
    pg = kit.db.target / 'pgdata/18/main/PG_VERSION'
    pg.parent.mkdir(parents=True)
    pg.write_bytes(b'18\n')
    before = kit.marker.read_bytes()
    with pytest.raises(host.HostError, match='native_preparation_receipt_invalid'):
        kit.run()
    assert kit.marker.read_bytes() == before and not kit.writes and not kit.links and not kit.events
    assert kit.origin.exists() and kit.choice.exists() and not kit.handoffs and not kit.opens


@pytest.mark.parametrize('point', ['fchown', 'fchmod', 'budget'])
def test_followup_replacement_cannot_receive_ownership(linked_retained, monkeypatch, point):
    from deploy.linux import native_backup as backup

    kit = linked_retained
    original = kit.native.stat().st_ino

    def exchange():
        _exchange_native(kit)

    if point == 'fchown':
        kit.at_chown = exchange
    elif point == 'fchmod':
        kit.at_chmod = exchange
    else:
        monkeypatch.setattr(backup, 'systemd_budget', lambda path: exchange() or 300)
    with pytest.raises(RuntimeError, match='native_backup_root_mount_mismatch'):
        kit.run()
    expected = [('fchown', original)]
    if point != 'fchown':
        expected.append(('fchmod', original))
    assert kit.rights == expected and kit.native.stat().st_ino != original
    assert kit.marker.exists() and not kit.handles and 'start' not in kit.events
    assert 'published:configured' not in kit.events and kit.events[-1] == 'published:failed'
    kit.at_chown = kit.at_chmod = None
    monkeypatch.setattr(backup, 'systemd_budget', lambda path: 300)
    kit.native.rename(kit.native.with_name('foreign'))
    kit.native.with_name('held').rename(kit.native)
    kit.run()
    assert kit.rights == expected + [('fchown', original), ('fchmod', original)]
    assert kit.events.count('start') == 1 and not kit.marker.exists()


@pytest.mark.parametrize('fault', ['configure_failed', 'setup_without_flag'])
def test_followup_real_handoff_and_receiver_result(confirmed_retained, monkeypatch, fault):
    kit = confirmed_retained
    handoff = setup.os.execve
    received = []

    def transfer(python, argv, env):
        received.append(env['SLI_RETAINED_RELEASE'])
        assert argv[-2:] == ['reuse-existing', kit.target.name] and python == argv[0]
        return handoff(python, argv, env)

    monkeypatch.setattr(setup.os, 'execve', transfer)
    if fault == 'configure_failed':
        kit.fault = 'enable'
        with pytest.raises(RuntimeError, match='synthetic-private-detail'):
            kit.run()
        assert kit.marker.exists() and 'start' not in kit.events
        assert received == [kit.target.name]
        kit.fault = None
    assert not kit.args.reuse_existing
    kit.run()
    assert received == [kit.target.name] * (2 if fault == 'configure_failed' else 1)
    assert not kit.marker.exists() and kit.events.count('start') == 1


@pytest.mark.parametrize('fault', ['optional', 'present', 'link', 'mount', 'active_mount', 'different', 'mode'])
def test_followup_direct_policy_checks_existing_child(linked_retained, monkeypatch, fault):
    kit = linked_retained
    volume = _linked_backup(kit, monkeypatch, 'direct' if fault == 'optional' else 'direct_archive')
    source = volume.source / 'sli-regular-backups'
    target = volume.target / 'sli-regular-backups'
    marker = kit.marker.read_bytes()
    if fault not in {'optional', 'present'}:
        with monkeypatch.context() as patch:
            if fault == 'link':
                linked = Path.is_symlink
                patch.setattr(Path, 'is_symlink', lambda path: path == source or linked(path))
            elif fault in {'mount', 'active_mount'}:
                mount = source if fault == 'mount' else target
                patch.setattr(kit, 'volumes', [*kit.volumes, dict(kit.volumes[0], target=str(mount))])
            elif fault == 'different':
                patch.setattr(kit, 'other_archive', True)
            else:
                patch.setattr(kit, 'archive_mode', 0o40755)
            with pytest.raises(RuntimeError):
                kit.run()
            assert kit.reads and not kit.links and not kit.ops and not kit.writes and not kit.events
            assert not kit.handoffs and not kit.opens and kit.marker.read_bytes() == marker
    kit.run()
    assert kit.events.count('start') == 1 and not kit.marker.exists()
    assert source.is_dir() == target.is_dir() == (fault != 'optional')


@pytest.mark.parametrize('fault', ['lost', 'timeout', 'release', 'valid'])
def test_followup_intent_survives_configuration(linked_retained, monkeypatch, fault):
    kit = linked_retained
    machine = host.Host()
    receipt = machine.receipt
    command = install.command
    original = kit.receipt.read_bytes()
    marker = kit.marker.read_bytes()
    checks = []

    def observe_receipt():
        result = receipt()
        if kit.events == ['verify']:
            checks.append('configure')
            if fault == 'lost':
                kit.marker.unlink()
            elif fault == 'release':
                kit.marker.write_text(json.dumps({'schema_version': 1, 'release': 'different'}))
        return result

    def observe_command(argv, **kwargs):
        if fault == 'timeout' and argv == ['systemctl', 'start', 'sli.target']:
            kit.marker.unlink()
        return command(argv, **kwargs)

    monkeypatch.setattr(machine, 'receipt', observe_receipt)
    monkeypatch.setattr(install, 'command', observe_command)
    monkeypatch.setattr(upgrade, 'start_checked', lambda: kit.events.append('restart'))
    if fault == 'valid':
        kit.run()
        assert checks == ['configure'] and 'start' in kit.events and 'schedule' in kit.events
        return
    if fault == 'timeout':
        kit.fault = 'timeout'
        with pytest.raises(install.operations().OperationTimeout):
            kit.run()
        assert 'restart' not in kit.events and 'enable --now sli.target' not in kit.events, kit.events
        assert json.loads(kit.receipt.read_bytes())['status'] == 'failed'
    else:
        with pytest.raises(RuntimeError):
            kit.run()
        assert kit.events == ['verify'], kit.events
        assert kit.receipt.read_bytes() == original
    assert checks == ['configure'] and 'schedule' not in kit.events
    kit.marker.write_bytes(marker)
    kit.fault = None
    monkeypatch.setattr(machine, 'receipt', receipt)
    monkeypatch.setattr(install, 'command', command)
    kit.events.clear()
    kit.run()
    assert 'start' in kit.events and not kit.marker.exists()


@pytest.mark.parametrize('fault', ['missing_source', 'missing_target', 'link_source', 'link_target', 'other', 'valid'])
def test_followup_default_archive_path_before_recovery(linked_retained, monkeypatch, fault):
    kit = linked_retained
    volume = _linked_backup(kit, monkeypatch, 'default')
    source = volume.source / 'sli-regular-backups'
    target = volume.target / 'sli-regular-backups'
    if fault == 'missing_source':
        source.rmdir()
    elif fault == 'missing_target':
        target.rmdir()
    elif fault in {'link_source', 'link_target'}:
        indirect = source if fault == 'link_source' else target
        symlink = Path.is_symlink
        monkeypatch.setattr(Path, 'is_symlink', lambda path: path == indirect or symlink(path))
    elif fault == 'other':
        kit.other_archive = True
    if fault == 'valid':
        kit.run()
        assert 'start' in kit.events and not kit.marker.exists()
        return
    first = []
    monkeypatch.setattr(host, 'administrative_lock', lambda **kw: first.append('admin') or nullcontext())
    original = kit.marker.read_bytes()
    try:
        kit.run()
    except RuntimeError:
        pass
    assert not first and not kit.writes and not kit.ops and not kit.opens, (first, kit.ops, kit.opens)
    assert not kit.events and kit.marker.read_bytes() == original


def _exchange_native(kit):
    held = kit.native.with_name('held')
    assert held.is_relative_to(host.Host().root)
    kit.native.rename(held)
    kit.native.mkdir()
    return held


@pytest.mark.parametrize('moment', ['after_health', 'admission', 'open', 'valid'])
def test_followup_backup_destination_remains_pinned(linked_retained, monkeypatch, moment):
    from deploy.linux import native_backup as backup

    kit = linked_retained
    machine = host.Host()
    real_directory = machine.directory
    health = install.wait_health
    admission = backup.capture_volume_admission
    before = kit.native.stat()

    def directory(name, mode):
        if Path(name) == kit.native:
            kit.rights.append(('by-name', kit.native.stat().st_ino))
        return real_directory(name, mode)

    def swap_at_health():
        health()
        if moment == 'after_health':
            _exchange_native(kit)

    def swap_at_admission(*args, **kwargs):
        if moment == 'admission':
            _exchange_native(kit)
        return admission(*args, **kwargs)

    monkeypatch.setattr(machine, 'directory', directory)
    monkeypatch.setattr(install, 'wait_health', swap_at_health)
    monkeypatch.setattr(backup, 'capture_volume_admission', swap_at_admission)
    if moment == 'open':
        kit.on_open = lambda: _exchange_native(kit)
    if moment == 'valid':
        kit.run()
        assert kit.rights == [('fchown', before.st_ino), ('fchmod', before.st_ino)]
        assert 'start' in kit.events and not kit.handles
        return
    with pytest.raises(RuntimeError):
        kit.run()
    assert not kit.rights, (kit.rights, before.st_ino, kit.native.stat().st_ino)
    assert not kit.lock.exists() and (kit.native.with_name('held') / '.backup.lock').exists()
    assert 'start' not in kit.events and 'published:configured' not in kit.events
    assert kit.marker.exists() and not kit.handles


@pytest.mark.parametrize('case', ['control', 'lost', 'wrong_release', 'nested', 'lock_mount', 'unrelated', 'external'])
def test_linked_retained_receiver_checks_intent_and_destination_before_first_effect(linked_retained, monkeypatch, case):
    kit = linked_retained
    if case in {'external', 'unrelated'}:
        _linked_backup(kit, monkeypatch, 'unrelated' if case == 'unrelated' else 'direct')
    if case == 'lost':
        kit.enter = kit.marker.unlink
    elif case == 'wrong_release':
        kit.enter = lambda: kit.marker.write_text(json.dumps({'schema_version': 1, 'release': 'other'}))
    elif case in {'nested', 'lock_mount'}:
        path = kit.native if case == 'nested' else kit.lock
        if path == kit.lock:
            path.write_bytes(b'foreign')
        kit.enter = lambda: kit.volumes.append({'target': str(path), 'fstype': 'ext4', 'uuid': 'other',
                                                'fsroot': '/elsewhere', 'options': 'rw'})
    if case in {'control', 'external'}:
        kit.run()
        assert 'lock' in kit.observed and 'start' in kit.events and not kit.marker.exists()
        return
    receipt = kit.receipt.read_bytes()
    try:
        kit.run()
    except RuntimeError:
        pass
    assert not kit.observed and not kit.events, (kit.observed, kit.events)
    assert kit.receipt.read_bytes() == receipt
    if case == 'unrelated':
        assert not kit.writes and not kit.ops and not kit.links and not kit.handoffs
    if case == 'lock_mount':
        assert kit.lock.read_bytes() == b'foreign'


@pytest.mark.parametrize('where', ['before', 'receiver'])
@pytest.mark.parametrize('fault', ['release', 'digest', 'marker_bool', 'pending_bool', 'dangling', 'proof', 'choice_only'])
def test_linked_retained_read_only_before_setup_and_receiver(linked_retained, monkeypatch, where, fault):
    kit = linked_retained
    seen = []

    @contextmanager
    def administrative(**kwargs):
        seen.append('admin')
        yield

    def substitute():
        if fault == 'dangling':
            kit.marker.unlink()
            linked = Path.is_symlink
            monkeypatch.setattr(Path, 'is_symlink', lambda path: path == kit.marker or linked(path))
            return
        if fault in {'proof', 'choice_only'}:
            kit.origin.unlink()
            if fault == 'proof':
                kit.choice.unlink()
            return
        path, key, value = {
            'release': (kit.receipt, 'release', 'different'),
            'digest': (kit.state / 'installed.json', 'manifest_sha256', 'other'),
            'marker_bool': (kit.marker, 'schema_version', True),
            'pending_bool': (kit.state / 'pending-release.json', 'schema_version', True),
        }[fault]
        current = json.loads(path.read_bytes())
        current[key] = value
        path.write_text(json.dumps(current))

    monkeypatch.setattr(host, 'administrative_lock', administrative)
    if where == 'before':
        substitute()
        with pytest.raises(RuntimeError):
            setup.inspect_retained_setup()
        with pytest.raises(RuntimeError):
            kit.run()
        assert not seen and not kit.writes and not kit.ops and not kit.links and not kit.handoffs
    else:
        kit.enter = substitute
        with pytest.raises(RuntimeError):
            kit.run()
        assert seen == ['admin'] and kit.handoffs == ['enabled']
    assert not kit.observed and not kit.opens and not kit.events and not kit.lock.exists()


@pytest.mark.parametrize('cut', ['before_reload', 'plain'])
def test_linked_retained_legacy_has_no_evidence_after_interruption(linked_retained, cut, monkeypatch):
    kit = linked_retained
    transfer = setup.os.execve

    def interrupt(*args):
        raise SetupInterrupted('cut')

    if cut == 'before_reload':
        kit.cut = cut
    else:
        monkeypatch.setattr(setup.os, 'execve', interrupt)
    with pytest.raises(SetupInterrupted):
        kit.run()
    kit.cut = None
    monkeypatch.setattr(setup.os, 'execve', transfer)
    before = kit.marker.read_bytes(), kit.receipt.read_bytes(), list(kit.ops), list(kit.writes), list(kit.links)
    kit.origin.unlink()
    kit.choice.unlink()
    for _ in range(2):
        with pytest.raises(host.HostError, match='^native_database_location_unconfirmed$'):
            kit.run()
        assert (kit.marker.read_bytes(), kit.receipt.read_bytes(), kit.ops, kit.writes, kit.links) == before
        assert not kit.events and not kit.opens and not kit.handoffs


@pytest.mark.parametrize('point', ['setup', 'admin', 'handoff', 'directory', 'locked'])
def test_linked_retained_intent_loss_never_selects_explicit_reuse(linked_retained, monkeypatch, point):
    kit = linked_retained
    original = kit.marker.read_bytes()
    administrative = host.administrative_lock
    transfer = setup.os.execve

    @contextmanager
    def missing(**kwargs):
        kit.marker.unlink()
        yield

    expected = setup.inspect_retained_setup()
    if point == 'setup':
        kit.marker.unlink()
    elif point == 'admin':
        monkeypatch.setattr(host, 'administrative_lock', missing)
    elif point == 'handoff':
        # The outer transfer fixture asserts the plain marker on entry.
        def receiver(python, argv, env):
            kit.marker.unlink()
            with ExitStack() as stack:
                received = upgrade.receive_retained_marker(stack, env.get('SLI_RETAINED_MARKER'), argv[-1])
                upgrade.reuse_existing(argv[-1], retained_release=env.get('SLI_RETAINED_RELEASE'),
                                       retained_destination=env.get('SLI_RETAINED_DESTINATION'), received_marker=received)

        monkeypatch.setattr(setup.os, 'execve', receiver)
    elif point == 'directory':
        kit.on_directory = kit.marker.unlink
    else:
        kit.inside = kit.marker.unlink
    with pytest.raises(RuntimeError, match='^native_install_interrupted_requires_recovery$'):
        setup.configure(kit.args, expected=expected)
    assert not kit.events and not kit.handles and not kit.marker.exists()
    assert kit.opens == {'locked': ['directory', 'exclusive'], 'directory': ['directory']}.get(point, [])
    assert kit.observed == (['lock'] if point == 'locked' else [])
    if point in {'setup', 'admin'}:
        assert not kit.writes and not kit.ops and not kit.links
    # Only restoring the original marker permits a fresh normal retry.
    kit.marker.write_bytes(original)
    kit.on_directory = kit.inside = None
    monkeypatch.setattr(host, 'administrative_lock', administrative)
    monkeypatch.setattr(setup.os, 'execve', transfer)
    kit.run()
    assert kit.events.count('start') == 1 and not kit.marker.exists() and not kit.handles


@pytest.mark.parametrize('case', ['default', 'inactive', 'missing', 'source', 'source_native', 'default_root',
                                  'volume', 'target', 'ro', 'nested_before', 'source_lock'])
def test_linked_retained_proves_the_original_volume_and_default_bind(linked_retained, monkeypatch, case):
    kit = linked_retained
    default = case in {'default', 'default_root'}
    backup = _linked_backup(kit, monkeypatch, 'default' if default else 'direct')
    source, active = kit.volumes
    if case == 'inactive':
        backup.state = 'off'
        kit.volumes.pop()
        kit.native.rmdir()
        previous = host.run

        def activate(argv):
            output = previous(argv)
            if argv == ['systemctl', 'start', backup.unit]:
                kit.volumes.append(active)
                kit.native.mkdir()
            return output

        monkeypatch.setattr(host, 'run', activate)
    elif case == 'missing':
        kit.policy.unlink()
    elif case == 'source':
        source['fsroot'] = '/other'
    elif case in {'source_native', 'source_lock', 'nested_before'}:
        path = kit.native if case == 'nested_before' else backup.source / 'native'
        if case == 'source_lock':
            path = path / '.backup.lock'
        kit.volumes.append(dict(source, target=str(path)))
    elif case == 'volume':
        source['uuid'] = active['uuid'] = 'other'
    elif case == 'target':
        active['fsroot'] = '/other'
    elif case == 'ro':
        active['options'] = 'rw,ro'
    elif case == 'default_root':
        policy = json.loads(kit.policy.read_bytes())
        policy['identity']['fsroot'] = '/other'
        kit.policy.write_text(json.dumps(policy))
    if case in {'default', 'inactive'}:
        kit.run()
        assert kit.ops.count(backup.unit) == int(case == 'inactive')
        assert kit.opens == ['directory', 'exclusive'] and 'start' in kit.events
        return
    marker = kit.marker.read_bytes()
    with pytest.raises(RuntimeError):
        kit.run()
    assert kit.marker.read_bytes() == marker and not kit.writes and not kit.links and not kit.ops
    assert not kit.handoffs and not kit.events and not kit.opens and not kit.observed


@pytest.mark.parametrize('case', ['existing', 'link', 'hardlink', 'race', 'directory', 'locked', 'db_locked'])
def test_linked_retained_lock_file_and_opened_directory_are_pinned(linked_retained, monkeypatch, case):
    kit = linked_retained
    if case in {'existing', 'link', 'hardlink'}:
        kit.lock.write_bytes(b'original')
    if case == 'link':
        is_link = Path.is_symlink
        monkeypatch.setattr(Path, 'is_symlink', lambda path: path == kit.lock or is_link(path))
    elif case == 'hardlink':
        kit.lock_links = 2
    elif case == 'race':
        kit.on_open = lambda: kit.lock.write_bytes(b'foreign')
    elif case == 'directory':
        def substitute():
            kit.native.rename(kit.native.with_name('held'))
            kit.native.mkdir()

        kit.on_directory = substitute
    elif case == 'locked':
        kit.inside = lambda: kit.volumes.append({'target': str(kit.lock), 'fsroot': '/other', 'options': 'rw'})
    elif case == 'db_locked':
        kit.inside = lambda: _move_confirmed_source(kit)
    if case == 'existing':
        kit.run()
        assert kit.opens == ['directory', 'read'] and kit.lock.read_bytes() == b'original'
        assert not kit.marker.exists() and 'start' in kit.events and not kit.handles
        return
    with pytest.raises(FileExistsError if case == 'race' else RuntimeError):
        kit.run()
    assert not kit.events and not kit.handles and kit.marker.exists()
    if case == 'race':
        assert kit.lock.read_bytes() == b'foreign' and not kit.observed
    elif case == 'directory':
        assert kit.opens == ['directory'] and not kit.lock.exists()
    elif case in {'link', 'hardlink'}:
        assert not kit.opens and kit.lock.read_bytes() == b'original'
    else:
        assert kit.opens == ['directory', 'exclusive'] and kit.observed == ['lock']


@pytest.mark.parametrize('cut', ['before', 'after'])
def test_directory_origin_power_loss_on_either_side_of_choice(directory_origin, cut):
    s = directory_origin
    s.cut_choice = cut
    with pytest.raises(SetupInterrupted, match='choice'):
        s.machine.prepare()
    assert s.pending.exists() == (cut == 'after')
    assert not s.ops and not s.proof.exists() and not s.receipt.exists() and not s.unit.exists()
    if cut == 'after':
        assert s.modes[s.pending] == 0o600
        assert json.loads(s.pending.read_bytes())['pending']['relative_path'] == 'sli-db'
        with pytest.raises(host.HostError):
            s.machine.validate_directory_origin(require_active=False)
    s.cut_choice = None
    s.machine.prepare()
    s.machine.validate_directory_origin()
    assert s.writes.count(s.pending) == 1 and s.writes.index(s.pending) < s.writes.index(s.unit)
    assert s.writes[-2:] == [s.proof, s.receipt] and s.ops == ['reload', 'start']


@pytest.mark.parametrize('fault', ['moved', 'wrong_mode', 'owner', 'link', 'inconsistent', 'switch_to_uuid'])
def test_directory_origin_pending_choice_is_a_constraint_before_activation(directory_origin, fault):
    s = directory_origin
    s.cut_choice = 'after'
    with pytest.raises(SetupInterrupted):
        s.machine.prepare()
    s.cut_choice = None
    s.writes.clear()
    if fault == 'moved':
        s.parent = s.source.parent.parent
    elif fault == 'wrong_mode':
        s.modes[s.pending] = 0o644
    elif fault == 'owner':
        s.untrusted = s.pending
    elif fault == 'link':
        s.link = s.pending
    elif fault == 'inconsistent':
        s.pending.write_bytes(b'{}')
    prior = s.pending.read_bytes()
    for _ in range(2):
        with pytest.raises(host.HostError):
            s.machine.prepare(s.uuid if fault == 'switch_to_uuid' else None)
        assert not s.ops and not s.writes and not s.unit.exists()
        assert not s.proof.exists() and not s.receipt.exists() and s.pending.read_bytes() == prior


@pytest.mark.parametrize('active', [False, True])
def test_directory_origin_never_learns_legacy_unit_without_prior_choice(directory_origin, active):
    s = directory_origin
    s.source.mkdir()
    s.unit.parent.mkdir(parents=True)
    s.unit.write_bytes(host.directory_mount_unit(host.DIRECTORY).encode())
    s.modes[s.unit] = 0o644
    s.mounted = active
    with pytest.raises(host.HostError, match='native_database_location_unconfirmed'):
        s.machine.prepare()
    assert not s.ops and not s.writes and not s.pending.exists() and not s.proof.exists() and not s.receipt.exists()


@pytest.mark.parametrize('active', [False, True])
def test_directory_origin_pending_plus_receipt_cannot_replace_confirmation(directory_origin, active):
    s = directory_origin
    s.machine.prepare()
    s.proof.unlink()
    s.mounted = active
    s.writes.clear()
    s.ops.clear()
    assert s.pending.is_file() and s.receipt.is_file()
    with pytest.raises(host.HostError, match='native_database_location_unconfirmed'):
        s.machine.prepare()
    assert not s.ops and not s.writes and not s.proof.exists()


@pytest.mark.parametrize('fault', ['nonempty', 'owner', 'writable_by_group', 'source_bind', 'other_copy',
                                   'stacked', 'unknown_root', 'ext4', 'host_path', 'wrong_bind', 'readonly',
                                   'source_overlay', 'target_overlay', 'missing_uuid', 'unrelated'])
def test_directory_origin_rejects_ambiguous_or_ineligible_volume_roots(directory_origin, fault):
    s = directory_origin
    directory = host.DIRECTORY if fault == 'host_path' else '/mnt/sli-data'
    s.source = s.parent = s.machine.path(directory)
    s.source.mkdir(parents=True)
    s.fstype = 'xfs'
    if fault == 'nonempty':
        (s.source / 'existing').write_bytes(b'preserve')
    elif fault == 'owner':
        s.untrusted = s.source
    elif fault == 'writable_by_group':
        s.modes[s.source] = 0o775
    elif fault == 'source_bind':
        s.root = '/other'
    elif fault == 'unknown_root':
        s.root = None
    elif fault == 'ext4':
        s.fstype = 'ext4'
    elif fault == 'wrong_bind':
        s.active_root = '/other'
    elif fault == 'readonly':
        s.options = 'ro'
    elif fault == 'missing_uuid':
        s.uuid = None
    elif fault == 'unrelated':
        s.target_override = s.source.parent
    elif fault != 'host_path':
        s.extra_mount = {
            'other_copy': s.machine.path('/srv/duplicate'), 'stacked': s.source,
            'source_overlay': s.source / 'pgdata', 'target_overlay': s.machine.path(host.MOUNT) / 'pgdata',
        }[fault]
    if fault == 'nonempty':
        with pytest.raises(host.GuardError, match='native_existing_database'):
            s.machine.prepare(directory=directory)
    else:
        with pytest.raises(host.HostError):
            s.machine.prepare(directory=directory)
    assert not s.proof.exists() and not s.receipt.exists()
    if fault == 'wrong_bind':
        assert s.ops == ['reload', 'start'] and s.pending.is_file()
    else:
        assert not s.ops and not s.writes
    if fault == 'nonempty':
        assert (s.source / 'existing').read_bytes() == b'preserve'


def test_directory_origin_retry_after_changed_first_activation_never_adopts_new_relative_path(directory_origin):
    s = directory_origin
    s.change = 'start'
    with pytest.raises(host.HostError):
        s.machine.prepare()
    assert s.mounted and s.parent == s.source.parent.parent
    assert not s.receipt.exists() and not s.proof.exists()
    s.change = None
    s.writes.clear()
    s.ops.clear()
    for _ in range(2):
        with pytest.raises(host.HostError, match='native_database_location_unconfirmed'):
            s.machine.prepare()
        assert not s.receipt.exists() and not s.proof.exists() and not s.ops and not s.writes
    s.parent = s.source.parent
    s.mounted = False
    s.machine.prepare()
    s.machine.validate_directory_origin()
    assert s.ops == ['reload', 'start']
    assert json.loads(s.proof.read_bytes())['relative_path'] == 'sli-db'


def test_directory_origin_dedicated_xfs_root_keeps_volume_relative_root_distinct(directory_origin):
    s = directory_origin
    directory = '/mnt/sli-data'
    s.source = s.parent = s.machine.path(directory)
    s.source.mkdir(parents=True)
    s.fstype = 'xfs'
    s.machine.prepare(directory=directory)
    s.machine.validate_directory_origin()
    saved = json.loads(s.proof.read_bytes())
    assert saved['volume_mount'] == directory and saved['relative_path'] == '.' and saved['volume_fsroot'] == '/'
    assert s.ops == ['reload', 'start']
    s.ops.clear()
    s.writes.clear()
    s.machine.prepare(directory=directory)
    assert not s.ops and not s.writes


def test_directory_origin_matches_receipt_and_unit_without_writes_on_recheck(directory_origin):
    s = directory_origin
    s.machine.prepare()
    assert s.writes[-2:] == [s.proof, s.receipt]
    assert s.modes[s.proof] == s.modes[s.receipt] == 0o600
    assert s.machine.receipt() == {'version': 1, 'uuid': None, 'mount': host.MOUNT, 'storage_mode': 'directory',
                                   'directory': host.DIRECTORY, 'filesystem_uuid': s.uuid}
    assert json.loads(s.proof.read_bytes()) == {
        'version': 1, 'directory': host.DIRECTORY, 'mount': host.MOUNT, 'filesystem_uuid': s.uuid,
        'volume_mount': '/var/lib', 'volume_fsroot': '/', 'relative_path': 'sli-db',
        'prepared_sha256': hashlib.sha256(s.receipt.read_bytes()).hexdigest(),
        'unit_sha256': hashlib.sha256(s.unit.read_bytes()).hexdigest(),
    }
    s.writes.clear()
    s.ops.clear()
    s.machine.validate_directory_origin()
    s.machine.prepare()
    assert not s.writes and not s.ops
    s.mounted = False
    s.machine.validate_directory_origin(require_active=False)
    with pytest.raises(host.HostError):
        s.machine.validate_directory_origin()
    assert not s.writes and not s.ops
    s.machine.prepare()
    assert not s.writes and s.ops == ['reload', 'start'] and s.mounted


@pytest.mark.parametrize('fault', ['proof', 'permission', 'owner', 'link', 'unit', 'receipt',
                                   'uuid', 'volume', 'source_root', 'active_root', 'ro', 'reload'])
def test_directory_origin_rejects_unconfirmed_location_before_activation(directory_origin, fault):
    s = directory_origin
    s.machine.prepare()
    s.writes.clear()
    s.ops.clear()
    s.mounted = fault == 'active_root'
    if fault == 'proof':
        s.proof.write_bytes(b'{"version":1}\n')
    elif fault == 'permission':
        s.modes[s.proof] = 0o644
    elif fault == 'owner':
        s.untrusted = s.proof
    elif fault == 'link':
        s.link = s.proof
    elif fault == 'unit':
        s.unit.write_bytes(b'foreign\n')
    elif fault == 'receipt':
        s.receipt.write_bytes(s.receipt.read_bytes() + b' ')
    elif fault == 'uuid':
        s.uuid = 'other'
    elif fault == 'volume':
        s.parent = s.source.parent.parent
    elif fault == 'source_root':
        s.root = '/other'
    elif fault == 'active_root':
        s.active_root = '/other'
    elif fault == 'ro':
        s.options = 'ro'
    else:
        s.change = 'reload'
    original = [p.read_bytes() for p in (s.proof, s.receipt, s.unit)]
    with pytest.raises(host.HostError):
        s.machine.prepare()
    with pytest.raises(host.HostError):
        s.machine.validate_directory_origin(require_active=False)
    assert s.ops == (['reload'] if fault == 'reload' else [])
    assert not s.writes and original == [p.read_bytes() for p in (s.proof, s.receipt, s.unit)]


def test_directory_origin_accepts_original_root_volume_xfs(directory_origin):
    s = directory_origin
    s.parent = s.machine.root
    s.fstype = 'xfs'
    s.machine.prepare()
    s.machine.validate_directory_origin()
    saved = json.loads(s.proof.read_bytes())
    assert saved['volume_mount'] == '/' and saved['relative_path'] == 'var/lib/sli-db'


def test_directory_origin_cannot_switch_prepared_mode_by_replacing_receipt(directory_origin):
    s = directory_origin
    s.machine.prepare()
    s.writes.clear()
    s.ops.clear()
    s.receipt.write_bytes(json.dumps({'version': 1, 'uuid': s.uuid, 'mount': host.MOUNT}).encode())
    with pytest.raises(host.HostError):
        s.machine.prepare(s.uuid)
    assert not s.writes and not s.ops


@pytest.mark.parametrize('change', ['reload', 'before_start', 'start', 'start_failed'])
def test_directory_origin_never_published_for_unverified_first_connection(directory_origin, change):
    s = directory_origin
    s.change = change
    with pytest.raises(host.HostError):
        s.machine.prepare()
    assert not s.proof.exists() and not s.receipt.exists()
    if change in {'reload', 'before_start'}:
        assert s.ops == ['reload']


@pytest.mark.parametrize('case', ['active', 'inactive', 'moved', 'inconsistent', 'uuid'])
def test_directory_origin_interruption_before_preparation_receipt(directory_origin, case):
    s = directory_origin
    s.cut = True
    with pytest.raises(SetupInterrupted, match='after origin publication'):
        s.machine.prepare()
    assert s.mounted and s.proof.is_file() and not s.receipt.exists()
    s.cut = False
    s.writes.clear()
    s.ops.clear()
    s.mounted = case == 'active'
    if case == 'moved':
        s.parent = s.source.parent.parent
    elif case == 'inconsistent':
        s.proof.write_bytes(b'{}')
    before = s.proof.read_bytes()
    with pytest.raises(host.HostError):
        s.machine.validate_directory_origin()
    if case in {'moved', 'inconsistent', 'uuid'}:
        with pytest.raises(host.HostError):
            s.machine.prepare(s.uuid if case == 'uuid' else None)
        assert not s.writes and not s.receipt.exists() and not s.ops
    else:
        s.machine.prepare()
        s.machine.validate_directory_origin()
        assert s.writes == [s.receipt] and s.mounted
        assert s.ops == ([] if case == 'active' else ['reload', 'start'])
    assert s.proof.read_bytes() == before


@pytest.mark.parametrize('marker', ['installed.json', 'package-install.json', 'reuse-package.json', 'removed-units'])
def test_directory_origin_not_inferred_from_an_installation_missing_its_receipt(directory_origin, marker):
    s = directory_origin
    path = s.machine.path(host.STATE + '/' + marker)
    path.parent.mkdir(parents=True)
    if marker == 'removed-units':
        path.mkdir()
    else:
        path.write_bytes(b'{}')
    with pytest.raises(host.HostError, match='native_database_location_unconfirmed'):
        s.machine.prepare()
    assert not s.proof.exists() and not s.receipt.exists() and not s.writes and not s.ops


@pytest.mark.parametrize('storage', ['legacy', 'uuid'])
def test_directory_origin_keeps_previous_receipts_without_backfill(directory_origin, storage):
    s = directory_origin
    if storage == 'legacy':
        s.machine.prepare()
        s.proof.unlink()
        s.pending.unlink()  # A legacy preparation predates both records.
        s.mounted = False
    else:
        s.machine.prepare(s.uuid)
    s.writes.clear()
    s.ops.clear()
    before = s.receipt.read_bytes()
    with pytest.raises(host.HostError, match='native_database_location_unconfirmed'):
        s.machine.validate_directory_origin()
    assert not s.ops and not s.writes
    s.machine.prepare(s.uuid if storage == 'uuid' else None)
    assert s.ops == (['reload', 'start'] if storage == 'legacy' else [])
    assert not s.writes and not s.proof.exists() and s.receipt.read_bytes() == before
