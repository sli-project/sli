"""Retained-data setup: synthetic inventories only, no host services or secrets."""
import hashlib
import json
import shutil
import sys
from contextlib import contextmanager, nullcontext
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
    monkeypatch.setattr(preinstall, 'recovery_required', lambda: real_recovery(root=tmp_path))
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
    monkeypatch.setattr(host, 'Host', lambda: SimpleNamespace(
        receipt=lambda: calls.append('receipt'),
        restore_removed_units=lambda: calls.append('restore') or False,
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


def test_setup_without_flag_reuses_an_installation_kept_by_removal(retained, monkeypatch):
    (retained.state / 'pending-release.json').write_text(json.dumps({'schema_version': 1, 'release': 'old'}))
    (retained.state / 'reuse-package.json').write_text(json.dumps({'schema_version': 1, 'release': 'old'}))
    retained.args.reuse_existing = False
    monkeypatch.setattr(setup.os, 'chdir', lambda root: retained.calls.append(('cwd', root)))
    monkeypatch.setattr(setup.os, 'execve', lambda *args: retained.calls.append(args))
    setup.configure(retained.args)
    assert retained.calls[0] == 'restore'
    assert retained.calls[1] == ('cwd', retained.old)
    executable, argv, env = retained.calls[2]
    assert executable == '/verified/python' and env == {}
    assert argv == ['/verified/python', '-I', '-B', str(retained.old / 'deploy/linux/native_upgrade.py'),
                    'reuse-existing', 'old']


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


def test_successful_reuse_clears_the_marker(retained, monkeypatch):
    marker = retained.state / 'reuse-package.json'
    marker.write_text(json.dumps({'schema_version': 1, 'release': 'new'}))
    monkeypatch.setattr(upgrade, 'preflight', lambda: (retained.new, Path('/saved/recovery')))
    monkeypatch.setattr(install, 'configure_guarded',
                        lambda release, *, operation_locked: retained.calls.append(('accept', release, operation_locked)))
    upgrade.reuse_existing('new')
    assert not marker.exists()
    assert retained.calls == [('accept', 'new', True)]


def test_failed_reuse_keeps_the_marker(retained, monkeypatch):
    marker = retained.state / 'reuse-package.json'
    marker.write_text(json.dumps({'schema_version': 1, 'release': 'new'}))
    monkeypatch.setattr(upgrade, 'preflight', lambda: (retained.new, Path('/saved/recovery')))

    def fail(*args, **kwargs):
        raise RuntimeError('native_install_api_unready')

    monkeypatch.setattr(install, 'configure_guarded', fail)
    with pytest.raises(RuntimeError, match='native_install_api_unready'):
        upgrade.reuse_existing('new')
    assert marker.exists()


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
