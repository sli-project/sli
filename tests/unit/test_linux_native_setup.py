"""Fresh beta setup contracts; no daemon, network or host secret access."""
import json
import os
from pathlib import Path

import pytest

from deploy.linux import native_clickhouse_endpoint as ch
from deploy.linux import native_install as install
from deploy.linux import native_runtime as runtime


def test_owner_recovery_uses_installed_runtime_and_only_runtime_credential_path(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from deploy.linux import native_setup as setup

    root = tmp_path / 'release'
    root.mkdir()
    monkeypatch.setattr(install, 'CURRENT', root)
    monkeypatch.setattr(install, 'SECRETS', Path('/synthetic/secrets'))
    monkeypatch.setattr(install, 'inventory', lambda release: (root, {'python': '/verified/python'}, 'digest'))
    trusted = []
    monkeypatch.setattr(install, 'trusted_path', lambda path: trusted.append(path))
    monkeypatch.setattr(setup.sys.stdout, 'isatty', lambda: True)
    monkeypatch.setenv('ADLOG_PG_DSN', 'untrusted-inherited-dsn')
    monkeypatch.setenv('ADLOG_PG_PASSWORD', 'synthetic-inherited-secret')
    calls = []
    monkeypatch.setattr(setup.subprocess, 'run', lambda argv, **kwargs: calls.append((argv, kwargs)) or SimpleNamespace(returncode=0))
    setup.owner_recovery('platform-owner')
    argv, options = calls[0]
    executable = Path('/opt/sli/dotnet') / root.name / 'Sli.Server'
    assert argv == [str(executable), 'owner-recovery', '--username', 'platform-owner']
    assert trusted == [executable]
    assert options['cwd'] == root and options['timeout'] == 30
    assert options['stderr'] == setup.subprocess.PIPE
    assert 'stdout' not in options and 'shell' not in options
    assert options['env']['ADLOG_PG_DSN'] == 'host=127.0.0.1 port=5432 dbname=sli user=adlog_user'
    assert options['env']['ADLOG_PG_PASSWORD_FILE'] == str(Path('/synthetic/secrets/runtime_password'))
    assert 'ADLOG_PG_PASSWORD' not in options['env']
    assert 'SLI_PG_ADMIN_PASSWORD_FILE' not in options['env']
    assert 'synthetic-inherited-secret' not in str(calls)


def test_owner_recovery_refuses_redirected_output_before_release_or_database(monkeypatch):
    from deploy.linux import native_setup as setup

    monkeypatch.setattr(setup.sys.stdout, 'isatty', lambda: False)
    monkeypatch.setattr(install, 'inventory', lambda _: pytest.fail('must refuse before inventory'))
    with pytest.raises(RuntimeError, match='native_owner_recovery_terminal_required'):
        setup.owner_recovery('platform-owner')


@pytest.mark.parametrize('root', [False, True])
def test_owner_recovery_cli_requires_root_and_never_runs_setup(monkeypatch, root):
    from deploy.linux import native_setup as setup

    monkeypatch.setattr(setup.os, 'geteuid', lambda: 0 if root else 1000, raising=False)
    calls = []
    monkeypatch.setattr(setup, 'owner_recovery', calls.append)
    monkeypatch.setattr(setup, 'configure', lambda _: pytest.fail('recovery must not reconfigure'))
    monkeypatch.setattr(setup.diagnostics, 'failure', lambda _: None)
    assert setup.main(['--owner-recovery', 'platform-owner']) == (0 if root else 1)
    assert calls == (['platform-owner'] if root else [])


def test_site_port_supports_https443_and_legacy_default():
    site = ch.parse_site('domain_fqdn = "sli.example.invalid"\nbind = "192.0.2.10"\nhttps_port = 443')
    assert install.runtime_settings(site)['health_url'] == 'https://192.0.2.10:443/api/health/ready'
    assert install.runtime_settings(site)['https_port'] == 443
    assert install.runtime_settings(ch.parse_site(''))['health_url'] == 'https://127.0.0.1:8443/api/health/ready'


@pytest.mark.parametrize('port', ['0', '65536', 'true', '"443"'])
def test_site_rejects_invalid_https_port(port):
    with pytest.raises(ValueError, match='native_site_port_invalid'):
        ch.parse_site('https_port = ' + port)


def test_privileged_api_port_grants_only_bind_capability():
    config = {'profiles': ['light'], 'radius_pilot': False, 'bind': '192.0.2.10',
              'health_url': 'https://192.0.2.10:443/api/health/ready', 'https_port': 443}
    units = runtime.dotnet_units("test", config)
    assert 'User=sli-api\n' in units['sli-dotnet-api.service']
    assert 'CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n' in units['sli-dotnet-api.service']
    assert 'AmbientCapabilities=CAP_NET_BIND_SERVICE\n' in units['sli-dotnet-api.service']
    for name, body in units.items():
        if name != 'sli-dotnet-api.service':
            assert 'CAP_NET_BIND_SERVICE' not in body


def test_dotnet_api_delivers_next_ca_only_during_staging(tmp_path, monkeypatch):
    config = {'profiles': ['light'], 'radius_pilot': False, 'bind': '192.0.2.10',
              'health_url': 'https://192.0.2.10:443/api/health/ready', 'https_port': 443}
    path = tmp_path / 'tls_ca_next'
    monkeypatch.setattr(runtime, 'TLS_CA_NEXT', path)
    monkeypatch.setattr(runtime, 'trusted', Path.read_bytes)
    assert 'tls_ca_next' not in runtime.dotnet_unit('test', config)
    path.write_bytes(b'fixture CA')
    unit = runtime.dotnet_unit('test', config)
    assert 'LoadCredential=tls_ca_next:/etc/sli/secrets/tls_ca_next\n' in unit
    assert 'Environment="SLI_TLS_CA_NEXT_FILE=%d/tls_ca_next"\n' in unit
    path.unlink()
    assert 'tls_ca_next' not in runtime.dotnet_unit('test', config)


def test_launch_uses_configured_https_port(monkeypatch):
    monkeypatch.setattr(runtime, 'release', lambda: (Path('/release'), {'python': '/python'}, 'digest'))
    monkeypatch.setattr(runtime, 'configuration', lambda: {
        'profiles': ['light'], 'radius_pilot': False, 'bind': '192.0.2.10',
        'health_url': 'https://192.0.2.10:443/api/health/ready', 'https_port': 443})
    monkeypatch.setenv('CREDENTIALS_DIRECTORY', '/synthetic')
    monkeypatch.setattr(runtime.os, 'chdir', lambda path: None)
    calls = []
    monkeypatch.setattr(runtime.os, 'execve', lambda *args: calls.append(args))
    runtime.launch('api')
    assert calls[0][1][-4:] == ['--host', '192.0.2.10', '--port', '443']


def test_runtime_configuration_accepts_443_and_rejects_mismatched_health_url(tmp_path, monkeypatch):
    path = tmp_path / 'runtime.json'
    monkeypatch.setattr(runtime, 'CONFIG', path)
    monkeypatch.setattr(runtime, 'trusted', lambda path: path.read_bytes())
    config = {'schema_version': 1, 'profiles': ['light'], 'radius_pilot': False,
              'bind': '192.0.2.10', 'https_port': 443, 'health_url': 'https://192.0.2.10:443/api/health/ready'}
    path.write_text(json.dumps(config))
    assert runtime.configuration()['https_port'] == 443
    path.write_text(json.dumps(dict(config, health_url='https://192.0.2.10:8443/api/health/ready')))
    with pytest.raises(runtime.RuntimeErrorCode, match='native_health_url_invalid'):
        runtime.configuration()


@pytest.mark.parametrize('bind,health', [('0.0.0.0', '127.0.0.1'), ('::', '[::1]'),
                                       ('192.0.2.10', '192.0.2.10'), ('::1', '[::1]')])
def test_wildcard_and_restricted_binds_have_reachable_health_urls(monkeypatch, bind, health):
    config = install.runtime_settings(ch.parse_site(f'bind = "{bind}"\nhttps_port = 443'))
    assert config['bind'] == bind
    assert config['health_url'] == f'https://{health}:443/api/health/ready'
    monkeypatch.setattr(runtime, 'document', lambda _: config)
    assert runtime.configuration() == config


@pytest.mark.parametrize('bind', ['0.0.0.0', '::'])
def test_runtime_cli_accepts_wildcard_without_using_it_as_health_destination(monkeypatch, bind):
    configs = []
    monkeypatch.setattr(runtime.os, 'geteuid', lambda: runtime.ROOT_UID, raising=False)
    monkeypatch.setattr(runtime.os, 'umask', lambda _: None)
    monkeypatch.setattr(runtime, 'configure', configs.append)
    assert runtime.main(['configure', '--bind', bind]) == 0
    assert configs[0]['health_url'] == ('https://127.0.0.1:8443/api/health/ready' if bind == '0.0.0.0'
                                      else 'https://[::1]:8443/api/health/ready')


def test_setup_wildcard_keeps_name_and_local_ip_in_tls_names(monkeypatch):
    from deploy.linux import native_setup as setup
    monkeypatch.setattr(setup.socket, 'gethostname', lambda: 'invalid/hostname')
    monkeypatch.setattr(setup.socket, 'getfqdn', lambda: 'invalid/fqdn')
    monkeypatch.setattr(setup.host, 'run', lambda _: '192.0.2.10')
    site = setup.settings(server='sli.example.invalid', port=443, mode='docker')
    assert site['server_name'] == 'sli.example.invalid'
    assert site['bind'] == '0.0.0.0'
    assert setup.tls_names(site) == ['sli.example.invalid', '192.0.2.10', 'localhost', '127.0.0.1', '::1']
    assert ch.parse_site(setup.render_site(site)) == site


def test_setup_keeps_unresolved_hostnames_and_extra_names(setup_host, monkeypatch, capsys):
    setup, _, calls, _, path = setup_host
    monkeypatch.setattr(setup.os, 'geteuid', lambda: 0, raising=False)
    monkeypatch.setattr(setup, 'setup_lock', setup.host.administrative_lock)
    monkeypatch.setattr(setup.socket, 'gethostname', lambda: 'sli-test')
    monkeypatch.setattr(setup.socket, 'getfqdn', lambda: 'sli-test.example.invalid')
    monkeypatch.setattr(setup.socket, 'getaddrinfo', lambda *_args, **_kwargs: pytest.fail('TLS SANs require no DNS'))
    monkeypatch.setattr(setup.host, 'run', lambda _: '192.0.2.10 192.0.2.11')

    assert setup.main(['--server', '192.0.2.10', '--name', 'sli', '--name', 'other.example.test']) == 0
    site = ch.parse_site(path.read_text())
    assert site['extra_names'] == ['sli', 'other.example.test']
    command = next(call for call in calls if isinstance(call, list) and 'deploy.linux.sli_secrets' in call)
    names = [command[i + 1] for i, arg in enumerate(command) if arg == '--tls-name']
    assert names == ['192.0.2.10', 'sli-test', 'sli-test.example.invalid', '192.0.2.11',
                     'localhost', '127.0.0.1', '::1', 'sli', 'other.example.test']
    assert install.tls_provision_arguments(site) == command[command.index('--tls-name'):]
    output = capsys.readouterr().out
    for name in ('sli-test', 'sli-test.example.invalid', 'sli', 'other.example.test'):
        assert f'https://{name}/app' in output


@pytest.mark.parametrize('names, code', [(['bad/name'], 'native_site_server_name_invalid'),
                                        (['sli'] * 21, 'native_site_extra_names_invalid')])
def test_setup_rejects_invalid_extra_names_before_host_changes(setup_host, monkeypatch, capsys, names, code):
    setup, _, calls, _, path = setup_host
    monkeypatch.setattr(setup.os, 'geteuid', lambda: 0, raising=False)
    monkeypatch.setattr(setup, 'setup_lock', setup.host.administrative_lock)
    assert setup.main(['--server', '192.0.2.10', *[arg for name in names for arg in ('--name', name)]]) == 1
    assert setup.diagnostics.MESSAGES[code] in capsys.readouterr().err
    assert not calls and not path.exists()


def test_setup_accepts_ip_only_and_noninteractive_flags():
    from deploy.linux import native_setup as setup
    site = setup.settings(server='192.0.2.10', port=443, mode='docker')
    assert site['bind'] == '0.0.0.0' and site['server_name'] == '192.0.2.10'
    assert setup.url(site) == 'https://192.0.2.10'
    site = setup.settings(server='2001:db8::10', port=9443, mode='native')
    assert setup.url(site) == 'https://[2001:db8::10]:9443'


def test_default_bind_preflight_checks_ipv6_port_too(monkeypatch):
    import socket
    from contextlib import nullcontext
    from types import SimpleNamespace

    from deploy.linux import native_setup as setup
    # Model Linux's occupied IPv6 port independently of Windows port-sharing
    # semantics. Real IPv4/IPv6 acceptance is covered by the listener tests.
    def port(family, kind):
        def bind(address):
            if family == socket.AF_INET6 and address == ('::', 443):
                raise OSError('synthetic IPv6 port occupied')
        return nullcontext(SimpleNamespace(bind=bind, setsockopt=lambda *args: None))
    monkeypatch.setattr(socket, 'has_dualstack_ipv6', lambda: True)
    monkeypatch.setattr(socket, 'socket', port)
    monkeypatch.setattr(setup.host, 'port_listeners', lambda port: [])
    with pytest.raises(RuntimeError, match='native_setup_port_busy'):
        setup.check_port({'bind': '0.0.0.0', 'https_port': 443})


def test_busy_https_port_names_listener_and_repair_command(monkeypatch, capsys):
    import errno
    from contextlib import nullcontext
    from types import SimpleNamespace

    from deploy.linux import native_setup as setup

    def busy(_):
        raise OSError(errno.EADDRINUSE, 'synthetic private socket error')

    def ss(argv):
        assert argv == ['ss', '-H', '-ltnp', 'sport = :443']
        return 'LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=1234,fd=6),("bad;name",pid=9,fd=8))'

    monkeypatch.setattr(setup.socket, 'socket', lambda *args: nullcontext(SimpleNamespace(bind=busy)))
    monkeypatch.setattr(setup.host, 'run', ss)
    with pytest.raises(RuntimeError, match='native_setup_port_busy') as caught:
        setup.check_port({'bind': '192.0.2.10', 'https_port': 443})
    setup.diagnostics.failure(caught.value)
    message = capsys.readouterr().err
    assert 'HTTPS port 443' in message and 'nginx (PID 1234)' in message
    assert "sudo ss -ltnp 'sport = :443'" in message and 'sudo sli-setup --port' in message
    assert 'private socket error' not in message and 'bad;name' not in message


@pytest.mark.parametrize('server', ['x;touch /tmp/x', 'https://sli.example.invalid', '-bad', 'name\nsecond', '0.0.0.0'])
def test_setup_refuses_invalid_names_before_commands(server):
    from deploy.linux import native_setup as setup
    with pytest.raises(ValueError):
        setup.settings(server=server, port=443, mode='docker')


def test_setup_repeat_preserves_configuration_and_rejects_requested_changes():
    from deploy.linux import native_setup as setup
    site = setup.settings(server='192.0.2.10', port=443, mode='docker')
    assert setup.requested_site(site, server=None, bind=None, port=None, mode=None) == site
    with pytest.raises(RuntimeError, match='native_setup_configuration_conflict'):
        setup.requested_site(site, server=None, bind=None, port=9443, mode=None)


@pytest.mark.parametrize("selected", [False, True])
def test_event_archive_selection_is_frozen_at_first_setup(setup_host, selected, capsys):
    setup, args, calls, _, site_path = setup_host
    choice = ["local", "a2a54eda-9bee-45c3-a499-6e4d9a6eb995", "/", "/"]
    args.event_archive_volume = choice if selected else None
    setup.configure(args)
    saved = site_path.read_bytes()
    assert ch.parse_site(saved.decode()).get("event_archive_volume") == args.event_archive_volume
    assert choice[1] not in capsys.readouterr().out
    args.event_archive_volume = None
    setup.configure(args)
    assert site_path.read_bytes() == saved
    calls.clear()
    args.event_archive_volume = ["external", choice[1], "/srv/sli-event-archive", "/"]
    with pytest.raises(RuntimeError, match="native_setup_configuration_conflict"):
        setup.configure(args)
    assert not calls and site_path.read_bytes() == saved


@pytest.mark.parametrize("source", ["cli", "uuid", "filesystem_uuid"])
@pytest.mark.parametrize("upper", [False, True])
def test_archive_rejects_requested_or_retained_database_uuid_before_volume_probe(setup_host, source, upper):
    setup, args, calls, state, site_path = setup_host
    archive_uuid = "a2a54eda-9bee-45c3-a499-6e4d9a6eb995"
    args.event_archive_volume = ["external", archive_uuid, "/srv/sli-event-archive", "/"]
    database_uuid = archive_uuid.upper() if upper else archive_uuid
    if source == "cli":
        args.uuid = database_uuid
    else:
        (state / "host-prepared.json").write_text(json.dumps({source: database_uuid}))
    with pytest.raises(RuntimeError, match="native_event_archive_database_conflict"):
        setup.configure(args)
    assert not calls and not site_path.exists()


@pytest.mark.parametrize("case,reason", [
    ("auto_uuid", "native_event_archive_database_conflict"),
    ("unmounted", "native_database_mount_mismatch"),
    ("no_parent", "native_database_directory_invalid"),
    ("shared_uuid", "native_event_archive_database_conflict"),
    ("shared_device", "native_event_archive_database_conflict"),
    ("unknown_uuid", "native_database_mount_mismatch"),
])
def test_archive_requires_independent_database_volume_before_prepare(setup_host, tmp_path, monkeypatch, case, reason):
    setup, args, calls, _, site_path = setup_host
    archive_uuid = "a2a54eda-9bee-45c3-a499-6e4d9a6eb995"
    db_uuid = "2a19ebb4-435b-48b6-93d0-f982daa2d789"
    args.event_archive_volume = ["external", archive_uuid, "/srv/sli-event-archive", "/"]
    machine = setup.host.Host()
    monkeypatch.setattr(setup, "external_archive_device", lambda machine, site: 2)
    machine.path = lambda name: tmp_path / "host" / name.lstrip("/")
    machine.prepare = lambda *a, **kw: pytest.fail("must refuse before database preparation")
    machine.check_setup_units = lambda *a, **kw: pytest.fail("must refuse before unit preparation")
    machine.backup_device = lambda path: 2 if case == "shared_device" else 1
    machine.database_filesystem = lambda path: {
        "target": "/", "uuid": None if case == "unknown_uuid" else archive_uuid.upper() if case == "shared_uuid" else db_uuid}
    if case == "auto_uuid":
        machine.mounted_database_uuid = lambda: archive_uuid.upper()
    elif case == "unmounted":
        args.uuid = db_uuid
        machine.path(setup.host.MOUNT).mkdir(parents=True)
    else:
        args.directory = "/mnt/data/sli-db"
        if case != "no_parent":
            machine.path(args.directory).parent.mkdir(parents=True)
    with pytest.raises(RuntimeError, match=reason):
        setup.configure(args)
    assert not site_path.exists()


@pytest.mark.parametrize("mounted", [False, True])
def test_external_archive_accepts_confirmed_independent_database_before_first_setup(setup_host, tmp_path, monkeypatch, mounted):
    setup, args, calls, _, site_path = setup_host
    db_uuid = "2a19ebb4-435b-48b6-93d0-f982daa2d789"
    choice = ["external", "a2a54eda-9bee-45c3-a499-6e4d9a6eb995", "/srv/sli-event-archive", "/"]
    args.event_archive_volume = choice
    args.uuid = db_uuid if mounted else None
    args.directory = None if mounted else "/mnt/data/sli-db"
    machine = setup.host.Host()
    machine.path = lambda name: tmp_path / "host" / name.lstrip("/")
    target = setup.host.MOUNT if mounted else "/mnt/data"
    machine.path(target).mkdir(parents=True)
    volumes = {machine.path(choice[2]): {"target": choice[2], "uuid": choice[1]},
               machine.path(target): {"target": target, "uuid": db_uuid}}
    machine.database_filesystem = volumes.__getitem__
    machine.backup_device = lambda path: 2 if path == machine.path(choice[2]) else 1
    machine.check_setup_units = lambda *a, **kw: None
    setup.configure(args)
    assert ch.parse_site(site_path.read_text())["event_archive_volume"] == choice
    assert ("prepare", args.uuid, args.directory or setup.host.DIRECTORY) in calls


def test_setup_errors_are_human_readable_and_do_not_echo_private_details(capsys, monkeypatch):
    from deploy.linux import native_diagnostics as diag
    logged = []
    monkeypatch.setattr(diag, 'log_code', logged.append)
    diag.failure(RuntimeError('native_database_space_insufficient'))
    assert logged == ['native_database_space_insufficient']
    assert '20 GiB' in capsys.readouterr().err
    diag.failure(RuntimeError('private password from a subprocess'))
    assert 'private password' not in capsys.readouterr().err
    assert logged[-1] == 'native_setup_failed'


@pytest.fixture
def setup_host(tmp_path, monkeypatch):
    from contextlib import nullcontext
    from types import SimpleNamespace

    from deploy.linux import native_setup as setup
    state = tmp_path / 'state'
    state.mkdir()
    site_path = tmp_path / 'site.toml'
    (state / 'pending-release.json').write_text(json.dumps({'release': 'beta'}))
    root = tmp_path / 'release'
    root.mkdir()
    calls = []
    monkeypatch.setattr(setup.platform, 'freedesktop_os_release', lambda: {'ID': 'debian', 'VERSION_ID': '13'})
    monkeypatch.setattr(setup.platform, 'machine', lambda: 'x86_64')
    monkeypatch.setattr(setup.install, 'STATE', state)
    monkeypatch.setattr(setup.install, 'SITE', site_path)
    def trusted(path):
        if path.name == 'clickhouse-package-mode':
            return b'docker'
        if path.name == 'tls_ca':
            return b'synthetic public CA'
        return path.read_bytes()
    monkeypatch.setattr(setup.install, 'trusted', trusted)
    monkeypatch.setattr(setup.ssl, 'PEM_cert_to_DER_cert', lambda text: b'synthetic DER certificate')
    monkeypatch.setattr(setup.install, 'inventory', lambda release: (root, {'python': '/accepted/python'}, 'digest'))
    monkeypatch.setattr(setup.install, 'environment', dict)
    monkeypatch.setattr(setup.install, 'CURRENT', root)
    monkeypatch.setattr(setup.install, 'trusted_path', lambda path: path)
    monkeypatch.setattr(setup.install, 'wait_api', lambda config: None)
    monkeypatch.setattr(runtime, 'configuration', lambda: {
        'health_url': 'https://127.0.0.1:443/api/health/ready'})
    monkeypatch.setattr(setup.host, 'administrative_lock', lambda *, wait=False: nullcontext())
    monkeypatch.setattr(setup.host, 'run', lambda _: '192.0.2.10')
    monkeypatch.setattr(setup.socket, 'gethostname', lambda: 'localhost')
    monkeypatch.setattr(setup.socket, 'getfqdn', lambda: 'localhost')
    monkeypatch.setattr(install, 'OFFLINE_CA_DIRECTORY', tmp_path / 'offline')
    def write(path, body, *args):
        if path.endswith('/tls-ca.crt'):
            return
        calls.append('write-site')
        site_path.write_text(body)
    def prepare(uuid, *, directory):
        calls.append(('prepare', uuid, directory))
        (state / 'host-prepared.json').write_text(json.dumps({'uuid': uuid, 'directory': directory}))
    check_setup_units = setup.host.Host(tmp_path / 'host').check_setup_units
    machine = SimpleNamespace(write=write, prepare=prepare, receipt=lambda: calls.append('receipt'),
                              select_database_directory=lambda **kwargs: '/var/lib/sli-db',
                              mounted_database_uuid=lambda: None,
                              check_setup_units=check_setup_units)
    monkeypatch.setattr(setup.host, 'Host', lambda: machine)
    monkeypatch.setattr(setup, 'check_port', lambda site, *, saved: calls.append('check-port'))
    monkeypatch.setattr('builtins.input', lambda prompt: pytest.fail('non-interactive mode must not prompt'))
    def command(argv, **kwargs):
        calls.append(argv)
        if argv[0] == '/usr/sbin/sli-native-install':
            (state / 'installed.json').write_text(json.dumps({'release': str(root)}))
            (state / 'package-install.json').write_text(json.dumps({'status': 'configured',
                'site_sha256': setup.install.site_digest(ch.parse_site(site_path.read_text()))}))
        return json.dumps('admin') if '--initial-admin' in argv else ''
    monkeypatch.setattr(setup, 'command', command)
    args = SimpleNamespace(server='192.0.2.10', bind=None, port=None, clickhouse_mode=None,
                           directory=None, uuid=None, backup_root=None, non_interactive=True)
    return setup, args, calls, state, site_path


def test_web_console_flags_configure_cockpit_and_can_be_repeated(setup_host, tmp_path, monkeypatch):
    from contextlib import nullcontext
    from types import SimpleNamespace

    setup, _, calls, _, _ = setup_host
    etc = tmp_path / 'cockpit'
    certs = etc / 'ws-certs.d'
    status = tmp_path / 'terminal.json'
    unit = tmp_path / 'cockpit.socket'
    source = tmp_path / 'synthetic-tls'
    source.mkdir()
    certs.mkdir(parents=True)
    (etc / 'disallowed-users').write_text('another-user')
    (source / 'tls_certificate').write_text('synthetic certificate')
    (source / 'tls_key').write_text('synthetic private key')
    monkeypatch.setattr(setup, 'COCKPIT_DIR', etc)
    monkeypatch.setattr(setup, 'COCKPIT_STATUS', status)
    monkeypatch.setattr(setup, 'COCKPIT_SOCKET', unit)
    monkeypatch.setattr(setup.install, 'SECRETS', source)
    monkeypatch.setattr(setup.os, 'geteuid', lambda: 0, raising=False)
    monkeypatch.setattr(setup, 'setup_lock', nullcontext)
    real_stat = Path.stat

    def stat_path(path, *args, **kwargs):
        if path == certs:
            return SimpleNamespace(st_uid=0, st_mode=0o40755)
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(Path, 'stat', stat_path)
    machine = setup.host.Host()
    original_write = machine.write

    def write(path, body, *args):
        if path == '/etc/systemd/system/cockpit.socket.d/50-sli.conf':
            return
        if Path(path).parent == etc:
            Path(path).write_bytes(body.encode())
        else:
            original_write(path, body, *args)

    monkeypatch.setattr(machine, 'write', write)
    original_command = setup.command
    apt = ['apt-get', 'install', '-y', '--no-install-recommends', 'cockpit-ws', 'cockpit-system', 'cockpit-bridge']
    enable = ['systemctl', 'enable', '--now', 'cockpit.socket']
    disable = ['systemctl', 'disable', '--now', 'cockpit.socket']

    def command(argv, **kwargs):
        if argv[0] == '/usr/bin/install':
            calls.append(argv)
            src, dest = map(Path, argv[-2:])
            if dest.exists() and dest.read_bytes() == src.read_bytes():
                return ''
            dest.write_bytes(src.read_bytes())
            return 'copied'
        if argv == apt:
            unit.touch()
        if argv == enable:
            assert 'root' in (etc / 'disallowed-users').read_text().splitlines()
            assert (certs / '99-sli.cert').is_file() and (certs / '99-sli.key').is_file()
            status.write_text((etc / 'sli-terminal.json').read_text())
        if argv == disable:
            status.unlink(missing_ok=True)
        return original_command(argv, **kwargs)

    monkeypatch.setattr(setup, 'command', command)
    assert setup.main(['--no-web-console']) == 0
    assert not calls
    assert setup.main(['--server', '192.0.2.10', '--web-console']) == 0
    assert calls.index(apt) < calls.index(enable)
    assert (etc / 'disallowed-users').read_text().splitlines() == ['another-user', 'root']
    assert json.loads(status.read_text()) == {'url': 'https://192.0.2.10:9090/system/terminal'}
    for src_name, target_name in [('tls_certificate', '99-sli.cert'), ('tls_key', '99-sli.key')]:
        assert ['/usr/bin/install', '-Cv', '-o', 'root', '-g', 'cockpit-ws', '-m', '0640',
                str(source / src_name), str(certs / target_name)] in calls
        assert (certs / target_name).read_bytes() == (source / src_name).read_bytes()

    calls.clear()
    assert setup.main(['--web-console']) == 0
    assert (etc / 'disallowed-users').read_text().splitlines() == ['another-user', 'root']
    assert ['systemctl', 'restart', 'cockpit.socket'] not in calls
    assert ['systemctl', 'try-restart', 'cockpit.service'] not in calls
    calls.clear()
    assert setup.main(['--no-web-console']) == 0
    assert setup.main(['--no-web-console']) == 0
    assert calls == [disable, ['systemctl', 'stop', 'cockpit.service']] * 2
    assert not status.exists()


@pytest.mark.parametrize('dns', ['local', 'loopback', 'unresolved'])
def test_setup_without_arguments_selects_address_and_never_prompts(setup_host, monkeypatch, capsys, dns):
    setup, args, calls, _, path = setup_host
    args.server, args.non_interactive = None, False
    monkeypatch.setattr(setup.socket, 'getfqdn', lambda: 'sli.example.test')
    monkeypatch.setattr(setup.host, 'run', lambda argv: '192.0.2.10\n')
    addresses = {'local': {'192.0.2.10'}, 'loopback': {'127.0.1.1'}, 'unresolved': set()}
    monkeypatch.setattr(setup, 'resolved_addresses', lambda *args: addresses[dns])

    setup.configure(args)

    site = ch.parse_site(path.read_text())
    address = 'sli.example.test' if dns == 'local' else '192.0.2.10'
    assert site['server_name'] == address and site['https_port'] == 443
    assert ('prepare', None, '/var/lib/sli-db') in calls
    output = capsys.readouterr().out
    assert f"Start-Process 'https://{address}/app'" in output
    assert ('using 192.0.2.10.' in output) == (dns != 'local')


def test_setup_uses_available_port_if_443_busy(setup_host, monkeypatch, capsys):
    setup, args, _, _, path = setup_host
    def check_port(site, *, saved=False):
        if site['https_port'] == 443:
            try:
                raise OSError(setup.errno.EADDRINUSE, 'synthetic occupied port')
            except OSError:
                raise setup.host.GuardError('native_setup_port_busy', 'HTTPS port 443', 'cannot bind', '') from None
        assert site['https_port'] == 0
        return 49152
    monkeypatch.setattr(setup, 'check_port', check_port)

    setup.configure(args)

    assert ch.parse_site(path.read_text())['https_port'] == 49152
    assert "Start-Process 'https://192.0.2.10:49152/app'" in capsys.readouterr().out


def test_unresolved_explicit_name_falls_back_and_can_be_retried(setup_host, monkeypatch):
    setup, args, calls, _, path = setup_host
    args.server = 'sli.example.test'
    monkeypatch.setattr(setup, 'resolved_addresses', lambda *args: set())
    monkeypatch.setattr(setup.host, 'run', lambda argv: '192.0.2.10\n')

    setup.configure(args)
    calls.clear()
    setup.configure(args)

    assert ch.parse_site(path.read_text())['server_name'] == '192.0.2.10'
    assert 'write-site' not in calls


@pytest.mark.parametrize('bind', [None, '192.0.2.10'])
def test_tls_provisioning_does_not_repeat_server_address_dns_lookup(setup_host, monkeypatch, bind):
    setup, args, calls, state, site = setup_host
    args.server, args.bind = 'sli.example.test', bind

    lookups = []

    def unresolved(*args, **kwargs):
        lookups.append(args[0])
        return [(2, 1, 6, '', ('192.0.2.10', 443))]

    monkeypatch.setattr(setup.socket, 'getaddrinfo', unresolved)
    setup.configure(args)
    assert ch.parse_site(site.read_text())['server_name'] == args.server
    assert lookups == ['sli.example.test']


def test_foreign_systemd_units_are_named_and_left_intact_before_retry(setup_host, tmp_path, capsys):
    setup, args, calls, state, site = setup_host
    root = tmp_path / 'host'
    for relative in ['etc/systemd/system/sli-postgresql.service', 'usr/lib/systemd/system/sli-postgresql.service',
                     'etc/systemd/system/sli-dotnet-api.service.d/local.conf',
                     'etc/systemd/system/sli-backup.timer.d/90-admin.conf']:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('synthetic private configuration')
    with pytest.raises(RuntimeError, match='native_existing_configuration_conflict') as caught:
        setup.configure(args)
    setup.diagnostics.failure(caught.value)
    message = capsys.readouterr().err
    assert '/etc/systemd/system/sli-postgresql.service' in message
    assert '/usr/lib/systemd/system/sli-postgresql.service' in message
    assert '/etc/systemd/system/sli-dotnet-api.service.d' in message
    assert '/etc/systemd/system/sli-backup.timer.d' in message
    assert 'sudo sh -c' in message and 'systemctl daemon-reload' in message
    assert 'synthetic private configuration' not in message
    assert not site.exists() and not (state / 'host-prepared.json').exists()
    assert calls == ['check-port']

    for directory in ['etc/systemd/system', 'usr/lib/systemd/system']:
        original = root / directory
        saved = original.with_name('saved-units')
        original.rename(saved)
        assert all(path.read_text() == 'synthetic private configuration'
                   for path in saved.rglob('*') if path.is_file())
    setup.configure(args)
    assert site.exists() and (state / 'installed.json').exists()


@pytest.mark.parametrize('foreign_override', [False, True])
def test_setup_retries_over_its_units_after_partial_configure(setup_host, tmp_path, monkeypatch, foreign_override):
    setup, args, calls, state, site = setup_host
    real_command = setup.command
    machine_root = tmp_path / 'host'
    # Model Debian's metadata for actual rendered files on the Windows runner.
    machine = setup.host.Host().check_setup_units.__self__
    monkeypatch.setattr(machine, 'backup_trusted', lambda path: None)
    original_stat = Path.stat

    def stat(path, *args, **kwargs):
        info = original_stat(path, *args, **kwargs)
        if path.is_relative_to(machine_root) and path.suffix in {'.service', '.target', '.timer', '.mount', '.slice', '.conf'}:
            fields = list(info)
            fields[0], fields[5] = (info.st_mode & ~0o777) | 0o644, 0
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(Path, 'stat', stat)
    args.backup_root = '/srv/sli-backup'

    def first_attempt(argv, **kwargs):
        if argv[0] != '/usr/sbin/sli-native-install':
            return real_command(argv, **kwargs)
        for base, files in [('etc/systemd/system', setup.host.units()), ('usr/lib/systemd/system', runtime.units({}))]:
            folder = machine_root / base
            folder.mkdir(parents=True)
            for name, body in files.items():
                (folder / name).write_bytes(body.encode())
        drop_in = machine_root / 'etc/systemd/system/sli-postgresql.service.d'
        drop_in.mkdir()
        (drop_in / setup.host.BACKUP_DROP_IN).write_bytes(setup.host.BACKUP_DROP_IN_BODY.encode())
        if foreign_override:
            (drop_in / 'local.conf').write_text('[Service]\n')
        (state / 'package-install.json').write_text(json.dumps({
            'schema_version': 1, 'release': 'beta', 'status': 'failed', 'first_start_pending': True,
            'site_sha256': setup.install.site_digest(ch.parse_site(site.read_text()))}))
        raise RuntimeError('synthetic_configure_failure')

    monkeypatch.setattr(setup, 'command', first_attempt)
    with pytest.raises(RuntimeError, match='synthetic_configure_failure'):
        setup.configure(args)
    monkeypatch.setattr(setup, 'command', real_command)
    if foreign_override:
        with pytest.raises(RuntimeError, match='native_existing_configuration_conflict') as caught:
            setup.configure(args)
        assert caught.value.conflict_paths == ('/etc/systemd/system/sli-postgresql.service.d',)
    else:
        setup.configure(args)
        assert (state / 'installed.json').exists()
    assert len([call for call in calls if call == 'write-site']) == 1


@pytest.mark.parametrize('mounted', [True, False])
def test_low_database_space_reports_free_space_and_volume_options(tmp_path, monkeypatch, capsys, mounted):
    from deploy.linux import native_setup as setup

    gib = 1024**3
    machine = setup.host.Host(tmp_path)
    (tmp_path / 'var/lib').mkdir(parents=True)
    monkeypatch.setattr(machine, 'backup_trusted', lambda path: None)
    monkeypatch.setattr(machine, 'backup_free', lambda path: 12 * gib)
    ext4 = '11111111-2222-3333-4444-555555555555'
    unmounted = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'

    def run(argv):
        if argv[0] == 'findmnt':
            return json.dumps({'filesystems': [{'fstype': 'ext4', 'options': 'rw'}]})
        assert argv[0] == 'lsblk'
        devices = [
            {'name': '/dev/sdb1', 'ro': False, 'fstype': 'ext4', 'uuid': ext4,
             'mountpoints': ['/mnt/big'], 'fsavail': 280 * gib},
            {'name': '/dev/sdc1', 'ro': False, 'fstype': 'ext4', 'uuid': unmounted,
             'mountpoints': [None], 'size': 256 * gib},
            {'name': '/dev/sdd1', 'ro': False, 'fstype': 'xfs', 'mountpoints': ['/mnt/extra'], 'fsavail': 240 * gib},
            {'name': '/dev/sde1', 'ro': True, 'fstype': 'xfs', 'mountpoints': ['/mnt/readonly'], 'fsavail': 1024 * gib},
        ] if mounted else [{'name': '/dev/sdb', 'ro': False, 'type': 'disk', 'size': 280 * gib}]
        return json.dumps({'blockdevices': devices})

    monkeypatch.setattr(setup.host, 'run', run)
    with pytest.raises(RuntimeError, match='native_database_space_insufficient') as caught:
        machine.validate_database_directory('/var/lib/sli-db')
    setup.diagnostics.failure(caught.value)
    message = capsys.readouterr().err
    assert '/var/lib/sli-db: 12.0 GiB free (20 GiB required)' in message
    if mounted:
        assert '/mnt/big (280.0 GiB free)' in message and f'--uuid {ext4}' in message
        assert '/dev/sdc1 (256.0 GiB capacity, unmounted)' in message and f'--uuid {unmounted}' in message
        assert '--directory /mnt/extra' in message
    else:
        assert '/dev/sdb (280.0 GiB capacity, no detected filesystem)' in message
        assert 'verify it is unused' in message
    assert '/mnt/readonly' not in message and not (tmp_path / 'var/lib/sli-db').exists()


def test_setup_fresh_then_repeat_preserves_site_and_never_reprovisions(setup_host, capsys):
    setup, args, calls, _, path = setup_host
    setup.configure(args)
    original = path.read_bytes()
    site = ch.parse_site(path.read_text())
    assert site['https_port'] == 443 and site['agents'] is True and site['owner_setup'] is True
    provision = next(call for call in calls if isinstance(call, list) and 'deploy.linux.sli_secrets' in call)
    assert provision.count('--tls-name') == 4  # Server IP plus health loopbacks.
    assert '--agents' in provision and '--offline-root-dir' in provision
    output = capsys.readouterr().out
    assert 'https://192.0.2.10/app' in output
    assert 'Логин admin, пароль admin — смените при первом входе.' in output
    calls.clear()
    setup.configure(args)
    assert path.read_bytes() == original
    assert 'Login admin, password admin — change it at first sign-in.' in capsys.readouterr().out
    assert 'write-site' not in calls and not any(isinstance(call, tuple) for call in calls)
    assert not any('ensure' in call for call in calls if isinstance(call, list))


def test_setup_existing_passes_new_alias_to_legacy_staging(setup_host, monkeypatch):
    from contextlib import nullcontext

    setup, args, calls, _, path = setup_host
    setup.configure(args)
    def receipt_lock(*, wait=False):
        if not wait:
            raise setup.host.HostError('native_host_busy')
        return nullcontext()

    monkeypatch.setattr(setup.host, 'administrative_lock', receipt_lock)
    saved = path.read_bytes()
    args.name = ['sli']
    calls.clear()
    setup.configure(args)
    assert path.read_bytes() == saved
    refresh = next(call for call in calls if isinstance(call, list) and 'refresh_live_tls' in ' '.join(call))
    assert refresh[-1] == 'sli'
    assert not any('ensure' in call for call in calls if isinstance(call, list))


def test_health_schedule_checks_tls_once_daily_and_defers_during_upgrade(tmp_path, monkeypatch):
    from contextlib import contextmanager, nullcontext
    from types import SimpleNamespace

    from deploy.linux import native_backup, native_host, native_upgrade

    monkeypatch.setattr(install, 'STATE', tmp_path)
    monkeypatch.setattr(install, 'OFFLINE_CA_DIRECTORY', tmp_path)
    monkeypatch.setattr(install, 'SECRETS', tmp_path / 'unused-secrets')
    monkeypatch.setattr(runtime, 'RUN', tmp_path)
    monkeypatch.setattr(install, 'trusted', lambda path: path.read_bytes())
    monkeypatch.setattr(install, 'trusted_path', lambda path: path)
    now = 1_800_000_000
    monkeypatch.setattr(install, 'time', SimpleNamespace(time=lambda: now))

    def atomic(path, body):
        path.write_text(json.dumps(body))
        os.utime(path, (now, now))

    monkeypatch.setattr(install, 'atomic', atomic)
    monkeypatch.setattr(runtime, 'no_transaction', lambda: None)
    monkeypatch.setattr(native_backup, 'ROOT', tmp_path)
    monkeypatch.setattr(native_host, 'administrative_lock', lambda *, wait: nullcontext())
    (tmp_path / 'package-install.json').write_text('{"status":"configured"}')
    busy = True

    @contextmanager
    def operation_lock(_, *, wait):
        assert not wait
        if busy:
            raise RuntimeError('native_upgrade_operation_busy')
        yield

    monkeypatch.setattr(native_upgrade, 'operation_lock', operation_lock)
    checks = []
    monkeypatch.setattr(install, 'refresh_tls', lambda **options: checks.append(options['activate']) or 'current')
    assert install.refresh_live_tls(scheduled=True) == 'deferred'
    busy = False
    assert install.refresh_live_tls(scheduled=True) == 'current'
    assert install.refresh_live_tls(scheduled=True) == 'current'
    assert checks == [install.restart_api]
    now += 86401
    assert install.refresh_live_tls(scheduled=True) == 'current'
    assert checks == [install.restart_api, install.restart_api]


def test_health_checks_next_ca_with_fresh_daily_stamp(tmp_path, monkeypatch):
    from contextlib import nullcontext

    import psycopg
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    from deploy.linux import native_host, sli_secrets

    secrets, offline = tmp_path / 'secrets', tmp_path / 'offline'
    if os.name == 'nt':
        monkeypatch.setattr(sli_secrets, '_windows_acl', lambda *args, **kwargs: None)
    else:
        monkeypatch.setattr(sli_secrets.os, 'geteuid', lambda: 0)
        monkeypatch.setattr(sli_secrets.os, 'chown', lambda *args: None)
        monkeypatch.setattr(sli_secrets, '_check_owner', lambda *args: None)
    monkeypatch.setattr(install, 'SECRETS', secrets)
    monkeypatch.setattr(install, 'OFFLINE_CA_DIRECTORY', offline)
    monkeypatch.setattr(install, 'STATE', tmp_path)
    monkeypatch.setattr(runtime, 'RUN', tmp_path)
    monkeypatch.setattr(install, 'trusted_path', lambda path: path)
    monkeypatch.setattr(install, 'certificate_lock', lambda *, wait: nullcontext())
    monkeypatch.setattr(runtime, 'no_transaction', lambda: None)
    monkeypatch.setattr(native_host, 'credential', lambda name: 'fixture-runtime-password')
    (tmp_path / 'package-install.json').write_text('{"status":"configured"}')
    (tmp_path / 'tls-checked.json').touch()
    tls_names = ['tls_ca', 'tls_certificate', 'tls_key']
    sli_secrets.ensure(secrets, names=tls_names, tls_names=['192.0.2.10'])
    old_ca = (secrets / 'tls_ca').read_bytes()
    sli_secrets.stage_tls_rollover(secrets, ['sli', '192.0.2.10'], offline_root_dir=offline)
    next_ca = (secrets / 'tls_ca_next').read_bytes()
    ca_sha = x509.load_pem_x509_certificate(next_ca).fingerprint(hashes.SHA256()).hex()
    public_ca = tmp_path / 'tls-ca.crt'
    public_ca.write_bytes(old_ca)
    monkeypatch.setattr(install, 'PUBLIC_TLS_CA', public_ca)
    actions = []
    monkeypatch.setattr(install, 'command', actions.append)
    monkeypatch.setattr(install, 'restart_api', lambda: actions.append('restart'))

    class Connection:
        result = None

        def execute(self, query, bindings):
            assert query == 'select public.server_trust_rollover_ready582(%s)'
            assert bindings == (ca_sha,)
            if self.result is None:
                raise psycopg.errors.UndefinedFunction('fixture function is absent')
            return self

        def fetchone(self):
            return (self.result,)

    connection = Connection()
    monkeypatch.setattr(psycopg, 'connect', lambda **kwargs: nullcontext(connection))
    for result in (None, False):
        connection.result = result
        assert install.refresh_live_tls(scheduled=True) == 'staged'
        assert (secrets / 'tls_ca').read_bytes() == old_ca
        assert public_ca.read_bytes() == old_ca and actions == []
    connection.result = True
    assert install.refresh_live_tls(scheduled=True) == 'switched'
    assert public_ca.read_bytes() == (secrets / 'tls_ca').read_bytes() == next_ca
    assert not (secrets / 'tls_ca_next').exists()
    assert actions == [['systemctl', 'daemon-reload'], 'restart']


@pytest.mark.parametrize('lock_name', ['host.lock', '.backup.lock'])
def test_live_tls_waits_for_sli_process(tmp_path, monkeypatch, capsys, lock_name):
    import subprocess
    import sys

    from deploy.linux import native_backup, native_host

    pytest.importorskip('fcntl')
    monkeypatch.setattr(native_backup, 'ROOT', tmp_path)
    monkeypatch.setattr(native_host, 'ADMINISTRATIVE_LOCK', tmp_path / 'host.lock')
    monkeypatch.setattr(native_host, 'ROOT_UID', os.getuid())
    monkeypatch.setattr(install, 'STATE', tmp_path)
    monkeypatch.setattr(install, 'SECRETS', tmp_path / 'unused')
    monkeypatch.setattr(install, 'OFFLINE_CA_DIRECTORY', tmp_path)
    monkeypatch.setattr(install, 'trusted', Path.read_bytes)
    monkeypatch.setattr(install, 'trusted_path', lambda path: path)
    monkeypatch.setattr(runtime, 'RUN', tmp_path)
    monkeypatch.setattr(runtime, 'no_transaction', lambda: None)
    (tmp_path / 'package-install.json').write_text('{"status":"configured"}')
    holder = """
import fcntl, os, sys, time
fd = os.open(sys.argv[1], os.O_CREAT | os.O_RDWR, 0o600)
fcntl.flock(fd, fcntl.LOCK_EX)
print('locked', flush=True)
time.sleep(2)
"""
    with subprocess.Popen([sys.executable, '-c', holder, str(tmp_path / lock_name)],
                          stdout=subprocess.PIPE, text=True) as child:
        assert child.stdout.readline().strip() == 'locked'
        monkeypatch.setattr(native_host, 'sli_lock_owner', lambda pid: pid == child.pid)
        monkeypatch.setattr(install, 'refresh_tls', lambda **kwargs: 'current')
        assert install.refresh_live_tls(scheduled=True) == 'deferred'
        assert install.refresh_live_tls() == 'current'
        assert f'Waiting for SLI administrative operation (PID {child.pid})' in capsys.readouterr().out
    assert child.returncode == 0


@pytest.mark.parametrize(('reason', 'code', 'message'), [
    ('tls: invalid_certificate_bundle', 'native_tls_invalid_certificate_bundle', 'certificate bundle is invalid'),
    ('tls_ca_key_missing', 'native_tls_ca_key_missing', 'signing key is missing'),
    ('native_host_busy', 'native_host_busy', 'administrative command'),
    ('native_upgrade_operation_busy', 'native_upgrade_operation_busy', 'backup lock'),
    ('native_tls_rollover_in_progress', 'native_tls_rollover_in_progress', 'native_tls_rollover_in_progress'),
])
def test_live_tls_setup_reports_reason(reason, code, message, monkeypatch, capsys):
    import sys

    from deploy.linux import native_setup as setup

    child = """
import sys
from contextlib import nullcontext
from deploy.linux import native_host, native_install, native_runtime, sli_secrets
def refresh(**kwargs):
    print(native_host.administrative_wait_message(123), flush=True)
    print('private child details', file=sys.stderr)
    if sys.argv[1].endswith('_busy'):
        raise RuntimeError(sys.argv[1])
    raise sli_secrets.SecretError(sys.argv[1])
native_runtime.no_transaction = lambda: None
native_install.OFFLINE_CA_DIRECTORY = native_install.Path('unused-test-directory')
native_install.certificate_lock = lambda *, wait: nullcontext()
native_install.refresh_tls = refresh
native_install.refresh_live_tls_command([])
"""
    logged = []
    monkeypatch.setattr(setup.diagnostics, 'log_code', logged.append)
    with pytest.raises(RuntimeError, match=f'^{code}$') as failure:
        setup.command([sys.executable, '-c', child, reason], code='native_setup_tls_refresh_failed')
    setup.diagnostics.failure(failure.value)
    output = capsys.readouterr()
    assert logged == [code]
    assert output.out.strip() == setup.host.administrative_wait_message(123)
    assert message in output.err
    assert 'private child details' not in output.err


def test_live_tls_renews_without_backup_storage(tmp_path, monkeypatch):
    from contextlib import contextmanager

    from deploy.linux import native_backup, native_host

    backup_root = tmp_path / 'backup' / 'native'
    monkeypatch.setattr(native_backup, 'ROOT', backup_root)
    monkeypatch.setattr(runtime, 'no_transaction', lambda: None)
    locked = False

    @contextmanager
    def administrative_lock(*, wait=False):
        nonlocal locked
        if not wait:
            raise native_host.HostError('native_host_busy')
        locked = True
        try:
            yield
        finally:
            locked = False

    def refresh(**options):
        assert locked
        assert options == {'aliases': ['sli.example.test'], 'activate': install.restart_api}
        return 'renewed'

    monkeypatch.setattr(native_host, 'administrative_lock', administrative_lock)
    monkeypatch.setattr(install, 'refresh_tls', refresh)
    assert install.refresh_live_tls(aliases=['sli.example.test']) == 'renewed'
    assert not backup_root.parent.exists()


def test_repeat_setup_waits_for_health_before_returning(setup_host, monkeypatch):
    setup, args, calls, _, _ = setup_host
    setup.configure(args)
    calls.clear()
    def wait_api(config):
        assert config['health_url'] == 'https://127.0.0.1:443/api/health/ready'
        raise RuntimeError('native_install_api_unready')
    monkeypatch.setattr(setup.install, 'wait_api', wait_api)
    with pytest.raises(RuntimeError, match='native_setup_health_failed'):
        setup.configure(args)
    assert ['systemctl', 'start', 'sli.target'] in calls


def test_setup_health_polls_refusal_and_http503_until_ready(tmp_path, monkeypatch):
    from contextlib import nullcontext
    from types import SimpleNamespace
    from urllib.error import HTTPError, URLError

    from deploy.linux import native_setup as setup
    address = 'https://127.0.0.1:8443/api/health/ready'
    results = iter([URLError(ConnectionRefusedError()), HTTPError(address, 503, 'private', None, None),
                    SimpleNamespace(status=200)])
    context = object()
    def create_context(*, cafile):
        assert cafile == str(tmp_path / 'tls_ca')
        return context
    def urlopen(url, **kwargs):
        assert url == address and kwargs == {'context': context, 'timeout': 3}
        result = next(results)
        if isinstance(result, Exception):
            raise result
        return nullcontext(result)
    monkeypatch.setattr(install, 'SECRETS', tmp_path)
    monkeypatch.setattr(setup.ssl, 'create_default_context', create_context)
    monkeypatch.setattr('urllib.request.urlopen', urlopen)
    monkeypatch.setattr(install.time, 'monotonic', lambda: 0)
    sleeps = []
    monkeypatch.setattr(install.time, 'sleep', sleeps.append)
    setup.wait_api({'health_url': address})
    assert list(results) == []
    assert sleeps == [30, 30]


def test_setup_health_deadline_has_fixed_error(monkeypatch):
    from urllib.error import URLError

    from deploy.linux import native_setup as setup, operation_wait

    clock = [0]
    probes = []
    monkeypatch.setattr(setup.ssl, 'create_default_context', lambda **kwargs: object())
    monkeypatch.setattr(operation_wait, 'readiness_history', lambda: None)
    monkeypatch.setattr(operation_wait, 'stall_seconds', lambda *, default: 60)
    monkeypatch.setattr(install.time, 'monotonic', lambda: clock[0])

    def urlopen(*args, **kwargs):
        probes.append(clock[0])
        raise URLError(ConnectionRefusedError('private'))

    monkeypatch.setattr('urllib.request.urlopen', urlopen)
    monkeypatch.setattr(install.time, 'sleep', lambda seconds: clock.__setitem__(0, clock[0] + seconds))
    with pytest.raises(RuntimeError, match='^native_setup_health_failed:RuntimeError$'):
        setup.wait_api({'health_url': 'https://127.0.0.1:8443/api/health/ready'})
    assert probes == [0, 30]


@pytest.mark.parametrize('error,reason', [
    (OSError('private password'), 'OSError'),
    (runtime.RuntimeErrorCode('private password'), 'RuntimeErrorCode'),
    (type('private\npassword', (Exception,), {})('private token'), 'Exception'),
])
def test_setup_health_reports_only_safe_reason_class(monkeypatch, capsys, error, reason):
    from deploy.linux import native_diagnostics as diag
    from deploy.linux import native_setup as setup

    def wait_api(config):
        raise error
    monkeypatch.setattr(install, 'wait_api', wait_api)
    logged = []
    monkeypatch.setattr(diag, 'log_code', logged.append)
    with pytest.raises(RuntimeError) as caught:
        setup.wait_api({'health_url': 'https://127.0.0.1:443/api/health/ready'})
    expected = 'native_setup_health_failed:' + reason
    assert str(caught.value) == expected
    assert caught.value.__suppress_context__
    diag.failure(caught.value)
    assert logged == [expected]
    assert capsys.readouterr().err.strip() == diag.MESSAGES['native_setup_health_failed']


def test_setup_health_passes_untrusted_tls_code_to_user(monkeypatch, capsys):
    from deploy.linux import native_diagnostics as diag
    from deploy.linux import native_setup as setup

    def wait_api(config):
        raise RuntimeError('native_api_tls_untrusted')
    monkeypatch.setattr(install, 'wait_api', wait_api)
    monkeypatch.setattr(diag, 'log_code', lambda code: None)
    with pytest.raises(RuntimeError, match='^native_api_tls_untrusted$') as caught:
        setup.wait_api({'health_url': 'https://127.0.0.1:443/api/health/ready'})
    diag.failure(caught.value)
    assert capsys.readouterr().err.strip() == diag.MESSAGES['native_api_tls_untrusted']


@pytest.mark.parametrize('option,value', [('port', 9443), ('bind', '192.0.2.11')])
def test_setup_changed_address_or_port_fails_before_any_mutation(setup_host, option, value):
    setup, args, calls, _, path = setup_host
    setup.configure(args)
    before = path.read_bytes()
    calls.clear()
    setattr(args, option, value)
    with pytest.raises(RuntimeError, match='native_setup_configuration_conflict'):
        setup.configure(args)
    assert not calls and path.read_bytes() == before


def test_setup_dns_generates_tls_for_server_name_and_local_ip(setup_host, monkeypatch):
    setup, args, calls, _, _ = setup_host
    args.server, args.bind = 'sli.example.test', '192.0.2.10'
    monkeypatch.setattr(setup, 'resolved_addresses', lambda *args: {'192.0.2.10'})
    setup.configure(args)
    provision = next(call for call in calls if isinstance(call, list) and 'deploy.linux.sli_secrets' in call)
    names = [provision[i + 1] for i, arg in enumerate(provision) if arg == '--tls-name']
    assert set(names) == {'sli.example.test', '192.0.2.10', 'localhost', '127.0.0.1', '::1'}


def test_setup_does_not_select_clickhouse_for_new_install(setup_host):
    setup, args, calls, _, path = setup_host
    setup.configure(args)
    assert 'clickhouse_mode' not in path.read_text()


def test_setup_uuid_option_reaches_host_without_directory_preparation(setup_host):
    setup, args, calls, _, _ = setup_host
    args.uuid = '11111111-2222-3333-4444-555555555555'
    setup.configure(args)
    assert ('prepare', '11111111-2222-3333-4444-555555555555', '/var/lib/sli-db') in calls


def test_setup_refuses_interrupted_install_before_provisioning(setup_host):
    setup, args, calls, state, _ = setup_host
    (state / 'package-install.json').write_text(json.dumps({'status': 'failed'}))
    with pytest.raises(RuntimeError, match='native_install_interrupted_requires_recovery'):
        setup.configure(args)
    assert not calls


@pytest.mark.parametrize('status', ['failed', 'configuring'])
def test_setup_resumes_first_start_without_reprovisioning(setup_host, status):
    setup, args, calls, state, site_path = setup_host
    setup.configure(args)
    original = site_path.read_bytes()
    receipt_path = state / 'package-install.json'
    receipt = json.loads(receipt_path.read_text())
    receipt['status'] = status
    receipt_path.write_text(json.dumps(receipt))
    calls.clear()
    setup.configure(args)
    assert json.loads(receipt_path.read_text())['status'] == 'configured'
    assert site_path.read_bytes() == original
    assert not any(isinstance(call, tuple) or call == 'write-site' for call in calls)
    assert not any('ensure' in call for call in calls if isinstance(call, list))


@pytest.fixture
def first_start_install(tmp_path, monkeypatch):
    """Run the real coordinator; emulate only host/daemon and atomic I/O boundaries."""
    from contextlib import nullcontext
    from types import SimpleNamespace

    from deploy.linux import native_backup, native_host
    state, root = tmp_path / 'state', tmp_path / 'release'
    state.mkdir()
    root.mkdir()
    monkeypatch.setattr(install, 'STATE', state)
    monkeypatch.setattr(install, 'CURRENT', SimpleNamespace(
        exists=lambda: False, is_symlink=lambda: False, resolve=lambda **kwargs: root))
    monkeypatch.setattr(install, 'select', lambda path: None)
    monkeypatch.setattr(install, 'atomic', lambda path, value: path.write_text(json.dumps(value)))
    monkeypatch.setattr(install, 'trusted', lambda path: path.read_bytes())
    manifest = {'python': '/accepted/python', 'clickhouse_version': ch.endpoint('history', 'native').version}
    monkeypatch.setattr(install, 'inventory', lambda release: (root, manifest, 'digest'))
    monkeypatch.setattr(install.platform, 'freedesktop_os_release', lambda: {'ID': 'debian', 'VERSION_ID': '13'})
    monkeypatch.setattr(install.platform, 'machine', lambda: 'x86_64')
    monkeypatch.setattr(install, 'site_configuration', lambda: {'owner_setup': True, 'domain_fqdn': 'sli.invalid',
                                                               'bind': '192.0.2.10'})
    monkeypatch.setattr(ch, 'configured_mode', lambda: 'native')
    monkeypatch.setattr(native_host, 'MOUNT', str(tmp_path / 'db'))
    monkeypatch.setattr(native_host, 'administrative_lock', nullcontext)
    monkeypatch.setattr(native_host, 'validate_identity', lambda: None)
    calls = []
    pgdata = Path(native_host.MOUNT) / 'pgdata'

    def configure_host():
        calls.append('host-configure')
        pgdata.mkdir(parents=True, exist_ok=False)
        (pgdata / 'PG_VERSION').write_bytes(b'18\n')

    control = {'fail': True, 'bootstrap_fails': False, 'owner': 'unclaimed', 'postgres_id': '123456789'}
    machine = SimpleNamespace(receipt=lambda: None, configure=configure_host,
                              postgres_system_identifier=lambda: control['postgres_id'])
    monkeypatch.setattr(native_host, 'Host', lambda: machine)
    monkeypatch.setattr(runtime, 'no_transaction', lambda: None)
    monkeypatch.setattr(runtime, 'wait_databases', lambda: None)
    monkeypatch.setattr(runtime, 'configure', lambda config: calls.append('runtime-configure'))
    monkeypatch.setattr(runtime, 'stop_writers', lambda: calls.append('stop-writers'))
    monkeypatch.setattr(runtime, 'configuration', dict)
    monkeypatch.setattr(runtime, 'selected', lambda config: [])
    monkeypatch.setattr(install, 'wait_api', lambda config: calls.append('api-ready'))
    monkeypatch.setattr(install, 'wait_health', lambda: calls.append('healthy'))
    monkeypatch.setattr(install, 'preserve_recovery', lambda *args: calls.append('recovery-saved'))
    monkeypatch.setattr(native_backup, 'configure', lambda: calls.append('backup-configured'))
    def command(argv, **kwargs):
        calls.append(argv)
        if argv == ['systemctl', 'start', 'sli-bootstrap-pg.service'] and control['bootstrap_fails']:
            raise RuntimeError('synthetic_bootstrap_failure')
        if argv == ['systemctl', 'start', 'sli-ready.service'] and control['fail']:
            raise RuntimeError('synthetic_first_start_failure')
        if '--initial-admin' in argv and 'check' in argv and control['owner'] != 'unclaimed':
            raise RuntimeError('native_install_command_failed')
    monkeypatch.setattr(install, 'command', command)
    return state, calls, control


@pytest.mark.parametrize('database_exists', [False, True])
def test_retry_after_early_configure_failure_preserves_existing_postgres(first_start_install, monkeypatch, database_exists):
    from deploy.linux import native_host

    state, _, control = first_start_install
    machine = native_host.Host()
    configure = machine.configure
    monkeypatch.setattr(native_host, 'Host', lambda: machine)

    def fail():
        raise RuntimeError('synthetic_host_configure_failure')

    machine.configure = fail
    with pytest.raises(RuntimeError, match='synthetic_host_configure_failure'):
        install.configure('beta')
    machine.configure = configure
    control['fail'] = False
    if database_exists:
        data = Path(native_host.MOUNT) / 'pgdata/PG_VERSION'
        data.parent.mkdir(parents=True)
        data.write_bytes(b'18\n')
        with pytest.raises(RuntimeError, match='native_install_interrupted_requires_recovery'):
            install.configure('beta')
        assert data.read_bytes() == b'18\n'
    else:
        install.configure('beta')
        assert json.loads((state / 'package-install.json').read_text())['status'] == 'configured'


@pytest.mark.parametrize('replaced_cluster', [False, True])
def test_retry_after_bootstrap_failure_verifies_and_reuses_prepared_cluster(first_start_install, replaced_cluster):
    from deploy.linux import native_host

    state, calls, control = first_start_install
    control.update(fail=False, bootstrap_fails=True)
    with pytest.raises(RuntimeError, match='synthetic_bootstrap_failure'):
        install.configure('beta')
    assert not (state / 'installed.json').exists()
    data = Path(native_host.MOUNT) / 'pgdata/PG_VERSION'
    assert data.read_bytes() == b'18\n'
    control['bootstrap_fails'] = False
    calls.clear()
    if replaced_cluster:
        control['postgres_id'] = '987654321'
        with pytest.raises(RuntimeError, match='native_install_interrupted_requires_recovery'):
            install.configure('beta')
        assert not calls
    else:
        install.configure('beta')
        assert json.loads((state / 'package-install.json').read_text())['status'] == 'configured'
        assert 'host-configure' not in calls
        bootstrap = calls.index(['systemctl', 'start', 'sli-bootstrap-pg.service'])
        migration = next(i for i, call in enumerate(calls) if isinstance(call, list) and 'migrate' in call)
        assert bootstrap < migration
    assert data.read_bytes() == b'18\n'


@pytest.mark.parametrize('legacy', [False, True])
def test_install_resumes_failed_first_start_without_reset(first_start_install, legacy):
    state, calls, control = first_start_install
    with pytest.raises(RuntimeError, match='synthetic_first_start_failure'):
        install.configure('beta')
    registry = (state / 'installed.json').read_bytes()
    path = state / 'package-install.json'
    receipt = json.loads(path.read_text())
    assert receipt['status'] == 'failed'
    if legacy:
        receipt.pop('first_start_pending', None)
        path.write_text(json.dumps(receipt))
    control['fail'] = False
    calls.clear()
    install.configure('beta')
    assert json.loads(path.read_text())['status'] == 'configured'
    assert (state / 'installed.json').read_bytes() == registry
    assert not {'host-configure', 'runtime-configure', 'warm-schema'} & {c for c in calls if isinstance(c, str)}
    assert not any('migrate' in c or 'ensure' in c for c in calls if isinstance(c, list))
    assert calls.index('healthy') < calls.index('recovery-saved') < calls.index(['systemctl', 'enable', 'sli.target'])


def test_reinstall_stages_certificate_under_existing_operation_lock(first_start_install, monkeypatch, capsys):
    from contextlib import contextmanager

    from deploy.linux import native_host

    state, calls, control = first_start_install
    control['fail'] = False
    install.configure('beta')
    calls.clear()
    host_locked = False

    @contextmanager
    def administrative_lock():
        nonlocal host_locked
        assert not host_locked
        host_locked = True
        try:
            yield
        finally:
            host_locked = False

    def stage():
        assert host_locked
        calls.append('stage-tls')
        return 'staged'

    monkeypatch.setattr(native_host, 'administrative_lock', administrative_lock)
    monkeypatch.setattr(install, 'backup_schedule', lambda: 'disabled')
    monkeypatch.setattr(install, 'certificate_operation_lock', lambda: pytest.fail('operation lock already held'))
    monkeypatch.setattr(install, 'refresh_tls', stage)

    install.configure('beta', operation_locked=True)

    assert calls.index('stop-writers') < calls.index('stage-tls') < calls.index('api-ready')
    assert json.loads((state / 'package-install.json').read_text())['status'] == 'configured'
    assert install.TLS_ROLLOVER_NOTICE in capsys.readouterr().out


def test_install_refuses_resume_after_owner_activation(first_start_install):
    state, calls, control = first_start_install
    with pytest.raises(RuntimeError, match='synthetic_first_start_failure'):
        install.configure('beta')
    before = (state / 'package-install.json').read_bytes()
    control.update(fail=False, owner='activated')
    calls.clear()
    with pytest.raises(RuntimeError, match='native_install_interrupted_requires_recovery'):
        install.configure('beta')
    assert (state / 'package-install.json').read_bytes() == before
    assert ['systemctl', 'start', 'sli-ready.service'] not in calls


@pytest.mark.parametrize('key,value', [('first_start_pending', False), ('site_sha256', 'different'),
                                       ('release', 'other'), ('status', 'unknown')])
def test_install_refuses_resume_with_changed_or_accepted_receipt(first_start_install, key, value):
    state, calls, control = first_start_install
    with pytest.raises(RuntimeError, match='synthetic_first_start_failure'):
        install.configure('beta')
    path = state / 'package-install.json'
    receipt = json.loads(path.read_text())
    receipt[key] = value
    path.write_text(json.dumps(receipt))
    before = path.read_bytes()
    calls.clear()
    control['fail'] = False
    with pytest.raises(RuntimeError, match='native_'):
        install.configure('beta')
    assert path.read_bytes() == before and not calls


def test_uninstall_delegates_to_stop_only_removal_that_never_erases_data(monkeypatch):
    calls = []
    monkeypatch.setattr(install, 'command', lambda argv, **kwargs: calls.append(argv))
    install.remove()
    assert calls == [['/usr/sbin/sli-remove', '--stop-services']]


def test_package_cli_requires_no_clickhouse_image(tmp_path, monkeypatch):
    from deploy.linux import native_package as package
    captured = []
    monkeypatch.setattr(package, 'build', lambda *args, **kwargs: captured.append(kwargs))
    assert package.main(['--source', str(tmp_path), '--output', str(tmp_path), '--release', 'beta',
                         '--version', '1.0-1~deb13', '--runtime-version', '1.0-1~deb13']) == 0
    assert 'clickhouse_mode' not in captured[0] and 'image_archive' not in captured[0]


@pytest.mark.parametrize('root', [True, False])
def test_reset_admin_password_requires_root_and_does_not_configure(setup_host, monkeypatch, capsys, root):
    from contextlib import nullcontext

    setup, _, calls, _, _ = setup_host
    monkeypatch.setattr(setup.os, 'geteuid', lambda: 0 if root else 1000, raising=False)
    monkeypatch.setattr(setup, 'setup_lock', nullcontext)
    status = setup.main(['--reset-admin-password'])
    output = capsys.readouterr()
    if root:
        assert status == 0
        (command,) = calls
        assert command[-3:-1] == ['--initial-admin', 'reset']
        assert 'Login admin, password admin — change it at first sign-in.' in output.out
    else:
        assert status == 1
        assert not calls
        assert not output.out


def test_staged_package_needs_one_setup_command_and_preserves_owner_password(setup_host, monkeypatch, capsys):
    from contextlib import nullcontext

    setup, _, calls, state, site = setup_host
    monkeypatch.setattr(setup.os, 'geteuid', lambda: 0, raising=False)
    monkeypatch.setattr(setup, 'setup_lock', nullcontext)
    monkeypatch.setattr(install, 'atomic', lambda path, value: path.write_text(json.dumps(value)))
    monkeypatch.setattr(setup.socket, 'getfqdn', lambda: 'debian')
    monkeypatch.setattr(setup.host, 'run', lambda argv: '192.0.2.10\n')
    (state / 'pending-release.json').unlink()

    assert install.main(['stage', 'beta']) == 0
    assert not site.exists()
    assert not calls

    assert setup.main([]) == 0
    output = capsys.readouterr().out
    assert "Start-Process 'https://192.0.2.10/app'" in output
    assert 'Login admin, password admin' in output
    original = site.read_bytes()
    calls.clear()

    command = setup.command

    def established_owner(argv, **kwargs):
        result = command(argv, **kwargs)
        if '--initial-admin' in argv:
            assert argv[-2] == 'status'
            return ''
        return result

    monkeypatch.setattr(setup, 'command', established_owner)
    assert setup.main([]) == 0
    assert 'Login admin, password admin' not in capsys.readouterr().out
    assert site.read_bytes() == original
    assert 'write-site' not in calls
    assert not any(isinstance(call, list) and call[0] == '/usr/sbin/sli-native-install' for call in calls)


@pytest.mark.parametrize('edited', [None, 'sli-upgrade.timer', 'sli-dotnet.target.d/50-update.conf'])
def test_fresh_setup_accepts_the_units_its_own_package_ships(tmp_path, monkeypatch, edited):
    from deploy.linux import native_host, native_package

    root = tmp_path / 'host'
    native_package.update_units(root)  # what dpkg unpacks before sli-setup runs
    for item in root.rglob('*'):  # Debian line endings on the Windows runner
        if item.is_file():
            item.write_bytes(item.read_bytes().replace(b'\r\n', b'\n'))
    if edited:
        (root / 'usr/lib/systemd/system' / edited).write_bytes(b'[Unit]\nDescription=changed\n')
    machine = native_host.Host(root)
    monkeypatch.setattr(machine, 'backup_trusted', lambda path: None)
    original_stat = Path.stat

    def stat(path, *args, **kwargs):  # Debian ownership and mode on the Windows runner
        info = original_stat(path, *args, **kwargs)
        if path.is_relative_to(root) and not os.path.isdir(path):
            fields = list(info)
            fields[0], fields[5] = (info.st_mode & ~0o777) | 0o644, 0
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(Path, 'stat', stat)
    if edited is None:
        machine.check_setup_units('/var/lib/sli-db')
    else:
        with pytest.raises(native_host.GuardError) as error:
            machine.check_setup_units('/var/lib/sli-db')
        assert '/usr/lib/systemd/system/' + edited.split('/')[0] in str(error.value.args) + repr(error.value.__dict__)
