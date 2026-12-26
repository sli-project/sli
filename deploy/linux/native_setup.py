"""One-command beta setup, stdlib-only until the accepted runtime is invoked."""
from __future__ import annotations

import argparse
import base64
import errno
import hashlib
import importlib.util
import ipaddress
import json
import os
import platform
import re
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path, PurePosixPath


def helper(name):
    spec = importlib.util.spec_from_file_location('sli_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


try:
    from deploy.linux import native_clickhouse_endpoint as ch
    from deploy.linux import native_diagnostics as diagnostics
    from deploy.linux import native_host as host
    from deploy.linux import native_install as install
except ModuleNotFoundError:  # /usr/bin/python3 -I /usr/lib/sli/native_setup.py
    host, install, ch, diagnostics = map(helper, ('native_host', 'native_install',
                                                 'native_clickhouse_endpoint', 'native_diagnostics'))


def require(condition, code):
    if not condition:
        raise RuntimeError(code)


def settings(*, server, port, mode=None, bind=None):
    ch.server_name(server)
    site = {'domain_fqdn': 'example.invalid', 'server_name': server, 'bind': '0.0.0.0' if bind is None else bind,
            'https_port': port, 'agents': True, 'owner_setup': True}
    return ch.parse_site(render_site(site))


def resolved_addresses(name, port):
    try:
        return {str(ipaddress.ip_address(row[4][0]))
                for row in socket.getaddrinfo(name, port, type=socket.SOCK_STREAM)}
    except (OSError, ValueError):
        return set()


def server_address(server, bind, port, *, report=True):
    if server is not None:
        ch.server_name(server)
        try:
            return str(ipaddress.ip_address(server))
        except ValueError:
            if resolved_addresses(server, port):
                return server

    if not ipaddress.ip_address(bind).is_unspecified:
        addresses = [ch.server_name(bind)]
    else:
        addresses = ch.local_addresses(host.run)
    require(bool(addresses), 'native_setup_server_required')

    name = server or socket.getfqdn().lower().rstrip('.')
    if server is None and '.' in name:
        try:
            ch.server_name(name)
        except ValueError:
            pass  # An invalid local hostname is not a public HTTPS address.
        else:
            resolved = resolved_addresses(name, port)
            if resolved and resolved.issubset(addresses):
                return name
    if report:
        print(f'Server name is not usable for HTTPS; using {addresses[0]}.', flush=True)
    return addresses[0]


def tls_names(site):
    return ch.tls_names(site, host.run)


def render_site(site):
    # JSON quoted scalar strings are valid TOML and cannot inject new keys.
    return ''.join(key + ' = ' + json.dumps(value, ensure_ascii=True) + '\n' for key, value in sorted(site.items()))


def requested_site(existing, *, server, bind, port, mode):
    for key, value in (('server_name', server), ('bind', bind), ('https_port', port)):
        require(value is None or existing.get(key) == value, 'native_setup_configuration_conflict')
    return existing


url = ch.public_url


def command(argv, *, code, cwd=None, env=None, timeout=120):
    if code == 'native_setup_tls_refresh_failed':
        # Forward lock progress immediately, never raw child diagnostics.
        with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              encoding='utf-8', errors='replace', cwd=cwd, env=env) as process:
            result = ''
            for line in process.stdout:
                line = line.strip()
                pid = re.search(r'PID ([0-9]+)', line)
                if pid and line == host.administrative_wait_message(pid[1]):
                    print(line, flush=True)
                elif re.fullmatch(r'native_[a-z_]{1,100}', line):
                    code = line
                elif line in {'current', 'renewed', 'staged', 'switched'}:
                    result = line
            require(process.wait() == 0 and result, code)
            return result
    if argv[:2] == ['/usr/sbin/sli-native-install', 'configure']:
        operation = install.operations()
        watch = install.setup_watch()
        # Setup plus an entire restore-drill allowance for child recovery.
        # This supervisor must outlive the child's silence watchdog/rollback.
        estimate = host.Host().backup_space_estimate(Path('/var/backups/sli/native'))
        recovery = operation.Watch('drill', minimum=0, size=estimate['drill_io_bytes'],
                                   native=True, work_path=Path(host.MOUNT))
        watch.limit += recovery.limit
        watch.stall = watch.limit
        return operation.setup_command(argv, cwd=cwd, env=env, watch=watch,
                                       failure_codes=diagnostics.COMMAND_FAILURES,
                                       diagnose_failure=diagnose_install_failure)
    result = subprocess.run(argv, capture_output=True, text=True, check=False, timeout=timeout, cwd=cwd, env=env)
    require(result.returncode == 0, code)
    return result.stdout


def diagnose_install_failure(lines):
    prefix = 'native_existing_configuration_conflict: '
    paths = [line[len(prefix):] for line in lines if line.startswith(prefix)
             and host.SYSTEMD_PATH.fullmatch(line[len(prefix):])]
    if paths:
        raise host.configuration_conflict(*dict.fromkeys(paths))


def check_port(site, *, saved=False):
    bind, port = site['bind'], site['https_port']
    dual_stack = bind == '0.0.0.0' and socket.has_dualstack_ipv6()
    family = socket.AF_INET6 if dual_stack or ':' in bind else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            if dual_stack:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            sock.bind(('::' if dual_stack else bind, port))
            return sock.getsockname()[1]
    except OSError as error:
        if error.errno == errno.EADDRNOTAVAIL:
            raise host.GuardError('native_setup_port_busy', f'{bind} (HTTPS port {port})', 'address is not assigned locally',
                                  'Run ip -brief address and rerun sudo sli-setup --bind <local-IP>') from None
        listeners = host.port_listeners(port)
        reason = 'cannot bind'
        if listeners:
            reason += '; listeners on this port: ' + ', '.join(listeners)
        remedy = f"Run sudo ss -ltnp 'sport = :{port}' to identify the service and free the port"
        if not saved:
            remedy += ', or rerun sudo sli-setup --port <free-port> with the other setup flags'
        raise host.GuardError('native_setup_port_busy', f'{bind} (HTTPS port {port})', reason, remedy) from None


def available_port(site, *, saved=False, automatic=False, report=True):
    try:
        check_port(site, saved=saved)
        return site['https_port']
    except host.GuardError as error:
        cause = error.__context__
        if saved or not automatic or not isinstance(cause, OSError) or cause.errno != errno.EADDRINUSE:
            raise
        port = check_port({**site, 'https_port': 0})
        if report:
            print(f'HTTPS port 443 is busy; using {port}.', flush=True)
        return port


@contextmanager
def setup_lock():
    import fcntl
    import stat
    fd = os.open('/run/sli-setup.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o600,
                'native_setup_busy')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError('native_setup_busy') from None
        yield
    finally:
        os.close(fd)


def replace_text(path, body, *, mode=0o600):
    """Replace trusted root-owned text without following an existing symlink."""
    install.trusted(path)
    fd, temporary = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'w', newline='\n') as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
        if os.name == 'posix':
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        Path(temporary).unlink(missing_ok=True)


COCKPIT_DIR = Path('/etc/cockpit')
COCKPIT_SOCKET = Path('/usr/lib/systemd/system/cockpit.socket')
COCKPIT_STATUS = Path('/run/sli-cockpit/terminal.json')
COCKPIT_DROP_IN = '''[Unit]
ConditionPathExists=/etc/cockpit/ws-certs.d/99-sli.cert
ConditionPathExists=/etc/cockpit/ws-certs.d/99-sli.key
ConditionPathExists=/etc/cockpit/sli-terminal.json

[Socket]
ListenStream=
ListenStream=9090
RuntimeDirectory=sli-cockpit
RuntimeDirectoryMode=0755
ExecStartPre=/usr/bin/grep -qxF root /etc/cockpit/disallowed-users
ExecStartPost=/usr/bin/install -m 0644 /etc/cockpit/sli-terminal.json /run/sli-cockpit/terminal.json
ExecStopPost=-/usr/bin/rm -f /run/sli-cockpit/terminal.json
'''


def enable_web_console(machine, site):
    code = 'native_web_console_setup_failed'
    # APT can start a new socket. Require configured TLS and the root deny entry first.
    machine.write('/etc/systemd/system/cockpit.socket.d/50-sli.conf', COCKPIT_DROP_IN, 0o644)
    command(['systemctl', 'daemon-reload'], code=code)
    command(['apt-get', 'install', '-y', '--no-install-recommends',
             'cockpit-ws', 'cockpit-system', 'cockpit-bridge'], code=code, timeout=None)
    command(['groupadd', '--force', '--system', 'cockpit-ws'], code=code)

    disallowed = COCKPIT_DIR / 'disallowed-users'
    policy = install.trusted(disallowed).decode() if disallowed.exists() or disallowed.is_symlink() else None
    root_added = policy is None or 'root' not in policy.splitlines()
    if policy is None:
        machine.write(str(disallowed), 'root\n', 0o644)
    elif root_added:
        replace_text(disallowed, policy + ('\n' if policy and not policy.endswith('\n') else '') + 'root\n', mode=0o644)

    terminal = COCKPIT_DIR / 'sli-terminal.json'
    body = json.dumps({'url': url({**site, 'https_port': 9090}) + '/system/terminal'}) + '\n'
    previous = install.trusted(terminal).decode() if terminal.exists() or terminal.is_symlink() else None
    if previous is None:
        machine.write(str(terminal), body, 0o644)
    elif previous != body:
        replace_text(terminal, body, mode=0o644)

    certificates = COCKPIT_DIR / 'ws-certs.d'
    host.ensure_directory(certificates)
    info = certificates.stat()
    require(info.st_uid == 0 and not info.st_mode & 0o022, code)
    tls_changed = False
    for source, name in (('tls_certificate', '99-sli.cert'), ('tls_key', '99-sli.key')):
        target = certificates / name
        if target.exists() or target.is_symlink():
            install.trusted_path(target)
        src = install.trusted_path(install.SECRETS / source)
        copied = command(['/usr/bin/install', '-Cv', '-o', 'root', '-g', 'cockpit-ws', '-m', '0640',
                          str(src), str(target)], code=code)
        tls_changed |= bool(copied)

    was_running = COCKPIT_STATUS.is_file()
    command(['systemctl', 'enable', '--now', 'cockpit.socket'], code=code)
    # An already running Cockpit socket may predate the SLI drop-in.
    if not COCKPIT_STATUS.is_file() or (was_running and previous != body):
        command(['systemctl', 'restart', 'cockpit.socket'], code=code)
    require(COCKPIT_STATUS.is_file(), code)
    if root_added or tls_changed:
        command(['systemctl', 'try-restart', 'cockpit.service'], code=code)


def disable_web_console():
    if COCKPIT_SOCKET.is_file():
        code = 'native_web_console_disable_failed'
        command(['systemctl', 'disable', '--now', 'cockpit.socket'], code=code)
        command(['systemctl', 'stop', 'cockpit.service'], code=code)


def owner_recovery(username):
    """Issue only to the root terminal using the verified installed runtime."""
    require(sys.stdout.isatty(), 'native_owner_recovery_terminal_required')
    current = install.CURRENT.resolve(strict=True)
    root, _, _ = install.inventory(current.name)
    require(root == current, 'native_setup_configuration_conflict')
    executable = Path('/opt/sli/dotnet') / root.name / 'Sli.Server'
    install.trusted_path(executable)
    # Pass only the runtime credential path, never an administrative password.
    env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C.UTF-8',
           'SLI_DEPLOYMENT_MODE': 'native', 'ADLOG_DB_BACKEND': 'postgres',
           'ADLOG_PG_DSN': 'host=127.0.0.1 port=5432 dbname=sli user=adlog_user',
           'ADLOG_PG_PASSWORD_FILE': str(install.SECRETS / 'runtime_password')}
    result = subprocess.run([str(executable), 'owner-recovery', '--username', username],
                            cwd=root, env=env, stderr=subprocess.PIPE, timeout=30, check=False)
    require(result.returncode == 0, 'native_owner_recovery_failed')


INITIAL_ADMIN_PASSWORD = 'admin'
INITIAL_HASH_PREFIX = 'initial-password:'


def initial_admin_password(mode):
    import psycopg
    from argon2 import PasswordHasher
    from argon2.exceptions import InvalidHashError, VerificationError

    postgres_password = install.trusted(install.SECRETS / 'postgres_password').decode().strip()
    hasher = PasswordHasher()
    with psycopg.connect(host='127.0.0.1', port=5432, dbname='sli', user='postgres',
                         password=postgres_password) as conn:
        row = conn.execute("""select u.id, u.username, u.password_hash, u.last_login_at
            from public.auth_users u
            join public.access_platform_owners o on o.user_id=u.id
            where o.owner_key='primary' and u.role='admin' and u.is_active and not u.is_service
            for update of u""").fetchone()
        require(row is not None, 'native_initial_admin_unavailable')
        user_id, username, stored_hash, last_login = row
        pending = stored_hash.startswith(INITIAL_HASH_PREFIX)
        legacy_pending = (username == 'platform-owner' and last_login is None
                          and install.site_configuration().get('owner_setup', False))
        if mode == 'reset' or (mode == 'prepare' and legacy_pending and not pending):
            # Keep the established login on recovery. Only initial setup names
            # the existing, unclaimed owner record admin.
            if legacy_pending and mode == 'prepare':
                username = 'admin'
            conn.execute("""update public.auth_users set username=%s,password_hash=%s,updated_at=now()
                where id=%s""", (username, INITIAL_HASH_PREFIX + hasher.hash(INITIAL_ADMIN_PASSWORD), user_id))
            conn.execute("""update public.auth_sessions set revoked_at=now()
                where user_id=%s and revoked_at is null""", (user_id,))
            conn.execute("delete from public.auth_owner_recovery where user_id=%s", (user_id,))
            return username
        if not pending:
            if mode == 'check':
                raise RuntimeError('native_install_interrupted_requires_recovery')
            if legacy_pending:
                raise RuntimeError('native_initial_admin_unavailable')
            return None
        try:
            hasher.verify(stored_hash[len(INITIAL_HASH_PREFIX):], INITIAL_ADMIN_PASSWORD)
        except (VerificationError, InvalidHashError):
            raise RuntimeError('native_initial_admin_unavailable') from None
        return username


def run_initial_admin(mode, release=None):
    current = install.CURRENT.resolve(strict=True)
    root, manifest, _ = install.inventory(release or current.name)
    require(root == current, 'native_setup_configuration_conflict')
    script = install.trusted_path(root / 'deploy/linux/native_setup.py')
    result = command([manifest['python'], '-I', '-B', str(script), '--initial-admin', mode, root.name],
                     code='native_initial_admin_unavailable', cwd=root, env=install.environment(), timeout=None).strip()
    if result:
        username = json.loads(result)
        print(f'Login {username}, password {INITIAL_ADMIN_PASSWORD} — change it at first sign-in.')
        print(f'Логин {username}, пароль {INITIAL_ADMIN_PASSWORD} — смените при первом входе.')


def wait_api(config=None):
    """Poll with the verified CA; log readiness expiry as native_setup_health_failed:RuntimeError."""
    try:
        if config is None:
            if __package__ in {None, ''}:
                runtime = helper('native_runtime')
            else:
                from deploy.linux import native_runtime as runtime
            config = runtime.configuration()
        install.wait_api(config)
    except Exception as exc:  # noqa: BLE001 - only a bounded class name crosses this boundary
        if isinstance(exc, RuntimeError) and str(exc) == 'native_api_tls_untrusted':
            raise RuntimeError('native_api_tls_untrusted') from None
        reason = type(exc).__name__
        if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,63}', reason):
            reason = 'Exception'
        raise RuntimeError('native_setup_health_failed:' + reason) from None


def saved_site():
    if install.SITE.exists() or install.SITE.is_symlink():
        return ch.parse_site(install.trusted(install.SITE).decode())
    return None


def saved_storage():
    path = install.STATE / 'host-prepared.json'
    return json.loads(install.trusted(path)) if path.exists() else None


def read_backup_policy(root=None, manifest=None):
    try:
        from deploy.linux import native_backup_settings
    except ModuleNotFoundError:
        if root is None or manifest is None:
            raise
        code = (
            'import json, sys\n'
            'sys.path.insert(0, sys.argv[1])\n'
            'from deploy.linux.native_backup_settings import SettingsError, read_policy\n'
            'try:\n'
            '    print(json.dumps(read_policy()))\n'
            'except SettingsError:\n'
            '    raise SystemExit(1) from None\n'
        )
        output = command([manifest['python'], '-I', '-B', '-c', code, str(root)],
                         code='native_backup_schedule_unconfirmed', cwd=root, env=install.environment()).strip()
        return json.loads(output)
    try:
        return native_backup_settings.read_policy()
    except native_backup_settings.SettingsError:
        raise RuntimeError('native_backup_schedule_unconfirmed') from None


def restore_backup_schedule(root=None, manifest=None, *, checked_policy=None):
    mode = install.backup_schedule()
    if mode in {'not-found', 'masked', 'masked-runtime'}:
        return False
    require(mode in install.ENABLED_BACKUP_SCHEDULES or mode == 'disabled', 'native_backup_schedule_unconfirmed')
    policy = checked_policy() if checked_policy else read_backup_policy(root, manifest)
    require(policy is None or (isinstance(policy, dict) and type(policy.get('enabled')) is bool),
            'native_backup_schedule_unconfirmed')
    if policy is None or policy['enabled']:
        if mode == 'disabled':
            command(['systemctl', 'enable', install.BACKUP_TIMER], code='native_backup_schedule_unconfirmed')
        return True
    return False


def retained_marker():
    install.require_no_reuse_claim(install.STATE)
    marker = install.STATE / 'reuse-package.json'
    refusal = 'native_install_interrupted_requires_recovery'
    require(not marker.is_symlink() and marker.is_file(), refusal)
    value = json.loads(install.trusted(marker))
    require(isinstance(value, dict) and type(value.get('schema_version')) is int and value['schema_version'] == 1, refusal)
    return value


def publish_retained_marker(marker, observed, before, after):
    """Publish only into a vacant name. Keep both files on a disputed transition."""
    refusal = 'native_install_interrupted_requires_recovery'
    owner = marker.parent / '.reuse-package-completing'
    staged, previous = owner / 'next', owner / 'previous'

    def sync(directory):
        if os.name == 'posix':
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)

    def matches(path, identity, raw):
        info = path.stat(follow_symlinks=False)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and os.path.samestat(identity, info) and install.trusted(path) == raw, refusal)

    try:
        raw = install.trusted(marker)
        require(json.loads(raw) == before, refusal)
        matches(marker, observed, raw)
        # All entry points already refuse this reservation, including after a crash.
        owner.mkdir(mode=0o700)
        sync(marker.parent)
        install.atomic(staged, after)
        replacement = staged.stat(follow_symlinks=False)
        data = install.trusted(staged)
        require(json.loads(data) == after, refusal)
        matches(staged, replacement, data)
        matches(marker, observed, raw)
        marker.rename(previous)
        sync(owner)
        sync(marker.parent)
        matches(previous, observed, raw)
        # link fails if another request has appeared. Never replace the public path.
        marker.hardlink_to(staged)
        sync(marker.parent)
        staged.unlink()
        sync(owner)
        matches(marker, replacement, data)
        matches(previous, observed, raw)
        previous.unlink()
        sync(owner)
        owner.rmdir()
        sync(marker.parent)
        return replacement
    except OSError:
        raise RuntimeError(refusal) from None


def restore_retained_units(machine, root, manifest, digest, saved, *, expected, observed,
                           destination=None, check_only=False):
    """Inspect before lock creation, then repeat under the host lock before recovery."""
    marker = install.STATE / 'reuse-package.json'
    base = {'schema_version': 1, 'release': root.name}
    state = retained_marker()
    refusal = 'native_install_interrupted_requires_recovery'
    require(state == expected and os.path.samestat(observed, marker.stat(follow_symlinks=False)), refusal)
    require(isinstance(state, dict) and type(state.get('schema_version')) is int
            and state.get('schema_version') == 1 and state.get('release') == root.name
            and set(state) in (set(base), set(base) | {'restore_schedule_sha256'}), refusal)
    names = ['sli-postgresql.service']
    if saved.get('storage_mode', 'uuid') == 'directory':
        names.append(host.MOUNT_UNIT)
    local = [machine.path(host.SYSTEMD_DIRECTORY + '/' + name) for name in names]

    def checked_policy():
        nonlocal destination
        policy = read_backup_policy(root, manifest)
        observed = install.destination_fingerprint(policy)
        require(destination is None or destination == observed, refusal)
        destination = observed
        return policy

    def check(current, archive=None):
        staged = json.loads(install.trusted(install.STATE / 'pending-release.json'))
        require(retained_marker() == current and os.path.samestat(observed, marker.stat(follow_symlinks=False))
                and saved_storage() == saved
                and staged == base and type(staged['schema_version']) is int, refusal)
        installed = json.loads(install.trusted(install.STATE / 'installed.json'))
        package = json.loads(install.trusted(install.STATE / 'package-install.json'))
        require(installed.get('release') == str(root) and installed.get('manifest_sha256') == digest
                and package.get('release') == root.name, refusal)
        require(package.get('site_sha256') == install.site_digest(install.site_configuration()),
                'native_site_reconfigure_requires_coordinator')
        if package.get('status') == 'failed' and isinstance(package.get('accepted_reinstall'), dict):
            prepared = hashlib.sha256(install.trusted(install.STATE / 'host-prepared.json')).hexdigest()
            require(package['accepted_reinstall'].get('storage_sha256') == prepared, refusal)
        try:
            machine.validate_retained_storage(saved, checked_policy, archive=archive)
        except host.HostError as error:
            if str(error) == 'native_database_location_unconfirmed':
                print('native_reinstall_failed stage=storage reason_code=native_database_location_unconfirmed',
                      file=sys.stderr)
                print('Прежнее расположение базы не подтверждено. Верните исходное подключение тома и сверьте путь к базе '
                      'внутри тома с записями до прерывания.', file=sys.stderr)
            raise

    if state == base and all(path.exists() for path in local):
        # Existing units alone do not authorize enabling a disabled timer.
        check(base)
        if not check_only:
            require(not machine.restore_removed_units(verify_only=saved), refusal)
            check(base)
        return destination, observed

    # Bind the private setup step to the same release, site, storage and saved
    # units. The coordinator accepts only the original marker after this step.
    archive = install.STATE / 'removed-units'
    machine.backup_trusted(archive)
    candidates = []
    for entry in archive.iterdir():
        machine.backup_trusted(entry)
        if (entry / 'local/sli-postgresql.service').is_file():
            candidates.append((entry.lstat().st_mtime_ns, entry.name, entry / 'local'))
    require(candidates, refusal)
    source = max(candidates)[2]
    units = [install.trusted_path(source / name).read_text(encoding='utf-8').encode() for name in names]
    identity = hashlib.sha256(digest.encode())
    for data in [install.trusted(install.SITE), install.trusted(install.STATE / 'installed.json'),
                 install.trusted(install.STATE / 'host-prepared.json'),
                 install.trusted(install.STATE / 'package-install.json'), *units]:
        identity.update(hashlib.sha256(data).digest())
    pending = dict(base, restore_schedule_sha256=identity.hexdigest())
    require(state in (base, pending) and saved_storage() == saved, refusal)
    for path, body in zip(local, units, strict=True):
        require(not path.exists() or install.trusted(path) == body, refusal)
    archived = dict(zip(names, units, strict=True))
    check(state, archived)
    if check_only:
        return destination, observed
    if state == base:
        observed = publish_retained_marker(marker, observed, base, pending)
    # The one-shot file publication may have finished before reload or mount.
    restored = machine.restore_removed_units(retained_units=archived, check_storage=lambda: check(pending, archived))
    require(restored or state == pending, refusal)
    for path, body in zip(local, units, strict=True):
        require(install.trusted(path) == body, refusal)
    check(pending)
    try:
        if restore_backup_schedule(root, manifest, checked_policy=checked_policy):
            require(install.backup_schedule() in install.ENABLED_BACKUP_SCHEDULES, 'native_backup_schedule_unconfirmed')
    except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired):
        print('native_reinstall_failed stage=schedule reason_code=native_backup_schedule_unconfirmed', file=sys.stderr)
        raise RuntimeError('native_backup_schedule_unconfirmed') from None
    check(pending)
    observed = publish_retained_marker(marker, observed, pending, base)
    check(base)
    return destination, observed


def external_archive_device(machine, site):
    selection = site.get('event_archive_volume')
    if not selection or selection[0] != 'external':
        return None
    _, uuid, target, _ = selection
    path = machine.path(target)
    mount = machine.database_filesystem(path)
    device = machine.backup_device(path)
    require(mount.get('uuid') == uuid and mount.get('target') == target
            and device != machine.backup_device(machine.path('/')), 'native_event_archive_unconfirmed')
    for key in ('backup_root', 'cold_tablespace_root'):
        if key in site:
            require(machine.backup_device(machine.path(site[key])) != device, 'native_event_archive_unconfirmed')
    return device


def require_distinct_archive_uuid(site, *database_uuids):
    selection = site.get('event_archive_volume')
    if selection and selection[0] == 'external':
        require(all(value is None or isinstance(value, str) and value.casefold() != selection[1].casefold()
                    for value in database_uuids), 'native_event_archive_database_conflict')


def check_database_volume(machine, site, archive_device, uuid, directory):
    require_distinct_archive_uuid(site, uuid)
    path = machine.path(host.MOUNT if uuid else directory)
    if not uuid and not path.exists():
        path = path.parent
    require(path.is_dir(), 'native_database_mount_mismatch' if uuid else 'native_database_directory_invalid')
    mount = machine.database_filesystem(path)
    actual = mount.get('uuid')
    require(isinstance(actual, str) and actual
            and (not uuid or mount.get('target') == host.MOUNT and actual == uuid), 'native_database_mount_mismatch')
    require_distinct_archive_uuid(site, actual)
    require(machine.backup_device(path) != archive_device, 'native_event_archive_database_conflict')


def retained_request():
    """Absence also fixes the kind of request before any later checks or locks."""
    install.require_no_reuse_claim(install.STATE)
    marker = install.STATE / 'reuse-package.json'
    require(not marker.is_symlink(), 'native_install_interrupted_requires_recovery')
    if not marker.exists():
        return None
    observed = marker.stat(follow_symlinks=False)
    expected = retained_marker()
    require(isinstance(expected, dict) and isinstance(expected.get('release'), str)
            and os.path.samestat(observed, marker.stat(follow_symlinks=False)),
            'native_install_interrupted_requires_recovery')
    return expected, None, observed


def inspect_retained_setup():
    """Do not create the setup lock on a known but unverified retained attempt."""
    request = retained_request()
    if request is None:
        return None
    expected, _, observed = request
    root, manifest, digest = install.inventory(expected['release'])
    saved = saved_storage()
    require(isinstance(saved, dict), 'native_reuse_installation_required')
    destination, observed = restore_retained_units(host.Host(), root, manifest, digest, saved,
                                                  expected=expected, observed=observed, check_only=True)
    return expected, destination, observed


def handoff_retained(marker, python, argv, environment, observed):
    """Pin the verified plain marker across exactly one replacement of this process."""
    refusal = 'native_install_interrupted_requires_recovery'
    install.trusted_path(marker)
    fd = os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require(os.path.samestat(observed, info)
                and fd > 2 and stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                and not info.st_mode & 0o022 and os.path.samestat(info, marker.stat(follow_symlinks=False)), refusal)
        raw = os.pread(fd, info.st_size + 1, 0)
        require(len(raw) == info.st_size and raw == install.trusted(marker)
                and retained_marker() == {'schema_version': 1, 'release': environment['SLI_RETAINED_RELEASE']},
                refusal)
        environment['SLI_RETAINED_MARKER'] = f'{fd}:{info.st_dev}:{info.st_ino}:{hashlib.sha256(raw).hexdigest()}'
        os.set_inheritable(fd, True)
        os.execve(python, argv, environment)
    finally:
        # Only reached on a failed exec (or the isolated handoff double).
        os.close(fd)


_NOT_INSPECTED = object()


def configure(args, *, expected=_NOT_INSPECTED):
    install.require_no_reuse_claim(install.STATE)
    marker = install.STATE / 'reuse-package.json'
    refusal = 'native_install_interrupted_requires_recovery'
    if expected is _NOT_INSPECTED:
        expected = retained_request()
    retained = expected is not None
    require((marker.is_symlink() or marker.exists()) == retained, refusal)
    if retained:
        expected, destination, observed = expected
        require(os.path.samestat(observed, marker.stat(follow_symlinks=False)), refusal)
    aliases = ch.extra_names(getattr(args, 'name', None) or [])
    operating_system = platform.freedesktop_os_release()
    require(operating_system.get('ID') == 'debian' and operating_system.get('VERSION_ID') == '13'
            and platform.machine() == 'x86_64', 'native_debian13_amd64_required')
    if getattr(args, 'reuse_existing', False):
        require(install.SITE.exists() and all((install.STATE / name).exists() for name in
                ('installed.json', 'host-prepared.json', 'package-install.json')),
                'native_reuse_installation_required')
    machine = host.Host()
    existing = saved_site()
    if existing is None:
        port = 443 if args.port is None else args.port
        site = settings(server=args.server or 'localhost', bind=args.bind, port=port)
        site['server_name'] = server_address(args.server, site['bind'], port)
        if args.backup_root:
            site['backup_root'] = ch.backup_root_path(args.backup_root)
        if getattr(args, 'cold_tablespace_root', None):
            site['cold_tablespace_root'] = ch.cold_tablespace_root_path(args.cold_tablespace_root)
        if getattr(args, 'event_archive_volume', None):
            site['event_archive_volume'] = ch.event_archive_volume(args.event_archive_volume)
    else:
        server = args.server
        if server is not None and server != existing.get('server_name'):
            server = server_address(server, existing['bind'], existing['https_port'])
        site = requested_site(existing, server=server, bind=args.bind, port=args.port, mode=None)
        require(args.backup_root is None or args.backup_root == site.get('backup_root'),
                'native_setup_configuration_conflict')
        require(getattr(args, 'cold_tablespace_root', None) is None
                or args.cold_tablespace_root == site.get('cold_tablespace_root'),
                'native_setup_configuration_conflict')
        require(getattr(args, 'event_archive_volume', None) is None
                or args.event_archive_volume == site.get('event_archive_volume'),
                'native_setup_configuration_conflict')
    saved = saved_storage()
    # /srv/sli-db may still be an empty directory on the system disk. Check
    # intent before probing paths, then verify the actual mount before prepare.
    require_distinct_archive_uuid(site, args.uuid, (saved or {}).get('uuid'), (saved or {}).get('filesystem_uuid'))
    if saved:
        require(args.uuid is None or args.uuid == saved.get('uuid'), 'native_setup_storage_conflict')
        require(args.directory is None or args.directory == saved.get('directory'), 'native_setup_storage_conflict')
    installed_path = install.STATE / 'installed.json'
    installed = json.loads(install.trusted(installed_path)) if installed_path.exists() else None
    require((marker.is_symlink() or marker.exists()) == retained, refusal)
    if retained:
        require(isinstance(expected, dict) and expected == retained_marker()
                and os.path.samestat(observed, marker.stat(follow_symlinks=False)), refusal)
    if getattr(args, 'reuse_existing', False) or retained:
        require(installed and existing and saved, 'native_reuse_installation_required')
        pending = install.STATE / 'pending-release.json'
        require(pending.exists(), 'native_setup_not_staged')
        release = json.loads(install.trusted(pending))['release']
        installed_release = Path(installed['release'])
        if installed_release.name != release and not installed_release.exists():
            print(installed_release.name, file=sys.stderr)
            raise RuntimeError('native_reuse_previous_version_required')
        root, manifest, digest = install.inventory(release)
        script = root / 'deploy/linux/native_upgrade.py'
        install.trusted(script)
        environment = install.environment()
        if retained:
            destination, observed = restore_retained_units(
                machine, root, manifest, digest, saved, expected=expected, observed=observed,
                destination=destination, check_only=True)
            with host.administrative_lock(wait=True):
                _, observed = restore_retained_units(machine, root, manifest, digest, saved, expected=expected,
                                                     observed=observed, destination=destination)
            environment['SLI_RETAINED_RELEASE'] = release
            environment['SLI_RETAINED_DESTINATION'] = destination
        # Explicit handoff to the newly unpacked, verified release. Do not use
        # launch/dispatch: those intentionally select the previous coordinator.
        os.chdir(root)
        argv = [manifest['python'], '-I', '-B', str(script), 'reuse-existing', release]
        if retained:
            handoff_retained(marker, manifest['python'], argv, environment, observed)
        else:
            require(not marker.is_symlink() and not marker.exists(), refusal)
            os.execve(manifest['python'], argv, environment)
        return
    require(installed or saved or not (install.STATE / 'package-install.json').exists(),
            'native_install_interrupted_requires_recovery')
    if installed:
        require(existing is not None, 'native_setup_configuration_conflict')
        release = Path(installed['release']).name
    else:
        pending = install.STATE / 'pending-release.json'
        require(pending.exists(), 'native_setup_not_staged')
        release = json.loads(install.trusted(pending))['release']
        site['https_port'] = available_port(site, saved=existing is not None, automatic=args.port is None)
    root, manifest, _ = install.inventory(release)
    python = manifest['python']
    env = install.environment()
    if not installed:
        if aliases:
            configured_aliases = site.get('extra_names', [])
            require(existing is None or configured_aliases == aliases, 'native_setup_configuration_conflict')
            site['extra_names'] = aliases
        names = tls_names(site)
        with host.administrative_lock():
            archive_device = external_archive_device(machine, site)
            uuid = saved.get('uuid') if saved else args.uuid
            directory = saved.get('directory', host.DIRECTORY) if saved else args.directory
            if not uuid and directory is None:
                uuid = machine.mounted_database_uuid()
                if not uuid:
                    directory = machine.select_database_directory(backup_root=site.get('backup_root'),
                                                                  archive_device=archive_device)
            directory = directory or host.DIRECTORY
            if archive_device is not None:
                check_database_volume(machine, site, archive_device, uuid, directory)
            machine.check_setup_units(directory, uuid=uuid, backup=bool(site.get('backup_root')))
            machine.prepare(uuid, directory=directory)
            if existing is None:
                machine.write('/etc/sli/site.toml', render_site(site))
        print('Preparing certificates and services / Подготовка сертификатов и служб…', flush=True)
        command([python, '-B', '-m', 'deploy.linux.sli_secrets', 'ensure', '--directory', str(install.SECRETS),
                 '--agents', '--offline-root-dir', str(install.OFFLINE_CA_DIRECTORY), *ch.tls_arguments(names)],
                code='native_setup_secrets_failed', cwd=root, env=env)
        command(['/usr/sbin/sli-native-install', 'configure', release],
                code='native_setup_install_failed', cwd=root, env=env)
    else:
        with host.administrative_lock(wait=True):
            if hasattr(machine, 'start_prepared_mount'):
                machine.start_prepared_mount()
            machine.receipt()
        receipt = json.loads(install.trusted(install.STATE / 'package-install.json'))
        require(receipt.get('site_sha256') == install.site_digest(site), 'native_setup_configuration_conflict')
        if receipt.get('status') == 'configured':
            result = command([python, '-B', '-c',
                              'import sys; from deploy.linux.native_install import refresh_live_tls_command; '
                              'refresh_live_tls_command(sys.argv[1:])', *aliases],
                             code='native_setup_tls_refresh_failed', cwd=root, env=env, timeout=None).strip()
            if result == 'staged':
                print(SetupMenu().text(install.TLS_ROLLOVER_NOTICE,
                      'Сервер перейдёт на обновляемый сертификат, когда все агенты подтвердят новый '
                      'центр сертификации. См. «Состояние системы».'))
            command(['systemctl', 'start', 'sli.target'], code='native_setup_health_failed')
            command(['systemctl', 'start', 'sli-health.service'], code='native_setup_health_failed')
        else:
            require(receipt.get('status') in {'configuring', 'failed'},
                    'native_install_interrupted_requires_recovery')
            # Repeat acceptance only; the coordinator validates registry/owner.
            # Never prepare storage, secrets or schema on this path.
            command(['/usr/sbin/sli-native-install', 'configure', release],
                    code='native_setup_install_failed', cwd=root, env=env)
    ca = install.trusted(install.SECRETS / 'tls_ca').decode('ascii')
    machine.write('/var/lib/sli/tls-ca.crt', ca, 0o644)
    browser_url = url(site) + '/app'
    print('SLI: ' + browser_url)
    if not installed:
        port = site['https_port']
        for name in names:
            try:
                ipaddress.ip_address(name)
            except ValueError:
                address = f'https://{name}' + ('' if port == 443 else f':{port}') + '/app'
                if address != browser_url:
                    print('SLI: ' + address)
    wait_api()
    if getattr(args, 'web_console', False):
        enable_web_console(machine, site)
    print('Public TLS CA: /var/lib/sli/tls-ca.crt')
    certificate = ssl.PEM_cert_to_DER_cert(ca)
    fingerprint = hashlib.sha256(certificate).hexdigest().upper()
    print('CA SHA-256 fingerprint: ' + ':'.join(re.findall(r'..', fingerprint)))
    der = base64.b64encode(certificate).decode('ascii')
    print('Windows first connection / Первый вход с Windows (PowerShell):')
    print("& { $ErrorActionPreference = 'Stop'; $ca = [Security.Cryptography.X509Certificates.X509Certificate2]::new("
          f"[Convert]::FromBase64String('{der}')); "
          "$store = [Security.Cryptography.X509Certificates.X509Store]::new('Root','CurrentUser'); "
          "try { $store.Open('ReadWrite'); $store.Add($ca) } finally { $store.Dispose(); $ca.Dispose() }; "
          f"Start-Process '{browser_url}' }}")
    print('TLS uses a private CA. Verify/trust the public CA on clients; keep /var/lib/sli-ca-offline offline.')
    if 'backup_root' not in site:
        print('Backups are local to this disk. Copy recovery sets to another device for disk-failure protection.')
    if site.get('owner_setup'):
        run_initial_admin('status', release)


class MenuCancelled(Exception):
    """The operator dismissed the setup menu."""


WHIPTAIL = '/usr/bin/whiptail'


def ensure_whiptail():
    if not os.access(WHIPTAIL, os.X_OK):
        result = subprocess.run(
            ['/usr/bin/apt-get', '--assume-yes', '--no-remove', '--no-install-recommends', 'install', 'whiptail'],
            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'DEBIAN_FRONTEND': 'noninteractive'},
            check=False)
        require(result.returncode == 0, 'native_setup_menu_failed')


class SetupMenu:
    def __init__(self):
        locale = os.environ.get('LC_ALL') or os.environ.get('LC_MESSAGES') or os.environ.get('LANG', '')
        self.russian = bool(re.match(r'ru(?:[_\-.@]|$)', locale.lower()))

    def text(self, english, russian):
        return russian if self.russian else english

    def dialog(self, *options):
        t = self.text
        try:
            result = subprocess.run(
                [WHIPTAIL, '--title', t('SLI Setup', 'Установка SLI'),
                 '--ok-button', t('OK', 'ОК'), '--cancel-button', t('Cancel', 'Отмена'),
                 '--output-fd', '2', *options],
                stderr=subprocess.PIPE, encoding='utf-8', check=False,
                env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C.UTF-8', 'TERM': os.environ.get('TERM', 'linux')})
        except OSError:
            raise RuntimeError('native_setup_menu_failed') from None
        if result.returncode in (0, 1):
            return result
        if result.returncode == 255 and not result.stderr:
            raise MenuCancelled
        raise RuntimeError('native_setup_menu_failed')

    def choose(self, prompt, options, *, default=None):
        default_item = ['--default-item', default] if default is not None else []
        entries = [entry for tag, label in options for entry in (tag, label)]
        result = self.dialog('--notags', *default_item, '--menu', prompt, '19', '76', '9', *entries)
        if result.returncode == 1:
            raise MenuCancelled
        require(any(result.stderr == tag for tag, _ in options), 'native_setup_menu_failed')
        return result.stderr

    def message(self, content):
        self.dialog('--scrolltext', '--msgbox', content, '19', '76')

    def validated(self, validate):
        try:
            return validate()
        except (RuntimeError, ValueError, OSError) as error:
            self.message(self.validation_message(error))
            return None

    def validation_message(self, error):
        code = str(error)
        if self.russian:
            messages = {
                'native_site_server_name_invalid': 'Укажите DNS-имя или IP без схемы, порта и пути.',
                'native_site_extra_names_invalid': 'Укажите не более 20 дополнительных имён.',
                'native_setup_server_required': 'Укажите доступный адрес сервера.',
                'native_setup_dns_failed': 'Имя сервера не разрешается. Проверьте DNS или укажите IP.',
                'native_site_port_invalid': 'Укажите целый номер порта от 1 до 65535.',
                'native_setup_port_busy': 'Порт HTTPS занят или адрес недоступен.',
                'native_database_directory_invalid': 'Укажите отдельный каталог для базы данных на локальном томе.',
                'native_database_filesystem_unsupported': 'Выберите локальный том ext4 или XFS.',
                'native_database_filesystem_readonly': 'Том доступен только для чтения. Подключите его для записи.',
                'native_database_space_insufficient': 'На томе нужно не менее 20 ГиБ свободного места.',
                'native_database_mount_mismatch': 'Не удалось подтвердить подключение выбранного тома.',
                'native_existing_database': 'Каталог занят. Выберите пустой каталог.',
                'native_site_backup_root_invalid': 'Укажите абсолютный путь вне каталогов программы и данных SLI.',
                'native_backup_root_invalid': 'Выберите существующий каталог резервных копий.',
                'native_backup_root_same_device': 'Выберите каталог копий на другом устройстве.',
                'native_backup_root_insufficient_space': 'На томе копий мало места. Освободите место или выберите другой том.',
                'native_backup_root_target_not_empty': 'Точка подключения /var/backups/sli уже занята.',
                'native_backup_root_untrusted': 'Каталог и его родители должны принадлежать root, без ссылок и записи для остальных.',
                'native_symlink_forbidden': 'Укажите каталог без символьных ссылок.',
                'native_restore_folder_invalid': 'Укажите полный путь к защищённому каталогу копии с файлом manifest.json.',
            }
            if code in messages:
                return messages[code]
        elif isinstance(error, host.GuardError):
            return error.console_message
        messages = {
            'native_site_backup_root_invalid': 'Choose an absolute backup path outside the SLI program and data directories.',
            'native_backup_root_invalid': 'Choose an existing backup directory.',
            'native_backup_root_untrusted': 'The backup directory and its parents must be root-owned, without symlinks or write access for others.',
            'native_backup_root_target_not_empty': 'The backup mount point /var/backups/sli is already in use.',
            'native_restore_folder_invalid': 'Enter the absolute path to a protected recovery set containing manifest.json.',
        }
        return self.text(messages.get(code, diagnostics.MESSAGES.get(code, 'Check the value and try again.')),
                         'Проверьте введённое значение и повторите.')

    def ask(self, prompt, validate, initial=''):
        while True:
            result = self.dialog('--inputbox', prompt, '10', '76', str(initial))
            if result.returncode == 1:
                raise MenuCancelled
            accepted = self.validated(lambda: validate(result.stderr))
            if accepted is not None:
                return accepted

    def confirm(self, summary):
        t = self.text
        return self.dialog('--scrolltext', '--yes-button', t('Install', 'Установить'),
                           '--no-button', t('Back', 'Назад'), '--yesno', summary, '19', '76').returncode == 0


def menu_database(menu, machine, default):
    t = menu.text
    uuid = machine.mounted_database_uuid()
    if uuid:
        machine.mount(uuid, fresh=True)
        free = machine.backup_free(machine.path(host.MOUNT)) / 1024**3
        menu.choose(t('Database location', 'Расположение базы данных'),
                    [('mounted', t(f'{host.MOUNT} ({free:.1f} GiB free)',
                                   f'{host.MOUNT} (свободно {free:.1f} ГиБ)'))])
        return '--uuid', uuid

    def validate(directory):
        source = machine.validate_database_directory(directory)
        machine.new_database_directory_uuid(directory, source)
        return directory

    choices = sorted(machine.database_directories({}), key=lambda option: -option[2])
    options = [(directory, t(f'{target} ({free / 1024**3:.1f} GiB free) · {directory}',
                             f'{target} (свободно {free / 1024**3:.1f} ГиБ) · {directory}'))
               for directory, target, free in choices]
    options.append(('other', t('Other directory…', 'Другой каталог…')))
    default_item = default if any(default == tag for tag, _ in options) else None
    while True:
        selection = menu.choose(t('Database location', 'Расположение базы данных'), options, default=default_item)
        if selection == 'other':
            directory = menu.ask(t('Database directory', 'Каталог базы данных'), validate, default or '')
        else:
            directory = menu.validated(lambda: validate(selection))
        if directory is not None:
            return '--directory', directory


def menu_restore_folder(value):
    require(PurePosixPath(value).is_absolute() and value.isprintable(), 'native_restore_folder_invalid')
    try:
        install.trusted_path(Path(value) / 'manifest.json')
    except (OSError, ValueError, RuntimeError):
        raise ValueError('native_restore_folder_invalid') from None
    return value


def setup_menu():
    menu = SetupMenu()
    t = menu.text
    draft = {}
    while True:
        mode = menu.choose(t('How do you want to set up SLI?', 'Как настроить SLI?'),
                           [('auto', t('Automatic', 'Автоматически')), ('manual', t('Manual', 'Вручную'))],
                           default='manual' if draft else 'auto')
        existing, saved = saved_site(), saved_storage()
        automatic = t('Automatic', 'Автоматически')
        later = t('Not now', 'Не сейчас')
        server = existing.get('server_name', existing['domain_fqdn']) if existing else automatic
        port = existing.get('https_port', 8443) if existing else t('443 or a free port', '443 или свободный порт')
        directory = (saved.get('directory') or host.MOUNT) if saved else automatic
        backup = existing.get('backup_root', later) if existing else later
        flags, source = [], None
        if mode == 'manual':
            machine = host.Host()
            if existing is None:
                default_site = settings(server='localhost', port=443)
                default_port = available_port(default_site, automatic=True, report=False)

                def validate_server(value):
                    return server_address(value, default_site['bind'], default_port, report=False)

                def validate_port(value):
                    try:
                        port_number = int(value)
                    except ValueError:
                        raise ValueError('native_site_port_invalid') from None
                    return available_port(settings(server=server, port=port_number))

                if 'server' not in draft:
                    try:
                        draft['server'] = server_address(None, default_site['bind'], default_port, report=False)
                    except RuntimeError as error:
                        if str(error) != 'native_setup_server_required':
                            raise
                server = menu.ask(t('Server hostname or IP address', 'DNS-имя или IP-адрес сервера'),
                                  validate_server, draft.get('server', ''))
                port = menu.ask(t('HTTPS port', 'Порт HTTPS'), validate_port, draft.get('port', default_port))
                draft.update(server=server, port=port)
                flags.extend(['--server', server, '--port', str(port)])
            aliases = menu.ask(t('Other names for this server (comma separated)',
                                 'Другие имена этого сервера (через запятую)'),
                               lambda value: ch.extra_names([item.strip() for item in value.split(',')]
                                                            if value.strip() else []),
                               ', '.join(draft.get('aliases', existing.get('extra_names', []) if existing else [])))
            draft['aliases'] = aliases
            flags.extend(arg for name in aliases for arg in ('--name', name))
            if saved is None:
                option, value = menu_database(menu, machine, draft.get('directory'))
                directory = host.MOUNT if option == '--uuid' else value
                draft['directory'] = directory
                flags.extend([option, value])
            if existing is None:
                def validate_backup(value):
                    database = machine.path(directory)
                    destination = machine.validate_backup_root(value, database=database if database.exists() else database.parent)
                    machine.check_backup_target(destination)
                    return value

                backup_mode = menu.choose(t('Backup folder', 'Каталог резервных копий'),
                                          [('later', t('Not now (configure later on Storage)',
                                                       'Не сейчас (настроить позже на странице «Хранение»)')),
                                           ('path', t('Enter a folder', 'Указать каталог'))],
                                          default='path' if draft.get('backup') else 'later')
                if backup_mode == 'path':
                    backup = menu.ask(t('Backup directory', 'Каталог резервных копий'),
                                      validate_backup, draft.get('backup') or '')
                    flags.extend(['--backup-root', backup])
                draft['backup'] = backup if backup_mode == 'path' else None
            if menu.choose(t('Restore from a backup?', 'Восстановить из резервной копии?'),
                           [('no', t('No', 'Нет')), ('yes', t('Yes, enter a recovery set folder',
                                                             'Да, указать каталог копии'))],
                           default='yes' if draft.get('source') else 'no') == 'yes':
                source = menu.ask(t('Absolute path to the recovery set', 'Полный путь к каталогу копии'),
                                  menu_restore_folder, draft.get('source') or '')
            draft['source'] = source

        summary = '\n'.join([
            t(f'Server address: {server}', f'Адрес сервера: {server}'),
            t(f'HTTPS port: {port}', f'Порт HTTPS: {port}'),
            t(f'Database: {directory}', f'База данных: {directory}'),
            t(f'Backup folder: {backup}', f'Каталог копий: {backup}'),
            t('Program: /opt/sli', 'Программа: /opt/sli'),
            t('Restore: No', 'Восстановление: нет'),
        ])
        if source is not None:
            details = t('The recovery set supplies the site settings. Restore uses the standard storage location.',
                        'Настройки сайта берутся из копии. Для восстановления используется стандартный каталог базы.')
            if existing:
                details = t('The recovery set supplies the site settings and replaces the current data.',
                            'Настройки сайта берутся из копии. Текущие данные будут заменены.')
            summary = '\n\n'.join([t(f'Restore from {source}', f'Восстановить из {source}'), details])
        if menu.confirm(summary):
            return flags, source


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server', help='Server hostname or IP, without scheme/port')
    parser.add_argument('--name', action='append', help='Additional HTTPS hostname or IP (repeatable)')
    parser.add_argument('--bind', help='Restrict HTTPS to a local IP (default: all server addresses)')
    parser.add_argument('--port', type=int, help='HTTPS port (default: 443)')
    storage = parser.add_mutually_exclusive_group()
    storage.add_argument('--uuid', help='Optional ext4 filesystem already mounted at /srv/sli-db')
    storage.add_argument('--directory', help='Database directory (default: /var/lib/sli-db or a mounted volume with free space)')
    parser.add_argument('--backup-root', help='Optional trusted directory on a separate backup disk')
    parser.add_argument('--cold-tablespace-root', help='Каталог ёмкого диска для холодных таблиц PostgreSQL')
    parser.add_argument('--event-archive-volume', nargs=4, metavar=('MODE', 'UUID', 'TARGET', 'FSROOT'),
                        help='Fresh setup only. Bind the raw event archive to local or external storage.')
    parser.add_argument('--non-interactive', action='store_true')
    parser.add_argument('--menu', action='store_true', help='Open the interactive setup menu')
    parser.add_argument('--reuse-existing', action='store_true', help='Upgrade retained SLI data using the newly installed package release')
    action = parser.add_mutually_exclusive_group()
    action.add_argument('--web-console', action='store_true', help='Install and enable the Cockpit web console on port 9090')
    action.add_argument('--no-web-console', action='store_true', help='Disable the Cockpit web console')
    action.add_argument('--reset-admin-password', action='store_true', help='Reset the primary owner password to admin and require a change')
    action.add_argument('--owner-recovery', metavar='USERNAME', help='Root terminal: issue a single-use recovery code (10 minutes; password still required)')
    action.add_argument('--initial-admin', nargs=2, metavar=('MODE', 'RELEASE'), help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.menu and len(argv) != 1:
        parser.error('--menu must be used by itself')
    if args.reuse_existing and (args.web_console or args.no_web_console):
        parser.error('--reuse-existing cannot be combined with a web console option')
    if args.event_archive_volume and (args.reuse_existing or args.owner_recovery or args.initial_admin
                                      or args.reset_admin_password or args.no_web_console):
        parser.error('--event-archive-volume applies only to fresh setup')
    try:
        require(os.geteuid() == 0, 'native_root_required')
        os.umask(0o022)
        if args.owner_recovery:
            owner_recovery(args.owner_recovery)
        elif args.initial_admin:
            mode, release = args.initial_admin
            require(mode in {'prepare', 'check', 'status', 'reset'}, 'native_setup_configuration_conflict')
            root, manifest, _ = install.inventory(release)
            require(Path(sys.executable) == Path(manifest['python']), 'native_setup_configuration_conflict')
            install.trusted_path(root / 'deploy/linux/native_setup.py')
            sys.path.insert(0, str(root))
            result = initial_admin_password(mode)
            if mode in {'status', 'reset'} and result is not None:
                print(json.dumps(result))
        elif args.reset_admin_password:
            with setup_lock():
                run_initial_admin('reset')
        elif args.no_web_console:
            with setup_lock():
                disable_web_console()
        else:
            install.require_no_reuse_claim(install.STATE)
            if args.menu or not argv:
                terminal = sys.stdin.isatty() and sys.stdout.isatty()
                require(terminal or not args.menu, 'native_setup_menu_terminal_required')
                if terminal:
                    ensure_whiptail()
                    try:
                        flags, source = setup_menu()
                    except MenuCancelled:
                        return 0
                    if source is not None:
                        return subprocess.run(['/usr/sbin/sli-restore', source], check=False).returncode
                    args = parser.parse_args(flags)
            expected = inspect_retained_setup()
            with setup_lock():
                configure(args, expected=expected)
    except (Exception, KeyboardInterrupt) as error:  # noqa: BLE001 - never expose private subprocess diagnostics
        diagnostics.failure(error)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
