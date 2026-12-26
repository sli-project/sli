"""Bounded native fresh/reinstall/remove lifecycle; upgrades require N12 coordinator.

This file also runs with Debian's stdlib-only Python from /usr/lib/sli.
Never invoke APT/dpkg here: maintainer scripts already hold their locks.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager, suppress
from datetime import datetime, timezone
from pathlib import Path

try:
    from deploy.linux.native_preinstall import GuardError, ensure_directory, recovery_required, require_no_reuse_claim
except ModuleNotFoundError:  # stdlib-only installed/recovery helper under -I.
    import importlib.util
    _permissions_spec = importlib.util.spec_from_file_location(
        "sli_native_preinstall", Path(__file__).with_name("native_preinstall.py"))
    _permissions = importlib.util.module_from_spec(_permissions_spec)
    _permissions_spec.loader.exec_module(_permissions)
    GuardError = _permissions.GuardError
    ensure_directory = _permissions.ensure_directory
    recovery_required = _permissions.recovery_required
    require_no_reuse_claim = _permissions.require_no_reuse_claim


RELEASES = Path("/opt/sli/releases")
RUNTIMES = Path("/opt/sli/runtimes")
CURRENT = Path("/opt/sli/current")
STATE = Path("/var/lib/sli/state")
RECOVERY = Path("/var/lib/sli/recovery")
SECRETS = Path("/etc/sli/secrets")
SITE = Path("/etc/sli/site.toml")
OFFLINE_CA_DIRECTORY = Path("/var/lib/sli-ca-offline")
PUBLIC_TLS_CA = Path('/var/lib/sli/tls-ca.crt')
TLS_ROLLOVER_NOTICE = ('The server certificate will switch to a renewable one after all agents confirm '
                       'the new CA; see System Status.')
BACKUP_TIMER = 'sli-backup.timer'
ENABLED_BACKUP_SCHEDULES = {'enabled', 'enabled-runtime'}
AGENT_SECRETS = ("agent_root_certificate", "agent_issuer_certificate", "agent_issuer_key", "agent_mtls_ca")
FAILURE_CODES = frozenset({
    "native_site_operation_stall_invalid",
    "native_agents_secrets_missing", "native_agents_secrets_invalid", "native_site_agents_invalid",
    "native_site_backup_root_invalid", "native_site_toml_invalid", "native_site_setting_unsupported",
    "native_backup_root_invalid", "native_backup_root_untrusted", "native_backup_root_same_device",
    "native_backup_root_insufficient_space", "native_backup_root_mount_mismatch", "native_backup_root_target_not_empty",
    "native_backup_schedule_unconfirmed",
    "native_agents_reconfigure_site_mismatch", "native_agents_reconfigure_pending",
    "native_agents_reconfigure_conflict", "native_site_reconfigure_requires_coordinator",
})


def require(condition, code):
    if not condition:
        raise RuntimeError(code)


def destination_fingerprint(policy):
    """Only compare one attempt. The configured path determines the archive location."""
    selection = None if policy is None else [policy['enabled'], policy['path'], policy['identity']]
    return hashlib.sha256(json.dumps(selection, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def operations():
    try:
        from deploy.linux import operation_wait
    except ModuleNotFoundError:  # stdlib-only sli-setup helper under -I
        import importlib.util
        spec = importlib.util.spec_from_file_location('sli_operation_wait', Path(__file__).with_name('operation_wait.py'))
        operation_wait = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(operation_wait)
    return operation_wait


def setup_watch():
    """One migration pass over this dataset, followed by service acceptance.

    Inner migration watches account for individual SQL files. This outer watch
    covers orchestration which can otherwise block before reaching any of them.
    Its silence allowance matches migration's configured allowance, not apt's
    elapsed wall time. Real inner progress renews it.
    """
    try:
        from deploy.linux import native_host as host
    except ModuleNotFoundError:
        import importlib.util
        spec = importlib.util.spec_from_file_location('sli_native_host', Path(__file__).with_name('native_host.py'))
        host = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(host)
    size = host.Host().backup_space_estimate(Path('/var/backups/sli/native'))['source_bytes']
    return operations().Watch('migration_setup', minimum=0, size=size, native=True,
                              history=operations().readiness_history(), work_path=Path(host.MOUNT))


@contextmanager
def setup_deadline():
    with operations().deadline(setup_watch()):
        yield


def configure_guarded(release, *, operation_locked=False, retained_check=None):
    """A timed out reinstall may restart only the same accepted, unchanged DB.

    Setup verifies the saved intent before retrying first start. Schema-changing
    upgrades use the upgrade journal and its recovery checkpoint.
    """
    # Keep this decision across exceptions. A lost marker is not permission
    # to restart the previous target during timeout recovery.
    require_no_reuse_claim(STATE)
    marker = STATE / 'reuse-package.json'
    retained = retained_check is not None or (operation_locked and (marker.is_symlink() or marker.exists()))
    if retained:
        require(operation_locked and retained_check is not None, 'native_install_interrupted_requires_recovery')
        retained_check(intent_only=True)
    previous = None
    if (STATE / 'installed.json').exists() and (STATE / 'package-install.json').exists():
        receipt = json.loads(trusted(STATE / 'package-install.json'))
        installed = json.loads(trusted(STATE / 'installed.json'))
        root, _, digest = inventory(release)
        if (receipt.get('status') == 'configured' and receipt.get('release') == release
                and installed.get('release') == str(root) and installed.get('manifest_sha256') == digest
                and CURRENT.resolve(strict=True) == root):
            previous = receipt
    try:
        with setup_deadline():
            if retained:
                configure(release, operation_locked=True, retained_check=retained_check)
            else:
                configure(release, operation_locked=operation_locked)
    except operations().OperationTimeout:
        # Retained setup must finish acceptance before we can restart the target.
        if previous is not None and not retained and not (operation_locked and (marker.exists() or marker.is_symlink())):
            from deploy.linux import native_runtime as runtime, native_upgrade
            runtime.no_transaction()
            atomic(STATE / 'package-install.json', previous)
            schedule = backup_schedule()
            native_upgrade.start_checked()
            command(['systemctl', 'enable', '--now', 'sli.target'])
            start_backup_schedule(schedule)
        raise


def trusted_path(path):
    for item in (path, *path.parents):
        info = item.lstat()
        require(not item.is_symlink() and info.st_uid == 0 and not info.st_mode & 0o022,
                "native_install_untrusted_path")
    require(path.is_file(), "native_install_file_required")
    return path


def trusted(path):
    return trusted_path(path).read_bytes()


def atomic(path, value):
    ensure_directory(path.parent, 0o700)
    require(not path.is_symlink(), "native_install_symlink")
    fd, temporary = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(value, stream, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(temporary).unlink(missing_ok=True)


class UnitCommandFailure(RuntimeError):
    def __init__(self, unit, exit_code, line, *, code='native_install_command_failed'):
        super().__init__(code)
        self.detail = {'unit': unit, 'exit_code': exit_code, 'error': line}


def command(argv, *, cwd=None, env=None, timeout=120):
    if len(argv) >= 2 and argv[-2:] == ['deploy.linux.entrypoint', 'migrate']:
        from deploy.linux import backup, native_backup, operation_wait
        import uuid

        with native_backup.environment(env or environment()), backup.pg_passfile() as passfile:
            with backup.pg_connect(passfile, 'postgres', autocommit=True) as connection:
                size = connection.execute("SELECT pg_database_size('sli')").fetchone()[0]
            watch = operation_wait.Watch('migration_run', minimum=21600, size=size,
                                         history=operation_wait.history_path(), native=True)
            application = 'sli_migration_' + uuid.uuid4().hex
            child_env = dict(env or environment(), PGAPPNAME=application)
            with tempfile.TemporaryFile() as output:
                process = subprocess.Popen(argv, cwd=cwd, env=child_env, stdout=output, stderr=output,
                                           start_new_session=os.name == 'posix',
                                           **({'pass_fds': operations().progress_fds()} if os.name == 'posix' else {}))
                process.sli_process_group = os.name == 'posix'
                operation_wait.wait_process(process, watch,
                    lambda: operation_wait.postgres_probe(passfile, application))
                if process.returncode:
                    output.seek(0, os.SEEK_END)
                    output.seek(max(0, output.tell() - 4096))
                    codes = output.read(4096).decode('utf-8', errors='replace').splitlines()
                    for code in ('operation_stalled', 'operation_deadline_exceeded'):
                        if code in codes:
                            raise RuntimeError(code)
            require(process.returncode == 0, 'native_install_command_failed')
            watch.success()
        return
    result = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, timeout=timeout, check=False,
                            **({'pass_fds': operations().progress_fds()} if os.name == 'posix' else {}))
    if result.returncode:
        # Name the program and its last error lines; arguments may carry
        # configuration, so they are never logged.
        program = Path(argv[0]).name + (" " + argv[1] if len(argv) > 1 and argv[1] in {"start", "stop", "restart",
                                                                                      "enable", "disable", "daemon-reload"} else "")
        lines = result.stderr[-4096:].decode("utf-8", errors="replace").strip().splitlines()
        # Keep recognized reason codes and validated systemctl messages.
        reason = re.compile(r"(?:[A-Za-z_.]+Error: )?native_[a-z_]+(?:: \S+)?")
        conflict_prefix = "native_existing_configuration_conflict: "
        lines = [line for line in lines if conflict_prefix not in line]
        tail = [line for line in lines if reason.fullmatch(line.strip())][-3:]
        wire_prefix = conflict_prefix.encode()
        if wire_prefix in result.stderr:
            from deploy.linux.native_host import SYSTEMD_PATH

            managed_files = {"/etc/postgresql-common/createcluster.conf", "/etc/sli/runtime.json",
                             "/usr/lib/sli/native_runtime.py", "/usr/lib/tmpfiles.d/sli-runtime.conf"}
            for line in dict.fromkeys(result.stderr.splitlines()):
                if line.startswith(wire_prefix):
                    path = line[len(wire_prefix):].decode("utf-8", errors="replace")
                    if path in managed_files or (len(path) <= 300 and SYSTEMD_PATH.fullmatch(path)):
                        print(conflict_prefix + path, file=sys.stderr, flush=True)
        if Path(argv[0]).name == 'systemctl':
            units = [unit for unit in argv[2:] if re.fullmatch(r'sli-[a-z0-9-]+\.(?:service|target|timer)', unit)]
            for unit in units:
                known = (f'Job for {unit} failed because the control process exited with error code.',
                         f'Job for {unit} failed because a timeout was exceeded.',
                         f'Unit {unit} not found.', f'Unit {unit} not loaded.',
                         f"A dependency job for {unit} failed. See 'journalctl -xe' for details.")
                line = next((line for line in lines if line in known), None)
                if line is not None or len(units) == 1:
                    line = line or f'{program} {unit} failed with exit code {result.returncode}.'
                    print(line, file=sys.stderr, flush=True)
                    raise UnitCommandFailure(unit, result.returncode, line)
        elif Path(argv[0]).name in {"systemd-run", "systemd-tmpfiles"}:
            tail += lines[-3:]
        print("native_install_command_failed: " + program + " exit=" + str(result.returncode)
              + "".join("\n  " + line[:240] for line in tail), file=sys.stderr, flush=True)
    require(result.returncode == 0, "native_install_command_failed")
    operations().made_progress()


def backup_schedule(*, active_only=False):
    result = subprocess.run(['systemctl', 'show', BACKUP_TIMER, '--no-pager',
                             '--property=LoadState,UnitFileState,ActiveState'],
                            capture_output=True, text=True, check=False, timeout=5,
                            env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
    state = dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)
    if state.get('LoadState') == 'not-found' and not state.get('UnitFileState'):
        return 'not-found'
    mode = state.get('UnitFileState')
    require(result.returncode == 0 and bool(state.get('LoadState')) and bool(mode),
            'native_backup_schedule_unconfirmed')
    if active_only and state.get('ActiveState') != 'active':
        return 'inactive'
    return mode


def start_backup_schedule(schedule, *, require_readable_policy=False, retained_check=None):
    # Only the settings coordinator may create a boot link. Fencing stops
    # the timer without removing links or masks.
    if schedule in ENABLED_BACKUP_SCHEDULES:
        from deploy.linux.native_backup_settings import SettingsError, read_policy

        try:
            policy = read_policy()
        except SettingsError:
            if require_readable_policy:
                raise RuntimeError('native_backup_schedule_unconfirmed') from None
            return
        if retained_check is not None:
            retained_check(intent_only=True, policy_fingerprint=destination_fingerprint(policy))
        if policy is not None and not policy['enabled']:
            return
        if retained_check is not None:
            retained_check()
            require(backup_schedule() == schedule, 'native_backup_schedule_unconfirmed')
        command(['systemctl', 'start', BACKUP_TIMER])


def undo_legacy_backup_enable(schedule):
    # Downgrading can execute a package's older postinst, which enabled this
    # timer unconditionally. Do not touch links in normal upgrade recovery.
    if schedule in {'disabled', 'not-found'} and backup_schedule() in ENABLED_BACKUP_SCHEDULES:
        command(['systemctl', 'disable', '--now', BACKUP_TIMER])


def inventory(release):
    require(re.fullmatch(r"[a-z0-9][a-z0-9.+-]{0,63}", release), "native_install_release_invalid")
    root = RELEASES / release
    inventory_path = root / "native-runtime.json"
    try:
        raw = trusted(inventory_path)
    except FileNotFoundError:
        raise GuardError("native_install_inventory_missing", inventory_path, "staged SLI release inventory is missing",
                         f"From the matching beta kit run sudo apt install --reinstall ./sli-release-{release}_*_amd64.deb, "
                         "then sudo dpkg --configure -a") from None
    try:
        manifest = json.loads(raw)
    except ValueError:
        raise RuntimeError("native_install_inventory_invalid") from None
    require(isinstance(manifest, dict) and manifest.get("schema_version") == 1 and manifest.get("migration_ledger")
            and manifest.get("plugins") and manifest.get("roles") and isinstance(manifest.get("python"), str)
            and isinstance(manifest.get("python_sha256"), str), "native_install_inventory_invalid")
    python = Path(manifest["python"])
    require(python.is_relative_to(RUNTIMES) and len(python.relative_to(RUNTIMES).parts) == 3
            and re.fullmatch(r"[a-z0-9][a-z0-9.+-]{0,63}", python.parent.parent.name)
            and python.parent.name == "bin" and python.name == "python3.14",
            "native_install_runtime_invalid")
    package = f"sli-runtime-{python.parent.parent.name}"
    remedy = (f"From the matching beta kit run sudo apt install --reinstall ./{package}_*_amd64.deb, "
              "then sudo dpkg --configure -a")
    try:
        content = trusted(python)
    except FileNotFoundError:
        raise GuardError("native_install_runtime_missing", python, "required SLI runtime executable is missing", remedy) from None
    except RuntimeError as error:
        if str(error) not in {"native_install_untrusted_path", "native_install_file_required"}:
            raise
        raise GuardError(str(error), python, "SLI runtime path is not a trusted regular file", remedy) from None
    if hashlib.sha256(content).hexdigest() != manifest["python_sha256"] or not os.access(python, os.X_OK):
        raise GuardError("native_install_runtime_mismatch", python, "SLI runtime is modified or not executable", remedy)
    return root, manifest, hashlib.sha256(raw).hexdigest()


def environment():
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8",
           "SLI_DEPLOYMENT_MODE": "native", "ADLOG_DB_BACKEND": "postgres",
           "SLI_INSTALL_DOMAIN": "example.invalid",
           # The bootstrap placeholder is not an administrator-selected report domain.
           "SLI_INSTALL_SEED_REPORT_DOMAIN": "0",
           "SLI_CORE_JOB_WORKSTATIONS_RETENTION": os.environ.get("SLI_CORE_JOB_WORKSTATIONS_RETENTION", "0"),
           "SLI_CORE_JOB_WORKSTATIONS_PROJECTION": os.environ.get("SLI_CORE_JOB_WORKSTATIONS_PROJECTION", "0"),
           "ADLOG_HISTORY_READ_MODE": "disabled"}
    names = {"SLI_PG_ADMIN_PASSWORD": "postgres_password", "SLI_PLATFORM_OWNER_PASSWORD": "platform_owner_password",
             "SLI_NOTIFICATION_DB_PASSWORD": "notification_db_password",
             "SLI_REPORT_PRODUCER_PG_PASSWORD": "report_producer_password",
             "ADLOG_SEMANTIC_WORKER_PASSWORD": "semantic_password", "ADLOG_STORAGE_V2_WORKER_PASSWORD": "storage_password",
             "ADLOG_AD_CONTEXT_WORKER_PASSWORD": "context_password"}
    names.update(ADLOG_STORAGE_LIFECYCLE_PASSWORD="storage_lifecycle_password",
                 ADLOG_STORAGE_LIFECYCLE_DELETE_PASSWORD="storage_lifecycle_delete_password")
    names.update({f"SLI_JOB_{purpose.upper()}_LIGHT_PASSWORD": f"job_{purpose}_light"
                  for purpose in ("dispatcher", "executor", "publisher")})
    env.update({key + "_FILE": str(SECRETS / value) for key, value in names.items()})
    env.update({key: os.environ[key] for key in ('INVOCATION_ID', 'NOTIFY_SOCKET', 'WATCHDOG_PID', 'WATCHDOG_USEC')
                if key in os.environ})
    if operations().progress_fds():
        env[operations().PROGRESS_FD] = os.environ[operations().PROGRESS_FD]
    return env


def site_configuration():
    from deploy.linux.native_clickhouse_endpoint import parse_site
    return parse_site(trusted(SITE).decode("utf-8") if SITE.exists() or SITE.is_symlink() else "")


def site_digest(site):
    # Certificate aliases do not reconfigure storage, ingress or agents.
    return hashlib.sha256(json.dumps({key: value for key, value in site.items() if key != 'extra_names'},
                                     sort_keys=True).encode()).hexdigest()


def tls_provision_arguments(site):
    from deploy.linux import native_clickhouse_endpoint as ch, native_host as host

    return ch.tls_arguments(ch.tls_names(site, host.run))


def refresh_tls(*, aliases=(), activate=None, restage=False, stage_legacy=True):
    """Caller serializes certificate changes with backup, restore and upgrade."""
    from deploy.linux import native_clickhouse_endpoint as ch, native_host as host, sli_secrets
    from deploy.linux.native_setup import render_site, replace_text

    staged = restage or sli_secrets.tls_rollover_pending(SECRETS, OFFLINE_CA_DIRECTORY)
    if not staged:
        try:
            sli_secrets.tls_ca_key_path(SECRETS, OFFLINE_CA_DIRECTORY)
        except sli_secrets.SecretError as error:
            if str(error) != 'tls_ca_key_missing':
                raise
            if not stage_legacy:
                return 'current'
            staged = True
    site = site_configuration()
    if staged and stage_legacy and not aliases and not site.get('extra_names'):
        # The legacy URL can be https://sli even when server_name is an IP.
        aliases = ('sli',)
    if aliases:
        existing = site.get('extra_names', [])
        updated = ch.extra_names(list(dict.fromkeys([*existing, *aliases])))
        if updated != existing:
            site['extra_names'] = updated
            if SITE.exists():
                replace_text(SITE, render_site(site), mode=stat.S_IMODE(SITE.stat().st_mode))
            else:
                host.Host().write(str(SITE), render_site(site))
    names = ch.tls_names(site, host.run)
    if staged:
        sli_secrets.stage_tls_rollover(SECRETS, names, offline_root_dir=OFFLINE_CA_DIRECTORY,
                                       activate=None if activate is None else lambda: reload_tls_api(activate),
                                       replace=restage)
        return 'staged'
    changed = sli_secrets.renew_tls(SECRETS, names,
                                    offline_root_dir=OFFLINE_CA_DIRECTORY, activate=activate)
    return 'renewed' if changed else 'current'


def restart_api():
    from deploy.linux import native_runtime as runtime
    from deploy.linux.native_upgrade import UPGRADE_API_READY_SECONDS

    command(['systemctl', 'restart', runtime.dotnet_unit_name('api')])
    wait_api(runtime.configuration(), startup_timeout=UPGRADE_API_READY_SECONDS)


def reload_tls_api(activate):
    command(['systemctl', 'daemon-reload'])
    activate()


def publish_public_tls_ca(ca):
    from deploy.linux import native_host as host
    from deploy.linux.native_setup import replace_text

    if PUBLIC_TLS_CA.exists() or PUBLIC_TLS_CA.is_symlink():
        replace_text(PUBLIC_TLS_CA, ca.decode('ascii'), mode=0o644)
    else:
        host.Host().write(str(PUBLIC_TLS_CA), ca.decode('ascii'), 0o644)


def tls_rollover_ready(sha256):
    import psycopg

    from deploy.linux import native_host as host

    try:
        with psycopg.connect(host='127.0.0.1', port=5432, dbname='sli', user='adlog_user',
                             password=host.credential('runtime_password'), connect_timeout=3,
                             options='-c statement_timeout=3000 -c default_transaction_read_only=on') as connection:
            return connection.execute('select public.server_trust_rollover_ready582(%s)', (sha256,)).fetchone()[0] is True
    except psycopg.errors.UndefinedFunction:
        return False
    except psycopg.Error:
        raise RuntimeError('native_tls_rollover_readiness_failed') from None


@contextmanager
def certificate_operation_lock(*, wait=False):
    from deploy.linux import native_backup
    from deploy.linux.native_upgrade import operation_lock

    try:
        native_backup.ROOT.lstat()
    except FileNotFoundError:
        # The administrative lock also exists before backup storage is set up.
        yield
    else:
        with operation_lock(native_backup.ROOT, wait=wait):
            yield


@contextmanager
def certificate_lock(*, wait=False):
    from deploy.linux import native_host as host

    with certificate_operation_lock(wait=wait), host.administrative_lock(wait=wait):
        yield


def refresh_live_tls(*, aliases=(), scheduled=False):
    from deploy.linux import native_runtime as runtime, sli_secrets

    stamp = runtime.RUN / 'tls-checked.json'
    daily = True
    if scheduled:
        try:
            daily = not 0 <= time.time() - trusted_path(stamp).stat().st_mtime < 86400
        except FileNotFoundError:
            pass
        pending = sli_secrets.tls_rollover_pending(SECRETS, OFFLINE_CA_DIRECTORY)
        if not (daily or pending):
            return 'current'
        try:
            receipt = json.loads(trusted(STATE / 'package-install.json'))
        except FileNotFoundError:
            return 'deferred'
        if receipt.get('status') != 'configured':
            return 'deferred'
    try:
        with certificate_lock(wait=not scheduled):
            runtime.no_transaction()
            replay = (OFFLINE_CA_DIRECTORY / sli_secrets.TLS_SWITCH_PENDING).exists()
            if (scheduled or replay) and sli_secrets.switch_tls_rollover(
                    SECRETS, offline_root_dir=OFFLINE_CA_DIRECTORY, ready=tls_rollover_ready,
                    publish_ca=publish_public_tls_ca, activate=lambda: reload_tls_api(restart_api)):
                return 'switched'
            if scheduled:
                if not daily and not (OFFLINE_CA_DIRECTORY / sli_secrets.TLS_STAGE_PENDING).exists():
                    return 'staged'
                result = refresh_tls(aliases=aliases, activate=restart_api, stage_legacy=False)
                atomic(stamp, {'result': result})
                return result
            return refresh_tls(aliases=aliases, activate=restart_api)
    except RuntimeError as error:
        if scheduled and str(error) in {'native_upgrade_operation_busy', 'native_host_busy'}:
            return 'deferred'
        raise


def refresh_live_tls_command(aliases):
    from deploy.linux.sli_secrets import SecretError

    sys.stdout.reconfigure(encoding='utf-8')
    try:
        print(refresh_live_tls(aliases=aliases))
    except (RuntimeError, ValueError) as error:
        reason = str(error)
        if isinstance(error, SecretError) and re.fullmatch(r'tls[a-z_]*(: [a-z_]+)?', reason):
            reason = 'native_' + reason.replace(': ', '_')
        if re.fullmatch(r'native_[a-z_]{1,100}', reason):
            print(reason)
        raise SystemExit(1) from None


def secret_metadata_valid(info):
    return (stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_gid == 10001
            and stat.S_IMODE(info.st_mode) == 0o640 and 0 < info.st_size <= 1024 * 1024)


def validate_agents(site):
    if not site.get("agents", False):
        return
    for name in AGENT_SECRETS:
        path = SECRETS / name
        require(path.exists(), "native_agents_secrets_missing")
        require(not path.is_symlink() and secret_metadata_valid(path.lstat()), "native_agents_secrets_invalid")
        try:
            trusted(path)
        except (OSError, RuntimeError):
            raise RuntimeError("native_agents_secrets_invalid") from None


def runtime_settings(site):
    from deploy.linux.native_clickhouse_endpoint import health_host, public_url
    validate_agents(site)
    address = site["bind"]
    url_host = health_host(address)
    return {"schema_version": 1, "profiles": ["light"], "radius_pilot": False,
            "agents": site.get("agents", False), "bind": address,
            "public_url": public_url(site),
            **({"https_port": site["https_port"]} if "https_port" in site else {}),
            **({"owner_setup": site["owner_setup"]} if "owner_setup" in site else {}),
            **({"notification_proxy": site["notification_proxy"]} if "notification_proxy" in site else {}),
            "health_url": f"https://{url_host}:{site.get('https_port', 8443)}/api/health/ready"}


def replace_managed(path, allowed, body):
    """Replace only a known rendered file; never remove configuration first."""
    info = path.lstat()
    require(info.st_uid == 0 and info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o644
            and trusted(path).decode("utf-8") in allowed, "native_agents_reconfigure_conflict")
    fd, temporary = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(body)
            stream.flush()
            os.fchown(stream.fileno(), 0, 0)
            os.fchmod(stream.fileno(), 0o644)
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(temporary).unlink(missing_ok=True)


def reconfigure_agents(release):
    """Bounded agents-only reconfiguration, without SQL or checkpoint restore.

    Durable intent closes readiness while runtime settings are being published.
    Repeat this command with the same site.toml after interruption. A coherent
    publication is allowed through readiness; autostart returns only after health.
    """
    from deploy.linux import native_backup, native_upgrade
    from deploy.linux import native_host as host
    from deploy.linux import native_runtime as runtime

    site = site_configuration()
    validate_agents(site)
    desired = site_digest(site)
    with native_upgrade.operation_lock(native_backup.ROOT):
        root, _ = native_upgrade.preflight()
        require(root.name == release, "native_agents_reconfigure_conflict")
        with host.administrative_lock():
            runtime.no_transaction(agents_reconfigure=True)
            receipt = json.loads(trusted(STATE / "package-install.json"))
            require(receipt.get("status") == "configured" and receipt.get("release") == release,
                    "native_agents_reconfigure_conflict")
            intent_path = STATE / "agents-reconfigure.json"
            intent = json.loads(trusted(intent_path)) if intent_path.exists() else None
            if intent and intent.get("status") != "configured":
                require(intent.get("release") == release and intent.get("site_sha256") == desired,
                        "native_agents_reconfigure_pending")
                require(receipt.get("site_sha256") in {intent["old_site_sha256"], desired},
                        "native_agents_reconfigure_conflict")
            else:
                old = runtime.configuration()
                previous_site = dict(site, agents=old.get("agents", False))
                hashes = {site_digest(previous_site)}
                if not old.get("agents", False):
                    previous_site.pop("agents")
                    hashes.add(site_digest(previous_site))
                require(receipt.get("site_sha256") in hashes, "native_agents_reconfigure_site_mismatch")
                new = dict(old, agents=site.get("agents", False))
                intent = {"schema_version": 1, "release": release, "site_sha256": desired,
                          "old_site_sha256": receipt["site_sha256"], "status": "applying",
                          "old_runtime": trusted(runtime.CONFIG).decode("utf-8"),
                          "new_runtime": json.dumps(new, sort_keys=True) + "\n"}
            # Refuse local edits before stopping anything, including after interruption.
            require(trusted(runtime.CONFIG).decode("utf-8") in {intent["old_runtime"], intent["new_runtime"]},
                    "native_agents_reconfigure_conflict")
            schedule = backup_schedule()
            intent["status"] = "applying"
            atomic(intent_path, intent)
            command(["systemctl", "disable", "sli.target"])
            command(["systemctl", "stop", "sli-backup.timer", "sli-health.timer"])
            command(["systemctl", "stop", "sli-backup.service", "sli-backup-drill.service"], timeout=600)
            runtime.stop_writers()
            command(["systemctl", "stop", "sli-ready.service"])
            replace_managed(runtime.CONFIG, {intent["old_runtime"], intent["new_runtime"]}, intent["new_runtime"])
            receipt["site_sha256"] = desired
            atomic(STATE / "package-install.json", receipt)
            intent["status"] = "applied"
            atomic(intent_path, intent)
        try:
            command(["systemctl", "daemon-reload"])
            command(["systemctl", "start", "sli-ready.service"])
            command(["systemctl", "start", "sli-dotnet.target"])
            wait_api(runtime.configuration())
            wait_health()
            intent["status"] = "configured"
            atomic(intent_path, intent)
            command(["systemctl", "enable", "--now", "sli.target"])
            start_backup_schedule(schedule)
        except Exception:
            runtime.stop_writers()
            raise


def select(root):
    require(not CURRENT.exists() and not CURRENT.is_symlink(), "native_install_foreign_current")
    CURRENT.symlink_to(root)


def wait_api(config, *, startup_timeout=None):
    import ssl
    from urllib.error import URLError
    from urllib.request import urlopen

    context = ssl.create_default_context(cafile=str(SECRETS / "tls_ca"))
    operation = operations()
    watch = operation.Watch('api_ready', minimum=3600, history=operation.readiness_history(),
                            native=True, stall=startup_timeout)
    if startup_timeout is not None:
        # An API start has no intermediate progress signal. Allow the measured local
        # startup time plus the existing grace period, once, across all probes.
        # Watch rejects foreign or implausible samples and otherwise falls back
        # to the original grace period when no accepted timings are available.
        watch.stall = watch.limit
    delay = 1 if startup_timeout is not None else 30
    while True:
        started = time.monotonic()
        try:
            remaining = watch.check()
        except operation.OperationTimeout:
            raise RuntimeError('native_install_api_unready') from None
        try:
            with urlopen(config["health_url"], context=context, timeout=min(3, remaining)) as response:
                ready = response.status == 200
        except OSError as exc:
            if isinstance(exc, ssl.SSLCertVerificationError) or (
                isinstance(exc, URLError) and isinstance(exc.reason, ssl.SSLCertVerificationError)
            ):
                raise RuntimeError("native_api_tls_untrusted") from None
            ready = False
        if ready:
            watch.success()
            return
        remaining -= time.monotonic() - started
        if startup_timeout is not None and remaining > 1:
            remaining -= 1  # Leave time for one last probe within the startup budget.
        time.sleep(max(0, min(delay, remaining)))
        if startup_timeout is not None:
            delay = min(delay * 2, 4)


def worker_health_failures(runtime):
    from psycopg.conninfo import make_conninfo

    from deploy.linux.healthcheck import NATIVE_PG_DSN

    def postgres_dsn():
        password = trusted(SECRETS / 'runtime_password').decode('utf-8').rstrip('\r\n')
        return make_conninfo(NATIVE_PG_DSN, password=password)

    config = runtime.configuration()
    failures = {}
    for service in runtime.selected(config):
        healthy, reason = runtime.service_health(service, postgres_dsn=postgres_dsn, health_url=config['health_url'],
                                                 tls_ca=str(SECRETS / 'tls_ca'))
        if not healthy:
            failures[service] = reason
    return failures


def wait_health(*, check_services=None, allow_failed_workers=False):
    from deploy.linux import native_runtime as runtime

    operation = operations()
    watch = operation.Watch('workers_ready', minimum=3600, history=operation.readiness_history(), native=True)
    while True:
        try:
            command(["systemctl", "start", "sli-health.service"], timeout=30)
            if check_services is not None:
                check_services()
            watch.success()
            return
        except (RuntimeError, subprocess.TimeoutExpired) as error:
            failures = {}
            previous_workers_failed = False
            try:
                failures = worker_health_failures(runtime)
                if (allow_failed_workers and check_services is None and isinstance(error, RuntimeError)
                        and failures and all(failures.values())):
                    # The installed health unit can reject a failed heartbeat. Recheck its
                    # host, database, and release gates before accepting only that failure.
                    password = trusted(SECRETS / 'postgres_password').decode('utf-8').rstrip('\r\n')
                    runtime.ready(postgres_password=password)
                    previous_workers_failed = True
            except operation.OperationTimeout:
                raise
            except Exception:  # noqa: BLE001 - never expose configuration or SQL prose
                pass
            if previous_workers_failed:
                watch.success()
                for service, reason in failures.items():
                    print(f'native_upgrade_previous_worker_failed component={service} reason_code={reason}',
                          file=sys.stderr, flush=True)
                return
            pending = tuple(failures)
            try:
                watch.check(pending or ('health',), components=pending, component_reasons=failures)
            except RuntimeError:
                if isinstance(error, UnitCommandFailure):
                    if str(error) != 'native_install_command_failed':
                        raise error from None
                    detail = error.detail
                    raise UnitCommandFailure(detail['unit'], detail['exit_code'], detail['error'],
                                             code='native_install_workers_unhealthy') from None
                raise RuntimeError('native_install_workers_unhealthy') from None
            if not isinstance(error, subprocess.TimeoutExpired):
                time.sleep(30)


REINSTALL_FINALIZATION = ('backup.configure', 'preserve_recovery', 'configured', 'enable', 'start', 'resume', 'schedule')


def retained_acceptance(release, receipt, digest, operation_locked, *, retained_check=None):
    """Bind a retry to the retained install verified by reuse_existing under the operation lock."""
    refusal = 'native_install_interrupted_requires_recovery'
    if retained_check is None:
        marker = STATE / 'reuse-package.json'
        require(not operation_locked or not (marker.is_symlink() or marker.exists()), refusal)
        require('accepted_reinstall' not in receipt, refusal)
        return None
    require(operation_locked, refusal)
    retained_check(intent_only=True)
    from deploy.linux import native_upgrade

    # no_transaction admits committed while the coordinator is still restoring
    # services. A retained setup must not take over that work or package repair.
    for path in native_upgrade.TRANSACTIONS.iterdir():
        result = json.loads(trusted(path / 'result.json'))
        reconciled = (result.get('status') == 'rolled_back' and 'services_restored' not in result
                      and result.get('package_reconciliation_required') is False)
        require(result.get('transaction') == path.name and native_upgrade.finished_transaction(native_upgrade.Journal(path))
                and result.get('package_reconciliation_required', False) is False
                and (result.get('services_restored') is True or reconciled), 'native_transaction_pending')
    for name in ('reuse-package.json', 'pending-release.json'):
        current = json.loads(trusted(STATE / name))
        require(current == {'schema_version': 1, 'release': release} and type(current['schema_version']) is int, refusal)
    require(receipt.get('schema_version') == 1 and receipt.get('first_start_pending') is False, refusal)
    if receipt['status'] == 'configured':
        require('accepted_reinstall' not in receipt, refusal)
    else:
        require(receipt['status'] == 'failed' and receipt.get('failure_stage') in REINSTALL_FINALIZATION
                and isinstance(receipt.get('accepted_reinstall'), dict), refusal)
    return {
        'manifest_sha256': digest,
        'installed_sha256': hashlib.sha256(trusted(STATE / 'installed.json')).hexdigest(),
        'storage_sha256': hashlib.sha256(trusted(STATE / 'host-prepared.json')).hexdigest(),
        'recovery_sha256': hashlib.sha256(trusted(RECOVERY / release / 'recovery.json')).hexdigest(),
    }


def report_reinstall_failure(stage, error):
    from deploy.linux import native_upgrade

    # Never log exception text, unit output, paths or arbitrary class names.
    code = native_upgrade.failure_code(error)
    if isinstance(error, RuntimeError) and str(error) in FAILURE_CODES | {'native_existing_configuration_conflict'}:
        code = str(error)
    elif isinstance(error, subprocess.TimeoutExpired):
        code = 'native_install_command_timeout'
    elif isinstance(error, OSError):
        code = 'native_install_io_failed'
    print(f'native_reinstall_failed stage={stage} reason_code={code}', file=sys.stderr, flush=True)


def configure(release, *, operation_locked=False, retained_check=None):
    from deploy.linux import native_host as host
    from deploy.linux import native_runtime as runtime

    require_no_reuse_claim(STATE)
    root, manifest, digest = inventory(release)
    operating_system = platform.freedesktop_os_release()
    require(operating_system.get("ID") == "debian" and operating_system.get("VERSION_ID") == "13"
            and platform.machine() == "x86_64", "native_debian13_amd64_required")
    site = site_configuration()
    config = runtime_settings(site)
    receipt_base = {"schema_version": 1, "release": release,
                    "site_sha256": site_digest(site), "first_start_pending": True}
    preparation = {}
    reinstall = None
    machine = host.Host()
    def confirm_intent():
        if retained_check is not None:
            require(operation_locked, 'native_install_interrupted_requires_recovery')
            retained_check(intent_only=True)

    # Before any write: validate preparation, mount, service identities and inventory.
    confirm_intent()
    with host.administrative_lock():
        machine.receipt()
        confirm_intent()
        host.validate_identity()
        runtime.no_transaction()
        if "backup_root" in site:
            machine.validate_backup_root(site["backup_root"])
        installed_path = STATE / "installed.json"
        installed = json.loads(trusted(installed_path)) if installed_path.exists() else None
        require(retained_check is None or installed, 'native_install_interrupted_requires_recovery')
        if installed:
            require(installed.get("release") == str(root) and installed.get("manifest_sha256") == digest,
                    "native_upgrade_requires_coordinator")
            receipt = json.loads(trusted(STATE / "package-install.json"))
            require(receipt.get("status") in {"configured", "configuring", "failed"}
                    and receipt.get("release") == release,
                    "native_install_interrupted_requires_recovery")
            require(receipt.get("site_sha256") == receipt_base["site_sha256"], "native_site_reconfigure_requires_coordinator")
            require(CURRENT.resolve(strict=True) == root, "native_install_current_mismatch")
            reinstall = retained_acceptance(release, receipt, digest, operation_locked, retained_check=retained_check)
            receipt_base["first_start_pending"] = receipt["status"] != "configured" and reinstall is None
            if receipt_base["first_start_pending"]:
                # installed.json follows schema/runtime setup. Legacy receipts
                # lack the flag, but must match inventory/site and bootstrap owner.
                require(receipt.get("first_start_pending", True) is True and site.get("owner_setup"),
                        "native_install_interrupted_requires_recovery")
        else:
            require(not CURRENT.exists() and not CURRENT.is_symlink(), "native_install_foreign_current")
            intent = STATE / "package-install.json"
            prepared_postgres = None
            if intent.exists() or intent.is_symlink():
                previous = json.loads(trusted(intent))
                require(previous.get("schema_version") == 1 and previous.get("first_start_pending") is True
                        and previous.get("status") in {"failed", "configuring"}
                        and previous.get("release") == release
                        and previous.get("site_sha256") == receipt_base["site_sha256"],
                        "native_install_interrupted_requires_recovery")
                prepared_postgres = previous.get('postgres_system_identifier')
            pgdata = Path(host.MOUNT) / 'pgdata'
            clickhouse = Path(host.MOUNT) / 'clickhouse'
            refusal = 'native_install_interrupted_requires_recovery' if intent.exists() else 'native_install_foreign_data'
            require(not clickhouse.exists() and not clickhouse.is_symlink(), refusal)
            if prepared_postgres is not None:
                # Only a cluster recorded before the service started can be reopened.
                require(previous.get('manifest_sha256') == digest and pgdata.is_dir() and not pgdata.is_symlink()
                        and machine.postgres_system_identifier() == prepared_postgres, refusal)
                preparation = {'manifest_sha256': digest, 'postgres_system_identifier': prepared_postgres}
            else:
                require(not pgdata.exists() and not pgdata.is_symlink(), refusal)
            atomic(intent, dict(receipt_base, **preparation, status="configuring"))
    resuming = bool(installed) and receipt_base["first_start_pending"]
    schedule = backup_schedule() if installed and not resuming else None
    if reinstall is not None:
        confirm_intent()
        reinstall['backup_schedule'] = schedule
        if receipt['status'] == 'failed':
            require(receipt['accepted_reinstall'] == reinstall, 'native_install_interrupted_requires_recovery')
    if resuming:
        # Fence any writers left by a killed first start before checking owner
        # activation. Do not hold the host lock while stopping dependent units.
        runtime.stop_writers()
        command(["systemctl", "stop", "sli-ready.service"])
        command(["systemctl", "start", *runtime.DATABASES])
        runtime.wait_databases()
        try:
            command([manifest["python"], "-I", "-B", str(root / "deploy/linux/native_setup.py"),
                     "--initial-admin", "check", release], cwd=root, env=environment())
        except RuntimeError:
            raise RuntimeError("native_install_interrupted_requires_recovery") from None
    writers_configured = bool(installed)
    stage = 'readiness'
    try:
        if not installed:
            if not preparation:
                with host.administrative_lock():
                    machine.configure()
                    preparation = {'manifest_sha256': digest,
                                   'postgres_system_identifier': machine.postgres_system_identifier()}
                    atomic(intent, dict(receipt_base, **preparation, status='configuring'))
            env = environment()
            if site.get("owner_setup"):
                env["SLI_NATIVE_OWNER_SETUP"] = "1"
            env["SLI_INSTALL_DOMAIN"] = site["domain_fqdn"]
            python = manifest["python"]
            command([python, "-B", "-m", "deploy.linux.sli_secrets", "ensure", "--directory", str(SECRETS),
                     '--offline-root-dir', str(OFFLINE_CA_DIRECTORY), *tls_provision_arguments(site)], cwd=root, env=env)
            command(["systemctl", "start", *runtime.DATABASES])
            command(["systemctl", "start", "sli-bootstrap-pg.service"])
            runtime.wait_databases()
            command([python, "-B", "-m", "deploy.linux.entrypoint", "migrate"], cwd=root, env=env, timeout=None)
            if site.get("owner_setup"):
                command([python, "-I", "-B", str(root / "deploy/linux/native_setup.py"),
                         "--initial-admin", "prepare", release], cwd=root, env=env, timeout=None)
            if "cold_tablespace_root" in site:
                # Only a fresh, fenced database: existing data moves exclusively
                # through the explicit reversible maintenance command.
                with host.administrative_lock():
                    machine.place_cold_tables("apply")
            if "event_archive_volume" in site:
                runtime.configure(config, fresh_archive=site["event_archive_volume"])
            else:
                runtime.configure(config)
            writers_configured = True
            select(root)
            atomic(installed_path, dict(manifest, release=str(root), manifest_sha256=digest,
                                        installed_at_utc=datetime.now(timezone.utc).isoformat()))
            command(["systemctl", "daemon-reload"])
        else:
            require(CURRENT.resolve(strict=True) == root, "native_install_current_mismatch")
            # RemainAfterExit readiness must run again on reinstall, not reuse old success.
            if not resuming:
                confirm_intent()
                runtime.stop_writers()
                command(["systemctl", "stop", "sli-ready.service"])
                with ExitStack() as locks:
                    if not operation_locked:
                        locks.enter_context(certificate_operation_lock())
                    locks.enter_context(host.administrative_lock())
                    confirm_intent()
                    runtime.no_transaction()
                    if refresh_tls() == 'staged':
                        print(TLS_ROLLOVER_NOTICE, flush=True)
                        command(['systemctl', 'daemon-reload'])
            command(list(runtime.RESET_FAILED_UNITS))
        # The readiness adapter requires systemd-delivered administrative credentials.
        confirm_intent()
        command(["systemctl", "start", "sli-ready.service"])
        # Fresh candidates may run for acceptance, but must not autostart on reboot yet.
        confirm_intent()
        command(["systemctl", "start", "sli-dotnet.target"])
        config = runtime.configuration()
        wait_api(config)
        for service in runtime.selected(config):
            row = runtime.systemd(service)
            require(row.get("ActiveState") == "active" and int(row.get("MainPID", "0")) > 1,
                    "native_install_service_unready")
        stage = 'health'
        wait_health()
        stage = 'backup.configure'
        from deploy.linux import native_backup
        if retained_check is None:
            native_backup.configure()
        else:
            native_backup.configure(retained_check=retained_check)
        stage = 'preserve_recovery'
        confirm_intent()
        preserve_recovery(root, manifest, digest)
        stage = 'configured'
        confirm_intent()
        atomic(STATE / "package-install.json", dict(receipt_base, status="configured", first_start_pending=False))
        stage = 'enable'
        confirm_intent()
        command(["systemctl", "enable", "sli.target"])
        stage = 'start'
        confirm_intent()
        command(["systemctl", "start", "sli.target"])
        stage = 'resume'
        confirm_intent()
        command(["systemctl", "enable", "sli-upgrade-resume.timer"])
        stage = 'schedule'
        confirm_intent()
        if retained_check is not None:
            require(backup_schedule() == schedule, 'native_backup_schedule_unconfirmed')
            start_backup_schedule(schedule, require_readable_policy=True, retained_check=retained_check)
            retained_check()
        else:
            start_backup_schedule(schedule, require_readable_policy=False)
    except Exception as error:
        failure = dict(receipt_base, **preparation, status="failed")
        if reinstall is not None:
            with suppress(OSError, ValueError):
                report_reinstall_failure(stage, error)
        stopped = False
        try:
            if writers_configured:
                backups_stopped = True
                for argv in (["disable", "--now", BACKUP_TIMER] if schedule is None else ["stop", BACKUP_TIMER],
                             ["stop", "sli-backup.service"], ["stop", "sli-backup-drill.service"]):
                    # A first start can fail before these units exist. Cleanup must
                    # still stop the writers and must not replace the original error.
                    try:
                        command(["systemctl", *argv], timeout=600)
                    except (RuntimeError, subprocess.TimeoutExpired):
                        backups_stopped = False
                runtime.stop_writers()
                stopped = backups_stopped
        finally:
            # Only grant a retry after fencing writers and disabling autostart.
            # A cleanup failure still publishes failed without the retry proof.
            try:
                if reinstall is not None:
                    command(["systemctl", "disable", "sli.target"])
                    if stopped and stage in REINSTALL_FINALIZATION:
                        failure.update(accepted_reinstall=reinstall, failure_stage=stage)
            finally:
                atomic(STATE / "package-install.json", failure)
            if writers_configured and reinstall is None:
                command(["systemctl", "disable", "sli.target"])
        raise



def preserve_recovery(root, manifest, digest, *, staging=None):
    from deploy.linux import native_upgrade, operation_wait

    release = root.name
    # Preserve the exact accepted management code and inventory for N12.
    ensure_directory(RECOVERY, 0o700)
    destination = RECOVERY / release
    if staging is not None:
        # A fresh restore only publishes a complete, verified recovery tree.
        if staging.exists() or staging.is_symlink():
            operation_wait.remove_tree(staging)
        if destination.exists() or destination.is_symlink():
            native_upgrade.sync_tree(RECOVERY, recursive=False)
            staging = None
        else:
            ensure_directory(staging, 0o700)
    else:
        require(not destination.is_symlink(), "native_install_symlink")
        seal = destination / "recovery.json"
        if destination.exists() and not seal.exists() and not seal.is_symlink():
            operation_wait.remove_tree(destination)
    recovery = (staging or RECOVERY) / release
    ensure_directory(recovery, 0o700)
    for name in ("native_host.py", "native_runtime.py", "native_install.py", "native_backup.py", "native_upgrade.py",
                 "native_clickhouse_endpoint.py", "native_preinstall.py", "native_remove.py", "native_pins.json",
                 "backup_policy.py", "operation_wait.py"):
        helper = recovery / name
        body = trusted(root / "deploy/linux" / name)
        if helper.exists():
            require(trusted(helper) == body, "native_recovery_conflict")
        else:
            with helper.open("xb") as stream:
                stream.write(body)
                stream.flush()
                os.fsync(stream.fileno())
            helper.chmod(0o600)
    installed = json.loads(trusted(STATE / "installed.json"))
    recovery_receipt = dict(manifest, release=str(root), manifest_sha256=digest)
    if installed.get("installed_at_utc") is not None:
        recovery_receipt["installed_at_utc"] = installed["installed_at_utc"]
    atomic(recovery / "installed.json", recovery_receipt)
    if staging is None:
        native_upgrade.save_recovery(root, manifest, digest)
    else:
        native_upgrade.save_recovery(root, manifest, digest, recovery_root=staging)
        recovery.rename(destination)
        staging.rmdir()
        native_upgrade.sync_tree(RECOVERY, recursive=False)

def remove():
    command(["/usr/sbin/sli-remove", "--stop-services"], timeout=None)


def remove_unfinished():
    if not (STATE / "package-install.json").exists():
        return  # Setup never tried to start a database or application units.
    try:
        from deploy.linux import native_runtime as runtime
    except ModuleNotFoundError:
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            'sli_native_runtime', Path(__file__).with_name('native_runtime.py'))
        runtime = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runtime)
    if CURRENT.is_symlink():
        runtime.stop_writers()
    # An interrupted configure can leave PostgreSQL running before publishing
    # the registry. Only request stop jobs for the units systemd has loaded.
    controls = ('sli-ready.service', 'sli-health.timer', 'sli-health.service',
                'sli-bootstrap-pg.service')
    ordered = (*controls, *runtime.DATABASES)
    query = ['systemctl', 'list-units', '--all', '--plain', '--no-legend', '--no-pager', *ordered]
    result = subprocess.run(query, check=True, capture_output=True, text=True)
    loaded = {row.split()[0] for row in result.stdout.splitlines() if row.split()}
    if units := [name for name in ordered if name in loaded]:
        command(['systemctl', 'stop', *units], timeout=180)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("stage", "configure", "remove", "reconfigure-agents"))
    parser.add_argument("release", nargs="?")
    args = parser.parse_args(argv)
    try:
        require(os.geteuid() == 0, "native_root_required")
        os.umask(0o022)
        release = args.release
        if args.action in {"stage", "configure"}:
            require_no_reuse_claim(STATE)
        if args.action == "stage":
            inventory(release)
            atomic(STATE / "pending-release.json", {"schema_version": 1, "release": release})
            if (STATE / "reuse-package.json").exists():
                print("Retained SLI installation found. Run sudo sli-setup to start it. / "
                      "Найдена сохранённая установка SLI. Запустите sudo sli-setup.")
            else:
                print("Packages installed. Run sudo sli-setup to configure and start SLI.")
            return 0
        if args.action == "reconfigure-agents" and release is None:
            installed = json.loads(trusted(STATE / "installed.json"))
            release = Path(installed["release"]).name
        if args.action == "remove":
            if (recovery_required(state=STATE, current=CURRENT, releases=RELEASES, recovery=RECOVERY)
                    or (not (STATE / "package-install.json").exists() and (STATE / "host-prepared.json").exists())):
                remove()
            else:
                remove_unfinished()
            print("native_install_verified")
            return 0
        root, manifest, _ = inventory(release)
        # Privileged imports come only from the root-owned immutable release.
        trusted(root / "deploy/linux/native_install.py")
        if Path(sys.executable) != Path(manifest["python"]):
            # Replace the stdlib launcher: no unbounded waiting parent in apt.
            os.chdir(root)
            os.execve(manifest['python'], [manifest['python'], '-I', '-B',
                      str(root / 'deploy/linux/native_install.py'), args.action, release], environment())
        else:
            sys.path.insert(0, str(root))
            if args.action == "configure":
                configure_guarded(release)
            else:
                reconfigure_agents(release)
    except Exception as error:  # noqa: BLE001 - never echo file/subprocess diagnostics
        import importlib.util
        spec = importlib.util.spec_from_file_location('sli_diagnostics', Path(__file__).with_name('native_diagnostics.py'))
        diagnostics = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(diagnostics)
        diagnostics.failure(error, default='native_install_failed')
        if str(error) in {'operation_stalled', 'operation_deadline_exceeded'}:
            print(str(error), file=sys.stderr)
        return 1
    print("native_install_verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
