"""Durable native upgrade preparation, APT activation and checkpoint recovery.

Preparation ends fenced at checkpoint_verified. Recovery uses the retained,
pinned private interpreter. A newer kit can supply the coordinator to finish
recovery after the previous release's checkpoint has been restored.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True

try:
    from deploy.linux.native_preinstall import (
        cleanup_bytecode,
        ensure_directory,
        require_no_reuse_claim,
    )
except ModuleNotFoundError:  # stdlib-only installed/recovery helper under -I.
    import importlib.util
    _permissions_spec = importlib.util.spec_from_file_location(
        "sli_native_preinstall", Path(__file__).with_name("native_preinstall.py"))
    _permissions = importlib.util.module_from_spec(_permissions_spec)
    _permissions_spec.loader.exec_module(_permissions)
    ensure_directory = _permissions.ensure_directory
    cleanup_bytecode = _permissions.cleanup_bytecode
    require_no_reuse_claim = _permissions.require_no_reuse_claim


TRANSACTIONS = Path('/var/lib/sli/transactions')
RECOVERY = Path('/var/lib/sli/recovery')
UNITS = Path('/usr/lib/systemd/system')
OVERRIDES = Path('/etc/systemd/system')
RUNTIME_HELPER = Path('/usr/lib/sli/native_runtime.py')
VOLATILE_UNITS = Path('/run/systemd/system')
POSTGRES_CONFIG = Path('/etc/postgresql/18/sli')
# The stand API listened 5 seconds after the target began starting. Allow 10 more seconds.
UPGRADE_API_READY_SECONDS = 5 + 10
# The stand still reported a busy transaction 45 seconds after worker query
# cancellation. Give PostgreSQL that observed shutdown interval plus 15 seconds.
PG_DRAIN_SECONDS = 45 + 15
TERMINAL = {'committed', 'rolled_back', 'failed', 'aborted_before_checkpoint'}
NEXT = {'preflight': {'fenced', 'recovering'}, 'fenced': {'checkpoint_verified', 'recovering'},
        'checkpoint_verified': {'migrating', 'recovering'},
        'migrating': {'candidate_testing', 'recovering'}, 'candidate_testing': {'committed', 'recovering'},
        'recovering': {'candidate_testing', 'rolled_back', 'failed'}}


def require(condition, code='native_upgrade_invalid'):
    if not condition:
        raise RuntimeError(code)


FAILURE_MESSAGES = {
    'native_database_filesystem_readonly': 'Cannot confirm write access to the database filesystem / Не подтверждена доступность файловой системы БД для записи.',
    'native_reuse_installation_required': 'A complete retained SLI installation is required / Требуется полная сохранённая установка SLI.',
    'native_reuse_coordinator_mismatch': 'Run sli-setup --reuse-existing from the newly installed package / Запустите sli-setup --reuse-existing из нового комплекта.',
    'native_reuse_readiness_failed': 'Retained databases failed readiness; preserve state and inspect the reuse check unit / Сохранённые БД не прошли проверку; сохраните данные и проверьте службу sli-reuse-check.',
    'native_transaction_pending': 'An unfinished transaction requires recovery; do not remove its journal / Незавершённая транзакция требует восстановления; не удаляйте журнал.',
    'native_service_user_conflict': 'Retained service account identity differs / Идентичность служебной учётной записи не совпадает.',
    'native_secret_group_conflict': 'Retained secret group identity differs / Идентичность группы секретов не совпадает.',
    'native_install_interrupted_requires_recovery': 'The retained install receipt is incomplete; recovery is required / Сохранённая установка неполная; требуется восстановление.',
    'native_setup_configuration_conflict': 'Retained site settings differ from the accepted receipt / Настройки не совпадают с принятой установкой.',
    'native_site_operation_stall_invalid': 'operation_stall_minutes must be an integer from 1 to 180 / operation_stall_minutes: целое число от 1 до 180.',
    'operation_stalled': 'Operation made no progress; inspect the reported step and last progress time / Нет прогресса: проверьте указанный шаг и время последнего прогресса.',
    'operation_deadline_exceeded': 'Machine safety limit reached; inspect the reported step / Достигнут страховочный предел машины: проверьте указанный шаг.',
    'native_writers_still_running': 'An application writer still has a live PID or a populated cgroup.',
    'native_cgroup_invalid': 'An application unit reported an invalid cgroup path.',
    'native_upgrade_pg_busy': 'PostgreSQL still has an active application transaction.',
    'native_upgrade_ch_busy': 'ClickHouse still has an active query or mutation.',
    'native_upgrade_checkpoint_storage_invalid': 'The checkpoint storage path is invalid.',
    'native_upgrade_checkpoint_mismatch': 'The checkpoint manifest does not match the transaction.',
    'native_upgrade_configuration_inventory_changed': 'Configuration files differ from the checkpoint / Состав файлов конфигурации отличается от контрольной копии.',
    'native_backup_inventory_invalid': 'The protected configuration inventory is unsafe / Небезопасный состав или права файлов конфигурации.',
    'native_upgrade_checkpoint_unverified': 'Checkpoint verification is missing or does not match this transaction / Проверка контрольной копии не подтверждена или не соответствует транзакции.',
    'native_upgrade_fence_failed': 'Application fencing failed before the checkpoint; the previous release was retained.',
    'native_upgrade_checkpoint_failed': 'Checkpoint preparation failed; the previous release was retained.',
    'native_upgrade_restart_failed': 'Preparation was aborted before the checkpoint, but restarting the previous release failed; retry recovery.',
    'native_upgrade_operation_busy': 'A backup, restore drill or another upgrade is running. Retry the upgrade after it finishes.',
    'native_host_busy': 'Another native administrative operation is running. Retry the upgrade after it finishes.',
    'native_backup_secret_missing': 'A required online backup credential is missing.',
    'native_backup_separate_volume_required': 'Backups require a separate volume with sufficient free space.',
    'native_install_api_unready': 'The candidate API did not become ready.',
    'native_api_tls_untrusted': 'The candidate API TLS certificate failed verification.',
    'native_install_workers_unhealthy': 'The candidate worker health checks did not pass.',
    'native_install_command_failed': 'A required native service or migration command failed.',
    'native_install_service_unready': 'A required application service is not running.',
    'native_upgrade_service_unready': 'A required application service is not running.',
    'native_recovery_conflict': 'A retained recovery helper differs from the accepted release.',
    'native_recovery_hash_mismatch': 'The retained recovery files do not match their verified inventory.',
    'native_upgrade_incompatible_inventory': 'The releases have incompatible runtime or database inventories.',
    'native_upgrade_migration_not_authorized': 'The release does not authorize this database migration.',
    'native_pg_sql_inventory_mismatch': 'PostgreSQL SQL differs from the package ledger / SQL PostgreSQL не совпадает с ledger пакета.',
    'native_pg_migration_sql_unsupported': 'PostgreSQL migration cannot join the atomic package transaction / Миграцию PostgreSQL нельзя включить в общую транзакцию обновления.',
    'native_pg_migration_checksum_mismatch': 'An applied PostgreSQL migration has a different SHA-256 / SHA-256 применённой миграции PostgreSQL не совпадает с пакетом.',
    'native_pg_migration_ledger_mismatch': 'PostgreSQL migration names or order differ from the package / Имена или порядок миграций PostgreSQL не совпадают с пакетом.',
    'native_pg_migration_readback_failed': 'PostgreSQL did not confirm the applied migration / PostgreSQL не подтвердил применённую миграцию.',
    'native_pg_migration_owner_required': 'PostgreSQL local peer access as postgres with schema owner membership is required / Требуется локальный peer-доступ postgres с правами владельца схемы.',
    'native_pg_migration_failed': 'PostgreSQL package migration failed over local peer access / Не удалось применить миграции пакета через локальный peer-доступ PostgreSQL.',
    'native_upgrade_reconciliation_required': 'The previous upgrade failed; explicit package reconciliation is required.',
    'native_upgrade_committed_no_rollback': 'The upgrade is committed; restoring its old checkpoint would lose new data.',
    'native_upgrade_no_previous_release': 'No completed update of this release is available to roll back.',
    'native_upgrade_previous_packages_unavailable': 'Run sudo sli-rollback with the path to the previous trusted Debian kit, or make that version available to APT.',
    'native_upgrade_rollback_package_failed': 'The previous data is restored. Check APT diagnostics and repeat sudo sli-rollback to finish installing the previous kit.',
    'native_upgrade_insufficient_space': 'There is not enough space for the checkpoint / Недостаточно места для контрольной копии.',
    'native_restore_insufficient_space': 'There is not enough space for the snapshot and safety backup / Недостаточно места для снимка и страховочной копии.',
    'native_restore_safety_backup_failed': 'Restore cancelled because the safety backup could not be created / Восстановление отменено, так как не удалось создать страховочную копию.',
    'native_upgrade_package_invalid': 'Invalid Debian package metadata / Некорректные метаданные пакета Debian.',
    'native_upgrade_runtime_helper_mismatch': 'The packaged runtime helper does not match the release manifest.',
    'native_upgrade_migration_interrupted': 'The migration was interrupted before durable completion; the verified checkpoint was restored to avoid replaying uncertain SQL.',
    'native_upgrade_recovery_pending': 'Checkpoint recovery is incomplete; run resume-package again to finish restoring the previous release.',
    'native_upgrade_candidate_missing': 'The unpacked candidate release is missing; repeat the package installation before resuming.',
    'native_upgrade_restore_databases_unready': 'The database engines are still recovering or unavailable; retry resume-package when they are ready.',
    'linux_restore_invalid_postgres_database_acl': 'The checkpoint has no readable PostgreSQL database privileges.',
    'linux_restore_postgres_database_acl_failed': 'PostgreSQL did not restore the checkpoint database privileges.',
    'native_upgrade_package_recovery_failed': 'The interrupted package state could not be finalized; check package manager diagnostics and retry resume-package.',
    'native_upgrade_package_install_failed': 'APT failed to install the candidate packages. Fix the reported APT error and rerun bash ./install-beta-kit.',
    'native_upgrade_service_failed': 'The upgrade service failed; inspect journalctl -u sli-upgrade-* and resume the transaction.',
}


class ServiceFailure(RuntimeError):
    def __init__(self, code, returncode):
        super().__init__(code)
        self.returncode = returncode


class ConfigurationInventoryChanged(RuntimeError):
    def __init__(self, category, captured, live, unexpected):
        super().__init__('native_upgrade_configuration_inventory_changed')
        self.detail = {'category': category,
                       'checkpoint_count': len(captured), 'live_count': len(live) + len(unexpected),
                       'missing_count': len(captured - live), 'unexpected_count': len(live - captured) + len(unexpected)}
        self.detail['error'] = failure_message(str(self), self.detail)


class DatabaseBusy(RuntimeError):
    def __init__(self, holders, elapsed):
        super().__init__('native_upgrade_pg_busy')
        self.detail = {'error': failure_message(str(self)), 'elapsed_seconds': round(elapsed, 1),
                       'holders': [{'role': role, 'application_name': re.sub(r'[^a-zA-Z0-9_. -]', '?', name or '')}
                                   for role, name in holders]}


def systemd_available():
    if not VOLATILE_UNITS.is_dir():
        return False
    try:
        return subprocess.run(['/usr/bin/systemctl', 'show', '--property=Version', '--value'],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              check=False, timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def run_service(action, transaction, arguments):
    """Re-enter the already trusted release/interpreter outside APT's cgroup."""
    from deploy.linux import operation_wait, native_runtime as runtime

    require(re.fullmatch(r'[0-9a-f]{32}', transaction), 'native_upgrade_identity_invalid')
    unit = 'sli-upgrade-' + transaction + '.service'
    if operation_wait.coordinator_unit() == unit or not systemd_available():
        return False
    argv = ['/usr/bin/systemd-run', '--unit=' + unit, '--property=Type=exec',
            '--property=WatchdogSec=' + str(operation_wait.stall_seconds()), '--property=NotifyAccess=main',
            '--property=RuntimeMaxSec=infinity', '--property=KillMode=control-group', '--wait', '--pipe', '--collect',
            # systemd-cat execs Python in the same PID (NotifyAccess=main).
            # --pipe alone sends output only to APT, bypassing the journal.
            '/usr/bin/systemd-cat', '--identifier=sli-upgrade', sys.executable, '-I', '-B', __file__,
            action, *arguments]
    print(f'Upgrade service / Служба обновления: {unit}; journalctl -u {unit}', flush=True)
    result = subprocess.run(argv, check=False,
                            env={'PATH': '/usr/lib/postgresql/18/bin:/usr/sbin:/usr/bin:/sbin:/bin',
                                 'LC_ALL': 'C.UTF-8', 'PYTHONDONTWRITEBYTECODE': '1'})
    print(f'{unit}: exit_code={result.returncode}', flush=True)
    if result.returncode:
        code = 'native_upgrade_service_failed'
        if (TRANSACTIONS / transaction / 'journal.json').exists():
            try:
                value = runtime.document(TRANSACTIONS / transaction / 'journal.json')
                code = value.get('restart_reason_code') or value.get('failure_reason_code', code)
                code = recover_service_failure(unit, transaction) or code
            except Exception as error:
                code = failure_code(error)
        raise ServiceFailure(code if code in FAILURE_MESSAGES else 'native_upgrade_service_failed', result.returncode)
    return True


def recover_service_failure(unit, transaction):
    """A watchdog can kill Python before its ordinary recovery handler runs."""
    from deploy.linux import native_backup as native, native_install as install, native_runtime as runtime

    journal = Journal(TRANSACTIONS / transaction)
    if journal.value['status'] not in {'preflight', 'fenced', 'aborted_before_checkpoint', 'migrating',
                                     'candidate_testing', 'recovering', 'committed', 'rolled_back'}:
        return None  # The ordinary exception handler already recovered/published.
    if journal.value['status'] == 'aborted_before_checkpoint' and journal.value.get('services_restored'):
        return None
    state = subprocess.run(['/usr/bin/systemctl', 'show', unit,
                            '--property=ActiveState,MainPID,Result,ControlGroup,ExecMainStatus'],
                           capture_output=True, text=True, check=False, timeout=10)
    fields = dict(line.split('=', 1) for line in state.stdout.splitlines() if '=' in line)
    if fields.get('ActiveState') not in {'inactive', 'failed'} or fields.get('MainPID') != '0':
        return None  # Includes a competing invocation: never recover a live unit.
    group = fields.get('ControlGroup')
    if group is None:
        return None
    if group:
        require(group.startswith('/') and group.endswith('/' + unit) and '..' not in Path(group).parts,
                'native_cgroup_invalid')
        path = native.CGROUP_ROOT / group.lstrip('/')
        if path.exists() and any(item.read_text().strip() for item in path.rglob('cgroup.procs')):
            return None
    with operation_lock(native.ROOT, wait=True):
        journal = Journal(journal.path)
        value = journal.value
        code = 'operation_stalled' if fields.get('Result') == 'watchdog' else 'native_upgrade_service_failed'
        exit_code = fields.get('ExecMainStatus', '')
        record_failure(journal, install.UnitCommandFailure(unit, int(exit_code) if exit_code.isdigit() else None,
                                                          failure_message(code), code=code),
                       recovery=bool(value.get('recovery_in_progress')))
        if value['status'] in {'preflight', 'fenced', 'aborted_before_checkpoint'}:
            require(runtime.release()[0].name == value['previous'], 'native_upgrade_intent_mismatch')
            value.update(status='aborted_before_checkpoint', step='before', services_restored=False)
            journal.write()
            restart_aborted_prepare(journal)
        elif value['status'] == 'committed':
            finish_committed(journal, install.inventory(value.get('accepted_release', value['candidate'])))
        elif value['status'] == 'rolled_back':
            finish_rollback(journal)
        elif value['status'] in {'migrating', 'candidate_testing', 'recovering'}:
            if value['status'] == 'migrating' and value['step'] == 'before' and not value.get('migration_rolled_back'):
                value['schema_changed'] = True  # Never replay uncertain SQL.
                journal.write()
            try:
                recover_compatible(journal)
            except Exception as recovery_error:
                record_failure(journal, recovery_error, recovery=True)
                publish(journal, 'failed', terminal=False, reason_code='native_upgrade_recovery_pending')
                return 'native_upgrade_recovery_pending'
        return code


def failure_code(error):
    # Exception text from SQL, URLs or commands can contain credentials or rows.
    # Only the finite public diagnostic vocabulary may leave the coordinator.
    code = str(error) if isinstance(error, (RuntimeError, ValueError)) else ''
    return code if code in FAILURE_MESSAGES else 'native_upgrade_failed'


def failure_message(code, detail=None):
    message = FAILURE_MESSAGES.get(code, 'The native upgrade could not be completed; inspect its transaction result.')
    if code == 'native_upgrade_configuration_inventory_changed' and detail:
        missing, extra = detail.get('missing_count'), detail.get('unexpected_count')
        if type(missing) is int and type(extra) is int:
            message += f' Missing {missing}, unexpected {extra} / Отсутствует {missing}, лишних {extra}.'
    return message


def record_failure(journal, error, *, recovery=False):
    from deploy.linux.native_install import UnitCommandFailure

    code = failure_code(error)
    detail = (error.detail if isinstance(error, (UnitCommandFailure, DatabaseBusy, ConfigurationInventoryChanged)) else
              {'error': failure_message(code) if code != 'native_upgrade_failed' else type(error).__name__})
    prefix = 'recovery_failure' if recovery else 'failure'
    if not recovery and 'activation_stage' in journal.value:
        detail = dict(detail, operation=journal.value['activation_stage'])
    journal.value.update({prefix + '_reason_code': code,
                          prefix + '_detail': {'phase': journal.value['status'], **detail}})
    journal.write()


def digest(path, *, progress=False):
    from deploy.linux.native_install import trusted, trusted_path

    if progress:
        from deploy.linux.operation_wait import hash_stream, InventoryProgress

        with trusted_path(path).open('rb') as stream:
            check = InventoryProgress()
            result = hash_stream(stream, check)
            check.advance(1)
            return result
    return hashlib.sha256(trusted(path)).hexdigest()


def sync_tree(root, *, recursive=True):
    """Make saved recovery/checkpoint bytes durable before journalling success."""
    from deploy.linux.operation_wait import made_progress

    descendants = sorted(root.rglob('*'), reverse=True) if recursive else []
    for path in [*descendants, root]:
        require(not path.is_symlink())
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        made_progress()


def runtime_inventory(root, sealed=None):
    from deploy.linux.native_install import trusted

    # A new seal includes supplied bytecode; only a saved seal defines extras.
    if sealed is not None:
        cleanup_bytecode(root, sealed)
    result = {}
    for path in sorted(root.rglob('*')):
        name = path.relative_to(root).as_posix()
        if path.is_symlink():
            require(path.resolve(strict=True).is_relative_to(root), 'native_recovery_runtime_link')
            result[name] = {'link': os.readlink(path)}
        elif path.is_file():
            body = trusted(path)
            result[name] = {'sha256': hashlib.sha256(body).hexdigest(), 'size': len(body)}
        else:
            require(path.is_dir(), 'native_recovery_runtime_invalid')
    return result


@contextmanager
def operation_lock(root, *, wait=False, name='.backup.lock', pinned=None):
    import fcntl

    descriptor = pinned if pinned is not None else os.open(root / name, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        if wait:
            from deploy.linux.native_host import acquire_administrative_flock

            acquire_administrative_flock(descriptor, wait=True, busy='native_upgrade_operation_busy')
        else:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError('native_upgrade_operation_busy') from None
        yield
    finally:
        if pinned is None:
            os.close(descriptor)


def save_recovery(root, manifest, manifest_digest, *, recovery_root=None):
    """Freeze code and unit definitions before the next package can unpack.

    The versioned runtime stays at its build prefix, protected by the rollback
    dependency package. It must never be replaced by a host Python fallback.
    """
    from deploy.linux import backup, native_backup as native, native_install as install, operation_wait

    recovery_root = RECOVERY if recovery_root is None else recovery_root
    destination = recovery_root / root.name
    ensure_directory(recovery_root, 0o700)
    ensure_directory(destination, 0o700)
    seal = destination / 'recovery.json'
    if seal.exists():
        verify_recovery(root.name, recovery_root=recovery_root)
        return
    require(not (destination / 'release').exists(), 'native_recovery_incomplete')
    native.copy_private(root, destination / 'release')
    units = destination / 'units'
    ensure_directory(units, 0o700, exist_ok=False)
    local_units = destination / 'local-units'
    ensure_directory(local_units, 0o700, exist_ok=False)
    masked = []
    names = {path.name for directory in (UNITS, OVERRIDES) for path in directory.glob('sli*')
             if path.suffix in {'.service', '.timer', '.target', '.slice', '.mount'}}
    for name in sorted(names):
        path = UNITS / name
        if path.exists() or path.is_symlink():
            (units / name).write_bytes(install.trusted(path))
            (units / name).chmod(0o600)
        override = OVERRIDES / name
        if override.is_symlink():
            require(os.readlink(override) == '/dev/null', 'native_recovery_unit_link')
            masked.append(name)
        elif override.exists():
            (local_units / name).write_bytes(install.trusted(override))
            (local_units / name).chmod(0o600)
        dropins = OVERRIDES / (name + '.d')
        if dropins.exists():
            native.copy_private(dropins, local_units / dropins.name)
    require(any(units.iterdir()), 'native_recovery_units_missing')
    # Include the complete code/runtime dependency inventory, not only four CLIs.
    value = {'schema_version': 1, 'release': root.name, 'manifest_sha256': manifest_digest,
             'python': manifest['python'], 'python_sha256': manifest['python_sha256'],
             'runtime_inventory': runtime_inventory(Path(manifest['python']).parent.parent),
             'masked_units': masked,
             'content_checksums': backup.content_inventory(destination, exclude_manifest=False,
                                                          check=operation_wait.InventoryProgress())}
    install.atomic(seal, value)
    sync_tree(destination)
    verify_recovery(root.name, recovery_root=recovery_root)


def verify_recovery(release, *, recovery_root=None):
    from deploy.linux import backup, native_install as install, operation_wait

    require(re.fullmatch(r'[a-z0-9][a-z0-9.+-]{0,63}', release))
    root = (RECOVERY if recovery_root is None else recovery_root) / release
    value = json.loads(install.trusted(root / 'recovery.json'))
    require(value.get('schema_version') == 1 and value.get('release') == release)
    cleanup_bytecode(root, value['content_checksums'])
    inventory = backup.content_inventory(root, exclude_manifest=False, check=operation_wait.InventoryProgress())
    inventory.pop('recovery.json', None)
    require(inventory == value.get('content_checksums'), 'native_recovery_hash_mismatch')
    python = Path(value['python'])
    require(python.is_relative_to(install.RUNTIMES) and len(python.relative_to(install.RUNTIMES).parts) == 3
            and python.name == 'python3.14' and python.parent.name == 'bin'
            and digest(python) == value['python_sha256'] and os.access(python, os.X_OK),
            'native_recovery_runtime_mismatch')
    require(runtime_inventory(python.parent.parent, value['runtime_inventory']) == value['runtime_inventory'],
            'native_recovery_runtime_mismatch')
    require(digest(root / 'release/native-runtime.json') == value['manifest_sha256'],
            'native_recovery_manifest_mismatch')
    return root, value


class Journal:
    def __init__(self, path):
        from deploy.linux.native_install import trusted

        self.path = path
        self.value = json.loads(trusted(path / 'journal.json'))
        require(self.value.get('schema_version') == 1 and self.value.get('transaction') == path.name
                and self.value.get('status') in set(NEXT) | TERMINAL
                and self.value.get('step') in {'before', 'after'}, 'native_upgrade_journal_invalid')

    def write(self):
        from deploy.linux.native_install import atomic

        stamp = datetime.now(timezone.utc).isoformat()
        self.value['updated_at_utc'] = stamp
        self.value.setdefault('events', []).append({'phase': self.value['status'], 'step': self.value['step'], 'utc': stamp})
        atomic(self.path / 'journal.json', self.value)

    def transition(self, phase):
        require(phase in NEXT.get(self.value['status'], set())
                and self.value['step'] == 'after', 'native_upgrade_phase_invalid')
        self.value.update(status=phase, step='before')
        self.write()  # Intent must reach disk before any side effect.

    def complete(self, **values):
        require(self.value['step'] == 'before', 'native_upgrade_phase_invalid')
        self.value.update(values, step='after')
        self.write()


def database_quiet():
    """Wait for application transactions to clear without cancelling sessions."""
    from deploy.linux import backup, native_backup as native
    from deploy.linux.native_worker_accounts import WORKER_LOGINS

    roles = ['adlog_user', *(login for login, _, _ in WORKER_LOGINS),
             *(f'sli_job_{purpose}_{profile}' for profile in ('light', 'heavy', 'long')
               for purpose in ('dispatcher', 'executor', 'publisher'))]
    with native.environment(native.settings()):
        with backup.pg_passfile() as passfile, backup.pg_connect(passfile, 'postgres', autocommit=True) as connection:
            # The application database can be absent between DROP and CREATE
            # during a restore. Each autocommit poll gets fresh activity stats.
            connection.execute("SET statement_timeout = '5s'")
            started = time.monotonic()
            delay = 1
            while True:
                holders = connection.execute(
                    "SELECT DISTINCT usename, left(application_name, 63) FROM pg_stat_activity "
                    "WHERE backend_type='client backend' AND xact_start IS NOT NULL AND usename::text = ANY(%s) "
                    "ORDER BY 1, 2 LIMIT 16", (roles,)).fetchall()
                elapsed = time.monotonic() - started
                if not holders:
                    if delay > 1:
                        print(f'native_upgrade_pg_drain complete elapsed_seconds={elapsed:.1f}', flush=True)
                    return
                if elapsed >= PG_DRAIN_SECONDS:
                    print(f'native_upgrade_pg_drain expired elapsed_seconds={elapsed:.1f}', flush=True)
                    raise DatabaseBusy(holders, elapsed)
                if delay == 1:
                    print(f'native_upgrade_pg_drain waiting timeout_seconds={PG_DRAIN_SECONDS}', flush=True)
                time.sleep(min(delay, PG_DRAIN_SECONDS - elapsed))
                delay = min(delay * 2, 5)


def unit_state(unit):
    """Read back the state of a loaded or confirmed absent unit."""
    result = subprocess.run(['systemctl', 'show', unit, '--no-pager',
                             '--property=LoadState,ActiveState,MainPID,ControlGroup'],
                            capture_output=True, text=True, timeout=5, check=False,
                            env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
    row = dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)
    require(bool(row.get('LoadState')), 'native_upgrade_unit_state_unconfirmed')
    if row['LoadState'] == 'not-found':
        # Timers do not have MainPID/ControlGroup properties. If supplied for a
        # service, neither may indicate remaining work.
        require(row.get('ActiveState') == 'inactive' and row.get('MainPID', '0') == '0'
                and not row.get('ControlGroup'), 'native_upgrade_unit_state_unconfirmed')
    else:
        require(result.returncode == 0, 'native_upgrade_unit_state_unconfirmed')
    return row


def stop_units(units, *, timeout=120):
    from deploy.linux import native_install as install

    present = [unit for unit in units if unit_state(unit)['LoadState'] != 'not-found']
    if not present:
        return
    try:
        install.command(['systemctl', 'stop', *present], timeout=timeout)
    except RuntimeError:
        # apt removal may unload a unit between show and stop. Only confirmed
        # absence excuses the failed command; real stop/permission errors stay.
        if not all(unit_state(unit)['LoadState'] == 'not-found' for unit in present):
            raise
        return
    for unit in present:
        state = unit_state(unit)
        require(state.get('ActiveState') in {'inactive', 'failed'} and state.get('MainPID', '0') == '0'
                and not state.get('ControlGroup'), 'native_writers_still_running')


def stop_application():
    from deploy.linux import native_runtime as runtime

    # Stop scheduling before draining; stopping API gives clients a retryable
    # transport failure and never acknowledges an uncommitted import.
    stop_units(('sli-backup.timer', 'sli-health.timer'))
    stop_units(('sli-health.service', 'sli-backup-settings.service'))
    stop_units(('sli-backup.service', 'sli-backup-drill.service'), timeout=600)
    runtime.stop_services(('api',), timeout=180)
    runtime.stop_writers()  # Cooperative SIGTERM plus every MainPID/cgroup readback.
    stop_units(('sli-ready.service', 'sli-dotnet.target', 'sli-runtime.target'))


def fence():
    stop_application()
    # Type=simple only proves process creation. After power loss PostgreSQL may
    # still be replaying WAL/checkpointing when systemd reports it active.
    wait_restore_databases()
    database_quiet()


def fence_restore(journal):
    """Fence for a checkpoint restore, including one that died with PostgreSQL stopped.

    The restore stops the database on purpose and starts it again after replacing
    configuration. A retry in that window must not wait for the database: it only
    closes the application and lets the restore start the database itself.
    """
    if journal.value.get('restore_databases_stopped'):
        stop_application()
        return
    fence()


def remember_backup_schedule(journal):
    from deploy.linux import native_install as install

    if 'backup_schedule' not in journal.value:
        # A retained coordinator may have prepared the checkpoint. Its stop
        # does not change UnitFileState, so old journals can still recover it.
        journal.value['backup_schedule'] = install.backup_schedule()
        journal.write()
    return journal.value['backup_schedule']


def pause_administration(restore):
    from deploy.linux import native_install as install

    units = ('sli-health.timer', 'sli-backup-settings.service')
    active = [unit for unit in units if unit_state(unit).get('ActiveState') in {'active', 'activating'}]
    if active:
        restore.callback(install.command, ['systemctl', 'start', *active])
    stop_units(units)


def preflight(*, wait=False):
    from deploy.linux import native_host as host, native_runtime as runtime, native_install as install, native_backup as native

    with host.administrative_lock(wait=True) if wait else host.administrative_lock():
        host.Host().receipt()
        host.validate_identity()
        root, manifest, manifest_digest = runtime.release()
        installed = runtime.document(install.STATE / 'installed.json')
        require(installed.get('release') == str(root) and installed.get('manifest_sha256') == manifest_digest,
                'native_upgrade_registry_mismatch')
        recovery, saved = verify_recovery(root.name)
        require(saved['manifest_sha256'] == manifest_digest and saved['python'] == manifest['python'],
                'native_upgrade_recovery_mismatch')
        runtime.configuration()
        install.site_configuration()
        native.secret_sources()
        return root, recovery


def file_metadata():
    from deploy.linux import native_backup as native
    from deploy.linux.operation_wait import made_progress
    from itertools import chain
    import stat

    result = {}
    for scope, root in (('files', native.DATA), ('state', native.STATE)):
        paths = [path for path in root.iterdir() if scope != 'files' or path.name not in native.EXCLUDED_FILES]
        descendants = (item for child in paths if child.is_dir() for item in child.rglob('*'))
        for path in chain(paths, descendants):
            relative = path.relative_to(root)
            if scope == 'files' and relative.parts[0] in native.EXCLUDED_FILES:
                continue
            info = path.lstat()
            require(stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode), 'native_upgrade_files_invalid')
            result[scope + '/' + relative.as_posix()] = [info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)]
            made_progress()
    return result


def checkpoint_root(journal):
    """Keep new checkpoints on the backup volume; retain old journal readers."""
    from deploy.linux import native_backup as native

    storage = journal.value.get('checkpoint_storage', 'transaction')
    require(storage in {'transaction', 'backup_volume'}, 'native_upgrade_checkpoint_storage_invalid')
    root = (native.ROOT / 'upgrade-checkpoints' / journal.path.name
            if storage == 'backup_volume' else journal.path / 'checkpoints')
    require(root == root.resolve(), 'native_upgrade_checkpoint_storage_invalid')
    return root


def checkpoint_verification(value):
    # Existing transactions retain the stronger proof they originally required.
    mode = value.get('checkpoint_verification', 'restore')
    require(mode in ('integrity', 'restore'), 'native_upgrade_checkpoint_unverified')
    return mode


def checkpoint_receipt(journal):
    from deploy.linux import native_install as install

    value = journal.value
    mode = checkpoint_verification(value)
    checkpoint = checkpoint_root(journal) / value['checkpoint']
    require(digest(checkpoint / 'manifest.json') == value['checkpoint_sha256'],
            'native_upgrade_checkpoint_mismatch')
    name = 'integrity-verified.json' if mode == 'integrity' else 'restore-verified.json'
    receipt = json.loads(install.trusted(checkpoint.parent / name))
    require(isinstance(receipt, dict) and receipt.get('backup_id') == checkpoint.name
            and receipt.get('manifest_sha256') == value['checkpoint_sha256']
            and receipt.get('terminal') is True
            and receipt.get('status') == mode + '_verified'
            and receipt.get('checkpoint_verification', 'restore') == mode
            and (mode == 'integrity' or receipt.get('databases_stopped') is True),
            'native_upgrade_checkpoint_unverified')
    return receipt


def finished_transaction(journal):
    """Terminal intent alone does not prove that the accepted services returned."""
    from deploy.linux import native_install as install

    value = journal.value
    result = json.loads(install.trusted(journal.path / 'result.json'))
    compatible_abort = (value['status'] == 'aborted_before_checkpoint' and value.get('reuse_existing') is True
                        and not value.get('schema_changed') and result.get('status') == 'rolled_back'
                        and result.get('preparation_aborted') is True)
    if (value['step'] != 'after' or result.get('terminal') is not True
            or result.get('status') != value['status'] and not compatible_abort):
        return False
    if value['status'] == 'committed':
        return bool(value.get('accepted_release')) and value.get('services_restored') is True
    return (value['status'] in {'rolled_back', 'aborted_before_checkpoint'}
            and value.get('services_restored') is True)


def cleanup_checkpoints():
    """Retain the latest commit and the latest proven SQL rollback until superseded.

    The canonical operation lock serializes this with capture, restore and APT.
    Unknown entries and unreadable journals prevent collection: they may identify
    the latest commit. Finish the complete inventory before deleting any set.
    """
    from deploy.linux.operation_wait import remove_tree

    try:
        if not TRANSACTIONS.exists():
            return
        finished = []
        for path in TRANSACTIONS.iterdir():
            if not re.fullmatch(r'[a-f0-9]{32}', path.name):
                print('native_upgrade_checkpoint_storage_unexpected ' +
                      json.dumps({'name': path.name[:128]}, ensure_ascii=True), file=sys.stderr)
                raise RuntimeError('native_upgrade_checkpoint_storage_unexpected')
            require(path == path.resolve(), 'native_upgrade_checkpoint_storage_invalid')
            journal = Journal(path)
            if finished_transaction(journal):
                finished.append(journal)
        commits = []
        for journal in finished:
            if journal.value['status'] == 'committed' and not journal.value.get('kind'):
                stamps = [event['utc'] for event in journal.value.get('events', [])
                          if event.get('phase') == 'committed' and event.get('step') == 'after']
                # An undated accepted commit must not lose its recovery set.
                require(stamps, 'native_upgrade_checkpoint_storage_invalid')
                commits.append((min(stamps), journal.path.name))
        latest = max(commits) if commits else ('', None)
        rollbacks = [(journal.value['created_at_utc'], journal.path.name) for journal in finished
                     if journal.value.get('migration_rolled_back') and journal.value['status'] == 'rolled_back']
        retained = {latest[1], max(rollbacks + [latest])[1]}
        for journal in finished:
            if journal.path.name not in retained:
                root = checkpoint_root(journal)
                if root.exists():
                    remove_tree(root)
    except Exception:  # Never turn cleanup failure into a new recovery attempt.
        print('native_upgrade_checkpoint_cleanup_unconfirmed: Cleanup stopped because transaction state or storage '
              'could not be confirmed / Очистка остановлена: состояние транзакций или хранилища не подтверждено.',
              file=sys.stderr)


def cleanup_recovery_copies(journal):
    """Keep the accepted release, its rollback target and one earlier release."""
    from deploy.linux import backup_policy, native_install as install
    from deploy.linux.operation_wait import remove_tree

    try:
        if journal.value['status'] != 'committed' or not finished_transaction(journal):
            return
        current = journal.value['accepted_release']
        previous = journal.value['previous']
        keep = {current, previous}
        preceding = []
        rejected = set()
        for path in TRANSACTIONS.iterdir():
            require(path == path.resolve() and re.fullmatch(r'[a-f0-9]{32}', path.name),
                    'native_upgrade_recovery_cleanup_unconfirmed')
            prior = Journal(path)
            if not finished_transaction(prior):
                return  # An unfinished transaction can still require its recovery copy.
            value = prior.value
            if value['status'] == 'committed' and value['accepted_release'] == previous and not value.get('kind'):
                preceding.append((path.joinpath('result.json').stat().st_mtime_ns, value['previous']))
            elif value['status'] != 'committed':
                rejected.add(value.get('testing_release', value.get('candidate')))

        copies = {}
        for path in RECOVERY.iterdir():
            if not re.fullmatch(r'[a-z0-9][a-z0-9.+-]{0,63}', path.name):
                continue
            seal = path / 'recovery.json'
            if not seal.exists() and not seal.is_symlink():
                continue  # Leave incomplete or unrelated directories alone.
            value = json.loads(install.trusted(seal))
            require(value.get('schema_version') == 1 and value.get('release') == path.name,
                    'native_upgrade_recovery_cleanup_unconfirmed')
            copies[path.name] = seal.stat().st_mtime_ns
        require(keep <= copies.keys(), 'native_upgrade_recovery_cleanup_unconfirmed')
        if preceding:
            keep.add(max(preceding)[1])
        if len(keep & copies.keys()) < 3:
            older = copies.keys() - keep - rejected
            if older:
                keep.add(max(older, key=lambda name: (copies[name], name)))
        for name in sorted(copies.keys() - keep):
            path = RECOVERY / name
            size = backup_policy.tree_bytes(path)
            remove_tree(path)
            print('native_upgrade_recovery_removed ' + json.dumps({'release': name, 'size_bytes': size}), flush=True)
    except Exception:
        print('native_upgrade_recovery_cleanup_unconfirmed', file=sys.stderr, flush=True)


def check_checkpoint_space(*, root=None, database=None):
    from deploy.linux import backup_policy, native_backup as native, native_host

    root = native.ROOT if root is None else root
    machine = native_host.Host()
    if database is None:
        estimate = machine.backup_space_estimate(root)
    else:
        # The removed bind mount is empty; measure the verified offline source.
        pg_bytes = backup_policy.tree_bytes(database, excluded={'clickhouse'})
        estimate = machine.backup_space_estimate(root, pg_bytes=pg_bytes)
    # Capture needs its own space; an explicit drill admits its workspace.
    for volume, required in backup_policy.space_requirements(
            root, native.DRILLS, estimate, include_drill=False).items():
        free = shutil.disk_usage(backup_policy.existing_parent(volume)).free
        if free < required:
            backup_policy.report_refusal({'reason': 'insufficient_backup_disk_space', 'volume': str(volume),
                                          'required_bytes': required, 'free_bytes': free})
            raise RuntimeError('native_upgrade_insufficient_space')


def prepare(candidate, transaction, *, target_version=None, previous_version=None, reuse_existing=False):
    from deploy.linux import native_backup as native, native_install as install, native_runtime as runtime

    require(re.fullmatch(r'[a-z0-9][a-z0-9.+-]{0,63}', candidate)
            and re.fullmatch(r'[0-9a-f]{32}', transaction), 'native_upgrade_identity_invalid')
    package_intent = {}
    if target_version is not None or previous_version is not None:
        require(all(isinstance(version, str) and re.fullmatch(r'[0-9][a-zA-Z0-9.+~]*-[0-9]+~deb13', version)
                    for version in (target_version, previous_version)), 'native_upgrade_package_invalid')
        package_intent = {'target_version': target_version, 'previous_version': previous_version}
    arguments = [candidate, transaction]
    if package_intent:
        arguments += ['--target-version', target_version, '--previous-version', previous_version]
    if reuse_existing:
        arguments.append('--reuse-existing')  # The service must keep the retained-data path.
    if run_service('prepare', transaction, arguments):
        return Journal(TRANSACTIONS / transaction).value
    path = TRANSACTIONS / transaction
    # Backup settings and TLS take the operation lock before the host lock.
    # Preserve that order and let any in-flight operation finish first.
    with operation_lock(native.ROOT, wait=True), ExitStack() as restore_admin:
        native.cleanup_drills()
        cleanup_checkpoints()
        if not reuse_existing:
            pause_administration(restore_admin)
        root, recovery = preflight(wait=True)
        require(root.name != candidate, 'native_upgrade_same_release')
        if not path.exists():
            runtime.no_transaction()
            schedule = install.backup_schedule()
            if reuse_existing:
                validate_reuse_receipt(root)
                require(previous_version == package_metadata(root)['version'], 'native_upgrade_intent_mismatch')
                # Check migration authority before starting even the retained DBs.
                _, previous, previous_digest = install.inventory(root.name)
                candidate_root, manifest, candidate_digest = install.inventory(candidate)
                migration_required(previous, manifest, previous_digest, candidate_root)
                runtime.stop_writers()
                install.command(['systemctl', 'start', *runtime.DATABASES])
                check_reused_databases(candidate)
            else:
                install.wait_health(allow_failed_workers=True)
            check_checkpoint_space()
            stamp = datetime.now(timezone.utc).isoformat()
            intent = {'schema_version': 1, 'transaction': transaction, 'status': 'preflight'}
            # Previous releases read result.json as soon as the directory becomes visible.
            with tempfile.TemporaryDirectory(prefix='.sli-transaction-', dir=TRANSACTIONS.parent) as temporary:
                staging = Path(temporary)
                install.atomic(staging / 'journal.json', dict(intent,
                               candidate=candidate, previous=root.name, recovery_sha256=digest(recovery / 'recovery.json'),
                               **package_intent, **({'reuse_existing': True, 'coordinator_release': candidate,
                                   'coordinator_manifest_sha256': candidate_digest,
                                   'coordinator_sha256': digest(candidate_root / 'deploy/linux/native_upgrade.py')}
                                   if reuse_existing else {}),
                               checkpoint_storage='backup_volume', checkpoint_verification='integrity',
                               backup_schedule=schedule, step='before', created_at_utc=stamp,
                               events=[{'phase': 'preflight', 'step': 'before', 'utc': stamp}]))
                install.atomic(staging / 'result.json', dict(intent, terminal=False))
                staging.rename(path)
            directory = os.open(TRANSACTIONS, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        journal = Journal(path)
        value = journal.value
        verification = checkpoint_verification(value)
        require(value['candidate'] == candidate and value['previous'] == root.name
                and value['recovery_sha256'] == digest(recovery / 'recovery.json')
                and all(value.get(key) == expected for key, expected in package_intent.items()),
                'native_upgrade_intent_mismatch')
        require(value['status'] in {'preflight', 'fenced', 'checkpoint_verified'}, 'native_upgrade_recovery_required')
        failure_phase = 'native_upgrade_fence_failed'
        restore_admin.pop_all()  # From this point the journal owns service recovery.
        try:
            with install.setup_deadline():
                remember_backup_schedule(journal)
                if value['status'] == 'preflight':
                    if value['step'] == 'before':
                        journal.complete()
                    journal.transition('fenced')
                fence()  # Recheck actual state after interruption; do not trust a phase name.
                failure_phase = 'native_upgrade_checkpoint_failed'
                if value['status'] == 'fenced':
                    if value['step'] == 'before':
                        journal.complete()
                    checkpoints = checkpoint_root(journal)
                    if value.get('checkpoint_storage') == 'backup_volume':
                        ensure_directory(checkpoints.parent, 0o700)
                    ensure_directory(checkpoints, 0o700)
                    if 'checkpoint' not in value:
                        install.atomic(path / 'file-metadata.json', file_metadata())
                        value['file_metadata_sha256'] = digest(path / 'file-metadata.json')
                        journal.write()
                        checkpoint = native.capture_locked(checkpoints, writers_fenced=True)
                        # Persist identity before verification; resume cannot choose another set.
                        value['checkpoint'] = checkpoint.name
                        value['checkpoint_sha256'] = digest(checkpoint / 'manifest.json')
                        journal.write()
                    checkpoint = checkpoints / value['checkpoint']
                    require(digest(checkpoint / 'manifest.json') == value['checkpoint_sha256'],
                            'native_upgrade_checkpoint_mismatch')
                    checkpoint_manifest = native.verify(checkpoint)[0]
                    require(checkpoint_manifest['consistency_point']['writers_fenced'] is True)
                    if verification == 'restore':
                        result = native.drill_locked(checkpoint, checkpoints, prune_sets=False, upgrade_checkpoint=True)
                        require(result.get('status') == 'restore_verified' and result.get('terminal') is True
                                and result.get('databases_stopped') is True
                                and result.get('manifest_sha256') == value['checkpoint_sha256'],
                                'native_upgrade_checkpoint_unverified')
                        value.setdefault('operation_durations', {})['drill_seconds'] = result.get('duration_seconds', 0)
                    else:
                        install.atomic(checkpoints / 'integrity-verified.json', {
                            'schema_version': 1, 'status': 'integrity_verified', 'terminal': True,
                            'checkpoint_verification': 'integrity', 'backup_id': checkpoint.name,
                            'manifest_sha256': value['checkpoint_sha256'],
                            'completed_at_utc': datetime.now(timezone.utc).isoformat()})
                    checkpoint_receipt(journal)
                    value.setdefault('operation_durations', {})['checkpoint_seconds'] = checkpoint_manifest[
                        'consistency_point'].get('capture_window_seconds', 0)
                    sync_tree(checkpoints)
                    journal.transition('checkpoint_verified')
                    journal.complete()
                else:
                    checkpoint = checkpoint_root(journal) / value['checkpoint']
                    require(digest(checkpoint / 'manifest.json') == value['checkpoint_sha256'],
                            'native_upgrade_checkpoint_mismatch')
                    native.verify(checkpoint)
                    checkpoint_receipt(journal)
                    if value['step'] == 'before':
                        journal.complete()
                install.atomic(path / 'result.json', {'schema_version': 1, 'transaction': transaction,
                               'status': 'checkpoint_verified', 'terminal': False, 'writers_fenced': True,
                               'checkpoint_verification': verification})
                return journal.value
        except Exception as error:
            code = failure_code(error)
            if code == 'native_upgrade_failed':
                code = failure_phase
            journal.value['failure_reason_code'] = code
            if value['status'] in {'preflight', 'fenced'}:
                # Capture/verification do not mutate the accepted databases.
                # No application migration or switch has begun.
                value.update(status='aborted_before_checkpoint', step='before', services_restored=False)
                journal.write()
                restart_aborted_prepare(journal)
            else:
                publish(journal, 'failed', terminal=False, reason_code=code)
            if failure_code(error) == 'native_upgrade_failed':
                raise RuntimeError(code) from None
            raise


def restart_aborted_prepare(journal):
    """Open readiness only after a durable, pre-migration abort; retry on failure."""
    from deploy.linux import native_install as install

    value = journal.value
    require(value['status'] == 'aborted_before_checkpoint' and not value.get('schema_changed'),
            'native_upgrade_recovery_required')
    schedule = remember_backup_schedule(journal)
    # Older accepted readiness helpers know rolled_back, but not the newer
    # pre-checkpoint abort status. Keep the precise phase in the durable journal.
    result_status = 'rolled_back' if value.get('reuse_existing') else 'aborted_before_checkpoint'
    # Publish before start_checked: sli-ready must see a terminal transaction.
    publish(journal, result_status, accepted_release=value['previous'], services_restored=False, preparation_aborted=True)
    try:
        if value.get('reuse_existing'):
            # Reuse installs sli-host before preparation, unlike ordinary APT.
            # The accepted services must run with their accepted helpers/units.
            recovery, _ = verify_recovery(value['previous'])
            restore_helpers(recovery, True)
            for path in (recovery / 'units').iterdir():
                destination = UNITS / path.name
                require(not destination.is_symlink(), 'native_upgrade_unit_symlink')
                destination.write_bytes(install.trusted(path))
                destination.chmod(0o644)
            restore_agents_unit(recovery)
            testing_units()
            start_checked(retained_runtime(recovery))
        else:
            start_checked()
        install.command(['systemctl', 'start', 'sli.target', 'sli-health.timer'])
        install.start_backup_schedule(schedule)
    except Exception:
        value.update(services_restored=False, restart_reason_code='native_upgrade_restart_failed')
        journal.write()
        publish(journal, result_status, accepted_release=value['previous'], services_restored=False,
                restart_reason_code='native_upgrade_restart_failed', preparation_aborted=True)
        raise RuntimeError('native_upgrade_restart_failed') from None
    value.update(step='after', services_restored=True)
    value.pop('restart_reason_code', None)
    journal.write()
    publish(journal, result_status, accepted_release=value['previous'], services_restored=True, preparation_aborted=True)
    cleanup_checkpoints()


def package_metadata(root):
    from deploy.linux import native_install as install

    value = json.loads(install.trusted(root / 'native-package.json'))
    require(value.get('schema_version') == 1 and value.get('release') == root.name
            and re.fullmatch(r'[0-9][a-zA-Z0-9.+~]*-[0-9]+~deb13', value.get('version', '')),
            'native_upgrade_package_invalid')
    return value


def validate_reuse_receipt(root):
    from deploy.linux import native_install as install

    receipt = json.loads(install.trusted(install.STATE / 'package-install.json'))
    require(receipt.get('status') == 'configured' and receipt.get('release') == root.name
            and receipt.get('first_start_pending', False) is False,
            'native_install_interrupted_requires_recovery')
    require(receipt.get('site_sha256') == install.site_digest(install.site_configuration()),
            'native_setup_configuration_conflict')
    install.validate_agents(install.site_configuration())


def check_reused_databases(candidate):
    """Run the new read-only inventory checks with systemd-delivered credentials.

    No old application start, storage preparation, secret ensure or CA issuance.
    The usual ready adapter checks old ledger/roles/plugins/pointers and engines.
    Its own readiness watchdog bounds engine recovery after a stopped install.
    """
    from deploy.linux import native_install as install

    root, manifest, _ = install.inventory(candidate)
    script = root / 'deploy/linux/native_upgrade.py'
    install.trusted(script)
    credentials = [f'--property=LoadCredential={name}:{install.SECRETS / name}'
                   for name in ('postgres_password',)]
    try:
        install.command(['systemd-run', '--quiet', '--wait', '--pipe', '--collect',
                         '--unit=sli-reuse-check', *credentials,
                         manifest['python'], '-I', '-B', str(script), 'check-reuse', candidate],
                        cwd=root, env=install.environment(), timeout=None)
    except RuntimeError:
        raise RuntimeError('native_reuse_readiness_failed') from None


@contextmanager
def retained_operation_lock(root, check):
    """Pin the validated directory. Never reopen the lock by its absolute name."""
    mismatch = 'native_backup_root_mount_mismatch'
    original, existing = check()
    with ExitStack() as stack:
        directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, directory)
        require(os.path.samestat(original, os.fstat(directory)), mismatch)
        current, lock = check()
        require(os.path.samestat(original, current) and
                ((existing is None and lock is None) or
                 (existing is not None and lock is not None and os.path.samestat(existing, lock))), mismatch)
        # On Linux flock(LOCK_EX) accepts a read-only descriptor. Existing
        # objects are never opened for write, new ones require exclusive creation.
        flags = os.O_RDONLY | os.O_NONBLOCK if lock is not None else os.O_WRONLY | os.O_CREAT | os.O_EXCL
        descriptor = os.open('.backup.lock', flags | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        stack.callback(os.close, descriptor)
        opened = os.fstat(descriptor)
        if lock is not None:
            require(os.path.samestat(lock, opened), mismatch)

        def recheck(*, intent_only=False, policy_fingerprint=None):
            if intent_only:
                return check(intent_only=True, policy_fingerprint=policy_fingerprint)
            parent, actual = check()
            require(os.path.samestat(original, parent) and actual is not None
                    and os.path.samestat(opened, actual), mismatch)
            return directory

        recheck()
        with operation_lock(root, pinned=descriptor):
            recheck()
            yield recheck


def receive_retained_marker(stack, reference, candidate):
    """Never borrow an arbitrary process descriptor from a malformed request."""
    refusal = 'native_install_interrupted_requires_recovery'
    if reference is None:
        return None
    require(isinstance(reference, str)
            and re.fullmatch(r'[1-9][0-9]{0,9}:[0-9]{1,20}:[0-9]{1,40}:[0-9a-f]{64}', reference), refusal)
    number, device, inode, digest = reference.split(':')
    fd = int(number)
    require(2 < fd < 2 ** 31, refusal)
    import fcntl

    from deploy.linux import native_install as install

    marker = install.STATE / 'reuse-package.json'
    try:
        info = os.fstat(fd)
        require(str(info.st_dev) == device and str(info.st_ino) == inode and stat.S_ISREG(info.st_mode)
                and info.st_uid == 0 and not info.st_mode & 0o022 and info.st_nlink == 1, refusal)
        flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        require(os.get_inheritable(fd) and flags & os.O_ACCMODE == os.O_RDONLY
                and not flags & getattr(os, 'O_PATH', 0), refusal)
        require(os.path.samestat(info, marker.stat(follow_symlinks=False)), refusal)
        raw = os.pread(fd, info.st_size + 1, 0)
        require(len(raw) == info.st_size and hashlib.sha256(raw).hexdigest() == digest
                and raw == install.trusted(marker), refusal)
        value = json.loads(raw)
        require(value == {'schema_version': 1, 'release': candidate} and type(value['schema_version']) is int, refusal)
        os.set_inheritable(fd, False)
        stack.callback(os.close, fd)
        return fd, raw
    except (OSError, ValueError, OverflowError):
        raise RuntimeError(refusal) from None


def pin_retained_marker(stack, marker, received):
    """The descriptor stays open through claim validation, so its inode cannot be reused."""
    from deploy.linux import native_install as install

    refusal = 'native_install_interrupted_requires_recovery'
    require(not marker.is_symlink() and marker.is_file(), refusal)
    install.trusted_path(marker)
    if received is None:
        fd = os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        stack.callback(os.close, fd)
        original = install.trusted(marker)
    else:
        fd, original = received
    opened = os.fstat(fd)
    require(opened.st_nlink == 1 and os.path.samestat(opened, marker.stat(follow_symlinks=False)), refusal)

    def verify(path):
        require(not path.is_symlink() and path.is_file() and os.fstat(fd).st_nlink == 1
                and os.path.samestat(opened, path.stat(follow_symlinks=False))
                and install.trusted(path) == original, refusal)
        return original

    return verify


def complete_retained_marker(marker, verify):
    """Claim into a private directory. Never unlink or replace the public name."""
    refusal = 'native_install_interrupted_requires_recovery'
    owner = marker.parent / '.reuse-package-completing'
    claimed = owner / marker.name

    def sync(directory):
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    verify(marker)
    try:
        # Exclusive mkdir reserves an empty, root-only namespace. On interruption
        # every new entry refuses even an empty reservation. Never restore over C.
        owner.mkdir(mode=0o700)
        sync(marker.parent)
        marker.rename(claimed)
        sync(owner)
        sync(marker.parent)
        verify(claimed)
        require(not marker.is_symlink() and not marker.exists(), refusal)
        # Only this proven claim completes A. A later public request is unrelated.
        claimed.unlink()
        sync(owner)
        owner.rmdir()
        sync(marker.parent)
    except OSError:
        raise RuntimeError(refusal) from None


def reuse_existing(candidate, *, retained_release=None, retained_destination=None, received_marker=None,
                   explicit_only=False):
    """New-package coordinator; retain the normal checkpoint/activation rollback."""
    from deploy.linux import native_install as install, native_runtime as runtime, native_backup as native
    import uuid

    require_no_reuse_claim(install.STATE)
    marker = install.STATE / 'reuse-package.json'
    retained = retained_release is not None or marker.is_symlink() or marker.exists()
    refusal = 'native_install_interrupted_requires_recovery'
    require(not explicit_only or not retained, refusal)
    if retained_release is not None or retained_destination is not None or received_marker is not None:
        require(received_marker is not None and candidate == retained_release and isinstance(retained_destination, str)
                and re.fullmatch(r'[0-9a-f]{64}', retained_destination), refusal)
    root, _, digest = install.inventory(candidate)

    def read_policy():
        from deploy.linux import native_backup_settings

        nonlocal retained_destination
        policy = native_backup_settings.read_policy()
        current = install.destination_fingerprint(policy)
        require(retained_destination is None or current == retained_destination, refusal)
        retained_destination = current
        return policy

    def check(*, intent_only=False, policy_fingerprint=None):
        from deploy.linux import native_host

        require_no_reuse_claim(install.STATE)
        require(policy_fingerprint is None or policy_fingerprint == retained_destination, refusal)
        expected = {'schema_version': 1, 'release': candidate}
        for path in (marker, install.STATE / 'pending-release.json'):
            require(not path.is_symlink() and path.is_file(), refusal)
            value = json.loads(verify(path) if path == marker else install.trusted(path))
            require(value == expected and type(value['schema_version']) is int, refusal)
        installed = json.loads(install.trusted(install.STATE / 'installed.json'))
        package = json.loads(install.trusted(install.STATE / 'package-install.json'))
        require(root.name == candidate and installed.get('release') == str(root)
                and installed.get('manifest_sha256') == digest and package.get('release') == candidate, refusal)
        require(package.get('site_sha256') == install.site_digest(install.site_configuration()),
                'native_site_reconfigure_requires_coordinator')
        if intent_only:
            return None
        machine = native_host.Host()
        saved = json.loads(install.trusted(install.STATE / 'host-prepared.json'))
        destination, directory, lock = machine.validate_retained_storage(saved, read_policy)
        require(destination == native.ROOT, 'native_backup_root_mount_mismatch')
        return directory, lock

    with ExitStack() as operation:
        if retained:
            verify = pin_retained_marker(operation, marker, received_marker)
        guard = retained_operation_lock(native.ROOT, check) if retained else operation_lock(native.ROOT)
        recheck = operation.enter_context(guard)
        try:
            runtime.no_transaction()
        except (OSError, ValueError):
            raise RuntimeError('native_transaction_pending') from None
        previous, _ = preflight()
        if retained:
            require(previous == root, refusal)
            recheck()
        if previous == root:
            # Same release retry repeats acceptance only, never bootstrap or SQL.
            if retained:
                install.configure_guarded(candidate, operation_locked=True, retained_check=recheck)
                recheck()
                complete_retained_marker(marker, verify)
            else:
                install.configure_guarded(candidate, operation_locked=True)
            return
    version = package_metadata(root)['version']
    for path in TRANSACTIONS.iterdir():
        value = Journal(path).value
        if value.get('target_version') == version:
            require(value['status'] == 'aborted_before_checkpoint' and value.get('services_restored') is True,
                    'native_upgrade_reconciliation_required')
    prepare(candidate, uuid.uuid4().hex, target_version=version,
            previous_version=package_metadata(previous)['version'], reuse_existing=True)
    # This explicit operation never owned a retained marker.
    configure_package(candidate, version)


def latest_package_transaction(version):
    if not TRANSACTIONS.exists():
        return None
    matches = []
    for path in TRANSACTIONS.iterdir():
        journal = Journal(path)
        if journal.value.get('target_version') == version:
            matches.append(journal)
    return max(matches, key=lambda journal: journal.value['created_at_utc'], default=None)


def package_transaction(version):
    journal = latest_package_transaction(version)
    require(journal is not None, 'native_upgrade_package_intent_required')
    return journal


def package_reconciled(journal):
    from deploy.linux import native_runtime as runtime

    try:
        result = runtime.document(journal.path / 'result.json')
    except FileNotFoundError:
        return False
    return (journal.value.get('services_restored') is True and result.get('status') == 'rolled_back'
            and result.get('terminal') is True and result.get('package_reconciliation_required') is False)


def purge_old_release_packages(version):
    """Prune immutable payloads after the kit's APT transaction has exited."""
    packages = []
    try:
        from deploy.linux import native_backup as native, native_runtime as runtime
        from deploy.linux.native_restore import previous_update
        from deploy.linux.native_setup import setup_lock

        with setup_lock(), operation_lock(native.ROOT, wait=True):
            journal = latest_package_transaction(version)
            if journal is None or journal.value['status'] != 'committed' or not finished_transaction(journal):
                return
            runtime.no_transaction()
            current = runtime.release()[0]
            if current.name != journal.value['accepted_release'] or package_metadata(current)['version'] != version:
                return
            source = previous_update(current.name)
            if source.path != journal.path:
                return
            keep = {'sli-release-' + release for release in (current.name, source.value['previous'])}
            rows = subprocess.run(['/usr/bin/dpkg-query', '-W', '-f=${Package}\t${db:Status-Status}\n'],
                                  capture_output=True, text=True, check=True).stdout
            states = dict(line.split('\t', 1) for line in rows.splitlines())
            installed = {name for name, status in states.items() if status == 'installed'}
            require(len(keep) == 2 and keep <= installed, 'native_upgrade_retained_package_missing')
            packages = sorted(name for name in installed - keep if re.fullmatch(r'sli-release-beta1-[0-9a-f]{12}', name))
            if packages:
                # dpkg refuses broken reverse dependencies without selecting extra packages.
                subprocess.run(['/usr/bin/dpkg', '--purge', *packages], capture_output=True, check=True)
    except Exception as error:  # noqa: BLE001 - cleanup must not change the verified upgrade result
        if isinstance(error, subprocess.CalledProcessError):
            reason = f'{Path(error.cmd[0]).name} exit status {error.returncode}'
        elif isinstance(error, OSError):
            reason = f'{type(error).__name__} (errno={error.errno})'
        elif error.args == ('native_upgrade_retained_package_missing',):
            reason = 'current or rollback release package is missing'
        else:
            reason = failure_code(error)
        print(f'native_upgrade_release_purge_warning: {", ".join(packages) or "(no package list)"}: {reason}',
              file=sys.stderr)


def pending_package_recovery(version):
    from deploy.linux import native_runtime as runtime

    pending = []
    if not TRANSACTIONS.exists():
        return None
    for path in TRANSACTIONS.iterdir():
        try:
            result = runtime.document(path / 'result.json')
        except FileNotFoundError:
            result = {}
        # Older reconciliation receipts recorded the package check after readiness
        # but omitted services_restored.
        if result.get('terminal') is True and (result.get('status') in {'committed', 'aborted_before_checkpoint'}
                or (result.get('status') == 'rolled_back' and (result.get('services_restored') is True
                    or result.get('package_reconciliation_required') is False))):
            continue
        pending.append((path, result))
    if len(pending) != 1:
        return None  # The readiness gate can admit only one unfinished transaction.
    path, result = pending[0]
    recovery_pending = result.get('terminal') is False and result.get('reason_code') == 'native_upgrade_recovery_pending'
    reopening_interrupted = result.get('terminal') is True and result.get('status') == 'rolled_back'
    if not (recovery_pending or reopening_interrupted):
        return None
    journal = Journal(path)
    value = journal.value
    target = value.get('target_version', '')
    if (result.get('transaction') != path.name or value.get('kind') == 'rollback'
            or value['status'] not in {'candidate_testing', 'recovering', 'rolled_back'}
            or value.get('recovery_in_progress') is not True or value.get('checkpoint_restored') is not True
            or any(event['phase'] == 'committed' for event in value.get('events', []))
            or not re.fullmatch(r'[0-9][a-zA-Z0-9.+~]*-[0-9]+~deb13', target)):
        return None
    newer = subprocess.run(['/usr/bin/dpkg', '--compare-versions', version, 'gt', target], check=False, timeout=10)
    return journal if newer.returncode == 0 else None


def run_kit_coordinator(package, version, old, action, *arguments):
    from deploy.linux import native_install as install

    old, manifest, manifest_digest = install.inventory(old)
    seal = install.trusted(RECOVERY / old.name / 'recovery.json')
    saved = json.loads(seal)
    require(saved.get('python') == manifest['python'] and saved.get('manifest_sha256') == manifest_digest,
            'native_upgrade_recovery_mismatch')
    metadata = subprocess.run(['/usr/bin/dpkg-deb', '--showformat=${Package}\n${Version}\n', '--show', str(package)],
                              check=True, capture_output=True, text=True, timeout=10).stdout.splitlines()
    require(len(metadata) == 2 and metadata[1] == version
            and re.fullmatch(r'sli-release-[a-z0-9][a-z0-9.+-]{0,63}', metadata[0]), 'native_upgrade_package_mismatch')
    release = metadata[0].removeprefix('sli-release-')
    # The kit has verified this archive. Extract privately before APT calls the
    # old prerm. Use the retained, verified interpreter with the new modules.
    with tempfile.TemporaryDirectory(prefix='.kit-recovery-', dir=RECOVERY) as staging:
        subprocess.run(['/usr/bin/dpkg-deb', '--extract', str(package), staging], check=True)
        root = Path(staging) / 'opt/sli/releases' / release
        require(package_metadata(root)['version'] == version, 'native_upgrade_package_mismatch')
        script = install.trusted_path(root / 'deploy/linux/native_upgrade.py')
        return subprocess.run([manifest['python'], '-I', '-B', str(script), action, version, *arguments],
                              env=install.environment(), check=False).returncode


def run_package_recovery(package, version, journal):
    old = journal.value['previous']
    require(digest(RECOVERY / old / 'recovery.json') == journal.value['recovery_sha256'],
            'native_upgrade_recovery_mismatch')
    result = run_kit_coordinator(package, version, old, 'finish-package-recovery', journal.path.name)
    require(result == 0, 'native_upgrade_recovery_pending')


def removed_kit_database(machine):
    """Inspect retained data before setup restores the archived bind mount."""
    from deploy.linux import native_host as host, native_install as install, native_preinstall

    path = install.STATE / 'host-prepared.json'
    saved = json.loads(install.trusted(path))
    machine.validate_receipt_file(path)
    require(saved.get('version') == 1 and saved.get('mount') == host.MOUNT, 'native_reuse_installation_required')
    require(not machine.path(host.SYSTEMD_DIRECTORY + '/sli-postgresql.service').exists(),
            'native_reuse_installation_required')
    archive = install.STATE / 'removed-units'
    machine.backup_trusted(archive)
    candidates = []
    for entry in archive.iterdir():
        marker = entry / 'local/sli-postgresql.service'
        native_preinstall.trusted(marker)
        if marker.is_file():
            candidates.append((entry.lstat().st_mtime_ns, entry.name, marker.parent))
    require(candidates, 'native_reuse_installation_required')
    units = max(candidates)[2]
    local_name = host.SYSTEMD_DIRECTORY + '/' + host.MOUNT_UNIT
    local = machine.path(local_name)
    try:
        local.lstat()
    except FileNotFoundError:
        local_unit = None
    else:
        local_unit = install.trusted(local)
    mode = saved.get('storage_mode', 'uuid')
    if mode == 'directory':
        directory = saved['directory']
        database = machine.validate_database_directory(
            directory, fresh=False, filesystem_uuid=saved.get('filesystem_uuid'))
        archived = install.trusted(units / host.MOUNT_UNIT)
        require(archived == host.directory_mount_unit(directory).encode(), 'native_removed_units_untrusted')
        if local_unit is not None and local_unit != archived:
            raise host.configuration_conflict(local_name)

        target = machine.path(host.MOUNT)
        try:
            target.lstat()
        except FileNotFoundError:
            pass  # Setup creates a missing bind target.
        else:
            require(target.is_dir(), 'native_database_mount_mismatch')
            # ismount() misses same-filesystem binds. Only a containing mount
            # strictly above the target can identify an unused directory.
            points = host.run(['findmnt', '--noheadings', '--list', '--target', str(target),
                               '--output', 'TARGET']).splitlines()
            if machine.backup_mounted(database, target):
                require(points == [str(target)], 'native_database_mount_mismatch')
                # A bind can be read-only even though its source is writable.
                active = machine.database_filesystem(target, writable=True)
                require(active.get('target') == str(target)
                        and (saved.get('filesystem_uuid') is None or active.get('uuid') == saved['filesystem_uuid']),
                        'native_database_mount_mismatch')
                options = active.get('options', '').split(',')
                require('rw' in options and 'ro' not in options, 'native_database_filesystem_readonly')
            else:
                require(len(points) == 1 and points[0] in {str(parent) for parent in target.parents}
                        and not os.path.ismount(target) and not any(target.iterdir()),
                        'native_database_mount_mismatch')
    else:
        require(mode == 'uuid' and local_unit is None and not (units / host.MOUNT_UNIT).exists()
                and not (units / host.MOUNT_UNIT).is_symlink(), 'native_reuse_installation_required')
        machine.mount(saved['uuid'])
        directory = host.MOUNT
        database = machine.path(directory)
    pg_version = machine.path(directory + '/pgdata/18/main/PG_VERSION')
    require(pg_version.is_file() and pg_version.read_bytes().strip() == b'18', 'native_database_mount_mismatch')
    return database


def removed_kit_install(version, package):
    """Only the same kit may restore binaries after sli-remove kept the accepted state."""
    from deploy.linux import native_host, native_install as install, native_preinstall
    from deploy.linux import native_remove, native_runtime as runtime

    current = runtime.CURRENT
    if not current.is_symlink():
        return False
    target = current.readlink()
    require(current.lstat().st_uid == 0 and target.parent == runtime.RELEASES
            and re.fullmatch(r'[a-z0-9][a-z0-9.+-]{0,63}', target.name), 'native_upgrade_registry_mismatch')
    native_preinstall.trusted(target)
    if target.exists():
        return False

    native_preinstall.trusted(RUNTIME_HELPER)
    require(package and re.fullmatch(r'\./[A-Za-z0-9][A-Za-z0-9.+_~-]*\.deb', str(package)),
            'native_upgrade_package_invalid')
    require(not RUNTIME_HELPER.exists() and not native_remove.package_list() and install.SITE.is_file(),
            'native_reuse_installation_required')
    runtime.no_transaction()
    installed = runtime.document(runtime.STATE / 'installed.json')
    require(installed.get('release') == str(target), 'native_upgrade_registry_mismatch')
    native_host.validate_identity()
    validate_reuse_receipt(target)
    archive = RECOVERY / target.name
    seal = runtime.document(archive / 'recovery.json')
    manifest = install.trusted(archive / 'release/native-runtime.json')
    meta = install.trusted(archive / 'release/native-package.json')
    require(seal.get('release') == target.name
            and seal.get('manifest_sha256') == installed.get('manifest_sha256') == hashlib.sha256(manifest).hexdigest()
            and seal['content_checksums']['release/native-package.json']['sha256'] == hashlib.sha256(meta).hexdigest(),
            'native_upgrade_recovery_mismatch')
    saved = json.loads(meta)
    require(saved.get('schema_version') == 1 and saved.get('release') == target.name and saved.get('version') == version,
            'native_upgrade_package_mismatch')
    candidate = subprocess.run(['/usr/bin/dpkg-deb', '--showformat=${Package}\n${Version}\n', '--show', str(package)],
                               check=True, capture_output=True, text=True, timeout=10).stdout.splitlines()
    require(candidate == ['sli-release-' + target.name, version], 'native_upgrade_package_mismatch')
    machine = native_host.Host()
    database = removed_kit_database(machine)
    backup = install.site_configuration().get('backup_root')
    root = machine.validate_backup_root(backup, database=database) / 'native' if backup else None
    check_checkpoint_space(root=root, database=database)
    return True


def install_kit_upgrade(version, package, *packages, repository=False):
    from deploy.linux import native_preinstall, native_runtime as runtime

    require(re.fullmatch(r'[0-9][a-zA-Z0-9.+~]*-[0-9]+~deb13', version), 'native_upgrade_package_invalid')
    local_deb = r'\./[A-Za-z0-9][A-Za-z0-9.+_~-]*\.deb'
    apt_candidate = r'[a-z0-9][a-z0-9+.-]+(?::[a-z0-9]+)?=(?:[0-9]+:)?[0-9][a-zA-Z0-9.+~-]*'
    require(packages and package in packages
            and re.fullmatch(local_deb, package)
            and all(re.fullmatch(local_deb, name) or re.fullmatch(apt_candidate, name) for name in packages),
            'native_upgrade_package_invalid')
    source = []
    if repository:
        from deploy.linux.native_update import repository_options

        require(all(re.fullmatch(local_deb, name) for name in packages), 'native_upgrade_package_invalid')
        source = [*repository_options(), '--no-download']
    require_no_reuse_claim(TRANSACTIONS.parent / 'state')
    with operation_lock(Path('/run'), name='sli-beta-kit.lock'):
        require_no_reuse_claim(TRANSACTIONS.parent / 'state')
        old = None
        if native_preinstall.recovery_required() and not removed_kit_install(version, package):
            old = runtime.release()[0]
        upgrading = old is not None and package_metadata(old)['version'] != version
        if repository:
            require(upgrading, 'native_upgrade_intent_mismatch')
        status = 1
        try:
            if upgrading:
                status = run_kit_coordinator(Path(package), version, old.name, 'prepare-package')
                if status:
                    return status
            status = 1  # Preserve recovery when launching APT raises an exception.
            status = subprocess.run(
                ['/usr/bin/apt-get', *source, '--assume-yes', '-o', 'APT::Get::allow-Downgrades=false',
                 '-o', 'Dpkg::Options::=--force-confdef', '-o', 'Dpkg::Options::=--force-confold',
                 'install', '--no-remove', '--fix-broken', *packages], check=False,
                env=dict(os.environ, DEBIAN_FRONTEND='noninteractive')).returncode
            return status
        finally:
            if status and upgrading:
                journal = latest_package_transaction(version)
                if journal is not None and journal.value['previous'] == old.name:
                    recovery = run_kit_coordinator(Path(package), version, old.name, 'recover-package-install')
                    if recovery == 0:
                        print('Correct the reported error and retry with bash ./install-beta-kit.', file=sys.stderr)


def check_package_space(version, package=None):
    from deploy.linux import native_preinstall, native_runtime as runtime

    require_no_reuse_claim(TRANSACTIONS.parent / 'state')

    require(re.fullmatch(r'[0-9][a-zA-Z0-9.+~]*-[0-9]+~deb13', version), 'native_upgrade_package_invalid')
    if not native_preinstall.recovery_required():
        return  # Fresh installation or recovery of an interrupted first start.
    if package is not None:
        pending = pending_package_recovery(version)
        if pending is not None:
            run_package_recovery(Path(package), version, pending)
    candidate_sha256 = hashlib.sha256(Path(__file__).with_name('native_runtime.py').read_bytes()).hexdigest()
    native_preinstall.check_runtime_helper(candidate_sha256, path=RUNTIME_HELPER,
                                           state=runtime.STATE, recovery=RECOVERY)
    if removed_kit_install(version, package):
        return
    if version == package_metadata(runtime.release()[0])['version']:
        return  # Same-version reinstall or explicit package reconciliation.
    journal = latest_package_transaction(version)
    if journal is not None:
        value = journal.value
        if value['status'] != 'committed' and not (
                value['status'] == 'aborted_before_checkpoint' and value.get('services_restored') is True):
            return  # Keep existing checkpoint reuse and recovery in their original paths.
    check_checkpoint_space()


def prepare_package(version):
    from deploy.linux import native_runtime as runtime
    import uuid

    require(re.fullmatch(r'[0-9][a-zA-Z0-9.+~]*-[0-9]+~deb13', version), 'native_upgrade_package_invalid')
    root = runtime.release()[0]
    previous = package_metadata(root)['version']
    if version == previous:
        return  # Same-version reinstall, or explicit reconciliation after rollback.
    # A failed transaction requires explicit operator reconciliation; configure
    # and repeated APT must never silently try the candidate again.
    journal = latest_package_transaction(version)
    if journal is not None:
        if journal.value['status'] == 'aborted_before_checkpoint':
            if not journal.value.get('services_restored'):
                resume_package(version)
        elif journal.value['status'] == 'rolled_back' and package_reconciled(journal):
            pass  # The kit restored the previous packages. Start a fresh attempt.
        elif journal.value['status'] != 'committed':
            require(journal.value['status'] == 'checkpoint_verified' and journal.value['step'] == 'after',
                    'native_upgrade_reconciliation_required')
            # An explicit resume has finished preparation. APT may now recheck
            # that same checkpoint, without allocating another transaction.
            resume_package(version)
            return
    transaction = uuid.uuid4().hex
    candidate = 'apt-' + hashlib.sha256(version.encode()).hexdigest()[:24]
    prepare(candidate, transaction, target_version=version, previous_version=previous)


def resume_package(version):
    """Resume one durable intent; package reconciliation runs outside APT locks."""
    from deploy.linux import native_runtime as runtime

    journal = package_transaction(version)
    if run_service('resume-package', journal.path.name, [version]):
        return Journal(journal.path).value
    value = journal.value
    if value['status'] == 'aborted_before_checkpoint':
        from deploy.linux import native_backup as native

        with operation_lock(native.ROOT, wait=True):
            require(runtime.release()[0].name == value['previous'], 'native_upgrade_intent_mismatch')
            restart_aborted_prepare(journal)
        return journal.value
    if value['status'] in {'migrating', 'candidate_testing', 'recovering', 'committed', 'rolled_back'}:
        if value['status'] != 'rolled_back':
            release = value.get('activation_release') or value.get('testing_release') or value['candidate']
            if value.get('recovery_in_progress'):
                release = value.get('activation_release', value['candidate'])
            configure_package(release, version)
        journal = package_transaction(version)
        if journal.value['status'] == 'rolled_back':
            from deploy.linux import native_backup as native

            with operation_lock(native.ROOT, wait=True):
                finish_rollback(journal)
            reconcile(version)
        return journal.value
    root = runtime.release()[0]
    candidate = value['coordinator_release'] if value.get('reuse_existing') else 'apt-' + hashlib.sha256(version.encode()).hexdigest()[:24]
    require(value['status'] in {'preflight', 'fenced', 'checkpoint_verified'}
            and value['candidate'] == candidate and value['previous'] == root.name
            and value.get('previous_version') == package_metadata(root)['version'],
            'native_upgrade_reconciliation_required')
    return prepare(candidate, journal.path.name, target_version=version,
                   previous_version=value['previous_version'],
                   **({'reuse_existing': True} if value.get('reuse_existing') else {}))


def check_package(version):
    from deploy.linux import native_runtime as runtime

    root = runtime.release()[0]
    if package_metadata(root)['version'] == version:
        runtime.no_transaction()
        return
    journal = package_transaction(version)
    require(journal.value['status'] == 'checkpoint_verified' and journal.value['step'] == 'after'
            and journal.value['previous'] == root.name, 'native_upgrade_package_intent_required')


def worker_logins_added(previous_roles, candidate_roles):
    """A release may add only migrate-provisioned worker logins, unprivileged.

    migrate.configure_worker_logins creates these NOINHERIT logins and refuses
    any extra privilege; every other role change still blocks the upgrade.
    """
    from deploy.linux.migrate import WORKER_LOGINS

    if not isinstance(previous_roles, list) or not isinstance(candidate_roles, list):
        return False
    old = {tuple(row) for row in previous_roles}
    new = {tuple(row) for row in candidate_roles}
    allowed = {login for login, _, _ in WORKER_LOGINS}
    allowed.update({"adlog_storage_lifecycle_worker", "adlog_storage_lifecycle_delete", "adlog_storage_lifecycle_guard"})
    return old <= new and all(row[0] in allowed and not any(row[1:]) for row in new - old)


def compatible(previous, candidate):
    keys = ('python', 'python_sha256', 'postgres_version', 'migration_ledger', 'plugins')
    require(all(key in previous and previous[key] == candidate.get(key) for key in keys)
            and 'roles' in previous
            and (previous['roles'] == candidate.get('roles')
                 or worker_logins_added(previous['roles'], candidate.get('roles'))),
            'native_upgrade_incompatible_inventory')


def migration_required(previous, candidate, previous_digest, root):
    """Only an explicitly bound, forward ledger may change the schema."""
    if previous['migration_ledger'] == candidate.get('migration_ledger'):
        compatible(previous, candidate)
        return False
    compatible(previous, {**candidate, 'migration_ledger': previous['migration_ledger']})
    old, new = previous['migration_ledger'], candidate.get('migration_ledger')
    bound = candidate.get('checkpoint_upgrade_from')
    require((bound is None or bound == previous_digest)
            and isinstance(new, list) and len(new) > len(old) and new[:len(old)] == old,
            'native_upgrade_migration_not_authorized')
    from deploy.linux.existing_postgres_bootstrap import forward_migration_inventory
    from deploy.linux.native_pg_inventory import migration_checksum_variants, verify_ledger

    # The preceding release pins the prefix. Check the full candidate ledger's
    # shape and bind every forward SQL file in this release to its attestation.
    verify_ledger(new, new)
    migration_root = root / 'config/postgres_migrations'
    by_version = {row['version']: row for row in new}
    seen = set()
    for path in migration_root.glob('*.sql'):
        match = re.fullmatch(r'(\d+)_.*\.sql', path.name)
        if match and not re.search(r'(?:\.rollback|_rollback)\.sql$', path.name):
            version = int(match[1])
            require(version not in seen and version in by_version, 'update_migration_ledger_mismatch')
            body = path.read_bytes()
            hashes = (migration_checksum_variants(body) if re.fullmatch(r'\d+_[A-Za-z0-9_]+\.sql', path.name)
                      else {hashlib.sha256(body).hexdigest()})
            require(by_version[version]['sha256'] in hashes, 'update_migration_ledger_mismatch')
            seen.add(version)
    # Every new ledger entry must have actual forward SQL in this release.
    inventory = {item.version: item for item in forward_migration_inventory(migration_root)}
    for row in new[len(old):]:
        item = inventory.get(row['version'])
        require(item is not None and item.name == row['name'] and item.sha256 == row['sha256'],
                'native_upgrade_migration_sql_missing')
    return True


def wait_restore_databases():
    """Probe engines without requiring the schema we are about to recover."""
    from deploy.linux import native_runtime as runtime
    try:
        runtime.wait_databases()
    except RuntimeError as error:
        if str(error) == 'native_database_unready':
            raise RuntimeError('native_upgrade_restore_databases_unready') from None
        raise


def check_configuration(companion, *, include_secrets=True):
    """Validate the entire write set before migration or a database stop."""
    from deploy.linux import backup, native_backup as native

    files = []
    for category in (('secrets', 'postgresql') if include_secrets else ('postgresql',)):
        source = companion / category
        captured = set(backup.content_inventory(source, exclude_manifest=False))
        if category == 'secrets':
            _, targets, unexpected = native.managed_secret_paths()
        else:
            targets = {name: POSTGRES_CONFIG / name for name in
                       backup.content_inventory(POSTGRES_CONFIG, exclude_manifest=False)}
            unexpected = set()
        live = set(targets)
        if captured != live or unexpected:
            raise ConfigurationInventoryChanged(category, captured, live, unexpected)
        files.extend((source / name, target) for name, target in targets.items())
    captured = {name for name in ('runtime.json', 'site.toml') if (companion / name).exists()}
    live = {name for name in captured if (native.CONFIG / name).exists()}
    if captured != live:
        raise ConfigurationInventoryChanged('configuration', captured, live, set())
    files.extend((companion / name, native.CONFIG / name) for name in captured)
    for _, target in files:
        check_configuration_target(target)
    return files


def check_configuration_target(target):
    from deploy.linux import native_install as install

    if not target.is_relative_to(POSTGRES_CONFIG):
        install.trusted_path(target)
        require(target.lstat().st_nlink == 1, 'native_backup_inventory_invalid')
        return
    import pwd
    import stat

    info = target.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and target.resolve(strict=True) == target
            and info.st_uid in {0, pwd.getpwnam('postgres').pw_uid}
            and not info.st_mode & 0o022, 'native_upgrade_postgres_configuration_untrusted')


def restore_checkpoint(journal, *, committed_source=None):
    """Replay a fenced set for automatic recovery or a separate operator intent."""
    from deploy.linux import backup, native_backup as native, native_install as install
    from deploy.linux import native_runtime as runtime, restore_existing as restore
    from deploy.linux import operation_wait
    from deploy.linux.update_checkpoint import snapshot

    require(journal.value['status'] != 'committed'
            and not any(event['phase'] == 'committed' for event in journal.value.get('events', [])),
            'native_upgrade_committed_no_rollback')
    require(journal.value['status'] == 'recovering' and journal.value['step'] == 'before',
            'native_upgrade_recovery_intent_required')
    source_journal = committed_source or journal
    if committed_source is not None:
        require(journal.value.get('kind') == 'rollback' and journal.value.get('safety_backup')
                and journal.value.get('checkpoint_transaction') == source_journal.path.name
                and source_journal.value['status'] == 'committed' and finished_transaction(source_journal),
                'native_upgrade_recovery_intent_required')
    metadata = source_journal.path / 'file-metadata.json'
    require(digest(metadata) == source_journal.value['file_metadata_sha256'], 'native_upgrade_metadata_mismatch')
    checkpoint = checkpoint_root(source_journal) / source_journal.value['checkpoint']
    checkpoint_receipt(source_journal)
    fence_restore(journal)
    with snapshot(checkpoint.parent, checkpoint.name, temporary_root=checkpoint.parent,
                  progress=operation_wait.made_progress) as (private, _):
        require(digest(private / 'manifest.json') == source_journal.value['checkpoint_sha256'],
                'native_upgrade_checkpoint_mismatch')
        manifest, data, data_manifest = native.verify(private, checkpoint.name)
        require(manifest['consistency_point']['writers_fenced'] is True)
        companion = private / 'companion'
        files = check_configuration(companion, include_secrets=committed_source is None)
        # Configuration has not changed contract during a SQL-only upgrade.
        # Rewrite captured bytes in place, preserving service ownership/modes.
        # Durable before the stop: a retry after a crash must not wait for the database.
        journal.value['restore_databases_stopped'] = True
        journal.write()
        install.command(['systemctl', 'stop', *runtime.DATABASES])
        if committed_source is not None:
            from deploy.linux.native_restore import restore_credentials, secret_material

            config = json.loads((companion / 'runtime.json').read_bytes())
            restore_credentials(secret_material(companion, config), config)
        # Recheck trust at write time. Do not even open excluded files for fsync.
        for source, target in files:
            check_configuration_target(target)
            target.write_bytes(source.read_bytes())
            sync_tree(target)
        install.command(['systemctl', 'start', *runtime.DATABASES])
        wait_restore_databases()
        journal.value.pop('restore_databases_stopped', None)
        journal.write()
        with native.environment(native.settings()):
            restore.restore_components(data, private, data_manifest, ("postgres",), replace_existing=True)
        # Administrative roots must survive, especially this journal/checkpoint.
        for path in native.DATA.iterdir():
            if path.name not in native.EXCLUDED_FILES:
                require(not path.is_symlink(), 'native_upgrade_files_symlink')
                if path.is_dir():
                    operation_wait.remove_tree(path)
                else:
                    path.unlink()
                    operation_wait.made_progress()
        for source in (data / 'files').iterdir():
            require(source.name not in native.EXCLUDED_FILES, 'native_upgrade_files_reserved')
            destination = native.DATA / source.name
            if source.is_dir():
                operation_wait.copy_tree(source, destination)
            else:
                operation_wait.copy_file(source, destination)
        observed = {}
        for path in native.DATA.iterdir():
            if path.name in native.EXCLUDED_FILES:
                continue
            if path.is_dir():
                observed.update({path.name + '/' + key: value for key, value in
                                 backup.content_inventory(path, exclude_manifest=False,
                                                          check=operation_wait.InventoryProgress()).items()})
            else:
                observed[path.name] = {'sha256': digest(path, progress=True), 'size': path.stat().st_size}
        require(backup.content_inventory(data / 'files', exclude_manifest=False,
                                         check=operation_wait.InventoryProgress()) == observed,
                'native_upgrade_files_readback_failed')
        # State is a separate protected component, never overlaid onto the journal.
        for path in native.STATE.iterdir():
            require(not path.is_symlink())
            if path.is_dir():
                operation_wait.remove_tree(path)
            else:
                path.unlink()
                operation_wait.made_progress()
        operation_wait.copy_tree(companion / 'state', native.STATE, dirs_exist_ok=True)
        for name, (uid, gid, mode) in json.loads(install.trusted(metadata)).items():
            relative = Path(name)
            require(not relative.is_absolute() and '..' not in relative.parts and len(relative.parts) > 1)
            base = {'files': native.DATA, 'state': native.STATE}[relative.parts[0]]
            target = base.joinpath(*relative.parts[1:])
            require(target.resolve(strict=True) == target and target.is_relative_to(base))
            os.chown(target, uid, gid)
            target.chmod(mode)
            operation_wait.made_progress()
        for path in native.DATA.iterdir():
            if path.name not in native.EXCLUDED_FILES:
                sync_tree(path)
        sync_tree(native.STATE)
        journal.value['checkpoint_restored'] = True
        journal.write()


def switch(root, manifest, manifest_digest, previous_receipt_path=None, *, allow_uninstalled=False):
    from deploy.linux import native_install as install

    installed_path = install.STATE / 'installed.json'
    receipt_path = previous_receipt_path or installed_path
    if allow_uninstalled and previous_receipt_path is None and not (receipt_path.exists() or receipt_path.is_symlink()):
        receipt = {}
    else:
        receipt = json.loads(install.trusted(receipt_path))
    installed_at = (receipt.get('installed_at_utc') if receipt.get('release') == str(root)
                    else datetime.now(timezone.utc).isoformat())
    temporary = install.CURRENT.with_name('.upgrade-current')
    if temporary.is_symlink():
        require(os.readlink(temporary) == str(root), 'native_upgrade_pointer_busy')
    else:
        require(not temporary.exists(), 'native_upgrade_pointer_busy')
        temporary.symlink_to(root)
    os.replace(temporary, install.CURRENT)
    directory = os.open(install.CURRENT.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    selected_receipt = dict(manifest, release=str(root), manifest_sha256=manifest_digest)
    if installed_at is not None:
        selected_receipt['installed_at_utc'] = installed_at
    install.atomic(installed_path, selected_receipt)


def testing_units(transaction=None):
    from deploy.linux import native_install as install

    for unit in ('sli-ready.service', 'sli-health.service', 'sli-dotnet-api.service',
                 'sli-dotnet-notification-setup.service', 'sli-dotnet-notification-delivery.service'):
        path = VOLATILE_UNITS / (unit + '.d') / '90-sli-upgrade.conf'
        if transaction:
            ensure_directory(path.parent)
            value = ('SLI_NATIVE_UPGRADE_TESTING=1' if unit.startswith('sli-dotnet-')
                     else 'SLI_NATIVE_UPGRADE_TRANSACTION=' + transaction)
            path.write_text('[Service]\nEnvironment=' + value + '\n')
            path.chmod(0o644)
        else:
            path.unlink(missing_ok=True)
    install.command(['systemctl', 'daemon-reload'])


def start_checked(checked_runtime=None):
    from deploy.linux import native_install as install, native_runtime as runtime

    if checked_runtime is not None:
        runtime = checked_runtime
    config = runtime.configuration()
    unit_name = getattr(runtime, 'active_unit_name', runtime.unit_name)
    # After apt remove the stopped units are unloaded, and reset-failed on an
    # unloaded unit exits 1. Only failed units need their state cleared.
    names = ['sli-ready.service', 'sli-health.service', *map(unit_name, runtime.selected(config))]
    failed = [name for name in names if subprocess.run(['systemctl', 'is-failed', '--quiet', name],
                                                        check=False, timeout=30).returncode == 0]
    if failed:
        install.command(['systemctl', 'reset-failed', *failed])
    install.command(['systemctl', 'start', 'sli-ready.service'])
    target = 'sli-dotnet.target' if unit_name('api').startswith('sli-dotnet-') else 'sli-runtime.target'
    install.command(['systemctl', 'start', target])
    try:
        install.wait_api(config, startup_timeout=UPGRADE_API_READY_SECONDS)
    except RuntimeError as error:
        code = failure_code(error)
        if code not in {'native_install_api_unready', 'native_api_tls_untrusted'}:
            raise
        unit = unit_name('api')
        raise install.UnitCommandFailure(unit, None, failure_message(code), code=code) from None

    def check_services():
        for service in runtime.selected(config):
            row = runtime.systemd(service)
            if row.get('ActiveState') != 'active' or int(row.get('MainPID', '0')) <= 1:
                unit = unit_name(service)
                exit_code = int(row['ExecMainStatus']) if row.get('ExecMainStatus', '').isdigit() else None
                raise install.UnitCommandFailure(unit, exit_code, f'{unit} has no active main process.',
                                                 code='native_upgrade_service_unready')

    install.wait_health(check_services=check_services)


def publish(journal, status, *, terminal=True, reason_code=None, **values):
    from deploy.linux import native_install as install

    if reason_code or 'failure_reason_code' in journal.value:
        code = reason_code or journal.value['failure_reason_code']
        values.update(reason_code=code, message=failure_message(code, journal.value.get('failure_detail')))
    for name in ('failure_detail', 'recovery_failure_detail', 'recovery_failure_reason_code'):
        if name in journal.value:
            values[name] = journal.value[name]
    if journal.value.get('operation_durations'):
        values['operation_durations'] = journal.value['operation_durations']
    verification = journal.value.get('checkpoint_verification', 'restore')
    if verification in ('integrity', 'restore'):
        values['checkpoint_verification'] = verification
    install.atomic(journal.path / 'result.json', dict(schema_version=1, transaction=journal.path.name,
                   status=status, terminal=terminal, **values))


def configure_candidate(root, manifest):
    from deploy.linux import native_install as install, native_runtime as runtime

    # Generate candidate units with candidate code, never overwrite its host
    # helper with the coordinator's older module after APT has unpacked it.
    helper_sha256 = digest(root / 'deploy/linux/native_runtime.py')
    require(manifest.get('runtime_helper_sha256', helper_sha256) == helper_sha256,
            'native_upgrade_runtime_helper_mismatch')
    code = (
        'import json, sys\n'
        'sys.path.insert(0, sys.argv[1])\n'
        'from deploy.linux.native_preinstall import GuardError\n'
        'from deploy.linux.native_runtime import configure\n'
        'try:\n'
        '    configure(json.loads(sys.argv[2]))\n'
        'except GuardError as error:\n'
        '    paths = getattr(error, "conflict_paths", ())\n'
        '    if not paths:\n'
        '        raise\n'
        '    for path in paths:\n'
        '        print("native_existing_configuration_conflict: " + path, file=sys.stderr)\n'
        '    sys.exit(1)\n'
    )
    config = runtime.configuration()
    site = install.site_configuration()
    if 'notification_proxy' in site:
        config = dict(config, notification_proxy=site['notification_proxy'])
    else:
        config = {key: value for key, value in config.items() if key != 'notification_proxy'}
    install.command([manifest['python'], '-I', '-B', '-c', code, str(root),
                     json.dumps(config, sort_keys=True)], cwd=root, env=install.environment())


def restore_helpers(recovery, preserve_coordinator=False):
    from deploy.linux import native_install as install

    for name in ('native_host.py', 'native_runtime.py', 'native_install.py', 'native_backup.py',
                 'native_upgrade.py', 'native_clickhouse_endpoint.py', 'native_preinstall.py', 'native_pins.json', 'secrets-manifest.json', 'backup_policy.py', 'operation_wait.py'):
        destination = RUNTIME_HELPER.parent / name
        require(not destination.is_symlink(), 'native_upgrade_helper_symlink')
        if preserve_coordinator and name == 'native_upgrade.py':
            # Retain the verified new launcher's journal-bound reuse dispatch.
            continue
        source = recovery / 'release/deploy/linux' / name
        # Legacy services do not import these newer helpers. Keep them available
        # to the new setup/resume entry points, which survive a runtime rollback.
        if name in {'operation_wait.py', 'native_preinstall.py'} and not source.exists() and not source.is_symlink():
            continue
        destination.write_bytes(install.trusted(source))
        destination.chmod(0o640 if name.endswith('.json') else 0o644)


def retained_runtime(recovery):
    """Use the accepted service catalog, which can predate new worker units."""
    from deploy.linux import native_install as install

    path = recovery / 'release/deploy/linux/native_runtime.py'
    install.trusted(path)
    spec = importlib.util.spec_from_file_location('sli_accepted_runtime', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def restore_agents_unit(recovery):
    """A frozen release snapshot may predate an accepted agents reconfiguration."""
    from deploy.linux import native_install as install, native_runtime as runtime

    intent = install.STATE / 'agents-reconfigure.json'
    if intent.exists() or intent.is_symlink():
        require(runtime.document(intent).get('status') in {'applied', 'configured'},
                'native_agents_reconfigure_pending')
        # Use the restored runtime settings and the accepted coordinator's
        # renderer. Never edit the sealed recovery snapshot or replay its old flag.
        # .NET units are regenerated from the restored runtime.json at reload.
        rendered = runtime.units(runtime.configuration())
        if 'sli-api.service' not in rendered:
            return
        body = rendered['sli-api.service']
        saved = install.trusted(recovery / 'units/sli-api.service').decode('utf-8')
        install.replace_managed(UNITS / 'sli-api.service', {saved, body}, body)


def refresh_server_certificate():
    from deploy.linux import native_install as install

    # The coordinator holds the backup operation lock and has fenced the API.
    if install.refresh_tls() == 'staged':
        print(install.TLS_ROLLOVER_NOTICE, flush=True)


def migration_state(old, previous, restrict_key):
    """Bind a full schema dump and verified ledger to one read-only snapshot."""
    from deploy.linux import backup, native_backup as native, native_pg_inventory, operation_wait

    try:
        with native.environment(native.settings()), backup.pg_passfile() as passfile, backup.pg_connect(passfile) as db:
            # Acquire the migrator's session lock BEFORE taking the snapshot.
            # A disconnected psql may still have a backend finishing its batch.
            if db.execute("SELECT pg_try_advisory_lock(hashtext('sli_linux_stand_migrate'))").fetchone()[0] is not True:
                return None
            db.commit()
            db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            snapshot, database = db.execute(
                "SELECT pg_export_snapshot(), oid FROM pg_database WHERE datname = current_database()").fetchone()
            ledger = native_pg_inventory.read_ledger(db)
            if not ledger:
                return None
            proof = native_pg_inventory.verify_ledger(ledger, previous['migration_ledger'], root=old)
            with backup.helper_temporary_directory(prefix='sli-upgrade-schema-') as work:
                schema = Path(work) / 'schema.sql'
                # PG18 normally randomizes the plain dump's psql restriction key.
                # Use one fresh key for both dumps, never a package constant.
                backup.pg_tool(['pg_dump', '--no-password', *backup.postgres_target().arguments(),
                                '--dbname=sli', '--schema-only', f'--snapshot={snapshot}',
                                f'--restrict-key={restrict_key}', f'--file={schema}'], passfile,
                               watch=operation_wait.Watch('postgres_dump', minimum=backup.TIMEOUT),
                               progress=lambda: operation_wait.file_bytes(schema))
                if not schema.stat().st_size:
                    return None
                return database, proof['ledger_sha256'], digest(schema, progress=True)
    except operation_wait.OperationTimeout:
        raise
    except Exception:  # Optional proof unavailable. Never expose SQL, paths or server diagnostics.
        return None


def activate(journal, candidate):
    from deploy.linux import native_install as install, native_runtime as runtime

    old, previous, old_digest = install.inventory(journal.value['previous'])
    root, manifest, manifest_digest = candidate
    require(package_metadata(root)['version'] == journal.value['target_version'], 'native_upgrade_package_mismatch')
    migrating = migration_required(previous, manifest, old_digest, root)
    # Verify the retained source/runtime and checkpoint again before switching.
    recovery, _ = verify_recovery(old.name)
    require(digest(recovery / 'recovery.json') == journal.value['recovery_sha256'], 'native_upgrade_recovery_mismatch')
    checkpoint = checkpoint_root(journal) / journal.value['checkpoint']
    require(digest(checkpoint / 'manifest.json') == journal.value['checkpoint_sha256'], 'native_upgrade_checkpoint_mismatch')
    checkpoint_receipt(journal)
    prepared = journal.value['status'] == 'checkpoint_verified'
    if prepared:
        fence()
        check_configuration(checkpoint / 'companion')
        # Persist the actual unpacked release before the first irreversible intent.
        journal.value.update(activation_release=root.name, schema_changed=migrating)
        journal.write()
        journal.transition('migrating')
        if migrating:
            import secrets
            from deploy.linux.native_pg_migrate import migrate

            restrict_key = secrets.token_hex(32)
            before = migration_state(old, previous, restrict_key)
            migration_started = time.monotonic()
            try:
                migrate(root)
            except RuntimeError as error:
                # A successful atomic batch must extend the full ledger. Only
                # this synchronous failure can prove rollback before any switch.
                if (failure_code(error) == 'native_pg_migration_failed' and before is not None
                        and not journal.value.get('candidate_writes_possible')
                        and migration_state(old, previous, restrict_key) == before):
                    journal.value.update(schema_changed=False, migration_rolled_back=True)
                raise
            journal.value['migration_committed'] = True
            journal.value.setdefault('operation_durations', {})['migration_seconds'] = time.monotonic() - migration_started
        journal.complete()
    if journal.value['status'] == 'migrating':
        require(journal.value['step'] == 'after', 'native_upgrade_migration_interrupted')
        journal.transition('candidate_testing')
    require(journal.value['status'] == 'candidate_testing', 'native_upgrade_reconciliation_required')
    journal.value.update(candidate=root.name, testing_release=root.name, candidate_writes_possible=True)
    journal.write()
    if not prepared:
        fence()
    journal.value['activation_stage'] = 'configuring_candidate'
    configure_candidate(root, manifest)
    refresh_server_certificate()
    switch(root, manifest, manifest_digest)
    testing_units(journal.path.name)
    journal.value['activation_stage'] = 'checking_candidate_readiness'
    start_checked()
    # Save accepted management code without the temporary test overrides.
    # stop_writers accepts a failed stop exit only after proving every writer dead.
    journal.value['activation_stage'] = 'stopping_verified_candidate'
    fence()
    testing_units()
    journal.value['activation_stage'] = 'saving_candidate_recovery'
    install.preserve_recovery(root, manifest, manifest_digest)
    journal.value.pop('activation_stage')
    if journal.value['step'] == 'before':
        journal.complete()
    journal.transition('committed')
    journal.complete(accepted_release=root.name)
    finish_committed(journal, candidate)


def finish_committed(journal, candidate):
    """Commit is a one-way boundary, including intent before its completion write."""
    from deploy.linux import native_install as install

    root, manifest, manifest_digest = candidate
    require(journal.value['status'] == 'committed', 'native_upgrade_reconciliation_required')
    require(package_metadata(root)['version'] == journal.value['target_version'], 'native_upgrade_package_mismatch')
    schedule = remember_backup_schedule(journal)
    switch(root, manifest, manifest_digest)
    testing_units()
    if journal.value['step'] == 'before':
        journal.complete(accepted_release=root.name)
    # Durable commit precedes opening ingress. Never roll back a committed
    # transaction, even if the subsequent start/readback fails.
    publish(journal, 'committed', accepted_release=root.name, schema_changed=journal.value.get('schema_changed', False))
    receipt = json.loads(install.trusted(install.STATE / 'package-install.json'))
    receipt.update(release=root.name, status='configured')
    install.atomic(install.STATE / 'package-install.json', receipt)
    start_checked()
    install.command(['systemctl', 'enable', '--now', 'sli.target'])
    install.start_backup_schedule(schedule)
    journal.value['services_restored'] = True
    journal.write()
    publish(journal, 'committed', accepted_release=root.name, schema_changed=journal.value.get('schema_changed', False),
            services_restored=True)
    cleanup_recovery_copies(journal)
    cleanup_checkpoints()


def recover_compatible(journal):
    """Return the old application, restoring the complete set after SQL intent."""
    from deploy.linux import native_install as install, native_runtime as runtime

    require(journal.value['status'] != 'committed'
            and not any(event['phase'] == 'committed' for event in journal.value.get('events', [])),
            'native_upgrade_committed_no_rollback')
    prepared_only = journal.value['status'] == 'checkpoint_verified'
    remember_backup_schedule(journal)
    if not journal.value.get('recovery_in_progress'):
        reason = failure_code(RuntimeError(journal.value.get('failure_reason_code', '')))
        print(f'native_upgrade_rollback reason_code={reason}', file=sys.stderr, flush=True)
        journal.value['recovery_in_progress'] = True
        journal.write()
    fence_restore(journal)
    if journal.value['status'] != 'recovering':
        if journal.value['step'] == 'before':
            journal.complete()
        journal.transition('recovering')
    recovery, _ = verify_recovery(journal.value['previous'])
    root, manifest, manifest_digest = install.inventory(journal.value['previous'])
    if (journal.value['step'] == 'before' and not journal.value.get('checkpoint_restored')
            and journal.value.get('schema_changed')):
        restore_checkpoint(journal)
        journal.value['checkpoint_restored'] = True
        journal.write()
    if prepared_only:
        require(runtime.release()[0] == root, 'native_upgrade_intent_mismatch')
    else:
        switch(root, manifest, manifest_digest, recovery / 'installed.json')
    restore_helpers(recovery, bool(journal.value.get('reuse_existing')))
    # Restore the saved vendor definitions. Local overrides were never changed.
    for path in (recovery / 'units').iterdir():
        destination = UNITS / path.name
        require(not destination.is_symlink(), 'native_upgrade_unit_symlink')
        destination.write_bytes(path.read_bytes())
        destination.chmod(0o644)
    restore_agents_unit(recovery)
    testing_units(journal.path.name)
    if journal.value['step'] == 'before':
        journal.complete()
    # The same closed-ingress health gate validates the restored release.
    journal.value.update(testing_release=root.name)
    journal.transition('candidate_testing')
    if journal.value.get('reuse_existing') or journal.value.get('dotnet_coordinator'):
        start_checked(retained_runtime(recovery))
    else:
        start_checked()
    # Restart to clear the testing environment. The data restore is already
    # complete, so a draining backend cannot block reopening the old release.
    stop_application()
    testing_units()
    journal.complete()
    journal.transition('recovering')
    journal.complete()
    journal.transition('rolled_back')
    finish_rollback(journal)


def finish_rollback(journal):
    from deploy.linux import native_install as install

    require(journal.value['status'] == 'rolled_back', 'native_upgrade_reconciliation_required')
    schedule = remember_backup_schedule(journal)
    if journal.value['step'] == 'before':
        journal.complete(accepted_release=journal.value['previous'])
    publish(journal, 'rolled_back', accepted_release=journal.value['previous'], package_reconciliation_required=True)
    if journal.value.get('reuse_existing') or journal.value.get('dotnet_coordinator'):
        recovery, _ = verify_recovery(journal.value['previous'])
        start_checked(retained_runtime(recovery))
    else:
        start_checked()
    install.command(['systemctl', 'enable', '--now', 'sli.target'])
    install.start_backup_schedule(schedule)
    journal.value['services_restored'] = True
    journal.write()
    publish(journal, 'rolled_back', accepted_release=journal.value['previous'], package_reconciliation_required=True,
            services_restored=True)
    cleanup_checkpoints()


def publish_recovery_failure(journal, error):
    record_failure(journal, error, recovery=True)
    fenced = False
    if not isinstance(error, DatabaseBusy):
        try:
            fence_restore(journal)
            fenced = True
        except Exception:
            pass
    try:
        testing_units()
    except Exception:
        pass
    publish(journal, 'failed', terminal=False, writers_fenced=fenced,
            reason='native_upgrade_recovery_failed', reason_code='native_upgrade_recovery_pending')


def finish_package_recovery(version, transaction):
    from deploy.linux import native_backup as native, native_install as install

    require(re.fullmatch(r'[0-9][a-zA-Z0-9.+~]*-[0-9]+~deb13', version)
            and re.fullmatch(r'[0-9a-f]{32}', transaction), 'native_upgrade_identity_invalid')
    with operation_lock(native.ROOT):
        journal = pending_package_recovery(version)
        require(journal is not None and journal.path.name == transaction, 'native_transaction_pending')
        value = journal.value
        old, _, _ = install.inventory(value['previous'])
        require(package_metadata(old)['version'] == value['previous_version'], 'native_upgrade_package_mismatch')
        require(digest(RECOVERY / old.name / 'recovery.json') == value['recovery_sha256'],
                'native_upgrade_recovery_mismatch')
        checkpoint_receipt(journal)
        print('Finishing the previous SLI upgrade rollback. / Завершается откат предыдущего обновления SLI.', flush=True)
        try:
            if value['status'] == 'rolled_back':
                fence()
                testing_units()
                finish_rollback(journal)
            else:
                recover_compatible(journal)
        except Exception as error:
            publish_recovery_failure(journal, error)
            raise
        print('Previous SLI release restored. Continuing with the new package. / '
              'Предыдущая версия SLI восстановлена. Установка нового пакета продолжается.', flush=True)


def configure_package(release, version):
    from deploy.linux import native_install as install, native_runtime as runtime, native_backup as native

    require_no_reuse_claim(install.STATE)
    matches = [Journal(path) for path in TRANSACTIONS.iterdir()]
    matches = [item for item in matches if item.value.get('target_version') == version]
    journal = max(matches, key=lambda item: item.value['created_at_utc']) if matches else None
    if journal is None:
        root = runtime.release()[0]
        require(root.name == release, 'native_upgrade_package_intent_required')
        require(package_metadata(root)['version'] == version, 'native_upgrade_package_mismatch')
        install.configure_guarded(release)
        return
    require(journal.value['status'] in {'checkpoint_verified', 'migrating', 'candidate_testing', 'recovering', 'committed'},
            'native_upgrade_reconciliation_required')
    script = install.RELEASES / release / 'deploy/linux/native_upgrade.py'
    if Path(__file__).resolve() == script:
        root, manifest, manifest_digest = install.inventory(release)
        # The old coordinator prepares/checkpoints the old writers. Acceptance
        # and resumptions need the candidate's .NET catalog, not its Python one.
        journal.value.update(dotnet_coordinator=True, coordinator_release=release,
                             coordinator_manifest_sha256=manifest_digest,
                             coordinator_sha256=hashlib.sha256(install.trusted(script)).hexdigest())
        journal.write()
    if run_service('configure-package', journal.path.name, [release, version]):
        # The child writes to its journal. Also surface the rollover notice to APT.
        if (install.SECRETS / 'tls_ca_next').exists():
            print(install.TLS_ROLLOVER_NOTICE, flush=True)
        return
    with operation_lock(native.ROOT, wait=True):
        try:
            with install.setup_deadline():
                _configure_package(journal, release)
        except Exception as error:
            record_failure(journal, error, recovery=bool(journal.value.get('recovery_in_progress')))
            if journal.value['status'] != 'committed':
                try:
                    # Recovery is outside the expired watchdog. Its operations
                    # retain their own progress watches and cancellation cleanup.
                    recover_compatible(journal)
                except Exception as recovery_error:
                    publish_recovery_failure(journal, recovery_error)
            raise  # dpkg/APT must report failure even when the old runtime is healthy.


def _configure_package(journal, release):
    from deploy.linux import native_install as install

    value = journal.value
    remember_backup_schedule(journal)
    if value['status'] == 'migrating' and value['step'] == 'before' and not value.get('migration_rolled_back'):
        # An interrupted batch has no synchronous rollback proof. Never replay it.
        value.update(schema_changed=True, failure_reason_code='native_upgrade_migration_interrupted')
        journal.write()
        recover_compatible(journal)
    elif value['status'] == 'recovering' or value.get('recovery_in_progress') or value.get('migration_rolled_back'):
        recover_compatible(journal)
    elif value['status'] == 'committed':
        finish_committed(journal, install.inventory(value.get('accepted_release', release)))
    else:
        activate(journal, install.inventory(release))


def recover_package_install(version):
    """The kit calls this after APT has released its package manager locks."""
    from deploy.linux import native_backup as native, native_runtime as runtime

    with operation_lock(native.ROOT, wait=True):
        journal = latest_package_transaction(version)
        if (journal is None or journal.value['status'] == 'committed'
                or any(event['phase'] == 'committed' for event in journal.value.get('events', []))):
            return
        if journal.value['status'] == 'aborted_before_checkpoint':
            if not journal.value.get('services_restored'):
                require(runtime.release()[0].name == journal.value['previous'], 'native_upgrade_intent_mismatch')
                restart_aborted_prepare(journal)
            return
        if journal.value['status'] != 'rolled_back':
            if 'failure_reason_code' not in journal.value:
                record_failure(journal, RuntimeError('native_upgrade_package_install_failed'))
            recover_compatible(journal)
        elif package_reconciled(journal):
            return
        elif not journal.value.get('services_restored'):
            finish_rollback(journal)
    try:
        reconcile(version, after_failed_apt=True)
    except Exception:
        # Downgrading partially unpacked packages may itself stop the .NET
        # target. Recheck it even when package reconciliation failed.
        with operation_lock(native.ROOT, wait=True):
            current = package_transaction(version)
            require(current.path == journal.path and runtime.release()[0].name == current.value['previous'],
                    'native_upgrade_reconciliation_required')
            finish_rollback(current)
        raise


def reconcile(version, *, after_failed_apt=False):
    """Operator command after APT exits; never called by maintainer scripts."""
    from deploy.linux import native_install as install, native_runtime as runtime, native_backup as native
    from deploy.linux.native_restore import rollback_packages
    from deploy.linux.native_setup import setup_lock

    with setup_lock(), ExitStack() as operation:
        operation.enter_context(operation_lock(native.ROOT, wait=True))
        journal = package_transaction(version)
        require(journal.value['status'] == 'rolled_back' and journal.value['step'] == 'after',
                'native_upgrade_reconciliation_required')
        previous = journal.value['previous_version']
        accepted, _, manifest_digest = runtime.release()
        require(accepted.name == journal.value['previous'], 'native_upgrade_registry_mismatch')
        require(package_metadata(accepted)['version'] == previous, 'native_upgrade_package_mismatch')
        packages = rollback_packages(previous, None)
        schedule = remember_backup_schedule(journal)
        result_path = journal.path / 'result.json'
        result = install.trusted(result_path)

        def installed(name):
            value = subprocess.run(['dpkg-query', '-W', '-f=${Status}\t${Version}', name],
                                   capture_output=True, text=True, check=False, timeout=10)
            return value.returncode == 0 and value.stdout == 'install ok installed\t' + previous

        # Serialize operator actions with the setup lock. dpkg and APT's
        # maintainer scripts need to take the canonical operation lock themselves.
        operation.close()
        # dpkg must merge its interrupted write journal before APT will run.
        # The rejected candidate's postinst deliberately returns 1 at rolled_back;
        # it cannot replay SQL. Fatal dpkg errors must stop before starting APT.
        try:
            dpkg_options = ['--force-confdef', '--force-confold'] if after_failed_apt else []
            dpkg_target = '--pending' if after_failed_apt else 'sli'
            repaired = subprocess.run(['dpkg', *dpkg_options, '--configure', dpkg_target],
                                      env=dict(os.environ, DEBIAN_FRONTEND='noninteractive') if after_failed_apt else None,
                                      capture_output=True, check=False, timeout=1200)
            require(repaired.returncode in {0, 1}, 'native_upgrade_package_recovery_failed')
            if not (after_failed_apt and repaired.returncode == 0 and all(installed(name) for name in packages)):
                options = ['--fix-broken', '-o', 'Dpkg::Options::=--force-confdef',
                           '-o', 'Dpkg::Options::=--force-confold'] if after_failed_apt else []
                env = dict(install.environment(), DEBIAN_FRONTEND='noninteractive') if after_failed_apt else None
                install.command(['apt-get', '-y', '--allow-downgrades', '--no-remove', *options,
                                 'install', *packages.values()], timeout=1200, env=env)
        finally:
            operation.enter_context(operation_lock(native.ROOT, wait=True))
            current = package_transaction(version)
            require(current.path == journal.path and current.value == journal.value
                    and install.trusted(result_path) == result, 'native_upgrade_reconciliation_required')
            root, _, current_digest = runtime.release()
            require(root == accepted and current_digest == manifest_digest, 'native_upgrade_registry_mismatch')
            require(package_metadata(root)['version'] == previous, 'native_upgrade_package_mismatch')
            install.undo_legacy_backup_enable(schedule)
        require(all(installed(name) for name in packages), 'native_upgrade_package_mismatch')
        if after_failed_apt:
            finish_rollback(current)  # Package scripts may have stopped the restored units.
        else:
            install.wait_health()
        publish(current, 'rolled_back', accepted_release=accepted.name,
                package_reconciliation_required=False, services_restored=True)

def launch(candidate, transaction, *, action='prepare', arguments=None):
    # This entry point runs with Debian stdlib before importing any release code.
    saved_launcher = Path(__file__).parent.parent == RECOVERY
    helper = Path(__file__).with_name('native_runtime.py') if saved_launcher else RUNTIME_HELPER
    for item in (helper, *helper.parents):
        info = item.lstat()
        require(not item.is_symlink() and info.st_uid == 0 and not info.st_mode & 0o022)
    spec = importlib.util.spec_from_file_location('sli_upgrade_runtime', helper)
    runtime = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    spec.loader.exec_module(runtime)
    # A killed switch may have changed current before registry/recovery sealing.
    # Dispatch pending package work with its retained previous coordinator,
    # independently of the current pointer and the newly unpacked host helper.
    pending = []
    if action in {'resume-package', 'recover-package-install', 'configure-package', 'prepare-package', 'check-package', 'reconcile'} and arguments:
        version = arguments[-1]
        if TRANSACTIONS.exists():
            for path in TRANSACTIONS.iterdir():
                value = runtime.document(path / 'journal.json')
                if value.get('target_version') == version:
                    pending.append(value)
    if action == 'configure-package' and arguments and not saved_launcher:
        # Only the new sli-host postinst uses this dispatcher. Retained
        # preinst/prerm code still validates and checkpoints the accepted release.
        spec = importlib.util.spec_from_file_location('sli_candidate_install', helper.with_name('native_install.py'))
        install = importlib.util.module_from_spec(spec)
        runtime.trusted(helper.with_name('native_install.py'))
        spec.loader.exec_module(install)
        root, manifest, _ = install.inventory(arguments[0])
        require(runtime.document(root / 'native-package.json').get('version') == arguments[-1],
                'native_upgrade_package_mismatch')
        script = root / 'deploy/linux/native_upgrade.py'
        runtime.trusted(script)
        os.execve(manifest['python'], [manifest['python'], '-I', '-B', str(script), action, *arguments],
                  install.environment())
        return
    if action == 'rollback':
        # Current may already point to the previous release after an interrupted
        # switch. Retry with the coordinator that wrote the operator intent.
        retry = None
        if TRANSACTIONS.exists():
            for path in TRANSACTIONS.iterdir():
                value = runtime.document(path / 'journal.json')
                if value.get('kind') == 'rollback' and not value.get('services_restored'):
                    retry = value
                    break
        if retry:
            release = retry['candidate']
            require(re.fullmatch(r'[a-z0-9][a-z0-9.+-]{0,63}', release), 'native_upgrade_journal_invalid')
            saved = RECOVERY / release
            manifest = runtime.document(saved / 'release/native-runtime.json')
            manifest_digest = hashlib.sha256(runtime.trusted(saved / 'release/native-runtime.json')).hexdigest()
        else:
            root, manifest, manifest_digest = runtime.release()
            saved = RECOVERY / root.name
    elif pending:
        value = max(pending, key=lambda item: item['created_at_utc'])
        if value.get('reuse_existing') or value.get('dotnet_coordinator'):
            # Preparation and resumption must both use the new coordinator,
            # even while current still points to a legacy accepted release.
            spec = importlib.util.spec_from_file_location('sli_reuse_install', helper.with_name('native_install.py'))
            install = importlib.util.module_from_spec(spec)
            runtime.trusted(helper.with_name('native_install.py'))
            spec.loader.exec_module(install)
            root, manifest, manifest_digest = install.inventory(value['coordinator_release'])
            script = root / 'deploy/linux/native_upgrade.py'
            require(manifest_digest == value.get('coordinator_manifest_sha256')
                    and hashlib.sha256(runtime.trusted(script)).hexdigest() == value.get('coordinator_sha256'),
                    'native_reuse_coordinator_mismatch')
            os.execve(manifest['python'], [manifest['python'], '-I', '-B', str(script), action, *arguments],
                      install.environment())
            return
        previous = value['previous']
        require(re.fullmatch(r'[a-z0-9][a-z0-9.+-]{0,63}', previous), 'native_upgrade_journal_invalid')
        saved = RECOVERY / previous
        manifest = runtime.document(saved / 'release/native-runtime.json')
        manifest_digest = hashlib.sha256(runtime.trusted(saved / 'release/native-runtime.json')).hexdigest()
    else:
        root, manifest, manifest_digest = runtime.release()
        saved = RECOVERY / root.name
    seal = runtime.document(saved / 'recovery.json')
    script = saved / 'release/deploy/linux/native_upgrade.py'
    body = runtime.trusted(script)
    expected = seal['content_checksums']['release/deploy/linux/native_upgrade.py']
    require(expected['sha256'] == hashlib.sha256(body).hexdigest()
            and seal['python'] == manifest['python'] and seal['manifest_sha256'] == manifest_digest)
    os.execve(manifest['python'], [manifest['python'], '-I', '-B', str(script), action,
                                *(arguments if arguments is not None else [candidate, transaction])],
              {'PATH': '/usr/lib/postgresql/18/bin:/usr/sbin:/usr/bin:/sbin:/bin',
               'LC_ALL': 'C.UTF-8', 'PYTHONDONTWRITEBYTECODE': '1',
               **{key: os.environ[key] for key in ('INVOCATION_ID', 'NOTIFY_SOCKET', 'WATCHDOG_PID', 'WATCHDOG_USEC')
                  if key in os.environ}})


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('launch', 'prepare', 'dispatch', 'check-package-space',
                                         'finish-package-recovery', 'install-kit-upgrade', 'install-repository-upgrade',
                                         'recover-package-install',
                                         'prepare-package', 'check-package',
                                         'configure-package', 'reconcile', 'resume-package', 'reuse-existing',
                                         'check-reuse', 'rollback', 'purge-old-release-packages'))
    parser.add_argument('arguments', nargs='+')
    parser.add_argument('--target-version')
    parser.add_argument('--previous-version')
    parser.add_argument('--reuse-existing', action='store_true')
    args = parser.parse_args(argv)
    purge = args.action == 'purge-old-release-packages' or (
        args.action == 'launch' and args.arguments[0] == 'purge-old-release-packages')
    transfer = ExitStack()
    transfer_checked = False
    try:
        require(os.geteuid() == 0, 'native_root_required')
        if args.action == 'reuse-existing':
            retained_release = os.environ.pop('SLI_RETAINED_RELEASE', None)
            destination = os.environ.pop('SLI_RETAINED_DESTINATION', None)
            reference = os.environ.pop('SLI_RETAINED_MARKER', None)
            sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
            received = receive_retained_marker(transfer, reference, args.arguments[0])
            transfer_checked = True
        os.umask(0o022)
        if args.action in {'dispatch', 'check-package-space', 'install-kit-upgrade', 'install-repository-upgrade',
                           'prepare-package', 'check-package', 'configure-package', 'reuse-existing'}:
            require_no_reuse_claim(TRANSACTIONS.parent / 'state')
        if args.action == 'launch':
            if args.arguments[0] in {'reconcile', 'recover-package-install', 'resume-package', 'rollback', 'purge-old-release-packages'}:
                launch(None, None, action=args.arguments[0], arguments=args.arguments[1:])
                if purge:
                    return 0
            else:
                launch(*args.arguments)
        elif args.action == 'dispatch':
            require(args.arguments[0] in {'prepare-package', 'check-package', 'configure-package',
                                         'install-repository-upgrade'})
            launch(None, None, action=args.arguments[0], arguments=args.arguments[1:])
        else:
            if args.action != 'reuse-existing':
                sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
            if args.action == 'check-package-space':
                check_package_space(*args.arguments)
                return 0
            if args.action == 'install-kit-upgrade':
                return install_kit_upgrade(*args.arguments)
            if args.action == 'install-repository-upgrade':
                return install_kit_upgrade(*args.arguments, repository=True)
            if args.action == 'finish-package-recovery':
                finish_package_recovery(*args.arguments)
                return 0
            if purge:
                purge_old_release_packages(*args.arguments)
                return 0
            if args.action == 'rollback':
                from deploy.linux.native_restore import rollback

                require(args.arguments[0] == 'latest' and len(args.arguments) <= 2)
                os.umask(0o077)
                rollback(Path(args.arguments[1]) if len(args.arguments) == 2 else None)
                print('Previous version restored / Предыдущая версия восстановлена')
                return 0
            if args.action in {'reuse-existing', 'check-reuse'}:
                from deploy.linux import native_install as install, native_runtime as runtime

                root, manifest, _ = install.inventory(args.arguments[0])
                require(Path(__file__).resolve() == root / 'deploy/linux/native_upgrade.py'
                        and Path(sys.executable) == Path(manifest['python']), 'native_reuse_coordinator_mismatch')
                if args.action == 'check-reuse':
                    runtime.ready()
                    return 0
            options = {}
            if args.action == 'reuse-existing':
                options.update(retained_release=retained_release, retained_destination=destination,
                               received_marker=received, explicit_only=retained_release is None)
                marker = install.STATE / 'reuse-package.json'
                require(options['retained_release'] is not None or not (marker.is_symlink() or marker.exists()),
                        'native_install_interrupted_requires_recovery')
            if args.target_version is not None or args.previous_version is not None:
                require(args.action == 'prepare', 'native_upgrade_package_invalid')
                options = dict(target_version=args.target_version, previous_version=args.previous_version)
            if args.reuse_existing:
                require(args.action == 'prepare', 'native_upgrade_package_invalid')
                options['reuse_existing'] = True
            {'prepare': prepare, 'prepare-package': prepare_package, 'check-package': check_package,
             'configure-package': configure_package, 'reconcile': reconcile,
             'recover-package-install': recover_package_install,
             'resume-package': resume_package, 'reuse-existing': reuse_existing}[args.action](*args.arguments, **options)
    except Exception as error:  # noqa: BLE001 - allowlisted diagnostics only; no private exception text
        code = failure_code(error)
        if purge:
            print(f'native_upgrade_release_purge_warning: Could not start package cleanup (reason_code={code})',
                  file=sys.stderr)
            return 0
        if args.action == 'check-package-space':
            if str(error) == 'native_existing_configuration_conflict':
                from deploy.linux.native_preinstall import GuardError, RUNTIME_HELPER as RUNTIME_HELPER_PATH

                if isinstance(error, GuardError) and error.conflict_paths == (RUNTIME_HELPER_PATH,):
                    print(f'{error.console_message} (reason_code={error})', file=sys.stderr)
                    return 1
            message = FAILURE_MESSAGES.get(code, 'Could not check upgrade prerequisites before APT / Не удалось проверить условия обновления до запуска APT.')
            print(f'{message} (reason_code={code})', file=sys.stderr)
            return 1
        detail = error.detail if isinstance(error, ConfigurationInventoryChanged) else None
        print(f'Upgrade failed: {failure_message(code, detail)} (reason_code={code})', file=sys.stderr)
        if args.action == 'reuse-existing' and (not transfer_checked or code == 'native_install_interrupted_requires_recovery'):
            return 1
        version = args.arguments[-1]
        if args.action == 'reuse-existing' and code != 'native_root_required':
            try:
                from deploy.linux import native_install as install

                target = package_metadata(install.inventory(args.arguments[0])[0])['version']
                package_transaction(target)
            except (OSError, RuntimeError, ValueError, KeyError, TypeError):
                pass  # Admission can refuse without ever creating a transaction.
            else:
                version = target
        if re.fullmatch(r'[0-9][a-zA-Z0-9.+~]*-[0-9]+~deb13', version):
            # Admission can fail before any journal exists. In that case the
            # public resume command has no intent to resume; repeat APT instead.
            try:
                package_transaction(version)
            except (OSError, RuntimeError, ValueError):
                recovery_command = 'bash ./install-beta-kit'
            else:
                # The installed wrapper already supplies the launch action.
                recovery_command = f'sudo sli-native-upgrade resume-package {version}'
            print(f'Recovery / \u0412\u043e\u0441\u0441\u0442\u0430\u043d\u043e\u0432\u043b\u0435\u043d\u0438\u0435: '
                  f'{recovery_command}', file=sys.stderr)
        return error.returncode if isinstance(error, ServiceFailure) else 1
    finally:
        transfer.close()
    print('native_upgrade_checkpoint_verified' if args.action in {'prepare', 'launch'}
          and args.arguments[0] != 'reconcile' else 'native_upgrade_verified')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
