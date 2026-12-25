"""Boot-time helper that finishes an interrupted native SLI package upgrade.

Runs with Debian's stdlib-only Python (/usr/bin/python3 -I -B) without any
release directory on sys.path.
"""
from __future__ import annotations

import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

TRANSACTIONS = Path('/var/lib/sli/transactions')
UPGRADE = Path('/usr/lib/sli/native_upgrade.py')
DPKG_LOCK = Path('/var/lib/dpkg/lock-frontend')
KIT_LOCK = Path('/run/sli-beta-kit.lock')
OPERATION_LOCK = Path('/var/backups/sli/native/.backup.lock')
VERSION = re.compile(r'[0-9][a-zA-Z0-9.+~]*-[0-9]+~deb13')
_COMMAND_ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C.UTF-8'}


def load_runtime():
    helper = Path(__file__).with_name('native_runtime.py')
    for item in (helper, *helper.parents):
        info = item.lstat()
        if item.is_symlink() or info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError('native_path_untrusted')
    spec = importlib.util.spec_from_file_location('sli_resume_runtime', helper)
    runtime = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    spec.loader.exec_module(runtime)
    return runtime


def latest():
    if TRANSACTIONS.is_symlink():
        raise RuntimeError('native_path_untrusted')
    if not TRANSACTIONS.exists():
        return None
    if not TRANSACTIONS.is_dir():
        raise RuntimeError('native_path_untrusted')
    runtime = load_runtime()
    entries = []
    for path in TRANSACTIONS.iterdir():
        if path.is_symlink():
            raise RuntimeError('native_path_untrusted')
        if not path.is_dir():
            continue
        journal_path = path / 'journal.json'
        if not journal_path.exists() and not journal_path.is_symlink():
            continue
        entries.append((path, runtime.document(journal_path)))
    if not entries:
        return None
    path, journal = max(entries, key=lambda item: str(item[1].get('created_at_utc', '')))
    target_version = journal.get('target_version')
    if (journal.get('kind') or journal.get('reuse_existing')
            or not isinstance(target_version, str) or not VERSION.fullmatch(target_version)):
        return None
    try:
        result = runtime.document(path / 'result.json')
    except FileNotFoundError:
        result = {}
    return path, journal, result


def expected_version(journal):
    if journal.get('status') in {'rolled_back', 'aborted_before_checkpoint'}:
        version = journal.get('previous_version')
        return version if isinstance(version, str) and VERSION.fullmatch(version) else None
    return journal.get('target_version')


def journal_finished(journal, result):
    return (
        result.get('terminal') is True
        and journal.get('services_restored') is True
        and journal.get('step') == 'after'
        and result.get('package_reconciliation_required') is not True
    )


def finished(journal, result, pkg=None):
    if not journal_finished(journal, result):
        return False
    pkg_status, pkg_version = package_state() if pkg is None else pkg
    if pkg_status in {None, 'not-installed', 'config-files'}:
        return True
    if pkg_status == 'installed':
        expected = expected_version(journal)
        return expected is None or pkg_version == expected
    return False


def package_state():
    result = subprocess.run(
        ['/usr/bin/dpkg-query', '-W', '-f=${db:Status-Status}\t${Version}', 'sli'],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        return None, None
    parts = result.stdout.strip().split('\t', 1)
    if len(parts) != 2 or not parts[0] or not parts[1]:
        return None, None
    return parts[0], parts[1]


def wait_operation_lock():
    import fcntl

    if OPERATION_LOCK.is_symlink():
        raise RuntimeError('native_path_untrusted')
    parent = OPERATION_LOCK.parent
    for item in (parent, *parent.parents):
        if item.is_symlink():
            raise RuntimeError('native_path_untrusted')
    if not parent.is_dir():
        return
    with OPERATION_LOCK.open('a') as op_lock:
        fcntl.flock(op_lock, fcntl.LOCK_EX)
        fcntl.flock(op_lock, fcntl.LOCK_UN)


def _status_label(item):
    status = item[1].get('status') if item is not None else None
    return status if isinstance(status, str) and re.fullmatch(r'[a-z_]{1,40}', status) else 'unknown'


def resume():
    item = latest()
    if item is None or finished(item[1], item[2]):
        return 0

    import fcntl

    if KIT_LOCK.is_symlink():
        raise RuntimeError('native_path_untrusted')
    with KIT_LOCK.open('a') as kit_lock:
        try:
            fcntl.flock(kit_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0

        print('Continuing the interrupted SLI upgrade. / '
              'Продолжается прерванное обновление SLI.', flush=True)

        if DPKG_LOCK.is_symlink():
            raise RuntimeError('native_path_untrusted')
        with DPKG_LOCK.open('a') as dpkg_lock:
            fcntl.lockf(dpkg_lock, fcntl.LOCK_EX)
            fcntl.lockf(dpkg_lock, fcntl.LOCK_UN)

        wait_operation_lock()

        item = latest()
        pkg = package_state() if item is not None else (None, None)
        if item is None or finished(item[1], item[2], pkg):
            status = _status_label(item)
            print(f'Interrupted SLI upgrade finished (status={status}). / '
                  f'Прерванное обновление SLI завершено (status={status}).', flush=True)
            return 0

        _, journal, result = item
        pkg_status, pkg_version = pkg
        if journal_finished(journal, result):
            expected = expected_version(journal)
            if pkg_status in {'unpacked', 'half-configured'} and pkg_version == expected:
                subprocess.run(
                    ['/usr/bin/dpkg', '--force-confdef', '--force-confold', '--configure', '-a'],
                    env={**_COMMAND_ENV, 'DEBIAN_FRONTEND': 'noninteractive'},
                    check=False,
                )
                item = latest()
        elif journal.get('status') not in {'rolled_back', 'aborted_before_checkpoint'}:
            target_version = journal['target_version']
            if pkg_status in {'unpacked', 'half-configured'} and pkg_version == target_version:
                subprocess.run(
                    ['/usr/bin/dpkg', '--force-confdef', '--force-confold', '--configure', '-a'],
                    env={**_COMMAND_ENV, 'DEBIAN_FRONTEND': 'noninteractive'},
                    check=False,
                )
                item = latest()

        if item is not None and not journal_finished(item[1], item[2]):
            wait_operation_lock()
            _, journal, _ = item
            target_version = journal['target_version']
            action = 'resume-package' if journal.get('status') == 'committed' else 'recover-package-install'
            subprocess.run(
                ['/usr/bin/python3', '-I', '-B', str(UPGRADE), 'launch', action, target_version],
                env=dict(_COMMAND_ENV),
                check=False,
            )
            item = latest()

        done = item is not None and finished(item[1], item[2])
        status = _status_label(item)
        if done:
            print(f'Interrupted SLI upgrade finished (status={status}). / '
                  f'Прерванное обновление SLI завершено (status={status}).', flush=True)
            return 0
        print(f'Interrupted SLI upgrade did not finish (status={status}). / '
              f'Прерванное обновление SLI не завершено (status={status}).', flush=True)
        return 1


def main():
    try:
        if os.geteuid() != 0:
            raise RuntimeError('native_root_required')
        os.umask(0o022)
        return resume()
    except Exception as error:  # noqa: BLE001 - fixed diagnostic vocabulary only
        code = str(error) if isinstance(error, RuntimeError) else ''
        print(code if re.fullmatch(r'native_[a-z_]{1,100}', code) else 'native_upgrade_resume_failed',
              file=sys.stderr, flush=True)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
