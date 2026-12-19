"""Root-only coordinator for the SLI repository. Request values never become commands."""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

STATE = Path('/var/lib/sli-upgrade')
REQUEST = Path('/run/sli/api/upgrade.json')
SOURCE = Path('/etc/apt/sources.list.d/sli.list')
KEYRING = '/usr/share/keyrings/sli-archive-keyring.gpg'
TRANSACTIONS = Path('/var/lib/sli/transactions')
CURRENT = Path('/opt/sli/current')
VERSION = re.compile(r'[0-9][a-zA-Z0-9.+~]*-[0-9]+~deb13')
PACKAGE = re.compile(r'[a-z0-9][a-z0-9+.-]+')
DEB_VERSION = re.compile(r'(?:[0-9]+:)?[0-9][a-zA-Z0-9.+~-]*')
PHASES = {'preflight': 'stop', 'fenced': 'stop', 'checkpoint_verified': 'install',
          'migrating': 'database', 'candidate_testing': 'start', 'committed': 'verify'}


class Refused(Exception):
    pass


def repository_options():
    info = SOURCE.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise Refused('repository')
    match = re.fullmatch(r'deb \[signed-by=' + re.escape(KEYRING) + r'\] (https://[!-~]+) \./\n?',
                         SOURCE.read_text(encoding='ascii', errors='replace'))
    if not match:
        raise Refused('repository')
    try:
        url = urlsplit(match[1])
        if not url.hostname or url.username is not None or url.fragment or url.port == 0:
            raise Refused('repository')
    except ValueError as error:
        raise Refused('repository') from error
    return ['-o', 'Dir::Etc::sourcelist=' + str(SOURCE), '-o', 'Dir::Etc::sourceparts=-',
            '-o', 'Dir::State::lists=' + str(STATE / 'lists'), '-o', 'Dir::Cache::pkgcache=',
            '-o', 'Dir::Cache::srcpkgcache=', '-o', 'APT::Update::Error-Mode=any',
            '-o', 'Acquire::Check-Valid-Until=true', '-o', 'Acquire::AllowInsecureRepositories=false',
            '-o', 'APT::Get::AllowUnauthenticated=false']


def now():
    return datetime.now(timezone.utc).isoformat()


def run(*args, cwd=None):
    return subprocess.run(args, cwd=cwd, check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True, encoding='utf-8', errors='replace').stdout


def atomic(name, value, group):
    import grp

    with tempfile.NamedTemporaryFile(dir=STATE, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(json.dumps(value, ensure_ascii=False).encode())
            stream.flush()
            os.fchown(stream.fileno(), 0, grp.getgrnam(group).gr_gid)
            os.fchmod(stream.fileno(), 0o640)
            os.fsync(stream.fileno())
            tmp.replace(STATE / name)
        finally:
            tmp.unlink(missing_ok=True)


def publish(state):
    atomic('status.json', state, 'sli-api')
    if state.get('checking') or state.get('running'):
        return
    # No operator names or logs in the notification worker's file.
    last = state['history'][0] if state.get('history') else None
    failed = last['target'] if last and last['result'] != 'success' else None
    atomic('incident.json', {'failed': failed, 'available': state.get('available')}, 'sli-notify')


def request():
    import pwd

    try:
        fd = os.open(REQUEST, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != pwd.getpwnam('sli-api').pw_uid or info.st_size > 2048):
            raise Refused('invalid')
        data = json.loads(stream.read(2049))
    if (not isinstance(data, dict) or set(data) != {'who', 'when', 'expected'}
            or not isinstance(data['who'], str) or not data['who'].isprintable() or len(data['who']) > 128
            or not isinstance(data['when'], str) or datetime.fromisoformat(data['when']).tzinfo is None
            or data['expected'] is not None and (not isinstance(data['expected'], str)
                                                 or not VERSION.fullmatch(data['expected']))):
        raise Refused('invalid')
    return data


def candidate(policy, expected=None):
    installed = re.search(r'(?m)^\s*Installed: (\S+)$', policy)
    found = re.search(r'(?m)^\s*Candidate: (\S+)$', policy)
    version = found[1] if found and VERSION.fullmatch(found[1]) else None
    if not installed or not VERSION.fullmatch(installed[1]):
        raise Refused('installed')
    if version and subprocess.run(['/usr/bin/dpkg', '--compare-versions', version, 'gt', installed[1]],
                                  check=False).returncode:
        version = None
    if expected is not None:
        if not version:
            raise Refused('missing')
        if version != expected:
            raise Refused('changed')
    return version


def changes(text):
    return [line.strip().lstrip('*•- ')[:240] for line in text.splitlines()
            if line.strip().lstrip('*•- ') and line.strip().isprintable()][:100]


def changelog(version, options):
    # Only the tiny installer package, never apt-get changelog's external service.
    with tempfile.TemporaryDirectory(dir=STATE) as tmp:
        run('/usr/bin/apt-get', *options, 'download', 'sli=' + version, cwd=tmp)
        package, = Path(tmp).glob('*.deb')
        run('/usr/bin/dpkg-deb', '--extract', str(package), tmp)
        for name in ('changelog.Debian.gz', 'changelog.gz', 'changelog'):
            path = Path(tmp) / 'usr/share/doc/sli' / name
            if path.is_file() and path.resolve().is_relative_to(Path(tmp)):
                with (gzip.open if name.endswith('.gz') else open)(path, 'rt', errors='replace') as stream:
                    entry = stream.read(32768).split('\n -- ', 1)[0]
                return changes('\n'.join(line for line in entry.splitlines() if line.strip().startswith(('*', '-'))))
    return []


def refresh(expected):
    options = repository_options()
    (STATE / 'lists/partial').mkdir(parents=True, exist_ok=True)
    run('/usr/bin/apt-get', *options, 'update')
    version = candidate(run('/usr/bin/apt-cache', *options, 'policy', 'sli'), expected)
    if not version:
        return None, None, []
    metadata = run('/usr/bin/apt-cache', *options, 'show', 'sli=' + version)
    release = re.search(r'(?m)^Depends: .*?\bsli-release-([a-z0-9][a-z0-9.+-]{0,63}) \(= '
                        + re.escape(version) + r'\)', metadata)
    if not release:
        raise Refused('metadata')
    notes = re.search(r'(?mi)^X-SLI-Release-Notes: ([^\n]*(?:\n [^\n]*)*)', metadata)
    return version, release[1], changes(notes[1]) if notes else changelog(version, options)


def transactions():
    for path in TRANSACTIONS.iterdir():
        if not re.fullmatch('[0-9a-f]{32}', path.name):
            continue
        journal = path / 'journal.json'
        if journal.is_file():
            value = json.loads(journal.read_bytes())
            if value.get('target_version') and not value.get('reuse_existing') and value.get('kind') != 'rollback':
                yield value


def elapsed(start, end):
    return max(0, int((datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds()))


def forward_events(item):
    # Recovery tests the previous release under candidate_testing too. Its
    # restart must not replace the step that actually failed.
    for event in item['events']:
        yield event
        if event['phase'] == 'recovering':
            break


def history(rows, journals):
    known = {row.get('id') for row in rows}
    for item in journals:
        if item['transaction'] in known or item['step'] != 'after':
            continue
        result = {'committed': 'success', 'rolled_back': 'rollback',
                  'aborted_before_checkpoint': 'failed', 'failed': 'failed'}.get(item['status'])
        if not result or result in ('success', 'rollback') and not item.get('services_restored'):
            continue
        step = next((PHASES[e['phase']] for e in reversed(list(forward_events(item))) if e['phase'] in PHASES), 'stop')
        rows.append(dict(id=item['transaction'], who=None, when=item['created_at_utc'], previous=item['previous'],
                         target=item.get('activation_release') or item['target_version'], result=result, step=step,
                         duration=elapsed(item['created_at_utc'], item['updated_at_utc'])))
    return sorted(rows, key=lambda row: row['when'], reverse=True)[:100]


def log_event(state, event, stamp=None):
    # The journal and the web log use the same closed vocabulary, never child output.
    entry = dict(event=event, at=stamp or now())
    state['log'].append(entry)
    print(json.dumps(entry), flush=True)


def mark(state, step, stamp=None):
    if step not in state['steps']:
        state['steps'][step] = stamp or now()
        state['step'] = step
        log_event(state, step, state['steps'][step])
        publish(state)


def verify(archives, version, release, packages, options):
    names = []
    remaining = set(packages)
    payload = None
    for path in sorted(archives.glob('*.deb')):
        package = run('/usr/bin/dpkg-deb', '-f', str(path), 'Package').strip()
        actual = run('/usr/bin/dpkg-deb', '-f', str(path), 'Version').strip()
        spec = package + '=' + actual
        if spec not in remaining:
            raise Refused('metadata')
        remaining.remove(spec)
        if package == 'sli' and actual != version:
            raise Refused('changed')
        metadata = run('/usr/bin/apt-cache', *options, 'show', spec)
        with path.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        if not re.search(r'(?m)^SHA256: ' + digest + '$', metadata):
            raise Refused('signature')
        # APT may escape epochs in local filenames. Pass only validated package names to the coordinator.
        local = archives / (package + '.deb')
        if path != local:
            if local.exists():
                raise Refused('metadata')
            path.rename(local)
        names.append('./' + local.name)
        if package == 'sli-release-' + release and actual == version:
            payload = names[-1]
    if remaining or not payload:
        raise Refused('metadata')
    return payload, names


def observe(state, row, version):
    for item in transactions():
        if item['target_version'] != version or item['created_at_utc'] < row['when']:
            continue
        row['id'] = item['transaction']
        for event in forward_events(item):
            if event['phase'] in PHASES:
                mark(state, PHASES[event['phase']], event['utc'])
            elif event['phase'] == 'recovering' and not any(e['event'] == 'recovering' for e in state['log']):
                log_event(state, 'recovering', event['utc'])
        return item
    return None


def install(state, row, version):
    options = repository_options()
    with tempfile.TemporaryDirectory(dir=STATE) as tmp:
        archives = Path(tmp)
        plan = run('/usr/bin/apt-get', *options, '--simulate', '--no-remove', 'install', 'sli=' + version)
        packages = []
        for line in plan.splitlines():
            if not line.startswith('Inst '):
                continue
            match = re.match(r'Inst ([^ :]+)(?::amd64)? (?:\[[^]]+\] )?\(([^ )]+)', line)
            if not match or not PACKAGE.fullmatch(match[1]):
                raise Refused('metadata')
            name, planned = match.groups()
            pattern = VERSION if name == 'sli' or name.startswith('sli-') else DEB_VERSION
            if not pattern.fullmatch(planned):
                raise Refused('metadata')
            packages.append(name + '=' + planned)
        if 'sli=' + version not in packages:
            raise Refused('missing')
        run('/usr/bin/apt-get', *options, 'download', *packages, cwd=tmp)
        mark(state, 'signature')
        payload, names = verify(archives, version, row['target'], packages, options)
        mark(state, 'backup')
        run('/usr/sbin/sli-backup')
        if CURRENT.resolve().name != row['previous']:
            raise Refused('changed')
        mark(state, 'stop')
        # Same preparation, fenced checkpoint and post-APT recovery as install-beta-kit.
        with subprocess.Popen(['/usr/bin/python3', '-I', '-B', '/usr/lib/sli/native_upgrade.py',
                               'dispatch', 'install-repository-upgrade', version, payload, *names], cwd=tmp,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
            while True:
                try:
                    code = process.wait(timeout=1)
                    break
                except subprocess.TimeoutExpired:
                    observe(state, row, version)
        item = observe(state, row, version)
        if item and item.get('services_restored') and item['step'] == 'after':
            if item['status'] == 'rolled_back' and CURRENT.resolve().name == row['previous']:
                row['result'] = 'rollback'
            if item['status'] == 'committed' and not code and CURRENT.resolve().name == row['target']:
                row['result'] = 'success'
                return
        if item:
            reason = {'native_upgrade_insufficient_space': 'space', 'native_pg_migration_failed': 'migration',
                      'native_upgrade_migration_interrupted': 'migration', 'native_upgrade_service_unready': 'readiness',
                      'native_upgrade_operation_busy': 'busy', 'native_upgrade_checkpoint_failed': 'checkpoint'}
            raise Refused(reason.get(item.get('failure_reason_code'), 'transaction'))
        raise Refused('transaction')


def execute(state, data):
    expected = data and data['expected']
    row = None
    state.update(checking=True, checkError=None, available=None, candidate=None, notes=[])
    if expected:
        row = dict(who=data['who'], when=now(), previous=state['installed'], target=state['requested'],
                   result='failed')
        state.update(running=True, steps={}, log=[], step=None, reason=None, result=None)
        mark(state, 'download')
    else:
        publish(state)
    try:
        if data:
            REQUEST.unlink()
        journals = list(transactions())
        state['history'] = history(state.get('history', []), journals)
        if any(item['status'] not in ('committed', 'rolled_back', 'aborted_before_checkpoint')
               or item['step'] != 'after' or item.get('services_restored') is False for item in journals):
            raise Refused('busy')
        version, release, notes = refresh(expected)
        state.update(checked=now(), checking=False, available=release, candidate=version, notes=notes)
        if row:
            if release != row['target']:
                raise Refused('changed')
            install(state, row, version)
    except Exception as error:
        # Never publish subprocess output, exception text or private paths.
        reason = error.args[0] if isinstance(error, Refused) else ('repository' if state['checking'] else 'command')
        state['reason' if row else 'checkError'] = reason
    finally:
        if row:
            row.update(duration=elapsed(row['when'], now()), step=state['step'])
            log_event(state, row['result'])
            state['history'] = history([row, *state.get('history', [])], [])
            state.update(result=row['result'], duration=row['duration'], available=None, candidate=None, notes=[])
        state.update(running=False, checking=False, installed=CURRENT.resolve().name)
        publish(state)


def main():
    import fcntl

    with (STATE / 'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        path = STATE / 'status.json'
        state = json.loads(path.read_bytes()) if path.exists() else {}
        try:
            data = request()
            expected = data and data['expected']
            if expected and (expected != state.get('candidate') or not state.get('available')
                             or state.get('installed') != CURRENT.resolve().name):
                raise Refused('changed')
            if expected:
                # Check admission before any download or backup. The native
                # transaction takes this lock again around the whole APT run.
                with Path('/run/sli-beta-kit.lock').open('a') as kit:
                    fcntl.flock(kit, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (ValueError, Refused, OSError) as error:
            REQUEST.unlink(missing_ok=True)
            state.update(checkError='busy' if isinstance(error, BlockingIOError) else 'changed',
                         checking=False, running=False, candidate=None, available=None, notes=[])
            publish(state)
            return
        if not expected and (state.get('running') or state.get('installed') != CURRENT.resolve().name):
            state.update(result=None, requested=None, running=False)
        state.update(installed=CURRENT.resolve().name, requested=state.get('available') if expected else state.get('requested'))
        execute(state, data)


if __name__ == '__main__':
    os.environ.update(LC_ALL='C.UTF-8', DEBIAN_FRONTEND='noninteractive')
    main()
