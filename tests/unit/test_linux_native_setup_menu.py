import json
import subprocess
import sys
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest

from deploy.linux import native_setup as setup


@pytest.fixture
def setup_cli(monkeypatch):
    configured = []
    monkeypatch.setattr(setup.os, 'geteuid', lambda: 0, raising=False)
    monkeypatch.setattr(setup.os, 'umask', lambda _: None)
    monkeypatch.setattr(setup.sys.stdin, 'isatty', lambda: True)
    monkeypatch.setattr(setup.sys.stdout, 'isatty', lambda: True)
    monkeypatch.setattr(setup, 'setup_lock', nullcontext)
    def configure(args, *, expected):
        assert expected is None
        configured.append(vars(args))

    monkeypatch.setattr(setup, 'configure', configure)
    monkeypatch.setattr(setup, 'saved_site', lambda: None)
    monkeypatch.setattr(setup, 'saved_storage', lambda: None)
    monkeypatch.setattr(setup.os, 'access', lambda path, mode: path == setup.WHIPTAIL and mode == setup.os.X_OK)
    monkeypatch.setenv('LC_ALL', 'C')
    return configured


@pytest.fixture
def fake_whiptail(tmp_path, monkeypatch):
    script = tmp_path / 'whiptail.py'
    script.write_text(
        "import json, sys\n"
        "from pathlib import Path\n"
        "answers = Path(sys.argv[1])\n"
        "steps = json.loads(answers.read_text(encoding='utf-8'))\n"
        "status, answer = steps.pop(0)\n"
        "answers.write_text(json.dumps(steps), encoding='utf-8')\n"
        "sys.stderr.write(answer)\n"
        "sys.exit(status)\n",
        encoding='utf-8',
    )
    answers = tmp_path / 'answers.json'
    dialogs, restores = [], []
    run = subprocess.run

    def launch(argv, **options):
        if argv[0] == '/usr/sbin/sli-restore':
            restores.append(argv)
            return subprocess.CompletedProcess(argv, 0)
        assert argv[0] == '/usr/bin/whiptail'
        assert argv[argv.index('--output-fd') + 1] == '2'
        dialogs.append(argv)
        return run([sys.executable, '-X', 'utf8', str(script), str(answers), *argv[1:]],
                   stderr=options['stderr'], encoding=options['encoding'], check=False)

    monkeypatch.setattr(setup.subprocess, 'run', launch)

    def script_answers(*steps):
        answers.write_text(json.dumps(steps), encoding='utf-8')
        return dialogs, restores

    yield script_answers
    if answers.exists():
        (tmp_path / 'screens.jsonl').write_text(
            ''.join(json.dumps(dialog, ensure_ascii=False) + '\n' for dialog in dialogs), encoding='utf-8')
        assert json.loads(answers.read_text(encoding='utf-8')) == []


def test_automatic_setup_uses_the_same_arguments_as_no_flags(setup_cli, fake_whiptail, monkeypatch):
    dialogs, restores = fake_whiptail((0, 'auto'), (0, ''))
    assert setup.main([]) == 0
    monkeypatch.setattr(setup.sys.stdout, 'isatty', lambda: False)
    assert setup.main([]) == 0
    assert len(setup_cli) == 2 and setup_cli[0] == setup_cli[1]
    assert restores == []
    assert '--yesno' in dialogs[-1]


@pytest.fixture
def manual_host(monkeypatch):
    def validate_directory(value):
        if value == '/bad':
            raise setup.host.HostError('native_database_directory_invalid')
        return Path(value)

    machine = SimpleNamespace(
        mounted_database_uuid=lambda: None,
        database_directories=lambda checked: [
            ('/mnt/data/sli-db', '/mnt/data', 48 * 1024**3),
            ('/var/lib/sli-db', '/', 25 * 1024**3),
        ],
        validate_database_directory=validate_directory,
        new_database_directory_uuid=lambda directory, source: 'synthetic-uuid',
        path=Path,
        validate_backup_root=lambda value, *, database: Path(setup.ch.backup_root_path(value)),
        check_backup_target=lambda _: None,
    )
    monkeypatch.setattr(setup.host, 'Host', lambda: machine)
    monkeypatch.setattr(setup.host, 'run', lambda _: '192.0.2.10')
    monkeypatch.setattr(setup.socket, 'getfqdn', lambda: 'debian')
    monkeypatch.setattr(setup, 'check_port', lambda site, *, saved=False: site['https_port'])
    return machine


def test_manual_validates_directory_and_backup_before_passing_flags(setup_cli, fake_whiptail, manual_host):
    dialogs, restores = fake_whiptail(
        (0, 'manual'), (0, '192.0.2.10'), (0, '9443'), (0, 'invalid/name'), (0, ''),
        (0, 'sli, alias.example.test'), (0, 'other'),
        (0, '/bad'), (0, ''), (0, '/srv/sli-data'),
        (0, 'path'), (0, '/var/lib/sli-db'), (0, ''), (0, '/mnt/backup/sli'),
        (0, 'no'), (0, ''),
    )
    assert setup.main([]) == 0
    assert setup.main(['--server', '192.0.2.10', '--port', '9443', '--name', 'sli', '--name', 'alias.example.test',
                       '--directory', '/srv/sli-data', '--backup-root', '/mnt/backup/sli']) == 0
    assert len(setup_cli) == 2 and setup_cli[0] == setup_cli[1]
    assert restores == []
    assert 'Other names for this server (comma separated)' in dialogs[3]
    assert setup.diagnostics.MESSAGES['native_site_server_name_invalid'] in dialogs[4]
    assert '/mnt/data (48.0 GiB free) · /mnt/data/sli-db' in dialogs[6]
    assert setup.diagnostics.MESSAGES['native_database_directory_invalid'] in dialogs[8]
    assert '--inputbox' in dialogs[9]
    assert '--msgbox' in dialogs[12] and '--inputbox' in dialogs[13]
    summary = dialogs[-1][dialogs[-1].index('--yesno') + 1]
    assert all(value in summary for value in ('192.0.2.10', '9443', '/srv/sli-data', '/mnt/backup/sli'))


def test_back_reopens_menu_and_allows_a_new_choice(setup_cli, fake_whiptail, manual_host, monkeypatch):
    monkeypatch.setenv('LC_ALL', 'ru_RU.UTF-8')
    dialogs, _ = fake_whiptail((0, 'auto'), (1, ''), (0, 'manual'), (0, '192.0.2.10'),
                              (0, '443'), (0, ''), (0, '/mnt/data/sli-db'), (0, 'later'), (0, 'no'), (0, ''))
    assert setup.main([]) == 0
    assert len(setup_cli) == 1 and setup_cli[0]['directory'] == '/mnt/data/sli-db'
    assert 'Назад' in dialogs[1] and 'Установить' in dialogs[-1]


@pytest.mark.parametrize('installed', [False, True])
def test_restore_hands_off_without_configuring_or_holding_setup_lock(
        setup_cli, fake_whiptail, manual_host, installed, monkeypatch):
    steps = [(0, 'manual')]
    if installed:
        monkeypatch.setattr(setup, 'saved_site', lambda: setup.settings(server='192.0.2.10', port=443))
        monkeypatch.setattr(setup, 'saved_storage', lambda: {'directory': '/var/lib/sli-db'})
    else:
        steps.extend([(0, '192.0.2.10'), (0, '443')])
    steps.append((0, ''))
    if not installed:
        steps.extend([(0, '/mnt/data/sli-db'), (0, 'later')])
    steps.extend([(0, 'yes'), (0, 'relative/folder'), (0, ''), (0, '/mnt/backup/recovery-set'), (0, '')])
    dialogs, restores = fake_whiptail(*steps)
    checked = []
    monkeypatch.setattr(setup.install, 'trusted_path', checked.append)
    monkeypatch.setattr(setup, 'setup_lock', lambda: pytest.fail('restore owns the setup lock'))
    assert setup.main(['--menu'] if installed else []) == 0
    assert setup_cli == []
    assert checked == [Path('/mnt/backup/recovery-set/manifest.json')]
    assert restores == [['/usr/sbin/sli-restore', '/mnt/backup/recovery-set']]
    assert '--msgbox' in dialogs[-3]


@pytest.mark.parametrize(('flags', 'stdin', 'stdout'), [
    (['--port', '9443'], True, True),
    (['--non-interactive'], True, True),
    ([], False, True),
    ([], True, False),
])
def test_setup_menu_is_skipped_with_options_or_without_a_terminal(setup_cli, monkeypatch, flags, stdin, stdout):
    monkeypatch.setattr(setup.sys.stdin, 'isatty', lambda: stdin)
    monkeypatch.setattr(setup.sys.stdout, 'isatty', lambda: stdout)
    monkeypatch.setattr(setup, 'setup_menu', lambda: pytest.fail('unattended setup opened the menu'))
    monkeypatch.setattr(setup, 'ensure_whiptail', lambda: pytest.fail('unattended setup prepared whiptail'))
    assert setup.main(flags) == 0
    assert len(setup_cli) == 1


def test_interactive_setup_installs_whiptail_if_missing(setup_cli, monkeypatch):
    calls = []
    monkeypatch.setattr(setup.os, 'access', lambda *_: False)
    monkeypatch.setattr(setup.subprocess, 'run',
                        lambda argv, **options: calls.append((argv, options)) or subprocess.CompletedProcess(argv, 0))
    monkeypatch.setattr(setup, 'setup_menu', lambda: ([], None))
    assert setup.main([]) == 0
    assert len(setup_cli) == 1
    [(argv, options)] = calls
    assert argv[:2] == ['/usr/bin/apt-get', '--assume-yes']
    assert '--no-remove' in argv and argv[-2:] == ['install', 'whiptail']
    assert options['env']['DEBIAN_FRONTEND'] == 'noninteractive'
