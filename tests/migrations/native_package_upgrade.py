"""Exercise the package migration on a previous native install in CI."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, nullcontext
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

import psycopg

from deploy.linux import native_backup, native_install, native_pg_inventory, native_pg_migrate, native_upgrade, sli_secrets


PG_BIN = Path("/usr/lib/postgresql/18/bin")
ROOT = Path(__file__).resolve().parents[2]


def seed(connection, *, exercise_backfill):
    connection.execute("""
        insert into public.findings(fingerprint,rule_code,title,severity,status,
                                    first_seen_utc,last_seen_utc,evidence_count)
        values ('synthetic:unrelated','synthetic.rule','Fixture','high','new',now()::text,now()::text,0);
    """)
    if not exercise_backfill:
        return
    connection.execute(r"""
        insert into public.findings(fingerprint,rule_code,title,severity,status,
                                    first_seen_utc,last_seen_utc,evidence_count)
        values ('synthetic:upgrade-421','semantic.security.dc_service_installed','Fixture','high',
                'new',now()::text,now()::text,1);
        insert into public.finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,
                    domain_id,computer,method,outcome,fields,source_sha256,evidence_role,event_record_id)
        select id,1,now(),4697,1,'dc.example.test',
               '{"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}',
               '{}',jsonb_build_object('ServiceName','SLIAgentNet',
                   'ServiceFileName',$path$C:\Program Files\SLI\AgentNet\SliAgent.exe$path$),
               sha256(convert_to('synthetic:upgrade-421','UTF8')),'semantic_scenario',1
        from public.findings where fingerprint='synthetic:upgrade-421';
    """)


def verify_acl(connection, *, autoclose_granted):
    assert connection.execute("""
        select c.relname, pg_get_userbyid(c.relowner)
        from pg_class c where c.oid in ('public.findings'::regclass,'public.finding_status_history'::regclass)
        order by c.relname
    """).fetchall() == [("finding_status_history", "sli_migration"), ("findings", "sli_migration")]
    assert connection.execute("""
        select has_column_privilege('adlog_storage_owner','public.findings','status_reason','UPDATE')
    """).fetchone() == (autoclose_granted,)


def verify_backfill(connection):
    assert connection.execute("""
        select f.fingerprint,f.status,f.status_reason,
               (select count(*) from public.finding_event_copies337 c where c.finding_id=f.id),
               (select count(*) from public.finding_status_history h where h.finding_id=f.id
                and h.old_status='new' and h.new_status='closed' and h.changed_by='migration:421'
                and h.note=f.status_reason)
        from public.findings f where f.fingerprint in ('synthetic:upgrade-421','synthetic:unrelated')
        order by f.fingerprint
    """).fetchall() == [
        ("synthetic:unrelated", "new", None, 0, 0),
        ("synthetic:upgrade-421", "closed", "Действие SLI", 1, 1),
    ]


def verify_ledger(connection, release):
    native_pg_inventory.verify_ledger(
        native_pg_inventory.read_ledger(connection), native_pg_inventory.expected_ledger(release), root=release,
    )


def verify_problem_queue(connection, *, exercise_backfill):
    expected = [("synthetic:unrelated", "new", None)]
    if exercise_backfill:
        expected.append(("synthetic:upgrade-421", "closed", [1]))
    assert connection.execute("""
        select f.fingerprint,q.status,e.domain_ids
        from public.findings f
        join public.problem_queue_entries443 q on q.id=f.id
        left join public.problem_queue_evidence443 e on e.finding_id=f.id
        where f.fingerprint in ('synthetic:upgrade-421','synthetic:unrelated')
        order by f.fingerprint
    """).fetchall() == expected
    assert connection.execute("""
        select f.fingerprint,q.status,q.domain_ids
        from public.findings f
        join public.problem_queue_rows q on q.id=f.id
        where f.fingerprint in ('synthetic:upgrade-421','synthetic:unrelated')
        order by f.fingerprint
    """).fetchall() == expected
    with connection.transaction():
        connection.execute("""
            update public.findings set status='active'
            where fingerprint='synthetic:unrelated'
        """)
        assert connection.execute("""
            select q.status from public.problem_queue_entries443 q
            join public.findings f on f.id=q.id
            where f.fingerprint='synthetic:unrelated'
        """).fetchone() == ("active",)
        connection.execute("""
            update public.findings set status='new'
            where fingerprint='synthetic:unrelated'
        """)


def verify_workstation_inventory(connection):
    with connection.transaction():
        enabled = connection.execute("""
            update public.plugin_installations_v1
            set desired_activation='enabled_manual',component_runtime='running'
            where plugin_id='sli.workstations' and package_lifecycle='registered'
        """)
        assert enabled.rowcount == 1
        assert connection.execute("select public.workstation_runtime_enabled_v376()").fetchone() == (True,)
        connection.execute("set local role adlog_context_worker")
        # Even with no published snapshot, the worker must be able to query the AD sources.
        assert connection.execute("select public.advance_workstation_ad_inventory436()").fetchone() == (None,)


def verify_postgres_drain(maintenance, credentials):
    password = (credentials / 'runtime_password').read_text(encoding='ascii').strip()
    with maintenance.transaction(), psycopg.connect(host='127.0.0.1', dbname='sli', user='adlog_user',
                                                    password=password, application_name='fixture-worker',
                                                    autocommit=True) as worker:
        maintenance.execute('select 1')  # Keep a postgres maintenance transaction open throughout.
        worker.execute('begin')

        def finish_worker():
            worker.execute('select pg_sleep(20)')
            worker.execute('commit')

        with ThreadPoolExecutor(max_workers=1) as executor:
            started = time.monotonic()
            pending = executor.submit(finish_worker)
            settings = native_backup.settings() | {'SLI_HELPER_RUNTIME_ROOT': str(credentials.parent / 'drain-helpers')}
            with patch.object(native_backup, 'settings', return_value=settings):
                native_upgrade.database_quiet()
            assert time.monotonic() - started >= 20
            pending.result()


def verify_upgrade_certificates(work):
    from deploy.linux import native_host, native_runtime, native_setup

    site = work / 'site.toml'
    site.write_text('server_name = "192.0.2.10"\nbind = "192.0.2.10"\n')
    names = ('tls_ca', 'tls_certificate', 'tls_key')
    offline = work / 'legacy-offline-ca'
    legacy, renewable = work / 'legacy-secrets', work / 'renewable-secrets'
    sli_secrets.ensure(legacy, names=names, tls_names=['192.0.2.10'])
    before = {name: (legacy / name).read_bytes() for name in names}
    with ExitStack() as fixture:
        fixture.enter_context(patch.object(native_install, 'SITE', site))
        fixture.enter_context(patch.object(native_install, 'trusted', side_effect=Path.read_bytes))
        fixture.enter_context(patch.object(native_host, 'administrative_lock', nullcontext))
        fixture.enter_context(patch.object(native_install, 'SECRETS', legacy))
        fixture.enter_context(patch.object(native_install, 'OFFLINE_CA_DIRECTORY', offline))
        fixture.enter_context(patch.object(native_setup.socket, 'gethostname', return_value='sli-test'))
        fixture.enter_context(patch.object(native_setup.socket, 'getfqdn', return_value='sli-test.example.test'))
        fixture.enter_context(patch.object(native_install, 'STATE', work))
        fixture.enter_context(patch.object(native_runtime, 'RUN', work))
        with patch('sys.stdout', new_callable=io.StringIO) as output:
            native_upgrade.refresh_server_certificate()
        assert output.getvalue().strip() == native_install.TLS_ROLLOVER_NOTICE
        assert {name: (legacy / name).read_bytes() for name in names} == before
        assert (offline / 'tls_ca_next_key').is_file() and not (offline / 'tls_ca_key').exists()
        next_ca = (legacy / 'tls_ca_next').read_bytes()
        public_ca = work / 'tls-ca.crt'
        public_ca.write_bytes(before['tls_ca'])
        (work / 'package-install.json').write_text('{"status":"configured"}')
        with patch.object(native_install, 'certificate_lock', lambda *, wait: nullcontext()), \
                patch.object(native_runtime, 'no_transaction'), \
                patch.object(native_install, 'tls_rollover_ready', return_value=True), \
                patch.object(native_install, 'PUBLIC_TLS_CA', public_ca), \
                patch.object(native_install, 'command') as command, \
                patch.object(native_install, 'restart_api') as restart:
            assert native_install.refresh_live_tls(scheduled=True) == 'switched'
        command.assert_called_once_with(['systemctl', 'daemon-reload'])
        restart.assert_called_once_with()
        assert public_ca.read_bytes() == (legacy / 'tls_ca').read_bytes() == next_ca
        assert not (legacy / 'tls_ca_next').exists() and (offline / 'tls_ca_key').is_file()
        verify_https(legacy, public_ca)

        renewable_offline = work / 'renewable-offline-ca'
        sli_secrets.ensure(renewable, names=names, tls_names=['192.0.2.10'], offline_root_dir=renewable_offline)
        pinned = (renewable / 'tls_ca').read_bytes()
        with patch.object(native_install, 'SECRETS', renewable), \
                patch.object(native_install, 'OFFLINE_CA_DIRECTORY', renewable_offline), \
                patch.object(native_setup.socket, 'gethostname', return_value='sli-test') as short, \
                patch.object(native_setup.socket, 'getfqdn', return_value='sli-test.example.test') as fqdn:
            assert native_install.refresh_tls(aliases=['sli']) == 'renewed'
            assert native_install.site_configuration()['extra_names'] == ['sli']
            before = (renewable / 'tls_certificate').read_bytes()
            short.return_value = 'sli-renamed'
            fqdn.return_value = 'sli-renamed.example.test'
            native_upgrade.refresh_server_certificate()
        material = {name: (renewable / name).read_bytes() for name in names}
        assert material['tls_ca'] == pinned and material['tls_certificate'] != before
        for hostname in ('sli', 'sli-renamed.example.test', '192.0.2.10'):
            sli_secrets._strict_tls(material, hostname=hostname)


def verify_https(secrets, public_ca):
    class Ready(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(secrets / 'tls_certificate', secrets / 'tls_key')
    client = ssl.create_default_context(cafile=str(public_ca))
    client.verify_flags |= ssl.VERIFY_X509_STRICT
    with HTTPServer(('127.0.0.1', 0), Ready) as httpd, ThreadPoolExecutor(max_workers=1) as worker:
        httpd.timeout = 5
        httpd.socket = server.wrap_socket(httpd.socket, server_side=True)
        request = worker.submit(httpd.handle_request)
        with socket.create_connection(httpd.server_address, timeout=5) as connection:
            with client.wrap_socket(connection, server_hostname='sli-test.example.test') as https:
                https.sendall(b'GET /api/health/ready HTTP/1.0\r\n\r\n')
                with https.makefile('rb') as response:
                    assert response.readline().startswith(b'HTTP/1.0 200 ')
        request.result()


def exercise(previous, work, previous_version):
    # Match the installer and package runner's endpoints inside the private namespaces.
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    socket = work / "socket"
    socket.mkdir()
    shutil.chown(socket, user="postgres", group="postgres")
    subprocess.run(["mount", "--bind", str(socket), "/run/postgresql"], check=True)
    data = work / "data"
    data.mkdir(mode=0o700)
    shutil.chown(data, user="postgres", group="postgres")
    credentials = work / "credentials"
    credentials.mkdir(mode=0o700)
    shutil.chown(credentials, user="postgres", group="postgres")

    # The old release creates its own credentials, database roles and schema.
    env = {"PATH": f"{PG_BIN}:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"}
    if libraries := os.environ.get("LD_LIBRARY_PATH"):
        env["LD_LIBRARY_PATH"] = libraries
    bootstrap_names = ("postgres_password", "migration_password", "runtime_password")
    install = """
import os, sys
from deploy.linux import native_install, sli_secrets

env = native_install.environment()
files = [os.path.basename(path) for key, path in env.items() if key.endswith('_FILE')]
sli_secrets.ensure(native_install.SECRETS, names=sorted(set(files + sys.argv[1:])))
"""
    subprocess.run([sys.executable, "-B", "-c", install, *bootstrap_names], cwd=previous, env=env, check=True)
    for name in bootstrap_names:
        target = credentials / name
        shutil.copyfile(Path("/etc/sli/secrets") / name, target)
        target.chmod(0o600)
        shutil.chown(target, user="postgres", group="postgres")

    # The runner home is not readable by the postgres account; give it a readable copy of the old release code.
    readable = work / "previous"
    for part in ("deploy", "config"):
        shutil.copytree(previous / part, readable / part)
    postgres = ["runuser", "-u", "postgres", "--"]
    subprocess.run([*postgres, PG_BIN / "initdb", "-D", data, "-U", "postgres", "--auth-local=peer",
                    "--auth-host=scram-sha-256", "--pwfile", credentials / "postgres_password",
                    "--locale=C.UTF-8", "--encoding=UTF8"], env=env, check=True)
    control = [*postgres, PG_BIN / "pg_ctl", "-D", data]
    subprocess.run([*control, "-l", data / "server.log", "-o",
                    "-h 127.0.0.1 -p 5432 -k /var/run/postgresql -c timezone=UTC", "-w", "start"], env=env, check=True)
    try:
        bootstrap = """
import sys
from pathlib import Path
from deploy.linux import native_host

native_host.BOOTSTRAP_MARKER = Path(sys.argv[1])
native_host.bootstrap_pg()
"""
        subprocess.run([*postgres, "/usr/bin/python3", "-B", "-c", bootstrap, data / ".sli-bootstrap.json"],
                       cwd=readable, env={**env, "CREDENTIALS_DIRECTORY": str(credentials)}, check=True)
        migrate = """
import os, sys
from deploy.linux import native_install

env = native_install.environment()
env.update(SLI_INSTALL_DOMAIN='example.test', SLI_NATIVE_OWNER_SETUP='1',
           SLI_BACKUP_ROOT=sys.argv[1], SLI_HELPER_RUNTIME_ROOT=sys.argv[2])
if libraries := os.environ.get('LD_LIBRARY_PATH'):
    env['LD_LIBRARY_PATH'] = libraries
os.execve(sys.executable, [sys.executable, '-B', '-m', 'deploy.linux.entrypoint', 'migrate'], env)
"""
        subprocess.run([sys.executable, "-B", "-c", migrate, work, work / "helpers"],
                       cwd=previous, env=env, check=True)
        # Peer authentication admits only the OS postgres account to this socket.
        # Use the generated CI password for fixture setup/readback over TCP.
        password = (credentials / "postgres_password").read_text(encoding="ascii").strip()
        with psycopg.connect(host="127.0.0.1", dbname="sli", user="postgres", password=password,
                             autocommit=True) as connection:
            assert 180000 <= connection.info.server_version < 190000
            assert connection.execute("select max(version) from public.schema_migrations").fetchone() == (
                previous_version,
            )
            verify_ledger(connection, previous)
            verify_acl(connection, autoclose_granted=False)
            if previous_version == 442:
                verify_postgres_drain(connection, credentials)
            exercise_backfill = previous_version < 421
            seed(connection, exercise_backfill=exercise_backfill)
            native_pg_migrate.migrate(ROOT)
            verify_ledger(connection, ROOT)
            verify_acl(connection, autoclose_granted=True)
            if exercise_backfill:
                verify_backfill(connection)
            verify_problem_queue(connection, exercise_backfill=exercise_backfill)
            verify_workstation_inventory(connection)
            verify_upgrade_certificates(work)
    finally:
        subprocess.run([*control, "-m", "fast", "-w", "stop"], env=env, check=True)
        subprocess.run(["umount", "/run/postgresql"], check=True)


if __name__ == "__main__":
    for namespace in ("mnt", "net"):
        if Path(f"/proc/self/ns/{namespace}").readlink() == Path(f"/proc/1/ns/{namespace}").readlink():
            raise SystemExit("The native upgrade test requires private mount and network namespaces.")
    with ExitStack() as cleanup:
        # Refuse an existing installation and remove only directories created by this test.
        for path in (Path("/etc/sli"), Path("/var/lib/sli")):
            path.mkdir()
            cleanup.callback(shutil.rmtree, path)
        work = Path(cleanup.enter_context(tempfile.TemporaryDirectory(prefix="sli-upgrade-ci.", dir="/run")))
        work.chmod(0o755)
        exercise(Path(sys.argv[1]).resolve(strict=True), work, int(sys.argv[2]))
