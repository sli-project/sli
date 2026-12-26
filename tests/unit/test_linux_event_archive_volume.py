"""Synthetic native setup contracts. No mount, PostgreSQL or administrator access."""
from contextlib import nullcontext
import hashlib
import json
from pathlib import PurePosixPath
import sys
from types import SimpleNamespace

import pytest

from deploy.linux import native_archive_volume as archive
from deploy.linux import native_clickhouse_endpoint as site
from deploy.linux import native_install, native_runtime as runtime, native_setup


UUID = "a2a54eda-9bee-45c3-a499-6e4d9a6eb995"
EXTERNAL = ["external", UUID, "/srv/sli-event-archive", "/events"]
LOCAL = ["local", UUID, "/", "/"]


@pytest.mark.parametrize("choice", [LOCAL, EXTERNAL])
def test_explicit_site_selection_is_covered_by_install_receipt(choice):
    empty = site.parse_site("")
    assert "event_archive_volume" not in empty
    selected = site.parse_site(native_setup.render_site({"event_archive_volume": choice}))
    assert selected == dict(empty, event_archive_volume=choice)
    assert native_install.site_digest(selected) != native_install.site_digest(empty)
    assert site.parse_site(native_setup.render_site(selected)) == selected


@pytest.mark.parametrize("choice", [
    [], None, ["local"], ["local", "", "/", "/"], ["default", UUID, "/", "/"],
    ["external", UUID, "/", "/"], ["external", UUID, "/var/lib/sli/evidence", "/"],
    ["local", UUID, "/", "/../shadow"], ["local", UUID, "/", "//root"],
    ["local", UUID, "/", "/disk/"], ["local", "00000000-0000-0000-0000-000000000000", "/", "/"],
])
def test_setup_rejects_missing_ambiguous_or_unsafe_choice(choice):
    with pytest.raises(ValueError, match="native_site_event_archive_invalid"):
        site.event_archive_volume(choice)


def test_external_volume_is_outside_replaceable_restore_tree_and_service_write_paths():
    external = PurePosixPath(archive.EXTERNAL)
    assert not external.is_relative_to("/var/lib/sli")
    assert external.is_relative_to(EXTERNAL[2])
    config = {"profiles": ["light"], "radius_pilot": False, "bind": "127.0.0.1",
              "health_url": "https://127.0.0.1:8443/api/health/ready"}
    for service in ("api", "semantic"):
        body = runtime.dotnet_unit("fixture", config, service)
        assert "PrivateDevices=yes" in body and "ProtectSystem=strict" in body
        assert "ReadWritePaths=" in body and "/var/lib/sli/evidence" in body
        assert EXTERNAL[2] not in body


def check_mount(choice, changes=None, *, system="8:1", udev=None):
    row = {"target": choice[2], "fsroot": choice[3], "maj:min": "8:2", "id": 51,
           "options": "rw,nodev", "fstype": "ext4", "uuid": UUID}
    archive._check_mount(choice, {**row, **(changes or {})}, device="8:2", mount="51",
                         system_device=system, udev=udev if udev is not None else ["E:ID_FS_UUID=" + UUID])


@pytest.mark.parametrize("changes", [
    {"uuid": None}, {"uuid": "another"}, {"target": "/"}, {"fsroot": "/wrong"},
    {"options": "ro,nodev"}, {"maj:min": "8:1"}, {"id": 52}, {"fstype": "nfs"},
])
def test_initial_mount_requires_one_exact_writable_identity(changes):
    with pytest.raises(runtime.RuntimeErrorCode, match=archive.FAILURE):
        check_mount(EXTERNAL, changes)


def test_only_explicit_local_allows_system_volume_and_udev_must_agree():
    check_mount(LOCAL, system="8:2")
    check_mount(EXTERNAL)
    with pytest.raises(runtime.RuntimeErrorCode, match=archive.FAILURE):
        check_mount(EXTERNAL, system="8:2")
    for udev in ([], ["E:ID_FS_UUID=other"], ["E:ID_FS_UUID=" + UUID] * 2):
        with pytest.raises(runtime.RuntimeErrorCode, match=archive.FAILURE):
            check_mount(LOCAL, udev=udev)


class Database:
    def __init__(self, existing=None, nonempty=False):
        self.existing = existing
        self.nonempty = nonempty
        self.inserted = []
        self.renewed = 0

    def transaction(self):
        return nullcontext()

    def execute(self, sql, values=()):
        result = (False,)
        if "schema_migrations" in sql or "pg_try_advisory" in sql or "to_regprocedure" in sql:
            result = (True,)
        elif sql.startswith("select exists(select 1 from public.storage_v2_runtime_authorizations"):
            result = (self.existing is not None,)
        elif sql.startswith("select archive_root"):
            result = self.existing
        elif "select public.renew_storage" in sql:
            self.renewed += 1
        elif "from public.event_hot" in sql:
            result = (self.nonempty,)
        elif "current_database()" in sql:
            result = ("fixture", "synthetic-admin")
        elif sql.startswith("insert"):
            self.inserted.append(values)
        return SimpleNamespace(fetchone=lambda: result)


@pytest.fixture
def synthetic_sql(monkeypatch):
    sql = SimpleNamespace(SQL=str, Identifier=lambda *parts: ".".join(parts))
    monkeypatch.setitem(sys.modules, "psycopg", SimpleNamespace(sql=sql))


@pytest.mark.parametrize("choice,root", [(LOCAL, archive.LOCAL), (EXTERNAL, archive.EXTERNAL)])
def test_fresh_bound_issue_and_retry_use_one_marker_and_keep_580_contract(monkeypatch, synthetic_sql, choice, root):
    writes = []
    digest = "ab" * 32
    monkeypatch.setattr(archive, "_directory", lambda selection, resuming: nullcontext((root, 12)))
    monkeypatch.setattr(archive, "_publish", lambda fd: writes.append(fd) or digest)
    monkeypatch.setattr(archive, "_fingerprint", lambda fd: digest)
    db = Database()
    runtime.bootstrap_event_storage(db, fresh_archive=choice)
    (authority, preflight, checksum, directory, body, issuer, issued, expires), = db.inserted
    evidence = json.loads(body)
    assert directory == root == evidence["archive_root"]
    assert evidence["archive_volume"] == archive._binding(choice, digest)
    assert authority == "storage-v2-fresh-bootstrap/v1" and evidence["version"] == 1
    payload = dict(route="v2", authority=authority, preflight_digest=preflight, archive_root=root,
                   evidence=evidence, authorized_by=issuer, authorized_at=issued.isoformat(), expires_at=expires.isoformat())
    assert hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest() == checksum
    db.existing = (root, evidence)
    runtime.bootstrap_event_storage(db, fresh_archive=choice)
    assert db.renewed == 1 and len(db.inserted) == 1 and writes == [12]
    monkeypatch.setattr(archive, "_fingerprint", lambda fd: "00" * 32)
    with pytest.raises(runtime.RuntimeErrorCode, match=archive.FAILURE):
        runtime.bootstrap_event_storage(db, fresh_archive=choice)
    assert writes == [12] and db.renewed == 1


def test_unselected_upgrade_and_restore_never_probe_create_or_rebind(monkeypatch, synthetic_sql):
    monkeypatch.setattr(archive, "_directory", lambda *a, **kw: pytest.fail("unexpected volume access"))
    db = Database()
    runtime.bootstrap_event_storage(db)
    assert "archive_volume" not in json.loads(db.inserted[0][4])
    for stored in ({}, {"archive_volume": archive._binding(EXTERNAL, "ab" * 32)}):
        existing = Database((archive.EXTERNAL, stored))
        runtime.bootstrap_event_storage(existing)
        assert existing.renewed == 1 and not existing.inserted
    for conflict in (Database((archive.LOCAL, {})), Database(nonempty=True)):
        with pytest.raises(runtime.RuntimeErrorCode, match=archive.FAILURE):
            runtime.bootstrap_event_storage(conflict, fresh_archive=LOCAL)
        assert not conflict.inserted and not conflict.renewed


def test_bound_restore_requires_matching_authorization_without_accessing_volume(monkeypatch, synthetic_sql):
    monkeypatch.setattr(archive, "_directory", lambda *a, **kw: pytest.fail("restore tried to use the archive"))
    evidence = {"archive_root": archive.EXTERNAL, "archive_volume": archive._binding(EXTERNAL, "ab" * 32)}
    db = Database((archive.EXTERNAL, evidence))
    runtime.bootstrap_event_storage(db, retained_archive=EXTERNAL)
    assert not db.inserted and db.renewed == 1
    for conflict in (Database(), Database((archive.LOCAL, {})), Database((archive.LOCAL, evidence)),
                     Database((archive.EXTERNAL, dict(evidence, archive_volume=None)))):
        with pytest.raises(runtime.RuntimeErrorCode, match=archive.FAILURE):
            runtime.bootstrap_event_storage(conflict, retained_archive=EXTERNAL)
        assert not conflict.inserted and not conflict.renewed


def test_setup_cli_requires_explicit_new_selection_and_refuses_reuse(monkeypatch):
    calls = []
    def configure(args, *, expected):
        assert expected is None
        calls.append(args.event_archive_volume)

    monkeypatch.setattr(native_setup, "configure", configure)
    monkeypatch.setattr(native_setup, "setup_lock", nullcontext)
    monkeypatch.setattr(native_setup.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(native_setup.os, "umask", lambda value: None)
    assert native_setup.main(["--non-interactive"]) == 0
    assert native_setup.main(["--event-archive-volume", *EXTERNAL]) == 0
    with pytest.raises(SystemExit):
        native_setup.main(["--reuse-existing", "--event-archive-volume", *EXTERNAL])
    assert calls == [None, EXTERNAL]


def test_marker_publication_syncs_before_link_and_never_replaces_an_orphan(monkeypatch):
    events, files = [], {}

    def link(name, destination, **kw):
        assert kw == {"src_dir_fd": 7, "dst_dir_fd": 7, "follow_symlinks": False}
        assert destination not in files
        events.append("link")
        files[destination] = files[name]

    def create(name, flags, mode, *, dir_fd):
        assert flags == 15 and mode == 0o600 and dir_fd == 7
        files[name] = None
        return 8

    def write(fd, body):
        assert fd == 8 and len(body) == 32
        files[next(iter(files))] = body
        events.append("write")
        return len(body)

    fs = SimpleNamespace(O_WRONLY=1, O_CREAT=2, O_EXCL=4, O_NOFOLLOW=8,
                         scandir=lambda fd: nullcontext(iter(files)), open=create, write=write,
                         fchown=lambda fd, uid, gid: events.append((uid, gid)),
                         fchmod=lambda fd, mode: events.append(mode), close=lambda fd: events.append("close"),
                         fsync=lambda fd: events.append(("sync", fd)), link=link,
                         unlink=lambda name, dir_fd: files.pop(name))
    monkeypatch.setattr(archive, "os", fs)
    monkeypatch.setattr(archive, "data_group_id", lambda: 1234)
    monkeypatch.setattr(archive, "_fingerprint", lambda fd: hashlib.sha256(files[archive.MARKER]).hexdigest())
    digest = archive._publish(7)
    assert list(files) == [archive.MARKER] and archive._fingerprint(7) == digest
    assert events == ["write", (0, 1234), 0o440, ("sync", 8), "close", "link", ("sync", 7)]
    with pytest.raises(runtime.RuntimeErrorCode, match=archive.FAILURE):
        archive._publish(7)
    assert list(files) == [archive.MARKER] and archive._fingerprint(7) == digest


@pytest.mark.skipif(sys.platform != "linux", reason="Linux directory descriptors")
def test_linux_marker_publishes_in_the_pinned_temp_directory_only(tmp_path, monkeypatch):
    import os

    # Run the real dir_fd, exclusive-create, link and fsync sequence as an
    # unprivileged account. The fixture owns its files. No chown or mount.
    def metadata(fd):
        info = os.fstat(fd)
        return SimpleNamespace(st_uid=0, st_size=info.st_size, st_mode=info.st_mode, st_nlink=info.st_nlink,
                               st_dev=info.st_dev, st_ino=info.st_ino)

    fs = SimpleNamespace(**vars(os))
    fs.fchown = lambda *args: None
    fs.fstat = metadata
    monkeypatch.setattr(archive, "os", fs)
    monkeypatch.setattr(archive, "data_group_id", os.getgid)
    path = tmp_path / "archive"
    path.mkdir()
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        detached = path.rename(tmp_path / "detached")
        path.mkdir()
        digest = archive._publish(fd)
        marker = detached / archive.MARKER
        assert not any(path.iterdir()) and hashlib.sha256(marker.read_bytes()).hexdigest() == digest
        with pytest.raises(runtime.RuntimeErrorCode, match=archive.FAILURE):
            archive._publish(fd)
        assert archive._fingerprint(fd) == digest
    finally:
        os.close(fd)
