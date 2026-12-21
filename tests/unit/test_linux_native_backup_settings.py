from contextlib import nullcontext
import hashlib
from io import BytesIO
import json
from pathlib import Path, PurePosixPath
import struct
from types import SimpleNamespace

import pytest

from deploy.linux import native_backup as backup
from deploy.linux import native_backup_settings as settings
from deploy.linux import native_install as install


PATH = "/mnt/sli-archives"
DEFAULT_PATH = "/var/backups/sli/sli-regular-backups"
IDENTITY = {"uuid": "archive-uuid", "target": "/mnt/sli-archives", "fsroot": "/"}
DEFAULT_IDENTITY = {"uuid": "system-uuid", "target": "/", "fsroot": "/"}
STORAGE_IDENTITY = settings.storage_identity
READ_BACKUP_SCHEDULE = install.backup_schedule
WRITE_SCHEDULE = settings.write_schedule


def test_health_uses_local_schedule_and_reports_failures_even_without_archive(monkeypatch, tmp_path):
    from datetime import datetime, timedelta, timezone

    due = datetime(2026, 12, 19, 3).astimezone(timezone.utc)
    state = dict(settings.initial_policy(), enabled=True)
    unit = {"ActiveState": "inactive", "Result": "success"}
    before = due - timedelta(days=1)
    monkeypatch.setattr(settings, "POLICY", tmp_path / "policy.json")
    settings.POLICY.touch()
    settings.os.utime(settings.POLICY, (before.timestamp(), before.timestamp()))
    monkeypatch.setattr(settings, "STATUS", tmp_path / "settings.json")
    monkeypatch.setattr(settings, "read_policy", lambda: state)
    monkeypatch.setattr(settings, "capture_unit_state", lambda: unit)
    monkeypatch.setattr(settings.native_host, "Host", lambda: SimpleNamespace(backup_trusted=lambda p: None))
    clock = due - timedelta(minutes=1)
    monkeypatch.setattr(settings.backup, "utc_now", lambda: clock)
    health = tmp_path / "health.json"

    def check():
        settings.publish_health()
        return json.loads(health.read_text())

    settings.record_run(None)
    assert check()["status"] == "ok"
    clock = due + timedelta(minutes=2)
    unit["ActiveState"] = "active"
    assert check()["status"] == "ok"
    unit["ActiveState"] = "inactive"
    assert check()["reason_code"] == "backup_missed"
    assert check()["at_utc"] == due.isoformat()
    settings.record_run(RuntimeError("native_backup_root_mount_mismatch"))
    assert check()["reason_code"] == "native_backup_root_mount_mismatch"
    settings.record_run(None)
    assert check()["status"] == "ok"


def test_settings_service_sigterm_shuts_down_cleanly(monkeypatch, capsys):
    from contextlib import suppress

    handlers = {}
    monkeypatch.setattr(backup.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(backup.os, "umask", lambda mode: None)
    monkeypatch.setattr(backup.signal, "signal", lambda number, handler: handlers.update({number: handler}))

    def serve():
        with suppress(OSError):  # A client socket may be active during a systemd stop.
            handlers[backup.signal.SIGTERM](backup.signal.SIGTERM, None)
        pytest.fail("the stop signal did not unwind the server")

    monkeypatch.setattr(settings, "serve", serve)
    assert backup.main(["settings"]) == 0
    assert not capsys.readouterr().err


@pytest.fixture
def coordinator(monkeypatch):
    state, timer = {}, []
    monkeypatch.setattr(settings, "read_policy", lambda: state.copy() or None)
    monkeypatch.setattr(settings, "save_policy", state.update)
    monkeypatch.setattr(settings, "publish_storage_path", lambda value: None)
    monkeypatch.setattr(settings, "operation", nullcontext)
    monkeypatch.setattr(install, "backup_schedule", lambda **kwargs: "enabled" if timer and timer[-1] else "disabled")
    monkeypatch.setattr(settings.clickhouse, "site_configuration", lambda: {})
    monkeypatch.setattr(settings, "storage_identity", lambda path, **kwargs: DEFAULT_IDENTITY if path == DEFAULT_PATH else IDENTITY)
    monkeypatch.setattr(settings, "apply_schedule", timer.append)
    monkeypatch.setattr(settings, "write_schedule", lambda time: False)
    return state, timer


def save(revision, enabled, path=PATH, **schedule):
    return settings.handle({"action": "set", "enabled": enabled, "path": path, "revision": revision, **schedule})


def test_schedule_and_copy_count_are_persisted(coordinator):
    state, _ = coordinator
    response = save("0", True, time="23:59", copies=3)
    assert response["ok"] and response["time"] == state["time"] == "23:59"
    assert response["copies"] == state["copies"] == 3


@pytest.mark.parametrize("mode,active,enabled", [
    ("enabled", "active", True),
    ("enabled", "inactive", False),
    ("disabled", "inactive", False),
    ("masked", "inactive", False),
])
def test_settings_report_the_effective_systemd_schedule(coordinator, monkeypatch, mode, active, enabled):
    state, _ = coordinator
    state.update(settings.initial_policy(), path=PATH, identity=IDENTITY, enabled=True)
    monkeypatch.setattr(install, "backup_schedule", READ_BACKUP_SCHEDULE)
    monkeypatch.setattr(install.subprocess, "run", lambda *args, **kwargs: SimpleNamespace(
        returncode=0, stdout=f"LoadState=loaded\nUnitFileState={mode}\nActiveState={active}\n"))
    assert settings.handle({"action": "get"})["enabled"] is enabled


def test_upgrade_timer_dispatches_capture_at_saved_local_time(coordinator, tmp_path, monkeypatch):
    from datetime import datetime

    state, timer = coordinator
    state.update(settings.initial_policy(), enabled=True, revision="saved", path=PATH, identity=IDENTITY,
                 time="04:35", copies=4)
    override = tmp_path / "override.conf"
    monkeypatch.setattr(settings, "TIMER_OVERRIDE", override)
    monkeypatch.setattr(settings.native_runtime, "ensure_directory", lambda path: None)
    monkeypatch.setattr(backup, "command", lambda args: None)
    monkeypatch.setattr(settings, "write_schedule", WRITE_SCHEDULE)
    assert settings.bootstrap()
    assert timer == [True]
    units = backup.units()
    base = units[install.BACKUP_TIMER]
    service = next(row.split("=")[1] for row in base.splitlines() if row.startswith("Unit="))
    action = next(row.split()[-1] for row in units[service].splitlines() if row.startswith("ExecStart="))
    schedule = dict(row.split("=", 1) for row in (base + override.read_text()).splitlines() if "=" in row)
    planned = datetime.strptime(schedule["OnCalendar"], "*-*-* %H:%M:%S").time()
    assert schedule["RandomizedDelaySec"] == "0"
    calls = []
    monkeypatch.setattr(backup.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(backup.os, "umask", lambda mode: None)
    monkeypatch.setattr(backup.signal, "signal", lambda *args: None)
    monkeypatch.setattr(settings.backup, "backup_lock", lambda path: nullcontext())
    monkeypatch.setattr(settings.native_host, "administrative_lock", lambda **kw: nullcontext())
    monkeypatch.setattr(settings.native_runtime, "no_transaction", lambda: None)
    monkeypatch.setattr(settings, "manual_revision", lambda: None)
    monkeypatch.setattr(settings, "capture_activity", nullcontext)
    monkeypatch.setattr(settings, "selected_storage", lambda *args, **kwargs: nullcontext((tmp_path, lambda: None)))
    monkeypatch.setattr(settings, "STATUS", tmp_path / "settings.json")
    monkeypatch.setattr(backup, "capture_locked", lambda root, **kwargs: calls.append((now, kwargs["copies"])) or root)
    for now in (datetime(2026, 12, 19, 4, 34), datetime(2026, 12, 19, 4, 35), datetime(2026, 12, 20, 4, 35)):
        if now.time() == planned:
            assert backup.main([action]) == 0
    assert calls == [(datetime(2026, 12, 19, 4, 35), 4), (datetime(2026, 12, 20, 4, 35), 4)]


def test_enabled_timer_uses_the_configured_time(monkeypatch, tmp_path):
    path = tmp_path / "timer.d" / "50-settings.conf"
    commands = []
    monkeypatch.setattr(settings, "TIMER_OVERRIDE", path)
    monkeypatch.setattr(settings.native_runtime, "ensure_directory", lambda path: path.mkdir(exist_ok=True))
    monkeypatch.setattr(install, "trusted_path", lambda path: path)
    monkeypatch.setattr(backup, "command", commands.append)
    monkeypatch.setattr(settings, "timer_command", lambda *args: commands.append(args))
    settings.apply_policy_schedule(dict(settings.initial_policy(), enabled=True, time="04:30"))
    assert path.read_text().splitlines() == [
        "[Timer]", "OnCalendar=", "OnCalendar=*-*-* 04:30:00", "RandomizedDelaySec=0", "AccuracySec=1s",
    ]
    assert commands == [["/usr/bin/systemctl", "daemon-reload"], ("enable", "--now"), ("restart",)]


@pytest.mark.parametrize("fields", [
    {"time": "24:00", "copies": 7}, {"time": "3:00", "copies": 7},
    {"time": "03:00\n", "copies": 7}, {"time": "03:00", "copies": True},
    {"time": "03:00", "copies": "7"}, {"time": "03:00", "copies": 0},
    {"time": "03:00", "copies": 366}, {"time": "03:00"},
])
def test_malformed_schedule_is_rejected_before_side_effects(coordinator, fields):
    assert save("0", True, **fields) == {"ok": False, "error": "backup_settings_invalid"}
    assert not any(coordinator)


@pytest.mark.parametrize("upgrade", [False, True])
def test_untouched_default_starts_daily_backups(coordinator, upgrade):
    state, timer = coordinator
    if upgrade:
        state.update(settings.initial_policy(), path=DEFAULT_PATH, identity=DEFAULT_IDENTITY)
    assert settings.bootstrap()
    assert state["enabled"] and timer == [True]
    assert state["time"] == "03:00" and state["copies"] == 7
    assert settings.bootstrap()
    assert timer == [True]


@pytest.mark.parametrize("mode", ["disabled", "inactive", "masked", "masked-runtime"])
def test_upgrade_reconciles_enabled_policy_without_unmasking(coordinator, monkeypatch, mode):
    state, timer = coordinator
    state.update(settings.initial_policy(), enabled=True, revision="saved", path=PATH, identity=IDENTITY,
                 time="05:38", copies=4)
    monkeypatch.setattr(install, "backup_schedule", lambda active_only=False:
                        "enabled" if mode == "inactive" and not active_only else mode)
    monkeypatch.setattr(settings, "timer_command", timer.append)
    assert settings.bootstrap()
    assert timer == ({"inactive": ["start"], "disabled": [True]}.get(mode, []))
    assert (state["time"], state["copies"]) == ("05:38", 4)


def test_successful_save_of_disabled_schedule_survives_upgrade(coordinator):
    state, timer = coordinator
    revision = save("0", False, DEFAULT_PATH)["revision"]
    timer.clear()
    assert settings.bootstrap()
    assert settings.handle({"action": "get"}) == {
        "ok": True, "enabled": False, "path": DEFAULT_PATH, "revision": revision,
        "storage_status": "ready", "time": "03:00", "copies": 7,
    }
    assert state["identity"] == DEFAULT_IDENTITY and not timer


def test_bootstrap_sets_the_default_on_existing_policy_without_a_path(coordinator):
    state, timer = coordinator
    state.update(settings.initial_policy(), revision="r1", time="04:25", copies=3)
    assert settings.bootstrap()
    result = settings.handle({"action": "get"})
    assert result["path"] == DEFAULT_PATH and result["storage_status"] == "ready"
    assert (result["revision"], result["time"], result["copies"]) == ("r1", "04:25", 3)
    assert not result["enabled"] and not timer


def test_bootstrap_preserves_an_explicit_path(coordinator, monkeypatch):
    state, timer = coordinator
    state.update(settings.initial_policy(), path=PATH, identity=IDENTITY, revision="r1")
    before = state.copy()
    monkeypatch.setattr(settings, "publish_storage_path", lambda value: None)
    assert settings.bootstrap()
    assert state == before and not timer


@pytest.mark.parametrize("failure", [PermissionError(), settings.SettingsError("native_backup_root_mount_mismatch")])
def test_default_storage_unavailable_until_it_can_be_created_and_identified(coordinator, monkeypatch, failure):
    state, timer = coordinator

    def unavailable(path, **kwargs):
        assert path == DEFAULT_PATH
        raise failure

    with monkeypatch.context() as failed:
        failed.setattr(settings, "storage_identity", unavailable)
        assert not settings.bootstrap()
        assert settings.handle({"action": "get"})["storage_status"] == "unavailable"
        assert state["identity"] is None and not state["enabled"] and not timer
    assert settings.bootstrap()
    assert settings.handle({"action": "get"})["storage_status"] == "ready"


def test_default_storage_is_unavailable_when_bootstrap_cannot_take_the_lock(coordinator, monkeypatch):
    state, timer = coordinator

    def locked():
        raise PermissionError("synthetic lock failure")

    monkeypatch.setattr(settings, "operation", locked)
    assert not settings.bootstrap()
    assert settings.handle({"action": "get"})["storage_status"] == "unavailable"
    assert not state and not timer


def test_default_mount_identity_requires_a_writable_filesystem_with_a_uuid(monkeypatch):
    row = DEFAULT_IDENTITY | {"options": "rw,relatime"}
    monkeypatch.setattr(settings.subprocess, "run", lambda *args, **kwargs:
                        SimpleNamespace(stdout=json.dumps({"filesystems": [row]})))
    path = PurePosixPath(DEFAULT_PATH)
    assert settings.mount_identity(path, allow_root=True) == DEFAULT_IDENTITY
    with pytest.raises(settings.SettingsError, match="native_backup_root_mount_mismatch"):
        settings.mount_identity(path)
    row["options"] = "ro,relatime"
    with pytest.raises(settings.SettingsError, match="native_backup_root_mount_mismatch"):
        settings.mount_identity(path, allow_root=True)
    row.update(options="rw", uuid=None)
    with pytest.raises(settings.SettingsError, match="native_backup_root_mount_mismatch"):
        settings.mount_identity(path, allow_root=True)


def test_fresh_opt_in_and_revision_conflict(coordinator):
    state, timer = coordinator
    initial = settings.handle({"action": "get"})
    assert initial == {"ok": True, "enabled": False, "path": None, "revision": "0",
                       "storage_status": "unavailable", "time": "03:00", "copies": 7}
    assert not state and not timer
    enabled = save(initial["revision"], True)
    assert enabled["enabled"] and enabled["storage_status"] == "ready"
    assert enabled["revision"] != initial["revision"]
    assert save(initial["revision"], False) == {"ok": False, "error": "backup_settings_revision_conflict"}
    assert state["enabled"] is True and timer == [True]


def test_fresh_first_write_accepts_revision_read_before_bootstrap(coordinator):
    state, timer = coordinator
    revision = settings.handle({"action": "get"})["revision"]
    assert not state and not timer
    assert settings.bootstrap()
    assert state["revision"] == revision == "0"
    assert save(revision, True)["enabled"] is True


def test_disabling_retains_previous_path_when_volume_is_missing(coordinator, monkeypatch):
    state, timer = coordinator
    enabled = save("0", True)

    def missing(*args, **kwargs):
        raise settings.SettingsError("native_backup_root_invalid")

    monkeypatch.setattr(settings, "storage_identity", missing)
    assert settings.handle({"action": "get"})["storage_status"] == "unavailable"
    disabled = save(enabled["revision"], False, None)
    assert disabled["enabled"] is False and disabled["path"] == PATH
    assert disabled["storage_status"] == "unavailable"
    assert state["identity"] == IDENTITY and timer == [True, False]


def test_failed_scheduler_leaves_effective_policy(coordinator, monkeypatch):
    state, timer = coordinator
    enabled = save("0", True)

    def apply(enabled):
        timer.append(enabled)
        if not enabled:
            raise OSError("private systemd error")

    monkeypatch.setattr(settings, "apply_schedule", apply)
    assert save(enabled["revision"], False) == {"ok": False, "error": "backup_settings_unavailable"}
    assert timer == [True, False, True]
    assert state["enabled"] and state["revision"] == enabled["revision"]


def test_failed_durable_write_restores_old_policy_and_schedule(coordinator, monkeypatch):
    state, timer = coordinator
    enabled = save("0", True)

    def fail_after_replace(updated):
        state.update(updated)
        if not updated["enabled"]:
            raise OSError("directory sync failed")

    monkeypatch.setattr(settings, "save_policy", fail_after_replace)
    assert save(enabled["revision"], False) == {"ok": False, "error": "backup_settings_unavailable"}
    assert state["enabled"] and state["revision"] == enabled["revision"]
    assert timer == [True, False, True]


def test_legacy_copy_adopted_only_on_explicit_enabled_separate_root(coordinator, monkeypatch):
    state, timer = coordinator
    monkeypatch.setattr(install, "backup_schedule", lambda **kwargs: "enabled")
    monkeypatch.setattr(settings.clickhouse, "site_configuration", lambda: {"backup_root": PATH})
    assert not settings.handle({"action": "get"})["enabled"]
    assert not state and not timer
    assert settings.bootstrap()
    result = settings.handle({"action": "get"})
    assert result["path"] == PATH and result["enabled"]
    assert result["revision"] != "0"
    assert state["identity"] == IDENTITY
    assert not timer


def test_legacy_local_timer_is_disabled_without_an_eligible_volume(coordinator, monkeypatch):
    state, timer = coordinator
    monkeypatch.setattr(install, "backup_schedule", lambda: "enabled")
    assert settings.handle({"action": "get"})["storage_status"] == "unavailable"
    assert not state and not timer
    assert settings.bootstrap()
    assert not state["enabled"] and timer == [False]


def test_legacy_path_outside_current_selection_contract_is_not_persisted(coordinator, monkeypatch):
    state, timer = coordinator
    monkeypatch.setattr(install, "backup_schedule", lambda: "enabled")
    monkeypatch.setattr(settings.clickhouse, "site_configuration", lambda: {"backup_root": "/tmp/old-backups"})
    assert settings.bootstrap()
    assert state["path"] == DEFAULT_PATH and state["identity"] == DEFAULT_IDENTITY
    assert not state["enabled"] and timer == [False]
    assert settings.handle({"action": "get"})["storage_status"] == "ready"


def test_selection_rejects_a_separate_partition_of_the_database_disk(monkeypatch, tmp_path):
    selected = tmp_path / "volume"
    selected.mkdir()
    data = tmp_path / "database"
    data.mkdir()
    monkeypatch.setattr(settings, "canonical_path", lambda value: selected)
    monkeypatch.setattr(settings.native_host, "MOUNT", str(data))
    monkeypatch.setattr(settings.native_host, "Host", lambda: SimpleNamespace(backup_trusted=lambda path: None))
    monkeypatch.setattr(backup, "same_disk", lambda source, database: (source, database) == (selected, data))
    with pytest.raises(RuntimeError, match="native_backup_root_same_device"):
        settings.storage_identity(PATH)


def test_changed_mount_is_unavailable_without_selecting_or_creating_new_storage(coordinator, monkeypatch):
    state, timer = coordinator
    enabled = save("0", True)
    monkeypatch.setattr(settings, "storage_identity", lambda *args, **kwargs: dict(IDENTITY, uuid="new-volume"))
    assert settings.handle({"action": "get"})["storage_status"] == "unavailable"
    assert save(enabled["revision"], True) == {"ok": False, "error": "native_backup_root_mount_mismatch"}
    assert state["identity"] == IDENTITY and timer == [True]
    with pytest.raises(settings.SettingsError, match="native_backup_root_mount_mismatch"):
        with settings.selected_storage(state, create=True):
            pytest.fail("capture on replacement mount")


def test_enable_with_insufficient_space_never_changes_schedule(coordinator, monkeypatch):
    state, timer = coordinator
    revision = save("0", False, DEFAULT_PATH)["revision"]
    timer.clear()
    assert settings.bootstrap()

    def full(path, *, capacity, allow_local):
        assert path == PATH and capacity
        assert not allow_local
        raise settings.native_host.HostError("native_backup_root_insufficient_space")

    monkeypatch.setattr(settings, "storage_identity", full)
    assert save(revision, True) == {"ok": False, "error": "native_backup_root_insufficient_space"}
    assert not state["enabled"] and not timer


@pytest.mark.parametrize("frame", [
    b'{"action":"get","path":null}\n',
    b'{"action":"run","path":"/mnt/other"}\n',
    b'{"action":"run","unit":"other.service"}\n',
    b'{"action":"list","path":"/mnt/other"}\n',
    b'{"action":"list","action":"list"}\n',
    b'{"action":["run"]}\n',
    b'{"action":"get","action":"set"}\n',
    b'{"action":"get"}',
    b' ' * settings.MAX_FRAME + b'\n',
    b'\xff\n',
])
def test_protocol_rejects_invalid_frame(frame):
    with pytest.raises(settings.SettingsError, match="backup_settings_invalid"):
        settings.read_request(BytesIO(frame))


@pytest.mark.parametrize("action", ["run", "list"])
def test_backup_protocol_only_accepts_the_action(action):
    frame = json.dumps({"action": action}).encode() + b"\n"
    assert settings.read_request(BytesIO(frame)) == {"action": action}


@pytest.fixture
def archive_control(monkeypatch, tmp_path):
    volume = tmp_path / "volume"
    volume.mkdir()
    root = volume / settings.ARCHIVES
    root.mkdir()
    state = dict(settings.initial_policy(), path=PATH, identity=IDENTITY, revision="r1")
    monkeypatch.setattr(settings, "read_policy", state.copy)
    monkeypatch.setattr(settings, "storage_identity", lambda value, **kwargs: IDENTITY)
    monkeypatch.setattr(settings, "operation", nullcontext)
    monkeypatch.setattr(settings.native_runtime, "no_transaction", lambda: None)
    monkeypatch.setattr(settings, "local_capture_started", lambda: None)
    monkeypatch.setattr(settings, "MANUAL_RUN", tmp_path / "manual-run.json")
    monkeypatch.setattr(settings, "selected_storage", lambda value, **kwargs: nullcontext((root, lambda: None)))
    monkeypatch.setattr(settings.native_host.Host, "backup_trusted", lambda *args: None)
    unit = {"LoadState": "loaded", "ActiveState": "inactive", "Job": "0", "Result": "success"}
    calls = []

    def systemctl(command, **kwargs):
        assert command[0] == "/usr/bin/systemctl"
        assert command[-1] == "sli-backup.service"
        assert not kwargs.get("shell")
        calls.append(command[1:-1])
        if command[1] == "show":
            return SimpleNamespace(stdout="\n".join(f"{key}={value}" for key, value in unit.items()))
        assert command[1:-1] == ["start", "--no-block", "--job-mode=fail"]
        assert json.loads(settings.MANUAL_RUN.read_text())["revision"] == state["revision"]
        unit["Job"] = "123"
        return SimpleNamespace(stdout="")

    monkeypatch.setattr(settings.subprocess, "run", systemctl)
    return root, state, unit, calls


@pytest.mark.parametrize("path", [PATH, DEFAULT_PATH])
def test_run_uses_the_timer_unit_without_enabling_the_schedule(archive_control, path):
    _, state, _, calls = archive_control
    state["path"] = path
    assert not state["enabled"]
    response = settings.handle({"action": "run"})
    assert response["ok"]
    assert response["run"]["status"] == "running"
    assert response["run"]["started_at_utc"].endswith("+00:00")
    assert settings.handle({"action": "list"})["run"] == response["run"] | {
        "started_at_utc": settings.utc_time(response["run"]["started_at_utc"]),
    }
    assert settings.handle({"action": "run"}) == {"ok": False, "error": "native_backup_running"}
    assert sum(call[0] == "start" for call in calls) == 1


def test_list_reports_a_queued_job_cancelled_before_the_unit_runs(archive_control):
    _, _, unit, _ = archive_control
    assert settings.handle({"action": "run"})["ok"]
    unit["Job"] = "0"
    assert settings.handle({"action": "list"})["run"] == {"status": "failed", "reason_code": "native_backup_failed"}


@pytest.mark.parametrize("condition,reason", [
    ("running", "native_backup_running"),
    ("cli", "native_backup_running"),
    ("upgrade", "native_transaction_pending"),
    ("unconfigured", "native_backup_storage_unconfigured"),
    ("unavailable", "native_backup_root_mount_mismatch"),
])
def test_run_refuses_before_starting(archive_control, monkeypatch, condition, reason):
    _, state, unit, calls = archive_control
    if condition == "running":
        unit["ActiveState"] = "active"
    elif condition == "cli":
        monkeypatch.setattr(settings, "local_capture_started", lambda: "2026-12-04T10:12:00+00:00")
    elif condition == "upgrade":
        def pending():
            raise settings.native_runtime.RuntimeErrorCode(reason)

        monkeypatch.setattr(settings.native_runtime, "no_transaction", pending)
    elif condition == "unconfigured":
        state.update(path=None, identity=None)
    else:
        state["identity"] = dict(IDENTITY, uuid="other-volume")
    assert settings.handle({"action": "run"}) == {"ok": False, "error": reason}
    assert not any(call[0] == "start" for call in calls)
    assert not settings.MANUAL_RUN.exists()


@pytest.mark.parametrize("exit_code", [0, 1])
def test_postgres_archive_must_be_listable_without_exposing_its_contents(tmp_path, monkeypatch, exit_code):
    def listing(args, **kwargs):
        assert args == ["pg_restore", "--list", "--format=directory", str(tmp_path / "postgres")]
        assert kwargs["stdout"] == kwargs["stderr"] == backup.subprocess.DEVNULL
        return SimpleNamespace(returncode=exit_code)

    monkeypatch.setattr(backup.subprocess, "run", listing)
    if exit_code:
        with pytest.raises(RuntimeError, match="native_backup_data_mismatch"):
            backup.check_archive_listing(tmp_path)
    else:
        backup.check_archive_listing(tmp_path)


def test_list_uses_only_completed_metadata_and_binds_the_restore_drill(archive_control):
    root, _, _, _ = archive_control
    older = "20261203T101200.000000Z"
    newer = "20261204T101200.000000Z"
    failed = "20261204T111200.000000Z"
    for stamp, day, size in ((older, 3, 1234), (newer, 4, 4567)):
        copy = root / stamp
        copy.mkdir()
        settings.backup.write_json(copy / "manifest.json", {
            "schema_version": 1, "status": "backup_created", "backup_id": stamp,
            "created_at_utc": f"2026-12-0{day}T10:12:01Z", "size_bytes": size,
            "data_path": "/private/archive", "archive_checked_at_utc": f"2026-12-0{day}T10:12:02Z",
        })
    (root / ".20261204T121200.000000Z.partial").mkdir()
    settings.backup.write_json(root / "restore-verified.json", {
        "schema_version": 1, "status": "restore_verified", "backup_id": older,
        "manifest_sha256": hashlib.sha256((root / older / "manifest.json").read_bytes()).hexdigest(),
        "completed_at_utc": "2026-12-04T10:30:00Z",
    })
    settings.backup.write_json(root / "last-result.json", {
        "schema_version": 1, "status": "failed", "terminal": True, "backup_id": failed,
        "finished_at_utc": "2026-12-04T11:12:01Z", "reason_code": "insufficient_backup_disk_space",
        "stderr": "/private/archive",
    })
    response = settings.handle({"action": "list"})
    assert response == {
        "ok": True, "run": {"status": "failed", "backup_id": failed,
                            "reason_code": "native_backup_root_insufficient_space"},
        "items": [
            {"backup_id": failed, "finished_at_utc": "2026-12-04T11:12:01.000000+00:00",
             "size_bytes": None, "status": "failed", "verified_at_utc": None,
             "reason_code": "native_backup_root_insufficient_space"},
            {"backup_id": newer, "finished_at_utc": "2026-12-04T10:12:01.000000+00:00",
             "size_bytes": 4567, "status": "created", "verified_at_utc": "2026-12-04T10:12:02.000000+00:00"},
            {"backup_id": older, "finished_at_utc": "2026-12-03T10:12:01.000000+00:00",
             "size_bytes": 1234, "status": "created", "verified_at_utc": "2026-12-04T10:30:00.000000+00:00"},
        ],
    }


def test_failed_receipt_survives_a_later_result_without_exporting_error_text(archive_control):
    root, _, _, _ = archive_control
    failed = "20261203T101200.000000Z"
    settings.record_capture_failure(root, failed, OSError("/private/location"), regular=True)
    (root / "last-result.json").unlink()
    response = settings.handle({"action": "list"})
    assert response["items"][0]["backup_id"] == failed
    assert response["run"] == {"status": "failed", "backup_id": failed, "reason_code": "native_backup_failed"}
    assert "/private/location" not in json.dumps(response)


@pytest.mark.parametrize("damage", ["failed integrity check", "changed manifest", "missing manifest"])
def test_damaged_archive_clears_the_restore_date_in_list_and_summary(archive_control, monkeypatch, tmp_path, damage):
    root, _, _, _ = archive_control
    stamp = "20261210T101200.000000Z"
    copy = root / stamp
    copy.mkdir()
    manifest = copy / "manifest.json"
    document = {"schema_version": 1, "status": "backup_created", "backup_id": stamp,
                "size_bytes": 4096, "created_at_utc": "2026-12-10T10:13:00Z"}
    settings.backup.write_json(manifest, document)
    settings.backup.write_json(root / "restore-verified.json", {
        "schema_version": 1, "status": "restore_verified", "backup_id": stamp,
        "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
        "completed_at_utc": "2026-12-10T11:00:00Z",
    })
    monkeypatch.setattr(backup, "DATA", tmp_path)
    monkeypatch.setattr(backup, "same_disk", lambda *args: False)
    monkeypatch.setattr(backup, "ensure_directory", lambda path, mode: path.mkdir(mode, exist_ok=True))
    backup.publish_summary(root)
    summary = tmp_path / "backup-status/summary.json"
    assert json.loads(summary.read_bytes())["last_verified_at_utc"] == "2026-12-10T11:00:00.000000+00:00"
    assert settings.handle({"action": "list"})["items"][0]["verified_at_utc"] is not None

    if damage == "failed integrity check":
        backup.record_integrity(copy, "failed")
    elif damage == "missing manifest":
        manifest.unlink()
    else:
        settings.backup.write_json(manifest, document | {"size_bytes": 8192})
    response = settings.handle({"action": "list"})
    assert response["run"] == {"status": "idle"}
    finished = "10:12" if damage == "missing manifest" else "10:13"
    assert response["items"][0] == {
        "backup_id": stamp, "finished_at_utc": f"2026-12-10T{finished}:00.000000+00:00",
        "size_bytes": None, "status": "failed", "verified_at_utc": None,
        "reason_code": "native_backup_hash_mismatch",
    }
    backup.publish_summary(root)
    status = json.loads(summary.read_bytes())
    assert status["last_verified_at_utc"] is None
    assert status["last_backup_at_utc"] is None
    if damage == "failed integrity check":
        backup.record_integrity(copy, "passed")
        assert settings.handle({"action": "list"})["items"][0]["verified_at_utc"] is not None
        backup.publish_summary(root)
        assert json.loads(summary.read_bytes())["last_verified_at_utc"] is not None


@pytest.mark.parametrize("same_run", [False, True])
def test_systemd_failure_is_correlated_with_its_receipt(archive_control, monkeypatch, same_run):
    root, _, unit, _ = archive_control
    old = "20261210T101200.000000Z"
    monkeypatch.setattr(settings.backup, "utc_now", lambda: settings.datetime.fromisoformat("2026-12-10T10:13:00+00:00"))
    settings.record_capture_failure(root, old, OSError(settings.ENOSPC, "disk full"), regular=True)
    unit["Result"] = "timeout"
    timestamps = {
        "InactiveExitTimestampMonotonic": f"2026-12-{10 if same_run else 12}T10:12:00+00:00",
        "ExecMainExitTimestampMonotonic": f"2026-12-{10 if same_run else 12}T10:14:00+00:00",
    }
    monkeypatch.setattr(settings, "unit_time", lambda _, key: timestamps[key])

    response = settings.handle({"action": "list"})

    expected = ({"backup_id": old, "reason_code": "native_backup_root_insufficient_space"} if same_run
                else {"reason_code": "operation_deadline_exceeded"})
    assert response["run"] == {"status": "failed", **expected}
    assert response["items"][0]["reason_code"] == "native_backup_root_insufficient_space"


@pytest.mark.parametrize("uid", [1001, 1002])
def test_peer_uid_is_checked_before_reading(coordinator, monkeypatch, uid):
    monkeypatch.setattr(settings.socket, "SO_PEERCRED", 17, raising=False)
    wrote = []
    reads = []
    connection = SimpleNamespace(
        getsockopt=lambda *args: struct.pack("3i", 123, uid, 42),
        settimeout=lambda seconds: None,
        makefile=lambda mode: reads.append(mode) or BytesIO(b'{"action":"get"}\n'),
        sendall=wrote.append,
    )
    settings.serve_connection(connection, allowed_uid=1001)
    if uid == 1001:
        assert reads == ["rb"] and wrote[0].endswith(b"\n") and b'"storage_status":"unavailable"' in wrote[0]
    else:
        assert not reads and not wrote


def test_disabled_capture_never_walks_or_writes_the_checkpoint_root(monkeypatch):
    from deploy.linux import backup as engine

    monkeypatch.setattr(engine, "backup_lock", lambda root: nullcontext())
    monkeypatch.setattr(settings, "read_policy", settings.initial_policy)
    monkeypatch.setattr(settings, "manual_revision", lambda: None)
    monkeypatch.setattr(backup, "capture_locked", lambda *args, **kwargs: pytest.fail("capture called"))
    assert backup.capture(scheduled=True) is None


@pytest.mark.parametrize("path,scheduled,enabled,manual", [
    (PATH, True, True, None), (PATH, False, False, None), (PATH, True, False, "0"),
    (DEFAULT_PATH, True, False, "0"), (DEFAULT_PATH, True, True, None),
])
def test_regular_capture_uses_selected_root_and_canonical_lock(monkeypatch, path, scheduled, enabled, manual):
    from deploy.linux import backup as engine

    seen = []
    root = Path(DEFAULT_PATH) if path == DEFAULT_PATH else Path(path) / settings.ARCHIVES
    check = object()
    monkeypatch.setattr(engine, "backup_lock", lambda path: seen.append(path) or nullcontext())
    monkeypatch.setattr(settings, "read_policy",
                        lambda: dict(settings.initial_policy(), enabled=enabled, path=path, identity=IDENTITY))
    monkeypatch.setattr(settings.native_host, "administrative_lock",
                        lambda **kw: seen.append(("host-lock", kw)) or nullcontext())
    monkeypatch.setattr(settings.native_runtime, "no_transaction", lambda: None)
    monkeypatch.setattr(settings, "manual_revision", lambda: manual)
    monkeypatch.setattr(settings, "capture_activity", nullcontext)
    monkeypatch.setattr(settings, "selected_storage", lambda state, **kwargs: nullcontext((root, check)))
    monkeypatch.setattr(backup, "capture_locked",
                        lambda path, *, storage_check, copies, local_copy, wait_host:
                        seen.append((path, storage_check, local_copy, wait_host)))
    backup.capture(scheduled=scheduled)
    # The nightly run waits out a short health check; a button press reports busy at once.
    assert seen == [backup.ROOT, ("host-lock", {"wait": True} if scheduled else {}),
                    (root, check, path == DEFAULT_PATH and not enabled, scheduled)]


def test_authoritative_disabled_policy_is_never_started_by_old_transaction(monkeypatch):
    monkeypatch.setattr(settings, "read_policy", settings.initial_policy)
    monkeypatch.setattr(install, "command", lambda *args: pytest.fail("disabled timer restarted"))
    install.start_backup_schedule("enabled")
    install.start_backup_schedule(None)


def test_unknown_physical_device_identity_is_refused_without_systemd_changes(coordinator, monkeypatch, tmp_path):
    state, timer = coordinator
    selected = tmp_path / "volume"
    selected.mkdir()
    monkeypatch.setattr(settings, "canonical_path", lambda value: selected)
    monkeypatch.setattr(settings, "storage_identity", STORAGE_IDENTITY)
    monkeypatch.setattr(settings.native_host, "Host", lambda: SimpleNamespace(backup_trusted=lambda path: None))
    monkeypatch.setattr(backup, "same_disk", lambda root, database: None)
    assert save("0", True) == {"ok": False, "error": "native_backup_root_mount_mismatch"}
    assert not state["enabled"] and not timer

@pytest.mark.parametrize(("action", "code", "message"), [
    ("capture", 1, "native_backup_storage_unconfigured"),
    ("scheduled-capture", 0, "native_backup_schedule_disabled"),
])
def test_unconfigured_cli_reports_missing_target_or_disabled_schedule(monkeypatch, capsys, action, code, message):
    from deploy.linux import backup as engine

    monkeypatch.setattr(engine, "backup_lock", lambda path: nullcontext())
    monkeypatch.setattr(settings, "read_policy", settings.initial_policy)
    monkeypatch.setattr(settings.native_host, "administrative_lock", lambda **kw: nullcontext())
    monkeypatch.setattr(settings.native_runtime, "no_transaction", lambda: None)
    monkeypatch.setattr(backup.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(backup.os, "umask", lambda mode: None)
    monkeypatch.setattr(backup.signal, "signal", lambda *args: None)
    assert backup.main([action]) == code
    result = capsys.readouterr()
    assert message in result.out + result.err
    assert "native_backup_complete" not in result.out


@pytest.mark.parametrize("action", ["capture", "scheduled-capture", "drill", "settings", "restore"])
def test_host_launcher_dispatches_regular_actions_in_private_namespace(monkeypatch, tmp_path, action):
    release = tmp_path / "accepted"
    python = str(release / "python")
    helper = tmp_path / "native_runtime.py"
    helper.write_text("from pathlib import Path\n"
                      f"def release(): return Path({str(release)!r}), {{'python': {python!r}}}, 'sha'\n"
                      "def trusted(path): pass\n")
    (tmp_path / "installed.json").touch()
    monkeypatch.setattr(backup, "RUNTIME_HELPER", helper)
    monkeypatch.setattr(backup, "STATE", tmp_path)
    original = Path.lstat
    monkeypatch.setattr(Path, "lstat", lambda path: SimpleNamespace(st_uid=0, st_mode=0o100755)
                        if path in (helper, *helper.parents) else original(path))
    calls = []
    monkeypatch.setattr(backup.os, "chdir", lambda path: calls.append(("cwd", path)))
    monkeypatch.setattr(backup.os, "execve", lambda *args: calls.append(("exec", args)))
    arguments = (str(release),) if action == "restore" else ()
    backup.launch(action, arguments)
    executable, argv, _ = calls[-1][1]
    payload = [python, "-B", "-m", "deploy.linux.native_backup", action, *arguments]
    if action in ("capture", "scheduled-capture", "drill"):
        assert executable == "/usr/bin/unshare"
        assert argv == [executable, "--mount", "--propagation", "private", "--", *payload]
    else:
        assert executable == python
        assert argv == payload


@pytest.fixture
def sysfs_block_devices(monkeypatch, tmp_path):
    devices = tmp_path / "sys/devices"
    virtual = devices / "virtual"
    pci = devices / "pci0000_00"
    nvme = pci / "0000_00_02.0/nvme/nvme0/nvme0n1"
    virtio = pci / "0000_00_03.0/virtio0/block/vda"
    mapper = virtual / "block/dm-0"
    sysfs = {
        "259:0": nvme,
        "252:0": virtio,
        "7:0": virtual / "block/loop0",
        "254:0": virtual / "block/zram0",
        "253:0": mapper,
    }
    for entry in sysfs.values():
        (entry / "slaves").mkdir(parents=True)
    # Represent the kernel's sysfs links without filesystem symlink privileges.
    targets = {Path(f"/sys/dev/block/{dev}"): path for dev, path in sysfs.items()}
    slave = mapper / "slaves/vda"
    slave.touch()
    targets[slave] = virtio
    resolve = Path.resolve
    monkeypatch.setattr(Path, "resolve", lambda path, **kwargs: targets[path] if path in targets else resolve(path, **kwargs))
    monkeypatch.setattr(backup, "VIRTUAL_DEVICES", virtual, raising=False)
    monkeypatch.setattr(backup.sys, "platform", "linux")
    monkeypatch.setattr(backup.os, "major", lambda device: device, raising=False)
    monkeypatch.setattr(backup.os, "minor", lambda device: 0, raising=False)

    def mounted_on(device):
        return SimpleNamespace(stat=lambda: SimpleNamespace(st_dev=device))

    return {major: mounted_on(major) for major in (259, 252, 7, 254, 253)}


def test_nvme_and_virtio_devices_are_distinct_and_mapper_follows_its_slave(sysfs_block_devices):
    nvme, virtio, mapper = (sysfs_block_devices[device] for device in (259, 252, 253))
    assert backup.same_disk(nvme, virtio) is False
    assert backup.same_disk(mapper, nvme) is False
    assert backup.same_disk(mapper, virtio) is True
    backup.require_separate_disk(nvme, [virtio])


@pytest.mark.parametrize("virtual_device", [7, 254], ids=["loop", "zram"])
def test_virtual_leaf_without_backing_topology_cannot_prove_separation(sysfs_block_devices, virtual_device):
    selected = sysfs_block_devices[virtual_device]
    postgres = sysfs_block_devices[259]
    assert backup.same_disk(selected, postgres) is None
    with pytest.raises(RuntimeError, match="native_backup_root_mount_mismatch"):
        backup.require_separate_disk(selected, [postgres])
