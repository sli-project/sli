"""Root coordinator for native recovery sets."""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import socket
import stat
import struct
import subprocess
import tempfile
from contextlib import contextmanager, suppress
from datetime import datetime, timedelta, timezone
from errno import ENOSPC
from pathlib import Path
from time import monotonic

from deploy.linux import backup, backup_policy, native_backup, native_host, native_install, native_runtime, native_upgrade
from deploy.linux import native_clickhouse_endpoint as clickhouse

POLICY = Path("/etc/sli/backup-settings.json")
STATUS = Path("/var/lib/sli/backup-status/settings.json")
SOCKET = Path("/run/sli/backup-settings/control.sock")
ARCHIVES = "sli-regular-backups"
DEFAULT_PATH = (native_backup.ROOT.parent / ARCHIVES).as_posix()
BACKUP_UNIT = "sli-backup.service"
MANUAL_RUN = SOCKET.with_name("manual-run.json")
LIST_LIMIT = 20
METADATA_LIMIT = 16 * 1024 * 1024
MAX_FRAME = 8192
REVISION = re.compile(r"[A-Za-z0-9._-]{1,128}")
SCHEDULE_TIME = re.compile(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]")
TIMER_OVERRIDE = Path("/etc/systemd/system/sli-backup.timer.d/50-sli-settings.conf")
DEFAULT_TIME = "03:00"
DEFAULT_COPIES = 7
SCHEDULE_FIELDS = {"time", "copies"}
IDENTITY_KEYS = {"uuid", "target", "fsroot"}
ERRORS = {
    "backup_settings_revision_conflict",
    "backup_settings_unavailable",
    "backup_settings_invalid",
    "native_backup_root_invalid",
    "native_backup_root_untrusted",
    "native_backup_root_same_device",
    "native_backup_root_insufficient_space",
    "native_backup_root_mount_mismatch",
    "native_backup_storage_unconfigured",
    "native_backup_running",
    "native_transaction_pending",
    "native_host_busy",
    "native_backup_start_failed",
}
FAILURE_REASONS = {
    "native_backup_failed",
    "native_backup_hash_mismatch",
    "native_backup_data_mismatch",
    "native_backup_root_insufficient_space",
    "native_backup_root_invalid",
    "native_backup_root_untrusted",
    "native_backup_root_mount_mismatch",
    "native_backup_root_same_device",
    "native_backup_storage_unconfigured",
    "native_transaction_pending",
    "native_host_busy",
    "insufficient_data_disk_space",
    "operation_stalled",
    "operation_deadline_exceeded",
}


class SettingsError(RuntimeError):
    pass


def require(condition, code="backup_settings_invalid"):
    if not condition:
        raise SettingsError(code)


def initial_policy():
    return {"schema_version": 1, "enabled": False, "path": None, "revision": "0", "identity": None,
            "time": DEFAULT_TIME, "copies": DEFAULT_COPIES}


def valid_schedule(time, copies):
    return isinstance(time, str) and SCHEDULE_TIME.fullmatch(time) and type(copies) is int and 1 <= copies <= 365


def canonical_path(value):
    if value == DEFAULT_PATH:
        return Path(DEFAULT_PATH)
    try:
        require(isinstance(value, str) and len(value.encode("utf-8")) <= 4096, "native_backup_root_invalid")
        clickhouse.backup_root_path(value)
    except (ValueError, UnicodeError):
        raise SettingsError("native_backup_root_invalid") from None
    path = Path(value)
    require(path.parts[1] not in {"home", "root", "run", "tmp", "proc", "sys", "dev"}
            and not path.is_relative_to("/var/tmp"), "native_backup_root_invalid")
    return path


def read_policy():
    if not POLICY.is_symlink() and not POLICY.exists():
        return None
    try:
        trusted = native_install.trusted_path(POLICY)
        require(not trusted.stat().st_mode & 0o077, "backup_settings_unavailable")
        with trusted.open("rb") as stream:
            data = stream.read(MAX_FRAME + 1)
        require(len(data) <= MAX_FRAME, "backup_settings_unavailable")
        state = json.loads(data, object_pairs_hook=unique_object)
        require(isinstance(state, dict) and set(state) in (set(initial_policy()), set(initial_policy()) - SCHEDULE_FIELDS)
                and type(state["schema_version"]) is int
                and state["schema_version"] == 1 and type(state["enabled"]) is bool
                and REVISION.fullmatch(state["revision"]), "backup_settings_unavailable")
        if state["path"] is not None:
            canonical_path(state["path"])
        identity = state["identity"]
        require(identity is None or (isinstance(identity, dict) and set(identity) == IDENTITY_KEYS
                                     and all(isinstance(v, str) and v for v in identity.values())),
                "backup_settings_unavailable")
        require((not state["enabled"] or identity is not None) and
                (identity is None or state["path"] is not None), "backup_settings_unavailable")
        state = initial_policy() | state
        require(valid_schedule(state["time"], state["copies"]), "backup_settings_unavailable")
        return state
    except (OSError, ValueError, TypeError, RuntimeError):
        raise SettingsError("backup_settings_unavailable") from None


def save_policy(state):
    native_install.atomic(POLICY, state)
    publish_storage_path(state)


def publish_storage_path(state):
    # The policy itself remains private. The status readers need only its destination.
    native_runtime.ensure_directory(STATUS.parent, 0o755)
    backup.write_json(STATUS, {"path": state["path"], "mount_point": (state["identity"] or {}).get("target")})
    STATUS.chmod(0o644)


def timer_command(*arguments):
    subprocess.run(["/usr/bin/systemctl", *arguments, native_install.BACKUP_TIMER], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
                   env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})


def apply_schedule(enabled):
    if not enabled:
        state = native_install.backup_schedule()
        if state in {"masked", "masked-runtime"}:
            timer_command("stop")
            return
        if state == "not-found":
            return
    timer_command("enable" if enabled else "disable", "--now")


def write_schedule(time):
    path = TIMER_OVERRIDE
    contents = f"[Timer]\nOnCalendar=\nOnCalendar=*-*-* {time}:00\nRandomizedDelaySec=0\nAccuracySec=1s\n"
    native_runtime.ensure_directory(path.parent)
    require(not path.is_symlink(), "backup_settings_unavailable")
    if path.exists() and native_install.trusted_path(path).read_text() == contents:
        return False
    descriptor, temporary = tempfile.mkstemp(prefix=".50-sli-settings.conf.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w") as stream:
            stream.write(contents)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)
    native_backup.command(["/usr/bin/systemctl", "daemon-reload"])
    return True


def apply_policy_schedule(state):
    changed = write_schedule(state["time"])
    apply_schedule(state["enabled"])
    if changed and state["enabled"]:
        timer_command("restart")


def mount_identity(path, *, allow_root=False):
    try:
        result = subprocess.run(["/usr/bin/findmnt", "--json", "--target", str(path),
                                 "--output", "UUID,TARGET,FSROOT,OPTIONS"],
                                check=True, capture_output=True, timeout=3,
                                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        row, = json.loads(result.stdout)["filesystems"]
        identity = {key: row[key] for key in IDENTITY_KEYS}
        require(all(isinstance(value, str) and value for value in identity.values())
                and (allow_root or identity["target"] != "/") and path.is_relative_to(identity["target"])
                and "rw" in row["options"].split(","), "native_backup_root_mount_mismatch")
        return identity
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        raise SettingsError("native_backup_root_mount_mismatch") from None


def archive_root(path):
    return path if path == Path(DEFAULT_PATH) else path / ARCHIVES


def allows_local_copy(state):
    return state.get("path") == DEFAULT_PATH and (not state["enabled"] or local_install())


def local_install():
    # Same admission policy as native_backup.capture_volume_admission.
    return bool(clickhouse.database_directory()) and "backup_root" not in clickhouse.site_configuration()


def storage_identity(value, *, capacity=False, allow_local=False, create=False):
    path = canonical_path(value)
    machine = native_host.Host()
    archives = archive_root(path)
    local = allow_local and value == DEFAULT_PATH
    try:
        site_root = clickhouse.site_configuration().get("backup_root")
        if value == DEFAULT_PATH:
            if site_root:
                require(machine.backup_mounted(Path(site_root), path.parent), "native_backup_root_mount_mismatch")
            if create:
                machine.backup_trusted(path.parent)
                native_runtime.ensure_directory(path, 0o700)
        machine.backup_trusted(path)
        require(path.is_dir(), "native_backup_root_invalid")
        if not local:
            pgdata = Path(native_host.POSTGRES_DATA_DIRECTORY)
            database_paths = [Path(native_host.MOUNT)]
            database_paths.extend(item for item in (pgdata, pgdata / "pg_wal") if item.exists() or item.is_symlink())
            tablespaces = pgdata / "pg_tblspc"
            if tablespaces.is_dir():
                database_paths.extend(tablespaces.iterdir())
            native_backup.require_separate_disk(path, database_paths)
        # A bind mount can use a different name for the canonical recovery tree.
        if site_root:
            require(not path.is_relative_to(Path(site_root) / native_backup.ROOT.name),
                    "native_backup_root_invalid")
        require(not any(item.exists() and item.samefile(native_backup.ROOT)
                        for item in (path, *path.parents) if native_backup.ROOT.is_dir()),
                "native_backup_root_invalid")
        identity = mount_identity(path, allow_root=local or value == DEFAULT_PATH)
        if archives.is_symlink() or archives.exists():
            machine.backup_trusted(archives)
            require(archives.is_dir() and not archives.stat().st_mode & 0o077,
                    "native_backup_root_untrusted")
            if archives != path:
                require(mount_identity(archives) == identity and archives.stat().st_dev == path.stat().st_dev,
                        "native_backup_root_mount_mismatch")
        if capacity:
            machine.require_backup_capacity(path, archives)
        return identity
    except OSError:
        raise SettingsError("native_backup_root_invalid") from None


def needs_default(state):
    return state["identity"] is None and state["path"] in (None, DEFAULT_PATH)


def load_or_migrate():
    """Caller holds the backup/upgrade lock while initializing the policy."""
    current = read_policy()
    state = current.copy() if current is not None else initial_policy()
    if current is None and native_install.backup_schedule() in native_install.ENABLED_BACKUP_SCHEDULES:
        path = clickhouse.site_configuration().get("backup_root")
        if path is not None:
            try:
                canonical_path(path)
                state["path"] = path
                state.update(enabled=True, identity=storage_identity(path, capacity=True))
            except RuntimeError:
                pass  # A compatible old destination may be selected after repair.
        if not state["enabled"]:
            apply_schedule(False)
        if state["path"] is not None:
            state["revision"] = secrets.token_hex(16)
    if needs_default(state):
        state["path"] = DEFAULT_PATH
        with suppress(OSError, RuntimeError):
            state["identity"] = storage_identity(DEFAULT_PATH, allow_local=True, create=True)
    if state != current:
        save_policy(state)
    return state


@contextmanager
def operation():
    with native_upgrade.operation_lock(native_backup.ROOT), native_host.administrative_lock():
        native_runtime.no_transaction()
        receipt = native_runtime.document(native_install.STATE / "package-install.json")
        require(receipt.get("status") == "configured" and not receipt.get("first_start_pending"),
                "backup_settings_unavailable")
        yield


def bootstrap():
    try:
        # Wait out the upgrade fence before restoring the boot link.
        with operation():
            state = load_or_migrate()
            mode = native_install.backup_schedule()
            if mode in {"masked", "masked-runtime"}:
                return True
            # Every explicit save rotates the revision, including disabling the schedule.
            if (state["revision"] == "0" and not state["enabled"] and state["path"] == DEFAULT_PATH
                    and state["identity"] is not None and mode not in native_install.ENABLED_BACKUP_SCHEDULES):
                identity = storage_identity(DEFAULT_PATH, capacity=True, allow_local=local_install())
                require(identity == state["identity"], "native_backup_root_mount_mismatch")
                state = dict(state, enabled=True)
                save_policy(state)
            publish_storage_path(state)
            changed = write_schedule(state["time"])
            if state["enabled"]:
                if mode != "enabled":
                    apply_schedule(True)
                elif changed:
                    timer_command("restart")
                elif native_install.backup_schedule(active_only=True) == "inactive":
                    timer_command("start")
            return not needs_default(state)
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError):
        return False


def response(state):
    status = "unavailable"
    if state["path"] is not None and state["identity"] is not None:
        with suppress(RuntimeError):
            if storage_identity(state["path"], allow_local=allows_local_copy(state)) == state["identity"]:
                status = "ready"
    enabled = (state["enabled"]
               and native_install.backup_schedule(active_only=True) in native_install.ENABLED_BACKUP_SCHEDULES)
    return {"ok": True, "enabled": enabled, "path": state["path"],
            "revision": state["revision"], "storage_status": status,
            "time": state["time"], "copies": state["copies"]}


def update(state, request):
    require(request["revision"] == state["revision"], "backup_settings_revision_conflict")
    enabled, path = request["enabled"], request["path"]
    if not enabled and path is None:
        path = state["path"]
    identity = state["identity"]
    if enabled or path != state["path"]:
        identity = storage_identity(path, capacity=enabled, allow_local=path == DEFAULT_PATH and (not enabled or local_install()))
        if path == state["path"] and state["identity"] is not None:
            require(identity == state["identity"], "native_backup_root_mount_mismatch")
    updated = dict(state, enabled=enabled, path=path, identity=identity, revision=secrets.token_hex(16),
                   time=request.get("time", state["time"]), copies=request.get("copies", state["copies"]))
    try:
        apply_policy_schedule(updated)
        result = response(updated)
        save_policy(updated)
    except (OSError, RuntimeError, subprocess.SubprocessError):
        # Capture consults policy under this same lock; a changed link alone
        # cannot authorize a write. Restore the previous timer intent on error.
        with suppress(OSError, RuntimeError, subprocess.SubprocessError):
            if read_policy() == updated:
                save_policy(state)
            apply_policy_schedule(state)
        raise
    return result


def capture_command(*arguments):
    return subprocess.run(["/usr/bin/systemctl", *arguments, BACKUP_UNIT], check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5,
                          text=True, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}).stdout


def capture_unit_state():
    fields = "LoadState,ActiveState,Job,Result,InactiveExitTimestampMonotonic,ExecMainExitTimestampMonotonic"
    state = dict(line.split("=", 1) for line in capture_command("show", "--property=" + fields).splitlines()
                 if "=" in line)
    require(state.get("LoadState") == "loaded" and "ActiveState" in state, "native_backup_start_failed")
    return state


def unit_running(state):
    job, *_ = (state.get("Job", "0") or "0").split()
    return state["ActiveState"] in {"activating", "active", "reloading", "deactivating"} or job != "0"


def unit_time(state, key):
    value = int(state.get(key) or "0")
    if value > 0:
        return (backup.utc_now() - timedelta(seconds=max(0, monotonic() - value / 1_000_000))).isoformat()
    return None


@contextmanager
def capture_activity():
    import fcntl

    # Only a capture takes this lock. The canonical lock also covers upgrades
    # and drills, so it cannot tell the list whether a capture is in progress.
    path = native_backup.ROOT / ".regular-capture.lock"
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        os.utime(descriptor)
        yield
    finally:
        os.close(descriptor)


def local_capture_started():
    path = native_backup.ROOT / ".regular-capture.lock"
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    try:
        import fcntl

        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return datetime.fromtimestamp(os.fstat(descriptor).st_mtime, timezone.utc).isoformat()
        return None
    finally:
        os.close(descriptor)


def manual_revision():
    try:
        MANUAL_RUN.lstat()
        request = native_runtime.document(MANUAL_RUN)
    except FileNotFoundError:
        return None
    revision = request.get("revision")
    require(isinstance(revision, str) and REVISION.fullmatch(revision))
    MANUAL_RUN.unlink()
    return revision


def run_backup():
    native_runtime.no_transaction()
    require(not unit_running(capture_unit_state()) and local_capture_started() is None, "native_backup_running")
    with operation():
        state = read_policy() or initial_policy()
        require(state["path"] is not None, "native_backup_storage_unconfigured")
        require(state["identity"] is not None
                and storage_identity(state["path"], allow_local=allows_local_copy(state)) == state["identity"],
                "native_backup_root_mount_mismatch")
        require(not unit_running(capture_unit_state()), "native_backup_running")
        started = backup.utc_now().isoformat()
        backup.write_json(MANUAL_RUN, {"schema_version": 1, "revision": state["revision"],
                                       "started_at_utc": started})
        try:
            # The capture will claim the intent after this request releases
            # the canonical lock. Never wait for the job while holding it.
            capture_command("start", "--no-block", "--job-mode=fail")
        except (OSError, subprocess.SubprocessError):
            MANUAL_RUN.unlink(missing_ok=True)
            raise SettingsError("native_backup_start_failed") from None
    return {"ok": True, "run": {"status": "running", "started_at_utc": started}}


def utc_time(value):
    if not isinstance(value, str):
        return None
    with suppress(ValueError, OverflowError):
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.utcoffset() == timedelta(0):
            return parsed.isoformat(timespec="microseconds")
    return None


def read_archive_metadata(path):
    """Read a small root-owned metadata file and tolerate concurrent pruning."""
    try:
        native_host.Host().backup_trusted(path)
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > METADATA_LIMIT:
                return {}, None, b""
            data = stream.read(METADATA_LIMIT + 1)
            if len(data) > METADATA_LIMIT:
                return {}, None, b""
            document = json.loads(data)
        if isinstance(document, dict) and document.get("schema_version") == 1:
            return document, datetime.fromtimestamp(info.st_mtime, timezone.utc).isoformat(timespec="microseconds"), data
    except (OSError, ValueError, RuntimeError, RecursionError):
        pass
    return {}, None, b""


def failed_integrity(path):
    receipt, _, _ = read_archive_metadata(native_backup.integrity_receipt(path))
    return receipt.get("backup_id") == path.name and receipt.get("status") == "failed"


def restore_verification(verified, identifier, manifest_bytes):
    """Bind a successful restore receipt to the manifest it verified."""
    if verified.get("backup_id") != identifier or verified.get("status") != "restore_verified":
        return False, None
    expected = verified.get("manifest_sha256")
    if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
        return False, None  # An older receipt may not identify the manifest.
    if hashlib.sha256(manifest_bytes).hexdigest() != expected:
        return True, None
    return False, utc_time(verified.get("completed_at_utc"))


def failure_reason(code):
    if code in ("insufficient_backup_disk_space", "native_backup_root_insufficient_space"):
        return "native_backup_root_insufficient_space"
    return code if isinstance(code, str) and code in FAILURE_REASONS else "native_backup_failed"


def record_run(error):
    """Keep the outcome on the host even when the archive volume is unavailable."""
    path = STATUS.with_name("last-run.json")
    with suppress(OSError, RuntimeError):
        code = "insufficient_backup_disk_space" if getattr(error, "errno", None) == ENOSPC else str(error)
        backup.write_json(path, {"schema_version": 1, "finished_at_utc": backup.utc_now().isoformat(),
                                 "reason_code": failure_reason(code) if error else None})


def backup_problem(state, configured, unit, last, now):
    finished = utc_time(last.get("finished_at_utc"))
    completed = datetime.fromisoformat(finished) if finished else None
    if completed and last.get("reason_code"):
        return completed, failure_reason(last["reason_code"])
    if unit_running(unit):
        return None
    if unit.get("Result") not in (None, "", "success"):
        ended = unit_time(unit, "ExecMainExitTimestampMonotonic")
        if ended and (not completed or datetime.fromisoformat(ended) > completed):
            code = {"watchdog": "operation_stalled", "timeout": "operation_deadline_exceeded"}
            return datetime.fromisoformat(ended), code.get(unit["Result"], "native_backup_failed")
    if not state["enabled"] and state["revision"] != "0":
        return None
    # systemd OnCalendar uses host civil time. Convert each date separately across DST.
    local = now.astimezone().replace(tzinfo=None)
    hour, minute = map(int, state["time"].split(":"))
    due = local.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if local < due:
        due -= timedelta(days=1)
    due = due.astimezone(timezone.utc)
    if due >= configured and now >= due + timedelta(minutes=1) and (not completed or completed < due):
        return due, "backup_missed" if state["enabled"] else "native_backup_storage_unconfigured"
    return None


def publish_health():
    """Run from the independent health timer, including when the backup timer is absent."""
    path = STATUS.with_name("health.json")
    try:
        state = read_policy()
        if state is None:
            return
        configured = datetime.fromtimestamp(POLICY.stat().st_mtime, timezone.utc)
        last, _, _ = read_archive_metadata(STATUS.with_name("last-run.json"))
        try:
            unit = capture_unit_state()
        except (OSError, RuntimeError, subprocess.SubprocessError):
            # A missing service must not hide an overdue schedule.
            unit = {"ActiveState": "unknown"}
        problem = backup_problem(state, configured, unit, last, backup.utc_now())
        result = {"schema_version": 1, "status": "ok"}
        if problem:
            result.update(status="failed", at_utc=problem[0].isoformat(), reason_code=problem[1])
        previous, _, _ = read_archive_metadata(path)
        if previous != result:
            backup.write_json(path, result)
            path.chmod(0o644)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        # Never make server readiness depend on a backup status probe.
        return


def record_capture_failure(root, stamp, error, *, regular):
    reason = "native_backup_root_insufficient_space" if isinstance(error, OSError) and error.errno == ENOSPC else str(error)
    result = {"schema_version": 1, "status": "failed", "backup_id": stamp, "terminal": True,
              "finished_at_utc": backup.utc_now().isoformat(), "reason_code": failure_reason(reason)}
    backup.write_json(root / "last-result.json", result)
    if regular:
        # Keep bounded metadata for failed attempts without relabeling or
        # measuring partially written backup contents.
        backup.write_json(root / f".{stamp}.failed.json", result)
        old = sorted((path for path in root.glob(".*.failed.json") if backup.BACKUP_NAME.fullmatch(path.name[1:-12])),
                     reverse=True)
        for path in old[LIST_LIMIT:]:
            path.unlink(missing_ok=True)


def archive_list(root):
    verified, _, _ = read_archive_metadata(root / "restore-verified.json")
    last, modified, _ = read_archive_metadata(root / "last-result.json")
    entries, failures = {}, {}

    def add_failure(receipt, modified, name):
        identifier = receipt.get("backup_id")
        finished = utc_time(receipt.get("finished_at_utc")) or modified
        if (receipt.get("status") == "failed" and receipt.get("terminal") is True and identifier == name
                and isinstance(identifier, str) and backup.BACKUP_NAME.fullmatch(identifier) and finished):
            failures[identifier] = failure_reason(receipt.get("reason_code"))
            entries[identifier] = {"backup_id": identifier, "finished_at_utc": finished, "size_bytes": None,
                                   "status": "failed", "verified_at_utc": None, "reason_code": failures[identifier]}

    for path in root.iterdir():
        if path.name.startswith(".") and path.name.endswith(".failed.json"):
            receipt, changed, _ = read_archive_metadata(path)
            add_failure(receipt, changed, path.name[1:-12])
        elif backup.BACKUP_NAME.fullmatch(path.name) and not path.is_symlink() and path.is_dir():
            manifest, _, manifest_bytes = read_archive_metadata(path / "manifest.json")
            size = manifest.get("size_bytes")
            finished = utc_time(manifest.get("finished_at_utc") or manifest.get("created_at_utc"))
            mismatch, verified_at = restore_verification(verified, path.name, manifest_bytes)
            if mismatch or failed_integrity(path):
                with suppress(ValueError):
                    finished = finished or datetime.strptime(path.name, "%Y%m%dT%H%M%S.%fZ").replace(
                        tzinfo=timezone.utc).isoformat(timespec="microseconds")
                    entries.setdefault(path.name, {"backup_id": path.name, "finished_at_utc": finished,
                                                    "status": "failed", "size_bytes": None, "verified_at_utc": None,
                                                    "reason_code": "native_backup_hash_mismatch"})
            elif (manifest.get("status") == "backup_created" and manifest.get("backup_id") == path.name
                  and type(size) is int and 0 <= size <= 2**63 - 1 and finished):
                verified_at = verified_at or utc_time(manifest.get("archive_checked_at_utc"))
                entries.setdefault(path.name, {"backup_id": path.name, "finished_at_utc": finished, "size_bytes": size,
                                                "status": "created", "verified_at_utc": verified_at})
    add_failure(last, modified, last.get("backup_id"))
    newest = sorted(entries.values(), key=lambda item: (item["finished_at_utc"], item["backup_id"]), reverse=True)
    # Failed attempts must not displace all of the available restore points.
    counts = {"created": 0, "failed": 0}
    selected = []
    for item in newest:
        status = item["status"]
        if counts[status] < LIST_LIMIT:
            selected.append(item)
            counts[status] += 1
    latest_id = newest[0]["backup_id"] if newest else None
    return selected, (latest_id, failures[latest_id]) if latest_id in failures else (None, None)


def list_backups():
    unit = capture_unit_state()
    queued, _, _ = read_archive_metadata(MANUAL_RUN)
    queued_at = utc_time(queued.get("started_at_utc"))
    started = local_capture_started()
    if started is None and unit_running(unit):
        started = unit_time(unit, "InactiveExitTimestampMonotonic") if unit["ActiveState"] != "inactive" else None
        started = started or queued_at or backup.utc_now().isoformat()

    state = read_policy() or initial_policy()
    items, failed_id, error, storage_error = [], None, None, None
    if state["identity"] is not None:
        try:
            with selected_storage(state, allow_local=True) as (root, check):
                if root.exists():
                    items, (failed_id, error) = archive_list(root)
                check()
        except (OSError, RuntimeError) as unavailable:
            items, failed_id, error = [], None, None
            storage_error = unavailable
    if started:
        run = {"status": "running", "started_at_utc": started}
    else:
        # Some failures occur before the archive can be opened, including a
        # launcher failure. systemd reports those even without a set receipt.
        result = unit.get("Result")
        if result not in (None, "", "success"):
            began = utc_time(unit_time(unit, "InactiveExitTimestampMonotonic"))
            ended = utc_time(unit_time(unit, "ExecMainExitTimestampMonotonic"))
            latest = items[0]["finished_at_utc"] if items else None
            has_receipt = failed_id and began and ended and began <= latest <= ended
            if not has_receipt and (not latest or ended and ended > latest):
                failed_id = None
                error = {
                    "watchdog": "operation_stalled", "timeout": "operation_deadline_exceeded",
                }.get(result) or failure_reason(str(storage_error))
        elif queued_at and queued.get("revision") == state["revision"] and (
                not items or queued_at > items[0]["finished_at_utc"]):
            # A dependency can cancel a queued job before its process or
            # stop hook runs. The unclaimed intent identifies that attempt.
            failed_id = None
            error = "native_backup_failed"
        elif storage_error:
            raise storage_error
        run = {"status": "failed", "reason_code": error} if error else {"status": "idle"}
        if failed_id:
            run["backup_id"] = failed_id
    return {"ok": True, "items": items, "run": run}


def handle(request):
    try:
        validate_request(request)
        action = request["action"]
        if action == "get":
            return response(read_policy() or initial_policy())
        if action == "run":
            return run_backup()
        if action == "list":
            return list_backups()
        with operation():
            return update(load_or_migrate(), request)
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as error:
        code = {"native_upgrade_operation_busy": "native_host_busy"}.get(str(error), str(error))
        return {"ok": False, "error": code if code in ERRORS else "backup_settings_unavailable"}


def validate_request(request):
    require(isinstance(request, dict))
    if request.get("action") in ("get", "run", "list"):
        require(set(request) == {"action"})
        return
    base = {"action", "enabled", "path", "revision"}
    require(request.get("action") == "set" and set(request) in (base, base | SCHEDULE_FIELDS)
            and type(request["enabled"]) is bool and isinstance(request["revision"], str)
            and REVISION.fullmatch(request["revision"]))
    if "time" in request:
        require(valid_schedule(request["time"], request["copies"]))
    if request["path"] is not None:
        canonical_path(request["path"])
    else:
        require(not request["enabled"], "native_backup_root_invalid")


def unique_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def read_request(stream):
    frame = stream.readline(MAX_FRAME + 1)
    require(len(frame) <= MAX_FRAME and frame.endswith(b"\n"))
    try:
        request = json.loads(frame.decode("utf-8"), object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        raise SettingsError("backup_settings_invalid") from None
    validate_request(request)
    return request


def serve_connection(connection, allowed_uid):
    credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _, uid, _ = struct.unpack("3i", credentials)
    if uid != allowed_uid:
        return
    connection.settimeout(2)
    with connection.makefile("rb") as stream:
        try:
            reply = handle(read_request(stream))
        except SettingsError as error:
            reply = {"ok": False, "error": str(error)}
    connection.sendall(json.dumps(reply, separators=(",", ":")).encode("utf-8") + b"\n")


def serve():
    import grp
    import pwd

    uid = pwd.getpwnam("sli-api").pw_uid
    gid = grp.getgrnam("sli-api").gr_gid
    parent = SOCKET.parent
    native_host.Host().backup_trusted(parent)
    if SOCKET.exists() or SOCKET.is_symlink():
        info = SOCKET.lstat()
        require(stat.S_ISSOCK(info.st_mode) and info.st_uid == 0, "backup_settings_unavailable")
        SOCKET.unlink()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(SOCKET))
        os.chown(SOCKET, 0, gid)
        SOCKET.chmod(0o660)
        listener.listen(8)
        # A candidate may start before setup publishes readiness or while its
        # upgrade coordinator holds the lock. Retry after serving the socket.
        migrated = bootstrap()
        if not migrated:
            listener.settimeout(3)
        while True:
            try:
                connection, _ = listener.accept()
            except TimeoutError:
                if not migrated and bootstrap():
                    migrated = True
                    listener.settimeout(None)
                continue
            with connection, suppress(OSError):
                serve_connection(connection, uid)


@contextmanager
def selected_storage(state, *, create=False, allow_local=False):
    path = canonical_path(state["path"])
    local = (create or allow_local) and allows_local_copy(state)

    def check():
        require(storage_identity(state["path"], allow_local=local) == state["identity"],
                "native_backup_root_mount_mismatch")

    check()
    # Pin the mount during the job so it cannot be normally unmounted between
    # the admission check and the existing archive writer.
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        check()
        require(os.fstat(descriptor).st_dev == path.stat().st_dev, "native_backup_root_mount_mismatch")
        archives = archive_root(path)
        if create:
            archives.mkdir(mode=0o700, exist_ok=True)
            check()
        yield archives, check
    finally:
        os.close(descriptor)
