"""First native admission only. Runtime, upgrade and restore never mint markers."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess

from deploy.linux.native_clickhouse_endpoint import event_archive_volume
from deploy.linux.native_runtime import RuntimeErrorCode, data_group_id, require

LOCAL = "/var/lib/sli/evidence/storage-v2-archive"
EXTERNAL = "/srv/sli-event-archive/storage-v2-archive"
MARKER = ".sli-event-archive-v1"
FAILURE = "native_event_archive_unconfirmed"


def _check_mount(choice, row, *, device, mount, system_device, udev):
    mode, uuid, target, fsroot = choice
    require((row["uuid"], row["target"], row["fsroot"]) == (uuid, target, fsroot)
            and row["fstype"] in ("ext4", "xfs") and "rw" in row["options"].split(",")
            and (device, str(mount)) == (row["maj:min"], str(row["id"]))
            and (mode != "external" or device != system_device), FAILURE)
    # PrivateDevices hides /dev from SLI services. Check that the independent
    # UUID source used there is present before issuing a fresh admission.
    require([line for line in udev if line.startswith("E:ID_FS_UUID=")] == ["E:ID_FS_UUID=" + uuid], FAILURE)


def _device(info):
    return f"{os.major(info.st_dev)}:{os.minor(info.st_dev)}"


def _mount_id(fd):
    lines = Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
    value, = [line.split()[1] for line in lines if line.startswith("mnt_id:")]
    return value


def _verify(path, fd, choice):
    info = os.fstat(fd)
    device = _device(info)
    result = subprocess.run(["/usr/bin/findmnt", "--json", "--target", path,
                             "--output", "UUID,TARGET,FSROOT,FSTYPE,OPTIONS,MAJ:MIN,ID"],
                            capture_output=True, check=True, timeout=3,
                            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    row, = json.loads(result.stdout)["filesystems"]
    udev = Path("/run/udev/data/b" + device).read_text().splitlines()
    _check_mount(choice, row, device=device, mount=_mount_id(fd), system_device=_device(os.stat("/")), udev=udev)
    require(os.path.samestat(info, os.stat(path, follow_symlinks=False)), FAILURE)


@contextmanager
def _directory(choice, *, resuming):
    mode, *_ = event_archive_volume(choice)
    path = LOCAL if mode == "local" else EXTERNAL
    group = data_group_id()
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        current = Path("/")
        for name in Path(path).parts[1:]:
            current /= name
            child = os.open(name, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            # After a committed first run the ordinary evidence parent may
            # already belong to sli-data. The marker digest is then mandatory.
            shared = resuming and current == Path(LOCAL).parent
            read_search = 0o050 if info.st_gid == group else 0o005
            require(info.st_uid == 0 and not info.st_mode & (0o002 if shared else 0o022)
                    and info.st_mode & read_search == read_search, FAILURE)
        _verify(path, fd, choice)
        yield path, fd
        _verify(path, fd, choice)
    finally:
        os.close(fd)


def _fingerprint(fd):
    marker = os.open(MARKER, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    try:
        info = os.fstat(marker)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                and info.st_size == 32 and _mount_id(marker) == _mount_id(fd), FAILURE)
        value = os.read(marker, 33)
        require(len(value) == 32 and os.path.samestat(info, os.stat(MARKER, dir_fd=fd, follow_symlinks=False)), FAILURE)
        return hashlib.sha256(value).hexdigest()
    finally:
        os.close(marker)


def _publish(fd):
    with os.scandir(fd) as entries:
        require(next(entries, None) is None, FAILURE)
    token = secrets.token_bytes(32)
    temporary = MARKER + "." + secrets.token_hex(16)
    marker = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
    try:
        try:
            require(os.write(marker, token) == len(token), FAILURE)
            os.fchown(marker, 0, data_group_id())
            os.fchmod(marker, 0o440)
            os.fsync(marker)
        finally:
            os.close(marker)
        # linkat is atomic and never replaces an existing marker. A crash
        # before the DB commit leaves evidence for manual reconciliation.
        os.link(temporary, MARKER, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
    finally:
        os.unlink(temporary, dir_fd=fd)
    os.fsync(fd)
    digest = hashlib.sha256(token).hexdigest()
    require(digest == _fingerprint(fd), FAILURE)
    return digest


def _binding(choice, digest):
    mode, uuid, target, fsroot = choice
    return dict(version=1, mode=mode, uuid=uuid, target=target, fsroot=fsroot, marker_sha256=digest)


def initialize(choice):
    try:
        with _directory(choice, resuming=False) as (path, fd):
            return path, _binding(choice, _publish(fd))
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        raise RuntimeErrorCode(FAILURE) from None


def confirm_retained(choice, root, evidence):
    """Check restored metadata without opening, creating or adopting a volume."""
    mode, *_ = event_archive_volume(choice)
    require(isinstance(evidence, dict) and isinstance(evidence.get("archive_volume"), dict), FAILURE)
    volume = evidence["archive_volume"]
    digest = volume.get("marker_sha256")
    require(root == evidence.get("archive_root") == (LOCAL if mode == "local" else EXTERNAL)
            and isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest)
            and type(volume.get("version")) is int and volume == _binding(choice, digest), FAILURE)


def confirm_existing(choice, root, evidence):
    confirm_retained(choice, root, evidence)
    try:
        with _directory(choice, resuming=True) as (_, fd):
            require(evidence["archive_volume"]["marker_sha256"] == _fingerprint(fd), FAILURE)
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        raise RuntimeErrorCode(FAILURE) from None
