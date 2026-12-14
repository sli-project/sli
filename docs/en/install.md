# Server installation and first sign-in

[Русская версия](../ru/install.md) · [Guide index](README.md)

[Path to the first processed data](first-run.md)

Start with the [beta archive](#install-from-the-archive). Use a clean
**Debian 13 amd64** host with sudo and access to its configured APT sources.
Plan for 4 cores and 8 GB RAM. Setup requires **20 GiB free** on a local,
writable ext4 or XFS data volume after package installation. PostgreSQL needs
local port 5432 free on IPv4 and IPv6. Check for listeners with
`sudo ss -ltn 'sport = :5432'`. If that port is in use, install on a clean host
and leave the existing database intact. Allow inbound HTTPS on port 443 or the
port printed by setup.

## Install from the archive

Use a published beta release with both download files. Download into an empty
directory you control. Leave space for the download, the unpacked kit and a
temporary copy of the kit under `/tmp`. Have `curl`, `sha256sum` and `tar`
available on the Debian host.

### Download and verify the archive

Run these commands from an empty directory for the `beta-1` prerelease. For
another published beta, substitute its tag in the download URLs. Keep the
archive and SHA-256 file from the same release. [Prerelease beta-1](https://github.com/sli-project/sli/releases/tag/beta-1) · [Package verification](trust.md)

```sh
tag=beta-1
curl -LO --fail "https://github.com/sli-project/sli/releases/download/$tag/sli-debian-beta-kit.tar.gz" &&
curl -LO --fail "https://github.com/sli-project/sli/releases/download/$tag/SHA256SUMS" &&
sha256sum --check --strict SHA256SUMS && tar -xzf sli-debian-beta-kit.tar.gz
```

For a kit supplied through GitHub Actions, open the **Debian beta kit** run for
the intended source commit. Download and unpack its
`sli-debian-beta-kit-<full-commit-sha>` artifact, if the run uploaded one. In
the directory containing both files from that artifact, run:

```sh
sha256sum --check --strict SHA256SUMS && tar -xzf sli-debian-beta-kit.tar.gz
```

### Run the installer

Run the installer from the directory where you unpacked the archive.

```sh
bash sli-debian-beta-kit/install-beta-kit
```

The script checks the unpacked manifest, scripts and `.deb` files against the
kit's own `SHA256SUMS`, refreshes the configured APT sources and installs the
packages. It keeps newer installed vendor packages and prevents PostgreSQL
from creating a default cluster. In an interactive terminal, setup then asks
you to choose automatic or manual setup.

## First sign-in

Wait for setup to finish successfully, then open the printed HTTPS URL. On
Windows, run the PowerShell line from the trusted server console to trust the
public CA in your Windows account and open the URL. On other systems, copy
`/var/lib/sli/tls-ca.crt` from the trusted server, compare its SHA-256 fingerprint
with the one printed by setup and import it into your browser's trust store.
The following command displays the fingerprint again on Debian.

```sh
openssl x509 -in /var/lib/sli/tls-ca.crt -noout -fingerprint -sha256
```

Check that the printed address resolves and is reachable from your PC and the
domain controller. On a fresh installation, sign in with `admin` / `admin`,
set a password of at least 12 characters, then
[connect the domain controller](agents.md).

## Manual setup

Run `install-beta-kit` or `sudo sli-setup` without options in an interactive
terminal to open the setup menu. Choose **Automatic** for the default settings
or **Manual** to enter the server address and HTTPS port, choose an ext4 or XFS
volume or database directory, and optionally select a backup folder.

To restore a backup, choose **Yes** at the restore prompt and enter the absolute
path to the recovery set for the installed kit version. Setup hands off to
`sli-restore`, which uses the site settings from the backup. Review the summary
and choose **Install** to proceed or **Back** to revise your choices.

Run `sudo sli-setup --menu` to reopen the menu on an installed server. Setup
uses its saved settings. If needed, the menu installs `whiptail` from the
configured APT sources. For scripts, pass `--non-interactive` or setup flags.

## Optional setup settings

Pass these flags after `install-beta-kit`, or to `sudo sli-setup` if the
packages are already staged.

- `--server`, `--port` and `--bind` set the advertised address, HTTPS port and
  listener. Before setup, check that a stable DNS name or static IP is reachable
  from your PC and the domain controller. Pass `--server` without a scheme or
  port. If a supplied name does not resolve, setup reports the fallback IP or
  stops if it cannot find an address.
  Setup selects a free port when 443 is busy on a fresh install without
  `--port`. A conflict on an explicit or saved port stops setup.
- Without storage flags, setup uses the eligible local ext4 or XFS volume with
  the most free space, preferring `/var/lib/sli-db` on a tie. It skips the backup
  volume and leaves existing data intact. For `--directory /mnt/data/sli-db`,
  mount the volume at `/mnt/data`, use an empty directory for SLI and leave
  `/srv/sli-db` free for SLI's bind mount. With `--uuid`, mount the writable ext4
  volume directly at `/srv/sli-db` and pass its filesystem UUID. Keep mounts
  persistent across reboots. Use `lsblk -f`, `findmnt` and `df -h` to check the
  reported volume, mount point and free space.
- Prepare external storage before the first setup. `--backup-root /mnt/backup/sli`
  needs an existing, protected directory on a filesystem separate from the data
  volume, room for the first backup and a free mount point at `/var/backups/sli`.
  `--cold-tablespace-root` needs an existing, protected directory under `/mnt`
  or `/srv` on a separate writable ext4 or XFS filesystem with a UUID. Keep the
  paths and their parents free of symlinks, owned by root and writable only by
  root. The cold tablespace path and its parents need search permission for
  PostgreSQL. With `--uuid`, put backups on a filesystem separate from the
  database. Use `--backup-root` if the default backup path shares the data volume.
- `sudo sli-setup --reset-admin-password` sets the owner's password to `admin`,
  revokes existing sessions and requires a password change at the next sign-in.
  The owner's username stays the same.
- From the server's root terminal, run `sudo sli-setup --owner-recovery <owner-username>`
  for a locked-out owner. Use `admin` on a fresh installation or the existing
  username after an upgrade. On the sign-in page, open **Owner emergency sign-in**
  and enter the single-use code in **Recovery code** with the current password
  within 10 minutes. Issuing another code invalidates the previous one.
  Only an active platform owner can recover this way. The password and the
  regular login lockout stay in effect.

The default listener covers IPv4 and, when available, IPv6. Its certificate
covers the advertised name, resolved addresses and loopback. A specific
`--bind 192.0.2.10` limits HTTPS to that local address and health checks use it.
For a local reverse proxy, pass a loopback address with `--bind` and configure
trusted proxies.
After a DHCP address change, update DNS and keep the same DNS URL with default
binding. Keep the original static IP for an IP-only installation.

Repeat setup with the same settings. Saved names, binds, ports and storage paths
are checked for conflicts (`native_setup_configuration_conflict`). If the first
run stops before publishing its installation record and a retry reports
`native_install_interrupted_requires_recovery`, keep the database and
installation state. Record the reason, setup flags and disk mounts. Collect the
setup and service journals.

```sh
sudo journalctl -b -t sli-setup
sudo journalctl -b -u sli-postgresql.service -u sli-bootstrap-pg.service -u sli-ready.service -u sli-health.service
```

For updates and rollback, keep the verified archive for the installed release.
[Upgrade and recovery](upgrade.md)

## Binding the raw event archive to a volume

Use `--event-archive-volume` on the command line during initial setup of an
empty store. It applies to Storage V2 file blocks. Current short event rows
continue to go to PostgreSQL. The option does not move events, enable a new
export or configure backups. Omitting it keeps the path, manifest and checksum
checks. Upgrades leave earlier installations unbound.

**After fresh setup the external directory contains only the marker.**
This release has no server or agent export to that directory and no command
to populate it or import blocks. External mode reserves and verifies the
volume. Copying files into the directory does not add them to the archive.
Reading a block requires a matching published PostgreSQL manifest.

1. For `local`, prepare an empty `/var/lib/sli/evidence/storage-v2-archive`
   directory on a filesystem mounted at `/`, `/var` or `/var/lib`. For
   `external`, use a volume separate from the OS, PostgreSQL, cold tables and
   backups. Mount it at `/srv/sli-event-archive` and
   prepare an empty `storage-v2-archive` directory on it. Make the mount
   persistent across reboots. SLI services have **read-only** access to the
   external archive. Back it up separately, including its hidden marker.
   The SLI recovery set does not include that directory.
2. Use local ext4 or XFS with a filesystem UUID. Before setup, the directory
   and its ancestors must be root-owned, free of symlinks and writable only
   by root. Allow SLI services to read and traverse them. Root needs write
   access for initial setup. Compare the output of
   `findmnt --target DIRECTORY --output UUID,TARGET,FSROOT,FSTYPE,OPTIONS`
   with independently confirmed details for the intended volume. Stop if
   the UUID is missing or the device cannot be confirmed.
3. Pass the mode and the three confirmed values in the order
   `--event-archive-volume MODE UUID TARGET FSROOT`. Choose one example
   below and replace `UUID` with the actual lowercase UUID. These examples
   use a filesystem root of `/`. For a bind mount supply the actual
   `FSROOT`. Its path can contain ASCII letters, digits, periods, hyphens,
   underscores and the `/` separator.

```sh
sudo sli-setup --event-archive-volume local UUID / /
sudo sli-setup --event-archive-volume external UUID /srv/sli-event-archive /
```

Setup creates `.sli-event-archive-v1` once and records its fingerprint and
the volume details in the PostgreSQL authorization. After an interrupted
initial setup, retry with the same flags. If a marker exists but the
authorization did not commit, preserve the directory and database for manual
reconciliation. Never delete, recreate or move the marker by hand.

Check archive readiness in the administration console after restart. The
services need mount information and the filesystem UUID from udev. A matching
sample only verifies that block. It does not establish write access. If the
volume cannot be verified, restore the original mount and check service
access to the marker. Retryable jobs will check it again. Investigate a block
checksum mismatch as a separate integrity problem.

Restoring the database restores the original binding. Moving to another UUID
requires a separately approved transfer, even if all files were copied.
There is no automatic rebinding. Roll back using matching software and data
that support the setting. An older server launched manually may read the
manifest without checking the volume. Do not run it against a bound installation.
This check cannot distinguish an exact clone with the same UUID, placement
and marker.
