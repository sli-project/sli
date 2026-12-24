# SLI — Security Log Intelligence for Active Directory

[Русская версия](README.ru.md)

SLI helps Windows domain administrators who have no security team. It collects Windows event logs and Active Directory data and shows what needs attention: password attacks, new members of privileged groups, risky domain settings and mass file changes.

SLI runs on your own Debian server. The events it collects are stored there.

![SLI problems queue with invented data](docs/images/problem-queue-en.png)

> This is a beta. Do not make it the only protection of your network.

## What the beta includes

- **Problems.** One queue with severity, object and time. Take a problem, postpone it or close it.
- **Domain changes and event journal.** Who changed what and when. Search by person, computer or address.
- **AD state.** Domain settings that attackers use, controller replication and certificate templates.
- **Users, computers and Group Policy.** Object cards with sign-ins, groups and changes.
- **File servers.** File actions in the folders you choose, mass operations, access rights and changes to them.
- **Workstations.** Sign-ins, started programs, installed software, USB devices and the state of Windows protection.
- **Notifications.** Email, Telegram, Syslog and webhook. Rules decide what is sent and to whom.

[Threats SLI detects](docs/THREATS.en.md). Each entry says whether it was tested in our lab and what is missing.

## Requirements

- Server: clean Debian 13 amd64, 4 cores, 8 GB of memory, 20 GiB free on a local ext4 or XFS disk, sudo rights.
- Agent: 64-bit Windows 10, Windows Server 2016 or later, administrator rights during installation.
- HTTPS access from the computers to the SLI server.

## Installation

1. Add the key and the signed repository once, following the [guide](docs/install/SERVER_INSTALL.en.md). It lists the checksum and the key fingerprint.
2. Install SLI and run the setup:

   ```sh
   sudo apt update && sudo apt install sli
   sudo sli-setup
   ```

3. Open the address printed by the setup and [sign in for the first time](docs/en/install.md#first-sign-in).

To upgrade, run `sudo apt update && sudo apt upgrade` or use **Administration → System status → Update**. SLI backs up the database first.

## Connecting an agent

1. Open **Agents → Add agent** and download the agent for Windows. It already contains your server address.
2. Run the installer on a domain controller as administrator.
3. Wait until the computer appears in the list.

Start with one domain controller, then add the others, file servers and workstations. The beta installer has no publisher signature, so Windows may show a warning. The checksum is shown next to the download. [More about the agent](docs/en/agents.md)

A new agent turns on the Windows auditing that the checks need. You can switch this off in the agent card. If Group Policy controls auditing, SLI leaves it unchanged.

The downloaded installer contains a registration key. Give the file only to people who install agents.

## Beta limitations

[Known limitations](CHANGELOG.md#known-limitations) · [What is new](CHANGELOG.md#what-is-new)

[Guides](docs/en/README.md) · [Administration](docs/en/admin.md) · [Troubleshooting](docs/en/troubleshooting.md) · [Report a vulnerability](SECURITY.md)

[Apache-2.0 license](LICENSE) · [Third-party notices](NOTICE)
