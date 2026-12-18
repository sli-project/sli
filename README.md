# SLI — Security Log Intelligence for Active Directory

[Русская версия](README.ru.md)

SLI turns Windows security events and Active Directory snapshots into a queue of problems for domain administrators. It surfaces password attacks, privileged group changes and gaps in auditing, with the evidence behind each finding.

![SLI problems queue on a synthetic domain](docs/images/problem-queue.png)

## Install the beta on Debian

[Install and upgrade SLI from the signed APT repository](docs/install/SERVER_INSTALL.en.md) on Debian 13 amd64.

Open the HTTPS URL printed by setup and enroll the Windows agent. [Installation and first sign-in](docs/en/install.md) · [Connect an agent](docs/en/agents.md)

## What the agent collects

On a domain controller, the Windows agent reads the event channels and collects the directory and Group Policy snapshots assigned to it. It sends batches to the SLI server over mutual TLS. The administrator can separately authorize the module that manages Windows audit settings. [Agent setup and permissions](docs/en/agents.md)

The detection catalog describes the evidence each rule needs and what the administrator can check next. [Detection catalog](docs/en/detections.md)

Threat coverage and gaps · [English](docs/THREATS.en.md) · [Русский](docs/THREATS.ru.md)

[Guides](docs/en/README.md) · [Rollback](docs/en/upgrade.md#restore-and-rollback) · [Administration](docs/en/admin.md) · [Troubleshooting](docs/en/troubleshooting.md) · [Security policy](SECURITY.md)

[Apache-2.0 license](LICENSE) · [Third-party notices](NOTICE)
