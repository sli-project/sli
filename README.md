# SLI — Security Log Intelligence for Active Directory

[Русская версия](README.ru.md)

SLI turns Windows security events and Active Directory snapshots into a queue of problems for domain administrators. It surfaces password attacks, privileged group changes and gaps in auditing, with the evidence behind each finding.

![SLI problems queue on a synthetic domain](docs/images/problem-queue.png)

## Install the beta on Debian

On a clean Debian 13 amd64 host, run these commands from an empty directory with `curl` installed. [Prerelease beta-1](https://github.com/sli-project/sli/releases/tag/beta-1)

```sh
curl --fail-early --fail --location --remote-name-all 'https://github.com/sli-project/sli/releases/download/beta-1/{SHA256SUMS,sli-debian-beta-kit.tar.gz}' &&
sha256sum --check --strict SHA256SUMS && tar -xzf sli-debian-beta-kit.tar.gz &&
bash sli-debian-beta-kit/install-beta-kit
```

Open the HTTPS URL printed by setup and enroll the Windows agent. [Installation and first sign-in](docs/en/install.md) · [Connect an agent](docs/en/agents.md)

## What the agent collects

On a domain controller, the Windows agent reads the event channels and collects the directory and Group Policy snapshots assigned to it. It sends batches to the SLI server over mutual TLS. The administrator can separately authorize the module that manages Windows audit settings. [Agent setup and permissions](docs/en/agents.md)

The detection catalog describes the evidence each rule needs and what the administrator can check next. [Detection catalog](docs/en/detections.md)

[Guides](docs/en/README.md) · [Updates and rollback](docs/en/upgrade.md) · [Administration](docs/en/admin.md) · [Troubleshooting](docs/en/troubleshooting.md) · [Security policy](SECURITY.md)

[Apache-2.0 license](LICENSE) · [Third-party notices](NOTICE)
