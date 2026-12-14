# Connect a Windows agent

[Русская версия](../ru/agents.md) · [Guide index](README.md)

Use the x64 .NET agent provided by the SLI server. Make sure the Windows
domain controller can reach the server directly over HTTPS.

## Register the agent

1. Sign in as the platform owner or with the `access.manage` permission.
   Choose **Add agent** on **Home** when no agent is registered, or open
   **Agents → Add agent**.
2. Enter the HTTPS origin reachable directly from Windows, for example
   `https://sli.example.test:8443`, without `/app`. The name or IP must be in
   the server certificate. The command connects without a proxy or redirects.
   Select 1–100 computers (default 1). Leave audit
   management on to let SLI configure Windows auditing on the domain controller.
   If the address is rejected, use a name or IP listed in the error. If the
   form cannot load settings or the package, check the server's MSI and
   certificate and reopen the form.
3. Select **Create command** and run the copied line in 64-bit PowerShell as
   administrator on the domain controller. The UI saves the address. The line
   contains a secret registration key valid for one hour, with one registration
   per computer up to the selected count. Share it only with the administrator
   installing the agent. Create a new command if it expires or reaches its limit.
   The script verifies TLS and the expected MSI hash before installing. The
   beta MSI is unsigned. For a signed MSI it also checks Authenticode.
   [Package verification](trust.md)

## Confirm the first data

1. In **Agents**, check **Last contact** after the service starts. Compare
   it with **Latest data**, which reflects received source data.
2. Open **System status → First run** at `/app/admin/status` and wait for
   **First data: received at …**. Then check **Sources → Latest data** for
   the computer on the same page. Check the AD and Group Policy reports
   separately. Their snapshots require a confirmed domain scope for the
   controller.
3. To verify notifications, open **Notifications → Channels**
   (`/app/notifications?tab=channels`), set up a channel and select **Send test**.
   Confirm that the test message arrives.

## AD/DC collection gap history

On the status tab of a domain controller agent, expand **AD/DC collection gap history**.
Platform owners and administrators with `access.manage` can select a 5 or 20 minute
interval within the last seven days by server receipt time. The latest gap shortcut
uses the agent clock. Allow for delivery delays and clock differences.
A partial result covers only the latest 6,000 agent receipts in the interval.

An empty interval has no committed live AD/DC packets. For packets with gaps,
the view shows the log, last receipt time and packet count for each flag.
Flags may overlap. Oversize markers alone cannot establish total event loss.
Reasons are unknown before schema 607 or after rollback. They expire with the receipts
during regular cleanup. History excludes event content.

## Collection policy

With agent management access, open **Agents → [controller] → Event collection**
and select **Edit**. The public `beta-1` archive assigns Security, System and
Directory Service to new DCs. Server builds that include migration 586 add
Microsoft-Windows-PowerShell/Operational, Microsoft-Windows-TaskScheduler/Operational
and DNS Server to new assignments. Use a compatible agent build for those
channels. Existing three-channel assignments keep their settings until an
administrator edits them. Windows must provide the channel and write the
expected records before SLI can collect them.

Review **Allowed event IDs** when enabling a channel. An explicit comma-separated
list applies across all selected channels. For example, `4624, 4104` allows
those codes where the source and provider match. Add the approved codes, leave
the field blank to use the module event list, or enter `[]` to permit no events.
Save the change and compare the desired and applied policy revisions. Check
channel diagnostics, then find a record in the [Event journal](screens/event-journal.md).

In **Windows audit policy**, compare the requirements with the observed local or
domain policy. Escalate Group Policy-managed settings to the policy owner.
Check snapshots separately in [AD state](screens/ad-state.md) and [Group policies](screens/gpo.md).

## Workstation process starts and Sigma

On schema 608, open **Agents → [workstation] → Windows audit policy →
Check process starts against Sigma rules**. Use an owner session or an
administrator session with management permission and access to the
workstation, Security log, technical fields and security fields. Check
agent contact, the confirmed Windows workstation role and the applied
policy revision. Older MSI clients keep sending their normal journal.

1. Verify that the profile already allows 4688, Sigma is running and at
   least one of the two process rules is enabled. Windows must already
   record the required fields. Sharing with Sigma is off by default.
   Windows settings, GPO and profile filters stay unchanged.
2. Preview sharing and review the risk of passwords and personal data
   appearing in command lines before confirming. Consent lasts 24 hours
   for this registration, source and policy revision. Each new signed
   packet carries up to 16 complete lines of up to 1024 bytes each, with
   an 8 KiB extension limit. Longer lines and events before consent are
   skipped. A complete value already in the journal under an independent
   legacy policy is referenced once.
3. Compare counts of events with a program path, evaluated events, skipped
   events and rule matches. Both rules require CommandLine. The scheduled
   task rule also needs NewProcessName. Missing or truncated values cannot
   support evaluation. OriginalFileName and a file hash are unavailable
   from 4688. Matches contribute to Sigma statistics. Domain controller
   findings and notifications keep their separate evidence requirements.
4. Preview and confirm withdrawal. The server stops evaluating pending
   events and the agent stops adding lines at the next check-in. Previously
   signed packets follow ordered delivery and stay on the agent until the
   server responds. After import the next successful cleanup clears the
   packet payload, normally on a 15-minute cycle. Delayed import or cleanup
   and quarantine can extend retention. Cleanup before evaluation makes the
   event unevaluable.

## File hash at launch on a workstation

Open **File hash at launch · Sysmon 1** on the agent card. This source
is off by default. Use an owner session or an administrator session with
management permission and access to the workstation, Sysmon channel,
technical, security and basic identity fields. A program path can contain
a user name.

1. Check the workstation registration, applied revision and MSI support.
   The profile must explicitly allow process creation and Security 4688.
   Denying event 1 or setting a zero process rate blocks this extra source.
2. Choose **Check channel** and confirm the one-time check. The agent
   verifies read access to the existing Microsoft-Windows-Sysmon/Operational
   channel, its provider and event 1 version 5 format. No process information
   is sent during this check. SLI does not install Sysmon or change Windows
   settings or GPOs.
3. After a successful check, choose **Review Sysmon collection**, read the
   warning and confirm. Only new events are eligible. The profile's path
   filters and rate limits apply separately to this source. A report holds
   up to 32 launches and 60 KiB. Log rollover can cause gaps. If a log clear
   prevents the agent from confirming the previous record, check again.
4. Open **View recent Sysmon launches**. Up to 32 recent observations show
   the time, record number, image path and SHA-256 from Hashes, or the reason
   it is unavailable. Matching paths and times do not tie an observation to
   a particular 4688 event. Later file measurements and signature information
   remain separate.
5. To stop collection, confirm withdrawal. The server rejects outstanding
   reports. A new revision requires fresh consent. Launch history, including
   the ProcessGuid, follows event retention. The diagnostic summary is visible
   for up to 24 hours and removed by the next scheduled cleanup. This source
   sends no command lines and does not feed exports, 4688 totals or Sigma.

## AppLocker and App Control on a workstation

With schema 604 and a compatible MSI, open **Agents → [workstation] →
Windows audit policy → AppLocker and App Control**. The workstation module
must be active, the Windows role confirmed and the assignment current.
Use an owner session or an administrator session with management permission,
access to the workstation and log, and technical and security field access.

1. Select an event log and confirm **Check log**. The agent checks
   availability, event IDs in the Windows provider manifest and Group Policy
   ownership without reading events.
2. If the log is disabled and local management is confirmed, separately
   confirm **Enable Windows log**. Recording the entire channel can increase
   disk usage. Consult the policy owner if Group Policy controls the log or
   ownership is unknown. SLI leaves AppLocker rules, App Control policies and
   enforcement modes unchanged.
3. Wait for the response, review the event IDs and confirm **Subscribe to
   events**. Repeat for each log. Event availability varies by Windows build
   and provider. Check and subscribe again after profile or event set changes.

| Log | How to interpret events |
|---|---|
| AppLocker / Packaged app-Deployment | 8023 records permission to install a package. |
| AppLocker / MSI and Script | 8029 records an App Control denial. The host may still allow restricted script execution. |
| AppLocker, log identified by Windows metadata | 8039 records an audit decision for a package. 8040 confirms a block. |
| CodeIntegrity / Operational | 3076 indicates a file would have been blocked. 3077 confirms a block. 3089 provides signature information and can occur several times for one decision. |

The card retains the latest sample of up to 64 headers per log for up to
24 hours since subscription. Another read can be requested after five
minutes. Some events can be missed at high volume. **Partial sample** means
the agent reached the limit or discarded records. An empty sample cannot
rule out blocks. Samples stay separate from Event journal and Sigma.
The agent sends workstation time, event ID, record number and, for Code
Integrity, ActivityID. SLI links 3089 to a decision only when exactly one
matches in the sample. Paths, names, signatures and event text are omitted.
Check time synchronization if the reported clock difference is substantial.

Before replacing the agent, disabling the module or rolling back the server,
confirm **Stop subscription** for each log. This clears the snapshot while
keeping Windows settings intact. Check the log again and separately confirm
**Restore original state** for logs enabled by SLI. Wait for acknowledgement.
A conflict, changed ownership or missing local proof of the agent's change
prevents the agent from disabling a log. Older MSI packages cannot confirm
restoration. Active subscriptions and unresolved changes block rollback of
schema 604.

## SMB client and rejected guest logons

On schema 606, open **Agents → [workstation] → Windows audit →
SMB client · rejected guest logons**. The task requires a confirmed
workstation, its active module, a compatible MSI and management and read
access to the device, channel, technical and security fields. Disabling
the logons family or excluding event 31017 blocks the subscription.

1. Confirm **Check log**. The agent checks the Windows log
   `Microsoft-Windows-SMBClient/Security`, its provider
   `Microsoft-Windows-SMBClient`, management authority and the local
   manifest version of error 31017. This step reads no events. An absent
   or ambiguous definition blocks subscription.
2. For a disabled log under local control, confirm **Enable Windows log**.
   The agent rechecks ownership and state, enables the entire log and
   verifies the change. Disk usage can increase. SLI leaves guest access,
   SMB policies, signing, encryption, Group Policy and log permissions unchanged.
3. Confirm **Subscribe to events** separately and wait for a fresh read
   report. The sample contains at most 64 headers for 31017 from the last
   24 hours since subscription. Only the ID, time and record number are
   sent. Names, addresses, share names and XML stay on the workstation.
   A partial read cannot give a total. If the event version changes,
   stop the subscription, check again and confirm a new plan.
4. **Stop subscription** discards the sample. To undo an agent change,
   separately confirm **Restore original state**. The agent leaves logs
   that were already enabled alone. Ask the responsible administrator
   about conflicts or Group Policy. Stop the subscription and verify
   restoration before rolling back schema 606. An older MSI cannot resume
   the subscription or clear an outstanding restoration obligation.

Event [31017](https://learn.microsoft.com/en-us/windows-server/storage/file-server/enable-insecure-guest-logons-smb2-and-smb3#audit-insecure-guest-logons)
records rejection of an insecure guest logon. An empty sample cannot
establish guest access policy. Event 31018 indicates that insecure guest
access was enabled and 31022 indicates a permitted guest logon. Both are
outside this task.

## Outgoing NTLM and Outlook processes

With schema 605, open **Agents → [workstation] → Windows audit policy →
Outgoing NTLM · Outlook processes**. Use Windows 11 version 24H2 or later,
a compatible MSI and a current workstation assignment. Use an owner session
or an administrator session with management permission, access to the
workstation and log, and technical and security field access. Restrictions
on logons, processes or process paths and explicit denials of either ID can
prevent subscription. Snapshot consent is separate from the event journal
allowlist, which remains unchanged.

1. Confirm **Check log**. The agent checks the
   `Microsoft-Windows-NTLM/Operational` log, the `Microsoft-Windows-NTLM`
   provider manifest and **NTLM Enhanced Logging**. Both client templates
   must be version 0 with a single string field named `ProcessName`. Check
   Windows updates and try again if the templates are unavailable.
2. If policy disables logging, ask its owner to review **System → NTLM**
   in the computer administrative templates. Enabled and Not Configured
   allow logging. For unknown policy, verify agent read access and the
   DWORD type of `LogEnhancedAuditEvents` in the
   [Microsoft policy reference, row 3031](https://www.microsoft.com/en-us/download/details.aspx?id=108429).
   SLI leaves audit policies and NTLM restrictions unchanged.
3. For a disabled log, separately confirm **Enable Windows log**. This
   affects the entire channel and may increase disk usage. The agent
   requires LocalSystem and verified local control before making a change.
   Consult the policy owner if Group Policy controls the channel or the
   owner is unknown. After acknowledgement, confirm **Subscribe to events**.

[Microsoft documents](https://support.microsoft.com/en-us/servicing/os/windows/2025/07/overview-of-ntlm-auditing-enhancements-in-windows-11-version-24h2-and-windows-server-2025)
4020 as an outgoing authentication attempt. Event 4021 also carries a
security downgrade warning. Neither proves success, a leak or NTLMv1 use.
The card distinguishes a [default application path](https://support.microsoft.com/en-us/office/lifecycle/command-line-switches-for-microsoft-office-products)
from an exact filename match for `outlook.exe` or `olk.exe`. A process name
[without an extension](https://support.microsoft.com/en-gb/servicing/os/windows/docs/2026/11/kb5135557-ntlm-signing-security-improvements)
is shown separately for exact matches of `outlook` or `olk`. The event
cannot authenticate the application. Nonstandard paths and attempts made
by other processes may be missed.

The agent checks up to 512 recent client events since subscription over
at most 24 hours. The sample contains up to 64 matches with only time,
event ID, record number and match type. Accounts, addresses, paths and
event text stay on the workstation. Each sample replaces the previous one,
at most once every five minutes. Empty or partial samples cannot rule out
other attempts. Samples stay on the agent card, separate from the event
journal and Sigma.

Before replacing the MSI, disabling the module or rolling back the server,
confirm **Stop subscription** to clear the sample. If SLI enabled the log,
check it again and separately confirm **Restore original state**. Wait for
acknowledgement. Older MSIs stop collection and cannot restore the log.
Restoration requires a compatible agent with the original local change
record. Active subscriptions or unresolved changes prevent schema 605
rollback. Roll back 605 before 604.

## Certification authority on a separate Windows server

Schema 609 requires a compatible .NET agent on the CA server itself. SLI
registers a Windows server under the internal `file_server` role. File Audit
is optional and remains independent. Workstations and domain controllers
are ineligible. Reading is off by default.

1. Open **Agents → [server] → Windows audit → Certification authority**.
   Use the owner session or an administrator session with global
   `access.manage`, `events.view`, `field.security` and `field.technical`.
   Administrators also need one global `events.explorer` view grant containing
   both `security` and `technical`.
2. Select **Check source**, confirm and wait for the agent to verify ServerNT,
   the running CertSvc service, an active CA configuration and Security access.
3. Select **Set up reading**, review the scope and choose **Start reading**.
   The agent returns up to 64 recent event headers from the past 24 hours,
   including records before consent. Event 4882 covers CA permissions and
   4885 covers audit filter changes. See [Microsoft's event descriptions](https://learn.microsoft.com/windows/security/threat-protection/auditing/audit-certification-services).
4. Check the receipt time and sample interval. Only event IDs, record numbers
   and timestamps are sent. The next poll after five minutes replaces the
   sample. An insufficient log window or more than 64 records marks the
   sample incomplete. A changing log boundary during a read discards the
   sample. Empty results cannot verify audit coverage.
5. Choose **Stop** and confirm to discard the sample and cancel requests.
   After a policy change, stop the old subscription and repeat the check.
   An older MSI invalidates the subscription at check-in.

The agent card displays signed diagnostic responses. These records do not
feed detection rules. The check leaves Windows auditing, the CA audit filter,
services, Active Directory and Group Policy unchanged. Schema 609 rollback
discards subscriptions and samples. The UI hides stale responses. Scheduled
cleanup removes samples more than a day after receipt.

## Generate a command from Debian

On the server, `sudo sli-agent-command` uses the saved address. The example
sets an address for the current command only.

```sh
sudo sli-agent-command --server-url https://sli.example.test:8443 --count 1
```

Replace the example with your HTTPS origin. Pass `--server-url` each time if
no address is saved. `--count` accepts 1–100 and `--no-audit` leaves audit
management off.

## Verify an MSI download

Verify a standalone download in PowerShell on a computer that trusts the server
CA. Substitute your server's HTTPS origin in the URL.

```powershell
curl.exe -fsS -D - -o SliAgent.msi https://sli.example.test:8443/api/v1/agent/installer/SliAgent.msi
Get-FileHash .\SliAgent.msi -Algorithm SHA256
Get-AuthenticodeSignature .\SliAgent.msi | Select-Object Status, SignerCertificate
```

Compare `X-SLI-Package-SHA256` with the file hash and the expected hash in the
command from your trusted SLI server. For the beta workflow, `NotSigned` is
expected. If an expected signature is invalid, investigate before installing.
Use the generated command for first registration.

## Replace a standard installation

For a planned replacement of a standard MSI installation, issue a new command
for that computer and verify its contact and first data again. If the existing
registration requires owner approval, obtain it before replacement. If the
script reports a custom state directory, `agent.json` or a remaining old
service, keep its configuration and state and resolve the reported conflict
before retrying. Keep the previous MSI available. If replacement fails after
removing it, restoring the old Windows service may require that MSI.

## Update the agent before enabling DFS Replication or new event IDs

Before enabling **DFS Replication** or adding event IDs on a domain
controller, record the current channels and event filter. Update the server,
then install the agent MSI from the same kit. Confirm the installed version
and packet delivery under the existing three- or six-channel assignment.
Keep that assignment unchanged until you have verified the installation.

Enable DFS Replication only on the intended controllers. If the policy has an
explicit list of event IDs, preserve existing IDs and add the ones you need.
DFSR uses 4012 and 2213. For directory replication, check 1988, 2042, 2087,
2088 and 2095 in Directory Service and 4930 in Security. For Group Policy,
check 5136, 5137, 5141, 6144 and 6145 in Security and 1058 in System. The
filter applies to all channels. Replacing a blank field with a list narrows
collection. After saving, compare policy revisions and verify delivery. Before
downgrading the agent, check that the older release supports both the policy
and the saved cursor. Disabling a channel retains its bookmark.

## Remove the agent

To remove a registered MSI installation remotely, sign in as the platform
owner. In **Agents**, select the computer, open **Actions**, choose
**Uninstall agent** and confirm. The server revokes the certificates and
retains the collected history. An offline agent receives the command when it
reconnects. Check the removal status in the agent details. **Agent reported
local key and buffer cleanup** confirms that cleanup. On Windows, check
**Installed apps** and the service to verify MSI removal.

To remove the agent locally, use a Windows administrator account. Remove
**SLI Agent .NET** from **Installed apps**. Its service is `SLIAgentNet`.
The entry **SLI Agent** belongs to the older MSI. Verify removal with
PowerShell. An empty result indicates the service is absent.

```powershell
Get-Service -Name SLIAgentNet -ErrorAction SilentlyContinue
```

For local removal, open the computer in SLI **Agents** and choose
**Disable agent** while the registration is still active. This revokes its
certificates and retains server-side history. Windows Installer handles
removal of the local service. Standard local uninstall can retain an unsent
queue under `%ProgramData%\SLI\AgentNet\retained-queue-*`.
