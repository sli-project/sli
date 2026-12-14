# Windows audit

Open **Administration → Agents**, select a computer and open **Windows audit policy**.
You need the platform owner role or `access.manage` to open the agent's card
and save its policy. **System status → Checks not running** also links to the
affected agent's audit tab. Agent actions depend on its role and assigned,
enabled collection modules.

## Domain controller

The audit plan requires a server and Windows MSI that both support it.
If the card asks you to update the agent, install the compatible MSI and wait
for its next check-in. An existing legacy policy retains its scope on update.

1. Select one or more tasks. **Why** explains the evidence collected and names
   the available checks that use it. Some tasks, including DNS and DFS
   Replication, add journal evidence for investigation.
2. To read events from the selected logs, leave **Allow the agent to configure
   Windows auditing for these tasks** clear. The plan adds the selected channels and event IDs to
   the collection assignment. It preserves previously enabled channels and
   previously permitted IDs. Windows must be producing the events before
   the agent can receive them.
3. To let the agent manage the selected Windows audit subcategories locally,
   select **Allow the agent to configure Windows auditing for these tasks**. Approve the other settings
   individually where needed. Command lines and PowerShell logs may contain
   confidential text. PowerShell module logging is limited to
   `ActiveDirectory` and `GroupPolicy`. Each directory audit scope (domain
   root, Group Policy containers, or use of domain replication rights)
   requires its own consent.
4. Select **Preview changes**. Compare the channels and IDs before and after,
   the Windows changes you authorized and the reported availability. Confirm
   the plan for this specific agent. Refresh the preview if the current
   audit settings change while it is open.
5. Wait for the agent to acknowledge the new revision and read back the
   Windows settings. Check **Current** and **Required** for each subcategory.
   When available, the row also displays when the agent enabled the setting.
   Review the latest check time again after restarting the agent. A saved
   policy or a previous observation alone is insufficient to confirm the
   current Windows setting.

The option to enable selected Windows logs applies to the following channels
when supported locally: PowerShell/Operational, TaskScheduler/Operational,
Directory Service, DNS Server and DFS Replication. The agent checks Security
and System availability without changing their channel settings. An
unavailable role-specific log may mean that Windows lacks the role or rejects
the change. This interface does not install Windows roles or services.

If Windows reports **Managed by Group Policy**, compare the current and
required values. A matching value can be supplied by GPO. If the required
value is absent, the administrator responsible for the domain policy must
change it through their normal GPO process. The SLI agent preserves that
ownership. You can still update the collection assignment independently.

To stop SLI management of Windows settings, select **Stop Windows audit
management and restore settings** and confirm the target computer. The agent
attempts to restore settings it changed when it still owns those settings,
and reports any blocked restoration. This keeps the collection assignment
and filters. Use **Event collection** to change or pause collection separately.
Check the result on the agent's card and the saved action in **History**.
A replacement registration retains collection but requires fresh consent
for the new registration's Windows changes.

To revoke Windows log permission for specific tasks, select those tasks and
choose **Remove permission to enable the selected Windows logs** in the
Windows settings section. Preview shows the remaining list.

## Windows LAPS and DNS Audit on a domain controller

Both additional tasks are off by default. Existing assignments with 3, 6 or
7 channels remain unchanged. Update the agent and wait for its next Windows
check before selecting a task under **Windows audit**. The first selection
uses the 9-channel format. The other optional log stays off until explicitly
selected.

- **Windows LAPS on this controller** reads `Microsoft-Windows-LAPS/Operational`.
  On a domain controller, Windows LAPS reports only local Directory Services
  Restore Mode (DSRM) account management, if enabled. Workstation actions
  do not appear here. Event 10031 means a password change attempt was
  blocked. After authentication, 10043 reports failed password rotation and
  10044 reports successful rotation and completion of the configured actions.
  Event 10044 alone does not confirm a directory backup.
  See [Microsoft's Windows LAPS event log guide](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-management-event-log).
- **DNS zone and record changes** reads `Microsoft-Windows-DNSServer/Audit`
  on a DNS server. Events 513 and 514 report zone deletion and update,
  515 and 516 report creation and deletion of an individual record,
  517 reports deletion of a record set and 518 reports node deletion.
  Events 519 and 520 report record creation and deletion through dynamic
  updates. These updates can generate considerable traffic. The **DNS Server**
  diagnostic log remains a separate task. DNS analytical events and queries
  are excluded. See [Microsoft's DNS logging guide](https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-logging-and-diagnostics).

The agent sends event metadata, plus a validated zone name and numeric
record type for DNS when available. Full messages, LAPS account names,
passwords and DNS record values (RDATA) are excluded. Enabling a log in
Windows requires separate consent. The agent leaves Windows LAPS policy
and DNS configuration unchanged. For unavailable logs, check role installation
and read permissions. Revoke log management and stop collection separately.
DC history backfills cover standard logs only. LAPS and DNS Audit are
available in live collection.

After an MSI downgrade, the server checks whether the agent supports the
assigned 7- or 9-channel format. If the agent cannot confirm support, the
server pauses that assignment and displays the reason on the agent card.
Disabled channels remain part of the assigned format. Installing a compatible
MSI restores the assignment with its saved reading positions. Events may be
missing if Windows overwrote the logs in the meantime. A new registration
requires fresh consent for Windows changes.

## Certificate template changes on a domain controller

Open **Directory object changes** in the DC agent audit settings and check
Security collection and event 5136 in the plan. Check Directory Service Changes
auditing in Windows separately. The directory owner configures a write SACL
for the relevant template attributes in the Configuration partition. Assigning
collection leaves that SACL untouched. This observation requires no agent
on the certification authority.

Select 5136 in Domain changes. For newly received events with a confirmed
template class, SLI shows the attribute category and operation without raw
values. The collapsed view links a removal to a subsequent addition only for
a unique pair within the authorized period with matching source, initiator,
operation ID, object ID and attribute. Individual events can be fragments.
Historical events without class evidence stay in the general view. These
observations cannot establish the current attribute value or certificate issuance.

Microsoft references include [event 5136](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5136)
and the [certificate template class](https://learn.microsoft.com/en-us/windows/win32/adschema/c-pkicertificatetemplate).

Class and provider matching at ingestion is case-insensitive. The report index
requires the exact provider spelling `Microsoft-Windows-Security-Auditing`.
Other capitalizations stay out of the report. The original spelling is preserved.

## Kerberos certificate mapping on a domain controller

Select **Kerberos certificate mapping** in **Windows audit** to preview collection of
39, 40 and 41 from **System**. Apply after a compatible MSI connects. The agent
collects the event ID, time, controller and Windows severity. It leaves Windows
settings under the domain administrator's control and omits certificate
subjects, issuers, serial numbers, thumbprints and account identities.

Event 39 records a missing strong mapping. Its severity distinguishes a warning
from an error. Event 40 records a rejection in compatibility mode because the
certificate predates the account. Event 41 records a rejection after a SID
mismatch. These meanings apply to the modern provider. Microsoft lists 41,
48 and 49 for Windows Server 2008 SP2 and 2008 R2 SP1. [Microsoft KB5014754](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers)

Authentication Policy events have a separate DC channel,
`Microsoft-Windows-Authentication/AuthenticationPolicyFailures-DomainController`.
Windows uses 105 and 106 for enforced denials of a TGT or service ticket, and
305 and 306 for audit-mode observations. In the Security log, a failed service
ticket request appears as 4769 with a nonzero failure code. Windows reserves 4773
and does not generate it. [Microsoft Learn on Authentication Policies](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/authentication-policies-and-authentication-policy-silos), [Microsoft Learn on event 4773](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4773)

## NTLM on the domain controller

Open **Administration → Agents → Windows audit** and select **NTLM on the
domain controller**. The agent must confirm support for the
`Microsoft-Windows-NTLM/Operational` channel. This adds only the selected
log and event IDs. Enabling the Windows log requires separate permission.
SLI leaves authentication policy unchanged. If records are absent, check
Windows updates, domain NTLM auditing and enhanced logging on the source.
An enabled log does not establish that Windows generates the relevant events.

In **AD status → NTLM**, select the domain and period. The counts represent
log records. One request may appear on several systems. The report and CSV
require the selected domain and basic identity, security and technical access.
SLI checks event access for each controller and channel. CSV requires export
permission for both AD status and the events report.

Under **Current collection and diagnostic settings**, check the assignment,
log state and check time. The agent does not measure effective NTLM logging
policies, so coverage remains partial even when records arrive. Administrators
can open **Windows audit** from a controller row. After any change, wait for
the next agent observation and refresh the report.

- **8004** records NTLM domain validation. The server is the Netlogon
  secure-channel peer. The client supplies the workstation name. The event
  alone does not confirm an accepted or rejected sign-in.
- **4022 and 4023** are inbound requests on the controller as a receiving
  server. The warning level does not determine signing.
- **4030 and 4031** cover forwarded requests on the account-domain side,
  **4032 and 4033** on the server-domain side.
- **8001** is recorded by the initiating computer. Collecting from a controller
  alone cannot show outgoing requests from all workstations.

**SIGN negotiated** and **SIGN absent** use bit `0x10` in `NegotiatedFlags`.
The `ALWAYS_SIGN` flag alone is insufficient. **Flags unreadable** means
the enhanced event lacks a verified flag value, for example because its
template version is unknown. **No coverage** applies to 8004, which lacks
this information. Without records for a period, signing is unknown. This
compatibility report does not prove that application data was signed.
The agent excludes messages, usernames, session data and authentication material.

See [Windows NTLM auditing](https://support.microsoft.com/en-us/servicing/os/windows/2025/07/overview-of-ntlm-auditing-enhancements-in-windows-11-version-24h2-and-windows-server-2025),
[signing flags in KB5135557](https://support.microsoft.com/en-us/servicing/os/windows/docs/2026/11/kb5135557-ntlm-signing-security-improvements)
and [event 8004](https://learn.microsoft.com/en-us/defender-for-identity/deploy/configure-windows-event-collection).
The signing article describes the side of 4022 differently from Microsoft's
enhanced audit table. The report uses the inbound server event template.

## Kerberos authentication policies and SMB server audit

If a legacy SLI registration has no role, open **Windows audit policy** on the
controller's card. Verify the computer and select **Confirm domain controller role**.
This keeps the policy, subscriptions and revisions intact. Wait for the agent to
verify the Windows role again and send a new report. If the registration cannot
be linked to a single source or a previous permission could resume, the card
shows the reason. Group Policy ownership is checked per log.

In **Administration → Agents → Windows audit policy**, open **Configure audit by task** on
a domain controller running a compatible SLI Windows agent. Select **Kerberos
authentication policies** or **Signing, EPA and SMBv1 on the local SMB server**.
Choose **Preview changes**, check the source and event IDs, then **Apply plan**.
Wait for the agent to report the saved revision. The preview and the channel
status show whether Windows makes each source available. For a compatible
agent, separately allow enabling a locally managed log or auditing SMBv1
attempts (3000) and signing support (3021 and 3027). The agent records each
setting before changing it and verifies the result. Group Policy,
unverified ownership and conflicting changes prevent writes. Revoke a consent
to restore the previously recorded setting, or stop collecting from **Event
collection**. The tasks keep the existing filters for other channels. Windows
policy governs SPN auditing for 3024–3026 and authentication and protocol protection.

| Log | Observations |
| --- | --- |
| `Microsoft-Windows-Authentication/AuthenticationPolicyFailures-DomainController` | **105** is an enforced refusal of a ticket-granting ticket (TGT) due to device restrictions. **106** is an enforced refusal of a service ticket due to user or device restrictions. **305** and **306** report what the policy would refuse in audit mode. |
| `Microsoft-Windows-SMBServer/Audit` | **3000** records an SMBv1 attempt. **3021** indicates a client did not advertise signing for SMB2 or SMB3. **3027** indicates signing was not enabled on an SMBv1 client. **3024**, **3025** and **3026** distinguish a missing, unrecognized or empty service principal name (SPN) in Extended Protection for Authentication (EPA) auditing. |

Authentication policies require a compatible domain and an effective policy.
Windows Server 2012 R2 introduced these policies. SMB observations depend on the
Windows release, installed updates and effective SMB audit settings. The SMB log
covers this server's own traffic. An enabled channel confirms access to the
source. The absence of events provides no evidence about authentication,
negotiated SMB versions or signing.

In **Journal**, search by event ID and check the channel on the event row.
Journal access follows existing domain, server and event scopes. The journal
retains provenance, event type and time for both recent and older observations.
Usernames, client identifiers, SPNs, messages and authentication material
are excluded.

See [Microsoft's authentication policy event reference](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/authentication-policies-and-authentication-policy-silos),
[SMB signing and EPA audit events](https://support.microsoft.com/en-us/servicing/os/windows/2025/09/support-for-audit-events-to-deploy-smb-server-hardening-smb-server-signing-smb-server-epa),
and [SMBv1 auditing](https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3).

## Workstation

Open **Configure workstation audit** in the **Windows audit policy** tab. The
server checks that the Windows workstation role is confirmed, its collection
assignment is active, and its current journal admits the selected events.
The planner shows the reason for any unavailable task. It can show the status
of PowerShell logging for diagnosis. The workstation profile in this release
cannot enable the PowerShell channel or script block logging.

1. Under **Tasks supported by the assigned log profile**, choose the required
   sign-ins, local security group changes, scheduled tasks, processes or
   external device recognition. Review the Windows settings and event IDs
   associated with each choice. The planner works within the existing
   collection assignment.
2. For **Processes**, use **Allow recording process command lines** only if
   those arguments are needed. They may contain credentials or other private
   data. You can revoke this permission in a subsequent preview while keeping
   process auditing.
3. Open **Preview changes** and choose **Apply plan**. Wait for a new agent
   check and compare the Windows values. When the card reports **Managed by
   Group Policy**, the administrator responsible for that policy reviews the
   missing Windows settings.
4. To revoke management of the workstation settings, choose **Restore Windows
   settings**, then confirm the preview. The agent restores its earlier
   settings where it still owns the change. The grant is specific to the
   registration and assigned log profile. Verify the result on the card.

Event 31017 indicates that the local SMB client rejected an insecure guest
logon. The [workstation task](agents.md#smb-client-and-rejected-guest-logons)
checks the local Windows manifest for `Microsoft-Windows-SMBClient/Security`.
[Client rejections](https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/access-denied-access-smb-file-share)
can also occur on earlier clients. The [guest logon auditing policy](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-lanmanworkstation#auditinsecureguestlogon)
applies when a client logs on as a guest. SLI leaves this policy unchanged.
The DC collection tasks leave this client channel out.

## Network Policy Server

In the standard beta, the **Remote access** module is outside the visible
product profile, and the server's current admission policy also blocks
Windows NPS event collection. An existing NPS agent card may show the reason.
The audit card does not activate the module or expand the collection
assignment.

Where a product profile and server admit an active NPS assignment, **Network
Policy Server audit** shows whether the NPS service is running and whether
**Current** covers the **Required** success and failure settings. These
settings provide Security events 6272 and 6273 for granted and denied access.
Choose **Preview enabling NPS auditing**, verify the expected Windows
setting, and choose **Apply plan**. A new verification of the policy confirms
the result. An existing GPO remains in control of settings it manages.

**Preview restoring NPS auditing** prepares a separate revocation for this
registration. Choose **Revoke permission and restore settings** to return
the agent's changes where possible. Collection continues under its current
assignment.

**RADIUS Accounting** shows the last read result for an assigned source that
the server already admits. Server role installation, Accounting paths,
and external service configuration remain with the NPS administrator.

## LDAP audit on a domain controller

In **Windows audit policy**, select **LDAP audit**, preview the plan, and check
that it adds 2889, 3039, 3074 and 3075 from **Directory Service**. A compatible
MSI must check in before you can apply the plan. The plan preserves collection
already assigned to the controller. The agent reads the LDAP registry settings
and leaves Windows settings under the control of the domain administrator.

Check the reported **LDAP interface diagnostics** level. Level 2 or above
allows Windows to log individual unsigned binds. Review the potential increase
in event volume with the controller's policy owner. An absent or unreadable
registry value is shown as unknown. [Microsoft Learn on LDAP signing](https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/enable-ldap-signing-in-windows-server)

In **AD state → LDAP audit**, select a domain and a period. The report shows
retained observations and current collection separately. Event 3039 records a
channel-binding validation failure. Events 3074 and 3075 flag compatibility
problems under enforcement. Windows version, updates, diagnostic level and
effective policy affect event availability. An empty report establishes only
that no observations were received for the selected period and scope. The
address available for 2889 can belong to a proxy or load balancer.
[Microsoft Learn on LDAP channel binding](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding)

## Other Windows roles

- **File servers.** Open **File servers → Resources** to verify, enable or
  restore auditing for a selected share with the appropriate file-audit
  access. These actions keep the owner and existing permissions. They work
  independently of the domain controller's audit scopes.
- **AD and GPO snapshots.** These read-only sources have separate assignment
  and permissions. A successful snapshot does not establish that Windows
  generated the domain change events.

See [Agents](agents.md) for installation and [Administration](admin.md) for
access and system status.

## DPAPI activity on a domain controller

In **Administration → Agents → Windows audit**, select **DPAPI activity**.
Preview event IDs 4692 and 4693 in Security. Windows changes require separate
consent. The agent must confirm support and uses the Audit DPAPI Activity
subcategory for successes and failures. If Group Policy controls the setting,
consult its administrator. When revoking consent, check the restored setting
after the next agent check-in.

**AD status → DPAPI** shows hourly counts of master key
[backup](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4692)
and [recovery](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4693)
attempts on accessible controllers. Counts include only permitted Security
events, grouped by event time in UTC hours. Missing or ambiguous audit flags
give an unknown outcome. Workstations are outside this scope. For these two
IDs the agent never requests event bodies and sends no user names or key IDs.
This view provides neither individual records nor CSV export.

Routine Windows activity can produce these events. They do not establish theft.
[Event 4662](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4662)
requires Directory Service Access auditing and a matching object SACL.
The current 4662 filter covers only replication rights. This view cannot
establish access to a domain backup key. This task does not read directory
objects or keys and makes no changes to permissions.

## SMB service name check failures on a file server

When the role is available, open File Servers → Resources and select one server.
Event 5168 concerns the entire server. Access to a single folder is insufficient.
The option requires an administrator with file audit management and Security event access,
a verified file audit assignment and a compatible agent. If the agent is too old, update it
and wait for the next check-in.

Expand “SMB service name check failure (5168)”, select collection and confirm.
At the next check-in the agent checks Windows File Share failure auditing and reads event headers.
Consult the policy owner if an external policy blocks auditing. This switch leaves Windows
settings, SPN checks and folder access unchanged. Clear the checkbox and confirm to stop.
After a file audit assignment changes, stop the previous collection and confirm a new selection.
A saved selection alone cannot confirm delivery.

[Event 5168](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5168)
records a failed SMB service name check. It identifies no folder and cannot establish an attack.
SLI keeps event counts for today and the previous six UTC dates. The latest receipt time,
source status and checkpoint belong to the assignment. No users, service names, addresses,
paths or event bodies appear in the summary. A gap or an unavailable source leaves coverage
unconfirmed. See [Windows File Share auditing](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-file-share).
Rolling back schema 594 removes this opt-in and its counters. Folder events are preserved.

## Boot configuration, integrity and device installation

On a supported domain controller, open **Agents → Windows audit** and select **Windows boot configuration**, **Image integrity failures** or **Device installation policy**. The preview adds only the selected Security event IDs. On a workstation with an admitted collection profile, add the same events in **Agents → Event collection → Edit** under **Boot, integrity and device events**. The workstation's Protection and system changes family and its event filters still apply.

- **4826** appears when Windows loads its boot configuration. Changing an audit subcategory does not generate it. SLI retains selected boot flags.
- **5038** needs failure auditing for **System Integrity**. Windows could not verify the image, which can also happen after a file or storage error. SLI omits the file path.
- **6423** records that policy denied a device installation. **6424** records that a previously denied device is now allowed. Both need success auditing for **PnP Activity**. SLI omits device instance identifiers and account information.

For 5038 and the device events, inspect the existing Windows audit state before giving separate permission for agent management. The audit screen shows the current readback after the agent checks in. To stop local changes and restore agent-owned settings, use the restore action. Existing GPO settings take precedence. Read collected events in **Journal** for the assigned source and time range. An empty result leaves both collection health and policy compliance undetermined.

These actions require a compatible Windows agent. Workstations also require the PostgreSQL 596 journal proof. Existing default assignments keep their event lists. See [4826](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4826), [5038](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5038), [6423](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-6423) and [6424](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-6424).

## Microsoft Defender status on a workstation

Open an assigned workstation under Agents and expand Microsoft Defender status in
its audit panel. Select Collect Defender summary, review the event IDs and confirm.
This requires a compatible agent, management access, access to the workstation and
its Defender channel, and security and technical field permissions. Consent applies
only to this registration and protection profile. Existing exclusions still apply.
Windows and Defender settings stay unchanged.

The [status snapshot](https://learn.microsoft.com/powershell/module/defender/get-mpcomputerstatus)
shows the engine version and available protection flags, including tamper protection.
Missing values mean unknown. Freshness lasts three check-in intervals, bounded between
15 minutes and one hour. SLI stops presenting old results as current when this period
expires or the registration or profile changes.

[Defender events](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus)
are counted independently. Event 5007 reports a configuration change without exposing its value.
Event 5013 means tamper protection blocked a change. Event 1116 reports detection, 1117 an action,
and 1118 or 1119 an action failure. These events cannot confirm removal.
For [ASR](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-windows-events),
1121 indicates a block, 1122 an audit event and 1129 a user override after a warning.

The agent reads headers only from Microsoft-Windows-Windows Defender/Operational,
covering up to 24 hours since consent. More than 128 matching events produce a partial
sample. Log loss, clearing or disabling may affect results. An empty log cannot establish
coverage. Each summary replaces the previous one. Counts from overlapping windows are
never added together. Confirming Stop summary collection removes the latest observation.
Rolling back schema 597 removes this feature’s consent and snapshots.

## Disconnecting and reconnecting workstation sessions

In Agents → Event collection → Edit, expand the advanced settings for an assigned
workstation and select Security events
[4778](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4778)
and [4779](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4779).
Save and wait for a compatible agent to acknowledge its profile. The logon family,
event filters and rate limits continue to apply. Older agents keep the earlier ID set.

Select both IDs to check event generation in Windows. Under the agent’s audit settings,
check Existing session connections. Separately confirming this task enables Success
auditing for Other Logon/Logoff Events on supported machines with sufficient rights.
Coordinate Group Policy changes with the policy owner. If SLI managed the subcategory,
restore the audit plan before removing event IDs, accounting for other tasks in the plan.
Restore the setting before downgrading the MSI. An older agent cannot read the
saved value for this subcategory. To restore it later, reinstall a compatible agent.

In the workstation journal 4778 means reconnecting to an existing session and 4779
means disconnecting. Fast user switching, Hyper-V and remote connections can all
produce these events. Only the label category is retained. An RDP-Tcp label cannot
independently confirm the protocol or a new sign-in. Unknown stays unknown. Session
names and numbers, user data, client names and addresses are omitted.

### Limits of outbound NTLM attribution

[Microsoft documents](https://support.microsoft.com/en-us/servicing/os/windows/2025/07/overview-of-ntlm-auditing-enhancements-in-windows-11-version-24h2-and-windows-server-2025)
client events 4020 and 4021 under Microsoft-Windows-NTLM/Operational on Windows 11
24H2 and later as outbound NTLM authentication attempts. The information and warning
levels do not establish Outlook involvement or disclosure of credentials. The current
workstation profile omits that log. Domain controller records alone cannot identify
the client process. Attribution would require a verified Windows event template,
separate consent and evidence of process identity.

## Firewall auditing on a workstation or domain controller

Open **Administration → Agents → Windows audit → Windows Firewall audit**.
Only the platform owner or an operator with `access.manage` can manage the plan.
Use a compatible MSI, a confirmed Windows role and an active module. A workstation
also needs a linked source. Enrollment leaves these tasks off.

1. Under **Windows audit settings**, select the entries required by the table below.
   Select **Review Windows changes** and compare the current and resulting values.
   **Allow Windows changes** grants consent for this agent registration. The agent
   saves prior values, adds only missing audit flags and checks the result.
2. Wait for a fresh report for the new revision. To collect from the Firewall log,
   the agent must confirm it is enabled. Ask the policy owner to handle GPO-managed settings.
3. On a workstation, select tasks in **Event collection in SLI**. On a controller,
   use the DC audit task list. Review event IDs and confirm the collection plan.
   Windows settings stay unchanged. Workstations send up to 60 events of type
   `5157` per rate window, which defaults to 60 seconds. Diagnostics record drops.
4. To stop collecting events from a workstation, clear the corresponding boxes
   and confirm the new collection plan. For a partial subscription, use a separate
   checkbox to add the remaining IDs. To withdraw Windows management consent,
   select **Review restoration plan**, then **Revoke consent and restore**.
   Wait for agent confirmation. The agent restores only settings it changed that
   still match the applied values. It skips external changes and stops if the
   registration changed or policy ownership is unclear.

| Task and source | Included events | Required Windows setting |
| --- | --- | --- |
| Firewall policy and errors, `Security` | `4954` applied Group Policy, `4957` rejected rule, `4958` rule referring to an unavailable component, `5027` policy read failure, `5028` policy parse failure | MPSSVC Rule-Level Policy Change (success and failure) and Other System Events (failure) |
| Connections blocked by Windows Filtering Platform, `Security` | `5157` records a blocked connection. Volume depends on traffic and local policy. | Filtering Platform Connection (failure) |
| Firewall rule and profile changes, `Microsoft-Windows-Windows Firewall With Advanced Security/Firewall` | `2004`/`2097` addition, `2005` edit, `2006` deletion, `2008` applied Group Policy, `2009` failed to load Group Policy, `2010` profile change, `2032` defaults restored, `2033` rules removed from a policy store, `2084` failure applying a rule that uses dynamic addresses | The provider channel must be available and enabled. Event templates and availability vary by Windows version. |

SLI leaves firewall rules, profiles and Group Policy unchanged. Request a new preview
if the operator, assignment or observed settings change.
[Microsoft Advanced Audit Policy](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration)

The inclusive `2004–2097` range crosses provider channels and templates. This
profile collects the explicit IDs in the table. It excludes FirewallVerbose,
ConnectionSecurity (IPsec), ConnectionSecurityVerbose, Network Isolation and
System identities, as well as other events in the Firewall channel. Event `2011`
concerns a notification and cannot stand in for `5157`. `2042` from the firewall
provider belongs to System. Older code `2042` from Active Directory Domain Services
has a separate meaning. Connection successes such as `5156` and packet drops
such as `5152` remain outside this profile.
[Microsoft Filtering Platform Connection audit](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-filtering-platform-connection)

The event journal keeps the source, time and event identity. On known templates
it also keeps the numeric error code, or the direction and protocol for `5157`.
Accounts, rule text, application paths, endpoint addresses and ports are omitted.
Observations contribute to firewall review (I33). There is no new installed Sigma
rule for firewall activity (I44). A quiet journal can reflect scope, Windows audit
settings, unsupported templates or an absence of matching events.

Before reverting to an older MSI, revoke consent and wait for verified restoration.
If the workstation only added `Security` events, the older agent receives its profile
without those IDs. After the Firewall log has been selected, the signed bookmark
may contain an eighth channel. Even after deselection, the server suspends the
workstation module for an incompatible MSI, preserves the bookmark and displays a
warning. Install a compatible agent to resume collection or finish pending restoration.
