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
