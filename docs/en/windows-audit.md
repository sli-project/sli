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

## Other Windows roles

- **Workstations.** With the workstation module enabled, use the audit card
  to inspect its five requirement families and enable or restore the current
  Windows settings. The agent actions menu asks for separate consent to
  include process command lines. The DC task planner applies only to a DC.
- **File servers.** Open **File servers → Resources** to verify, enable or
  restore auditing for a selected share with the appropriate file-audit
  access. These actions keep the owner and existing permissions. They work
  independently of the domain controller's audit scopes.
- **NPS.** Where NPS collection is assigned, **Event collection** shows available
  streams. The NPS collector can supply authentication events or configured
  RADIUS Accounting records. Windows audit subcategory changes and setup of
  RADIUS Accounting currently remain with the NPS administrator.
- **AD and GPO snapshots.** These read-only sources have separate assignment
  and permissions. A successful snapshot does not establish that Windows
  generated the domain change events.

See [Agents](agents.md) for installation and [Administration](admin.md) for
access and system status.
