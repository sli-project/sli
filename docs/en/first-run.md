# From installation to the first SLI data

[Русская версия](../ru/first-run.md) · [Guides](README.md)

For a first installation, prepare a clean Debian 13 amd64 host and a Windows domain controller approved for the check. You need sudo on Debian, Windows administrator access, and connectivity from the controller to the SLI HTTPS address. If an observer joins the check, the administrator performs the installation and any policy changes.

## Choose a compatible kit

Use the MSI provided by the server from the kit you chose. Check the release and commit in **System status**, then check the MSI version on the agent card after enrollment. Verify the build source, installed kit, and event delivery separately.

| Kit | What to verify |
| --- | --- |
| Public `beta-1` archive | A new DC registration receives Security, System, and Directory Service. One permitted Security event is enough for the first pass. |
| Installed build with schema 586 and a compatible MSI | New assignments also include PowerShell Operational, Task Scheduler Operational, and DNS Server. Existing three-channel assignments are retained. Verify channel availability and actual Windows records on the DC. |
| Installed build with schema 588 and the MSI from that kit | Assign DFS Replication explicitly to the intended controllers. Confirm delivery from the existing channels before extending collection. Check for DFSR events 4012 and 2213 if Windows has written them. |
| DC audit plan from #818 | The screen requires a build with this feature, a compatible MSI, and a fresh agent check. Schema 588 alone does not establish availability. The public `beta-1` kit uses the previous configuration workflow. |

[Enroll and update the Windows agent](agents.md) · [Package verification](trust.md)

## Confirm the first processed data

1. Download the archive and `SHA256SUMS` from the same release, verify them, and follow the installation guide. Wait for setup to succeed, open the printed HTTPS address using the trusted CA, and complete the initial password change. Check the installed build in **System status**. [Installation and first sign-in](install.md)
2. As the platform owner or a user with `access.manage`, create a command for one agent. Use an HTTPS address the controller can reach and the MSI from this kit. For a first pass with Windows auditing already configured, leave automatic Windows changes off. Run the command on the controller in elevated 64-bit PowerShell. Record only the elapsed time. [Agent registration](agents.md#register-the-agent)
3. Find the new registration in **Agents** and check **Last contact**. Open **System status**. While the **First run** section is visible, check for **Completed** and a timestamp on the **First data** row. In **Sources**, check **Latest data** for that specific source, even after the first-run section disappears. If contact is recent and data is still missing, check the applied policy revision, channel diagnostics, and packet processing. [Agent checks](troubleshooting.md#agent-checks)
4. Open **Event journal**, select the domain, controller, and a period that includes the check. Find an ordinary record that Windows wrote after enrollment and that the collection assignment permits. Compare the time, channel, and event ID. If the record is absent, check your access scope, the Windows log, and the permitted event IDs. AD and GPO snapshots have separate assignments. [Event journal](screens/event-journal.md)
5. If the check includes Telegram, use an approved test chat. Open **Notifications → Channels**, select **Send test**, and compare the delivery entry with the message in the chat. Record it separately from event ingestion and delivery of real findings. [Telegram notifications](admin.md#telegram-notifications)

## Check consent for Windows auditing

In a build with the #818 planner, open **Agents → intended DC → Windows audit policy**. If the card asks for an upgrade or a new check, wait for the compatible MSI, fresh contact, and acknowledgment of the assigned revision. A preview is enough to check the plan. Apply changes only on the approved controller.

- Collection of channels and event IDs can be assigned independently of Windows changes. Leave OS changes off when reading events Windows already writes. Review the separate permissions for changing audit subcategories, enabling channels, capturing command lines, logging PowerShell script blocks, and logging the `ActiveDirectory` and `GroupPolicy` modules. Each offered SACL scope requires consent. These scopes are the domain root, Group Policy containers, and use of domain replication rights.
- Compare the permissions and scope in the preview before saving. After applying, wait for acknowledgment and a fresh readback of Windows settings. If a setting is **Managed by Group Policy**, compare its current and required values with the GPO owner. A replacement registration retains collection and requires fresh consent for Windows changes.
- For a rollback drill, use the Windows settings restore action on the test agent's card. After its next check, review the restore status and the active collection assignment. Restoration covers settings the agent changed and still controls.

[Windows audit in a compatible build](windows-audit.md)

## Run a restore drill

Use the kit and data from the test installation. Prepare a mounted backup volume and a drill workspace separate from the live database. Check the space requirement in the guide and create a successful backup. Record its `backup_id` on the server for verification. Start the supported `sli-backup-drill.service` check. It starts an isolated PostgreSQL instance. Do not use `sli-restore` on a running server for this drill.

After the drill, compare the expected `backup_id`, the completion time from this run, and the SHA-256 of that backup's `manifest.json` with `drill-result.json`. Success requires `status=restore_verified`, `terminal=true`, and `databases_stopped=true`. If the intended volume is unavailable or space is insufficient, pause until storage is ready. [Native backups and restore drill](upgrade.md#run-a-restore-drill)

## Observation form for three administrators

Use one copy for each independent run. Record run number 1, 2, or 3, the release, MSI version, and schema if displayed. Record elapsed minutes from the start. Use “passed”, “stopped”, or “skipped” for the result.

| Step | Minutes | Result | Where you got stuck and what helped |
| --- | --- | --- | --- |
| Archive verification and first sign-in | | | |
| Agent enrollment and first contact | | | |
| First data for the source and a journal record | | | |
| Compatibility check and audit preview, if available | | | |
| Restore drill, if included in this run | | | |
| Test message received, if included in this run | | | |

Record the last completed step, a short description of the status, and whether you needed help. Leave names, usernames, domains, IP addresses, enrollment commands, passwords, tokens, event contents, and diagnostics exports out of the form. Describe a problem in neutral terms, for example “I saw recent contact but could not find first data.”
