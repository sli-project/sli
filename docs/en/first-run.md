# From installation to the first SLI data

[Русская версия](../ru/first-run.md) · [Guides](README.md)

You need a clean Debian 13 amd64 server and one Windows domain controller that can reach the server over HTTPS.

1. [Install the server](../install/SERVER_INSTALL.en.md), open the address printed by the setup and set your own password.
2. Open **Agents → Add agent** and download the agent. Run the installer on the domain controller as administrator.
3. Wait until the controller appears in **Agents**. **Last contact** shows when it last reached the server.
4. Open **System status**. The **First run** section shows when the first data arrived.
5. Open **Event journal** and select the last hour. Records from the controller should be there.
6. Open **Notifications → Channels**, add email or Telegram and press **Send test**.

After that, add the other controllers, file servers and workstations in the same way.

## If something does not appear

- **The controller is not in the list.** Check that the server address opens in a browser on the controller. [Agent checks](troubleshooting.md#agent-checks)
- **The controller is in the list, but there is no data.** Open its card and check the message about event collection. [Agent checks](troubleshooting.md#agent-checks)
- **Some checks have no data.** The Windows auditing they need may be off or controlled by Group Policy. [Windows auditing](windows-audit.md)

[Agents](agents.md) · [Notifications](admin.md#telegram-notifications) · [Backups](upgrade.md#native-backups)
