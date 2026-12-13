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
