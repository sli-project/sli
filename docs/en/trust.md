# Trust and package verification

[Русская версия](../ru/trust.md) · [Guides](README.md)

## What runs on a domain controller

The Windows MSI installs the `SLIAgentNet` service as `LocalSystem`. Run the
installation from a 64-bit elevated PowerShell session on the intended DC.
The service connects outbound over HTTPS to the configured SLI origin. The
enrollment command includes the server CA fingerprint, the expected MSI hash
and a short-lived enrollment secret. Treat that command as a credential. The
agent stores its private key using Windows DPAPI and protects its local state
with filesystem permissions. After enrollment, the agent authenticates with a
client certificate and signs collection packets. [Agent setup](agents.md) · [Protocol](../../agent-dotnet/PROTOCOL.md)

The assigned policy controls which Windows logs the service reads and which
event IDs it sends. The public `beta-1` archive assigns three channels to new
DCs. Builds with server migration 586 assign six to new DCs when used with a
compatible agent. Check existing assignments before using a newly enabled
channel as evidence. [Collection policy and channels](agents.md#collection-policy)
AD and Group Policy
snapshots are separate assignments restricted to approved domain scope. The
local buffer can hold pending batches during an outage. Use the connection and
data timestamps, accepted records and per-channel diagnostics together to
assess coverage.

## Windows auditing and data scope

The enrollment form offers **Configure auditing automatically**. Review the choice before
creating the command. In **Agents**, open the controller's Windows audit tab
to compare the effective audit settings with those required by the checks.
An administrator can leave Windows policy changes to the domain policy owner
and have SLI read the logs that Windows already provides. A `managed_by_gpo`
status means the setting needs review in the controlling Windows policy.
Domain-root object auditing requires separate consent. Coordinate any changes
to audit settings with the domain owner and recheck what Windows reports.

Availability depends on enabled channels, log retention, applied Windows
policy and read access. A broadened event list cannot recover records that
Windows never wrote or has already overwritten. Treat account names, source
addresses, object identifiers and retained event payloads as operational data.
Grant access only to operators who need the corresponding domain and evidence.

## What is verified

| Item | Verification |
| --- | --- |
| Debian beta archive | Use the archive and `SHA256SUMS` from the same GitHub prerelease. Compare the SHA-256 digest before extraction. The kit installer also checks its manifest, packages and files against its internal digests. The published beta archive and checksum file carry no detached project signature. |
| Windows MSI in the beta kit | The standard build computes a SHA-256 digest for the MSI. The standard MSI has no Authenticode signature. The generated enrollment script verifies TLS, the server CA fingerprint, the expected MSI hash and, when supplied, the product version. If a site supplies a signed MSI, the script requires its Authenticode status to be valid. |
| Agent collection packets | The agent signs the packet and the server verifies the signature and the bound client identity. This assures the identity and integrity of a received packet under the trust established during enrollment. |

To inspect the MSI manually, follow [Verify an MSI download](agents.md#verify-an-msi-download).
Check that the URL, release tag and server belong to the installation you
intended to use. Keep verification within your organization's release policy.

Do you need to disclose a security issue privately? Follow the [security policy](../../SECURITY.md).
