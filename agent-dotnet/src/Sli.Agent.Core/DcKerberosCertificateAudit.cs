using System.Xml.Linq;

namespace Sli.Agent.Core;

public static class DcKerberosCertificateAudit
{
    public const string Group = "kerberos_certificates";
    public const string Channel = "System";
    public const string Provider = "Microsoft-Windows-Kerberos-Key-Distribution-Center";
    public const string SupportHeader = "X-SLI-DC-Kerberos-Certificate-Audit";
    public const string CapabilityKey = "dc_kerberos_certificate_audit_v1";
    public static readonly int[] EventIds = [39, 40, 41];

    // Collect the manifested provider. The legacy Kdcsvc event number 41
    // can have a different meaning on Windows Server 2008 / 2008 R2.
    public static bool Matches(int id, string? channel, string? provider) => EventIds.Contains(id)
        && string.Equals(channel, Channel, StringComparison.Ordinal)
        && string.Equals(provider, Provider, StringComparison.OrdinalIgnoreCase);

    public static string Minimize(XElement root) => EventXml.KeepSystemEvidence(root).ToString(SaveOptions.DisableFormatting);
}
