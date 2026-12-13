using System.Net;
using System.Net.Sockets;
using System.Xml.Linq;

namespace Sli.Agent.Core;

public static class DcLdapAudit
{
    public const string Group = "ldap_audit";
    public const string Channel = "Directory Service";
    public const string Provider = "Microsoft-Windows-ActiveDirectory_DomainService";
    public const string SupportHeader = "X-SLI-DC-LDAP-Audit";
    public const string ReportKey = "dc_ldap_audit";
    public static readonly int[] EventIds = [2889, 3039, 3074, 3075];
    private static readonly XNamespace Ns = EventXml.Namespace;

    public sealed record RegistryObservation(int? InterfaceEvents, int? Signing, int? ChannelBinding);

    public static bool Matches(int eventId, string? channel, string? provider) => EventIds.Contains(eventId)
        && string.Equals(channel, Channel, StringComparison.OrdinalIgnoreCase)
        && string.Equals(provider, Provider, StringComparison.OrdinalIgnoreCase);

    // Windows 2889 has three positional values: client endpoint, attempted
    // identity and bind type. Unknown layouts and CBT events retain provenance only.
    public static (string? ClientIp, string? BindType) Observe(XElement root)
    {
        var values = BindFields(root);
        if (values is not [var endpoint, _, var bind]) return (null, null);
        return (ClientIp(endpoint.Value), bind.Value is "0" or "1" ? bind.Value : null);
    }

    public static string Minimize(XElement root)
    {
        var safe = EventXml.KeepSystemEvidence(root);
        if (BindFields(root) is [var endpoint, _, var bind])
            safe.Add(new XElement(Ns + "EventData",
                new XElement(Ns + "Data", ClientIp(endpoint.Value) is null ? "" : endpoint.Value),
                new XElement(Ns + "Data"), new XElement(Ns + "Data", bind.Value is "0" or "1" ? bind.Value : "")));
        return safe.ToString(SaveOptions.DisableFormatting);

    }

    private static XElement[] BindFields(XElement root)
    {
        if (root.Element(Ns + "System")?.Element(Ns + "EventID")?.Value != "2889") return [];
        if (root.Elements(Ns + "EventData").Take(2).ToArray() is not [var payload]) return [];
        var entries = payload.Elements().Take(4).ToArray();
        return entries.Length == 3 && entries.All(e => e.Name == Ns + "Data" && !e.HasAttributes && !e.HasElements)
            ? entries : [];
    }

    private static string? ClientIp(string endpoint)
    {
        if (endpoint.Length is 0 or > 64 || endpoint.Contains('%') || !IPEndPoint.TryParse(endpoint, out var parsed)
            || parsed.Port == 0) return null;
        if (endpoint[0] != '[')
        {
            // IPEndPoint accepts some abbreviated and non-decimal IPv4 forms.
            // Require the canonical IPv4 prefix and reject unbracketed IPv6.
            if (parsed.AddressFamily != AddressFamily.InterNetwork || !endpoint.StartsWith(parsed.Address + ":", StringComparison.Ordinal))
                return null;
        }
        else if (parsed.AddressFamily != AddressFamily.InterNetworkV6) return null;
        return (parsed.Address.IsIPv4MappedToIPv6 ? parsed.Address.MapToIPv4() : parsed.Address).ToString();
    }
}
