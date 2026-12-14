using System.Text.Json.Nodes;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

// Read only the rejection event. No guest, authentication, signing or encryption setting is involved.
public static class WorkstationSmbClient
{
    public const string Header = "X-SLI-Workstation-Smb-Client";
    public const string Capability = "workstation_smb_client_v1";
    public const string Key = "smb_client";
    public const string Provider = "Microsoft-Windows-SMBClient";
    public const string Channel = Provider + "/Security";
    public const int Rejected = 31017;
    public const int Error = 2;

    // The manifest of the installed provider supplies the version. A second definition is ambiguous.
    public static int? ManifestVersion(IEnumerable<(long Id, string? Channel, int? Version, int? Level)> events)
    {
        var definitions = events.Where(item => item.Id == Rejected && SameChannel(item.Channel)).Take(2).ToArray();
        return definitions is [{ Level: Error, Version: >= 0 and <= byte.MaxValue } entry] ? entry.Version : null;
    }

    public static bool SameChannel(string? channel) => string.Equals(channel, Channel, StringComparison.OrdinalIgnoreCase);
    public static bool Version(JsonNode? node, out int? version)
    {
        version = null;
        if (node is null) return true;
        if (!JsonRead.TryInteger(node, out var n) || n < 0 || n > byte.MaxValue) return false;
        version = (int)n;
        return true;
    }
}
