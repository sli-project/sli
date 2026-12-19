using System.Text.Json;
using System.Text.Json.Nodes;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

/// <summary>
/// The cursor token of <c>sli.windows.ad-dc</c>: one durable position for all channels plus the rotation pointer.
/// The server parses it with the same rules, so a malformed token is refused there.
/// </summary>
public sealed class DcCursor
{
    public const string Strategy = "bookmark";
    public const int LegacyChannelCount = 3;
    // Append channels: existing checkpoints retain their original rotation indices.
    public static readonly IReadOnlyList<string> Channels = ["Security", "System", "Directory Service",
        "Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-TaskScheduler/Operational", "DNS Server"];

    // DFS Replication is selected explicitly; it is never part of the default rotation.
    public const string DfsReplication = "DFS Replication";
    public static readonly IReadOnlyList<string> DfsChannels = [.. Channels, DfsReplication];
    public const string Laps = "Microsoft-Windows-LAPS/Operational";
    public const string DnsAudit = "Microsoft-Windows-DNSServer/Audit";
    public static readonly IReadOnlyList<string> SupportedChannels = [.. DfsChannels, Laps, DnsAudit];

    // A named extension never adds unrelated channels to a signed 3/6/7/9 core.
    // Keep this list append-only. Cursor indices follow this registration order.
    public const string Ntlm = "Microsoft-Windows-NTLM/Operational";
    public const string AuthenticationPolicy = "Microsoft-Windows-Authentication/AuthenticationPolicyFailures-DomainController";
    public const string SmbAudit = "Microsoft-Windows-SMBServer/Audit";
    public const string PrintAdmin = "Microsoft-Windows-PrintService/Admin";
    private static readonly IReadOnlyList<string> AuthSmbRotation = [.. SupportedChannels, Ntlm, AuthenticationPolicy, SmbAudit];
    private static readonly IReadOnlyList<string> FirewallRotation = [.. AuthSmbRotation, DcFirewallAudit.Channel];
    public static readonly IReadOnlyList<string> Extensions = [Ntlm, AuthenticationPolicy, SmbAudit, DcFirewallAudit.Channel, PrintAdmin];
    public static bool AuthSmbLog(string? channel) => channel is AuthenticationPolicy or SmbAudit;
    public static bool FixedPositionLog(string? channel) => AuthSmbLog(channel) || channel is DcFirewallAudit.Channel or PrintAdmin;
    public static readonly IReadOnlyList<string> AllChannels = [.. SupportedChannels, .. Extensions];
    public static bool NineChannelLog(string? channel) => channel is Laps or DnsAudit;
    public static bool Optional(string? channel) => NineChannelLog(channel) || channel == Ntlm || FixedPositionLog(channel);

    // The first extension used a contiguous rotation relative to its signed core.
    // New extension positions are fixed, including gaps for unassigned logs.
    public static IReadOnlyList<string> Rotation(IReadOnlyList<string> signedShape) =>
        signedShape.Contains(PrintAdmin) ? AllChannels : signedShape.Contains(DcFirewallAudit.Channel) ? FirewallRotation : signedShape.Any(AuthSmbLog) ? AuthSmbRotation : signedShape;

    public int Next { get; set; }

    public Dictionary<string, ChannelProgress> Progress { get; } = [];

    public static DcCursor Parse(Cursor cursor)
    {
        static AgentException Invalid() => new("agent_ad_dc_cursor_invalid");

        if (cursor.Strategy != Strategy) throw Invalid();
        var state = new DcCursor();
        if (cursor.Token.Length == 0) return state;
        JsonNode? root;
        try
        {
            root = JsonNode.Parse(cursor.Token);
        }
        catch (JsonException)
        {
            throw Invalid();
        }
        if (root is not JsonObject obj || !JsonRead.HasExactly(obj, "next", "channels") || !JsonRead.TryInteger(obj["next"], out var next)
            || next < 0 || next >= AllChannels.Count || obj["channels"] is not JsonObject channels
            || next >= Channels.Count && !channels.ContainsKey(AllChannels[(int)next - 1])) throw Invalid();
        state.Next = (int)next;
        foreach (var (name, progress) in channels)
        {
            if (!AllChannels.Contains(name)) throw Invalid();
            state.Progress[name] = ChannelProgress.FromJson(progress);
        }
        return state;
    }

    public JsonObject ToJson()
    {
        var channels = new JsonObject();
        foreach (var (name, progress) in Progress) channels[name] = progress.ToJson();
        return new JsonObject { ["next"] = Next, ["channels"] = channels };
    }

    /// <summary>The token, at most 4096 characters (<c>agent_ad_dc_cursor_size_limit</c>).</summary>
    public Cursor ToCursor()
    {
        var token = CanonicalJson.Serialize(ToJson());
        if (token.Length > Cursor.MaxTokenCodePoints) throw new AgentException("agent_ad_dc_cursor_size_limit");
        return new Cursor(Strategy, token);
    }
}
