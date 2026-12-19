using System.Text.Json;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;

namespace Sli.Server.Agents.Ingress;

// Local annotation on a receipt, never part of the signed envelope or the delivery response.
// Keep ordinals fixed even when the signed rotation changes. See migration 607.
internal static class AgentDcGap
{
    internal const string Available = """
        exists(select from pg_catalog.pg_attribute
               where attrelid='public.sli_agent_receipts'::regclass and attname='dc_gap607'
                 and atttypid='smallint'::regtype and not attisdropped)
        """;
    private static readonly string[] Channels = [
        "Security", "System", "Directory Service", "Microsoft-Windows-PowerShell/Operational",
        "Microsoft-Windows-TaskScheduler/Operational", "DNS Server", DcCursor.DfsReplication,
        DcCursor.Laps, DcCursor.DnsAudit, DcCursor.Ntlm, DcCursor.AuthenticationPolicy, DcCursor.SmbAudit,
        DcFirewallAudit.Channel, DcCursor.PrintAdmin
    ];
    internal const int ReadError = 1, Reset = 2, Recovered = 4, Transport = 8;
    private const int ChannelShift = 11, MarkerShift = 4, ReasonMask = (1 << ChannelShift) - 1;
    internal static int Markers(short code) => (code & ReasonMask) >> MarkerShift;
    internal static string? Channel(short code) => (uint)(code >> ChannelShift) < Channels.Length
        ? Channels[code >> ChannelShift] : null;

    internal static bool Valid(short code, long records, long filtered, long? lost)
    {
        int markers = Markers(code);
        return Channel(code) is not null && (code & ReasonMask) != 0
            && records is >= 0 and <= 128 && filtered >= markers && filtered <= 128 - records
            && markers <= CollectionPacket.MaxOversizedMarkers
            && ((code & ReadError) == 0 || records + filtered == 0)
            && ((code & Recovered) == 0 || (code & (ReadError | Reset)) == 0)
            && ((code & (ReasonMask & ~Transport)) == 0 ? lost == 0 : lost is null);
    }

    // Called only after AgentAdDcValidator has checked the header, context, markers and cursor.
    internal static short? ForValidatedPacket(Envelope envelope, JsonObject packet, bool transport)
    {
        if (envelope.ModuleId != AgentAdDcValidator.Live || envelope.ContinuityState != "gap") return null;
        if (packet["context"]?["ad_dc"] is not JsonObject context
            || !JsonRead.TryString(packet["header"]?["channel"], out var channel)) return null;
        int index = Array.IndexOf(Channels, channel);
        if (index < 0) return null;
        int markers = (context["oversized_records"] as JsonArray)?.Count ?? 0;
        if (markers > CollectionPacket.MaxOversizedMarkers) return null;
        int code = (index << ChannelShift) | (markers << MarkerShift);
        if (context["read_error"] is not null) code |= ReadError;
        if (context["channel_reset"]?.GetValue<bool>() == true) code |= Reset;
        if (context["bookmark_recovered"]?.GetValue<bool>() == true) code |= Recovered;
        if (transport) code |= Transport;
        return Valid((short)code, envelope.RecordCount, envelope.FilteredCount, envelope.LostCount)
            ? (short)code : null;
    }

    // The first nine cursor slots have stable predecessors. A wrapped cursor
    // or an extension without its original assignment can be ambiguous.
    internal static string? LegacyChannel(string? token)
    {
        if (string.IsNullOrEmpty(token) || JsonRead.CodePoints(token) > Cursor.MaxTokenCodePoints) return null;
        try
        {
            var cursor = DcCursor.Parse(new Cursor(DcCursor.Strategy, token));
            if (cursor.Next is < 1 or > 9) return null;
            string channel = Channels[cursor.Next - 1];
            return cursor.Progress.ContainsKey(channel) ? channel : null;
        }
        catch (Exception error) when (error is AgentException or ProtocolException or JsonException or InvalidOperationException or ArgumentException)
        {
            return null;
        }
    }
}
