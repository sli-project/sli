using System.Text.Json.Nodes;

namespace Sli.Agent.Core;

public static class WorkstationFirewall
{
    public const string Extension = "firewall_channel_bookmark";
    public const string ModuleVersion = "1.2.0";
    public const string Family = "protection";
    public const string BlockEventKey = "5157";
    public const int DefaultBlocksPerWindow = 60;

    public static bool HasOperationalBookmark(JsonObject? config) => config?[Extension]?.GetValue<bool>() == true;
    public static bool IsEvent(int id) => DcFirewallAudit.EventIds.Contains(id);
    public static int[] RequestedIds(JsonObject? config) => (config?["allow_event_ids"] as JsonArray ?? [])
        .OfType<JsonValue>().Where(item => item.TryGetValue<int>(out var id) && IsEvent(id)).Select(item => item.GetValue<int>()).ToArray();
}
