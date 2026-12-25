using System.Text.Json.Nodes;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

/// <summary>
/// The normalized module configuration of <c>sli.windows.ad-dc</c>. The server hands it over already normalized
/// (<c>server/sli/plugins/ad/agent_policy.py: build_ad_policy</c>) and compares the packet's context with it.
/// </summary>
public sealed record AdDcConfig(
    string SourceName,
    string ConnectAddress,
    string PolicyRevision,
    int BatchSize,
    IReadOnlyDictionary<string, string> ChannelGenerations,
    IReadOnlyDictionary<string, bool> Channels,
    IReadOnlyList<int>? AllowEventIds,
    int? InitialReadHours)
{
    /// <summary>The channels named by the normalized policy in rotation order.</summary>
    public IReadOnlyList<string> RotationChannels => DcCursor.AllChannels.Where(Channels.ContainsKey).ToList();

    public const int MaxPayloadBytes = 44 * 1024;
    /// <summary>The largest single record that fits an otherwise empty packet; a bigger one is reported as a marker.</summary>
    public const int MaxRecordBytes = MaxPayloadBytes - 4096 - 2;
    public const int MaxOversizedMarkers = CollectionPacket.MaxOversizedMarkers;
    public const int HistoryMaxBatchSize = 4;
    public const string OversizedReason = "agent_ad_dc_event_size_limit";
    // Local PostgreSQL capacity: 8-event packets reach 1124 packets/minute.
    // Add 20% and round up to a 16-packet catch-up cycle: 1360/minute.
    public const int DefaultRateLimitPerMinute = 1360;
    private static readonly string[] Allowed =
        ["source_name", "connect_address", "policy_revision", "batch_size", "channel_generations", "channels", "allow_event_ids", "initial_read_hours"];
    private static readonly string[] AllowedHistory = [.. Allowed, "history_before_utc"];

    public string? HistoryBeforeUtc { get; init; }

    public static IReadOnlyList<string> PolicyChannels(JsonObject? configured)
    {
        if (configured is null) return DcCursor.Channels;
        var legacy = DcCursor.Channels.Take(DcCursor.LegacyChannelCount).ToArray();
        var extra = DcCursor.Extensions.Where(configured.ContainsKey).ToArray();
        var core = configured.Any(p => DcCursor.NineChannelLog(p.Key)) ? DcCursor.SupportedChannels
            : configured.ContainsKey(DcCursor.DfsReplication) ? DcCursor.DfsChannels
            : configured.Count - extra.Length == legacy.Length && legacy.All(configured.ContainsKey) ? legacy : DcCursor.Channels;
        return extra.Length == 0 ? core : [.. core, .. extra];
    }

    /// <summary><c>null</c> means <c>"all"</c>: no lower time bound on the first read.</summary>
    public static AdDcConfig Parse(JsonObject? config, EventCatalog catalog) => ParseCore(config, catalog, history: false);

    public static AdDcConfig ParseHistory(JsonObject? config, EventCatalog catalog) => ParseCore(config, catalog, history: true);

    private static AdDcConfig ParseCore(JsonObject? config, EventCatalog catalog, bool history)
    {
        static AgentException Invalid() => new("agent_ad_dc_config_invalid");

        config ??= [];
        var allowed = history ? AllowedHistory : Allowed;
        if (config.Any(pair => !allowed.Contains(pair.Key))) throw Invalid();

        string? historyBefore = null;
        if (history)
        {
            if (!JsonRead.TryString(config["history_before_utc"], out historyBefore)
                || string.IsNullOrWhiteSpace(historyBefore)
                || JsonRead.CodePoints(historyBefore) > 64
                || !Iso8601.TryParseUtc(historyBefore, out _))
                throw Invalid();
        }

        string Text(string name, string? fallback = null)
        {
            if (!config.ContainsKey(name) && fallback is not null) return fallback;
            if (!JsonRead.TryString(config[name], out var value) || string.IsNullOrWhiteSpace(value) || JsonRead.CodePoints(value) > 128) throw Invalid();
            return value;
        }

        var source = Text("source_name");
        var address = Text("connect_address");
        var revision = Text("policy_revision", "1");
        var batch = 32;
        if (config.ContainsKey("batch_size"))
        {
            if (!JsonRead.TryInteger(config["batch_size"], out var value) || value < 1 || value > 128) throw Invalid();
            batch = (int)value;
        }
        if (history) batch = Math.Min(batch, HistoryMaxBatchSize);
        int? hours = history ? null : 24;
        if (config.ContainsKey("initial_read_hours"))
        {
            if (JsonRead.TryString(config["initial_read_hours"], out var all) && all == "all") hours = null;
            else if (JsonRead.TryInteger(config["initial_read_hours"], out var value) && value >= 0 && value <= 876000) hours = (int)value;
            else throw Invalid();
        }
        var generations = new Dictionary<string, string>();
        if (config.ContainsKey("channel_generations"))
        {
            if (config["channel_generations"] is not JsonObject items) throw Invalid();
            foreach (var (channel, generation) in items)
            {
                if (!DcCursor.AllChannels.Contains(channel) || !JsonRead.TryString(generation, out var text) || string.IsNullOrWhiteSpace(text) || JsonRead.CodePoints(text) > 128) throw Invalid();
                generations[channel] = text;
            }
        }
        var channelConfig = config["channels"] as JsonObject;
        if (config.ContainsKey("channels") && channelConfig is null) throw Invalid();
        // Preserve the signed shape of legacy policies. The extra channels stay disabled.
        var shape = PolicyChannels(channelConfig);
        if ((shape.Any(DcCursor.NineChannelLog) || shape.Any(DcCursor.Extensions.Contains))
            && channelConfig?.Count != shape.Count) throw Invalid();
        var channels = shape.ToDictionary(name => name, name => !DcCursor.Optional(name));
        if (channelConfig is not null)
        {
            foreach (var (channel, enabled) in channelConfig)
            {
                if (!channels.ContainsKey(channel) || enabled is not JsonValue flag
                    || flag.GetValueKind() is not (System.Text.Json.JsonValueKind.True or System.Text.Json.JsonValueKind.False)) throw Invalid();
                channels[channel] = flag.GetValue<bool>();
            }
        }
        if (generations.Keys.Any(name => (DcCursor.Optional(name) || name == DcCursor.DfsReplication) && !channels.ContainsKey(name)))
            throw Invalid();
        List<int>? allow = null;
        if (config.ContainsKey("allow_event_ids") && !JsonRead.IsNull(config["allow_event_ids"]))
        {
            if (config["allow_event_ids"] is not JsonArray list || list.Count > 512) throw Invalid();
            allow = [];
            foreach (var item in list)
            {
                if (!JsonRead.TryInteger(item, out var id) || id < int.MinValue || id > int.MaxValue || !catalog.KnownEventIds.Contains((int)id)) throw Invalid();
                allow.Add((int)id);
            }
        }
        return new AdDcConfig(source, address, revision, batch, generations, channels, allow, hours)
        {
            HistoryBeforeUtc = historyBefore,
        };
    }

    /// <summary>Shape of the Python <c>module.config</c>, used to compare with the server's policy.</summary>
    public JsonObject ToJson()
    {
        var json = new JsonObject
        {
            ["source_name"] = SourceName,
            ["connect_address"] = ConnectAddress,
            ["policy_revision"] = PolicyRevision,
            ["batch_size"] = BatchSize,
            ["channel_generations"] = Sorted(ChannelGenerations, value => JsonValue.Create(value)),
            ["channels"] = Sorted(Channels, value => JsonValue.Create(value)),
            ["allow_event_ids"] = AllowEventIds is null ? null : new JsonArray(AllowEventIds.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray()),
            ["initial_read_hours"] = InitialReadHours is { } hours ? JsonValue.Create(hours) : JsonValue.Create("all"),
        };
        if (HistoryBeforeUtc is not null) json["history_before_utc"] = HistoryBeforeUtc;
        return json;
    }

    private static JsonObject Sorted<T>(IReadOnlyDictionary<string, T> items, Func<T, JsonNode?> convert)
    {
        var result = new JsonObject();
        foreach (var (key, value) in items) result[key] = convert(value);
        return result;
    }
}
