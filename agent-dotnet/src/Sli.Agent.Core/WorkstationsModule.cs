using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

public sealed record WorkstationPolicy(JsonObject Value, int BatchSize, int RateWindowSeconds)
{
    internal const int DefenderChannelIndex = 2;
    public static readonly string[] Channels = ["Security", "System", "Microsoft-Windows-Windows Defender/Operational",
        "Microsoft-Windows-TaskScheduler/Operational", "Microsoft-Windows-DriverFrameworks-UserMode/Operational", "Microsoft-Windows-Kernel-PnP/Configuration", "Microsoft-Windows-PowerShell/Operational"];
    public static readonly string[] FirewallChannels = [.. Channels, DcFirewallAudit.Channel];
    public static readonly int[] LocalAccountIds = [4720, 4722, 4725, 4726, 4781];
    public static readonly int[] DefenderIds = [1116, 1117, 1118, 1119, 5001, 5004, 5007, 5010, 5012, 5013];
    public static readonly int[] AppIds = WorkstationAppControl.JournalLogs.SelectMany(log => log.Ids).ToArray();
    public static readonly int[] AdditionalIds = [1116, 1117, 1118, 1119, 5007, 5013, .. AppIds];
    public static bool MatchesProtection(int id, string channel, string provider) =>
        DefenderIds.Contains(id) ? channel == WorkstationDefender.Channel && provider == WorkstationDefender.Provider
            : WorkstationAppControl.JournalLogs.Any(log => log.Channel == channel && log.Provider == provider && log.Ids.Contains(id));

    private static readonly string[] ExtendedChannels = [.. FirewallChannels, .. WorkstationAppControl.JournalLogs.Select(log => log.Channel)];
    private static string[] Rotation(JsonObject config) =>
        config["allow_event_ids"] is JsonArray ids && ids.Any(item => item is JsonValue v && v.TryGetValue<int>(out var id) && AppIds.Contains(id))
            ? ExtendedChannels : WorkstationFirewall.HasOperationalBookmark(config) ? FirewallChannels : Channels;
    public string[] RotationChannels => Rotation(Value);

    // Retain existing bookmarks when a profile stops selecting application events.
    public string[] CursorChannels(JsonObject? state)
    {
        var rotation = RotationChannels;
        return state?["channels"] is JsonObject saved && (WorkstationAppControl.JournalLogs.Any(log => saved.ContainsKey(log.Channel))
            || JsonRead.TryInteger(state["next"], out var next) && next == rotation.Length && saved.ContainsKey(rotation[^1]))
            ? ExtendedChannels : rotation;
    }
    public string[] EnabledChannels => RotationChannels.Where((_, index) => ChannelEnabled(index)).ToArray();
    public static readonly string[] Providers = ["Microsoft-Windows-Security-Auditing", "Service Control Manager", "Microsoft-Windows-Windows Defender",
        "Microsoft-Windows-TaskScheduler", "Microsoft-Windows-DriverFrameworks-UserMode", "Microsoft-Windows-Kernel-PnP", "Microsoft-Windows-PowerShell",
        DcFirewallAudit.OperationalProvider, .. WorkstationAppControl.JournalLogs.Select(log => log.Provider)];
    public static readonly int[][] ChannelEvents = [[1102,4624,4625,4634,4647,4688,4697,4698,4699,4700,4701,4702,4732,4733,4719,6416,
            .. LocalAccountIds, .. HostIntegrityAudit.EventIds, .. WorkstationSessions.EventIds, .. DcFirewallAudit.SecurityIds],
        [7036,7040,7045], DefenderIds, [106,140,141,142], [2003,2100,2101], [400,410,420], [4104], DcFirewallAudit.OperationalIds, .. WorkstationAppControl.JournalLogs.Select(log => log.Ids)];
    public static readonly IReadOnlyDictionary<string, int[]> FamilyEvents = new Dictionary<string, int[]>
    {
        ["logons"] = [4624,4625,4634,4647, .. WorkstationSessions.EventIds], ["processes"] = [4688], ["usb"] = [6416,2003,2100,2101,400,410,420],
        ["local_admins"] = [4732,4733, .. LocalAccountIds], ["protection"] = [1102,7036,7040,4104,4697,4698,4699,4700,4701,4702,4719,7045, .. DefenderIds, .. AppIds,106,140,141,142,
            .. HostIntegrityAudit.EventIds, .. DcFirewallAudit.EventIds],
    };

    public bool FamilyEnabled(string name) => Value["families"]?[name]?.GetValue<bool>() ?? true;

    public IReadOnlyList<WorkstationFolderAuditTarget> FolderAuditTargets { get; init; } = [];
    public bool HasValidFolderAuditTargets => FolderAuditTargets.Any(target =>
        WorkstationFolderAudit.HasAnyAuditFlag(target) && WorkstationFolderAudit.TryValidatePath(target.Path, out _, out _));
    public bool FolderAuditEventEnabled(int id) => WorkstationFolderAudit.EventIds.Contains(id)
        && HasValidFolderAuditTargets
        && (id != 4658 || FolderAuditTargets.Any(target => target.AuditWriteDelete
            && WorkstationFolderAudit.TryValidatePath(target.Path, out _, out _)))
        && (Value["deny_event_ids"] is not JsonArray deny || !deny.Any(item =>
            item!.GetValue<int>() == id || id == 4658 && item.GetValue<int>() == 4660));

    public bool ChannelEnabled(int index)
    {
        // The Defender packet carries the current protection state as well as log events.
        if (index == DefenderChannelIndex && FamilyEnabled("protection")) return true;
        if (index == 0 && WorkstationFolderAudit.EventIds.Any(FolderAuditEventEnabled)) return true;
        return FamilyEvents.Any(family => family.Value.Any(id => ChannelEvents[index].Contains(id) && EventEnabled(id, family.Key)));
    }

    internal bool EventEnabled(int id, string family) => FamilyEnabled(family)
        && (!LocalAccountIds.Contains(id) && id != 5004 && !HostIntegrityAudit.EventIds.Contains(id) && !WorkstationSessions.EventIds.Contains(id) && !WorkstationFirewall.IsEvent(id) && !AdditionalIds.Contains(id)
            || Value["allow_event_ids"] is JsonArray)
        && (!DcFirewallAudit.OperationalIds.Contains(id) || WorkstationFirewall.HasOperationalBookmark(Value))
        && MatchesEventFilter(Value, id)
        && MatchesEventFilter(Value["family_filters"]?[family], id);

    private static bool MatchesEventFilter(JsonNode? filter, int id) =>
        (filter?["allow_event_ids"] is not JsonArray allow || allow.Any(item => item!.GetValue<int>() == id))
        && (filter?["deny_event_ids"] is not JsonArray deny || !deny.Any(item => item!.GetValue<int>() == id));

    public bool EventEnabledForIntegrity(int id) => HostIntegrityAudit.EventIds.Contains(id) && EventEnabled(id, "protection");
    public bool DefenderEnabled(int id) => DefenderIds.Contains(id) && EventEnabled(id, "protection");
    public bool SessionEnabled(int id) => WorkstationSessions.EventIds.Contains(id) && EventEnabled(id, WorkstationSessions.Family);
    public bool FirewallEventEnabled(int id) => WorkstationFirewall.IsEvent(id) && EventEnabled(id, WorkstationFirewall.Family);
    public bool UsesFirewallWire => WorkstationFirewall.HasOperationalBookmark(Value) || DcFirewallAudit.SecurityIds.Any(FirewallEventEnabled);

    public string Revision => Value["policy_revision"]?.GetValue<string>() ?? "1";

    public static WorkstationPolicy Parse(JsonObject value)
    {
        try
        {
            var allowed = new[] { "policy_revision", "allow_event_ids", "deny_event_ids", "allow_process_paths", "deny_process_paths", "rate_limits",
                "rate_window_seconds", "batch_size", "channel_generations", "families", "family_filters", "protected_services", WorkstationFirewall.Extension,
                WorkstationFolderAudit.ReportKey };
            if (value.Any(item => !allowed.Contains(item.Key))) throw new InvalidOperationException();
            var config = (JsonObject)value.DeepClone();
            var folderAuditTargets = config.ContainsKey(WorkstationFolderAudit.ReportKey)
                ? WorkstationFolderAudit.ParseTargets(config[WorkstationFolderAudit.ReportKey])
                : [];
            if (config.ContainsKey(WorkstationFirewall.Extension)
                && config[WorkstationFirewall.Extension]?.GetValue<bool>() != true) throw new InvalidOperationException();
            var channels = Rotation(config);
            if (config.ContainsKey("protected_services") && (config["protected_services"] is not JsonArray services || services.Count > 64
                || services.Any(s => !JsonRead.TryString(s, out var text) || string.IsNullOrWhiteSpace(text) || text.Length > 256))) throw new InvalidOperationException();
            if (config.ContainsKey("policy_revision") && (!JsonRead.TryString(config["policy_revision"], out var revision) || string.IsNullOrWhiteSpace(revision) || revision.Length > 128)) throw new InvalidOperationException();
            var families = config["families"] as JsonObject ?? (config.ContainsKey("families") ? throw new InvalidOperationException() : new JsonObject());
            if (families.Any(item => !FamilyEvents.ContainsKey(item.Key) || item.Value is not JsonValue v || !v.TryGetValue<bool>(out _))) throw new InvalidOperationException();
            ValidateFilters(config);
            var filters = config["family_filters"] as JsonObject ?? (config.ContainsKey("family_filters") ? throw new InvalidOperationException() : new JsonObject());
            foreach (var pair in filters)
            {
                if (!FamilyEvents.TryGetValue(pair.Key, out var ids) || pair.Value is not JsonObject filter) throw new InvalidOperationException();
                var keys = pair.Key == "processes" ? new[] { "allow_event_ids", "deny_event_ids", "allow_process_paths", "deny_process_paths" } : ["allow_event_ids", "deny_event_ids"];
                if (filter.Any(item => !keys.Contains(item.Key))) throw new InvalidOperationException();
                ValidateFilters(filter);
                foreach (var name in new[] { "allow_event_ids", "deny_event_ids" })
                    if (filter[name] is JsonArray numbers && numbers.Any(item => !ids.Contains(item!.GetValue<int>()))) throw new InvalidOperationException();
            }
            int Number(string name, int fallback, int max)
            {
                if (!config.ContainsKey(name)) return fallback;
                if (!JsonRead.TryInteger(config[name], out var n) || n < 1 || n > max) throw new InvalidOperationException();
                return (int)n;
            }
            var generations = config["channel_generations"] as JsonObject ?? (config.ContainsKey("channel_generations") ? throw new InvalidOperationException() : new JsonObject());
            if (generations.Any(item => !channels.Contains(item.Key) || !JsonRead.TryString(item.Value, out var g) || string.IsNullOrWhiteSpace(g) || g.Length > 128)) throw new InvalidOperationException();
            var rates = config["rate_limits"] as JsonObject ?? (config.ContainsKey("rate_limits") ? throw new InvalidOperationException() : new JsonObject());
            if (rates.Count > 32 || rates.Any(item => !int.TryParse(item.Key, NumberStyles.None, CultureInfo.InvariantCulture, out var id)
                || id.ToString(CultureInfo.InvariantCulture) != item.Key
                || !ChannelEvents.Any(ids => ids.Contains(id)) && !(folderAuditTargets.Count > 0 && id is 4660 or 4663 or 4670)
                || !JsonRead.TryInteger(item.Value, out var limit) || limit < 0 || limit > 1000000)) throw new InvalidOperationException();
            rates["4104"] = Math.Min(long.Parse(rates["4104"]?.ToJsonString() ?? "10", CultureInfo.InvariantCulture), 10L);
            if (!config.ContainsKey("rate_limits")) config["rate_limits"] = rates;
            var policy = new WorkstationPolicy(config, Number("batch_size", 32, 128), Number("rate_window_seconds", 60, 86400))
            {
                FolderAuditTargets = folderAuditTargets,
            };
            // Ingress requires a rate key for each dropped event ID. Keep the per-folder minute
            // quotas below this aggregate ceiling, with one extra allowance for unbound deletes.
            if (policy.HasValidFolderAuditTargets)
            {
                int minutes = (policy.RateWindowSeconds + 59) / 60 + 1;
                foreach (int id in new[] { 4660, 4663, 4670 })
                    rates[id.ToString(CultureInfo.InvariantCulture)] ??= (long)Math.Min(1000000,
                        (folderAuditTargets.Count + 1) * WorkstationFolderAudit.DefaultEventsPerMinute * minutes);
            }
            if (policy.FirewallEventEnabled(5157))
                rates[WorkstationFirewall.BlockEventKey] = Math.Min(long.Parse(rates[WorkstationFirewall.BlockEventKey]?.ToJsonString()
                    ?? WorkstationFirewall.DefaultBlocksPerWindow.ToString(CultureInfo.InvariantCulture), CultureInfo.InvariantCulture), WorkstationFirewall.DefaultBlocksPerWindow);
            return policy;
        }
        catch (Exception exception) when (exception is InvalidOperationException or FormatException or OverflowException)
        {
            throw new AgentException("agent_workstations_config_invalid");
        }
    }

    private static void ValidateFilters(JsonObject config)
    {
        foreach (var name in new[] { "allow_event_ids", "deny_event_ids" })
        {
            if (!config.ContainsKey(name) || name == "allow_event_ids" && config[name] is null) continue;
            if (config[name] is not JsonArray ids || ids.Count > 128 || ids.Any(item => !JsonRead.TryInteger(item, out var n) || n < 0 || n > 65535)) throw new InvalidOperationException();
        }
        foreach (var name in new[] { "allow_process_paths", "deny_process_paths" })
        {
            if (!config.ContainsKey(name)) continue;
            if (config[name] is not JsonArray patterns || patterns.Count > 64 || patterns.Any(item => !JsonRead.TryString(item, out var p) || string.IsNullOrWhiteSpace(p) || p.Length > 512)) throw new InvalidOperationException();
        }
    }
}

/// <summary>Port of sli_agent/workstations.py. Every cursor and rate count is committed inside the signed packet.</summary>
public sealed class WorkstationsModule(string hostId, WorkstationPolicy policy, IEventLogSource source,
    Func<JsonObject>? protectionReader = null, bool includeProcessCommandLine = false, bool collectExecutableEvidence = false,
    WorkstationSigma? sigma = null, int folderAuditRateLimit = WorkstationFolderAudit.DefaultEventsPerMinute, bool journalLoss = false)
{
    public const string ModuleId = "sli.workstations";
    public const string ModuleVersion = "1.1.0";
    public const int ProcessCommandLineMaxBytes = 1024;
    public const int DeviceFieldMaxBytes = 512;
    public static readonly string[] ProtectedServices = ["SLIAgentNet", "SLI Agent .NET", "SLIAgent", "SLI Agent", "WinDefend", "Sense", "VSS", "wbengine",
        "Microsoft Defender Antivirus Service", "Windows Defender Antivirus Service", "Microsoft Defender for Endpoint Service",
        "Windows Defender Advanced Threat Protection Service", "Volume Shadow Copy", "Block Level Backup Engine Service",
        "Служба антивирусной программы Microsoft Defender", "Служба антивирусной программы Защитник Windows",
        "Теневое копирование тома", "Служба модуля архивации на уровне блоков"];
    private const int MaxPayloadBytes = 44 * 1024;
    public const int MaxRecordBytes = MaxPayloadBytes - 4096 - 2;
    public const string OversizedReason = "agent_workstations_event_size_limit";
    private (DateTimeOffset At, JsonObject Value)? _protectionSnapshot;
    private static AgentException InvalidCursor() => new("agent_workstations_cursor_invalid");

    public CollectResult Collect(CapturedPosition? captured, DateTimeOffset now, string? channelOverride = null)
    {
        now = Iso8601.Truncate(now);
        var rotation = policy.RotationChannels;
        var before = captured?.CursorAfter ?? Cursor.Start("bookmark");
        var state = new JsonObject { ["next"] = 0, ["channels"] = new JsonObject(), ["rate"] = new JsonObject { ["window"] = null, ["counts"] = new JsonObject() } };
        var folderRate = new JsonObject { ["window"] = null, ["counts"] = new JsonObject() };
        if (captured is not null)
        {
            try
            {
                if (captured.Generation != hostId || before.Strategy != "bookmark") throw InvalidCursor();
                state = JsonNode.Parse(before.Token)!.AsObject();
                rotation = policy.CursorChannels(state);
                if (state.ContainsKey("folder_rate"))
                {
                    if (state["folder_rate"] is not JsonObject fr || !JsonRead.HasExactly(fr, "window", "counts")
                        || fr["window"] is not null && !JsonRead.TryInteger(fr["window"], out _)
                        || fr["counts"] is not JsonObject fCounts || fCounts.Count > WorkstationFolderAudit.MaxTargets
                        || fCounts.Any(item => !JsonRead.TryInteger(item.Value, out var n) || n < 0)) throw InvalidCursor();
                    folderRate = (JsonObject)fr.DeepClone();
                    state.Remove("folder_rate");
                }
                if (!JsonRead.HasExactly(state, "next", "channels", "rate") || !JsonRead.TryInteger(state["next"], out var next) || next < 0 || next >= rotation.Length
                    || state["channels"] is not JsonObject saved || saved.Any(item => !rotation.Contains(item.Key))
                    || state["rate"] is not JsonObject rateState || !JsonRead.HasExactly(rateState, "window", "counts")
                    || rateState["window"] is not null && !JsonRead.TryInteger(rateState["window"], out _)
                    || rateState["counts"] is not JsonObject counts || counts.Count > 32 || counts.Any(item => !item.Key.All(char.IsAsciiDigit) || !JsonRead.TryInteger(item.Value, out var n) || n < 0)) throw InvalidCursor();
                foreach (var entry in saved)
                    if (entry.Value is not JsonObject p || !ChannelProgress.ValidRecordTime(p) || p.Count != (p.ContainsKey("record_utc") ? 4 : 3) || !p.ContainsKey("record_id")
                        || p["record_id"] is not null && (!JsonRead.TryInteger(p["record_id"], out var n) || n < 0 || n > long.MaxValue)
                        || !JsonRead.TryString(p["bookmark"], out _) || !JsonRead.TryString(p["generation"], out _)) throw InvalidCursor();
            }
            catch (Exception exception) when (exception is System.Text.Json.JsonException or InvalidOperationException or NullReferenceException) { throw InvalidCursor(); }
        }
        if (!Enumerable.Range(0, rotation.Length).Any(policy.ChannelEnabled)) return new(null, null);
        var index = Enumerable.Range(0, rotation.Length).Select(offset => (state["next"]!.GetValue<int>() + offset) % rotation.Length).First(policy.ChannelEnabled);
        if (channelOverride is not null)
        {
            index = Array.IndexOf(rotation, channelOverride);
            if (index < 0 || !policy.ChannelEnabled(index)) throw new AgentException("agent_workstations_channel_invalid");
        }
        var channel = rotation[index];
        var generation = policy.Value["channel_generations"]?[channel]?.GetValue<string>() ?? hostId;
        var channels = state["channels"]!.AsObject();
        var progress = channels[channel]?.AsObject();
        var reset = progress is not null && progress["generation"]!.GetValue<string>() != generation;
        if (progress is null || reset) progress = new JsonObject { ["record_id"] = null, ["bookmark"] = "", ["generation"] = generation };
        var afterId = progress["record_id"]?.GetValue<long>();
        JsonObject Position(long? id, EventRow row)
        {
            var position = new JsonObject { ["record_id"] = id, ["bookmark"] = row.Bookmark, ["generation"] = generation };
            if (journalLoss && id is > 0 && row.RecordUtc is not null) position["record_utc"] = row.RecordUtc;
            return position;
        }
        var previousId = afterId;
        var rate = state["rate"]!.AsObject();
        var window = now.ToUnixTimeSeconds() / policy.RateWindowSeconds;
        if (rate["window"] is null || window > rate["window"]!.GetValue<long>())
        {
            rate["window"] = window;
            rate["counts"] = new JsonObject();
        }
        var rates = policy.Value["rate_limits"] as JsonObject ?? new JsonObject();
        var countsNow = rate["counts"]!.AsObject();
        foreach (var name in countsNow.Select(item => item.Key).Where(name => !rates.ContainsKey(name)).ToArray()) countsNow.Remove(name);
        var folderWindow = now.ToUnixTimeSeconds() / 60;
        if (folderRate["window"] is null || folderWindow > folderRate["window"]!.GetValue<long>())
        {
            folderRate["window"] = folderWindow;
            folderRate["counts"] = new JsonObject();
        }
        var folderCounts = folderRate["counts"]!.AsObject();
        var activeTargetIds = policy.FolderAuditTargets.Select(t => t.TargetId).ToHashSet(StringComparer.Ordinal);
        foreach (var key in folderCounts.Select(item => item.Key).Where(key => !activeTargetIds.Contains(key)).ToArray()) folderCounts.Remove(key);
        var deleteHandles = new List<WorkstationFolderAudit.HandleLink>();
        var bookmark = progress["bookmark"]!.GetValue<string>();
        if (index == 0) bookmark = WorkstationFolderAudit.ReadBookmark(bookmark, deleteHandles, now.ToUnixTimeSeconds());
        SourceBatch batch;
        string? error = null;
        var start = new ChannelProgress(afterId, bookmark, generation,
            SinceUtc: afterId is null ? Iso8601.Format(now.AddDays(-1)) : null, RecordUtc: journalLoss ? progress["record_utc"]?.GetValue<string>() : null);
        try { batch = source.Read(channel, start, policy.BatchSize); }
        catch (EventLogReadException) { batch = new SourceBatch([]); error = "agent_workstations_read_failed"; }
        if (batch.BookmarkRecovered || !policy.FolderAuditEventEnabled(4660)) deleteHandles.Clear();
        if (batch.Rows.Count > policy.BatchSize) throw new AgentException("agent_workstations_range_invalid");
        var records = new List<PacketRecord>();
        var oversized = new JsonArray();
        var malformed = new JsonArray();
        var recordBytes = 0;
        var markerBytes = 0;
        var signatureCandidates = new List<(long Id, string Path, JsonObject Row)>();
        var processFields = index == 0 && sigma is not null ? new WorkstationSigma.Batch(sigma, now) : null;
        var driveTypes = new JsonObject();
        var driveTypeBytes = 0;
        var dropped = new JsonObject();
        var filtered = 0;
        var full = false;
        bool AddMarker(JsonArray markers, JsonObject marker)
        {
            int bytes = CanonicalJson.Length(marker) + 1;
            if (oversized.Count + malformed.Count >= CollectionPacket.MaxOversizedMarkers
                || recordBytes + driveTypeBytes + markerBytes + bytes > MaxRecordBytes)
            {
                full = true;
                return false;
            }
            markers.Add(marker);
            markerBytes += bytes;
            filtered++;
            return true;
        }
        foreach (var raw in batch.Rows)
        {
            JsonObject row;
            System.Xml.Linq.XElement root;
            try
            {
                row = EventXml.Parse(raw.Xml, hostId, "localhost", channel);
                root = EventXml.ParseBounded(raw.Xml);
            }
            catch (EventXmlException)
            {
                var skipped = raw.SkippedId(channel, previousId, "agent_workstations_range_invalid", "agent_workstations_channel_invalid");
                if (!AddMarker(malformed, EventRow.MalformedMarker(channel, skipped))) break;
                previousId = skipped ?? previousId;
                progress = Position(previousId, raw);
                continue;
            }
            if (!JsonRead.TryInteger(row["record_id"], out var id) || id < 0 || id > long.MaxValue || previousId is not null && id <= previousId || string.IsNullOrEmpty(raw.Bookmark))
                throw new AgentException("agent_workstations_range_invalid");
            previousId = (long)id;
            if (EventXml.NativeChannel(root) != channel) throw new AgentException("agent_workstations_channel_invalid");
            var data = new Dictionary<string, string?>();
            System.Xml.Linq.XNamespace ns = "http://schemas.microsoft.com/win/2004/08/events/event";
            foreach (var field in root.Descendants(ns + "EventData").Elements(ns + "Data"))
                if (field.Attribute("Name")?.Value is { Length: > 0 } name && !data.TryAdd(name, field.Value)) throw new AgentException("agent_workstations_duplicate_event_field");
            int auditId = index == 0 && string.Equals(row["provider_name"]?.GetValue<string>(), WorkstationPolicy.Providers[0],
                StringComparison.OrdinalIgnoreCase) && row["event_id"] is JsonValue auditCode
                && auditCode.TryGetValue<int>(out int kind) ? kind : 0;
            if (auditId == 4660 && WorkstationFolderAudit.MissingPath(data.GetValueOrDefault("ObjectName"))
                && WorkstationFolderAudit.DeletePath(deleteHandles, data, policy.FolderAuditTargets) is { } path)
            {
                var fields = root.Descendants(ns + "EventData").First();
                var name = fields.Elements(ns + "Data").FirstOrDefault(field => field.Attribute("Name")?.Value == "ObjectName");
                if (name is null) fields.Add(new XElement(ns + "Data", new XAttribute("Name", "ObjectName"), path));
                else name.Value = path;
                data["ObjectName"] = path;
                row = EventXml.Parse(root.ToString(SaveOptions.DisableFormatting), hostId, "localhost", channel);
            }
            var (allowed, folderTargetId) = EvaluateRow(row, data, index);
            if (allowed && row["event_id"] is JsonValue code && code.TryGetValue<int>(out int eventId)
                && (HostIntegrityAudit.EventIds.Contains(eventId) || WorkstationSessions.EventIds.Contains(eventId)))
            {
                var minimized = WorkstationSessions.EventIds.Contains(eventId)
                    ? WorkstationSessions.Minimize(root) : HostIntegrityAudit.Minimize(root);
                if (minimized is null) allowed = false;
                else row = EventXml.Parse(minimized, hostId, "localhost", channel);
            }
            if (allowed && row["event_id"] is JsonValue firewallCode && firewallCode.TryGetValue<int>(out int firewallId)
                && WorkstationFirewall.IsEvent(firewallId))
            {
                var minimized = DcFirewallAudit.Minimize(root);
                if (minimized is null) allowed = false;
                else row = EventXml.Parse(minimized, hostId, "localhost", channel);
            }
            var eventKey = row["event_id"]?.ToJsonString() ?? "None";
            var limited = allowed && (rates[eventKey] is not null && (countsNow[eventKey]?.GetValue<long>() ?? 0) >= rates[eventKey]!.GetValue<long>()
                || folderTargetId is not null && (folderCounts[folderTargetId]?.GetValue<long>() ?? 0) >= folderAuditRateLimit);
            if (allowed && !limited)
            {
                string? complete = eventKey == "4688" && processFields is not null ? WorkstationSigma.Slot(root)?.Value : null;
                row = BoundTamper(row, root);
                var record = new PacketRecord("event_xml", id, row);
                int size = CanonicalJson.Length(new JsonObject
                { ["format"] = record.Format, ["record_id"] = JsonRead.Integer(id), ["payload"] = row.DeepClone() });
                if (size > MaxRecordBytes && id > 0)
                {
                    if (auditId is 4660 or 4663 or 4670)
                    {
                        // The wire counts oversized markers as filtered. Count a folder loss once,
                        // by event ID, so the receiver gets a gap with a known dropped_count.
                        dropped[eventKey] = (dropped[eventKey]?.GetValue<long>() ?? 0) + 1;
                        if (auditId != 4670) WorkstationFolderAudit.ObserveHandle(deleteHandles, data, false, now.ToUnixTimeSeconds());
                    }
                    else
                    {
                        var marker = CollectionPacket.OversizedRecord(row, channel, id, size, OversizedReason);
                        if (!AddMarker(oversized, marker)) break;
                    }
                    progress = Position((long)id, raw);
                    continue;
                }
                string? process = collectExecutableEvidence && eventKey == "4688" ? data.GetValueOrDefault("NewProcessName") : null;
                string? drive = process is null ? null : WorkstationExecutableEvidence.DriveType(process);
                const int DriveTypeEntryBudget = 40; // JSON key and value, including a 19-digit record ID.
                int addedRecordBytes = size + (records.Count == 0 ? 0 : 1);
                if (size > MaxRecordBytes || (records.Count > 0 || markerBytes > 0)
                    && recordBytes + addedRecordBytes + driveTypeBytes + (drive is null ? 0 : DriveTypeEntryBudget) + markerBytes > MaxRecordBytes)
                {
                    if (records.Count == 0 && markerBytes == 0) throw new AgentException(OversizedReason);
                    full = true;
                    break;
                }
                records.Add(record);
                if (eventKey == "4688")
                    processFields?.Observe((long)id, row["time_created"]?.GetValue<string>(), complete, includeProcessCommandLine);
                recordBytes += addedRecordBytes;
                if (drive is not null)
                {
                    driveTypes[id.ToString(CultureInfo.InvariantCulture)] = drive;
                    driveTypeBytes += DriveTypeEntryBudget;
                }
                else if (process is not null && WorkstationExecutableEvidence.SafeLocalPath(process) &&
                    row["provider_name"]?.GetValue<string>() == WorkstationPolicy.Providers[0] &&
                    root.Element(ns + "System")?.Element(ns + "EventID")?.Value == "4688" &&
                    root.Element(ns + "System")?.Element(ns + "EventRecordID")?.Value == id.ToString(CultureInfo.InvariantCulture) &&
                    root.Element(ns + "EventData")?.Elements(ns + "Data")
                        .SingleOrDefault(field => field.Attribute("Name")?.Value == "NewProcessName") is { HasElements: false })
                    signatureCandidates.Add(((long)id, process, row));
                if (rates[eventKey] is not null) countsNow[eventKey] = (countsNow[eventKey]?.GetValue<long>() ?? 0) + 1;
                if (folderTargetId is not null) folderCounts[folderTargetId] = (folderCounts[folderTargetId]?.GetValue<long>() ?? 0) + 1;
            }
            else if (limited) dropped[eventKey] = (dropped[eventKey]?.GetValue<long>() ?? 0) + 1;
            else filtered++;
            // Only commit handle changes once the row fits. A full packet retries the same row.
            if (auditId is 4658 or 4660 or 4663)
                WorkstationFolderAudit.ObserveHandle(deleteHandles, data,
                    auditId == 4663 && allowed && policy.FolderAuditEventEnabled(4660), now.ToUnixTimeSeconds());
            progress = Position((long)id, raw);
        }
        channels[channel] = progress.DeepClone();
        state["next"] = (index + 1) % rotation.Length;
        if (policy.HasValidFolderAuditTargets && folderCounts.Count > 0)
            state["folder_rate"] = folderRate;
        var lost = dropped.Sum(item => item.Value!.GetValue<long>());
        var context = new JsonObject
        {
            ["policy_revision"] = policy.Revision, ["filtered_count"] = filtered, ["dropped_count"] = lost, ["dropped_by_event_id"] = dropped,
            ["rate_window_seconds"] = policy.RateWindowSeconds, ["channel_reset"] = reset, ["read_error"] = error,
        };
        if (oversized.Count > 0) context["oversized_records"] = oversized;
        if (malformed.Count > 0) context["malformed_records"] = malformed;
        if (driveTypes.Count > 0) context["process_drive_types"] = driveTypes;
        var signatures = new JsonArray();
        // Spend the bounded signature budget on distinct paths before sampling repeated launches.
        foreach (var candidate in signatureCandidates.GroupBy(item => item.Path, StringComparer.OrdinalIgnoreCase)
                     .SelectMany(group => group.Select((item, index) => (Item: item, Index: index)))
                     .OrderBy(item => item.Index).Take(WorkstationExecutableEvidence.SignatureLimit).Select(item => item.Item))
        {
            var measurement = WorkstationExecutableEvidence.Measure(candidate.Path, candidate.Row["time_created"]?.GetValue<string>(), now);
            if (measurement is null) continue;
            string xml = candidate.Row["xml"]!.GetValue<string>();
            signatures.Add(new JsonObject {
                ["contract"] = "sli.workstation-file-signature.v1", ["record_id"] = candidate.Id,
                ["path"] = candidate.Path, ["measurement"] = measurement,
                ["source_sha256"] = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(xml))),
            });
        }
        if (signatures.Count > 0) context["process_signatures"] = signatures;
        if (journalLoss && batch.BookmarkRecovered && batch.Loss is { } loss) context[JournalBoundary.Capability] = loss.Evidence(channel, start);
        if (batch.BookmarkRecovered) context["bookmark_recovered"] = true;
        if (index == WorkstationPolicy.DefenderChannelIndex && policy.FamilyEnabled("protection"))
        {
            if (_protectionSnapshot is null || _protectionSnapshot.Value.At != now)
                _protectionSnapshot = (now, ProtectionSnapshot.Validate((protectionReader ?? ProtectionSnapshot.Unavailable)()));
            context["protection_state"] = _protectionSnapshot.Value.Value.DeepClone();
        }
        var payload = CollectionPacket.Make(hostId, channel, generation, new JsonObject { ["after_record_id"] = afterId, ["last_record_id"] = progress["record_id"]?.DeepClone() },
            records, "not_proven", new JsonObject { ["workstations"] = context }, now);
        processFields?.Attach(payload, MaxPayloadBytes - CanonicalJson.Length(payload));
        if (CanonicalJson.Length(payload) > MaxPayloadBytes) throw new AgentException(OversizedReason);
        // The Security bookmark is opaque on the wire. Keep other channel bookmarks byte-for-byte
        // unchanged and leave space in the 4096-character cursor for channel rotation.
        var token = CanonicalJson.Serialize(state);
        if (index == 0 && error is null && channels[channel]!["record_id"] is not null)
        {
            var native = progress["record_id"]?.GetValue<long>() == afterId
                ? bookmark : progress["bookmark"]!.GetValue<string>();
            while (true)
            {
                string saved = WorkstationFolderAudit.WriteBookmark(native, deleteHandles);
                channels[channel]!["bookmark"] = saved;
                token = CanonicalJson.Serialize(state);
                if (deleteHandles.Count == 0 || token.Length <= 4096 && saved.Length - native.Length <= 1536) break;
                deleteHandles.RemoveAt(0);
            }
        }
        if (token.Length > 4096 && progress["record_id"]?.GetValue<long>() != afterId
            && channels[channel]!.AsObject().Remove("record_utc"))
            token = CanonicalJson.Serialize(state);
        if (token.Length > 4096) throw new AgentException("agent_workstations_cursor_size_limit");
        var gap = reset || error is not null || batch.BookmarkRecovered || oversized.Count > 0;
        return new(new Sample(ModuleId, hostId, "workstations", hostId, before, new Cursor("bookmark", token), payload,
            ModuleVersion: policy.UsesFirewallWire ? WorkstationFirewall.ModuleVersion : ModuleVersion, PolicyRevision: policy.Revision,
            ContinuityState: gap || lost > 0 ? "gap" : filtered > 0 ? "filtered" : "not_proven", FilteredCount: filtered, LostCount: gap ? null : lost),
            error is null && (full || batch.Rows.Count == policy.BatchSize) ? channel : null);
    }

    private (bool Allowed, string? FolderTargetId) EvaluateRow(JsonObject row, Dictionary<string, string?> data, int index)
    {
        if (!JsonRead.TryInteger(row["event_id"], out var id) || id < 0 || id > 65535)
            return (false, null);
        if (index == 0 && WorkstationFolderAudit.EventIds.Contains((int)id))
        {
            if (!string.Equals(row["provider_name"]?.GetValue<string>(), WorkstationPolicy.Providers[0], StringComparison.OrdinalIgnoreCase)
                || !policy.FolderAuditEventEnabled((int)id))
                return (false, null);
            return WorkstationFolderAudit.MatchEvent(row, data, policy.FolderAuditTargets);
        }
        return (Allowed(row, data, index), null);
    }

    private bool Allowed(JsonObject row, Dictionary<string, string?> data, int index)
    {
        if (!JsonRead.TryInteger(row["event_id"], out var id) || id < 0 || id > 65535 || !WorkstationPolicy.ChannelEvents[index].Contains((int)id)
            || !string.Equals(row["provider_name"]?.GetValue<string>(), id == 1102 ? "Microsoft-Windows-Eventlog" : WorkstationPolicy.Providers[index], StringComparison.OrdinalIgnoreCase)) return false;
        if (id == 7036 || id == 7040)
        {
            var names = ProtectedServices.Concat((policy.Value["protected_services"] as JsonArray ?? new JsonArray()).Select(s => s!.GetValue<string>()))
                .Select(s => s.Trim()).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var service = data.GetValueOrDefault("ServiceName") ?? (id == 7040 ? data.GetValueOrDefault("param4") : null) ?? data.GetValueOrDefault("param1") ?? "";
            if (!names.Contains(service.Trim())) return false;
        }
        var family = WorkstationPolicy.FamilyEvents.First(item => item.Value.Contains((int)id)).Key;
        if (!policy.EventEnabled((int)id, family)) return false;
        if (id == 4688 && !ProcessAllowed(policy, data.GetValueOrDefault("NewProcessName") ?? "")) return false;
        return id != 4732 && id != 4733 || data.GetValueOrDefault("TargetSid") == "S-1-5-32-544";
    }

    internal static string BoundedUtf8(string text, int limit)
    {
        var result = new System.Text.StringBuilder();
        var bytes = 0;
        foreach (var rune in text.EnumerateRunes())
        {
            if (bytes + rune.Utf8SequenceLength > limit) break;
            bytes += rune.Utf8SequenceLength;
            result.Append(rune.ToString());
        }
        return result.ToString();
    }

    private JsonObject BoundTamper(JsonObject row, XElement root)
    {
        int eventId = row["event_id"]!.GetValue<int>();
        XNamespace ns = EventXml.Namespace;
        if (eventId is 4688 or 6416)
        {
            bool bounded = false;
            foreach (var field in root.Descendants(ns + "EventData").Elements(ns + "Data").ToArray())
            {
                if (eventId == 4688 && field.Attribute("Name")?.Value != "CommandLine") continue;
                string text = eventId == 6416 ? BoundedUtf8(field.Value, DeviceFieldMaxBytes)
                    : includeProcessCommandLine ? BoundedUtf8(field.Value, ProcessCommandLineMaxBytes) : "";
                if (text == field.Value) continue;
                field.Value = text;
                bounded = true;
            }
            return bounded ? EventXml.Parse(root.ToString(SaveOptions.DisableFormatting), hostId, "localhost", row["channel"]!.GetValue<string>()) : row;
        }
        if (eventId is not (1102 or 7036 or 7040 or 4104)) return row;
        var changed = false;
        var maskedCount = 0;
        void Mark(string name = "ScriptBlockTextTruncated")
        {
            var parent = root.Element(ns + "EventData")!;
            var marker = parent.Elements(ns + "Data").FirstOrDefault(e => e.Attribute("Name")?.Value == name);
            if (marker is null) { marker = new XElement(ns + "Data", new XAttribute("Name", name)); parent.Add(marker); }
            marker.Value = "true";
        }
        foreach (var field in root.Descendants(ns + "EventData").Elements(ns + "Data").ToArray())
        {
            var script = field.Attribute("Name")?.Value == "ScriptBlockText";
            var bounded = BoundedUtf8(field.Value, script ? 8192 : 512);
            var truncated = bounded != field.Value;
            if (script && row["event_id"]!.GetValue<int>() == 4104)
            {
                var masked = ScriptSecrets.Mask(field.Value);
                bounded = masked.Text;
                maskedCount += masked.Count;
                truncated = masked.Truncated;
                if (bounded.StartsWith(ScriptSecrets.MaskFailed, StringComparison.Ordinal)) Mark("ScriptMaskingFailed");
            }
            if (bounded != field.Value) { field.Value = bounded; changed = true; }
            if (truncated)
            {
                Mark("CollectionFieldsTruncated");
                if (script) Mark();
            }
        }
        if (row["event_id"]!.GetValue<int>() == 4104)
        {
            row["secrets_masked"] = maskedCount;
            var parent = root.Element(ns + "EventData");
            if (parent is not null)
            {
                var marker = parent.Elements(ns + "Data").FirstOrDefault(e => e.Attribute("Name")?.Value == "SecretsMasked");
                if (marker is null && maskedCount > 0) { marker = new XElement(ns + "Data", new XAttribute("Name", "SecretsMasked")); parent.Add(marker); }
                if (marker is not null) { marker.Value = maskedCount.ToString(CultureInfo.InvariantCulture); changed = true; }
            }
        }
        if (!changed && CanonicalJson.ToBytes(row).Length <= MaxPayloadBytes - 8192) return row;
        while (true)
        {
            var result = EventXml.Parse(root.ToString(SaveOptions.DisableFormatting), hostId, "localhost", row["channel"]!.GetValue<string>());
            if (row["event_id"]!.GetValue<int>() == 4104) result["secrets_masked"] = maskedCount;
            if (CanonicalJson.ToBytes(result).Length <= MaxPayloadBytes - 8192) return result;
            var script = root.Descendants(ns + "Data").FirstOrDefault(e => e.Attribute("Name")?.Value == "ScriptBlockText");
            if (script is null || script.Value.Length == 0) return result;
            script.Value = BoundedUtf8(script.Value, System.Text.Encoding.UTF8.GetByteCount(script.Value) / 2);
            Mark();
        }
    }

    internal static bool ProcessAllowed(WorkstationPolicy policy, string image)
    {
        var path = image.Replace('\\', '/').ToLowerInvariant();
        foreach (var filters in new[] { policy.Value, policy.Value["family_filters"]?["processes"] })
        {
            if (filters?["allow_process_paths"] is JsonArray paths && paths.Count > 0 && !paths.Any(p => Glob(path, p!.GetValue<string>()))
                || filters?["deny_process_paths"] is JsonArray excluded && excluded.Any(p => Glob(path, p!.GetValue<string>()))) return false;
        }
        return true;
    }

    private static bool Glob(string path, string pattern)
    {
        pattern = pattern.Replace('\\', '/').ToLowerInvariant();
        var regex = new System.Text.StringBuilder("\\A");
        for (var i = 0; i < pattern.Length; i++)
        {
            var c = pattern[i];
            if (c == '*') regex.Append(".*");
            else if (c == '?') regex.Append('.');
            else if (c == '[' && pattern.IndexOf(']', i + 1) is var end && end > i + 1)
            {
                var group = pattern[(i + 1)..end];
                regex.Append('[');
                if (group.StartsWith('!')) { regex.Append('^'); group = group[1..]; }
                else if (group.StartsWith('^')) regex.Append('\\');
                regex.Append(group.Replace("\\", "\\\\", StringComparison.Ordinal)).Append(']');
                i = end;
            }
            else regex.Append(Regex.Escape(c.ToString()));
        }
        regex.Append("\\z");
        try { return Regex.IsMatch(path, regex.ToString(), RegexOptions.Singleline | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100)); }
        catch (ArgumentException) { return false; }
    }
}
