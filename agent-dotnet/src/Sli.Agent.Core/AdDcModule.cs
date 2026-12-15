using System.Numerics;
using System.Text;
using System.Text.Json.Nodes;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

/// <summary>Where the previous capture of this module ended (read from the queue's checkpoint).</summary>
public sealed record CapturedPosition(string Generation, Cursor CursorAfter);

public sealed record CollectResult(Sample? Sample, string? CatchUpChannel);

/// <summary>
/// <c>sli.windows.ad-dc</c>: filtered capture of the DC channels behind one durable cursor and one sequence
/// The shared event meanings table bounds collection; a signed assignment may narrow it further.
/// </summary>
public sealed class AdDcModule(string hostId, AdDcConfig config, IEventLogSource source, EventCatalog catalog,
    IReadOnlySet<Guid>? backupKeys = null)
{
    public const string ModuleId = "sli.windows.ad-dc";
    public const string PackId = "sli.windows.ad-dc";
    public const string EnvelopeChannel = "ad-dc";

    public AdDcConfig Config { get; } = config;

    public CollectResult Collect(CapturedPosition? captured, DateTimeOffset now, string? channelOverride = null)
    {
        now = Iso8601.Truncate(now);
        var before = captured?.CursorAfter ?? Cursor.Start(DcCursor.Strategy);
        if (captured is not null && captured.Generation != hostId) throw new AgentException("agent_ad_dc_cursor_invalid");
        var state = DcCursor.Parse(before);
        var shape = Config.RotationChannels;
        var enabled = shape.Where(channel => Config.Channels[channel]).ToList();
        if (enabled.Count == 0) return new CollectResult(null, null);

        // Keep the policy's wire format unless the saved cursor needs the wider rotation.
        if (state.Next >= DcCursor.Rotation(shape).Count || state.Progress.Keys.Any(channel => !Config.Channels.ContainsKey(channel)))
        {
            var knownChannels = state.Progress.Keys.Concat(Config.Channels.Keys).ToHashSet(StringComparer.Ordinal);
            bool fixedPositions = knownChannels.Any(DcCursor.FixedPositionLog);
            var core = !fixedPositions && state.Next >= DcCursor.DfsChannels.Count || knownChannels.Any(DcCursor.NineChannelLog)
                ? DcCursor.SupportedChannels
                : !fixedPositions && state.Next >= DcCursor.Channels.Count || knownChannels.Contains(DcCursor.DfsReplication)
                    ? DcCursor.DfsChannels
                : !fixedPositions && state.Next >= DcCursor.LegacyChannelCount || DcCursor.Channels.Skip(DcCursor.LegacyChannelCount).Any(knownChannels.Contains)
                    ? DcCursor.Channels : DcCursor.Channels.Take(DcCursor.LegacyChannelCount);
            shape = [.. core, .. DcCursor.Extensions.Where(name => Config.Channels.ContainsKey(name) || state.Progress.ContainsKey(name))];
        }

        var order = DcCursor.Rotation(shape);
        var count = order.Count;
        var index = Enumerable.Range(0, count).Select(offset => (state.Next + offset) % count)
            .First(candidate => enabled.Contains(order[candidate]));
        if (channelOverride is not null)
        {
            if (!enabled.Contains(channelOverride)) throw new AgentException("agent_ad_dc_channel_invalid");
            index = order.ToList().IndexOf(channelOverride);
        }
        var channel = order[index];
        var generation = Config.ChannelGenerations.TryGetValue(channel, out var configured) ? configured : hostId;
        var known = state.Progress.TryGetValue(channel, out var existing);
        var progress = known ? existing! : ChannelProgress.Start(generation);
        var reset = progress.Generation != generation;
        if (reset) progress = ChannelProgress.Start(generation);
        if ((!known || reset) && Config.InitialReadHours is { } hours)
            progress = progress with { SinceUtc = Iso8601.Format(now - TimeSpan.FromHours(hours)) };

        var afterId = progress.RecordId;
        string? readError = null;
        SourceBatch batch;
        try
        {
            batch = source.Read(channel, progress, Config.BatchSize);
        }
        catch (EventLogReadException)
        {
            batch = new SourceBatch([]);
            readError = "agent_ad_dc_read_failed";
        }
        if (batch.Rows.Count > Config.BatchSize) throw new AgentException("agent_ad_dc_range_invalid");

        var records = new List<PacketRecord>();
        var matchedKeys = new HashSet<Guid>();
        var recordBytes = 2; // Canonical array brackets; add each record and its comma once.
        long filtered = 0;
        var payloadFull = false;
        var oversized = new JsonArray();
        long? previous = afterId;
        foreach (var row in batch.Rows)
        {
            string xml = PrepareWindowsXml(row.Xml);
            var parsed = EventXml.Parse(xml, Config.SourceName, Config.ConnectAddress, channel);
            if (!JsonRead.TryInteger(parsed["record_id"], out var recordId) || recordId <= 0 || recordId > long.MaxValue
                || previous is { } last && recordId <= last
                || row.Bookmark.Length == 0 || JsonRead.CodePoints(row.Bookmark) > ChannelProgress.MaxBookmarkCodePoints)
            {
                throw new AgentException("agent_ad_dc_range_invalid");
            }
            previous = (long)recordId;
            var native = EventXml.ParseBounded(xml);
            if (EventXml.NativeChannel(native) != channel) throw new AgentException("agent_ad_dc_channel_invalid");

            JsonRead.TryInteger(parsed["event_id"], out var eventId);
            BigInteger? eventIdValue = JsonRead.TryInteger(parsed["event_id"], out _) ? eventId : null;
            var allowed = DcCursor.AuthSmbLog(channel) || Config.AllowEventIds is null || eventIdValue is { } id && id >= int.MinValue && id <= int.MaxValue && Config.AllowEventIds.Contains((int)id);
            if (allowed && DcCursor.Optional(channel) && catalog.AcceptsPayload(parsed))
            {
                // Reduce before the first durable queue write and packet signature.
                var reduced = DcOptionalEvent.Project(xml, channel);
                if (reduced is null) allowed = false;
                else parsed = EventXml.Parse(reduced, Config.SourceName, Config.ConnectAddress, channel);
            }
            string? provider = parsed["provider_name"]?.GetValue<string>();
            int? code = eventIdValue is { } catalogId && catalogId >= int.MinValue && catalogId <= int.MaxValue ? (int)catalogId : null;
            if (code is 4692 or 4693 && channel == DcDpapiAudit.Channel)
            {
                var reduced = allowed && Config.AllowEventIds is not null ? DcDpapiAudit.Minimize(native) : null;
                if (reduced is null) allowed = false;
                else parsed = EventXml.Parse(reduced, Config.SourceName, Config.ConnectAddress, channel);
            }
            if (code is int integrityId && HostIntegrityAudit.Matches(integrityId, channel, provider))
            {
                var reduced = allowed && Config.AllowEventIds is not null ? HostIntegrityAudit.Minimize(native) : null;
                if (reduced is null) allowed = false;
                else parsed = EventXml.Parse(reduced, Config.SourceName, Config.ConnectAddress, channel);
            }
            if (channel == "Security" && (code == 5156 || code is int firewallId && DcFirewallAudit.Matches(firewallId, channel, provider)))
            {
                var reduced = allowed && Config.AllowEventIds is not null ? DcFirewallAudit.Minimize(native) : null;
                if (reduced is null) allowed = false;
                else parsed = EventXml.Parse(reduced, Config.SourceName, Config.ConnectAddress, channel);
            }
            if (channel == DcFirewallAudit.Channel && Config.AllowEventIds is null) allowed = false;
            bool ldap = code is int ldapId && DcLdapAudit.Matches(ldapId, channel, provider);
            bool certificates = code is int certificateId && DcKerberosCertificateAudit.Matches(certificateId, channel, provider);
            if (allowed && (!(ldap || certificates) || Config.AllowEventIds is not null) && catalog.AcceptsPayload(parsed, backupKeys, out var matchedKey))
            {
                if (ldap)
                    parsed = EventXml.Parse(DcLdapAudit.Minimize(native), Config.SourceName, Config.ConnectAddress, channel);
                if (certificates)
                    parsed = EventXml.Parse(DcKerberosCertificateAudit.Minimize(native), Config.SourceName, Config.ConnectAddress, channel);
                var node = new JsonObject
                {
                    ["format"] = "event_xml",
                    ["record_id"] = JsonRead.Integer(recordId),
                    ["payload"] = parsed.DeepClone(),
                };
                // Charge the signed GUID (quotes and comma included) before the oversized check
                // so even a single large event can advance the cursor.
                var nodeBytes = CanonicalJson.Length(node);
                if (matchedKey is Guid key && !matchedKeys.Contains(key)) nodeBytes += 39;
                if (nodeBytes > AdDcConfig.MaxRecordBytes)
                {
                    // It can never fit a packet: report a bounded marker, count it as filtered and move past it,
                    // so the records behind it are still collected on the next reads.
                    var marker = new JsonObject
                    {
                        ["channel"] = channel,
                        ["record_id"] = JsonRead.Integer(recordId),
                        ["time_created"] = parsed["time_created"]?.DeepClone(),
                        ["event_id"] = eventIdValue is { } shown && shown >= int.MinValue && shown <= int.MaxValue ? JsonRead.Integer(shown) : null,
                        ["size"] = nodeBytes,
                        ["reason"] = AdDcConfig.OversizedReason,
                    };
                    // The markers travel in the packet context, so they share the same wire budget as the records.
                    var markerBytes = CanonicalJson.Length(marker) + 1;
                    if (oversized.Count >= AdDcConfig.MaxOversizedMarkers || recordBytes + markerBytes > AdDcConfig.MaxPayloadBytes - 4096)
                    {
                        payloadFull = true;
                        break;
                    }
                    oversized.Add(marker);
                    recordBytes += markerBytes;
                    filtered++;
                    progress = progress with { RecordId = (long)recordId, Bookmark = row.Bookmark, Generation = generation };
                    continue;
                }
                var addedBytes = nodeBytes + (records.Count > 0 ? 1 : 0);
                if (recordBytes + addedBytes > AdDcConfig.MaxPayloadBytes - 4096)
                {
                    payloadFull = true;
                    break;
                }
                if (matchedKey is Guid accepted) matchedKeys.Add(accepted);
                records.Add(new PacketRecord("event_xml", recordId, parsed));
                recordBytes += addedBytes;
            }
            else
            {
                filtered++;
            }
            progress = progress with { RecordId = (long)recordId, Bookmark = row.Bookmark, Generation = generation };
        }

        state.Progress[channel] = progress;
        state.Next = (index + 1) % count;
        var catchUp = readError is null && (payloadFull || batch.Rows.Count == Config.BatchSize) ? channel : null;
        var after = state.ToCursor();

        // Any extra channels needed to represent the saved cursor remain disabled.
        var settings = Config.ToJson();
        var reportedChannels = settings["channels"]!.AsObject();
        foreach (var name in shape) reportedChannels.TryAdd(name, false);
        var context = new JsonObject
        {
            ["ad_dc"] = new JsonObject
            {
                ["pack_id"] = PackId,
                ["policy_revision"] = Config.PolicyRevision,
                ["filtered_count"] = filtered,
                ["channel_reset"] = reset,
                ["read_error"] = readError,
                ["channels"] = reportedChannels.DeepClone(),
                ["channel_generations"] = settings["channel_generations"]!.DeepClone(),
            },
        };
        if (matchedKeys.Count > 0) context["ad_dc"]![DcBackupKeyAudit.Inventory] = DcBackupKeyAudit.Report(matchedKeys);
        if (batch.BookmarkRecovered) context["ad_dc"]!["bookmark_recovered"] = true;
        if (oversized.Count > 0) context["ad_dc"]!["oversized_records"] = oversized;
        var cursor = new JsonObject
        {
            ["after_record_id"] = afterId is { } start ? JsonValue.Create(start) : null,
            ["last_record_id"] = progress.RecordId is { } end ? JsonValue.Create(end) : null,
        };
        var payload = CollectionPacket.Make(Config.SourceName, channel, generation, cursor, records, "not_proven", context, now);
        if (CanonicalJson.Length(payload) > AdDcConfig.MaxPayloadBytes) throw new AgentException("agent_ad_dc_event_size_limit");

        var gap = reset || readError is not null || batch.BookmarkRecovered || oversized.Count > 0;
        var sample = new Sample(ModuleId, hostId, EnvelopeChannel, hostId, before, after, payload,
            PolicyRevision: Config.PolicyRevision,
            ContinuityState: gap ? "gap" : filtered > 0 ? "filtered" : "not_proven",
            FilteredCount: filtered,
            LostCount: gap ? null : 0);
        return new CollectResult(sample, catchUp);
    }

    private static string PrepareWindowsXml(string xml)
    {
        // ToXml returns UTF-16. Consume the document BOM and repair unpaired
        // surrogates before constructing or signing the collection packet.
        if (xml.StartsWith('\uFEFF')) xml = xml[1..];
        for (int i = 0; i < xml.Length; i++)
        {
            if (!char.IsSurrogate(xml[i])) continue;
            if (i + 1 == xml.Length || !char.IsSurrogatePair(xml[i], xml[i + 1]))
                return Encoding.UTF8.GetString(Encoding.UTF8.GetBytes(xml));
            i++;
        }
        return xml;
    }
}
