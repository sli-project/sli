using System.Security.Cryptography;
using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Sli.Agent.Core;
using Sli.Agent.Protocol;

namespace Sli.Agent.Windows;

/// <summary>Bounded file evidence. No durable position lives outside the existing signed queue.</summary>
public sealed class FileAuditModule(string hostId, FileAuditPolicy policy, IFileAuditEventSource source,
    Action<string,string> pathCheck, Func<string,bool>? accountCheck = null, Func<TimeSpan>? clock = null, Func<Guid>? newId = null,
    bool permissionsOnly = false, Func<string,string,string?>? pathKind = null)
{
    public const string ModuleId = FileAuditPolicy.ModuleId;
    private static readonly string[] PermissionsKey = ["collection_scope_id","path","subject_user_sid","minute_utc"];
    private readonly Dictionary<(string Sid, ulong Logon, ulong Process, ulong Handle), DateTimeOffset> _scopedHandles = [];
    private string? _handleGeneration;
    private Cursor? _handleCursor;
    public static bool ValidGeneration(string g, string host) => g == host || g.StartsWith(host + ":",StringComparison.Ordinal)
        && Guid.TryParseExact(g[(host.Length+1)..],"D",out var id) && id.ToString() == g[(host.Length+1)..];
    public Sample Collect(CapturedPosition? captured, DateTimeOffset now)
    {
        static AgentException Invalid() => new("file_audit_cursor_invalid");
        now = Iso8601.Truncate(now);
        var before = captured?.CursorAfter ?? Cursor.Start("bookmark");
        var progress = new JsonObject { ["record_id"]=null,["bookmark"]="",["generation"]=hostId };
        if (before.Strategy != "bookmark") throw Invalid();
        if (before.Token != "")
        {
            try { progress = JsonNode.Parse(before.Token)!.AsObject(); }
            catch (Exception e) when (e is System.Text.Json.JsonException or InvalidOperationException or NullReferenceException) { throw Invalid(); }
            if (progress.Any(p => !new[] {"record_id","bookmark","generation","anchor_sha256","since_utc"}.Contains(p.Key))
                || !progress.ContainsKey("record_id") || !JsonRead.TryString(progress["bookmark"],out var bookmark) || bookmark.Length > 3000
                || !JsonRead.TryString(progress["generation"],out var g) || !ValidGeneration(g,hostId)
                || progress["record_id"] is null && bookmark != "" || progress["record_id"] is not null && (!JsonRead.TryInteger(progress["record_id"],out var id) || id < 1 || id > long.MaxValue || bookmark == "")
                || progress.ContainsKey("anchor_sha256") && (!JsonRead.TryString(progress["anchor_sha256"],out var hash) || !Regex.IsMatch(hash,"\\A[0-9a-f]{64}\\z"))
                || progress.ContainsKey("since_utc") && !Iso8601.TryParseUtc(progress["since_utc"]?.ToString(),out _)) throw Invalid();
        }
        var generation = progress["generation"]!.ToString();
        if (captured is not null && (!ValidGeneration(captured.Generation,hostId) || captured.Generation != generation)) throw new AgentException("file_audit_generation_invalid");
        long? start = progress["record_id"]?.GetValue<long>();
        void InitialBound()
        {
            if (progress["record_id"] is null && !progress.ContainsKey("since_utc") && JsonRead.TryInteger(policy.Value["initial_read_hours"],out var hours))
                progress["since_utc"] = Iso8601.Format(now.AddHours(-(int)hours));
        }
        InitialBound();
        var timer = System.Diagnostics.Stopwatch.StartNew();
        TimeSpan Clock() => clock?.Invoke() ?? timer.Elapsed;
        var deadline = Clock() + TimeSpan.FromSeconds(policy.Number("wall_seconds"));
        var filtered = 0; long lost = 0; string? error = null;
        SourceBatch batch;
        try { batch = source.Read((JsonObject)progress.DeepClone(),Math.Min(policy.Number("max_events"),256)); }
        catch (FileAuditJournalGap)
        {
            generation = hostId + ":" + (newId ?? Guid.NewGuid)(); before = Cursor.Start("bookmark"); start = null;
            progress = new JsonObject { ["record_id"]=null,["bookmark"]="",["generation"]=generation }; InitialBound();
            batch = new([]); error = "file_audit_journal_gap";
        }
        catch (Exception e) when (e is EventLogReadException or IOException) { batch = new([]); error = "file_audit_read_failed"; }
        if (_handleGeneration != generation || _handleCursor != before)
        {
            _scopedHandles.Clear();
            _handleGeneration = generation;
        }
        if (batch.BookmarkRecovered) throw new AgentException("file_audit_unproven_gap");
        if (batch.Rows.Count > Math.Min(policy.Number("max_events"),256)) throw new AgentException("file_audit_range_invalid");
        var records = new List<PacketRecord>(); var previous = start;
        var sourceName = policy.Value["source_name"]?.ToString() ?? hostId;
        var objectKinds = new JsonObject();
        var oversized = new JsonArray();
        JsonObject Packet(IReadOnlyList<PacketRecord> items, long? last, JsonObject context) =>
            CollectionPacket.Make(sourceName,"Security",generation,
                new JsonObject { ["after_record_id"]=start,["last_record_id"]=last }, items,"not_proven",context,now);
        JsonObject Context(int filteredCount, long? lostCount, string? readError, JsonObject kinds, JsonArray markers)
        {
            var context = new JsonObject { ["policy_revision"]=policy.Revision,["filtered_count"]=filteredCount,
                ["lost_count"]=readError is null && markers.Count == 0 ? lostCount : null,["read_error"]=readError };
            if (kinds.Count != 0) context["object_kinds"] = kinds.DeepClone();
            if (markers.Count != 0) context["oversized_records"] = markers.DeepClone();
            return context;
        }
        int recordBudget = policy.PacketByteLimit - FileAuditPolicy.PacketSizeReserve;
        void Advance(EventRow raw, long id)
        {
            progress["record_id"]=id; progress["bookmark"]=raw.Bookmark; progress["generation"]=generation;
            progress["anchor_sha256"]=Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(raw.Xml)));
        }
        foreach (var raw in batch.Rows)
        {
            if (Clock() >= deadline) break;
            JsonObject row;
            Dictionary<string,string> data;
            try { (row,data) = FileAuditEvents.Parse(raw.Xml,sourceName); }
            catch (EventXmlException)
            {
                var skipped = raw.SkippedId("Security",previous,"file_audit_range_invalid","file_audit_channel_invalid",3000)
                    ?? throw new AgentException("file_audit_range_invalid");
                if (raw.Bookmark.Length > 3000) throw new AgentException("file_audit_range_invalid");
                previous = skipped;
                filtered++;
                Advance(raw,skipped);
                continue;
            }
            if (!JsonRead.TryInteger(row["record_id"],out var id) || id <= 0 || id > long.MaxValue || previous is not null && id <= previous
                || raw.Bookmark.Length is < 1 or > 3000) throw new AgentException("file_audit_range_invalid");
            previous = (long)id;
            var (allowed,scopes,path) = FileAuditEvents.Admit(row,data,policy);
            var eventId = row["event_id"]!.GetValue<int>();
            var journalCleared = eventId == 1102;
            var handle = !policy.Workstation && !permissionsOnly && eventId is 4656 or 4658 or 4660 or 4663
                ? FileAuditEvents.Handle(data) : null;
            var eventTime = handle is null ? default : Iso8601.ParseUtc(row["time_created"]!.GetValue<string>());
            bool pathless = string.IsNullOrEmpty(data.GetValueOrDefault("ObjectName"))
                && string.IsNullOrEmpty(data.GetValueOrDefault("ShareLocalPath"));
            // Delete and close records can omit the object name. Use the same handle evidence window as projection.
            if (!policy.Workstation && eventId == 4660)
                allowed = allowed && pathless && handle is { } deleted && _scopedHandles.TryGetValue(deleted,out var seen)
                    && seen <= eventTime && seen >= eventTime.AddMinutes(-5);
            if (!policy.Workstation && eventId == 4658 && pathless)
                allowed = policy.OptionalEvents && row["provider_name"]?.ToString() == FileAuditPolicy.Provider
                    && handle is { } closed && _scopedHandles.TryGetValue(closed,out var seenAt)
                    && seenAt <= eventTime && seenAt >= eventTime.AddMinutes(-5);
            JsonObject? action = null;
            if (allowed && permissionsOnly && !journalCleared)
            {
                action = FileAuditEvents.PermissionsAction(row,data,scopes,path);
                allowed = action is not null;
            }
            if (allowed && permissionsOnly && journalCleared && records.Count != 0) break;
            var unavailable = false;
            var full = false;
            string? kind = null;
            try
            {
                if (allowed && policy.Workstation && !FileAuditPolicy.ContextEvents.Contains(row["event_id"]!.GetValue<int>()))
                    allowed = (accountCheck ?? throw new AgentException("file_audit_account_unavailable"))(data["SubjectUserSid"]);
                if (allowed && path is not null)
                {
                    if (!permissionsOnly && !policy.Workstation && scopes.Length == 1 && pathKind is not null
                        && eventId is 4656 or 4663 && data.GetValueOrDefault("ObjectType") == "File")
                        kind = pathKind(path,scopes[0]["path"]!.ToString());
                    else
                        foreach (var scope in scopes) pathCheck(path,scope["path"]!.ToString());
                }
            }
            catch (Exception e) when (e is not OperationCanceledException) { allowed = false; unavailable = true; lost++; }
            if (allowed)
            {
                var record = action is null
                    ? new PacketRecord("event_xml",id,FileAuditEvents.Parse(FileAuditEvents.Mask(raw.Xml,scopes.Length > 0),sourceName).Row)
                    : new PacketRecord("file_action",id,action);
                var candidates = action is null ? records.Append(record).ToList()
                    : FoldPermissions(records,action.DeepClone().AsObject(),(long)id);
                var candidateError = journalCleared ? "file_audit_journal_gap" : error;
                string recordKey = id.ToString(CultureInfo.InvariantCulture);
                if (kind is "file" or "directory") objectKinds[recordKey] = kind;
                if (CanonicalJson.Length(Packet(candidates,(long)id,Context(filtered,lost,candidateError,objectKinds,oversized))) > recordBudget)
                {
                    objectKinds.Remove(recordKey);
                    var kinds = kind is "file" or "directory" ? new JsonObject { [recordKey] = kind } : new JsonObject();
                    int size = CanonicalJson.Length(Packet([record],(long)id,
                        Context(0,0,journalCleared ? candidateError : null,kinds,[])));
                    // A record that fits alone stays for the next packet if this one is full.
                    if (size <= recordBudget || oversized.Count >= CollectionPacket.MaxOversizedMarkers) break;
                    oversized.Add(CollectionPacket.OversizedRecord(row,"Security",id,size,FileAuditPolicy.OversizedReason));
                    int markedSize = CanonicalJson.Length(Packet(records,(long)id,Context(filtered+1,lost,error,objectKinds,oversized)));
                    if (markedSize > policy.PacketByteLimit)
                    {
                        oversized.RemoveAt(oversized.Count-1);
                        if (progress["record_id"]?.GetValue<long>() == start) throw new AgentException(FileAuditPolicy.OversizedReason);
                        break;
                    }
                    // The remaining reserve may fit the marker, but not a later cursor change.
                    full = markedSize > recordBudget;
                    filtered++;
                    allowed = false;
                }
                else
                {
                    error = candidateError;
                    records = candidates;
                }
            }
            else if (!unavailable) filtered++;
            if (journalCleared) _scopedHandles.Clear();
            if (handle is { } key)
            {
                if (allowed && eventId is 4656 or 4663)
                {
                    if (_scopedHandles.Count >= 4096 && !_scopedHandles.ContainsKey(key))
                        _scopedHandles.Remove(_scopedHandles.MinBy(pair => pair.Value).Key);
                    _scopedHandles[key] = eventTime;
                }
                else _scopedHandles.Remove(key);
            }
            Advance(raw,(long)id);
            if (full || allowed && permissionsOnly && journalCleared) break;
        }
        var payload = Packet(records,progress["record_id"]?.GetValue<long>(),Context(filtered,lost,error,objectKinds,oversized));
        if (CanonicalJson.Length(payload) > policy.PacketByteLimit) throw new AgentException(FileAuditPolicy.OversizedReason);
        var after = progress["record_id"] is not null || generation != hostId || progress.ContainsKey("since_utc") ? new Cursor("bookmark",CanonicalJson.Serialize(progress)) : before;
        _handleCursor = after;
        var gap = error is not null || oversized.Count > 0;
        return new(ModuleId,hostId,"Security",generation,before,after,payload,PolicyRevision:policy.Revision,
            FilteredCount:filtered,LostCount:gap ? null : lost,ContinuityState:gap || lost > 0 ? "gap" : filtered > 0 ? "filtered" : "not_proven");
    }

    private static List<PacketRecord> FoldPermissions(List<PacketRecord> records, JsonObject action, long recordId)
    {
        string Key(JsonNode record, string key) => record[key]!.GetValue<string>();
        var previous = records.SingleOrDefault(record => PermissionsKey
            .All(key => Key(record.Payload,key) == Key(action,key)));
        if (previous is not null)
        {
            var old = previous.Payload;
            var observed = Key(action,"time_created");
            var first = Key(old,"first_seen_utc");
            var last = Key(old,"last_seen_utc");
            if (string.CompareOrdinal(observed,first) < 0) first = observed;
            if (string.CompareOrdinal(observed,last) > 0) last = observed;
            action["time_created"]=first; action["first_seen_utc"]=first; action["last_seen_utc"]=last;
            action["count"]=old["count"]!.GetValue<int>()+1;
        }
        // Retain the latest record ID so ordering and the final native bookmark agree.
        return records.Where(record => record != previous).Append(new PacketRecord("file_action",recordId,action)).ToList();
    }
}
