using System.Runtime.ExceptionServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Sli.Agent.Core;
using Sli.Agent.Protocol;

namespace Sli.Agent.Windows;

public interface IFileAuditObject : IDisposable
{
    long? LastWriteTime => null;
    JsonObject Describe();
    string Plan(JsonArray aces);
    string ExpectedSacl(string value);
    void SetSacl(string value);
    IEnumerable<string> Children();
    bool InheritedFrom(string previous, string applied);
    string WithoutInherited(string current,string previous,string applied) =>
        InheritedFrom(previous,applied) ? ExpectedSacl(current) : current;
    // The current list without the entries the journaled operation added; the same text when none are left.
    string WithoutOwned(string current,string previous,string applied) => WithoutInherited(current,previous,applied);
    // Whether a person's rights were merged into an added entry, which therefore cannot be taken back.
    bool MergedIntoOther(string current,string previous,string applied) => false;
}
public interface IFileAuditApi
{
    string AuditOwnership => "unknown";
    string? GlobalSaclState => null;
    string Preflight(JsonArray roots);
    string Preflight(JsonArray roots, bool describeReadErrors) => Preflight(roots);
    string CheckPreflight(JsonArray roots, bool describeReadErrors) => Preflight(roots, describeReadErrors);
    Dictionary<string,int> QueryMasks(IReadOnlyCollection<string> guids);
    IFileAuditObject Open(string path, string root);
    JsonObject Share(string name, string root);
    JsonObject LocalGroups(int limit, bool allowUnresolvedSid = false);
    // An offline or unmounted volume answers like a deleted folder.
    bool VolumePresent(string path) => Directory.Exists(Path.GetPathRoot(path));
}
public sealed record FileAuditReconcileResult(JsonObject? Audit, JsonObject? Report);

/// <summary>Durable ownership and inventory. Every mutation has a saved intent and exact native readback.</summary>
public sealed class FileAuditManager(string directory, IDurableFiles files, IFileAuditApi api, Func<TimeSpan>? clock = null)
{
    public string? GlobalSaclState { get; private set; }
    private const int MaxCachedNames = 2_000_000;
    private readonly Dictionary<(string Scope,string Path),(int Depth,long? WriteTime,TimeSpan ReadAt,string[] Names)> _directories = new();
    private int _cachedNames;
    // The journal stops taking new objects at this size. Everything already in it,
    // commands and reports are saved and read whatever the size is.
    private const int JournalLimit = 8*1024*1024;
    private int _journalBytes;

    private void ForgetDirectory((string Scope,string Path) key)
    {
        if (_directories.Remove(key,out var entry)) _cachedNames -= entry.Names.Length;
    }

    private void ForgetWalk(string? scope = null)
    {
        foreach (var key in _directories.Keys.Where(k => scope is null || k.Scope == scope).ToArray())
            ForgetDirectory(key);
    }

    private string StatePath => Path.Combine(directory,"state.json");
    private static string Hash(JsonNode value) => Convert.ToHexStringLower(SHA256.HashData(CanonicalJson.ToBytes(value)));
    private static string Text(JsonNode node,string name) => node[name]!.GetValue<string>();
    private static JsonObject Masks(IEnumerable<KeyValuePair<string,int>> values) => new(values.Select(x => new KeyValuePair<string,JsonNode?>(x.Key,JsonValue.Create(x.Value))));
    private static string SecurityHash(JsonObject row) =>
        Hash(new JsonArray(row["owner_sid"]!.DeepClone(), row["dacl"]!.DeepClone(), row["sacl_protected"]!.DeepClone()));

    private void Save(JsonObject state)
    {
        var raw = CanonicalJson.ToBytes(state);
        files.WriteAtomic(StatePath,raw);
        _journalBytes = raw.Length;
    }
    private JsonObject Load()
    {
        try
        {
            var raw = files.ReadAll(StatePath);
            if (raw is null) return new JsonObject { ["masks"]=new JsonObject(),["objects"]=new JsonObject(),["commands"]=new JsonObject(),["active"]=null,
                ["walks"]=new JsonObject(),["pending_report"]=null,["scan_command"]=null,["completed_at"]=null };
            var s = JsonNode.Parse(raw)!.AsObject();
            if (!JsonRead.HasExactly(s, ["masks","objects","commands","active","walks","pending_report","scan_command","completed_at",
                    .. new[] { "original_masks", "recovered_object_id", "restore_sources", "restore_cursor" }.Where(s.ContainsKey)])
                || s.ContainsKey("recovered_object_id") && (!JsonRead.TryString(s["recovered_object_id"],out var recovered) || recovered.Length is < 1 or > 256)
                || s["masks"] is not JsonObject masks || s["objects"] is not JsonObject objects || s["commands"] is not JsonObject commands || s["walks"] is not JsonObject walks
                || objects.Count > 100000 || commands.Count > 4096) throw new FormatException();
            if (s.ContainsKey("restore_cursor"))
            {
                if (!JsonRead.TryString(s["restore_cursor"],out var cursor)) throw new FormatException();
                FileAuditPolicy.LocalPath(cursor);
            }
            if (s.ContainsKey("restore_sources"))
            {
                if (s["restore_sources"] is not JsonObject sources) throw new FormatException();
                foreach (var (path,source) in sources)
                {
                    FileAuditPolicy.LocalPath(path);
                    if (source is not JsonObject entry || !JsonRead.HasExactly(entry,entry.ContainsKey("accepted") ? ["previous","applied","accepted"] : ["previous","applied"])
                        || entry.ContainsKey("accepted") && entry["accepted"] is not JsonObject
                        || !JsonRead.TryString(entry["previous"],out _) || !JsonRead.TryString(entry["applied"],out _))
                        throw new FormatException();
                }
            }
            var allowed = new[] {"921d","9224","9244","922f","9215","9223"}.Select(x => $"0cce{x}-69ae-11d9-bed3-505054503030").ToHashSet();
            if (masks.Any(x => !allowed.Contains(x.Key) || !JsonRead.TryInteger(x.Value,out var n) || n < 1 || n > 3)) throw new FormatException();
            if (s.ContainsKey("original_masks") && (s["original_masks"] is not JsonObject originals
                || originals.Any(x => !allowed.Contains(x.Key) || !JsonRead.TryInteger(x.Value,out var n) || n < 0 || n > 3))) throw new FormatException();
            if (s["active"] is JsonArray active) FileAuditPolicy.Parse(new JsonObject { ["roots"]=active.DeepClone(),["source_kind"]=active.All(r => r!["share_name"]!.ToString() == "") ? "workstation" : "server" });
            var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var (path,node) in objects)
            {
                FileAuditPolicy.LocalPath(path);
                if (!paths.Add(path) || node is not JsonObject o || !(o.ContainsKey("security_hash")
                        ? JsonRead.HasExactly(o,"root","object_id","previous","applied","phase","security_hash")
                            && JsonRead.TryString(o["security_hash"],out var hash) && hash.Length == 64 && hash.All(char.IsAsciiHexDigit)
                        : JsonRead.HasExactly(o,"root","object_id","previous","applied","phase"))
                    || !FileAuditPolicy.InRoot(path,Text(o,"root")) || Text(o,"phase") is not ("pending" or "confirmed" or "restoring" or "conflict")
                    || new[] {"object_id","previous","applied"}.Any(k => !JsonRead.TryString(o[k],out var v) || v.Length > 65536)) throw new FormatException();
            }
            foreach (var (_,node) in walks)
            {
                var w = node!.AsObject();
                if (w["stack"] is not JsonArray stack || !JsonRead.TryInteger(w["page"],out var page) || page < 0
                    || !JsonRead.TryInteger(w["gaps"],out var gaps) || gaps < 0 || w["done"] is not JsonValue done || !done.TryGetValue<bool>(out _)) throw new FormatException();
                if (!w.ContainsKey("sacl_missing")) w["sacl_missing"]=null;
                foreach (var item in stack)
                {
                    if (item is not JsonArray a || a.Count is not (2 or 3) || a.Count == 3 && !JsonRead.TryString(a[2],out _) || !JsonRead.TryString(a[0],out var path) || !JsonRead.TryInteger(a[1],out var depth) || depth < 0) throw new FormatException();
                    FileAuditPolicy.LocalPath(path);
                }
            }
            return s;
        }
        catch (Exception e) when (e is System.Text.Json.JsonException or InvalidOperationException or NullReferenceException or FormatException)
        { throw new AgentException("file_audit_state_invalid"); }
    }
    public void Acknowledge(JsonObject report)
    {
        var state = Load();
        if (JsonNode.DeepEquals(state["pending_report"],report)) { state["pending_report"]=null; Save(state); }
    }
    public FileAuditReconcileResult Reconcile(AgentPolicy policy, IWindowsAudit? audit, DateTimeOffset now, bool readDiagnostics = false, CancellationToken stopping = default, Func<bool>? budgetExpired = null)
    {
        var state = Load(); // Invalid ownership must also block shared policy writes.
        var parsed = policy.FileAuditRequest is null ? null : FileAuditPolicy.ParseRequest(policy.FileAuditRequest);
        Dictionary<string,int> OwnedMasks() => state["masks"]!.AsObject().ToDictionary(x => x.Key,x => x.Value!.GetValue<int>());
        JsonObject? Shared(bool manage = false, Dictionary<string,int>? masks = null, Dictionary<string,int>? baseline = null) =>
            audit?.Reconcile(policy with { FileAuditMasks=masks ?? OwnedMasks(),FileAuditManage=manage,FileAuditRebaseMasks=baseline },now);
        if (parsed is null) { ForgetWalk(); GlobalSaclState = null; return new(Shared(),null); }
        var config = FileAuditPolicy.Parse(parsed["config"]!.AsObject()); var cmd = parsed["command"]!.AsObject();
        var key = Text(cmd,"command_id"); var action = Text(cmd,"action");
        // The administrator confirmed: what still cannot be turned off is given up.
        bool giveUp = action == "restore" && parsed["accept_after"] is not null;
        var walks = state["walks"]!.AsObject();
        var terminalVersion = walks.Select(walk => walk.Value?["terminal_check_version"]?.ToString())
            .FirstOrDefault(version => version is not null);
        bool sameCommand = state["scan_command"]?.ToString() == key;
        var agentVersion = AgentPolicy.AgentVersion;
        bool retryRecorded = sameCommand && walks.Any(walk => walk.Value?["check_retry_version"]?.ToString() == agentVersion);
        bool retryCheck = action == "check" && sameCommand && !retryRecorded
            && (terminalVersion is not null ? terminalVersion != agentVersion : policy.FileAuditRetryVersion == agentVersion);
        bool pagedApplyRetry = action == "apply" && policy.FileAuditRetryPagedApply;
        bool retryApply = pagedApplyRetry && sameCommand && state["completed_at"] is not null
            && !walks.Any(walk => walk.Value?["paged_apply_retried"]?.GetValue<bool>() == true);
        if (state["pending_report"] is JsonObject pending)
        {
            if (!NativeCheckFailed(pending) || sameCommand && !retryCheck)
                return new(Shared(), (JsonObject)pending.DeepClone());
            // A new command or agent version supersedes a pending terminal check.
            // An apply or restore receipt still has to be delivered in order.
            state["pending_report"] = null;
        }
        var commands = state["commands"]!.AsObject(); var digest = Hash(parsed);
        if (commands[key] is not null && commands[key]!.ToString() != digest) throw new AgentException("file_audit_command_reused");
        if (!commands.ContainsKey(key) && commands.Count >= 4096) throw new AgentException("file_audit_command_limit");
        // A confirmation authorizes one transition from the command the admin saw.
        bool accept = !commands.ContainsKey(key) && parsed["accept_after"] is JsonValue prior
            && prior.ToString() == state["scan_command"]?.ToString();
        commands[key]=digest;
        if (sameCommand && terminalVersion == agentVersion) return new(Shared(), null);
        if (!sameCommand || retryCheck || retryApply || !retryRecorded && state["completed_at"] is not null && now - Iso8601.ParseUtc(state["completed_at"]!.ToString()) >= TimeSpan.FromDays(1))
        { ForgetWalk(); state["scan_command"]=key; state["walks"]=new JsonObject(); state["completed_at"]=null; }
        if (state["completed_at"] is not null) return new(Shared(),null);
        Save(state);
        var selected = new JsonArray(config.Roots.Where(r => cmd["collection_scope_ids"]!.AsArray().Any(id => JsonNode.DeepEquals(id,r!["collection_scope_id"]))).Select(r => r!.DeepClone()).ToArray());
        var selectedConfig = FileAuditPolicy.Parse((JsonObject)config.Value.DeepClone()); selectedConfig.Value["roots"]=selected.DeepClone();
        var required = selectedConfig.RequiredMasks();
        var selectedPaths = selected.OfType<JsonObject>().Select(root => Text(root,"path")).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var activeRoots = state["active"] as JsonArray ?? [];
        bool selectiveRestore = action == "restore" && !config.Workstation && selected.Count != config.Roots.Count;
        var retained = new JsonArray(activeRoots.Where(root => !selectedPaths.Contains(Text(root!,"path")))
            .Select(root => root!.DeepClone()).ToArray());
        // A selective restore acknowledges only the requested folders. Other
        // folders and the Windows audit masks they still need remain owned.
        bool OwnedBySelection(JsonNode value) => !selectiveRestore || selectedPaths.Contains(Text(value,"root"));
        bool SelectedOwnershipRemains() => state["objects"]!.AsObject().Any(item => OwnedBySelection(item.Value!))
            || (!selectiveRestore || retained.Count == 0) && state["masks"]!.AsObject().Count > 0;
        var restoreTimer = System.Diagnostics.Stopwatch.StartNew();
        TimeSpan Elapsed() => clock?.Invoke() ?? restoreTimer.Elapsed;
        var deadline = action == "restore" ? Elapsed() + TimeSpan.FromSeconds(config.Number("wall_seconds")) : default;
        bool RestoreExpired() => Elapsed() >= deadline || budgetExpired?.Invoke() == true;
        var writable = false; var reason = "ok";
        var restoreRan = false;
        bool describeReads = readDiagnostics && action == "check" && !config.Workstation && selected.Count == 1;
        FileAuditReadError? readError = null;
        string? preflightFailure = null;
        var stage = "audit_policy";
        // Server folders that cannot be opened now. The others are applied and these are reported failed.
        var broken = new Dictionary<string,string>(StringComparer.Ordinal);
        JsonObject? applyLocalGroups = null;
        JsonObject? auditReport = null;
        Exception? applyLocalGroupError = null;
        try
        {
            GlobalSaclState = null;
            reason = action == "check" ? api.CheckPreflight(selected, describeReads)
                : config.Workstation ? api.Preflight(selected) : api.Preflight(selected, describeReads);
            if (!config.Workstation) GlobalSaclState = api.GlobalSaclState;
            if (action == "check" && reason == "native_unavailable")
                preflightFailure = reason;
            else if (describeReads && reason is ("unknown" or "global_sacl_unknown"))
            {
                preflightFailure = reason;
                readError = new("audit_policy");
            }
            writable = action != "check" && policy.Control.ManageWindowsAudit && policy.Control.State == "active" && reason == "ok";
            if (action == "apply" && state["restore_sources"] is JsonObject { Count: > 0 })
            { writable=false; reason="restore_required"; }
            if (writable && action == "apply")
            {
                // Shared can write audit masks even before receiving the file-audit apply flag.
                try { applyLocalGroups = api.LocalGroups(config.Number("inventory_objects"), allowUnresolvedSid: false); }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    applyLocalGroupError = e;
                    writable = false;
                }
            }
            // Turning off a server folder does not need its share.
            if (writable && (action != "restore" || config.Workstation))
            {
                ExceptionDispatchInfo? first = null;
                var firstStage = stage;
                foreach (var root in selected.OfType<JsonObject>())
                {
                    try
                    {
                        stage = "share";
                        if (!InventoryShare(root)["complete"]!.GetValue<bool>()) throw new AgentException("file_audit_share_unavailable");
                        if (action == "restore") continue;
                        stage = "directory";
                        using var obj = api.Open(Text(root,"path"),Text(root,"path"));
                        stage = "acl";
                        if (Text(obj.Describe(),"object_type") != "directory") throw new AgentException("file_audit_root_invalid");
                    }
                    catch (Exception e) when (!config.Workstation && e is not OperationCanceledException)
                    {
                        if (first is null) { first = ExceptionDispatchInfo.Capture(e); firstStage = stage; }
                        broken[Text(root,"collection_scope_id")] = FileAuditNativeReadException.Reason(stage, e);
                    }
                }
                if (first is not null && broken.Count == selected.Count) { stage = firstStage; first.Throw(); }
            }
            stage = "inventory";
            if (action == "apply" && state["active"] is not null && !JsonNode.DeepEquals(state["active"],selected)
                && (config.Workstation || activeRoots.Any(root => !selected.Any(next => JsonNode.DeepEquals(root,next)))
                    || selectedPaths.Count != selected.Count
                    || selectedPaths.Any(path => selectedPaths.Any(other => path != other && FileAuditPolicy.InRoot(path,other)))))
            { writable=false; reason="restore_required"; }
            if (writable && action == "restore" && state["active"] is JsonArray active && (selectiveRestore
                    ? active.Any(root => !config.Roots.Any(candidate => JsonNode.DeepEquals(root,candidate)))
                        || retained.Any(root => selectedPaths.Any(path => FileAuditPolicy.InRoot(path, Text(root!,"path"))
                            || FileAuditPolicy.InRoot(Text(root!,"path"), path)))
                    : !active.Select(r => Text(r!,"collection_scope_id")).Order().SequenceEqual(cmd["collection_scope_ids"]!.AsArray().Select(id => id!.ToString()).Order())))
            { writable=false; reason="restore_scope_mismatch"; }
            if (writable)
            {
                var objects = state["objects"]!.AsObject();
                var conflicts = objects.Where(pair => selectedPaths.Contains(Text(pair.Value!,"root"))
                    && Text(pair.Value!,"phase") == "conflict"
                    && (action != "restore" || pair.Key.Equals(Text(pair.Value!,"root"),StringComparison.OrdinalIgnoreCase))).ToArray();
                var owned = OwnedMasks();
                if (!config.Workstation && action == "apply" && owned.Count == 0)
                {
                    var before = api.QueryMasks(required.Keys.ToArray());
                    if (required.Keys.Any(guid => !before.ContainsKey(guid))) throw new AgentException("file_audit_policy_unknown");
                    state["original_masks"] = Masks(before);
                }
                // Windows also journals subcategories. A manual rollback can leave
                // that journal blocked before the folder is opened.
                var shared = Shared();
                bool Blocked() => shared?["windows_audit"]?["management_state"]?.ToString() is "blocked" or "unknown";
                // Turning off takes back SLI's own entries whatever a person did to the lists,
                // so only a blocked subcategory journal needs this check there.
                bool journalBlocked = !config.Workstation && shared?["windows_audit"]?["management_state"]?.ToString() == "blocked"
                    && owned.Count > 0 && api.AuditOwnership == "ok";
                if (action == "restore" && journalBlocked)
                {
                    // A vanished root cannot participate in manual policy recovery.
                    foreach (var (path,saved) in conflicts)
                    {
                        try
                        {
                            using var obj = api.Open(path,Text(saved!,"root"));
                            if (Text(obj.Describe(),"object_id") != Text(saved!,"object_id")) objects.Remove(path);
                        }
                        catch (Exception e) when (Deleted(e,path)) { objects.Remove(path); }
                        catch (Exception e) when (e is not OperationCanceledException)
                        { writable=false; reason="restore_incomplete"; }
                    }
                    conflicts = conflicts.Where(pair => objects.ContainsKey(pair.Key)).ToArray();
                }
                if (writable && !config.Workstation && (journalBlocked || action != "restore" && conflicts.Length > 0))
                {
                    var live = api.QueryMasks(owned.Keys.ToArray());
                    var candidates = conflicts.Length > 0 ? conflicts : objects.Where(pair =>
                        selectedPaths.Contains(Text(pair.Value!,"root"))).ToArray();
                    bool matches = candidates.Length > 0 && owned.Count > 0 && state["original_masks"] is JsonObject originals
                        && owned.Keys.All(guid => live.TryGetValue(guid,out var mask) && originals[guid]?.GetValue<int>() == mask);
                    var replacements = new JsonObject();
                    foreach (var (path, saved) in candidates)
                    {
                        using var obj = api.Open(path,Text(saved!,"root"));
                        var row = obj.Describe();
                        matches &= Text(row,"object_id") == Text(saved!,"object_id") && RestoredSacl(row,saved!)
                            && saved!["security_hash"]?.ToString() == SecurityHash(row);
                        // Preserve the checked identity through the next open, including a restart.
                        replacements[path] = new JsonObject {
                            ["root"]=saved!["root"]!.DeepClone(), ["object_id"]=Text(row,"object_id"),
                            ["previous"]=Text(row,"sacl"), ["applied"]=Text(row,"sacl"),
                            ["phase"]="confirmed", ["security_hash"]=SecurityHash(row)
                        };
                    }
                    if ((!matches && !accept) || owned.Keys.Any(guid => !live.ContainsKey(guid)) || api.AuditOwnership != "ok"
                        || shared?["windows_audit"]?["management_state"]?.ToString() is not ("applied" or "restored" or "blocked"))
                    { writable=false; reason=conflicts.Length > 0 && action != "restore" ? "restore_conflict" : "policy_blocked"; }
                    else
                    {
                        shared = Shared(baseline: live);
                        if (shared?["windows_audit"]?["management_state"]?.ToString() is "applied" or "restored")
                        {
                            // Turning off keeps the records: they say which entries are SLI's.
                            if (action != "restore")
                                foreach (var pair in replacements) objects[pair.Key] = pair.Value!.DeepClone();
                            state["original_masks"] = Masks(live);
                            if (!accept) state["recovered_object_id"] = replacements.First().Value!["object_id"]!.DeepClone();
                            Save(state);
                        }
                        else { reason="policy_blocked"; writable=false; }
                    }
                }
                if (Blocked())
                {
                    var effective = api.QueryMasks(required.Keys.ToArray());
                    if (api.AuditOwnership != "managed_by_gpo" || required.Any(p => !effective.TryGetValue(p.Key,out var mask) || (mask&p.Value) != p.Value))
                    { reason="policy_blocked"; writable=false; }
                }
                if (!writable) auditReport = shared;
            }
            if (writable && action == "apply") { state["active"]=selected.DeepClone(); state["masks"]=Masks(required); Save(state); }
            if (writable && action == "restore")
            {
                reason = Restore(state,selectedPaths,accept,giveUp,stopping,RestoreExpired);
                restoreRan = true;
                writable = reason is "ok" or "restore_incomplete";
                if (writable && !state["objects"]!.AsObject().Any(item => OwnedBySelection(item.Value!)))
                {
                    var retainedConfig = (JsonObject)config.Value.DeepClone();
                    retainedConfig["roots"] = retained.DeepClone();
                    var remaining = retained.Count == 0 ? new Dictionary<string,int>() : FileAuditPolicy.Parse(retainedConfig).RequiredMasks();
                    if (!config.Workstation && policy.AdDc is not null && state["masks"]!.AsObject().Count > 0)
                    {
                        // A targeted DC profile skips omitted GUIDs. Explicit zero requirements
                        // release only our bits and force a fresh shared policy reconciliation.
                        var targets = new Dictionary<string,int>(remaining);
                        foreach (var guid in OwnedMasks().Keys) targets.TryAdd(guid, 0);
                        auditReport = Shared(masks: targets);
                        if (auditReport?["windows_audit"]?["management_state"]?.ToString() is not ("applied" or "restored")
                            && api.AuditOwnership != "managed_by_gpo")
                        { writable=false; reason="policy_blocked"; }
                    }
                    if (writable)
                    {
                        state["active"] = retained.Count == 0 ? null : retained;
                        state["masks"] = Masks(remaining);
                        if (remaining.Count == 0) state.Remove("original_masks");
                        Save(state);
                    }
                }
            }
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            reason = FileAuditNativeReadException.Reason(stage, e);
            writable = false;
            if (action == "check") preflightFailure = reason;
            if (describeReads) readError = FileAuditNativeReadException.Describe(stage, e);
        }
        if (applyLocalGroupError is null) auditReport ??= Shared(writable && action == "apply");
        var report = new JsonObject { ["contract_id"]="sli.file-audit.audit-result.v1",["command_id"]=key,["policy_revision"]=cmd["policy_revision"]!.DeepClone(),
            ["action"]=action,["observed_at_utc"]=Iso8601.Format(now),["scopes"]=new JsonArray(),["snapshots"]=new JsonArray(),["ownership_remaining"]=true };
        stage = "audit_policy";
        // An object that refused the write does not stop the cleanup of the others.
        bool CleanupWalk() => action == "restore" && (writable && reason == "ok" || restoreRan && reason == "restore_conflict");
        JsonObject Failed(JsonNode id, string failure) => new()
        {
            ["collection_scope_id"] = id.DeepClone(), ["state"] = "failed", ["reason_code"] = failure,
            ["required_masks"] = new JsonObject(), ["actual_masks"] = new JsonObject()
        };
        try
        {
            if (applyLocalGroupError is not null)
            {
                stage = "local_groups";
                ExceptionDispatchInfo.Throw(applyLocalGroupError);
            }
            if (preflightFailure is not null) throw new AgentException("file_audit_check_read_failed");
            var actual = api.QueryMasks(required.Keys.Union(OwnedMasks().Keys).ToArray());
            stage = "inventory";
            var policyOk = OwnedMasks().All(x => (actual.GetValueOrDefault(x.Key) & x.Value) == x.Value);
            if (auditReport?["windows_audit"]?["management_state"]?.ToString() is "unknown" or "blocked"
                && !(api.AuditOwnership == "managed_by_gpo" && reason == "ok" && policyOk)) { writable=false; if (reason == "ok") reason="policy_blocked"; }
            foreach (var root in selected.OfType<JsonObject>().OrderBy(root => broken.ContainsKey(Text(root,"collection_scope_id"))))
            {
                var scopeId = Text(root,"collection_scope_id");
                if (state["walks"]![scopeId]?["done"]?.GetValue<bool>() == true) continue;
                // Sorted last: every other folder is done. One report names all of them.
                if (broken.ContainsKey(scopeId))
                {
                    foreach (var (id, failure) in broken)
                    {
                        ForgetWalk(id);
                        state["walks"]!.AsObject().Remove(id);
                        report["scopes"]!.AsArray().Add(Failed(JsonValue.Create(id)!, failure));
                    }
                    // A missing folder keeps the command open, so the daily repeat of the others
                    // starts here, after every one of them has finished.
                    foreach (var old in state["walks"]!.AsObject().Where(walk => walk.Value?["done"]?.GetValue<bool>() == true
                        && walk.Value["started"] is { } started && now - Iso8601.ParseUtc(started.ToString()) >= TimeSpan.FromDays(1))
                        .Select(walk => walk.Key).ToArray())
                        state["walks"]!.AsObject().Remove(old);
                    break;
                }
                JsonObject scope, snapshot;
                try
                {
                    (scope,snapshot) = Inventory(state,root,config,cmd,now,writable && action == "apply" && policyOk,
                        value => stage = value, applyLocalGroups, stopping, action == "restore" ? RestoreExpired : budgetExpired,
                        CleanupWalk(), action == "restore" && !CleanupWalk(), giveUp);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    ForgetWalk(scopeId);
                    scope = Failed(root["collection_scope_id"]!, FileAuditNativeReadException.Reason(stage, e));
                    if (describeReads) scope["read_error"] = FileAuditNativeReadException.Describe(stage, e).ToJson();
                    if (action == "check") state["walks"]![scopeId]!["done"] = true;
                    report["scopes"]!.AsArray().Add(scope);
                    break;
                }
                if (scope["state"]!.ToString() == "failed")
                {
                    // The journal is full. The server takes no masks with a failed scope.
                    report["scopes"]!.AsArray().Add(Failed(root["collection_scope_id"]!, scope["reason_code"]!.ToString()));
                    report["snapshots"]!.AsArray().Add(snapshot); break;
                }
                if (action == "restore" && reason == "restore_incomplete")
                { scope["state"]="partial"; scope["reason_code"]=reason; ResetWalk(state,root); }
                else if (action == "check" && reason != "ok" || action != "check" && !writable)
                {
                    scope["state"]="blocked"; scope["reason_code"]=reason == "ok" ? "management_disabled" : reason;
                    // A walk that runs beside a refused object keeps its place until the tree ends.
                    if (action != "check" && !(CleanupWalk() && snapshot["has_more"]!.GetValue<bool>())) ResetWalk(state,root);
                }
                else if (action == "restore" && SelectedOwnershipRemains()) { scope["state"]="partial"; scope["reason_code"]="restore_incomplete"; ResetWalk(state,root); }
                else if (action == "restore" && scope["state"]!.ToString() == "verified"
                    && state["restore_sources"] is JsonObject sources)
                {
                    sources.Remove(Text(root,"path"));
                    if (sources.Count == 0) state.Remove("restore_sources");
                }
                var rootConfig = (JsonObject)config.Value.DeepClone(); rootConfig["roots"]=new JsonArray(root.DeepClone());
                var masks = FileAuditPolicy.Parse(rootConfig).RequiredMasks(); scope["required_masks"]=Masks(masks);
                scope["actual_masks"]=new JsonObject(masks.Keys.Select(g => new KeyValuePair<string,JsonNode?>(g,actual.TryGetValue(g,out var n) ? JsonValue.Create(n) : null)));
                if (scope["state"]!.ToString() == "verified" && action != "restore" && masks.Any(x => (actual.GetValueOrDefault(x.Key) & x.Value) != x.Value)) { scope["state"]="partial"; scope["reason_code"]="policy_missing"; }
                report["scopes"]!.AsArray().Add(scope); report["snapshots"]!.AsArray().Add(snapshot); break;
            }
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            var failure = preflightFailure ?? FileAuditNativeReadException.Reason(stage, e);
            report["scopes"]=new JsonArray(cmd["collection_scope_ids"]!.AsArray().Select(id => (JsonNode?)Failed(id!, failure)).ToArray());
            report["snapshots"]=new JsonArray();
            if (describeReads)
                report["scopes"]![0]!["read_error"] = (readError ?? FileAuditNativeReadException.Describe(stage, e)).ToJson();
        }
        report["ownership_remaining"]=action == "restore" ? SelectedOwnershipRemains()
            : state["objects"]!.AsObject().Count > 0 || state["masks"]!.AsObject().Count > 0;
        if (!config.Workstation && action != "check" && state.Remove("recovered_object_id", out var recoveredId))
            report["recovered_object_id"] = recoveredId;
        state["pending_report"]=report.DeepClone();
        var scopes = report["scopes"]!.AsArray();
        var scopeIds = cmd["collection_scope_ids"]!.AsArray();
        bool nativeFailure = NativeCheckFailed(report);
        bool upgradeRetry = retryCheck || retryRecorded;
        if (scopes.Count == scopeIds.Count && (nativeFailure || upgradeRetry && scopes.All(scope => scope?["state"]?.ToString() == "failed")))
        {
            foreach (var id in scopeIds)
            {
                var finished = new JsonObject { ["stack"] = new JsonArray(), ["page"] = 0, ["gaps"] = 0, ["done"] = true };
                if (nativeFailure) finished["terminal_check_version"] = agentVersion;
                state["walks"]![id!.ToString()] = finished;
            }
        }
        if (upgradeRetry)
            foreach (var walk in state["walks"]!.AsObject())
                walk.Value!["check_retry_version"] = agentVersion;
        if (pagedApplyRetry)
            foreach (var walk in state["walks"]!.AsObject())
                walk.Value!["paged_apply_retried"] = true;
        if (scopeIds.All(id => state["walks"]![id!.ToString()]?["done"]?.GetValue<bool>() == true))
        {
            ForgetWalk();
            state["completed_at"]=Iso8601.Format(now);
        }
        Save(state); return new(auditReport,report);
    }

    private static bool NativeCheckFailed(JsonObject report) =>
        report["action"]?.ToString() == "check" && report["scopes"] is JsonArray { Count: > 0 } scopes
        && scopes.All(scope => scope?["state"]?.ToString() == "failed" && scope["reason_code"]?.ToString() == "native_unavailable");

    private void ResetWalk(JsonObject state,JsonObject root)
    {
        ForgetWalk(Text(root,"collection_scope_id"));
        var walk = state["walks"]![Text(root,"collection_scope_id")]!;
        walk["done"]=false; walk["stack"]=new JsonArray(new JsonArray(Text(root,"path"),0));
    }
    private JsonObject InventoryShare(JsonObject root) => Text(root,"share_name") == "" ? new JsonObject { ["name"]="",["path"]=root["path"]!.DeepClone(),["dacl"]="",["complete"]=true } : api.Share(Text(root,"share_name"),Text(root,"path"));
    private static readonly IComparer<string> NameOrder = Comparer<string>.Create((left,right) =>
    {
        var result = StringComparer.OrdinalIgnoreCase.Compare(left,right);
        return result != 0 ? result : StringComparer.Ordinal.Compare(left,right);
    });

    private static bool ReservedName(string component)
    {
        var dot = component.IndexOf('.');
        var name = (dot < 0 ? component : component[..dot]).TrimEnd(' ').ToUpperInvariant();
        return name is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$"
            || name.Length == 4 && name[..3] is "COM" or "LPT" && "123456789\u00b9\u00b2\u00b3".Contains(name[3]);
    }

    private (JsonObject Scope,JsonObject Snapshot) Inventory(JsonObject state,JsonObject root,FileAuditPolicy config,JsonObject cmd,DateTimeOffset now,bool apply,Action<string> setReadStage,JsonObject? cachedLocalGroups, CancellationToken stopping, Func<bool>? budgetExpired,bool cleanup,bool pause,bool giveUp)
    {
        var timer = System.Diagnostics.Stopwatch.StartNew(); TimeSpan Clock() => clock?.Invoke() ?? timer.Elapsed;
        var deadline = Clock() + TimeSpan.FromSeconds(config.Number("wall_seconds"));
        var scopeId = Text(root,"collection_scope_id"); var rootPath = Text(root,"path"); var walks = state["walks"]!.AsObject();
        if (walks[scopeId] is null) walks[scopeId]=new JsonObject { ["stack"]=new JsonArray(new JsonArray(rootPath,0)),["page"]=0,["done"]=false,["gaps"]=0,["started"]=Iso8601.Format(now),["sacl_missing"]=0 };
        var walk = walks[scopeId]!.AsObject(); var stack = walk["stack"]!.AsArray(); var rows = new JsonArray(); var seen=0; var gaps=0;
        setReadStage("share");
        var restoring = Text(cmd,"action") == "restore";
        JsonObject share;
        try { share = InventoryShare(root); }
        catch (Exception e) when (restoring && !config.Workstation && e is not OperationCanceledException)
        { share = new JsonObject { ["name"]=root["share_name"]!.DeepClone(),["path"]=rootPath,["dacl"]="",["complete"]=false }; }
        setReadStage("local_groups");
        string? inventoryFailure = null;
        var full = false;
        JsonObject groups;
        try
        {
            groups = cachedLocalGroups ?? api.LocalGroups(config.Number("inventory_objects"), allowUnresolvedSid: Text(cmd, "action") == "check");
        }
        catch (Exception e) when (!apply && e is not OperationCanceledException)
        {
            inventoryFailure = FileAuditNativeReadException.Reason("local_groups", e);
            groups = new JsonObject { ["complete"] = false, ["groups"] = new JsonArray() };
        }
        setReadStage("inventory");
        var metadataIncomplete = !share["complete"]!.GetValue<bool>() || !groups["complete"]!.GetValue<bool>();
        var objects = state["objects"]!.AsObject();
        if (stack.Any(frame => !FileAuditPolicy.InRoot(frame![0]!.ToString(),rootPath)))
            throw new AgentException("file_audit_scope_escape");
        var keys = objects.ToDictionary(pair => pair.Key, pair => pair.Key, StringComparer.OrdinalIgnoreCase);
        var rowBytes = 2; // Array brackets, then one comma between adjacent rows.
        var pageLimit = Math.Min(config.Number("max_bytes"),48*1024-16384);
        // The closing walk of a turn-off sends only the root row, so nothing but time ends its page.
        // By pages of rows a large tree would take hundreds of deliveries to be "off".
        var pageObjects = cleanup ? int.MaxValue : config.Number("inventory_objects");
        var children = new Dictionary<JsonArray,(string[] Names,int Next)>();
        bool Expired() => seen > 0 && (Clock() >= deadline || budgetExpired?.Invoke() == true);

        string[]? OrderedNames(IFileAuditObject directory,string path,int depth,bool continuing)
        {
            var key = (scopeId,path);
            var writeTime = directory.LastWriteTime;
            // The page stopwatch restarts on every call. Use the reconciliation time across pages.
            var readAt = clock?.Invoke() ?? now - DateTimeOffset.UnixEpoch;
            if (continuing && _directories.TryGetValue(key,out var cached)
                && (writeTime.HasValue && writeTime == cached.WriteTime
                    || readAt >= cached.ReadAt && readAt - cached.ReadAt < TimeSpan.FromSeconds(60)))
                return cached.Names;
            ForgetDirectory(key);
            var names = new List<string>();
            foreach (var name in directory.Children())
            {
                stopping.ThrowIfCancellationRequested();
                if (Expired()) return null;
                names.Add(name);
            }
            var ordered = names.ToArray();
            Array.Sort(ordered,NameOrder);
            if (ordered.Length > 0 && ordered.Length <= MaxCachedNames)
            {
                _directories.Add(key,(depth,writeTime,readAt,ordered));
                _cachedNames += ordered.Length;
                while (_cachedNames > MaxCachedNames)
                    ForgetDirectory(_directories.MinBy(pair => pair.Value.Depth).Key);
            }
            return ordered;
        }

        var source = cleanup ? state["restore_sources"]?[rootPath] : null;
        while (!pause && stack.Count > 0)
        {
            stopping.ThrowIfCancellationRequested();
            if (Expired()) break;
            var item = stack[^1]!.AsArray();
            var path = item[0]!.ToString();
            var depth = item[1]!.GetValue<int>();
            var objectStage = "directory";
            var objectKey = path;
            try
            {
                setReadStage(objectStage);
                if (item.Count == 3)
                {
                    if (!children.TryGetValue(item,out var cursor))
                    {
                        using var parent = api.Open(path,rootPath);
                        var names = OrderedNames(parent,path,depth,true);
                        if (names is null) break;
                        var index = Array.BinarySearch(names,item[2]!.ToString(),NameOrder);
                        cursor = (names,index < 0 ? ~index : index+1);
                    }
                    if (cursor.Next == cursor.Names.Length)
                    {
                        children.Remove(item);
                        ForgetDirectory((scopeId,path));
                        stack.RemoveAt(stack.Count-1);
                        continue;
                    }
                    if (seen >= pageObjects || Expired()) break;
                    var name = cursor.Names[cursor.Next];
                    children[item] = (cursor.Names,cursor.Next+1);
                    item[2] = name;
                    if (name.Length == 0 || name.IndexOfAny(['\\','/',':']) >= 0 || ReservedName(name)) { gaps++; continue; }
                    string child;
                    try { child = FileAuditPolicy.LocalPath(path.TrimEnd('\\')+"\\"+name); }
                    catch (AgentException) { gaps++; continue; }
                    stack.Add(new JsonArray(child,depth+1));
                    continue;
                }
                if (seen >= pageObjects) break;
                seen++;
                objectKey = keys.GetValueOrDefault(path,path);
                using var obj = api.Open(path,rootPath);
                objectStage = "acl";
                setReadStage(objectStage);
                var row = obj.Describe();
                if (depth == 0 && Text(row,"object_type") != "directory") throw new AgentException("file_audit_root_invalid");
                var protectedChild = path != rootPath && row["sacl_protected"]!.GetValue<bool>();
                var eligible = path == rootPath || root["sacl"]![Text(row,"object_type") == "directory" ? "inherit_directories" : "inherit_files"]!.GetValue<bool>();
                if (source is not null && depth > 0 && !protectedChild && !objects.ContainsKey(objectKey))
                {
                    var current = Text(row,"sacl");
                    var clean = obj.WithoutInherited(current,Text(source,"previous"),Text(source,"applied"));
                    if (clean != current)
                    {
                        // Journal inherited-only work too. A failed write is retried as owned work.
                        var intent = new JsonObject { ["root"]=rootPath,["object_id"]=Text(row,"object_id"),
                            ["previous"]=clean,["applied"]=current,["phase"]="restoring" };
                        objects[objectKey]=intent;
                        Save(state);
                        try
                        {
                            obj.SetSacl(clean);
                            var after = obj.Describe();
                            if (!RestoredSacl(after,intent) || Text(after,"object_id") != Text(row,"object_id")
                                || SecurityHash(after) != SecurityHash(row))
                                intent["phase"]="conflict";
                            else { objects.Remove(objectKey); row=after; }
                        }
                        catch (Exception e) when (e is not OperationCanceledException)
                        {
                            intent["phase"]="conflict";
                            inventoryFailure ??= FileAuditNativeReadException.Reason("acl", e);
                        }
                        // Given up: the walk would journal it again for ever.
                        if (giveUp) objects.Remove(objectKey);
                    }
                }
                var aces = FileAuditPolicy.DesiredAces(root); var plan = !cleanup && eligible && !protectedChild ? obj.Plan(aces) : Text(row,"sacl");

                var conflict=false;
                if (apply && eligible && !protectedChild)
                {
                    var saved = objects[objectKey] as JsonObject;
                    if (saved is not null)
                    {
                        if (Text(saved,"phase") is "pending" or "conflict" && Text(row,"object_id") == Text(saved,"object_id") && Text(row,"sacl") != Text(saved,"applied") && Text(row,"sacl") == obj.ExpectedSacl(Text(saved,"applied")))
                        { saved["applied"]=row["sacl"]!.DeepClone(); saved["phase"]="confirmed"; Save(state); }
                        var allowed = Text(saved,"phase") == "pending" ? new[] {Text(saved,"previous"),Text(saved,"applied")} : [Text(saved,"applied")];
                        if (Text(saved,"phase") is "conflict" or "restoring" || Text(row,"object_id") != Text(saved,"object_id") || !allowed.Contains(Text(row,"sacl"))
                            || saved["security_hash"] is not null && Text(saved,"previous") == Text(saved,"applied") && Text(saved,"security_hash") != SecurityHash(row))
                        { saved["phase"]="conflict"; Save(state); conflict=true; plan=Text(row,"sacl"); }
                    }
                    if (plan != Text(row,"sacl"))
                    {
                        var record = new JsonObject { ["root"]=saved?["root"]?.DeepClone() ?? JsonValue.Create(rootPath),["object_id"]=row["object_id"]!.DeepClone(),
                            ["previous"]=saved?["previous"]?.DeepClone() ?? row["sacl"]!.DeepClone(),["applied"]=plan,["phase"]="pending" };
                        if (!config.Workstation && (saved is null || saved["security_hash"] is not null))
                            record["security_hash"] = saved?["security_hash"]?.DeepClone() ?? JsonValue.Create(SecurityHash(row));
                        // Only a new object can be refused, before anything is written to it.
                        if (saved is null && (objects.Count >= 100000
                            || _journalBytes + CanonicalJson.ToBytes(new JsonObject { [objectKey]=record.DeepClone() }).Length - 1 > JournalLimit))
                        { full=true; break; }
                        keys[path]=objectKey;
                        objects[objectKey]=record;
                        Save(state); obj.SetSacl(plan); var after = obj.Describe();
                        if (Text(after,"sacl") != plan || Text(after,"owner_sid") != Text(row,"owner_sid") || Text(after,"dacl") != Text(row,"dacl") || Text(after,"object_id") != Text(row,"object_id"))
                        { objects[objectKey]!["phase"]="conflict"; Save(state); throw new AgentException("file_audit_readback_failed"); }
                        objects[objectKey]!["phase"]="confirmed"; Save(state); row=after;
                    }
                    else if (saved is not null && Text(saved,"phase") == "pending") { saved["phase"]="confirmed"; Save(state); }
                }
                var missing = eligible && !protectedChild && obj.Plan(aces) != Text(row,"sacl");
                var candidate = (JsonObject)row.DeepClone(); candidate["path"]=path; candidate["sacl_missing"]=missing;
                var length = CanonicalJson.ToBytes(candidate).Length + (rows.Count == 0 ? 0 : 1);
                if (cleanup && depth > 0) { }
                else if (rowBytes + length > pageLimit)
                {
                    if (rows.Count > 0) break;
                    gaps++; // An individually oversized row must not hide its descendants.
                }
                else
                {
                    rowBytes += length;
                    rows.Add(candidate);
                    if (walk["sacl_missing"] is not null) walk["sacl_missing"]=walk["sacl_missing"]!.GetValue<int>() + (missing ? 1 : 0);
                }
                if (protectedChild && !cleanup || conflict) gaps++;
                objectStage = "directory";
                setReadStage(objectStage);
                if (Text(row,"object_type") == "directory" && !protectedChild && !conflict)
                {
                    item.Add("");
                    if (Expired() || OrderedNames(obj,path,depth,false) is not { } names) break;
                    children[item] = (names,0);
                }
                else stack.RemoveAt(stack.Count-1);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                ForgetDirectory((scopeId,path));
                if (item.Count == 2 && depth == 0 && rows.Count == 0 && !apply && !cleanup) throw;
                inventoryFailure ??= FileAuditNativeReadException.Reason(objectStage, e);
                if (objects[objectKey]?["phase"]?.ToString() is "pending" or "restoring") break;
                stack.RemoveAt(stack.Count-1);
                gaps++;
            }
        }
        setReadStage("inventory");
        // The same tree would not fit again, so this command is finished with the scope.
        if (full) { stack.Clear(); ForgetWalk(scopeId); }
        walk["done"]=stack.Count == 0; walk["gaps"]=walk["gaps"]!.GetValue<int>()+gaps;
        var snapshot = new JsonObject { ["contract_id"]="sli.file-audit.inventory.v1",["collection_scope_id"]=scopeId,["policy_revision"]=cmd["policy_revision"]!.DeepClone(),
            ["observed_at_utc"]=Iso8601.Format(now),["scan_id"]=Uuid5(Text(cmd,"command_id")+scopeId+Text(walk,"started")),["page_number"]=walk["page"]!.DeepClone(),
            ["has_more"]=stack.Count > 0,["completeness"]=full || metadataIncomplete || gaps > 0 || stack.Count > 0 || walk["page"]!.GetValue<int>() > 0 ? "partial" : "complete",["unread_objects"]=gaps,
            ["share"]=share,["local_groups"]=groups,["objects"]=rows };
        var hash=Hash(snapshot); snapshot["snapshot_sha256"]=hash; snapshot["snapshot_id"]=Uuid5(Text(cmd,"command_id")+hash);
        walk["page"]=walk["page"]!.GetValue<int>()+1;
        if (CanonicalJson.ToBytes(snapshot).Length > 48*1024) throw new AgentException("file_audit_snapshot_limit");
        if (full) return (new JsonObject { ["collection_scope_id"]=scopeId,["state"]="failed",["reason_code"]="inventory_limit" },snapshot);
        var missingAny = Text(cmd,"action") != "restore" && walk["sacl_missing"]?.GetValue<int>() > 0;
        // A removed share does not keep a server folder's turn-off open.
        var incomplete = !groups["complete"]!.GetValue<bool>() || !share["complete"]!.GetValue<bool>() && !(restoring && !config.Workstation)
            || !cleanup && walk["gaps"]!.GetValue<int>() > 0 || stack.Count > 0 || Text(cmd,"action") != "restore" && walk["sacl_missing"] is null;
        return (new JsonObject { ["collection_scope_id"]=scopeId,["state"]=incomplete || missingAny ? "partial" : "verified",["reason_code"]=(cleanup && !incomplete ? null : inventoryFailure) ?? (incomplete ? "coverage_incomplete" : missingAny ? "sacl_missing" : "ok") },snapshot);
    }
    internal static bool RestoredSacl(JsonNode row, JsonNode saved)
    {
        var previous = Text(saved,"previous");
        var actual = Text(row,"sacl");
        // Windows can return either an empty or a null SACL after removing the last ACE.
        // Only the auto-inherited flags may differ. Never normalize a protected ACL or any ACE.
        static string WithoutAutoInherited(string value) => Regex.Replace(value,
            @"^S:(?:P|AR|AI)+(?=\(|$|NO_ACCESS_CONTROL)", flags => flags.Value.Contains('P') ? "S:P" : "S:");
        static bool Empty(string value) => Regex.IsMatch(value, @"\A(S:(AR|AI)*(NO_ACCESS_CONTROL)?)?\z");
        return WithoutAutoInherited(actual) == WithoutAutoInherited(previous) || Empty(previous) && Empty(actual)
            && row["sacl_protected"]?.GetValue<bool>() == false;
    }

    // Our own write closed this object: the journal then names that list as the applied one.
    // A person's protection differs from what SLI recorded and is left alone.
    private static bool ClosedByUs(JsonNode row, JsonNode saved) => row["sacl_protected"]?.GetValue<bool>() == true
        && Text(row,"sacl") == Text(saved,"applied") && !Text(row,"sacl").Contains('(')
        && !Regex.IsMatch(Text(saved,"previous"), @"\AS:(AR|AI)*P");

    internal static bool CanRestore(JsonNode row, JsonNode saved)
    {
        var phase = Text(saved,"phase");
        if (phase == "conflict" || Text(row,"object_id") != Text(saved,"object_id")) return false;
        if (Text(row,"sacl") == Text(saved,"applied")) return true;
        return phase switch
        {
            "pending" => Text(row,"sacl") == Text(saved,"previous"),
            "restoring" => RestoredSacl(row,saved),
            _ => false
        };
    }

    // A path is deleted only when its volume is there to say so.
    private bool Deleted(Exception error,string path) => Gone(error) && api.VolumePresent(path);

    private static bool Gone(Exception error) => error is FileNotFoundException or DirectoryNotFoundException
        or FileAuditNativeReadException { Message: "file_audit_path_unavailable", NativeStatus: 2 or 3 }
        or System.ComponentModel.Win32Exception { NativeErrorCode: 2 or 3 };

    private string Restore(JsonObject state,HashSet<string> selected,bool accept,bool giveUp,CancellationToken stopping,Func<bool> expired)
    {
        var objects = state["objects"]!.AsObject();
        var ordered = objects.Where(p => selected.Contains(Text(p.Value!,"root")))
            .OrderBy(p => p.Key.Count(c => c == '\\')).ThenBy(p => p.Key,NameOrder).ToArray();
        bool Root(KeyValuePair<string,JsonNode?> p) => p.Key.Equals(Text(p.Value!,"root"),StringComparison.OrdinalIgnoreCase);
        JsonObject? Configured(string root) => (state["active"] as JsonArray)?.OfType<JsonObject>()
            .FirstOrDefault(r => Text(r,"path").Equals(root,StringComparison.OrdinalIgnoreCase));

        // An earlier agent could replace a record by previous = applied, which forgets
        // what was added. The configured policy entries are the model for such a record.
        if (OperatingSystem.IsWindows())
            foreach (var pair in ordered.Where(p => Text(p.Value!,"previous") == Text(p.Value!,"applied")))
                if (Configured(Text(pair.Value!,"root")) is { } policy)
                {
                    pair.Value!["previous"]="S:";
                    pair.Value!["applied"]=PolicySacl(policy);
                }

        var sources = state["restore_sources"] as JsonObject ?? new JsonObject();
        if (state["restore_sources"] is null) state["restore_sources"]=sources;
        // Only a directory hands entries down, so a file's record is never the model
        // for objects without a record. A source saved from a file is replaced.
        foreach (var root in ordered.Select(p => Text(p.Value!,"root"))
            .Concat(sources.Select(p => p.Key).Where(selected.Contains)).Distinct().ToArray())
        {
            var records = ordered.Where(p => Text(p.Value!,"root") == root && objects.ContainsKey(p.Key)
                && Text(p.Value!,"previous") != Text(p.Value!,"applied")).ToArray();
            var source = sources[root] as JsonObject;
            if (source is null ? records.Length == 0
                : AddsContainerInherit(Text(source,"previous"),Text(source,"applied")) != false) continue;
            var model = records.Where(Root).Concat(records.Where(p =>
                AddsContainerInherit(Text(p.Value!,"previous"),Text(p.Value!,"applied")) == true))
                .Select(p => p.Value).FirstOrDefault();
            var configured = Configured(root);
            if (model is null && configured is null) continue;
            if (source is null) sources[root]=source=new JsonObject();
            source["previous"]=model is null ? "S:" : Text(model,"previous");
            source["applied"]=model is null ? PolicySacl(configured!) : Text(model,"applied");
        }

        // An earlier agent dropped accepted records without looking at the objects.
        // Take them back into the journal, so they are checked like any other record.
        foreach (var (root,node) in sources.Where(p => selected.Contains(p.Key)).ToArray())
        {
            var source = node!.AsObject();
            if (source["accepted"] is not JsonObject accepted) continue;
            foreach (var (path,id) in accepted)
                if (!objects.Any(p => p.Key.Equals(path,StringComparison.OrdinalIgnoreCase)))
                    objects[path]=new JsonObject { ["root"]=root,["object_id"]=id!.ToString(),
                        ["previous"]=Text(source,"previous"),["applied"]=Text(source,"applied"),["phase"]="conflict" };
            source.Remove("accepted");
        }
        ordered = objects.Where(p => selected.Contains(Text(p.Value!,"root")))
            .OrderBy(p => p.Key.Count(c => c == '\\')).ThenBy(p => p.Key,NameOrder).ToArray();

        // A page may end after a denied object. Resume beyond it so that even a
        // one-object budget cannot starve the rest of the tree.
        var cursor = accept ? null : state["restore_cursor"]?.ToString();
        int start = Array.FindIndex(ordered,p => p.Key == cursor)+1;
        state.Remove("restore_cursor");
        var retry = false;
        var seen = 0;
        var visited = new HashSet<string>(StringComparer.Ordinal);
        var written = false;
        var progress = false;
        // An object that cannot be restored stays journaled until the administrator gives it up.
        void Failure(string path) { if (giveUp) { objects.Remove(path); progress=true; } }
        var batches = ordered.Skip(start).Concat(ordered.Take(start))
            .GroupBy(p => p.Key.Count(c => c == '\\')).SelectMany(level => level.Chunk(512));
        foreach (var batch in batches)
        {
            // Persist the intents together. Reopen and recheck each pinned identity
            // before writing. A crash may replay removals, never an unjournaled write.
            var ready = new List<string>();
            var writes = new Dictionary<string,(string Before,string After,bool Merged)>();
            foreach (var pair in batch)
            {
                stopping.ThrowIfCancellationRequested();
                if (seen > 0 && expired()) break;
                var saved = pair.Value!;
                if (!objects.ContainsKey(pair.Key)) continue;
                seen++;
                visited.Add(pair.Key);
                state["restore_cursor"]=pair.Key;
                try
                {
                    using var obj = api.Open(pair.Key,Text(saved,"root"));
                    var row = obj.Describe();
                    if (Text(row,"object_id") != Text(saved,"object_id"))
                    { objects.Remove(pair.Key); progress=true; continue; }
                    // Already back to what it was: nothing is left to write.
                    if (RestoredSacl(row,saved)) { objects.Remove(pair.Key); progress=true; continue; }
                    var current = Text(row,"sacl");
                    var clean = Text(saved,"previous");
                    var merged = false;
                    if (current != Text(saved,"applied"))
                    {
                        // A person or Windows changed the list: take back only SLI's entries.
                        clean = obj.WithoutOwned(current,Text(saved,"previous"),Text(saved,"applied"));
                        merged = obj.MergedIntoOther(current,Text(saved,"previous"),Text(saved,"applied"));
                        if (clean == current)
                        {
                            // A merged entry stays owned until a person removes or narrows it.
                            if (merged) { saved["phase"]="conflict"; Failure(pair.Key); }
                            else { objects.Remove(pair.Key); progress=true; }
                            continue;
                        }
                        // The record of a merged object keeps naming all that SLI added.
                        if (!merged) { saved["previous"]=clean; saved["applied"]=current; }
                    }
                    saved["phase"]="restoring";
                    writes[pair.Key]=(current,clean,merged);
                    ready.Add(pair.Key);
                }
                catch (Exception e) when (Deleted(e,pair.Key)) { objects.Remove(pair.Key); progress=true; }
                catch (Exception e) when (e is not OperationCanceledException) { retry=true; Failure(pair.Key); }
            }
            if (ready.Count > 0)
            {
                // A crash before the first write must replay parents before children.
                state.Remove("restore_cursor");
                Save(state);
            }
            foreach (var path in ready)
            {
                stopping.ThrowIfCancellationRequested();
                if (written && expired()) return "restore_incomplete";
                // A temporarily inaccessible ancestor may still supply our ACE.
                // Leave its descendants journaled while unrelated branches proceed.
                bool waiting = false;
                for (var parent=Path.GetDirectoryName(path); parent is not null; parent=Path.GetDirectoryName(parent))
                    if (objects[parent] is JsonObject ancestor && Text(ancestor,"phase") != "conflict")
                    { waiting=true; break; }
                state["restore_cursor"]=path;
                if (waiting) continue;
                written=true;
                var saved = objects[path]!;
                var writing = false;
                try
                {
                    using var obj = api.Open(path,Text(saved,"root"));
                    var row = obj.Describe();
                    if (Text(row,"object_id") != Text(saved,"object_id")) { objects.Remove(path); progress=true; continue; }
                    var (before,target,merged) = writes[path];
                    var goal = new JsonObject { ["previous"]=target };
                    if (!RestoredSacl(row,goal))
                    {
                        // Changed since the intent was saved: the next pass computes it again.
                        if (Text(row,"sacl") != before) { retry=true; continue; }
                        var opened = (JsonObject)row.DeepClone();
                        if (ClosedByUs(row,saved)) opened["sacl_protected"]=false;
                        writing=true;
                        obj.SetSacl(target);
                        progress=true;
                        var after = obj.Describe();
                        if (!RestoredSacl(after,goal) || Text(after,"object_id") != Text(saved,"object_id")
                            || SecurityHash(after) != SecurityHash(opened))
                        {
                            // Keep the record so the next pass writes the open list once more.
                            if (!merged && row["sacl_protected"]?.GetValue<bool>() == false && after["sacl_protected"]?.GetValue<bool>() == true
                                && !Text(after,"sacl").Contains('('))
                            { saved["previous"]=target; saved["applied"]=after["sacl"]!.DeepClone(); }
                            saved["phase"]="conflict"; Failure(path); continue;
                        }
                    }
                    if (merged) { saved["phase"]="conflict"; Failure(path); }
                    else { objects.Remove(path); progress=true; }
                }
                catch (Exception e) when (Deleted(e,path)) { objects.Remove(path); progress=true; }
                catch (FileAuditNativeReadException e) when (e.Message == "file_audit_sacl_write_failed") { saved["phase"]="conflict"; Failure(path); }
                // A write interrupted by anything but a refusal may have landed.
                catch (Exception e) when (e is not OperationCanceledException) { retry=true; progress|=writing; Failure(path); }
            }
            if (expired()) break;
        }
        if (seen >= ordered.Length) state.Remove("restore_cursor");
        var remaining = objects.Where(p => selected.Contains(Text(p.Value!,"root"))).ToArray();
        // Entries a folder handed down cannot be looked for while its volume is away.
        var away = !giveUp && selected.Any(root => !api.VolumePresent(root));
        if (remaining.Length == 0 && !away) { state.Remove("restore_cursor"); return "ok"; }
        // An object not reached yet is retried. A conflict is a failure seen in this pass: either every
        // object ended in one, or the whole pass could change nothing.
        if (remaining.Any(p => !visited.Contains(p.Key))) return "restore_incomplete";
        return !progress || !retry && !away && remaining.All(p => Text(p.Value!,"phase") == "conflict")
            ? "restore_conflict" : "restore_incomplete";
    }

    // Null when the text is not SDDL and nothing can be said about its entries.
    private static bool? AddsContainerInherit(string previous,string applied)
    {
        if (!OperatingSystem.IsWindows()) return null;
        try
        {
            var before = previous == "" ? null : new RawSecurityDescriptor(previous).SystemAcl;
            var after = applied == "" ? null : new RawSecurityDescriptor(applied).SystemAcl;
            var original = new List<GenericAce>();
            for (int i=0;i<(before?.Count ?? 0);i++) original.Add(before![i]);
            var adds = false;
            for (int i=0;i<(after?.Count ?? 0);i++)
                if (!original.Remove(after![i]))
                    adds |= after[i].AceType == AceType.SystemAudit && (after[i].AceFlags & AceFlags.ContainerInherit) != 0;
            return adds;
        }
        catch (ArgumentException) { return null; }
    }

    private static string PolicySacl(JsonObject root)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var acl = new RawAcl(GenericAcl.AclRevision,0);
        var specs = FileAuditPolicy.DesiredAces(root);
        for (int i=0;i<specs.Count;i++)
        {
            var spec = specs[i]!;
            acl.InsertAce(acl.Count,new CommonAce((AceFlags)spec["flags"]!.GetValue<int>(),AceQualifier.SystemAudit,
                spec["mask"]!.GetValue<int>(),new SecurityIdentifier(Text(spec,"sid")),false,null));
        }
        return new RawSecurityDescriptor(ControlFlags.SystemAclPresent | ControlFlags.SelfRelative,null,null,acl,null)
            .GetSddlForm(AccessControlSections.Audit);
    }

    public static string Uuid5(string text)
    {
        var ns=Guid.Parse("6ba7b811-9dad-11d1-80b4-00c04fd430c8").ToByteArray(bigEndian:true);
        var bytes=SHA1.HashData(ns.Concat(Encoding.UTF8.GetBytes(text)).ToArray())[..16]; bytes[6]=(byte)((bytes[6]&15)|80); bytes[8]=(byte)((bytes[8]&63)|128);
        return new Guid(bytes,bigEndian:true).ToString();
    }
}
