using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;

namespace Sli.Agent.Windows;

/// <summary>
/// Safe NTFS SACL reconciler for workstation folder audit targets.
/// Keeps its own state file (<c>workstation-folder-audit.json</c>) isolated from server File Audit,
/// persists pre-write intent/baseline, verifies readback without touching DACL/owner,
/// and restores cleanly via RestoreGuard on target removal.
/// </summary>
public sealed class WorkstationFolderAuditManager(string directory, IDurableFiles files, IFileAuditApi api)
{
    private const int MaxStateBytes = 1024 * 1024;
    private string StatePath => Path.Combine(directory, "workstation-folder-audit.json");

    public JsonArray Reconcile(AgentPolicy policy, DateTimeOffset now)
    {
        var targets = policy.AdDc is null && policy.Workstations is not null
            ? WorkstationPolicy.Parse(policy.Workstations).FolderAuditTargets
            : [];

        if (targets.Count == 0 && files.ReadAll(StatePath) is null)
            return new JsonArray();

        JsonObject state;
        try
        {
            state = Load();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new JsonArray(targets.Select(t => (JsonNode)StatusRow(t.TargetId, t.Path, "error", "folder_audit_state_invalid")).ToArray());
        }

        var targetsState = state["targets"]!.AsObject();
        var validTargets = new List<(WorkstationFolderAuditTarget Target, string NormalizedPath)>();
        var validPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var target in targets)
        {
            if (WorkstationFolderAudit.TryValidatePath(target.Path, out var normalized, out _)
                && WorkstationFolderAudit.HasAnyAuditFlag(target))
            {
                validTargets.Add((target, normalized));
                validPaths.Add(normalized);
            }
        }

        bool collectionActive = policy.Control.State == "active";
        if (collectionActive)
        {
            foreach (var savedKey in targetsState.Select(item => item.Key).Where(key => !validPaths.Contains(key)).ToArray())
            {
                RestoreRemovedTarget(state, targetsState, savedKey);
            }
        }

        if (targets.Count == 0)
            return new JsonArray();

        Dictionary<string, string>? perTargetPreflight = null;
        string? globalPreflight = null;
        if (collectionActive && validTargets.Count > 0)
        {
            globalPreflight = RunPreflight(validTargets.Select(item => item.NormalizedPath));
            if (globalPreflight == "managed_by_gpo" && validTargets.Count > 1)
            {
                perTargetPreflight = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (var item in validTargets)
                    perTargetPreflight[item.NormalizedPath] = RunPreflight([item.NormalizedPath]);
            }
        }

        var results = new JsonArray();
        foreach (var target in targets)
        {
            if (!WorkstationFolderAudit.TryValidatePath(target.Path, out var normalizedPath, out var blockReason))
            {
                results.Add(StatusRow(target.TargetId, target.Path, "blocked_path", blockReason));
                continue;
            }
            if (!WorkstationFolderAudit.HasAnyAuditFlag(target))
            {
                results.Add(StatusRow(target.TargetId, normalizedPath, "pending", "no_audit_flags_enabled"));
                continue;
            }
            if (!collectionActive)
            {
                results.Add(StatusRow(target.TargetId, normalizedPath, "pending", "collection_not_active"));
                continue;
            }

            var preflight = perTargetPreflight is not null && perTargetPreflight.TryGetValue(normalizedPath, out var scopedReason)
                ? scopedReason
                : globalPreflight ?? "ok";
            if (preflight != "ok")
            {
                var status = preflight is "managed_by_gpo" or "global_sacl_present" ? "gpo_conflict" : "error";
                results.Add(StatusRow(target.TargetId, normalizedPath, status, preflight));
                continue;
            }

            results.Add(ReconcileTarget(state, targetsState, target, normalizedPath));
        }
        return results;
    }

    private string RunPreflight(IEnumerable<string> paths)
    {
        try
        {
            var roots = new JsonArray(paths.Select(p => (JsonNode)new JsonObject { ["path"] = p }).ToArray());
            return api.Preflight(roots);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return FileAuditNativeReadException.Reason("audit_policy", ex);
        }
    }

    private JsonObject ReconcileTarget(JsonObject state, JsonObject targetsState, WorkstationFolderAuditTarget target, string normalizedPath)
    {
        try
        {
            using var obj = api.Open(normalizedPath, normalizedPath);
            var row = obj.Describe();
            if (row["object_type"]?.ToString() != "directory")
                return StatusRow(target.TargetId, normalizedPath, "blocked_path", "not_a_directory");

            var savedKey = ObjectKey(targetsState, normalizedPath);
            var saved = targetsState[savedKey] as JsonObject;
            var digest = WorkstationFolderAudit.ConfigDigest(target, normalizedPath);

            if (saved is not null)
            {
                var phase = saved["phase"]!.ToString();
                var previous = saved["previous"]!.ToString();
                var applied = saved["applied"]!.ToString();
                var currentSacl = row["sacl"]!.ToString();
                if (phase == "conflict" || row["object_id"]?.ToString() != saved["object_id"]?.ToString())
                {
                    saved["phase"] = "conflict";
                    Save(state);
                    return StatusRow(target.TargetId, normalizedPath, "error", "sacl_conflict");
                }
                if (phase == "confirmed" && currentSacl != applied
                    || phase is "pending" or "restoring" && currentSacl != previous && currentSacl != applied)
                {
                    saved["phase"] = "conflict";
                    Save(state);
                    return StatusRow(target.TargetId, normalizedPath, "error", "sacl_external_conflict");
                }

                if (saved["config_digest"]?.ToString() != digest)
                {
                    if (currentSacl != previous)
                    {
                        saved["phase"] = "restoring";
                        Save(state);
                        obj.SetSacl(previous);
                        var afterRestore = obj.Describe();
                        if (afterRestore["sacl"]?.ToString() != previous
                            || afterRestore["owner_sid"]?.ToString() != row["owner_sid"]?.ToString()
                            || afterRestore["dacl"]?.ToString() != row["dacl"]?.ToString()
                            || afterRestore["object_id"]?.ToString() != row["object_id"]?.ToString())
                        {
                            saved["phase"] = "conflict";
                            Save(state);
                            return StatusRow(target.TargetId, normalizedPath, "error", "sacl_readback_failed");
                        }
                        row = afterRestore;
                    }
                    saved["applied"] = previous;
                    saved["phase"] = "pending";
                    saved["config_digest"] = digest;
                    Save(state);
                }
            }

            var desiredAces = WorkstationFolderAudit.BuildDesiredAces(target);
            var plan = obj.Plan(desiredAces);
            var rowSacl = row["sacl"]!.ToString();

            if (plan == rowSacl)
            {
                if (saved is not null && (saved["phase"]?.ToString() != "confirmed"
                    || saved["config_digest"]?.ToString() != digest
                    || saved["target_id"]?.ToString() != target.TargetId
                    || saved["applied"]?.ToString() != plan))
                {
                    saved["target_id"] = target.TargetId;
                    saved["applied"] = plan;
                    saved["phase"] = "confirmed";
                    saved["config_digest"] = digest;
                    Save(state);
                }
                return StatusRow(target.TargetId, normalizedPath, "active", null);
            }

            var baselineSacl = saved?["previous"]?.ToString() ?? rowSacl;
            targetsState[savedKey] = new JsonObject
            {
                ["target_id"] = target.TargetId,
                ["path"] = normalizedPath,
                ["object_id"] = row["object_id"]!.DeepClone(),
                ["previous"] = baselineSacl,
                ["applied"] = plan,
                ["phase"] = "pending",
                ["config_digest"] = digest,
            };
            Save(state);

            obj.SetSacl(plan);
            var after = obj.Describe();
            if (after["sacl"]?.ToString() != plan
                || after["owner_sid"]?.ToString() != row["owner_sid"]?.ToString()
                || after["dacl"]?.ToString() != row["dacl"]?.ToString()
                || after["object_id"]?.ToString() != row["object_id"]?.ToString())
            {
                targetsState[savedKey]!["phase"] = "conflict";
                Save(state);
                return StatusRow(target.TargetId, normalizedPath, "error", "sacl_readback_failed");
            }

            targetsState[savedKey]!["phase"] = "confirmed";
            Save(state);
            return StatusRow(target.TargetId, normalizedPath, "active", null);
        }
        catch (AgentException ex) when (ex.Code == "file_audit_reparse_point")
        {
            return StatusRow(target.TargetId, normalizedPath, "blocked_path", "reparse_point");
        }
        catch (FileAuditNativeReadException ex) when (ex.Code == "file_audit_path_unavailable" && ex.NativeStatus is 2 or 3)
        {
            return StatusRow(target.TargetId, normalizedPath, "path_not_found", $"path_not_found:{ex.NativeStatus}");
        }
        catch (Exception ex) when (ex is DirectoryNotFoundException or FileNotFoundException)
        {
            return StatusRow(target.TargetId, normalizedPath, "path_not_found", "path_not_found");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return StatusRow(target.TargetId, normalizedPath, "error", FileAuditNativeReadException.Reason("directory", ex));
        }
    }

    private void RestoreRemovedTarget(JsonObject state, JsonObject targetsState, string savedKey)
    {
        if (targetsState[savedKey] is not JsonObject saved) return;
        try
        {
            using var obj = api.Open(savedKey, savedKey);
            var row = obj.Describe();
            var phase = saved["phase"]!.ToString();
            var previous = saved["previous"]!.ToString();
            var applied = saved["applied"]!.ToString();
            var currentSacl = row["sacl"]!.ToString();
            var allowed = phase is "pending" or "restoring" ? new[] { previous, applied } : [applied];
            if (phase == "conflict" || row["object_id"]?.ToString() != saved["object_id"]?.ToString() || !allowed.Contains(currentSacl))
            {
                saved["phase"] = "conflict";
                Save(state);
                return;
            }

            if (currentSacl != previous)
            {
                saved["phase"] = "restoring";
                Save(state);
                obj.SetSacl(previous);
                var after = obj.Describe();
                if (after["sacl"]?.ToString() != previous
                    || after["owner_sid"]?.ToString() != row["owner_sid"]?.ToString()
                    || after["dacl"]?.ToString() != row["dacl"]?.ToString()
                    || after["object_id"]?.ToString() != row["object_id"]?.ToString())
                {
                    saved["phase"] = "conflict";
                    Save(state);
                    return;
                }
            }

            targetsState.Remove(savedKey);
            Save(state);
        }
        catch (FileAuditNativeReadException ex) when (ex.Code == "file_audit_path_unavailable" && ex.NativeStatus is 2 or 3)
        {
            targetsState.Remove(savedKey);
            Save(state);
        }
        catch (Exception ex) when (ex is DirectoryNotFoundException or FileNotFoundException)
        {
            targetsState.Remove(savedKey);
            Save(state);
        }
        catch (AgentException ex) when (ex.Code == "file_audit_reparse_point")
        {
            saved["phase"] = "conflict";
            Save(state);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Keep state entry so restore can retry on the next cycle.
        }
    }

    private JsonObject Load()
    {
        try
        {
            try
            {
                if (files.Length(StatePath) > MaxStateBytes)
                    throw new AgentException("folder_audit_state_invalid");
            }
            catch (FileNotFoundException) { }
            catch (DirectoryNotFoundException) { }

            var raw = files.ReadAll(StatePath);
            if (raw is null)
                return new JsonObject { ["targets"] = new JsonObject() };

            var root = JsonNode.Parse(raw)!.AsObject();
            if (!JsonRead.HasExactly(root, "targets") || root["targets"] is not JsonObject targets || targets.Count > WorkstationFolderAudit.MaxTargets * 4)
                throw new FormatException();

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var (key, node) in targets)
            {
                if (!WorkstationFolderAudit.TryValidatePath(key, out _, out _) || !seen.Add(key)
                    || node is not JsonObject entry
                    || !JsonRead.HasExactly(entry, "target_id", "path", "object_id", "previous", "applied", "phase", "config_digest")
                    || !JsonRead.TryString(entry["target_id"], out var targetId) || targetId.Length is < 1 or > 128
                    || !JsonRead.TryString(entry["path"], out var path) || !WorkstationFolderAudit.TryValidatePath(path, out _, out _)
                    || !JsonRead.TryString(entry["object_id"], out var objId) || objId.Length > 256
                    || !JsonRead.TryString(entry["previous"], out var prev) || prev.Length > 65536
                    || !JsonRead.TryString(entry["applied"], out var applied) || applied.Length > 65536
                    || entry["phase"]?.ToString() is not ("pending" or "confirmed" or "restoring" or "conflict")
                    || !JsonRead.TryString(entry["config_digest"], out var digest) || digest.Length > 128)
                {
                    throw new FormatException();
                }
            }
            return root;
        }
        catch (Exception ex) when (ex is System.Text.Json.JsonException or InvalidOperationException or NullReferenceException or FormatException)
        {
            throw new AgentException("folder_audit_state_invalid");
        }
    }

    private void Save(JsonObject state)
    {
        var raw = CanonicalJson.ToBytes(state);
        if (raw.Length > MaxStateBytes) throw new AgentException("folder_audit_state_limit");
        files.WriteAtomic(StatePath, raw);
    }

    private static string ObjectKey(JsonObject targets, string path) =>
        targets.Select(item => item.Key).FirstOrDefault(k => k.Equals(path, StringComparison.OrdinalIgnoreCase)) ?? path;

    private static JsonObject StatusRow(string targetId, string path, string status, string? detail) => new()
    {
        ["target_id"] = targetId,
        ["path"] = path,
        ["status"] = status,
        ["detail"] = detail,
    };
}
