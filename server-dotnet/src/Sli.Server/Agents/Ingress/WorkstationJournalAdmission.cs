using System.Text;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using Npgsql;
using NpgsqlTypes;
using Sli.Agent.Core;

namespace Sli.Server.Agents.Ingress;

internal sealed record WorkstationJournalScope(long ServerId, long DomainId, string Computer, string Alias, JsonObject Config,
    bool InstallerScope, bool HostIntegrity = false, bool Sessions = false, bool Firewall = false, bool Protection = false, bool AdminEvents = false);

internal static class WorkstationJournalAdmission
{
    internal static readonly int[] PreviousEventIds = [1102, 4624, 4625, 4698, 4732, 4733, 5001, 5010, 5012, 7036, 7040, 7045];
    internal static readonly int[] LegacyEventIds = [1102, 4624, 4625, 4688, 4698, 4732, 4733, 5001, 5010, 5012, 6416, 7036, 7040, 7045];
    internal static readonly int[] AdminEventIds = [4697, 4699, 4700, 4701, 4702, .. WorkstationPolicy.LocalAccountIds, 5004];
    internal static readonly int[] EventIds = [.. LegacyEventIds, .. AdminEventIds, 5007];
    internal static readonly int[] IntegrityEventIds = [.. LegacyEventIds, .. HostIntegrityAudit.EventIds];
    internal static readonly int[] SessionEventIds = [.. IntegrityEventIds, .. WorkstationSessions.EventIds];
    internal static readonly int[] FirewallEventIds = [.. SessionEventIds, .. AdminEventIds, .. WorkstationPolicy.AdditionalIds, .. DcFirewallAudit.EventIds];
    private const string AdminAvailable = "exists(select 1 from public.schema_migrations where version=704 and name='workstation_admin_events')";
    internal static async Task<bool> AdminAsync(NpgsqlConnection db, NpgsqlTransaction tx, CancellationToken ct)
    {
        await using var query = new NpgsqlCommand($"select {AdminAvailable}", db, tx);
        return await query.ExecuteScalarAsync(ct) is true;
    }

    private const string SessionsAvailable = "to_regprocedure('public.workstation_sessions598()') is not null";
    private const string IntegrityAvailable = "to_regprocedure('public.workstation_host_integrity596()') is not null";
    private const string ProtectionAvailable = "to_regprocedure('public.workstation_protection622()') is not null";
    internal static async Task<bool> ProtectionAsync(NpgsqlConnection db, NpgsqlTransaction tx, CancellationToken ct)
    {
        await using var query = new NpgsqlCommand($"select {ProtectionAvailable}", db, tx);
        return await query.ExecuteScalarAsync(ct) is true;
    }

    private const string FirewallAvailable = "to_regprocedure('public.workstation_firewall603()') is not null";
    internal const string InstallerDomain = "workstations.invalid";

    internal static async Task<bool> ExpandedAsync(NpgsqlConnection db, NpgsqlTransaction tx, CancellationToken ct)
    {
        await using var query = new NpgsqlCommand("select to_regprocedure('public.workstation_package_approved459(uuid)') is not null", db, tx);
        return await query.ExecuteScalarAsync(ct) is true;
    }

    internal static async Task<bool> SessionsAsync(NpgsqlConnection db, NpgsqlTransaction tx, CancellationToken ct)
    {
        await using var query = new NpgsqlCommand($"select {SessionsAvailable}",db,tx);
        return await query.ExecuteScalarAsync(ct) is true;
    }

    internal static async Task<bool> IntegrityAsync(NpgsqlConnection db, NpgsqlTransaction tx, CancellationToken ct)
    {
        await using var query = new NpgsqlCommand($"select {IntegrityAvailable}", db, tx);
        return await query.ExecuteScalarAsync(ct) is true;
    }

    internal static async Task<bool> FirewallAsync(NpgsqlConnection db, NpgsqlTransaction tx, CancellationToken ct)
    {
        await using var query = new NpgsqlCommand($"select {FirewallAvailable}", db, tx);
        return await query.ExecuteScalarAsync(ct) is true;
    }

    internal static async Task<bool> AvailableAsync(NpgsqlConnection db, NpgsqlTransaction tx, CancellationToken ct)
    {
        await using var query = new NpgsqlCommand("select to_regprocedure('public.workstation_journal_scope412(uuid,text,text)') is not null", db, tx);
        return await query.ExecuteScalarAsync(ct) is true;
    }

    internal static async Task<bool> PluginEnabledAsync(NpgsqlConnection db, NpgsqlTransaction tx, CancellationToken ct)
    {
        await using var query = new NpgsqlCommand("select public.workstation_runtime_enabled_v376()", db, tx);
        return await query.ExecuteScalarAsync(ct) is true;
    }

    internal static async Task<bool> SetAsync(NpgsqlConnection db, NpgsqlTransaction tx, Guid agent, bool enabled, CancellationToken ct)
    {
        await using var query = new NpgsqlCommand("select public.set_workstation_journal_grant412(@agent,@enabled)", db, tx);
        query.Parameters.AddWithValue("agent", agent);
        query.Parameters.AddWithValue("enabled", enabled);
        return await query.ExecuteScalarAsync(ct) is true;
    }

    internal static async Task<WorkstationJournalScope?> ReadAsync(NpgsqlConnection db, NpgsqlTransaction tx, Guid agent,
        string? source, string? revision, CancellationToken ct)
    {
        await using var query = new NpgsqlCommand($"""
            select s.server_id,s.domain_id,s.computer,s.alias,s.config::text,
                   exists(select 1 from public.domains d where d.id=s.domain_id and d.fqdn=@installer_domain and d.is_archived),
                   {IntegrityAvailable}, {SessionsAvailable}, {FirewallAvailable}, {ProtectionAvailable}, {AdminAvailable}
            from public.workstation_journal_scope412(@agent,@source,@revision) s
            """, db, tx);
        query.Parameters.AddWithValue("agent", agent);
        query.Parameters.AddWithValue("source", NpgsqlDbType.Text, (object?)source ?? DBNull.Value);
        query.Parameters.AddWithValue("revision", NpgsqlDbType.Text, (object?)revision ?? DBNull.Value);
        query.Parameters.AddWithValue("installer_domain", InstallerDomain);
        WorkstationJournalScope? result;
        await using (var scope = await query.ExecuteReaderAsync(ct))
        {
            if (!await scope.ReadAsync(ct)) return null;
            result = new(scope.GetInt64(0), scope.GetInt64(1), scope.GetString(2), scope.GetString(3), JsonNode.Parse(scope.GetString(4))!.AsObject(),
                scope.GetBoolean(5), scope.GetBoolean(6), scope.GetBoolean(7), scope.GetBoolean(8), scope.GetBoolean(9), scope.GetBoolean(10));
        }
        var folderTargets = await Control.WorkstationFolderAuditControl.LoadActiveTargetsForAgentAsync(db, tx, agent, ct);
        if (folderTargets is { Count: > 0 })
            result = result with { Config = Control.WorkstationFolderAuditControl.WithFolderTargets(result.Config, folderTargets) };
        return result;
    }

    internal static bool SupportsConfig(JsonObject config, int[]? eventIds = null) =>
        config["allow_event_ids"] is JsonArray requested
        && requested.All(value => value is JsonValue item && item.TryGetValue<int>(out int id) && (eventIds ?? EventIds).Contains(id));

    private static bool MatchesComputer(WorkstationJournalScope scope, string name) =>
        string.Equals(name, scope.Computer, StringComparison.OrdinalIgnoreCase)
        || string.Equals(name, scope.Alias, StringComparison.OrdinalIgnoreCase)
        || scope.InstallerScope && name.IndexOf('.') is > 0 and var separator
            && string.Equals(name[..separator], scope.Alias, StringComparison.OrdinalIgnoreCase);

    // The SQL proof compares event_rows and records by ordinal. Compact both together,
    // retaining the original capture cursor even when every event predates the rename.
    internal static int FilterComputer(WorkstationJournalScope scope, JsonArray rows, ref JsonObject packet, out int foreignBlocks)
    {
        foreignBlocks = 0;
        var removed = new HashSet<string>();
        for (int i = rows.Count - 1; i >= 0; i--)
        {
            var row = rows[i]!;
            if (row["machine_name"] is not JsonValue machine || !machine.TryGetValue<string>(out var name))
                throw new ArgumentException();
            if (MatchesComputer(scope, name)) continue;
            if (removed.Count == 0) packet = packet.DeepClone().AsObject();
            if (row["event_id"]!.ToJsonString() == WorkstationFirewall.BlockEventKey) foreignBlocks++;
            removed.Add(row["record_id"]!.ToJsonString());
            packet["records"]!.AsArray().RemoveAt(i);
            rows.RemoveAt(i);
        }
        if (removed.Count == 0) return 0;
        packet["header"]!["record_id_range"] = new JsonObject {
            ["first"] = rows.FirstOrDefault()?["record_id"]?.DeepClone(),
            ["last"] = rows.LastOrDefault()?["record_id"]?.DeepClone()
        };
        var context = packet["context"]!["workstations"]!.AsObject();
        if (context["process_signatures"] is JsonArray signatures)
            foreach (var entry in signatures.Where(item => removed.Contains(item!["record_id"]!.ToJsonString())).ToArray())
                signatures.Remove(entry);
        foreach (string id in removed)
            (context["process_drive_types"] as JsonObject)?.Remove(id);
        if (context[WorkstationSigma.Key] is JsonObject sigma)
        {
            var commands = sigma["commands"]!.AsObject();
            foreach (string id in removed) commands.Remove(id);
            int retained = rows.Count(row => row!["event_id"]!.ToJsonString() == "4688");
            if (retained == 0) context.Remove(WorkstationSigma.Key);
            else sigma["too_long"] = Math.Min(sigma["too_long"]!.GetValue<int>(), retained - commands.Count);
        }
        return removed.Count;
    }

    internal static bool MatchesRows(WorkstationJournalScope scope, JsonArray rows)
    {
        var firewall = scope.Firewall && rows.Any(row => row?["event_id"] is JsonValue kind && kind.TryGetValue<int>(out var id)
            && WorkstationFirewall.IsEvent(id)) ? WorkstationPolicy.Parse(scope.Config) : null;
        var folderAudit = rows.Any(row => row?["event_id"] is JsonValue kind && kind.TryGetValue<int>(out var id)
            && WorkstationFolderAudit.EventIds.Contains(id)) ? WorkstationPolicy.Parse(scope.Config) : null;
        return rows.All(row =>
        row?["event_id"] is JsonValue kind && kind.TryGetValue<int>(out int id) && (LegacyEventIds.Contains(id)
            || (scope.HostIntegrity && HostIntegrityAudit.EventIds.Contains(id)
                || scope.AdminEvents && AdminEventIds.Contains(id)
                || scope.Protection && WorkstationPolicy.AdditionalIds.Contains(id) || scope.Sessions && WorkstationSessions.EventIds.Contains(id))
                && scope.Config["allow_event_ids"] is JsonArray allowed
                && allowed.Any(item => item is JsonValue value && value.TryGetValue<int>(out int code) && code == id)
            || firewall?.FirewallEventEnabled(id) == true
            || folderAudit?.FolderAuditEventEnabled(id) == true)
        && row["machine_name"] is JsonValue machine && machine.TryGetValue<string>(out var name)
        && MatchesComputer(scope, name)
        && (id is not (4688 or 6416) || BoundedFields(row.AsObject(), id)));
    }

    private static bool BoundedFields(JsonObject row, int id)
    {
        XNamespace ns = EventXml.Namespace;
        var native = EventXml.ParseBounded(row["xml"]!.GetValue<string>());
        return native.Descendants(ns + "EventData").Elements(ns + "Data")
            .Where(field => id == 6416 || field.Attribute("Name")?.Value == "CommandLine")
            .All(field => Encoding.UTF8.GetByteCount(field.Value) <= (id == 6416
                ? WorkstationsModule.DeviceFieldMaxBytes : WorkstationsModule.ProcessCommandLineMaxBytes));
    }
}
