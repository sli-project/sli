using Npgsql;
using NpgsqlTypes;
using System.Text.Json.Nodes;
using Sli.Agent.Protocol;
using Sli.Server.Storage.Lifecycle;
using Sli.Server.Agents.Consumer;

namespace Sli.Server.Agents.SnapshotPublication;

// Independent cursor and retry clock are held by the single post-collection host.
public sealed class SnapshotCycleConsumer
{
    private (DateTime Slot, Guid Id)? after;
    private readonly Dictionary<Guid, SnapshotPublicationFailure> adFailures = new();
    // Memory only: failed manifests remain unconfirmed and a server restart retries them.
    private readonly HashSet<Guid> invalidHistory = [];
    private static readonly string[] AdFamilies = ["users_v2", "computers_v6"];
    private volatile SnapshotPublicationFailure[] latestAdFailures = [];
    internal JsonObject? Cursor { get; private set; }
    internal JsonArray AdPublicationFailures() => new(latestAdFailures
        .Select(failure => (JsonNode)new JsonObject { ["domain"] = failure.Domain, ["stage"] = failure.Stage,
            ["observed_at_utc"] = failure.ObservedAt.ToString("O") })
        .ToArray());
    public async Task<PostCollectionBatch> RunOnceAsync(string connectionString, CancellationToken ct)
    {
        var connection = new NpgsqlConnectionStringBuilder(connectionString) { CommandTimeout = 0, Pooling = false, Multiplexing = false };
        connection.Options = (connection.Options ?? "") + " -c statement_timeout=0 -c lock_timeout=0";
        await using var db = new NpgsqlConnection(connection.ConnectionString);
        await db.OpenAsync(ct);
        await using (var role = new NpgsqlCommand("set role adlog_context_worker", db))
            await role.ExecuteNonQueryAsync(ct);
        var cycles = new List<(Guid Id, string Module, bool PendingTransport, DateTime Slot)>();
        await using (var select = new NpgsqlCommand("""
            select cycle_id,module_id,transport_state='pending',slot_start_utc::timestamptz from sli_agent_snapshot_cycles
            where (transport_state='pending' or publication_state='pending')
              and (@after is null or (slot_start_utc::timestamptz,cycle_id) > (@slot,@after))
            order by slot_start_utc::timestamptz,cycle_id limit 4
            """, db))
        {
            select.Parameters.AddWithValue("after", NpgsqlDbType.Uuid, after is null ? DBNull.Value : after.Value.Id);
            select.Parameters.AddWithValue("slot", NpgsqlDbType.TimestampTz, after is null ? DBNull.Value : after.Value.Slot);
            await using var reader = await select.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct)) cycles.Add((reader.GetGuid(0), reader.GetString(1), reader.GetBoolean(2), reader.GetDateTime(3)));
        }
        int completed = 0;
        var reasons = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var cycle in cycles)
        {
            ct.ThrowIfCancellationRequested();
            string? reason;
            try
            {
                var result = cycle.Module switch {
                    "sli.gpo-snapshot" => await GpoSnapshotPublisher.ProcessAsync(db, cycle.Id, ct),
                    "sli.ad-snapshot" => await AdSnapshotPublisher.ProcessAsync(db, cycle.Id, ct),
                    _ => throw new ProtocolException("agent_snapshot_cycle_invalid")
                };
                if (cycle.PendingTransport && result.TransportComplete) completed++;
                if (result.Failure is { } failure) adFailures[cycle.Id] = failure;
                else adFailures.Remove(cycle.Id);
                reason = result.PendingReason;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (ProtocolException error) {
                adFailures.Remove(cycle.Id);
                reason = SafeReason(error.Code);
                if (reason == "agent_snapshot_cycle_invalid")
                    SnapshotPublicationFailure.Log(cycle.Module == "sli.ad-snapshot" ? "ad" : "gpo", "cycle", error);
            }
            catch (Exception error) {
                SnapshotPublicationFailure.Log(cycle.Module == "sli.ad-snapshot" ? "ad" : "gpo", "cycle", error);
                reason = "agent_snapshot_cycle_invalid";
            }
            if (reason is not null) reasons[reason] = reasons.GetValueOrDefault(reason) + 1;
            // Advance only after the transaction has ended, including deferred cycles.
            after = (cycle.Slot, cycle.Id);
            Cursor = new() { ["slot_start_utc"] = cycle.Slot.ToString("O"), ["cycle_id"] = cycle.Id.ToString("D") };
        }
        if (cycles.Count == 0) { after = null; Cursor = null; }
        if (adFailures.Count > 0)
        {
            await using var pending = new NpgsqlCommand("select cycle_id from sli_agent_snapshot_cycles where cycle_id=any(@ids) and publication_state='pending'", db);
            pending.Parameters.AddWithValue("ids", adFailures.Keys.ToArray());
            var retained = new HashSet<Guid>();
            await using var reader = await pending.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct)) retained.Add(reader.GetGuid(0));
            foreach (var id in adFailures.Keys.Where(id => !retained.Contains(id)).ToArray()) adFailures.Remove(id);
        }
        latestAdFailures = adFailures.Values.OrderByDescending(failure => failure.ObservedAt)
            .DistinctBy(failure => failure.Domain, StringComparer.Ordinal).ToArray();
        // Snapshot processing also runs against the predecessor during rollback.
        await using var inventory = new NpgsqlCommand("select to_regprocedure('public.advance_workstation_ad_inventory436()') is not null", db);
        if (await inventory.ExecuteScalarAsync(ct) is true)
        {
            inventory.CommandText = "select public.advance_workstation_ad_inventory436()";
            if (await inventory.ExecuteScalarAsync(ct) is long domain)
            {
                Cursor ??= new();
                Cursor["workstation_inventory_domain_id"] = domain;
            }
        }
        await PublishHistoryAsync(db, ct);
        return new(cycles.Count, completed, reasons) { Cursor = Cursor };
    }

    // List only pass-stopping failures so an unexpected comparison error cannot starve the queue.
    private static bool StopsHistoryPass(Exception error, CancellationToken ct)
    {
        if (error is OperationCanceledException && ct.IsCancellationRequested) return true;
        for (Exception? cause = error; cause != null; cause = cause.InnerException)
        {
            if (cause is PostgresException pg && (pg.SqlState.StartsWith("22", StringComparison.Ordinal)
                || pg.SqlState.StartsWith("23", StringComparison.Ordinal))) continue;
            if (cause is NpgsqlException or IOException or TimeoutException) return true;
        }
        return false;
    }

    private async Task PublishHistoryAsync(NpgsqlConnection db, CancellationToken ct)
    {
        try
        {
            await using var available = new NpgsqlCommand("""
                select to_regclass('public.ad_snapshot_manifests') is not null
                   and to_regclass('public.ad_snapshot_manifest_sources') is not null
                   and to_regclass('public.users_report_v2_snapshots') is not null
                   and to_regclass('public.computers_v6_source_snapshots') is not null
                   and to_regclass('public.ad_snapshot_history_confirmations') is not null
                   and to_regclass('public.ad_snapshot_change_history') is not null
                   and to_regprocedure('public.create_ad_snapshot_change_partition(timestamptz)') is not null
                """, db);
            if (await available.ExecuteScalarAsync(ct) is not true) return;
            var pending = await SnapshotHistory.PendingManifests(db, null, AdFamilies, invalidHistory.ToArray(), 4, ct);
            var history = new SnapshotHistory();
            foreach (var id in pending)
            {
                ct.ThrowIfCancellationRequested();
                string? family = null;
                try
                {
                    await using var tx = await db.BeginTransactionAsync(ct);
                    await LifecyclePostgres.Execute(db, tx,
                        "select pg_advisory_xact_lock(hashtext('sli_ad_snapshot_change_history_v1'))", ct);
                    foreach (var current in AdFamilies)
                    {
                        family = current;
                        await history.PublishManifest(db, tx, id, ct, [current]);
                    }
                    family = null;
                    await tx.CommitAsync(ct);
                }
                catch (Exception error) when (!StopsHistoryPass(error, ct))
                {
                    invalidHistory.Add(id);
                    SnapshotPublicationFailure.Log("ad", "history", error, id, family);
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception error)
        {
            // Connection and database failures stop this pass only.
            SnapshotPublicationFailure.Log("ad", "history", error);
        }
    }

    internal static string SafeReason(string code) => code is
        "agent_disabled" or "agent_module_not_assigned" or "agent_packet_attestation_invalid" or
        "agent_source_not_bound" or "agent_plugin_disabled" ? code : "agent_snapshot_cycle_invalid";
}
