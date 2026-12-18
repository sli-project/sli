using System.Data;
using System.Text.Json.Nodes;
using Npgsql;
using NpgsqlTypes;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Ingress;
using static Sli.Server.Storage.Lifecycle.LifecyclePostgres;

namespace Sli.Server.Storage.Lifecycle;

internal sealed class ReceiptRetention(NpgsqlDataSource maintenance, LifecycleFiles files, Action<bool>? waiting = null)
{
    private const int CandidateLimit = 64;

    internal async Task<JsonObject> RunAsync(DateTime cutoff, Guid after, int limit, CancellationToken ct)
    {
        if (cutoff.Kind != DateTimeKind.Utc || limit is < 1 or > 1000) throw new ArgumentException("receipt_retention_batch_invalid");
        var result = new JsonObject { ["status"] = "blocked", ["schema_ready"] = false,
            ["selected_count"] = 0L, ["deleted_count"] = 0L, ["held_count"] = 0L, ["held_reasons"] = new JsonObject(),
            ["last_scanned_packet_id"] = after.ToString(), ["physical_reclaim_performed"] = false };
        var audit = files.StartPurge("agent_receipts"); bool pending = false;
        await using var db = await maintenance.OpenConnectionAsync(ct);
        await using var tx = await db.BeginTransactionAsync(IsolationLevel.ReadCommitted, ct);
        async Task<JsonObject> RetryPage()
        {
            await tx.RollbackAsync(CancellationToken.None);
            result["status"] = "retry";
            result["reason"] = "receipt_retention_busy";
            result["transaction"] = "rolled_back";
            result["held_reasons"] = new JsonObject();
            files.PurgeReceipt(audit, result);
            return result;
        }
        try {
            await Execute(db, tx, "set local lock_timeout='5ms'", ct);
            var ready = await Rows(db, tx, """
                select exists(select 1 from pg_attribute where attrelid='public.sli_agents'::regclass
                  and attname='receipt_summary' and atttypid='jsonb'::regtype and not attisdropped
                  and has_column_privilege(current_user,attrelid,attnum,'SELECT')
                  and has_column_privilege(current_user,attrelid,attnum,'UPDATE'))
                  and has_table_privilege(current_user,'public.sli_agent_receipts','DELETE')
                  and has_column_privilege(current_user,'public.sli_agent_snapshot_chunks','packet_id','SELECT') as ready
                """, ct);
            if (ready[0]["ready"]?.GetValue<bool>() != true) {
                result["reason"] = "receipt_retention_schema_not_ready";
                result["message"] = "Свёртка квитанций ожидает обновления схемы хранения.";
                await tx.RollbackAsync(ct); result["transaction"] = "rolled_back";
                files.PurgeReceipt(audit, result); return result;
            }
            result["schema_ready"] = true;
            // Keep the UUID scan bounded even when the entire table is recent.
            // Stop at the last candidate we can process, never beyond it.
            var candidates = new List<Guid>();
            var owners = new HashSet<Guid>();
            int scanned = 0;
            Guid last = after;
            await using (var scan = new NpgsqlCommand("""
                select packet_id,agent_id,received_at < @cutoff
                from public.sli_agent_receipts where packet_id>@after order by packet_id limit @limit
                """, db, tx)) {
                scan.Parameters.AddWithValue("after", after);
                scan.Parameters.AddWithValue("limit", limit);
                scan.Parameters.AddWithValue("cutoff", cutoff);
                await using var reader = await scan.ExecuteReaderAsync(ct);
                while (candidates.Count < CandidateLimit && await reader.ReadAsync(ct)) {
                    scanned++;
                    last = reader.GetGuid(0);
                    if (!reader.GetBoolean(2)) continue;
                    candidates.Add(last);
                    owners.Add(reader.GetGuid(1));
                }
            }
            result["candidate_count"] = candidates.Count;
            if (candidates.Count > 0) {
                // Same lock order as intake. Missing even one owner means the
                // entire page must be retried from the last committed cursor.
                var agents = owners.ToArray();
                var locked = await LockedRows(db, tx, """
                    select id from public.sli_agents where id=any(@agents) order by id for no key update skip locked
                    """, waiting, ct, ("agents", agents));
                if (locked.Count != agents.Length) return await RetryPage();
                await CompactAsync(db, tx, cutoff, candidates.ToArray(), agents, result, ct);
            }
            long fresh = scanned - candidates.Count;
            if (fresh > 0) StorageLifecycleWorker.Add(result["held_reasons"]!.AsObject(), "within_seven_days", fresh);
            result["selected_count"] = (long)scanned;
            result["held_count"] = fresh + LifecycleJson.Number(result, "held_count");
            result["last_scanned_packet_id"] = last.ToString();
            result["status"] = "verified_pending_commit"; files.PurgeReceipt(audit, result);
            pending = true; await tx.CommitAsync(ct); pending = false;
            result["status"] = scanned == limit || candidates.Count == CandidateLimit ? "partial" : "complete";
            result["transaction"] = "committed";
        } catch (PostgresException error) when (!pending && error.SqlState is PostgresErrorCodes.LockNotAvailable or PostgresErrorCodes.DeadlockDetected) {
            return await RetryPage();
        } catch (Exception error) {
            try { await tx.RollbackAsync(CancellationToken.None); } catch { }
            result["status"] = "blocked"; result["reason"] = LifecycleJson.Failure(error);
            result["transaction"] = pending ? "commit_unconfirmed" : "rolled_back"; result["deleted_count"] = 0L;
            files.PurgeReceipt(audit, result); throw;
        }
        files.PurgeReceipt(audit, result); return result;
    }

    async Task CompactAsync(NpgsqlConnection db, NpgsqlTransaction tx, DateTime cutoff, Guid[] ids, Guid[] agents,
        JsonObject result, CancellationToken ct)
    {
        // Keep pending inbox references visible before compacting their receipt.
        await LockedRows(db, tx, "lock table public.sli_agent_packet_inbox in share mode", waiting, ct);
        await LockedRows(db, tx, "lock table public.sli_agent_receipts in share row exclusive mode", waiting, ct);
        // Never cascade an unknown dependency into evidence loss.
        var dependencies = await Rows(db, tx, "select conrelid::regclass::text as relation,confdeltype::text as action from pg_constraint where contype='f' and confrelid='public.sli_agent_receipts'::regclass", ct);
        if (dependencies.Any(d => LifecycleJson.Text(d,"relation").Split('.').Last().Trim('"') is not
            ("sli_agent_packet_inbox" or "sli_agent_snapshot_chunks" or "payload_expirations") || LifecycleJson.Text(d,"action") is not ("a" or "r")))
            throw new LifecycleBlocked("unknown_receipt_dependency");
        var rows = await Rows(db, tx, """
            select r.*,coalesce((select sequence from public.sli_agent_receipts p
                where p.agent_id=r.agent_id and p.module_id=r.module_id and p.sequence<r.sequence order by sequence desc limit 1),0)
                as previous_sequence,case
              when r.received_at>=@cutoff then 'within_seven_days'
              when exists(select 1 from public.sli_agent_packet_inbox i where i.packet_id=r.packet_id) then 'inbox_present'
              when exists(select 1 from public.sli_agent_snapshot_chunks s where s.packet_id=r.packet_id) then 'snapshot_reference'
              when exists(select 1 from sli_plugin_file_audit.payload_expirations x where x.packet_id=r.packet_id) then 'file_payload_reference'
              else 'eligible' end as classification
            from public.sli_agent_receipts r where packet_id=any(@ids) and agent_id=any(@agents) order by packet_id
            """, ct, ("ids", ids), ("agents", agents), ("cutoff", cutoff));
        await MergeAndDeleteAsync(db, tx, rows, result, ct);
    }

    internal static async Task MergeAndDeleteAsync(NpgsqlConnection db, NpgsqlTransaction tx, List<JsonObject> rows,
        JsonObject result, CancellationToken ct)
    {
        foreach (var row in rows.Where(r => LifecycleJson.Text(r,"classification") == "eligible")) {
            var envelope = row["envelope"]!.AsObject();
            if (row["receipt"]?["status"]?.ToString() != "committed" || envelope["agent_id"]?.ToString() != LifecycleJson.Text(row,"agent_id")
                || envelope["module_id"]?.ToString() != LifecycleJson.Text(row,"module_id")
                || envelope["packet_id"]?.ToString() != LifecycleJson.Text(row,"packet_id")
                || envelope["sequence"]?.ToString() != LifecycleJson.Text(row,"sequence")
                || Packets.Digest(envelope) != LifecycleJson.Text(row,"envelope_sha256")) row["classification"] = "receipt_unconfirmed";
        }
        foreach (var held in rows.Where(r => LifecycleJson.Text(r,"classification") != "eligible").GroupBy(r => LifecycleJson.Text(r,"classification")))
            result["held_reasons"]![held.Key] = held.LongCount();
        var eligible = rows.Where(r => LifecycleJson.Text(r,"classification") == "eligible").ToArray();
        foreach (var group in eligible.GroupBy(r => (Agent: Guid.Parse(LifecycleJson.Text(r,"agent_id")), Module: LifecycleJson.Text(r,"module_id")))) {
            var prior = await Rows(db, tx, "select receipt_summary->@module as summary from public.sli_agents where id=@agent", ct,
                ("agent", group.Key.Agent), ("module", group.Key.Module));
            var previous = prior[0]["summary"] as JsonObject;
            // Merge emits ordered, disjoint ranges. Walk them once alongside
            // the candidate sequences to include already compacted predecessors.
            if (previous?["ranges"] is JsonArray ranges) {
                int i = 0;
                foreach (var row in group.OrderBy(r => r["sequence"]!.GetValue<long>())) {
                    long sequence = row["sequence"]!.GetValue<long>();
                    while (i < ranges.Count && ranges[i]![0]!.GetValue<long>() < sequence) i++;
                    if (i > 0) row["previous_sequence"] = Math.Max(row["previous_sequence"]!.GetValue<long>(),
                        Math.Min(sequence - 1, ranges[i - 1]![1]!.GetValue<long>()));
                }
            }
            var summary = AgentReceiptSummary.Merge(previous, group);
            await using var update = new NpgsqlCommand("update public.sli_agents set receipt_summary=jsonb_set(receipt_summary,array[@module],@summary) where id=@agent returning receipt_summary->@module", db, tx) { CommandTimeout = 0 };
            update.Parameters.AddWithValue("agent", group.Key.Agent); update.Parameters.AddWithValue("module", group.Key.Module);
            update.Parameters.AddWithValue("summary", NpgsqlDbType.Jsonb, summary.ToJsonString());
            var saved = await update.ExecuteScalarAsync(ct);
            if (saved is not string text || !JsonNode.DeepEquals(summary, JsonNode.Parse(text))) throw new LifecycleBlocked("receipt_summary_readback_mismatch");
        }
        Guid[] removed = eligible.Select(r => Guid.Parse(LifecycleJson.Text(r,"packet_id"))).ToArray();
        var deleted = await Rows(db, tx, "delete from public.sli_agent_receipts where packet_id=any(@ids) returning packet_id", ct, ("ids", removed));
        if (!deleted.Select(r => Guid.Parse(LifecycleJson.Text(r,"packet_id"))).Order().SequenceEqual(removed.Order()))
            throw new LifecycleBlocked("receipt_retention_delete_mismatch");
        if ((await Rows(db, tx, "select packet_id from public.sli_agent_receipts where packet_id=any(@ids)", ct, ("ids", removed))).Count != 0)
            throw new LifecycleBlocked("receipt_retention_readback_mismatch");
        result["deleted_count"] = (long)deleted.Count;
        result["held_count"] = (long)(rows.Count-eligible.Length);
    }
}
