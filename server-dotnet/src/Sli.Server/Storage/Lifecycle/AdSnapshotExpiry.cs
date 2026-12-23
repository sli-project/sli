using System.Diagnostics;
using System.Globalization;
using System.Text.Json.Nodes;
using Npgsql;
using static Sli.Server.Storage.Lifecycle.LifecyclePostgres;

namespace Sli.Server.Storage.Lifecycle;

internal sealed partial class LifecycleRuntime
{
    internal static async Task<int> HistoryDaysAsync(NpgsqlConnection db, NpgsqlTransaction? tx,
        Func<string, string?> get, CancellationToken ct)
    {
        var setting = await Rows(db, tx, "select value from public.storage_lifecycle_setting_v319", ct);
        string configured = setting.Count > 0 ? LifecycleJson.Text(setting.Single(), "value") : get("SLI_AD_SNAPSHOT_HISTORY_DAYS") ?? "365";
        if (!int.TryParse(configured, NumberStyles.None, CultureInfo.InvariantCulture, out int days) || days is < 7 or > 3650)
            throw new LifecycleBlocked("ad_snapshot_history_days_must_be_7_to_3650");
        return days;
    }

    internal static async Task<bool> ExpiryInstalledAsync(NpgsqlConnection db, CancellationToken ct) =>
        (await Rows(db, null, """
            select 1 from public.schema_migrations where version=721 and name='ad_snapshot_expiry'
              and to_regprocedure('public.expire_ad_snapshot721(uuid,timestamptz)') is not null
            """, ct)).Count == 1;

    public async Task<JsonObject> ExpireAdSnapshotsAsync(DateTime now, int batch, CancellationToken ct, Action<JsonObject> progress)
    {
        long start = Stopwatch.GetTimestamp();
        await using var db = await Maintenance().OpenConnectionAsync(ct);
        if (!await ExpiryInstalledAsync(db, ct)) return LifecycleJson.Result("skipped", "migration_721_required");
        int days = Math.Max(365, await HistoryDaysAsync(db, null, get, ct));
        var cutoff = now.ToUniversalTime().AddDays(-days);
        int limit = Math.Clamp(batch, 1, 4);
        var page = await Rows(db, null, """
            select m.slot_start_utc,m.manifest_id from public.ad_snapshot_manifests m
            where m.slot_start_utc < @cutoff
              and (m.slot_start_utc,m.manifest_id) > (select slot,id from public.ad_snapshot_cursor721)
            order by m.slot_start_utc,m.manifest_id limit @limit
            """, ct, ("cutoff", cutoff), ("limit", limit));
        var deleted = new JsonObject();
        var holds = new JsonObject();
        var result = new JsonObject { ["scanned"] = 0, ["deleted"] = deleted, ["holds"] = holds, ["failures"] = 0,
            ["history_days"] = days, ["continuation"] = page.Count == limit };
        static void Add(JsonObject obj, string key, long count) => obj[key] = (obj[key]?.GetValue<long>() ?? 0) + count;
        int scanned = 0, failures = 0;
        foreach (var candidate in page) {
            ct.ThrowIfCancellationRequested();
            var id = Guid.Parse(LifecycleJson.Text(candidate, "manifest_id"));
            long started = Stopwatch.GetTimestamp();
            try {
                await using var tx = await db.BeginTransactionAsync(ct);
                var row = (await Rows(db, tx, "select public.expire_ad_snapshot721(@id,@cutoff) as outcome",
                    ct, ("id", id), ("cutoff", cutoff))).Single()["outcome"]!.AsObject();
                var reason = LifecycleJson.Text(row, "reason");
                if (reason == "deleted") {
                    // The function keeps both writer locks and all dependency locks until commit.
                    // Recheck the durable records with the same serializer used by the writer.
                    await VerifyBatchesAsync(db, tx, id, ct);
                    ct.ThrowIfCancellationRequested();
                    await tx.CommitAsync(ct);
                    foreach (var pair in row["deleted"]!.AsObject()) Add(deleted, pair.Key, pair.Value!.GetValue<long>());
                    Add(result, "bytes", LifecycleJson.Number(row, "bytes"));
                    Add(result, "proof_rows", LifecycleJson.Number(row, "proof_rows"));
                } else {
                    await tx.RollbackAsync(ct);
                    Add(holds, reason, 1);
                }
            }
            catch (PostgresException ex) when (!ct.IsCancellationRequested && ex.SqlState is "55P03" or "40001" or "40P01") {
                Add(holds, "busy", 1);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested && ex is PostgresException or InvalidDataException or FormatException) {
                result["failures"] = ++failures;
                result["last_failure"] = ex is PostgresException pg ? pg.SqlState : "proof_mismatch";
            }
            double elapsed = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
            result["transaction_ms"] = elapsed;
            result["max_transaction_ms"] = Math.Max(elapsed, result["max_transaction_ms"]?.GetValue<double>() ?? 0);
            result["scanned"] = ++scanned;
            result["elapsed_ms"] = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
            progress(result);
        }
        // A cancelled page is replayable. A hold or a rolled back failure must not starve later domains.
        ct.ThrowIfCancellationRequested();
        if (page.Count == limit)
            await Execute(db, null, "update public.ad_snapshot_cursor721 set slot=@slot,id=@id", ct,
                ("slot", DateTimeOffset.Parse(LifecycleJson.Text(page[^1], "slot_start_utc"), CultureInfo.InvariantCulture).UtcDateTime),
                ("id", Guid.Parse(LifecycleJson.Text(page[^1], "manifest_id"))));
        else
            await Execute(db, null, "update public.ad_snapshot_cursor721 set slot=default,id=default", ct);
        result["elapsed_ms"] = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
        return result;
    }

    static async Task VerifyBatchesAsync(NpgsqlConnection db, NpgsqlTransaction tx, Guid id, CancellationToken ct)
    {
        var proofs = await Rows(db, tx, """
            select manifest_id,previous_manifest_id,domain_id,family,source_sha256,previous_sha256,batch_id,records_sha256,observed_at
            from public.ad_snapshot_history_confirmations where manifest_id=@id or previous_manifest_id=@id
            """, ct, ("id", id));
        if (proofs.Count != 4 || proofs.Any(p => LifecycleJson.Text(p, "family") is not ("users_v2" or "computers_v6")))
            throw new InvalidDataException();
        foreach (var h in proofs) {
            Guid manifest = Guid.Parse(h["manifest_id"]!.ToString());
            Guid? previous = h["previous_manifest_id"] is {} old ? Guid.Parse(old.ToString()) : null;
            long domain = LifecycleJson.Number(h, "domain_id");
            string family = LifecycleJson.Text(h, "family");
            string batch = SnapshotHistory.BatchId(manifest, previous, domain, family, LifecycleJson.Text(h, "source_sha256"), h["previous_sha256"]?.ToString());
            if (batch != LifecycleJson.Text(h, "batch_id")) throw new InvalidDataException();
            var at = DateTimeOffset.Parse(h["observed_at"]!.ToString(), CultureInfo.InvariantCulture);
            var records = await SnapshotChangeStore.ReadAsync(db, batch, domain, family, at, ct);
            var sequence = new JsonArray();
            foreach (var r in records) {
                var payload = JsonNode.Parse(r["payload_json"]!.GetValue<string>());
                if (LifecycleJson.Hash(new JsonArray(batch, payload)).ToLowerInvariant() != LifecycleJson.Text(r, "record_id"))
                    throw new InvalidDataException();
                sequence.Add(new JsonArray(r["record_id"]!.DeepClone(), r["payload_json"]!.DeepClone()));
            }
            if (LifecycleJson.Hash(sequence).ToLowerInvariant() != LifecycleJson.Text(h, "records_sha256")
                || await SnapshotChangeStore.DisplayAsync(db, manifest, domain, family, ct) is null)
                throw new InvalidDataException();
        }
    }
}
