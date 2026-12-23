using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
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
            select 1 from public.schema_migrations where version=729 and name='ad_snapshot_expiry'
              and to_regprocedure('public.expire_ad_snapshot729(uuid,timestamptz)') is not null
            """, ct)).Count == 1;

    public async Task<JsonObject> ExpireAdSnapshotsAsync(DateTime now, int batch, CancellationToken ct, Action<JsonObject> progress)
    {
        long start = Stopwatch.GetTimestamp();
        await using var db = await Maintenance().OpenConnectionAsync(ct);
        if (!await ExpiryInstalledAsync(db, ct)) return LifecycleJson.Result("skipped", "migration_729_required");
        int days = Math.Max(365, await HistoryDaysAsync(db, null, get, ct));
        var cutoff = now.ToUniversalTime().AddDays(-days);
        int limit = Math.Clamp(batch, 1, 4);
        var page = await Rows(db, null, """
            select m.slot_start_utc,m.manifest_id from public.ad_snapshot_manifests m
            where m.slot_start_utc < @cutoff
              and (m.slot_start_utc,m.manifest_id) > (select slot,id from public.ad_snapshot_cursor729)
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
                var row = (await Rows(db, tx, "select public.expire_ad_snapshot729(@id,@cutoff) as outcome",
                    ct, ("id", id), ("cutoff", cutoff))).Single()["outcome"]!.AsObject();
                var reason = LifecycleJson.Text(row, "reason");
                if (reason == "deleted") {
                    // The function keeps both writer locks and all dependency locks until commit.
                    // Recheck the durable records with the same serializer used by the writer.
                    await VerifyBatchesAsync(db, tx, id, Guid.Parse(row["successor"]!.ToString()), ct);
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
            catch (Exception ex) when (!ct.IsCancellationRequested && ex is PostgresException or InvalidDataException or FormatException or System.Text.Json.JsonException) {
                result["failures"] = ++failures;
                result["last_failure"] = ex is PostgresException pg ? pg.SqlState : "proof_mismatch";
            }
            double elapsed = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
            result["transaction_ms"] = elapsed;
            result["max_transaction_ms"] = Math.Max(elapsed, result["max_transaction_ms"]?.GetValue<double>() ?? 0);
            result["scanned"] = ++scanned;
            result["elapsed_ms"] = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
            // Only report a position that a restarted worker can resume from.
            var slot = LifecycleJson.Text(candidate, "slot_start_utc");
            await Execute(db, null, "update public.ad_snapshot_cursor729 set slot=@slot,id=@id", ct,
                ("slot", DateTimeOffset.Parse(slot, CultureInfo.InvariantCulture).UtcDateTime), ("id", id));
            result["cursor"] = new JsonArray(slot, id.ToString("D"));
            progress(result);
        }
        ct.ThrowIfCancellationRequested();
        if (page.Count < limit)
            await Execute(db, null, "update public.ad_snapshot_cursor729 set slot=default,id=default", ct);
        result["elapsed_ms"] = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
        return result;
    }

    static async Task VerifyBatchesAsync(NpgsqlConnection db, NpgsqlTransaction tx, Guid id, Guid successor, CancellationToken ct)
    {
        var proofs = await Rows(db, tx, """
            select manifest_id,previous_manifest_id,domain_id,family,source_sha256,previous_sha256,batch_id,records_sha256,record_count,observed_at
            from public.ad_snapshot_history_confirmations where manifest_id=@id or previous_manifest_id=@id
                or (manifest_id=@successor and family in ('users_v2','computers_v6'))
            """, ct, ("id", id), ("successor", successor));
        if (proofs.Count is not (4 or 6) || proofs.Count(p => p["previous_manifest_id"]?.ToString() == id.ToString()) != 2
            || proofs.Any(p => LifecycleJson.Text(p, "family") is not ("users_v2" or "computers_v6")))
            throw new InvalidDataException();
        foreach (var h in proofs) {
            Guid manifest = Guid.Parse(h["manifest_id"]!.ToString());
            Guid? previous = h["previous_manifest_id"] is {} old ? Guid.Parse(old.ToString()) : null;
            long domain = LifecycleJson.Number(h, "domain_id");
            string family = LifecycleJson.Text(h, "family");
            string batch = SnapshotHistory.BatchId(manifest, previous, domain, family, LifecycleJson.Text(h, "source_sha256"), h["previous_sha256"]?.ToString());
            if (batch != LifecycleJson.Text(h, "batch_id")) throw new InvalidDataException();
            var at = DateTimeOffset.Parse(h["observed_at"]!.ToString(), CultureInfo.InvariantCulture);
            await using var command = new NpgsqlCommand("""
                select record_kind, record_id, payload_json from public.ad_snapshot_change_history
                where manifest_id=$1 and domain_id=$2 and family=$3 and observed_at=$4 and batch_id=$5
                order by record_kind collate "C", case when record_kind='changes' then ordinal end, record_id collate "C"
                """, db, tx) { CommandTimeout = 0 };
            foreach (object value in new object[] { manifest, domain, family, at.UtcDateTime, batch })
                command.Parameters.Add(new NpgsqlParameter { Value = value });
            await using var reader = await command.ExecuteReaderAsync(System.Data.CommandBehavior.SequentialAccess, ct);
            using var history = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            using var display = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            history.AppendData("["u8);
            display.AppendData("["u8);
            long records = 0, changes = 0;
            JsonObject? header = null;
            while (await reader.ReadAsync(ct)) {
                string kind = reader.GetString(0), key = reader.GetString(1), text = reader.GetString(2);
                var payload = JsonNode.Parse(text)?.AsObject() ?? throw new InvalidDataException();
                var identity = kind == "history" ? new JsonArray(batch, payload) : new JsonArray(batch, kind, payload);
                if (LifecycleJson.Hash(identity).ToLowerInvariant() != key) throw new InvalidDataException();
                if (kind == "changes_header" && header is null) {
                    header = payload;
                    continue;
                }
                if (kind is not ("changes" or "history")) throw new InvalidDataException();
                var digest = kind == "history" ? history : display;
                if ((kind == "history" ? records++ : changes++) > 0) digest.AppendData(","u8);
                digest.AppendData(Encoding.UTF8.GetBytes(LifecycleJson.Canonical(new JsonArray(key, text))));
            }
            static string Finish(IncrementalHash digest) {
                digest.AppendData("]"u8);
                return Convert.ToHexStringLower(digest.GetHashAndReset());
            }
            if (records != LifecycleJson.Number(h, "record_count") || Finish(history) != LifecycleJson.Text(h, "records_sha256")
                || header is null || changes != header["count"]?.GetValue<long>() || Finish(display) != header["records_sha256"]?.ToString())
                throw new InvalidDataException();
        }
    }
}
