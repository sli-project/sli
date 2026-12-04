using Npgsql;

namespace Sli.Server.Storage.Lifecycle;

internal sealed partial class LifecycleRuntime
{
    public async Task PruneJournalHoursAsync(DateTime now, CancellationToken ct)
    {
        var hotDays = LifecycleConfiguration.EventRetentionDays(get, "HotRetentionDays", 14)
            ?? throw new LifecycleBlocked("storage_retention_days_invalid");
        await using var db = await Maintenance().OpenConnectionAsync(ct);
        if (!await JournalHoursReadyAsync(db, ct)) return;
        await using var prune = new NpgsqlCommand("select public.prune_journal_hours550(@cutoff)", db);
        prune.Parameters.AddWithValue("cutoff", now.ToUniversalTime().Date.AddDays(-hotDays));
        await prune.ExecuteNonQueryAsync(ct);
    }

    internal async Task RefreshJournalHoursAsync(CancellationToken ct)
    {
        await using var db = await source.OpenConnectionAsync(ct);
        if (!await JournalHoursReadyAsync(db, ct)) return;
        await using var refresh = new NpgsqlCommand("""
            select public.refresh_journal_hour550((
                select hour from public.journal_hourly_dirty550
                where hour<date_trunc('hour',statement_timestamp(),'UTC')
                order by hour desc limit 1))
            """, db);
        // Commit each hour independently so importers can update its dirty marker.
        for (int i = 0; i < 16 && await refresh.ExecuteScalarAsync(ct) is true; i++) { }
    }

    private static async Task<bool> JournalHoursReadyAsync(NpgsqlConnection db, CancellationToken ct)
    {
        await using var ready = new NpgsqlCommand("select to_regclass('public.journal_hourly_dirty550') is not null", db);
        return await ready.ExecuteScalarAsync(ct) is true;
    }
}
