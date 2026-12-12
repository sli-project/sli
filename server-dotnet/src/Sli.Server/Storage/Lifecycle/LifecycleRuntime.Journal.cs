using Npgsql;

namespace Sli.Server.Storage.Lifecycle;

internal sealed partial class LifecycleRuntime
{
    public async Task PruneJournalHoursAsync(DateTime now, CancellationToken ct)
    {
        await using var db = await Maintenance().OpenConnectionAsync(ct);
        if (!await JournalHoursReadyAsync(db, ct)) return;
        await using var reader = await source.OpenConnectionAsync(ct);
        var hotDays = await HotRetentionDaysAsync(reader, ct);
        await using var prune = new NpgsqlCommand("select public.prune_journal_hours550(@cutoff)", db);
        prune.Parameters.AddWithValue("cutoff", now.ToUniversalTime().Date.AddDays(-hotDays));
        await prune.ExecuteNonQueryAsync(ct);
    }

    private async Task<int> HotRetentionDaysAsync(NpgsqlConnection db, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("select to_regclass('public.storage_event_retention_setting558') is not null", db);
        if (await command.ExecuteScalarAsync(ct) is true)
        {
            command.CommandText = "select value from public.storage_event_retention_setting558";
            if (await command.ExecuteScalarAsync(ct) is string value)
            {
                if (int.TryParse(value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int days)
                    && days is >= 7 and <= 365) return days;
                throw new LifecycleBlocked("storage_retention_days_invalid");
            }
        }
        return LifecycleConfiguration.EventRetentionDays(get, "HotRetentionDays", 14)
            ?? throw new LifecycleBlocked("storage_retention_days_invalid");
    }

    internal async Task RefreshJournalHoursAsync(Action<int>? progress, CancellationToken ct)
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
        for (int i = 0; i < 16 && await refresh.ExecuteScalarAsync(ct) is true; i++)
            progress?.Invoke(i + 1);
    }

    private static async Task<bool> JournalHoursReadyAsync(NpgsqlConnection db, CancellationToken ct)
    {
        await using var ready = new NpgsqlCommand("select to_regclass('public.journal_hourly_dirty550') is not null", db);
        return await ready.ExecuteScalarAsync(ct) is true;
    }
}
