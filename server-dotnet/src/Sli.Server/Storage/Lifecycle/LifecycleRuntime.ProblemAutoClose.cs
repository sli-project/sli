using Npgsql;

namespace Sli.Server.Storage.Lifecycle;

internal sealed partial class LifecycleRuntime
{
    public async Task CloseInactiveProblemsAsync(DateTime started, Action<long> progress, CancellationToken ct)
    {
        await EnsureLocksAsync(ct);
        // The delete role inherits the worker privileges. Keep the session locks pinned.
        NpgsqlConnection? maintenanceDb = null;
        try
        {
            maintenanceDb = await Maintenance().OpenConnectionAsync(ct);
        }
        catch (Exception error) when (error is LifecycleBlocked or NpgsqlException or TimeoutException)
        {
            // Closing remains available without maintenance credentials during upgrades.
        }
        await using var connection = maintenanceDb;
        await CloseInactiveProblemsAsync(connection ?? locked!, started, progress, ct);
    }

    internal static async Task CloseInactiveProblemsAsync(NpgsqlConnection db, DateTime started, Action<long> progress, CancellationToken ct)
    {
        await using var ready = new NpgsqlCommand(
            "select to_regprocedure('public.close_inactive_problems571(bigint,timestamptz)') is not null", db);
        if (await ready.ExecuteScalarAsync(ct) is not true) return;

        await using var batch = new NpgsqlCommand("select last_id,closed_count from public.close_inactive_problems571(@after,@started)", db);
        var cursor = batch.Parameters.AddWithValue("after", 0L);
        batch.Parameters.AddWithValue("started", started);
        long total = 0;
        try
        {
            while (true)
            {
                long last;
                int count;
                // Each command commits its history and projections before the next batch.
                await using (var reader = await batch.ExecuteReaderAsync(ct))
                {
                    if (!await reader.ReadAsync(ct)) throw new InvalidDataException("problem_autoclose_batch_missing");
                    last = reader.GetInt64(0);
                    count = reader.GetInt32(1);
                }
                if (last == 0) return;
                if (count > 0)
                {
                    total += count;
                    progress(total);
                }
                cursor.Value = last;
            }
        }
        finally
        {
            // Even cancellation or a later batch failure cannot undo committed batches.
            if (total > 0)
            {
                try
                {
                    ready.CommandText = "select to_regprocedure('public.record_problem_autoclose710(bigint)') is not null";
                    if (await ready.ExecuteScalarAsync(CancellationToken.None) is true)
                    {
                        await using var record = new NpgsqlCommand("select public.record_problem_autoclose710(@total)", db);
                        record.Parameters.AddWithValue("total", total);
                        await record.ExecuteNonQueryAsync(CancellationToken.None);
                    }
                }
                catch (Exception)
                {
                    // Best effort only. Preserve the sweep result or its original exception.
                }
            }
        }
    }
}
