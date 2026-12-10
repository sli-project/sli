using Npgsql;

namespace Sli.Server.Storage.Lifecycle;

internal sealed partial class LifecycleRuntime
{
    public async Task CloseInactiveProblemsAsync(DateTime started, Action<long> progress, CancellationToken ct)
    {
        await EnsureLocksAsync(ct);
        await CloseInactiveProblemsAsync(locked!, started, progress, ct);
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
}
