using System.Diagnostics;
using System.Text.Json.Nodes;
using Npgsql;
using NpgsqlTypes;

namespace Sli.Server.Storage.Lifecycle;

internal sealed partial class LifecycleRuntime
{
    // Each page commits before signal pruning. Older databases still use
    // the two-step ticket protocol to retire non-anchor portions.
    internal async Task PrunePasswordEpisodesAsync(NpgsqlConnection db, DateTime cutoff,
        JsonObject result, TimeSpan? remaining, CancellationToken ct)
    {
        if (remaining <= TimeSpan.Zero) return;
        long started = Stopwatch.GetTimestamp();
        await using var ready = new NpgsqlCommand(
            """
            select case when to_regprocedure('public.freeze_password_episodes627(timestamptz)') is not null then true
                        when to_regprocedure('public.prune_password_episode602(timestamptz,uuid)') is not null then false end
            """, db);
        if (await ready.ExecuteScalarAsync(ct) is not bool freeze) return;
        if (!freeze && (remaining is null || remaining > TimeSpan.FromSeconds(3)))
            remaining = TimeSpan.FromSeconds(3);

        var details = new JsonObject
        {
            ["status"] = "budget_used", ["examined"] = 0L, ["held"] = 0L,
            ["busy"] = 0L, ["retired"] = 0L, ["deleted"] = 0L, ["frozen"] = 0L
        };
        result["password_episode_retention"] = details;
        Guid? ticket = null;
        for (int i = 0; freeze || i < 96; i++)
        {
            await EnsureLocksAsync(ct);
            int timeout = (int)Math.Min(1500, (remaining - Stopwatch.GetElapsedTime(started))?.TotalMilliseconds ?? 1500);
            if (timeout < 50) return;
            (string state, Guid? token, int removed, int examined, int frozen) step;
            try
            {
                await using var tx = await db.BeginTransactionAsync(ct);
                await LifecyclePostgres.Execute(db, tx, "select set_config('statement_timeout',@ms,true)", ct,
                    ("ms", timeout.ToString(System.Globalization.CultureInfo.InvariantCulture)));
                await using var cmd = new NpgsqlCommand(freeze
                    ? "select outcome,null::uuid,0,examined,frozen_count from public.freeze_password_episodes627(@cutoff)"
                    : "select outcome,ticket,removed,0,0 from public.prune_password_episode602(@cutoff,@ticket)", db, tx);
                cmd.Parameters.AddWithValue("cutoff", cutoff);
                if (!freeze) cmd.Parameters.AddWithValue("ticket", NpgsqlDbType.Uuid, (object?)ticket ?? DBNull.Value);
                await using (var reader = await cmd.ExecuteReaderAsync(ct))
                {
                    if (!await reader.ReadAsync(ct)) throw new LifecycleBlocked("password_retention_no_result");
                    step = (reader.GetString(0), reader.IsDBNull(1) ? null : reader.GetGuid(1),
                        reader.GetInt32(2), reader.GetInt32(3), reader.GetInt32(4));
                }
                await tx.CommitAsync(ct);
            }
            catch (PostgresException error) when (error.SqlState == PostgresErrorCodes.QueryCanceled && !ct.IsCancellationRequested)
            {
                details["status"] = "timeout";
                return;
            }

            ticket = step.token;
            if (freeze)
            {
                StorageLifecycleWorker.Add(details, "examined", step.examined);
                StorageLifecycleWorker.Add(details, "frozen", step.frozen);
                StorageLifecycleWorker.Add(details, "held", step.examined - step.frozen);
            }
            switch (step.state)
            {
                case "complete":
                case "idle":
                case "stale":
                    details["status"] = step.state;
                    return;
                case "advanced":
                    continue;
                case "candidate" when ticket.HasValue:
                    StorageLifecycleWorker.Add(details, "examined", 1);
                    break;
                case "busy":
                    StorageLifecycleWorker.Add(details, "busy", 1);
                    details["status"] = "busy";
                    return;
                case "held":
                case "retired":
                    StorageLifecycleWorker.Add(details, step.state, 1);
                    StorageLifecycleWorker.Add(details, "deleted", step.removed);
                    break;
                default:
                    throw new LifecycleBlocked("password_retention_unknown_result");
            }
        }
    }
}
