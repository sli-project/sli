using Npgsql;
using Sli.Server.Domains;
using Sli.Server.Infrastructure;

namespace Sli.Server.Notifications;

internal sealed class WeeklyTelegramStore(IPostgresConnectionFactory database)
{
    private const string ScheduleFields = "owner_user_id,domain_id,subscription_id,subscription_revision,channel_revision,binding_revision,timezone,local_time,weekday,language,enabled,revision,activated_at";

    private static NpgsqlCommand Command(NpgsqlConnection db, NpgsqlTransaction? tx, string sql, params (string Key, object Value)[] values)
    {
        var command = new NpgsqlCommand(sql, db, tx);
        foreach (var (key, value) in values) command.Parameters.AddWithValue(key, value);
        return command;
    }

    private static WeeklyTelegramSchedule Schedule(NpgsqlDataReader row) => new(row.GetInt64(0),
        new(row.GetInt64(1), row.GetGuid(2), row.GetString(6), row.GetString(7), row.GetInt32(8), row.GetString(9), row.GetBoolean(10), row.GetInt64(11)),
        row.GetInt64(3), row.GetInt64(4), row.GetGuid(5), row.GetFieldValue<DateTimeOffset>(12));

    private static async Task Lock(NpgsqlConnection db, NpgsqlTransaction tx, long owner, CancellationToken ct)
    {
        await using var command = Command(db, tx, "select pg_advisory_xact_lock(hashtextextended('sli.weekly-telegram:'||@owner::text,0))", ("owner", owner));
        await command.ExecuteNonQueryAsync(ct);
    }

    internal async Task<bool> IsReadyAsync(CancellationToken ct)
    {
        await using var db = await database.OpenAsync(ct);
        await using var command = Command(db, null, """
            select to_regclass('public.weekly_telegram_schedules') is not null
               and to_regclass('public.weekly_telegram_jobs') is not null
            """);
        return await command.ExecuteScalarAsync(ct) is true;
    }

    internal async Task<bool> HasWorkAsync(CancellationToken ct)
    {
        await using var db = await database.OpenAsync(ct);
        await using var command = Command(db, null, """
            select exists(select 1 from public.weekly_telegram_schedules where enabled)
                or exists(select 1 from public.weekly_telegram_jobs where state in ('pending','sending'))
            """);
        return await command.ExecuteScalarAsync(ct) is true;
    }

    internal async Task<WeeklyTelegramSchedule?> GetAsync(long owner, CancellationToken ct)
    {
        await using var db = await database.OpenAsync(ct);
        return await Get(db, null, owner, ct);
    }

    internal async Task<Guid[]> DestinationsAsync(long owner, CancellationToken ct)
    {
        await using var db = await database.OpenAsync(ct);
        await using var command = Command(db, null, """
            select s.id from public.notification_subscriptions s
            join public.notification_channels c on c.kind=s.channel and c.enabled and c.tls_mode='tls'
            where s.owner_user_id=@owner and s.recipient_user_id=@owner and s.enabled and s.channel='telegram'
            order by s.id limit 100
            """, ("owner", owner));
        await using var rows = await command.ExecuteReaderAsync(ct);
        var result = new List<Guid>();
        while (await rows.ReadAsync(ct)) result.Add(rows.GetGuid(0));
        return result.ToArray();
    }

    internal async Task DisableAsync(long owner, long revision, CancellationToken ct)
    {
        await using var db = await database.OpenAsync(ct);
        await using var tx = await db.BeginTransactionAsync(ct);
        await Lock(db, tx, owner, ct);
        await using var command = Command(db, tx, """
            update public.weekly_telegram_schedules set enabled=false,revision=revision+1
            where owner_user_id=@owner and revision=@revision and enabled
            """, ("owner", owner), ("revision", revision));
        if (await command.ExecuteNonQueryAsync(ct) != 1) throw new ReportScheduleException("notification_schedule_conflict");
        await tx.CommitAsync(ct);
    }

    private static async Task<WeeklyTelegramSchedule?> Get(NpgsqlConnection db, NpgsqlTransaction? tx, long owner, CancellationToken ct)
    {
        await using var command = Command(db, tx, $"select {ScheduleFields} from public.weekly_telegram_schedules where owner_user_id=@owner", ("owner", owner));
        await using var rows = await command.ExecuteReaderAsync(ct);
        return await rows.ReadAsync(ct) ? Schedule(rows) : null;
    }

    private static async Task<(long Subscription, long Channel)?> Destination(NpgsqlConnection db, NpgsqlTransaction tx,
        long owner, Guid subscription, CancellationToken ct)
    {
        await using var command = Command(db, tx, """
            select s.revision,c.revision from public.notification_subscriptions s
            join public.notification_channels c on c.kind=s.channel and c.enabled and c.tls_mode='tls'
            where s.id=@sub and s.owner_user_id=@owner and s.recipient_user_id=@owner and s.enabled and s.channel='telegram'
            for share of s,c
            """, ("owner", owner), ("sub", subscription));
        await using var rows = await command.ExecuteReaderAsync(ct);
        return await rows.ReadAsync(ct) ? (rows.GetInt64(0), rows.GetInt64(1)) : null;
    }

    internal async Task<WeeklyTelegramSchedule> SaveAsync(long owner, WeeklyTelegramInput input, Guid binding, DateTimeOffset now, CancellationToken ct)
    {
        await using var db = await database.OpenAsync(ct);
        await using var tx = await db.BeginTransactionAsync(ct);
        await Lock(db, tx, owner, ct);
        var prior = await Get(db, tx, owner, ct);
        if (input.Revision != (prior?.Input.Revision ?? 0)) throw new ReportScheduleException("notification_schedule_conflict");
        if (!input.Enabled)
        {
            if (prior is null) throw new ReportScheduleException("invalid_notification_request");
            await using var off = Command(db, tx, "update public.weekly_telegram_schedules set enabled=false,revision=revision+1 where owner_user_id=@owner", ("owner", owner));
            await off.ExecuteNonQueryAsync(ct);
        }
        else
        {
            if (binding == Guid.Empty || await Destination(db, tx, owner, input.Subscription, ct) is not { } target)
                throw new ReportScheduleException("weekly_telegram_binding_unavailable");
            await using var save = Command(db, tx, """
                insert into public.weekly_telegram_schedules(owner_user_id,domain_id,subscription_id,subscription_revision,channel_revision,
                    binding_revision,timezone,local_time,weekday,language,enabled,activated_at)
                values(@owner,@domain,@sub,@sub_revision,@channel_revision,@binding,@zone,@time,@day,@language,true,@now)
                on conflict(owner_user_id) do update set domain_id=excluded.domain_id,subscription_id=excluded.subscription_id,
                    subscription_revision=excluded.subscription_revision,channel_revision=excluded.channel_revision,binding_revision=excluded.binding_revision,
                    timezone=excluded.timezone,local_time=excluded.local_time,weekday=excluded.weekday,language=excluded.language,
                    enabled=true,activated_at=excluded.activated_at,revision=weekly_telegram_schedules.revision+1
                """, ("owner", owner), ("domain", input.Domain), ("sub", input.Subscription), ("sub_revision", target.Subscription),
                ("channel_revision", target.Channel), ("binding", binding), ("zone", input.Timezone), ("time", input.LocalTime),
                ("day", input.Weekday), ("language", input.Language), ("now", now.ToUniversalTime()));
            await save.ExecuteNonQueryAsync(ct);
        }
        var schedule = await Get(db, tx, owner, ct) ?? throw new InvalidOperationException();
        await tx.CommitAsync(ct);
        return schedule;
    }

    internal async Task<WeeklyTelegramSchedule[]> ScanAsync(long after, CancellationToken ct)
    {
        await using var db = await database.OpenAsync(ct);
        await using var command = Command(db, null, $"select {ScheduleFields} from public.weekly_telegram_schedules where enabled and owner_user_id>@after order by owner_user_id limit 32", ("after", after));
        await using var rows = await command.ExecuteReaderAsync(ct);
        var result = new List<WeeklyTelegramSchedule>();
        while (await rows.ReadAsync(ct)) result.Add(Schedule(rows));
        return result.ToArray();
    }

    internal async Task<bool> IsCurrentAsync(WeeklyTelegramSchedule schedule, CancellationToken ct)
    {
        await using var db = await database.OpenAsync(ct);
        await using var tx = await db.BeginTransactionAsync(ct);
        return await IsCurrent(db, tx, schedule, ct);
    }

    private static async Task<bool> IsCurrent(NpgsqlConnection db, NpgsqlTransaction tx, WeeklyTelegramSchedule schedule, CancellationToken ct)
    {
        var current = await Get(db, tx, schedule.Owner, ct);
        return current == schedule && schedule.Input.Enabled &&
            await Destination(db, tx, schedule.Owner, schedule.Input.Subscription, ct) == (schedule.SubscriptionRevision, schedule.ChannelRevision);
    }

    internal async Task<bool> AlreadyEnqueuedAsync(long owner, DateTimeOffset slot, CancellationToken ct)
    {
        await using var db = await database.OpenAsync(ct);
        await using var command = Command(db, null, """
            select exists(select 1 from public.weekly_telegram_schedules where owner_user_id=@owner and last_enqueued_slot>=@slot)
            """, ("owner", owner), ("slot", slot));
        return await command.ExecuteScalarAsync(ct) is true;
    }

    internal async Task<bool> EnqueueAsync(WeeklyTelegramSchedule schedule, DateTimeOffset slot, HomeWindow period, WeeklyTelegramSummary summary, CancellationToken ct)
    {
        await using var db = await database.OpenAsync(ct);
        await using var tx = await db.BeginTransactionAsync(ct);
        await Lock(db, tx, schedule.Owner, ct);
        if (!await IsCurrent(db, tx, schedule, ct)) return false;
        await using var insert = Command(db, tx, """
            with advanced as (
                update public.weekly_telegram_schedules set last_enqueued_slot=@slot
                where owner_user_id=@owner and (last_enqueued_slot is null or last_enqueued_slot<@slot)
                returning owner_user_id
            )
            insert into public.weekly_telegram_jobs(owner_user_id,slot,schedule_revision,period_from,period_to,payload)
            select owner_user_id,@slot,@revision,@from,@to,@payload::jsonb from advanced on conflict do nothing
            """, ("owner", schedule.Owner), ("slot", slot), ("revision", schedule.Input.Revision),
            ("from", period.From), ("to", period.To), ("payload", summary.Store()));
        bool inserted = await insert.ExecuteNonQueryAsync(ct) == 1;
        await tx.CommitAsync(ct);
        return inserted;
    }

    internal async Task<(WeeklyTelegramJob? Job, bool Consumed)> ClaimAsync(CancellationToken ct)
    {
        await using var db = await database.OpenAsync(ct);
        await using var tx = await db.BeginTransactionAsync(ct);
        // Never repeat a send whose provider outcome was lost on process interruption.
        await using (var recover = Command(db, tx, """
            with stale as (select owner_user_id,slot from public.weekly_telegram_jobs where state='sending'
                and started_at<clock_timestamp()-interval '5 minutes' limit 10 for update skip locked)
            update public.weekly_telegram_jobs j set state='delivery_unknown',finished_at=clock_timestamp(),payload=null
            from stale s where j.owner_user_id=s.owner_user_id and j.slot=s.slot
            """)) await recover.ExecuteNonQueryAsync(ct);
        await using var command = Command(db, tx, $"""
            with candidate as (select owner_user_id,slot from public.weekly_telegram_jobs where state='pending'
                order by slot,owner_user_id limit 1 for update skip locked),
            claimed as (update public.weekly_telegram_jobs j set state='sending',started_at=clock_timestamp()
                from candidate c where j.owner_user_id=c.owner_user_id and j.slot=c.slot returning j.*)
            select {ScheduleFields},claimed.slot,claimed.period_from,claimed.period_to,claimed.payload::text,
                claimed.schedule_revision=s.revision
            from public.weekly_telegram_schedules s join claimed using(owner_user_id)
            """);
        await using var rows = await command.ExecuteReaderAsync(ct);
        if (!await rows.ReadAsync(ct)) { await rows.CloseAsync(); await tx.CommitAsync(ct); return (null, false); }
        var job = new WeeklyTelegramJob(Schedule(rows), rows.GetFieldValue<DateTimeOffset>(13),
            new(rows.GetFieldValue<DateTimeOffset>(14), rows.GetFieldValue<DateTimeOffset>(15)), rows.GetString(16));
        bool same = rows.GetBoolean(17);
        await rows.CloseAsync();
        if (!same) await Finish(db, tx, job, "denied", ct);
        await tx.CommitAsync(ct);
        return (same ? job : null, true);
    }

    internal async Task DeliverAsync(WeeklyTelegramJob job, Func<CancellationToken,Task<string>> dispatch, CancellationToken ct)
    {
        await using var db = await database.OpenAsync(ct);
        await using var tx = await db.BeginTransactionAsync(ct);
        await Lock(db, tx, job.Schedule.Owner, ct);
        await using var lockJob = Command(db, tx, """
            select true from public.weekly_telegram_jobs where owner_user_id=@owner and slot=@slot and state='sending'
            for update
            """, ("owner", job.Schedule.Owner), ("slot", job.Slot));
        if (await lockJob.ExecuteScalarAsync(ct) is not true) return;
        string state = await IsCurrent(db, tx, job.Schedule, ct) ? await dispatch(ct) : "denied";
        await Finish(db, tx, job, state, ct);
        await tx.CommitAsync(ct);
    }

    private static async Task Finish(NpgsqlConnection db, NpgsqlTransaction tx, WeeklyTelegramJob job, string state, CancellationToken ct)
    {
        await using var command = Command(db, tx, """
            update public.weekly_telegram_jobs set state=@state,finished_at=clock_timestamp(),payload=null
            where owner_user_id=@owner and slot=@slot and state='sending'
            """, ("state", state), ("owner", job.Schedule.Owner), ("slot", job.Slot));
        await command.ExecuteNonQueryAsync(ct);
    }
}
