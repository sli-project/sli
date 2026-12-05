using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Sli.Server.Notifications;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Notifications;

public sealed class NotificationDeferredIntentsPostgresTests
{
    private const string Migration = "config/postgres_migrations/560_notification_deferred_intents.sql";

    private static async Task<NotificationJob> SeedAsync(SqlPostgresFixture fixture, CancellationToken ct)
    {
        var job = await TelegramUpdatePostgresTests.SeedAlertAsync(fixture, new(
            Guid.NewGuid(), Guid.NewGuid(), 1, "test_problem", Guid.NewGuid(), 1, 1, Guid.NewGuid(), DateTime.UtcNow, null, "live", 0), ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        // One smtp recipient; the seeded telegram delivery is closed so only parked intents are of interest.
        await PostCollectionPostgres.Sql(db, """
            update notification_subscriptions set enabled=false where channel='telegram';
            update notification_outbox set state='accepted',result_code='accepted',lease_token=null,lease_until=null;
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                values('00000000-0000-0000-0000-000000000560',1,1,'smtp',true);
            """, ct);
        return job;
    }

    private static async Task<long> Count(NpgsqlConnection db, string sql, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand(sql, db);
        return Convert.ToInt64(await command.ExecuteScalarAsync(ct));
    }

    private static async Task<int> Admit(NpgsqlConnection db, Guid scenario, string key, CancellationToken ct)
    {
        // The publisher runs as the storage owner, like the semantic publication path.
        await PostCollectionPostgres.Sql(db, "set role adlog_storage_owner", ct);
        try
        {
            await using var insert = new NpgsqlCommand("select public.insert_problem_notification423(@object,@key,'critical','live',now())", db);
            insert.Parameters.AddWithValue("object", scenario);
            insert.Parameters.AddWithValue("key", key);
            return Assert.IsType<int>(await insert.ExecuteScalarAsync(ct));
        }
        finally { await PostCollectionPostgres.Sql(db, "reset role", ct); }
    }

    private static Task FillQueueAsync(NpgsqlConnection db, CancellationToken ct) => PostCollectionPostgres.Sql(db, """
        alter table notification_outbox disable trigger notification_zdefer560;
        insert into notification_outbox(id,subscription_id,subscription_revision,object_kind,object_id,recipient_user_id,
                channel,change_key,available_at)
            select gen_random_uuid(),'00000000-0000-0000-0000-000000000560',1,'test_problem',gen_random_uuid(),1,'smtp','initial',
                clock_timestamp()+interval '1 day' from generate_series(1,10000);
        alter table notification_outbox enable trigger notification_zdefer560;
        """, ct);

    [Fact]
    public async Task Full_queue_parks_the_notification_without_failing_and_a_freed_slot_promotes_the_oldest_once()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var job = await SeedAsync(fixture, ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await FillQueueAsync(owner, ct);
        const string active = "select count(*) from notification_outbox where state in ('pending','sending','retry')";

        string first = "problem:" + Guid.NewGuid().ToString("D"), second = "problem:" + Guid.NewGuid().ToString("D");
        // Nothing reaches the outbox, so the publisher reports no new delivery; it does not fail.
        Assert.Equal(0, await Admit(owner, job.ObjectId, first, ct));
        Assert.Equal(0, await Admit(owner, job.ObjectId, second, ct));
        Assert.Equal(10000, await Count(owner, active, ct));
        Assert.Equal(2, await Count(owner, "select count(*) from notification_deferred560", ct));
        // The same key again is the same intent.
        Assert.Equal(0, await Admit(owner, job.ObjectId, first, ct));
        Assert.Equal(2, await Count(owner, "select count(*) from notification_deferred560", ct));
        Assert.Equal(0, await Count(owner, "select count(*) from notification_outbox where change_key in ('" + first + "','" + second + "')", ct));

        // Still full: the worker finds nothing due and promotes nothing.
        await using var delivery = new NotificationDatabase(fixture.Dsn("sli_notification_login"));
        async Task<Guid?> Claim()
        {
            await using var db = await delivery.OpenAsync(ct);
            await using var claim = new NpgsqlCommand(NotificationDeliveryWorker.ClaimSql, db);
            await using var row = await claim.ExecuteReaderAsync(ct);
            return await row.ReadAsync(ct) ? row.GetGuid(0) : null;
        }
        Assert.Null(await Claim());
        Assert.Equal(2, await Count(owner, "select count(*) from notification_deferred560", ct));

        await PostCollectionPostgres.Sql(owner, """
            update notification_outbox set state='accepted',result_code='accepted'
            where id=(select id from notification_outbox where state='pending' limit 1)
            """, ct);
        var claimed = await Claim();
        Assert.NotNull(claimed);
        await using var read = new NpgsqlCommand("select change_key,state from notification_outbox where id=@id", owner);
        read.Parameters.AddWithValue("id", claimed!.Value);
        await using (var promoted = await read.ExecuteReaderAsync(ct))
        {
            Assert.True(await promoted.ReadAsync(ct));
            Assert.Equal(first, promoted.GetString(0));
            Assert.Equal("sending", promoted.GetString(1));
        }
        Assert.Equal(1, await Count(owner, "select count(*) from notification_deferred560", ct));
        Assert.Equal(10000, await Count(owner, active, ct));
        Assert.Null(await Claim());
        Assert.Equal(1, await Count(owner, "select count(*) from notification_deferred560", ct));
    }

    [Fact]
    public async Task Intent_beyond_the_parking_backlog_is_counted_for_system_status_and_the_publication_still_succeeds()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var job = await SeedAsync(fixture, ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await FillQueueAsync(owner, ct);
        await PostCollectionPostgres.Sql(owner, """
            insert into notification_deferred560(id,object_kind,object_id,recipient_user_id,channel,change_key,created_at,row_json)
                select gen_random_uuid(),'test_problem',gen_random_uuid(),1,'smtp','initial',clock_timestamp(),'{}'::jsonb
                from generate_series(1,100000)
            """, ct);

        Assert.Equal(0, await Admit(owner, job.ObjectId, "problem:" + Guid.NewGuid().ToString("D"), ct));
        Assert.Equal(100000, await Count(owner, "select count(*) from notification_deferred560", ct));
        await using var web = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await web.OpenAsync(ct);
        await using (var status = new NpgsqlCommand(Sli.Server.Operations.OperationsService.NotificationIntentsLostSql, web))
            Assert.Equal(1L, await status.ExecuteScalarAsync(ct));

        // Draining the backlog clears the diagnostic.
        await PostCollectionPostgres.Sql(owner, "delete from notification_deferred560", ct);
        await PostCollectionPostgres.Sql(owner, "update notification_outbox set state='accepted',result_code='accepted'", ct);
        await using var delivery = new NotificationDatabase(fixture.Dsn("sli_notification_login"));
        await using (var worker = await delivery.OpenAsync(ct))
        await using (var claim = new NpgsqlCommand(NotificationDeliveryWorker.ClaimSql, worker))
            await using (await claim.ExecuteReaderAsync(ct)) { }
        await using (var status = new NpgsqlCommand(Sli.Server.Operations.OperationsService.NotificationIntentsLostSql, web))
            Assert.Equal(0L, await status.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task Expired_sending_job_is_not_sent_again_and_ends_with_an_unknown_outcome()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var job = await SeedAsync(fixture, ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, """
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                values(gen_random_uuid(),1,1,'telegram',true);
            insert into notification_outbox(id,subscription_id,subscription_revision,object_kind,object_id,recipient_user_id,
                    channel,state,attempts,lease_token,lease_until)
                select gen_random_uuid(),s.id,1,'test_problem',gen_random_uuid(),1,s.channel,'sending',1,
                    gen_random_uuid(),clock_timestamp()-interval '1 second'
                from notification_subscriptions s where s.enabled;
            """, ct);
        Assert.Equal(2, await Count(owner, "select count(*) from notification_outbox where state='sending'", ct));

        await using var delivery = new NotificationDatabase(fixture.Dsn("sli_notification_login"));
        var transport = new UnusedTransport();
        var smtp = new SmtpWorker(delivery, new(transport), NullLogger<SmtpWorker>.Instance);
        var telegram = new TelegramWorker(delivery, new(transport, new()));
        var worker = new NotificationDeliveryWorker(delivery, smtp, telegram);
        Assert.False(await worker.ProcessAsync(ct));
        Assert.Equal(0, transport.Attempts);

        await using var read = new NpgsqlCommand("""
            select channel,state,result_code,attempts,(select count(*) from notification_attempts a where a.job_id=j.id)
            from notification_outbox j where object_kind='test_problem' and attempts>0 order by channel
            """, owner);
        await using var rows = await read.ExecuteReaderAsync(ct);
        foreach (string channel in new[] { "smtp", "telegram" })
        {
            Assert.True(await rows.ReadAsync(ct));
            Assert.Equal(channel, rows.GetString(0));
            Assert.Equal("delivery_unknown", rows.GetString(1));
            Assert.Equal(channel + "_outcome_unknown", rows.GetString(2));
            Assert.Equal(2, rows.GetInt32(3));
            Assert.Equal(1L, rows.GetInt64(4));
        }
        Assert.False(await rows.ReadAsync(ct));
    }

    [Fact]
    public async Task Database_at_migration_559_accepts_560_and_rollback_restores_the_publisher_and_claim_functions()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 559);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        const string definitions = """
            select md5(string_agg(pg_get_functiondef(p.oid)||pg_get_userbyid(p.proowner)||coalesce(p.proacl::text,''),'|'
                       order by p.oid::regprocedure::text))
            from pg_proc p where p.proname in ('enqueue_qw_finding_notifications','insert_problem_notification423',
                'enqueue_dc_catalog_notifications401','notification_claim_fair')
            """;
        async Task<string> Definitions() { await using var c = new NpgsqlCommand(definitions, owner); return (string)(await c.ExecuteScalarAsync(ct))!; }
        string before = await Definitions();
        string path = Path.Combine(PostCollectionPostgres.Repository(), Migration);
        await fixture.Pg.ApplyFileAsync(path, null, ct);
        Assert.NotEqual(before, await Definitions());
        // Only the report scheduler (own admission, reported as backpressure) and the system-status
        // publisher (its own queue) still refuse; no finding publisher can fail on a full queue.
        await using (var raising = new NpgsqlCommand("""
            select string_agg(proname,',' order by proname) from pg_proc
            where pronamespace='public'::regnamespace and prosrc like '%notification_queue_full%'
            """, owner))
            Assert.Equal("publish_system_status534,report_schedule_publish", await raising.ExecuteScalarAsync(ct));

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(path, ".rollback.sql"), null, ct);
        Assert.Equal(before, await Definitions());
        Assert.Equal(0, await Count(owner, "select count(*) from pg_class where relname like 'notification_deferred%560'", ct));
        await fixture.Pg.ApplyFileAsync(path, null, ct);
        Assert.NotEqual(before, await Definitions());
    }

    private sealed class UnusedTransport : IHttpClientFactory, ISmtpSessionFactory
    {
        internal int Attempts { get; private set; }
        public HttpClient CreateClient(string name) => throw UnexpectedSend();
        public ISmtpSession Create(Action progress) => throw UnexpectedSend();
        private InvalidOperationException UnexpectedSend()
        {
            Attempts++;
            return new InvalidOperationException("Unexpected transport call for an interrupted send");
        }
    }
}
