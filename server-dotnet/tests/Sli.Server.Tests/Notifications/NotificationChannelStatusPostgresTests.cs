using Microsoft.Extensions.Configuration;
using Sli.Server.Infrastructure;
using Sli.Server.Notifications;
using Sli.Server.Tests.Agents;
using Sli.Server.Auth;
using Xunit;

namespace Sli.Server.Tests.Notifications;

public sealed class NotificationChannelStatusPostgresTests
{
    [Fact]
    public async Task Channels_and_system_status_ignore_cancelled_and_simulated_attempts_on_the_same_job()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            update notification_channels set enabled=true where kind='smtp';
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                values(gen_random_uuid(),1,1,'smtp',true);
            insert into notification_outbox(id,subscription_id,subscription_revision,object_kind,object_id,recipient_user_id,channel)
                select gen_random_uuid(),id,1,'test_problem',gen_random_uuid(),1,'smtp' from notification_subscriptions;
            insert into notification_attempts(job_id,attempt,state,result_code,finished_at)
                select id,1,'cancelled','subscription_changed','2026-12-22 08:00Z' from notification_outbox;
            """, ct);
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            { ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user") }).Build();
        var repository = new NotificationAdministrationRepository(new PostgresConnectionFactory(config), new NotificationRecipientsStub());
        async Task Check(string? code, string? time)
        {
            var response = await repository.WorkspaceAsync(new Principal("session", 1, "admin", "platform-owner"),
                new(7, null, null, null, null, null), null, true, "en", ct);
            var smtp = Assert.Single(response["channels"]!.AsArray(), row => row!["kind"]!.ToString() == "smtp")!;
            var delivery = Assert.Single(response["items"]!.AsArray())!;
            Assert.Equal(code, smtp["last_result_code"]?.ToString());
            Assert.Equal(smtp["last_attempt_at"]?.ToString(), delivery["last_attempt_at"]?.ToString());
            if (time is null)
            {
                Assert.Null(smtp["last_attempt_at"]);
                Assert.Null(smtp["smtp_failure_code"]);
                Assert.Null(smtp["smtp_failure_at"]);
            }
            else
            {
                Assert.Equal(DateTimeOffset.Parse(time), DateTimeOffset.Parse(smtp["last_attempt_at"]!.ToString()));
                Assert.Equal("smtp_unavailable", smtp["smtp_failure_code"]?.ToString());
                Assert.Equal(DateTimeOffset.Parse("2026-12-22 09:00Z"), DateTimeOffset.Parse(smtp["smtp_failure_at"]!.ToString()));
            }
            if (code == "accepted") Assert.Equal(smtp["last_attempt_at"]!.ToString(), smtp["last_accepted_at"]!.ToString());
            else Assert.Null(smtp["last_accepted_at"]);
        }
        await Check(null, null);
        await PostCollectionPostgres.Sql(db, """
            insert into notification_attempts(job_id,attempt,state,result_code,finished_at)
                select id,num,status,code,at_time::timestamptz from notification_outbox cross join (values
                    (2,'retry','smtp_unavailable','2026-12-22 09:00Z'),
                    (3,'cancelled','subscription_changed','2026-12-22 10:00Z'),
                    (4,'dry_run','simulated','2026-12-22 11:00Z')) a(num,status,code,at_time);
            """, ct);
        await Check("smtp_unavailable", "2026-12-22 09:00Z");
        await PostCollectionPostgres.Sql(db, """
            insert into notification_attempts(job_id,attempt,state,result_code,finished_at)
                select id,5,'accepted','accepted','2026-12-22 12:00Z' from notification_outbox;
            """, ct);
        await Check("accepted", "2026-12-22 12:00Z");
    }

    [Fact]
    public async Task Workspace_keeps_refusal_through_cancellation_until_a_later_smtp_acceptance()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            update notification_channels set enabled=true where kind='smtp';
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                values(gen_random_uuid(),1,1,'smtp',true);
            insert into notification_outbox(id,subscription_id,subscription_revision,object_kind,object_id,recipient_user_id,channel)
                select gen_random_uuid(),id,1,'test_problem',gen_random_uuid(),i,case when i=2 then 'telegram' else 'smtp' end
                from notification_subscriptions cross join generate_series(1,4) i;
            insert into notification_attempts(job_id,attempt,state,result_code,finished_at)
                select id,1,'blocked','smtp_auth_failed','2026-12-22 09:00Z' from notification_outbox where recipient_user_id=1;
            """, ct);
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            { ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user") }).Build();
        var repository = new NotificationAdministrationRepository(new PostgresConnectionFactory(config), new NotificationRecipientsStub());
        async Task<bool> HasFailure()
        {
            var response = await repository.WorkspaceAsync(new Principal("session", 1, "admin", "platform-owner"),
                new(7, null, null, null, null, null), null, true, "en", ct);
            var smtp = Assert.Single(response["channels"]!.AsArray(), row => row!["kind"]!.ToString() == "smtp")!;
            Assert.Equal("configured", smtp["state"]!.ToString());
            Assert.Equal("smtp_auth_failed", smtp["smtp_failure_code"]!.ToString());
            var refusal = DateTimeOffset.Parse(smtp["smtp_failure_at"]!.ToString());
            return smtp["last_accepted_at"] is null || DateTimeOffset.Parse(smtp["last_accepted_at"]!.ToString()) <= refusal;
        }
        Assert.True(await HasFailure());
        await PostCollectionPostgres.Sql(db, """
            insert into notification_attempts(job_id,attempt,state,result_code,finished_at)
                select id,1,'accepted','accepted','2026-12-22 10:00Z' from notification_outbox where recipient_user_id=2;
            update notification_channels set updated_at=now() where kind='smtp';
            insert into notification_attempts(job_id,attempt,state,result_code,finished_at)
                select id,1,'cancelled','subscription_changed','2026-12-22 11:00Z' from notification_outbox where recipient_user_id=3;
            """, ct);
        Assert.True(await HasFailure());
        await PostCollectionPostgres.Sql(db, """
            insert into notification_attempts(job_id,attempt,state,result_code,finished_at)
                select id,1,'accepted','accepted','2026-12-22 12:00Z' from notification_outbox where recipient_user_id=4;
            """, ct);
        Assert.False(await HasFailure());
    }

    [Fact]
    public async Task Channel_status_uses_delivery_attempts_and_current_configuration()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var pg = new PostCollectionPostgres(canonicalSchema: true);
        await pg.StartAsync(ct);
        await using var db = await pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            create table notification_channels(kind text primary key, enabled boolean, tls_mode text, secret_ref text,
                revision integer, updated_at timestamptz, state text default 'not_configured' check(state='not_configured'));
            create table notification_outbox(id integer primary key, channel text);
            create table notification_attempts(job_id integer, attempt integer, state text, result_code text, finished_at timestamptz);
            insert into notification_channels(kind,enabled,tls_mode,revision,updated_at) values
                ('telegram',true,'tls',1,'2026-01-01 09:00Z'),('smtp',true,'tls',1,'2026-01-01 09:00Z');
            insert into notification_outbox values (1,'telegram'),(2,'smtp'),(3,'smtp'),(4,'smtp');
            insert into notification_attempts values
                (1,1,'accepted','accepted','2026-01-01 10:00Z'),(2,1,'accepted','accepted','2026-01-01 11:00Z'),
                (3,1,'blocked','smtp_not_configured','2026-01-01 12:00Z'),(4,1,'blocked','recipient_denied','2026-01-01 13:00Z');
            """, ct);
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            { ["ConnectionStrings:Sli"] = pg.ConnectionString }).Build();
        await using var harness = new NotificationHarness();
        var repository = new NotificationAdministrationRepository(new PostgresConnectionFactory(configuration), harness.Recipients);

        var channels = await repository.ChannelsAsync(ct);
        var telegram = Assert.Single(channels, row => row!["kind"]!.ToString() == "telegram")!;
        Assert.Equal("configured", telegram["state"]!.ToString());
        Assert.Equal(DateTimeOffset.Parse("2026-01-01T10:00:00Z"), DateTimeOffset.Parse(telegram["last_accepted_at"]!.ToString()));
        var smtp = Assert.Single(channels, row => row!["kind"]!.ToString() == "smtp")!;
        Assert.Equal("not_configured", smtp["state"]!.ToString());
        Assert.Equal(DateTimeOffset.Parse("2026-01-01T11:00:00Z"), DateTimeOffset.Parse(smtp["last_accepted_at"]!.ToString()));

        await PostCollectionPostgres.Sql(db, "update notification_channels set enabled=false where kind='telegram'", ct);
        telegram = Assert.Single(await repository.ChannelsAsync(ct), row => row!["kind"]!.ToString() == "telegram")!;
        Assert.Equal("not_configured", telegram["state"]!.ToString());
        Assert.NotNull(telegram["last_accepted_at"]);
    }
}
