using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Auth;
using Sli.Server.Infrastructure;
using Sli.Server.Notifications;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Problems;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Notifications;

public sealed class NotificationRulePostgresTests
{
    private sealed class Factory(SqlPostgresFixture fixture) : IPostgresConnectionFactory
    {
        public Task<NpgsqlConnection> OpenAsync(CancellationToken ct) => fixture.Pg.OpenAsync(ct, "adlog_user");
    }

    private static Task<JsonObject> Call(SqlPostgresFixture fixture, string action = "", JsonObject? body = null)
        => new NotificationAdministrationRepository(new Factory(fixture), new NotificationRecipientsStub()).RulesAsync(
            new Principal("session", 1, "admin", "platform-owner"), action, body?.DeepClone().AsObject(),
            ProblemLifecycleTests.Access("security.queue"), true, "en", TestContext.Current.CancellationToken);

    private static JsonObject Rule() => JsonNode.Parse("""
        {"name":"Ops' team","enabled":true,"object_kind":"semantic_finding","minimum_severity":"high",
         "categories":["logons"],"domains":["EXAMPLE.test"],"objects":["Administrator"],
         "recipients":[{"channel":"smtp","recipient_user_id":1}]}
        """)!.AsObject();

    [Fact]
    public async Task Templates_upgrade_preview_and_delivery_use_the_selected_kind_and_language()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        string migration = (await fixture.RollbackAfterAsync(684, ct)).Single(p => Path.GetFileName(p).StartsWith("703_", StringComparison.Ordinal));
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        var job = await TelegramUpdatePostgresTests.SeedAlertAsync(fixture, new(
            Guid.NewGuid(), Guid.NewGuid(), 1, "test_problem", Guid.NewGuid(), 1, 1, Guid.NewGuid(), DateTime.UtcNow, null, "live", 0), ct);
        JsonObject Input(string kind, string language, string text) => new() { ["kind"] = kind, ["language"] = language, ["body"] = text };
        const string kind = "qw.password-brute-force";
        var body = Input(kind, "en", "{object} {source_ip} {dc} {time}");
        var error = await Assert.ThrowsAsync<NotificationException>(() => Call(fixture, "templates", Input(kind, "en", "{missing}")));
        Assert.Equal("{missing}", error.Macro);
        var preview = (await Call(fixture, "templates/preview", body))["preview"]!;
        Assert.Contains("Administrator", preview["text"]!.ToString());
        Assert.Contains("192.0.2.10", preview["text"]!.ToString());
        Assert.Contains("dc01.example.test", preview["text"]!.ToString());
        Assert.EndsWith("id=42", preview["link"]!.ToString());
        Assert.Null((await Call(fixture, "templates/preview", Input("qw.password-spray", "en", "{object}")))["preview"]);
        Assert.Empty((await Call(fixture, "templates"))["items"]!.AsArray());
        await Call(fixture, "templates", Input("default", "en", "Default {source_ip}"));
        await Call(fixture, "templates", Input(kind, "ru", "RU {объект}"));
        await using var delivery = new NotificationDatabase(fixture.Dsn("sli_notification_login"));
        await using var worker = await delivery.OpenAsync(ct);
        await using var tx = await worker.BeginTransactionAsync(ct);
        Task<string> Format() => NotificationAlert.FormatAsync(worker, tx, job, "https://sli.example.test",
            ProblemLifecycleTests.Access("security.queue"), null, ct);
        Assert.Equal("Default 192.0.2.10", await Format());
        await Call(fixture, "templates", body);
        Assert.Equal(preview["text"]!.ToString(), await Format());
        await using var db = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            insert into public.notification_failures681(event_id,observed_at,subject_key,payload)
            values(gen_random_uuid(),'2026-12-19T00:00Z','test','{"title":"agent_offline","transition":"failed","subject":"dc.example.test"}')
            """, ct);
        var status = (await Call(fixture, "templates/preview", Input("agent_offline", "ru", "{объект}")))["preview"]!;
        Assert.Equal("dc.example.test", status["text"]!.ToString());
        Assert.Equal("/app/admin/status", status["link"]!.ToString());
        var latest = (await Call(fixture, "templates/preview", Input("default", "en", "{object}")))["preview"]!;
        Assert.Equal("dc.example.test", latest["text"]!.ToString());
        await tx.RollbackAsync(ct);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
    }

    [Fact]
    public async Task Upgrade_preserves_subscriptions_and_rollback_restores_the_previous_publisher()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        string path = (await fixture.RollbackAfterAsync(667, ct)).Single(p => Path.GetFileName(p).StartsWith("681_", StringComparison.Ordinal));
        await using var db = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            update notification_channels set minimum_severity='medium' where kind='smtp';
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled,object_kind)
            values(gen_random_uuid(),1,2,'smtp',true,'semantic_finding'),(gen_random_uuid(),1,3,'telegram',false,'system_status')
            """, ct);
        await fixture.Pg.ApplyFileAsync(path, null, ct);
        var rules = (await Call(fixture))["items"]!.AsArray().Select(r => r!["options"]!).ToArray();
        var security = Assert.Single(rules, r => r["object_kind"]!.ToString() == "semantic_finding");
        Assert.Equal("medium", security["minimum_severity"]!.ToString());
        Assert.Equal("smtp", security["recipients"]![0]!["channel"]!.ToString());
        Assert.Equal(2, security["recipients"]![0]!["recipient_user_id"]!.GetValue<long>());
        Assert.False(Assert.Single(rules, r => r["object_kind"]!.ToString() == "system_status")["enabled"]!.GetValue<bool>());
        var migrated = (await Call(fixture))["items"]!.AsArray().Single(r => r!["options"]!["object_kind"]!.ToString() == "semantic_finding")!;
        var edit = security.DeepClone().AsObject();
        edit["revision"] = migrated["revision"]!.DeepClone();
        edit["name"] = "Edited";
        await Call(fixture, migrated["id"]!.ToString(), edit);
        Assert.Contains((await Call(fixture))["items"]!.AsArray(), r => r!["options"]!["name"]!.ToString() == "Edited");
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(path, ".rollback.sql"), null, ct);
        await using var read = new NpgsqlCommand("select max(version) from schema_migrations", db);
        Assert.Equal(667, await read.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task Rules_match_each_filter_deduplicate_and_stop_followups_after_acceptance()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var job = await TelegramUpdatePostgresTests.SeedAlertAsync(fixture, new(
            Guid.NewGuid(), Guid.NewGuid(), 1, "test_problem", Guid.NewGuid(), 1, 1, Guid.NewGuid(), DateTime.UtcNow, null, "live", 0), ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            update notification_subscriptions set enabled=false;
            update findings set first_seen_utc=(now()-interval '5 minutes')::text,last_seen_utc=now()::text where id=42;
            """, ct);
        var invalid = Rule();
        invalid["name"] = new string('x', 129);
        await Assert.ThrowsAsync<NotificationException>(() => Call(fixture, "", invalid));
        var rule = Rule();
        foreach (var (key, value) in new[] { ("domains","other.example.test"), ("objects","Other"), ("categories","tickets"),
                     ("kinds","qw.password-spray") })
        {
            var unmatched = Rule();
            unmatched.Remove("categories");
            unmatched[key] = new JsonArray(value);
            Assert.Empty((await Call(fixture, "preview", unmatched))["items"]!.AsArray());
        }
        var ou = Rule();
        ou["objects"] = new JsonArray("OU=Operations,DC=example,DC=test");
        ou["kinds"] = new JsonArray("qw.password-brute-force");
        ou.Remove("categories");
        await PostCollectionPostgres.Sql(db, """
            update finding_event_copies337 set fields='{"ObjectDN":"CN=Test,OU=Operations,DC=example,DC=test"}' where finding_id=42
            """, ct);
        Assert.Single((await Call(fixture, "preview", ou))["items"]!.AsArray());
        var critical = Rule();
        critical["minimum_severity"] = "critical";
        Assert.Empty((await Call(fixture, "preview", critical))["items"]!.AsArray());
        var message = Assert.Single((await Call(fixture, "preview", rule))["items"]!.AsArray())!;
        Assert.Equal("Administrator", message["object"]!.ToString());
        Assert.NotNull(message["problem_title"]);
        Assert.NotNull(message["time"]);
        await using var count = new NpgsqlCommand("select count(*) from notification_outbox", db);
        Assert.Equal(1L, await count.ExecuteScalarAsync(ct));

        var first = (await Call(fixture, "", rule))["id"]!.ToString();
        rule["name"] = "Priority";
        rule["reminder_hours"] = 4;
        rule["escalation"] = new JsonObject { ["minutes"] = 30, ["channel"] = "telegram", ["recipient_user_id"] = 2 };
        var second = (await Call(fixture, "", rule))["id"]!.ToString();
        var old = (await Call(fixture))["items"]![0]!["id"]!.ToString();
        await Call(fixture, "reorder", new JsonObject { ["ids"] = new JsonArray(second, first, old) });
        await PostCollectionPostgres.Sql(db, "set role adlog_storage_owner", ct);
        await using var enqueue = new NpgsqlCommand("""
            select public.insert_problem_notification423(@scenario,'problem:'||gen_random_uuid(),'high','live',now())
            """, db);
        enqueue.Parameters.AddWithValue("scenario", job.ObjectId);
        Assert.Equal(3, await enqueue.ExecuteScalarAsync(ct));
        Assert.Equal(0, await enqueue.ExecuteScalarAsync(ct));
        await using var raised = new NpgsqlCommand("""
            select public.insert_problem_notification423(@scenario,'problem:'||gen_random_uuid(),'critical','live',now())
            """, db);
        raised.Parameters.AddWithValue("scenario", job.ObjectId);
        Assert.Equal(0, await raised.ExecuteScalarAsync(ct));
        await using var jobs = new NpgsqlCommand("""
            select array_agg(rule_stage||':'||recipient_user_id||':'||extract(epoch from available_at-created_at)::int
                order by available_at) from notification_outbox where rule_name='Priority'
            """, db);
        Assert.Equal(new[] { "initial:1:0", "escalation:2:1800", "reminder:1:14400" },
            Assert.IsType<string[]>(await jobs.ExecuteScalarAsync(ct)));
        var list = (await Call(fixture))["items"]!.AsArray();
        Assert.Equal(second, list[0]!["id"]!.ToString());
        Assert.NotNull(list[0]!["fired_at"]);
        Assert.NotNull(list[1]!["problem_title"]);
        await PostCollectionPostgres.Sql(db, """
            reset role;
            update findings set status='active' where id=42;
            update notification_outbox set available_at=now()-interval '1 minute' where rule_stage is not null;
            set role adlog_storage_owner;
            select public.notification_maintain560();
            """, ct);
        await using var pending = new NpgsqlCommand("select rule_stage from notification_outbox where state='pending'", db);
        await using (var read = await pending.ExecuteReaderAsync(ct))
        {
            Assert.True(await read.ReadAsync(ct));
            Assert.Equal("initial", read.GetString(0));
            Assert.False(await read.ReadAsync(ct));
        }
        rule["revision"] = 1;
        rule["enabled"] = false;
        await Call(fixture, second, rule);
        await Call(fixture, second + "/delete", new JsonObject { ["revision"] = 2 });
        Assert.DoesNotContain((await Call(fixture))["items"]!.AsArray(), r => r!["id"]!.ToString() == second);
    }

    [Fact]
    public async Task Failure_subtypes_and_local_digest_respect_the_working_calendar()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            insert into platform_settings(key,value,updated_by) values('security.working_time',
                '{"timezone":"Asia/Bangkok","weekdays":[0,1,2,3,4],"start":"08:00","end":"18:00","excluded_dates":[],"exceptions":[]}', 'test');
            update notification_channels set enabled=true where kind='smtp';
            """, ct);
        var rule = JsonNode.Parse("""
            {"name":"Storage","object_kind":"system_status","enabled":true,"schedule":"working_hours",
            "subtypes":["disk_full","backup_failed"],"recipients":[{"channel":"smtp","recipient_user_id":1}]}
            """)!.AsObject();
        await Call(fixture, "", rule);
        rule["name"] = "Urgent";
        rule["outside"] = "critical_only";
        rule["recipients"]![0]!["recipient_user_id"] = 2;
        await Call(fixture, "", rule);
        await PostCollectionPostgres.Sql(db, """
            select publish_system_status534('storage',
                '[{"row_key":"backup_run","title":"backup_failed","subject":"2026-12-17T15:00:00Z|backupRuns.failed"},
                  {"row_key":"data","title":"disk_full","subject":"data"},
                  {"row_key":"logs","title":"disk_forecast","subject":"logs"}]',
                '2026-12-17 22:00:00+07','24 hours');
            """, ct);
        await using var results = new NpgsqlCommand("""
            select array_agg(rule_name||':'||(system_status->>'title')||':'||
                to_char(available_at at time zone 'Asia/Bangkok','DD HH24:MI') order by rule_name,system_status->>'title')
            from notification_outbox
            """, db);
        Assert.Equal(new[] { "Storage:backup_failed:18 09:00", "Storage:disk_full:18 09:00", "Urgent:disk_full:17 22:00" },
            Assert.IsType<string[]>(await results.ExecuteScalarAsync(ct)));

        await PostCollectionPostgres.Sql(db, """
            update notification_outbox set available_at=now()-interval '1 minute' where rule_stage='digest';
            update notification_outbox set available_at=now()+interval '1 day' where rule_stage='initial';
            """, ct);
        await using var delivery = new NotificationDatabase(fixture.Dsn("sli_notification_login"));
        await using var worker = await delivery.OpenAsync(ct);
        await using var tx = await worker.BeginTransactionAsync(ct);
        NotificationJob job;
        await using (var claim = new NpgsqlCommand(NotificationDeliveryWorker.ClaimSql, worker, tx))
        await using (var row = await claim.ExecuteReaderAsync(ct))
        {
            Assert.True(await row.ReadAsync(ct));
            job = new(row.GetGuid(0), row.GetGuid(1), row.GetInt64(2), row.GetString(3), row.GetGuid(4),
                row.GetInt64(5), row.GetInt32(6), row.GetGuid(7), row.GetDateTime(8), row.GetString(9),
                row.GetString(10), row.GetInt32(11)) { Channel = row.GetString(12), RuleStage = row.GetString(13) };
        }
        Assert.Equal("digest", job.RuleStage);
        job = await NotificationDigest.ClaimAsync(worker, tx, job, ct);
        Assert.Single(job.Digest);
        string text = await NotificationAlert.FormatAsync(worker, tx, job, "https://sli.example.test", null, null, ct);
        Assert.Contains("data", text);
        Assert.Contains("17.12", text);
        await using var finish = new NpgsqlCommand("""
            update notification_outbox set state='accepted',result_code='accepted',lease_token=null,lease_until=null
            where id=@id
            """, worker, tx);
        finish.Parameters.AddWithValue("id", job.Id);
        await finish.ExecuteNonQueryAsync(ct);
        await NotificationDigest.FinishAsync(worker, tx, job, ct);
        await tx.CommitAsync(ct);
        await using var accepted = new NpgsqlCommand("select count(*) from notification_outbox where state='accepted'", db);
        Assert.Equal(2L, await accepted.ExecuteScalarAsync(ct));
    }
}
