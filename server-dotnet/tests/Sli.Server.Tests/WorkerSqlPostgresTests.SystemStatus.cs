using System.Text.Json.Nodes;
using Npgsql;
using NpgsqlTypes;
using Sli.Server.Notifications;
using Sli.Server.Operations;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests;

public sealed partial class WorkerSqlPostgresTests
{
    [Fact]
    public async Task System_failure_upgrade_and_delivery_use_the_worker_role_and_separate_admission()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 530);
        await fixture.SeedOwnerAsync(ct);
        await using var admin = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(admin, """
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
            select gen_random_uuid(),user_id,user_id,'telegram',true from access_platform_owners;
            update notification_channels set enabled=true,minimum_severity='critical' where kind='telegram';
            """, ct);
        string migration = Path.Combine(SqlPostgresFixture.Repository(), "config/postgres_migrations/534_system_status_notifications.sql");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);

        await using var web = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await web.OpenAsync(ct);
        await using (var enabled = new NpgsqlCommand(SystemStatusNotifications.EnabledSql, web))
            Assert.True(Assert.IsType<bool>(await enabled.ExecuteScalarAsync(ct)));
        await PostCollectionPostgres.Sql(web, "update notification_channels set enabled=true where kind='telegram'", ct);
        await using (var defaults = new NpgsqlCommand("""
            select count(*) from notification_subscriptions s join access_platform_owners o on o.user_id=s.owner_user_id
            where s.object_kind='system_status' and s.channel='telegram' and s.enabled and s.recipient_user_id=o.user_id
            """, web))
            Assert.Equal(1L, await defaults.ExecuteScalarAsync(ct));

        await PostCollectionPostgres.Sql(admin, """
            set role adlog_storage_owner;
            update notification_subscriptions set enabled=false where object_kind='semantic_finding';
            """, ct);
        await using (var security = new NpgsqlCommand("""
            select public.insert_problem_notification423(gen_random_uuid(),'problem:'||gen_random_uuid(),'critical','live',now())
            """, admin))
            Assert.Equal(0, await security.ExecuteScalarAsync(ct));
        await PostCollectionPostgres.Sql(admin, "reset role", ct);

        await using var delivery = new NotificationDatabase(fixture.Dsn("sli_notification_login"));
        await using var worker = await delivery.OpenAsync(ct);
        var queries = new OperationsQueries(delivery);
        Assert.Empty(await queries.ReadAsync(SystemStatusNotifications.AgentsSql, ct));
        Assert.NotNull(await queries.ReadAsync(SystemStatusNotifications.DomainsSql, ct));
        Assert.Empty(await queries.ReadAsync(SystemStatusNotifications.StreamsSql, ct, ("requested", "[]")));

        var time = DateTimeOffset.UtcNow.AddDays(-2);
        const string failing = """
            [{"row_key":"sample-agent","title":"agent_offline","subject":"<DC> & **name**\nhttps://example.test"}]
            """;
        async Task<int> Publish(string rows, DateTimeOffset observed, string area = "agents")
        {
            await using var command = new NpgsqlCommand(SystemStatusNotifications.PublishSql, worker) { CommandTimeout = 5 };
            command.Parameters.AddWithValue("area", area);
            command.Parameters.AddWithValue("rows", NpgsqlDbType.Jsonb, rows);
            command.Parameters.AddWithValue("observed", observed);
            command.Parameters.AddWithValue("reminder", ProblemNotification.ResumptionInterval);
            return Assert.IsType<int>(await command.ExecuteScalarAsync(ct));
        }

        await using (var securityAdmission = await admin.BeginTransactionAsync(ct))
        {
            await using var hold = new NpgsqlCommand("select pg_advisory_xact_lock(hashtext('notification_outbox_admission'))", admin, securityAdmission);
            await hold.ExecuteNonQueryAsync(ct);
            Assert.Equal(1, await Publish(failing, time));
            await securityAdmission.RollbackAsync(ct);
        }
        Assert.Equal(0, await Publish(failing, time.AddMinutes(1)));
        Assert.Equal(0, await Publish("[]", time));
        Assert.Equal(1, await Publish(failing, time.AddHours(24)));
        Assert.Equal(0, await Publish(failing, time.AddHours(25)));
        Assert.Equal(1, await Publish("[]", time.AddHours(26)));
        Assert.Equal(0, await Publish("[]", time.AddHours(27)));

        NotificationJob claimed;
        await using (var claim = new NpgsqlCommand(NotificationDeliveryWorker.ClaimSql, worker))
        await using (var row = await claim.ExecuteReaderAsync(ct))
        {
            Assert.True(await row.ReadAsync(ct));
            Assert.Equal("system_status", row.GetString(3));
            claimed = new NotificationJob(row.GetGuid(0), row.GetGuid(1), row.GetInt64(2), row.GetString(3), row.GetGuid(4),
                row.GetInt64(5), row.GetInt32(6), row.GetGuid(7), row.GetDateTime(8), null, "live", 0);
        }
        Assert.True(await NotificationAlert.SystemStatusAccessAsync(delivery, claimed.Recipient, ct));
        await using (var lease = await worker.BeginTransactionAsync(ct))
        {
            string text = await NotificationAlert.FormatAsync(worker, lease, claimed, "https://sli.example.test", null, null, ct);
            Assert.Contains("https://sli.example.test/app/admin/status", text);
            await lease.CommitAsync(ct);
        }
        await using (var read = new NpgsqlCommand("""
            select change_key,system_status from notification_outbox where object_kind='system_status' order by created_at
            """, worker))
        await using (var rows = await read.ExecuteReaderAsync(ct))
        {
            var transitions = new List<string>();
            while (await rows.ReadAsync(ct))
            {
                Assert.Equal("agents:sample-agent", rows.GetString(0));
                var payload = JsonNode.Parse(rows.GetString(1))!.AsObject();
                transitions.Add(payload["transition"]!.GetValue<string>());
                var job = new NotificationJob(Guid.Empty, Guid.Empty, 1, "system_status", Guid.Empty, 1, 1,
                    Guid.Empty, DateTime.UtcNow, null, "live", 0);
                var message = NotificationMessage.Format(job, "https://sli.example.test", payload, null, "ru");
                var lines = message.Split('\n');
                Assert.Equal(2, lines.Length);
                Assert.Contains("<DC> & **name** https:∕∕example.test", lines[0]);
                Assert.Equal("https://sli.example.test/app/admin/status", lines[1]);
                if (transitions[^1] == "recovered") Assert.StartsWith("Восстановлено:", lines[0]);
            }
            Assert.Equal(["failed", "reminder", "recovered"], transitions);
        }
        var places = new JsonArray(
            new JsonObject { ["place"] = "database", ["path"] = "/fixture/postgres", ["forecast_days"] = 4.5,
                ["free_bytes"] = 1024L, ["total_bytes"] = 8192L },
            new JsonObject { ["place"] = "inbox", ["path"] = "/fixture/inbox", ["free_bytes"] = 512L, ["total_bytes"] = 8192L });
        var storage = new JsonObject { ["places"] = places, ["inbox_bytes_last_day"] = 1024L };
        string diskProblems = SystemStatusProblems.Storage(storage)!.ToJsonString();
        Assert.Equal(2, await Publish(diskProblems, time, "storage"));
        Assert.Equal(0, await Publish(diskProblems, time.AddMinutes(1), "storage"));
        places[0]!["forecast_days"] = 8d;
        places[1]!["free_bytes"] = 2048L;
        Assert.Equal(2, await Publish(SystemStatusProblems.Storage(storage)!.ToJsonString(), time.AddMinutes(2), "storage"));
        Assert.Equal(0, await Publish("[]", time.AddMinutes(3), "storage"));

        await using (var read = new NpgsqlCommand("""
            select channel,change_key,system_status from notification_outbox
            where object_kind='system_status' and change_key like 'storage:%'
            order by change_key,created_at
            """, worker))
        await using (var rows = await read.ExecuteReaderAsync(ct))
        {
            var messages = new List<string>();
            while (await rows.ReadAsync(ct))
            {
                Assert.Equal("telegram", rows.GetString(0));
                string place = rows.GetString(1).Split(':')[1];
                var payload = JsonNode.Parse(rows.GetString(2))!.AsObject();
                var job = claimed with { Channel = "telegram" };
                string message = NotificationMessage.Format(job, "https://sli.example.test", payload, null, "ru");
                Assert.Contains(place == "database" ? "База данных · /fixture/postgres" : "Приём событий · /fixture/inbox", message);
                Assert.Contains(place == "database" ? "Свободно: 1.0 KB · Дней осталось: 4,5" : "Свободно: 512 B · Дней осталось: —", message);
                messages.Add(payload["transition"]!.GetValue<string>());
                Assert.Equal(messages[^1] == "recovered", message.StartsWith("Восстановлено:", StringComparison.Ordinal));
            }
            Assert.Equal(["failed", "recovered", "failed", "recovered"], messages);
        }
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
    }
}
