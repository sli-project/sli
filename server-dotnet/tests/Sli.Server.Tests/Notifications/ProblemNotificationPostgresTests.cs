using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Sli.Server.Auth;
using Sli.Server.Infrastructure;
using Sli.Server.Notifications;
using Sli.Server.Problems;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Sli.Server.Semantic.Risk;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Problems;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Notifications;

public sealed class ProblemNotificationPostgresTests(ITestOutputHelper output)
{
    private const string Migration = "config/postgres_migrations/423_problem_notification_transitions.sql";
    private const string FreshnessMigration = "config/postgres_migrations/467_problem_notification_freshness.sql";
    private const string ThresholdMigration = "config/postgres_migrations/496_notification_channel_thresholds.sql";

    [Fact]
    public async Task Database_at_migration_492_accepts_496_and_applies_channel_thresholds_to_new_deliveries()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 492);
        var job = await TelegramUpdatePostgresTests.SeedAlertAsync(fixture, new(
            Guid.NewGuid(), Guid.NewGuid(), 1, "test_problem", Guid.NewGuid(), 1, 1, Guid.NewGuid(), DateTime.UtcNow, null, "live", 0), ct);
        var path = Path.Combine(PostCollectionPostgres.Repository(), ThresholdMigration);
        await fixture.Pg.ApplyFileAsync(path, null, ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, """
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                values(gen_random_uuid(),1,1,'smtp',true);
            """, ct);
        var repository = new NotificationAdministrationRepository(new Factory(fixture), new NotificationRecipientsStub());
        var principal = new Principal("session", 1, "admin", "platform-owner");
        var previous = (await repository.ChannelsAsync(ct)).AsArray();
        Assert.All(previous, row => Assert.Equal("low", row!["minimum_severity"]!.GetValue<string>()));
        var body = JsonNode.Parse("""
            {"recipient_user_id":1,"channel":"telegram","enabled":true,"revision":1,
             "minimum_severity":"critical","previous_minimum_severity":"low"}
            """)!.AsObject();
        string id = job.Subscription.ToString();
        var subscription = await repository.SaveSubscriptionAsync(principal, id, body, ct);
        Assert.Equal(1, subscription["revision"]!.GetValue<long>());
        body["enabled"] = false;
        var stale = await Assert.ThrowsAsync<NotificationException>(() => repository.SaveSubscriptionAsync(principal, id, body, ct));
        Assert.Equal(409, stale.Status);

        await using var read = new NpgsqlCommand("select state from notification_outbox where id=@id", owner);
        read.Parameters.AddWithValue("id", job.Id);
        Assert.Equal("sending", await read.ExecuteScalarAsync(ct));
        var channels = (await repository.ChannelsAsync(ct)).AsArray();
        Assert.Equal(new[] { "low", "critical" }, channels.Select(row => row!["minimum_severity"]!.GetValue<string>()));
        Assert.Equal(previous.Select(row => row!["revision"]!.GetValue<long>()), channels.Select(row => row!["revision"]!.GetValue<long>()));
        await PostCollectionPostgres.Sql(owner, "set role adlog_storage_owner", ct);
        async Task<int> Admit(Guid key, string severity)
        {
            await using var insert = new NpgsqlCommand("select public.insert_problem_notification423(@object,@key,@severity,'live',now())", owner);
            insert.Parameters.AddWithValue("object", job.ObjectId);
            insert.Parameters.AddWithValue("key", $"problem:{key:D}");
            insert.Parameters.AddWithValue("severity", severity);
            return Assert.IsType<int>(await insert.ExecuteScalarAsync(ct));
        }
        var medium = Guid.NewGuid();
        var critical = Guid.NewGuid();
        Assert.Equal(1, await Admit(medium, "medium"));
        await using var recipient = new NpgsqlCommand("select channel from notification_outbox where change_key=@key", owner);
        recipient.Parameters.AddWithValue("key", $"problem:{medium:D}");
        Assert.Equal("smtp", await recipient.ExecuteScalarAsync(ct));
        Assert.Equal(2, await Admit(critical, "critical"));
        Assert.Equal(0, await Admit(critical, "critical"));
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(path, ".rollback.sql"), null, ct);
        Assert.Equal(2, await Admit(Guid.NewGuid(), "medium"));
    }

    [Theory]
    [InlineData(2, "pending", "pipeline_delay")]
    [InlineData(30, "cancelled", "historical_replay")]
    public async Task Upgrade_admits_ordinary_catchup_by_evidence_age(int ageHours, string state, string reason)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 466);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var now = DateTimeOffset.UtcNow;
        var at = DateTimeOffset.FromUnixTimeSeconds(now.AddHours(-ageHours).ToUnixTimeSeconds());
        var initial = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: at.AddMinutes(-2), eventKinds: [4625],
            nativeAccounts: ["synthetic-marker"]);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, initial, ct);
        await PostCollectionPostgres.Sql(owner, """
            update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc';
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                values(gen_random_uuid(),1,1,'telegram',true);
            """, ct);
        await using var runtime = PasswordProducerRuntime.Create(
            name => name == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        await using var source = new NpgsqlCommand("select source::text from public.default_detection_sources() where source#>>'{scope,plugin_id}'='sli.windows.ad-dc'", worker);
        var scope = PasswordScope.Read(JsonNode.Parse((string)(await source.ExecuteScalarAsync(ct))!)!["scope"]);
        // A legacy checkpoint can remain installed after switching producers.
        await using (var plan = new NpgsqlCommand("select public.password_plan388(@scope::jsonb,'qw.password-brute-force')", worker))
        {
            plan.Parameters.AddWithValue("scope", scope.Document.ToJsonString());
            Assert.IsType<string>(await plan.ExecuteScalarAsync(ct));
        }
        await using (var oldClassification = new NpgsqlCommand("select public.password_is_catchup388(@execution::jsonb)", worker))
        {
            oldClassification.Parameters.AddWithValue("execution", PasswordAttacks.Execution(scope, PasswordAttacks.Brute, new()).ToJsonString());
            Assert.Equal(true, await oldClassification.ExecuteScalarAsync(ct));
        }
        Assert.Equal(0, await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Brute, at.AddMinutes(-1), ct));

        var path = Path.Combine(PostCollectionPostgres.Repository(), FreshnessMigration);
        await fixture.Pg.ApplyFileAsync(path, null, ct);
        var agent = ShortEventAdmissionPostgresTests.Agent;
        var timestamps = Enumerable.Range(0, 20).Select(i => PasswordJson.Stamp(at.AddSeconds(i))).ToArray();
        var evidence = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: timestamps.Select(_ => 4625).ToArray(),
            nativeTimestamps: timestamps, registered: (agent, agent, 900001, 1), packetId: Guid.NewGuid(), sequence: 2, firstRecordId: 2);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, evidence, ct);
        Assert.Equal(1, await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Brute, now, ct));
        var production = new SemanticProduction(runtime, new(true, true, false, true, true, true), SemanticRuntimeSettings.FindingsMode, 16);
        Assert.Equal(1, (await production.ProcessRisk(worker, ct)).Number("published"));

        await using (var query = new NpgsqlCommand("""
            select state,delivery_reason,evidence_at from notification_outbox where channel='telegram'
            """, owner))
        await using (var rows = await query.ExecuteReaderAsync(ct))
        {
            Assert.True(await rows.ReadAsync(ct));
            Assert.Equal(state, rows.GetString(0));
            Assert.Equal(reason, rows.GetString(1));
            Assert.Equal(at.AddSeconds(19), rows.GetFieldValue<DateTimeOffset>(2));
            Assert.False(await rows.ReadAsync(ct));
        }
        await using (var retry = new NpgsqlCommand("""
            select public.enqueue_problem_notification423(scenario_id,first_job_id)
            from semantic_finding_publications
            """, worker))
            Assert.Equal(0, await retry.ExecuteScalarAsync(ct));

        // Exercise both explicit historical admission reasons independently of age.
        await PostCollectionPostgres.Sql(owner, """
            select public.insert_problem_notification423(scenario_id,'problem:'||gen_random_uuid(),'high',reason,now()-interval '2 hours')
            from semantic_finding_publications
            cross join (values ('historical_replay'),('history_import')) as replay(reason)
            """, ct);
        await using (var check = new NpgsqlCommand("""
            select array_agg(delivery_reason order by delivery_reason)
            from notification_outbox where state='cancelled' and channel='telegram'
              and evidence_at>=now()-interval '24 hours'
            """, owner))
            Assert.Equal(new[] { "historical_replay", "history_import" }, Assert.IsType<string[]>(await check.ExecuteScalarAsync(ct)));

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(path, ".rollback.sql"), null, ct);
        await fixture.Pg.ApplyFileAsync(path, null, ct);
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Database_at_migration_422_accepts_423()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 422);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        // While 422 is still on a separate PR, supply its ledger entry to exercise ordering.
        await PostCollectionPostgres.Sql(owner, """
            insert into public.schema_migrations(version,name) values(422,'file_audit_scope_inventory')
            on conflict (version) do nothing
            """, ct);
        await using var latest = new NpgsqlCommand("select max(version) from public.schema_migrations", owner);
        Assert.Equal(422, await latest.ExecuteScalarAsync(ct));

        await fixture.Pg.ApplyFileAsync(Path.Combine(PostCollectionPostgres.Repository(), Migration), null, ct);

        Assert.Equal(423, await latest.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task Problem_transitions_queue_once_and_the_journal_names_the_problem()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 420);
        var migration = Path.Combine(PostCollectionPostgres.Repository(), Migration);
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, """
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
            select gen_random_uuid(),1,1,channel,true from (values('smtp'),('telegram')) channels(channel)
            """, ct);

        var at = DateTimeOffset.UtcNow.AddMinutes(-3);
        int record = 0, sequence = 0;
        var agent = ShortEventAdmissionPostgresTests.Agent;
        async Task Ingest(params int[] events)
        {
            var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: events,
                nativeTimestamps: events.Select((_, i) => PasswordJson.Stamp(at.AddMilliseconds(200 * (record + i)))).ToArray(),
                registered: sequence == 0 ? null : (agent, agent, 900001, 1), packetId: Guid.NewGuid(),
                sequence: ++sequence, firstRecordId: record + 1);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
            record += events.Length;
        }

        await Ingest(Enumerable.Repeat(4625, 12).ToArray());
        var app = new Factory(fixture);
        bool configured = false;
        async Task Publish()
        {
            await using var runtime = PasswordProducerRuntime.Create(
                name => name == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
                _ => throw new InvalidOperationException());
            await using var worker = await runtime.OpenAsync(ct);
            await using var source = new NpgsqlCommand("select source::text from public.default_detection_sources() where source#>>'{scope,plugin_id}'='sli.windows.ad-dc'", worker);
            var scope = PasswordScope.Read(JsonNode.Parse((string)(await source.ExecuteScalarAsync(ct))!)!["scope"]);
            if (!configured)
            {
                await using var db = await app.OpenAsync(ct);
                await using var bind = new NpgsqlCommand("select public.provision_password_detection_domain_v2(@agent,1,null,'example.test','session:1')->>'status'", db);
                bind.Parameters.AddWithValue("agent", agent);
                Assert.Equal("configured", await bind.ExecuteScalarAsync(ct));
                configured = true;
            }
            await using var plan = new NpgsqlCommand("select (public.password_plan388(@scope::jsonb,'qw.password-brute-force')#>>'{live,rule_version}')::integer", worker);
            plan.Parameters.AddWithValue("scope", scope.Document.ToJsonString());
            int revision = Assert.IsType<int>(await plan.ExecuteScalarAsync(ct));
            var result = await new PasswordProducer().RunAsync(worker, new PasswordRule(scope, revision: revision), ct);
            Assert.False(result.Failed, result.Diagnostic?.ToJsonString());
            var consumer = new PasswordRiskConsumer(runtime, new());
            while (true)
            {
                var batch = await consumer.RunOnceAsync(ct);
                if (batch.Failed > 0)
                {
                    await using var errors = new NpgsqlCommand("select string_agg(coalesce(last_error_code,'')||':'||coalesce(last_error_detail,''),'; ') from semantic_risk_evaluation_jobs", owner);
                    output.WriteLine(Convert.ToString(await errors.ExecuteScalarAsync(ct)) ?? "");
                }
                Assert.Equal(0, batch.Failed);
                if (batch.Claimed == 0) break;
            }
        }

        async Task AssertDeliveries(params string[] expected)
        {
            await using var read = new NpgsqlCommand("""
                select array_agg(j.object_severity order by j.created_at,j.id)
                from notification_outbox j join semantic_finding_publications p on p.scenario_id=j.object_id
                join findings f on f.id=p.finding_id where f.rule_code='semantic.qw.password-brute-force'
                group by j.channel order by j.channel
                """, owner);
            await using var results = await read.ExecuteReaderAsync(ct);
            foreach (string _ in new[] { "smtp", "telegram" })
            {
                Assert.True(await results.ReadAsync(ct));
                Assert.Equal(expected, results.GetFieldValue<string[]>(0));
            }
            Assert.False(await results.ReadAsync(ct));
        }

        await Publish();
        await AssertDeliveries("medium");
        await Ingest(Enumerable.Repeat(4625, 100).ToArray());
        await Publish();
        await AssertDeliveries("medium");
        await using (var confirmed = new NpgsqlCommand("select evidence_count from findings where rule_code='semantic.qw.password-brute-force'", owner))
            Assert.Equal(112L, await confirmed.ExecuteScalarAsync(ct));
        await Ingest(4624, 4625);
        await Publish();
        await using (var escalated = new NpgsqlCommand("""
            select f.severity, f.evidence_count,
                (select string_agg(s.document_json->>'effective_severity', ',' order by s.created_at)
                    from semantic_qw_signals s where s.document_json->>'rule_id'='qw.password-brute-force'),
                (select count(*) from event_hot where event_kind=4624)
            from findings f where f.rule_code='semantic.qw.password-brute-force'
            """, owner))
        await using (var found = await escalated.ExecuteReaderAsync(ct))
        {
            Assert.True(await found.ReadAsync(ct));
            Assert.True(found.GetString(0) == "critical", $"Finding severity {found.GetString(0)}, evidence {found.GetInt64(1)}, signals {found.GetString(2)}, stored successful logons {found.GetInt64(3)}");
        }
        await AssertDeliveries("medium", "critical");
        await Publish();
        await AssertDeliveries("medium", "critical");

        await using var id = new NpgsqlCommand("select id from findings where rule_code='semantic.qw.password-brute-force'", owner);
        long finding = Assert.IsType<long>(await id.ExecuteScalarAsync(ct));
        var access = ProblemLifecycleTests.Access("security.queue", fields: ["security", "identity_basic", "technical"]);
        var principal = new Principal("session", 1, "admin", "platform-owner");
        var problems = new ProblemRepository(app, TimeProvider.System);
        await problems.QueueDecisionAsync(new([finding], "closed", null, false, null, "fixed", null), access, principal, ct);
        await problems.QueueDecisionAsync(new([finding], "new", null, false, null, null, null), access, principal, ct);
        await AssertDeliveries("medium", "critical", "critical");

        var journal = new NotificationAdministrationRepository(app, new NotificationRecipientsStub());
        var workspace = new NotificationWorkspaceQuery(7, "smtp", null, finding, null, null);
        var row = (await journal.WorkspaceAsync(principal, workspace, access, true, "en", ct))["items"]![0]!;
        Assert.Equal(finding, row["finding_id"]!.GetValue<long>());
        string title = row["problem_title"]!.GetValue<string>();
        Assert.Contains("Critical", title);
        Assert.Contains("synthetic-user", title);
        Assert.Contains("192.0.2.1", title);
        var restricted = ProblemLifecycleTests.Access("security.queue", fields: ["security"]);
        var redacted = (await journal.WorkspaceAsync(principal, workspace, restricted, true, "en", ct))["items"]![0]!["problem_title"]!.GetValue<string>();
        Assert.DoesNotContain("synthetic-user", redacted);
        Assert.DoesNotContain("192.0.2.1", redacted);

        var grouped = (await journal.WorkspaceAsync(principal, workspace with { Collapse = true }, access, true, "en", ct))["items"]!;
        Assert.Equal(3, Assert.Single(grouped.AsArray())!["occurrence_count"]!.GetValue<long>());
        Assert.NotEqual(grouped[0]!["created_at"]!.GetValue<string>(), grouped[0]!["first_at"]!.GetValue<string>());
        var groupId = Guid.Parse(grouped[0]!["id"]!.GetValue<string>());
        var originals = (await journal.WorkspaceAsync(principal, workspace with { GroupId = groupId }, access, true, "en", ct))["items"]!.AsArray();
        Assert.Equal(new[] { "critical", "critical", "medium" }, originals.Select(item => item!["object_severity"]!.GetValue<string>()));

        await PostCollectionPostgres.Sql(owner, """
            update notification_outbox set state='accepted',result_code='accepted';
            update notification_outbox set state='sending',result_code=null,attempts=1,
                lease_token=gen_random_uuid(),lease_until=clock_timestamp()-interval '1 second'
            where id in (select distinct on (channel) id from notification_outbox order by channel,created_at,id)
            """, ct);
        await using var delivery = new NotificationDatabase(fixture.Dsn("sli_notification_login"));
        var transport = new UnusedTransport();
        var smtp = new SmtpWorker(delivery, new(transport), NullLogger<SmtpWorker>.Instance);
        var telegram = new TelegramWorker(delivery, new(transport, new()));
        Assert.True(await smtp.ProcessAsync(ct));
        Assert.True(await telegram.ProcessAsync(ct));
        Assert.False(await smtp.ProcessAsync(ct));
        Assert.False(await telegram.ProcessAsync(ct));
        Assert.Equal(0, transport.Attempts);
        await using var uncertain = new NpgsqlCommand("select count(*) from notification_outbox where state='delivery_unknown'", owner);
        Assert.Equal(2L, await uncertain.ExecuteScalarAsync(ct));

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        await AssertDeliveries("medium", "critical", "critical");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await AssertDeliveries("medium", "critical", "critical");
    }

    [Fact]
    public async Task Admission_limits_an_hour_of_updates_and_preserves_history_across_upgrade()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 659);
        var migration = MigrationDirectory.Read(667).Single(row => row.Version == 667).Path;
        await using var db = await fixture.Pg.OpenAsync(ct);
        var job = await TelegramUpdatePostgresTests.SeedAlertAsync(fixture, new(
            Guid.NewGuid(), Guid.NewGuid(), 1, "test_problem", Guid.NewGuid(), 1, 1, Guid.NewGuid(), DateTime.UtcNow, null, "live", 0), ct);
        await PostCollectionPostgres.Sql(db, """
            update notification_outbox set state='cancelled',lease_token=null,lease_until=null,result_code='historical_replay',
                delivery_reason='historical_replay',evidence_at=now()-interval '2 days';
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                values(gen_random_uuid(),1,1,'smtp',true);
            """, ct);
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        var repository = new NotificationAdministrationRepository(new Factory(fixture), new NotificationRecipientsStub());
        var principal = new Principal("session", 1, "admin", "platform-owner");
        foreach (var channel in (await repository.ChannelsAsync(ct)).OfType<JsonObject>())
        {
            string kind = channel["kind"]!.ToString();
            if (kind is not ("smtp" or "telegram")) continue;
            var body = new JsonObject {
                ["enabled"] = channel["enabled"]!.DeepClone(), ["tls_mode"] = channel["tls_mode"]!.DeepClone(),
                ["secret_ref"] = channel["secret_ref"]!.DeepClone(), ["revision"] = channel["revision"]!.DeepClone(),
                ["minimum_severity"] = kind == "smtp" ? "critical" : "high", ["previous_minimum_severity"] = "low"
            };
            NotificationInput.Channel(kind, body);
            await repository.UpdateChannelAsync(principal, kind, body, ct);
            var stale = await Assert.ThrowsAsync<NotificationException>(() => repository.UpdateChannelAsync(principal, kind, body, ct));
            Assert.Equal(409, stale.Status);
        }

        await PostCollectionPostgres.Sql(db, "set role adlog_storage_owner", ct);
        async Task<int> Admit(string severity, string reason, int hours = 0)
        {
            await using var cmd = new NpgsqlCommand("""
                select public.insert_problem_notification423($1,'problem:'||gen_random_uuid(),$2,$3,now()-$4*interval '1 hour')
                """, db);
            cmd.Parameters.AddWithValue(job.ObjectId);
            cmd.Parameters.AddWithValue(severity);
            cmd.Parameters.AddWithValue(reason);
            cmd.Parameters.AddWithValue(hours);
            return Assert.IsType<int>(await cmd.ExecuteScalarAsync(ct));
        }
        Assert.Equal(0, await Admit("critical", "live", 25));
        Assert.Equal(0, await Admit("critical", "repeat", 25));
        Assert.Equal(0, await Admit("medium", "live"));
        Assert.Equal(1, await Admit("high", "live", 1));
        await using (var burst = new NpgsqlCommand("""
            select sum(public.insert_problem_notification423($1,'problem:'||gen_random_uuid(),'high','repeat',
                now()-i*interval '3.6 seconds')) from generate_series(999,1,-1) i
            """, db))
        {
            burst.Parameters.AddWithValue(job.ObjectId);
            Assert.Equal(0L, await burst.ExecuteScalarAsync(ct));
        }
        await using var rows = new NpgsqlCommand("select array_agg(channel order by channel) from notification_outbox where state='pending'", db);
        Assert.Equal(new[] { "telegram" }, Assert.IsType<string[]>(await rows.ExecuteScalarAsync(ct)));
        for (int interval = 0; interval < 2; interval++)
        {
            await PostCollectionPostgres.Sql(db, "update notification_problem667 set notified_at=now()-interval '24 hours'", ct);
            Assert.Equal(1, await Admit("high", "repeat"));
            Assert.Equal(0, await Admit("high", "repeat"));
        }
        Assert.Equal(2, await Admit("critical", "live"));
        Assert.Equal(0, await Admit("critical", "live"));
        await using var check = new NpgsqlCommand("""
            select count(*)=6 and count(*) filter(where severity_raised)=2
              and count(*) filter(where state='cancelled' and evidence_at<now()-interval '24 hours')=1
              and count(*) filter(where delivery_reason='repeat')=2 from notification_outbox
            """, db);
        Assert.Equal(true, await check.ExecuteScalarAsync(ct));
        await PostCollectionPostgres.Sql(db, "reset role", ct);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(0, await Admit("critical", "live"));
    }

    [Fact]
    public async Task Ten_flaps_produce_one_named_failure_then_reminders_and_recovery()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            update notification_channels set enabled=true where kind='smtp';
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled,object_kind)
              values(gen_random_uuid(),1,1,'smtp',true,'system_status');
            """, ct);
        await PostCollectionPostgres.Sql(db, """
            insert into platform_settings(key,value,updated_by) values('server.timezone','Asia/Krasnoyarsk','synthetic')
            on conflict(key) do update set value=excluded.value
            """, ct);
        var incidents = new SystemStatusIncidents();
        var start = DateTimeOffset.UtcNow.AddDays(-3);
        var minute = TimeSpan.FromMinutes(1);
        var health = JsonNode.Parse("""
            {"items":[{"id":"00000000-0000-0000-0000-000000000001","name":"dc.example.test",
              "connection":"offline","last_seen":"2026-12-23T23:03:00Z"}]}
            """)!.AsObject();
        var failure = SystemStatusNotifications.AgentIncidents([], health)!;
        async Task<int> Publish(JsonArray problems, DateTimeOffset at)
        {
            await using var cmd = new NpgsqlCommand("select public.publish_system_status534('agents',$1::jsonb,$2,$3)", db);
            cmd.Parameters.AddWithValue(problems.ToJsonString());
            cmd.Parameters.AddWithValue(at);
            cmd.Parameters.AddWithValue(ProblemNotification.ResumptionInterval);
            return Assert.IsType<int>(await cmd.ExecuteScalarAsync(ct));
        }
        for (int i = 0; i < 20; i++)
        {
            var at = start + i * minute;
            Assert.Equal(i == 0 ? 1 : 0, await Publish(incidents.Observe(i % 2 == 0 ? failure : [], at, minute), at));
        }
        Assert.Equal(1, await Publish(failure, start.AddDays(1)));
        Assert.Equal(0, await Publish(failure, start.AddDays(1) + minute));
        Assert.Equal(1, await Publish(failure, start.AddDays(2)));
        Assert.Equal(1, await Publish([], start.AddDays(2) + minute));
        var repository = new NotificationAdministrationRepository(new Factory(fixture), new NotificationRecipientsStub());
        var actor = new Principal("session", 1, "admin", "platform-owner");
        var query = new NotificationWorkspaceQuery(7, "smtp", null, null, null, null) { Collapse = true };
        var hidden = await repository.WorkspaceAsync(actor, query, null, true, "en", ct);
        Assert.DoesNotContain("dc.example.test", hidden.ToJsonString());
        var visible = await repository.WorkspaceAsync(actor, query with { ShowSystemStatus = true }, null, true, "en", ct);
        Assert.NotEmpty(visible["items"]!.AsArray());
        Assert.All(visible["items"]!.AsArray(), item =>
        {
            Assert.Contains("dc.example.test", item!["problem_title"]!.ToString());
            Assert.Contains("24.12 06:03", item["problem_title"]!.ToString());
            Assert.DoesNotContain("UTC", item["problem_title"]!.ToString());
            Assert.Null(item["system_status"]);
        });

        await PostCollectionPostgres.Sql(db, "update notification_channels set enabled=true where kind='webhook'", ct);
        await using var delivery = new NotificationDatabase(fixture.Dsn("sli_notification_login"));
        await using var worker = await delivery.OpenAsync(ct);
        NotificationJob job;
        await using (var claim = new NpgsqlCommand(NotificationDeliveryWorker.ClaimSql, worker))
        await using (var row = await claim.ExecuteReaderAsync(ct))
        {
            Assert.True(await row.ReadAsync(ct));
            job = new(row.GetGuid(0), row.GetGuid(1), row.GetInt64(2), row.GetString(3), row.GetGuid(4),
                row.GetInt64(5), row.GetInt32(6), row.GetGuid(7), row.GetDateTime(8), "high", "live", 0)
                { Channel = "webhook", RuleStage = "initial" };
        }
        foreach (string language in new[] { "en", "ru" })
        {
            await using var preference = new NpgsqlCommand("""
                insert into user_interface_languages(user_id,language) values(1,$1)
                on conflict(user_id) do update set language=excluded.language
                """, db);
            preference.Parameters.AddWithValue(language);
            await preference.ExecuteNonQueryAsync(ct);
            await using var tx = await worker.BeginTransactionAsync(ct);
            string? title = null;
            var outcome = await OutboundDelivery.DispatchAsync(worker, tx, job, ProblemLifecycleTests.Access("security.queue"), ct,
                (_, _) => new JsonObject { ["base_url"] = "https://example.test" },
                send: (problem, _, _, _, _) => { title = problem.Title; return Task.FromResult("accepted"); });
            Assert.Equal("accepted", outcome.State);
            Assert.Contains("24.12 06:03", title);
            Assert.DoesNotContain("UTC", title);
            await tx.CommitAsync(ct);
        }
    }

    [Fact]
    public async Task Workspace_buckets_count_jobs_before_grouping_and_read_completed_attempts()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                values(gen_random_uuid(),1,1,'smtp',true);
            insert into notification_outbox(id,subscription_id,subscription_revision,object_kind,object_id,recipient_user_id,
                channel,state,result_code,created_at)
            select gen_random_uuid(),s.id,1,'test_problem',s.id,i,i_channel,i_state,code,now()-i*interval '1 minute'
            from notification_subscriptions s cross join (values
                (1,'smtp','retry','smtp_unavailable'),(2,'smtp','pending',null),(3,'telegram','retry','transport_unavailable'),
                (4,'smtp','failed','smtp_unavailable'),(5,'smtp','blocked','smtp_auth_failed'),
                (6,'smtp','delivery_unknown','smtp_outcome_unknown'),(7,'smtp','accepted','accepted')
            ) v(i,i_channel,i_state,code);
            insert into notification_attempts(job_id,attempt,state,result_code,finished_at)
            select id,num,case when num=5 then 'failed' else 'retry' end,'smtp_unavailable',
              timestamptz '2026-12-22 10:00Z'+mins*interval '1 minute'
            from notification_outbox cross join (values(1,0),(2,1),(3,6),(4,21),(5,81)) v(num,mins)
            where recipient_user_id=4 or (recipient_user_id=1 and num<5);
            """, ct);
        var journal = new NotificationAdministrationRepository(new Factory(fixture), new NotificationRecipientsStub());
        var actor = new Principal("session", 1, "admin", "platform-owner");
        var query = new NotificationWorkspaceQuery(7, null, null, null, null, null);
        Task<JsonObject> Read(NotificationWorkspaceQuery q) => journal.WorkspaceAsync(actor, q, null, true, "en", ct);
        static JsonArray Items(JsonObject page) => page["items"]!.AsArray();
        static string[] Ids(JsonObject page) => Items(page).Select(r => r!["id"]!.ToString()).ToArray();
        static void Counts(JsonObject page, int errors, int accepted)
        {
            var counts = page["counts"]!;
            Assert.Equal(7, counts["total"]!.GetValue<int>());
            Assert.Equal(errors, counts["errors"]!.GetValue<int>());
            Assert.Equal(2, counts["waiting"]!.GetValue<int>());
            Assert.Equal(accepted, counts["accepted"]!.GetValue<int>());
        }
        var all = await Read(query);
        Counts(all, 4, 1);
        var ids = Ids(all);
        var errors = query with { Status = "errors" };
        var waiting = query with { Status = "waiting" };
        Assert.Equal(new[] { ids[0], ids[3], ids[4], ids[5] }, Ids(await Read(errors)));
        Assert.Equal(new[] { ids[1], ids[2] }, Ids(await Read(waiting)));
        Assert.Equal(new[] { ids[6] }, Ids(await Read(query with { Status = "accepted" })));
        Assert.Null(Items(all)[1]!["last_attempt_at"]);
        var group = errors with { GroupId = Guid.Parse(ids[0]) };
        var collapsed = errors with { Collapse = true };
        foreach (var page in new[] { all, await Read(collapsed), await Read(group) })
            Assert.Equal(DateTimeOffset.Parse("2026-12-22T10:21:00Z"), DateTimeOffset.Parse(Items(page)[0]!["last_attempt_at"]!.ToString()));
        Assert.Equal(DateTimeOffset.Parse("2026-12-22T11:21:00Z"), DateTimeOffset.Parse(Items(await Read(group))[1]!["last_attempt_at"]!.ToString()));
        await PostCollectionPostgres.Sql(db, """
            update notification_outbox set state='accepted',result_code='accepted' where recipient_user_id=1;
            insert into notification_attempts(job_id,attempt,state,result_code) select id,5,state,result_code from notification_outbox where recipient_user_id=1;
            """, ct);
        var refresh = await Read(collapsed);
        Counts(refresh, 3, 2);
        Assert.Equal(ids[3], Assert.Single(Ids(refresh)));
        Assert.Equal(3, Items(refresh)[0]!["occurrence_count"]!.GetValue<int>());
        Assert.Empty(Items(await Read(group)));
        foreach (string? code in new[] { "smtp_unavailable", "transport_unavailable", "access_unavailable", null, "recipient_denied" })
        {
            await using var change = new NpgsqlCommand("update notification_outbox set state='retry',result_code=@code where recipient_user_id=2", db);
            change.Parameters.AddWithValue("code", NpgsqlTypes.NpgsqlDbType.Text, (object?)code ?? DBNull.Value);
            await change.ExecuteNonQueryAsync(ct);
            bool error = code is not (null or "recipient_denied");
            Assert.Equal(error, Ids(await Read(errors)).Contains(ids[1]));
            Assert.Equal(!error, Ids(await Read(waiting)).Contains(ids[1]));
        }
        await PostCollectionPostgres.Sql(db, """
            update notification_outbox set state='sending',lease_token=gen_random_uuid(),lease_until=now()+interval '1 minute'
              where recipient_user_id=4;
            """, ct);
        Assert.Contains(ids[3], Ids(await Read(waiting)));
        await using var unknown = new NpgsqlCommand($"""
            select {NotificationWorkspaceQuery.States["waiting"]} and not {NotificationWorkspaceQuery.States["errors"]}
            from (values('smtp','retry','future_code')) v(channel,state,result_code)
            """, db);
        Assert.Equal(true, await unknown.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task Collapsed_cursor_survives_a_boundary_leaving_the_filter()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                values(gen_random_uuid(),1,1,'smtp',true);
            insert into notification_outbox(id,subscription_id,subscription_revision,object_kind,object_id,recipient_user_id,
                channel,state,result_code,created_at)
            select gen_random_uuid(),id,1,'test_problem',md5(i::text)::uuid,dest,case when i=105 then 'telegram' else 'smtp' end,
              'failed','transport_unavailable',now()-i*interval '1 minute'-case when i=104 then interval '8 days' else interval '0' end
            from notification_subscriptions cross join generate_series(1,105) i cross join generate_series(1,2) dest;
            """, ct);
        var journal = new NotificationAdministrationRepository(new Factory(fixture), new NotificationRecipientsStub());
        Task<JsonObject> Read(NotificationWorkspaceQuery q) => journal.WorkspaceAsync(
            new Principal("session", 1, "admin", "platform-owner"), q, null, false, "en", ct);
        var query = new NotificationWorkspaceQuery(7, "smtp", "errors", null, null, null) { Collapse = true };
        var first = await Read(query);
        Assert.Equal(206, first["counts"]!["errors"]!.GetValue<int>());
        var next = NotificationWorkspaceQuery.Parse(new Microsoft.AspNetCore.Http.QueryCollection(new Dictionary<string, Microsoft.Extensions.Primitives.StringValues>()
        {
            ["channel"] = "smtp", ["status"] = "errors", ["collapse"] = "1", ["cursor"] = first["next_cursor"]!.ToString()
        }));
        var tail = await Read(next);
        Assert.Equal(206, first["items"]!.AsArray().Concat(tail["items"]!.AsArray()).Sum(r => r!["occurrence_count"]!.GetValue<int>()));
        await using var change = new NpgsqlCommand("update notification_outbox set state='accepted',result_code='accepted' where object_id=md5('100')::uuid", db);
        Assert.Equal(2, await change.ExecuteNonQueryAsync(ct));
        Assert.True(JsonNode.DeepEquals(tail["items"], (await Read(next))["items"]));
        Assert.Empty((await Read(query with { Finding = 42 }))["items"]!.AsArray());
    }

    private sealed class Factory(SqlPostgresFixture fixture) : IPostgresConnectionFactory
    {
        public Task<NpgsqlConnection> OpenAsync(CancellationToken ct) => fixture.Pg.OpenAsync(ct, "adlog_user");
    }

    private sealed class UnusedTransport : IHttpClientFactory, ISmtpSessionFactory
    {
        internal int Attempts { get; private set; }
        public HttpClient CreateClient(string name) => throw UnexpectedSend();
        public ISmtpSession Create(Action progress) => throw UnexpectedSend();
        private InvalidOperationException UnexpectedSend()
        {
            Attempts++;
            return new InvalidOperationException("Unexpected transport call for an expired lease");
        }
    }
}
