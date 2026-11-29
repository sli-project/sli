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
