using System.Globalization;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Notifications;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Problems;
using Sli.Server.Tests.Semantic;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Notifications;

public sealed class ProblemRepeatNotificationPostgresTests
{
    internal static async Task AssertLocalAdminRepeat(NpgsqlConnection owner, CancellationToken ct)
    {
        await using var query = new NpgsqlCommand("""
            select j.delivery_reason from notification_outbox j
            join semantic_finding_publications p on p.scenario_id=j.object_id
            join findings f on f.id=p.finding_id
            where f.rule_code='semantic.qw.workstation-local-admin'
            order by j.evidence_at
            """, owner);
        var reasons = new List<string>();
        await using var rows = await query.ExecuteReaderAsync(ct);
        while (await rows.ReadAsync(ct)) reasons.Add(rows.GetString(0));
        // A new native event is retained but does not restart delivery during the 24-hour quiet period.
        Assert.Equal(["live"], reasons);
    }

    [Fact]
    public async Task Database_at_573_accepts_repeat_notification_migration_and_rollback()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 573);
        string migration = MigrationDirectory.Read(575).Single(row => row.Version == 575).Path;
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var version = new NpgsqlCommand("select max(version) from public.schema_migrations", owner);
        Assert.Equal(575, await version.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        Assert.Equal(573, await version.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(575, await version.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task More_failed_passwords_update_the_same_brute_force_problem_without_a_repeat_alert()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var agent = ShortEventAdmissionPostgresTests.Agent;
        var at = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds()).AddMinutes(-2);
        await Import(20, 1, 1, at);
        await PostCollectionPostgres.Sql(owner, """
            update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc';
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
            values(gen_random_uuid(),1,1,'telegram',true);
            """, ct);
        await using var runtime = PasswordThresholdPostgresTests.Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var scope = await PasswordThresholdPostgresTests.Scope(worker, ct);
        await PasswordThresholdPostgresTests.Pass(runtime, worker, scope, PasswordAttacks.Brute, at.AddSeconds(25), ct);
        var opened = await ReadBrute();
        Assert.Equal(20, opened.Attempts);

        await Import(5, 2, 21, at.AddSeconds(30));
        await PasswordThresholdPostgresTests.Pass(runtime, worker, scope, PasswordAttacks.Brute, at.AddSeconds(40), ct);
        var updated = await ReadBrute();
        Assert.Equal(opened.Id, updated.Id);
        Assert.Equal(25, updated.Attempts);
        await using var alerts = new NpgsqlCommand("select count(*) from public.notification_outbox", owner);
        Assert.Equal(1L, await alerts.ExecuteScalarAsync(ct));

        async Task<(long Id, int Attempts)> ReadBrute()
        {
            await using var query = new NpgsqlCommand("""
                select id,(password_threshold_facts418->>'attempts')::integer
                from findings where rule_code='semantic.qw.password-brute-force' and status='new'
                """, owner);
            await using var read = await query.ExecuteReaderAsync(ct);
            Assert.True(await read.ReadAsync(ct));
            var finding = (read.GetInt64(0), read.GetInt32(1));
            Assert.False(await read.ReadAsync(ct));
            return finding;
        }

        async Task Import(int count, int sequence, int firstRecord, DateTimeOffset start)
        {
            var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                eventKinds: Enumerable.Repeat(4625, count).ToArray(),
                nativeTimestamps: Enumerable.Range(0, count).Select(i => SemanticJson.Stamp(start.AddSeconds(i))).ToArray(),
                registered: sequence == 1 ? null : (agent, agent, 900001, 1), packetId: Guid.NewGuid(),
                sequence: sequence, firstRecordId: firstRecord);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
        }
    }

    [Theory]
    [InlineData(4719, false, false)]
    [InlineData(4719, true, false)]
    [InlineData(4719, false, true)]
    [InlineData(7036, false, false)]
    public async Task New_evidence_updates_the_open_problem_without_another_delivery(
        int eventKind, bool threshold, bool historical)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, """
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
            select gen_random_uuid(),1,1,channel,true from (values('smtp'),('telegram')) channels(channel);
            """, ct);

        bool audit = eventKind == 4719;
        string channel = audit ? "Security" : "System";
        string rule = audit ? "semantic.qw.audit-disabled" : "semantic.qw.agent-tamper";
        var fields = audit
            ? new Dictionary<string, string> {
                ["SubjectUserName"] = "audit-operator", ["SubjectDomainName"] = "example.test",
                ["CategoryId"] = "%%8273", ["SubcategoryId"] = "%%12544",
                ["SubcategoryGuid"] = "{0cce9215-69ae-11d9-bed3-505054503030}", ["AuditPolicyChanges"] = "%%8448"
            }
            : new Dictionary<string, string> { ["param1"] = "SLIAgentNet", ["param2"] = "stopped" };
        var now = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        var repeatAt = historical ? now.AddHours(-25) : now.AddMinutes(-1);
        var firstAt = repeatAt.AddMinutes(-1);
        var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [eventKind, eventKind],
            nativeTimestamps: [SemanticJson.Stamp(firstAt), SemanticJson.Stamp(repeatAt)], eventChannel: channel,
            nativeFields: fields);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
        await using var runtime = PasswordProducerRuntime.Create(
            name => name == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(_ => null),
            SemanticRuntimeSettings.FindingsMode, 16);
        JsonObject[] signals;
        await using (var tx = await worker.BeginTransactionAsync(ct))
        {
            var sql = new DetectionSql(worker, tx);
            var sources = await sql.Rows("select source from public.t109_detection_sources()", ct);
            var scope = PasswordScope.Read(Assert.Single(sources)["source"]!["scope"]);
            var native = await sql.Rows("select * from public.read_t109_native(@scope::jsonb)", ct, ("scope", scope.Document));
            signals = DetectionNative.ParseEvents(scope, native).OrderBy(row => row.At)
                .Select(row => Assert.Single(AttackPrecursors.DetectEvents([row], now))).ToArray();
            Assert.Equal(2, signals.Length);
            Assert.True(await DetectionProducer.Admit(sql, AttackPrecursors.PolicyDefinition(signals[0]), ct));
            Assert.Equal(1, await DetectionProducer.Enqueue(sql, signals[0], ct));
            await tx.CommitAsync(ct);
        }
        Assert.Equal(1, (await production.ProcessRisk(worker, ct)).Number("published"));
        if (threshold)
            await PostCollectionPostgres.Sql(owner, "update notification_channels set minimum_severity='critical' where kind='smtp'", ct);

        for (int attempt = 0; attempt < 2; attempt++)
        {
            await using (var tx = await worker.BeginTransactionAsync(ct))
            {
                await DetectionProducer.Enqueue(new DetectionSql(worker, tx), signals[1], ct);
                await tx.CommitAsync(ct);
            }
            var result = await production.ProcessRisk(worker, ct);
            if (result.Number("failed") > 0) await fixture.AssertNoSqlErrorsAsync(ct);
            Assert.Equal(0, result.Number("failed"));
            Assert.Equal(attempt == 0 ? 1 : 0, result.Number("completed"));
            Assert.Equal(0, result.Number("published"));
        }
        if (audit && !historical && !threshold)
        {
            await using var retry = new NpgsqlCommand("""
                select public.enqueue_problem_repeat575(r.scenario_id,r.job_id,$2,$3)
                from public.semantic_risk_evaluation_jobs j
                join public.semantic_risk_evaluation_results r using(job_id)
                where j.qw_signal_id=$1
                """, worker);
            retry.Parameters.AddWithValue(DetectionSignal.Id(signals[1]));
            retry.Parameters.AddWithValue(new[] { rows[1].EventId });
            retry.Parameters.AddWithValue(firstAt);
            Assert.Equal(true, await retry.ExecuteScalarAsync(ct));
        }
        await using (var problems = new NpgsqlCommand("""
            select last_seen_utc::timestamptz from findings where rule_code=$1 and status='new'
            """, owner))
        {
            problems.Parameters.AddWithValue(rule);
            Assert.Equal(repeatAt.UtcDateTime, await problems.ExecuteScalarAsync(ct));
        }

        await using var deliveries = new NpgsqlCommand("""
            select j.channel,j.state,j.delivery_reason,j.result_code,j.change_key
            from notification_outbox j join semantic_finding_publications p on p.scenario_id=j.object_id
            join findings f on f.id=p.finding_id
            where f.rule_code=$1 and j.evidence_at=$2 order by j.channel
            """, owner);
        deliveries.Parameters.AddWithValue(rule);
        deliveries.Parameters.AddWithValue(repeatAt);
        await using var read = await deliveries.ExecuteReaderAsync(ct);
        Assert.False(await read.ReadAsync(ct));
    }

    [Fact]
    public async Task Task_update_episodes_share_an_alert_only_for_the_same_task()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, """
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
            values(gen_random_uuid(),1,1,'telegram',true)
            """, ct);
        var dc = (Guid.NewGuid(), Guid.NewGuid(), 900001L, 1L);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, dc.Item1, dc.Item2, dc.Item3, dc.Item4,
            "dc.example.test", "Security", ct, "System", completePolicy: true);
        var at = DateTimeOffset.UtcNow.AddMinutes(-2);
        for (int i = 1; i <= 3; i++)
        {
            var fields = new Dictionary<string, string> { ["SubjectUserName"] = "operator",
                ["TaskName"] = i < 3 ? @"\Operations\Nightly" : @"\Operations\Weekly" };
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture,
                await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [4702], registered: dc,
                    nativeFields: fields, occurredAt: at.AddSeconds(i), sequence: i, firstRecordId: i, packetId: Guid.NewGuid()), ct);
        }
        await using var runtime = PasswordProducerRuntime.Create(
            key => key == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        await using (var tx = await worker.BeginTransactionAsync(ct))
        {
            var sql = new DetectionSql(worker, tx);
            var source = Assert.Single(await sql.Rows("select source from public.t109_detection_sources()", ct))["source"]!.AsObject();
            Assert.Equal(3, await DetectionProducer.RunPrecursors(sql, source, DateTimeOffset.UtcNow, ct));
            await tx.CommitAsync(ct);
        }
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(_ => null), SemanticRuntimeSettings.FindingsMode, 16);
        var result = await production.ProcessRisk(worker, ct, freshDetectionsOnly: true);
        if (result.Number("failed") > 0) await fixture.AssertNoSqlErrorsAsync(ct);
        Assert.Equal(3, result.Number("completed"));
        await using var alerts = new NpgsqlCommand("""
            select array_agg(f.target order by f.target) from notification_outbox o
            join semantic_finding_publications p on p.scenario_id=o.object_id
            join findings f on f.id=p.finding_id where f.rule_code='semantic.qw.dc-task-updated'
            """, owner);
        Assert.Equal(new[] { @"\Operations\Nightly", @"\Operations\Weekly" }, Assert.IsType<string[]>(await alerts.ExecuteScalarAsync(ct)));
    }

    [Theory]
    [InlineData("en", "Repeated:")]
    [InlineData("ru", "Повторно:")]
    public void Repeat_message_starts_with_the_marker_and_includes_the_occurrence_time(string language, string marker)
    {
        var at = new DateTimeOffset(2026, 12, 10, 10, 20, 0, TimeSpan.Zero);
        var job = new NotificationJob(Guid.Empty, Guid.Empty, 1, "semantic_finding", Guid.Empty, 1, 0,
            Guid.Empty, at.AddMinutes(2).UtcDateTime, "high", "repeat", 0);
        var finding = new JsonObject
        {
            ["id"] = 1, ["rule_code"] = "semantic.qw.audit-disabled",
            ["notification_evidence_at"] = at.ToString("O", CultureInfo.InvariantCulture)
        };
        string text = NotificationMessage.Format(job, "https://sli.example.test", finding,
            ProblemLifecycleTests.Access("security.queue"), language, TimeZoneInfo.Utc);
        Assert.StartsWith(marker, text);
        Assert.Contains("10.12 10:20", text.Split('\n')[0]);
        Assert.Contains("/report/security.problems?id=1", text);
    }
}
