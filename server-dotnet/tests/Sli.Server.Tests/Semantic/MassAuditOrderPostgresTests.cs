using System.Globalization;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

[Collection("Semantic producer environment")]
public sealed class MassAuditOrderPostgresTests(ITestOutputHelper output)
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_later_alarm_overtakes_a_mass_audit_change(bool fresh)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var lab = await Lab.Start(ct);
        var at = DateTimeOffset.UtcNow.AddMinutes(fresh ? -2 : -10);

        Assert.Equal(60, await lab.EnqueueMassAudit(60, at));
        Assert.Equal(1, await lab.EnqueuePrivilegedGroupAddition(1, at.AddSeconds(10)));
        Assert.Equal(60L, await lab.Scalar("select count(*) from semantic_risk_evaluation_jobs where policy_id like 'default:qw.dc-sacl-changed:%'"));
        Assert.Equal(1L, await lab.Scalar("select count(*) from semantic_risk_evaluation_jobs where policy_id like 'default:qw.privileged-group-addition:%'"));

        // Make all 60 mass jobs strictly earlier than the privileged-group-addition job.
        await lab.Sql(fresh
            ? """
                update semantic_risk_evaluation_jobs
                set created_at = case when policy_id like 'default:qw.dc-sacl-changed:%' then now() - interval '2 minutes' else now() - interval '1 minute' end,
                    available_at = case when policy_id like 'default:qw.dc-sacl-changed:%' then now() - interval '2 minutes' else now() - interval '1 minute' end
                """
            : """
                update semantic_risk_evaluation_jobs
                set created_at = case when policy_id like 'default:qw.dc-sacl-changed:%' then now() - interval '10 minutes' else now() - interval '6 minutes' end,
                    available_at = case when policy_id like 'default:qw.dc-sacl-changed:%' then now() - interval '10 minutes' else now() - interval '6 minutes' end
                """);

        var result = await lab.ProcessRisk(freshDetectionsOnly: fresh, backlogOnly: !fresh);
        Assert.Equal(0L, result.Number("failed"));
        Assert.Equal(16L, result.Number("completed"));
        Assert.Equal(1L, await lab.Scalar("select count(*) from findings where rule_code='semantic.qw.privileged-group-addition'"));
        Assert.Equal(1L, await lab.Scalar("""
            select count(*) from semantic_risk_evaluation_jobs
            where policy_id like 'default:qw.privileged-group-addition:%' and evaluation_status='completed'
            """));
    }

    [Fact]
    public async Task Mass_jobs_are_all_worked_off()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var lab = await Lab.Start(ct);
        var at = DateTimeOffset.UtcNow.AddMinutes(-2);

        Assert.Equal(40, await lab.EnqueueMassAudit(40, at));

        int passes = 0;
        long totalCompleted = 0;
        while (passes < 10)
        {
            var result = await lab.ProcessRisk(freshDetectionsOnly: true);
            Assert.Equal(0L, result.Number("failed"));
            if (result.Number("claimed") == 0) break;
            totalCompleted += result.Number("completed");
            passes++;
        }

        Assert.Equal(3, passes);
        Assert.Equal(40L, totalCompleted);
        Assert.Equal(40L, await lab.Scalar("""
            select count(*) from semantic_risk_evaluation_jobs
            where policy_id like 'default:qw.dc-sacl-changed:%' and evaluation_status='completed'
            """));
        Assert.Equal(0L, await lab.Scalar("""
            select count(*) from semantic_risk_evaluation_jobs
            where evaluation_status<>'completed'
            """));
    }

    [Fact]
    public async Task Mass_jobs_move_under_a_steady_stream()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var lab = await Lab.Start(ct);
        var at = DateTimeOffset.UtcNow.AddMinutes(-2);

        Assert.Equal(20, await lab.EnqueuePrivilegedGroupAddition(20, at));
        Assert.Equal(5, await lab.EnqueueMassAudit(5, at));

        var result = await lab.ProcessRisk(freshDetectionsOnly: true);
        Assert.Equal(0L, result.Number("failed"));
        Assert.InRange(result.Number("completed"), 1L, 16L);
        Assert.Equal(16L, result.Number("completed"));
        Assert.Equal(1L, await lab.Scalar("""
            select count(*) from semantic_risk_evaluation_jobs
            where policy_id like 'default:qw.dc-sacl-changed:%' and evaluation_status='completed'
            """));
        Assert.Equal(15L, await lab.Scalar("""
            select count(*) from semantic_risk_evaluation_jobs
            where policy_id not like 'default:qw.dc-sacl-changed:%' and evaluation_status='completed'
            """));

        // When maxJobs is 1, the other job wins and total never exceeds maxJobs.
        var single = await lab.ProcessRisk(freshDetectionsOnly: true, limit: 1);
        Assert.Equal(0L, single.Number("failed"));
        Assert.Equal(1L, single.Number("completed"));
        Assert.Equal(1L, await lab.Scalar("""
            select count(*) from semantic_risk_evaluation_jobs
            where policy_id like 'default:qw.dc-sacl-changed:%' and evaluation_status='completed'
            """));
        Assert.Equal(16L, await lab.Scalar("""
            select count(*) from semantic_risk_evaluation_jobs
            where policy_id not like 'default:qw.dc-sacl-changed:%' and evaluation_status='completed'
            """));
    }

    [Fact]
    public async Task First_read_skips_3000_mass_jobs_under_200_ms()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var lab = await Lab.Start(ct);
        var at = DateTimeOffset.UtcNow.AddMinutes(-2);

        Assert.Equal(1, await lab.EnqueueMassAudit(1, at));
        Assert.Equal(1, await lab.EnqueuePrivilegedGroupAddition(1, at.AddSeconds(10)));

        await lab.Sql("""
            with seed_signal as (
                select s.signal_id, s.evaluation_mode, s.document_json,
                       j.policy_id, j.policy_version, j.source_kind
                from semantic_risk_evaluation_jobs j
                join semantic_qw_signals s on s.signal_id = j.qw_signal_id
                where j.policy_id like 'default:qw.dc-sacl-changed:%'
                limit 1
            ), inserted_signals as (
                insert into semantic_qw_signals(signal_id, evaluation_mode, document_json)
                select encode(sha256(('mass-audit-plan:' || g)::bytea), 'hex'), s.evaluation_mode, s.document_json
                from seed_signal s
                cross join generate_series(1, 2999) g
                returning signal_id
            )
            insert into semantic_risk_evaluation_jobs(
                job_id, policy_id, policy_version, source_kind, source_reference,
                evaluation_mode, idempotency_key, qw_signal_id, created_at, available_at)
            select gen_random_uuid(), s.policy_id, s.policy_version, s.source_kind, ins.signal_id,
                   s.evaluation_mode, sha256(('mass-audit-plan-job:' || ins.signal_id)::bytea), ins.signal_id,
                   now() - interval '2 minutes' - (row_number() over ()) * interval '1 millisecond',
                   now() - interval '2 minutes' - (row_number() over ()) * interval '1 millisecond'
            from seed_signal s
            cross join inserted_signals ins;

            update semantic_risk_evaluation_jobs
            set created_at = case when policy_id like 'default:qw.dc-sacl-changed:%' then least(created_at, now() - interval '2 minutes') else now() - interval '1 minute' end,
                available_at = case when policy_id like 'default:qw.dc-sacl-changed:%' then least(available_at, now() - interval '2 minutes') else now() - interval '1 minute' end;

            analyze semantic_qw_signals;
            analyze semantic_risk_evaluation_jobs;
            """);

        Assert.Equal(3000L, await lab.Scalar("select count(*) from semantic_risk_evaluation_jobs where policy_id like 'default:qw.dc-sacl-changed:%'"));
        Assert.Equal(1L, await lab.Scalar("select count(*) from semantic_risk_evaluation_jobs where policy_id not like 'default:qw.dc-sacl-changed:%'"));

        var notices = await lab.EnableAutoExplain();
        var result = await lab.ProcessRisk(freshDetectionsOnly: true, limit: 1);
        Assert.Equal(0L, result.Number("failed"));
        Assert.Equal(1L, result.Number("completed"));
        Assert.Equal(1L, await lab.Scalar("select count(*) from findings where rule_code='semantic.qw.privileged-group-addition'"));

        var (firstReadMs, nodeType) = ParseFirstReadPlan(notices);
        output.WriteLine($"First read over 3000 mass jobs + 1 other job: {firstReadMs:F2} ms (plan root: {nodeType})");
        Assert.True(firstReadMs < 200.0, $"Expected first read under 200 ms, got {firstReadMs:F2} ms");
    }

    private static (double DurationMs, string NodeType) ParseFirstReadPlan(IReadOnlyList<string> notices)
    {
        foreach (string notice in notices)
        {
            int jsonStart = notice.IndexOf('{');
            if (jsonStart < 0) continue;
            var root = JsonNode.Parse(notice[jsonStart..])?.AsObject();
            string queryText = root?["Query Text"]?.GetValue<string>() ?? "";
            if (!queryText.Contains("job.policy_id not like 'default:qw.dc-sacl-changed:%'", StringComparison.Ordinal))
                continue;
            const string prefix = "duration: ";
            int start = notice.IndexOf(prefix, StringComparison.Ordinal);
            Assert.True(start >= 0, $"Unexpected auto_explain notice: {notice}");
            start += prefix.Length;
            int end = notice.IndexOf(" ms", start, StringComparison.Ordinal);
            Assert.True(end > start, $"Unexpected auto_explain duration: {notice}");
            double durationMs = double.Parse(notice[start..end], CultureInfo.InvariantCulture);
            string nodeType = root?["Plan"]?["Node Type"]?.GetValue<string>() ?? "unknown";
            return (durationMs, nodeType);
        }
        throw new InvalidOperationException("First-read shortlist query plan was not captured by auto_explain.");
    }

    private sealed class Lab : IAsyncDisposable
    {
        private readonly SqlPostgresFixture fixture = new();
        private NpgsqlConnection owner = null!, worker = null!;
        private PasswordProducerRuntime runtime = null!;
        private CancellationToken ct;
        private int sequence, nextRecordId = 1;

        internal static async Task<Lab> Start(CancellationToken ct)
        {
            var lab = new Lab { ct = ct };
            await lab.fixture.StartAsync(ct);
            lab.owner = await lab.fixture.Pg.OpenAsync(ct);
            await lab.Sql("""
                insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                values(gen_random_uuid(),1,1,'telegram',true)
                """);
            var agent = ShortEventAdmissionPostgresTests.Agent;
            await ShortEventAdmissionPostgresTests.RegisterDcAsync(lab.owner, agent, agent, 900001, 1,
                "dc.example.test", "Security", ct, "System", completePolicy: true);
            lab.runtime = PasswordProducerRuntime.Create(
                key => key == "ADLOG_SEMANTIC_WORKER_DSN" ? lab.fixture.Dsn("sli_semantic_login") : null,
                _ => throw new InvalidOperationException());
            lab.worker = await lab.runtime.OpenAsync(ct);
            return lab;
        }

        internal Task Sql(string sql) => PostCollectionPostgres.Sql(owner, sql, ct);

        internal async Task<object?> Scalar(string sql)
        {
            await using var command = new NpgsqlCommand(sql, owner);
            return await command.ExecuteScalarAsync(ct);
        }

        internal async Task<int> EnqueueMassAudit(int count, DateTimeOffset at)
        {
            var agent = ShortEventAdmissionPostgresTests.Agent;
            var perEvent = Enumerable.Range(0, count).Select(i => (IReadOnlyDictionary<string, string>)new Dictionary<string, string>
            {
                ["ObjectName"] = $@"C:\Data\f{nextRecordId + i}",
                ["ProcessName"] = @"C:\Windows\a.exe",
                ["SubjectUserName"] = "synthetic-user",
                ["SubjectUserSid"] = "S-1-5-21-100000001-200000002-300000003-1001",
                ["OldSd"] = "S:AI",
                ["NewSd"] = "S:AI(AU;SA;FA;;;WD)"
            }).ToArray();
            var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                eventKinds: Enumerable.Repeat(4907, count).ToArray(),
                registered: (agent, agent, 900001, 1),
                occurredAt: at,
                packetId: Guid.NewGuid(),
                sequence: ++sequence,
                firstRecordId: nextRecordId,
                perEventFields: perEvent);
            nextRecordId += count;
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);

            int jobs = 0;
            await using var tx = await worker.BeginTransactionAsync(ct);
            var sql = new DetectionSql(worker, tx);
            foreach (var row in await sql.Rows("select source from public.t109_detection_sources()", ct))
                jobs += await DetectionProducer.RunPrecursors(sql, row["source"]!.AsObject(), DateTimeOffset.UtcNow, ct);
            await tx.CommitAsync(ct);
            return jobs;
        }

        internal async Task<int> EnqueuePrivilegedGroupAddition(int count, DateTimeOffset at)
        {
            var agent = ShortEventAdmissionPostgresTests.Agent;
            var perEvent = Enumerable.Range(0, count).Select(i => (IReadOnlyDictionary<string, string>)new Dictionary<string, string>
            {
                ["TargetSid"] = "S-1-5-21-100000001-200000002-300000003-512",
                ["TargetUserName"] = "Domain Admins",
                ["TargetDomainName"] = "EXAMPLE",
                ["MemberSid"] = $"S-1-5-21-100000001-200000002-300000003-{1001 + nextRecordId + i}",
                ["MemberName"] = $"CN=user{nextRecordId + i},DC=example,DC=test",
                ["SubjectUserName"] = "operator",
                ["SubjectUserSid"] = "S-1-5-21-100000001-200000002-300000003-1000",
                ["SubjectDomainName"] = "EXAMPLE",
                ["SubjectLogonId"] = "0x153"
            }).ToArray();
            var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                eventKinds: Enumerable.Repeat(4728, count).ToArray(),
                registered: (agent, agent, 900001, 1),
                occurredAt: at,
                packetId: Guid.NewGuid(),
                sequence: ++sequence,
                firstRecordId: nextRecordId,
                includeDefaultFields: false,
                perEventFields: perEvent);
            nextRecordId += count;
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);

            int jobs = 0;
            await using var tx = await worker.BeginTransactionAsync(ct);
            var sql = new DetectionSql(worker, tx);
            foreach (var row in await sql.Rows("select source from public.default_detection_sources()", ct))
                if (row["source"]!["scope"].Text("plugin_id") == "sli.windows.ad-dc")
                    jobs += await DetectionProducer.RunIdentity(sql, row["source"]!.AsObject(), DateTimeOffset.UtcNow, ct);
            await tx.CommitAsync(ct);
            return jobs;
        }

        internal async Task<List<string>> EnableAutoExplain()
        {
            await Sql("""
                alter role sli_semantic_login set session_preload_libraries='auto_explain';
                alter role sli_semantic_login set auto_explain.log_min_duration=0;
                alter role sli_semantic_login set auto_explain.log_analyze=on;
                alter role sli_semantic_login set auto_explain.log_format='json';
                alter role sli_semantic_login set auto_explain.log_level=notice
                """);
            await worker.DisposeAsync();
            worker = await runtime.OpenAsync(ct);
            var notices = new List<string>();
            worker.Notice += (_, e) => notices.Add(e.Notice.MessageText);
            return notices;
        }

        internal Task<JsonObject> ProcessRisk(bool freshDetectionsOnly = false, bool backlogOnly = false, int limit = 32)
        {
            var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(_ => null),
                SemanticRuntimeSettings.FindingsMode, limit);
            return production.ProcessRisk(worker, ct, backlogOnly: backlogOnly, freshDetectionsOnly: freshDetectionsOnly);
        }

        public async ValueTask DisposeAsync()
        {
            await worker.DisposeAsync();
            await runtime.DisposeAsync();
            await owner.DisposeAsync();
            await fixture.DisposeAsync();
        }
    }
}
