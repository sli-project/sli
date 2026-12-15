using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Agents.Control;
using Sli.Server.Problems;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

public sealed class AdwsPostgresTests
{
    [Fact]
    public void Opt_in_requires_explicit_consent_and_can_be_revoked_independently()
    {
        var config = JsonNode.Parse("""{"source_name":"dc.example.test","connect_address":"localhost"}""")!.AsObject();
        var groups = JsonSerializer.SerializeToElement(new[] { DcAuditPlan.Adws });
        var control = JsonNode.Parse("""{"manage_windows_audit":true,"dc_audit_groups":["logons"]}""")!.AsObject();
        AgentDcAuditPlanService.PlanChange Plan(object? windows) =>
            AgentDcAuditPlanService.Plan(config, control, groups, JsonSerializer.SerializeToElement(windows));
        Assert.Throws<AgentControlException>(() => Plan(null));
        Assert.Throws<AgentControlException>(() => Plan(new { }));
        var change = Plan(new { audit_adws_connections = true, adws_burst_threshold = 12 });
        config = change.Config!;
        Assert.Contains(config["allow_event_ids"]!.AsArray(), id => id!.GetValue<int>() == 5156);
        foreach (var (key, value) in change.Policy) control[key] = value?.DeepClone();
        Assert.Equal(12, control["adws_burst_threshold"]!.GetValue<int>());
        var revoke = Plan(new { audit_adws_connections = false });
        Assert.DoesNotContain(revoke.Config!["allow_event_ids"]!.AsArray(), id => id!.GetValue<int>() == 5156);
        Assert.Equal("logons", Assert.Single(revoke.Policy["dc_audit_groups"]!.AsArray())!.ToString());
    }

    [Fact]
    public async Task Upgrade_learns_only_seven_days_then_publishes_once_and_escalates_on_a_rolling_burst()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 619);
        string migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/621_adws_connections.sql");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var dc = (Guid.NewGuid(), Guid.NewGuid(), 900001L, 1L);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, dc.Item1, dc.Item2, dc.Item3, dc.Item4,
            "dc.example.test", "Security", ct, "System", completePolicy: true);
        await PostCollectionPostgres.Sql(owner, """
            update sli_agents set collection_policy=collection_policy ||
                jsonb_build_object('manage_windows_audit',true,'audit_adws_connections',true,
                'dc_audit_groups',jsonb_build_array('adws_connections'),'dc_audit_consent_agent_id',id::text);
            update adws_learning621 set enabled_at=now()-interval '7 days 1 hour';
            """, ct);
        await using var runtime = PasswordProducerRuntime.Create(
            key => key == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(_ => null), SemanticRuntimeSettings.FindingsMode, 32);
        int seq = 0;
        async Task<int> Connect(string ip, int minutes, int count = 1)
        {
            var fields = new Dictionary<string,string> { ["Direction"]="%%14592", ["Protocol"]="6", ["DestPort"]="9389",
                ["Application"]="Microsoft.ActiveDirectory.WebServices.exe", ["SourceAddress"]=ip, ["SourcePort"]="51001" };
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture,
                await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, registered: dc, nativeFields: fields,
                    eventKinds: Enumerable.Repeat(5156,count).ToArray(), occurredAt: DateTimeOffset.UtcNow.AddMinutes(-minutes),
                    packetId: Guid.NewGuid(), sequence: ++seq, firstRecordId: seq*100), ct);
            await using var tx = await worker.BeginTransactionAsync(ct);
            var sql = new DetectionSql(worker, tx);
            var source = Assert.Single(await sql.Rows("select source from public.t109_detection_sources()", ct))["source"]!.AsObject();
            int jobs = await DetectionProducer.RunPrecursors(sql, source, DateTimeOffset.UtcNow, ct);
            await tx.CommitAsync(ct);
            if (jobs > 0)
            {
                var result = await production.ProcessRisk(worker, ct);
                Assert.Equal(0, result.Number("failed"));
                Assert.Equal(jobs, result.Number("completed"));
            }
            return jobs;
        }
        long? firstFinding = null;
        async Task Check(string severity)
        {
            await using var read = new NpgsqlCommand("""
                select severity,target,source,id from findings where rule_code='semantic.qw.dc-adws-client' and source='192.0.2.20'
                and public.is_semantic_finding_published_v1(id) and public.semantic_finding_in_domains_v265(id,array[1::bigint])
                """, owner);
            await using var rows = await read.ExecuteReaderAsync(ct);
            Assert.True(await rows.ReadAsync(ct));
            Assert.Equal(severity, rows.GetString(0));
            Assert.Equal("dc.example.test", rows.GetString(1));
            Assert.Equal("192.0.2.20", rows.GetString(2));
            long id = rows.GetInt64(3);
            firstFinding ??= id;
            Assert.Equal(firstFinding, id);
            Assert.False(await rows.ReadAsync(ct));
            await rows.DisposeAsync();
            if (severity == "medium")
            {
                await using var reader = new NpgsqlConnection(fixture.Dsn("adlog_user"));
                await reader.OpenAsync(ct);
                await using var tx = await reader.BeginTransactionAsync(ct);
                var finding = new JsonObject { ["rule_code"]="semantic.qw.dc-adws-client", ["id"]=id,
                    ["deferred_until"]=null, ["target"]="dc.example.test", ["source"]="192.0.2.20" };
                await ProblemRepository.AttachAdwsFacts(tx, [finding], ct);
                var access = Problems.ProblemLifecycleTests.Access("security.queue");
                var card = ProblemPresentation.Finding(finding, access, "ru", queue: true);
                Assert.Equal("Новый клиент ADWS на контроллере dc.example.test: 192.0.2.20", card["title_text"]!.ToString());
                var limited = Problems.ProblemLifecycleTests.Access("security.queue", fields: ["security"]);
                Assert.DoesNotContain("192.0.2.20", ProblemPresentation.Finding(finding, limited, "en", queue: true).ToJsonString());
                Assert.StartsWith("Адрес: 192.0.2.20 · Подключений: 1 · Впервые: ", card["queue_fact"]!.ToString());
            }
        }
        Assert.Equal(0, await Connect("192.0.2.10", 61, 2));
        Assert.Equal(0, await Connect("192.0.2.10", 45));
        Assert.Equal(1, await Connect("192.0.2.20", 30));
        await Check("medium");
        Assert.Equal(0, await Connect("192.0.2.20", 9, 6));
        Assert.Equal(1, await Connect("192.0.2.20", 2));
        await Check("high");
        Assert.Equal(0, await Connect("192.0.2.20", 1));
        await PostCollectionPostgres.Sql(owner, """
            update sli_agents set collection_policy=collection_policy || '{"adws_burst_threshold":1}'::jsonb;
            """, ct);
        Assert.Equal(1, await Connect("192.0.2.21", 1));
        Assert.Equal(1, await Connect("192.0.2.21", 1));
        await using (var verify = new NpgsqlCommand("select severity from findings where source='192.0.2.21'", owner))
            Assert.Equal("high", await verify.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        await Check("high");
    }
}
