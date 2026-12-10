using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

public sealed class AgentStopEpisodePostgresTests
{
    [Theory]
    [InlineData(1, true, false)]
    [InlineData(720, false, false)]
    [InlineData(720, true, false)]
    [InlineData(720, true, true)]
    public async Task New_agent_stop_episode_publishes_once(int gapHours, bool closed, bool quarantined)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var latest = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds()).AddMinutes(-2);
        var first = latest.AddHours(-gapHours);
        var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [7036, 7036, 7036],
            eventChannel: "System", nativeTimestamps: [SemanticJson.Stamp(first), SemanticJson.Stamp(latest), SemanticJson.Stamp(latest.AddSeconds(1))],
            nativeFields: new Dictionary<string, string> { ["param1"] = "SLIAgentNet", ["param2"] = "stopped" });
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
        await using var runtime = PasswordProducerRuntime.Create(
            name => name == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(_ => null), SemanticRuntimeSettings.FindingsMode, 16);
        var signals = new List<JsonObject>();
        await using (var tx = await worker.BeginTransactionAsync(ct))
        {
            var sql = new DetectionSql(worker, tx);
            var sources = await sql.Rows("select source from public.t109_detection_sources()", ct);
            var scope = PasswordScope.Read(Assert.Single(sources)["source"]!["scope"]);
            var native = await sql.Rows("select * from public.read_t109_native(@scope::jsonb)", ct, ("scope", scope.Document));
            foreach (var row in DetectionNative.ParseEvents(scope, native).OrderBy(row => row.At))
                signals.Add(Assert.Single(AttackPrecursors.DetectEvents([row], latest.AddSeconds(1))));
            Assert.Equal(3, signals.Count);
            Assert.True(await DetectionProducer.Admit(sql, AttackPrecursors.PolicyDefinition(signals[0]), ct));
            Assert.Equal(1, await DetectionProducer.Enqueue(sql, signals[0], ct));
            await tx.CommitAsync(ct);
        }
        Assert.Equal(1, (await production.ProcessRisk(worker, ct, backlogOnly: true)).Number("published"));
        if (closed)
        {
            await using var close = new NpgsqlCommand("""
                update findings set status='closed',closed_at=$1 where rule_code='semantic.qw.agent-tamper'
                """, owner);
            close.Parameters.AddWithValue(first.AddMinutes(15));
            Assert.Equal(1, await close.ExecuteNonQueryAsync(ct));
        }

        await using (var tx = await worker.BeginTransactionAsync(ct))
        {
            var sql = new DetectionSql(worker, tx);
            foreach (var signal in signals.Skip(1))
                Assert.Equal(1, await DetectionProducer.Enqueue(sql, signal, ct));
            await tx.CommitAsync(ct);
        }
        if (quarantined)
        {
            await PostCollectionPostgres.Sql(owner, """
                update semantic_risk_evaluation_jobs
                set evaluation_status='quarantined',attempt_count=max_attempts,
                    last_error_code='semantic_processing_failed',
                    last_error_detail='{"code":"semantic_processing_failed","step":"risk","sql_state":"23514"}'
                where evaluation_status='queued'
                """, ct);
        }

        var result = await production.ProcessRisk(worker, ct, backlogOnly: true);
        Assert.Equal(0, result.Number("failed"));
        Assert.Equal(2, result.Number("completed"));
        Assert.Equal(1, result.Number("published"));
        Assert.Equal(0, (await production.ProcessRisk(worker, ct, backlogOnly: true)).Number("claimed"));

        await using var read = new NpgsqlCommand("""
            select f.status,s.first_seen_utc,s.last_seen_utc,f.evidence_count
            from semantic_security_scenarios s join semantic_finding_publications p using(scenario_id)
            join findings f on f.id=p.finding_id where f.rule_code='semantic.qw.agent-tamper'
            order by s.first_seen_utc
            """, owner);
        await using var records = await read.ExecuteReaderAsync(ct);
        Assert.True(await records.ReadAsync(ct));
        Assert.Equal(closed ? "closed" : "new", records.GetString(0));
        Assert.Equal(first, records.GetFieldValue<DateTimeOffset>(1));
        Assert.Equal(first, records.GetFieldValue<DateTimeOffset>(2));
        Assert.True(await records.ReadAsync(ct));
        Assert.Equal("new", records.GetString(0));
        Assert.Equal(latest, records.GetFieldValue<DateTimeOffset>(1));
        Assert.Equal(latest.AddSeconds(1), records.GetFieldValue<DateTimeOffset>(2));
        Assert.Equal(2, Convert.ToInt32(records.GetValue(3)));
        Assert.False(await records.ReadAsync(ct));
    }
}
