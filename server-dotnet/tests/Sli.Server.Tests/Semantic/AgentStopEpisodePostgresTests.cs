using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Agents;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Updates;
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
    [InlineData(579, 578)]
    [InlineData(581, 580)]
    public async Task Database_at_predecessor_accepts_agent_update_correlation_and_rollback(int updateCorrelationVersion, int predecessor)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: predecessor);
        string migration = MigrationDirectory.Read(updateCorrelationVersion).Single(row => row.Version == updateCorrelationVersion).Path;
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var version = new NpgsqlCommand("select max(version) from public.schema_migrations", owner);
        Assert.Equal(predecessor, await version.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(updateCorrelationVersion, await version.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        Assert.Equal(predecessor, await version.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(updateCorrelationVersion, await version.ExecuteScalarAsync(ct));
        await using var grants = new NpgsqlCommand("""
            select
                has_function_privilege('adlog_semantic_worker',@function,'EXECUTE')
                and not has_table_privilege('adlog_semantic_worker','public.sli_agent_update_offers','SELECT')
                and not has_function_privilege('adlog_user',@function,'EXECUTE')
            """, owner);
        grants.Parameters.AddWithValue("function", $"public.read_t109_agent_update_stops{updateCorrelationVersion}(jsonb,timestamptz[])");
        Assert.Equal(true, await grants.ExecuteScalarAsync(ct));
    }

    [Theory]
    [InlineData("updated", "SLI Agent .NET", 7036, false)]
    [InlineData("unoffered", "SLIAgentNet", 7036, true)]
    [InlineData("missing", "SLIAgentNet", 7036, true)]
    [InlineData("wrong_version", "SLIAgentNet", 7036, true)]
    [InlineData("rejected", "SLIAgentNet", 7036, true)]
    [InlineData("offered_later", "SLIAgentNet", 7036, true)]
    [InlineData("reported_earlier", "SLIAgentNet", 7036, true)]
    [InlineData("different_agent", "SLIAgentNet", 7036, true)]
    [InlineData("updated", "OtherService", 7036, false)]
    [InlineData("updated", "SLIAgent", 7036, true)]
    [InlineData("updated", "SLIAgentNet", 7040, true)]
    [InlineData("updated", "SLIAgentNet", 7036, false, -45)]
    [InlineData("reported_earlier", "SLIAgentNet", 7036, true, -45)]
    [InlineData("updated", "SLIAgentNet", 7036, false, 45)]
    [InlineData("reported_earlier", "SLIAgentNet", 7036, true, 45)]
    [InlineData("wrong_package", "SLIAgentNet", 7036, true, -45)]
    [InlineData("legacy_offer", "SLIAgentNet", 7036, true)]
    [InlineData("legacy_report", "SLIAgentNet", 7036, true)]
    public async Task Offered_update_explains_only_its_own_confirmed_service_stop(
        string outcome, string service, int eventKind, bool opens, int agentClockOffset = 0)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var at = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds()).AddMinutes(-7);
        var agent = ShortEventAdmissionPostgresTests.Agent;
        var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [eventKind],
            eventChannel: "System", nativeTimestamps: [SemanticJson.Stamp(at)],
            nativeFields: new Dictionary<string, string> { ["ServiceName"] = service, ["State"] = "stopped", ["StartType"] = "disabled" });
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
        await PostCollectionPostgres.Sql(owner, """
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                values(gen_random_uuid(),1,1,'telegram',true);
            """, ct);
        await using var runtime = PasswordProducerRuntime.Create(
            name => name == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(_ => null), SemanticRuntimeSettings.FindingsMode, 16);
        var audit = new AgentControlAudit();
        var identity = new AgentIdentity(agent, agent, new string('c', 64), "active");
        if (outcome == "different_agent")
        {
            var other = Guid.NewGuid();
            await using var register = new NpgsqlCommand("""
                insert into sli_agents(id,host_id,key_fingerprint,registration_host_name)
                values($1,$1,repeat('d',64),'other.example.test')
                """, owner);
            register.Parameters.AddWithValue(other);
            await register.ExecuteNonQueryAsync(ct);
            identity = new AgentIdentity(other, other, new string('d', 64), "active");
        }
        await using var sourceDb = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await sourceDb.OpenAsync(ct);
        string hash = new('d', 64);
        var agentOfferAt = outcome switch
        {
            "offered_later" => at.AddSeconds(1),
            "missing" => at.AddMinutes(-6),
            _ => at.AddSeconds(-10)
        };
        var agentReportAt = at.AddSeconds(outcome == "reported_earlier" ? -1 : 10);
        var serverOfferAt = agentOfferAt.AddSeconds(-agentClockOffset);
        var serverReportAt = agentReportAt.AddSeconds(-agentClockOffset);
        var serverStopAt = at.AddSeconds(-agentClockOffset);
        if (outcome != "unoffered")
        {
            await using var package = new NpgsqlCommand("""
                insert into sli_agent_update_packages(sha256,version,manifest,archive)
                    values(@hash,'1.2.3','{"component":"agent","package_id":"sli.agent","format":"msi"}','\x01');
                insert into sli_agent_update_policy(agent_id,package_sha256) values(@agent,@hash);
                """, owner);
            package.Parameters.AddWithValue("hash", hash);
            package.Parameters.AddWithValue("agent", identity.Id);
            await package.ExecuteNonQueryAsync(ct);
            await using (var tx = await sourceDb.BeginTransactionAsync(ct))
            {
                await AgentClientControlService.LockUpdateWavesAsync(sourceDb, tx, ct);
                var client = new AgentClientControlService(audit, TimeProvider.System);
                var checkIn = await client.CheckInAsync(sourceDb, tx, identity, ct, outcome == "legacy_offer" ? null : agentOfferAt);
                Assert.Equal(hash, checkIn["agent_update"]?["sha256"]?.GetValue<string>());
                await tx.CommitAsync(ct);
            }
            await using var offer = new NpgsqlCommand("update sli_agent_update_offers set offered_at=$1", owner);
            offer.Parameters.AddWithValue(serverOfferAt);
            Assert.Equal(1, await offer.ExecuteNonQueryAsync(ct));
        }

        if (eventKind == 7036 && (service is "SLIAgentNet" or "SLI Agent .NET") &&
            outcome is not ("unoffered" or "offered_later" or "different_agent" or "legacy_offer" or "reported_earlier"))
        {
            Assert.Equal(0, await Run(serverStopAt.AddSeconds(1)));
            Assert.Equal(0, (await production.ProcessRisk(worker, ct, backlogOnly: true)).Number("published"));
        }

        if (outcome is not ("unoffered" or "missing"))
        {
            string reportedHash = hash;
            if (outcome == "wrong_package")
            {
                reportedHash = new('e', 64);
                await using var assign = new NpgsqlCommand("""
                    insert into sli_agent_update_packages(sha256,version,manifest,archive)
                        select @other,version,manifest,archive from sli_agent_update_packages where sha256=@hash;
                    update sli_agent_update_policy set package_sha256=@other where agent_id=@agent;
                    """, owner);
                assign.Parameters.AddWithValue("other", reportedHash);
                assign.Parameters.AddWithValue("hash", hash);
                assign.Parameters.AddWithValue("agent", agent);
                await assign.ExecuteNonQueryAsync(ct);
            }
            await using var tx = await sourceDb.BeginTransactionAsync(ct);
            await new AgentUpdateService(audit).ReportAsync(sourceDb, tx, identity, new JsonObject
            {
                ["sha256"] = reportedHash,
                ["status"] = outcome == "rejected" ? "rejected" : "updated",
                ["reason"] = outcome == "rejected" ? "agent_update_start_failed" : null,
                ["version"] = outcome is "wrong_version" or "rejected" ? "1.2.2" : "1.2.3"
            }, ct, outcome == "legacy_report" ? null : agentReportAt);
            await tx.CommitAsync(ct);
            await using var report = new NpgsqlCommand("update sli_agent_update_offers set reported_at=$1 where reported_at is not null", owner);
            report.Parameters.AddWithValue(serverReportAt);
            Assert.Equal(outcome == "wrong_package" ? 0 : 1, await report.ExecuteNonQueryAsync(ct));
        }

        // A device ahead of the server can deliver a stop before the event time;
        // a stop after the agent's report must still be evaluated when due.
        if (agentClockOffset > 0 && outcome == "reported_earlier")
            Assert.Equal(0, await Run(at.AddSeconds(-2)));
        var evaluationAt = at > serverReportAt ? at : serverReportAt;
        Assert.Equal(opens ? 1 : 0, await Run(outcome is "missing" or "wrong_package"
            ? serverStopAt.AddMinutes(6) : evaluationAt.AddSeconds(1)));
        Assert.Equal(opens ? 1 : 0, (await production.ProcessRisk(worker, ct, backlogOnly: true)).Number("published"));
        Assert.Equal(0, await Run(DateTimeOffset.UtcNow));
        await using var result = new NpgsqlCommand("""
            select count(*), min(first_seen_utc::timestamptz),
                (select count(*) from notification_outbox where channel='telegram')
            from findings where rule_code='semantic.qw.agent-tamper'
            """, owner);
        await using var read = await result.ExecuteReaderAsync(ct);
        Assert.True(await read.ReadAsync(ct));
        Assert.Equal(opens ? 1L : 0L, read.GetInt64(0));
        if (opens) Assert.Equal(at, read.GetFieldValue<DateTimeOffset>(1));
        Assert.Equal(opens ? 1L : 0L, read.GetInt64(2));

        async Task<int> Run(DateTimeOffset now)
        {
            await using var tx = await worker.BeginTransactionAsync(ct);
            var sql = new DetectionSql(worker, tx);
            var sources = await sql.Rows("select source from public.t109_detection_sources()", ct);
            var source = Assert.Single(sources)["source"]!.AsObject();
            int jobs = await DetectionProducer.RunPrecursors(sql, source, now, ct);
            await tx.CommitAsync(ct);
            return jobs;
        }
    }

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

    [Theory]
    [InlineData("marked", 0, 1)]
    [InlineData("unmarked", 1, 1)]
    [InlineData("marked_then_unmarked", 1, 2)]
    public async Task Windows_shutdown_mark_survives_storage_and_excludes_only_marked_7036(
        string scenario, int expectedFindings, int expectedSeen)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var at = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds()).AddMinutes(-7);
        var unmarkedAt = at.AddSeconds(1);
        var agent = ShortEventAdmissionPostgresTests.Agent;

        if (scenario is "marked" or "marked_then_unmarked")
        {
            var markedRows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [7036],
                eventChannel: "System", nativeTimestamps: [SemanticJson.Stamp(at)],
                nativeFields: new Dictionary<string, string>
                {
                    ["ServiceName"] = "SLIAgentNet",
                    ["State"] = "stopped",
                    ["WindowsShutdown"] = "true",
                },
                packetId: Guid.NewGuid(), sequence: 1, firstRecordId: 1);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, markedRows, ct);
        }
        if (scenario is "unmarked" or "marked_then_unmarked")
        {
            bool secondPacket = scenario == "marked_then_unmarked";
            var unmarkedRows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [7036],
                eventChannel: "System",
                registered: secondPacket ? (agent, agent, 900001, 1) : null,
                nativeTimestamps: [SemanticJson.Stamp(secondPacket ? unmarkedAt : at)],
                nativeFields: new Dictionary<string, string>
                {
                    ["ServiceName"] = "SLIAgentNet",
                    ["State"] = "stopped",
                },
                packetId: Guid.NewGuid(), sequence: secondPacket ? 2 : 1, firstRecordId: secondPacket ? 2 : 1);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, unmarkedRows, ct);
        }

        await PostCollectionPostgres.Sql(owner, """
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                values(gen_random_uuid(),1,1,'telegram',true);
            """, ct);

        if (scenario is "marked" or "marked_then_unmarked")
        {
            await using var stored = new NpgsqlCommand(
                "select fields->>'WindowsShutdown' from event_hot where event_kind=7036 and event_record_id=1", owner);
            Assert.Equal("true", await stored.ExecuteScalarAsync(ct));
        }

        await using var runtime = PasswordProducerRuntime.Create(
            name => name == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(_ => null), SemanticRuntimeSettings.FindingsMode, 16);

        await using (var tx = await worker.BeginTransactionAsync(ct))
        {
            var sql = new DetectionSql(worker, tx);
            var sources = await sql.Rows("select source from public.t109_detection_sources()", ct);
            var source = Assert.Single(sources)["source"]!.AsObject();
            var scope = PasswordScope.Read(source["scope"]);
            var native = await sql.Rows("select * from public.read_t109_native(@scope::jsonb)", ct, ("scope", scope.Document));
            var parsed = DetectionNative.ParseEvents(scope, native);
            if (scenario is "marked" or "marked_then_unmarked")
                Assert.Contains(parsed, row => row.Get("WindowsShutdown") == "true");
            if (scenario is "unmarked" or "marked_then_unmarked")
                Assert.Contains(parsed, row => row.Get("WindowsShutdown") == "");

            int jobs = await DetectionProducer.RunPrecursors(sql, source, DateTimeOffset.UtcNow, ct);
            Assert.Equal(expectedFindings, jobs);
            await tx.CommitAsync(ct);
        }

        Assert.Equal(expectedFindings, (await production.ProcessRisk(worker, ct, backlogOnly: true)).Number("published"));

        await using (var tx = await worker.BeginTransactionAsync(ct))
        {
            var sql = new DetectionSql(worker, tx);
            var sources = await sql.Rows("select source from public.t109_detection_sources()", ct);
            var source = Assert.Single(sources)["source"]!.AsObject();
            Assert.Equal(0, await DetectionProducer.RunPrecursors(sql, source, DateTimeOffset.UtcNow, ct));
            await tx.CommitAsync(ct);
        }

        await using var result = new NpgsqlCommand("""
            select count(*), min(first_seen_utc::timestamptz),
                (select count(*) from notification_outbox where channel='telegram'),
                (select count(*) from semantic_t109_seen)
            from findings where rule_code='semantic.qw.agent-tamper'
            """, owner);
        await using var reader = await result.ExecuteReaderAsync(ct);
        Assert.True(await reader.ReadAsync(ct));
        Assert.Equal(expectedFindings, reader.GetInt64(0));
        if (expectedFindings == 1)
            Assert.Equal(scenario == "marked_then_unmarked" ? unmarkedAt : at, reader.GetFieldValue<DateTimeOffset>(1));
        Assert.Equal(expectedFindings, reader.GetInt64(2));
        Assert.Equal(expectedSeen, reader.GetInt64(3));
    }
}
