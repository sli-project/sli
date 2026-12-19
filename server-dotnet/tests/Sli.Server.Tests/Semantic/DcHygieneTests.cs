using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Problems;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Problems;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

public sealed class DcHygieneTests
{
    static DetectionRow Logon(string client, string user, string package = "NTLM V1", string id = "1") =>
        new(new DetectionRef(new PasswordScope(Guid.Empty.ToString(), "sli.windows.ad-dc", "dc", "v1", ""),
            "core_event", id, new string('a', 64)), DateTimeOffset.UtcNow.AddMinutes(-1), 4624, "dc.example.test",
            new JsonObject { ["WorkstationName"] = client, ["TargetUserName"] = user, ["TargetDomainName"] = "example.test",
                ["LogonType"] = "3", ["AuthenticationPackageName"] = "NTLM", ["LmPackageName"] = package })
        { Channel = "Security", Provider = "Microsoft-Windows-Security-Auditing" };

    [Fact]
    public void Logons_group_by_source_and_account_only_for_v1()
    {
        static JsonObject Detect(DetectionRow row) =>
            Assert.Single(AttackPrecursors.DetectEvents([row], DateTimeOffset.UtcNow));
        var row = Logon("client", "alice");
        var signal = Detect(row);
        Assert.Equal("medium", signal.Text("effective_severity"));
        Assert.Equal(DcAuditEvents.NtlmV1, signal.Text("rule_id"));
        AttackPrecursors.Validate(signal);
        Assert.Equal(signal.Text("episode_key"), Detect(Logon("CLIENT", "Alice", id: "2")).Text("episode_key"));
        Assert.NotEqual(signal.Text("episode_key"), Detect(Logon("client2", "alice")).Text("episode_key"));
        Assert.NotEqual(signal.Text("episode_key"), Detect(Logon("client", "bob")).Text("episode_key"));
        Assert.Empty(AttackPrecursors.DetectEvents([Logon("client", "alice", "NTLM V2"),
            Logon("client", "alice", "-"), row with { Channel = "System" },
            row with { Ref = row.Ref with { Scope = row.Ref.Scope with { PluginId = "sli.workstations" } } }], DateTimeOffset.UtcNow));
    }

    [Theory]
    [InlineData(5827)]
    [InlineData(5828)]
    [InlineData(5829)]
    [InlineData(5830)]
    [InlineData(5831)]
    public void Netlogon_requires_a_dc_system_event(int kind)
    {
        Assert.True(EventCatalog.Load().Contains("System", "NETLOGON", kind));
        var row = Logon("client", "alice") with { EventId = kind, Channel = "System", Provider = "NETLOGON",
            Fields = new JsonObject { ["AccountName"] = "CLIENT$", ["DomainName"] = "example.test" } };
        var signal = Assert.Single(AttackPrecursors.DetectEvents([row], DateTimeOffset.UtcNow));
        Assert.Equal(DcAuditEvents.Zerologon, signal.Text("rule_id"));
        Assert.Equal("critical", signal.Text("effective_severity"));
        AttackPrecursors.Validate(signal);
        Assert.Empty(AttackPrecursors.DetectEvents([row with { Provider = "Other" }, row with { Channel = "Security" },
            row with { EventId = 5805 }, row with { Ref = row.Ref with { Scope = row.Ref.Scope with { PluginId = "sli.workstations" } } }],
            DateTimeOffset.UtcNow));
    }

    [Theory]
    [InlineData("qw.dc-ntlmv1", "Sign-in using obsolete NTLMv1", "Вход по устаревшему NTLMv1")]
    [InlineData("qw.dc-zerologon", "Vulnerable Netlogon connection attempt (Zerologon)", "Попытка уязвимого подключения Netlogon (Zerologon)")]
    public void Problem_titles(string rule, string en, string ru)
    {
        var access = ProblemLifecycleTests.Access("security.queue");
        var finding = new JsonObject { ["id"] = 1, ["rule_code"] = "semantic." + rule };
        Assert.Equal(en, ProblemPresentation.Finding(finding, access, "en").Text("title_text"));
        Assert.Equal(ru, ProblemPresentation.Finding(finding, access, "ru").Text("title_text"));
    }

    [Theory]
    [InlineData(657)]
    [InlineData(659)]
    [InlineData(660)]
    public async Task Upgrade_publishes_only_v1_and_netlogon_and_rollback_preserves_findings(int previousVersion)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: previousVersion);
        string migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/661_dc_hygiene");
        await fixture.Pg.ApplyFileAsync(migration + ".sql", null, ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var dc = (Guid.NewGuid(), Guid.NewGuid(), 900001L, 1L);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, dc.Item1, dc.Item2, dc.Item3, dc.Item4,
            "dc.example.test", "Security", ct, "System", completePolicy: true);
        var at = DateTimeOffset.UtcNow.AddMinutes(-1);
        async Task Seed(int sequence, int kind, Dictionary<string, string> fields)
        {
            var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [kind], registered: dc,
                nativeFields: fields, occurredAt: at.AddSeconds(sequence), eventChannel: kind == 4624 ? "Security" : "System",
                packetId: Guid.NewGuid(), sequence: sequence, firstRecordId: 100 * sequence);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
        }
        await Seed(1, 4624, new() { ["WorkstationName"] = "CLIENT", ["LmPackageName"] = "NTLM V1" });
        await Seed(2, 4624, new() { ["WorkstationName"] = "CLIENT", ["LmPackageName"] = "NTLM V2" });
        await Seed(3, 5829, new() { ["AccountName"] = "CLIENT$" });
        await Seed(4, 4624, new() { ["WorkstationName"] = "client", ["LmPackageName"] = "NTLM V1" });
        await using var runtime = PasswordProducerRuntime.Create(
            key => key == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(_ => null), SemanticRuntimeSettings.FindingsMode, 32);
        await using (var tx = await worker.BeginTransactionAsync(ct))
        {
            var sql = new DetectionSql(worker, tx);
            var source = Assert.Single(await sql.Rows("select source from public.t109_detection_sources()", ct))["source"]!.AsObject();
            Assert.Equal(3, await DetectionProducer.RunPrecursors(sql, source, DateTimeOffset.UtcNow, ct));
            await tx.CommitAsync(ct);
        }
        var results = await production.ProcessRisk(worker, ct, freshDetectionsOnly: true);
        Assert.Equal(0, results.Number("failed"));
        Assert.Equal(3, results.Number("completed"));
        Assert.Equal(2, results.Number("published"));
        await fixture.Pg.ApplyFileAsync(migration + ".rollback.sql", null, ct);
        await using var check = new NpgsqlCommand("""
            select count(*) filter(where rule_code='semantic.qw.dc-ntlmv1' and severity='medium' and source='CLIENT' and actor='SYNTHETIC-USER')=1
               and count(*) filter(where rule_code='semantic.qw.dc-ntlmv1')=1
               and count(*) filter(where rule_code='semantic.qw.dc-zerologon' and severity='critical')=1
            from findings
            """, owner);
        Assert.Equal(true, await check.ExecuteScalarAsync(ct));
    }
}
