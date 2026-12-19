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
using Sli.Server.Tests.Problems;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

public sealed class DcPrintDriverTests
{
    [Theory]
    [InlineData(316, DcCursor.PrintAdmin, "Microsoft-Windows-PrintService", "")]
    [InlineData(808, DcCursor.PrintAdmin, "Microsoft-Windows-PrintService", "")]
    [InlineData(4697, "Security", "Microsoft-Windows-Security-Auditing", "ServiceFileName")]
    [InlineData(7045, "System", "Service Control Manager", "ImagePath")]
    public void Only_native_dc_evidence_raises_a_critical_problem(int id, string channel, string provider, string field)
    {
        var now = DateTimeOffset.UtcNow;
        var scope = new PasswordScope(Guid.Empty.ToString(), "sli.windows.ad-dc", "dc", "v1", "");
        var row = new DetectionRow(new DetectionRef(scope, "core_event", "1", new string('a', 64)),
            now, id, "dc.example.test", new JsonObject { [field] = @"C:\Windows\System32\SPOOL\Drivers\x64\fixture.dll" })
            { Channel = channel, Provider = provider };
        var signal = Assert.Single(AttackPrecursors.DetectEvents([row], now));
        Assert.Equal("qw.dc-printnightmare", signal.Text("rule_id"));
        Assert.Equal("critical", signal.Text("effective_severity"));
        Assert.Equal("critical", AttackPrecursors.PolicyDefinition(signal)["risk"].Text("class"));
        var finding = new JsonObject { ["id"] = 1, ["rule_code"] = "semantic.qw.dc-printnightmare", ["severity"] = "critical" };
        var access = ProblemLifecycleTests.Access("security.queue");
        foreach (var language in new[] { "en", "ru" })
        {
            var card = ProblemPresentation.Finding(finding, access, language);
            Assert.Contains("PrintNightmare", card.Text("title_text"));
            foreach (var part in new[] { "rule", "title", "what", "why", "next" })
                Assert.True(ProblemPresentation.HasRuleMessage("semantic.qw.dc-printnightmare", part, language));
        }
        Assert.Empty(AttackPrecursors.DetectEvents([row with { Channel = "Application" }, row with { Provider = "other" },
            row with { Ref = row.Ref with { Scope = scope with { PluginId = "sli.workstations" } } }], now));
        if (field.Length != 0)
            Assert.Empty(AttackPrecursors.DetectEvents([row with { Fields = new() },
                row with { Fields = new() { [field] = @"C:\tool.exe C:\Windows\spool\drivers\fixture.dll" } },
                row with { Fields = new() { [field] = @"C:\Windows\System32\spool\drivers-old\fixture.dll" } }], now));
    }

    [Fact]
    public void Processes_preview_preserves_old_assignments_and_includes_only_supported_print_events()
    {
        var config = new JsonObject { ["source_name"] = "dc.example.test", ["connect_address"] = "localhost",
            ["allow_event_ids"] = new JsonArray(4624) };
        var groups = JsonSerializer.SerializeToElement(new[] { "processes" });
        var windows = JsonSerializer.SerializeToElement<object?>(null);
        var legacy = AgentDcAuditPlanService.Plan(config, new(), groups, windows);
        Assert.Null(legacy.Config!["channels"]?[DcCursor.PrintAdmin]);
        var change = AgentDcAuditPlanService.Plan(config, new(), groups, windows, printService: true);
        var catalog = EventCatalog.Load();
        var policy = AdDcConfig.Parse(change.Config, catalog);
        Assert.True(policy.Channels[DcCursor.PrintAdmin]);
        Assert.True(AgentDcAuditConsent.NeedsUpgrade(change.Config!, true, true, true));
        Assert.False(AgentDcAuditConsent.NeedsUpgrade(change.Config!, true, true, true, printService: true));
        foreach (int id in new[] { 316, 808, 4697, 7045, 4624 }) Assert.Contains(id, policy.AllowEventIds!);
        Assert.True(catalog.Contains(DcCursor.PrintAdmin, "Microsoft-Windows-PrintService", 316));
        Assert.False(catalog.Contains(DcCursor.PrintAdmin, "Microsoft-Windows-PrintService", 307));
    }

    [Fact]
    public async Task Upgrade_publishes_critical_print_evidence_and_allows_rollback()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 664);
        string migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/665_dc_print_driver.sql");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var dc = (Guid.NewGuid(), Guid.NewGuid(), 900001L, 1L);
        await using (var tx = await owner.BeginTransactionAsync(ct))
        {
            await AgentPolicyStore.RegisterChannelsAsync(owner, tx, [DcCursor.PrintAdmin], ct);
            await tx.CommitAsync(ct);
        }
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, dc.Item1, dc.Item2, dc.Item3, dc.Item4,
            "dc.example.test", "Security", ct, "System", completePolicy: true, thirdChannel: DcCursor.PrintAdmin);
        var path = @"C:\Windows\System32\spool\drivers\x64\fixture.dll";
        int sequence = 0;
        foreach (var (channel, kind) in new[] { (DcCursor.PrintAdmin,316), ("Security",4697), ("System",7045) })
        {
            sequence++;
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture,
                await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [kind], registered: dc,
                    eventChannel: channel, occurredAt: DateTimeOffset.UtcNow.AddMinutes(-1),
                    nativeFields: new Dictionary<string, string> { ["ImagePath"] = path, ["ServiceFileName"] = path },
                    packetId: Guid.NewGuid(), sequence: sequence, firstRecordId: 100 * sequence), ct);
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
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(_ => null), SemanticRuntimeSettings.FindingsMode, 32);
        var result = await production.ProcessRisk(worker, ct, freshDetectionsOnly: true);
        Assert.Equal(0, result.Number("failed"));
        await using var verify = new NpgsqlCommand("""
            select exists(select 1 from findings where severity='critical' and rule_code='semantic.qw.dc-printnightmare')
            """, owner);
        Assert.True((bool)(await verify.ExecuteScalarAsync(ct))!);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
    }
}
