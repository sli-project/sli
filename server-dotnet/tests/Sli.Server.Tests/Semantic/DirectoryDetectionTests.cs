using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Problems;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Problems;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

[Collection("Semantic producer environment")]
public sealed class DirectoryDetectionTests
{
    private const string Domain = "S-1-5-21-100000001-200000002-300000003-";
    private const string Changes = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2";
    private const string All = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2";
    private const string Filtered = "89e95b76-444d-4c62-991a-0facbeda640c";
    private static readonly DateTimeOffset Start = DateTimeOffset.Parse("2026-12-12T09:00:00Z");
    private static readonly PasswordScope Scope = new("00000000-0000-0000-0000-000000000001", "sli.windows.ad-dc", "synthetic", "generation", "");
    private static DetectionRow Row(int id, int kind, int minute, JsonObject fields) =>
        new(new(Scope, "core_event", id.ToString(), new string('a', 64)), Start.AddMinutes(minute), kind, "dc.example.test", fields)
        { Channel = "Security", Provider = "Microsoft-Windows-Security-Auditing" };

    private static DetectionRow Replication(string name, string rights, string sid = Domain + "1100") =>
        Row(1, 4662, 0, new() { ["SubjectUserName"] = name, ["SubjectUserSid"] = sid, ["replication_rights"] = rights });
    private static DetectionRow Create() => Row(2, 4720, 0, new() {
        ["TargetSid"] = Domain + "1200", ["TargetUserName"] = "new-user", ["SubjectUserName"] = "creator" });
    private static DetectionRow Grant(int minute, int kind = 4728, string group = Domain + "512", string name = "Domain Admins") =>
        Row(3, kind, minute, new() { ["TargetSid"] = group, ["TargetUserName"] = name,
            ["MemberSid"] = Domain + "1200", ["SubjectUserName"] = "operator" });
    private static IReadOnlyList<JsonObject> Detect(params DetectionRow[] rows) =>
        IdentityAttacks.EvaluateDirectory(Scope, rows, Start.AddHours(2), []);

    [Theory]
    [InlineData(All)]
    [InlineData(Changes + "," + Filtered)]
    public void ReplicationIsHighOncePerSubjectAndUtcHour(string rights)
    {
        var row = Replication("reader", rights);
        var repeat = row with { At = Start.AddMinutes(30), Ref = row.Ref with { NativeId = "4" } };
        var signal = Assert.Single(Detect(repeat, row));
        Assert.Equal(IdentityAttacks.DcSync, signal.Text("rule_id"));
        Assert.Equal("high", signal.Text("effective_severity"));
        Assert.Equal(row.Ref, DetectionRef.Read(Assert.Single(signal["evidence_refs"]!.AsArray())));
        var later = Assert.Single(Detect(repeat with { At = Start.AddHours(1) }));
        Assert.NotEqual(signal.Text("episode_key"), later.Text("episode_key"));
        Assert.Equal(signal.Text("episode_key"), Assert.Single(Detect(repeat)).Text("episode_key"));
    }

    [Fact]
    public void OnlyControllersAndSystemAreExcludedFromReplication()
    {
        var controller = new JsonObject {
            ["identity"] = new JsonObject { ["kind"] = "ad_computer", ["object_sid"] = Domain + "1100" },
            ["attributes"] = new JsonObject { ["user_account_control"] = 8192, ["sam_account_name"] = "peer$" } };
        Assert.Empty(IdentityAttacks.EvaluateDirectory(Scope, [Replication("PEER$", All)], Start, [controller]));
        Assert.Empty(IdentityAttacks.EvaluateDirectory(Scope, [Replication("renamed$", All)], Start, [controller]));
        Assert.Empty(Detect(Replication("DC$", All), Replication("SYSTEM", All, "S-1-5-18")));
        Assert.Single(Detect(Replication("member$", All)));
        Assert.Empty(Detect(Replication("reader", Changes)));
        Assert.Empty(Detect(Replication("reader", Filtered)));
        Assert.Empty(Detect(Replication("reader", All + "0")));
        Assert.Empty(Detect(Replication("reader", All) with { Channel = "System" }));
        var raw = Replication("reader", "");
        raw.Fields!["Properties"] = "%%7688\r\n{" + All.ToUpperInvariant() + "}";
        Assert.Single(Detect(raw));
    }

    [Theory]
    [InlineData(4728, Domain + "512", "Domain Admins")]
    [InlineData(4728, Domain + "512", "Администраторы домена")]
    [InlineData(4756, Domain + "518", "Schema Admins")]
    [InlineData(4756, Domain + "519", "Enterprise Admins")]
    [InlineData(4732, "S-1-5-32-544", "Administrators")]
    [InlineData(4732, "S-1-5-32-548", "Account Operators")]
    [InlineData(4732, "S-1-5-32-551", "Backup Operators")]
    public void NewAdminUsesSidsAndBothEvents(int kind, string group, string label)
    {
        var grant = Grant(10, kind, group, label);
        var signal = Assert.Single(Detect(grant, Create()));
        Assert.Equal(IdentityAttacks.NewAdmin, signal.Text("rule_id"));
        Assert.Equal("high", signal.Text("effective_severity"));
        Assert.Equal([Create().Ref, grant.Ref], signal["evidence_refs"]!.AsArray().Select(DetectionRef.Read));
        Assert.Single(Detect(Create(), Grant(60, kind, group, label)));
    }

    [Fact]
    public void NewAdminRequiresTheSameAccountAndAPrivilegedGrantWithinAnHour()
    {
        Assert.Empty(Detect(Create(), Grant(61)));
        Assert.Empty(Detect(Create(), Grant(-1)));
        Assert.Empty(Detect(Create(), Grant(10, group: Domain + "513")));
        Assert.Empty(Detect(Create(), Grant(10, group: "S-1-5-32-549")));
        var other = Grant(10);
        other.Fields!["MemberSid"] = Domain + "1201";
        Assert.Empty(Detect(Create(), other));
    }

    [Theory]
    [InlineData(IdentityAttacks.NewAdmin)]
    [InlineData(IdentityAttacks.DcSync)]
    public async Task DefaultRuleQueuesOneHighProblemAndRechecksNativeEvidence(string rule)
    {
        var ct = TestContext.Current.CancellationToken;
        var sql = new DetectionProducerTests.Sql();
        var definition = IdentityAttacks.PolicyDefinition(Scope, rule);
        sql.DirectoryEvents = rule == IdentityAttacks.NewAdmin ? [Create(), Grant(10)] : [Replication("reader", All)];
        if (rule == IdentityAttacks.NewAdmin) sql.Native.AddRange(sql.DirectoryEvents.Select(e => DetectionTests.Native(e)));
        var source = new JsonObject { ["scope"] = Scope.Document };
        foreach (int minute in new[] { 10, 11 })
            Assert.Equal(1, await DetectionProducer.RunIdentity(sql, source, Start.AddMinutes(minute), ct));
        var signal = Assert.Single(sql.Signals.Values);
        Assert.Single(sql.Jobs);
        Assert.Equal(rule, signal.Text("rule_id"));
        Assert.Equal("high", definition["risk"]!.Text("class"));
        sql.DirectoryEvents.Clear();
        await Assert.ThrowsAsync<DetectionFailure>(() => DetectionProducer.VerifyIdentity(sql, signal, ct));
    }

    [Theory]
    [InlineData("en")]
    [InlineData("ru")]
    public void CatalogUsesLinkedFactsAndRespectsAccess(string language)
    {
        foreach (var rule in new[] { IdentityAttacks.NewAdmin, IdentityAttacks.DcSync })
        {
            bool admin = rule == IdentityAttacks.NewAdmin;
            var finding = new JsonObject { ["id"] = 1, ["rule_code"] = "semantic." + rule };
            var witness = new JsonObject {
                ["finding_id"] = 1, ["event_id"] = admin ? 4728 : 4662, ["hostname"] = "dc.example.test",
                ["subject_user_name"] = "operator", ["target_user_name"] = "Administrators",
                ["replication_rights"] = All, ["account"] = "new-user", ["creator"] = "creator",
                ["created"] = D.Stamp(Start), ["time_created_utc"] = D.Stamp(Start.AddMinutes(10)) };
            ProblemRepository.AttachDetectionPresentation([finding], [witness]);
            var visible = ProblemPresentation.Finding(finding, ProblemLifecycleTests.Access("security.queue"), language);
            string what = visible["what_happened"]!.ToString();
            Assert.Contains("operator", what);
            Assert.Contains("09:10", what);
            Assert.Contains(admin ? "new-user" : "dc.example.test", what);
            Assert.Contains(admin ? "Administrators" : "DS-Replication-Get-Changes-All", what);
            if (admin) { Assert.Contains("creator", what); Assert.Contains("09:00", what); }
            var restricted = ProblemPresentation.Finding(finding, ProblemLifecycleTests.Access("security.queue", fields: ["security"]), language);
            Assert.DoesNotContain("operator", restricted.ToJsonString());
            Assert.DoesNotContain("creator", restricted.ToJsonString());
        }
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task DirectoryDefaultsPublishOneHighFindingEachUnlessDisabled(bool upgrade, bool disabled)
    {
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission();
        environment.Set("SLI_PLUGIN_LOCK_DIR", Path.Combine(PostCollectionPostgres.Repository(), "config/plugin_packages/v3"));
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: upgrade ? 632 : null);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = PasswordThresholdPostgresTests.Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var agent = ShortEventAdmissionPostgresTests.Agent;
        var now = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        async Task Import(int index, int kind, int age, string target, Dictionary<string, string> fields)
        {
            var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [kind],
                registered: index == 1 ? null : (agent, agent, 900001, 1), packetId: Guid.NewGuid(),
                sequence: index, firstRecordId: index, occurredAt: now.AddMinutes(-age),
                nativeAccounts: [target], nativeFields: fields);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
        }
        await Import(1, 4720, 46, "new-user", new() { ["TargetSid"] = Domain + "1200", ["SubjectUserName"] = "creator" });
        await Import(2, 4728, 1, "Domain Admins", new() { ["TargetSid"] = Domain + "512", ["MemberSid"] = Domain + "1200",
            ["SubjectUserName"] = "operator" });
        await Import(3, 4662, 1, "directory", new() { ["SubjectUserName"] = "reader", ["SubjectUserSid"] = Domain + "1100",
            ["Properties"] = "{" + All + "}", ["AccessMask"] = "0x100" });
        if (disabled)
        {
            await using var lookup = await worker.BeginTransactionAsync(ct);
            var sql = new DetectionSql(worker, lookup);
            var source = Assert.Single(await sql.Rows("select source from public.default_detection_sources()", ct))["source"]!.AsObject();
            var scope = PasswordScope.Read(source["scope"]);
            await lookup.CommitAsync(ct);
            await using (var setup = await owner.BeginTransactionAsync(ct))
            {
                var session = new SemanticSession(owner, setup);
                foreach (string rule in new[] { IdentityAttacks.DcSync, IdentityAttacks.NewAdmin })
                {
                    var id = "synthetic-" + rule;
                    await SemanticPolicyRepository.RegisterAsync(session, new() { ["policy_id"] = id, ["policy_version"] = 1,
                        ["source_kind"] = "qw_signal", ["definition_json"] = IdentityAttacks.PolicyDefinition(scope, rule) }, ct);
                    await session.QueryAsync("update semantic_risk_policies set lifecycle_status='shadow' where policy_id=$1", ct, id);
                    await session.QueryAsync("insert into semantic_policy_admission(policy_id,policy_version,enabled,updated_by) values ($1,1,false,'synthetic')", ct, id);
                }
                await setup.CommitAsync(ct);
            }
        }
        if (upgrade)
        {
            string migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/633_directory_defaults.sql");
            await fixture.Pg.ApplyFileAsync(migration, null, ct);
            await using (var first = await worker.BeginTransactionAsync(ct))
            {
                var sql = new DetectionSql(worker, first);
                var source = Assert.Single(await sql.Rows("select source from public.default_detection_sources()", ct))["source"]!.AsObject();
                var scope = PasswordScope.Read(source["scope"]);
                foreach (string rule in new[] { IdentityAttacks.DcSync, IdentityAttacks.NewAdmin })
                    Assert.Equal(!disabled, await DetectionProducer.Admit(sql, IdentityAttacks.PolicyDefinition(scope, rule), ct));
                await first.CommitAsync(ct);
            }
            await fixture.RollbackAfterAsync(632, ct);
            await using var checkOff = new NpgsqlCommand("""
                select bool_and(not enabled) from semantic_policy_admission
                where policy_id like 'default:qw.dcsync:%' or policy_id like 'default:qw.new-account-admin:%'
                   or policy_id in ('synthetic-qw.dcsync','synthetic-qw.new-account-admin')
                """, owner);
            Assert.Equal(true, await checkOff.ExecuteScalarAsync(ct));
            await fixture.Pg.ApplyFileAsync(migration, null, ct);
        }
        await using (var tx = await worker.BeginTransactionAsync(ct))
        {
            var sql = new DetectionSql(worker, tx);
            var source = Assert.Single(await sql.Rows("select source from public.default_detection_sources()", ct))["source"]!.AsObject();
            if (disabled)
            {
                var scope = PasswordScope.Read(source["scope"]);
                foreach (string rule in new[] { IdentityAttacks.DcSync, IdentityAttacks.NewAdmin })
                    Assert.False(await DetectionProducer.Admit(sql, IdentityAttacks.PolicyDefinition(scope, rule), ct));
                await tx.CommitAsync(ct);
                return;
            }
            Assert.Equal(2, await DetectionProducer.RunIdentity(sql, source, now, ct));
            Assert.Equal(2, await DetectionProducer.RunIdentity(sql, source, now.AddSeconds(1), ct));
            await tx.CommitAsync(ct);
        }
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(Environment.GetEnvironmentVariable),
            SemanticRuntimeSettings.FindingsMode, 16);
        var result = await production.ProcessRisk(worker, ct);
        Assert.Equal(0, result.Number("failed"));
        Assert.Equal(2, result.Number("published"));
        await using var check = new NpgsqlCommand("""
            select count(*)=2 and bool_and(severity='high')
                and count(*) filter(where rule_code='semantic.qw.dcsync' and evidence_count=1)=1
                and count(*) filter(where rule_code='semantic.qw.new-account-admin' and evidence_count=2)=1
            from findings
            """, owner);
        Assert.Equal(true, await check.ExecuteScalarAsync(ct));
        await using var read = await owner.BeginTransactionAsync(ct);
        var reader = new SemanticSession(owner, read);
        var findings = (await reader.QueryAsync("select id,rule_code from findings", ct)).OfType<JsonObject>().ToArray();
        var linked = await reader.QueryAsync(ProblemRepository.DetectionPresentationSql.Replace("@ids", "$1"), ct,
            findings.Select(f => f.Number("id")).ToArray());
        ProblemRepository.AttachDetectionPresentation(findings, linked.OfType<JsonObject>());
        foreach (var finding in findings)
        {
            var facts = finding["presentation_facts"]!;
            Assert.Equal(D.Stamp(now.AddMinutes(-1)), D.Stamp(D.Time(facts["time"])));
            if (finding.Text("rule_code") == "semantic.qw.dcsync")
            {
                Assert.Equal("reader", facts.Text("actor"));
                Assert.Equal("dc.example.test", facts.Text("computer"));
                Assert.Equal("DS-Replication-Get-Changes-All", facts.Text("rights"));
            }
            else
            {
                Assert.Equal("creator", facts.Text("creator"));
                Assert.Equal("operator", facts.Text("actor"));
                Assert.Equal("new-user", facts.Text("member"));
                Assert.Equal("Domain Admins", facts.Text("group"));
                Assert.Equal(D.Stamp(now.AddMinutes(-46)), D.Stamp(D.Time(facts["created"])));
            }
        }
    }
}
