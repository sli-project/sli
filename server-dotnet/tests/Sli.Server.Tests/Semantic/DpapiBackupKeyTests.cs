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

public sealed class DpapiBackupKeyTests
{
    private const string Rule = "semantic.qw.dc-dpapi-backup-key";
    private const string Dn = "CN=BCKUPKEY_PREFERRED,CN=System,DC=example,DC=test";

    [Fact]
    public void One_read_per_account_and_five_minute_window_including_machine_accounts()
    {
        var at = DateTimeOffset.Parse("2026-12-01T00:00:00Z");
        var scope = new PasswordScope(Guid.Empty.ToString(), "sli.windows.ad-dc", "dc", "v1", "");
        DetectionRow Read(int seconds, string account) => new(
            new DetectionRef(scope, "core_event", seconds.ToString(), new string('a', 64)),
            at.AddSeconds(seconds), 4662, "dc.example.test",
            new JsonObject { ["SubjectUserName"] = account, ["ObjectName"] = Dn, ["ObjectType"] = "secret", ["AccessMask"] = "0x10" })
            { Channel = "Security", Provider = "Microsoft-Windows-Security-Auditing" };
        var later = Read(90, "OPERATOR");
        later.Fields!["ObjectName"] = Dn.Replace("PREFERRED", "P");
        var signals = AttackPrecursors.DetectEvents([Read(1,"operator"), later, Read(91,"DC$"), Read(301,"operator")], at.AddHours(1));
        Assert.Equal(3, signals.Count);
        Assert.All(signals, s => {
            Assert.Equal(DcAuditEvents.BackupKey, s.Text("rule_id"));
            Assert.Equal("high", AttackPrecursors.PolicyDefinition(s)["risk"].Text("class"));
        });
        var unrelated = Read(2,"operator");
        unrelated.Fields!["ObjectName"] = "DC=example,DC=test";
        Assert.Empty(AttackPrecursors.DetectEvents([unrelated, Read(3,"operator") with { Channel = "System" },
            Read(4,"operator") with { Provider = "other" }], at.AddMinutes(1)));
    }

    [Theory]
    [InlineData("en", "Domain DPAPI backup key was read", "Account: operator · Object: BCKUPKEY_PREFERRED · Computer: dc.example.test")]
    [InlineData("ru", "Прочитан резервный ключ DPAPI домена", "Учётная запись: operator · Объект: BCKUPKEY_PREFERRED · Компьютер: dc.example.test")]
    public void Queue_names_the_account_object_and_computer(string locale, string title, string fact)
    {
        var finding = new JsonObject { ["id"] = 1, ["rule_code"] = Rule, ["severity"] = "high", ["deferred_until"] = null,
            ["actor"] = "operator", ["target"] = "BCKUPKEY_PREFERRED", ["source"] = "dc.example.test" };
        var row = ProblemPresentation.Finding(finding, ProblemLifecycleTests.Access("security.queue"), locale, queue: true);
        Assert.Equal(title, row.Text("title_text"));
        Assert.Equal(fact, row.Text("queue_fact"));
        var restricted = ProblemLifecycleTests.Access("security.queue", fields: ["security"]);
        Assert.Null(ProblemPresentation.Finding(finding, restricted, locale, queue: true)["queue_fact"]);
    }

    [Fact]
    public async Task Upgrade_accepts_verified_reads_across_batches_and_downgrade_preserves_findings()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 618);
        string migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/619_dpapi_backup_key.sql");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var dc = (Guid.NewGuid(), Guid.NewGuid(), 900001L, 1L);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, dc.Item1, dc.Item2, dc.Item3, dc.Item4,
            "dc.example.test", "Security", ct, completePolicy: true);
        var at = DateTimeOffset.UtcNow.AddMinutes(-1);
        await using var runtime = PasswordProducerRuntime.Create(
            key => key == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        async Task<int> Read(int sequence, string name, Guid? discovered = null)
        {
            var fields = new Dictionary<string, string> { ["SubjectUserName"] = discovered is null ? "operator" : "reader", ["SubjectLogonId"] = "0x123",
                ["ObjectName"] = name, ["ObjectType"] = "secret", ["AccessMask"] = "0x100" };
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture,
                await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [4662], registered: dc,
                    nativeFields: fields, occurredAt: at, packetId: Guid.NewGuid(), sequence: sequence,
                    firstRecordId: sequence * 100, backupKeys: discovered is Guid id ? new HashSet<Guid> { id } : null), ct);
            await using var tx = await worker.BeginTransactionAsync(ct);
            var sql = new DetectionSql(worker, tx);
            var source = Assert.Single(await sql.Rows("select source from public.t109_detection_sources()", ct))["source"]!.AsObject();
            var jobs = await DetectionProducer.RunPrecursors(sql, source, DateTimeOffset.UtcNow, ct);
            await tx.CommitAsync(ct);
            return jobs;
        }
        Assert.Equal(1, await Read(1, Dn));
        Assert.Equal(0, await Read(2, Dn.Replace("PREFERRED", "P")));
        var key = Guid.NewGuid();
        Assert.Equal(1, await Read(3, $"%{key:B}", key));
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(_ => null), SemanticRuntimeSettings.FindingsMode, 32);
        var results = await production.ProcessRisk(worker, ct, freshDetectionsOnly: true);
        Assert.Equal(0, results.Number("failed"));
        Assert.Equal(2, results.Number("published"));
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        await using var verify = new NpgsqlCommand("""
            select (select count(*) from findings where rule_code='semantic.qw.dc-dpapi-backup-key'
                and severity='high' and actor='operator' and target='BCKUPKEY_PREFERRED' and source='dc.example.test')=1
                and (select count(*) from findings where rule_code='semantic.qw.dc-dpapi-backup-key'
                    and severity='high' and actor='reader' and target=@key and source='dc.example.test')=1
                and not exists(select 1 from semantic_policy_admission where policy_id like 'default:qw.dc-dpapi-backup-key:%' and enabled)
            """, owner);
        verify.Parameters.AddWithValue("key", key.ToString("D"));
        Assert.Equal(true, await verify.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
    }
}
