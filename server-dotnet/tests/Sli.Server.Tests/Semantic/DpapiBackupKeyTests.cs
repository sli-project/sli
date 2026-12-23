using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging.Abstractions;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Consumer;
using Sli.Server.Agents.Ingress;
using Sli.Server.Infrastructure;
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
public sealed class DpapiBackupKeyTests
{
    private const string Rule = "semantic.qw.dc-dpapi-backup-key";
    private const string Dn = "CN=BCKUPKEY_PREFERRED,CN=System,DC=example,DC=test";

    private sealed class TestReadConnection(string dsn) : IPostgresConnectionFactory
    {
        public async Task<NpgsqlConnection> OpenAsync(CancellationToken ct)
        {
            var connection = new NpgsqlConnection(dsn);
            await connection.OpenAsync(ct);
            return connection;
        }
    }

    private sealed class SecurityLog(string[] events) : IEventLogSource
    {
        public SourceBatch Read(string channel, ChannelProgress progress, int limit) =>
            new(events.Select((xml, i) => new EventRow(xml, $"bookmark-{i}")).ToArray());
    }

    private static string[] FreshEvents(string repository, DateTimeOffset now, params string[] prefixes)
    {
        static string Stamp(string xml) => EventXml.ParseBounded(xml).Descendants()
            .Single(e => e.Name.LocalName == "TimeCreated").Attribute("SystemTime")!.Value;
        var events = prefixes.SelectMany(prefix => new[] { 4624, 4662 }.Select(id =>
            File.ReadAllText(Path.Combine(repository, "agent-dotnet/tests/Sli.Agent.Tests/Dpapi",
                $"sample-{prefix}{id}.xml")))).ToArray();
        var stamps = events.Select(Stamp).ToArray();
        var end = now.ToUnixTimeSeconds() - 1;
        // The two administrator reads are four whole seconds apart. Keep them in one bucket.
        if (prefixes.Length > 1 && end % 300 < 4) end -= 5;
        var shift = end - Iso8601.ParseUtc(stamps[^1]).ToUnixTimeSeconds();
        for (int i = 0; i < events.Length; i++)
        {
            var time = Iso8601.ParseUtc(stamps[i]).AddSeconds(shift);
            var fraction = stamps[i][19..];
            events[i] = events[i].Replace(stamps[i], time.UtcDateTime.ToString("s") + fraction);
            Assert.Equal(fraction, Stamp(events[i])[19..]);
            if (i % 2 == 1)
                Assert.Equal(Iso8601.ParseUtc(stamps[i]) - Iso8601.ParseUtc(stamps[i - 1]),
                    Iso8601.ParseUtc(Stamp(events[i])) - Iso8601.ParseUtc(Stamp(events[i - 1])));
        }
        return events;
    }

    private const string Key = "11111111-2222-3333-4444-555555555555";
    private const string Controller = "DC01.example.test";

    [Theory]
    [InlineData("foreign-", "192.0.2.30")]
    [InlineData("local-admin-", Controller)]
    [InlineData("both", Controller)]
    public Task Signed_administrator_reads_publish_one_high_problem_per_account_window(string pair, string expectedSource) =>
        Publish("Administrator", 500, "192.0.2.30", 0, Key, pair, expectedSource);

    [Theory]
    [InlineData("Administrator", 500, "192.0.2.2", 10, "11111111-2222-3333-4444-555555555556")]
    [InlineData("DC02$", 1002, "192.0.2.3", 20, "11111111-2222-3333-4444-555555555557")]
    [InlineData("DC01$", 0, "fe80::1111:222:3333:4444", 0, "11111111-2222-3333-4444-555555555555")]
    public Task Signed_controller_pair_publishes_one_high_problem(string actor, int rid, string address,
        int offset, string target) => Publish(actor, rid, address, offset, target, "", rid == 0 ? Controller : address);

    [Theory]
    [InlineData("restart-between", Controller)]
    [InlineData("restart-before", "192.0.2.2")]
    [InlineData("between-by-record", Controller)]
    [InlineData("between-by-time", Controller)]
    [InlineData("other-sid", Controller)]
    [InlineData("two-logons", Controller)]
    public Task Client_requires_one_matching_logon_since_startup(string scenario, string expectedSource) =>
        Publish("Administrator", 500, "192.0.2.2", 0, Key, "", expectedSource, scenario);

    private static async Task Publish(string actor, int rid, string address, int offset, string target,
        string pair, string expectedSource, string? scenario = null)
    {
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission();
        string repository = PostCollectionPostgres.Repository();
        environment.Set("SLI_PLUGIN_LOCK_DIR", Path.Combine(repository, "config/plugin_packages/v3"));
        environment.Set("SLI_PLUGIN_RUNTIME_DIR", null);
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        environment.Set("ADLOG_POSTGRES_IMPORT_QUEUE_LOCK", Path.Combine(fixture.Pg.Root, "post-collection.lock"));
        var agent = AdDcImportPerformanceTests.Agent;
        var host = AdDcImportPerformanceTests.Host;
        const string source = Controller;
        var now = Iso8601.Truncate(DateTimeOffset.UtcNow);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var peer = new CertificateRequest("CN=synthetic.example.test", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        string fingerprint = Convert.ToHexStringLower(SHA256.HashData(key.ExportSubjectPublicKeyInfo()));
        var catalog = EventCatalog.Load();
        var policy = AgentAdDcValidator.NormalizePolicy(new JsonObject {
            ["source_name"] = source, ["connect_address"] = source,
            ["channels"] = new JsonObject { ["Security"] = true, ["System"] = true, ["Directory Service"] = true }
        }, false);
        await AdDcImportPerformanceTests.SeedAsync(owner, fixture.Pg.Root, peer, ct, fingerprint, policy: policy);
        await PostCollectionPostgres.Sql(owner, """
            update servers set hostname='DC01.example.test', fqdn='DC01.example.test' where hostname='dc-fixture.example.test';
            update sli_agent_module_bindings set source_name='DC01.example.test' where source_name='dc-fixture.example.test';
            """, ct);
        var connections = new TestReadConnection(fixture.Dsn("adlog_user"));
        await using var app = await connections.OpenAsync(ct);
        await using var direct = new DirectAdDcRuntime(NpgsqlDataSource.Create(fixture.Dsn("sli_storage_login")),
            Path.Combine(repository, "config/event_catalog.json"));
        var consumer = new AgentWorkstationInboxConsumer(connections, direct);
        var ingress = new AgentPacketService(TimeProvider.System,
            AgentInboxLimits.FromEnvironment(_ => null) with { FreeDiskBytes = () => long.MaxValue },
            new AgentIngressDiagnostics(fixture.Pg.Root, NullLogger<AgentIngressDiagnostics>.Instance, TimeProvider.System));
        var signer = new EcdsaPacketSigner(key);

        const string prefix = "S-1-5-21-100000001-200000002-300000003-";
        const string local = "fe80::1111:222:3333:4444";
        var events = FreshEvents(repository, now, pair == "both" ? ["local-admin-", "foreign-"] : [pair]);
        if (pair == "")
        {
            string Adapt(string xml, int record) => xml
                .Replace(">DC01$<", $">{actor}<")
                .Replace(">S-1-5-18<", rid == 0 ? ">S-1-5-18<" : $">{prefix}{rid}<")
                .Replace($">{record}<", $">{record + offset}<")
                .Replace("0x33f831c20", $"0x{0x33f831c20 + offset:x}");
            events[0] = Adapt(events[0], 55720586).Replace(local, address);
            events[1] = Adapt(events[1], 55720589).Replace(Key, target);
            if (scenario == "other-sid")
                events[0] = events[0].Replace(prefix + "500", prefix + "501");
            else if (scenario == "two-logons")
                events = [events[0], events[0].Replace(">55720586<", ">55720587<").Replace(address, "192.0.2.4"), events[1]];
            else if (scenario != null)
            {
                var startup = System.Xml.Linq.XElement.Parse(events[0]);
                var ns = startup.Name.Namespace;
                var system = startup.Element(ns + "System")!;
                system.Element(ns + "EventID")!.Value = "4608";
                startup.Element(ns + "EventData")!.RemoveNodes();
                bool earlierRecord = scenario is "restart-before" or "between-by-time";
                system.Element(ns + "EventRecordID")!.Value = earlierRecord ? "55720585" : "55720587";
                var stamp = system.Element(ns + "TimeCreated")!.Attribute("SystemTime")!;
                // The sample read follows the logon by 32 ms.
                int delta = scenario is "restart-before" or "between-by-record" ? -10 : 10;
                stamp.Value = Iso8601.ParseUtc(stamp.Value).AddMilliseconds(delta).UtcDateTime.ToString("O");
                var xml = startup.ToString(System.Xml.Linq.SaveOptions.DisableFormatting);
                events = earlierRecord ? [xml, .. events] : [events[0], xml, events[1]];
            }
        }
        // A changed interface lets the original SYSTEM pair reach the server.
        var sessions = new DcLogonSessions(addresses: () => [IPAddress.Parse(rid == 0 ? "192.0.2.1" : local)]);
        var module = new AdDcModule(host.ToString("D"), AdDcConfig.Parse(policy, catalog), new SecurityLog(events),
            catalog, new HashSet<Guid> { Guid.Parse(target) }, localController: () => new(prefix + "1001", source, "EXAMPLE"),
            sessions: sessions);
        var sample = Assert.IsType<Sample>(module.Collect(null, now, "Security").Sample);
        Assert.Equal(0, sample.FilteredCount);
        Assert.Equal(events, sample.Payload["records"]!.AsArray().Select(row => row!["payload"]!["xml"]!.ToString()));
        var packet = Packets.Make(signer, agent.ToString("D"), 1, sample, now);
        await using (var tx = await app.BeginTransactionAsync(ct))
        {
            var receipt = await ingress.ReceiveAsync(app, tx, new(agent, host, fingerprint, "active"), peer, packet.ToJson(), ct);
            Assert.Equal("committed", receipt.Text("status"));
            await tx.CommitAsync(ct);
        }
        var imported = await consumer.RunOnceAsync(app, 1, ct);
        Assert.Empty(imported.PendingReasons);
        Assert.Equal(1, imported.Imported);

        await using var runtime = PasswordProducerRuntime.Create(name => name == "ADLOG_SEMANTIC_WORKER_DSN"
            ? fixture.Dsn("sli_semantic_login") : null, _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        await using (var tx = await worker.BeginTransactionAsync(ct))
        {
            var sql = new DetectionSql(worker, tx);
            var dc = Assert.Single(await sql.Rows("select source from public.t109_detection_sources()", ct))["source"]!.AsObject();
            Assert.Equal(1, await DetectionProducer.RunPrecursors(sql, dc, now, ct));
            await tx.CommitAsync(ct);
        }
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(_ => null), SemanticRuntimeSettings.FindingsMode, 32);
        var results = await production.ProcessRisk(worker, ct, freshDetectionsOnly: true);
        Assert.Equal(0, results.Number("failed"));
        Assert.Equal(1, results.Number("published"));
        await using var query = new NpgsqlCommand("select severity, actor, target, source from findings where rule_code=@rule", owner);
        query.Parameters.AddWithValue("rule", Rule);
        await using var result = await query.ExecuteReaderAsync(ct);
        Assert.True(await result.ReadAsync(ct));
        Assert.Equal("high", result.GetString(0));
        Assert.Equal(actor, result.GetString(1));
        Assert.Equal(target, result.GetString(2));
        Assert.Equal(expectedSource, result.GetString(3));
        Assert.False(await result.ReadAsync(ct));
        await result.CloseAsync();
        if (pair == "both")
        {
            // Only the first read is a finding witness. Both sessions must survive import.
            await using var sessionsQuery = new NpgsqlCommand("""
                select r.fields->>'SubjectLogonId', l.method->'$principals'->>'IpAddress'
                from event_hot r join event_hot l on l.fields->>'TargetLogonId'=r.fields->>'SubjectLogonId'
                where r.event_kind=4662 and l.event_kind=4624 order by r.fields->>'SubjectLogonId'
                """, owner);
            await using var rows = await sessionsQuery.ExecuteReaderAsync(ct);
            Assert.True(await rows.ReadAsync(ct));
            Assert.Equal("0x809670", rows.GetString(0));
            Assert.True(rows.IsDBNull(1)); // ShortEventRow normalizes the Windows dash to null.
            Assert.True(await rows.ReadAsync(ct));
            Assert.Equal(("0x80d06f", "192.0.2.30"), (rows.GetString(0), rows.GetString(1)));
            Assert.False(await rows.ReadAsync(ct));
        }
    }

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
