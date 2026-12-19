using System.Text.Json.Nodes;
using Sli.Server.Problems;
using Sli.Server.Reporting.V2;
using Npgsql;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Password;
using Sli.Server.Storage.Direct;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

[Collection("Semantic producer environment")]
public sealed partial class SigmaProcessLivePostgresTests(ITestOutputHelper output)
{
    private static readonly Guid Lsass = new("ffa6861c-4461-4f59-8a41-578c39f3f23e");
    private static readonly Guid Schtasks = new("89ca78fd-b37c-4310-b3d3-81a023f83936");
    private const string Dump = @"fixture.exe -out C:\Temp\lsass.dmp";
    private const string Task = @"schtasks.exe /create /tn Fixture /tr C:\Fixture\job.exe /ru SYSTEM";

    private const string Hostile = "=cmd|'<img src=x onerror=fixture()>' ";

    [Fact]
    public async Task Process_rules_publish_admitted_4688_once_with_the_effective_user()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var f = await ProcessFixture.OpenAsync(ct);
        await f.RowsAsync("""
            update notification_channels set minimum_severity='medium' where kind='telegram';
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
            values(gen_random_uuid(),1,1,'telegram',true)
            """);
        string hostileCommand = Hostile + Dump + " " + new string('x', 350);
        var dump = await f.AddAsync(10, "dump-user", @"C:\Fixture\fixture.exe", hostileCommand);
        var task = await f.AddAsync(20, "task-user", @"C:\Windows\System32\schtasks.exe", Task);
        await f.AddAsync(30, "ordinary-user", @"C:\Windows\System32\notepad.exe", "notepad.exe C:\\Fixture\\notes.txt");
        await f.AddAsync(40, "filtered-user", @"C:\Windows\System32\schtasks.exe",
            Task + @" /TN TVInstallRestore C:\Fixture\TeamViewer_.exe");
        await f.AddAsync(41, "task-non-system", @"C:\Windows\System32\schtasks.exe", Task.Replace(" SYSTEM", " fixture-user"));
        await f.AddAsync(42, "windows-system", @"C:\Windows\System32\defrag.exe", "defrag.exe -c -h -o",
            parent: @"C:\Windows\System32\taskeng.exe");
        await f.AddAsync(43, "agent-system", @"C:\Windows\System32\auditpol.exe", "auditpol.exe /get /category:*",
            parent: @"C:\Program Files\SLI\Agent\SliAgent.exe");
        foreach (var (record, command, version) in new[] { (50, (string?)null, 2), (60, "", 2), (70, "-", 2), (80, Dump, 0) })
        {
            var missing = await f.AddAsync(record, "unknown-user", @"C:\Fixture\fixture.exe", command, version);
            string xml = (await f.RowsAsync("select representation->>'xml' as xml from public.event_source_representations_v2 where event_id=$1", missing[0].EventId)).Single().Text("xml")!;
            var mapped = SigmaEvent.Map(xml);
            string yaml = File.ReadAllText(Path.Combine(Path.GetDirectoryName(MigrationDirectory.Read().First().Path)!,
                "../sigma/starter/proc_creation_win_susp_lsass_dmp_cli_keywords.yml"));
            Assert.Equal("not_evaluable", SigmaRule.Compile(yaml).Evaluate(mapped.Fields, mapped.Unavailable).Status);
        }

        var processed = await SemanticProduction.ProcessSigma(f.Worker, ct);
        Assert.Equal(11, processed.Number("events"));
        Assert.Equal(2, processed.Number("jobs"));
        Assert.Equal(2, (await f.Production.ProcessRisk(f.Worker, ct, freshDetectionsOnly: true)).Number("published"));
        var findings = await f.RowsAsync("""
            select rule_code,source,target,severity,
                public.sigma_process_finding_command544(id,array[1::bigint]) as sigma_process_command,
                extract(epoch from (created_at::timestamptz-first_seen_utc::timestamptz))::float8 as latency_seconds
            from public.findings_active where rule_code like 'semantic.sigma.%' order by rule_code
            """);
        Assert.Collection(findings,
            row => {
                Assert.Equal("semantic.sigma." + Schtasks, row.Text("rule_code"));
                Assert.Equal(@"example.test\task-user", row.Text("target"));
                Assert.Equal("medium", row.Text("severity"));
                Assert.Contains("Fixture", ProblemPresentation.RuleMessage(row!.AsObject(), "next", "ru").Text("text"));
            },
            row => {
                Assert.Equal("semantic.sigma." + Lsass, row.Text("rule_code"));
                Assert.Equal(@"example.test\dump-user", row.Text("target"));
                Assert.Equal("high", row.Text("severity"));
                string command = row.Text("sigma_process_command")!;
                Assert.StartsWith(Hostile, command);
                Assert.Equal(300, command.Length);
                Assert.EndsWith("…", command);
                var observation = ProblemPresentation.RuleMessage(row!.AsObject(), "what", "ru").Text("text");
                Assert.Contains(ProcessFixture.Host, observation);
                Assert.Contains(@"example.test\dump-user", observation);
                Assert.Contains(command, observation);
                var columns = new[] { new JsonObject { ["path"] = "sigma_process_command", ["label"] = "Command" } };
                Assert.StartsWith("Command\r\n'=cmd|", ReportCsv.FromColumns(columns, [row.AsObject()]));
            });
        Assert.All(findings, row =>
        {
            Assert.Equal(ProcessFixture.Host, row.Text("source"));
            double seconds = row!["latency_seconds"]!.GetValue<double>();
            Assert.InRange(seconds, 0, 300);
            output.WriteLine($"{row.Text("rule_code")} event-to-problem latency {seconds:F3} s");
        });
        var deliveries = await f.RowsAsync("""
            select f.rule_code,o.channel,o.state,o.object_severity,o.delivery_reason
            from notification_outbox o
            join semantic_finding_publications p on p.scenario_id=o.object_id
            join findings f on f.id=p.finding_id
            order by f.rule_code
            """);
        Assert.Collection(deliveries,
            row => { Assert.Equal("semantic.sigma." + Schtasks, row.Text("rule_code")); Assert.Equal("medium", row.Text("object_severity")); },
            row => { Assert.Equal("semantic.sigma." + Lsass, row.Text("rule_code")); Assert.Equal("high", row.Text("object_severity")); });
        Assert.All(deliveries, row => {
            Assert.Equal("telegram", row.Text("channel"));
            Assert.Equal("pending", row.Text("state"));
            Assert.Equal("live", row.Text("delivery_reason"));
        });
        var denied = await f.RowsAsync("""
            select public.sigma_process_finding_command544(id,array[2::bigint]) as command
            from findings_active where rule_code=$1
            """, "semantic.sigma." + Lsass);
        Assert.Null(Assert.Single(denied)!["command"]);

        var evidence = await f.RowsAsync("select rule_id,document_json#>>'{evidence,native_id}' as native_id,document_json#>>'{evidence,scope,plugin_id}' as plugin from public.semantic_detection_matches order by rule_id");
        Assert.Collection(evidence,
            row => Assert.Equal(task[0].EventId.ToString(), row.Text("native_id")),
            row => Assert.Equal(dump[0].EventId.ToString(), row.Text("native_id")));
        Assert.All(evidence, row => Assert.Equal("sli.windows.ad-dc", row.Text("plugin")));

        // Replaying the same admitted native records must not add matches or jobs.
        await ShortEventAdmissionPostgresTests.WriteAsync(f.Database, dump, ct);
        await ShortEventAdmissionPostgresTests.WriteAsync(f.Database, task, ct);
        Assert.Equal(0, (await SemanticProduction.ProcessSigma(f.Worker, ct)).Number("jobs"));
        Assert.Equal(0, (await f.Production.ProcessRisk(f.Worker, ct)).Number("published"));
        Assert.Equal(2, (await f.RowsAsync("select * from public.sigma_live_hits433")).Count);

        await f.ToggleAsync(Lsass, false);
        await f.AddAsync(90, "disabled-user", @"C:\Fixture\fixture.exe", Dump);
        Assert.Equal(0, (await SemanticProduction.ProcessSigma(f.Worker, ct)).Number("jobs"));
        await f.ToggleAsync(Schtasks, false);
        await f.AddAsync(100, "both-disabled", @"C:\Windows\System32\schtasks.exe", Task);
        Assert.Empty(await f.RowsAsync("select * from public.sigma_live_inbox433"));

        await f.ToggleAsync(Lsass, true);
        await f.AddAsync(110, "before-reenable", @"C:\Fixture\fixture.exe", Dump);
        await f.ToggleAsync(Lsass, false);
        await f.ToggleAsync(Lsass, true);
        Assert.Equal(0, (await SemanticProduction.ProcessSigma(f.Worker, ct)).Number("jobs"));

        // A genuine stored event is insufficient without the worker's active binding.
        await f.RowsAsync("delete from public.finding_evidence_source_bindings where principal_name='sli_semantic_login' returning principal_name");
        await f.AddAsync(120, "denied-user", @"C:\Fixture\fixture.exe", Dump);
        Assert.Equal(0, (await SemanticProduction.ProcessSigma(f.Worker, ct)).Number("events"));
        Assert.Equal(2, (await f.RowsAsync("select * from public.findings_active where rule_code like 'semantic.sigma.%'")).Count);
    }

    [Fact]
    public async Task Process_catalog_upgrade_preserves_deferred_provenance_and_operator_choices()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var f = await ProcessFixture.OpenAsync(ct, throughVersion: 543);
        async Task AssertMigration(int version, string name)
        {
            var current = (await f.RowsAsync("select version,name from schema_migrations order by version desc limit 1")).Single();
            Assert.Equal(version, current.Number("version"));
            Assert.Equal(name, current.Text("name"));
        }

        await AssertMigration(543, "problem_queue_rows");
        var hidden = new Guid("7b449a5e-1db5-4dd0-a2dc-4e3a67282538");
        await f.AddAccountAsync(200, "first-hidden$");
        await f.AddAccountAsync(210, "second-hidden$");
        Assert.Equal(1, (await SemanticProduction.ProcessSigma(f.Worker, ct)).Number("jobs"));
        Assert.Equal(1, (await f.Production.ProcessRisk(f.Worker, ct)).Number("published"));
        var deferred = (await f.RowsAsync("select document from public.sigma_live_hits433 where document is not null")).Single()!["document"]!;
        string originalManifest = deferred.Text("manifest_sha256")!;

        string migration = MigrationDirectory.Read().Single(item => item.Version == 544).Path;
        await f.Database.Pg.ApplyFileAsync(migration, null, ct);
        await AssertMigration(544, "sigma_process_live");
        Assert.True(JsonNode.DeepEquals(deferred,
            (await f.RowsAsync("select document from public.sigma_live_hits433 where document is not null")).Single()!["document"]));
        Assert.Equal(originalManifest, (await f.RowsAsync("select manifest_sha256 from public.sigma_starter433() where rule_id=$1", hidden)).Single().Text("manifest_sha256"));
        Assert.NotEqual(originalManifest, (await f.RowsAsync("select manifest_sha256 from public.sigma_starter433() where rule_id=$1", Lsass)).Single().Text("manifest_sha256"));

        // The old document remains pinned to its original catalog. Expanding
        // the library must not turn the next hourly flush into a worker failure.
        await f.RowsAsync("update public.sigma_live_hits433 set hour=hour-interval '1 hour' returning event_id");
        await f.AddAsync(220, "process-before-rollback", @"C:\Fixture\fixture.exe", Dump);
        Assert.Equal(2, (await SemanticProduction.ProcessSigma(f.Worker, ct)).Number("jobs"));
        Assert.Equal(2, (await f.Production.ProcessRisk(f.Worker, ct)).Number("published"));
        var oldMatches = await f.RowsAsync("select document_json->>'manifest_sha256' as manifest from public.semantic_detection_matches where rule_id=$1", hidden.ToString());
        Assert.Equal(2, oldMatches.Count);
        Assert.All(oldMatches, row => Assert.Equal(originalManifest, row.Text("manifest")));

        await f.ToggleAsync(Lsass, false);
        await f.ToggleAsync(hidden, false);
        var oldChoices = await f.RowsAsync("select rule_id,enabled,enabled_at,manifest_sha256 from public.sigma_live_rules433 where rule_id not in ($1,$2) order by rule_id", Lsass, Schtasks);
        await f.AddAsync(230, "queued-before-rollback", @"C:\Windows\System32\schtasks.exe", Task);
        await f.Database.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        Assert.All(await f.RowsAsync("select enabled from public.sigma_live_rules433 where rule_id in ($1,$2)", Lsass, Schtasks), row => Assert.False(row.Flag("enabled")));
        await AssertMigration(543, "problem_queue_rows");
        var rolledBack = await f.RowsAsync("select rule_id from public.sigma_live_list433()");
        Assert.Contains(rolledBack, row => row.Text("rule_id") == hidden.ToString());
        Assert.DoesNotContain(rolledBack, row => row.Text("rule_id") == Lsass.ToString() || row.Text("rule_id") == Schtasks.ToString());
        await f.ToggleAsync(Lsass, true, expected: false);
        await f.ToggleAsync(Schtasks, true, expected: false);
        Assert.Empty(await f.RowsAsync("select * from public.sigma_live_inbox433"));
        await f.AddAsync(240, "during-rollback", @"C:\Windows\System32\schtasks.exe", Task);
        Assert.Equal(0, (await SemanticProduction.ProcessSigma(f.Worker, ct)).Number("events"));
        Assert.Equal(0, (await f.Production.ProcessRisk(f.Worker, ct)).Number("published"));
        Assert.Equal(3, (await f.RowsAsync("select * from public.findings_active where rule_code like 'semantic.sigma.%'")).Count);
        Assert.Equal(3, (await f.RowsAsync("select * from public.sigma_live_hits433")).Count);

        await f.Database.Pg.ApplyFileAsync(migration, null, ct);
        await AssertMigration(544, "sigma_process_live");
        var reinstalled = await f.RowsAsync("select rule_id from public.sigma_live_list433()");
        Assert.Contains(reinstalled, row => row.Text("rule_id") == Lsass.ToString());
        Assert.Contains(reinstalled, row => row.Text("rule_id") == Schtasks.ToString());
        Assert.False((await f.RowsAsync("select enabled from public.sigma_live_rules433 where rule_id=$1", Lsass)).Single().Flag("enabled"));
        Assert.True((await f.RowsAsync("select enabled from public.sigma_live_rules433 where rule_id=$1", Schtasks)).Single().Flag("enabled"));
        Assert.True(JsonNode.DeepEquals(oldChoices,
            await f.RowsAsync("select rule_id,enabled,enabled_at,manifest_sha256 from public.sigma_live_rules433 where rule_id not in ($1,$2) order by rule_id", Lsass, Schtasks)));
        await f.AddAsync(250, "after-reapply", @"C:\Windows\System32\schtasks.exe", Task);
        Assert.Equal(1, (await SemanticProduction.ProcessSigma(f.Worker, ct)).Number("jobs"));
        Assert.Equal(1, (await f.Production.ProcessRisk(f.Worker, ct)).Number("published"));
        var finding = Assert.Single(await f.RowsAsync("select target from public.findings_active where rule_code=$1", "semantic.sigma." + Schtasks));
        Assert.Equal(@"example.test\after-reapply", finding.Text("target"));
    }

    private sealed class ProcessFixture : IAsyncDisposable
    {
        internal const string Host = "sigma-process-dc.example.test";
        internal readonly SqlPostgresFixture Database = new();
        private readonly (Guid Agent, Guid Host, long Server, long Domain) dc = (Guid.NewGuid(), Guid.NewGuid(), 941001, 1);
        private CancellationToken ct;
        internal NpgsqlConnection Owner = null!, Worker = null!;
        private NpgsqlConnection api = null!;
        private PasswordProducerRuntime runtime = null!;
        internal SemanticProduction Production = null!;

        internal static async Task<ProcessFixture> OpenAsync(CancellationToken ct, int? throughVersion = null)
        {
            var f = new ProcessFixture { ct = ct };
            try
            {
                await f.Database.StartAsync(ct, throughVersion);
                f.Owner = await f.Database.Pg.OpenAsync(ct);
                f.runtime = PasswordProducerRuntime.Create(name => name == "ADLOG_SEMANTIC_WORKER_DSN" ? f.Database.Dsn("sli_semantic_login") : null,
                    _ => throw new InvalidOperationException());
                f.Worker = await f.runtime.OpenAsync(ct);
                f.api = new NpgsqlConnection(f.Database.Dsn("adlog_user")); await f.api.OpenAsync(ct);
                f.Production = new SemanticProduction(f.runtime, new(true, true, false, true, false, false), SemanticRuntimeSettings.FindingsMode, 16);
                await PostCollectionPostgres.Sql(f.Owner, "update public.plugin_installations_v1 set desired_activation='enabled_manual',component_runtime='running' where plugin_id='sli.sigma'", ct);
                await ShortEventAdmissionPostgresTests.RegisterDcAsync(f.Owner, f.dc.Agent, f.dc.Host, f.dc.Server, f.dc.Domain,
                    Host, "Security", ct, completePolicy: true);
                await PostCollectionPostgres.Sql(f.Owner, "insert into log_sources(name) values('Security') on conflict do nothing", ct);
                await f.RowsAsync("""
                    insert into finding_evidence_source_bindings(principal_oid,principal_name,installation_id,plugin_id,
                        source_instance_id,source_generation,collection_scope_id,storage_kind,log_source_id,agent_id)
                    select oid,rolname,installation_id,'sli.windows.ad-dc',$1,$1,'','core_event',
                        (select id from log_sources where name='Security'),$2
                    from pg_roles cross join semantic_default_installation where rolname='sli_semantic_login'
                    """, f.dc.Host.ToString(), f.dc.Agent);
                return f;
            }
            catch { await f.DisposeAsync(); throw; }
        }

        internal async Task<ShortEventRow[]> AddAsync(int record, string account, string image, string? command, int version = 2, string parent = @"C:\Windows\System32\cmd.exe")
        {
            var fields = new Dictionary<string, string> {
                ["NewProcessName"] = image, ["NewProcessId"] = "0x1000", ["ProcessId"] = "0x2000",
                ["SubjectUserName"] = "creator-user", ["SubjectDomainName"] = "CREATOR",
                ["SubjectUserSid"] = "S-1-5-21-100000001-200000002-300000003-500",
                ["SubjectLogonId"] = "0x3000", ["TargetLogonId"] = "0x4000",
                ["ParentProcessName"] = parent, ["MandatoryLabel"] = "S-1-16-8192"
            };
            if (command is not null) fields["CommandLine"] = command;
            var rows = await ShortEventAdmissionPostgresTests.SeedAsync(Owner, ct, eventKinds: [4688], registered: dc,
                packetId: Guid.NewGuid(), sequence: record, firstRecordId: record, hostName: Host,
                nativeAccounts: [account], nativeFields: fields, nativeVersion: version, occurredAt: DateTimeOffset.UtcNow);
            await ShortEventAdmissionPostgresTests.WriteAsync(Database, rows, ct);
            return rows;
        }

        internal async Task AddAccountAsync(int record, string account, int count = 1)
        {
            var rows = await ShortEventAdmissionPostgresTests.SeedAsync(Owner, ct, eventKinds: Enumerable.Repeat(4720, count).ToArray(), registered: dc,
                packetId: Guid.NewGuid(), sequence: record, firstRecordId: record, hostName: Host,
                nativeAccounts: Enumerable.Repeat(account, count).ToArray(), nativeVersion: 0);
            await ShortEventAdmissionPostgresTests.WriteAsync(Database, rows, ct);
        }

        internal async Task ToggleAsync(Guid rule, bool enabled, bool expected = true)
        {
            await using var command = new NpgsqlCommand("select public.sigma_live_toggle433($1,$2,'fixture-admin')", api);
            command.Parameters.AddWithValue(rule); command.Parameters.AddWithValue(enabled);
            Assert.Equal(expected, await command.ExecuteScalarAsync(ct));
        }

        internal async Task<JsonArray> RowsAsync(string sql, params object?[] values)
        {
            await using var tx = await Owner.BeginTransactionAsync(ct);
            var rows = await new SemanticSession(Owner, tx).QueryAsync(sql, ct, values);
            await tx.CommitAsync(ct); return rows;
        }

        public async ValueTask DisposeAsync()
        {
            if (api is not null) await api.DisposeAsync();
            if (Worker is not null) await Worker.DisposeAsync();
            if (runtime is not null) await runtime.DisposeAsync();
            if (Owner is not null) await Owner.DisposeAsync();
            await Database.DisposeAsync();
        }
    }
}
