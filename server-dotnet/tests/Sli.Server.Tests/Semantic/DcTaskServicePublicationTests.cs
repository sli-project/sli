using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Consumer;
using Sli.Server.Agents.Ingress;
using Sli.Server.Infrastructure;
using Sli.Server.Notifications;
using Sli.Server.Problems;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Problems;
using Sli.Server.Tests.Storage;
using Xunit;
using HomePeriodSql = Sli.Server.Domains.HomePeriodSql;
using HomePresentation = Sli.Server.Domains.HomePresentation;
using HomeSummaryRepository = Sli.Server.Domains.HomeSummaryRepository;

namespace Sli.Server.Tests.Semantic;

[Collection("Semantic producer environment")]
public sealed class DcTaskServicePublicationTests(ITestOutputHelper output)
{
    [Fact]
    public async Task Attested_dc_catalog_events_reach_the_live_outbox_before_history_runs()
    {
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission();
        environment.Set("SLI_PLUGIN_LOCK_DIR", Path.Combine(
            PostCollectionPostgres.Repository(), "config/plugin_packages/v3"));
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        int previousVersion = MigrationDirectory.Read().Last(migration => migration.Version < 536).Version;
        await fixture.RollbackAfterAsync(previousVersion, ct);
        await fixture.Pg.ApplyFileAsync(MigrationDirectory.Read(536).First().Path, null, ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, """
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
            select '00000000-0000-4000-8000-000000000536',id,id,'telegram',true
            from auth_users where username='platform-owner';
            """, ct);

        var dc = (ShortEventAdmissionPostgresTests.Agent, ShortEventAdmissionPostgresTests.Agent, 900001L, 1L);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, dc.Item1, dc.Item2, dc.Item3, dc.Item4,
            "dc.example.test", "Security", ct, "System");
        var admitted = DateTimeOffset.UtcNow.AddSeconds(-3);
        async Task Admit(int kind, int sequence, Dictionary<string, string> fields, double lateHours = 0)
        {
            var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [kind],
                registered: dc, eventChannel: kind == 7045 ? "System" : "Security", packetId: Guid.NewGuid(),
                sequence: sequence, firstRecordId: sequence, nativeFields: fields,
                occurredAt: admitted.AddHours(-lateHours).AddSeconds(kind == 4699 ? -8 : -10), allocatedAt: [admitted]);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
        }
        await Admit(4698, 1, new() { ["TaskName"] = "Fixture Task", ["SubjectUserName"] = "fixture-operator" });
        await Admit(4699, 2, new() { ["TaskName"] = "Fixture Task", ["SubjectUserName"] = "fixture-operator" });
        await Admit(4697, 3, new() { ["ServiceName"] = "Fixture Security Service" });
        await Admit(7045, 4, new() { ["ServiceName"] = "Fixture System Service" });
        await Admit(4698, 5, new() { ["TaskName"] = @"\Microsoft\Windows\Fixture", ["SubjectUserName"] = "DC$" });
        var historyHost = Guid.NewGuid();
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, historyHost, historyHost, 900002, 1,
            "history.example.test", "Security", ct, history: true);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            eventKinds: [4698], registered: (historyHost, historyHost, 900002L, 1L), packetId: Guid.NewGuid(),
            firstRecordId: 6, hostName: "history.example.test", history: true,
            occurredAt: admitted.AddSeconds(-10), allocatedAt: [admitted],
            nativeFields: new Dictionary<string, string> { ["TaskName"] = "Fixture History Task" }), ct);

        await using var runtime = PasswordProducerRuntime.Create(name => name == "ADLOG_SEMANTIC_WORKER_DSN"
            ? fixture.Dsn("sli_semantic_login") : null, _ => throw new InvalidOperationException());
        var settings = SemanticRuntimeSettings.Read(Environment.GetEnvironmentVariable);
        await using (var pump = new SemanticOutboxPump(runtime, settings, SemanticRuntimeSettings.FindingsMode,
            16, null, new(), ct))
        {
            await pump.Ready;
            await pump.StopAsync();
        }
        await using var live = new NpgsqlCommand("""
            select (select count(*) from findings)=3
              and (select count(*) from notification_outbox where channel='telegram' and state='pending'
                  and delivery_reason='live' and created_at>=@admitted
                  and created_at<@admitted+interval '30 seconds')=3
              and (select count(*) from findings where target in
                  ('Fixture Task','Fixture Security Service','Fixture System Service'))=3
            """, owner);
        live.Parameters.AddWithValue("admitted", admitted);
        var published = await live.ExecuteScalarAsync(ct);
        if (published is not true)
            await fixture.AssertNoSqlErrorsAsync(ct);
        Assert.Equal(true, published);
        await using (var timings = new NpgsqlCommand("""
            select e.event_kind,
                extract(epoch from n.normalized_at-@admitted)::float8,
                extract(epoch from j.created_at-@admitted)::float8,
                extract(epoch from s.created_at-@admitted)::float8,
                extract(epoch from f.created_at-@admitted)::float8,
                extract(epoch from o.created_at-@admitted)::float8
            from notification_outbox o
            join semantic_finding_publications p on p.scenario_id=o.publication_scenario_id
            join findings f on f.id=p.finding_id
            join semantic_security_scenarios s on s.scenario_id=p.scenario_id
            join semantic_risk_evaluation_jobs j on j.job_id=p.first_job_id
            join canonical_action_evidence a on a.canonical_action_id=j.canonical_action_id
            join normalized_events n on n.normalized_event_id=a.normalized_event_id
            join finding_event_copies337 e on e.finding_id=f.id and e.event_id=n.source_event_id
            where o.channel='telegram' and o.delivery_reason='live'
            order by e.event_kind
            """, owner))
        {
            timings.Parameters.AddWithValue("admitted", admitted);
            await using var rows = await timings.ExecuteReaderAsync(ct);
            foreach (int kind in new[] { 4697, 4698, 7045 })
            {
                Assert.True(await rows.ReadAsync(ct));
                Assert.Equal(kind, rows.GetInt32(0));
                Assert.InRange(rows.GetDouble(5), 0, 30);
                output.WriteLine(FormattableString.Invariant(
                    $"{kind} after simulated admission in seconds | normalization {rows.GetDouble(1):F2} | risk job {rows.GetDouble(2):F2} | scenario {rows.GetDouble(3):F2} | finding {rows.GetDouble(4):F2} | Telegram outbox {rows.GetDouble(5):F2}"));
            }
            Assert.False(await rows.ReadAsync(ct));
        }

        await using var worker = await runtime.OpenAsync(ct);
        var production = new SemanticProduction(runtime, settings, SemanticRuntimeSettings.FindingsMode, 16);
        await SemanticProducerBackfill.RunAsync(worker, SemanticRuntimeSettings.FindingsMode, 16, ct);
        Assert.Equal(0, (await production.ProcessOutbox(worker, ct)).Number("failed"));
        var history = await production.ProcessRisk(worker, ct);
        Assert.Equal(0, history.Number("failed"));
        Assert.Equal(1, history.Number("published"));
        await using var final = new NpgsqlCommand("""
            select (select count(*) from findings)=4
              and not exists(select 1 from findings where repeat_count<>0)
              and (select count(*) from notification_outbox where delivery_reason='live')=3
              and (select count(*) from notification_outbox where delivery_reason='history_import' and state='cancelled')=1
            """, owner);
        Assert.Equal(true, await final.ExecuteScalarAsync(ct));

        // The server was off for two hours. The event must not wait for the recovery scan.
        await Admit(4698, 7, new() { ["TaskName"] = "Fixture Late Task", ["SubjectUserName"] = "fixture-operator" }, lateHours: 2);
        await SemanticProducerBackfill.RunAsync(worker, SemanticRuntimeSettings.FindingsMode, 16, ct);
        Assert.Equal(0, (await production.ProcessOutbox(worker, ct)).Number("failed"));
        await using var late = new NpgsqlCommand("""
            select count(*) from semantic_risk_evaluation_jobs j join canonical_actions a using(canonical_action_id)
            where a.occurred_at_utc<now()-interval '1 hour' and j.evaluation_status='queued'
            """, owner);
        Assert.Equal(1L, await late.ExecuteScalarAsync(ct));
        Assert.Equal(1, (await production.ProcessRisk(worker, ct, backlogOnly: true)).Number("published"));
        await using var problem = new NpgsqlCommand("select count(*) from findings where target='Fixture Late Task'", owner);
        Assert.Equal(1L, await problem.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task Signed_dc_task_creations_survive_the_upgrade_and_quick_deletion()
    {
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission();
        string repository = PostCollectionPostgres.Repository();
        environment.Set("SLI_PLUGIN_LOCK_DIR", Path.Combine(repository, "config/plugin_packages/v3"));
        environment.Set("SLI_PLUGIN_RUNTIME_DIR", null);
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 524);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        environment.Set("ADLOG_POSTGRES_IMPORT_QUEUE_LOCK", Path.Combine(fixture.Pg.Root, "post-collection.lock"));
        await PostCollectionPostgres.Sql(owner, """
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
            select '00000000-0000-4000-8000-000000002405',id,id,'telegram',true
            from auth_users where username='platform-owner';
            """, ct);

        var agent = AdDcImportPerformanceTests.Agent;
        var host = AdDcImportPerformanceTests.Host;
        string source = AdDcImportPerformanceTests.Source;
        var now = Iso8601.Truncate(DateTimeOffset.UtcNow);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var peer = new CertificateRequest("CN=synthetic.example.test", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        string fingerprint = Convert.ToHexStringLower(SHA256.HashData(key.ExportSubjectPublicKeyInfo()));
        await AdDcImportPerformanceTests.SeedAsync(owner, fixture.Pg.Root, peer, ct, fingerprint);
        var connections = new TestReadConnection(fixture.Dsn("adlog_user"));
        await using var app = await connections.OpenAsync(ct);
        await using var direct = new DirectAdDcRuntime(NpgsqlDataSource.Create(fixture.Dsn("sli_storage_login")),
            Path.Combine(repository, "config/event_catalog.json"));
        var consumer = new AgentWorkstationInboxConsumer(connections, direct);
        var ingress = new AgentPacketService(TimeProvider.System,
            AgentInboxLimits.FromEnvironment(_ => null) with { FreeDiskBytes = () => long.MaxValue },
            new AgentIngressDiagnostics(fixture.Pg.Root, NullLogger<AgentIngressDiagnostics>.Instance, TimeProvider.System));
        var catalog = EventCatalog.Load();
        var policy = AgentAdDcValidator.NormalizePolicy(new JsonObject {
            ["source_name"] = source, ["connect_address"] = source,
            ["channels"] = new JsonObject { ["Security"] = true, ["System"] = true, ["Directory Service"] = true }
        }, false);
        var signer = new EcdsaPacketSigner(key);
        CapturedPosition? position = null;
        await using var runtime = PasswordProducerRuntime.Create(name => name == "ADLOG_SEMANTIC_WORKER_DSN"
            ? fixture.Dsn("sli_semantic_login") : null, _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(Environment.GetEnvironmentVariable),
            SemanticRuntimeSettings.FindingsMode, 16);

        async Task Publish(string name, int sequence, bool history = false)
        {
            var created = history ? now.AddHours(-1) : now.AddSeconds(-60 + sequence * 5);
            int record = history ? 101 : sequence * 2 - 1;
            var log = new TaskEventLog([
                TaskEvent(4698, record, created, source, name),
                TaskEvent(4699, record + 1, created.AddSeconds(2), source, name)
            ]);
            var capturePolicy = policy.DeepClone().AsObject();
            if (history) capturePolicy["initial_read_hours"] = "all";
            var module = new AdDcModule(host.ToString("D"), AdDcConfig.Parse(capturePolicy, catalog), log, catalog);
            var sample = Assert.IsType<Sample>(module.Collect(history ? null : position, now, "Security").Sample);
            if (history)
            {
                string before = Iso8601.Format(now.AddMinutes(-30));
                capturePolicy["history_before_utc"] = before;
                await using var assignment = new NpgsqlCommand("""
                    update sli_agents set assigned_modules=assigned_modules || jsonb_build_array(jsonb_build_object(
                        'module_id','sli.windows.ad-dc-history','enabled',true,'config',@config::jsonb)) where id=@agent
                    """, owner);
                assignment.Parameters.AddWithValue("agent", agent);
                assignment.Parameters.AddWithValue("config", capturePolicy.ToJsonString());
                Assert.Equal(1, await assignment.ExecuteNonQueryAsync(ct));
                var cursor = JsonNode.Parse(sample.CursorAfter.Token)!;
                cursor["channels"]!["Security"]!["before_utc"] = before;
                sample = sample with { ModuleId = AgentAdDcValidator.History,
                    CursorAfter = new Cursor("bookmark", CanonicalJson.Serialize(cursor)) };
            }
            var packet = Packets.Make(signer, agent.ToString("D"), sequence, sample, now);
            await using (var tx = await app.BeginTransactionAsync(ct))
            {
                await using var held = new NpgsqlCommand("select id from sli_agents where id=@agent for no key update", app, tx);
                held.Parameters.AddWithValue("agent", agent);
                Assert.Equal(agent, await held.ExecuteScalarAsync(ct));
                var receipt = await ingress.ReceiveAsync(app, tx, new(agent, host, fingerprint, "active"), peer, packet.ToJson(), ct);
                Assert.True(receipt.Text("status") == "committed", receipt.ToJsonString());
                await tx.CommitAsync(ct);
            }
            if (!history) position = new(sample.Generation, sample.CursorAfter);
            var imported = await consumer.RunOnceAsync(app, 1, ct);
            Assert.Empty(imported.PendingReasons);
            Assert.Equal(1, imported.Imported);
            await using (var events = new NpgsqlCommand("""
                select exists(select 1 from event_hot where event_record_id=@record and event_kind=4698
                    and actor='S-1-5-21-100000001-200000002-300000003-500'
                    and fields=jsonb_build_object('TaskName',@name,'task_user','SYSTEM',
                        'task_command',@command,'task_arguments','/c exit 0'))
                    and exists(select 1 from event_hot where event_record_id=@record+1 and event_kind=4699
                        and time_created_utc=@deleted and fields->>'TaskName'=@name)
                """, owner))
            {
                events.Parameters.AddWithValue("record", record);
                events.Parameters.AddWithValue("name", name);
                events.Parameters.AddWithValue("command", @"C:\Windows\System32\cmd.exe");
                events.Parameters.AddWithValue("deleted", created.AddSeconds(2));
                Assert.Equal(true, await events.ExecuteScalarAsync(ct));
            }
            Assert.True((await SemanticProducerBackfill.RunAsync(worker, SemanticRuntimeSettings.FindingsMode, 16, ct))
                .Number(history ? "backfill_queued" : "live_queued") > 0);
            var normalized = await production.ProcessOutbox(worker, ct, prioritizeLive: true);
            Assert.Equal(0, normalized.Number("failed"));
            Assert.True(normalized.Number("completed") > 0);
            var risk = await production.ProcessRisk(worker, ct, freshDetectionsOnly: !history, backlogOnly: history);
            if (risk.Number("failed") > 0) await fixture.AssertNoSqlErrorsAsync(ct);
            Assert.True(risk.Number("failed") == 0, risk.ToJsonString());
        }

        async Task<(long Id, string Name, long Repeats, long Notifications)[]> ReadFindings()
        {
            await using var query = new NpgsqlCommand("""
                select f.id,f.target,f.repeat_count,count(j.id),
                    coalesce(bool_and(j.state='pending' and j.channel='telegram' and j.delivery_reason='live'
                        and j.created_at between f.first_seen_utc::timestamptz and f.first_seen_utc::timestamptz + interval '5 minutes')
                        filter(where j.id is not null),false)
                from findings f join semantic_finding_publications p on p.finding_id=f.id
                left join notification_outbox j on j.publication_scenario_id=p.scenario_id
                where f.rule_code='semantic.security.dc_scheduled_task_created'
                group by f.id order by f.id
                """, owner);
            var rows = new List<(long, string, long, long)>();
            await using var reader = await query.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                Assert.True(reader.GetBoolean(4));
                rows.Add((reader.GetInt64(0), reader.GetString(1), reader.GetInt64(2), reader.GetInt64(3)));
            }
            return rows.ToArray();
        }

        const string firstTask = @"\Fixture Task One";
        const string secondTask = @"\Fixture Task Two";
        const string thirdTask = @"\Fixture Task Three";
        const string historicalTask = @"\Fixture Historical Task";
        await Publish(firstTask, 1);
        var first = Assert.Single(await ReadFindings());
        Assert.Equal((firstTask, 0L, 1L), (first.Name, first.Repeats, first.Notifications));
        var upgrades = MigrationDirectory.Read(525).Where(migration => migration.Version <= 534).ToArray();
        foreach (var upgrade in upgrades.Where(migration => migration.Version <= 530))
            await fixture.Pg.ApplyFileAsync(upgrade.Path, null, ct);
        await Publish(secondTask, 2);
        var both = await ReadFindings();
        Assert.Equal(2, both.Length);
        Assert.Equal(first, both[0]);
        Assert.Equal((secondTask, 0L, 1L), (both[1].Name, both[1].Repeats, both[1].Notifications));
        foreach (var upgrade in upgrades.Where(migration => migration.Version > 530))
            await fixture.Pg.ApplyFileAsync(upgrade.Path, null, ct);
        await Publish(thirdTask, 3);
        var all = await ReadFindings();
        Assert.Equal(3, all.Length);
        Assert.Equal(both, all.Take(2));
        Assert.Equal((thirdTask, 0L, 1L), (all[2].Name, all[2].Repeats, all[2].Notifications));
        await Publish(secondTask, 4);
        Assert.Equal(new[] { first, (both[1].Id, secondTask, 1L, 1L), all[2] }, await ReadFindings());

        await Publish(historicalTask, 1, history: true);
        await using var historical = new NpgsqlCommand("""
            select j.delivery_reason,j.state from findings f join semantic_finding_publications p on p.finding_id=f.id
            join notification_outbox j on j.publication_scenario_id=p.scenario_id
            where f.target=@name and f.rule_code='semantic.security.dc_scheduled_task_created' and j.channel='telegram'
            """, owner);
        historical.Parameters.AddWithValue("name", historicalTask);
        await using var row = await historical.ExecuteReaderAsync(ct);
        Assert.True(await row.ReadAsync(ct));
        Assert.Equal("history_import", row.GetString(0));
        Assert.Equal("cancelled", row.GetString(1));
        Assert.False(await row.ReadAsync(ct));
    }

    private static EventRow TaskEvent(int kind, int record, DateTimeOffset at, string source, string name)
    {
        var content = new XElement("Data", new XAttribute("Name", "TaskContent"), """
            <Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <Principals><Principal id="fixture"><UserId>SYSTEM</UserId></Principal></Principals>
              <Actions Context="fixture"><Exec><Command>C:\Windows\System32\cmd.exe</Command><Arguments>/c exit 0</Arguments></Exec></Actions>
            </Task>
            """);
        string xml = $"""
            <Event xmlns="{EventXml.Namespace}"><System>
              <Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>{kind}</EventID>
              <Version>{(kind == 4698 ? 1 : 0)}</Version>
              <EventRecordID>{record}</EventRecordID><TimeCreated SystemTime="{Iso8601.Format(at)}"/>
              <Channel>Security</Channel><Computer>{source}</Computer>
            </System><EventData>
              <Data Name="SubjectUserSid">S-1-5-21-100000001-200000002-300000003-500</Data>
              <Data Name="SubjectUserName">Administrator</Data><Data Name="SubjectDomainName">example.test</Data>
              <Data Name="TaskName">{name}</Data>{(kind == 4698 ? content.ToString(SaveOptions.DisableFormatting) : "")}
            </EventData></Event>
            """;
        return new(xml, $"<Bookmark Channel='Security' RecordId='{record}' IsCurrent='true'/>");
    }

    private sealed class TaskEventLog(EventRow[] events) : IEventLogSource
    {
        public SourceBatch Read(string channel, ChannelProgress progress, int limit) => new(events);
    }

    [Fact]
    public async Task Dc_registry_change_blocks_publication_until_eligible_retry()
    {
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission();
        environment.Set("SLI_PLUGIN_LOCK_DIR", Path.Combine(
            PostCollectionPostgres.Repository(), "config/plugin_packages/v3"));
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, """
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
            select '00000000-0000-4000-8000-000000002401',id,id,'telegram',true
            from auth_users where username='platform-owner';
            """, ct);
        var records = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [4698],
            nativeFields: new Dictionary<string, string> { ["TaskName"] = "SyntheticRacingRegistry" });
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, records, ct);
        await using var runtime = PasswordProducerRuntime.Create(name => name == "ADLOG_SEMANTIC_WORKER_DSN"
            ? fixture.Dsn("sli_semantic_login") : null, _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(Environment.GetEnvironmentVariable),
            SemanticRuntimeSettings.FindingsMode, 16);
        await SemanticProducerBackfill.RunAsync(worker, SemanticRuntimeSettings.FindingsMode, 16, ct);
        Assert.Equal(1, (await production.ProcessOutbox(worker, ct)).Number("completed"));

        await using var reassignment = await owner.BeginTransactionAsync(ct);
        await using (var disable = new NpgsqlCommand("update public.servers set is_active=false where id=900001", owner, reassignment))
            Assert.Equal(1, await disable.ExecuteNonQueryAsync(ct));
        var attempt = production.ProcessRisk(worker, ct, freshDetectionsOnly: true);
        bool waitedForServer = false;
        var deadline = DateTimeOffset.UtcNow.AddSeconds(8);
        await using (var blocked = new NpgsqlCommand("select pg_backend_pid()=any(pg_blocking_pids(@worker))", owner, reassignment))
        {
            blocked.Parameters.AddWithValue("worker", worker.ProcessID);
            while (!attempt.IsCompleted && DateTimeOffset.UtcNow < deadline)
            {
                if (await blocked.ExecuteScalarAsync(ct) is true)
                {
                    waitedForServer = true;
                    break;
                }
                await Task.Delay(25, ct);
            }
        }
        await reassignment.CommitAsync(ct);
        var denied = await attempt;
        Assert.True(waitedForServer);
        Assert.Equal(1, denied.Number("failed"));
        Assert.Equal(0, denied.Number("published"));
        await using (var absent = new NpgsqlCommand("""
            select not has_function_privilege('adlog_semantic_worker','public.lock_dc_catalog_host401(bigint,bigint)','execute')
              and not has_column_privilege('adlog_storage_owner','public.servers','is_active','update')
              and not has_schema_privilege('adlog_user','public','create')
              and not exists(select 1 from public.semantic_finding_publications)
              and not exists(select 1 from public.notification_outbox)
            """, owner))
            Assert.Equal(true, await absent.ExecuteScalarAsync(ct));

        await PostCollectionPostgres.Sql(owner, """
            update public.servers set is_active=true where id=900001;
            update public.semantic_risk_evaluation_jobs set available_at=now() where evaluation_status='failed';
            """, ct);
        var retried = await production.ProcessRisk(worker, ct);
        Assert.Equal(0, retried.Number("queued"));
        Assert.Equal(1, retried.Number("published"));
        await using var verified = new NpgsqlCommand("""
            select (select count(*) from public.semantic_risk_evaluation_jobs)=1
              and (select count(*) from public.semantic_finding_publications)=1
              and (select count(*) from public.finding_event_copies337)=1
              and (select count(*) from public.notification_outbox where state='pending')=1
            """, owner);
        Assert.Equal(true, await verified.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task Scope_disabled_policy_and_history_apply_before_live_delivery()
    {
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission();
        environment.Set("SLI_PLUGIN_LOCK_DIR", Path.Combine(
            PostCollectionPostgres.Repository(), "config/plugin_packages/v3"));
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, """
            insert into forests(id,name) values(901,'synthetic-forest.example.test');
            insert into domains(id,forest_id,fqdn) values(901,901,'synthetic-scope.example.test');
            update semantic_policy_admission set enabled=false,updated_by='synthetic:operator'
            where policy_id='l1-dc-service-installed';
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
            select '00000000-0000-4000-8000-000000001401',id,id,'telegram',true
            from auth_users where username='platform-owner';
            """, ct);
        var nativeTask = new Dictionary<string, string> { ["TaskName"] = "EquivalentSyntheticTask" };
        var live = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [4698, 4624],
            nativeFields: nativeTask);
        var secondHost = Guid.NewGuid();
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, secondHost, secondHost, 900901, 901,
            "dc-901.example.test", "Security", ct, history: true);
        var history = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [4698],
            registered: (secondHost, secondHost, 900901, 901), packetId: Guid.NewGuid(), firstRecordId: 4,
            hostName: "dc-901.example.test", nativeFields: nativeTask, history: true,
            occurredAt: DateTimeOffset.UtcNow.AddHours(-1));
        var disabled = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [4697],
            registered: (secondHost, secondHost, 900901, 901), packetId: Guid.NewGuid(), firstRecordId: 5,
            hostName: "dc-901.example.test", nativeFields: new Dictionary<string, string> {
                ["ServiceName"] = "DisabledSyntheticService", ["ServiceFileName"] = "synthetic-inert-file.fixture"
            });
        var unverified = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [4698],
            registered: (secondHost, secondHost, 900901, 901), packetId: Guid.NewGuid(), sequence: 2,
            firstRecordId: 6, hostName: "dc-901.example.test");
        var inactiveHost = Guid.NewGuid();
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, inactiveHost, inactiveHost, 900902, 901,
            "dc-902.example.test", "Security", ct);
        var inactive = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [4698],
            registered: (inactiveHost, inactiveHost, 900902, 901), packetId: Guid.NewGuid(), firstRecordId: 7,
            hostName: "dc-902.example.test", nativeFields: nativeTask);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture,
            live.Concat(history).Concat(disabled).Concat(unverified).Concat(inactive).ToArray(), ct);

        await using var runtime = PasswordProducerRuntime.Create(name => name == "ADLOG_SEMANTIC_WORKER_DSN"
            ? fixture.Dsn("sli_semantic_login") : null, _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(Environment.GetEnvironmentVariable),
            SemanticRuntimeSettings.FindingsMode, 16);
        var backfill = await SemanticProducerBackfill.RunAsync(worker, SemanticRuntimeSettings.FindingsMode, 16, ct);
        Assert.Equal(6, backfill.Number("scanned"));
        // 4624 remains journal context even when it is fresh.
        Assert.Equal(4, backfill.Number("live_queued"));
        Assert.Equal(1, backfill.Number("backfill_queued"));
        var processed = await production.ProcessOutbox(worker, ct);
        Assert.Equal(5, processed.Number("completed"));
        Assert.Equal(0, processed.Number("failed"));
        await PostCollectionPostgres.Sql(owner, "update servers set is_active=false where id=900902", ct);

        var freshRisk = await production.ProcessRisk(worker, ct, freshDetectionsOnly: true);
        Assert.Equal(0, freshRisk.Number("failed"));
        Assert.Equal(1, freshRisk.Number("published"));
        var risk = await production.ProcessRisk(worker, ct, backlogOnly: true);
        Assert.Equal(0, risk.Number("failed"));
        Assert.Equal(1, risk.Number("published"));
        Assert.Equal(0, (await production.ProcessRisk(worker, ct, backlogOnly: true)).Number("published"));

        await using var verify = new NpgsqlCommand("""
            select (select count(*) from public.findings where rule_code='semantic.security.dc_scheduled_task_created')=2
              and (select count(*) from public.findings)=2
              and (select count(*) from public.finding_event_copies337)=2
              and (select count(*) from public.notification_outbox where state='pending' and delivery_reason='live')=1
              and (select count(*) from public.notification_outbox where state='cancelled' and delivery_reason='history_import')=1
              and exists(select 1 from public.semantic_event_source355 where event_id=4624)
              and not exists(
                select 1 from public.findings f
                where public.semantic_finding_in_domains_v265(f.id,array[1::bigint])
                  = public.semantic_finding_in_domains_v265(f.id,array[901::bigint]))
            """, owner);
        Assert.Equal(true, await verify.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task Attested_task_and_service_publish_once_with_paired_service_evidence()
    {
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission();
        environment.Set("SLI_PLUGIN_LOCK_DIR", Path.Combine(
            PostCollectionPostgres.Repository(), "config/plugin_packages/v3"));
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, """
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
            select '00000000-0000-4000-8000-000000000401',id,id,'telegram',true
            from auth_users where username='platform-owner';
            """, ct);

        var dc = (ShortEventAdmissionPostgresTests.Agent, ShortEventAdmissionPostgresTests.Agent, 900001L, 1L);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, dc.Item1, dc.Item2, dc.Item3, dc.Item4,
            "dc.example.test", "Security", ct, "System");
        var securityTask = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            eventKinds: [4698], registered: dc, nativeFields: new Dictionary<string, string> {
                ["TaskName"] = "SyntheticObservation", ["SubjectUserName"] = "synthetic-operator"
            });
        var securityService = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            eventKinds: [4697], registered: dc, packetId: Guid.NewGuid(), sequence: 2, firstRecordId: 2,
            nativeFields: new Dictionary<string, string> {
                ["ServiceName"] = "SyntheticService", ["ServiceFileName"] = "synthetic-inert-file.fixture",
                ["SubjectUserName"] = "synthetic-operator"
            });
        var systemService = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            eventKinds: [7045], registered: dc, eventChannel: "System", packetId: Guid.NewGuid(), sequence: 3, firstRecordId: 3,
            nativeFields: new Dictionary<string, string> {
                ["ServiceName"] = "syntheticservice", ["ImagePath"] = "synthetic-inert-file.fixture"
            });
        var rows = securityTask.Concat(securityService).Concat(systemService).ToArray();
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
        await PostCollectionPostgres.Sql(owner, """
            insert into event_cold_facts select * from event_hot where event_id=900003 on conflict do nothing;
            delete from event_hot where event_id=900003;
            """, ct);

        await using var runtime = PasswordProducerRuntime.Create(name => name == "ADLOG_SEMANTIC_WORKER_DSN"
            ? fixture.Dsn("sli_semantic_login") : null, _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(Environment.GetEnvironmentVariable),
            SemanticRuntimeSettings.FindingsMode, 16);
        var backfill = await SemanticProducerBackfill.RunAsync(worker, SemanticRuntimeSettings.FindingsMode, 16, ct);
        Assert.Equal(3, backfill.Number("queued"));
        var processed = await production.ProcessOutbox(worker, ct);
        Assert.Equal(3, processed.Number("completed"));
        // Bound the interrupted pass to the three original jobs. A slow pass
        // could otherwise also claim an already-due retry of the first one.
        var interrupted = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(Environment.GetEnvironmentVariable),
            SemanticRuntimeSettings.FindingsMode, rows.Length);
        await InterruptPublication(owner, worker, interrupted, ct);
        var risk = await production.ProcessRisk(worker, ct);
        await using (var failures = new NpgsqlCommand("""
            select string_agg(coalesce(last_error_code,'')||':'||coalesce(last_error_detail,''),'; ')
            from semantic_risk_evaluation_jobs where evaluation_status in('failed','quarantined')
            """, owner))
            Assert.True(risk.Number("failed") == 0, Convert.ToString(await failures.ExecuteScalarAsync(ct)));
        Assert.Equal(2, risk.Number("published"));
        Assert.Equal(0, (await production.ProcessRisk(worker, ct)).Number("published"));

        await using var check = new NpgsqlCommand("""
            select to_jsonb(f)::text,
                public.semantic_finding_in_domains_v265(f.id,array[1::bigint]),
                public.semantic_finding_in_domains_v265(f.id,array[2::bigint]),
                j.deliveries,j.seconds
            from public.findings f join public.semantic_finding_publications p on p.finding_id=f.id
            cross join lateral (
                select count(*) as deliveries,max(extract(epoch from o.created_at-f.created_at)) as seconds
                from public.notification_outbox o where o.publication_scenario_id=p.scenario_id
                    and o.channel='telegram' and o.state='pending' and o.object_severity='high'
            ) j
            order by f.rule_code
            """, owner);
        await using var findings = await check.ExecuteReaderAsync(ct);
        foreach (bool task in new[] { true, false })
        {
            Assert.True(await findings.ReadAsync(ct));
            var finding = JsonNode.Parse(findings.GetString(0))!.AsObject();
            Assert.Equal(task ? "semantic.security.dc_scheduled_task_created" : "semantic.security.dc_service_installed", finding.Text("rule_code"));
            Assert.Equal("high", finding.Text("severity"));
            Assert.Equal(task ? 1 : 2, finding.Number("evidence_count"));
            Assert.Equal(0, finding.Number("repeat_count"));
            Assert.Equal("synthetic-operator", finding.Text("actor"));
            Assert.Contains(task ? "scheduled task" : "service", ProblemPresentation.RuleMessage(finding, "title", "en").Text("text"));
            Assert.Contains(task ? "задача" : "служба", ProblemPresentation.RuleMessage(finding, "title", "ru").Text("text"));
            Assert.True(findings.GetBoolean(1));
            Assert.False(findings.GetBoolean(2));
            Assert.Equal(1, findings.GetInt64(3));
            decimal seconds = findings.GetDecimal(4);
            Assert.InRange(seconds, 0m, 30m);
            output.WriteLine($"DC catalog notification for {finding.Text("rule_code")} queued after {seconds:F3} s.");
        }
        Assert.False(await findings.ReadAsync(ct));
        await findings.DisposeAsync();

        await CheckHomeAndProblems(fixture, ct);
        var repeatedTask = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            eventKinds: [4698], registered: dc, packetId: Guid.NewGuid(), sequence: 4, firstRecordId: 4,
            nativeFields: new Dictionary<string, string> {
                ["TaskName"] = "SyntheticObservation", ["SubjectUserName"] = "synthetic-operator"
            });
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, repeatedTask, ct);
        Assert.Equal(1, (await SemanticProducerBackfill.RunAsync(worker, SemanticRuntimeSettings.FindingsMode, 16, ct)).Number("queued"));
        Assert.Equal(1, (await production.ProcessOutbox(worker, ct)).Number("completed"));
        var repeated = await production.ProcessRisk(worker, ct);
        if (repeated.Number("failed") > 0) await fixture.AssertNoSqlErrorsAsync(ct);
        Assert.Equal(1, repeated.Number("completed"));
        Assert.Equal(0, repeated.Number("published"));
        await using (var repeat = new NpgsqlCommand("""
            select count(*) from public.notification_outbox j
            join public.semantic_finding_publications p on p.scenario_id=j.object_id
            join public.findings f on f.id=p.finding_id
            where j.delivery_reason='repeat' and f.rule_code='semantic.security.dc_scheduled_task_created'
            """, owner))
            Assert.Equal(0L, await repeat.ExecuteScalarAsync(ct));

        await CheckNotificationDelivery(fixture, owner, environment, ct);
        await CheckMigrationRoundTrip(fixture, owner, ct);
    }

    private static async Task InterruptPublication(NpgsqlConnection owner, NpgsqlConnection worker,
        SemanticProduction production, CancellationToken ct)
    {
        await PostCollectionPostgres.Sql(owner, """
            create function det06_test_interrupt() returns trigger language plpgsql as $$
            begin
                raise exception 'synthetic publication interruption' using errcode='40001';
            end $$;
            create trigger det06_test_interrupt before insert on notification_outbox
                for each row execute function det06_test_interrupt();
            """, ct);
        var interrupted = await production.ProcessRisk(worker, ct);
        Assert.Equal(3, interrupted.Number("failed"));
        await using var partial = new NpgsqlCommand("""
            select not exists(select 1 from public.findings)
                and not exists(select 1 from public.semantic_finding_publications)
                and not exists(select 1 from public.notification_outbox)
            """, owner);
        Assert.Equal(true, await partial.ExecuteScalarAsync(ct));
        await PostCollectionPostgres.Sql(owner, """
            drop trigger det06_test_interrupt on notification_outbox;
            drop function det06_test_interrupt();
            update semantic_risk_evaluation_jobs set available_at=now() where evaluation_status='failed';
            """, ct);
    }

    private static async Task CheckHomeAndProblems(SqlPostgresFixture fixture, CancellationToken ct)
    {
        var database = new TestReadConnection(fixture.Dsn("adlog_user"));
        var home = new HomeSummaryRepository(database);
        var queue = new ProblemRepository(database, TimeProvider.System);
        var access = ProblemLifecycleTests.Access("security.queue");
        var windowEnd = DateTimeOffset.UtcNow;
        foreach (long domain in new[] { 1L, 2L })
        {
            var homeRows = await home.ReadAsync(HomePeriodSql.Problems, new Dictionary<string, object?> {
                ["ids"] = new[] { domain }, ["from"] = windowEnd.AddHours(-1), ["to"] = windowEnd,
                ["identity"] = true, ["technical"] = true
            }, ct);
            var homeItems = (Assert.Single(homeRows)["items"] as JsonArray ?? []).OfType<JsonObject>().ToArray();
            var queueRows = await queue.FindingsAsync(new FindingQuery(null, null, null, null, null, null, null,
                [domain], 50, false) { Compact = true, PageQueue = true, GroupQueue = true }, access, ct);
            var queueItems = queueRows["items"]!.AsArray().OfType<JsonObject>().ToArray();
            Assert.Equal(domain == 1 ? 2 : 0, homeItems.Length);
            Assert.Equal(homeItems.Select(row => row.Number("id")).Order(), queueItems.Select(row => row.Number("id")).Order());
            foreach (var row in homeItems)
            {
                var queueItem = Assert.Single(queueItems, item => item.Number("id") == row.Number("id"));
                foreach (string lang in new[] { "ru", "en" })
                    Assert.Equal(HomePresentation.Finding(row, lang).Text("title"),
                        ProblemPresentation.Finding(queueItem, access, lang).Text("title_text"));
            }
        }
    }

    private static async Task CheckNotificationDelivery(SqlPostgresFixture fixture, NpgsqlConnection owner,
        SemanticProducerPostgresTests.Admission environment, CancellationToken ct)
    {
        await using var recipient = new NpgsqlCommand("select id from auth_users where username='platform-owner'", owner);
        long userId = (long)(await recipient.ExecuteScalarAsync(ct))!;
        string settings = Path.Combine(fixture.Pg.Root, "det06-telegram-config.json");
        string token = Path.Combine(fixture.Pg.Root, "det06-telegram-token");
        await File.WriteAllTextAsync(settings, new JsonObject {
            ["base_url"] = "https://sli.example.test",
            ["recipients"] = new JsonObject { [userId.ToString(System.Globalization.CultureInfo.InvariantCulture)] = "-401" }
        }.ToJsonString(), ct);
        await File.WriteAllTextAsync(token, "1:synthetic_test_only", ct);
        environment.Set("ADLOG_PG_DSN", fixture.Dsn("sli_notification_login"));
        environment.Set("ADLOG_PG_DSN_FILE", null);
        environment.Set("ADLOG_PG_PASSWORD", null);
        environment.Set("ADLOG_PG_PASSWORD_FILE", null);
        environment.Set("SLI_NOTIFICATION_TELEGRAM_CONFIG_FILE", settings);
        environment.Set("SLI_NOTIFICATION_TELEGRAM_TOKEN", null);
        environment.Set("SLI_NOTIFICATION_TELEGRAM_TOKEN_FILE", token);
        await PostCollectionPostgres.Sql(owner, "update notification_channels set enabled=true,next_delivery_at=now() where kind='telegram'", ct);
        await PostCollectionPostgres.Sql(owner, "insert into user_interface_languages(user_id,language) values(1,'ru') on conflict(user_id) do update set language=excluded.language", ct);
        await using var database = Assert.IsType<NotificationDatabase>(NotificationDatabase.TryCreate());
        await using (var connection = await database.OpenAsync(ct))
        await using (var tx = await connection.BeginTransactionAsync(ct))
        {
            await using var claim = new NpgsqlCommand(TelegramWorker.ClaimSql, connection, tx);
            claim.Parameters.AddWithValue("token", Guid.NewGuid());
            await using var row = await claim.ExecuteReaderAsync(ct);
            Assert.True(await row.ReadAsync(ct));
            var job = new NotificationJob(row.GetGuid(0), row.GetGuid(1), row.GetInt64(2), row.GetString(3),
                row.GetGuid(4), row.GetInt64(5), row.GetInt32(6), row.GetGuid(7), row.GetDateTime(8),
                row.GetString(9), row.GetString(10), row.GetInt32(11));
            await row.DisposeAsync();
            var denied = ProblemLifecycleTests.Access("security.queue", """{"mode":"restricted","clauses":[{"collection_scope_ids":["ad-domain:2"]}]}""");
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
                NotificationAlert.FormatAsync(connection, tx, job, "https://sli.example.test", denied, null, ct));
            await tx.RollbackAsync(ct);
        }
        using var fake = new CaptureTelegram();
        var worker = new TelegramWorker(database, new TelegramSender(new FakeClientFactory(fake), new TelegramRequestState()));
        for (int i = 0; i < 2; i++)
        {
            Assert.True(await worker.ProcessAsync(ct));
            await PostCollectionPostgres.Sql(owner, "update notification_channels set next_delivery_at=now() where kind='telegram'", ct);
        }
        Assert.Equal(2, fake.Messages.Count);
        Assert.Contains(fake.Messages, message => message.Contains("новая служба", StringComparison.Ordinal));
        Assert.Contains(fake.Messages, message => message.Contains("новая задача", StringComparison.Ordinal));
        Assert.Equal(2, fake.Messages.Count(message => message.StartsWith("Высокая", StringComparison.Ordinal)));
        await using var bindings = new NpgsqlCommand("""
            select count(distinct a.message_id)
            from telegram_problem_actions708 a join notification_outbox o on o.id=a.job_id
            where a.chat_id=-401 and o.channel='telegram' and o.state='accepted'
            """, owner);
        Assert.Equal(2L, await bindings.ExecuteScalarAsync(ct));
        Assert.False(await worker.ProcessAsync(ct));
    }

    private static async Task CheckMigrationRoundTrip(SqlPostgresFixture fixture, NpgsqlConnection owner, CancellationToken ct)
    {
        await fixture.RollbackAfterAsync(401, ct);
        string migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/401_dc_task_service_catalog.sql");
        // Match native PostgreSQL provisioning before executing SQL as the native admin login.
        await PostCollectionPostgres.Sql(owner, """
            create role sli_migration login nosuperuser nocreatedb nocreaterole noinherit nobypassrls noreplication;
            do $$ begin
                execute format('alter database %I owner to sli_migration',current_database());
                execute format('revoke all on database %I from public',current_database());
                execute format('grant connect on database %I to adlog_user',current_database());
            end $$;
            revoke create on schema public from public;
            grant usage on schema public to adlog_user;
            update semantic_policy_admission set enabled=false,updated_by='synthetic:operator'
            where policy_id='l1-dc-scheduled-task-created' and policy_version=1;
            """, ct);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), "postgres", ct);
        await using var predecessor = new NpgsqlCommand("""
            select max(version)=400 and to_regprocedure('public.read_dc_catalog_action401(text,integer,uuid)') is null
                and to_regprocedure('public.lock_dc_catalog_host401(bigint,bigint)') is null
            from schema_migrations
            """, owner);
        Assert.Equal(true, await predecessor.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(migration, "postgres", ct);
        await using var preserved = new NpgsqlCommand("""
            select not enabled and updated_by='synthetic:operator'
                and (select count(*) from public.semantic_finding_publications)=2
                and (select datdba='sli_migration'::regrole from pg_database where datname=current_database())
                and (select proowner='adlog_user'::regrole from pg_proc
                    where oid='public.lock_dc_catalog_host401(bigint,bigint)'::regprocedure)
                and not has_schema_privilege('adlog_user','public','create')
            from semantic_policy_admission where policy_id='l1-dc-scheduled-task-created' and policy_version=1
            """, owner);
        Assert.Equal(true, await preserved.ExecuteScalarAsync(ct));
    }

    private sealed class TestReadConnection(string dsn) : IPostgresConnectionFactory
    {
        public async Task<NpgsqlConnection> OpenAsync(CancellationToken ct)
        {
            var connection = new NpgsqlConnection(dsn);
            await connection.OpenAsync(ct);
            return connection;
        }
    }

    private sealed class FakeClientFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private sealed class CaptureTelegram : HttpMessageHandler
    {
        public List<string> Messages { get; } = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var message = JsonNode.Parse(await request.Content!.ReadAsStringAsync(ct));
            Assert.Equal("-401", message!["chat_id"]!.GetValue<string>());
            Messages.Add(message["text"]!.GetValue<string>());
            return new HttpResponseMessage(HttpStatusCode.OK) {
                Content = JsonContent.Create(new { ok = true, result = new { message_id = Messages.Count } })
            };
        }
    }
}
