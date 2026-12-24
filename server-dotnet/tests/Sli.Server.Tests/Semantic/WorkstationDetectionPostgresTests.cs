using System.Security.Cryptography;
using Microsoft.Extensions.Logging.Abstractions;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Consumer;
using Sli.Server.Agents.Ingress;
using Sli.Server.Agents.Registry;
using Sli.Server.Tests.Agents;
using Controls = Sli.Server.Tests.Workstations.WorkstationControlsPolishPostgresTests;
using Ws = Sli.Server.Workstations.Ws;
using Npgsql;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Password;
using Sli.Server.Semantic.Detections;
using Sli.Server.Problems;
using Sli.Server.Infrastructure;
using Xunit;

namespace Sli.Server.Tests.Semantic;

[Collection("Semantic producer environment")]
public sealed class WorkstationDetectionPostgresTests
{
    [Fact]
    public async Task Upgrade_and_reapply_preserve_activation()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        var migrations = MigrationDirectory.Read();
        await fixture.StartAsync(ct, throughVersion: migrations.Last(m => m.Version < 724).Version);
        await using var db = await fixture.Pg.OpenAsync(ct);
        var file = migrations.Single(m => m.Version == 724).Path;
        await fixture.Pg.ApplyFileAsync(file, null, ct);
        await using var query = new NpgsqlCommand("select activated_at from workstation_activation724 where rule='qw.workstation-local-admin'", db);
        var activation = Assert.IsType<DateTime>(await query.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(file, ".rollback.sql"), null, ct);
        await fixture.Pg.ApplyFileAsync(file, null, ct);
        Assert.Equal(activation, await query.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task Replacement_only_rebinds_the_active_station_and_preserves_published_evidence()
    {
        await WithStations(async (owner, send, sweep, ct) =>
        {
            var a = await send("WS-A", [new(1, 1001, "first")], null);
            var other = await send("WS-C", [new(1, 1001, "other")], null);
            await sweep(2);
            async Task<object?> Binding(Guid host) => await Ws.Scalar(owner, """
                select agent_id from finding_evidence_source_bindings
                where plugin_id='sli.workstations' and storage_kind='core_event' and source_instance_id=@p0
                """, ct, host.ToString());
            Assert.Equal(a.Agent, await Binding(a.Host));
            await Ws.Exec(owner, "update sli_agents set status='disabled' where id=@p0", ct, a.Agent);
            var b = await send("WS-A", [new(2, 1002, "second")], a.Host);
            foreach (var invalid in new[] { other.Agent, b.Agent })
            {
                await using var tx = await owner.BeginTransactionAsync(ct);
                if (invalid == b.Agent)
                    await Ws.Exec(owner, "update sli_agents set status='disabled' where id=@p0", ct, invalid);
                await Ws.Exec(owner, "update workstation_pending724 set origin=jsonb_set(origin,'{agent_id}',to_jsonb(@p0::uuid))", ct, invalid);
                await Ws.Exec(owner, "set local session authorization sli_semantic_login; set local role adlog_semantic_worker", ct);
                Assert.Equal(0L, await Ws.Scalar(owner, """
                    select count(*) from default_detection_sources() where source#>>'{scope,plugin_id}'='sli.workstations'
                    """, ct));
                await Ws.Exec(owner, "reset role; reset session authorization", ct);
                Assert.Equal(a.Agent, await Binding(a.Host));
                await tx.RollbackAsync(ct);
            }
            await sweep(1);
            Assert.Equal(b.Agent, await Binding(a.Host));
            Assert.Equal(other.Agent, await Binding(other.Host));
            await Ws.Exec(owner, "delete from event_hot where event_kind=4732", ct);
            Assert.Equal(2L, await Ws.Scalar(owner, """
                select count(distinct f.id) from findings f join finding_event_copies337 c on c.finding_id=f.id
                join finding_evidence_refs r on r.finding_id=f.id and r.native_id=c.event_id::text
                join finding_event_details337 d on d.finding_id=f.id and d.event_db_id=c.event_id
                where d.event_id=4732 and d.subject_user_name=f.actor and r.source_instance_id=@p0 and r.sha256=encode(c.source_sha256,'hex')
                  and semantic_finding_in_domains_v265(f.id,array[c.domain_id])
                  and not semantic_finding_in_domains_v265(f.id,array[c.domain_id+1])
                  and ((f.actor='first' and c.method#>>'{$origin,agent_id}'=@p1)
                    or (f.actor='second' and c.method#>>'{$origin,agent_id}'=@p2))
                """, ct, a.Host.ToString(), a.Agent.ToString(), b.Agent.ToString()));
        });
    }

    [Fact]
    public async Task Late_addition_keeps_newest_facts_and_equal_time_uses_larger_id()
    {
        await WithStations(async (owner, send, sweep, ct) =>
        {
            await send("WS-A", [new(1, 1001, "newer", 1), new(2, 1002, "another", 1),
                new(3, 1001, "older", 0), new(4, 1002, "tie", 1)], null, 2);
            await sweep(2);
            Assert.Equal(2L, await Ws.Scalar(owner, """
                select count(*) from findings f join finding_event_copies337 c
                  on c.finding_id=f.id and c.event_id=f.last_evidence_event_id
                where f.evidence_count=2 and f.repeat_count=1 and f.source='WS-A'
                  and f.last_seen_utc::timestamptz=c.time_created_utc
                  and ((c.event_record_id=1 and f.actor='newer' and f.target='member-1'
                    and f.first_seen_utc::timestamptz=c.time_created_utc-interval '1 hour')
                    or (c.event_record_id=4 and f.actor='tie' and f.target='member-4'))
                """, ct));
        });
    }

    [Fact]
    public async Task Detached_head_cleanup_reads_only_a_bounded_page_of_the_station()
    {
        await WithStations(async (owner, send, _, ct) =>
        {
            await send("WS-A", [new(1, 1001, "operator")], null);
            await Ws.Exec(owner, """
                insert into workstation_pending724(scope,rule,event_id,at_utc,partition_oid,origin)
                select scope,rule,9000000000+g,at_utc,partition_oid,origin
                from workstation_pending724 cross join generate_series(1,20000) g;
                -- Only the oldest ticket references a partition absent from pg_inherits.
                update workstation_pending724 set partition_oid=0 where event_id<9000000000;
                analyze workstation_pending724
                """, ct);
            // EXPLAIN hides nested scans. The backend may still count unreported setup reads.
            async Task<long> Reads() => Assert.IsType<long>(await Ws.Scalar(owner, """
                select pg_stat_get_xact_tuples_returned('workstation_pending724'::regclass)
                    + sum(pg_stat_get_xact_tuples_returned(indexrelid))::bigint
                from pg_index where indrelid='workstation_pending724'::regclass
                """, ct));
            await using var tx = await owner.BeginTransactionAsync(ct);
            long before = await Reads();
            await Ws.Exec(owner, "set local session authorization sli_semantic_login; set local role adlog_semantic_worker", ct);
            await using var explain = new NpgsqlCommand("""
                explain (analyze, buffers, format json)
                select * from default_detection_sources() where source#>>'{scope,plugin_id}'='sli.workstations'
                """, owner);
            var plan = System.Text.Json.Nodes.JsonNode.Parse((string)(await explain.ExecuteScalarAsync(ct))!)![0]!["Plan"]!;
            Assert.Equal(0d, plan["Actual Rows"]!.GetValue<double>());
            await Ws.Exec(owner, "reset role; reset session authorization", ct);
            Assert.InRange(await Reads() - before, 1L, 1L + 2 * 128);
            Assert.Equal(true, await Ws.Scalar(owner, """
                select count(*)=20000 and bool_and(partition_oid<>0) from workstation_pending724
                """, ct));
        });
    }

    [Fact]
    public async Task Real_backlog_serves_second_station_and_publishes_each_record_once()
    {
        await WithStations(async (owner, send, sweep, ct) =>
        {
            await send("WS-A", Enumerable.Range(1,129).Select(i => new Addition(i, 1000+i, i == 129 ? null : "first")).ToArray(), null);
            Assert.Equal(129L, await Ws.Scalar(owner, "select count(*) from workstation_pending724", ct));
            await sweep(128);
            var last = await Ws.Scalar(owner, "select event_id from workstation_pending724", ct);
            await send("WS-C", [new(1, 1001, "other")], null);
            await sweep(2);
            await sweep(0);
            Assert.Equal(0L, await Ws.Scalar(owner, "select count(*) from workstation_pending724", ct));
            Assert.Equal(true, await Ws.Scalar(owner, """
                select count(*)=130 and count(distinct c.event_id)=130 and count(distinct f.id)=130
                    and bool_and(f.evidence_count=1 and f.repeat_count=0)
                    and bool_or(c.event_id=@p0 and c.computer='WS-A')
                    and bool_or(c.event_record_id=129 and c.computer='WS-A'
                        and f.actor='S-1-5-21-100000001-200000002-300000003-1003')
                    and bool_or(c.computer='WS-C' and f.actor='other')
                from findings f join finding_event_copies337 c on c.finding_id=f.id
                join semantic_finding_publications p on p.finding_id=f.id
                where f.rule_code='semantic.qw.workstation-local-admin'
                """, ct, last));
        });
    }

    private sealed record Addition(int Record, int Member, string? Actor, int Hour = 0);
    private delegate Task<(Guid Agent, Guid Host)> Send(string name, Addition[] rows, Guid? replacementSource, int firstPage = 0);

    private static async Task WithStations(Func<NpgsqlConnection, Send, Func<int, Task>, CancellationToken, Task> test)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        using var guard = new SemanticProducerPostgresTests.Admission(mode: null);
        guard.Set("ADLOG_POSTGRES_IMPORT_QUEUE_LOCK", Path.Combine(fixture.Pg.Root, "post-collection.lock"));
        guard.Set("SLI_PLUGIN_RUNTIME_DIR", null);
        guard.Set("SLI_PLUGIN_LOCK_DIR", null);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await WorkerSqlPostgresTests.AuthorizeStorageAsync(owner, fixture.Pg.Root, ct);
        await Ws.Exec(owner, """
            update plugin_installations_v1 set desired_activation='enabled_manual',component_runtime='running'
                where plugin_id='sli.workstations';
            update workstation_activation724 set activated_at=clock_timestamp()-interval '2 hours'
            """, ct);
        var connections = new Controls.Connections(fixture.Dsn("adlog_user"));
        await using var app = await connections.OpenAsync(ct);
        using var keys = new WriteSqlPostgresTests.Certificates();
        var auth = new AgentIdentityService(keys.Ca);
        var diagnostics = new AgentIngressDiagnostics(fixture.Pg.Root, NullLogger<AgentIngressDiagnostics>.Instance, TimeProvider.System);
        var limits = AgentInboxLimits.FromEnvironment(_ => null) with { FreeDiskBytes = () => 20L * 1024 * 1024 * 1024 };
        var ingress = new AgentPacketService(TimeProvider.System, limits, diagnostics);
        await using var storage = new DirectAdDcRuntime(NpgsqlDataSource.Create(fixture.Dsn("sli_storage_login")),
            Path.Combine(PostCollectionPostgres.Repository(), "config", "event_catalog.json"));
        var consumer = new AgentWorkstationInboxConsumer(connections, storage);
        await using var runtime = PasswordProducerRuntime.Create(
            name => name == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(_ => null),
            SemanticRuntimeSettings.FindingsMode, 16);
        async Task Sweep(int expected)
        {
            var (cycle, _) = await production.ProcessDefaultDetections(worker, ct);
            Assert.True(cycle.Number("failed") == 0 && cycle.Number("jobs") == expected, cycle.ToJsonString());
            for (long remaining = expected; remaining > 0;)
            {
                var risk = await production.ProcessRisk(worker, ct);
                Assert.True(risk.Number("failed") == 0 && risk.Number("completed") > 0, risk.ToJsonString());
                remaining -= risk.Number("completed");
            }
        }
        async Task<(Guid, Guid)> Import(string name, Addition[] rows, Guid? replacementSource, int firstPage)
        {
            // The enrollment helper issues a fresh installer for each registration.
            await Ws.Exec(owner, "update sli_agent_console_tokens set revoked_at=clock_timestamp() where installer is not null and revoked_at is null", ct);
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var (agent, host, certificate, policy) = await AgentPacketReportPostgresTests.EnrollPackagedWorkstationAsync(
                fixture, owner, keys.Ca, key, name, ct);
            using var peer = certificate;
            if (replacementSource is Guid source)
            {
                host = source;
                // Stage the transfer in one transaction as required by agent_runtime_source_guard_v296.
                await Ws.Exec(owner, """
                    insert into sli_agent_runtime_switches(old_agent_id,new_agent_id,state,old_revision,new_revision,
                        old_control,actor,staged_xact_id)
                    select a.id,b.id,'draining',a.policy_revision,b.policy_revision,a.collection_policy,'operator',pg_current_xact_id()
                    from sli_agents a,sli_agents b where a.host_id=@p0 and b.id=@p1;
                    update sli_agents set source_host_id=@p0,source_agent_id=(select id from sli_agents where host_id=@p0)
                    where id=@p1;
                    update sli_agent_runtime_switches set state='completed',completed_at=clock_timestamp(),staged_xact_id=null
                    where new_agent_id=@p1
                    """, ct, host, agent);
                Assert.Equal(true, await Ws.Scalar(owner, "select set_workstation_journal_grant412(@p0,true)", ct, agent));
            }
            var now = Iso8601.Truncate(DateTimeOffset.UtcNow);
            EventRow Event(Addition row) => new($"""
                <Event xmlns="{EventXml.Namespace}"><System><Provider Name="Microsoft-Windows-Security-Auditing"/>
                <EventID>4732</EventID><EventRecordID>{row.Record}</EventRecordID>
                <TimeCreated SystemTime="{Iso8601.Format(now.AddHours(row.Hour-1))}"/>
                <Channel>Security</Channel><Computer>{name}</Computer></System><EventData>
                {(row.Actor is null ? "<Data Name=\"SubjectUserSid\">S-1-5-21-100000001-200000002-300000003-1003</Data>" : $"<Data Name=\"SubjectUserName\">{row.Actor}</Data>")}
                <Data Name="MemberSid">S-1-5-21-100000001-200000002-300000003-{row.Member}</Data>
                <Data Name="MemberName">member-{row.Record}</Data>
                <Data Name="TargetSid">S-1-5-32-544</Data></EventData></Event>
                """, $"bookmark-{row.Record}");
            Sample? previous = null;
            int sequence = 0;
            foreach (var page in rows.Chunk(firstPage > 0 ? firstPage : policy.BatchSize))
            {
                var module = new WorkstationsModule(host.ToString(), policy, new Controls.StaticEventLog(page.Select(Event).ToArray()));
                var sample = Assert.IsType<Sample>(module.Collect(previous is null ? null :
                    new CapturedPosition(previous.Generation, previous.CursorAfter), now, "Security").Sample);
                var packet = Packets.Make(new EcdsaPacketSigner(key), agent.ToString(), ++sequence, sample, now);
                await using var tx = await app.BeginTransactionAsync(ct);
                var sender = await auth.AuthenticateAsync(app, tx, peer, false, ct);
                var receipt = await ingress.ReceiveAsync(app, tx, sender, peer, packet.ToJson(), ct);
                Assert.Equal("committed", receipt.Text("status"));
                await tx.CommitAsync(ct);
                var result = await consumer.RunOnceAsync(10, ct);
                Assert.True(result.Imported == 1, string.Join(", ", result.PendingReasons));
                if (sequence == 1 && firstPage > 0) await Sweep(firstPage);
                previous = sample;
            }
            return (agent, host);
        }
        await test(owner, Import, Sweep, ct);
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    internal static async Task Publish(SqlPostgresFixture fixture, NpgsqlConnection owner, CancellationToken ct)
    {
        async Task<object?> Scalar(string sql) => await new NpgsqlCommand(sql, owner).ExecuteScalarAsync(ct);
        Assert.Equal(1L, await Scalar("select count(*) from workstation_pending724"));
        await Scalar("""
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
            values(gen_random_uuid(),1,1,'telegram',true)
            """);
        await using var runtime = PasswordProducerRuntime.Create(
            name => name == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(_ => null),
            SemanticRuntimeSettings.FindingsMode, 16);
        await using (var tx = await worker.BeginTransactionAsync(ct))
        {
            var session = new SemanticSession(worker, tx);
            var discovered = await session.QueryAsync("select source from public.default_detection_sources()", ct);
            var station = Assert.Single(discovered, row => row?["source"]?["scope"].Text("plugin_id") == "sli.workstations");
            var batch = await SemanticProduction.RunDefaultSource(session, station!["source"]!, ct);
            Assert.Equal(1, batch.Jobs);
            await tx.RollbackAsync(ct);
        }
        Assert.Equal(1L, await Scalar("select count(*) from workstation_pending724"));
        Assert.Equal(0L, await Scalar("select count(*) from semantic_qw_signals where document_json->>'rule_id'='qw.workstation-local-admin'"));
        // The first page can include retired references and a concurrent consumer
        // must never claim the same page. A rollback leaves the first event eligible.
        await using var scopeQuery = new NpgsqlCommand("""
            select (source->'scope')::text from public.default_detection_sources()
            where source#>>'{scope,plugin_id}'='sli.workstations'
            """, worker);
        var scope = Assert.IsType<string>(await scopeQuery.ExecuteScalarAsync(ct));
        await Scalar("""
            insert into workstation_pending724(scope,rule,event_id,at_utc,partition_oid,origin)
            select q.scope,q.rule,9000000000+g,q.at_utc,q.partition_oid,q.origin
            from workstation_pending724 q cross join generate_series(1,128) g
            """);
        async Task<long> Claim(NpgsqlConnection db)
        {
            await using var claim = new NpgsqlCommand("select count(facts) from public.workstation_claim724($1::jsonb)", db);
            claim.Parameters.AddWithValue(scope);
            return (long)(await claim.ExecuteScalarAsync(ct))!;
        }
        await using (var first = await worker.BeginTransactionAsync(ct))
        {
            Assert.Equal(1, await Claim(worker));
            await using var other = await runtime.OpenAsync(ct);
            Assert.Equal(0, await Claim(other));
            Assert.Equal(128L, await Scalar("select count(*) from workstation_pending724"));
            await first.RollbackAsync(ct);
        }
        await Scalar("delete from workstation_pending724 where event_id>9000000000");
        await Scalar("begin; delete from event_hot where event_kind=4732");
        Assert.Equal(0L, await Scalar("select count(*) from workstation_pending724"));
        await Scalar("rollback");
        await Scalar("""
            begin;
            do $$ declare part regclass;
            begin
                select partition_oid::regclass into strict part from workstation_pending724;
                execute format('alter table public.event_hot detach partition %s',part);
            end $$;
            set local session authorization sli_semantic_login;
            set local role adlog_semantic_worker;
            """);
        Assert.Equal(0L, await Scalar("""
            select count(*) from public.default_detection_sources() where source#>>'{scope,plugin_id}'='sli.workstations'
            """));
        await Scalar("rollback");
        var live = await new DetectionProducer(new(), new()).RunOnceAsync(worker, ct, null, refreshImport: false, live: true);
        Assert.Equal(0, live.Failed);
        Assert.Equal(0, live.Sources);
        Assert.Single(live.DefaultSources!, row => row?["source"]?["scope"].Text("plugin_id") == "sli.workstations");
        var (cycle, sources) = await production.ProcessDefaultDetections(worker, ct, discovered: live.DefaultSources);
        Assert.True(cycle.Number("failed") == 0 && cycle.Number("jobs") == 1, cycle.ToJsonString());
        Assert.Equal(0L, await Scalar("select count(*) from workstation_pending724"));
        await using var verify = new NpgsqlCommand("""
            select public.qw_signal_evidence_allowed(document_json,true) from public.semantic_qw_signals
            where document_json->>'rule_id'='qw.workstation-local-admin'
            """, worker);
        Assert.Equal(true, await verify.ExecuteScalarAsync(ct));
        foreach (string mutation in new[]
        {
            "update workstation_journal_grants412 set enabled=false",
            "delete from workstation_activation724",
            "update workstation_activation724 set activated_at=activated_at+interval '1 microsecond'",
            "update event_hot set fields=jsonb_set(fields,'{MemberSid}',to_jsonb('S-1-5-18'::text)) where event_kind=4732",
            "update event_hot set method=jsonb_set(method,'{$principals,TargetSid}',to_jsonb('S-1-5-32-545'::text)) where event_kind=4732",
            "update event_hot set method=jsonb_set(method,'{$principals,SubjectUserSid}',to_jsonb('S-1-5-18'::text)) where event_kind=4732"
        })
        {
            await Scalar("begin; " + mutation);
            // Resolve under the same transaction with the actual worker login.
            await Scalar("set local session authorization sli_semantic_login; set local role adlog_semantic_worker");
            Assert.Equal(false, await Scalar(verify.CommandText));
            await Scalar("rollback");
        }
        foreach (var (patch, allowed) in new[]
        {
            ("""{"families":{"local_admins":false}}""", false),
            ("""{"deny_event_ids":[4732]}""", false),
            ("""{"allow_event_ids":[4733]}""", false),
            ("""{"family_filters":{"local_admins":{"deny_event_ids":[4732]}}}""", false),
            ("""{"family_filters":{"local_admins":{"allow_event_ids":[4733]}}}""", false),
            ("""{"families":{"local_admins":true},"allow_event_ids":[4732],"family_filters":{"local_admins":{"allow_event_ids":[4732]}}}""", true)
        })
        {
            await Scalar("begin");
            await Ws.Exec(owner, """
                update sli_agents a set assigned_modules=(
                    select jsonb_agg(case when m->>'module_id'='sli.workstations'
                        then jsonb_set(m,'{config}',(m->'config')||@p0::jsonb) else m end order by ord)
                    from jsonb_array_elements(a.assigned_modules) with ordinality as modules(m,ord))
                where a.id in (select agent_id from workstation_journal_grants412)
                """, ct, patch);
            Assert.Equal(true, await Scalar("select set_workstation_journal_grant412(agent_id,true) from workstation_journal_grants412"));
            Assert.Equal(1L, await Scalar("""
                select count(*) from workstation_journal_grants412 g
                cross join lateral workstation_journal_scope412(g.agent_id,g.source_id::text,null)
                """));
            await Scalar("set local session authorization sli_semantic_login; set local role adlog_semantic_worker");
            Assert.Equal(allowed, await Scalar(verify.CommandText));
            await Scalar("rollback");
        }
        foreach (string field in new[] { "sha256", "scope,source_instance_id", "scope,source_generation" })
        {
            await using var forged = new NpgsqlCommand(verify.CommandText.Replace("document_json,true",
                "jsonb_set(document_json,'{evidence_refs,0," + field + "}',to_jsonb(repeat('0',64))),true"), worker);
            Assert.Equal(false, await forged.ExecuteScalarAsync(ct));
        }
        var risk = await production.ProcessRisk(worker, ct);
        Assert.True(risk.Number("failed") == 0 && risk.Number("published") == 1, risk.ToJsonString());
        Assert.Equal(true, await Scalar("""
            select exists(select from findings f join finding_event_copies337 c on c.finding_id=f.id
                join event_hot h on h.event_id=c.event_id and h.time_created_utc=c.time_created_utc
                join storage_v2_event_identity_allocations a on a.id=h.event_id
                join event_source_representations_v2 r on r.event_id=a.id and r.normalized_hash=a.normalized_hash
                where f.rule_code='semantic.qw.workstation-local-admin' and f.severity='high'
                  and h.source_sha256 is null and c.source_sha256=a.normalized_hash and c.event_kind=4732
                  and c.computer=h.computer and c.fields->>'MemberSid'='S-1-5-21-1-2-3-1001'
                  and c.method#>>'{$principals,SubjectUserSid}'='S-1-5-21-1-2-3-500')
            """));
        var (retry, _) = await production.ProcessDefaultDetections(worker, ct, discovered: sources);
        Assert.Equal(0, retry.Number("jobs"));
        Assert.Equal(1L, await Scalar("select count(*) from notification_outbox where object_kind='semantic_finding'"));
        Assert.Equal(0L, await Scalar("select count(*) from sli_plugin_workstations.observations"));
        await Scalar("begin; delete from event_hot where event_kind=4732");
        Assert.Equal(1L, await Scalar("""
            select count(*) from finding_event_copies337 c join finding_evidence_refs r on r.finding_id=c.finding_id
            and r.native_id=c.event_id::text and r.sha256=encode(c.source_sha256,'hex')
            where r.plugin_id='sli.workstations' and c.domain_id is not null
            """));
        await Scalar("rollback");
    }

    internal static async Task RepeatAndClose(SqlPostgresFixture fixture, NpgsqlConnection owner,
        IPostgresConnectionFactory connections, CancellationToken ct)
    {
        await using var runtime = PasswordProducerRuntime.Create(
            name => name == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(_ => null),
            SemanticRuntimeSettings.FindingsMode, 16);
        var (cycle, _) = await production.ProcessDefaultDetections(worker, ct);
        Assert.True(cycle.Number("failed") == 0 && cycle.Number("jobs") == 1, cycle.ToJsonString());
        var risk = await production.ProcessRisk(worker, ct);
        Assert.Equal(0, risk.Number("failed"));
        await using var query = new NpgsqlCommand("""
            select id from findings where rule_code='semantic.qw.workstation-local-admin'
                and status='new' and evidence_count=2 and repeat_count=1 and severity='high'
                and first_seen_utc::timestamptz=(select activated_at from workstation_activation724)
                and last_seen_utc::timestamptz=first_seen_utc::timestamptz+interval '1 microsecond'
            """, owner);
        var id = Assert.IsType<long>(await query.ExecuteScalarAsync(ct));
        Assert.Equal(DBNull.Value, await Ws.Scalar(owner, "select actor from findings where id=@p0", ct, id));
        await Notifications.ProblemRepeatNotificationPostgresTests.AssertLocalAdminRepeat(owner, ct);
        var repository = new ProblemRepository(connections, TimeProvider.System);
        await repository.StatusAsync(id, FindingStatusInput.Parse(new() { ["status"] = "active",
            ["assigned_to"] = "operator", ["note"] = "Review" }, "operator"), "operator", ct);
        await repository.StatusAsync(id, FindingStatusInput.Parse(new() { ["status"] = "closed" }, "operator"), "operator", ct);
        query.CommandText = "select status from findings where rule_code='semantic.qw.workstation-local-admin' and assigned_to='operator'";
        Assert.Equal("closed", await query.ExecuteScalarAsync(ct));
    }
}
