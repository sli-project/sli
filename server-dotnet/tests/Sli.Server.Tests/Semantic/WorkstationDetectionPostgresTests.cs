using Npgsql;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Password;
using Sli.Server.Semantic.Detections;
using Sli.Server.Problems;
using Sli.Server.Infrastructure;
using Xunit;

namespace Sli.Server.Tests.Semantic;

public sealed class WorkstationDetectionPostgresTests
{
    [Fact]
    public async Task Upgrade_and_reapply_preserve_activation()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 720);
        await using var db = await fixture.Pg.OpenAsync(ct);
        var file = MigrationDirectory.Read(724).Single(m => m.Version == 724).Path;
        await fixture.Pg.ApplyFileAsync(file, null, ct);
        await using var query = new NpgsqlCommand("select activated_at from workstation_activation724 where rule='qw.workstation-local-admin'", db);
        var activation = Assert.IsType<DateTime>(await query.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(file, ".rollback.sql"), null, ct);
        await fixture.Pg.ApplyFileAsync(file, null, ct);
        Assert.Equal(activation, await query.ExecuteScalarAsync(ct));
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
            "update workstation_journal_grants412 set config=config||jsonb_build_object('families',jsonb_build_object('local_admins',false))",
            "update workstation_journal_grants412 set config=config||jsonb_build_object('deny_event_ids',jsonb_build_array(4732))",
            "update workstation_journal_grants412 set config=config||jsonb_build_object('family_filters',jsonb_build_object('local_admins',jsonb_build_object('deny_event_ids',jsonb_build_array(4732))))",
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
        await Notifications.ProblemRepeatNotificationPostgresTests.AssertLocalAdminRepeat(owner, ct);
        var repository = new ProblemRepository(connections, TimeProvider.System);
        await repository.StatusAsync(id, FindingStatusInput.Parse(new() { ["status"] = "active",
            ["assigned_to"] = "operator", ["note"] = "Review" }, "operator"), "operator", ct);
        await repository.StatusAsync(id, FindingStatusInput.Parse(new() { ["status"] = "closed" }, "operator"), "operator", ct);
        query.CommandText = "select status from findings where rule_code='semantic.qw.workstation-local-admin' and assigned_to='operator'";
        Assert.Equal("closed", await query.ExecuteScalarAsync(ct));
    }
}
