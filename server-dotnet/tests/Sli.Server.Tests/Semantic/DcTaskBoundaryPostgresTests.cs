using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Notifications;
using Sli.Server.Problems;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Problems;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

public sealed class DcTaskBoundaryPostgresTests
{
    [Theory]
    [InlineData(true, false, false)]
    [InlineData(false, false, false)]
    [InlineData(false, true, false)]
    [InlineData(true, false, true)]
    public async Task Queued_task_requires_independent_admission_after_hot_retirement(bool protectedAtAdmission, bool earlierPublication, bool finishDuringRollback)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 599);
        var migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/600_dc_task_proof.sql");
        if (protectedAtAdmission) await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var dc = (Guid.NewGuid(), Guid.NewGuid(), 900001L, 1L);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, dc.Item1, dc.Item2, dc.Item3, dc.Item4,
            "dc.example.test", "Security", ct, "System", completePolicy: true);
        var at = DateTimeOffset.UtcNow.AddDays(-15);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture,
            await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [4702], registered: dc,
                nativeFields: new Dictionary<string,string> { ["TaskName"] = @"\Operations\Nightly",
                    ["SubjectUserSid"] = "S-1-5-18" }, occurredAt: at), ct);
        await using var runtime = PasswordProducerRuntime.Create(
            key => key == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(_ => null), SemanticRuntimeSettings.FindingsMode, 32);
        async Task<int> Run()
        {
            await using var tx = await worker.BeginTransactionAsync(ct);
            var sql = new DetectionSql(worker, tx);
            var source = Assert.Single(await sql.Rows("select source from public.t109_detection_sources()", ct))["source"]!.AsObject();
            var jobs = await DetectionProducer.RunPrecursors(sql, source, DateTimeOffset.UtcNow, ct);
            await tx.CommitAsync(ct);
            return jobs;
        }
        Assert.Equal(1, await Run());
        if (protectedAtAdmission)
        {
            await using var permission = new NpgsqlCommand("""
                select not has_table_privilege(current_user,'public.dc_task_proof600','select')
                   and not has_table_privilege(current_user,'public.dc_task_proof600','insert')
                   and not has_function_privilege(current_user,'public.checked_dc_task600(uuid,uuid)','execute')
                   and not has_function_privilege('adlog_user','public.read_dc_task600(uuid,uuid,text)','execute')
                   and not has_function_privilege('adlog_storage_worker','public.link_dc_task600(uuid,uuid,bigint,uuid)','execute')
                """,worker);
            Assert.Equal(true,await permission.ExecuteScalarAsync(ct));
        }
        if (finishDuringRollback)
        {
            var rollback = Path.ChangeExtension(migration, ".rollback.sql");
            await fixture.Pg.ApplyFileAsync(rollback, null, ct);
            await PostCollectionPostgres.Sql(owner, "grant select on public.dc_task_proof_saved600 to adlog_semantic_worker", ct);
            var denied = await Assert.ThrowsAsync<InvalidOperationException>(() => fixture.Pg.ApplyFileAsync(migration, null, ct));
            Assert.Contains("dc_task_proof600_private_state_invalid", denied.Message);
            await PostCollectionPostgres.Sql(owner, "revoke select on public.dc_task_proof_saved600 from adlog_semantic_worker", ct);
            Assert.Equal(1, (await production.ProcessRisk(worker, ct, backlogOnly: true)).Number("published"));
            Assert.True(await Check("select count(*)=1 from public.dc_task_proof_saved600 where (proof).event_id is not null"));
            await fixture.Pg.ApplyFileAsync(migration, null, ct);
            Assert.True(await Check("""
                select not exists(select 1 from public.dc_task_proof600) and
                    (select count(*)=1 from public.finding_event_copies337 where event_kind=4702)
                """));
            return;
        }
        if (earlierPublication)
        {
            await PostCollectionPostgres.Sql(owner, """
                insert into public.findings(id,fingerprint,rule_code,title,severity)
                values(12345,'other-observation','other','Separate synthetic observation','high')
                """, ct);
            await using var copy = new NpgsqlCommand("""
                with src as (select document_json#>'{evidence_refs,0}' r from public.semantic_qw_signals)
                select public.link_finding_evidence_ref(12345,(r#>>'{scope,installation_id}')::uuid,
                   r#>>'{scope,plugin_id}',r#>>'{scope,source_instance_id}',r#>>'{scope,source_generation}',
                   '',r->>'storage_kind',r->>'native_id',r->>'sha256') from src
                """, worker);
            Assert.Equal(true,await copy.ExecuteScalarAsync(ct));
        }
        await PostCollectionPostgres.Sql(owner, """
            select public.advance_hot_processing_retention548((date_trunc('day',now() at time zone 'UTC') at time zone 'UTC') - interval '14 days');
            select * from public.expire_short_storage_partitions342((date_trunc('day',now() at time zone 'UTC') at time zone 'UTC') - interval '14 days',
                now()-interval '365 days',now()-interval '365 days');
            """, ct);
        async Task<bool> Check(string sql)
        {
            await using var cmd = new NpgsqlCommand(sql, owner);
            return (bool)(await cmd.ExecuteScalarAsync(ct))!;
        }
        Assert.True(await Check("""
            select not exists(select 1 from public.event_hot where event_kind=4702)
               and exists(select 1 from public.event_cold_facts c join public.semantic_qw_signals s
                  on c.event_id::text=s.document_json#>>'{evidence_refs,0,native_id}'
                 and encode(c.source_sha256,'hex')=s.document_json#>>'{evidence_refs,0,sha256}'
                  where c.event_kind=4702 and c.method->'$origin' is not null)
            """));
        if (protectedAtAdmission)
            Assert.True(await Check("select exists(select 1 from public.dc_task_proof600 where (proof).event_kind=4702)"));
        if (protectedAtAdmission)
        {
            // A different lease or a revoked binding must not gain access.
            await PostCollectionPostgres.Sql(owner, """
                update public.semantic_risk_evaluation_jobs set evaluation_status='leased',
                    lease_token=gen_random_uuid(),lease_until=now()+interval '5 minutes' where qw_signal_id is not null
                """, ct);
            await using var access = new NpgsqlCommand("""
                select public.read_dc_task600(job_id,gen_random_uuid(),qw_signal_id) is null
                   and public.read_dc_task600(job_id,lease_token,repeat('0',64)) is null
                   and public.read_dc_task600(job_id,lease_token,qw_signal_id) is not null
                from public.semantic_risk_evaluation_jobs where qw_signal_id is not null
                """,worker);
            Assert.Equal(true, await access.ExecuteScalarAsync(ct));
            // Simulate inconsistent stored metadata as the fixture owner. A real worker
            // has neither UPDATE authority nor an API that accepts a replacement fact.
            await PostCollectionPostgres.Sql(owner, "create temporary table captured as select * from public.dc_task_proof600", ct);
            await using var rejected = new NpgsqlCommand("""
                select public.read_dc_task600(job_id,lease_token,qw_signal_id) is null
                from public.semantic_risk_evaluation_jobs where qw_signal_id is not null
                """,worker);
            foreach (string mutation in new[] {
                "proof.event_id=(proof).event_id+1", "proof.time_created_utc=(proof).time_created_utc-interval '1 second'",
                "proof.source_sha256=decode(repeat('00',32),'hex')", "proof.method=(proof).method-'$origin'",
                "signal_digest=decode(repeat('00',32),'hex')" })
            {
                await PostCollectionPostgres.Sql(owner, "update public.dc_task_proof600 set " + mutation, ct);
                Assert.Equal(true, await rejected.ExecuteScalarAsync(ct));
                await PostCollectionPostgres.Sql(owner, """
                    update public.dc_task_proof600 p set proof=c.proof,signal_digest=c.signal_digest
                      from captured c where p.job_id=c.job_id
                    """,ct);
            }
            await PostCollectionPostgres.Sql(owner, """
                create temporary table held_binding as
                    select * from public.finding_evidence_source_bindings where storage_kind='core_event';
                delete from public.finding_evidence_source_bindings where storage_kind='core_event';
                """,ct);
            access.CommandText = """
                select public.read_dc_task600(job_id,lease_token,qw_signal_id) is null
                from public.semantic_risk_evaluation_jobs where qw_signal_id is not null
                """;
            Assert.Equal(true, await access.ExecuteScalarAsync(ct));
            await PostCollectionPostgres.Sql(owner, """
                insert into public.finding_evidence_source_bindings select * from held_binding;
                update public.semantic_risk_evaluation_jobs set evaluation_status='queued',lease_token=null,lease_until=null
                where qw_signal_id is not null;
                """,ct);
        }
        var result = await production.ProcessRisk(worker, ct, backlogOnly: true);
        Assert.Equal(1, result.Number("claimed"));
        if (protectedAtAdmission)
        {
            Assert.True(result.Number("published") == 1, result.ToJsonString());
            Assert.Equal(0, result.Number("failed"));
            Assert.True(await Check("""
                select count(*)=1 and bool_and(f.severity='high' and c.event_kind=4702 and c.fields->>'TaskName'=E'\\Operations\\Nightly')
                from public.findings f join public.finding_event_copies337 c on c.finding_id=f.id
                where f.rule_code='semantic.qw.dc-task-updated'
                """));
            Assert.True(await Check("select not exists(select from public.dc_task_proof600)"));
            Assert.Equal(0, (await production.ProcessRisk(worker,ct,backlogOnly:true)).Number("published"));
            return;
        }
        Assert.Equal(1, result.Number("failed"));
        Assert.True(await Check("""
            select exists(select 1 from public.semantic_risk_evaluation_jobs where evaluation_status='failed'
              and last_error_code='semantic_processing_failed' and last_error_detail like '%"sql_state":null%')
              and not exists(select 1 from public.findings where rule_code='semantic.qw.dc-task-updated')
            """));
        if (earlierPublication)
        {
            await PostCollectionPostgres.Sql(owner, """
                update public.semantic_risk_evaluation_jobs set evaluation_status='quarantined', attempt_count=max_attempts
                  where evaluation_status='failed' and qw_signal_id is not null
                """, ct);
            await fixture.Pg.ApplyFileAsync(migration, null, ct);
            const string claim = "select count(*) from public.claim_dc_task600(gen_random_uuid())";
            await using (var leaseTx = await worker.BeginTransactionAsync(ct))
            {
                await using var first = new NpgsqlCommand(claim,worker,leaseTx);
                Assert.Equal(1L,await first.ExecuteScalarAsync(ct));
                await leaseTx.RollbackAsync(ct);
            }
            Assert.True(await Check("select recovered_at is null from public.dc_task_proof600"));
            await using var commit = new NpgsqlCommand(claim,worker);
            Assert.Equal(1L,await commit.ExecuteScalarAsync(ct));
            await using (var publication = await worker.BeginTransactionAsync(ct))
            {
                await using var forbidden = new NpgsqlCommand("select 1 from public.dc_task_proof600",worker,publication);
                var error = await Assert.ThrowsAsync<PostgresException>(() => forbidden.ExecuteScalarAsync(ct));
                Assert.Equal("42501",error.SqlState);
                await publication.RollbackAsync(ct);
            }
            Assert.Equal(0L,await commit.ExecuteScalarAsync(ct));
            Assert.True(await Check("select recovered_at is not null from public.dc_task_proof600"));
            // A crashed process may lose its lease. The ordinary worker resumes
            // the same attempt without a second exceptional claim.
            await PostCollectionPostgres.Sql(owner, """
                update public.semantic_risk_evaluation_jobs set lease_until=now()-interval '1 minute',
                   available_at=now()-interval '1 minute' where evaluation_status='leased'
                """,ct);
            var recovered = await production.ProcessRisk(worker,ct,backlogOnly:true);
            Assert.Equal(1,recovered.Number("published"));
            Assert.Equal(0,recovered.Number("failed"));
            Assert.True(await Check("""
                select count(*)=1 and bool_and(p.recovered_at is not null and p.prior_error='semantic_processing_failed'
                        and p.prior_status='quarantined' and j.attempt_count=j.max_attempts+1
                        and j.evaluation_status='completed' and (p.proof).event_id is null)
                from public.dc_task_proof600 p join public.semantic_risk_evaluation_jobs j using(job_id)
                """));
            Assert.Equal(0,(await production.ProcessRisk(worker,ct,backlogOnly:true)).Number("claimed"));
            return;
        }
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.True(await Check("""
            select exists(select 1 from public.semantic_risk_evaluation_jobs j join public.dc_task_proof600 p using(job_id)
               where j.evaluation_status='quarantined' and j.last_error_code='semantic_retired_evidence_unconfirmed'
                 and p.prior_error='semantic_processing_failed' and p.prior_attempts=1 and j.attempt_count=1)
            """));
        Assert.Equal(0, (await production.ProcessRisk(worker,ct,backlogOnly:true)).Number("claimed"));
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration,".rollback.sql"),null,ct);
        await fixture.Pg.ApplyFileAsync(migration,null,ct);
        Assert.True(await Check("select count(*)=1 and bool_and(prior_error='semantic_processing_failed') from public.dc_task_proof600"));
        await PostCollectionPostgres.Sql(owner,"""
            select * from public.prune_qw_signals583(now(),1000,'2000-01-01T00:00Z','');
            """,ct);
        Assert.True(await Check("select not exists(select from public.dc_task_proof600)"));
    }
}
