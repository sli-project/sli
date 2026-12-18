using Npgsql;
using Sli.Server.Storage.Lifecycle;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Storage;

public sealed class PasswordEpisodeFreeze627PostgresTests
{
    [Fact]
    public async Task Previous_max_upgrades_and_one_cycle_releases_only_inactive_closed_password_episodes()
    {
        var ct = TestContext.Current.CancellationToken;
        var files = MigrationDirectory.Read();
        var migration = files.Single(m => m.Version == 627);
        int previous = files.Last(m => m.Version < migration.Version).Version;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: previous);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        async Task<object?> Scalar(string sql)
        {
            await using var cmd = new NpgsqlCommand(sql, owner);
            return await cmd.ExecuteScalarAsync(ct);
        }
        Assert.Equal(previous, await Scalar("select max(version) from public.schema_migrations"));
        await fixture.Pg.ApplyFileAsync(migration.Path, null, ct);
        Assert.Equal(true, await Scalar("""
            select not has_function_privilege('adlog_semantic_worker','public.freeze_password_episodes627(timestamptz)','execute')
               and not has_function_privilege('adlog_user','public.freeze_password_episodes627(timestamptz)','execute')
               and not has_table_privilege('adlog_storage_lifecycle_delete','public.semantic_password_episode_budgets','update')
            """));
        await SeedAsync(owner, 2108, ct);
        await using var lifecycle = CreateLifecycle(fixture);
        Assert.True(await lifecycle.TryLockAsync(StorageLifecycleWorker.LockName, ct));
        var now = new DateTime(2026, 11, 20, 0, 0, 0, DateTimeKind.Utc);
        var cycle = await lifecycle.ExpirePartitionsAsync(now, 1000, ct);
        var episodes = cycle["password_episode_retention"]!;
        Assert.Equal("complete", episodes["status"]!.GetValue<string>());
        Assert.True(episodes["examined"]!.GetValue<long>() > 0);
        Assert.Equal(2100L, episodes["frozen"]!.GetValue<long>());
        Assert.Equal(2100L, cycle["qw_signal_retention"]!["deleted"]!.GetValue<long>());
        Assert.Equal(true, await Scalar("""
            select not exists(
                select from sample s join public.semantic_password_episode_budgets b using(episode_key)
                left join public.semantic_qw_signals q using(signal_id)
                where (q.signal_id is not null)<>(s.i<=8)
                   or b.frozen<>(s.i=3 or s.i>8) or b.barrier_unresolved<>(s.i=3)
                   or (s.i>8 and b.frozen_reason is distinct from 'retention_expired'))
              and exists(select from sample s join public.semantic_risk_evaluation_jobs j using(job_id)
                         join public.semantic_finding_publications fp on fp.first_job_id=j.job_id
                         where s.i=9 and j.qw_signal_id is null and j.source_reference=s.signal_id)
            """));

        // Closing the finding releases its anchor and the signal linked only by
        // a step on the very next cycle, even with an unchanged hot cutoff.
        await PostCollectionPostgres.Sql(owner, "update public.findings set status='closed',closed_at=now() where status='new'", ct);
        var next = await lifecycle.ExpirePartitionsAsync(now, 1000, ct);
        Assert.Equal(2L, next["qw_signal_retention"]!["deleted"]!.GetValue<long>());
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration.Path, ".rollback.sql"), null, ct);
        Assert.Equal(true, await Scalar("""
            select to_regprocedure('public.freeze_password_episodes627(timestamptz)') is null
               and exists(select from public.semantic_password_episode_budgets where frozen and frozen_reason='retention_expired')
            """));
        await fixture.Pg.ApplyFileAsync(migration.Path, null, ct);
        Assert.Equal(627, await Scalar("select max(version) from public.schema_migrations"));
    }

    [Fact]
    public async Task Stand_volume_freezes_and_prunes_only_expired_unprotected_episodes_once()
    {
        var ct = TestContext.Current.CancellationToken;
        var files = MigrationDirectory.Read();
        var migration = files.Single(m => m.Version == 647);
        int previous = files.Last(m => m.Version < migration.Version).Version;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: previous);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        async Task<object?> Scalar(string sql)
        {
            await using var cmd = new NpgsqlCommand(sql, owner);
            return await cmd.ExecuteScalarAsync(ct);
        }
        Assert.Equal(previous, await Scalar("select max(version) from public.schema_migrations"));
        await SeedAsync(owner, 327, ct);
        await using (var seed = new NpgsqlCommand(StandVolume, owner) { CommandTimeout = 0 })
            await seed.ExecuteNonQueryAsync(ct);
        await fixture.Pg.ApplyFileAsync(migration.Path, null, ct);
        Assert.Equal(647, await Scalar("select max(version) from public.schema_migrations"));

        await using var lifecycle = CreateLifecycle(fixture);
        Assert.True(await lifecycle.TryLockAsync(StorageLifecycleWorker.LockName, ct));
        var now = new DateTime(2026, 11, 20, 0, 0, 0, DateTimeKind.Utc);
        var cycle = await lifecycle.ExpirePartitionsAsync(now, 1000, ct);
        var episodes = cycle["password_episode_retention"]!;
        Assert.Equal("complete", episodes["status"]!.GetValue<string>());
        Assert.Equal(326L, episodes["examined"]!.GetValue<long>());
        Assert.Equal(317L, episodes["frozen"]!.GetValue<long>());
        Assert.Equal(6350L, cycle["qw_signal_retention"]!["scanned"]!.GetValue<long>());
        Assert.Equal(6340L, cycle["qw_signal_retention"]!["deleted"]!.GetValue<long>());
        // 1 and 8 link to a live problem, 4 is active, 11 is a closed admission.
        // 3 and 10 have barriers, 2/5/6 have recent evidence and 7 has an unfinished job.
        Assert.Equal(true, await Scalar("""
            select (select count(*) from public.semantic_qw_signals)=32309
                and not exists(
                    select from sample s join public.semantic_password_episode_budgets b using(episode_key)
                    left join public.semantic_qw_signals q using(signal_id)
                    where (q.signal_id is not null)<>(s.i<=8 or s.i in (10,11))
                       or b.frozen<>(s.i in (3,9,10) or s.i>=12)
                       or b.barrier_unresolved<>(s.i in (3,10)))
            """));
        var next = await lifecycle.ExpirePartitionsAsync(now, 1000, ct);
        Assert.Equal("complete", next["password_episode_retention"]!["status"]!.GetValue<string>());
        Assert.Equal(0L, next["password_episode_retention"]!["frozen"]!.GetValue<long>());
        Assert.Equal(0L, next["qw_signal_retention"]!["deleted"]!.GetValue<long>());
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration.Path, ".rollback.sql"), null, ct);
        Assert.Equal(previous, await Scalar("select max(version) from public.schema_migrations"));
        Assert.Equal(317L, await Scalar("select count(*) from public.semantic_password_episode_budgets where frozen_reason='retention_expired'"));
    }

    private static LifecycleRuntime CreateLifecycle(SqlPostgresFixture fixture) =>
        new(name => name switch
        {
            "ADLOG_PG_DSN" => fixture.Dsn("sli_storage_lifecycle_login"),
            "ADLOG_STORAGE_LIFECYCLE_DELETE_DSN" => fixture.Dsn("sli_storage_lifecycle_delete_login"),
            _ => null
        }, new LifecycleFiles(fixture.Pg.Root));

    private const string StandVolume = """
        begin;
        alter table public.semantic_qw_signals disable trigger aa_qw_context_guard_v276;
        set local session_replication_role=replica;
        -- Two unresolved barriers, one recent budget and 324 old unfrozen budgets.
        update public.semantic_password_episode_budgets b set frozen=true,frozen_at=s.old_at,
            frozen_reason='episode_evidence_budget_exhausted',barrier_unresolved=true
        from sample s where s.i=10 and b.episode_key=s.episode_key;
        -- One checkpoint shared by the whole page, including compact witness references.
        update public.semantic_password_checkpoints set state_document=jsonb_build_object(
            'episodes', (state_document->'episodes') || (select jsonb_agg(jsonb_build_object(
                'key',encode(sha256(('active'||n)::bytea),'hex'),'entity',n,'frozen',false,
                'budget','{}'::jsonb,'last',0,'last_emission',null,'prequalification','[]'::jsonb,
                'root_id',null,'seed',0,'sequence',0,'witnesses',jsonb_build_array(jsonb_build_object('id',n))))
                from generate_series(1,512) n),
            'closed_admissions',(select jsonb_build_array(jsonb_build_object('key',episode_key)) from sample where i=11));

        -- Spread the remaining old portions across unprotected budgets. The rest are recent.
        create temporary table extra as
        select n,encode(sha256(('extra'||n)::bytea),'hex') signal_id,
               case when n<=6023 then 12+(n-1)%316 else 2 end i,
               case when n<=6023 then 1+(n-1)/316 else 0 end portion
        from generate_series(1,38322) n;
        update public.semantic_password_episode_budgets b set reserved_portions=1+x.portions
        from sample s join (select i,count(*) portions from extra where portion>0 group by i) x using(i)
        where b.episode_key=s.episode_key;
        insert into public.semantic_qw_signals(signal_id,evaluation_mode,document_json,created_at,password_scope_digest)
        select x.signal_id,'enabled',jsonb_build_object('evaluation_mode','enabled','rule_id','qw.password-spray',
            'rule_version',2,'occurred_at_utc',t.at,'received_at_utc',t.at,
            'evidence_refs',jsonb_build_array(jsonb_build_object('storage_kind','core_event','native_id',x.n::text)),
            'password_context',jsonb_build_object('pin',repeat('a',64),'episode_key',
                case when x.portion>0 then s.episode_key else x.signal_id end,'sequence',1,'portion_index',x.portion)),
            t.at,sha256('scope'::bytea)
        from extra x join sample s using(i)
        cross join lateral (select case when x.portion>0 then s.old_at else s.recent end as at) t;
        insert into public.semantic_risk_evaluation_jobs(
            job_id,policy_id,policy_version,source_kind,qw_signal_id,source_reference,evaluation_mode,
            idempotency_key,evaluation_status,completed_at,attempt_count,created_at,updated_at)
        select gen_random_uuid(),'test.qw.policy',1,'qw_signal',x.signal_id,x.signal_id,'enabled',
               sha256(x.signal_id::bytea),'completed',s.old_at,1,s.old_at,s.old_at
        from extra x join sample s using(i) where x.portion>0;
        set local session_replication_role=origin;
        alter table public.semantic_qw_signals enable always trigger aa_qw_context_guard_v276;
        commit;
        analyze public.semantic_qw_signals;
        analyze public.semantic_password_episode_budgets;
        analyze public.semantic_password_checkpoints;
        analyze public.semantic_risk_evaluation_jobs;
        """;

    private static async Task SeedAsync(NpgsqlConnection owner, int count, CancellationToken ct)
    {
        await using var seed = new NpgsqlCommand(Seed, owner);
        seed.Parameters.AddWithValue("count", count);
        await seed.ExecuteNonQueryAsync(ct);
    }

    // Synthetic historical rows only. Restore the admission guards before
    // running lifecycle under its actual restricted login.
    private const string Seed = """
        begin;
        create temporary table sample as
        select i,encode(sha256(('episode'||i)::bytea),'hex') episode_key,
               encode(sha256(('signal'||i)::bytea),'hex') signal_id,gen_random_uuid() job_id,gen_random_uuid() scenario_id,
               '2026-10-01T00:00:00Z'::timestamptz old_at,'2026-11-19T00:00:00Z'::timestamptz recent
        from generate_series(1,@count) i;
        update public.password_retention_cursor602 set due_at=now()+interval '1 day';
        insert into public.semantic_risk_policies(policy_id,policy_version,source_kind,lifecycle_status,definition_json,definition_sha256)
        values('test.qw.policy',1,'qw_signal','enabled','{"type":"scenario_policy"}',sha256('policy'::bytea));
        alter table public.semantic_qw_signals disable trigger aa_qw_context_guard_v276;
        set local session_replication_role=replica;
        insert into public.semantic_password_checkpoints(
            scope_digest,pin,scope_json,execution_json,state_revision,coverage_epoch,history_started,state_document,active_token,last_observed_token)
        select sha256('scope'::bytea),repeat('a',64),'{}','{}',1,0,true,
               jsonb_build_object('episodes',jsonb_build_array(jsonb_build_object('key',episode_key))),1,1
        from sample where i=4;
        insert into public.semantic_password_episode_budgets(
            scope_digest,pin,episode_key,scope_json,execution_json,coverage_epoch,entity,seed,root_id,
            last_sequence,last_emission_id,reserved_ref_occurrences,reserved_portions,reserved_xml_bytes,
            admitted_revision,first_ledger_revision,admitted_attempt_token,admission_xid,admission_first_sequence,
            last_admitted_as_of,last_admitted_endpoint,frozen,frozen_at,frozen_reason,barrier_unresolved)
        select sha256('scope'::bytea),repeat('a',64),episode_key,'{}','{}',0,episode_key,'{}',signal_id,
               1,signal_id,1,1,100,1,1,1,pg_current_xact_id(),1,
               case when i=2 then recent else old_at end,jsonb_build_object('at',case when i=5 then recent else old_at end),
               i=3,case when i=3 then old_at end,case when i=3 then 'episode_evidence_budget_exhausted' end,i=3
        from sample;
        insert into public.semantic_qw_signals(signal_id,evaluation_mode,document_json,created_at,password_scope_digest)
        select signal_id,'enabled',jsonb_build_object('evaluation_mode','enabled','rule_id','qw.password-spray','rule_version',2,
            'occurred_at_utc',old_at,'received_at_utc',case when i=6 then recent else old_at end,
            'evidence_refs',jsonb_build_array(jsonb_build_object('storage_kind','core_event','native_id',i::text)),
            'password_context',jsonb_build_object('pin',repeat('a',64),'episode_key',episode_key,'sequence',1,'portion_index',0)),
            old_at,sha256('scope'::bytea) from sample;
        insert into public.semantic_risk_evaluation_jobs(
            job_id,policy_id,policy_version,source_kind,qw_signal_id,source_reference,evaluation_mode,
            idempotency_key,evaluation_status,completed_at,last_error_code,attempt_count,created_at,updated_at)
        select job_id,'test.qw.policy',1,'qw_signal',signal_id,signal_id,'enabled',sha256(signal_id::bytea),
               case when i=7 then 'quarantined' else 'completed' end,case when i<>7 then old_at end,
               case when i=7 then 'semantic_processing_failed' end,5,old_at,old_at
        from sample;
        set local session_replication_role=origin;
        alter table public.semantic_qw_signals enable always trigger aa_qw_context_guard_v276;

        insert into public.semantic_security_scenarios(scenario_id,scenario_kind,result_class,identity_key,scenario_key,
            partition_key,strict_keys_json,merge_window_seconds,title,explanation,first_seen_utc,last_seen_utc,risk_class)
        select scenario_id,'qw.password-spray','security_incident',sha256(signal_id::bytea),sha256(signal_id::bytea),
               'test','{}',300,'Synthetic','Synthetic',old_at,old_at,'medium' from sample where i in (1,9);
        insert into public.semantic_risk_evaluation_results(job_id,scenario_id,evaluation_mode,conclusion_state,risk_class,
            raw_score,display_score,hard_critical,confidence,confidence_score,coverage_status,evaluation_ms)
        select job_id,scenario_id,'enabled','observed','medium',25,25,false,'high',80,'complete',1 from sample where i in (1,9);
        insert into public.findings(fingerprint,rule_code,title,severity,status)
        select 'semantic:'||signal_id,'semantic.qw.password-spray','Synthetic','medium',case when i=1 then 'new' else 'closed' end
        from sample where i in (1,9);
        insert into public.semantic_finding_publications(scenario_id,finding_id,first_job_id,finding_fingerprint,published_evidence_count)
        select scenario_id,f.id,job_id,f.fingerprint,1 from sample join public.findings f on f.fingerprint='semantic:'||signal_id;
        insert into public.semantic_scenario_steps(step_id,scenario_id,step_key,source_kind,qw_signal_id,occurred_at_utc,
            title,explanation,confidence,confidence_score,confidence_factors_json)
        select gen_random_uuid(),(select scenario_id from sample where i=1),sha256(signal_id::bytea),'qw_signal',signal_id,
               old_at,'Synthetic','Synthetic','high',80,'{}' from sample where i=8;
        commit;
        """;
}
