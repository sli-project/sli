using System.Security.Cryptography;
using System.Text.Json;
using Npgsql;
using Sli.Server.Storage.Lifecycle;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Semantic;
using Xunit;

namespace Sli.Server.Tests.Storage;

public sealed class QwSignalPruneFixes623PostgresTests
{
    private static readonly DateTime CycleNow = new(2026, 11, 20, 0, 0, 0, DateTimeKind.Utc);
    private static readonly DateTime OldTime = new(2026, 10, 1, 12, 0, 0, DateTimeKind.Utc);
    private static readonly DateTime RecentTime = new(2026, 11, 18, 12, 0, 0, DateTimeKind.Utc);

    [Fact]
    public async Task Migration_623_upgrade_rollback_reapply_parity_and_permissions()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 622);
        await using var owner = await fixture.Pg.OpenAsync(ct);

        string forward = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/623_qw_signal_prune_fixes.sql");
        string rollback = Path.ChangeExtension(forward, ".rollback.sql");

        await PostCollectionPostgres.Sql(owner, """
            set local role adlog_storage_owner;
            insert into public.semantic_risk_policies(policy_id,policy_version,source_kind,lifecycle_status,definition_json,definition_sha256)
            values('test.qw.policy',1,'qw_signal','enabled','{"type":"scenario_policy"}'::jsonb,sha256('policy'::bytea));
            """, ct);

        long findingClosed = await InsertFindingAsync(owner, "semantic:m623-closed", "closed", ct);
        Guid scClosed = Guid.Parse("cccccccc-0001-0001-0001-000000000001");
        Guid jobClosed = Guid.Parse("dddddddd-0001-0001-0001-000000000001");
        string sigClosed = Sha256Hex("m623-closed-anchor");
        await SeedSignalWithChainAsync(owner, sigClosed, OldTime, scClosed, OldTime, jobClosed, "completed", ct);
        await PublishScenarioAsync(owner, scClosed, findingClosed, jobClosed, ct);

        await using var preCheck = new NpgsqlCommand("""
            select (select max(version) from public.schema_migrations)=622
               and to_regprocedure('public.qw_finding_proven623(bigint,uuid,jsonb)') is null
               and to_regprocedure('public.guard_qw_job_signal_detach623()') is null
               and to_regclass('public.qw_signal_retention_restore623') is null
            """, owner);
        Assert.Equal(true, await preCheck.ExecuteScalarAsync(ct));

        // Apply 623.
        await fixture.Pg.ApplyFileAsync(forward, null, ct);

        await using var postApplyCheck = new NpgsqlCommand("""
            select (select max(version) from public.schema_migrations)=623
               and to_regprocedure('public.qw_finding_proven623(bigint,uuid,jsonb)') is not null
               and to_regprocedure('public.guard_qw_job_signal_detach623()') is not null
               and to_regclass('public.qw_signal_retention_restore623') is not null
               and to_regprocedure('public.qw_finding_proven584(bigint,uuid,jsonb)') is not null
               and to_regprocedure('public.prune_password_episode602(timestamptz,uuid)') is not null
               and pg_get_functiondef('public.prune_password_episode602(timestamptz,uuid)'::regprocedure) like '%qw_finding_proven584%'
               and has_function_privilege('adlog_storage_lifecycle_delete','public.prune_qw_signals583(timestamptz,integer,timestamptz,text)','EXECUTE')
               and not has_function_privilege('adlog_user','public.qw_finding_proven623(bigint,uuid,jsonb)','EXECUTE')
               and not has_function_privilege('adlog_storage_worker','public.qw_finding_proven623(bigint,uuid,jsonb)','EXECUTE')
               and not has_function_privilege('adlog_semantic_worker','public.qw_finding_proven623(bigint,uuid,jsonb)','EXECUTE')
               and not has_function_privilege('adlog_storage_lifecycle_worker','public.qw_finding_proven623(bigint,uuid,jsonb)','EXECUTE')
               and not has_function_privilege('adlog_storage_lifecycle_delete','public.qw_finding_proven623(bigint,uuid,jsonb)','EXECUTE')
               and not has_function_privilege('adlog_user','public.guard_qw_job_signal_detach623()','EXECUTE')
               and not has_function_privilege('adlog_storage_lifecycle_delete','public.guard_qw_job_signal_detach623()','EXECUTE')
               and not has_table_privilege('adlog_user','public.qw_signal_retention_restore623','SELECT')
               and not has_table_privilege('adlog_storage_lifecycle_delete','public.qw_signal_retention_restore623','SELECT')
            """, owner);
        Assert.Equal(true, await postApplyCheck.ExecuteScalarAsync(ct));

        // Rollback 623 while no detached anchor jobs exist -> restores pre-623 definitions and strict constraint.
        await fixture.Pg.ApplyFileAsync(rollback, null, ct);
        await using var rolledBackClean = new NpgsqlCommand("""
            select (select max(version) from public.schema_migrations)=622
               and to_regprocedure('public.qw_finding_proven623(bigint,uuid,jsonb)') is null
               and to_regprocedure('public.guard_qw_job_signal_detach623()') is null
               and to_regclass('public.qw_signal_retention_restore623') is null
               and (select deleted from public.prune_qw_signals583('2026-11-06 00:00:00+00',100,'-infinity',''))=0
               and exists(select 1 from public.semantic_qw_signals where signal_id=@sig)
            """, owner);
        rolledBackClean.Parameters.AddWithValue("sig", sigClosed);
        Assert.Equal(true, await rolledBackClean.ExecuteScalarAsync(ct));

        // Re-apply 623 and detach the closed finding's anchor via prune_qw_signals583.
        await fixture.Pg.ApplyFileAsync(forward, null, ct);
        await using var maintenance = OpenLifecycleDeleteConnection(fixture);
        await maintenance.OpenAsync(ct);
        await using (var prune = new NpgsqlCommand("select deleted from public.prune_qw_signals583('2026-11-06 00:00:00+00',100,'-infinity','')", maintenance))
            Assert.Equal(1L, await prune.ExecuteScalarAsync(ct));

        // Rollback 623 when a detached anchor job exists -> drops 623 policy/helper but keeps detach guard & relaxed source check.
        await fixture.Pg.ApplyFileAsync(rollback, null, ct);
        await using var rolledBackWithDetached = new NpgsqlCommand("""
            select (select max(version) from public.schema_migrations)=622
               and to_regprocedure('public.qw_finding_proven623(bigint,uuid,jsonb)') is null
               and to_regclass('public.qw_signal_retention_restore623') is null
               and to_regprocedure('public.guard_qw_job_signal_detach623()') is not null
               and exists(select 1 from public.semantic_risk_evaluation_jobs where job_id=@job and qw_signal_id is null and source_reference=@sig)
            """, owner);
        rolledBackWithDetached.Parameters.AddWithValue("job", jobClosed);
        rolledBackWithDetached.Parameters.AddWithValue("sig", sigClosed);
        Assert.Equal(true, await rolledBackWithDetached.ExecuteScalarAsync(ct));

        // Re-apply 623 cleanly even with historical detached anchor jobs present.
        await fixture.Pg.ApplyFileAsync(forward, null, ct);
        await using var finalVer = new NpgsqlCommand("select max(version) from public.schema_migrations", owner);
        Assert.Equal(623, await finalVer.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task Fix1_qw_finding_proven623_handles_557_password_success_downgrade()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);

        await SeedPolicyAsync(owner, ct);

        // Case A: 557 downgrade (finding summary password_success=false, no 4624 copy) -> signal claiming password_success=true IS PRUNED,
        // while qw_finding_proven584 (used by 602) still returns false.
        long findingDowngraded = await InsertFindingAsync(owner, "semantic:f557-downgrade", "active", ct);
        Guid scDowngraded = Guid.NewGuid();
        string summaryFalse = ThresholdFacts(OldTime, OldTime.AddMinutes(5), 500, passwordSuccess: false, account: "alice", domainId: 7);
        await SetupThresholdFindingAsync(owner, findingDowngraded, "semantic.qw.password-brute-force", scDowngraded, summaryFalse, with4624Copy: false, ct);

        string sigDowngradedPrune = Sha256Hex("f557-downgraded-prune");
        string docDowngraded = ThresholdDoc("qw.password-brute-force", OldTime, OldTime.AddMinutes(1), 50, passwordSuccess: true, account: "alice", domainId: 7);
        await SeedSignalOnExistingScenarioAsync(owner, sigDowngradedPrune, OldTime, scDowngraded, Guid.NewGuid(), ct, docDowngraded);

        // Verify 584 proof function was NOT modified (returns false for 557 downgrade).
        await using (var check584 = new NpgsqlCommand("select public.qw_finding_proven584(@f,@sc,@doc::jsonb)", owner))
        {
            check584.Parameters.AddWithValue("f", findingDowngraded);
            check584.Parameters.AddWithValue("sc", scDowngraded);
            check584.Parameters.AddWithValue("doc", docDowngraded);
            Assert.Equal(false, await check584.ExecuteScalarAsync(ct));
        }

        // Case B: summary password_success=true with NO 4624 copy -> KEPT (safety retention).
        long findingMissing4624 = await InsertFindingAsync(owner, "semantic:f557-missing-4624", "active", ct);
        Guid scMissing4624 = Guid.NewGuid();
        string summaryTrue = ThresholdFacts(OldTime, OldTime.AddMinutes(5), 500, passwordSuccess: true, account: "alice", domainId: 7);
        await SetupThresholdFindingAsync(owner, findingMissing4624, "semantic.qw.password-brute-force", scMissing4624, summaryTrue, with4624Copy: false, ct);
        string sigMissing4624Keep = Sha256Hex("f557-missing-4624-keep");
        await SeedSignalOnExistingScenarioAsync(owner, sigMissing4624Keep, OldTime, scMissing4624, Guid.NewGuid(), ct, docDowngraded);

        // Case C: summary password_success=false WITH a 4624 copy (inconsistent) -> KEPT (safety retention).
        long findingInconsistent = await InsertFindingAsync(owner, "semantic:f557-inconsistent", "active", ct);
        Guid scInconsistent = Guid.NewGuid();
        await SetupThresholdFindingAsync(owner, findingInconsistent, "semantic.qw.password-brute-force", scInconsistent, summaryFalse, with4624Copy: true, ct);
        string sigInconsistentKeep = Sha256Hex("f557-inconsistent-keep");
        await SeedSignalOnExistingScenarioAsync(owner, sigInconsistentKeep, OldTime, scInconsistent, Guid.NewGuid(), ct, docDowngraded);

        // Case D: summary password_success=true WITH a 4624 copy -> PRUNED.
        long findingProven = await InsertFindingAsync(owner, "semantic:f557-proven", "active", ct);
        Guid scProven = Guid.NewGuid();
        await SetupThresholdFindingAsync(owner, findingProven, "semantic.qw.password-brute-force", scProven, summaryTrue, with4624Copy: true, ct);
        string sigProvenPrune = Sha256Hex("f557-proven-prune");
        await SeedSignalOnExistingScenarioAsync(owner, sigProvenPrune, OldTime, scProven, Guid.NewGuid(), ct, docDowngraded);

        await using var lifecycle = CreateLifecycle(fixture);
        Assert.True(await lifecycle.TryLockAsync(StorageLifecycleWorker.LockName, ct));
        var qw = (await lifecycle.ExpirePartitionsAsync(CycleNow, 1000, ct))["qw_signal_retention"]!;
        Assert.Equal(2L, qw["deleted"]!.GetValue<long>());

        await using var verify = new NpgsqlCommand($"""
            select not exists(select 1 from public.semantic_qw_signals where signal_id in ('{sigDowngradedPrune}','{sigProvenPrune}'))
               and (select count(*) from public.semantic_qw_signals where signal_id in ('{sigMissing4624Keep}','{sigInconsistentKeep}'))=2
            """, owner);
        Assert.Equal(true, await verify.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task Fix2_qw_finding_proven623_handles_legacy_null_and_blank_domain_id()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);

        await SeedPolicyAsync(owner, ct);

        long finding = await InsertFindingAsync(owner, "semantic:legacy-domain", "active", ct);
        Guid sc = Guid.NewGuid();
        string summary = ThresholdFacts(OldTime, OldTime.AddMinutes(5), 500, passwordSuccess: false, account: "alice", domainId: 7);
        await SetupThresholdFindingAsync(owner, finding, "semantic.qw.password-brute-force", sc, summary, with4624Copy: false, ct);

        string sigNullDomain = Sha256Hex("legacy-null-domain");
        string sigBlankDomain = Sha256Hex("legacy-blank-domain");
        string sigMatchingDomain = Sha256Hex("matching-domain");
        string sigMismatchedDomain = Sha256Hex("mismatched-domain");
        string sigMismatchedAccount = Sha256Hex("mismatched-account");

        string docNullDomain = ThresholdDoc("qw.password-brute-force", OldTime, OldTime.AddMinutes(1), 50, passwordSuccess: false, account: "alice", domainId: null);
        string docBlankDomain = ThresholdDocRaw("qw.password-brute-force", OldTime, OldTime.AddMinutes(1), 50, "alice", "   ");
        string docMatchDomain = ThresholdDoc("qw.password-brute-force", OldTime, OldTime.AddMinutes(1), 50, passwordSuccess: false, account: "alice", domainId: 7);
        string docWrongDomain = ThresholdDoc("qw.password-brute-force", OldTime, OldTime.AddMinutes(1), 50, passwordSuccess: false, account: "alice", domainId: 99);
        string docWrongAccount = ThresholdDoc("qw.password-brute-force", OldTime, OldTime.AddMinutes(1), 50, passwordSuccess: false, account: "bob", domainId: null);

        await SeedSignalOnExistingScenarioAsync(owner, sigNullDomain, OldTime, sc, Guid.NewGuid(), ct, docNullDomain);
        await SeedSignalOnExistingScenarioAsync(owner, sigBlankDomain, OldTime, sc, Guid.NewGuid(), ct, docBlankDomain);
        await SeedSignalOnExistingScenarioAsync(owner, sigMatchingDomain, OldTime, sc, Guid.NewGuid(), ct, docMatchDomain);
        await SeedSignalOnExistingScenarioAsync(owner, sigMismatchedDomain, OldTime, sc, Guid.NewGuid(), ct, docWrongDomain);
        await SeedSignalOnExistingScenarioAsync(owner, sigMismatchedAccount, OldTime, sc, Guid.NewGuid(), ct, docWrongAccount);

        // Verify 584 proof helper remains untouched (returns null/false for NULL/blank domain_id).
        await using (var check584 = new NpgsqlCommand("select public.qw_finding_proven584(@f,@sc,@doc::jsonb) is true", owner))
        {
            check584.Parameters.AddWithValue("f", finding);
            check584.Parameters.AddWithValue("sc", sc);
            check584.Parameters.AddWithValue("doc", docNullDomain);
            Assert.Equal(false, await check584.ExecuteScalarAsync(ct));
            check584.Parameters["doc"].Value = docBlankDomain;
            Assert.Equal(false, await check584.ExecuteScalarAsync(ct));
        }

        await using var lifecycle = CreateLifecycle(fixture);
        Assert.True(await lifecycle.TryLockAsync(StorageLifecycleWorker.LockName, ct));
        var qw = (await lifecycle.ExpirePartitionsAsync(CycleNow, 1000, ct))["qw_signal_retention"]!;
        Assert.Equal(3L, qw["deleted"]!.GetValue<long>());

        await using var verify = new NpgsqlCommand($"""
            select not exists(select 1 from public.semantic_qw_signals where signal_id in ('{sigNullDomain}','{sigBlankDomain}','{sigMatchingDomain}'))
               and (select count(*) from public.semantic_qw_signals where signal_id in ('{sigMismatchedDomain}','{sigMismatchedAccount}'))=2
            """, owner);
        Assert.Equal(true, await verify.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task Fix3_closed_finding_detaches_first_job_anchor_preserving_immutability_and_open_findings()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);

        await SeedPolicyAsync(owner, ct);
        await PostCollectionPostgres.Sql(owner, """
            set local role adlog_storage_owner;
            insert into public.notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled,revision)
            values('22222222-2222-2222-2222-222222222222',1,1,'smtp',true,1);
            """, ct);

        // 1. Closed finding anchor (old scenario) -> detached & pruned, publication/result/job preserved.
        long findingClosed = await InsertFindingAsync(owner, "semantic:f3-closed", "closed", ct);
        Guid scClosed = Guid.NewGuid();
        Guid jobClosed = Guid.NewGuid();
        string sigClosed = Sha256Hex("f3-closed-anchor");
        await SeedSignalWithChainAsync(owner, sigClosed, OldTime, scClosed, OldTime, jobClosed, "completed", ct);
        await PublishScenarioAsync(owner, scClosed, findingClosed, jobClosed, ct);

        // 2. Risk-accepted / suppressed terminal findings -> detached & pruned.
        long findingRiskAccepted = await InsertFindingAsync(owner, "semantic:f3-risk-accepted", "risk_accepted", ct);
        Guid scRiskAccepted = Guid.NewGuid();
        Guid jobRiskAccepted = Guid.NewGuid();
        string sigRiskAccepted = Sha256Hex("f3-risk-accepted-anchor");
        await SeedSignalWithChainAsync(owner, sigRiskAccepted, OldTime, scRiskAccepted, OldTime, jobRiskAccepted, "completed", ct);
        await PublishScenarioAsync(owner, scRiskAccepted, findingRiskAccepted, jobRiskAccepted, ct);

        // 3. Closed password_v2 finding (frozen + barrier resolved) -> detached & pruned without episode trigger failure.
        long findingPwClosed = await InsertFindingAsync(owner, "semantic:f3-pw-closed", "closed", ct);
        Guid scPwClosed = Guid.NewGuid();
        Guid jobPwClosed = Guid.NewGuid();
        string sigPwClosed = Sha256Hex("f3-pw-closed-anchor");
        string pwPin = Sha256Hex("f3-pw-pin");
        string pwEp = Sha256Hex("f3-pw-ep");
        string pwEntity = Sha256Hex("f3-pw-entity");
        string pwRoot = Sha256Hex("f3-pw-root");
        await PostCollectionPostgres.Sql(owner, $$"""
            set local role adlog_storage_owner;
            alter table public.semantic_qw_signals disable trigger password_v2_qw_index_key;
            alter table public.semantic_qw_signals disable trigger password_v2_qw_complete;
            alter table public.semantic_qw_signals disable trigger aa_qw_context_guard_v276;
            alter table public.semantic_password_checkpoints disable trigger password_v2_state_ledger_complete;
            alter table public.semantic_password_episode_budgets disable trigger password_v2_ledger_complete;
            alter table public.semantic_risk_evaluation_jobs disable trigger password_v2_job_guard;
            alter table public.semantic_risk_evaluation_jobs disable trigger password_v2_jobs_complete;

            insert into public.semantic_password_checkpoints(
                scope_digest,pin,scope_json,execution_json,state_revision,coverage_epoch,history_started,state_document,active_token,last_observed_token)
            values(sha256('f3-pw-scope'::bytea),'{{pwPin}}','{"scope":"f3-pw"}'::jsonb,'{"exec":"f3-pw"}'::jsonb,1,0,true,'{"episodes":[]}'::jsonb,1,1);

            insert into public.semantic_password_episode_budgets(
                scope_digest,pin,episode_key,scope_json,execution_json,coverage_epoch,entity,seed,root_id,
                last_sequence,last_emission_id,reserved_ref_occurrences,reserved_portions,reserved_xml_bytes,
                admitted_revision,first_ledger_revision,admitted_attempt_token,admission_xid,admission_first_sequence,
                frozen,frozen_at,frozen_reason,barrier_unresolved)
            values(sha256('f3-pw-scope'::bytea),'{{pwPin}}','{{pwEp}}','{"scope":"f3-pw"}'::jsonb,'{"exec":"f3-pw"}'::jsonb,0,'{{pwEntity}}','{}'::jsonb,'{{pwRoot}}',
                1,'{{pwRoot}}',1,1,100,1,1,1,pg_current_xact_id(),1,true,'{{OldTime:O}}','episode_evidence_budget_exhausted',false);

            insert into public.semantic_qw_signals(signal_id,evaluation_mode,document_json,created_at,password_scope_digest)
            values('{{sigPwClosed}}','enabled','{{PasswordSignalDoc(pwPin, pwEp, 1)}}'::jsonb,'{{OldTime:O}}',sha256('f3-pw-scope'::bytea));

            insert into public.semantic_risk_evaluation_jobs(
                job_id,policy_id,policy_version,source_kind,qw_signal_id,source_reference,evaluation_mode,
                idempotency_key,evaluation_status,completed_at)
            values('{{jobPwClosed}}','test.qw.policy',1,'qw_signal','{{sigPwClosed}}','{{sigPwClosed}}','enabled',
                sha256('{{jobPwClosed}}'::bytea),'completed','{{OldTime:O}}');

            insert into public.semantic_security_scenarios(
                scenario_id,scenario_kind,result_class,identity_key,scenario_key,partition_key,
                strict_keys_json,merge_window_seconds,title,explanation,first_seen_utc,last_seen_utc,risk_class)
            values('{{scPwClosed}}','qw.test','security_incident',sha256('{{scPwClosed}}'::bytea),sha256('{{scPwClosed}}'::bytea),'test',
                '{}'::jsonb,300,'Synthetic','Synthetic','{{OldTime:O}}','{{OldTime:O}}','medium');

            insert into public.semantic_risk_evaluation_results(
                job_id,scenario_id,evaluation_mode,risk_class,raw_score,display_score,hard_critical,
                confidence,confidence_score,coverage_status,evaluation_ms)
            values('{{jobPwClosed}}','{{scPwClosed}}','enabled','medium',25,25,false,'high',80,'complete',1);

            insert into public.semantic_scenario_steps(
                step_id,scenario_id,step_key,source_kind,qw_signal_id,occurred_at_utc,
                title,explanation,confidence,confidence_score,confidence_factors_json)
            values(gen_random_uuid(),'{{scPwClosed}}',sha256('step:{{sigPwClosed}}'::bytea),'qw_signal','{{sigPwClosed}}','{{OldTime:O}}',
                'Step','Step','high',80,'{}'::jsonb);

            insert into public.semantic_risk_contributions(
                contribution_id,scenario_id,contribution_key,source_kind,qw_signal_id,
                policy_id,policy_version,policy_sha256,risk_class,raw_score,display_points,rationale)
            values(gen_random_uuid(),'{{scPwClosed}}',sha256('contrib:{{sigPwClosed}}'::bytea),'qw_signal','{{sigPwClosed}}',
                'test.qw.policy',1,sha256('policy'::bytea),'medium',25,25,'Rationale');

            alter table public.semantic_qw_signals enable trigger password_v2_qw_index_key;
            alter table public.semantic_qw_signals enable trigger password_v2_qw_complete;
            alter table public.semantic_qw_signals enable always trigger aa_qw_context_guard_v276;
            alter table public.semantic_password_checkpoints enable trigger password_v2_state_ledger_complete;
            alter table public.semantic_password_episode_budgets enable trigger password_v2_ledger_complete;
            alter table public.semantic_risk_evaluation_jobs enable trigger password_v2_job_guard;
            alter table public.semantic_risk_evaluation_jobs enable trigger password_v2_jobs_complete;
            """, ct);
        await PublishScenarioAsync(owner, scPwClosed, findingPwClosed, jobPwClosed, ct);

        // 4. Open finding anchor -> KEPT (never detached).
        long findingOpen = await InsertFindingAsync(owner, "semantic:f3-open", "new", ct);
        Guid scOpen = Guid.NewGuid();
        Guid jobOpen = Guid.NewGuid();
        string sigOpen = Sha256Hex("f3-open-anchor");
        await SeedSignalWithChainAsync(owner, sigOpen, OldTime, scOpen, OldTime, jobOpen, "completed", ct);
        await PublishScenarioAsync(owner, scOpen, findingOpen, jobOpen, ct);

        // 5. Closed finding with recent scenario -> KEPT.
        long findingClosedRecent = await InsertFindingAsync(owner, "semantic:f3-closed-recent", "closed", ct);
        Guid scClosedRecent = Guid.NewGuid();
        Guid jobClosedRecent = Guid.NewGuid();
        string sigClosedRecent = Sha256Hex("f3-closed-recent-anchor");
        await SeedSignalWithChainAsync(owner, sigClosedRecent, OldTime, scClosedRecent, RecentTime, jobClosedRecent, "completed", ct);
        await PublishScenarioAsync(owner, scClosedRecent, findingClosedRecent, jobClosedRecent, ct);

        // 6. Closed finding whose row is concurrently locked FOR UPDATE -> KEPT (SKIP LOCKED safety).
        long findingContended = await InsertFindingAsync(owner, "semantic:f3-contended", "closed", ct);
        Guid scContended = Guid.NewGuid();
        Guid jobContended = Guid.NewGuid();
        string sigContended = Sha256Hex("f3-contended-anchor");
        await SeedSignalWithChainAsync(owner, sigContended, OldTime, scContended, OldTime, jobContended, "completed", ct);
        await PublishScenarioAsync(owner, scContended, findingContended, jobContended, ct);

        // Guard checks BEFORE prune:
        // a) Direct INSERT with source_kind='qw_signal' and qw_signal_id=null is rejected.
        var insertNullErr = await Assert.ThrowsAsync<PostgresException>(() => PostCollectionPostgres.Sql(owner, $"""
            set local role adlog_storage_owner;
            insert into public.semantic_risk_evaluation_jobs(
                job_id,policy_id,policy_version,source_kind,qw_signal_id,source_reference,evaluation_mode,idempotency_key,evaluation_status)
            values(gen_random_uuid(),'test.qw.policy',1,'qw_signal',null,'{sigClosed}','enabled',sha256('null-ins'::bytea),'completed');
            """, ct));
        Assert.Equal("qw_job_signal_required623", insertNullErr.MessageText);

        // b) Direct UPDATE detaching an open finding's anchor (even with lifecycle role + storage owner + GUC) is rejected.
        await PostCollectionPostgres.Sql(owner, """
            create role retention623_lifecycle_owner login;
            grant adlog_storage_owner,adlog_storage_lifecycle_delete to retention623_lifecycle_owner;
            """, ct);
        await using (var maintenance = new NpgsqlConnection(fixture.Dsn("retention623_lifecycle_owner")))
        {
            await maintenance.OpenAsync(ct);
            var openDetachErr = await Assert.ThrowsAsync<PostgresException>(() => PostCollectionPostgres.Sql(maintenance, $"""
                set local role adlog_storage_owner;
                select set_config('sli.qw_signal_retention583','on',true);
                update public.semantic_risk_evaluation_jobs set qw_signal_id=null where job_id='{jobOpen}';
                """, ct));
            Assert.Equal("qw_job_signal_detach_denied623", openDetachErr.MessageText);
        }

        // c) Direct UPDATE detaching a closed finding's anchor WITHOUT GUC is rejected.
        var noGucDetachErr = await Assert.ThrowsAsync<PostgresException>(() => PostCollectionPostgres.Sql(owner, $"""
            set local role adlog_storage_owner;
            update public.semantic_risk_evaluation_jobs set qw_signal_id=null where job_id='{jobClosed}';
            """, ct));
        Assert.Equal("qw_job_signal_detach_denied623", noGucDetachErr.MessageText);

        // Hold FOR UPDATE lock on findingContended during retention cycle.
        await using (var lockConn = await fixture.Pg.OpenAsync(ct))
        {
            await using var lockTx = await lockConn.BeginTransactionAsync(ct);
            await using (var lockCmd = new NpgsqlCommand($"select 1 from public.findings where id={findingContended} for update", lockConn, lockTx))
                await lockCmd.ExecuteScalarAsync(ct);

            await using var lifecycle = CreateLifecycle(fixture);
            Assert.True(await lifecycle.TryLockAsync(StorageLifecycleWorker.LockName, ct));
            var qw = (await lifecycle.ExpirePartitionsAsync(CycleNow, 1000, ct))["qw_signal_retention"]!;
            Assert.Equal(3L, qw["deleted"]!.GetValue<long>());
            Assert.Equal(0L, qw["jobs_deleted"]!.GetValue<long>());
            Assert.Equal(0L, qw["results_deleted"]!.GetValue<long>());
            await lockTx.RollbackAsync(ct);
        }

        // Verify detached anchor jobs, preserved publications & results, and surviving signals.
        await using var check = new NpgsqlCommand($"""
            select not exists(select 1 from public.semantic_qw_signals where signal_id in ('{sigClosed}','{sigRiskAccepted}','{sigPwClosed}'))
               and (select count(*) from public.semantic_qw_signals where signal_id in ('{sigOpen}','{sigClosedRecent}','{sigContended}'))=3
               and (select count(*)=3 and bool_and(j.qw_signal_id is null and j.evaluation_status='completed' and r.job_id=p.first_job_id)
                    from public.semantic_finding_publications p
                    join public.semantic_risk_evaluation_results r on r.job_id=p.first_job_id
                    join public.semantic_risk_evaluation_jobs j on j.job_id=r.job_id
                    where p.first_job_id in ('{jobClosed}','{jobRiskAccepted}','{jobPwClosed}'))
               and (select j.source_reference='{sigClosed}' from public.semantic_risk_evaluation_jobs j where j.job_id='{jobClosed}')
               and (select j.qw_signal_id='{sigOpen}' from public.semantic_risk_evaluation_jobs j where j.job_id='{jobOpen}')
            """, owner);
        Assert.Equal(true, await check.ExecuteScalarAsync(ct));

        // d) Re-attaching qw_signal_id on a detached job is rejected.
        var reattachErr = await Assert.ThrowsAsync<PostgresException>(() => PostCollectionPostgres.Sql(owner, $"""
            set local role adlog_storage_owner;
            update public.semantic_risk_evaluation_jobs set qw_signal_id='{sigOpen}' where job_id='{jobClosed}';
            """, ct));
        Assert.Equal("qw_job_signal_detach_denied623", reattachErr.MessageText);

        // e) semantic_finding_publications immutability remains intact.
        var pubMutErr = await Assert.ThrowsAsync<PostgresException>(() => PostCollectionPostgres.Sql(owner, $"""
            set local role adlog_storage_owner;
            delete from public.semantic_finding_publications where scenario_id='{scClosed}';
            """, ct));
        Assert.Contains("semantic finding publication links are immutable", pubMutErr.MessageText);

        // f) Manual reopen of the closed finding AFTER its anchor signal was pruned still works cleanly.
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        await PostCollectionPostgres.Sql(app, $"""
            update public.findings set status='active' where id={findingClosed};
            insert into public.finding_status_history(finding_id,old_status,new_status,changed_by,note)
            values({findingClosed},'closed','active','session:1','reopen after anchor prune');
            """, ct);
        await using var reopenOutbox = new NpgsqlCommand($"select count(*)=1 from public.notification_outbox where object_kind='semantic_finding' and object_id='{scClosed}'", owner);
        Assert.Equal(true, await reopenOutbox.ExecuteScalarAsync(ct));
    }

    private static LifecycleRuntime CreateLifecycle(SqlPostgresFixture fixture) => new(name => name switch
    {
        "ADLOG_PG_DSN" => fixture.Dsn("sli_storage_lifecycle_login"),
        "ADLOG_STORAGE_LIFECYCLE_DELETE_DSN" => fixture.Dsn("sli_storage_lifecycle_delete_login"),
        _ => null
    }, new LifecycleFiles(fixture.Pg.Root));

    private static NpgsqlConnection OpenLifecycleDeleteConnection(SqlPostgresFixture fixture) =>
        new(new NpgsqlConnectionStringBuilder(fixture.Dsn("sli_storage_lifecycle_delete_login"))
        {
            Options = "-c role=adlog_storage_lifecycle_delete"
        }.ConnectionString);

    private static string Sha256Hex(string input) =>
        Convert.ToHexStringLower(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(input)));

    private static string MinimalSignalDoc(string mode) =>
        JsonSerializer.Serialize(new
        {
            evaluation_mode = mode,
            evidence_refs = new[] { new { storage_kind = "core_event", native_id = "1" } }
        });

    private static string PasswordSignalDoc(string pin, string episodeKey, int seq) =>
        JsonSerializer.Serialize(new
        {
            evaluation_mode = "enabled",
            rule_id = "qw.password-spray",
            rule_version = 2,
            evidence_refs = new[]
            {
                new
                {
                    storage_kind = "core_event",
                    native_id = seq.ToString(),
                    scope = new { installation_id = "00000000-0000-0000-0000-000000000001" }
                }
            },
            password_context = new { pin, episode_key = episodeKey, sequence = seq, portion_index = 0 }
        });

    private static string ThresholdFacts(DateTime first, DateTime last, int attempts, bool passwordSuccess, string account, long? domainId) =>
        domainId is { } id
            ? JsonSerializer.Serialize(new { first, last, attempts, password_success = passwordSuccess, account, domain_id = id })
            : JsonSerializer.Serialize(new { first, last, attempts, password_success = passwordSuccess, account });

    private static string ThresholdDoc(string ruleId, DateTime first, DateTime last, int attempts, bool passwordSuccess, string account, long? domainId) =>
        domainId is { } id
            ? JsonSerializer.Serialize(new
            {
                evaluation_mode = "enabled",
                rule_id = ruleId,
                evidence_refs = new[] { new { storage_kind = "core_event", native_id = "17", sha256 = Sha256Hex("aged-sample") } },
                password_threshold_context = new { facts = new { first, last, attempts, password_success = passwordSuccess, account, domain_id = id } }
            })
            : JsonSerializer.Serialize(new
            {
                evaluation_mode = "enabled",
                rule_id = ruleId,
                evidence_refs = new[] { new { storage_kind = "core_event", native_id = "17", sha256 = Sha256Hex("aged-sample") } },
                password_threshold_context = new { facts = new { first, last, attempts, password_success = passwordSuccess, account } }
            });

    private static string ThresholdDocRaw(string ruleId, DateTime first, DateTime last, int attempts, string account, string domainIdRaw) =>
        JsonSerializer.Serialize(new
        {
            evaluation_mode = "enabled",
            rule_id = ruleId,
            evidence_refs = new[] { new { storage_kind = "core_event", native_id = "17", sha256 = Sha256Hex("aged-sample") } },
            password_threshold_context = new { facts = new { first, last, attempts, password_success = false, account, domain_id = domainIdRaw } }
        });

    private static async Task SeedPolicyAsync(NpgsqlConnection owner, CancellationToken ct)
    {
        await PostCollectionPostgres.Sql(owner, """
            set local role adlog_storage_owner;
            insert into public.semantic_risk_policies(policy_id,policy_version,source_kind,lifecycle_status,definition_json,definition_sha256)
            values('test.qw.policy',1,'qw_signal','enabled','{"type":"scenario_policy"}'::jsonb,sha256('policy'::bytea));
            """, ct);
    }

    private static async Task SetupThresholdFindingAsync(NpgsqlConnection owner, long findingId, string ruleCode,
        Guid scenarioId, string factsJson, bool with4624Copy, CancellationToken ct)
    {
        Guid firstJob = Guid.NewGuid();
        string firstSig = Sha256Hex($"first-{scenarioId}");
        await PostCollectionPostgres.Sql(owner, $$"""
            update public.findings set rule_code='{{ruleCode}}',password_threshold_facts418='{{factsJson}}'::jsonb where id={{findingId}};
            """, ct);
        await SeedSignalWithChainAsync(owner, firstSig, OldTime, scenarioId, RecentTime, firstJob, "completed", ct);
        await PublishScenarioAsync(owner, scenarioId, findingId, firstJob, ct);
        await PostCollectionPostgres.Sql(owner, $$"""
            set local role adlog_storage_owner;
            insert into public.problem_campaigns444(finding_id,group_key,first_at,last_failure)
            values({{findingId}},'group:{{findingId}}','{{OldTime:O}}','{{RecentTime:O}}');
            insert into public.problem_campaign_sources444(scenario_id,finding_id,facts)
            values('{{scenarioId}}',{{findingId}},'{{factsJson}}'::jsonb);
            insert into public.finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,computer,
                method,outcome,fields,source_sha256,evidence_role)
            values({{findingId}},123,'{{OldTime:O}}',4625,7,'synthetic','{}','{}','{}',sha256('sample-fail'::bytea),'semantic_scenario');
            """, ct);
        if (with4624Copy)
        {
            await PostCollectionPostgres.Sql(owner, $$"""
                set local role adlog_storage_owner;
                insert into public.finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,computer,
                    method,outcome,fields,source_sha256,evidence_role)
                values({{findingId}},124,'{{OldTime.AddSeconds(10):O}}',4624,7,'synthetic','{}','{}','{}',sha256('sample-ok'::bytea),'semantic_scenario');
                """, ct);
        }
    }

    private static async Task<long> InsertFindingAsync(NpgsqlConnection owner, string fingerprint, string status, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("""
            insert into public.findings(fingerprint,rule_code,title,severity,status)
            values(@fp,'qw.test','Synthetic','medium',@status)
            returning id
            """, owner);
        cmd.Parameters.AddWithValue("fp", fingerprint);
        cmd.Parameters.AddWithValue("status", status);
        return (long)(await cmd.ExecuteScalarAsync(ct))!;
    }

    private static async Task SeedSignalWithChainAsync(NpgsqlConnection owner, string signalId, DateTime createdAt,
        Guid? scenarioId, DateTime scenarioLastSeen, Guid jobId, string jobStatus, CancellationToken ct)
    {
        string completedAt = jobStatus == "completed" ? $"'{createdAt:O}'" : "null";
        await PostCollectionPostgres.Sql(owner, $"""
            set local role adlog_storage_owner;
            insert into public.semantic_qw_signals(signal_id,evaluation_mode,document_json,created_at)
            values('{signalId}','enabled','{MinimalSignalDoc("enabled")}'::jsonb,'{createdAt:O}');
            insert into public.semantic_risk_evaluation_jobs(
                job_id,policy_id,policy_version,source_kind,qw_signal_id,source_reference,evaluation_mode,
                idempotency_key,evaluation_status,completed_at)
            values('{jobId}','test.qw.policy',1,'qw_signal','{signalId}','{signalId}','enabled',
                sha256('{jobId}'::bytea),'{jobStatus}',{completedAt});
            """, ct);
        if (scenarioId is { } sid)
        {
            await PostCollectionPostgres.Sql(owner, $$"""
                set local role adlog_storage_owner;
                insert into public.semantic_security_scenarios(
                    scenario_id,scenario_kind,result_class,identity_key,scenario_key,partition_key,
                    strict_keys_json,merge_window_seconds,title,explanation,first_seen_utc,last_seen_utc,risk_class,evidence_state)
                values('{{sid}}','qw.test','security_incident',sha256('{{sid}}'::bytea),sha256('{{sid}}'::bytea),'test',
                    '{}'::jsonb,300,'Synthetic','Synthetic','{{scenarioLastSeen:O}}','{{scenarioLastSeen:O}}','medium','ready');
                insert into public.semantic_risk_evaluation_results(
                    job_id,scenario_id,evaluation_mode,conclusion_state,risk_class,raw_score,display_score,hard_critical,
                    confidence,confidence_score,coverage_status,evaluation_ms)
                values('{{jobId}}','{{sid}}','enabled','observed','medium',25,25,false,'high',80,'complete',1);
                insert into public.semantic_scenario_steps(
                    step_id,scenario_id,step_key,source_kind,qw_signal_id,occurred_at_utc,
                    title,explanation,confidence,confidence_score,confidence_factors_json)
                values(gen_random_uuid(),'{{sid}}',sha256('step:{{signalId}}'::bytea),'qw_signal','{{signalId}}','{{createdAt:O}}',
                    'Step','Step','high',80,'{}'::jsonb);
                insert into public.semantic_risk_contributions(
                    contribution_id,scenario_id,contribution_key,source_kind,qw_signal_id,
                    policy_id,policy_version,policy_sha256,risk_class,raw_score,display_points,rationale)
                values(gen_random_uuid(),'{{sid}}',sha256('contrib:{{signalId}}'::bytea),'qw_signal','{{signalId}}',
                    'test.qw.policy',1,sha256('policy'::bytea),'medium',25,25,'Rationale');
                """, ct);
        }
    }

    private static async Task SeedSignalOnExistingScenarioAsync(NpgsqlConnection owner, string signalId, DateTime createdAt,
        Guid scenarioId, Guid jobId, CancellationToken ct, string? document = null)
    {
        await PostCollectionPostgres.Sql(owner, $$"""
            set local role adlog_storage_owner;
            insert into public.semantic_qw_signals(signal_id,evaluation_mode,document_json,created_at)
            values('{{signalId}}','enabled','{{document ?? MinimalSignalDoc("enabled")}}'::jsonb,'{{createdAt:O}}');
            insert into public.semantic_risk_evaluation_jobs(
                job_id,policy_id,policy_version,source_kind,qw_signal_id,source_reference,evaluation_mode,
                idempotency_key,evaluation_status,completed_at)
            values('{{jobId}}','test.qw.policy',1,'qw_signal','{{signalId}}','{{signalId}}','enabled',
                sha256('{{jobId}}'::bytea),'completed','{{createdAt:O}}');
            insert into public.semantic_risk_evaluation_results(
                job_id,scenario_id,evaluation_mode,conclusion_state,risk_class,raw_score,display_score,hard_critical,
                confidence,confidence_score,coverage_status,evaluation_ms)
            values('{{jobId}}','{{scenarioId}}','enabled','observed','medium',25,25,false,'high',80,'complete',1);
            insert into public.semantic_scenario_steps(
                step_id,scenario_id,step_key,source_kind,qw_signal_id,occurred_at_utc,
                title,explanation,confidence,confidence_score,confidence_factors_json)
            values(gen_random_uuid(),'{{scenarioId}}',sha256('step:{{signalId}}'::bytea),'qw_signal','{{signalId}}','{{createdAt:O}}',
                'Step','Step','high',80,'{}'::jsonb);
            insert into public.semantic_risk_contributions(
                contribution_id,scenario_id,contribution_key,source_kind,qw_signal_id,
                policy_id,policy_version,policy_sha256,risk_class,raw_score,display_points,rationale)
            values(gen_random_uuid(),'{{scenarioId}}',sha256('contrib:{{signalId}}'::bytea),'qw_signal','{{signalId}}',
                'test.qw.policy',1,sha256('policy'::bytea),'medium',25,25,'Rationale');
            """, ct);
    }

    private static async Task PublishScenarioAsync(NpgsqlConnection owner, Guid scenarioId, long findingId, Guid firstJobId, CancellationToken ct)
    {
        string fp = "semantic:" + Sha256Hex(scenarioId.ToString("D"));
        await PostCollectionPostgres.Sql(owner, $"""
            set local role adlog_storage_owner;
            insert into public.semantic_finding_publications(scenario_id,finding_id,first_job_id,finding_fingerprint,published_evidence_count)
            values('{scenarioId}',{findingId},'{firstJobId}','{fp}',1);
            """, ct);
    }
}
