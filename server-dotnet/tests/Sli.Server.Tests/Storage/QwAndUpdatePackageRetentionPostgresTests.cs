using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Npgsql;
using Sli.Server.Agents;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Updates;
using Sli.Server.Storage.Lifecycle;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Semantic;
using Xunit;

namespace Sli.Server.Tests.Storage;

public sealed class QwAndUpdatePackageRetentionPostgresTests
{
    private static readonly DateTime CycleNow = new(2026, 11, 20, 0, 0, 0, DateTimeKind.Utc);
    private static readonly DateTime OldTime = new(2026, 10, 1, 12, 0, 0, DateTimeKind.Utc);
    private static readonly DateTime RecentTime = new(2026, 11, 18, 12, 0, 0, DateTimeKind.Utc);

    [Fact]
    public async Task Reject_qw_signal_mutation_blocks_direct_mutations_and_acl_portions()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);

        string sig = Sha256Hex("direct-mutation-test");
        string aclSig = Sha256Hex("acl-portion-mutation-test");
        string resourceKey = Sha256Hex("acl-resource-mutation-test");
        string portionId = Sha256Hex("acl-portion-id-mutation-test");

        await PostCollectionPostgres.Sql(owner, $$"""
            set local role adlog_storage_owner;
            insert into public.semantic_qw_signals(signal_id,evaluation_mode,document_json,created_at)
            values('{{sig}}','enabled','{{MinimalSignalDoc("enabled")}}'::jsonb,'2026-10-01 00:00:00+00');
            insert into public.semantic_file_acl_episodes(resource_key,resource,domain_id)
            values('{{resourceKey}}','{}'::jsonb,1);
            insert into public.semantic_file_acl_portions(portion_id,resource_key,principal_oid,principal_name,manifest,document_json,signal_id)
            values('{{portionId}}','{{resourceKey}}',1,'adlog_semantic_worker','[{"id":"1"}]'::jsonb,'{{MinimalSignalDoc("enabled")}}'::jsonb,'{{aclSig}}');
            """, ct);

        // 1. Direct UPDATE without GUC is rejected.
        var updateErr = await Assert.ThrowsAsync<PostgresException>(() => PostCollectionPostgres.Sql(owner, $"""
            set local role adlog_storage_owner;
            update public.semantic_qw_signals set evaluation_mode='shadow' where signal_id='{sig}';
            """, ct));
        Assert.Contains("qw inputs are immutable", updateErr.MessageText);

        // 2. Direct DELETE without GUC is rejected.
        var deleteNoGucErr = await Assert.ThrowsAsync<PostgresException>(() => PostCollectionPostgres.Sql(owner, $"""
            set local role adlog_storage_owner;
            delete from public.semantic_qw_signals where signal_id='{sig}';
            """, ct));
        Assert.Contains("qw inputs are immutable", deleteNoGucErr.MessageText);

        // 3. UPDATE and TRUNCATE are rejected even when the retention GUC is on.
        var updateWithGucErr = await Assert.ThrowsAsync<PostgresException>(() => PostCollectionPostgres.Sql(owner, $"""
            set local role adlog_storage_owner;
            select set_config('sli.qw_signal_retention583','on',true);
            update public.semantic_qw_signals set evaluation_mode='shadow' where signal_id='{sig}';
            """, ct));
        Assert.Contains("qw inputs are immutable", updateWithGucErr.MessageText);

        var truncateWithGucErr = await Assert.ThrowsAsync<PostgresException>(() => PostCollectionPostgres.Sql(owner, """
            set local role adlog_storage_owner;
            select set_config('sli.qw_signal_retention583','on',true);
            truncate table public.semantic_qw_signals cascade;
            """, ct));
        Assert.Contains("qw inputs are immutable", truncateWithGucErr.MessageText);

        // 4. semantic_file_acl_portions DELETE is strictly rejected even with GUC on.
        var aclDeleteErr = await Assert.ThrowsAsync<PostgresException>(() => PostCollectionPostgres.Sql(owner, $"""
            set local role adlog_storage_owner;
            select set_config('sli.qw_signal_retention583','on',true);
            delete from public.semantic_file_acl_portions where portion_id='{portionId}';
            """, ct));
        Assert.Contains("qw inputs are immutable", aclDeleteErr.MessageText);

        // 4b. A non-superuser login without adlog_storage_lifecycle_delete membership cannot DELETE even with GUC on and adlog_storage_owner role.
        await PostCollectionPostgres.Sql(owner, """
            create role retention583_non_lifecycle login;
            grant adlog_storage_owner to retention583_non_lifecycle;
            """, ct);
        await using (var nonLife = new NpgsqlConnection(fixture.Dsn("retention583_non_lifecycle")))
        {
            await nonLife.OpenAsync(ct);
            var nonLifeErr = await Assert.ThrowsAsync<PostgresException>(() => PostCollectionPostgres.Sql(nonLife, $"""
                set local role adlog_storage_owner;
                select set_config('sli.qw_signal_retention583','on',true);
                delete from public.semantic_qw_signals where signal_id='{sig}';
                """, ct));
            Assert.Contains("qw inputs are immutable", nonLifeErr.MessageText);
        }

        // 5. Function execution grants are strictly bounded.
        await using var grants = new NpgsqlCommand("""
            select has_function_privilege('adlog_storage_lifecycle_delete','public.prune_qw_signals583(timestamptz,integer,timestamptz,text)','EXECUTE')
               and has_function_privilege('adlog_storage_lifecycle_delete','public.prune_agent_update_packages583(integer)','EXECUTE')
               and has_function_privilege('adlog_user','public.restore_agent_update_package_archive583(text,bytea)','EXECUTE')
               and not has_function_privilege('adlog_user','public.prune_qw_signals583(timestamptz,integer,timestamptz,text)','EXECUTE')
               and not has_function_privilege('adlog_storage_worker','public.prune_qw_signals583(timestamptz,integer,timestamptz,text)','EXECUTE')
               and not has_function_privilege('adlog_semantic_worker','public.prune_qw_signals583(timestamptz,integer,timestamptz,text)','EXECUTE')
               and not has_function_privilege('adlog_storage_lifecycle_worker','public.prune_qw_signals583(timestamptz,integer,timestamptz,text)','EXECUTE')
               and not has_function_privilege('adlog_user','public.prune_agent_update_packages583(integer)','EXECUTE')
               and not has_function_privilege('adlog_storage_lifecycle_worker','public.prune_agent_update_packages583(integer)','EXECUTE')
               and not has_function_privilege('adlog_storage_lifecycle_delete','public.restore_agent_update_package_archive583(text,bytea)','EXECUTE')
            """, owner);
        Assert.Equal(true, await grants.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task Prune_qw_signals583_deletes_eligible_cascade_and_preserves_protected_rows()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);

        string sigClosedExtra = Sha256Hex("sig-closed-extra");
        string sigClosedFirstJob = Sha256Hex("sig-closed-first-job");
        string sigUnpublished = Sha256Hex("sig-unpublished");
        string sigFalsePositive = Sha256Hex("sig-false-positive");
        string sigOpenFinding = Sha256Hex("sig-open-finding");
        string sigRecent = Sha256Hex("sig-recent");
        string sigRecentScenario = Sha256Hex("sig-recent-scenario");
        string sigPendingOutbox = Sha256Hex("sig-pending-outbox");
        string sigDeferredOutbox = Sha256Hex("sig-deferred-outbox");
        string sigIncompleteJob = Sha256Hex("sig-incomplete-job");
        string sigAclPortion = Sha256Hex("sig-acl-portion");
        string sigPwOpen = Sha256Hex("sig-pw-open");
        string sigPwBarrier = Sha256Hex("sig-pw-barrier");
        string sigPwFrozen = Sha256Hex("sig-pw-frozen");

        string pwPin = Sha256Hex("pw-pin");
        string pwEpOpen = Sha256Hex("pw-ep-open");
        string pwEpBarrier = Sha256Hex("pw-ep-barrier");
        string pwEpFrozen = Sha256Hex("pw-ep-frozen");
        string pwEntityOpen = Sha256Hex("pw-entity-open");
        string pwEntityBarrier = Sha256Hex("pw-entity-barrier");
        string pwEntityFrozen = Sha256Hex("pw-entity-frozen");
        string pwRoot = Sha256Hex("pw-root");

        await PostCollectionPostgres.Sql(owner, """
            set local role adlog_storage_owner;
            insert into public.semantic_risk_policies(policy_id,policy_version,source_kind,lifecycle_status,definition_json,definition_sha256)
            values('test.qw.policy',1,'qw_signal','enabled','{"type":"scenario_policy"}'::jsonb,sha256('policy'::bytea));

            -- Seed notification subscription for outbox test (smtp channel already seeded by migration 224).
            insert into public.notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled,revision)
            values('11111111-1111-1111-1111-111111111111',1,1,'smtp',true,1);
            """, ct);

        // Seed findings (owned by adlog_user).
        long findingClosed = await InsertFindingAsync(owner, "semantic:closed", "closed", ct);
        long findingFp = await InsertFindingAsync(owner, "semantic:fp", "false_positive", ct);
        long findingOpen = await InsertFindingAsync(owner, "semantic:open", "new", ct);
        long findingPendingOutbox = await InsertFindingAsync(owner, "semantic:pending-outbox", "closed", ct);
        long findingDeferredOutbox = await InsertFindingAsync(owner, "semantic:deferred-outbox", "closed", ct);

        // 1 & 4: Closed finding with first_job_id (sigClosedFirstJob -> DELETED with anchor detached) and second signal (sigClosedExtra -> DELETED).
        Guid scClosed = Guid.Parse("aaaaaaaa-0001-0001-0001-000000000001");
        Guid jobClosedFirst = Guid.Parse("bbbbbbbb-0001-0001-0001-000000000001");
        Guid jobClosedExtra = Guid.Parse("bbbbbbbb-0001-0001-0001-000000000002");
        await SeedSignalWithChainAsync(owner, sigClosedFirstJob, OldTime, scClosed, OldTime, jobClosedFirst, "completed", ct);
        await SeedSignalOnExistingScenarioAsync(owner, sigClosedExtra, OldTime, scClosed, jobClosedExtra, "completed", ct);
        await PublishScenarioAsync(owner, scClosed, findingClosed, jobClosedFirst, ct);
        // Terminal outbox row (accepted) must NOT block pruning.
        await PostCollectionPostgres.Sql(owner, $"""
            set local role adlog_storage_owner;
            insert into public.notification_outbox(id,subscription_id,subscription_revision,object_kind,object_id,
                publication_scenario_id,recipient_user_id,channel,state,result_code)
            values(gen_random_uuid(),'11111111-1111-1111-1111-111111111111',1,'semantic_finding','{scClosed}','{scClosed}',1,'smtp','accepted','accepted');
            """, ct);

        // 2: Unpublished old scenario -> DELETED.
        await SeedSignalWithChainAsync(owner, sigUnpublished, OldTime,
            Guid.Parse("aaaaaaaa-0002-0002-0002-000000000002"), OldTime,
            Guid.Parse("bbbbbbbb-0002-0002-0002-000000000002"), "completed", ct);

        // 3: Terminal false_positive finding (both first_job_id anchor with job detached and extra signal -> DELETED).
        Guid scFp = Guid.Parse("aaaaaaaa-0003-0003-0003-000000000003");
        Guid jobFpFirst = Guid.Parse("bbbbbbbb-0003-0003-0003-000000000001");
        Guid jobFpExtra = Guid.Parse("bbbbbbbb-0003-0003-0003-000000000002");
        string sigFpFirst = Sha256Hex("sig-fp-first");
        await SeedSignalWithChainAsync(owner, sigFpFirst, OldTime, scFp, OldTime, jobFpFirst, "completed", ct);
        await SeedSignalOnExistingScenarioAsync(owner, sigFalsePositive, OldTime, scFp, jobFpExtra, "completed", ct);
        await PublishScenarioAsync(owner, scFp, findingFp, jobFpFirst, ct);

        // 5: Open finding (non-first_job_id signal -> KEPT).
        Guid scOpen = Guid.Parse("aaaaaaaa-0004-0004-0004-000000000004");
        Guid jobOpenFirst = Guid.Parse("bbbbbbbb-0004-0004-0004-000000000001");
        Guid jobOpenExtra = Guid.Parse("bbbbbbbb-0004-0004-0004-000000000002");
        string sigOpenFirst = Sha256Hex("sig-open-first");
        await SeedSignalWithChainAsync(owner, sigOpenFirst, OldTime, scOpen, OldTime, jobOpenFirst, "completed", ct);
        await SeedSignalOnExistingScenarioAsync(owner, sigOpenFinding, OldTime, scOpen, jobOpenExtra, "completed", ct);
        await PublishScenarioAsync(owner, scOpen, findingOpen, jobOpenFirst, ct);

        // 6: Recent signal -> KEPT.
        await SeedSignalWithChainAsync(owner, sigRecent, RecentTime,
            Guid.Parse("aaaaaaaa-0005-0005-0005-000000000005"), RecentTime,
            Guid.Parse("bbbbbbbb-0005-0005-0005-000000000005"), "completed", ct);

        // 7: Old signal linked to recent scenario (last_seen_utc >= cutoff) -> KEPT.
        await SeedSignalWithChainAsync(owner, sigRecentScenario, OldTime,
            Guid.Parse("aaaaaaaa-0006-0006-0006-000000000006"), RecentTime,
            Guid.Parse("bbbbbbbb-0006-0006-0006-000000000006"), "completed", ct);

        // 8: Pending outbox -> KEPT.
        Guid scOutbox = Guid.Parse("aaaaaaaa-0007-0007-0007-000000000007");
        Guid jobOutboxFirst = Guid.Parse("bbbbbbbb-0007-0007-0007-000000000001");
        Guid jobOutboxExtra = Guid.Parse("bbbbbbbb-0007-0007-0007-000000000002");
        string sigOutboxFirst = Sha256Hex("sig-outbox-first");
        await SeedSignalWithChainAsync(owner, sigOutboxFirst, OldTime, scOutbox, OldTime, jobOutboxFirst, "completed", ct);
        await SeedSignalOnExistingScenarioAsync(owner, sigPendingOutbox, OldTime, scOutbox, jobOutboxExtra, "completed", ct);
        await PublishScenarioAsync(owner, scOutbox, findingPendingOutbox, jobOutboxFirst, ct);
        await PostCollectionPostgres.Sql(owner, $"""
            set local role adlog_storage_owner;
            insert into public.notification_outbox(id,subscription_id,subscription_revision,object_kind,object_id,
                publication_scenario_id,recipient_user_id,channel,state)
            values(gen_random_uuid(),'11111111-1111-1111-1111-111111111111',1,'semantic_finding','{scOutbox}','{scOutbox}',1,'smtp','pending');
            """, ct);

        // 9: Deferred outbox -> KEPT.
        Guid scDeferred = Guid.Parse("aaaaaaaa-0008-0008-0008-000000000008");
        Guid jobDeferredFirst = Guid.Parse("bbbbbbbb-0008-0008-0008-000000000001");
        Guid jobDeferredExtra = Guid.Parse("bbbbbbbb-0008-0008-0008-000000000002");
        string sigDeferredFirst = Sha256Hex("sig-deferred-first");
        await SeedSignalWithChainAsync(owner, sigDeferredFirst, OldTime, scDeferred, OldTime, jobDeferredFirst, "completed", ct);
        await SeedSignalOnExistingScenarioAsync(owner, sigDeferredOutbox, OldTime, scDeferred, jobDeferredExtra, "completed", ct);
        await PublishScenarioAsync(owner, scDeferred, findingDeferredOutbox, jobDeferredFirst, ct);
        await PostCollectionPostgres.Sql(owner, $$"""
            set local role adlog_storage_owner;
            insert into public.notification_deferred560(id,object_kind,object_id,recipient_user_id,channel,change_key,created_at,row_json)
            values(gen_random_uuid(),'semantic_finding','{{scDeferred}}',1,'smtp','initial',now(),'{}'::jsonb);
            """, ct);

        // 10: Incomplete job (queued) -> KEPT.
        await SeedSignalWithChainAsync(owner, sigIncompleteJob, OldTime, null, OldTime,
            Guid.Parse("bbbbbbbb-0009-0009-0009-000000000009"), "queued", ct);

        // 11: Referenced in semantic_file_acl_portions -> KEPT.
        string aclRes = Sha256Hex("acl-res-keep");
        string aclPortion = Sha256Hex("acl-portion-keep");
        await PostCollectionPostgres.Sql(owner, $$"""
            set local role adlog_storage_owner;
            insert into public.semantic_qw_signals(signal_id,evaluation_mode,document_json,created_at)
            values('{{sigAclPortion}}','enabled','{{MinimalSignalDoc("enabled")}}'::jsonb,'{{OldTime:O}}');
            insert into public.semantic_file_acl_episodes(resource_key,resource,domain_id)
            values('{{aclRes}}','{}'::jsonb,1);
            insert into public.semantic_file_acl_portions(portion_id,resource_key,principal_oid,principal_name,manifest,document_json,signal_id)
            values('{{aclPortion}}','{{aclRes}}',1,'adlog_semantic_worker','[{"id":"1"}]'::jsonb,'{{MinimalSignalDoc("enabled")}}'::jsonb,'{{sigAclPortion}}');
            """, ct);

        // 12, 13, 14: Password_v2 signals (non-frozen -> KEPT, frozen+barrier_unresolved -> KEPT, frozen+resolved -> DELETED).
        await PostCollectionPostgres.Sql(owner, $$"""
            set local role adlog_storage_owner;
            -- Bypass insert-time contextual triggers while seeding synthetic password_v2 budget + signals.
            alter table public.semantic_qw_signals disable trigger password_v2_qw_index_key;
            alter table public.semantic_qw_signals disable trigger password_v2_qw_complete;
            alter table public.semantic_qw_signals disable trigger aa_qw_context_guard_v276;
            alter table public.semantic_password_checkpoints disable trigger password_v2_state_ledger_complete;
            alter table public.semantic_password_episode_budgets disable trigger password_v2_ledger_complete;
            alter table public.semantic_risk_evaluation_jobs disable trigger password_v2_job_guard;
            alter table public.semantic_risk_evaluation_jobs disable trigger password_v2_jobs_complete;

            insert into public.semantic_password_checkpoints(
                scope_digest,pin,scope_json,execution_json,state_revision,coverage_epoch,history_started,state_document,active_token,last_observed_token)
            values(sha256('pw-scope'::bytea),'{{pwPin}}','{"scope":"pw"}'::jsonb,'{"exec":"pw"}'::jsonb,1,0,true,'{"episodes":[]}'::jsonb,1,1);

            insert into public.semantic_password_episode_budgets(
                scope_digest,pin,episode_key,scope_json,execution_json,coverage_epoch,entity,seed,root_id,
                last_sequence,last_emission_id,reserved_ref_occurrences,reserved_portions,reserved_xml_bytes,
                admitted_revision,first_ledger_revision,admitted_attempt_token,admission_xid,admission_first_sequence,
                frozen,frozen_at,frozen_reason,barrier_unresolved)
            values
                (sha256('pw-scope'::bytea),'{{pwPin}}','{{pwEpOpen}}','{"scope":"pw"}'::jsonb,'{"exec":"pw"}'::jsonb,0,'{{pwEntityOpen}}','{}'::jsonb,'{{pwRoot}}',
                 1,'{{pwRoot}}',1,1,100,1,1,1,pg_current_xact_id(),1,false,null,null,false),
                (sha256('pw-scope'::bytea),'{{pwPin}}','{{pwEpBarrier}}','{"scope":"pw"}'::jsonb,'{"exec":"pw"}'::jsonb,0,'{{pwEntityBarrier}}','{}'::jsonb,'{{pwRoot}}',
                 1,'{{pwRoot}}',1,1,100,1,1,1,pg_current_xact_id(),1,true,'{{OldTime:O}}','episode_evidence_budget_exhausted',true),
                (sha256('pw-scope'::bytea),'{{pwPin}}','{{pwEpFrozen}}','{"scope":"pw"}'::jsonb,'{"exec":"pw"}'::jsonb,0,'{{pwEntityFrozen}}','{}'::jsonb,'{{pwRoot}}',
                 1,'{{pwRoot}}',1,1,100,1,1,1,pg_current_xact_id(),1,true,'{{OldTime:O}}','episode_evidence_budget_exhausted',false);

            insert into public.semantic_qw_signals(signal_id,evaluation_mode,document_json,created_at,password_scope_digest)
            values
                ('{{sigPwOpen}}','enabled','{{PasswordSignalDoc(pwPin, pwEpOpen, 1)}}'::jsonb,'{{OldTime:O}}',sha256('pw-scope'::bytea)),
                ('{{sigPwBarrier}}','enabled','{{PasswordSignalDoc(pwPin, pwEpBarrier, 2)}}'::jsonb,'{{OldTime:O}}',sha256('pw-scope'::bytea)),
                ('{{sigPwFrozen}}','enabled','{{PasswordSignalDoc(pwPin, pwEpFrozen, 3)}}'::jsonb,'{{OldTime:O}}',sha256('pw-scope'::bytea));

            insert into public.semantic_risk_evaluation_jobs(
                job_id,policy_id,policy_version,source_kind,qw_signal_id,source_reference,evaluation_mode,
                idempotency_key,evaluation_status,completed_at)
            values
                ('bbbbbbbb-0012-0012-0012-000000000012','test.qw.policy',1,'qw_signal','{{sigPwOpen}}','{{sigPwOpen}}','enabled',sha256('{{sigPwOpen}}'::bytea),'completed','{{OldTime:O}}'),
                ('bbbbbbbb-0013-0013-0013-000000000013','test.qw.policy',1,'qw_signal','{{sigPwBarrier}}','{{sigPwBarrier}}','enabled',sha256('{{sigPwBarrier}}'::bytea),'completed','{{OldTime:O}}'),
                ('bbbbbbbb-0014-0014-0014-000000000014','test.qw.policy',1,'qw_signal','{{sigPwFrozen}}','{{sigPwFrozen}}','enabled',sha256('{{sigPwFrozen}}'::bytea),'completed','{{OldTime:O}}');

            alter table public.semantic_qw_signals enable trigger password_v2_qw_index_key;
            alter table public.semantic_qw_signals enable trigger password_v2_qw_complete;
            alter table public.semantic_qw_signals enable always trigger aa_qw_context_guard_v276;
            alter table public.semantic_password_checkpoints enable trigger password_v2_state_ledger_complete;
            alter table public.semantic_password_episode_budgets enable trigger password_v2_ledger_complete;
            alter table public.semantic_risk_evaluation_jobs enable trigger password_v2_job_guard;
            alter table public.semantic_risk_evaluation_jobs enable trigger password_v2_jobs_complete;
            """, ct);

        await using var lifecycle = CreateLifecycle(fixture);
        Assert.True(await lifecycle.TryLockAsync(StorageLifecycleWorker.LockName, ct));

        await using var last = new NpgsqlCommand("""
            select signal_id from public.semantic_qw_signals where created_at=@old order by signal_id desc limit 1
            """, owner);
        last.Parameters.AddWithValue("old", OldTime);
        var expectedId = (string)(await last.ExecuteScalarAsync(ct))!;
        JsonObject? page = null;
        var cycle = await lifecycle.ExpirePartitionsAsync(CycleNow, 1000, ct,
            progress: p => { if (p["qw_signal_retention"]?["cursor"] != null) page = (JsonObject)p.DeepClone(); });
        Assert.NotNull(page);
        var persisted = await InboxPayloadRetentionPostgresTests.PersistPartitions(lifecycle, owner, page, ct);
        var cursor = persisted["qw_signal_retention"]!["cursor"]!;
        Assert.Equal(LifecycleJson.Iso(OldTime), cursor[0]!.GetValue<string>());
        Assert.Equal(expectedId, cursor[1]!.GetValue<string>());
        Assert.Equal(6L, persisted["qw_signal_retention"]!["deleted"]!.GetValue<long>());
        var finished = await InboxPayloadRetentionPostgresTests.PersistPartitions(lifecycle, owner, cycle, ct);
        Assert.False(finished["qw_signal_retention"]!.AsObject().ContainsKey("cursor"));
        var qw = cycle["qw_signal_retention"]!.AsObject();
        Assert.Equal("complete", qw["status"]!.GetValue<string>());
        // Eligible: sigClosedFirstJob (anchor detached), sigClosedExtra, sigUnpublished, sigFpFirst (anchor detached), sigFalsePositive, sigPwFrozen = 6 deleted!
        Assert.Equal(6L, qw["deleted"]!.GetValue<long>());
        Assert.Equal(4L, qw["jobs_deleted"]!.GetValue<long>());
        Assert.Equal(3L, qw["results_deleted"]!.GetValue<long>());
        Assert.Equal(5L, qw["steps_deleted"]!.GetValue<long>());
        Assert.Equal(5L, qw["contributions_deleted"]!.GetValue<long>());

        // Verify exact surviving signals.
        string[] expectedRemaining =
        [
            sigOpenFirst, sigOpenFinding,
            sigRecent, sigRecentScenario, sigOutboxFirst, sigPendingOutbox,
            sigDeferredFirst, sigDeferredOutbox, sigIncompleteJob, sigAclPortion,
            sigPwOpen, sigPwBarrier
        ];
        Array.Sort(expectedRemaining, StringComparer.Ordinal);
        await using var remainingCmd = new NpgsqlCommand("select array_agg(signal_id order by signal_id) from public.semantic_qw_signals", owner);
        string[] actualRemaining = (string[])(await remainingCmd.ExecuteScalarAsync(ct))!;
        Assert.Equal(expectedRemaining, actualRemaining);

        await using var detachedCheck = new NpgsqlCommand($"""
            select count(*)=2
               and bool_and(j.qw_signal_id is null and j.evaluation_status='completed'
                            and r.job_id=p.first_job_id and p.finding_id in ({findingClosed},{findingFp}))
            from public.semantic_finding_publications p
            join public.semantic_risk_evaluation_results r on r.job_id=p.first_job_id
            join public.semantic_risk_evaluation_jobs j on j.job_id=r.job_id
            where p.first_job_id in ('{jobClosedFirst}','{jobFpFirst}')
              and ((p.first_job_id='{jobClosedFirst}' and j.source_reference='{sigClosedFirstJob}')
                   or (p.first_job_id='{jobFpFirst}' and j.source_reference='{sigFpFirst}'))
            """, owner);
        Assert.Equal(true, await detachedCheck.ExecuteScalarAsync(ct));

        // Repeatability: second cycle deletes 0.
        var second = (await lifecycle.ExpirePartitionsAsync(CycleNow, 1000, ct))["qw_signal_retention"]!.AsObject();
        Assert.Equal(0L, second["deleted"]!.GetValue<long>());

        // Multi-batch cursor pagination test (limit=2 over 5 newly seeded old unpublished signals).
        for (int i = 1; i <= 5; i++)
        {
            string s = Sha256Hex($"cursor-batch-sig-{i}");
            await SeedSignalWithChainAsync(owner, s, OldTime.AddMinutes(i),
                Guid.NewGuid(), OldTime.AddMinutes(i), Guid.NewGuid(), "completed", ct);
        }
        await using var maintenance = new NpgsqlConnection(new NpgsqlConnectionStringBuilder(fixture.Dsn("sli_storage_lifecycle_delete_login"))
        {
            Options = "-c role=adlog_storage_lifecycle_delete"
        }.ConnectionString);
        await maintenance.OpenAsync(ct);
        DateTime cursorTime = DateTime.SpecifyKind(DateTime.MinValue, DateTimeKind.Utc);
        string cursorId = string.Empty;
        long totalDeleted = 0;
        int batches = 0;
        while (true)
        {
            await using var cmd = new NpgsqlCommand("select scanned,deleted,next_time,next_id from public.prune_qw_signals583(@cutoff,2,@time,@id)", maintenance);
            cmd.Parameters.AddWithValue("cutoff", CycleNow.AddDays(-14));
            cmd.Parameters.AddWithValue("time", cursorTime);
            cmd.Parameters.AddWithValue("id", cursorId);
            await using var r = await cmd.ExecuteReaderAsync(ct);
            Assert.True(await r.ReadAsync(ct));
            int scanned = r.GetInt32(0);
            if (scanned == 0) break;
            batches++;
            totalDeleted += r.GetInt64(1);
            cursorTime = r.GetDateTime(2);
            cursorId = r.GetString(3);
        }
        Assert.Equal(5L, totalDeleted);
        Assert.True(batches >= 3);
    }

    [Fact]
    public async Task Retention_protects_publication_anchors_and_requires_independent_proof_for_open_findings()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, """
            set local role adlog_storage_owner;
            insert into public.semantic_risk_policies(policy_id,policy_version,source_kind,lifecycle_status,definition_json,definition_sha256)
            values('test.qw.policy',1,'qw_signal','enabled','{"type":"scenario_policy"}'::jsonb,sha256('policy'::bytea));
            """, ct);

        var finding = await InsertFindingAsync(owner, "semantic:retained", "new", ct);
        var scenario = Guid.NewGuid();
        var firstJob = Guid.NewGuid();
        var secondScenario = Guid.NewGuid();
        var secondFirstJob = Guid.NewGuid();
        await SeedSignalWithChainAsync(owner, Sha256Hex("anchor"), OldTime, scenario, OldTime, firstJob, "completed", ct);
        await PublishScenarioAsync(owner, scenario, finding, firstJob, ct);
        await SeedSignalWithChainAsync(owner, Sha256Hex("other anchor"), OldTime, secondScenario, OldTime, secondFirstJob, "completed", ct);
        await PublishScenarioAsync(owner, secondScenario, finding, secondFirstJob, ct);

        string Proof(params int[] events) => JsonSerializer.Serialize(new {
            evaluation_mode = "enabled",
            evidence_refs = events.Select(id => new { storage_kind = "core_event", native_id = id.ToString(), sha256 = Sha256Hex($"event-{id}") })
        });
        await SeedSignalOnExistingScenarioAsync(owner, Sha256Hex("copied"), OldTime, scenario, Guid.NewGuid(), "completed", ct, Proof(1));
        await SeedSignalOnExistingScenarioAsync(owner, Sha256Hex("partial"), OldTime, scenario, Guid.NewGuid(), "completed", ct, Proof(1, 2));
        await SeedSignalOnExistingScenarioAsync(owner, Sha256Hex("mismatch"), OldTime, scenario, Guid.NewGuid(), "completed", ct, Proof(3));
        await PostCollectionPostgres.Sql(owner, $$"""
            set local role adlog_storage_owner;
            insert into public.finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,computer,
                method,outcome,fields,source_sha256,evidence_role)
            select {{finding}},id,'{{OldTime:O}}',4625,1,'synthetic','{}','{}','{}',sha256('event-1'::bytea),'semantic_scenario'
            from (values (1),(3)) sources(id);
            """, ct);

        await using var lifecycle = CreateLifecycle(fixture);
        Assert.True(await lifecycle.TryLockAsync(StorageLifecycleWorker.LockName, ct));
        var result = (await lifecycle.ExpirePartitionsAsync(CycleNow, 1000, ct))["qw_signal_retention"]!;
        Assert.Equal(1L, result["deleted"]!.GetValue<long>());
        await using var check = new NpgsqlCommand($"""
            select (select status from findings where id={finding})='new'
               and (select count(*) from finding_event_copies337 where finding_id={finding})=2
               and (select count(*) from semantic_finding_publications p
                    join semantic_risk_evaluation_results r on r.job_id=p.first_job_id
                    join semantic_risk_evaluation_jobs j on j.job_id=r.job_id
                    join semantic_qw_signals q on q.signal_id=j.qw_signal_id
                    where p.finding_id={finding})=2
               and not exists(select 1 from semantic_qw_signals where signal_id='{Sha256Hex("copied")}')
               and (select count(*) from semantic_qw_signals where signal_id in ('{Sha256Hex("partial")}','{Sha256Hex("mismatch")}'))=2
            """, owner);
        Assert.Equal(true, await check.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task Retention_expires_old_threshold_updates_only_after_campaign_summary_and_sample_are_durable()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var finding = await InsertFindingAsync(owner, "semantic:campaign", "active", ct);
        var scenario = Guid.NewGuid();
        var firstJob = Guid.NewGuid();
        string facts = JsonSerializer.Serialize(new { first = OldTime, last = RecentTime, attempts = 500, password_success = false, source = "synthetic" });
        await PostCollectionPostgres.Sql(owner, $$"""
            update findings set rule_code='semantic.qw.password-spray',password_threshold_facts418='{{facts}}' where id={{finding}};
            set local role adlog_storage_owner;
            insert into public.semantic_risk_policies(policy_id,policy_version,source_kind,lifecycle_status,definition_json,definition_sha256)
            values('test.qw.policy',1,'qw_signal','enabled','{"type":"scenario_policy"}'::jsonb,sha256('policy'::bytea));
            """, ct);
        await SeedSignalWithChainAsync(owner, Sha256Hex("first"), OldTime, scenario, RecentTime, firstJob, "completed", ct);
        await PublishScenarioAsync(owner, scenario, finding, firstJob, ct);
        string Update(int attempts) => JsonSerializer.Serialize(new {
            evaluation_mode = "enabled", rule_id = "qw.password-spray",
            evidence_refs = new[] { new { storage_kind = "core_event", native_id = "17", sha256 = Sha256Hex("aged out of sample") } },
            password_threshold_context = new { facts = new { first = OldTime, last = OldTime.AddMinutes(1), attempts, password_success = false, source = "synthetic" } }
        });
        await SeedSignalOnExistingScenarioAsync(owner, Sha256Hex("covered"), OldTime, scenario, Guid.NewGuid(), "completed", ct, Update(20));
        await SeedSignalOnExistingScenarioAsync(owner, Sha256Hex("not covered"), OldTime, scenario, Guid.NewGuid(), "completed", ct, Update(501));
        await SeedSignalOnExistingScenarioAsync(owner, Sha256Hex("different source"), OldTime, scenario, Guid.NewGuid(), "completed", ct,
            Update(20).Replace("synthetic", "other", StringComparison.Ordinal));
        await SeedSignalOnExistingScenarioAsync(owner, Sha256Hex("recent"), RecentTime, scenario, Guid.NewGuid(), "completed", ct, Update(400));
        await PostCollectionPostgres.Sql(owner, $$"""
            set local role adlog_storage_owner;
            insert into public.problem_campaigns444(finding_id,group_key,first_at,last_failure)
            values({{finding}},'spray:1','{{OldTime:O}}','{{RecentTime:O}}');
            insert into public.problem_campaign_sources444(scenario_id,finding_id,facts) values('{{scenario}}',{{finding}},'{{facts}}');
            """, ct);
        await using var lifecycle = CreateLifecycle(fixture);
        Assert.True(await lifecycle.TryLockAsync(StorageLifecycleWorker.LockName, ct));
        async Task<long> Prune() => (await lifecycle.ExpirePartitionsAsync(CycleNow, 1000, ct))["qw_signal_retention"]!["deleted"]!.GetValue<long>();
        Assert.Equal(0L, await Prune());
        await PostCollectionPostgres.Sql(owner, $$"""
            set local role adlog_storage_owner;
            insert into public.finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,computer,
                method,outcome,fields,source_sha256,evidence_role)
            values({{finding}},123,'{{OldTime:O}}',4625,1,'synthetic','{}','{}','{}',sha256('sample'::bytea),'semantic_scenario');
            """, ct);
        Assert.Equal(1L, await Prune());
        Assert.Equal(0L, await Prune());
        await using var check = new NpgsqlCommand($"""
            select (select status='active' and password_threshold_facts418='{facts}'::jsonb from findings where id={finding})
               and (select facts='{facts}'::jsonb from problem_campaign_sources444 where scenario_id='{scenario}')
               and exists(select 1 from finding_event_copies337 where finding_id={finding} and event_id=123)
               and not exists(select 1 from semantic_qw_signals where signal_id='{Sha256Hex("covered")}')
               and (select count(*) from semantic_qw_signals where signal_id in (
                    '{Sha256Hex("first")}','{Sha256Hex("not covered")}','{Sha256Hex("recent")}','{Sha256Hex("different source")}'))=4
            """, owner);
        Assert.Equal(true, await check.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task Migration_584_expires_only_exhausted_stale_quarantine_and_honors_concurrent_requeue()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 583);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        string forward = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/584_qw_signal_evidence_retention.sql");
        string rollback = Path.ChangeExtension(forward, ".rollback.sql");
        await PostCollectionPostgres.Sql(owner, $$"""
            set local role adlog_storage_owner;
            insert into public.semantic_risk_policies(policy_id,policy_version,source_kind,lifecycle_status,definition_json,definition_sha256)
            values('test.qw.policy',1,'qw_signal','enabled','{"type":"scenario_policy"}'::jsonb,sha256('policy'::bytea));
            insert into public.semantic_qw_signals(signal_id,evaluation_mode,document_json,created_at)
            select encode(sha256(i::text::bytea),'hex'),'enabled','{{MinimalSignalDoc("enabled")}}','{{OldTime:O}}'
            from generate_series(1,5) i;
            insert into public.semantic_risk_evaluation_jobs(
                job_id,policy_id,policy_version,source_kind,qw_signal_id,source_reference,evaluation_mode,
                idempotency_key,evaluation_status,attempt_count,last_error_code,created_at,updated_at)
            select gen_random_uuid(),'test.qw.policy',1,'qw_signal',signal_id,signal_id,'enabled',
                sha256(signal_id::bytea),case when signal_id='{{Sha256Hex("5")}}' then 'failed' else 'quarantined' end,
                case when signal_id='{{Sha256Hex("4")}}' then 1 else 5 end,'synthetic','{{OldTime:O}}',
                case when signal_id='{{Sha256Hex("3")}}' then '{{RecentTime:O}}'::timestamptz else '{{OldTime:O}}' end
            from public.semantic_qw_signals;
            """, ct);
        await using var prune = new NpgsqlCommand("""
            select deleted from public.prune_qw_signals583('2026-11-06 00:00:00+00',100,'-infinity','')
            """, owner);
        Assert.Equal(0L, await prune.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(forward, null, ct);
        await fixture.Pg.ApplyFileAsync(rollback, null, ct);
        Assert.Equal(0L, await prune.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(forward, null, ct);
        await using var worker = await fixture.Pg.OpenAsync(ct);
        await using var tx = await worker.BeginTransactionAsync(ct);
        await using var requeue = new NpgsqlCommand($"""
            update semantic_risk_evaluation_jobs set evaluation_status='queued',attempt_count=0,last_error_code=null
            where qw_signal_id='{Sha256Hex("2")}'
            """, worker, tx);
        Assert.Equal(1, await requeue.ExecuteNonQueryAsync(ct));
        Assert.Equal(1L, await prune.ExecuteScalarAsync(ct));
        await tx.CommitAsync(ct);
        Assert.Equal(0L, await prune.ExecuteScalarAsync(ct));
        await using var check = new NpgsqlCommand($"""
            select not exists(select 1 from semantic_qw_signals where signal_id='{Sha256Hex("1")}')
               and (select count(*) from semantic_qw_signals q join semantic_risk_evaluation_jobs j on j.qw_signal_id=q.signal_id)=4
               and (select evaluation_status='queued' from semantic_risk_evaluation_jobs where qw_signal_id='{Sha256Hex("2")}')
               and not has_function_privilege('adlog_user','public.qw_finding_proven584(bigint,uuid,jsonb)','EXECUTE')
               and not exists(
                   select 1 from (values (jsonb_build_object()), (jsonb_build_object('evidence_refs','[]'::jsonb)),
                                         (jsonb_build_object('evidence_refs',false))) bad(doc)
                   where public.qw_finding_proven584(1,gen_random_uuid(),bad.doc) is not false)
            """, owner);
        Assert.Equal(true, await check.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task Prune_agent_update_packages583_completes_superseded_waves_prunes_archives_and_restores()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var userDb = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await userDb.OpenAsync(ct);

        var audit = new AgentControlAudit();
        Guid agent1 = Guid.NewGuid(), agent2 = Guid.NewGuid(), agent3 = Guid.NewGuid();
        await PostCollectionPostgres.Sql(owner, $$"""
            insert into public.sli_agents(id,host_id,key_fingerprint,rights_probe) values
                ('{{agent1}}',gen_random_uuid(),repeat('1',64),'{"agent_version":"26.0.100"}'),
                ('{{agent2}}',gen_random_uuid(),repeat('2',64),'{"agent_version":"26.0.100"}'),
                ('{{agent3}}',gen_random_uuid(),repeat('3',64),'{"agent_version":"26.0.100"}');
            """, ct);

        byte[][] archives = Enumerable.Range(1, 6).Select(i => System.Text.Encoding.UTF8.GetBytes($"synthetic-msi-v{i}")).ToArray();
        string[] hashes = archives.Select(a => Convert.ToHexStringLower(SHA256.HashData(a))).ToArray();
        string[] versions = ["26.0.101", "26.0.102", "26.0.103", "26.0.104", "26.0.105", "26.0.106"];

        for (int i = 0; i < 6; i++)
        {
            await using var ins = new NpgsqlCommand("""
                insert into public.sli_agent_update_packages(sha256,version,manifest,archive,created_at)
                values(@sha,@ver,@manifest::jsonb,@arch,@created)
                """, owner);
            ins.Parameters.AddWithValue("sha", hashes[i]);
            ins.Parameters.AddWithValue("ver", versions[i]);
            ins.Parameters.AddWithValue("manifest", JsonSerializer.Serialize(new { component = "agent", package_id = "sli.agent", format = "msi", version = versions[i], sha256 = hashes[i] }));
            ins.Parameters.AddWithValue("arch", archives[i]);
            ins.Parameters.AddWithValue("created", OldTime.AddDays(i));
            await ins.ExecuteNonQueryAsync(ct);
        }

        Guid supersededShippedWave = Guid.NewGuid();
        Guid activeManualWave = Guid.NewGuid();
        Guid currentShippedWave = Guid.NewGuid();
        await PostCollectionPostgres.Sql(owner, $$"""
            -- p0 (oldest): superseded running shipped wave + historical result + T109 offer -> wave completed, archive pruned, history kept.
            insert into public.sli_agent_update_waves(id,package_sha256,version,batch_size,error_threshold,created_by,status)
            values('{{supersededShippedWave}}','{{hashes[0]}}','{{versions[0]}}',100,1000,'native:shipped-agent','running');
            insert into public.sli_agent_update_results(agent_id,package_sha256,status,version)
            values('{{agent1}}','{{hashes[0]}}','updated','{{versions[0]}}');
            insert into public.sli_agent_update_offers(agent_id,package_sha256,offered_at,reported_at,installed)
            values('{{agent1}}','{{hashes[0]}}',clock_timestamp(),clock_timestamp(),true);
            insert into public.sli_agent_audit(action,actor,target,details)
            values('update_assign','native:shipped-agent','{{agent1:D}}','{"sha256":"{{hashes[0]}}"}'::jsonb);

            -- p1: referenced by manual policy -> archive KEPT.
            insert into public.sli_agent_update_policy(agent_id,package_sha256)
            values('{{agent2}}','{{hashes[1]}}');

            -- p2: referenced by active manual running wave -> archive KEPT.
            insert into public.sli_agent_update_waves(id,package_sha256,version,batch_size,error_threshold,created_by,status)
            values('{{activeManualWave}}','{{hashes[2]}}','{{versions[2]}}',10,1,'session:admin','running');

            -- p3, p4, p5 are newest 3; p5 is current shipped update with running shipped wave.
            insert into public.sli_agent_update_waves(id,package_sha256,version,batch_size,error_threshold,created_by,status)
            values('{{currentShippedWave}}','{{hashes[5]}}','{{versions[5]}}',100,1000,'native:shipped-agent','running');
            insert into public.platform_settings(key,value,updated_by)
            values('agents.shipped_update','{{hashes[5]}}','native:shipped-agent')
            on conflict(key) do update set value=excluded.value;
            """, ct);

        // Run through LifecycleRuntime.ExpirePartitionsAsync!
        await using var lifecycle = CreateLifecycle(fixture);
        Assert.True(await lifecycle.TryLockAsync(StorageLifecycleWorker.LockName, ct));
        var cycle = await lifecycle.ExpirePartitionsAsync(CycleNow, 1000, ct);
        var pkgRet = cycle["agent_update_package_retention"]!.AsObject();
        Assert.Equal(1L, pkgRet["waves_completed"]!.GetValue<long>());
        Assert.Equal(1L, pkgRet["packages_pruned"]!.GetValue<long>());

        // Check waves and archives.
        await using (var check = new NpgsqlCommand("""
            select
                (select status from public.sli_agent_update_waves where id=@superseded)='completed'
                and (select finished_at is not null from public.sli_agent_update_waves where id=@superseded)
                and (select status from public.sli_agent_update_waves where id=@manual)='running'
                and (select status from public.sli_agent_update_waves where id=@current)='running'
                and (select archive is null from public.sli_agent_update_packages where sha256=@p0)
                and (select archive is not null from public.sli_agent_update_packages where sha256=@p1)
                and (select archive is not null from public.sli_agent_update_packages where sha256=@p2)
                and (select archive is not null from public.sli_agent_update_packages where sha256=@p3)
                and (select archive is not null from public.sli_agent_update_packages where sha256=@p4)
                and (select archive is not null from public.sli_agent_update_packages where sha256=@p5)
                and (select count(*) from public.sli_agent_update_results where package_sha256=@p0)=1
                and (select count(*) from public.sli_agent_update_offers where package_sha256=@p0)=1
            """, owner))
        {
            check.Parameters.AddWithValue("superseded", supersededShippedWave);
            check.Parameters.AddWithValue("manual", activeManualWave);
            check.Parameters.AddWithValue("current", currentShippedWave);
            for (int i = 0; i < 6; i++) check.Parameters.AddWithValue($"p{i}", hashes[i]);
            Assert.Equal(true, await check.ExecuteScalarAsync(ct));
        }

        // Verify DownloadPackageAsync, AssignAsync, CreateWaveAsync cleanly return 404 on pruned p0,
        // while ListPackagesAsync and ReportAsync remain NULL-safe!
        var updates = new AgentUpdateService(audit);
        var admin = new AgentUpdateAdministration(audit, new ConfigurationBuilder().Build());
        await using (var tx = await userDb.BeginTransactionAsync(ct))
        {
            // Temporarily point agent3 policy directly to p0 (bypassing AssignAsync) to prove DownloadPackageAsync itself returns 404, not InvalidCastException.
            await using (var forcePolicy = new NpgsqlCommand("insert into sli_agent_update_policy(agent_id,package_sha256) values(@a,@p)", userDb, tx))
            {
                forcePolicy.Parameters.AddWithValue("a", agent3);
                forcePolicy.Parameters.AddWithValue("p", hashes[0]);
                await forcePolicy.ExecuteNonQueryAsync(ct);
            }
            var dlErr = await Assert.ThrowsAsync<AgentControlException>(() => updates.DownloadPackageAsync(userDb, tx, new AgentIdentity(agent3, Guid.NewGuid(), new string('3', 64), "active"), hashes[0], ct));
            Assert.Equal(404, dlErr.Status);

            var assignErr = await Assert.ThrowsAsync<AgentControlException>(() => admin.AssignAsync(userDb, tx,
                JsonSerializer.SerializeToElement(new { agent_id = agent3.ToString("D"), sha256 = hashes[0] }), "session:1", ct));
            Assert.Equal(404, assignErr.Status);
            Assert.Equal("agent_package_not_found", assignErr.Message);

            var waveErr = await Assert.ThrowsAsync<AgentControlException>(() => admin.CreateWaveAsync(userDb, tx,
                JsonSerializer.SerializeToElement(new { sha256 = hashes[0], batch_size = 1, error_threshold = 0, agent_ids = new[] { agent3.ToString("D") } }), "session:1", ct));
            Assert.Equal(404, waveErr.Status);
            Assert.Equal("agent_package_not_found", waveErr.Message);

            var list = await admin.ListPackagesAsync(userDb, tx, "session:1", ct);
            Assert.Equal(6, list.GetProperty("items").GetArrayLength());

            var rep = await updates.ReportAsync(userDb, tx, new AgentIdentity(agent1, Guid.NewGuid(), new string('1', 64), "active"),
                new JsonObject { ["sha256"] = hashes[0], ["status"] = "updated", ["reason"] = null, ["version"] = versions[0] }, ct);
            Assert.Equal("recorded", rep["status"]!.GetValue<string>());

            await tx.RollbackAsync(ct);
        }

        // Verify restore_agent_update_package_archive583 rejects tampered bytes.
        var badRestore = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using var cmd = new NpgsqlCommand("select public.restore_agent_update_package_archive583(@sha,@arch)", userDb);
            cmd.Parameters.AddWithValue("sha", hashes[0]);
            cmd.Parameters.AddWithValue("arch", "wrong-bytes"u8.ToArray());
            await cmd.ExecuteScalarAsync(ct);
        });
        Assert.Equal("22023", badRestore.SqlState);

        // Verify ShippedAgentUpdate.RegisterAsync restores pruned p0 archive AND completes superseded currentShippedWave!
        string dir = Path.Combine(fixture.Pg.Root, "shipped-restore");
        Directory.CreateDirectory(dir);
        string msi = Path.Combine(dir, "SliAgent.msi");
        await File.WriteAllBytesAsync(msi, archives[0], ct);
        await File.WriteAllTextAsync(msi + ".json", JsonSerializer.Serialize(new { product_version = versions[0], sha256 = hashes[0] }), ct);

        await ShippedAgentUpdate.RegisterAsync(userDb, dir, audit, ct);

        await using (var restoredCheck = new NpgsqlCommand("""
            select (select archive from public.sli_agent_update_packages where sha256=@p0)=@arch
               and (select status from public.sli_agent_update_waves where id=@current)='completed'
            """, owner))
        {
            restoredCheck.Parameters.AddWithValue("p0", hashes[0]);
            restoredCheck.Parameters.AddWithValue("arch", archives[0]);
            restoredCheck.Parameters.AddWithValue("current", currentShippedWave);
            Assert.Equal(true, await restoredCheck.ExecuteScalarAsync(ct));
        }
    }

    [Fact]
    public async Task Migration_583_apply_rollback_reapply_parity_from_582()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 582);
        await using var owner = await fixture.Pg.OpenAsync(ct);

        await using (var maxVer = new NpgsqlCommand("select max(version) from public.schema_migrations", owner))
            Assert.Equal(582, await maxVer.ExecuteScalarAsync(ct));

        string forward = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/583_qw_and_update_package_retention.sql");
        string rollback = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/583_qw_and_update_package_retention.rollback.sql");

        // Apply 583.
        await fixture.Pg.ApplyFileAsync(forward, null, ct);
        await using (var applied = new NpgsqlCommand("""
            select (select max(version) from public.schema_migrations)=583
               and to_regprocedure('public.prune_qw_signals583(timestamptz,integer,timestamptz,text)') is not null
               and to_regprocedure('public.prune_agent_update_packages583(integer)') is not null
               and to_regprocedure('public.restore_agent_update_package_archive583(text,bytea)') is not null
               and to_regclass('public.semantic_qw_signals_retention583') is not null
               and to_regclass('public.semantic_risk_evaluation_jobs_qw_retention583') is not null
               and to_regclass('public.semantic_scenario_steps_qw_retention583') is not null
               and to_regclass('public.semantic_risk_contributions_qw_retention583') is not null
               and (select is_nullable='YES' from information_schema.columns
                    where table_schema='public' and table_name='sli_agent_update_packages' and column_name='archive')
            """, owner))
            Assert.Equal(true, await applied.ExecuteScalarAsync(ct));

        // Rollback 583 when no archives are NULL -> restores NOT NULL and removes all 583 objects.
        await fixture.Pg.ApplyFileAsync(rollback, null, ct);
        await using (var rolledBack = new NpgsqlCommand("""
            select (select max(version) from public.schema_migrations)=582
               and to_regprocedure('public.prune_qw_signals583(timestamptz,integer,timestamptz,text)') is null
               and to_regprocedure('public.prune_agent_update_packages583(integer)') is null
               and to_regprocedure('public.restore_agent_update_package_archive583(text,bytea)') is null
               and to_regclass('public.semantic_qw_signals_retention583') is null
               and to_regclass('public.semantic_risk_evaluation_jobs_qw_retention583') is null
               and to_regclass('public.semantic_scenario_steps_qw_retention583') is null
               and to_regclass('public.semantic_risk_contributions_qw_retention583') is null
               and (select is_nullable='NO' from information_schema.columns
                    where table_schema='public' and table_name='sli_agent_update_packages' and column_name='archive')
            """, owner))
            Assert.Equal(true, await rolledBack.ExecuteScalarAsync(ct));

        // Reapply 583, insert a NULL archive row, rollback again (conditional NOT NULL skip), and reapply cleanly!
        await fixture.Pg.ApplyFileAsync(forward, null, ct);
        string nullSha = Sha256Hex("pruned-before-rollback");
        await PostCollectionPostgres.Sql(owner, $$"""
            set local role adlog_storage_owner;
            insert into public.sli_agent_update_packages(sha256,version,manifest,archive)
            values('{{nullSha}}','26.0.1','{"component":"agent","package_id":"sli.agent"}'::jsonb,null);
            """, ct);

        await fixture.Pg.ApplyFileAsync(rollback, null, ct);
        await using (var rolledBackWithNull = new NpgsqlCommand("""
            select (select max(version) from public.schema_migrations)=582
               and (select is_nullable='YES' from information_schema.columns
                    where table_schema='public' and table_name='sli_agent_update_packages' and column_name='archive')
            """, owner))
            Assert.Equal(true, await rolledBackWithNull.ExecuteScalarAsync(ct));

        await fixture.Pg.ApplyFileAsync(forward, null, ct);
        await using (var reapplied = new NpgsqlCommand("select max(version) from public.schema_migrations", owner))
            Assert.Equal(583, await reapplied.ExecuteScalarAsync(ct));
    }

    private static LifecycleRuntime CreateLifecycle(SqlPostgresFixture fixture) => new(name => name switch
    {
        "ADLOG_PG_DSN" => fixture.Dsn("sli_storage_lifecycle_login"),
        "ADLOG_STORAGE_LIFECYCLE_DELETE_DSN" => fixture.Dsn("sli_storage_lifecycle_delete_login"),
        _ => null
    }, new LifecycleFiles(fixture.Pg.Root));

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
                    strict_keys_json,merge_window_seconds,title,explanation,first_seen_utc,last_seen_utc,risk_class)
                values('{{sid}}','qw.test','security_incident',sha256('{{sid}}'::bytea),sha256('{{sid}}'::bytea),'test',
                    '{}'::jsonb,300,'Synthetic','Synthetic','{{scenarioLastSeen:O}}','{{scenarioLastSeen:O}}','medium');
                insert into public.semantic_risk_evaluation_results(
                    job_id,scenario_id,evaluation_mode,risk_class,raw_score,display_score,hard_critical,
                    confidence,confidence_score,coverage_status,evaluation_ms)
                values('{{jobId}}','{{sid}}','enabled','medium',25,25,false,'high',80,'complete',1);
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
        Guid scenarioId, Guid jobId, string jobStatus, CancellationToken ct, string? document = null)
    {
        await PostCollectionPostgres.Sql(owner, $$"""
            set local role adlog_storage_owner;
            insert into public.semantic_qw_signals(signal_id,evaluation_mode,document_json,created_at)
            values('{{signalId}}','enabled','{{document ?? MinimalSignalDoc("enabled")}}'::jsonb,'{{createdAt:O}}');
            insert into public.semantic_risk_evaluation_jobs(
                job_id,policy_id,policy_version,source_kind,qw_signal_id,source_reference,evaluation_mode,
                idempotency_key,evaluation_status,completed_at)
            values('{{jobId}}','test.qw.policy',1,'qw_signal','{{signalId}}','{{signalId}}','enabled',
                sha256('{{jobId}}'::bytea),'{{jobStatus}}','{{createdAt:O}}');
            insert into public.semantic_risk_evaluation_results(
                job_id,scenario_id,evaluation_mode,risk_class,raw_score,display_score,hard_critical,
                confidence,confidence_score,coverage_status,evaluation_ms)
            values('{{jobId}}','{{scenarioId}}','enabled','medium',25,25,false,'high',80,'complete',1);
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
