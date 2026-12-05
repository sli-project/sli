using System.Diagnostics;
using Npgsql;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed partial class AdDcImportPerformanceTests
{
    private static async Task SeedVolumeFindings(NpgsqlConnection owner, DateTimeOffset queueEnd, bool largeQueue, CancellationToken ct)
    {
        // Retain the findings produced by catch-up. Fill the remaining slots from
        // actual admitted evidence to model the stand's pre-existing work queue.
        await using var command = new NpgsqlCommand("""
            with ranked as (
                select id,rule_code,row_number() over(partition by rule_code order by last_seen_utc desc,id) as position
                from findings
                where rule_code in ('semantic.qw.password-brute-force','semantic.qw.password-spray')
                  and status not in ('closed','false_positive')
            )
            update findings f set status='closed'
            from ranked r where f.id=r.id
              and r.position>case when r.rule_code='semantic.qw.password-spray' then 1 else @open_brute end;

            insert into semantic_risk_policies(policy_id,policy_version,source_kind,lifecycle_status,definition_json,definition_sha256)
            values('volume-fixture',1,'control_health','disabled','{}',sha256('{}'::bytea));

            with existing as (
                select count(*) filter (where status not in ('closed','false_positive') and rule_code='semantic.qw.password-brute-force') as brute,
                       count(*) filter (where status not in ('closed','false_positive') and rule_code='semantic.qw.password-spray') as spray,
                       count(*) filter (where status in ('closed','false_positive')) as closed
                from findings where rule_code in ('semantic.qw.password-brute-force','semantic.qw.password-spray')
            ), native as materialized (
                select h.*, h.method#>>'{$principals,TargetUserName}' as account,
                       h.method#>>'{$principals,IpAddress}' as address
                from event_hot h where h.event_kind=4625
                  and h.method#>>'{$principals,TargetUserName}' like 'volume-user-%'
            ), groups as (
                select account, min(address) as address, row_number() over(order by account) as position
                from native group by account
            ), slots as (
                select g.account,g.address,'semantic.qw.password-brute-force' as rule,
                    case when g.position<=@open_brute-e.brute then 'new' else 'closed' end as status
                from groups g cross join existing e where g.position<=@open_brute-e.brute+greatest(0,580-e.closed)
                union all
                select 'volume-spray','192.0.2.1','semantic.qw.password-spray','new' from existing where spray=0
            ), evidence as materialized (
                select s.*,n.event_id,n.time_created_utc,n.event_kind,n.domain_id,n.actor,n.target,n.source,n.computer,
                       n.method,n.outcome,n.fields,n.source_sha256,n.event_record_id
                from slots s join native n on n.address=s.address
                   and (n.account=s.account or s.rule='semantic.qw.password-spray')
                union all
                select 'volume-closed-'||n,'192.0.2.1','semantic.qw.password-brute-force','closed',
                       witness.event_id,witness.time_created_utc-interval '14 days',witness.event_kind,witness.domain_id,
                       witness.actor,witness.target,witness.source,witness.computer,witness.method,witness.outcome,
                       witness.fields,witness.source_sha256,witness.event_record_id
                from (select * from native order by event_id limit 1) witness cross join generate_series(1,@historical_count) n
            ), inserted as (
                insert into findings(fingerprint,rule_code,title,status,severity,source,target,evidence_count,
                    first_seen_utc,last_seen_utc,created_at,password_threshold_facts418)
                select 'semantic:'||encode(sha256(('volume:'||rule||':'||account)::bytea),'hex'),rule,
                    case when rule='semantic.qw.password-spray' then 'Password spray' else 'Password brute force' end,
                    status,'high',address,account,count(*),to_char(min(time_created_utc),'YYYY-MM-DD"T"HH24:MI:SS.US')||'+00:00',
                    to_char(max(time_created_utc),'YYYY-MM-DD"T"HH24:MI:SS.US')||'+00:00',min(time_created_utc),
                    case when account like 'volume-closed-%' then jsonb_build_object('version',1,'attempts',count(*),
                        'account',account,'account_count',1,'address_count',1,'addresses',jsonb_build_array(address),
                        'first',min(time_created_utc),'last',max(time_created_utc),'password_success',false) end
                from evidence group by rule,status,account,address
                returning id,fingerprint,evidence_count
            ), copies as (
                insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,actor,target,source,
                    computer,method,outcome,fields,source_sha256,evidence_role,event_record_id)
                select f.id,e.event_id,e.time_created_utc,e.event_kind,e.domain_id,e.actor,e.target,e.source,
                    e.computer,e.method,e.outcome,e.fields,e.source_sha256,'semantic_scenario',e.event_record_id
                from evidence e join inserted f on f.fingerprint='semantic:'||encode(sha256(('volume:'||e.rule||':'||e.account)::bytea),'hex')
                -- The historical findings have published facts and their event copies have already expired.
                where e.account not like 'volume-closed-%'
            ), published as materialized (
                select f.*,md5('volume-scenario-'||f.id)::uuid as scenario,md5('volume-job-'||f.id)::uuid as job,
                       md5('volume-observation-'||f.id)::uuid as observation
                from inserted f
            ), scenarios as (
                insert into semantic_security_scenarios(scenario_id,scenario_kind,result_class,identity_key,scenario_key,
                    partition_key,strict_keys_json,merge_window_seconds,title,explanation,first_seen_utc,last_seen_utc,risk_class)
                select scenario,'volume-fixture','control_gap',sha256(('volume-identity-'||id)::bytea),
                       sha256(('volume-scenario-'||id)::bytea),'synthetic','{}',300,'Synthetic password finding',
                       'Historical queue fixture',now(),now(),'high'
                from published returning scenario_id
            ), observations as (
                insert into semantic_control_health_observations(observation_id,observation_key,control_id,partition_key,
                    coverage_status,reason,observed_at_utc,source_reference)
                select observation,sha256(('volume-observation-'||id)::bytea),'volume-fixture','synthetic',
                       'unknown','Historical queue fixture',now(),'volume-fixture-'||id
                from published returning observation_id
            ), jobs as (
                insert into semantic_risk_evaluation_jobs(job_id,policy_id,policy_version,source_kind,control_health_id,
                    source_reference,evaluation_mode,idempotency_key,evaluation_status,completed_at)
                select p.job,'volume-fixture',1,'control_health',o.observation_id,o.observation_id::text,
                       'enabled',sha256(('volume-job-'||p.id)::bytea),'completed',now()
                from published p join observations o on o.observation_id=p.observation returning job_id
            ), results as (
                insert into semantic_risk_evaluation_results(job_id,scenario_id,evaluation_mode,risk_class,raw_score,
                    display_score,hard_critical,confidence,confidence_score,coverage_status,evaluation_ms)
                select j.job_id,s.scenario_id,'enabled','high',1,1,false,'low',1,'unknown',1
                from published p join jobs j on j.job_id=p.job join scenarios s on s.scenario_id=p.scenario
                returning scenario_id,job_id
            )
            insert into semantic_finding_publications(scenario_id,finding_id,first_job_id,finding_fingerprint,published_evidence_count)
            select r.scenario_id,p.id,r.job_id,p.fingerprint,p.evidence_count
            from published p join results r on r.scenario_id=p.scenario;

            with heavy as (
                select distinct on(rule_code) id,rule_code,target
                from findings where @large_queue and status in ('new','confirmed','repeated')
                  and rule_code in ('semantic.qw.password-brute-force','semantic.qw.password-spray')
                order by rule_code,last_seen_utc desc,id
            ), addresses as (
                select jsonb_agg('192.0.2.'||n order by n) as names from generate_series(1,100) n
            )
            update findings f set severity='critical',last_seen_utc=(@queue_end-interval '1 second')::text,
                password_threshold_facts418=jsonb_build_object('version',1,'attempts',1210667,'account',h.target,
                    'account_count',case when h.rule_code='semantic.qw.password-spray' then 100 else 1 end,
                    'accounts',jsonb_build_array(h.target),'address_count',100,'addresses',a.names,
                    'first',@queue_end-interval '1 hour','last',@queue_end-interval '1 second',
                    'password_success',h.rule_code='semantic.qw.password-brute-force')
            from heavy h cross join addresses a where f.id=h.id;

            select count(*) filter(where status not in ('closed','false_positive') and rule_code='semantic.qw.password-brute-force'),
                   count(*) filter(where status not in ('closed','false_positive') and rule_code='semantic.qw.password-spray'),
                   count(*) filter(where status in ('closed','false_positive'))
            from findings f where rule_code in ('semantic.qw.password-brute-force','semantic.qw.password-spray')
              and exists(select 1 from semantic_finding_publications p where p.finding_id=f.id);
            """, owner) { CommandTimeout = 0 };
        int openBrute = largeQueue ? 199 : 174;
        int historicalCount = largeQueue ? 89_800 : 0;
        command.Parameters.AddWithValue("open_brute", openBrute);
        command.Parameters.AddWithValue("historical_count", historicalCount);
        command.Parameters.AddWithValue("large_queue", largeQueue);
        command.Parameters.AddWithValue("queue_end", queueEnd);
        await using var rows = await command.ExecuteReaderAsync(ct);
        Assert.True(await rows.ReadAsync(ct));
        Assert.Equal(openBrute, rows.GetInt64(0));
        Assert.Equal(1, rows.GetInt64(1));
        if (largeQueue)
            Assert.True(rows.GetInt64(2) >= historicalCount);
        else
            Assert.Equal(580, rows.GetInt64(2));
    }

    private static async Task<VolumeTiming[]> MeasureVolumeDetection(NpgsqlConnection owner, NpgsqlConnection probe,
        VolumeIngest ingest, NpgsqlConnection worker, PasswordScope scope, SemanticProduction production, CancellationToken ct)
    {
        await PostCollectionPostgres.Sql(owner, """
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
            values(gen_random_uuid(),1,1,'telegram',true);
            """, ct);
        // The worker commits the real Telegram outbox row. The test has no
        // delivery consumer, so the outbound transport stays disconnected.
        var at = DateTimeOffset.UtcNow.AddSeconds(-1);
        var brute = Enumerable.Range(0, 21).Select(i => new VolumeEvent(i == 20 ? 4624 : 4625,
            at.AddMilliseconds(i), VolumeAccount(1), VolumeBruteAddress, AccountId: 1));
        var spray = Enumerable.Range(1, 30).Select(i => new VolumeEvent(4625, at.AddMilliseconds(21 + i),
            VolumeAccount(i), VolumeSprayAddress, AccountId: i));
        var watch = Stopwatch.StartNew();
        await ingest.WriteAsync(brute.Concat(spray).ToArray(), "Security", ct);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var pipeline = Poll();
        var rows = new (double? Finding, double? Queued)[2];
        try
        {
            using var cadence = new PeriodicTimer(TimeSpan.FromSeconds(1));
            do
            {
                if (pipeline.IsCompleted) await pipeline;
                await using var command = new NpgsqlCommand("""
                    select f.rule_code,exists(select 1 from notification_outbox n
                        where n.publication_scenario_id=p.scenario_id and n.channel='telegram' and n.state='pending')
                    from semantic_finding_publications p join findings f on f.id=p.finding_id
                    where exists(select 1 from finding_event_copies337 e
                        where e.finding_id=f.id and e.time_created_utc>=@at
                        and e.method#>>'{$principals,IpAddress}'=case f.rule_code
                            when 'semantic.qw.password-brute-force' then @brute
                            when 'semantic.qw.password-spray' then @spray end)
                    """, probe);
                command.Parameters.AddWithValue("at", at.AddTicks(-(at.Ticks % 10)));
                command.Parameters.AddWithValue("brute", VolumeBruteAddress);
                command.Parameters.AddWithValue("spray", VolumeSprayAddress);
                await using var reader = await command.ExecuteReaderAsync(ct);
                while (await reader.ReadAsync(ct))
                {
                    int index = reader.GetString(0) == "semantic.qw.password-brute-force" ? 0 : 1;
                    double elapsed = watch.Elapsed.TotalSeconds;
                    rows[index].Finding ??= elapsed;
                    if (reader.GetBoolean(1)) rows[index].Queued ??= elapsed;
                }
                if (rows.All(row => row.Queued.HasValue) || watch.Elapsed.TotalSeconds >= 300) break;
            } while (await cadence.WaitForNextTickAsync(ct));
        }
        finally
        {
            await stop.CancelAsync();
            await pipeline;
        }
        return
        [
            DetectionTiming("Brute force to finding", rows[0].Finding, 120),
            DetectionTiming("Brute force to Telegram queue", rows[0].Queued, 300),
            DetectionTiming("Spray to finding", rows[1].Finding, 120),
            DetectionTiming("Spray to Telegram queue", rows[1].Queued, 300)
        ];

        async Task Poll()
        {
            try
            {
                while (true)
                {
                    foreach (string rule in PasswordAttacks.Rules)
                        await DetectionProducer.RunPasswordThreshold(worker, scope, rule, DateTimeOffset.UtcNow, stop.Token, live: true);
                    await DrainVolumeRisk(production, worker, fresh: true, stop.Token);
                    await Task.Delay(TimeSpan.FromSeconds(new SemanticProductionOptions().PollSeconds), stop.Token);
                }
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) {}
        }

        static VolumeTiming DetectionTiming(string name, double? value, int seconds) =>
            new(name, value, value, $"< {seconds} s", value < seconds, value is null ? "not observed by 300 s" : null);
    }
}
