using System.Diagnostics;
using System.Globalization;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Npgsql;
using NpgsqlTypes;
using Sli.Server.Ad;
using Sli.Server.Domains;
using Sli.Server.Problems;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Problems;

public sealed class ColdIndexAndDomainCachePostgresTests(ITestOutputHelper output)
{
    [Fact]
    public async Task Cold_event_indexes_drive_index_scans_and_inherit_future_partitions()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await fixture.RollbackAfterAsync(623, ct);

        string migration624 = MigrationDirectory.Read(624).Single(m => m.Version == 624).Path;
        var coldMonth1 = new DateTimeOffset(2025, 1, 10, 12, 0, 0, TimeSpan.Zero);
        var coldMonth2 = new DateTimeOffset(2025, 2, 10, 12, 0, 0, TimeSpan.Zero);
        var windowStart = new DateTimeOffset(2025, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var windowEnd = new DateTimeOffset(2025, 3, 1, 0, 0, 0, TimeSpan.Zero);

        await using (var owner = await fixture.Pg.OpenAsync(ct))
        {
            await PostCollectionPostgres.Sql(owner, """
                insert into domains(id,forest_id,fqdn)
                select 2,forest_id,'other.example.test' from domains where id=1 on conflict do nothing;
                insert into servers(id,domain_id,hostname,fqdn,role,is_active)
                values
                    (901,1,'dc01','dc01.example.test','domain_controller',true),
                    (902,2,'dc02','dc02.other.example.test','domain_controller',true)
                on conflict do nothing;
                select public.create_event_storage_partitions('2025-01-01','2025-02-28');
                """, ct);

            // Seed high-volume background rows in domain 1 across another event_kind (4688) plus target 4624 rows in domain 1.
            await using var seed = new NpgsqlCommand("""
                insert into public.event_cold_facts(
                    event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields,source_sha256)
                select n,
                    case when n % 2 = 0 then @m1 else @m2 end + (n % 86400) * interval '1 second',
                    case when n <= 12 then 4624 else 4688 end,
                    1,
                    'S-1-5-21-100000001-200000002-300000003-1001',
                    'target',
                    '192.0.2.10',
                    'dc01.example.test',
                    jsonb_build_object('$server_id',901,'$channel','Security',
                        '$provider','Microsoft-Windows-Security-Auditing','LogonType','2'),
                    '{}'::jsonb,
                    '{}'::jsonb,
                    sha256(('fact-'||n)::bytea)
                from generate_series(1, 20000) n;

                insert into public.event_cold_daily(
                    day,grouping_key,event_kind,domain_id,actor,target,source,computer,method,outcome,
                    event_count,first_seen_utc,last_seen_utc)
                select ((case when n % 2 = 0 then @m1 else @m2 end) at time zone 'UTC')::date,
                    sha256(('daily-'||n)::bytea),
                    case when n <= 12 then 4624 else 4688 end,
                    1,
                    'S-1-5-21-100000001-200000002-300000003-1001',
                    'target',
                    '192.0.2.10',
                    'dc01.example.test',
                    jsonb_build_object('$server_id',901,'$channel','Security',
                        '$provider','Microsoft-Windows-Security-Auditing','LogonType','2'),
                    '{}'::jsonb,
                    5,
                    date_trunc('day', case when n % 2 = 0 then @m1 else @m2 end) + interval '1 hour',
                    date_trunc('day', case when n % 2 = 0 then @m1 else @m2 end) + interval '2 hour'
                from generate_series(1, 20000) n;

                analyze public.event_cold_facts;
                analyze public.event_cold_daily;
                """, owner) { CommandTimeout = 0 };
            seed.Parameters.AddWithValue("m1", coldMonth1);
            seed.Parameters.AddWithValue("m2", coldMonth2);
            await seed.ExecuteNonQueryAsync(ct);
        }

        await fixture.Pg.ApplyMigrationsAsync([migration624], ct);

        await using var ownerCheck = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(ownerCheck, "analyze public.event_cold_facts; analyze public.event_cold_daily;", ct);

        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Storage:HotRetentionDays"] = "1",
            ["Storage:ShortRetentionDays"] = "1"
        }).Build();
        string sourceSql = AdAccountEvents.Source(config, daily: true, scope: " and h.domain_id=any($4)", hot: false)
            + " select e.* from account_events e where e.time_created_utc>=$2 and e.time_created_utc<$3 order by e.time_created_utc,e.id,e.summary_key";

        await using (var reader = new NpgsqlConnection(fixture.Dsn("adlog_user")))
        {
            await reader.OpenAsync(ct);
            await PostCollectionPostgres.Sql(reader, "set jit=off", ct);

            await using var explain = new NpgsqlCommand("explain (analyze,buffers,format json) " + sourceSql, reader);
            explain.Parameters.AddWithValue(new[] { 4624 });
            explain.Parameters.AddWithValue(windowStart);
            explain.Parameters.AddWithValue(windowEnd);
            explain.Parameters.AddWithValue(new long[] { 1 });

            var doc = JsonNode.Parse((string)(await explain.ExecuteScalarAsync(ct))!)![0]!;
            double execMs = doc["Execution Time"]!.GetValue<double>();
            var scans = PlanNodes(doc["Plan"]!).Where(n => n["Relation Name"] is not null).ToArray();
            foreach (var scan in scans)
            {
                output.WriteLine($"{scan["Node Type"]} on {scan["Relation Name"]} ({scan["Index Name"]}) loops={scan["Actual Loops"]} rows={scan["Actual Rows"]}");
            }
            output.WriteLine($"AdAccountEvents.Source cold query: {execMs:F2} ms");

            var coldFactScans = scans.Where(n => n["Relation Name"]!.ToString().StartsWith("event_cold_facts_m2025", StringComparison.Ordinal)).ToArray();
            var coldDailyScans = scans.Where(n => n["Relation Name"]!.ToString().StartsWith("event_cold_daily_m2025", StringComparison.Ordinal)).ToArray();
            Assert.NotEmpty(coldFactScans);
            Assert.NotEmpty(coldDailyScans);
            Assert.All(coldFactScans, n =>
            {
                Assert.NotEqual("Seq Scan", n["Node Type"]?.ToString());
                Assert.StartsWith("ecf624_", n["Index Name"]?.ToString() ?? "", StringComparison.Ordinal);
            });
            Assert.All(coldDailyScans, n =>
            {
                Assert.NotEqual("Seq Scan", n["Node Type"]?.ToString());
                Assert.StartsWith("ecd624_", n["Index Name"]?.ToString() ?? "", StringComparison.Ordinal);
            });

            await using var verifyRows = new NpgsqlCommand(sourceSql, reader);
            verifyRows.Parameters.AddWithValue(new[] { 4624 });
            verifyRows.Parameters.AddWithValue(windowStart);
            verifyRows.Parameters.AddWithValue(windowEnd);
            verifyRows.Parameters.AddWithValue(new long[] { 1 });
            int count = 0;
            await using var rowsReader = await verifyRows.ExecuteReaderAsync(ct);
            while (await rowsReader.ReadAsync(ct)) count++;
            Assert.Equal(24, count);
        }

        // Future partitions must automatically inherit both indexes.
        await PostCollectionPostgres.Sql(ownerCheck, "select public.create_event_storage_partitions('2040-06-01','2040-06-01')", ct);
        await using (var checkFuture = new NpgsqlCommand("""
            select count(*) from pg_inherits a
            join pg_index i on i.indexrelid=a.inhrelid
            where a.inhparent in ('public.event_cold_facts_domain_kind_time624'::regclass,
                                  'public.event_cold_daily_domain_kind_day624'::regclass)
              and i.indrelid in (to_regclass('public.event_cold_facts_m204006'),
                                 to_regclass('public.event_cold_daily_m204006'))
              and i.indisvalid and i.indisready
            """, ownerCheck))
        {
            Assert.Equal(2L, (long)(await checkFuture.ExecuteScalarAsync(ct))!);
        }

        // Rollback removes both indexes cleanly, and reapply restores them.
        await fixture.RollbackAfterAsync(623, ct);
        await using (var checkRemoved = new NpgsqlCommand("""
            select to_regclass('public.event_cold_facts_domain_kind_time624') is null
               and to_regclass('public.event_cold_daily_domain_kind_day624') is null
            """, ownerCheck))
        {
            Assert.Equal(true, await checkRemoved.ExecuteScalarAsync(ct));
        }

        await fixture.Pg.ApplyMigrationsAsync([migration624], ct);
        await using (var checkReapplied = new NpgsqlCommand("""
            select count(*) from pg_index
            where indexrelid in ('public.event_cold_facts_domain_kind_time624'::regclass,
                                 'public.event_cold_daily_domain_kind_day624'::regclass)
              and indisvalid and indisready
            """, ownerCheck))
        {
            Assert.Equal(2L, (long)(await checkReapplied.ExecuteScalarAsync(ct))!);
        }
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task External_finding_domain_checks_avoid_inbox_scans_and_preserve_isolation()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await fixture.RollbackAfterAsync(623, ct);

        string migration624 = MigrationDirectory.Read(624).Single(m => m.Version == 624).Path;
        var installationId = Guid.Parse("10000000-0000-4000-8000-000000000001");
        var agent1 = Guid.Parse("20000000-0000-4000-8000-000000000001");
        var agent2 = Guid.Parse("20000000-0000-4000-8000-000000000002");
        var agentAmb = Guid.Parse("20000000-0000-4000-8000-000000000003");
        var agentNullHost = Guid.Parse("20000000-0000-4000-8000-000000000004");
        var agentPending = Guid.Parse("20000000-0000-4000-8000-000000000005");
        var agentPost = Guid.Parse("20000000-0000-4000-8000-000000000006");
        var now = DateTimeOffset.UtcNow;

        await using var owner = await fixture.Pg.OpenAsync(ct);
        await ExecAsync(owner, """
            insert into domains(id,forest_id,fqdn)
            select 2,forest_id,'other.example.test' from domains where id=1 on conflict do nothing;

            insert into servers(id,domain_id,hostname,fqdn,role,is_active)
            values
                (911,1,'fs01','fs01.example.test','file_server',true),
                (912,2,'fs02','fs02.other.example.test','file_server',true),
                (913,1,'ambig','ambig.example.test','file_server',true),
                (914,2,'ambig','ambig.other.example.test','file_server',true),
                (915,1,'fs-post','fs-post.example.test','file_server',true)
            on conflict do nothing;

            insert into semantic_default_installation(installation_id) values(@inst) on conflict do nothing;
            """, ct, ("inst", installationId));

        // Seed 6 agents and 4,000 background inbox packets so seq scans on sli_agent_packet_inbox are measurable.
        await using (var seedAgents = new NpgsqlCommand("""
            insert into sli_agents(id,host_id,key_fingerprint,instance_name,status,registration_host_name)
            values
                (@a1,md5('h1')::uuid,encode(sha256('k1'::bytea),'hex'),'agent-1','active','fs01'),
                (@a2,md5('h2')::uuid,encode(sha256('k2'::bytea),'hex'),'agent-2','active','fs02'),
                (@a3,md5('h3')::uuid,encode(sha256('k3'::bytea),'hex'),'agent-amb','active','ambig'),
                (@a4,md5('h4')::uuid,encode(sha256('k4'::bytea),'hex'),'agent-null','active','fs01'),
                (@a5,md5('h5')::uuid,encode(sha256('k5'::bytea),'hex'),'agent-pend','active','fs01'),
                (@a6,md5('h6')::uuid,encode(sha256('k6'::bytea),'hex'),'agent-post','active','fs-post')
            on conflict do nothing;

            -- Background non-file-audit packets in inbox (4,000 rows).
            insert into sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt)
            select @a1,'sli.windows.ad-dc',n,md5('bg-pkt:'||n)::uuid,repeat('a',64),
                jsonb_build_object('agent_id',@a1::text,'module_id','sli.windows.ad-dc','source_instance_id','dc-bg','generation','g1','sequence',n),
                '{"status":"committed"}'::jsonb
            from generate_series(1, 4000) n;

            insert into sli_agent_packet_inbox(packet_id,envelope,packet,event_rows,imported_at)
            select md5('bg-pkt:'||n)::uuid,
                jsonb_build_object('agent_id',@a1::text,'module_id','sli.windows.ad-dc','source_instance_id','dc-bg','generation','g1','sequence',n),
                '{"contract":"sli.collection-packet.v1","header":{"source":"dc01"}}'::jsonb,
                '[]'::jsonb,
                now() - interval '1 hour'
            from generate_series(1, 4000) n;
            """, owner) { CommandTimeout = 0 })
        {
            seedAgents.Parameters.AddWithValue("a1", agent1);
            seedAgents.Parameters.AddWithValue("a2", agent2);
            seedAgents.Parameters.AddWithValue("a3", agentAmb);
            seedAgents.Parameters.AddWithValue("a4", agentNullHost);
            seedAgents.Parameters.AddWithValue("a5", agentPending);
            seedAgents.Parameters.AddWithValue("a6", agentPost);
            await seedAgents.ExecuteNonQueryAsync(ct);
        }

        // Seed file-audit packets (imported committed, FQDN header, ambiguous host, mixed null header, unimported).
        await ExecAsync(owner, """
            insert into sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt)
            values
                (@a1,'sli.file-audit',1,@p1,repeat('b',64),
                    jsonb_build_object('agent_id',@a1::text,'module_id','sli.file-audit','source_instance_id','src-1','generation','gen-1','sequence',1),
                    '{"status":"committed"}'),
                (@a2,'sli.file-audit',1,@p2,repeat('b',64),
                    jsonb_build_object('agent_id',@a2::text,'module_id','sli.file-audit','source_instance_id','src-2','generation','gen-2','sequence',1),
                    '{"status":"committed"}'),
                (@a3,'sli.file-audit',1,@p3,repeat('b',64),
                    jsonb_build_object('agent_id',@a3::text,'module_id','sli.file-audit','source_instance_id','src-amb','generation','gen-amb','sequence',1),
                    '{"status":"committed"}'),
                (@a4,'sli.file-audit',1,@p4a,repeat('b',64),
                    jsonb_build_object('agent_id',@a4::text,'module_id','sli.file-audit','source_instance_id','src-null','generation','gen-null','sequence',1),
                    '{"status":"committed"}'),
                (@a4,'sli.file-audit',2,@p4b,repeat('b',64),
                    jsonb_build_object('agent_id',@a4::text,'module_id','sli.file-audit','source_instance_id','src-null','generation','gen-null','sequence',2),
                    '{"status":"committed"}'),
                (@a5,'sli.file-audit',1,@p5,repeat('b',64),
                    jsonb_build_object('agent_id',@a5::text,'module_id','sli.file-audit','source_instance_id','src-pend','generation','gen-pend','sequence',1),
                    '{"status":"committed"}');

            insert into sli_agent_packet_inbox(packet_id,envelope,packet,event_rows,imported_at)
            values
                (@p1,jsonb_build_object('agent_id',@a1::text,'module_id','sli.file-audit','source_instance_id','src-1','generation','gen-1','sequence',1),
                    '{"contract":"sli.collection-packet.v1","header":{"source":"FS01.EXAMPLE.TEST"}}','[]',now() - interval '1 hour'),
                (@p2,jsonb_build_object('agent_id',@a2::text,'module_id','sli.file-audit','source_instance_id','src-2','generation','gen-2','sequence',1),
                    '{"contract":"sli.collection-packet.v1","header":{"source":"fs02"}}','[]',now() - interval '1 hour'),
                (@p3,jsonb_build_object('agent_id',@a3::text,'module_id','sli.file-audit','source_instance_id','src-amb','generation','gen-amb','sequence',1),
                    '{"contract":"sli.collection-packet.v1","header":{"source":"ambig"}}','[]',now() - interval '1 hour'),
                (@p4a,jsonb_build_object('agent_id',@a4::text,'module_id','sli.file-audit','source_instance_id','src-null','generation','gen-null','sequence',1),
                    '{"contract":"sli.collection-packet.v1","header":{"source":"fs01"}}','[]',now() - interval '1 hour'),
                (@p4b,jsonb_build_object('agent_id',@a4::text,'module_id','sli.file-audit','source_instance_id','src-null','generation','gen-null','sequence',2),
                    '{"contract":"sli.collection-packet.v1","header":{}}','[]',now() - interval '1 hour'),
                (@p5,jsonb_build_object('agent_id',@a5::text,'module_id','sli.file-audit','source_instance_id','src-pend','generation','gen-pend','sequence',1),
                    '{"contract":"sli.collection-packet.v1","header":{"source":"fs01"}}','[]',null);
            """, ct,
            ("a1", agent1), ("a2", agent2), ("a3", agentAmb), ("a4", agentNullHost), ("a5", agentPending),
            ("p1", Guid.Parse("30000000-0000-4000-8000-000000000001")),
            ("p2", Guid.Parse("30000000-0000-4000-8000-000000000002")),
            ("p3", Guid.Parse("30000000-0000-4000-8000-000000000003")),
            ("p4a", Guid.Parse("30000000-0000-4000-8000-000000000004")),
            ("p4b", Guid.Parse("30000000-0000-4000-8000-000000000005")),
            ("p5", Guid.Parse("30000000-0000-4000-8000-000000000006")));

        // Bindings + observations + findings (including AD directory observation + 200 external findings).
        await ExecAsync(owner, """
            insert into finding_evidence_source_bindings(
                principal_oid,principal_name,installation_id,plugin_id,source_instance_id,source_generation,collection_scope_id,storage_kind,agent_id)
            select r.oid,r.rolname,@inst,'sli.file-audit',src,gen,'root-1','file_audit_observation',aid
            from pg_roles r
            cross join (values
                ('src-1','gen-1',@a1),
                ('src-2','gen-2',@a2),
                ('src-amb','gen-amb',@a3),
                ('src-null','gen-null',@a4),
                ('src-pend','gen-pend',@a5),
                ('src-post','gen-post',@a6)
            ) v(src,gen,aid)
            where r.rolname='sli_semantic_login';

            insert into sli_plugin_file_audit.observations(
                evidence_key,agent_id,source_instance_id,collection_scope_id,channel,provider,generation,
                record_id,event_id,event_version,observed_at,policy_revision,core_evidence_ref,payload_sha256,normalized)
            values
                (repeat('1',64),@a1,'src-1','root-1','Security','Microsoft-Windows-Security-Auditing','gen-1',1,4663,1,now(),1,'ref-1',repeat('f',64),'{}'),
                (repeat('2',64),@a2,'src-2','root-1','Security','Microsoft-Windows-Security-Auditing','gen-2',1,4663,1,now(),1,'ref-2',repeat('f',64),'{}'),
                (repeat('3',64),@a3,'src-amb','root-1','Security','Microsoft-Windows-Security-Auditing','gen-amb',1,4663,1,now(),1,'ref-3',repeat('f',64),'{}'),
                (repeat('4',64),@a4,'src-null','root-1','Security','Microsoft-Windows-Security-Auditing','gen-null',1,4663,1,now(),1,'ref-4',repeat('f',64),'{}'),
                (repeat('5',64),@a5,'src-pend','root-1','Security','Microsoft-Windows-Security-Auditing','gen-pend',1,4663,1,now(),1,'ref-5',repeat('f',64),'{}'),
                (repeat('6',64),@a6,'src-post','root-1','Security','Microsoft-Windows-Security-Auditing','gen-post',1,4663,1,now(),1,'ref-6',repeat('f',64),'{}');

            -- Seed 200 published findings: 1..6 special cases + 7..200 external file_audit_observation findings for domain 1/2.
            insert into findings(id,fingerprint,rule_code,title,status,severity,source,actor,target,evidence_count,first_seen_utc,last_seen_utc,created_at)
            select id,'semantic:'||encode(sha256(('ext-'||id)::bytea),'hex'),
                case when id=1009 then 'semantic.qw.ad-preauth-disabled' else 'semantic.qw.file-ransom' end,
                'External finding '||id,'new','high','src','actor','target',1,
                (now()-interval '10 minutes')::text,(now()-interval '5 minutes')::text,now()-interval '5 minutes'
            from generate_series(1001, 1200) id;

            insert into semantic_risk_policies(policy_id,policy_version,source_kind,lifecycle_status,definition_json,definition_sha256)
            values('synthetic-ext',1,'control_health','disabled','{}',sha256('{}'::bytea)) on conflict do nothing;

            insert into semantic_security_scenarios(scenario_id,scenario_kind,result_class,identity_key,scenario_key,partition_key,strict_keys_json,merge_window_seconds,title,explanation,first_seen_utc,last_seen_utc,risk_class)
            select md5('sc:'||id)::uuid,'synthetic-ext','control_gap',sha256(('idk:'||id)::bytea),sha256(('sck:'||id)::bytea),'synthetic','{}'::jsonb,300,'Ext','Ext',now(),now(),'high'
            from generate_series(1001, 1200) id;
            insert into semantic_control_health_observations(observation_id,observation_key,control_id,partition_key,coverage_status,reason,observed_at_utc,source_reference)
            select md5('obs:'||id)::uuid,sha256(('obk:'||id)::bytea),'synthetic','synthetic','unknown','ext',now(),'ext:'||id
            from generate_series(1001, 1200) id;
            insert into semantic_risk_evaluation_jobs(job_id,policy_id,policy_version,source_kind,control_health_id,source_reference,evaluation_mode,idempotency_key,evaluation_status,completed_at)
            select md5('job:'||id)::uuid,'synthetic-ext',1,'control_health',md5('obs:'||id)::uuid,md5('obs:'||id)::uuid::text,'enabled',sha256(('jbk:'||id)::bytea),'completed',now()
            from generate_series(1001, 1200) id;
            insert into semantic_risk_evaluation_results(job_id,scenario_id,evaluation_mode,risk_class,raw_score,display_score,hard_critical,confidence,confidence_score,coverage_status,evaluation_ms)
            select md5('job:'||id)::uuid,md5('sc:'||id)::uuid,'enabled','high',1,1,false,'high',1,'unknown',1
            from generate_series(1001, 1200) id;
            insert into semantic_finding_publications(scenario_id,finding_id,first_job_id,finding_fingerprint,published_evidence_count)
            select md5('sc:'||id)::uuid,id,md5('job:'||id)::uuid,'semantic:'||encode(sha256(('ext-'||id)::bytea),'hex'),1
            from generate_series(1001, 1200) id;

            -- Specific cases:
            -- 1001: file_audit_observation domain 1
            -- 1002: file_audit_observation domain 2
            -- 1003: file_audit_observation ambiguous host (domains 1 & 2) -> false
            -- 1004: file_audit_observation mixed with null header.source packet -> false
            -- 1005: file_audit_observation unimported packet -> false
            -- 1006: file_audit_observation post-migration agent -> initially false
            -- 1007: core_event domain 1 + domain 2 mixed
            -- 1008: core_event domain 1 only
            -- 1009: ad_directory_observation domain 1
            -- 1010..1200: file_audit_observation domain 1 (for benchmark)
            insert into storage_v2_entity_type(value) values('ad_user') on conflict do nothing;
            insert into entities_v2(id,entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
                select 9501,id,'ad:1:user1','User 1',1,sha256('u1'::bytea)
                from storage_v2_entity_type where value='ad_user' on conflict do nothing;
            insert into ad_context_runs(run_id,source_pack_id,source_pack_version,domain_id,mode,observed_at_utc,bundle_sha256,status)
                values(md5('run-624-1')::uuid,'sli.windows.ad-context','1',1,'full',now()-interval '1 hour',sha256('run-624-1'::bytea),'completed')
                on conflict do nothing;
            insert into ad_context_sections(run_id,section_name,status,record_count)
                values(md5('run-624-1')::uuid,'directory_accounts','complete',1) on conflict do nothing;
            insert into ad_context_evidence(id,evidence_key,source_pack_id,source_run_id,evidence_type,locator_json,observed_at_utc,integrity_sha256)
                values(9501,'adctx:624-1:user1','sli.windows.ad-context',md5('run-624-1')::uuid,'entity_observation','{"section":"directory_accounts","record_key":"ad:1:user1"}',now()-interval '1 hour',sha256('ev-624-1'::bytea))
                on conflict do nothing;
            insert into ad_context_entity_versions(entity_id,source_section,valid_from_utc,last_observed_at_utc,content_sha256,attributes_json,source_run_id)
                values(9501,'directory_accounts',now()-interval '2 hours',now()-interval '1 hour',sha256('ver-624-1'::bytea),'{"record_key":"ad:1:user1"}',md5('run-624-1')::uuid);

            insert into finding_evidence_refs(finding_id,installation_id,plugin_id,source_instance_id,source_generation,collection_scope_id,storage_kind,native_id,sha256)
            values
                (1001,@inst,'sli.file-audit','src-1','gen-1','root-1','file_audit_observation',repeat('1',64),repeat('f',64)),
                (1002,@inst,'sli.file-audit','src-2','gen-2','root-1','file_audit_observation',repeat('2',64),repeat('f',64)),
                (1003,@inst,'sli.file-audit','src-amb','gen-amb','root-1','file_audit_observation',repeat('3',64),repeat('f',64)),
                (1004,@inst,'sli.file-audit','src-null','gen-null','root-1','file_audit_observation',repeat('4',64),repeat('f',64)),
                (1005,@inst,'sli.file-audit','src-pend','gen-pend','root-1','file_audit_observation',repeat('5',64),repeat('f',64)),
                (1006,@inst,'sli.file-audit','src-post','gen-post','root-1','file_audit_observation',repeat('6',64),repeat('f',64));

            insert into finding_evidence_refs(finding_id,installation_id,plugin_id,source_instance_id,source_generation,collection_scope_id,storage_kind,native_id,sha256)
            select 1009,@inst,'sli.ad-snapshot','domain:1','directory-v1','','ad_directory_observation','9501',r.sha256
            from public.identity_snapshot_rows_v301(
                jsonb_build_object('plugin_id','sli.ad-snapshot','source_instance_id','domain:1','source_generation','directory-v1','collection_scope_id',''),
                array[9501::bigint]) r;

            insert into finding_evidence_refs(finding_id,installation_id,plugin_id,source_instance_id,source_generation,collection_scope_id,storage_kind,native_id,sha256)
            select id,@inst,'sli.file-audit','src-1','gen-1','root-1','file_audit_observation',repeat('1',64),repeat('f',64)
            from generate_series(1010, 1200) id;

            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256,evidence_role)
            values
                (1007,9001,now(),4625,1,'dc01','{"$channel":"Security"}','{}','{}',sha256('c1'::bytea),'semantic_scenario'),
                (1007,9002,now(),4625,2,'dc02','{"$channel":"Security"}','{}','{}',sha256('c2'::bytea),'semantic_scenario'),
                (1008,9003,now(),4625,1,'dc01','{"$channel":"Security"}','{}','{}',sha256('c3'::bytea),'semantic_scenario');

            analyze;
            """, ct,
            ("inst", installationId),
            ("a1", agent1), ("a2", agent2), ("a3", agentAmb), ("a4", agentNullHost), ("a5", agentPending), ("a6", agentPost));

        // Ensure problem_queue_rows is up to date for 1001..1200.
        await PostCollectionPostgres.Sql(owner, "select public.refresh_problem_queue_rows543(array(select generate_series(1001,1200)));", ct);

        async Task<Dictionary<(long Finding, string DomainsKey), bool>> EvaluateMatrixAsync(NpgsqlConnection conn)
        {
            var results = new Dictionary<(long, string), bool>();
            long[]?[] domainSets = [[1], [2], [1, 2], null, [], [0]];
            long[] findings = [1001, 1002, 1003, 1004, 1005, 1006, 1007, 1008, 1009];
            await using var cmd = new NpgsqlCommand("select public.semantic_finding_in_domains_v265(@f,@d)", conn);
            var pF = cmd.Parameters.Add("f", NpgsqlDbType.Bigint);
            var pD = cmd.Parameters.Add("d", NpgsqlDbType.Array | NpgsqlDbType.Bigint);
            foreach (var f in findings)
            {
                foreach (var d in domainSets)
                {
                    pF.Value = f;
                    pD.Value = (object?)d ?? DBNull.Value;
                    string key = d is null ? "null" : string.Join(",", d);
                    results[(f, key)] = (bool)(await cmd.ExecuteScalarAsync(ct))!;
                }
            }
            // Verify null-element array edge case too.
            await using var nullElem = new NpgsqlCommand("select public.semantic_finding_in_domains_v265(1001, array[null::bigint]), public.semantic_finding_in_domains_v265(1001, array[1,null]::bigint[])", conn);
            await using var nr = await nullElem.ExecuteReaderAsync(ct);
            Assert.True(await nr.ReadAsync(ct));
            results[(1001, "array[null]")] = nr.GetBoolean(0);
            results[(1001, "array[1,null]")] = nr.GetBoolean(1);
            return results;
        }

        async Task<(long VisibleCount, long DeltaNewCount, double VisibleMs, double DeltaMs, long InboxScans, long ReceiptScans)> MeasureReadsAsync(NpgsqlConnection readerConn)
        {
            await PostCollectionPostgres.Sql(readerConn, "set jit=off", ct);
            var visQuery = ProblemRepository.FindingsQueries(
                new FindingQuery(null, null, null, null, null, null, null, [1], 50, false)
                { QueueView = "open", QueueList = true, PageQueue = true },
                useQueueRead: true, useStoredRows: true);

            async Task<(long VisCount, long DeltaCount)> RunOnceAsync()
            {
                long visCount;
                await using (var cmd = new NpgsqlCommand("select count(*) from (" + visQuery.Page + ") q", readerConn) { CommandTimeout = 0 })
                {
                    foreach (var (k, v) in visQuery.Arguments) cmd.Parameters.AddWithValue(k, v ?? DBNull.Value);
                    visCount = (long)(await cmd.ExecuteScalarAsync(ct))!;
                }
                long deltaNew;
                await using (var cmd = new NpgsqlCommand(HomePeriodSql.SincePreviousLoginProjected, readerConn) { CommandTimeout = 0 })
                {
                    cmd.Parameters.AddWithValue("ids", new long[] { 1 });
                    cmd.Parameters.AddWithValue("since", now.AddHours(-1));
                    cmd.Parameters.AddWithValue("now", now.AddHours(1));
                    await using var r = await cmd.ExecuteReaderAsync(ct);
                    Assert.True(await r.ReadAsync(ct));
                    deltaNew = r.GetInt64(0);
                }
                return (visCount, deltaNew);
            }

            // Warm up session plan caches, then reset stats and time cleanly.
            await RunOnceAsync();
            await ResetScanStatsAsync(owner, readerConn, ct);

            var swVis = Stopwatch.StartNew();
            long visCount;
            await using (var cmd = new NpgsqlCommand("select count(*) from (" + visQuery.Page + ") q", readerConn) { CommandTimeout = 0 })
            {
                foreach (var (k, v) in visQuery.Arguments) cmd.Parameters.AddWithValue(k, v ?? DBNull.Value);
                visCount = (long)(await cmd.ExecuteScalarAsync(ct))!;
            }
            swVis.Stop();

            var swDelta = Stopwatch.StartNew();
            long deltaNew;
            await using (var cmd = new NpgsqlCommand(HomePeriodSql.SincePreviousLoginProjected, readerConn) { CommandTimeout = 0 })
            {
                cmd.Parameters.AddWithValue("ids", new long[] { 1 });
                cmd.Parameters.AddWithValue("since", now.AddHours(-1));
                cmd.Parameters.AddWithValue("now", now.AddHours(1));
                await using var r = await cmd.ExecuteReaderAsync(ct);
                Assert.True(await r.ReadAsync(ct));
                deltaNew = r.GetInt64(0);
            }
            swDelta.Stop();

            await PostCollectionPostgres.Sql(readerConn, "select pg_stat_force_next_flush()", ct);
            await PostCollectionPostgres.Sql(owner, "select pg_stat_clear_snapshot()", ct);
            await using var statCmd = new NpgsqlCommand("""
                select coalesce(sum(seq_scan + idx_scan) filter(where relname='sli_agent_packet_inbox'),0)::bigint,
                       coalesce(sum(seq_scan + idx_scan) filter(where relname='sli_agent_receipts'),0)::bigint
                from pg_stat_user_tables
                where relname in ('sli_agent_packet_inbox','sli_agent_receipts')
                """, owner);
            await using var sr = await statCmd.ExecuteReaderAsync(ct);
            Assert.True(await sr.ReadAsync(ct));
            return (visCount, deltaNew, swVis.Elapsed.TotalMilliseconds, swDelta.Elapsed.TotalMilliseconds, sr.GetInt64(0), sr.GetInt64(1));
        }

        Dictionary<(long, string), bool> baseline;
        (long VisibleCount, long DeltaNewCount, double VisibleMs, double DeltaMs, long InboxScans, long ReceiptScans) before;
        await using (var reader = new NpgsqlConnection(fixture.Dsn("adlog_user")))
        {
            await reader.OpenAsync(ct);
            baseline = await EvaluateMatrixAsync(reader);
            // Sanity check expected security semantics on baseline.
            Assert.True(baseline[(1001, "1")]);
            Assert.False(baseline[(1001, "2")]);
            Assert.True(baseline[(1001, "1,2")]);
            Assert.True(baseline[(1001, "null")]);
            Assert.False(baseline[(1001, "")]);
            Assert.False(baseline[(1001, "array[null]")]);
            Assert.True(baseline[(1001, "array[1,null]")]);
            Assert.False(baseline[(1002, "1")]);
            Assert.True(baseline[(1002, "2")]);
            Assert.False(baseline[(1003, "1")]);
            Assert.False(baseline[(1003, "1,2")]);
            Assert.False(baseline[(1003, "null")]);
            Assert.False(baseline[(1004, "1")]);
            Assert.False(baseline[(1005, "1")]);
            Assert.False(baseline[(1006, "1")]);
            Assert.False(baseline[(1007, "1")]);
            Assert.True(baseline[(1007, "1,2")]);
            Assert.True(baseline[(1008, "1")]);
            Assert.True(baseline[(1009, "1")]);
            Assert.False(baseline[(1009, "2")]);

            before = await MeasureReadsAsync(reader);
            output.WriteLine($"Before 624: visible={before.VisibleMs:F1}ms, delta={before.DeltaMs:F1}ms, inboxScans={before.InboxScans}, rcptScans={before.ReceiptScans}");
            Assert.True(before.InboxScans > 0, "Expected pre-624 baseline to scan sli_agent_packet_inbox.");
        }

        // Apply migration 624.
        await fixture.Pg.ApplyMigrationsAsync([migration624], ct);

        await using (var reader = new NpgsqlConnection(fixture.Dsn("adlog_user")))
        {
            await reader.OpenAsync(ct);
            var afterMatrix = await EvaluateMatrixAsync(reader);
            foreach (var (key, expected) in baseline)
                Assert.Equal(expected, afterMatrix[key]);

            var after = await MeasureReadsAsync(reader);
            output.WriteLine($"After 624: visible={after.VisibleMs:F1}ms, delta={after.DeltaMs:F1}ms, inboxScans={after.InboxScans}, rcptScans={after.ReceiptScans}");
            Assert.Equal(before.VisibleCount, after.VisibleCount);
            Assert.Equal(before.DeltaNewCount, after.DeltaNewCount);
            Assert.Equal(0L, after.InboxScans);
            Assert.Equal(0L, after.ReceiptScans);

            // Verify trigger maintenance for new bindings/packets created AFTER migration 624.
            var postPacket = Guid.Parse("30000000-0000-4000-8000-000000000007");
            await ExecAsync(owner, """
                insert into sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt)
                values(@a6,'sli.file-audit',1,@p,repeat('b',64),
                    jsonb_build_object('agent_id',@a6::text,'module_id','sli.file-audit','source_instance_id','src-post','generation','gen-post','sequence',1),
                    '{"status":"committed"}');
                insert into sli_agent_packet_inbox(packet_id,envelope,packet,event_rows,imported_at)
                values(@p,jsonb_build_object('agent_id',@a6::text,'module_id','sli.file-audit','source_instance_id','src-post','generation','gen-post','sequence',1),
                    '{"contract":"sli.collection-packet.v1","header":{"source":"fs-post"}}','[]',null);
                """, ct, ("a6", agentPost), ("p", postPacket));
            Assert.False(await CheckDomainAsync(reader, 1006, [1], ct));

            await ExecAsync(owner,
                "update sli_agent_packet_inbox set imported_at=clock_timestamp() where packet_id=@p",
                ct, ("p", postPacket));
            Assert.True(await CheckDomainAsync(reader, 1006, [1], ct));
            Assert.False(await CheckDomainAsync(reader, 1006, [2], ct));

            // A second identical-host packet increments/decrements packet_count cleanly without losing domain visibility.
            var dupPacket = Guid.Parse("30000000-0000-4000-8000-000000000009");
            await ExecAsync(owner, """
                insert into sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt)
                values(@a6,'sli.file-audit',3,@p,repeat('b',64),
                    jsonb_build_object('agent_id',@a6::text,'module_id','sli.file-audit','source_instance_id','src-post','generation','gen-post','sequence',3),
                    '{"status":"committed"}');
                insert into sli_agent_packet_inbox(packet_id,envelope,packet,event_rows,imported_at)
                values(@p,jsonb_build_object('agent_id',@a6::text,'module_id','sli.file-audit','source_instance_id','src-post','generation','gen-post','sequence',3),
                    '{"contract":"sli.collection-packet.v1","header":{"source":"fs-post"}}','[]',clock_timestamp());
                """, ct, ("a6", agentPost), ("p", dupPacket));
            Assert.True(await CheckDomainAsync(reader, 1006, [1], ct));
            await ExecAsync(owner, "delete from sli_agent_packet_inbox where packet_id=@p", ct, ("p", dupPacket));
            Assert.True(await CheckDomainAsync(reader, 1006, [1], ct));

            // A second packet from domain 2 in the same generation makes it ambiguous -> fail closed.
            var conflictPacket = Guid.Parse("30000000-0000-4000-8000-000000000008");
            await ExecAsync(owner, """
                insert into sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt)
                values(@a6,'sli.file-audit',2,@p,repeat('b',64),
                    jsonb_build_object('agent_id',@a6::text,'module_id','sli.file-audit','source_instance_id','src-post','generation','gen-post','sequence',2),
                    '{"status":"committed"}');
                insert into sli_agent_packet_inbox(packet_id,envelope,packet,event_rows,imported_at)
                values(@p,jsonb_build_object('agent_id',@a6::text,'module_id','sli.file-audit','source_instance_id','src-post','generation','gen-post','sequence',2),
                    '{"contract":"sli.collection-packet.v1","header":{"source":"fs02"}}','[]',clock_timestamp());
                """, ct, ("a6", agentPost), ("p", conflictPacket));
            Assert.False(await CheckDomainAsync(reader, 1006, [1], ct));
            Assert.False(await CheckDomainAsync(reader, 1006, [1, 2], ct));

            // Deleting the conflicting packet restores single-domain visibility.
            await ExecAsync(owner, "delete from sli_agent_packet_inbox where packet_id=@p", ct, ("p", conflictPacket));
            Assert.True(await CheckDomainAsync(reader, 1006, [1], ct));
        }

        // Rollback + reapply parity.
        await fixture.RollbackAfterAsync(623, ct);
        await using (var checkRemoved = new NpgsqlCommand("select to_regclass('public.file_audit_receipt_sources624') is null", owner))
            Assert.Equal(true, await checkRemoved.ExecuteScalarAsync(ct));

        await fixture.Pg.ApplyMigrationsAsync([migration624], ct);
        await using (var reader = new NpgsqlConnection(fixture.Dsn("adlog_user")))
        {
            await reader.OpenAsync(ct);
            Assert.True(await CheckDomainAsync(reader, 1001, [1], ct));
            Assert.False(await CheckDomainAsync(reader, 1001, [2], ct));
            Assert.True(await CheckDomainAsync(reader, 1006, [1], ct));
        }

        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task File_event_problems_without_a_source_name_belong_to_the_domain_of_the_agent_server()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        int previous = MigrationDirectory.Read().Where(m => m.Version < 713).Max(m => m.Version);
        var later = await fixture.RollbackAfterAsync(previous, ct);
        var installation = Guid.Parse("10000000-0000-4000-8000-000000000001");

        await using var owner = await fixture.Pg.OpenAsync(ct);
        await ExecAsync(owner, """
            insert into domains(id,forest_id,fqdn)
            select 2,forest_id,'other.example.test' from domains where id=1 on conflict do nothing;
            insert into servers(id,domain_id,hostname,fqdn,role,is_active)
            values
                (921,1,'fa','fa.example.test','file_server',true),
                (922,2,'fb','fb.other.example.test','file_server',true),
                (923,1,'foff','foff.example.test','file_server',false),
                (924,1,'ftwin','ftwin.example.test','file_server',true),
                (925,2,'ftwin','ftwin.other.example.test','file_server',true),
                (926,1,'fdis','fdis.example.test','file_server',true),
                (927,1,'fnamed','fnamed.example.test','file_server',true),
                (928,1,'fdc','fdc.example.test','domain_controller',true),
                (929,1,'dc1','dc1.example.test','domain_controller',true);
            insert into semantic_default_installation(installation_id) values(@inst) on conflict do nothing;
            """, ct, ("inst", installation));

        foreach (var (agent, host, role, status) in new (string, string, string?, string)[]
        {
            ("a", "FA.example.test", "file_server", "active"), ("b", "fb", "file_server", "active"),
            ("none", "fnone", "file_server", "active"), ("off", "foff", "file_server", "active"),
            ("twin", "ftwin", "file_server", "active"), ("disabled", "fdis", "file_server", "disabled"),
            ("foreign", "fdc", "file_server", "active"), ("dc", "dc1", null, "active"),
        })
            await ExecAsync(owner, """
                insert into sli_agents(id,host_id,key_fingerprint,instance_name,status,registration_host_name,machine_role)
                values(md5(@agent)::uuid,md5('host:'||@agent)::uuid,encode(sha256(convert_to(@agent,'UTF8')),'hex'),@agent,@status,@host,@role)
                """, ct, ("agent", agent), ("host", host), ("role", role), ("status", status));

        // One scope is one source of one agent. A header of "id" is the source id itself; "none" is a packet without a header source.
        int packet = 0;
        async Task Evidence(long finding, string agent, params string[] headers)
        {
            string key = $"{finding}:{agent}";
            await ExecAsync(owner, """
                insert into findings(id,fingerprint,rule_code,title,status,severity,source,actor,target,evidence_count,first_seen_utc,last_seen_utc)
                values(@finding,'semantic:'||encode(sha256(convert_to(@finding::text,'UTF8')),'hex'),'semantic.qw.file-ransom',
                    'File finding','new','high','src','actor','target',1,now()::text,now()::text)
                on conflict do nothing;
                insert into finding_evidence_source_bindings(
                    principal_oid,principal_name,installation_id,plugin_id,source_instance_id,source_generation,collection_scope_id,storage_kind,agent_id)
                select oid,rolname,@inst,'sli.file-audit',md5(@key)::uuid::text,@key,'root-1','file_audit_observation',md5(@agent)::uuid
                from pg_roles where rolname='sli_semantic_login';
                insert into sli_plugin_file_audit.observations(
                    evidence_key,agent_id,source_instance_id,collection_scope_id,channel,provider,generation,
                    record_id,event_id,event_version,observed_at,policy_revision,core_evidence_ref,payload_sha256,normalized)
                values(encode(sha256(convert_to(@key,'UTF8')),'hex'),md5(@agent)::uuid,md5(@key)::uuid::text,'root-1','Security',
                    'Microsoft-Windows-Security-Auditing',@key,1,4663,1,now(),1,'ref-'||@key,repeat('f',64),'{}');
                insert into finding_evidence_refs(finding_id,installation_id,plugin_id,source_instance_id,source_generation,collection_scope_id,storage_kind,native_id,sha256)
                values(@finding,@inst,'sli.file-audit',md5(@key)::uuid::text,@key,'root-1','file_audit_observation',
                    encode(sha256(convert_to(@key,'UTF8')),'hex'),repeat('f',64));
                """, ct, ("finding", finding), ("agent", agent), ("key", key), ("inst", installation));
            foreach (var header in headers)
                await ExecAsync(owner, """
                    insert into sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt)
                    values(md5(@agent)::uuid,'sli.file-audit',@n,md5('packet:'||@n)::uuid,repeat('b',64),
                        jsonb_build_object('module_id','sli.file-audit','source_instance_id',md5(@key)::uuid::text,'generation',@key,'sequence',@n),
                        '{"status":"committed"}');
                    insert into sli_agent_packet_inbox(packet_id,envelope,packet,event_rows,imported_at)
                    values(md5('packet:'||@n)::uuid,
                        jsonb_build_object('module_id','sli.file-audit','source_instance_id',md5(@key)::uuid::text,'generation',@key,'sequence',@n),
                        jsonb_build_object('header',case @header when 'none' then '{}'::jsonb
                            when 'id' then jsonb_build_object('source',md5(@key)::uuid::text)
                            else jsonb_build_object('source',@header) end),
                        '[]',now());
                    """, ct, ("agent", agent), ("n", ++packet), ("key", key), ("header", header));
        }

        await Evidence(2001, "a", "id");
        await Evidence(2002, "none", "id");
        await Evidence(2003, "off", "id");
        await Evidence(2004, "twin", "id");
        await Evidence(2005, "disabled", "id");
        await Evidence(2006, "a", "id");
        await Evidence(2006, "b", "id");
        await Evidence(2007, "a", "id", "none");
        await Evidence(2008, "b", "FNAMED");
        await Evidence(2009, "a", "id");
        await Evidence(2010, "foreign", "id");
        await Evidence(2011, "dc", "id");
        await Evidence(2012, "a", "id");
        await Evidence(2013, "a", "id", "fb");

        // 2009 adds a Windows event of domain A; 2012 adds a directory record of domain A, which takes the mixed-evidence branch.
        await ExecAsync(owner, """
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256,evidence_role)
            values(2009,9001,now(),4625,1,'dc1','{"$channel":"Security"}','{}','{}',sha256('c1'::bytea),'semantic_scenario');
            insert into storage_v2_entity_type(value) values('ad_user') on conflict do nothing;
            insert into entities_v2(id,entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
                select 9501,id,'ad:1:user1','User 1',1,sha256('u1'::bytea)
                from storage_v2_entity_type where value='ad_user';
            insert into ad_context_runs(run_id,source_pack_id,source_pack_version,domain_id,mode,observed_at_utc,bundle_sha256,status)
                values(md5('run-1')::uuid,'sli.windows.ad-context','1',1,'full',now()-interval '1 hour',sha256('run-1'::bytea),'completed');
            insert into ad_context_sections(run_id,section_name,status,record_count)
                values(md5('run-1')::uuid,'directory_accounts','complete',1);
            insert into ad_context_evidence(id,evidence_key,source_pack_id,source_run_id,evidence_type,locator_json,observed_at_utc,integrity_sha256)
                values(9501,'adctx:1:user1','sli.windows.ad-context',md5('run-1')::uuid,'entity_observation',
                    '{"section":"directory_accounts","record_key":"ad:1:user1"}',now()-interval '1 hour',sha256('ev-1'::bytea));
            insert into ad_context_entity_versions(entity_id,source_section,valid_from_utc,last_observed_at_utc,content_sha256,attributes_json,source_run_id)
                values(9501,'directory_accounts',now()-interval '2 hours',now()-interval '1 hour',sha256('ver-1'::bytea),
                    '{"record_key":"ad:1:user1"}',md5('run-1')::uuid);
            """, ct);
        await ExecAsync(owner, """
            insert into finding_evidence_refs(finding_id,installation_id,plugin_id,source_instance_id,source_generation,collection_scope_id,storage_kind,native_id,sha256)
            select 2012,@inst,'sli.ad-snapshot','domain:1','directory-v1','','ad_directory_observation','9501',r.sha256
            from public.identity_snapshot_rows_v301(
                jsonb_build_object('plugin_id','sli.ad-snapshot','source_instance_id','domain:1','source_generation','directory-v1','collection_scope_id',''),
                array[9501::bigint]) r
            """, ct, ("inst", installation));
        Assert.Equal(1L, await new NpgsqlCommand(
            "select count(*) from finding_evidence_refs where finding_id=2012 and storage_kind='ad_directory_observation'", owner).ExecuteScalarAsync(ct));

        await using var reader = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await reader.OpenAsync(ct);
        // Answers for: all domains as null, domain A, domain B, the list of both.
        async Task<string> Visible(long finding)
        {
            var answers = "";
            foreach (var domains in new long[]?[] { null, [1], [2], [1, 2] })
                answers += await CheckDomainAsync(reader, finding, domains, ct) ? "Y" : "n";
            return answers;
        }

        Assert.Equal("nnnn", await Visible(2001));
        var named = await Visible(2008);
        Assert.Equal("YYnY", named);

        await fixture.Pg.ApplyMigrationsAsync(Enumerable.Reverse(later), ct);
        await ResetScanStatsAsync(owner, reader, ct);

        foreach (var (finding, expected) in new (long, string)[]
        {
            (2001, "YYnY"), // one active server of the agent name in A
            (2002, "nnnn"), // no server
            (2003, "nnnn"), // inactive server
            (2004, "nnnn"), // the same name in A and B
            (2005, "YYnY"), // disabled agent keeps its problems
            (2006, "YnnY"), // two agents, servers in A and B
            (2007, "nnnn"), // source id and no header source in one generation
            (2008, named),  // a configured server name is resolved by name, as before
            (2009, "YYnY"), // file event and Windows event of A
            (2010, "nnnn"), // the server of this name is a domain controller, the agent is a file server
            (2011, "YYnY"), // no machine role means domain controller
            (2012, "YYnY"), // file event and directory record of A
            (2013, "nnnn"), // one generation points at A by id and at B by name
        })
            Assert.Equal((finding, expected), (finding, await Visible(finding)));

        await PostCollectionPostgres.Sql(reader, "select pg_stat_force_next_flush()", ct);
        await PostCollectionPostgres.Sql(owner, "select pg_stat_clear_snapshot()", ct);
        Assert.Equal(0L, await new NpgsqlCommand(
            "select seq_scan+coalesce(idx_scan,0) from pg_stat_user_tables where relname='sli_agent_packet_inbox'", owner).ExecuteScalarAsync(ct));

        await ExecAsync(owner, "update servers set role='workstation' where id=928", ct);
        Assert.Equal("nnnn", await Visible(2010));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    private static async Task ResetScanStatsAsync(NpgsqlConnection owner, NpgsqlConnection reader, CancellationToken ct)
    {
        // Each flush needs its own command boundary before the shared counters are reset.
        await ExecAsync(owner, "select pg_stat_force_next_flush()", ct);
        await ExecAsync(reader, "select pg_stat_force_next_flush()", ct);

        // A migration client can return before its backend flushes on exit.
        await using var pending = new NpgsqlCommand("""
            select exists (
                select 1 from pg_stat_activity
                where datname = current_database() and backend_type = 'client backend'
                  and pid not in (pg_backend_pid(), @reader)
            )
            """, owner);
        pending.Parameters.AddWithValue("reader", reader.ProcessID);
        while (await pending.ExecuteScalarAsync(ct) is true)
            await Task.Yield();

        await ExecAsync(owner, "select pg_stat_reset()", ct);
        await ExecAsync(owner, "select pg_stat_clear_snapshot()", ct);
    }

    private static async Task ExecAsync(NpgsqlConnection conn, string sql, CancellationToken ct, params (string Key, object? Value)[] args)
    {
        await using var cmd = new NpgsqlCommand(sql, conn) { CommandTimeout = 0 };
        foreach (var (key, value) in args) cmd.Parameters.AddWithValue(key, value ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private static async Task<bool> CheckDomainAsync(NpgsqlConnection conn, long findingId, long[]? domains, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("select public.semantic_finding_in_domains_v265(@f,@d)", conn);
        cmd.Parameters.AddWithValue("f", findingId);
        cmd.Parameters.AddWithValue("d", NpgsqlDbType.Array | NpgsqlDbType.Bigint, (object?)domains ?? DBNull.Value);
        return (bool)(await cmd.ExecuteScalarAsync(ct))!;
    }

    private static IEnumerable<JsonNode> PlanNodes(JsonNode plan)
    {
        yield return plan;
        foreach (var child in plan["Plans"]?.AsArray() ?? [])
            foreach (var node in PlanNodes(child!))
                yield return node;
    }
}
