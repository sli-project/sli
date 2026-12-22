using System.Diagnostics;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Sli.Server.Storage.Direct;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

public sealed class T109SourcePostgresTests(ITestOutputHelper output)
{
    [Fact]
    public Task Upgrade_uses_source_index_and_rollback_preserves_results() => Measure(45_000, 1_500);

    [Fact]
    public Task DpapiBackupKey_admitted_reads_and_replay_use_original_evidence() => BackupKeyReads(false);

    [Fact(Explicit = true)]
    public Task DpapiBackupKey_hourly_volume() => BackupKeyReads(true);

    private async Task BackupKeyReads(bool measure)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var dc = (Guid.NewGuid(), Guid.NewGuid(), 900001L, 1L);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, dc.Item1, dc.Item2, dc.Item3, dc.Item4,
            "DC01.example.test", "Security", ct, completePolicy:true);
        await PostCollectionPostgres.Sql(owner, """
            update domains set fqdn='example.test', netbios_name='EXAMPLE', domain_sid='S-1-5-21-100000001-200000002-300000003' where id=1;
            insert into storage_v2_entity_type(value) values('ad_computer') on conflict do nothing;
            insert into entities_v2(entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
                select id,'synthetic-dc','dc',1,sha256('dc'::bytea) from storage_v2_entity_type where value='ad_computer';
            insert into ad_context_runs(run_id,source_pack_id,source_pack_version,domain_id,mode,observed_at_utc,bundle_sha256,status)
                values(md5('dc')::uuid,'sli.windows.ad-context','1',1,'full',now(),sha256('run'::bytea),'completed');
            insert into ad_context_sections(run_id,section_name,status,record_count,duration_ms)
                values(md5('dc')::uuid,'domain_health','complete',1,0);
            insert into ad_context_entity_versions(entity_id,source_section,valid_from_utc,last_observed_at_utc,content_sha256,attributes_json,source_run_id)
                select id,'domain_health',now(),now(),sha256(natural_key::bytea),
                    '{"identity":{"kind":"ad_computer","object_sid":"S-1-5-21-100000001-200000002-300000003-1001"},
                      "attributes":{"dns_host_name":"DC01.example.test","infrastructure_role":"domain_controller","sam_account_name":"DC01$"}}',
                    md5('dc')::uuid from entities_v2 where natural_key='synthetic-dc';
            insert into ad_context_sections(run_id,section_name,status,record_count,duration_ms)
                values(md5('dc')::uuid,'directory_accounts','complete',1,0);
            insert into ad_context_entity_versions(entity_id,source_section,valid_from_utc,last_observed_at_utc,content_sha256,attributes_json,source_run_id)
                select entity_id,'directory_accounts',now(),now(),sha256('directory'::bytea),
                    jsonb_set(attributes_json,'{attributes,ip_addresses}','["fe80::1111:222:3333:4444"]'),source_run_id
                from ad_context_entity_versions where source_section='domain_health';
            """,ct);
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        await using var runtime = PasswordProducerRuntime.Create(
            key => key == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        int seq = 0;
        var at = DateTimeOffset.UtcNow.AddMinutes(-1);
        const string local = "fe80::1111:222:3333:4444";
        async Task Logon(string ip, int offset, int kind = 4624)
        {
            var fields = new Dictionary<string,string> {
                ["TargetUserSid"]="S-1-5-18", ["TargetUserName"]="DC01$", ["TargetDomainName"]="EXAMPLE.TEST",
                ["TargetLogonId"]="0x33bb2d404", ["LogonType"]="3", ["IpAddress"]=ip,
                ["AuthenticationPackageName"]="Kerberos", ["SubjectUserSid"]="S-1-0-0", ["SubjectUserName"]="-",
                ["WorkstationName"]="-", ["ProcessName"]="-", ["ElevatedToken"]="%%1842", ["TargetLinkedLogonId"]="0x0"
            };
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture,
                await ShortEventAdmissionPostgresTests.SeedAsync(owner,ct,eventKinds:[kind],registered:dc,
                    hostName:"DC01.example.test",nativeFields:kind==4624 ? fields : null,includeDefaultFields:false,
                    occurredAt:at.AddMilliseconds(offset),packetId:Guid.NewGuid(),sequence:++seq,firstRecordId:seq*100),ct);
        }
        async Task<string> Seed(string scenario, bool guid = false)
        {
            ++seq;
            var fields = DpapiBackupKeyTests.Fields(scenario);
            if (fields.GetValueOrDefault("SubjectUserName") == "DC$") fields["SubjectUserName"]="DC01$";
            if (scenario != "no-context" && scenario != "logon") fields["SubjectLogonId"]="0x33bb2d404";
            if (scenario is "own" or "network" or "retry" or "restart" or "absent" or "missing-ip" or "wrong-name" or "wrong-domain")
                fields["SubjectUserSid"]="S-1-5-18";
            if (scenario == "wrong-name") fields["SubjectUserName"]="DC02$";
            if (scenario == "wrong-domain") fields["SubjectDomainName"]="OTHER";
            var key = Guid.Parse("11111111-2222-3333-4444-555555555555");
            if (guid) fields["ObjectType"]="%{bf967aae-0de6-11d0-a285-00aa003049e2}";
            if (guid) fields["ObjectName"] = $"%{key:B}";
            var batch = await ShortEventAdmissionPostgresTests.SeedAsync(owner,ct,eventKinds:[4662],registered:dc,
                hostName:"DC01.example.test",nativeFields:fields,includeDefaultFields:false,occurredAt:at.AddMilliseconds(seq),packetId:Guid.NewGuid(),
                sequence:seq,firstRecordId:seq*100,backupKeys:guid ? new HashSet<Guid>{key} : null);
            await using (var import = await app.BeginTransactionAsync(ct))
            {
                await DirectAdDcBatch.BindBackupKeyController(app,import,batch,dc.Item3,dc.Item4,ct);
                await import.CommitAsync(ct);
            }
            if (scenario is "own" or "network" or "conflict") Assert.Contains("DcSnapshot",batch.Single().Fields.Keys);
            if (scenario is "ambiguous" or "unavailable") Assert.DoesNotContain("DcSnapshot",batch.Single().Fields.Keys);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture,batch,ct);
            return batch.Single().EventId.ToString();
        }

        async Task<int> Read(string scenario, bool guid = false)
        {
            var ids = new List<string>();
            if (scenario == "foreign")
            {
                ids.Add(await Seed("wrong-name",true));
                ids.Add(await Seed("wrong-domain",true));
                foreach (var name in DpapiBackupKeyTests.Foreign) ids.Add(await Seed(name));
            }
            else ids.Add(await Seed(scenario,guid));
            await using var tx = await worker.BeginTransactionAsync(ct);
            var sql = new DetectionSql(worker,tx);
            var source = Assert.Single(await sql.Rows("select source from public.t109_detection_sources()",ct))["source"]!.AsObject();
            var scope = PasswordScope.Read(source["scope"]);
            var now = DateTimeOffset.UtcNow;
            var raw = await sql.Rows("select * from public.read_t109_native(@scope::jsonb,@at,@now)",ct,
                ("scope",scope.Document),("at",at.AddSeconds(-1)),("now",now));
            var rows = DetectionNative.ParseEvents(scope,raw).Where(r=>ids.Contains(r.Ref.NativeId)).ToArray();
            Assert.Equal(ids.Count,rows.Length);
            if (scenario == "conflict") source["host_name"]="other.example.test";
            var controller = await DetectionProducer.BackupKeyController(sql,source,scope,rows,ct);
            if (scenario == "foreign") Assert.NotNull(controller);
            foreach (var row in rows)
            {
                var selected = AttackPrecursors.DetectEvents([row],now,null,null,controller);
                if (scenario == "own")
                {
                    Assert.NotNull(controller);
                    Assert.Contains(row.Ref.NativeId,controller.LocalReads);
                    Assert.Empty(selected);
                }
                else
                {
                    var signal = Assert.Single(selected);
                    Assert.Equal("high",AttackPrecursors.PolicyDefinition(signal)["risk"].Text("class"));
                    if (scenario == "unavailable")
                    {
                        await PostCollectionPostgres.Sql(owner,"update ad_context_sections set status='complete' where section_name='domain_health'",ct);
                        await DetectionProducer.VerifyPrecursors(sql,signal,source,now,ct);
                        await PostCollectionPostgres.Sql(owner,"update ad_context_sections set status='partial' where section_name='domain_health'",ct);
                        await DetectionProducer.VerifyPrecursors(sql,signal,source,now,ct);
                        await PostCollectionPostgres.Sql(owner,"""
                            update ad_context_sections set status='complete' where section_name='domain_health';
                            update ad_context_entity_versions set attributes_json=jsonb_set(attributes_json,
                                '{identity,object_sid}','"S-1-5-21-100000001-200000002-300000003-1002"')
                                where source_section='domain_health';
                            """,ct);
                    }
                    await DetectionProducer.VerifyPrecursors(sql,signal,source,now,ct);
                }
            }
            // Exercise episode claiming on the own/foreign pair and retry.
            // Other cases already replay the persisted evidence above.
            var jobs = scenario is "own" or "network" or "retry"
                ? await DetectionProducer.RunPrecursors(sql,source,now,ct) : 0;
            await tx.CommitAsync(ct);
            return jobs;
        }
        await Logon(local,-500);
        if (measure)
        {
            await Seed("own",true);
            await PostCollectionPostgres.Sql(owner, """
                create temp table templates as select * from event_hot where event_kind in (4624,4662);
                create temp table bursts as
                    select 5000000+n as id,case when n<=30000 then 4624 else 4662 end as kind,
                        case when n<=617 then n when n<=30000 then n else (n-30001)%617+1 end as session,
                        date_trunc('day',now()) + case when n<=617 then n*interval '5.8 seconds'
                            when n<=30000 then n*interval '120 milliseconds'
                            else ((n-30001)%617+1)*interval '5.8 seconds'+interval '500 milliseconds' end as at
                    from generate_series(1,43982) n;
                insert into storage_v2_event_identity_allocations(id,server_id,channel_id,event_record_id,time_created_utc,normalized_hash)
                    select b.id,900001,c.id,b.id,b.at,sha256(int8send(b.id)) from bursts b
                    join storage_v2_channel c on c.value='Security';
                """,ct);
            // Copy the two admitted templates into synthetic historical facts.
            // The hot import and native replay are exercised in the regular test.
            await PostCollectionPostgres.Sql(owner, """
                insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,
                    fields,source_sha256,event_record_id)
                select b.id,b.at,b.kind,h.domain_id,h.computer,h.method,h.outcome,
                    h.fields||jsonb_build_object(case when b.kind=4624 then 'TargetLogonId' else 'SubjectLogonId' end,
                        '0x'||to_hex(b.session)),sha256(int8send(b.id)),b.id
                from bursts b join templates h on h.event_kind=b.kind;
                analyze event_cold_facts;
                analyze storage_v2_event_identity_allocations;
                """,ct);
            await using var tx = await worker.BeginTransactionAsync(ct);
            var sql = new DetectionSql(worker,tx);
            var source = Assert.Single(await sql.Rows("select source from public.t109_detection_sources()",ct))["source"]!.AsObject();
            var scope = PasswordScope.Read(source["scope"]);
            var elapsed = new Stopwatch();
            int quiet = 0;
            foreach (int start in new[] {1,310})
            {
                var rows = await sql.Rows("""
                    select id,time_created_utc as at,event_data_json as fields from public.semantic_event_source355
                    where event_id=4662 and id>5000000 and (id-5030001)%617+1 between @start and @start+308
                    """,ct,("start",start));
                Assert.NotEmpty(rows);
                var reads = rows.Select(r => new DetectionRow(new(scope,"core_event",r.Number("id").ToString(),new string('a',64)),
                    D.Time(r["at"]),4662,"DC01.example.test",r["fields"]!.AsObject())).ToArray();
                elapsed.Start();
                var controller = await DetectionProducer.BackupKeyController(sql,source,scope,reads,ct);
                elapsed.Stop();
                Assert.NotNull(controller);
                quiet += reads.Count(controller.OwnRead);
            }
            output.WriteLine($"13982 reads, 617 sessions, 30000 logons: {elapsed.Elapsed.TotalMilliseconds:F1} ms");
            Assert.Equal(13982,quiet);
            return;
        }
        Assert.Equal(0,await Read("own"));
        Assert.Equal(0,await Read("own",true));
        await using var empty = new NpgsqlCommand("select not exists(select from semantic_t109_episodes) and exists(select from semantic_t109_seen)",owner);
        Assert.Equal(true,await empty.ExecuteScalarAsync(ct));
        await Logon("192.0.2.1",seq);
        Assert.Equal(1,await Read("network",true));
        Assert.Equal(0,await Read("retry",true));
        await Logon("-",seq);
        await Read("missing-ip",true);
        await Logon(local,seq);
        await Logon("",seq,4608);
        await Read("restart",true);
        at = at.AddSeconds(10);
        await Read("absent",true);
        await Logon(local,-500);


        await Read("foreign");
        await PostCollectionPostgres.Sql(owner,"update ad_context_sections set status='partial' where section_name='domain_health'",ct);
        await Read("unavailable");
        await PostCollectionPostgres.Sql(owner,"""
            update ad_context_entity_versions set attributes_json=jsonb_set(attributes_json,
                '{identity,object_sid}','"S-1-5-21-100000001-200000002-300000003-1001"') where source_section='domain_health';
            """,ct);
        await Read("conflict");
        await PostCollectionPostgres.Sql(owner,"""
            insert into entities_v2(entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
                select id,'duplicate-dc','dc',1,sha256('dc2'::bytea) from storage_v2_entity_type where value='ad_computer';
            insert into ad_context_entity_versions(entity_id,source_section,valid_from_utc,last_observed_at_utc,content_sha256,attributes_json,source_run_id)
                select e.id,v.source_section,v.valid_from_utc,v.last_observed_at_utc,v.content_sha256,v.attributes_json,v.source_run_id
                from entities_v2 e cross join ad_context_entity_versions v
                where e.natural_key='duplicate-dc' and v.source_section='domain_health';
            """,ct);
        await Read("ambiguous");
        await PostCollectionPostgres.Sql(owner,"""
            update ad_context_entity_versions set valid_to_utc=clock_timestamp()
            where entity_id=(select id from entities_v2 where natural_key='duplicate-dc');
            """,ct);
    }

    [Fact(Explicit = true)]
    public Task Workstation_volume_does_not_drive_dc_read() => Measure(2_500_000, 80_000);

    [Fact]
    public async Task Upgrade_reads_only_new_events_between_hourly_complete_passes()
    {
        var ct = TestContext.Current.CancellationToken;
        var migrations = MigrationDirectory.Read();
        var migration = migrations.Single(m => m.Version == 707);
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: migrations.Last(m => m.Version < migration.Version).Version);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var dc = (Guid.NewGuid(), Guid.NewGuid(), 900001L, 1L);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, dc.Item1, dc.Item2, dc.Item3, dc.Item4,
            "dc.example.test", "Security", ct, completePolicy: true);
        var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [5136], registered: dc,
            nativeFields: new Dictionary<string,string> { ["AttributeLDAPDisplayName"] = "nTSecurityDescriptor" },
            occurredAt: DateTimeOffset.UtcNow.AddMinutes(-1), packetId: Guid.NewGuid(), sequence: 1, firstRecordId: 1);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
        await using var worker = new NpgsqlConnection(fixture.Dsn("sli_semantic_login"));
        await worker.OpenAsync(ct);
        await PostCollectionPostgres.Sql(worker, "set role adlog_semantic_worker", ct);
        const string sources = "select source->'scope' from t109_detection_sources()";
        await using var discover = new NpgsqlCommand(sources, worker);
        string scope = Assert.IsType<string>(await discover.ExecuteScalarAsync(ct));
        const int history = 5_000;
        const string copy = """
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256)
            select {0}+g,time_created_utc-g*interval '1 millisecond',event_kind,domain_id,computer,method,outcome,fields,sha256(int8send({0}+g))
            from event_hot h cross join generate_series(1::bigint,{1}) g
            where event_id=(select max(event_id) from event_hot);
            """;
        await PostCollectionPostgres.Sql(owner, $"""
            begin;
            set local session_replication_role='replica';
            update event_hot set event_id=event_id+900000;
            {string.Format(copy, 1000, history)}
            insert into semantic_t109_seen(source_key,native_id,scope_json,storage_kind)
            select repeat('a',64),event_id::text,(method->'$origin')-'agent_id'-'log_source_id','core_event' from event_hot where event_id<900000;
            commit;
            analyze event_hot;
            """, ct);

        await using var count = new NpgsqlCommand("select count(*) from read_t109_native(@scope::jsonb)", worker);
        count.Parameters.AddWithValue("scope", scope);
        Assert.True(await Fetched(discover) > 0);
        Assert.True(await Fetched(count) >= history);
        await fixture.Pg.ApplyFileAsync(migration.Path, null, ct);
        Assert.Equal(scope, await discover.ExecuteScalarAsync(ct));
        Assert.Equal(0, await Fetched(discover));
        long unseen = (long)(await count.ExecuteScalarAsync(ct))!;
        Assert.InRange(await Fetched(count), 0, 100);
        Assert.Equal(unseen, await count.ExecuteScalarAsync(ct));

        // The hourly pass reads everything again.
        await PostCollectionPostgres.Sql(owner, "update t109_read_position707 set full_read_at=now()-interval '2 hours'", ct);
        Assert.True(await Fetched(count) >= history);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration.Path, ".rollback.sql"), null, ct);
        Assert.Equal(unseen, await count.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(migration.Path, null, ct);

        async Task<long> Fetched(NpgsqlCommand read)
        {
            await using var tx = await worker.BeginTransactionAsync(ct);
            await using var scans = new NpgsqlCommand("""
                select coalesce(sum(seq_tup_read + idx_tup_fetch),0)::bigint from pg_stat_xact_user_tables
                where relid in (select inhrelid from pg_inherits where inhparent='public.event_hot'::regclass)
                """, worker, tx);
            long earlier = (long)(await scans.ExecuteScalarAsync(ct))!;
            read.Transaction = tx;
            await read.ExecuteScalarAsync(ct);
            long fetched = (long)(await scans.ExecuteScalarAsync(ct))! - earlier;
            await tx.CommitAsync(ct);
            read.Transaction = null;
            output.WriteLine($"{read.CommandText}: {fetched}");
            return fetched;
        }
    }

    private async Task Measure(int foreign, int local)
    {
        var ct = TestContext.Current.CancellationToken;
        var migrations = MigrationDirectory.Read();
        var migration = migrations.Single(m => m.Version == 700);
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: migrations.Last(m => m.Version < migration.Version).Version);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var dc = (Guid.NewGuid(), Guid.NewGuid(), 900001L, 1L);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, dc.Item1, dc.Item2, dc.Item3, dc.Item4,
            "dc.example.test", "Security", ct, completePolicy: true);
        var at = DateTimeOffset.UtcNow.AddMinutes(-1);
        async Task Import(int sequence)
        {
            var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [5136], registered: dc,
                nativeFields: new Dictionary<string,string> { ["AttributeLDAPDisplayName"] = "nTSecurityDescriptor" },
                occurredAt: at, packetId: Guid.NewGuid(), sequence: sequence, firstRecordId: sequence);
            var timer = Stopwatch.StartNew();
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
            output.WriteLine($"import {sequence} = {timer.Elapsed.TotalMilliseconds:F1} ms");
        }
        await Import(1);
        await using var worker = new NpgsqlConnection(fixture.Dsn("sli_semantic_login"));
        await worker.OpenAsync(ct);
        await PostCollectionPostgres.Sql(worker, "set role adlog_semantic_worker", ct);
        await using var discover = new NpgsqlCommand("select source->'scope' from t109_detection_sources()", worker);
        string scope = Assert.IsType<string>(await discover.ExecuteScalarAsync(ct));
        await using (var seed = new NpgsqlCommand("""
            select public.create_event_storage_partitions(time_created_utc::date-14,time_created_utc::date) from event_hot;
            begin;
            set local session_replication_role='replica';
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256)
            select 2000000+g,date_trunc('day',h.time_created_utc)-(g%15)*interval '1 day',
                h.event_kind,h.domain_id,h.computer,h.method,h.outcome,h.fields,sha256(int8send(g))
            from event_hot h cross join generate_series(1::bigint,@local-1) g;
            insert into semantic_t109_seen(source_key,native_id,scope_json,storage_kind)
            select repeat('a',64),event_id::text,(method->'$origin')-'agent_id'-'log_source_id','core_event'
            from event_hot where event_id<2000000+@local-20;
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256)
            select 3000000+g,date_trunc('day',h.time_created_utc)-((g-1)*15/@foreign)*interval '1 day',
                4688,h.domain_id,'ws.example.test',jsonb_set(h.method,'{$origin,source_instance_id}','"other"'),
                h.outcome,'{}',sha256(int8send(g))
            from event_hot h cross join generate_series(1::bigint,@foreign) g where h.event_id=900001;
            commit;
            analyze event_hot;
            analyze semantic_t109_seen;
            select count(distinct tableoid)=15 and count(*)=@local+@foreign from event_hot;
            """, owner) { CommandTimeout = 0 })
        {
            seed.Parameters.AddWithValue("local", local);
            seed.Parameters.AddWithValue("foreign", foreign);
            await using var rows = await seed.ExecuteReaderAsync(ct);
            Assert.True(await rows.NextResultAsync(ct));
            Assert.True(await rows.ReadAsync(ct));
            Assert.True(rows.GetBoolean(0));
        }

        async Task<string[]> Read()
        {
            await using var cmd = new NpgsqlCommand("select row_to_json(r)::text from read_t109_native(@scope::jsonb) r", worker) { CommandTimeout = 0 };
            cmd.Parameters.AddWithValue("scope", scope);
            await using var rows = await cmd.ExecuteReaderAsync(ct);
            var result = new List<string>();
            while (await rows.ReadAsync(ct)) result.Add(rows.GetString(0));
            Assert.Equal(20, result.Count);
            return result.ToArray();
        }
        async Task<long> Explain(string stage)
        {
            await using var tx = await worker.BeginTransactionAsync(ct);
            await using var cmd = new NpgsqlCommand("explain (analyze,buffers,format json) select * from read_t109_native(@scope::jsonb)", worker, tx) { CommandTimeout = 0 };
            cmd.Parameters.AddWithValue("scope", scope);
            // The view also holds reads of earlier transactions that this session has
            // not flushed yet, so only the difference belongs to this statement.
            await using var scans = new NpgsqlCommand("""
                select coalesce(sum(seq_tup_read + idx_tup_fetch),0)::bigint from pg_stat_xact_user_tables
                where relid in (select inhrelid from pg_inherits where inhparent='public.event_hot'::regclass)
                """, worker, tx);
            long earlier = (long)(await scans.ExecuteScalarAsync(ct))!;
            var result = JsonNode.Parse((string)(await cmd.ExecuteScalarAsync(ct))!)![0]!;
            var plan = result["Plan"]!;
            long hits = plan["Shared Hit Blocks"]!.GetValue<long>(), reads = plan["Shared Read Blocks"]!.GetValue<long>();
            // EXPLAIN of the security-definer function hides its nested plan.
            // Inspect this transaction's actual scans on the hot partitions.
            long fetched = (long)(await scans.ExecuteScalarAsync(ct))! - earlier;
            await tx.CommitAsync(ct);
            output.WriteLine($"{stage} foreign={foreign} local={local} hits={hits} reads={reads} hotRowsFetched={fetched} ms={result["Execution Time"]}");
            // Allow proof and document lookups for every pending row. Even a
            // single full pass over a foreign partition would exceed this budget.
            if (stage == "after") Assert.InRange(fetched, local, 2L * local);
            Assert.Equal(20, plan["Actual Rows"]!.GetValue<double>());
            return hits + reads;
        }

        var expected = await Read();
        long before = await Explain("before");
        var timer = Stopwatch.StartNew();
        await fixture.Pg.ApplyFileAsync(migration.Path, null, ct);
        output.WriteLine($"upgrade = {timer.Elapsed.TotalMilliseconds:F1} ms");
        Assert.Equal(expected, await Read());
        Assert.True(await Explain("after") < before);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration.Path, ".rollback.sql"), null, ct);
        Assert.Equal(expected, await Read());
        await Import(2);
        await fixture.Pg.ApplyFileAsync(migration.Path, null, ct);
        await Import(3);
    }
}
