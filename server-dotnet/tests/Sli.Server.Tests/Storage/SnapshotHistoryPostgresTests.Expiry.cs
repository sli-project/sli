using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Npgsql;
using Sli.Server.Domains;
using Sli.Server.Gpo;
using Sli.Server.Infrastructure;
using Sli.Server.Tests.Ad;
using Sli.Server.Tests.Gpo;
using Sli.Server.Ad;
using Sli.Server.Agents.SnapshotPublication;
using Sli.Server.Storage.Lifecycle;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Storage;

public sealed partial class SnapshotHistoryPostgresTests
{
    const string Sid729 = "S-1-5-21-100000001-200000002-300000003";

    static async Task<JsonArray> Readers(AdV2Store store, AdV2Request request, CancellationToken ct)
    {
        var all = await store.ReadAsync(request, _ => true, ct);
        var limited = await store.ReadAsync(request, fields => !fields.Contains("contact"), ct);
        var outside = await store.ReadAsync(request with { Domains = [21] }, _ => true, ct);
        foreach (var answer in new[] { all, limited, outside })
            Assert.NotEqual("error", answer["state"]!.ToString());
        Assert.DoesNotContain("hidden", limited.ToJsonString());
        Assert.DoesNotContain("\"mail\"", limited.ToJsonString());
        Assert.DoesNotContain("Synthetic ", outside.ToJsonString());
        Assert.DoesNotContain("hidden", outside.ToJsonString());
        Assert.Empty(outside["items"]!.AsArray());
        Assert.Null(outside["next_cursor"]);
        return new JsonArray(all, limited, outside);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Published_inventories_expire_with_skips_partial_sources_and_large_payloads(bool mixed)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = new NpgsqlConnection(fixture.Pg.ConnectionString);
        await db.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db,$"update domains set domain_sid='{Sid729}' where id=1",ct);
        await using var publisher = new NpgsqlConnection(fixture.Dsn("sli_context_login"));
        await publisher.OpenAsync(ct);
        await PostCollectionPostgres.Sql(publisher,"set role adlog_context_worker",ct);
        var template = File.ReadAllText(Path.Combine(PostCollectionPostgres.Repository(),
            "server-dotnet/tests/Sli.Server.Tests/Agents/ad-publication-source-vector.json"))
            .Replace("directory.invalid","example.test").Replace("DC=directory,DC=invalid","DC=example,DC=test")
            .Replace("host.invalid","host.example.test");
        var start = new DateTime(2024,10,1,11,0,0,DateTimeKind.Utc);
        for (int i=0;i<7;i++) {
            var slot = start.AddDays(i);
            var root = JsonNode.Parse(template.Replace("2026-10-08",slot.ToString("yyyy-MM-dd")))!;
            bool exact = mixed && i!=1;
            var vector = exact ? root["scenarios"]![0]! : root;
            var config = vector["config"]!.AsObject();
            var families = vector["families"]!.AsObject().ToDictionary(p=>p.Key,p=>p.Value!.AsObject());
            foreach (var bundle in families.Values.Where(b=>b.ContainsKey("run_id")))
                bundle["run_id"] = Guid.NewGuid().ToString();
            var computers = families["computers_v6"];
            computers["metadata"]!["snapshot_id"] = Guid.NewGuid().ToString();
            computers["objects"]![0]!["osVersion"] = "10.0." + i;
            if (exact) {
                // Remove the vector's cyclic memberships and supply the missing password observations.
                var basis = families["ad_context_base"];
                var records = basis["records"]!.AsArray();
                foreach (var r in records.ToArray()) {
                    if (r!["record_type"]!.ToString()=="relation") records.Remove(r);
                    else if (r["identity"]?["kind"]?.ToString()=="ad_user") {
                        r["attributes"]!["password_expiry_status"]="observed";
                        r["attributes"]!["password_expiry_utc"]="2025-01-01T00:00:00Z";
                    }
                }
                basis["sections"]![1]!["record_count"]=records.Count(r=>r!["section"]!.ToString()=="directory_group_graph");
                // Keep the vector's genuinely missing timestamp on the middle inventory.
                if (i!=3) computers["metadata"]!["collection_status"]="complete";
            }
            if (!mixed && i==2) computers["objects"]![0]!["description"]=new string('x',9*1024*1024);
            var cycle = Guid.NewGuid();
            await PostCollectionDatabaseTests.SeedAsync(db,Guid.NewGuid(),cycle,"sli.ad-snapshot",config,families,
                slot.ToString("yyyy-MM-dd'T'HH:mm:sszzz"),ct,canonicalSchema:true);
            var published = await Sli.Server.Agents.SnapshotPublication.AdSnapshotPublisher.ProcessAsync(publisher,cycle,ct);
            Assert.True(published.PublicationState=="published",published.PendingReason+" "+published.Failure);
        }
        async Task<List<JsonObject>> Publications() => await LifecyclePostgres.Rows(db,null,"""
            select manifest_id,coverage_state from ad_snapshot_manifests order by slot_start_utc
            """,ct);
        var original = await Publications();
        Assert.Equal(mixed ? "complete,partial,complete,partial,complete,complete,complete"
            : "partial,partial,partial,partial,partial,partial,partial",
            string.Join(",",original.Select(r=>r["coverage_state"]!.ToString())));
        using var state = new StorageLifecycleTests.State();
        var settings = new Dictionary<string,string?> {
            ["ADLOG_PG_DSN"]=fixture.Dsn("sli_storage_lifecycle_login"),
            ["ADLOG_STORAGE_LIFECYCLE_DELETE_DSN"]=fixture.Dsn("sli_storage_lifecycle_delete_login")
        };
        await using var runtime = new LifecycleRuntime(settings.GetValueOrDefault,state.Files);
        var now = DateTime.UtcNow;
        Task<JsonObject> Page() => runtime.ExpireAdSnapshotsAsync(now,4,ct,_=>{});
        await using var worker = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(settings["ADLOG_PG_DSN"]) {
            Options="-c role=adlog_storage_lifecycle_worker" }.ConnectionString);
        var history = new SnapshotHistory(worker,settings.GetValueOrDefault,()=>throw new InvalidOperationException());
        await history.RunAsync(false,now,1,ct);
        Assert.Equal("4",(await Page())["holds"]!["confirmation"]!.ToString());
        Assert.Equal(original.Count,(await Publications()).Count);
        await history.RunAsync(false,now,10,ct);
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string,string?> {
            ["ConnectionStrings:Sli"]=fixture.Dsn("adlog_user"), ["Sli:Storage:ShortEventReads"]="true"
        }).Build();
        var store = new AdV2Store(new PostgresConnectionFactory(configuration),configuration);
        async Task<JsonArray> Read() {
            var rows = new JsonArray();
            foreach (string key in new[]{"ad.users.v2","ad.computers.v6"}) {
                var period = new JsonObject { ["from_utc"]=AdJson.Iso(start), ["to_utc"]=AdJson.Iso(start.AddDays(7)) };
                var request = new AdV2Request(key,"view",null,[1],new() { ["period"]=period },"changes",null,false,50,null,"UTC");
                var view = await Readers(store,request,ct);
                rows.Add(view);
            }
            rows.Add(Assert.Single(await LifecyclePostgres.Rows(db,null,"""
                select count(*) as n, md5(string_agg(record_id,',' order by record_id)) as digest from ad_snapshot_change_history
                """,ct)));
            return rows;
        }
        var before = await Read();
        for (int pass=0;pass<3;pass++) {
            var page = await Page();
            Assert.True(page["failures"]!.GetValue<int>()==0,page.ToJsonString());
        }
        Assert.Equal(original.TakeLast(2).Select(r=>r.ToJsonString()),(await Publications()).Select(r=>r.ToJsonString()));
        Assert.True(JsonNode.DeepEquals(before,await Read()));
    }

    static async Task<Guid> SeedAd729(NpgsqlConnection db, int n, DateTime slot, string zone, CancellationToken ct, int changed = 0)
    {
        var id = Guid.NewGuid(); var run = Guid.NewGuid(); var computer = Guid.NewGuid();
        var observed = slot.AddMinutes(5);
        var stamp = AdJson.Iso(observed);
        var users = new JsonObject {
            ["metadata"] = new JsonObject { ["domain"] = "example.test", ["collection_status"] = "complete", ["observed_at"] = stamp },
            ["users"] = new JsonArray(new JsonObject { ["objectGuid"] = "00000000-0000-4000-8000-000000000001",
                ["domainId"] = 1, ["sid"] = Sid729 + "-1001", ["sam"] = "synthetic",
                ["displayName"] = "Synthetic " + n / 2, ["mail"] = $"hidden{n}@example.test", ["description"] = new string('x', 4096) }),
            ["groups"] = new JsonArray()
        };
        for (int i=0;i<changed;i++) {
            var user = new JsonObject { ["objectGuid"] = $"00000000-0000-4002-8000-{i:000000000000}" };
            foreach (string field in ("name displayName givenName surname samAccountName userPrincipalName distinguishedName canonicalName ou department " +
                "title company office description employeeID employeeNumber mail telephoneNumber mobile ipPhone").Split(' '))
                user[field] = $"value-{i}-{n}";
            users["users"]!.AsArray().Add(user);
        }
        // One measured page and its neighbours carry ~450 KiB per user inventory.
        if (n is >=3 and <=7) {
            var random = new Random(729);
            for (int j=1;j<=320;j++) {
                var bytes = new byte[990];
                random.NextBytes(bytes);
                users["users"]!.AsArray().Add(new JsonObject { ["objectGuid"] = $"00000000-0000-4001-8000-{j:000000000000}",
                    ["displayName"] = "Generated " + j, ["description"] = Convert.ToBase64String(bytes) });
            }
        }
        var computers = new JsonObject {
            ["schema_version"] = "2.0",
            ["metadata"] = new JsonObject { ["domain"] = "example.test", ["collection_status"] = "complete",
                ["snapshot_id"] = computer.ToString(), ["completed_at"] = stamp, ["object_count"] = 1 },
            ["objects"] = new JsonArray(new JsonObject { ["objectGuid"] = "00000000-0000-4000-8000-000000000903", ["osVersion"] = n / 2 })
        };
        string Hash(JsonNode x) => LifecycleJson.Hash(x).ToLowerInvariant();
        string context = Hash(new JsonObject { ["run"] = run.ToString() });
        await using var tx = await db.BeginTransactionAsync(ct);
        await LifecyclePostgres.Execute(db, tx, """
            insert into ad_context_runs(run_id,source_pack_id,source_pack_version,domain_id,mode,observed_at_utc,bundle_sha256,status)
              values(@run,'sli.windows.ad-context','1',1,'full',@at,@context,'completed');
            insert into users_report_v2_snapshots(snapshot_id,domain_id,contract_id,scope_json,scope_sha256,bucket_start_utc,
              captured_at_utc,source_observed_at_utc,source_state,user_count,payload_json,payload_sha256)
              values(@n,1,'sli.users-report.v2','{}',sha256('{}'::bytea),date_trunc('day',@at),@at,@at,'complete',jsonb_array_length(@users::jsonb->'users'),@users::jsonb,@uh);
            insert into computers_v6_source_snapshots(domain_id,snapshot_uuid,source_started_at_utc,source_completed_at_utc,captured_at_utc,
              query_dc,collector_version,collector_sha256,collection_status,base_inventory_status,object_count,source_options_json,payload_json,payload_sha256,collector_exit_code)
              values(1,@computer,@at,@at,@at,'dc.example.test','sli-agent/ad-snapshot/1',sha256(convert_to('sli-agent/ad-snapshot/1','UTF8')),'complete','observed',1,
                '{"server":"dc.example.test","search_base":null,"skip_dns":true,"collect_ad_site":false,"collect_exact_last_logon":false}',@computers::jsonb,@ch,0);
            """, ct, ("run",run), ("at",observed), ("n",n), ("context",Convert.FromHexString(context)), ("users",users.ToJsonString()),
            ("uh",Convert.FromHexString(Hash(users))), ("ch",Convert.FromHexString(Hash(computers))), ("computers",computers.ToJsonString()), ("computer",computer));
        string schedule = n % 2 == 0 ? "UTC" : zone;
        var manifest = new JsonObject {
            ["manifest_id"] = id.ToString(), ["domain_id"] = 1L, ["domain_sid"] = Sid729, ["domain_dns"] = "example.test",
            ["slot_start_utc"] = AdJson.Iso(slot), ["assembled_at_utc"] = stamp, ["coverage_state"] = "complete",
            ["contract_version"] = "sli.ad-snapshot-manifest/" + (schedule == "UTC" ? "3.0" : "2.0"),
            ["schedule_timezone"] = schedule, ["scheduled_local_at"] = TimeZoneInfo.ConvertTimeFromUtc(slot, TimeZoneInfo.FindSystemTimeZoneById(schedule)).ToString("yyyy-MM-dd'T'HH:mm:ss"),
            ["members"] = new JsonArray(
                AdSnapshotManifest.Member("ad_context_base","sli.windows.ad-context",run.ToString(),stamp,"complete",context),
                AdSnapshotManifest.Member("users_v2","sli.users-report.v2",n.ToString(),stamp,"complete",Hash(users)),
                AdSnapshotManifest.Member("computers_v6","sli.ad-computers.snapshot/2.0",computer.ToString(),stamp,"complete",Hash(computers)))
        };
        manifest["manifest_sha256"] = Hash(manifest);
        await AdSnapshotManifest.PublishAsync(db, tx, manifest, ct);
        await AdSnapshotProjections.PublishAsync(db, tx, manifest, users, computers, ct);
        await LifecyclePostgres.Execute(db, tx, """
            insert into sli_agent_snapshot_cycles(cycle_id,agent_id,module_id,slot_start_utc,domain_sid,policy,transport_state,completed_at,publication_state,published_at,manifest_id)
              values(@cycle,'00000000-0000-4000-8000-000000000900','sli.ad-snapshot',@slot,@sid,
                 jsonb_build_object('domain_sid',@sid,'domain_dns','example.test'),'complete',@at,'published',@at,@id);
            insert into sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt,received_at)
              values('00000000-0000-4000-8000-000000000900','sli.ad-snapshot',@n,@packet,repeat('a',64),'{}','{"status":"committed"}',@at);
            insert into sli_agent_snapshot_chunks(packet_id,cycle_id,family,chunk_index,payload)
              values(@packet,@cycle,'ad_context_base',0,jsonb_build_object('contract','sli.ad-snapshot.chunk.v1',
                'cycle_id',@cycle,'family','ad_context_base','chunk_index',0));
            """, ct, ("cycle",Guid.NewGuid()), ("packet",Guid.NewGuid()), ("slot",AdJson.Iso(slot)), ("sid",Sid729),
            ("at",observed), ("id",id), ("n",n));
        if (n is >=3 and <=6) {
            // Approximate 57 MiB / 65 collections for the timed page only.
            await LifecyclePostgres.Execute(db,tx,"""
                with packets as (
                    insert into sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt)
                    select '00000000-0000-4000-8000-000000000900','sli.ad-snapshot',1024+@n*16+i,gen_random_uuid(),
                        repeat('b',64),'{}','{"status":"committed"}' from generate_series(1,15) i
                    returning packet_id,sequence
                )
                insert into sli_agent_snapshot_chunks(packet_id,cycle_id,family,chunk_index,payload)
                select p.packet_id,c.cycle_id,'ad_context_base',p.sequence%16,jsonb_build_object(
                  'contract','sli.ad-snapshot.chunk.v1','cycle_id',c.cycle_id,'family','ad_context_base',
                  'chunk_index',p.sequence%16,'data',repeat('x',60000))
                from packets p cross join sli_agent_snapshot_cycles c where c.manifest_id=@id
                """,ct,("n",n),("id",id));
        }
        await tx.CommitAsync(ct);
        return id;
    }

    [Fact]
    public async Task Legacy_and_gpo_slots_survive_without_blocking_65_independent_inventories()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = new NpgsqlConnection(fixture.Pg.ConnectionString);
        await db.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db,$"""
            update domains set domain_sid='{Sid729}' where id=1;
            insert into sli_agents(id,host_id,key_fingerprint)
                values('00000000-0000-4000-8000-000000000900','00000000-0000-4000-8000-000000000901',repeat('a',64));
            insert into sli_agent_snapshot_bindings(agent_id,module_id,config)
                values('00000000-0000-4000-8000-000000000900','sli.ad-snapshot',jsonb_build_object('domain_sid','{Sid729}'));
            insert into ad_snapshot_manifests(manifest_id,domain_id,domain_sid,domain_dns,slot_start_utc,assembled_at_utc,contract_version,coverage_state,manifest_sha256)
                values(gen_random_uuid(),1,'{Sid729}','example.test','2024-01-01','2024-01-01','sli.ad-snapshot-manifest/1.0','partial',sha256('old'::bytea));
            """,ct);
        var first = new DateTime(2024,1,2,6,0,0,DateTimeKind.Utc);
        var ids = new List<Guid>();
        for (int i=0;i<68;i++)
            ids.Add(await SeedAd729(db,100+i,first.AddDays(i),"UTC",ct,i is 6 or 7 ? 1000 : 0));
        var gpo = await GpoSnapshotPostgresTests.PublishVersionAsync(db,1,1,"1",ct,version:1,size:1,observed:first.AddDays(32));
        await LifecyclePostgres.Execute(db,null,"""
            insert into ad_snapshot_manifest_sources(manifest_id,family,source_id,contract_id,source_state,payload_sha256,observed_at_utc)
            select @id,'gpo_v2',source_run_id::text,'sli.gpo','complete',payload_sha256,source_observed_at_utc
            from gpo_report_v2_source_snapshots where source_run_id=@run
            """,ct,("id",ids[32]),("run",gpo));
        using var state = new StorageLifecycleTests.State();
        var settings = new Dictionary<string,string?> {
            ["ADLOG_PG_DSN"]=fixture.Dsn("sli_storage_lifecycle_login"),
            ["ADLOG_STORAGE_LIFECYCLE_DELETE_DSN"]=fixture.Dsn("sli_storage_lifecycle_delete_login")
        };
        await using var runtime = new LifecycleRuntime(settings.GetValueOrDefault,state.Files);
        await using var worker = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(settings["ADLOG_PG_DSN"]) {
            Options="-c role=adlog_storage_lifecycle_worker" }.ConnectionString);
        var history = new SnapshotHistory(worker,settings.GetValueOrDefault,()=>throw new InvalidOperationException());
        var now = DateTime.UtcNow;
        await history.RunAsync(false,now,100,ct);
        var proof = Assert.Single(await LifecyclePostgres.Rows(db,null,
            "select record_count from ad_snapshot_history_confirmations where manifest_id=@id and family='users_v2'",ct,("id",ids[7])));
        Assert.True(LifecycleJson.Number(proof,"record_count")>=20000);
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string,string?> {
            ["ConnectionStrings:Sli"]=fixture.Dsn("adlog_user"), ["Sli:Storage:ShortEventReads"]="true"
        }).Build();
        var store = new AdV2Store(new PostgresConnectionFactory(config),config);
        async Task<JsonArray> Views() {
            var result = new JsonArray();
            foreach (string key in new[]{"ad.users.v2","ad.computers.v6"}) {
                var period = new JsonObject { ["from_utc"]=AdJson.Iso(first.AddDays(30)), ["to_utc"]=AdJson.Iso(first.AddDays(68)) };
                result.Add(await Readers(store,new AdV2Request(key,"view",null,[1],new() { ["period"]=period },"changes",null,false,3,null,"UTC"),ct));
            }
            return result;
        }
        var before = await Views();
        Assert.Contains("hidden",before[0]![0]!.ToJsonString());
        await using (var tx = await db.BeginTransactionAsync(ct)) {
            await LifecyclePostgres.Execute(db,tx,"set transaction read only",ct);
            var plan = await LifecyclePostgres.Rows(db,tx,"""
                select public.ad_snapshot_plan729(manifest_id,@cutoff)->>'reason' as reason
                from ad_snapshot_manifests order by slot_start_utc
                """,ct,("cutoff",now.AddDays(-365)));
            Assert.Equal(65,plan.Count(r=>r["reason"]!.ToString()=="eligible"));
            Assert.Equal("gpo",plan[33]["reason"]!.ToString());
            await tx.RollbackAsync(ct);
        }
        int removed=0;
        using var process = System.Diagnostics.Process.GetCurrentProcess();
        for (int i=0;i<69;i++) {
            long heap = i is 4 or 8 ? GC.GetTotalMemory(true) : 0;
            process.Refresh();
            long rss = process.WorkingSet64, peak = rss;
            var run = runtime.ExpireAdSnapshotsAsync(now,1,ct,_=>{});
            while (heap!=0 && !run.IsCompleted) {
                process.Refresh();
                peak = Math.Max(peak,process.WorkingSet64);
                await Task.Delay(10,ct);
            }
            var page = await run;
            if (heap!=0) {
                long live = GC.GetTotalMemory(true);
                TestContext.Current.TestOutputHelper!.WriteLine($"Slot {i}, live bytes before {heap}, after {live}, RSS {rss}, peak {peak}, {page}");
                Assert.True(live-heap<16L*1024*1024);
            }
            if (i==33) Assert.Equal("1",page["holds"]!["gpo"]!.ToString());
            if (i is >0 and <67 and not 33)
                Assert.True(page["deleted"]!["ad_snapshot_manifests"]?.ToString()=="1", $"Slot {i} {page}");
            removed+=(int)(page["deleted"]!["ad_snapshot_manifests"]?.GetValue<long>()??0);
        }
        Assert.Equal(65,removed);
        var remaining = await LifecyclePostgres.Rows(db,null,"select manifest_id,contract_version from ad_snapshot_manifests order by slot_start_utc",ct);
        Assert.Equal("sli.ad-snapshot-manifest/1.0",remaining[0]["contract_version"]!.ToString());
        Assert.Equal(new[]{ids[32],ids[66],ids[67]},remaining.Skip(1).Select(r=>Guid.Parse(r["manifest_id"]!.ToString())));
        Assert.True(JsonNode.DeepEquals(before,await Views()));
    }

    static async Task CheckStoppedReaders(NpgsqlConnection db, List<Guid> ids, DateTime now, CancellationToken ct)
    {
        await using var tx = await db.BeginTransactionAsync(ct);
        // A failed collection arrived first. A partial one arrived later with an earlier observation.
        Guid failed = Guid.NewGuid(), partial = Guid.NewGuid();
        foreach (var (id,status,day) in new[] { (failed,"failed",2), (partial,"partial",1) }) {
            var stamp = new DateTime(2024,5,day,6,0,0,DateTimeKind.Utc);
            var payload = new JsonObject { ["schema_version"]="2.0", ["objects"]=new JsonArray(),
                ["metadata"]=new JsonObject { ["domain"]="example.test", ["snapshot_id"]=id.ToString(),
                    ["collection_status"]=status, ["completed_at"]=AdJson.Iso(stamp), ["object_count"]=0 } };
            await LifecyclePostgres.Execute(db,tx,"""
                insert into computers_v6_source_snapshots(domain_id,snapshot_uuid,source_started_at_utc,source_completed_at_utc,
                    captured_at_utc,query_dc,collector_version,collector_sha256,collection_status,base_inventory_status,object_count,
                    source_options_json,payload_json,payload_sha256,collector_exit_code)
                select domain_id,@id,@at,@at,@captured,query_dc,collector_version,collector_sha256,@status,
                    case when @status='failed' then 'failed' else 'observed' end,0,
                    source_options_json,@payload::jsonb,@hash,0
                from computers_v6_source_snapshots where domain_id=1 order by source_snapshot_id limit 1
                """,ct,("id",id),("status",status),("at",stamp),("captured",stamp.AddDays(day==2 ? 0 : 2)),
                ("payload",payload.ToJsonString()),("hash",Convert.FromHexString(LifecycleJson.Hash(payload))));
        }
        async Task Verify() {
            var home = Assert.Single(await LifecyclePostgres.Rows(db,tx,HomeComputerReader.Sources,ct,("ids",new long[]{1})));
            Assert.Equal(failed.ToString(),home["snapshot_uuid"]!.ToString());
            var finding = Assert.Single(await LifecyclePostgres.Rows(db,tx,"""
                select snapshot_uuid from computers_v6_source_snapshots where domain_id=1
                  and collection_status in ('complete','partial')
                order by source_completed_at_utc desc,source_snapshot_id desc limit 1
                """,ct));
            Assert.Equal(partial.ToString(),finding["snapshot_uuid"]!.ToString());
            var latest = Assert.Single(await AdV2Store.Snapshots(db,"computers_v6",[1],ct));
            Assert.Equal(ids[^1].ToString(),latest["manifest_id"]!.ToString());
            Assert.NotNull(latest["snapshot"]);
        }
        await Verify();
        var result = await LifecyclePostgres.Rows(db,tx,
            "select public.expire_ad_snapshot729(@id,@cutoff)->>'reason' as reason",ct,("id",ids[0]),("cutoff",now.AddDays(-366)));
        Assert.Equal("deleted",result.Single()["reason"]!.ToString());
        await Verify();
        await tx.RollbackAsync(ct);
    }

    [Fact]
    public async Task Guarded_expiry_upgrades_real_720_and_preserves_reader_pairs()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 720);
        await using var db = new NpgsqlConnection(fixture.Pg.ConnectionString);
        await db.OpenAsync(ct);
        using var state = new StorageLifecycleTests.State();
        var settings = new Dictionary<string,string?> {
            ["ADLOG_PG_DSN"] = fixture.Dsn("sli_storage_lifecycle_login"),
            ["ADLOG_STORAGE_LIFECYCLE_DELETE_DSN"] = fixture.Dsn("sli_storage_lifecycle_delete_login")
        };
        await using var runtime = new LifecycleRuntime(settings.GetValueOrDefault, state.Files);
        var now = DateTime.UtcNow;
        Task<JsonObject> Page(DateTime at) => runtime.ExpireAdSnapshotsAsync(at, 100, ct, _ => { });
        Assert.Equal("migration_729_required", (await Page(now))["reason"]!.ToString());
        var file = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/729_ad_snapshot_expiry.sql");
        await fixture.Pg.ApplyFileAsync(file,null,ct);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(file,".rollback.sql"),null,ct);
        await fixture.Pg.ApplyFileAsync(file,null,ct);
        async Task<long> Count(string sql) {
            await using var c = new NpgsqlCommand(sql,db);
            return (long)(await c.ExecuteScalarAsync(ct))!;
        }
        Assert.Equal(1, await Count("""
            select count(*) from pg_proc where oid='public.expire_ad_snapshot729(uuid,timestamptz)'::regprocedure
              and proowner='adlog_storage_lifecycle_guard'::regrole and prosecdef
              and not has_schema_privilege(proowner,'public','CREATE')
              and not has_function_privilege('adlog_user',oid,'EXECUTE')
              and not has_function_privilege('adlog_storage_lifecycle_worker',oid,'EXECUTE')
              and not has_table_privilege('adlog_storage_lifecycle_delete','ad_snapshot_manifests','DELETE')
            """));
        settings["SLI_AD_SNAPSHOT_HISTORY_DAYS"]="6";
        await Assert.ThrowsAsync<LifecycleBlocked>(() => Page(now));
        settings.Remove("SLI_AD_SNAPSHOT_HISTORY_DAYS");
        await PostCollectionPostgres.Sql(db, $"update domains set domain_sid='{Sid729}' where id=1",ct);
        var first = new DateTime(2024,3,10,6,0,0,DateTimeKind.Unspecified);
        await PostCollectionPostgres.Sql(db, """
            insert into sli_agents(id,host_id,key_fingerprint)
              values('00000000-0000-4000-8000-000000000900','00000000-0000-4000-8000-000000000901',repeat('a',64));
            insert into sli_agent_snapshot_bindings(agent_id,module_id,config)
              select '00000000-0000-4000-8000-000000000900',module,'{"domain_sid":"S-1-5-21-100000001-200000002-300000003"}'
              from unnest(array['sli.ad-snapshot','sli.gpo-snapshot']) module;
            """,ct);
        var gpoIds = new List<Guid>();
        for (int n=1;n<=65;n++) {
            var slot = DateTime.SpecifyKind(first.AddHours(12*(n-1)),DateTimeKind.Utc);
            var run = await GpoSnapshotPostgresTests.PublishVersionAsync(db,1,n,n.ToString(),ct,version:n,size:1,observed:slot);
            gpoIds.Add(run);
            await LifecyclePostgres.Execute(db,null,"""
                insert into ad_context_runs(run_id,source_pack_id,source_pack_version,domain_id,mode,observed_at_utc,bundle_sha256,status)
                  select @run,'sli.gpo','1',1,'full',source_observed_at_utc,payload_sha256,'completed'
                  from gpo_report_v2_source_snapshots where source_run_id=@run;
                insert into sli_agent_snapshot_cycles(cycle_id,agent_id,module_id,slot_start_utc,domain_sid,policy,transport_state,completed_at,publication_state,published_at,gpo_source_run_id)
                values(gen_random_uuid(),'00000000-0000-4000-8000-000000000900','sli.gpo-snapshot',@slot,@sid,
                  jsonb_build_object('domain_sid',@sid,'domain_dns','example.test','scope','synthetic','source_instance_id','synthetic'),
                  'complete',now(),'published',now(),@run)
                """,ct,("slot",AdJson.Iso(slot)),("sid",Sid729),("run",run));
        }
        await using var worker = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(settings["ADLOG_PG_DSN"]) {
            Options="-c role=adlog_storage_lifecycle_worker" }.ConnectionString);
        await using var deletion = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(settings["ADLOG_STORAGE_LIFECYCLE_DELETE_DSN"]) {
            Options="-c role=adlog_storage_lifecycle_delete" }.ConnectionString);
        var history = new SnapshotHistory(worker,settings.GetValueOrDefault,()=>deletion);
        await history.RunAsync(false,now,100,ct);
        var ids = new List<Guid>();
        var slots = new List<DateTime>();
        for (int i=0;i<65;i++) {
            string zone = i<10 ? "Asia/Krasnoyarsk" : i<20 ? "Asia/Novosibirsk" : "Europe/Berlin";
            slots.Add(TimeZoneInfo.ConvertTimeToUtc(first.AddHours(i*12),TimeZoneInfo.FindSystemTimeZoneById(zone)));
            ids.Add(await SeedAd729(db,i+1,slots[^1],zone,ct));
        }
        await AdInventoryTests.SeedRecentFactsAsync(db,ct);
        // A complete newer posture section no longer contains this template.
        await PostCollectionPostgres.Sql(db,"""
            insert into ad_context_sections(run_id,section_name,status,record_count,duration_ms)
              values(md5('0')::uuid,'domain_posture','complete',1,1);
            with disappeared as (
                insert into entities_v2(entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
                select id,'removed-template','Removed template',1,sha256('removed'::bytea)
                from storage_v2_entity_type where value='certificate_template' returning id
            )
            insert into ad_context_entity_versions(entity_id,source_section,valid_from_utc,last_observed_at_utc,
                content_sha256,attributes_json,source_run_id)
            select d.id,'domain_posture',r.observed_at_utc,r.observed_at_utc,r.bundle_sha256,
                '{"identity":{},"attributes":{"publishing_cas":["CA"],"write_trustees":["Removed trustee"]}}',r.run_id
            from disappeared d cross join ad_context_runs r where run_id=md5('2')::uuid
            """,ct);
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string,string?> {
            ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user"), ["Sli:Storage:ShortEventReads"] = "true"
        }).Build();
        var connections = new PostgresConnectionFactory(config);
        var store = new AdV2Store(connections,config);
        var gpo = new GpoReadStore(connections,config);
        async Task<JsonArray> Inventory() {
            var readers = new JsonArray();
            foreach (string family in new[]{"users_v2","computers_v6"}) {
                var source = Assert.Single(await AdV2Store.Snapshots(db,family,[1],ct));
                Assert.NotNull(source["snapshot"]);
                readers.Add(source);
                readers.Add(await AdV2Store.PreviousSnapshot(db,source,family,ct,DateTimeOffset.UtcNow.AddDays(-365)));
            }
            var controls = new AdV2Request("ad.infrastructure","view",null,[1],new(),"controls",null,false,100,null,"UTC");
            var rows = (await store.ReadAsync(controls,_=>true,ct))["items"]!.AsArray();
            string csv = AdInfrastructure.CsvControls(rows);
            Assert.Contains("20348.1234",csv);
            Assert.DoesNotContain("Removed trustee",csv);
            readers.Add(csv);
            readers.Add(rows.DeepClone());
            var card = rows.Single(r => r!["control_id"]!.ToString()=="dc.security_updates")!;
            readers.Add(await store.ReadAsync(controls with { Action="detail", Row=card["row_id"]!.ToString() },_=>true,ct));
            foreach (Guid run in gpoIds) {
                var snapshot = await gpo.ExactSnapshotAsync(1,run,true,ct);
                Assert.NotNull(snapshot);
                readers.Add(new JsonArray(snapshot.Id.ToString(),snapshot.Payload,snapshot.PreviousPayload));
            }
            var recordIds = await AdJson.ReadAsync(db,
                "select record_id from ad_snapshot_change_history where family='gpo_v2' and record_kind='history'",ct);
            var summary = await LifecyclePostgres.Rows(db,null,HomePeriodSql.GpoPresentation,ct,
                ("ids",new long[]{1}),("from",slots[0].AddDays(-1)),("to",slots[^1].AddDays(1)),
                ("records",recordIds.Select(r=>r["record_id"]!.ToString()).ToArray()));
            Assert.NotEmpty(summary);
            readers.Add(new JsonArray(summary.OrderBy(r=>r["record_id"]!.ToString()).Cast<JsonNode>().ToArray()));
            return readers;
        }
        var before = await Inventory();
        var comparison = slots[51].AddDays(7);
        Assert.Equal(51,slots.Count(x=>x<comparison.AddDays(-7)));
        Assert.Equal(65,await Count("select count(*) from ad_snapshot_history_confirmations where family='gpo_v2'"));
        Assert.Equal(0,(await Page(comparison))["scanned"]!.GetValue<int>());
        settings["SLI_AD_SNAPSHOT_HISTORY_DAYS"]="7";
        Assert.Equal(0,(await Page(comparison))["scanned"]!.GetValue<int>());
        await using var purge = await deletion.OpenConnectionAsync(ct);
        async Task<string> Reason(Guid id, DateTime cutoff) {
            var rows=await LifecyclePostgres.Rows(purge,null,"select public.expire_ad_snapshot729(@id,@cutoff)->>'reason' as reason",ct,("id",id),("cutoff",cutoff));
            return rows.Single()["reason"]!.ToString();
        }
        async Task Denied(NpgsqlConnection connection, string sql) {
            await using var command = new NpgsqlCommand(sql,connection);
            var error = await Assert.ThrowsAsync<PostgresException>(() => command.ExecuteNonQueryAsync(ct));
            Assert.Equal("42501",error.SqlState);
        }
        await using (var app = new NpgsqlConnection(fixture.Dsn("adlog_user")))
        await using (var reader = await worker.OpenConnectionAsync(ct)) {
            await app.OpenAsync(ct);
            const string invoke = "select public.expire_ad_snapshot729(gen_random_uuid(),now()-interval '500 days')";
            await Denied(app,invoke);
            await Denied(reader,invoke);
            await PostCollectionPostgres.Sql(purge,"set ad_snapshot_retention.expiry_active='on'",ct);
            await PostCollectionPostgres.Sql(db,"set ad_snapshot_retention.expiry_active='on'",ct);
            foreach (string relation in new[]{"ad_snapshot_manifests","ad_snapshot_manifest_sources","ad_snapshot_projection_outputs"}) {
                foreach (string operation in new[]{"delete from "+relation+" where false",
                    "update "+relation+" set manifest_id=manifest_id where false","truncate "+relation+" cascade"}) {
                    await using var tx = await db.BeginTransactionAsync(ct);
                    var rejected = await Assert.ThrowsAsync<PostgresException>(() => LifecyclePostgres.Execute(db,tx,operation,ct));
                    Assert.Equal("P0001",rejected.SqlState);
                    await tx.RollbackAsync(ct);
                }
            }
            var tooRecent = await Assert.ThrowsAsync<PostgresException>(() => Reason(ids[0],now.AddDays(-7)));
            Assert.Equal("22023",tooRecent.SqlState);
            await Denied(purge,"delete from public.ad_snapshot_manifests");
        }
        Assert.Equal("cutoff",await Reason(ids[0],slots[0]));
        Assert.Equal("confirmation",await Reason(ids[0],now.AddDays(-366)));
        await history.RunAsync(true,comparison,100,ct);
        async Task<JsonArray> Comparisons() {
            var results = new JsonArray();
            foreach (var key in new[]{"ad.users.v2","ad.computers.v6"}) {
                var period = new JsonObject { ["from_utc"]=AdJson.Iso(slots[2]), ["to_utc"]=AdJson.Iso(slots[10]) };
                var request = new AdV2Request(key,"view",null,[1],new() { ["period"]=period },"changes",null,false,50,null,"UTC");
                var result = await Readers(store,request,ct);
                if (key=="ad.users.v2") Assert.Contains("hidden",result[0]!.ToJsonString());
                results.Add(result);
            }
            return results;
        }
        var comparisons = await Comparisons();
        long records = await Count("select count(*) from ad_snapshot_change_history");
        foreach (int day in new[]{31,365,366}) {
            var at=slots[0].AddDays(day);
            await history.RunAsync(true,at,100,ct);
            await LifecyclePostgres.Execute(purge,null,"select * from public.expire_short_storage_partitions342(@at,@at,@at)",ct,("at",at.AddDays(-7)));
            Assert.Equal(records,await Count("select count(*) from ad_snapshot_change_history"));
        }
        await CheckStoppedReaders(db,ids,now,ct);
        // Damage one dependency at a time, then discard the transaction, including any attempted expiry.
        async Task Held(string mutation, string reason) {
            await using var tx = await db.BeginTransactionAsync(ct);
            await LifecyclePostgres.Execute(db,tx,mutation,ct,("id",ids[0]),("next",ids[1]));
            var rows = await LifecyclePostgres.Rows(db,tx,
                "select public.expire_ad_snapshot729(@id,@cutoff)->>'reason' as reason",ct,("id",ids[0]),("cutoff",now.AddDays(-366)));
            Assert.Equal(reason,rows.Single()["reason"]!.ToString());
            await tx.RollbackAsync(ct);
        }
        const string shared = """
            with added as (
                insert into ad_snapshot_manifests(manifest_id,domain_id,domain_sid,domain_dns,slot_start_utc,assembled_at_utc,contract_version,coverage_state,manifest_sha256)
                select gen_random_uuid(),domain_id,domain_sid,domain_dns,'2024-11-01 00:00+00','2024-11-01 00:00+00','sli.ad-snapshot-manifest/1.0','partial',manifest_sha256
                from ad_snapshot_manifests where manifest_id=@id returning manifest_id
            )
            insert into ad_snapshot_manifest_sources(manifest_id,family,source_id,contract_id,source_state,payload_sha256,observed_at_utc)
            select added.manifest_id,s.family,s.source_id,s.contract_id,s.source_state,s.payload_sha256,s.observed_at_utc
            from ad_snapshot_manifest_sources s cross join added where s.manifest_id=@id and s.family='users_v2'
            """;
        await Held(shared,"source_binding");
        await Held(shared.Replace("s.source_id,", "'01',"),"source_binding");
        await Held(shared.Replace("users_v2","computers_v6").Replace("s.source_id,", "upper(s.source_id),"),"source_binding");
        await Held("update users_report_v2_snapshots set payload_sha256=sha256('wrong'::bytea) where snapshot_id=1","source_hash");
        await Held("update users_report_v2_snapshots set captured_at_utc='2024-05-01' where snapshot_id=1","reader");
        await Held("""
            insert into what_where_when_observations(source_event_id,source_event_hash,computer_object_guid,computer_name,
                user_name,user_key,observed_at_utc,observed_hour_local,user_snapshot_id)
            values(1,sha256('event'::bytea),gen_random_uuid(),'dc.example.test','user','user',now(),localtimestamp,1)
            ""","reader");
        await Held("update what_where_when_projection_state set user_snapshot_id=1","reader");
        await Held("update ad_snapshot_projection_receipts set status='failed' where manifest_id=@id and projection_key='ad.state'","projection");
        await Held("delete from ad_snapshot_change_history where manifest_id=@next and record_kind='changes_header'","records");
        await Held("update ad_snapshot_change_history set domain_id=2 where manifest_id=@next","records");
        await Held("update ad_snapshot_change_history set payload_json='{}' where manifest_id=@id and record_kind='changes_header'","records");
        await Held("""
            insert into ad_snapshot_manifest_sources(manifest_id,family,source_id,contract_id,source_state,payload_sha256,observed_at_utc)
            select @next,'ad_domain_health',source_id,contract_id,source_state,payload_sha256,observed_at_utc
            from ad_snapshot_manifest_sources where manifest_id=@id and family='ad_context_base'
            ""","source_binding");
        await using (var tx = await db.BeginTransactionAsync(ct)) {
            await LifecyclePostgres.Execute(db,tx,"select 1 from ad_snapshot_projection_receipts where manifest_id=@id for update",ct,("id",ids[0]));
            Assert.Equal("busy",await Reason(ids[0],now.AddDays(-366)));
            await tx.RollbackAsync(ct);
        }
        await PostCollectionPostgres.Sql(db, """
            create function public.expiry_test_failure() returns trigger language plpgsql as $$
            begin if old.snapshot_id=3 then raise exception 'fixture'; end if; return old; end $$;
            create trigger expiry_test_failure before delete on users_report_v2_snapshots for each row execute function public.expiry_test_failure();
            """,ct);
        JsonObject? interrupted = null;
        using (var cancel = CancellationTokenSource.CreateLinkedTokenSource(ct)) {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                runtime.ExpireAdSnapshotsAsync(now, 4, cancel.Token, result => {
                    TestContext.Current.TestOutputHelper!.WriteLine(result.ToJsonString());
                    interrupted = result.DeepClone().AsObject();
                    cancel.Cancel();
                }));
        }
        Assert.Equal(64,await Count("select count(*) from ad_snapshot_manifests"));
        await runtime.HeartbeatAsync("running","processing",30,new() {
            ["active_phase"]="ad_snapshot_retention", ["ad_snapshot_retention"]=interrupted },ct);
        var saved = Assert.Single(await LifecyclePostgres.Rows(db,null,"""
            select details_json#>'{ad_snapshot_retention,cursor}' as cursor, slot, id
            from runtime_worker_heartbeats cross join ad_snapshot_cursor729 where worker_name='storage_lifecycle'
            """,ct));
        Assert.Equal(slots[0],DateTimeOffset.Parse(saved["cursor"]![0]!.GetValue<string>()).UtcDateTime);
        Assert.Equal(ids[0],Guid.Parse(saved["cursor"]![1]!.GetValue<string>()));
        Assert.Equal(saved["slot"]!.ToString(),saved["cursor"]![0]!.ToString());
        Assert.Equal(saved["id"]!.ToString(),saved["cursor"]![1]!.ToString());
        await using var restarted = new LifecycleRuntime(settings.GetValueOrDefault,state.Files);
        var page=await restarted.ExpireAdSnapshotsAsync(now,4,ct,_ => { });
        Assert.Equal(ids[4].ToString(),page["cursor"]![1]!.ToString());
        Assert.True(page["deleted"]!["ad_snapshot_manifests"]?.ToString()=="3",page.ToJsonString());
        Assert.Equal(1,page["failures"]!.GetValue<int>());
        Assert.Equal(91,await Count("select count(*) from sli_agent_snapshot_chunks"));
        Assert.Equal("missing",await Reason(ids[3],now.AddDays(-366)));
        Assert.True(JsonNode.DeepEquals(comparisons,await Comparisons()));
        await PostCollectionPostgres.Sql(db,"drop trigger expiry_test_failure on users_report_v2_snapshots",ct);
        int removed=4;
        for (int i=0; page["continuation"]!.GetValue<bool>(); i++) {
            Assert.True(i<18,page.ToJsonString());
            page=await Page(now);
            removed+=(int)(page["deleted"]!["ad_snapshot_manifests"]?.GetValue<long>()??0);
        }
        await PostCollectionPostgres.Sql(db,"analyze ad_snapshot_manifests; analyze ad_snapshot_cursor729",ct);
        foreach (var query in new[] {
            "select m.manifest_id from public.ad_snapshot_manifests m where m.slot_start_utc<now()-interval '365 days' and (m.slot_start_utc,m.manifest_id)>(select slot,id from public.ad_snapshot_cursor729) order by m.slot_start_utc,m.manifest_id limit 4",
            "select * from public.ad_snapshot_change_history where manifest_id=(select manifest_id from public.ad_snapshot_manifests order by slot_start_utc limit 1) and family='users_v2'"
        }) {
            await using var plan = new NpgsqlCommand("explain (analyze,buffers) "+query, db);
            await using var rows = await plan.ExecuteReaderAsync(ct);
            while (await rows.ReadAsync(ct)) TestContext.Current.TestOutputHelper!.WriteLine(rows.GetString(0));
        }
        const string HeartbeatTime = "select (extract(epoch from heartbeat_at)*1000)::bigint from runtime_worker_heartbeats where worker_name='storage_lifecycle'";
        await runtime.HeartbeatAsync("running","processing",30,new() { ["active_phase"]="ad_snapshot_retention" },ct);
        var pulseAt = await Count(HeartbeatTime);
        int pages=0;
        do {
            page=await Page(now);
            Assert.True(page["failures"]!.GetValue<int>()==0,page.ToJsonString());
            Assert.True(++pages<=17,page.ToJsonString());
            removed+=(int)(page["deleted"]!["ad_snapshot_manifests"]?.GetValue<long>()??0);
            if (pages==1) {
                TestContext.Current.TestOutputHelper!.WriteLine(page.ToJsonString());
                await runtime.HeartbeatAsync("running","processing",30,new() {
                    ["active_phase"]="ad_snapshot_retention",["ad_snapshot_retention"]=page.DeepClone() },ct);
                TestContext.Current.TestOutputHelper!.WriteLine($"Page heartbeat gap {await Count(HeartbeatTime)-pulseAt} ms");
                Assert.Equal(page["scanned"]!.GetValue<int>(),await Count("""
                    select (details_json#>>'{ad_snapshot_retention,scanned}')::bigint from runtime_worker_heartbeats
                    where worker_name='storage_lifecycle'
                    """));
            }
        } while (page["continuation"]!.GetValue<bool>());
        Assert.True(removed==63,page.ToJsonString());
        Assert.True(JsonNode.DeepEquals(comparisons,await Comparisons()));
        Assert.Empty((await Page(now))["deleted"]!.AsObject());
        Assert.Equal(2,await Count("select count(*) from ad_snapshot_manifests"));
        Assert.Equal(2,await Count("select count(*) from users_report_v2_snapshots"));
        Assert.Equal(2,await Count("select count(*) from computers_v6_source_snapshots"));
        Assert.Equal(2,await Count("select count(*) from sli_agent_snapshot_chunks"));
        Assert.Equal(65,await Count("select count(*) from sli_agent_snapshot_cycles where module_id='sli.gpo-snapshot'"));
        Assert.Equal(125,await Count("select count(*) from sli_agent_receipts"));
        await history.RunAsync(true,now,100,ct);
        Assert.True(JsonNode.DeepEquals(before,await Inventory()));
        Assert.Equal(6,await Count("select count(*) from ad_snapshot_history_confirmations where family<>'gpo_v2'"));

        // Collection restarts. Keep a real observation just inside the 365-day window
        // and the last slot before it, while the older stopped pair becomes eligible.
        var edge = now.Date.AddDays(-365).AddHours(now.Hour+1);
        // An unrelated old domain cannot keep these slots behind its own hold.
        await PostCollectionPostgres.Sql(db,"""
            with d as (
                insert into domains(id,forest_id,fqdn,domain_sid)
                select 21,forest_id,'another.example.test',null from domains where id=1
                returning id,domain_sid,fqdn
            )
            insert into ad_snapshot_manifests(manifest_id,domain_id,domain_sid,domain_dns,slot_start_utc,assembled_at_utc,contract_version,coverage_state,manifest_sha256)
            select gen_random_uuid(),id,'S-1-5-21-100000001-200000002-300000003-21',fqdn,'2024-01-01 00:00+00','2024-01-01 00:00+00',
                   'sli.ad-snapshot-manifest/1.0','partial',sha256('old'::bytea) from d
            """,ct);
        for (int i=0;i<3;i++) await SeedAd729(db,66+i,new DateTime(2024,5+i,1,6,0,0,DateTimeKind.Utc),"UTC",ct);
        var edgeId = await SeedAd729(db,69,edge,"UTC",ct);
        await SeedAd729(db,70,now.Date.AddDays(-30).AddHours(6),"UTC",ct);
        await SeedAd729(db,71,now.Date.AddDays(-1).AddHours(6),"UTC",ct);
        await history.RunAsync(true,now,100,ct);
        async Task<JsonArray> AsOf() {
            var current = Assert.Single(await AdV2Store.Snapshots(db,"users_v2",[1],ct));
            var selected = await AdV2Store.PreviousSnapshot(db,current,"users_v2",ct,edge.AddMinutes(10));
            Assert.Equal(edgeId.ToString(),selected!["manifest_id"]!.ToString());
            return await Readers(store,new AdV2Request("ad.users.v2","view",null,[1],
                new() { ["as_of"]=edge.ToString("yyyy-MM-dd") },"privileged",null,false,50,null,"UTC"),ct);
        }
        var oldView = await AsOf();
        page = await Page(now);
        Assert.True(page["deleted"]!["ad_snapshot_manifests"]?.ToString()=="3",page.ToJsonString());
        Assert.Equal("1",page["holds"]!["domain"]!.ToString());
        page = await Page(now);
        Assert.True(page["deleted"]!["ad_snapshot_manifests"]?.ToString()=="1",page.ToJsonString());
        Assert.Equal("1",page["holds"]!["boundary"]!.ToString());
        await history.RunAsync(true,now,100,ct);
        Assert.Equal(1,await Count("""
            select count(*) where to_regclass('public.ad_snapshot_change_history_m202405') is null
              and to_regclass('public.ad_snapshot_change_history_m202406') is not null
            """));
        Assert.True(JsonNode.DeepEquals(oldView,await AsOf()));
    }
}
