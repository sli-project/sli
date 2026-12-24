using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Npgsql;
using Sli.Server.Infrastructure;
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
    [InlineData("complete", "partial")]
    [InlineData("partial", "complete")]
    [InlineData("partial", "partial")]
    [InlineData("complete", "complete")]
    public async Task Family_coverage_survives_loss_of_the_previous_manifest(string users, string computers)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await fixture.RollbackAfterAsync(720, ct);
        var file = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/729_ad_snapshot_family_coverage.sql");
        await fixture.Pg.ApplyFileAsync(file, null, ct);
        await using var db = new NpgsqlConnection(fixture.Pg.ConnectionString);
        await db.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, $"update domains set domain_sid='{Sid729}' where id=1", ct);
        var start = new DateTime(2024,10,1,11,0,0,DateTimeKind.Utc);
        var prior = await SeedAd729(db, 1, start, users, "complete", ct);
        var current = await SeedAd729(db, 2, start.AddDays(1), "complete", computers, ct);
        await using var worker = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(fixture.Dsn("sli_storage_lifecycle_login")) {
            Options="-c role=adlog_storage_lifecycle_worker" }.ConnectionString);
        var history = new SnapshotHistory(worker, _ => "7", () => throw new InvalidOperationException());
        var run = await history.RunAsync(true, DateTime.UtcNow, 10, ct);
        Assert.Equal(7, run["history_days"]!.GetValue<int>());
        Assert.Equal("proof_required", run["snapshot_expiry"]!.ToString());
        await Assert.ThrowsAsync<LifecycleBlocked>(() => LifecycleRuntime.HistoryDaysAsync(db, null, _ => "6", ct));

        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string,string?> {
            ["ConnectionStrings:Sli"]=fixture.Dsn("adlog_user"), ["Sli:Storage:ShortEventReads"]="true"
        }).Build();
        var store = new AdV2Store(new PostgresConnectionFactory(config), config);
        async Task<string> Read(bool legacy = false)
        {
            var result = new JsonArray();
            foreach (var (key, state) in new[] { ("ad.users.v2", users), ("ad.computers.v6", computers) }) {
                var period = new JsonObject { ["from_utc"]=AdJson.Iso(start.AddDays(1)), ["to_utc"]=AdJson.Iso(start.AddDays(2)) };
                var view = await Readers(store, new AdV2Request(key,"view",null,[1],new() { ["period"]=period },"changes",null,false,50,null,"UTC"),ct);
                Assert.NotEmpty(view[0]!["items"]!.AsArray());
                var expected = state == "partial" || legacy && (users == "partial" || computers == "partial") ? "partial" : "stale";
                Assert.Equal(expected, view[0]!["state"]!.ToString());
                Assert.Equal(expected, view[1]!["state"]!.ToString());
                if (key == "ad.users.v2") Assert.Contains("hidden", view[0]!.ToJsonString());
                result.Add(view);
            }
            return result.ToJsonString();
        }
        async Task VerifyCoverage()
        {
            var rows = await LifecyclePostgres.Rows(db, null, """
                select family,coverage_state,family_coverage_state,source_sha256,previous_sha256,batch_id
                from ad_snapshot_history_confirmations where manifest_id=@id
                """, ct, ("id",current));
            foreach (var (family, state) in new[] { ("users_v2", users), ("computers_v6", computers) }) {
                var row = rows.Single(r => r["family"]!.ToString() == family);
                Assert.Equal(state, row["family_coverage_state"]!.ToString());
                Assert.Equal(users == "complete" && computers == "complete" ? "complete" : "partial", row["coverage_state"]!.ToString());
                Assert.Equal(SnapshotHistory.BatchId(current,prior,1,family,row["source_sha256"]!.ToString(),row["previous_sha256"]!.ToString()),row["batch_id"]!.ToString());
            }
        }
        await VerifyCoverage();
        var before = await Read();
        var rollback = Path.ChangeExtension(file, ".rollback.sql");
        await fixture.Pg.ApplyFileAsync(rollback, null, ct);
        await fixture.Pg.ApplyFileAsync(file, null, ct);
        await VerifyCoverage();
        // Simulate removal only inside the isolated fixture, without changing the production guards.
        await using (var tx = await db.BeginTransactionAsync(ct)) {
            await LifecyclePostgres.Execute(db, tx, """
                alter table ad_snapshot_manifest_sources disable trigger trg_ad_snapshot_manifest_sources_immutable;
                alter table ad_snapshot_manifests disable trigger trg_ad_snapshot_manifests_immutable;
                delete from ad_snapshot_projection_receipts where manifest_id=@id;
                delete from ad_snapshot_manifest_sources where manifest_id=@id;
                delete from ad_snapshot_manifests where manifest_id=@id;
                alter table ad_snapshot_manifests enable trigger trg_ad_snapshot_manifests_immutable;
                alter table ad_snapshot_manifest_sources enable trigger trg_ad_snapshot_manifest_sources_immutable;
                """, ct, ("id", prior));
            await tx.CommitAsync(ct);
        }
        Assert.Equal(before, await Read());
        await fixture.Pg.ApplyFileAsync(rollback, null, ct);
        await fixture.Pg.ApplyFileAsync(file, null, ct);
        Assert.Empty(await LifecyclePostgres.Rows(db,null,
            "select 1 from ad_snapshot_history_confirmations where family_coverage_state is not null",ct));
        await Read(legacy: true);
    }

    static async Task<Guid> SeedAd729(NpgsqlConnection db, int n, DateTime slot, string userState, string computerState, CancellationToken ct)
    {
        var id = Guid.NewGuid(); var run = Guid.NewGuid(); var computer = Guid.NewGuid();
        var observed = slot.AddMinutes(5);
        var stamp = AdJson.Iso(observed);
        var users = new JsonObject {
            ["metadata"] = new JsonObject { ["domain"] = "example.test", ["collection_status"] = "complete", ["observed_at"] = stamp },
            ["users"] = new JsonArray(new JsonObject { ["objectGuid"] = "00000000-0000-4000-8000-000000000001",
                ["domainId"] = 1, ["sid"] = Sid729 + "-1001", ["sam"] = "synthetic",
                ["displayName"] = "Synthetic " + n / 2, ["mail"] = $"hidden{n}@example.test", ["description"] = "Example" }),
            ["groups"] = new JsonArray()
        };
        var computers = new JsonObject {
            ["schema_version"] = "2.0",
            ["metadata"] = new JsonObject { ["domain"] = "example.test", ["collection_status"] = "complete",
                ["snapshot_id"] = computer.ToString(), ["completed_at"] = stamp, ["object_count"] = 1 },
            ["objects"] = new JsonArray(new JsonObject { ["objectGuid"] = "00000000-0000-4000-8000-000000000903", ["enabled"] = n == 2 })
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
        string schedule = "UTC";
        var manifest = new JsonObject {
            ["manifest_id"] = id.ToString(), ["domain_id"] = 1L, ["domain_sid"] = Sid729, ["domain_dns"] = "example.test",
            ["slot_start_utc"] = AdJson.Iso(slot), ["assembled_at_utc"] = stamp, ["coverage_state"] = userState == "complete" && computerState == "complete" ? "complete" : "partial",
            ["contract_version"] = "sli.ad-snapshot-manifest/3.0",
            ["schedule_timezone"] = schedule, ["scheduled_local_at"] = TimeZoneInfo.ConvertTimeFromUtc(slot, TimeZoneInfo.FindSystemTimeZoneById(schedule)).ToString("yyyy-MM-dd'T'HH:mm:ss"),
            ["members"] = new JsonArray(
                AdSnapshotManifest.Member("ad_context_base","sli.windows.ad-context",run.ToString(),stamp,"complete",context),
                AdSnapshotManifest.Member("users_v2","sli.users-report.v2",n.ToString(),stamp,userState,Hash(users)),
                AdSnapshotManifest.Member("computers_v6","sli.ad-computers.snapshot/2.0",computer.ToString(),stamp,computerState,Hash(computers)))
        };
        manifest["manifest_sha256"] = Hash(manifest);
        await AdSnapshotManifest.PublishAsync(db, tx, manifest, ct);
        await tx.CommitAsync(ct);
        return id;
    }
}
