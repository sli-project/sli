using System.Diagnostics;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Infrastructure;
using Sli.Server.InstallationSetup;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.InstallationSetup;

public sealed class SetupSourcesPostgresTests(ITestOutputHelper output)
{
    sealed class Connections(string dsn) : IPostgresConnectionFactory
    {
        public async Task<NpgsqlConnection> OpenAsync(CancellationToken ct)
        {
            var db = new NpgsqlConnection(dsn); await db.OpenAsync(ct); return db;
        }
    }

    [Theory]
    [InlineData("failed")]
    [InlineData("not_collected")]
    [InlineData("absent")]
    public async Task Latest_published_gpo_cycle_reports_each_failed_source_once_and_clears_it_after_recovery(string aclStatus)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            insert into sli_agents(id,host_id,key_fingerprint,registration_host_name,assigned_modules,
                policy_revision,applied_policy_revision,applied_collection_state,last_seen)
            values('00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000011',repeat('a',64),
                'dc01.example.test','[{"module_id":"sli.gpo-snapshot","enabled":true,"config":{"policy_revision":2}}]',
                2,2,'active',now());
            insert into sli_agent_snapshot_bindings(agent_id,module_id,config,enabled)
            values('00000000-0000-4000-8000-000000000001','sli.gpo-snapshot',
                '{"domain_sid":"S-1-5-21-100000001-200000002-300000003"}',true);
            """, ct);
        var database = new InstallationDatabase(new Connections(fixture.Dsn("adlog_user")));
        var observed = DateTimeOffset.UtcNow.AddMinutes(-10);

        async Task<JsonNode> PublishAndReadAsync(DateTimeOffset time, string aclStatus, string collectionStatus, bool linked = true)
        {
            await using var seed = new NpgsqlCommand("""
                insert into ad_context_runs(run_id,source_pack_id,source_pack_version,domain_id,mode,observed_at_utc,bundle_sha256,status)
                select @run,'synthetic-gpo','1',id,'full',@observed,decode(repeat('00',32),'hex'),'completed'
                from domains where fqdn='example.test';
                insert into gpo_report_v2_source_snapshots(domain_id,source_run_id,schema_version,collector_version,
                    collection_status,source_started_at_utc,source_completed_at_utc,source_observed_at_utc,
                    gpo_count,scope_count,link_count,setting_count,permission_count,wmi_filter_count,payload_json,payload_sha256)
                select domain_id,run_id,'sli.ad-gpo.snapshot/1.0','fixture',@collection,@observed,@observed,@observed,
                    2,0,0,0,0,0,jsonb_build_object('schema_version','sli.ad-gpo.snapshot/1.0','source_states','{}'::jsonb,
                    'gpos',jsonb_build_array(policy,policy),'scopes','[]'::jsonb,'links','[]'::jsonb,
                    'settings','[]'::jsonb,'permissions','[]'::jsonb,'wmi_filters','[]'::jsonb)
                    || case when @acl='absent' then '{}'::jsonb else '{"acl":[]}'::jsonb end,bundle_sha256
                from ad_context_runs
                cross join lateral (select jsonb_build_object('source_states',
                    case when @acl='absent' then '{}'::jsonb
                         else jsonb_build_object('acl',jsonb_build_object('status',@acl::text)) end) as policy) fixture
                where run_id=@run and @linked;
                insert into sli_agent_snapshot_cycles(cycle_id,agent_id,module_id,slot_start_utc,domain_sid,policy,
                    transport_state,created_at,completed_at,publication_state,published_at,gpo_source_run_id)
                values(@run,'00000000-0000-4000-8000-000000000001','sli.gpo-snapshot',@slot,
                    'S-1-5-21-100000001-200000002-300000003',
                    '{"domain_sid":"S-1-5-21-100000001-200000002-300000003","policy_revision":2}',
                    'complete',@observed,@observed,'published',@observed+interval '1 minute',@run);
                """, db);
            seed.Parameters.AddWithValue("run", Guid.NewGuid());
            seed.Parameters.AddWithValue("observed", time);
            seed.Parameters.AddWithValue("slot", time.ToString("o"));
            seed.Parameters.AddWithValue("acl", aclStatus);
            seed.Parameters.AddWithValue("collection", collectionStatus);
            seed.Parameters.AddWithValue("linked", linked);
            await seed.ExecuteNonQueryAsync(ct);
            var health = await SetupCollectionHealth.ReadAsync(database, ct);
            Assert.Null(health["diagnostics"]);
            var agent = Assert.Single(health["items"]!.AsArray())!;
            return Assert.Single(agent["modules"]![0]!["channels"]!.AsArray())!;
        }

        var failed = await PublishAndReadAsync(observed, aclStatus, "partial");
        Assert.Equal("acl", Assert.Single(failed["gpo_failed_sources"]!.AsArray())!.ToString());
        Assert.Equal(observed.ToUnixTimeMilliseconds(), DateTimeOffset.Parse(failed["gpo_observed_at"]!.ToString()).ToUnixTimeMilliseconds());
        var unconfirmed = await PublishAndReadAsync(observed.AddMinutes(2), "observed", "complete", linked: false);
        Assert.NotNull(unconfirmed["last_import_at"]);
        Assert.Null(unconfirmed["gpo_observed_at"]);
        var incomplete = await PublishAndReadAsync(observed.AddMinutes(3), "observed", "partial");
        Assert.Null(incomplete["gpo_observed_at"]);
        var recovered = await PublishAndReadAsync(observed.AddMinutes(5), "observed", "complete");
        Assert.Null(recovered["gpo_failed_sources"]);
        var recoveredAt = recovered["gpo_observed_at"];
        Assert.NotNull(recoveredAt);
        Assert.Equal(observed.AddMinutes(5).ToUnixTimeMilliseconds(), DateTimeOffset.Parse(recoveredAt.ToString()).ToUnixTimeMilliseconds());
    }

    [Fact]
    public async Task Sources_load_latest_current_revision_without_scanning_retained_packet_payloads()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture(); await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await using (var seed = new NpgsqlCommand("""
            insert into sli_agents(id,host_id,key_fingerprint,registration_host_name,assigned_modules,
                policy_revision,applied_policy_revision,applied_collection_state,last_seen,collection_policy)
            values('00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000011',repeat('a',64),
                'dc01.example.test','[{"module_id":"sli.windows.ad-dc","enabled":true,"config":{"policy_revision":2}}]',
                2,2,'active',now(),'{"state":"active","interval_seconds":60}');
            insert into sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt,received_at)
            select '00000000-0000-4000-8000-000000000001','sli.windows.ad-dc',n,md5('setup-source:'||n)::uuid,
                repeat('a',64),jsonb_build_object('policy_revision',case when n=15000 then '2' else '1' end),
                '{"status":"committed"}',now()-interval '1 hour'+n*interval '0.1 second'
            from generate_series(1,30001) n;
            """, db)) await seed.ExecuteNonQueryAsync(ct);
        // Batch writes keep stream-health trigger updates bounded in the disposable database.
        for (int first = 1; first <= 30001; first += 1000)
        {
            await using var inbox = new NpgsqlCommand("""
                insert into sli_agent_packet_inbox(packet_id,envelope,packet,event_rows,received_at,imported_at)
                select packet_id,envelope,'{"contract":"sli.collection-packet.v1","header":{"channel":"Security"}}',
                    '[]',received_at,received_at+interval '1 second'
                from sli_agent_receipts where sequence between @first and @last;
                """, db);
            inbox.Parameters.AddWithValue("first", first); inbox.Parameters.AddWithValue("last", first + 999);
            await inbox.ExecuteNonQueryAsync(ct);
        }
        await PostCollectionPostgres.Sql(db, "analyze sli_agent_receipts; analyze sli_agent_packet_inbox; analyze sli_agent_stream_receipts", ct);
        var watch = Stopwatch.StartNew();
        var health = await SetupCollectionHealth.ReadAsync(new InstallationDatabase(new Connections(fixture.Dsn("adlog_user"))), ct);
        output.WriteLine("Sources: {0:F1} ms", watch.Elapsed.TotalMilliseconds);
        Assert.Null(health["diagnostics"]); Assert.NotEqual("unavailable", (string?)health["state"]);
        var source = Assert.Single(health["items"]!.AsArray())!;
        Assert.Equal("dc01.example.test", (string?)source["name"]);
        var channels = source["modules"]![0]!["channels"]!.AsArray();
        var security = Assert.Single(channels, c => (string?)c?["channel"] == "Security")!;
        await using var currentReceipt = new NpgsqlCommand("select received_at from sli_agent_receipts where sequence=15000", db);
        var currentTime = new DateTimeOffset((DateTime)(await currentReceipt.ExecuteScalarAsync(ct))!);
        Assert.Equal(currentTime, DateTimeOffset.Parse((string)security["last_packet_at"]!));
        Assert.Equal(currentTime.AddSeconds(1), DateTimeOffset.Parse((string)security["last_import_at"]!));
        Assert.All(channels.Where(c => (string?)c?["channel"] != "Security"), c => Assert.Null(c!["last_packet_at"]));
        await using var reader = await fixture.Pg.OpenAsync(ct, "adlog_user");
        await PostCollectionPostgres.Sql(reader, "set jit=off", ct);
        await AssertBoundedRead(reader, "setup-agents.sql", null, ct);
        var requested = SetupCollectionHealth.Requested(new JsonArray(new JsonObject {
            ["id"] = "00000000-0000-4000-8000-000000000001",
            ["assigned_modules"] = JsonNode.Parse("""[{"module_id":"sli.windows.ad-dc","enabled":true,"config":{"policy_revision":2}}]"""),
        }));
        await AssertBoundedRead(reader, "setup-streams.sql", requested.ToJsonString(), ct);
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    private async Task AssertBoundedRead(NpgsqlConnection db, string resource, string? requested, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("explain (analyze, buffers, format json) " + InstallationService.Sql(resource), db);
        if (requested is not null) command.Parameters.AddWithValue("p0", requested);
        var plan = JsonNode.Parse((string)(await command.ExecuteScalarAsync(ct))!)![0]!["Plan"]!;
        int blocks = (int)plan["Shared Hit Blocks"]! + (int)plan["Shared Read Blocks"]!;
        double rows = HistoryRows(plan);
        output.WriteLine("{0}: {1:G} history rows, {2} shared blocks", resource, rows, blocks);
        Assert.True(blocks < 1000, $"{resource} visited {blocks} shared blocks in a 30,001-receipt inbox.");
        Assert.True(rows < 100, $"{resource} traversed retained packet history: {plan}");
    }

    private static double HistoryRows(JsonNode plan)
    {
        // PostgreSQL reports rows per loop, which can be fractional.
        double rows = (string?)plan["Relation Name"] is "sli_agent_receipts" or "sli_agent_stream_receipts" or "sli_agent_packet_inbox"
            ? ((double)plan["Actual Rows"]! + ((double?)plan["Rows Removed by Filter"] ?? 0)) * (double)plan["Actual Loops"]!
            : 0;
        return rows + (plan["Plans"]?.AsArray().Sum(child => HistoryRows(child!)) ?? 0);
    }
}

