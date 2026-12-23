using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Ad;
using Sli.Server.Agents.SnapshotPublication;
using Sli.Server.Storage.Lifecycle;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed partial class PostCollectionDatabaseTests
{
    private static async Task<Guid[]> SeedHistoryAsync(NpgsqlConnection db, int count, CancellationToken ct, bool brokenMembership = false)
    {
        var vector = Fixture("ad-publication-source-vector.json");
        var computers = vector["families"]!["computers_v6"]!.AsObject();
        var ids = new Guid[count];
        for (int i = 0; i < count; i++)
        {
            var at = new DateTime(2026, 9, 1, 0, 0, 0, DateTimeKind.Utc).AddDays(i);
            var stamp = at.ToString("yyyy-MM-ddTHH:mm:ssZ");
            var users = AdJson.Obj(new {
                metadata = new { observed_at = stamp, collection_status = "complete" },
                users = new[] { new { id = "one", objectGuid = "10000000-0000-4000-8000-000000000001",
                    displayName = "One", enabled = i != 2, department = i < 2 ? "OldDept" : "NewDept",
                    userPrincipalName = i < 2 ? "one@example.test" : "two@example.test",
                    mail = i < 2 ? "oldcontact@example.test" : "newcontact@example.test",
                    ou = i < 2 ? "OldOffice" : "NewOffice",
                    memberships = new { direct = new[] { i < 2 ? "OldGroup" : "NewGroup" } } } }
            });
            if (brokenMembership && i == 1)
                users["users"]![0]!["memberships"] = "broken";
            // The affected user leaves, so the next pair does not compare the same malformed field again.
            if (brokenMembership && i >= 2)
                users["users"]![0]!["objectGuid"] = "10000000-0000-4000-8000-000000000002";
            var metadata = computers["metadata"]!;
            metadata["snapshot_id"] = Guid.NewGuid().ToString();
            metadata["started_at"] = stamp;
            metadata["completed_at"] = stamp;
            computers["objects"]![0]!["ou"] = i < 2 ? "OldUnit" : "NewUnit";
            computers["objects"]![0]!["enabled"] = i != 2;
            await using var tx = await db.BeginTransactionAsync(ct);
            string uid = await AdSourceSnapshots.UsersAsync(db, tx, 7, users, ct);
            string cid = await AdSourceSnapshots.ComputersAsync(db, tx, 7, computers, vector["config"]!.AsObject(), ct);
            await using var seed = new NpgsqlCommand("""
                insert into ad_snapshot_manifests(manifest_id,domain_id,domain_sid,domain_dns,slot_start_utc,
                    assembled_at_utc,contract_version,coverage_state,manifest_sha256)
                select @id,id,domain_sid,fqdn,@at,@at,'sli.ad-snapshot-manifest/1.0','complete',sha256(uuid_send(@id))
                from domains where id=7;
                insert into ad_snapshot_manifest_sources(manifest_id,family,contract_id,source_id,observed_at_utc,source_state,payload_sha256)
                select @id,'users_v2',contract_id,@uid,@at,'complete',payload_sha256 from users_report_v2_snapshots where snapshot_id::text=@uid
                union all select @id,'computers_v6','computers',@cid,@at,'complete',payload_sha256 from computers_v6_source_snapshots where snapshot_uuid::text=@cid
                """, db, tx);
            seed.Parameters.AddWithValue("id", ids[i] = Guid.NewGuid());
            seed.Parameters.AddWithValue("at", at);
            seed.Parameters.AddWithValue("uid", uid);
            seed.Parameters.AddWithValue("cid", cid);
            await seed.ExecuteNonQueryAsync(ct);
            await tx.CommitAsync(ct);
        }
        return ids;
    }

    private static async Task ConfirmedAsync(NpgsqlConnection db, Guid[] expected, CancellationToken ct)
    {
        foreach (string family in new[] { "users_v2", "computers_v6" })
        {
            await using var check = new NpgsqlCommand("""
                select array_agg(manifest_id order by observed_at) from ad_snapshot_history_confirmations where family=@family
                """, db);
            check.Parameters.AddWithValue("family", family);
            Assert.Equal(expected, Assert.IsType<Guid[]>(await check.ExecuteScalarAsync(ct)));
        }
    }

    [Fact]
    public async Task HistorySurvivesRawExpiryWithIdenticalChangesAndFieldAccess()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var pg = new PostCollectionPostgres(); await pg.StartAsync(ct);
        await using var db = await pg.OpenAsync(ct);
        var ids = await SeedHistoryAsync(db, 3, ct);
        var config = new ConfigurationBuilder().Build();
        async Task<JsonObject> Read(string key, bool basic = false, int limit = 50)
        {
            var args = AdJson.Obj(new { period = new { from_utc = "2026-09-02T00:00:00Z", to_utc = "2026-09-04T00:00:00Z" } });
            var request = new AdV2Request(key, "view", null, [7], args, "changes", null, false, limit, null, "UTC");
            var source = AdJson.Obj(new { domain_id = 7, fqdn = "example.test", observed_at_utc = "2026-09-03T00:00:00Z", source_state = "complete" });
            return await AdSnapshotChanges.ReadAsync(db, request, [source], fields => !basic || fields.All(f => f == "identity_basic"), ct, config);
        }
        async Task<JsonArray> Responses() => new(await Read("ad.users.v2"), await Read("ad.computers.v6"),
            await Read("ad.users.v2", true), await Read("ad.users.v2", limit: 1), await Read("ad.computers.v6", limit: 1));
        var raw = await Responses();
        await new SnapshotCycleConsumer().RunOnceAsync(pg.ConnectionString, ct);
        await ConfirmedAsync(db, ids, ct);
        await using var first = new NpgsqlCommand("select count(*) from ad_snapshot_history_confirmations where manifest_id=@id and previous_manifest_id is null", db);
        first.Parameters.AddWithValue("id", ids[0]);
        Assert.Equal(2L, await first.ExecuteScalarAsync(ct));
        var stored = await Responses();
        Assert.Equal<JsonArray>(raw, stored, JsonNode.DeepEquals);
        var full = stored[0]!["items"]!.AsArray();
        foreach (var field in new[] { "department", "mail", "ou", "enabled", "OldGroup", "NewGroup" })
            Assert.Contains(full, row => row!["field"]?.ToString() == field);
        var basic = stored[2]!;
        Assert.Equal("userPrincipalName", Assert.Single(basic["items"]!.AsArray())!["field"]?.ToString());
        foreach (var hidden in new[] { "Dept", "contact@example.test", "Office", "enabled", "Group" })
            Assert.DoesNotContain(hidden, basic.ToJsonString());
        await PostCollectionPostgres.Sql(db, """
            delete from users_report_v2_snapshots where source_observed_at_utc<'2026-09-03';
            delete from computers_v6_source_snapshots where source_completed_at_utc<'2026-09-03';
            """, ct);
        var retained = await Responses();
        Assert.Equal<JsonArray>(raw, retained, JsonNode.DeepEquals);
        foreach (var (index, suffix) in new[] { (0, "Dept"), (1, "Unit") })
            Assert.Contains(retained[index]!["items"]!.AsArray(), row =>
                row!["before"]?.ToString() == "Old" + suffix && row["after"]?.ToString() == "New" + suffix);
    }

    private static async Task<Guid> PendingAsync(NpgsqlConnection db, string module, CancellationToken ct)
    {
        var vector = Fixture(module == SnapshotPolicy.Ad ? "ad-publication-source-vector.json" : "gpo-publication-source-vector.json");
        if (module == SnapshotPolicy.Gpo)
        {
            await using var domain = new NpgsqlCommand("update domains set domain_sid=@sid,fqdn=@dns where id=7", db);
            domain.Parameters.AddWithValue("sid", vector["config"]!["domain_sid"]!.ToString());
            domain.Parameters.AddWithValue("dns", vector["config"]!["domain_dns"]!.ToString());
            await domain.ExecuteNonQueryAsync(ct);
        }
        var id = Guid.NewGuid();
        await SeedAsync(db, Guid.NewGuid(), id, module, vector["config"]!.AsObject(),
            vector["families"]!.AsObject().ToDictionary(p => p.Key, p => p.Value!.AsObject()),
            vector["cycle"]?["slot_start_utc"]?.ToString() ?? "2026-10-08T11:00:00+00:00", ct);
        return id;
    }

    [Fact]
    public async Task HistoryPublishedInSamePassAsNewAdCycle()
    {
        using var environment = new PluginEnvironment();
        var ct = TestContext.Current.CancellationToken;
        await using var pg = new PostCollectionPostgres(); await pg.StartAsync(ct);
        await using var db = await pg.OpenAsync(ct);
        var ad = await PendingAsync(db, SnapshotPolicy.Ad, ct);

        var result = await new SnapshotCycleConsumer().RunOnceAsync(pg.ConnectionString, ct);
        Assert.Empty(result.PendingReasons);
        await using var check = new NpgsqlCommand("select manifest_id from sli_agent_snapshot_cycles where cycle_id=@ad and publication_state='published'", db);
        check.Parameters.AddWithValue("ad", ad);
        await ConfirmedAsync(db, [Assert.IsType<Guid>(await check.ExecuteScalarAsync(ct))], ct);
    }

    [Fact]
    public async Task HistoryBackfillLeavesGpoCycleHistoryIntact()
    {
        using var environment = new PluginEnvironment();
        var ct = TestContext.Current.CancellationToken;
        await using var pg = new PostCollectionPostgres(); await pg.StartAsync(ct);
        await using var db = await pg.OpenAsync(ct);
        var ids = await SeedHistoryAsync(db, 1, ct);
        var gpo = await PendingAsync(db, SnapshotPolicy.Gpo, ct);
        var result = await new SnapshotCycleConsumer().RunOnceAsync(pg.ConnectionString, ct);
        Assert.Empty(result.PendingReasons);
        await using var check = new NpgsqlCommand("select manifest_id from ad_snapshot_history_confirmations where family='gpo_v2'", db);
        Assert.Equal(gpo, await check.ExecuteScalarAsync(ct));
        await ConfirmedAsync(db, ids, ct);
    }

    [Fact]
    public async Task HistoryDrainsFourThenTwoWithoutWritingGpoOrRepeatingRows()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var pg = new PostCollectionPostgres(); await pg.StartAsync(ct);
        await using var db = await pg.OpenAsync(ct);
        var ids = await SeedHistoryAsync(db, 6, ct);
        await PostCollectionPostgres.Sql(db, """
            insert into ad_snapshot_manifest_sources(manifest_id,family,contract_id,source_id,observed_at_utc,source_state,payload_sha256)
            select manifest_id,'gpo_v2','gpo',gen_random_uuid()::text,slot_start_utc,'complete',manifest_sha256
            from ad_snapshot_manifests order by slot_start_utc limit 1
            """, ct);
        var consumer = new SnapshotCycleConsumer();
        await consumer.RunOnceAsync(pg.ConnectionString, ct);
        await ConfirmedAsync(db, ids[..4], ct);
        await consumer.RunOnceAsync(pg.ConnectionString, ct);
        await ConfirmedAsync(db, ids, ct);
        await using var rows = new NpgsqlCommand("select count(*) from ad_snapshot_change_history", db);
        var count = await rows.ExecuteScalarAsync(ct);
        await consumer.RunOnceAsync(pg.ConnectionString, ct);
        await ConfirmedAsync(db, ids, ct);
        Assert.Equal(count, await rows.ExecuteScalarAsync(ct));
        rows.CommandText = "select count(*) from ad_snapshot_history_confirmations where family='gpo_v2'";
        Assert.Equal(0L, await rows.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task HistoryRollsBackBadPairsOnceAndKeepsPublishing()
    {
        using var environment = new PluginEnvironment();
        var ct = TestContext.Current.CancellationToken;
        await using var pg = new PostCollectionPostgres(); await pg.StartAsync(ct);
        await using var db = await pg.OpenAsync(ct);
        var ids = await SeedHistoryAsync(db, 5, ct);
        await PostCollectionPostgres.Sql(db, """
            update computers_v6_source_snapshots set payload_json='{}' where source_completed_at_utc='2026-09-02'
            """, ct);
        var cycle = await PendingAsync(db, SnapshotPolicy.Ad, ct);
        var consumer = new SnapshotCycleConsumer();
        var previous = Console.Error;
        using var log = new StringWriter();
        try
        {
            Console.SetError(log);
            var result = await consumer.RunOnceAsync(pg.ConnectionString, ct);
            Assert.Empty(result.PendingReasons);
            Assert.Empty(consumer.AdPublicationFailures());
            await ConfirmedAsync(db, [ids[0], ids[3]], ct);
            await consumer.RunOnceAsync(pg.ConnectionString, ct);
        }
        finally { Console.SetError(previous); }
        var lines = log.ToString().Split('\n').Where(line => line.Contains("\"module\":\"ad\"") && line.Contains("\"stage\":\"history\"")).ToArray();
        Assert.Equal(2, lines.Length);
        Assert.All(lines, line => Assert.Contains("LifecycleBlocked", line));
        await using var published = new NpgsqlCommand("select manifest_id from sli_agent_snapshot_cycles where cycle_id=@cycle and publication_state='published'", db);
        published.Parameters.AddWithValue("cycle", cycle);
        await ConfirmedAsync(db, [ids[0], ids[3], ids[4], Assert.IsType<Guid>(await published.ExecuteScalarAsync(ct))], ct);
    }

    [Fact]
    public async Task HistorySkipsInvalidSourceIdAndDependentPairOnlyOnce()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var pg = new PostCollectionPostgres(); await pg.StartAsync(ct);
        await using var db = await pg.OpenAsync(ct);
        var ids = await SeedHistoryAsync(db, 4, ct);
        await PostCollectionPostgres.Sql(db, """
            update ad_snapshot_manifest_sources set source_id='broken'
            where family='users_v2' and observed_at_utc='2026-09-02'
            """, ct);
        var consumer = new SnapshotCycleConsumer();
        await consumer.RunOnceAsync(pg.ConnectionString, ct);
        await ConfirmedAsync(db, [ids[0], ids[3]], ct);
        // Repair the source so a retry would now produce confirmations.
        await PostCollectionPostgres.Sql(db, """
            update ad_snapshot_manifest_sources s set source_id=u.snapshot_id::text
            from users_report_v2_snapshots u where s.source_id='broken' and s.payload_sha256=u.payload_sha256
            """, ct);
        await consumer.RunOnceAsync(pg.ConnectionString, ct);
        await ConfirmedAsync(db, [ids[0], ids[3]], ct);
        await new SnapshotCycleConsumer().RunOnceAsync(pg.ConnectionString, ct);
        await ConfirmedAsync(db, ids, ct);
    }

    [Fact]
    public async Task HistoryRetriesMalformedMembershipOnlyAfterRestart()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var pg = new PostCollectionPostgres(); await pg.StartAsync(ct);
        await using var db = await pg.OpenAsync(ct);
        var ids = await SeedHistoryAsync(db, 5, ct, brokenMembership: true);
        var consumer = new SnapshotCycleConsumer();
        var previous = Console.Error;
        using var log = new StringWriter();
        try
        {
            Console.SetError(log);
            await consumer.RunOnceAsync(pg.ConnectionString, ct);
            await ConfirmedAsync(db, [ids[0], ids[2], ids[3]], ct);
            await consumer.RunOnceAsync(pg.ConnectionString, ct);
            await ConfirmedAsync(db, [ids[0], ids[2], ids[3], ids[4]], ct);
        }
        finally { Console.SetError(previous); }
        var line = Assert.Single(log.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries));
        var entry = JsonNode.Parse(line)!;
        Assert.Equal(ids[1].ToString(), entry["manifest_id"]?.ToString());
        Assert.Equal("users_v2", entry["family"]?.ToString());
        Assert.Equal(nameof(InvalidOperationException), entry["exception_type"]?.ToString());
        Assert.DoesNotContain("broken", line);
        Assert.DoesNotContain("One", line);

        await using var rows = new NpgsqlCommand("""
            select jsonb_agg(to_jsonb(h) order by record_kind,record_id)::text
            from ad_snapshot_change_history h where manifest_id<>@id
            """, db);
        rows.Parameters.AddWithValue("id", ids[1]);
        var good = Assert.IsType<string>(await rows.ExecuteScalarAsync(ct));
        await using var check = new NpgsqlCommand("select count(*) from ad_snapshot_change_history where manifest_id=@id", db);
        check.Parameters.AddWithValue("id", ids[1]);
        Assert.Equal(0L, await check.ExecuteScalarAsync(ct));

        await using var repair = new NpgsqlCommand("""
            select payload_json::text from users_report_v2_snapshots where source_observed_at_utc='2026-09-02'
            """, db);
        var payload = JsonNode.Parse(Assert.IsType<string>(await repair.ExecuteScalarAsync(ct)))!.AsObject();
        payload["users"]![0]!["memberships"] = AdJson.Obj(new { direct = new[] { "ChangedGroup" } });
        repair.CommandText = """
            update users_report_v2_snapshots set payload_json=@payload::jsonb,payload_sha256=@hash
            where source_observed_at_utc='2026-09-02';
            update ad_snapshot_manifest_sources set payload_sha256=@hash where manifest_id=@id and family='users_v2'
            """;
        repair.Parameters.AddWithValue("payload", payload.ToJsonString());
        repair.Parameters.AddWithValue("hash", GpoIdentityWriter.Hash(payload, false));
        repair.Parameters.AddWithValue("id", ids[1]);
        await repair.ExecuteNonQueryAsync(ct);
        await new SnapshotCycleConsumer().RunOnceAsync(pg.ConnectionString, ct);
        await ConfirmedAsync(db, ids, ct);
        check.CommandText += " and family='users_v2' and record_kind='changes'";
        Assert.True((long)(await check.ExecuteScalarAsync(ct))! > 0);
        Assert.Equal(good, await rows.ExecuteScalarAsync(ct));
    }

    [Theory]
    [InlineData("users_v2")]
    [InlineData("computers_v6")]
    public async Task CrossDomainCurrentAndPreviousSourcesRemainPending(string family)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var pg = new PostCollectionPostgres(); await pg.StartAsync(ct);
        await using var db = await pg.OpenAsync(ct);
        var ids = await SeedHistoryAsync(db, 2, ct);
        await PostCollectionPostgres.Sql(db, """
            insert into domains(id,domain_sid,fqdn) values(8,'S-1-5-21-100000001-200000002-300000003-8','other.example.test');
            """, ct);
        await PostCollectionPostgres.Sql(db, family == "users_v2"
            ? "update users_report_v2_snapshots set domain_id=8 where source_observed_at_utc='2026-09-01'"
            : "update computers_v6_source_snapshots set domain_id=8 where source_completed_at_utc='2026-09-01'", ct);
        var previous = Console.Error;
        using var log = new StringWriter();
        try
        {
            Console.SetError(log);
            await new SnapshotCycleConsumer().RunOnceAsync(pg.ConnectionString, ct);
        }
        finally { Console.SetError(previous); }
        var lines = log.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(ids, lines.Select(line => JsonNode.Parse(line)!["manifest_id"]!.GetValue<Guid>()));
        await using var check = new NpgsqlCommand("""
            select (select count(*) from ad_snapshot_history_confirmations) + (select count(*) from ad_snapshot_change_history)
            """, db);
        Assert.Equal(0L, await check.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task ManifestHistoryRejectsForeignGpoOnEitherSideOfPair()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var pg = new PostCollectionPostgres(); await pg.StartAsync(ct);
        await using var db = await pg.OpenAsync(ct);
        var ids = await SeedHistoryAsync(db, 2, ct);
        var payload = JsonNode.Parse("""
            {"schema_version":"sli.ad-gpo.snapshot/1.0","gpos":[],"scopes":[],"links":[],"settings":[],"permissions":[],"wmi_filters":[]}
            """)!.AsObject();
        await using var seed = new NpgsqlCommand("""
            insert into domains(id,domain_sid,fqdn) values(8,'S-1-5-21-100000001-200000002-300000003-8','other.example.test');
            insert into gpo_report_v2_source_snapshots(domain_id,source_run_id,schema_version,collector_version,collection_status,
                source_started_at_utc,source_completed_at_utc,source_observed_at_utc,gpo_count,scope_count,link_count,
                setting_count,permission_count,wmi_filter_count,payload_json,payload_sha256)
            select case when manifest_id=@first then 8 else 7 end,manifest_id,'sli.ad-gpo.snapshot/1.0','synthetic','complete',
                slot_start_utc,slot_start_utc,slot_start_utc,0,0,0,0,0,0,@payload::jsonb,@hash from ad_snapshot_manifests;
            insert into ad_snapshot_manifest_sources(manifest_id,family,contract_id,source_id,observed_at_utc,source_state,payload_sha256)
            select manifest_id,'gpo_v2','sli.ad-gpo.snapshot/1.0',manifest_id::text,slot_start_utc,'complete',@hash
            from ad_snapshot_manifests
            """, db);
        seed.Parameters.AddWithValue("first", ids[0]);
        seed.Parameters.AddWithValue("payload", LifecycleJson.Canonical(payload));
        seed.Parameters.AddWithValue("hash", Convert.FromHexString(LifecycleJson.Hash(payload)));
        await seed.ExecuteNonQueryAsync(ct);
        foreach (var id in ids)
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            var error = await Assert.ThrowsAsync<LifecycleBlocked>(() =>
                new SnapshotHistory().PublishManifest(db, tx, id, ct, ["gpo_v2"]));
            Assert.Equal("snapshot_history_source_hash_mismatch", error.Message);
            await tx.RollbackAsync(ct);
        }
    }

    [Fact]
    public async Task HistoryLogsEveryInvalidManifestWithoutPartialWrites()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var pg = new PostCollectionPostgres(); await pg.StartAsync(ct);
        await using var db = await pg.OpenAsync(ct);
        var ids = await SeedHistoryAsync(db, 5, ct);
        await PostCollectionPostgres.Sql(db, "update ad_snapshot_manifest_sources set source_id='broken' where family='computers_v6'", ct);
        var consumer = new SnapshotCycleConsumer();
        var previous = Console.Error;
        using var log = new StringWriter();
        try
        {
            Console.SetError(log);
            await consumer.RunOnceAsync(pg.ConnectionString, ct);
            await consumer.RunOnceAsync(pg.ConnectionString, ct);
        }
        finally { Console.SetError(previous); }
        var lines = log.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(line => JsonNode.Parse(line)!).ToArray();
        Assert.Equal(ids, lines.Select(row => row["manifest_id"]!.GetValue<Guid>()));
        Assert.All(lines, row => Assert.Equal("22P02", row["sql_state"]?.ToString()));
        await using var check = new NpgsqlCommand("""
            select (select count(*) from ad_snapshot_history_confirmations) + (select count(*) from ad_snapshot_change_history)
            """, db);
        Assert.Equal(0L, await check.ExecuteScalarAsync(ct));
    }

    [Theory]
    [InlineData("40001")]
    [InlineData("40P01")]
    [InlineData("55P03")]
    [InlineData("53000")]
    [InlineData("57014")]
    [InlineData("42501")]
    public async Task HistoryRetriesDatabaseFailureNextPass(string sqlState)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var pg = new PostCollectionPostgres(); await pg.StartAsync(ct);
        await using var db = await pg.OpenAsync(ct);
        var ids = await SeedHistoryAsync(db, 3, ct);
        await PostCollectionPostgres.Sql(db, $"""
            create function fail_once() returns trigger language plpgsql as $$
            begin
              raise exception 'retry' using errcode='{sqlState}';
            end $$;
            create trigger fail_history before insert on ad_snapshot_history_confirmations
            for each row when (new.observed_at='2026-09-02' and new.family='computers_v6') execute function fail_once()
            """, ct);
        var consumer = new SnapshotCycleConsumer();
        await consumer.RunOnceAsync(pg.ConnectionString, ct);
        await ConfirmedAsync(db, ids[..1], ct);
        await PostCollectionPostgres.Sql(db, "drop trigger fail_history on ad_snapshot_history_confirmations", ct);
        await consumer.RunOnceAsync(pg.ConnectionString, ct);
        await ConfirmedAsync(db, ids, ct);
    }
}
