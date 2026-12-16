using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Configuration;
using Npgsql;
using Sli.Server.Ad;
using Sli.Server.Auth;
using Sli.Server.Tests.Agents;
using Xunit;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Tests.Ad;

public sealed class AdPreviousSnapshotCacheTests
{
    private static readonly IConfiguration Legacy = new ConfigurationBuilder()
        .AddInMemoryCollection(new Dictionary<string, string?> { ["Sli:Storage:ShortEventReads"] = "false" })
        .Build();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-10-17T03:00:00Z");

    private static JsonObject BuildUsersPayload(int count, int seedOffset = 0)
    {
        var users = new JsonArray();
        for (int i = 1; i <= count; i++)
        {
            int id = i + seedOffset;
            users.Add(new JsonObject
            {
                ["entityId"] = id,
                ["objectGuid"] = $"synthetic-user-{id:D8}-0000-0000-0000-000000000001",
                ["sid"] = $"S-1-5-21-100000001-200000002-300000003-{id}",
                ["samAccountName"] = $"synthetic-account-{id}",
                ["displayName"] = $"Synthetic User {id}",
                ["enabled"] = i % 10 != 0,
                ["userAccountControl"] = i % 5 == 0 ? 512 | 128 : 512,
                ["lockedOut"] = false,
                ["passwordLastSet"] = Now.AddDays(-10).ToString("O"),
                ["lastLogonTimestamp"] = Now.AddDays(-2).ToString("O"),
                ["ou"] = "OU=Users,OU=Corp,DC=example,DC=test",
                ["department"] = "Engineering",
                ["servicePrincipalNames"] = new JsonArray(),
                ["memberships"] = JsonNode.Parse("""{"status":"observed","effective":[{"id":"group:1","name":"Domain Users","watchGroup":false}],"direct":[{"id":"group:1","name":"Domain Users"}]}"""),
                ["sourceStates"] = JsonNode.Parse("""{"directory":{"status":"observed","observed_at":"2026-10-16T00:00:00Z"}}""")
            });
        }
        return new JsonObject
        {
            ["metadata"] = new JsonObject
            {
                ["collection_status"] = "complete",
                ["user_count"] = count,
                ["sources"] = new JsonArray(new JsonObject { ["name"] = "directory", ["status"] = "observed" })
            },
            ["users"] = users
        };
    }

    private static async Task<PostCollectionPostgres> StartSchemaAsync()
    {
        var pg = new PostCollectionPostgres(canonicalSchema: true);
        await pg.StartAsync(Ct);
        await using var db = await pg.OpenAsync(Ct);
        await PostCollectionPostgres.Sql(db, """
            create table domains(id bigint primary key,fqdn text,domain_sid text,is_archived boolean not null default false);
            insert into domains(id,fqdn) values(1,'one.example.test'),(2,'two.example.test');
            create table auth_users(id bigint,previous_login_at timestamptz);
            create table platform_settings(key text,value text);
            create table ad_snapshot_manifests(manifest_id uuid,domain_id bigint,slot_start_utc timestamptz,assembled_at_utc timestamptz,coverage_state text);
            create table ad_snapshot_manifest_sources(manifest_id uuid,family text,source_id text,source_state text,observed_at_utc timestamptz,payload_sha256 bytea);
            create table users_report_v2_snapshots(snapshot_id bigint,domain_id bigint,payload_json jsonb,payload_sha256 bytea,scope_json jsonb);
            create table computers_v6_source_snapshots(snapshot_uuid uuid,domain_id bigint,payload_json jsonb,payload_sha256 bytea,source_options_json jsonb);
            create table ad_context_entity_aliases(domain_id bigint,alias_type text,normalized_value text,alias_value text,entity_id bigint);
            create table servers(id bigint,domain_id bigint,role text);
            insert into servers values(1,1,'domain_controller'),(2,2,'domain_controller');
            create table event_hot(event_id bigint,time_created_utc timestamptz,event_kind int,domain_id bigint,actor text,target text,source text,computer text,method jsonb,outcome jsonb,fields jsonb);
            create table event_cold_facts (like event_hot);
            create table event_cold_daily(day date,event_kind int,domain_id bigint,actor text,target text,source text,computer text,method jsonb,outcome jsonb,grouping_key bytea,event_count bigint,first_seen_utc timestamptz,last_seen_utc timestamptz);
            create table sli_agents(id uuid,host_id uuid,created_at timestamptz,last_seen timestamptz,status text,
                registration_host_name text,rights_probe jsonb not null default '{}');
            create table sli_agent_audit(id bigint,target text,occurred_at timestamptz,actor text,action text,details jsonb);
            create table sli_agent_snapshot_bindings(agent_id uuid,module_id text,domain_sid text,primary key(agent_id,module_id));
            create table sli_agent_group_approval_links(enrollment_token_id uuid,request_id uuid);
            create table sli_agent_group_requests(id uuid,computer_entity_id bigint);
            create table core_entity_scope_resources(natural_key text,plugin_id text,source_instance_id text,entity_type text,resolution text,entity_id bigint,observed_at_utc timestamptz);
            create table core_entity_associations(source_entity_id bigint,target_entity_id bigint,relation text,created_at_utc timestamptz);
            create table sli_agent_removals(agent_id uuid,state text,reported_at timestamptz);
            create table entities_v2(id bigint,domain_id bigint,entity_type_id bigint);
            create table ad_context_entity_versions(entity_id bigint,source_section text,valid_to_utc timestamptz,attributes_json jsonb);
            create table storage_v2_entity_type(id bigint,value text);
            create table sli_agent_update_results(agent_id uuid,version text,observed_at timestamptz,package_sha256 text,status text);
            """, Ct);
        return pg;
    }

    private static async Task SeedSnapshotAsync(NpgsqlConnection db, long domain, int role, JsonObject payload, DateTimeOffset? slotOverride = null)
    {
        var manifest = Guid.NewGuid();
        var slot = slotOverride ?? DateTimeOffset.UtcNow.AddDays(-role - 1);
        long snapshotId = (long)role * 100 + domain;
        await using var command = new NpgsqlCommand("""
            insert into ad_snapshot_manifests values(@manifest,@domain,@slot,@slot,'complete');
            insert into ad_snapshot_manifest_sources values(@manifest,'users_v2',@id,'complete',@at,decode(@hash,'hex'));
            insert into users_report_v2_snapshots values(@snapshot,@domain,@payload,decode(@hash,'hex'),'{}'::jsonb);
            """, db);
        command.Parameters.AddWithValue("manifest", manifest);
        command.Parameters.AddWithValue("domain", domain);
        command.Parameters.AddWithValue("slot", slot);
        command.Parameters.AddWithValue("id", snapshotId.ToString());
        command.Parameters.AddWithValue("snapshot", snapshotId);
        command.Parameters.AddWithValue("at", Now.AddDays(-role));
        command.Parameters.AddWithValue("hash", AdJobPlugin.Digest(payload));
        command.Parameters.AddWithValue("payload", NpgsqlTypes.NpgsqlDbType.Jsonb, payload.ToJsonString());
        await command.ExecuteNonQueryAsync(Ct);
    }

    [Fact]
    public void ParseAndVerifySnapshot_reuses_cache_isolates_mutations_rejects_tamper_and_evicts()
    {
        var payload = BuildUsersPayload(20);
        string text = payload.ToJsonString();
        int textBytes = Encoding.UTF8.GetByteCount(text);
        string digest = AdJobPlugin.Digest(payload);

        var newer = BuildUsersPayload(25, seedOffset: 1000);
        string newerText = newer.ToJsonString();
        int newerBytes = Encoding.UTF8.GetByteCount(newerText);
        string newerDigest = AdJobPlugin.Digest(newer);

        // Allow both domain=1 and domain=2 entries of `text` (and `newer` on its own) to fit under SizeLimit,
        // so inserting `newer` is the deterministic trigger that exceeds SizeLimit and compacts all entries.
        long sizeLimit = Math.Max(2L * textBytes, newerBytes) + 128;
        Assert.True(newerBytes <= sizeLimit);
        Assert.True(2L * textBytes + newerBytes > sizeLimit);
        using var cache = new MemoryCache(new MemoryCacheOptions { SizeLimit = sizeLimit, CompactionPercentage = 1.0 });

        var first = AdV2Store.ParseAndVerifySnapshot("users_v2", 1, text, digest, validateStructure: true, out bool hit1, cache);
        Assert.False(hit1);

        var second = AdV2Store.ParseAndVerifySnapshot("users_v2", 1, text, digest, validateStructure: true, out bool hit2, cache);
        Assert.True(hit2);
        Assert.Equal("synthetic-account-1", second["users"]![0]!.Text("samAccountName"));

        // Mutating a returned snapshot must never corrupt cached template or subsequent callers.
        second["users"]![0]!["samAccountName"] = "MUTATED";
        second["metadata"]!["collection_status"] = "corrupted";
        var third = AdV2Store.ParseAndVerifySnapshot("users_v2", 1, text, digest, validateStructure: true, out bool hit3, cache);
        Assert.True(hit3);
        Assert.Equal("synthetic-account-1", third["users"]![0]!.Text("samAccountName"));
        Assert.Equal("complete", third["metadata"]!.Text("collection_status"));
        Assert.NotEqual("MUTATED", first["users"]![0]!.Text("samAccountName"));

        // Domain isolation and tamper rejection.
        AdV2Store.ParseAndVerifySnapshot("users_v2", 2, text, digest, validateStructure: true, out bool domainHit, cache);
        Assert.False(domainHit);
        Assert.Equal(2, cache.Count);

        string tamperedText = text.Replace("synthetic-account-1", "synthetic-tamper-1", StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() =>
            AdV2Store.ParseAndVerifySnapshot("users_v2", 1, tamperedText, digest, validateStructure: true, out _, cache));
        Assert.Throws<InvalidDataException>(() =>
            AdV2Store.ParseAndVerifySnapshot("users_v2", 1, text, new string('0', 64), validateStructure: true, out _, cache));

        // Inserting `newer` fits individually but pushes total size over SizeLimit, compacting all entries.
        AdV2Store.ParseAndVerifySnapshot("users_v2", 1, newerText, newerDigest, validateStructure: true, out bool hitNew, cache);
        Assert.False(hitNew);

        Assert.True(SpinWait.SpinUntil(() => cache.Count == 0, TimeSpan.FromSeconds(5)));
        AdV2Store.ParseAndVerifySnapshot("users_v2", 1, text, digest, validateStructure: true, out bool hitAfterEvict, cache);
        Assert.False(hitAfterEvict);
    }

    [Fact]
    public void HashUtf8Text_matches_standard_sha256_across_chunk_and_surrogate_boundaries()
    {
        var sb = new StringBuilder(35_000);
        sb.Append('a', 16_383);
        sb.Append("🔐Кириллица"); // Surrogate pair straddling 16384-char chunk boundary + Cyrillic UTF-8.
        sb.Append('z', 18_000);
        string sample = sb.ToString();

        string actual = AdV2Store.HashUtf8Text(sample, out int utf8Bytes);
        byte[] expectedBytes = Encoding.UTF8.GetBytes(sample);
        Assert.Equal(expectedBytes.Length, utf8Bytes);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(expectedBytes)), actual);
    }

    [Fact]
    public async Task PreviousSnapshot_and_AdReviewChecks_reuse_cache_deduplicate_lookups_and_detect_db_tampering()
    {
        await using var pg = await StartSchemaAsync();
        await using var db = await pg.OpenAsync(Ct);
        await db.BeginTransactionAsync(Ct);

        var p2 = BuildUsersPayload(12, seedOffset: 200);
        var p1 = BuildUsersPayload(12, seedOffset: 100);
        var p0 = BuildUsersPayload(12, seedOffset: 0);
        var now = DateTimeOffset.UtcNow;
        await SeedSnapshotAsync(db, 1, 2, p2, now.AddDays(-3));
        await SeedSnapshotAsync(db, 1, 1, p1, now.AddDays(-2));
        await SeedSnapshotAsync(db, 1, 0, p0, now.AddDays(-1));
        await using (var login = new NpgsqlCommand("insert into auth_users values(1,@at)", db))
        {
            login.Parameters.AddWithValue("at", now.AddDays(-1.5));
            await login.ExecuteNonQueryAsync(Ct);
        }

        int hits = 0;
        int misses = 0;
        AdV2Store.SnapshotCacheObserver.Value = hit => { if (hit) hits++; else misses++; };
        try
        {
            var sources = await AdV2Store.Snapshots(db, "users_v2", [1], Ct);
            Assert.Equal(1, misses);
            Assert.Equal(0, hits);

            var prevFirst = await AdV2Store.PreviousSnapshot(db, sources[0], "users_v2", Ct);
            Assert.NotNull(prevFirst);
            Assert.Equal(2, misses);
            Assert.Equal(0, hits);

            var prevSecond = await AdV2Store.PreviousSnapshot(db, sources[0], "users_v2", Ct);
            Assert.NotNull(prevSecond);
            Assert.Equal(2, misses);
            Assert.Equal(1, hits);

            // AdReviewChecks with accountRows=false and since between p1 and p0:
            // baseline resolves to p1 (same manifest as previous), so baselinePredecessor deduplicates predecessor.
            var request = new AdV2Request("ad.users.v2", "view", null, [1], new(), "checks", null, false, 50, null, "UTC")
            { Principal = new Principal("session", 1, "operator") };

            misses = 0;
            hits = 0;
            var firstRead = await AdReviewChecks.ReadAsync(db, request, sources, Ct, Legacy);
            // p1 is cached from prevFirst (2 hits: previous + baseline); p2 predecessor is parsed once (1 miss);
            // baselinePredecessor is deduplicated in-call (0 extra DB/cache lookups).
            Assert.Equal(1, misses);
            Assert.Equal(2, hits);

            misses = 0;
            hits = 0;
            var secondRead = await AdReviewChecks.ReadAsync(db, request, sources, Ct, Legacy);
            Assert.Equal(0, misses);
            Assert.Equal(3, hits);
            Assert.Equal(firstRead.ToJsonString(), secondRead.ToJsonString());

            // Tamper payload_json in DB without altering payload_sha256: cache MUST miss and reject!
            await using (var tamper = new NpgsqlCommand(
                "update users_report_v2_snapshots set payload_json=jsonb_set(payload_json,'{users,0,samAccountName}','\"tampered-user\"') where snapshot_id=101",
                db))
            {
                await tamper.ExecuteNonQueryAsync(Ct);
            }

            misses = 0;
            hits = 0;
            await Assert.ThrowsAsync<InvalidDataException>(() => AdV2Store.PreviousSnapshot(db, sources[0], "users_v2", Ct));
            Assert.Equal(1, misses);
            Assert.Equal(0, hits);

            // Restore payload and tamper payload_sha256 in DB: cache MUST miss and reject!
            await using (var tamperDigest = new NpgsqlCommand("""
                update users_report_v2_snapshots set payload_json=@payload::jsonb, payload_sha256=decode(repeat('ab',32),'hex') where snapshot_id=101;
                update ad_snapshot_manifest_sources set payload_sha256=decode(repeat('ab',32),'hex') where family='users_v2' and source_id='101';
                """, db))
            {
                tamperDigest.Parameters.AddWithValue("payload", p1.ToJsonString());
                await tamperDigest.ExecuteNonQueryAsync(Ct);
            }
            await Assert.ThrowsAsync<InvalidDataException>(() => AdV2Store.PreviousSnapshot(db, sources[0], "users_v2", Ct));
        }
        finally
        {
            AdV2Store.SnapshotCacheObserver.Value = null;
        }
    }

    [Fact]
    public async Task PreviousSnapshot_stand_sized_payload_achieves_measured_speedup_with_cache()
    {
        await using var pg = await StartSchemaAsync();
        await using var db = await pg.OpenAsync(Ct);
        await db.BeginTransactionAsync(Ct);

        // Warm up connection and JSON/SHA256 paths on a tiny snapshot first.
        await SeedSnapshotAsync(db, 2, 1, BuildUsersPayload(2, seedOffset: 9000), DateTimeOffset.UtcNow.AddDays(-2));
        await SeedSnapshotAsync(db, 2, 0, BuildUsersPayload(2, seedOffset: 9100), DateTimeOffset.UtcNow.AddDays(-1));
        var warmUpSources = await AdV2Store.Snapshots(db, "users_v2", [2], Ct);
        await AdV2Store.PreviousSnapshot(db, warmUpSources[0], "users_v2", Ct);

        // Stand-sized ~1.37 MB users snapshot payload (~2,150 users).
        var previousPayload = BuildUsersPayload(2150, seedOffset: 10_000);
        var currentPayload = BuildUsersPayload(2150, seedOffset: 20_000);
        int payloadBytes = Encoding.UTF8.GetByteCount(previousPayload.ToJsonString());
        Assert.InRange(payloadBytes, 1_100_000, 1_800_000);

        await SeedSnapshotAsync(db, 1, 1, previousPayload, DateTimeOffset.UtcNow.AddDays(-2));
        await SeedSnapshotAsync(db, 1, 0, currentPayload, DateTimeOffset.UtcNow.AddDays(-1));
        var sources = await AdV2Store.Snapshots(db, "users_v2", [1], Ct);

        int hits = 0;
        int misses = 0;
        AdV2Store.SnapshotCacheObserver.Value = hit => { if (hit) hits++; else misses++; };
        try
        {
            var coldSw = Stopwatch.StartNew();
            var cold = await AdV2Store.PreviousSnapshot(db, sources[0], "users_v2", Ct);
            coldSw.Stop();
            Assert.NotNull(cold);
            Assert.Equal(1, misses);
            Assert.Equal(0, hits);

            const int warmIterations = 4;
            var warmSw = Stopwatch.StartNew();
            for (int i = 0; i < warmIterations; i++)
            {
                var warm = await AdV2Store.PreviousSnapshot(db, sources[0], "users_v2", Ct);
                Assert.NotNull(warm);
            }
            warmSw.Stop();
            Assert.Equal(1, misses);
            Assert.Equal(warmIterations, hits);

            // Measure isolated ParseAndVerifySnapshot speedup (parse+digest vs cached clone) without PG contention noise.
            string previousText = previousPayload.ToJsonString();
            string previousDigest = AdJobPlugin.Digest(previousPayload);
            using var isolatedCache = new MemoryCache(new MemoryCacheOptions { SizeLimit = 8L * 1024 * 1024 });
            var parseColdSw = Stopwatch.StartNew();
            AdV2Store.ParseAndVerifySnapshot("users_v2", 1, previousText, previousDigest, false, out bool parseHitCold, isolatedCache);
            parseColdSw.Stop();
            Assert.False(parseHitCold);

            var parseWarmSw = Stopwatch.StartNew();
            for (int i = 0; i < warmIterations; i++)
            {
                AdV2Store.ParseAndVerifySnapshot("users_v2", 1, previousText, previousDigest, false, out bool parseHitWarm, isolatedCache);
                Assert.True(parseHitWarm);
            }
            parseWarmSw.Stop();

            double parseColdMs = parseColdSw.Elapsed.TotalMilliseconds;
            double parseWarmMsPerCall = parseWarmSw.Elapsed.TotalMilliseconds / warmIterations;
            double coldMs = coldSw.Elapsed.TotalMilliseconds;
            double warmMsPerCall = warmSw.Elapsed.TotalMilliseconds / warmIterations;
            TestContext.Current.TestOutputHelper?.WriteLine(
                $"Stand-sized payload ({payloadBytes:N0} bytes): pg cold={coldMs:F2} ms, warm={warmMsPerCall:F2} ms/call ({coldMs / warmMsPerCall:F1}x); verify cold={parseColdMs:F2} ms, warm={parseWarmMsPerCall:F2} ms/call ({parseColdMs / parseWarmMsPerCall:F1}x)");
            Assert.True(parseWarmMsPerCall < parseColdMs * 0.30,
                $"Expected cached ParseAndVerifySnapshot ({parseWarmMsPerCall:F2} ms) to be >3.3x faster than uncached ({parseColdMs:F2} ms)");
            Assert.True(warmMsPerCall < coldMs,
                $"Expected cached PG18 PreviousSnapshot ({warmMsPerCall:F2} ms) to be faster than uncached ({coldMs:F2} ms)");
        }
        finally
        {
            AdV2Store.SnapshotCacheObserver.Value = null;
        }
    }
}
