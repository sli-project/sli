using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using NpgsqlTypes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Ingress;
using Sli.Server.Infrastructure;
using Sli.Server.Tests.Ad;
using Sli.Server.Tests.Reporting;
using Sli.Server.Workstations;
using Xunit;
using AgentIdentity = Sli.Server.Agents.AgentIdentity;

namespace Sli.Server.Tests.Workstations;

public sealed class WorkstationSoftwareInventoryTests(ITestOutputHelper output)
{
    private static readonly Guid Agent = new("56600000-0000-4000-8000-000000000001");
    private static readonly Guid Source = new("56600000-0000-4000-8000-000000000002");
    private const string User = "user:S-1-5-21-100000001-200000002-300000003-1001";
    private const string OtherUser = "user:S-1-5-21-100000001-200000002-300000003-1002";
    private const string Host = "ws-software.example.test";
    private const string LocalProfile = @"ws-software.example.test\profile-user";
    private static readonly string Route = $"/api/v2/reports/workstations.overview/rows/{Agent:D}/software";

    private sealed class Connections(SqlPostgresFixture fixture) : IPostgresConnectionFactory
    {
        public Task<NpgsqlConnection> OpenAsync(CancellationToken ct) => fixture.Pg.OpenAsync(ct, "adlog_user");
    }

    private static async Task<(long Domain, long Server, JsonObject Policy)> SeedAsync(NpgsqlConnection owner, CancellationToken ct)
    {
        var policy = AgentModuleAssignmentRules.NormalizeWorkstation(new JsonObject { ["policy_revision"] = "1" }, true);
        long domain = (long)(await Ws.Scalar(owner, "select id from public.domains where fqdn='example.test'", ct))!;
        long server = (long)(await Ws.Scalar(owner,
            "insert into servers(domain_id,hostname,fqdn,role) values(@p0,@p1,@p1,'workstation') returning id", ct, domain, Host))!;
        await using var seed = new NpgsqlCommand("""
            update plugin_installations_v1 set desired_activation='enabled_manual',component_runtime='running' where plugin_id='sli.workstations';
            insert into sli_agents(id,host_id,key_fingerprint,registration_host_name,policy_revision,assigned_modules,last_seen)
            values(@agent,@source,repeat('a',64),@host,1,
                jsonb_build_array(jsonb_build_object('module_id','sli.workstations','enabled',true,'config',@policy)),now());
            """, owner);
        seed.Parameters.AddWithValue("host", Host);
        seed.Parameters.AddWithValue("agent", Agent);
        seed.Parameters.AddWithValue("source", Source);
        seed.Parameters.AddWithValue("policy", NpgsqlDbType.Jsonb, policy.ToJsonString());
        await seed.ExecuteNonQueryAsync(ct);
        Assert.True((bool)(await Ws.Scalar(owner, "select public.set_workstation_journal_grant412(@p0,true)", ct, Agent))!);
        return (domain, server, policy);
    }

    private static JsonObject Entry(string key, string version, string name = "Example Software") =>
        new() { ["id"] = key, ["view"] = "64", ["name"] = name, ["version"] = version,
            ["publisher"] = "Example Publisher", ["location"] = @"C:\Example\Software", ["source_date"] = "20261206" };

    private static JsonObject Scope(string name, params JsonObject[] entries) => new()
    {
        ["scope"] = name, ["status"] = "complete", ["entries"] = new JsonArray(entries)
    };

    private static Task<ReportFixture.Host> StartCardAsync(SqlPostgresFixture fixture) =>
        ReportFixture.Start(WorkstationWorkspaceTests.AuthorizedFacts(journal: false),
            workstationRoutes: true, connections: new Connections(fixture));

    private static async Task<JsonObject> ReadAsync(ReportFixture.Host host, string query, CancellationToken ct)
    {
        using var response = await host.Client.GetAsync(Route + query, ct);
        var body = await ReportFixture.Body(response);
        Assert.True(response.StatusCode == HttpStatusCode.OK, body.ToJsonString());
        return body;
    }

    private static JsonArray Items(JsonObject result) => result["items"]!.AsArray();

    [Fact]
    public async Task FailedAppxSnapshotKeepsTheLastCompleteProfileUntilAConfirmedRemoval()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var (domain, server, policy) = await SeedAsync(owner, ct);
        await using var host = await StartCardAsync(fixture);
        var station = new WorkstationJournalScope(server, domain, Host, Host, policy, false);
        var selected = WorkstationPolicy.Parse(policy);
        var start = Iso8601.Truncate(DateTimeOffset.UtcNow.AddMinutes(-8));
        var scope = "appx:" + User[5..];

        JsonObject Kept() => Entry("example.kept_family", "1", "Kept App");
        JsonObject Removed() => Entry("example.removed_family", "1", "Removed App");

        async Task<JsonObject> Observe(int minute, string status, params JsonObject[] entries)
        {
            var observation = Scope(scope, entries);
            observation["status"] = status;
            var at = start.AddMinutes(minute);
            var sample = Assert.Single(WorkstationSoftware.Collect(new JsonArray(observation), null,
                Source.ToString("D"), selected, null, at)!.Samples);
            var snapshot = sample.Payload["records"]![0]!["payload"]!.AsObject();
            Assert.True(WorkstationSoftware.IsValid(snapshot));
            await using var db = await fixture.Pg.OpenAsync(ct, "adlog_user");
            await using var tx = await db.BeginTransactionAsync(ct);
            Assert.True(await WorkstationSoftwareInventory.StoreAsync(db, tx, station, Source, at, snapshot, ct));
            await tx.CommitAsync(ct);
            return await ReadAsync(host, "?scope=appx", ct);
        }

        void Inventory(JsonObject response, string status, int attempted, int successful, params string[] names)
        {
            var profile = Assert.Single(response["scopes"]!.AsArray());
            Assert.Equal(scope, profile.Text("scope"));
            Assert.Equal(status, profile.Text("status"));
            Assert.Equal(start.AddMinutes(attempted), DateTimeOffset.Parse(profile.Text("attempted_at_utc")!));
            Assert.Equal(start.AddMinutes(successful), DateTimeOffset.Parse(profile.Text("successful_at_utc")!));
            Assert.Equal(names, Items(response).Select(item => item?["entry"].Text("name")));
        }

        const string changes = "?mode=changes&scope=appx&window=unreviewed";
        Inventory(await Observe(1, "complete", Kept(), Removed()), "complete", 1, 1, "Kept App", "Removed App");
        Inventory(await Observe(2, "failed"), "failed", 2, 1, "Kept App", "Removed App");
        Assert.Empty(Items(await ReadAsync(host, changes, ct)));
        Inventory(await Observe(3, "complete", Kept(), Removed()), "complete", 3, 3, "Kept App", "Removed App");
        Assert.Empty(Items(await ReadAsync(host, changes, ct)));
        Inventory(await Observe(4, "complete", Kept()), "complete", 4, 4, "Kept App");
        var removed = Assert.Single(Items(await ReadAsync(host, changes, ct)));
        Assert.Equal("not_found", removed.Text("kind"));
        Assert.Equal("Removed App", removed?["before"].Text("name"));
        Assert.Equal(start.AddMinutes(3), DateTimeOffset.Parse(removed.Text("previous_check_utc")!));
    }

    [Theory]
    [InlineData("control-character")]
    [InlineData("oversized")]
    [InlineData("wrong-scope-count")]
    public void RejectsInvalidProfileMetadataOnSignedPackets(string fault)
    {
        var policy = WorkstationPolicy.Parse(new JsonObject());
        var now = DateTimeOffset.UtcNow;
        var scope = Scope(User, Entry("product", "1"));
        scope["profile_name"] = LocalProfile;
        var sample = Assert.Single(WorkstationSoftware.Collect(new JsonArray(scope), null, Source.ToString("D"), policy, null, now)!.Samples);
        var labels = sample.Payload["continuity"]![WorkstationSoftware.ProfileNamesExtension]!.AsArray();
        if (fault == "wrong-scope-count") labels.Add("extra profile");
        else labels[0] = fault == "oversized" ? new string('x', 257) : "example\u0001profile";
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var packet = Packets.Make(new EcdsaPacketSigner(key), Agent.ToString("D"), 1, sample, now);
        var envelope = PacketVerifier.Verify(packet.ToJson(), key);
        var rejected = Assert.Throws<ProtocolException>(() => WorkstationSoftwareInventory.Validate(envelope, packet.Payload, policy, Source));
        Assert.Equal("agent_workstations_packet_invalid", rejected.Code);
    }

    [Fact]
    public async Task SignedSnapshotsCompareCompleteScopesAndKeepEachReviewIndependent()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var (domain, _, policy) = await SeedAsync(owner, ct);
        await using var host = await StartCardAsync(fixture);
        var start = DateTimeOffset.UtcNow.AddMinutes(-20);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = new CertificateRequest("CN=synthetic", key, HashAlgorithmName.SHA256).CreateSelfSigned(start.AddDays(-1), start.AddDays(1));
        var service = new AgentPacketService(TimeProvider.System,
            AgentInboxLimits.FromEnvironment(_ => null) with { FreeDiskBytes = () => 1_000_000_000_000 },
            new AgentIngressDiagnostics(fixture.Pg.Root, NullLogger<AgentIngressDiagnostics>.Instance, TimeProvider.System));
        var identity = new AgentIdentity(Agent, Source, new string('a', 64), "active");
        var selected = WorkstationPolicy.Parse(policy);
        var signer = new EcdsaPacketSigner(key);
        long sequence = 0;
        Sample SampleAt(int minute, params JsonObject[] scopes) => Assert.Single(
            WorkstationSoftware.Collect(new JsonArray(scopes), null, Source.ToString("D"), selected, null, start.AddMinutes(minute))!.Samples);
        SignedPacket Packet(Sample sample)
        {
            var at = Iso8601.ParseUtc(sample.Payload["header"].Text("observed_at_utc"));
            return Packets.Make(signer, Agent.ToString("D"), ++sequence, sample, at);
        }
        async Task<string?> Receive(SignedPacket packet)
        {
            await using var db = await fixture.Pg.OpenAsync(ct, "adlog_user");
            await using var tx = await db.BeginTransactionAsync(ct);
            var result = await service.ReceiveAsync(db, tx, identity, certificate, packet.ToJson(), ct);
            await tx.CommitAsync(ct);
            return result.Text("status");
        }
        Task<string?> Send(Sample sample) => Receive(Packet(sample));

        JsonObject Stable() => Entry("stable", "1", "Example Utility");
        var legacy = SampleAt(1, Scope("machine", Entry("product", "1"), Stable()), Scope(User), Scope(OtherUser, Entry("product", "1")));
        Assert.False(legacy.Payload["continuity"]!.AsObject().ContainsKey(WorkstationSoftware.ProfileNamesExtension));
        var first = Packet(legacy);
        Assert.Equal("committed", await Receive(first));
        var initial = await ReadAsync(host, "", ct);
        Assert.Equal(3, Items(initial).Count);
        Assert.Equal(OtherUser[5..], Assert.Single(Items(initial), row => row.Text("scope") == OtherUser)!["source"].Text("profile_name"));
        Assert.Equal(DBNull.Value, await Ws.Scalar(owner,
            "select profile_name from workstation_software_scopes566 where scope=@p0", ct, OtherUser));
        Assert.Empty(Items(await ReadAsync(host, "?mode=changes", ct)));

        var part1 = SampleAt(2, Scope("machine", Entry("product", "2")));
        var localScope = Scope(User, Entry("product", "1"));
        localScope["profile_name"] = LocalProfile;
        var part2 = SampleAt(2, localScope);
        var part3 = SampleAt(2, Scope("machine", Stable()));
        var matching = Scope(User);
        matching["profile_name"] = LocalProfile;
        var part4 = SampleAt(2, matching);
        var legacyPart = SampleAt(2, Scope(User));
        static void Part(Sample sample, int index, int count)
        {
            var payload = sample.Payload["records"]![0]!["payload"]!.AsObject();
            payload["part"] = index;
            payload["parts"] = count;
        }
        Part(part1, 1, 5);
        Part(part2, 2, 5);
        Part(part3, 3, 5);
        Part(part4, 4, 5);
        Part(legacyPart, 5, 5);
        Assert.Equal("committed", await Send(legacyPart));
        Assert.Equal(false, await Ws.Scalar(owner,
            "select scopes->0 ? 'profile_name' from workstation_software_parts566 where part=5", ct));
        Assert.Equal("committed", await Send(part2));
        Assert.Equal("committed", await Send(part2));
        Assert.Equal("committed", await Send(part3));
        Assert.Equal("committed", await Send(part1));
        Assert.Equal(3, Items(await ReadAsync(host, "", ct)).Count);
        Assert.Equal("committed", await Send(part4));
        Assert.Equal(4, Items(await ReadAsync(host, "", ct)).Count);
        var latest = await ReadAsync(host, "?mode=changes", ct);
        Assert.Equal(2, Items(latest).Count);
        var appeared = Items(latest)[0]!;
        Assert.Equal("appeared", appeared.Text("kind"));
        Assert.Equal(User, appeared.Text("scope"));
        Assert.Equal(LocalProfile, appeared["source"].Text("profile_name"));
        Assert.Equal(LocalProfile, Assert.Single(latest["scopes"]!.AsArray(), row => row.Text("scope") == User).Text("profile_name"));
        Assert.Equal(LocalProfile, await Ws.Scalar(owner,
            "select profile_name from workstation_software_scopes566 where scope=@p0", ct, User));
        await StoreDirectoryProfileAsync(owner, domain, start, ct);
        var named = await ReadAsync(host, "?scope=" + Uri.EscapeDataString(User), ct);
        Assert.Equal("Example Directory User", Assert.Single(Items(named))!["source"].Text("profile_name"));
        Assert.Equal("Example Directory User", Assert.Single(named["scopes"]!.AsArray(), row => row.Text("scope") == User).Text("profile_name"));
        Assert.Null(appeared["before"]);
        Assert.Equal("1", Items(latest)[1]!["before"].Text("version"));
        Assert.Equal("2", Items(latest)[1]!["after"].Text("version"));

        string review = Route + "/changes/" + appeared.Text("change_id") + "/review";
        async Task<HttpResponseMessage> Review(bool reviewed) =>
            await host.Client.PostAsync(review, new StringContent(reviewed ? """{"reviewed":true}""" : """{"reviewed":false}""",
                Encoding.UTF8, "application/json"), ct);
        using (var denied = await Review(true)) Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        host.Auth.Role = "operator";
        var originalFacts = host.Facts.Value;
        host.Facts.Value = WorkstationWorkspaceTests.AuthorizedFacts(deniedAgent: Agent.ToString("D"));
        using (var outsideScope = await Review(true)) Assert.Equal(HttpStatusCode.NotFound, outsideScope.StatusCode);
        host.Facts.Value = originalFacts;
        using (var accepted = await Review(true))
            Assert.True(accepted.StatusCode == HttpStatusCode.OK, (await ReportFixture.Body(accepted)).ToJsonString());
        using (var repeated = await Review(true)) Assert.Equal(HttpStatusCode.OK, repeated.StatusCode);
        Assert.Equal("reviewed", Items(await ReadAsync(host, "?mode=changes", ct))[0].Text("review_state"));
        Assert.Equal(1L, await Ws.Scalar(owner, """
            select count(*) from access_audit_v4 where action='workstation_software_review_changed' and actor_id=7
                and details_json->>'reviewed'='true'
            """, ct));
        Assert.Equal(1L, await Ws.Scalar(owner, """
            select count(*) from action_journal673 where action='workstation_software_review_changed'
                and section='workstations' and object_name=@p0 and changes->0->>'after'='true'
            """, ct, appeared["after"].Text("name")));
        using (var reset = await Review(false)) Assert.Equal(HttpStatusCode.OK, reset.StatusCode);
        Assert.Equal("not_reviewed", Items(await ReadAsync(host, "?mode=changes&scope=user", ct))[0].Text("review_state"));
        using (var reviewed = await Review(true)) Assert.Equal(HttpStatusCode.OK, reviewed.StatusCode);

        var unavailable = Scope(OtherUser);
        unavailable["status"] = "not_collected";
        Assert.Equal("committed", await Send(SampleAt(3, Scope("machine", Stable()), Scope(User, Entry("product", "2")), unavailable)));
        latest = await ReadAsync(host, "?mode=changes&search=Example%20Publisher", ct);
        Assert.Equal(2, Items(latest).Count);
        var changed = Items(latest)[0]!;
        Assert.Equal("version_changed", changed.Text("kind"));
        Assert.Equal("not_reviewed", changed.Text("review_state"));
        Assert.NotEqual(appeared.Text("change_id"), changed.Text("change_id"));
        var disappeared = Items(latest)[1]!;
        Assert.Equal("not_found", disappeared.Text("kind"));
        Assert.Equal("machine", disappeared.Text("scope"));
        Assert.Null(disappeared["after"]);
        var inventory = await ReadAsync(host, "?scope=user&search=Example%20Software", ct);
        Assert.Equal(2, Items(inventory).Count);
        Assert.Contains(Items(inventory), row => row.Text("scope") == OtherUser && row?["entry"].Text("version") == "1");
        var profile = inventory["scopes"]!.AsArray().Single(row => row.Text("scope") == OtherUser)!;
        Assert.Equal("not_collected", profile.Text("status"));
        Assert.Equal(Iso8601.Truncate(start.AddMinutes(1)), DateTimeOffset.Parse(profile.Text("successful_at_utc")!));
        Assert.Equal(Iso8601.Truncate(start.AddMinutes(3)), DateTimeOffset.Parse(profile.Text("attempted_at_utc")!));
        var unchangedEntry = await Ws.Scalar(owner,
            "select xmin::text from workstation_software_entries566 where scope=@p0", ct, User);

        Assert.Equal("duplicate", await Receive(first));
        Assert.Equal("committed", await Send(SampleAt(1, Scope("machine", Entry("product", "1")))));
        Assert.Equal("committed", await Send(SampleAt(4, Scope("machine", Stable()), Scope(User, Entry("product", "2")))));
        Assert.Empty(Items(await ReadAsync(host, "?mode=changes", ct)));
        Assert.Equal(3, Items(await ReadAsync(host, "?mode=changes&window=unreviewed", ct)).Count);
        Assert.Equal(unchangedEntry, await Ws.Scalar(owner,
            "select xmin::text from workstation_software_entries566 where scope=@p0", ct, User));
        Assert.Equal(0L, await Ws.Scalar(owner, "select count(*) from public.sli_agent_packet_inbox", ct));

        var beforeConflict = await ReadAsync(host, "?scope=" + Uri.EscapeDataString(User), ct);
        var candidate = Scope(User, Entry("product", "3"));
        candidate["profile_name"] = LocalProfile;
        var conflicting = Scope(User, Entry("extra", "1"));
        conflicting["profile_name"] = @"ws-software.example.test\other-profile";
        var conflictingFirst = SampleAt(5, candidate);
        var conflictingLast = SampleAt(5, conflicting);
        Part(conflictingFirst, 1, 2);
        Part(conflictingLast, 2, 2);
        Assert.Equal("committed", await Send(conflictingFirst));
        Assert.Equal("rejected", await Send(conflictingLast));
        var afterConflict = await ReadAsync(host, "?scope=" + Uri.EscapeDataString(User), ct);
        Assert.Equal(beforeConflict.Text("last_check_utc"), afterConflict.Text("last_check_utc"));
        Assert.True(JsonNode.DeepEquals(beforeConflict["items"], afterConflict["items"]));
    }

    private static async Task StoreDirectoryProfileAsync(NpgsqlConnection db, long domain, DateTimeOffset observed, CancellationToken ct)
    {
        var run = await NewLogonPairsNativeFixture.StoreRunAsync(db, domain, observed, ct);
        await using var command = new NpgsqlCommand("""
            insert into ad_context_sections(run_id,section_name,status,record_count) values(@run,'directory_accounts','complete',1);
            insert into storage_v2_entity_type(value) values('ad_user') on conflict do nothing;
            insert into entities_v2(entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
                select id,'example-software-profile','Example Directory User',@domain,sha256('software-profile'::bytea)
                from storage_v2_entity_type where value='ad_user';
            insert into ad_context_entity_aliases(entity_id,domain_id,alias_type,alias_value,normalized_value,first_seen_utc,last_seen_utc,source_run_id)
                select id,domain_id,'object_sid',@sid,lower(@sid),@observed,@observed,@run
                from entities_v2 where natural_key='example-software-profile';
            insert into ad_context_entity_versions(entity_id,source_section,valid_from_utc,last_observed_at_utc,content_sha256,attributes_json,source_run_id)
                select id,'directory_accounts',@observed,@observed,sha256('software-profile'::bytea),
                    '{"identity":{"kind":"ad_user"},"attributes":{"display_name":"Example Directory User","sam_account_name":"example-directory-user"}}',@run
                from entities_v2 where natural_key='example-software-profile';
            """, db);
        command.Parameters.AddWithValue("domain", domain);
        command.Parameters.AddWithValue("run", run);
        command.Parameters.AddWithValue("sid", User[5..]);
        command.Parameters.AddWithValue("observed", observed.UtcDateTime);
        await command.ExecuteNonQueryAsync(ct);
    }

    [Fact]
    public async Task ProfileNameMigrationUpgradesThePreviousBaselineAndRollsBackWithoutDeletingScopes()
    {
        var ct = TestContext.Current.CancellationToken;
        var migrations = MigrationDirectory.Read();
        var (version, _, migration) = migrations.Single(item => item.Name == "workstation_software_profile_names");
        int predecessor = migrations.Last(item => item.Version < version).Version;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: predecessor);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        async Task<bool> AvailableAsync()
        {
            await using var tx = await owner.BeginTransactionAsync(ct);
            return await WorkstationSoftwareInventory.AvailableAsync(owner, tx, ct);
        }
        Assert.False(await AvailableAsync());
        await Ws.Scalar(owner, """
            insert into workstation_software_scopes566(server_id,domain_id,source_id,scope,status,attempted_at)
            values(1,1,@p0,@p1,'complete',now())
            """, ct, Source, User);
        Assert.Equal(predecessor, await Ws.Scalar(owner, "select max(version) from public.schema_migrations", ct));
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.True(await AvailableAsync());
        Assert.Equal(version, await Ws.Scalar(owner, "select max(version) from public.schema_migrations", ct));
        Assert.Equal(DBNull.Value, await Ws.Scalar(owner, "select profile_name from workstation_software_scopes566", ct));
        Assert.Equal(LocalProfile, await Ws.Scalar(owner,
            "update workstation_software_scopes566 set profile_name=@p0 returning profile_name", ct, LocalProfile));
        var longName = Assert.ThrowsAsync<PostgresException>(() => Ws.Scalar(owner,
            "update workstation_software_scopes566 set profile_name=repeat('x',257) returning profile_name", ct));
        Assert.Equal(PostgresErrorCodes.CheckViolation, (await longName).SqlState);

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        Assert.False(await AvailableAsync());
        Assert.Equal(predecessor, await Ws.Scalar(owner, "select max(version) from public.schema_migrations", ct));
        Assert.Equal(User, await Ws.Scalar(owner, "select scope from workstation_software_scopes566", ct));
        Assert.Equal(false, await Ws.Scalar(owner, """
            select exists(select 1 from information_schema.columns where table_schema='public'
                and table_name='workstation_software_scopes566' and column_name='profile_name')
            """, ct));
    }

    [Fact]
    public async Task UpgradeAndRetentionUseTheInstalledPredecessorAndRestrictedWorker()
    {
        var ct = TestContext.Current.CancellationToken;
        var migrations = MigrationDirectory.Read();
        var (version, _, migration) = migrations.Single(item => item.Name == "workstation_software");
        int predecessor = migrations.Last(item => item.Version < version).Version;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: predecessor);
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        Assert.Equal(version, await Ws.Scalar(owner, "select max(version) from public.schema_migrations", ct));
        await Ws.Exec(owner, """
            insert into workstation_software_changes566(server_id,domain_id,source_id,scope,entry_id,kind,previous_at,checked_at,reviewed_at,reviewed_by)
            values(1,1,gen_random_uuid(),'machine','reviewed','appeared',now()-interval '90 days',now()-interval '89 days',
                now(),'session:7'),
                (1,1,gen_random_uuid(),'machine','open','appeared',now()-interval '90 days',now()-interval '89 days',null,null);
            insert into workstation_software_parts566 values(1,1,gen_random_uuid(),now()-interval '10 days',1,2,now()-interval '10 days','[]');
            """, ct);
        const string prune = "select public.prune_workstation_software566(now()-interval '30 days',now()-interval '7 days',100)";
        await using var web = await fixture.Pg.OpenAsync(ct, "adlog_user");
        Assert.Equal("42501", (await Assert.ThrowsAsync<PostgresException>(() => Ws.Scalar(web, prune, ct))).SqlState);
        await using var worker = new NpgsqlConnection(fixture.Dsn("sli_storage_lifecycle_delete_login"));
        await worker.OpenAsync(ct);
        await Ws.Exec(worker, "set role adlog_storage_lifecycle_delete", ct);
        Assert.Equal("42501", (await Assert.ThrowsAsync<PostgresException>(() =>
            Ws.Scalar(worker, "select count(*) from workstation_software_changes566", ct))).SqlState);
        Assert.Equal(2L, await Ws.Scalar(worker, prune, ct));
        Assert.Equal("open", await Ws.Scalar(owner, "select entry_id from workstation_software_changes566", ct));
        Assert.Equal(0L, await Ws.Scalar(owner, "select count(*) from workstation_software_parts566", ct));
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        Assert.Equal(predecessor, await Ws.Scalar(owner, "select max(version) from public.schema_migrations", ct));
    }

    [Fact]
    public async Task BothCardModesPageWithinBudgetOnAFiftyStationInventory()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var (domain, server, _) = await SeedAsync(owner, ct);
        await using (var seed = new NpgsqlCommand("""
            insert into workstation_software_checks566
            select @server+s,@domain,case when s=0 then @source else gen_random_uuid() end,
                now(),now(),now(),now()-interval '4 hours' from generate_series(0,49) s;
            insert into workstation_software_scopes566
            select server_id,domain_id,source_id,'machine','complete',checked_at,checked_at,previous_at
            from workstation_software_checks566;
            insert into workstation_software_changes566(server_id,domain_id,source_id,scope,entry_id,kind,after_entry,previous_at,checked_at)
            select c.server_id,c.domain_id,c.source_id,'machine',n::text,'appeared',
                jsonb_build_object('id',n::text,'name','Example '||lpad(n::text,3,'0'),'publisher','Example Publisher',
                    'version','1','view','64','location',repeat('x',512),'source_date',null,'msi',null),
                previous_at,checked_at from workstation_software_checks566 c cross join generate_series(1,140) n;
            insert into workstation_software_entries566
            select server_id,domain_id,source_id,scope,entry_id,after_entry,id from workstation_software_changes566;
            analyze workstation_software_changes566;
            analyze workstation_software_entries566;
            """, owner))
        {
            WorkstationSoftwareInventory.BindStation(seed, server, domain, Source);
            await seed.ExecuteNonQueryAsync(ct);
        }
        await using var host = await StartCardAsync(fixture);
        foreach (string mode in new[] { "all", "changes" })
        {
            var timer = Stopwatch.StartNew();
            var page = await ReadAsync(host, $"?mode={mode}&page=2&limit=25&filter=appeared&scope=machine&search=example%20publisher", ct);
            var elapsed = timer.Elapsed;
            output.WriteLine($"{mode} on 7,000 entries over 50 stations: {elapsed.TotalMilliseconds:F1} ms");
            // 3 s target, with at least 30% headroom at the asserted boundary.
            Assert.True(elapsed <= TimeSpan.FromMilliseconds(2100), $"{mode}: {elapsed}");
            Assert.Equal(25, Items(page).Count);
            Assert.Equal(140, page.Number("total"));
            Assert.Equal(140, page["counts"].Number("not_reviewed"));
            Assert.Equal("Example 026", Items(page)[0]!["entry"].Text("name"));
            Assert.Equal(512, Items(page)[0]!["entry"].Text("location")!.Length);
        }
        var noMatch = await ReadAsync(host, "?scope=appx&search=elsewhere", ct);
        Assert.Empty(Items(noMatch));
        Assert.Equal(0, noMatch.Number("total"));
        var filtered = await ReadAsync(host, "?filter=version_changed&limit=200", ct);
        Assert.Empty(Items(filtered));
        Assert.Equal(140, filtered["counts"].Number("appeared"));
        using var invalid = await host.Client.GetAsync(Route + "?limit=17", ct);
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
    }
}
