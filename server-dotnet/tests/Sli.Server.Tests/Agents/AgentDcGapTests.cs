using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Primitives;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Ingress;
using Sli.Server.Storage.Lifecycle;
using Sli.Server.Tests.Domains;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed class AgentDcGapTests(ITestOutputHelper output)
{
    private const string Channel = "Microsoft-Windows-PowerShell/Operational";
    private static readonly Guid Agent = AdDcImportPerformanceTests.Agent, Host = AdDcImportPerformanceTests.Host;
    private static JsonObject Settings() => JsonNode.Parse("""
        {"source_name":"dc-fixture.example.test","connect_address":"dc-fixture.example.test","policy_revision":"1",
         "batch_size":32,"allow_event_ids":[4104],"channels":{"Security":false,"System":false,"Directory Service":false,
         "Microsoft-Windows-PowerShell/Operational":true,"Microsoft-Windows-TaskScheduler/Operational":false,
         "DNS Server":false,"DFS Replication":false}}
        """)!.AsObject();

    private sealed class Source : IEventLogSource
    {
        public SourceBatch? Batch;
        public SourceBatch Read(string channel, ChannelProgress progress, int limit) => Batch ?? throw new EventLogReadException();
    }

    private readonly DateTimeOffset collectedAt = Iso8601.Truncate(DateTimeOffset.UtcNow);

    private EventRow Row(int id, int kind = 4104, bool large = false) => new(
        $"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-PowerShell'/>" +
        $"<EventID>{kind}</EventID><EventRecordID>{id}</EventRecordID><Channel>{Channel}</Channel>" +
        $"<Computer>dc-fixture.example.test</Computer><TimeCreated SystemTime='{Iso8601.Format(collectedAt.AddSeconds(-30))}'/></System>" +
        $"<EventData><Data Name='Padding'>private-marker-{new string('x', large ? 45 * 1024 : 1)}</Data></EventData></Event>",
        $"private-position-{id}");

    private sealed class Collector(ECDsa key, DateTimeOffset now, bool journalLoss = false)
    {
        private readonly EventCatalog catalog = EventCatalog.Load();
        private CapturedPosition? previous;
        private int seq;
        public SignedPacket Next(SourceBatch? batch, bool reset = false, bool transport = false)
        {
            var settings = Settings();
            if (reset) settings["channel_generations"] = new JsonObject { [Channel] = "changed" };
            var module = new AdDcModule(Host.ToString(), AdDcConfig.Parse(settings, catalog), new Source { Batch = batch }, catalog, journalLoss: journalLoss);
            var sample = module.Collect(previous, now, Channel).Sample!;
            previous = new CapturedPosition(sample.Generation, sample.CursorAfter);
            if (transport) sample = sample with { ContinuityState = "gap" };
            var packet = Packets.Make(new EcdsaPacketSigner(key), Agent.ToString(), ++seq, sample, now);
            AgentAdDcValidator.Validate(packet.Envelope, packet.Payload, AgentAdDcValidator.NormalizePolicy(settings, false),
                AdDcImportPerformanceTests.Source, transport);
            return packet;
        }
    }

    [Theory]
    [InlineData(101, false)]
    [InlineData(120, true)]
    public void PowerShellRetryNeedsAnUnfilteredBoundary(long oldest, bool confirmed)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var collector = new Collector(key, collectedAt, journalLoss: true);
        var time = Iso8601.Format(collectedAt.AddMinutes(-8));
        collector.Next(new([Row(100) with { RecordUtc = time }]));
        var first = new JournalBoundary(oldest, collectedAt.AddMinutes(-1), collectedAt.AddDays(-1));
        var anchor = new ChannelProgress(100, "private-position-100", Host.ToString(), RecordUtc: time);
        var packet = collector.Next(new(Enumerable.Range(151, 5).Select(i => Row(i)).ToArray(), true,
            JournalBoundary.Confirm(anchor, () => first, () => false)));
        var gap = packet.Payload["context"]!["ad_dc"]![JournalBoundary.Capability];
        Assert.Equal(confirmed, gap is not null);
        if (!confirmed) return;
        Assert.Equal(time, gap!["anchor_utc"]!.ToString());
        gap["channel"] = "Security";
        Assert.Throws<ProtocolException>(() => AgentAdDcValidator.Validate(packet.Envelope, packet.Payload,
            AgentAdDcValidator.NormalizePolicy(Settings(), false), AdDcImportPerformanceTests.Source, false));
    }

    [Fact]
    public void Flags_distinguish_equal_spans_and_keep_combined_causes()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var source = new Collector(key, collectedAt);
        static short? Code(SignedPacket p, bool transport = false) => AgentDcGap.ForValidatedPacket(p.Envelope,p.Payload,transport);
        const int ps = 3 << 11;
        Assert.Null(Code(source.Next(new([Row(1)]))));
        Assert.Null(Code(source.Next(new([Row(2, 4103)]))));
        var recovered = source.Next(new([Row(3, 4103)], true));
        var oversized = source.Next(new([Row(4, large: true)]));
        Assert.Equal(recovered.Envelope.LostCount, oversized.Envelope.LostCount);
        Assert.Equal(recovered.Envelope.FilteredCount, oversized.Envelope.FilteredCount);
        Assert.Equal((short)(ps + 4), Code(recovered));
        Assert.Equal((short)(ps + 16), Code(oversized));
        Assert.Equal((short)(ps + 32 + 4 + 8), Code(source.Next(
            new([Row(5, large: true), Row(6, large: true)], true), transport: true), true));
        Assert.Equal((short)(ps + 1), Code(source.Next(null)));
        Assert.Equal((short)(ps + 8), Code(source.Next(new([Row(7)]), transport: true), true));
        Assert.Equal((short)(ps + 2), Code(source.Next(new([Row(1)]), reset: true)));
        Assert.Null(AgentDcGap.ForValidatedPacket(recovered.Envelope with { ModuleId = AgentAdDcValidator.History }, recovered.Payload, false));
        Assert.Null(AgentDcGap.LegacyChannel("{}"));
        Assert.Null(AgentDcGap.LegacyChannel(new string('x', 4097)));
        foreach (var (name, slot) in DcCursor.AllChannels.Select((name, slot) => (name, slot)))
            Assert.Equal(name, AgentDcGap.Channel((short)((slot << 11) | 1)));
        Assert.True(AgentDcGap.Valid(64 << 4,64,64,null));
        Assert.False(AgentDcGap.Valid(65 << 4,0,65,null));
        Assert.False(AgentDcGap.Valid(64 << 4,65,64,null));
        Assert.False(AgentDcGap.Valid(16,0,0,null));
        Assert.False(AgentDcGap.Valid(1,1,0,null));
        Assert.False(AgentDcGap.Valid(6,0,0,null));
        Assert.False(AgentDcGap.Valid(8,0,0,null));
        Assert.Equal(DcCursor.PrintAdmin, AgentDcGap.Channel(26625));
        Assert.True(AgentDcGap.Valid(26625,0,0,null));
        Assert.False(AgentDcGap.Valid((short)((DcCursor.AllChannels.Count << 11) | 1),0,0,null));
        Assert.False(AgentDcGap.Valid(-1,0,0,null));
    }

    private static async Task<object?> Scalar(NpgsqlConnection db, string sql, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand(sql,db);
        return await command.ExecuteScalarAsync(ct);
    }

    private static async Task<JsonElement> History(NpgsqlConnection app, DateTimeOffset now, CancellationToken ct)
    {
        await using var tx = await app.BeginTransactionAsync(ct);
        var parameters = new QueryCollection(new Dictionary<string,StringValues> { ["agent_id"] = Agent.ToString() });
        var value = await AgentDcGapHistory.ReadAsync(app,tx,parameters,new AgentControlAudit(),"session:1",now,ct);
        await tx.CommitAsync(ct);
        Assert.DoesNotContain("private-", value.GetRawText());
        Assert.DoesNotContain("cursor", value.GetRawText());
        Assert.DoesNotContain(Agent.ToString(), value.GetRawText());
        return value;
    }

    private static async Task<JsonElement> Days(NpgsqlConnection app, DateTimeOffset now, CancellationToken ct,
        string? cursor = null)
    {
        await using var tx = await app.BeginTransactionAsync(ct);
        var parameters = new Dictionary<string,StringValues> { ["agent_id"] = Agent.ToString(), ["days"] = "7" };
        if (cursor is not null) parameters["cursor"] = cursor;
        var value = await AgentDcGapHistory.ReadAsync(app, tx, new QueryCollection(parameters),
            new AgentControlAudit(), "session:1", now, ct);
        await tx.CommitAsync(ct);
        return value;
    }

    [Fact]
    public async Task ConfirmedPeriodCommitsWithTheFirstSignedReceiptOnly()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var now = collectedAt;
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var peer = new CertificateRequest("CN=fixture.invalid",key,HashAlgorithmName.SHA256)
            .CreateSelfSigned(now.AddDays(-1),now.AddDays(1));
        await using var db = await fixture.Pg.OpenAsync(ct);
        await AdDcImportPerformanceTests.SeedAsync(db,fixture.Pg.Root,peer,ct,policy: AgentAdDcValidator.NormalizePolicy(Settings(), false));
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        var diagnostics = new AgentIngressDiagnostics(fixture.Pg.Root,NullLogger<AgentIngressDiagnostics>.Instance,TimeProvider.System);
        var limits = AgentInboxLimits.FromEnvironment(_ => null) with { FreeDiskBytes = () => 20L * 1024 * 1024 * 1024 };
        var identity = new Sli.Server.Agents.AgentIdentity(Agent,Host,new string('a',64),"active");
        var collector = new Collector(key, now, journalLoss: true);
        var service = new AgentPacketService(TimeProvider.System, limits, diagnostics);
        async Task Receive(SignedPacket packet, string status, bool abort = false)
        {
            await using var tx = await app.BeginTransactionAsync(ct);
            var result = await service.ReceiveAsync(app, tx, identity, peer, packet.ToJson(), ct);
            Assert.True(status == result["status"]!.ToString(), result["error_code"]?.ToString());
            if (abort) await tx.RollbackAsync(ct); else await tx.CommitAsync(ct);
        }
        var utc = Iso8601.Format(now.AddMinutes(-8));
        await Receive(collector.Next(new([Row(100) with { RecordUtc = utc }])), "committed");
        var loss = new JournalBoundary(120, now.AddMinutes(-1), now.AddDays(-1));
        var packet = collector.Next(new([], true, loss));
        const string count = "select count(*) from public.agent_journal_gaps763";
        await Receive(packet, "committed", abort: true);
        Assert.Equal(0L, await Scalar(db, count, ct));
        await Receive(packet, "committed");
        await Receive(packet, "duplicate");
        await Receive(collector.Next(new([Row(151)], true, loss)), "committed");
        Assert.Equal(1L, await Scalar(db, count, ct));
        Assert.Equal(Host, await Scalar(db, "select host_id from public.agent_journal_gaps763", ct));
        Assert.Equal(Channel, await Scalar(db, "select channel from public.agent_journal_gaps763", ct));
    }

    [Fact]
    public async Task Signed_receipts_survive_upgrade_duplicate_retry_cleanup_and_rollback()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await fixture.RollbackAfterAsync(606,ct);
        var migration = Path.Combine(PostCollectionPostgres.Repository(),"config/postgres_migrations/607_agent_dc_gap.sql");
        var now = collectedAt;
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var peer = new CertificateRequest("CN=fixture.invalid",key,HashAlgorithmName.SHA256)
            .CreateSelfSigned(now.AddDays(-1),now.AddDays(1));
        await using var db = await fixture.Pg.OpenAsync(ct);
        await AdDcImportPerformanceTests.SeedAsync(db,fixture.Pg.Root,peer,ct,policy: AgentAdDcValidator.NormalizePolicy(Settings(), false));
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        var diagnostics = new AgentIngressDiagnostics(fixture.Pg.Root,NullLogger<AgentIngressDiagnostics>.Instance,TimeProvider.System);
        var limits = AgentInboxLimits.FromEnvironment(_ => null) with { FreeDiskBytes = () => 20L * 1024 * 1024 * 1024 };
        var identity = new Sli.Server.Agents.AgentIdentity(Agent,Host,new string('a',64),"active");
        var collector = new Collector(key, now);
        async Task<JsonObject> Receive(SignedPacket packet, string status = "committed", bool abort = false, long? bound = null)
        {
            var service = new AgentPacketService(TimeProvider.System, limits with { AgentBytes = bound ?? long.MaxValue }, diagnostics);
            await using var tx = await app.BeginTransactionAsync(ct);
            var sent = packet.ToJson();
            var result = await service.ReceiveAsync(app,tx,identity,peer,sent,ct);
            Assert.Equal(packet.ToCanonical(),CanonicalJson.Serialize(sent));
            Assert.Equal(packet.Envelope,PacketVerifier.Verify(sent,key));
            Assert.True(status == result["status"]!.ToString(),result["error_code"]?.ToString());
            if (status != "retry_later")
                Assert.True(JsonNode.DeepEquals(AgentReceipt.Make(packet.Envelope,status,null,
                    Iso8601.ParseUtc(result["committed_at_utc"]!.ToString())),result));
            if (abort) await tx.RollbackAsync(ct); else await tx.CommitAsync(ct);
            return result;
        }
        await Receive(collector.Next(new([Row(1)])));
        for (int n = 2; n <= 6; n++) await Receive(collector.Next(new([Row(n,large:true)])));
        var old = await History(app,now.AddMinutes(2),ct);
        Assert.False(old.GetProperty("supported").GetBoolean());
        Assert.Equal(5,Assert.Single(old.GetProperty("items").EnumerateArray()).GetProperty("unknown").GetInt32());
        var unsupported = await Days(app, now.AddMinutes(2), ct);
        Assert.False(unsupported.GetProperty("supported").GetBoolean());
        Assert.Empty(unsupported.GetProperty("items").EnumerateArray());
        Assert.False(unsupported.GetProperty("has_more").GetBoolean());
        Assert.Equal(JsonValueKind.Null, unsupported.GetProperty("next_cursor").ValueKind);
        const string signed = "select jsonb_agg(jsonb_build_array(envelope,receipt,envelope_sha256) order by sequence)::text from sli_agent_receipts";
        var original = await Scalar(db,signed,ct);
        await fixture.Pg.ApplyFileAsync(migration,null,ct);
        Assert.Equal(original,await Scalar(db,signed,ct));
        Assert.Equal(false,await Scalar(db,"select convalidated from pg_constraint where conname='sli_agent_receipts_dc_gap607_check'",ct));
        var legacy = await Days(app, now.AddMinutes(2), ct);
        Assert.True(legacy.GetProperty("supported").GetBoolean());
        Assert.Empty(legacy.GetProperty("items").EnumerateArray());
        Assert.False(legacy.GetProperty("has_more").GetBoolean());
        var packet = collector.Next(new([Row(7,large:true), Row(8,large:true)], true));
        await Receive(packet,"retry_later",bound: 1);
        await Receive(packet,abort:true);
        Assert.Equal(6L,await Scalar(db,"select count(*) from sli_agent_receipts",ct));
        var committed = await Receive(packet);
        var repeated = await Receive(packet,"duplicate");
        committed["status"] = "duplicate";
        Assert.True(JsonNode.DeepEquals(committed,repeated));
        Assert.Equal((short)((3 << 11) + 32 + 4),await Scalar(db,"select dc_gap607 from sli_agent_receipts where sequence=7",ct));
        foreach (var invalid in new[] { "dc_gap607=-1","dc_gap607=0","dc_gap607=6144","dc_gap607=6161","dc_gap607=6150",
            "dc_gap607=6152","dc_gap607=6192","dc_gap607=32","dc_gap607=26625","dc_gap607=7184",
            "envelope=envelope-'lost_count'","envelope=envelope-'filtered_count'","envelope=envelope-'cursor_after'",
            "receipt='{}'", "envelope=envelope || '{\"continuity_state\":\"filtered\"}'" })
        {
            await using var change = new NpgsqlCommand($"update sli_agent_receipts set {invalid} where sequence=7",db);
            var failure = await Assert.ThrowsAsync<PostgresException>(() => change.ExecuteNonQueryAsync(ct));
            Assert.Equal("23514",failure.SqlState);
            Assert.Equal("sli_agent_receipts_dc_gap607_check",failure.ConstraintName);
        }
        var receipt = repeated.DeepClone().AsObject();
        receipt["status"] = "committed";
        long next = (long)(await Scalar(db,"""
            select 1024+octet_length(r.envelope::text)+octet_length(r.receipt::text)+2+i.quota_payload_bytes
            from sli_agent_receipts r join sli_agent_packet_inbox i using(packet_id) where sequence=7
            """,ct))!;
        long pending = (long)(await Scalar(db,"""
            select sum(1024+octet_length(r.envelope::text)+octet_length(r.receipt::text)+i.quota_payload_bytes)::bigint+2
            from sli_agent_receipts r join sli_agent_packet_inbox i using(packet_id)
            """,ct))!;
        await using (var tx = await app.BeginTransactionAsync(ct))
        {
            foreach (long offset in new[] { -1L, 0L })
            {
                var quota = await AgentInboxQuota.AssessAsync(app,tx,packet.Envelope,packet.Payload,[],receipt,
                    limits with { AgentBytes = pending + next + offset },diagnostics,(3 << 11) + 36,ct);
                Assert.Equal(offset == 0 ? null : "agent_inbox_agent_bytes_limit", quota.Code);
                Assert.Equal(offset == 0, quota.Marker.HasValue);
            }
            await tx.RollbackAsync(ct);
        }
        await PostCollectionPostgres.Sql(db,"delete from sli_agent_packet_inbox",ct);
        var report = await History(app,now.AddMinutes(2),ct);
        Assert.True(report.GetProperty("supported").GetBoolean());
        Assert.Equal(7,report.GetProperty("checked_packets").GetInt32());
        var reasons = Assert.Single(report.GetProperty("items").EnumerateArray());
        Assert.Equal(Channel,reasons.GetProperty("channel").GetString());
        Assert.Equal(6,reasons.GetProperty("packets").GetInt32());
        Assert.Equal(5,reasons.GetProperty("unknown").GetInt32());
        Assert.Equal(1,reasons.GetProperty("bookmark_recoveries").GetInt32());
        Assert.Equal(1,reasons.GetProperty("oversized_packets").GetInt32());
        Assert.Equal(2,reasons.GetProperty("oversized_records").GetInt32());
        Assert.Equal(0,(await History(app,now.AddDays(8),ct)).GetProperty("checked_packets").GetInt32());
        var saved = await Scalar(db,signed,ct);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration,".rollback.sql"),null,ct);
        Assert.Equal(saved,await Scalar(db,signed,ct));
        Assert.True(JsonNode.DeepEquals(repeated,await Receive(packet,"duplicate")));
        await fixture.Pg.ApplyFileAsync(migration,null,ct);
        Assert.Equal(6,Assert.Single((await History(app,now.AddMinutes(2),ct)).GetProperty("items").EnumerateArray()).GetProperty("unknown").GetInt32());
        await Receive(collector.Next(null));
        await PostCollectionPostgres.Sql(db,"update sli_agent_receipts set received_at=now()-interval '8 days'",ct);
        using var state = new StorageLifecycleTests.State();
        await using var deletion = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(fixture.Dsn("sli_storage_lifecycle_delete_login")) {
            Options="-c role=adlog_storage_lifecycle_delete" }.ConnectionString);
        var retention = new ReceiptRetention(deletion,state.Files);
        var cutoff = now.UtcDateTime.AddDays(-7);
        var first = await retention.RunAsync(cutoff,Guid.Empty,100,ct);
        Assert.Equal(7,LifecycleJson.Number(first,"deleted_count"));
        Assert.Equal(1L,await Scalar(db,"select count(*) from sli_agent_receipts where dc_gap607 is not null",ct));
        await PostCollectionPostgres.Sql(db,"delete from sli_agent_packet_inbox",ct);
        Assert.Equal(1,LifecycleJson.Number(await retention.RunAsync(cutoff,Guid.Empty,100,ct),"deleted_count"));
        Assert.Equal(0L,await Scalar(db,"select count(*) from sli_agent_receipts",ct));
        Assert.DoesNotContain("dc_gap607",(string)(await Scalar(db,"select receipt_summary::text from sli_agents",ct))!);
    }

    [Fact]
    public async Task Private_history_enforces_permissions_server_windows_and_index_bound()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        string viewer = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
        await using (var seed = new NpgsqlCommand("""
            insert into sli_agents(id,host_id,key_fingerprint,assigned_modules,packet_expiry) values
            (@agent,@host,repeat('1',64),'["sli.windows.ad-dc"]',
             jsonb_build_object('sli.windows.ad-dc', jsonb_build_object('data_gap', jsonb_build_object(
              'to_utc', to_char((now()-interval '1 day') at time zone 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"')))));
            with v as (insert into auth_users(username,password_hash,role) values ('gap-viewer','synthetic','viewer') returning id)
            insert into auth_sessions(user_id,token_hash,expires_at) select id,@hash,now()+interval '1 hour' from v;
            insert into sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt,received_at)
            select @agent,'sli.windows.ad-dc',n,gen_random_uuid(),repeat('3',64),
                case when n=1 then '{"continuity_state":"gap"}'::jsonb else '{"continuity_state":"filtered"}'::jsonb end,
                '{"status":"committed"}',now()-case when n=1 then interval '1 day' else n*interval '100 milliseconds' end
                from generate_series(1,24000) n;
            analyze sli_agent_receipts;
            """, db))
        {
            seed.Parameters.AddWithValue("agent",Agent);
            seed.Parameters.AddWithValue("host",Host);
            seed.Parameters.AddWithValue("hash",Convert.ToHexStringLower(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(viewer))));
            await seed.ExecuteNonQueryAsync(ct);
        }
        string query = AgentDcGapHistory.Query(true);
        Assert.DoesNotContain("sli_agent_packet_inbox",query);
        await using (var plan = new NpgsqlCommand("explain (analyze, buffers, format json) " + query,db))
        {
            var end = DateTime.UtcNow;
            plan.Parameters.AddWithValue("agent",Agent);
            plan.Parameters.AddWithValue("start",end.AddMinutes(-20));
            plan.Parameters.AddWithValue("end",end);
            string text = (string)(await plan.ExecuteScalarAsync(ct))!;
            Assert.Contains("sli_agent_receipts_collection_health",text);
            Assert.DoesNotContain("Seq Scan",text);
            output.WriteLine("24,000 receipts, 6,000 checked, time (ms) {0}",JsonNode.Parse(text)![0]!["Execution Time"]!);
        }
        var token = await fixture.SeedOwnerAsync(ct);
        using var host = new WebApplicationFactory<Program>().WithWebHostBuilder(SafeTestEnvironment.ConfigureApiHost)
            .WithWebHostBuilder(builder => builder.ConfigureLogging(logs => logs.ClearProviders())
                .ConfigureAppConfiguration((_,settings) => settings.AddInMemoryCollection(new Dictionary<string,string?>
                {
                    ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user"),
                    ["Sli:AuthRequired"] = "1", ["Sli:AuthAllowInsecureHttp"] = "1", ["Sli:OwnerSetup"] = "0",
                    ["Sli:ProjectRoot"] = PostCollectionPostgres.Repository(),
                    ["Sli:DataDirectory"] = Path.Combine(fixture.Pg.Root,"app-data")
                })));
        host.UseKestrel(options => options.Listen(IPAddress.Loopback, 0));
        host.StartServer();
        string address = Assert.Single(host.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses);
        using var client = new HttpClient(new HttpClientHandler { UseCookies = false, AllowAutoRedirect = false, UseProxy = false }) { BaseAddress = new Uri(address) };
        async Task<JsonNode> Get(string? cookie, HttpStatusCode status = HttpStatusCode.OK, string extra = "", Guid? id = null)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get,AgentDcGapHistory.Path + "?agent_id=" + (id ?? Agent) + extra);
            if (cookie is not null) request.Headers.Add("Cookie","adlog_session=" + cookie);
            using var response = await client.SendAsync(request,ct);
            Assert.Equal(status,response.StatusCode);
            if (status == HttpStatusCode.OK) Assert.True(response.Headers.CacheControl?.NoStore);
            return JsonNode.Parse(await response.Content.ReadAsStringAsync(ct))!;
        }
        await Get(null,HttpStatusCode.Unauthorized);
        await Get(viewer,HttpStatusCode.Forbidden);
        await Get(token,HttpStatusCode.BadRequest,"&minutes=1440");
        await Get(token,HttpStatusCode.BadRequest,"&agent_id=" + Agent);
        await Get(token,HttpStatusCode.BadRequest,"&before=1999-01-01T12:00:00Z");
        await Get(token,HttpStatusCode.BadRequest,"&unexpected=1");
        Assert.Equal(0L,await Scalar(db,"select count(*) from sli_agent_audit where action='agent_list'",ct));
        var current = await Get(token);
        Assert.True(current["capped"]!.GetValue<bool>());
        Assert.Equal(AgentDcGapHistory.Limit,current["checked_packets"]!.GetValue<int>());
        var earlier = await Get(token,extra:"&before=" + Uri.EscapeDataString(current["suggested_end_utc"]!.ToString()));
        Assert.False(earlier["capped"]!.GetValue<bool>());
        Assert.Equal(1,earlier["checked_packets"]!.GetValue<int>());
        Assert.Equal(1,earlier["items"]![0]!["unknown"]!.GetValue<int>());
        Assert.Null(earlier["items"]![0]!["channel"]);
        var shortWindow = await Get(token,extra:"&minutes=5");
        Assert.False(shortWindow["capped"]!.GetValue<bool>());
        Assert.Empty(shortWindow["items"]!.AsArray());
        Assert.Equal(3L,await Scalar(db,"select count(*) from sli_agent_audit where action='agent_list' and details='{}'",ct));
        await PostCollectionPostgres.Sql(db,"insert into sli_agents(id,host_id,key_fingerprint) values(gen_random_uuid(),gen_random_uuid(),repeat('a',64))",ct);
        await Get(token,HttpStatusCode.NotFound,id:(Guid)(await Scalar(db,"select id from sli_agents where key_fingerprint=repeat('a',64)",ct))!);
    }

    private static IEnumerable<JsonElement> PlanNodes(JsonElement plan)
    {
        yield return plan;
        if (!plan.TryGetProperty("Plans", out var children)) yield break;
        foreach (var child in children.EnumerateArray())
            foreach (var node in PlanNodes(child))
                yield return node;
    }

    [Fact]
    public async Task Gap_list_index_upgrades_759_and_rolls_back_without_changing_receipts()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await fixture.RollbackAfterAsync(759, ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        const string version = "select max(version) from public.schema_migrations";
        const string indexed = "select to_regclass('public.sli_agent_receipts_dc_gap_list760') is not null";
        Assert.Equal(759, await Scalar(db, version, ct));
        Assert.Equal(false, await Scalar(db, indexed, ct));
        await SeedTiedGaps(db, Iso8601.Truncate(DateTimeOffset.UtcNow), ct);
        const string receipts = "select jsonb_agg(to_jsonb(r) order by sequence)::text from public.sli_agent_receipts r";
        var original = await Scalar(db, receipts, ct);
        var migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/760_agent_dc_gap_list.sql");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(760, await Scalar(db, version, ct));
        Assert.Equal(true, await Scalar(db, indexed, ct));
        Assert.Equal(original, await Scalar(db, receipts, ct));
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        Assert.Equal(759, await Scalar(db, version, ct));
        Assert.Equal(false, await Scalar(db, indexed, ct));
        Assert.Equal(original, await Scalar(db, receipts, ct));
    }

    internal static async Task SeedTiedGaps(NpgsqlConnection db, DateTimeOffset receivedAt, CancellationToken ct)
    {
        await using var seed = new NpgsqlCommand("""
            insert into sli_agents(id,host_id,key_fingerprint,assigned_modules) values
            (@agent,@host,repeat('2',64),'["sli.windows.ad-dc"]');
            insert into sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt,received_at,dc_gap607)
            select @agent,'sli.windows.ad-dc',n,gen_random_uuid(),repeat('3',64),
                jsonb_build_object('module_id','sli.windows.ad-dc','channel','ad-dc','continuity_state','gap',
                    'record_count',1,'filtered_count',0,'lost_count',0,
                    'cursor_after',jsonb_build_object('strategy','bookmark','token','{"channels":{"Security":{}},"next":1}')),
                '{"status":"committed"}'::jsonb,@received,@code
            from generate_series(1,101) n;
            """, db);
        seed.Parameters.AddWithValue("agent", Agent);
        seed.Parameters.AddWithValue("host", Host);
        seed.Parameters.AddWithValue("received", receivedAt.UtcDateTime);
        seed.Parameters.AddWithValue("code", (short)AgentDcGap.Transport);
        await seed.ExecuteNonQueryAsync(ct);
    }

    [Fact]
    public async Task Days_history_pages_101_tied_gaps_even_if_the_boundary_is_deleted()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        var now = Iso8601.Truncate(DateTimeOffset.UtcNow);
        var received = now.AddDays(-1);
        await SeedTiedGaps(db, received, ct);
        var expected = (Guid[])(await Scalar(db, "select array_agg(packet_id order by packet_id desc) from sli_agent_receipts", ct))!;
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        var first = await Days(app, now, ct);
        var ids = first.GetProperty("items").EnumerateArray().Select(item => item.GetProperty("packet_id").GetGuid()).ToArray();
        Assert.Equal(expected[..100], ids);
        Assert.True(first.GetProperty("has_more").GetBoolean());
        var cursor = first.GetProperty("next_cursor").GetString();
        Assert.Equal($"{Iso8601.Format(received)}|{ids[^1]:D}", cursor);
        var second = await Days(app, now, ct, cursor);
        Assert.Equal(expected[100], Assert.Single(second.GetProperty("items").EnumerateArray()).GetProperty("packet_id").GetGuid());
        Assert.False(second.GetProperty("has_more").GetBoolean());
        Assert.Equal(JsonValueKind.Null, second.GetProperty("next_cursor").ValueKind);

        await using (var delete = new NpgsqlCommand("delete from sli_agent_receipts where packet_id=@id", db))
        {
            delete.Parameters.AddWithValue("id", ids[^1]);
            Assert.Equal(1, await delete.ExecuteNonQueryAsync(ct));
        }
        var afterDelete = await Days(app, now, ct, cursor);
        Assert.Equal(expected[100], Assert.Single(afterDelete.GetProperty("items").EnumerateArray()).GetProperty("packet_id").GetGuid());

        var exact = await Days(app, now, ct);
        Assert.Equal(100, exact.GetProperty("items").GetArrayLength());
        Assert.False(exact.GetProperty("has_more").GetBoolean());
        Assert.Equal(JsonValueKind.Null, exact.GetProperty("next_cursor").ValueKind);
    }

    [Fact]
    public async Task Days_history_reads_only_coded_gaps_among_20000_ordinary_receipts()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        string viewer = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
        var now = Iso8601.Truncate(DateTimeOffset.UtcNow);
        var gapAObserved = now.AddHours(-25);
        var gapAReceived = now.AddHours(-24);
        var tieAt = now.AddDays(-3);
        var gapBReceived = now.AddDays(-8);
        var gapAPacket = Guid.Parse("11111111-1111-4111-8111-111111111111");
        var gapBPacket = Guid.Parse("22222222-2222-4222-8222-222222222222");
        var tieLowPacket = Guid.Parse("00000000-0000-4000-8000-0000000000aa");
        var tieHighPacket = Guid.Parse("ffffffff-ffff-4fff-8fff-ffffffffffaa");

        string gapAEnvelope = JsonSerializer.Serialize(new {
            module_id = "sli.windows.ad-dc",
            channel = "ad-dc",
            continuity_state = "gap",
            observed_at_utc = Iso8601.Format(gapAObserved),
            record_count = 0,
            filtered_count = 1,
            lost_count = (long?)null,
            cursor_after = new { strategy = "bookmark", token = "{\"channels\":{\"Microsoft-Windows-PowerShell/Operational\":{}},\"next\":4}" },
        });
        string gapBEnvelope = JsonSerializer.Serialize(new {
            module_id = "sli.windows.ad-dc",
            channel = "ad-dc",
            continuity_state = "gap",
            record_count = 0,
            filtered_count = 0,
            lost_count = (long?)null,
            cursor_after = new { strategy = "bookmark", token = "{\"channels\":{\"Security\":{}},\"next\":1}" },
        });
        string tieGapEnvelope = JsonSerializer.Serialize(new {
            module_id = "sli.windows.ad-dc",
            channel = "ad-dc",
            continuity_state = "gap",
            record_count = 1,
            filtered_count = 0,
            lost_count = 0,
            cursor_after = new { strategy = "bookmark", token = "{\"channels\":{\"Security\":{}},\"next\":1}" },
        });

        await using (var seed = new NpgsqlCommand("""
            insert into sli_agents(id,host_id,key_fingerprint,assigned_modules) values
            (@agent,@host,repeat('2',64),'["sli.windows.ad-dc"]');
            with v as (insert into auth_users(username,password_hash,role) values ('gap-days-viewer','synthetic','viewer') returning id)
            insert into auth_sessions(user_id,token_hash,expires_at) select id,@hash,now()+interval '1 hour' from v;

            insert into sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt,received_at)
            select @agent,'sli.windows.ad-dc',30000+n,gen_random_uuid(),repeat('3',64),
                '{"continuity_state":"filtered"}'::jsonb,'{"status":"committed"}'::jsonb,
                @now - n * interval '30 seconds'
            from generate_series(1,20000) n;

            -- Gap A (1 day ago, PowerShell, bookmark_recovered + 1 oversized record, explicit observed_at_utc).
            insert into sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt,received_at,dc_gap607)
            values (@agent,'sli.windows.ad-dc',7000,@gap_a_packet,repeat('4',64),@gap_a_env::jsonb,'{"status":"committed"}'::jsonb,@gap_a_at,@gap_a_code);

            insert into sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt,received_at,dc_gap607)
            values
                (@agent,'sli.windows.ad-dc',8001,@tie_high_packet,repeat('5',64),@tie_env::jsonb,'{"status":"committed"}'::jsonb,@tie_at,@tie_code),
                (@agent,'sli.windows.ad-dc',8002,@tie_low_packet,repeat('5',64),@tie_env::jsonb,'{"status":"committed"}'::jsonb,@tie_at,@tie_code);

            -- Gap B (8 days ago, Security read_error, no observed_at_utc): visible in 30d only, not in 7d.
            insert into sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt,received_at,dc_gap607)
            values (@agent,'sli.windows.ad-dc',20000,@gap_b_packet,repeat('7',64),@gap_b_env::jsonb,'{"status":"committed"}'::jsonb,@gap_b_at,@gap_b_code);

            analyze sli_agent_receipts;
            """, db))
        {
            seed.Parameters.AddWithValue("agent", Agent);
            seed.Parameters.AddWithValue("host", Host);
            seed.Parameters.AddWithValue("hash", Convert.ToHexStringLower(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(viewer))));
            seed.Parameters.AddWithValue("now", now.UtcDateTime);
            seed.Parameters.AddWithValue("gap_a_packet", gapAPacket);
            seed.Parameters.AddWithValue("gap_a_env", gapAEnvelope);
            seed.Parameters.AddWithValue("gap_a_at", gapAReceived.UtcDateTime);
            seed.Parameters.AddWithValue("gap_a_code", (short)((3 << 11) | AgentDcGap.Recovered | (1 << 4)));
            seed.Parameters.AddWithValue("tie_high_packet", tieHighPacket);
            seed.Parameters.AddWithValue("tie_low_packet", tieLowPacket);
            seed.Parameters.AddWithValue("tie_env", tieGapEnvelope);
            seed.Parameters.AddWithValue("tie_at", tieAt.UtcDateTime);
            seed.Parameters.AddWithValue("tie_code", (short)AgentDcGap.Transport);
            seed.Parameters.AddWithValue("gap_b_packet", gapBPacket);
            seed.Parameters.AddWithValue("gap_b_env", gapBEnvelope);
            seed.Parameters.AddWithValue("gap_b_at", gapBReceived.UtcDateTime);
            seed.Parameters.AddWithValue("gap_b_code", (short)AgentDcGap.ReadError);
            await seed.ExecuteNonQueryAsync(ct);
        }

        // Verify index-bounded plans for both initial and continuation queries.
        foreach (bool hasCursor in new[] { false, true })
        {
            string query = AgentDcGapHistory.ListQuery(hasCursor);
            await using var plan = new NpgsqlCommand("explain (analyze, buffers, format json) " + query, db);
            plan.Parameters.AddWithValue("agent", Agent);
            plan.Parameters.AddWithValue("start", now.AddDays(-7).UtcDateTime);
            plan.Parameters.AddWithValue("end", now.UtcDateTime);
            if (hasCursor)
            {
                plan.Parameters.AddWithValue("cursor_at", tieAt.UtcDateTime);
                plan.Parameters.AddWithValue("cursor_packet", tieHighPacket);
            }
            string text = (string)(await plan.ExecuteScalarAsync(ct))!;
            using var result = JsonDocument.Parse(text);
            var nodes = PlanNodes(result.RootElement[0].GetProperty("Plan")).ToArray();
            var scan = Assert.Single(nodes, node => node.TryGetProperty("Index Name", out var index)
                && index.GetString() == "sli_agent_receipts_dc_gap_list760");
            Assert.Equal(hasCursor ? 1d : 3d, scan.GetProperty("Actual Rows").GetDouble());
            Assert.DoesNotContain(nodes, node => node.GetProperty("Node Type").GetString() == "Seq Scan");
            Assert.DoesNotContain(nodes, node => node.TryGetProperty("Rows Removed by Filter", out var removed)
                && removed.GetDouble() > 0);
        }

        var token = await fixture.SeedOwnerAsync(ct);
        using var host = new WebApplicationFactory<Program>().WithWebHostBuilder(SafeTestEnvironment.ConfigureApiHost)
            .WithWebHostBuilder(builder => builder.ConfigureLogging(logs => logs.ClearProviders())
                .ConfigureAppConfiguration((_, settings) => settings.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user"),
                    ["Sli:AuthRequired"] = "1", ["Sli:AuthAllowInsecureHttp"] = "1", ["Sli:OwnerSetup"] = "0",
                    ["Sli:ProjectRoot"] = PostCollectionPostgres.Repository(),
                    ["Sli:DataDirectory"] = Path.Combine(fixture.Pg.Root, "app-data")
                })));
        host.UseKestrel(options => options.Listen(IPAddress.Loopback, 0));
        host.StartServer();
        string address = Assert.Single(host.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses);
        using var client = new HttpClient(new HttpClientHandler { UseCookies = false, AllowAutoRedirect = false, UseProxy = false }) { BaseAddress = new Uri(address) };
        async Task<JsonNode> Get(string? cookie, HttpStatusCode status = HttpStatusCode.OK, string extra = "", Guid? id = null)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, AgentDcGapHistory.Path + "?agent_id=" + (id ?? Agent) + extra);
            if (cookie is not null) request.Headers.Add("Cookie", "adlog_session=" + cookie);
            using var response = await client.SendAsync(request, ct);
            Assert.Equal(status, response.StatusCode);
            if (status == HttpStatusCode.OK) Assert.True(response.Headers.CacheControl?.NoStore);
            return JsonNode.Parse(await response.Content.ReadAsStringAsync(ct))!;
        }

        // Auth and strict query parameter validation.
        await Get(null, HttpStatusCode.Unauthorized, "&days=7");
        await Get(viewer, HttpStatusCode.Forbidden, "&days=7");
        foreach (string bad in new[] {
            "&days=14", "&days=0", "&days=", "&days=7&days=30",
            "&days=7&minutes=20", "&days=7&before=" + Uri.EscapeDataString(Iso8601.Format(now)),
            "&minutes=5&to=" + Uri.EscapeDataString(Iso8601.Format(now)),
            "&minutes=5&cursor=" + Uri.EscapeDataString($"{Iso8601.Format(now)}|{gapAPacket:D}"),
            "&days=7&cursor=invalid",
            "&days=7&to=1999-01-01T00:00:00Z",
            "&days=7&unexpected=1",
        })
        {
            await Get(token, HttpStatusCode.BadRequest, bad);
        }
        Assert.Equal(0L, await Scalar(db, "select count(*) from sli_agent_audit where action='agent_list'", ct));

        var page = await Get(token, extra: "&days=7");
        Assert.Equal(7, page["days"]!.GetValue<int>());
        Assert.True(page["supported"]!.GetValue<bool>());
        Assert.False(page["has_more"]!.GetValue<bool>());
        Assert.Null(page["next_cursor"]);
        var seen7 = page["items"]!.AsArray().Select(item => item!).ToArray();
        var ids7 = seen7.Select(item => Guid.Parse(item["packet_id"]!.ToString())).ToList();
        Assert.Equal(new[] { gapAPacket, tieHighPacket, tieLowPacket }, ids7);
        Assert.Equal(Iso8601.Format(gapAObserved), seen7[0]["observed_at_utc"]!.ToString());
        Assert.Equal(Channel, seen7[0]["channel"]!.ToString());
        Assert.True(seen7[0]["bookmark_recovered"]!.GetValue<bool>());
        Assert.Equal(1, seen7[0]["oversized_records"]!.GetValue<int>());
        Assert.False(seen7[0]["read_error"]!.GetValue<bool>());
        Assert.True(seen7[1]["transport_gap"]!.GetValue<bool>());
        Assert.True(seen7[2]["transport_gap"]!.GetValue<bool>());

        page = await Get(token, extra: "&days=30");
        Assert.False(page["has_more"]!.GetValue<bool>());
        Assert.Null(page["next_cursor"]);
        var seen30 = page["items"]!.AsArray().Select(item => item!).ToArray();
        var ids30 = seen30.Select(item => Guid.Parse(item["packet_id"]!.ToString())).ToList();
        Assert.Equal(new[] { gapAPacket, tieHighPacket, tieLowPacket, gapBPacket }, ids30);
        Assert.Null(seen30[3]["observed_at_utc"]);
        Assert.Equal("Security", seen30[3]["channel"]!.ToString());
        Assert.True(seen30[3]["read_error"]!.GetValue<bool>());

        // Non-DC agent returns 404.
        await PostCollectionPostgres.Sql(db, "insert into sli_agents(id,host_id,key_fingerprint) values(gen_random_uuid(),gen_random_uuid(),repeat('b',64))", ct);
        await Get(token, HttpStatusCode.NotFound, "&days=7", (Guid)(await Scalar(db, "select id from sli_agents where key_fingerprint=repeat('b',64)", ct))!);
    }
}
