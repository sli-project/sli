using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Consumer;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Ingress;
using Sli.Server.Agents.Registry;
using Sli.Server.Infrastructure;
using Sli.Server.Storage.Lifecycle;
using Sli.Server.Tests.Semantic;
using Xunit;

namespace Sli.Server.Tests.Agents;

[Collection("Semantic producer environment")]
public sealed class AgentPacketReportPostgresTests(ITestOutputHelper output)
{
    private const string Intake = "/api/v1/agent/packets";
    private const int EventRecordId = 23;
    internal const int EventKind = 4720;
    private const string ParticipantSid = "S-1-5-21-100000001-200000002-300000003-1101";

    [Fact]
    public Task Signed_AD_packet_reaches_the_journal_once_and_disabled_modules_leave_no_receipt()
        => VerifySignedPacketsAsync(WorkstationScenario.Reports);

    [Fact]
    public Task Signed_200_workstations_keep_exact_journal_accounting_on_413()
        => VerifySignedPacketsAsync(WorkstationScenario.LoadOn413);

    [Fact]
    public Task Signed_workstation_replay_before_the_hot_cutoff_is_quarantined_without_changing_history()
        => VerifySignedPacketsAsync(WorkstationScenario.Retirement);

    [Fact]
    public Task SignedAdminEventsReachTheJournalAndStationCard()
        => VerifySignedPacketsAsync(WorkstationScenario.Admin);

    private enum WorkstationScenario { Reports, LoadOn413, Retirement, Admin }

    private async Task VerifySignedPacketsAsync(WorkstationScenario scenario)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: scenario == WorkstationScenario.Admin ? null : 409);
        string root = PostCollectionPostgres.Repository();
        var prerequisites = MigrationDirectory.Read(410).Where(migration => migration.Version < 413).ToArray();
        Assert.Equal(new[] { 410, 411, 412 }, prerequisites.Select(migration => migration.Version));
        if (scenario != WorkstationScenario.Admin)
            foreach (var migration in prerequisites) await fixture.Pg.ApplyFileAsync(migration.Path, null, ct);
        string upgrade = Path.Combine(root, "config/postgres_migrations/413_workstation_journal_admission.sql");
        using var environment = new SemanticProducerPostgresTests.Admission(mode: null);
        environment.Set("ADLOG_POSTGRES_IMPORT_QUEUE_LOCK", Path.Combine(fixture.Pg.Root, "post-collection.lock"));
        environment.Set("SLI_PLUGIN_RUNTIME_DIR", null);
        environment.Set("SLI_PLUGIN_LOCK_DIR", null);
        environment.Set("SLI_CORE_JOB_WORKSTATIONS_PROJECTION", null);
        environment.Set(Sli.Server.Agents.Radius.RadiusAccountingMode.EnabledSetting, "0");
        var token = await fixture.SeedOwnerAsync(ct);
        using var certificates = new WriteSqlPostgresTests.Certificates();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var agent = AdDcImportPerformanceTests.Agent;
        var hostId = AdDcImportPerformanceTests.Host;
        var source = AdDcImportPerformanceTests.Source;
        var certificateRequest = new CertificateRequest("CN=synthetic.example.test", key, HashAlgorithmName.SHA256);
        using var peer = certificates.Ca.Issue(certificateRequest, agent, hostId);
        string trustPath = Path.Combine(fixture.Pg.Root, "synthetic-agent-trust.txt");
        await File.WriteAllTextAsync(trustPath, certificates.Root.ExportCertificatePem() + "\n" + certificates.Issuer.ExportCertificatePem(), ct);
        // Program validates installed settings before WebApplicationFactory adds its overrides.
        environment.Set("ConnectionStrings__Sli", fixture.Dsn("adlog_user"));
        environment.Set("Sli__AgentMtlsCaFile", trustPath);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await AdDcImportPerformanceTests.SeedAsync(owner, fixture.Pg.Root, peer, ct, Convert.ToHexStringLower(SHA256.HashData(key.ExportSubjectPublicKeyInfo())));
        var settings = new Dictionary<string, string?> {
            ["Sli:TrustedProxies"] = "",
            ["Sli:AuthRequired"] = "1",
            ["Sli:AllowUnauthenticated"] = "0",
            ["Sli:OwnerSetup"] = "0",
            ["Sli:ProjectRoot"] = root,
            ["Sli:DataDirectory"] = Path.Combine(fixture.Pg.Root, "data-runtime"),
            ["Sli:LogDirectory"] = Path.Combine(fixture.Pg.Root, "logs-runtime"),
            ["Sli:Storage:ArchiveRoot"] = fixture.Pg.Root,
            ["Sli:Storage:HistoryReadMode"] = "primary",
            ["urls"] = "http://127.0.0.1:0"
        };
        using var app = new WebApplicationFactory<Program>().WithWebHostBuilder(builder => builder
            .UseTestServer()
            .ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(settings))
            .ConfigureLogging(logging => logging.ClearProviders())
            .ConfigureServices(services => {
                services.RemoveAll<IHostedService>();
                services.AddSingleton(certificates.Ca);
            }));

        // TestServer supplies the transport peer. The route still validates the
        // certificate chain, registry binding, pack signature and receipt.
        HttpClient Client(X509Certificate2? certificate = null, IPAddress? address = null) => new(app.Server.CreateHandler(context => {
            context.Features.Get<IHttpRequestFeature>()!.RawTarget = context.Request.Path + context.Request.QueryString;
            context.Connection.ClientCertificate = certificate;
            if (address is not null) context.Connection.RemoteIpAddress = address;
        })) { BaseAddress = new Uri("https://localhost") };
        using var client = Client();
        using var agentClient = Client(peer);
        using var analyst = Client();
        analyst.DefaultRequestHeaders.Add("Cookie", "adlog_session=" + token);

        var now = Iso8601.Truncate(DateTimeOffset.UtcNow);
        var eventTime = now.AddMinutes(-1);
        var sample = CaptureSample(now, source, hostId);
        var signer = new EcdsaPacketSigner(key);
        var packet = Packets.Make(signer, agent.ToString("D"), 1, sample, now);
        string report = $"/api/v2/reports/events.journal/data?period=custom&from={eventTime.AddMinutes(-1).UtcDateTime:O}&to={now.AddMinutes(1).UtcDateTime:O}";
        string approvedCatalog = Path.Combine(root, "config", "event_catalog.json");
        string catalog = approvedCatalog;
        if (scenario == WorkstationScenario.Reports)
        {
            catalog = Path.Combine(fixture.Pg.Root, "event_catalog.json");
            // The actual v8 catalog shipped before DC audit descriptors v9.
            string previous = Path.Combine(root, "server-dotnet/tests/Sli.Server.Tests/Agents/fixtures/event-catalog-v8.json.gz");
            await using var file = File.OpenRead(previous);
            await using var archived = new GZipStream(file, CompressionMode.Decompress);
            await using var installed = File.Create(catalog);
            await archived.CopyToAsync(installed, ct);
        }
        await using var runtime = new DirectAdDcRuntime(NpgsqlDataSource.Create(fixture.Dsn("sli_storage_login")), catalog);
        var connections = app.Services.GetRequiredService<IPostgresConnectionFactory>();
        var consumer = new AgentWorkstationInboxConsumer(connections, runtime);

        if (scenario == WorkstationScenario.Admin)
        {
            const string machine = "ws-admin";
            using var wsKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var (ws, host, certificate, policy) = await EnrollPackagedWorkstationAsync(fixture, owner, certificates.Ca, wsKey, machine, ct);
            using var stationCertificate = certificate;
            using var station = Client(stationCertificate);
            const string actor = "fixture-admin";
            const string provider = "Microsoft-Windows-Security-Auditing";
            const string sid = "S-1-5-21-100000001-200000002-300000003-1139";
            EventRow Native(int kind, int record, string computer, string fields, bool defender = false) => new($"""
                <Event xmlns="{EventXml.Namespace}"><System><Provider Name="{(defender ? WorkstationDefender.Provider : provider)}"/>
                <EventID>{kind}</EventID><EventRecordID>{record}</EventRecordID>
                <TimeCreated SystemTime="{Iso8601.Format(eventTime)}"/><Channel>{(defender ? WorkstationDefender.Channel : "Security")}</Channel>
                <Computer>{computer}</Computer><Security UserID="{sid}"/></System><EventData>
                {(defender ? "" : $"<Data Name='SubjectUserName'>{actor}</Data>")}{fields}</EventData></Event>
                """, $"bookmark-{record}");
            int[] security = [4720,4722,4725,4726,4781,4697,4698,4699,4700,4701,4702];
            int[] protection = [5001,5004,5007,5010,5012];
            EventRow Security(int code, int index) => Native(code, index+1, machine, code switch
            {
                4697 => "<Data Name='ServiceName'>FixtureService</Data>",
                >=4698 and <=4702 => @"<Data Name='TaskName'>\FixtureTask</Data>",
                4781 => "<Data Name='TargetDomainName'>ws-admin</Data><Data Name='OldTargetUserName'>local</Data><Data Name='NewTargetUserName'>renamed</Data>",
                _ => "<Data Name='TargetDomainName'>ws-admin</Data><Data Name='TargetUserName'>local</Data>"
            });
            var wsSigner = new EcdsaPacketSigner(wsKey);
            var first = new WorkstationsModule(host.ToString("D"), policy, new PackagedWorkstationLog(security.Select(Security).ToArray()))
                .Collect(null, now, "Security").Sample!;
            var system = new WorkstationsModule(host.ToString("D"), policy, new PackagedWorkstationLog([]))
                .Collect(new(first.Generation, first.CursorAfter), now, "System").Sample!;
            const string exclusion = @"HKLM\Defender\Exclusions\Paths\C:\Fixture = 0x0";
            const string disabled = @"HKLM\Defender\Real-Time Protection\DisableRealtimeMonitoring = 0x1";
            var changes = protection.Select((code,i) => Native(code,i+1,machine,
                code == 5007 ? $"<Data Name='New Value'>{exclusion}</Data>" : "", true))
                .Append(Native(5007,6,machine,$"<Data Name='Old Value'>{exclusion}</Data>", true))
                .Append(Native(5007,7,machine,$"<Data Name='New Value'>{disabled}</Data>", true));
            var second = new WorkstationsModule(host.ToString("D"), policy, new PackagedWorkstationLog(changes.ToArray()))
                .Collect(new(system.Generation, system.CursorAfter), now, WorkstationDefender.Channel).Sample!;
            var dcConfig = AgentAdDcValidator.NormalizePolicy(new JsonObject {
                ["source_name"] = source, ["connect_address"] = source,
                ["channels"] = new JsonObject { ["Security"] = true, ["System"] = true, ["Directory Service"] = true }
            }, false);
            var dcCatalog = EventCatalog.Load();
            var shares = new AdDcModule(hostId.ToString("D"), AdDcConfig.Parse(dcConfig,dcCatalog),
                new PackagedWorkstationLog(DcAuditPlan.ShareIds.Select((code,i) => Native(code,i+1,source,
                    @"<Data Name='ShareName'>\\*\Fixture</Data><Data Name='ShareLocalPath'>C:\Fixture</Data>")).ToArray()), dcCatalog)
                .Collect(null,now,"Security").Sample!;
            foreach (var (http, signed) in new[] {
                (station, Packets.Make(wsSigner, ws.ToString("D"), 1, first, now)),
                (station, Packets.Make(wsSigner, ws.ToString("D"), 2, system, now)),
                (station, Packets.Make(wsSigner, ws.ToString("D"), 3, second, now)),
                (agentClient, Packets.Make(signer, agent.ToString("D"), 1, shares, now)) })
            {
                var admitted = await PostAsync(http, signed, ct);
                Assert.True(admitted["status"]?.ToString() == "committed", signed.Envelope.ModuleId + " " + signed.Envelope.Sequence + ": " + admitted.ToJsonString());
                var imported = await consumer.RunOnceAsync(10, ct);
                Assert.True(imported.Imported == 1, string.Join(", ", imported.PendingReasons));
            }
            await using var check = new NpgsqlCommand("""
                select count(*) from event_hot where event_kind in (5142,5143,5144)
                and fields->>'ShareLocalPath'='C:\Fixture' and fields->>'ShareName'='\\*\Fixture'
                """, owner);
            Assert.Equal(3L, await check.ExecuteScalarAsync(ct));
            string detailPath = $"/api/v2/reports/workstations.overview/rows/{ws:D}/detail?period=custom&from={eventTime.AddMinutes(-1).UtcDateTime:O}&to={now.AddMinutes(1).UtcDateTime:O}";
            foreach (string language in new[] { "en", "ru" })
            {
                analyst.DefaultRequestHeaders.AcceptLanguage.Clear();
                analyst.DefaultRequestHeaders.AcceptLanguage.ParseAdd(language);
                var journal = (await GetReportAsync(analyst, report + "&view=all&collapse=off", ct))["items"]!.AsArray();
                var stationDetail = (await GetReportAsync(analyst, detailPath + "&detail_part=events", ct))["detail"]!;
                var card = stationDetail["events"]!["items"]!.AsArray();
                var activity = (await GetReportAsync(analyst, detailPath + "&detail_part=activity", ct))["detail"]!["activity"]!;
                var notable = activity["notable"]!.AsArray();
                foreach (string action in new[] { "created", "enabled", "disabled", "renamed", "deleted" })
                {
                    var fact = Assert.Single(notable, item => item?["fact"]?.ToString() == "local_account_" + action)!;
                    Assert.Equal(actor, fact["initiator"]?.ToString());
                    Assert.Contains(action == "renamed" ? "renamed" : "local", fact["object"]?.ToString());
                }
                foreach (int code in security.Concat(protection).Concat(DcAuditPlan.ShareIds))
                {
                    bool defender = protection.Contains(code);
                    var identity = new JsonObject { ["event_id"] = code, ["channel"] = defender ? WorkstationDefender.Channel : "Security",
                        ["provider_name"] = defender ? WorkstationDefender.Provider : provider };
                    var title = Sli.Server.Storage.EventReports.EventListProjection.LocalizedTitle(identity);
                    Assert.True(title.HasValue);
                    foreach (var list in DcAuditPlan.ShareIds.Contains(code) ? new[] { journal } : new[] { journal, card })
                    {
                        var matches = list.OfType<JsonObject>().Where(entry => entry["event_id"]!.ToString() == code.ToString()).ToArray();
                        if (code == 5007)
                        {
                            foreach (string setting in new[] { @"+ Exclusions\Paths\C:\Fixture", @"− Exclusions\Paths\C:\Fixture", disabled })
                                Assert.Contains(matches, change => change["journal_account"]?.ToString() == setting);
                        }
                        var item = code == 5007 ? matches.Single(change => change["journal_account"]!.ToString().StartsWith("+ ")) : Assert.Single(matches);
                        Assert.Equal(language == "en" ? title.Value.English : title.Value.Russian, item["title_text"]?.ToString());
                        Assert.Equal(defender ? sid : actor, item["journal_initiator"]?.ToString());
                        string expectedObject = code switch
                        {
                            4697 => "FixtureService", >=4698 and <=4702 => @"\FixtureTask", 4781 => "renamed",
                            4720 or 4722 or 4725 or 4726 => "local", 5007 => @"C:\Fixture",
                            5142 or 5143 or 5144 => @"\\*\Fixture", _ => machine
                        };
                        if (DcAuditPlan.ShareIds.Contains(code)) Assert.Contains(@"C:\Fixture", item["journal_account"]?.ToString());
                        if (list == card)
                        {
                            Assert.Equal(defender ? sid : actor, item["station_event"]?["initiator"]?.ToString());
                            string field = WorkstationPolicy.LocalAccountIds.Contains(code) ? "account" : "object";
                            Assert.Contains(expectedObject, item["station_event"]?[field]?.ToString());
                        }
                        if (expectedObject == machine)
                        {
                            Assert.Equal(machine, item["journal_computer"]?.ToString());
                            Assert.Equal(machine, item["target"]?.ToString());
                        }
                        else Assert.Contains(expectedObject, item["journal_account"]?.ToString());
                    }
                }
            }
            return;
        }

        using (var unauthenticated = await client.PostAsync(Intake, new StringContent(packet.ToCanonical(), Encoding.UTF8, "application/json"), ct))
            Assert.Equal(HttpStatusCode.Unauthorized, unauthenticated.StatusCode);
        var receipt = await PostAsync(agentClient, packet, ct);
        Assert.Equal("committed", receipt["status"]?.ToString());
        Assert.Equal(packet.Envelope.PacketId, receipt["packet_id"]?.ToString());
        Assert.Equal(packet.Envelope.PayloadSha256, receipt["payload_sha256"]?.ToString());
        Assert.True(JsonNode.DeepEquals(packet.Envelope.CursorAfter.ToJson(), receipt["committed_cursor"]));
        var before = await GetReportAsync(analyst, report, ct);
        Assert.Equal("empty", before["state"]?.ToString());
        Assert.Empty(before["items"]!.AsArray());

        if (scenario == WorkstationScenario.Reports)
        {
            var pending = await consumer.RunOnceAsync(1, ct);
            Assert.Equal(0, pending.Imported);
            Assert.Equal(0, pending.Quarantined);
            Assert.Equal(1, pending.PendingReasons["agent_ad_dc_projection_failed"]);
            Assert.Empty((await GetReportAsync(analyst, report, ct))["items"]!.AsArray());
            string staged = catalog + ".next";
            File.Copy(approvedCatalog, staged);
            File.Move(staged, catalog, overwrite: true);
            // An installed release restarts the worker. Drop only its in-memory
            // polling cursor; keep the same signed inbox packet and receipt.
            consumer = new AgentWorkstationInboxConsumer(connections, runtime);
        }

        var run = await consumer.RunOnceAsync(1, ct);
        Assert.True(run.Imported == 1, run.Imported + ": " + string.Join(", ", run.PendingReasons));
        Assert.Empty(run.PendingReasons);

        foreach (var (module, channel) in new[] { ("sli.file-audit", "Security"), ("sli.workstations", "workstations") })
        {
            var disabled = Packets.Make(signer, agent.ToString("D"), 1,
                new Sample(module, hostId.ToString("D"), channel, hostId.ToString("D"), new Cursor("record_id", ""),
                    new Cursor("record_id", "1"), new JsonObject { ["contract"] = CollectionPacket.Contract }), now);
            var refused = await PostAsync(agentClient, disabled, ct);
            Assert.True(Receipt.IsModuleDisabled(disabled.Envelope, refused), refused.ToJsonString());
            Assert.Null(refused["committed_at_utc"]);
            Assert.Null(refused["committed_cursor"]);
        }

        var row = Assert.Single((await GetReportAsync(analyst, report, ct))["items"]!.AsArray())!;
        Assert.Equal(EventKind.ToString(CultureInfo.InvariantCulture), row["event_id"]?.ToString());
        Assert.Equal("Security", row["channel"]?.ToString());
        Assert.Equal(ParticipantSid, row["participant"]?.ToString());

        var duplicate = await PostAsync(agentClient, packet, ct);
        receipt["status"] = "duplicate";
        Assert.True(JsonNode.DeepEquals(receipt, duplicate), duplicate.ToJsonString());
        Assert.Equal(0, (await consumer.RunOnceAsync(1, ct)).Scanned);

        // Requeue the one acknowledged packet inside this disposable database.
        // The regular poller must re-attest it without publishing another row.
        await using (var requeue = new NpgsqlCommand("update sli_agent_packet_inbox set imported_at=null where packet_id=@packet", owner))
        {
            requeue.Parameters.AddWithValue("packet", Guid.Parse(packet.Envelope.PacketId));
            Assert.Equal(1, await requeue.ExecuteNonQueryAsync(ct));
        }
        var replayed = await consumer.RunOnceAsync(1, ct);
        Assert.Equal(1, replayed.Imported);
        Assert.Empty(replayed.PendingReasons);
        Assert.True(JsonNode.DeepEquals(row, Assert.Single((await GetReportAsync(analyst, report, ct))["items"]!.AsArray())));

        await using var state = new NpgsqlCommand("""
            select e.event_id, e.domain_id, s.domain_id, e.source_sha256 is not null,
                   (select count(*) from sli_agent_receipts where agent_id=@agent),
                   (select count(*) from sli_agent_packet_inbox where envelope->>'agent_id'=@agent::text),
                   (select count(*) from sli_agent_packet_inbox where packet_id=@packet and imported_at is not null), e.event_record_id, (e.method->>'$server_id')::bigint, s.id
            from event_hot e join servers s on s.fqdn=@source
            where e.event_kind=@kind and e.method#>>'{$origin,source_instance_id}'=@host
            """, owner);
        state.Parameters.AddWithValue("agent", agent);
        state.Parameters.AddWithValue("packet", Guid.Parse(packet.Envelope.PacketId));
        state.Parameters.AddWithValue("source", source);
        state.Parameters.AddWithValue("kind", EventKind);
        state.Parameters.AddWithValue("host", hostId.ToString("D"));
        await using var data = await state.ExecuteReaderAsync(ct);
        Assert.True(await data.ReadAsync(ct));
        Assert.Equal(row["id"]!.ToString(), data.GetInt64(0).ToString(CultureInfo.InvariantCulture));
        Assert.Equal(data.GetInt64(2), data.GetInt64(1));
        Assert.True(data.GetBoolean(3));
        Assert.Equal(1L, data.GetInt64(4));
        Assert.Equal(1L, data.GetInt64(5));
        Assert.Equal(1L, data.GetInt64(6));
        Assert.Equal(EventRecordId, data.GetInt64(7));
        Assert.Equal(data.GetInt64(9), data.GetInt64(8));
        Assert.False(await data.ReadAsync(ct));
        await data.DisposeAsync();
        var publishedBefore = await SnapshotPublishedDcAsync(owner, hostId, ct);
        Assert.Single(publishedBefore["hot"]!.AsArray());
        Assert.Single(publishedBefore["facts"]!.AsArray());

        await fixture.Pg.ApplyFileAsync(upgrade, null, ct);
        Assert.True(JsonNode.DeepEquals(publishedBefore, await SnapshotPublishedDcAsync(owner, hostId, ct)));
        if (scenario == WorkstationScenario.LoadOn413)
        {
            await ExerciseWorkstationLoadAsync(fixture, owner, connections, consumer, certificates.Ca,
                (certificate, address) => Client(certificate, address), Guid.Parse(packet.Envelope.PacketId), now, output, ct);
            Assert.True(JsonNode.DeepEquals(publishedBefore, await SnapshotPublishedDcAsync(owner, hostId, ct)));
            return;
        }
        // The current workstation report reads the AD inventory added after 413.
        foreach (var migration in MigrationDirectory.Read(414))
            await fixture.Pg.ApplyFileAsync(migration.Path, null, ct);
        if (scenario == WorkstationScenario.Retirement)
        {
            await ExercisePackagedWorkstationAsync(fixture, owner, consumer, certificates.Ca, certificate => Client(certificate),
                analyst, now, ct, retire: true);
            return;
        }
        await ExerciseWorkstationAsync(fixture, owner, connections, consumer, certificates.Ca, certificate => Client(certificate), analyst, now, ct);
        await ExercisePackagedWorkstationAsync(fixture, owner, consumer, certificates.Ca, certificate => Client(certificate), analyst, now, ct);
        await fixture.RollbackAfterAsync(413, ct);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(upgrade, ".rollback.sql"), null, ct);
        Assert.True(JsonNode.DeepEquals(publishedBefore, await SnapshotPublishedDcAsync(owner, hostId, ct)));
        await using var retained = new NpgsqlCommand("""
            select to_regprocedure('public.workstation_journal_scope412(uuid,text,text)') is null,
                   (select count(*) from event_hot where method#>>'{$origin,plugin_id}'='sli.workstations'),
                   (select coalesce(sum(event_count),0)::bigint from event_cold_daily where method#>>'{$origin,plugin_id}'='sli.workstations');
            """, owner);
        await using var afterRollback = await retained.ExecuteReaderAsync(ct);
        Assert.True(await afterRollback.ReadAsync(ct));
        Assert.True(afterRollback.GetBoolean(0));
        Assert.Equal(8L, afterRollback.GetInt64(1));
        Assert.Equal(3L, afterRollback.GetInt64(2));
    }

    private static async Task ExerciseWorkstationLoadAsync(SqlPostgresFixture fixture, NpgsqlConnection owner,
        IPostgresConnectionFactory connections, AgentWorkstationInboxConsumer consumer,
        Sli.Server.Agents.Certificates.AgentIssuingCa ca, Func<X509Certificate2, IPAddress, HttpClient> client,
        Guid dcPacketId, DateTimeOffset now, ITestOutputHelper output, CancellationToken ct)
    {
        const int stationCount = 200;
        const int workerLimit = 10; // The maximum accepted by the normal import worker CLI.
        var events = new (int Kind, string Channel, string Provider)[]
        {
            (4624, "Security", "Microsoft-Windows-Security-Auditing"),
            (7045, "System", "Service Control Manager"),
            (5001, "Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-Windows Defender")
        };
        int expectedPackets = stationCount * events.Length;
        var agents = new Guid[stationCount];
        var sources = new string[stationCount];
        var at = now.AddMinutes(-4);
        var profile = AgentModuleAssignmentRules.NormalizeWorkstation(
            new JsonObject { ["policy_revision"] = "2" }, useCollectionBaseline: true,
            baselineEvents: WorkstationJournalAdmission.PreviousEventIds);

        using (var schema = new NpgsqlCommand("""
            select max(version)=413 and bool_or(version=413 and name='workstation_journal_admission')
            from public.schema_migrations
            """, owner))
            Assert.Equal(true, await schema.ExecuteScalarAsync(ct));

        // As in the signed fixture, the registry is enabled in this disposable database.
        // Each station still gets its grant through the production assignment service.
        await PostCollectionPostgres.Sql(owner, """
            update plugin_installations_v1
            set desired_activation='enabled_manual',component_runtime='running'
            where plugin_id='sli.workstations'
            """, ct);
        await using var assignment = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await assignment.OpenAsync(ct);
        var service = new AgentModuleAssignmentService(new AgentControlAudit());
        double setupMs = 0, intakeMs = 0, duplicateMs = 0;

        for (int i = 0; i < stationCount; i++)
        {
            var startSetup = Stopwatch.GetTimestamp();
            var agent = agents[i] = Guid.Parse($"70f10000-0000-4000-8000-{i + 1:D12}");
            var host = Guid.Parse($"70f20000-0000-4000-8000-{i + 1:D12}");
            sources[i] = host.ToString("D");
            string name = $"ws-load-{i + 1:D3}.example.test";
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var peer = ca.Issue(new CertificateRequest("CN=" + name, key, HashAlgorithmName.SHA256), agent, host);
            // TestServer has no socket peer by default. Model each station's source
            // address so the production per-IP admission limit stays in effect.
            var address = new IPAddress(new byte[] { 192, 0, 2, (byte)(i + 1) });
            using var station = client(peer, address);
            await using (var seed = new NpgsqlCommand("""
                insert into servers(domain_id,hostname,fqdn,role)
                    select id,@name,@name,'workstation' from domains where fqdn='example.test';
                insert into sli_agents(id,host_id,key_fingerprint,registration_host_name,policy_revision,assigned_modules)
                    values(@agent,@host,@key,@name,1,'[{"module_id":"sli.workstations","enabled":true,"config":{"policy_revision":"1"}}]');
                insert into sli_agent_certificates(agent_id,serial,fingerprint,not_before,not_after)
                    values(@agent,@serial,@certificate,@before,@after);
                """, owner))
            {
                seed.Parameters.AddWithValue("agent", agent);
                seed.Parameters.AddWithValue("host", host);
                seed.Parameters.AddWithValue("name", name);
                seed.Parameters.AddWithValue("key", Convert.ToHexStringLower(SHA256.HashData(key.ExportSubjectPublicKeyInfo())));
                seed.Parameters.AddWithValue("serial", peer.SerialNumber.TrimStart('0').ToLowerInvariant());
                seed.Parameters.AddWithValue("certificate", Convert.ToHexStringLower(SHA256.HashData(peer.RawData)));
                seed.Parameters.AddWithValue("before", peer.NotBefore.ToUniversalTime());
                seed.Parameters.AddWithValue("after", peer.NotAfter.ToUniversalTime());
                await seed.ExecuteNonQueryAsync(ct);
            }

            JsonObject config;
            await using (var tx = await assignment.BeginTransactionAsync(ct))
            {
                var request = JsonSerializer.SerializeToElement(new
                {
                    agent_id = agent, module_id = WorkstationsModule.ModuleId,
                    enabled = true, config = profile, expected_revision = 1
                });
                var assigned = await service.AssignAsync(assignment, tx, request, "session:1", ct);
                Assert.Equal(2, assigned.GetProperty("policy_revision").GetInt32());
                config = JsonNode.Parse(assigned.GetProperty("assigned_modules")[0].GetProperty("config").GetRawText())!.AsObject();
                await tx.CommitAsync(ct);
            }
            Assert.Equal(12, config["allow_event_ids"]!.AsArray().Count);
            Assert.True(JsonNode.DeepEquals(profile["allow_event_ids"], config["allow_event_ids"]));
            var policy = WorkstationPolicy.Parse(config);
            Assert.False(policy.FamilyEnabled("processes"));
            Assert.False(policy.FamilyEnabled("usb"));
            setupMs += Stopwatch.GetElapsedTime(startSetup).TotalMilliseconds;

            var signer = new EcdsaPacketSigner(key);
            CapturedPosition? prior = null;
            for (int j = 0; j < events.Length; j++)
            {
                var (kind, channel, provider) = events[j];
                // Each channel starts at record 1, as in ExerciseWorkstationAsync.
                string xml = $"""
                    <Event xmlns="{EventXml.Namespace}"><System><Provider Name="{provider}"/><EventID>{kind}</EventID>
                    <EventRecordID>1</EventRecordID><TimeCreated SystemTime="{Iso8601.Format(at)}"/>
                    <Channel>{channel}</Channel><Computer>{name}</Computer></System>
                    <EventData><Data Name="TargetUserName">station-fixture-user</Data><Data Name="LogonType">2</Data></EventData></Event>
                    """;
                var collector = new WorkstationsModule(sources[i], policy, new WorkstationFixtureLog(channel, 1, xml));
                var sample = Assert.IsType<Sample>(collector.Collect(prior, now, channel).Sample);
                var packet = Packets.Make(signer, agent.ToString("D"), j + 1, sample, now);
                long startIntake = Stopwatch.GetTimestamp();
                var current = await PostAsync(station, packet, ct);
                intakeMs += Stopwatch.GetElapsedTime(startIntake).TotalMilliseconds;
                Assert.Equal("committed", current["status"]?.ToString());
                Assert.Equal(packet.Envelope.PacketId, current["packet_id"]?.ToString());
                Assert.Equal(packet.Envelope.PayloadSha256, current["payload_sha256"]?.ToString());
                Assert.True(JsonNode.DeepEquals(packet.Envelope.CursorAfter.ToJson(), current["committed_cursor"]));

                current["status"] = "duplicate";
                long startDuplicate = Stopwatch.GetTimestamp();
                var duplicate = await PostAsync(station, packet, ct);
                duplicateMs += Stopwatch.GetElapsedTime(startDuplicate).TotalMilliseconds;
                Assert.True(JsonNode.DeepEquals(current, duplicate), duplicate.ToJsonString());
                prior = new CapturedPosition(sample.Generation, sample.CursorAfter);
            }
        }

        async Task<long> PendingAsync()
        {
            await using var query = new NpgsqlCommand("""
                select count(*) from sli_agent_packet_inbox
                where imported_at is null and module_disabled_at is null
                  and envelope->>'module_id'='sli.workstations'
                  and envelope->>'source_instance_id'=any(@sources)
                """, owner);
            query.Parameters.AddWithValue("sources", sources);
            return Assert.IsType<long>(await query.ExecuteScalarAsync(ct));
        }

        async Task<(int Batches, double Milliseconds)> DrainAsync()
        {
            int batches = 0;
            var clock = Stopwatch.StartNew();
            long pending = await PendingAsync();
            Assert.Equal((long)expectedPackets, pending);
            while (pending > 0)
            {
                var builder = Host.CreateApplicationBuilder([]);
                builder.Logging.ClearProviders();
                builder.Services.AddSingleton(connections);
                builder.Services.AddSingleton(consumer);
                builder.Services.AddSingleton(new AgentImportOptions(true, 10, workerLimit));
                builder.Services.AddSingleton<AgentImportWorker>();
                builder.Services.AddHostedService(services => services.GetRequiredService<AgentImportWorker>());
                using var workerHost = builder.Build();
                var worker = workerHost.Services.GetRequiredService<AgentImportWorker>();
                await workerHost.RunAsync(ct);
                Assert.Equal(0, worker.ExitCode);
                long remaining = await PendingAsync();
                Assert.True(remaining < pending, $"Workstation import stopped making progress with {pending} packets remaining.");
                pending = remaining;
                batches++;
            }
            return (batches, clock.Elapsed.TotalMilliseconds);
        }

        async Task<string> AccountAsync()
        {
            await using var query = new NpgsqlCommand("""
                with target as (
                    select source_id,agent_id from unnest(@sources::text[],@agents::uuid[]) as t(source_id,agent_id)
                ),
                hot as (
                    select e.method#>>'{$origin,source_instance_id}' as source_id,
                           count(*) as rows, array_agg(e.event_kind::integer order by e.event_kind) as kinds,
                           array_agg(e.event_id order by e.event_id) as ids
                    from event_hot e join target t on e.method#>>'{$origin,source_instance_id}'=t.source_id
                    where e.method#>>'{$origin,plugin_id}'='sli.workstations' group by 1
                ),
                facts as (
                    select f.method#>>'{$origin,source_instance_id}' as source_id,
                           count(*) as rows, array_agg(f.event_id order by f.event_id) as ids
                    from event_cold_facts f join target t on f.method#>>'{$origin,source_instance_id}'=t.source_id
                    where f.method#>>'{$origin,plugin_id}'='sli.workstations' group by 1
                ),
                daily as (
                    select d.method#>>'{$origin,source_instance_id}' as source_id, sum(d.event_count) as logons
                    from event_cold_daily d join target t on d.method#>>'{$origin,source_instance_id}'=t.source_id
                    where d.method#>>'{$origin,plugin_id}'='sli.workstations' group by 1
                ),
                receipts as (
                    select r.agent_id, count(*) as rows, count(distinct r.packet_id) as distinct_packets
                    from sli_agent_receipts r join target t using(agent_id)
                    where r.module_id='sli.workstations' and r.receipt->>'status'='committed' group by r.agent_id
                ),
                inbox as (
                    select i.envelope->>'source_instance_id' as source_id, count(*) as rows,
                           count(*) filter (where i.imported_at is not null and i.module_disabled_at is null) as imported
                    from sli_agent_packet_inbox i join target t on i.envelope->>'source_instance_id'=t.source_id
                    where i.envelope->>'module_id'='sli.workstations' group by 1
                )
                select count(*)::bigint,
                       count(*) filter (where h.rows=3 and h.kinds=array[4624,5001,7045]
                           and f.rows=2 and d.logons=1 and r.rows=3 and r.distinct_packets=3
                           and i.rows=3 and i.imported=3)::bigint,
                       jsonb_agg(jsonb_build_array(t.source_id,h.ids,f.ids,d.logons) order by t.source_id)::text
                from target t left join hot h using(source_id) left join facts f using(source_id)
                left join daily d using(source_id) left join receipts r using(agent_id)
                left join inbox i using(source_id)
                """, owner);
            query.Parameters.AddWithValue("sources", sources);
            query.Parameters.AddWithValue("agents", agents);
            await using var rows = await query.ExecuteReaderAsync(ct);
            Assert.True(await rows.ReadAsync(ct));
            Assert.Equal((long)stationCount, rows.GetInt64(0));
            Assert.Equal((long)stationCount, rows.GetInt64(1));
            return rows.GetString(2);
        }

        // Replay the existing synthetic AD canary through the same worker while
        // the station queue is full; this is not a second native AD event.
        await using (var canary = new NpgsqlCommand("""
            update sli_agent_packet_inbox set imported_at=null
            where packet_id=@packet and imported_at is not null
            """, owner))
        {
            canary.Parameters.AddWithValue("packet", dcPacketId);
            Assert.Equal(1, await canary.ExecuteNonQueryAsync(ct));
        }

        await using var legacy = await fixture.Pg.OpenAsync(ct);
        await using var held = await legacy.BeginTransactionAsync(ct);
        await using (var oldProjection = new NpgsqlCommand(
            "lock sli_plugin_workstations.observations in access exclusive mode", legacy, held))
            await oldProjection.ExecuteNonQueryAsync(ct);

        var import = await DrainAsync();
        await using (var canary = new NpgsqlCommand("""
            select imported_at is not null from sli_agent_packet_inbox where packet_id=@packet
            """, owner))
        {
            canary.Parameters.AddWithValue("packet", dcPacketId);
            Assert.Equal(true, await canary.ExecuteScalarAsync(ct));
        }
        var beforeReplay = await AccountAsync();
        await using (var replay = new NpgsqlCommand("""
            update sli_agent_packet_inbox set imported_at=null
            where imported_at is not null and module_disabled_at is null
              and envelope->>'module_id'='sli.workstations'
              and envelope->>'source_instance_id'=any(@sources)
            """, owner))
        {
            replay.Parameters.AddWithValue("sources", sources);
            Assert.Equal(expectedPackets, await replay.ExecuteNonQueryAsync(ct));
        }

        var replayRun = await DrainAsync();
        Assert.Equal(beforeReplay, await AccountAsync());
        await held.RollbackAsync(ct);

        output.WriteLine(JsonSerializer.Serialize(new
        {
            scenario = "signed_workstation_load",
            schema = 413,
            stations = stationCount,
            committed_packets = expectedPackets,
            duplicate_submissions = expectedPackets,
            imported_packets = expectedPackets,
            hot_events = expectedPackets,
            cold_facts = stationCount * 2,
            daily_logons = stationCount,
            replayed_packets = expectedPackets,
            pending_packets = 0,
            worker_limit = workerLimit,
            worker_batches = import.Batches,
            replay_worker_batches = replayRun.Batches,
            setup_ms = setupMs,
            intake_ms = intakeMs,
            duplicate_intake_ms = duplicateMs,
            import_ms = import.Milliseconds,
            replay_import_ms = replayRun.Milliseconds,
            ad_canary_reimported = true
        }));
    }

    private static async Task<JsonNode> SnapshotPublishedDcAsync(NpgsqlConnection db, Guid source, CancellationToken ct)
    {
        await using var query = new NpgsqlCommand("""
            select jsonb_build_object(
                'hot',(select jsonb_agg(to_jsonb(e) order by e.event_id) from public.event_hot e
                    where e.method#>>'{$origin,source_instance_id}'=@source),
                'facts',(select jsonb_agg(to_jsonb(e) order by e.event_id) from public.event_cold_facts e
                    where e.method#>>'{$origin,source_instance_id}'=@source))::text;
            """, db);
        query.Parameters.AddWithValue("source", source.ToString("D"));
        return JsonNode.Parse((string)(await query.ExecuteScalarAsync(ct))!)!;
    }

    private static async Task ExerciseWorkstationAsync(SqlPostgresFixture fixture, NpgsqlConnection owner,
        IPostgresConnectionFactory connections, AgentWorkstationInboxConsumer consumer, Sli.Server.Agents.Certificates.AgentIssuingCa ca,
        Func<X509Certificate2,HttpClient> client, HttpClient analyst, DateTimeOffset now, CancellationToken ct)
    {
        const string name = "ws-fixture.example.test";
        const string defender = "Microsoft-Windows-Windows Defender/Operational";
        var agent = Guid.NewGuid();
        var host = Guid.NewGuid();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var peer = ca.Issue(new CertificateRequest("CN=" + name, key, HashAlgorithmName.SHA256), agent, host);
        using var station = client(peer);
        await using (var seed = new NpgsqlCommand("""
            insert into servers(domain_id,hostname,fqdn,role) select id,@name,@name,'workstation' from domains where fqdn='example.test';
            insert into sli_agents(id,host_id,key_fingerprint,registration_host_name,policy_revision,assigned_modules)
                values(@agent,@host,@key,@name,1,'[{"module_id":"sli.workstations","enabled":true,"config":{"policy_revision":"1"}}]');
            insert into sli_agent_certificates(agent_id,serial,fingerprint,not_before,not_after) values(@agent,@serial,@certificate,@before,@after);
            update plugin_installations_v1 set desired_activation='enabled_manual',component_runtime='running' where plugin_id='sli.workstations';
            """, owner))
        {
            seed.Parameters.AddWithValue("agent", agent);
            seed.Parameters.AddWithValue("host", host);
            seed.Parameters.AddWithValue("name", name);
            seed.Parameters.AddWithValue("key", Convert.ToHexStringLower(SHA256.HashData(key.ExportSubjectPublicKeyInfo())));
            seed.Parameters.AddWithValue("serial", peer.SerialNumber.TrimStart('0').ToLowerInvariant());
            seed.Parameters.AddWithValue("certificate", Convert.ToHexStringLower(SHA256.HashData(peer.RawData)));
            seed.Parameters.AddWithValue("before", peer.NotBefore.ToUniversalTime());
            seed.Parameters.AddWithValue("after", peer.NotAfter.ToUniversalTime());
            await seed.ExecuteNonQueryAsync(ct);
        }

        var at = now.AddMinutes(-4);
        Sample Capture(WorkstationPolicy policy, int record, int kind, string channel, string provider, CapturedPosition? prior = null)
        {
            string xml = $"""
                <Event xmlns="{EventXml.Namespace}"><System><Provider Name="{provider}"/><EventID>{kind}</EventID>
                <EventRecordID>{record}</EventRecordID><TimeCreated SystemTime="{Iso8601.Format(at)}"/>
                <Channel>{channel}</Channel><Computer>{name}</Computer>
                {(kind == 7045 ? "<Security UserID='S-1-5-21-100000001-200000002-300000003-1139'/>" : "")}</System>
                <EventData>{(kind == 7045 ? "<Data Name='ServiceName'>ExampleService</Data><Data Name='AccountName'>LocalSystem</Data>" : "<Data Name='TargetUserName'>station-fixture-user</Data><Data Name='LogonType'>2</Data>")}</EventData></Event>
                """;
            var collector = new WorkstationsModule(host.ToString("D"), policy, new WorkstationFixtureLog(channel, record, xml));
            return Assert.IsType<Sample>(collector.Collect(prior, now, channel).Sample);
        }
        var signer = new EcdsaPacketSigner(key);
        var expected = WorkstationPolicy.Parse(AgentModuleAssignmentRules.NormalizeWorkstation(new JsonObject { ["policy_revision"]="2" }, true));
        var preliminary = Packets.Make(signer, agent.ToString("D"), 1, Capture(expected, 1, 4624, "Security", "Microsoft-Windows-Security-Auditing"), now);
        Assert.True(Receipt.IsModuleDisabled(preliminary.Envelope, await PostAsync(station, preliminary, ct)));

        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        async Task<HttpResponseMessage> AssignRole(Guid target, bool enabled, int revision, JsonObject? settings)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/agents/modules");
            request.Headers.Add("Origin", "https://localhost");
            request.Content = new StringContent(JsonSerializer.Serialize(new
            {
                agent_id = target, module_id = WorkstationsModule.ModuleId, enabled,
                config = settings ?? new JsonObject(), expected_revision = revision
            }), Encoding.UTF8, "application/json");
            return await analyst.SendAsync(request, ct);
        }

        async Task<JsonObject> SetRole(bool enabled, int revision, JsonObject? settings = null)
        {
            using var response = await AssignRole(agent, enabled, revision, settings);
            return await ReadAsync(response, ct);
        }

        var enabled = await SetRole(true, 1);
        Assert.Equal(2L, enabled["policy_revision"]!.GetValue<long>());
        var initial = enabled["assigned_modules"]![0]!["config"]!.AsObject();
        Assert.True(JsonNode.DeepEquals(expected.Value["allow_event_ids"], initial["allow_event_ids"]));
        Assert.Equal(WorkstationJournalAdmission.EventIds,
            initial["allow_event_ids"]!.AsArray().Select(id => id!.GetValue<int>()));
        Assert.True(initial["families"]!["processes"]!.GetValue<bool>());
        Assert.True(initial["families"]!["usb"]!.GetValue<bool>());

        var explicitConfig = new JsonObject
        {
            ["allow_event_ids"] = new JsonArray(7045, 4624, 5001),
            ["families"] = new JsonObject { ["processes"] = false, ["usb"] = false }
        };
        var updated = await SetRole(true, 2, explicitConfig);
        Assert.Equal(3L, updated["policy_revision"]!.GetValue<long>());
        var config = updated["assigned_modules"]![0]!["config"]!.AsObject();
        Assert.True(JsonNode.DeepEquals(explicitConfig["allow_event_ids"], config["allow_event_ids"]));
        var policy = WorkstationPolicy.Parse(config);

        var legacyAgent = Guid.NewGuid();
        var legacyPolicy = new JsonObject
        {
            ["policy_revision"] = "1", ["allow_event_ids"] = new JsonArray(4624, 4104),
            ["families"] = new JsonObject { ["processes"] = true, ["usb"] = false }
        };
        // Seed the assignment shape accepted before the journal profile was enforced.
        await using (var seedLegacy = new NpgsqlCommand("""
            insert into servers(domain_id,hostname,fqdn,role)
                select id,'ws-policy-legacy.example.test','ws-policy-legacy.example.test','workstation'
                from domains where fqdn='example.test';
            insert into sli_agents(id,host_id,key_fingerprint,registration_host_name,policy_revision,assigned_modules)
                values(@agent,@host,@key,'ws-policy-legacy.example.test',1,
                       jsonb_build_array(jsonb_build_object('module_id','sli.workstations','enabled',true,'config',@config::jsonb)));
            """, owner))
        {
            seedLegacy.Parameters.AddWithValue("agent", legacyAgent);
            seedLegacy.Parameters.AddWithValue("host", Guid.NewGuid());
            seedLegacy.Parameters.AddWithValue("key", Convert.ToHexStringLower(SHA256.HashData(legacyAgent.ToByteArray())));
            seedLegacy.Parameters.AddWithValue("config", legacyPolicy.ToJsonString());
            await seedLegacy.ExecuteNonQueryAsync(ct);
        }
        foreach (var requested in new JsonObject?[] { legacyPolicy, null })
        {
            using var response = await AssignRole(legacyAgent, true, 1, requested);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            var error = JsonNode.Parse(await response.Content.ReadAsStringAsync(ct))!;
            Assert.Equal("workstation_journal_profile_unsupported", error["error"]?.GetValue<string>());
            Assert.Equal(WorkstationJournalAdmission.EventIds.Union(WorkstationPolicy.AdditionalIds),
                error["allowed_event_ids"]!.AsArray().Select(id => id!.GetValue<int>()));
        }
        using (var response = await AssignRole(legacyAgent, true, 1,
            new JsonObject { ["allow_event_ids"] = new JsonArray(4624, 4826, 5038, 6423, 6424, 4778, 4779) }))
        {
            Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
            var error = JsonNode.Parse(await response.Content.ReadAsStringAsync(ct))!;
            Assert.Equal("agent_audit_plan_agent_upgrade", error["error"]?.GetValue<string>());
        }
        await using (var unmodified = new NpgsqlCommand("""
            select policy_revision=1 and assigned_modules->0->'config'=@config::jsonb
                and not exists(select 1 from workstation_journal_grants412 where agent_id=@agent)
                and not exists(select 1 from sli_agent_audit where target=@agent::text and action='module_assign')
            from sli_agents where id=@agent
            """, owner))
        {
            unmodified.Parameters.AddWithValue("agent", legacyAgent);
            unmodified.Parameters.AddWithValue("config", legacyPolicy.ToJsonString());
            Assert.Equal(true, await unmodified.ExecuteScalarAsync(ct));
        }
        await using (var tx = await app.BeginTransactionAsync(ct))
        {
            JsonObject agentState;
            await using (var locked = new NpgsqlCommand("select to_jsonb(a)::text from sli_agents a where id=@id for update", app, tx))
            {
                locked.Parameters.AddWithValue("id", agent);
                agentState = JsonNode.Parse((string)(await locked.ExecuteScalarAsync(ct))!)!.AsObject();
            }
            await AgentPolicyAssignments.DisableUnavailableAsync(app, tx, agentState, ct);
            Assert.NotNull(AgentPolicyAssignments.FindCurrent(agentState["assigned_modules"]!.AsArray(), WorkstationsModule.ModuleId));
            await tx.CommitAsync(ct);
        }
        var first = Capture(policy, 1, 4624, "Security", "Microsoft-Windows-Security-Auditing");
        var wrongSource = Packets.Make(signer, agent.ToString("D"), 1, first with { SourceInstanceId=Guid.NewGuid().ToString("D") }, now);
        Assert.True(Receipt.IsModuleDisabled(wrongSource.Envelope, await PostAsync(station, wrongSource, ct)));
        var wrongRevision = Packets.Make(signer, agent.ToString("D"), 1, first with { PolicyRevision="1" }, now);
        var retry = await PostAsync(station, wrongRevision, ct);
        Assert.True(Receipt.IsWorkstationRetry(wrongRevision.Envelope, retry, Receipt.WorkstationRevisionMismatch));
        Assert.Equal(first.PolicyRevision, retry["policy_revision"]?.GetValue<string>());
        var logon = Packets.Make(signer, agent.ToString("D"), 1, first, now);
        var status = await PostAsync(station, logon, ct);
        Assert.Equal("committed", status["status"]?.ToString());
        status["status"]="duplicate";
        Assert.True(JsonNode.DeepEquals(status, await PostAsync(station, logon, ct)));
        var second = Capture(policy, 1, 7045, "System", "Service Control Manager", new(first.Generation, first.CursorAfter));
        var installation = Packets.Make(signer, agent.ToString("D"), 2, second, now);
        var serviceReceipt = await PostAsync(station, installation, ct);
        Assert.True(serviceReceipt["status"]?.ToString()=="committed", serviceReceipt.ToJsonString());
        var third = Capture(policy, 1, 5001, defender, "Microsoft-Windows-Windows Defender", new(second.Generation, second.CursorAfter));
        var protection = Packets.Make(signer, agent.ToString("D"), 3, third, now);
        var protectionReceipt = await PostAsync(station, protection, ct);
        Assert.True(protectionReceipt["status"]?.ToString()=="committed", protectionReceipt.ToJsonString());

        async Task RunWorker()
        {
            var builder = Host.CreateApplicationBuilder([]);
            builder.Logging.ClearProviders();
            builder.Services.AddSingleton(connections);
            builder.Services.AddSingleton(consumer);
            builder.Services.AddSingleton(new AgentImportOptions(true, 10, 4));
            builder.Services.AddSingleton<AgentImportWorker>();
            builder.Services.AddHostedService(services => services.GetRequiredService<AgentImportWorker>());
            using var workerHost = builder.Build();
            var worker = workerHost.Services.GetRequiredService<AgentImportWorker>();
            await workerHost.RunAsync(ct);
            Assert.Equal(0, worker.ExitCode);
        }

        await using var legacy = await fixture.Pg.OpenAsync(ct);
        await using var held = await legacy.BeginTransactionAsync(ct);
        await using (var oldProjection = new NpgsqlCommand("lock sli_plugin_workstations.observations in access exclusive mode", legacy, held))
            await oldProjection.ExecuteNonQueryAsync(ct);
        for (var i = 0; i < 2; i++)
        {
            await RunWorker();
            await using (var imported = new NpgsqlCommand("select count(*) from sli_agent_packet_inbox where envelope->>'agent_id'=@agent and imported_at is not null", owner))
            {
                imported.Parameters.AddWithValue("agent", agent.ToString("D"));
                Assert.Equal(3L, await imported.ExecuteScalarAsync(ct));
            }
            if (i == 0)
            {
                await using var requeue = new NpgsqlCommand("update sli_agent_packet_inbox set imported_at=null where envelope->>'agent_id'=@agent", owner);
                requeue.Parameters.AddWithValue("agent", agent.ToString("D"));
                Assert.Equal(3, await requeue.ExecuteNonQueryAsync(ct));
            }
        }
        // The operator workspace reads the same canonical signed-packet rows
        // while the frozen projection remains exclusively locked.
        var workspace = await GetReportAsync(analyst,
            $"/api/v2/reports/workstations.overview/rows/{agent:D}/detail?period=custom&from={at.AddMinutes(-1).UtcDateTime:O}&to={at.AddMinutes(1).UtcDateTime:O}", ct);
        Assert.True(workspace["state"]?.ToString() == "ok", workspace.ToJsonString());
        var detail = Assert.IsType<JsonObject>(workspace["detail"]);
        Assert.Equal(agent.ToString("D"), detail["station"]!["station_id"]!.ToString());
        Assert.Equal(host.ToString("D"), detail["station"]!["source_instance_id"]!.ToString());
        var stationEvents = detail["events"]!["items"]!.AsArray();
        Assert.Equal(new[] { "4624", "5001", "7045" }, stationEvents.Select(item => item!["event_id"]!.ToString()).Order().ToArray());
        Assert.Equal(3L, stationEvents.Sum(item => item!["event_count"]!.GetValue<long>()));
        await held.RollbackAsync(ct);

        var final = Capture(policy, 2, 4624, "Security", "Microsoft-Windows-Security-Auditing", new(third.Generation, third.CursorAfter));
        var pending = Packets.Make(signer, agent.ToString("D"), 4, final, now);
        var pendingReceipt = await PostAsync(station, pending, ct);
        Assert.True(pendingReceipt["status"]?.ToString()=="committed", pendingReceipt.ToJsonString());
        await SetRole(false, 3, policy.Value);
        Assert.True(Receipt.IsModuleDisabled(logon.Envelope, await PostAsync(station, logon, ct)));
        await RunWorker();

        string period = $"/api/v2/reports/events.journal/data?period=custom&from={at.AddMinutes(-1).UtcDateTime:O}&to={at.AddMinutes(1).UtcDateTime:O}";
        var items = (await GetReportAsync(analyst, period + "&view=all&journal_part=overview&collapse=on", ct))["items"]!.AsArray();
        Assert.Equal(new[] { "4624", "5001" }, items.Select(item => item!["event_id"]!.ToString()).Order().ToArray());
        var serviceItems = (await GetReportAsync(analyst, period + "&view=service", ct))["items"]!.AsArray();
        Assert.Equal("7045", Assert.Single(serviceItems)!["event_id"]!.ToString());
        foreach (var (language, title) in new[] { ("en", "Service installed"), ("ru", "Установка службы") })
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, period + "&view=all&event_code=7045&collapse=on");
            request.Headers.AcceptLanguage.ParseAdd(language);
            using var response = await analyst.SendAsync(request, ct);
            var service = Assert.Single((await ReadAsync(response, ct))["items"]!.AsArray())!;
            Assert.Equal(title, service["title_text"]!.ToString());
            Assert.Equal("S-1-5-21-100000001-200000002-300000003-1139", service["journal_initiator"]!.ToString());
        }
        await using var verify = new NpgsqlCommand("""
            select (select count(*) from event_hot where method#>>'{$origin,plugin_id}'='sli.workstations' and source_sha256 is null),
                   (select count(*) from event_cold_facts where method#>>'{$origin,plugin_id}'='sli.workstations'),
                   (select coalesce(sum(event_count),0)::bigint from event_cold_daily where method#>>'{$origin,plugin_id}'='sli.workstations'),
                   (select count(*) from sli_agent_receipts where agent_id=@agent),
                   (select count(*) from sli_agent_packet_inbox where packet_id=@pending and imported_at is null and module_disabled_at is not null),
                   (select count(*) from sli_plugin_workstations.observations where agent_key=@agent::text),
                   (select count(*) from sli_agent_audit where target=@agent::text and action='module_assign' and actor='session:1');
            """, owner);
        verify.Parameters.AddWithValue("agent", agent);
        verify.Parameters.AddWithValue("pending", Guid.Parse(pending.Envelope.PacketId));
        await using var counts = await verify.ExecuteReaderAsync(ct);
        Assert.True(await counts.ReadAsync(ct));
        Assert.Equal(new long[] { 3, 2, 1, 4, 1, 0, 3 }, Enumerable.Range(0, counts.FieldCount).Select(counts.GetInt64));
    }

    internal static async Task<(Guid Agent, Guid Host, X509Certificate2 Certificate, WorkstationPolicy Policy)>
        EnrollPackagedWorkstationAsync(SqlPostgresFixture fixture, NpgsqlConnection owner,
            Sli.Server.Agents.Certificates.AgentIssuingCa ca, ECDsa key, string hostName, CancellationToken ct)
    {
        var host = Guid.NewGuid();
        var token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        await using (var grant = new NpgsqlCommand("""
            insert into sli_agent_console_tokens(id,token_hash,created_at,installer)
            values(@id,@hash,clock_timestamp(),'{}'::jsonb);
            """, owner))
        {
            grant.Parameters.AddWithValue("id", Guid.NewGuid());
            grant.Parameters.AddWithValue("hash", Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(token))));
            Assert.Equal(1, await grant.ExecuteNonQueryAsync(ct));
        }

        await using var db = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await db.OpenAsync(ct);
        var auth = new AgentIdentityService(ca);
        Guid agent;
        X509Certificate2 certificate;
        WorkstationPolicy policy;
        await using (var tx = await db.BeginTransactionAsync(ct))
        {
            var enrolled = await new AgentEnrollmentService(ca, auth).EnrollAsync(db, tx, new JsonObject
            {
                ["token"] = token, ["reported_hostname"] = hostName, ["machine_role"] = "workstation",
                ["windows_product_type"] = "WinNT",
                ["csr_pem"] = new CertificateRequest($"CN={host}", key, HashAlgorithmName.SHA256).CreateSigningRequestPem(),
            }, ct);
            agent = Guid.Parse(enrolled["agent_id"]!.GetValue<string>());
            certificate = X509Certificate2.CreateFromPem(enrolled["certificate_pem"]!.GetValue<string>());
            var scope = Assert.IsType<WorkstationJournalScope>(await WorkstationJournalAdmission.ReadAsync(db, tx, agent, host.ToString("D"), "2", ct));
            Assert.True(scope.InstallerScope);
            Assert.Equal(hostName, scope.Computer);
            var control = new Sli.Server.Agents.ClientControl.AgentClientControlService(new AgentControlAudit(), TimeProvider.System);
            var checkIn = await control.CheckInAsync(db, tx, await auth.AuthenticateAsync(db, tx, certificate, false, ct), ct, adminEvents: true);
            Assert.True(checkIn["collection_policy"]!["manage_windows_audit"]!.GetValue<bool>());
            Assert.False(checkIn["collection_policy"]!["audit_process_command_line"]!.GetValue<bool>());
            var assignment = Assert.Single(checkIn["assigned_modules"]!.AsArray())!;
            Assert.Equal(WorkstationsModule.ModuleId, assignment["module_id"]!.GetValue<string>());
            policy = WorkstationPolicy.Parse(assignment["config"]!.AsObject());
            Assert.True(policy.FamilyEnabled("processes"));
            Assert.True(policy.FamilyEnabled("usb"));
            await tx.CommitAsync(ct);
        }
        return (agent, host, certificate, policy);
    }

    private static async Task ExercisePackagedWorkstationAsync(SqlPostgresFixture fixture, NpgsqlConnection owner,
        AgentWorkstationInboxConsumer consumer, Sli.Server.Agents.Certificates.AgentIssuingCa ca,
        Func<X509Certificate2, HttpClient> client, HttpClient analyst, DateTimeOffset now, CancellationToken ct, bool retire = false)
    {
        const string hostName = "WS-ENROLLED-ПК";
        const string security = "Security";
        const string provider = "Microsoft-Windows-Security-Auditing";
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (agent, host, certificate, policy) = await EnrollPackagedWorkstationAsync(fixture, owner, ca, key, hostName, ct);
        using var stationCertificate = certificate;
        using var station = client(stationCertificate);
        var at = now.AddMinutes(-2);
        if (at.TimeOfDay == new TimeSpan(23, 59, 59)) at = at.AddSeconds(-1);
        if (retire) at = at.AddDays(-3);
        string prefix = "arg<&";
        string command = prefix + new string('x', WorkstationsModule.ProcessCommandLineMaxBytes * 2);
        EventRow Native(int kind, int record, string fields, DateTimeOffset? time = null) => new($"""
            <Event xmlns="{EventXml.Namespace}"><System><Provider Name="{provider}"/><EventID>{kind}</EventID>
            <EventRecordID>{record}</EventRecordID><TimeCreated SystemTime="{Iso8601.Format(time ?? at)}"/>
            <Channel>{security}</Channel><Computer>{hostName.ToLowerInvariant()}.example.test</Computer></System><EventData>{fields}</EventData></Event>
            """, $"bookmark-{record}");
        var collector = new WorkstationsModule(host.ToString("D"), policy, new PackagedWorkstationLog([
            Native(4624, 1, """<Data Name="TargetUserName">fixture-user</Data><Data Name="LogonType">2</Data>""",
                retire ? at.AddDays(-1) : null),
            Native(4688, 2, $"""<Data Name="NewProcessName">fixture.exe</Data><Data Name="CommandLine">{System.Security.SecurityElement.Escape(command)}</Data>"""),
            Native(6416, 3, """<Data Name="DeviceId">USBSTOR\Fixture</Data><Data Name="DeviceDescription">Fixture USB drive</Data>"""),
        ]), includeProcessCommandLine: true);
        var sample = Assert.IsType<Sample>(collector.Collect(null, now).Sample);
        var packet = Packets.Make(new EcdsaPacketSigner(key), agent.ToString("D"), 1, sample, now);
        Assert.Equal("committed", (await PostAsync(station, packet, ct))["status"]!.GetValue<string>());
        var run = await consumer.RunOnceAsync(10, ct);
        Assert.True(run.Imported == 1, string.Join(", ", run.PendingReasons));
        if (retire)
        {
            await VerifyWorkstationRetirementAsync(fixture, owner, consumer, host,
                Guid.Parse(packet.Envelope.PacketId), at.UtcDateTime.Date, ct);
            var late = new WorkstationsModule(host.ToString("D"), policy, new PackagedWorkstationLog([
                Native(4624, 4, """<Data Name="TargetUserName">fixture-user</Data><Data Name="LogonType">2</Data>""",
                    at.AddDays(2))
            ]));
            var delayed = Assert.IsType<Sample>(late.Collect(new CapturedPosition(sample.Generation, sample.CursorAfter), now, security).Sample);
            var delayedPacket = Packets.Make(new EcdsaPacketSigner(key), agent.ToString("D"), 2, delayed, now);
            Assert.Equal("committed", (await PostAsync(station, delayedPacket, ct))["status"]!.GetValue<string>());
            await VerifyWorkstationPartitionLockOrderAsync(fixture, owner, consumer, ct);
            return;
        }
        await VerifyProgramSummary(1);

        string period = $"period=custom&from={at.AddMinutes(-1).UtcDateTime:O}&to={at.AddMinutes(1).UtcDateTime:O}";
        const string joinedStation = "ws-domain.example.test";
        await PostCollectionPostgres.Sql(owner, """
            insert into storage_v2_entity_type(value) values('ad_computer') on conflict(value) do nothing;
            with computer as (
                insert into entities_v2(entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
                select t.id,'ws-domain.example.test','ws-domain.example.test',d.id,sha256('ws-domain.example.test'::bytea)
                from domains d cross join storage_v2_entity_type t where d.fqdn='example.test' and t.value='ad_computer'
                returning id,domain_id
            )
            insert into sli_plugin_workstations.station_inventory(station_id,ad_computer_id,domain_id,station_type,metadata,ad_snapshot_metadata)
            select 'ws:ad:'||id,id,domain_id,'workstation','{}',
                '{"display_name":"ws-domain.example.test","dns_host_name":"ws-domain.example.test"}'
            from computer
            """, ct);
        await using var domain = new NpgsqlCommand("select id from domains where fqdn='example.test'", owner);
        long domainId = Convert.ToInt64(await domain.ExecuteScalarAsync(ct));
        string selected = $"{period}&domain={domainId}";
        var fleet = await GetReportAsync(analyst, $"/api/v2/reports/workstations.overview/data?{selected}", ct);
        var selector = await GetReportAsync(analyst, "/api/v1/domains", ct);
        Assert.Contains(fleet["items"]!.AsArray(), row => row?["display_name"]?.ToString() == hostName && row["domain_name"] is null);
        Assert.Contains(fleet["items"]!.AsArray(), row => row?["display_name"]?.ToString() == joinedStation
            && row["domain_name"]?.ToString() == "example.test");
        var reportDomains = fleet["filter_options"]!["domain"]!.AsArray();
        Assert.Contains(reportDomains, row => row?["label"]?.ToString() == "example.test");
        Assert.DoesNotContain(reportDomains, row => row?["label"]?.ToString() == WorkstationJournalAdmission.InstallerDomain || row?["label"] is null);
        var search = await GetReportAsync(analyst, $"/api/v2/reports/workstations.overview/data?{selected}&search=ws-enrolled&collection=enabled", ct);
        Assert.Equal(hostName, Assert.Single(search["items"]!.AsArray())!["display_name"]!.ToString());
        var unbound = await GetReportAsync(analyst, $"/api/v2/reports/workstations.overview/data?{selected}&search=ws-enrolled&collection=unbound", ct);
        Assert.Empty(unbound["items"]!.AsArray());
        Assert.Contains(selector["items"]!.AsArray(), row => row?["display_name"]?.ToString() == "example.test");
        Assert.DoesNotContain(selector["items"]!.AsArray(), row => row?["display_name"]?.ToString() == WorkstationJournalAdmission.InstallerDomain);
        var workspace = await GetReportAsync(analyst, $"/api/v2/reports/workstations.overview/rows/{agent:D}/detail?{selected}", ct);
        var detail = Assert.IsType<JsonObject>(workspace["detail"]);
        Assert.Equal(hostName, detail["station"]!["display_name"]!.GetValue<string>());
        Assert.Equal("enabled", detail["station"]!["collection_state"]!.GetValue<string>());
        Assert.Equal("active", detail["station"]!["agent_status"]!.GetValue<string>());
        Assert.Null(detail["station"]!["domain_name"]);
        var expected = new[] { "4624", "4688", "6416" };
        Assert.Equal(expected, detail["events"]!["items"]!.AsArray().Select(row => row!["event_id"]!.ToString()).Order());
        var journal = await GetReportAsync(analyst, $"/api/v2/reports/events.journal/data?{selected}&source_instance_id={host:D}&source_plugin=sli.workstations", ct);
        Assert.Equal(expected, journal["items"]!.AsArray().Select(row => row!["event_id"]!.ToString()).Order());
        var logons = await GetReportAsync(analyst, $"/api/v2/reports/events.journal/data?{selected}&journal_part=rows&view=authentication", ct);
        Assert.Contains(logons["items"]!.AsArray(), row => row?["event_id"]?.ToString() == "4624");

        await using var stored = new NpgsqlCommand("""
            select fields->>'CommandLine' from event_cold_facts
            where method#>>'{$origin,source_instance_id}'=@host and event_kind=4688
            """, owner);
        stored.Parameters.AddWithValue("host", host.ToString("D"));
        Assert.Equal(command[..WorkstationsModule.ProcessCommandLineMaxBytes], await stored.ExecuteScalarAsync(ct));

        var resumedCollector = new WorkstationsModule(host.ToString("D"), policy, new PackagedWorkstationLog([
            Native(4624, 5, """<Data Name="TargetUserName">fixture-user</Data><Data Name="LogonType">2</Data>"""),
            Native(4688, 6, """<Data Name="NewProcessName">fixture.exe</Data>""", at.AddSeconds(1))
        ]));
        var resumed = Assert.IsType<Sample>(resumedCollector.Collect(
            new CapturedPosition(sample.Generation, sample.CursorAfter), now, security).Sample);
        var markedGap = resumed with { ContinuityState = "gap" };
        var contiguous = Packets.Make(new EcdsaPacketSigner(key), agent.ToString("D"), 2, markedGap, now);
        Assert.Equal("agent_workstations_packet_invalid", Receipt.ErrorCode(await PostAsync(station, contiguous, ct)));
        var afterGap = Packets.Make(new EcdsaPacketSigner(key), agent.ToString("D"), 3, markedGap, now);
        var waiting = await PostAsync(station, afterGap, ct);
        Assert.Equal("retry_later", Receipt.Status(waiting));
        Assert.Equal("agent_sequence_gap", Receipt.ErrorCode(waiting));
        // Workstations use the existing operator authorization. File Audit alone negotiates a resend.
        await using (var authorize = new NpgsqlCommand("""
            insert into sli_agent_audit(action,actor,target,details)
            select 'sequence_gap_authorized','session:1',target,
                   jsonb_build_object('observation_id',id::text,'module_id','sli.workstations','confirm_loss',true)
            from sli_agent_audit where action='sequence_gap_observed' and target=@agent and details->>'packet_id'=@packet
            """, owner))
        {
            authorize.Parameters.AddWithValue("agent", agent.ToString("D"));
            authorize.Parameters.AddWithValue("packet", afterGap.Envelope.PacketId);
            Assert.Equal(1, await authorize.ExecuteNonQueryAsync(ct));
        }
        Assert.True(Receipt.IsDeliveryProof(afterGap.Envelope, await PostAsync(station, afterGap, ct)));
        run = await consumer.RunOnceAsync(10, ct);
        Assert.True(run.Imported == 1, string.Join(", ", run.PendingReasons));
        await VerifyProgramSummary(2);
        await using (var expire = new NpgsqlCommand("""
            insert into public.workstation_program_daily562
                select station_key,day-91,program_key,bucket,first_at-interval '91 days',
                    last_at-interval '91 days',launch_count,variants
                from public.workstation_program_daily562 where split_part(station_key,':',3)=@source;
            select public.trim_workstation_program_days562(90)
            """, owner))
        {
            expire.Parameters.AddWithValue("source", host.ToString("D"));
            await expire.ExecuteNonQueryAsync(ct);
        }
        await VerifyProgramSummary(2);
        await using (var replay = new NpgsqlCommand("update sli_agent_packet_inbox set imported_at=null where packet_id=@packet", owner))
        {
            replay.Parameters.AddWithValue("packet", Guid.Parse(afterGap.Envelope.PacketId));
            Assert.Equal(1, await replay.ExecuteNonQueryAsync(ct));
        }
        run = await consumer.RunOnceAsync(10, ct);
        Assert.True(run.Imported == 1, string.Join(", ", run.PendingReasons));
        await VerifyProgramSummary(2);

        async Task VerifyProgramSummary(long expectedCount)
        {
            await using var check = new NpgsqlCommand("""
                select launch_count,first_at,last_at,variants::text from public.workstation_program_daily562
                where split_part(station_key,':',3)=@source
                """, owner);
            check.Parameters.AddWithValue("source", host.ToString("D"));
            await using var rows = await check.ExecuteReaderAsync(ct);
            Assert.True(await rows.ReadAsync(ct));
            Assert.Equal(expectedCount, rows.GetInt64(0));
            Assert.Equal(at, rows.GetFieldValue<DateTimeOffset>(1));
            Assert.Equal(at.AddSeconds(expectedCount - 1), rows.GetFieldValue<DateTimeOffset>(2));
            Assert.DoesNotContain("CommandLine", rows.GetString(3), StringComparison.Ordinal);
            Assert.False(await rows.ReadAsync(ct));
        }

        // The historical rollback through 442 requires ASCII registration names.
        // Retained events and their source identifiers remain in the fixture.
        await using var clearRegistration = new NpgsqlCommand("update sli_agents set registration_host_name=null where id=@agent", owner);
        clearRegistration.Parameters.AddWithValue("agent", agent);
        Assert.Equal(1, await clearRegistration.ExecuteNonQueryAsync(ct));
    }

    private static async Task VerifyWorkstationRetirementAsync(SqlPostgresFixture fixture, NpgsqlConnection owner,
        AgentWorkstationInboxConsumer consumer, Guid host, Guid packet, DateTime day, CancellationToken ct)
    {
        await using var lifecycle = new LifecycleRuntime(name => name switch
        {
            "ADLOG_PG_DSN" => fixture.Dsn("sli_storage_lifecycle_login"),
            "ADLOG_STORAGE_LIFECYCLE_DELETE_DSN" => fixture.Dsn("sli_storage_lifecycle_delete_login"),
            _ => null
        }, new LifecycleFiles(fixture.Pg.Root));
        Assert.True(await lifecycle.TryLockAsync(StorageLifecycleWorker.LockName, ct));
        await VerifyCounts([1L, 2L, 3L], imported: true, quarantineReason: null);

        await lifecycle.ExpirePartitionsAsync(day.AddDays(14), 1000, ct);
        await using (var requeue = new NpgsqlCommand("update sli_agent_packet_inbox set imported_at=null where packet_id=@packet", owner))
        {
            requeue.Parameters.AddWithValue("packet", packet);
            Assert.Equal(1, await requeue.ExecuteNonQueryAsync(ct));
        }
        var replay = await consumer.RunOnceAsync(10, ct);
        Assert.Equal(1, replay.Quarantined);
        Assert.Equal(0, replay.Imported);
        const string cutoff = "short_event_outside_hot_retention";
        await VerifyCounts([2L, 3L], imported: false, quarantineReason: cutoff);

        await lifecycle.ExpirePartitionsAsync(day.AddDays(15), 1000, ct);
        Assert.Equal(0, (await consumer.RunOnceAsync(10, ct)).Scanned);
        await VerifyCounts([], imported: false, quarantineReason: cutoff);

        async Task VerifyCounts(long[] hotRecords, bool imported, string? quarantineReason)
        {
            await using var verify = new NpgsqlCommand("""
                select array(select event_record_id from event_hot
                             where method#>>'{$origin,source_instance_id}'=@host order by event_record_id),
                       (select coalesce(sum(event_count),0)::bigint from event_cold_daily
                        where method#>>'{$origin,source_instance_id}'=@host),
                       (select count(*) from event_cold_facts where method#>>'{$origin,source_instance_id}'=@host),
                       (select imported_at is not null from sli_agent_packet_inbox where packet_id=@packet),
                       (select reason_code from sli_agent_packet_quarantine where packet_id=@packet)
                """, owner);
            verify.Parameters.AddWithValue("host", host.ToString("D"));
            verify.Parameters.AddWithValue("packet", packet);
            await using var result = await verify.ExecuteReaderAsync(ct);
            Assert.True(await result.ReadAsync(ct));
            Assert.Equal(hotRecords, result.GetFieldValue<long[]>(0));
            Assert.Equal(1L, result.GetInt64(1));
            Assert.Equal(2L, result.GetInt64(2));
            Assert.Equal(imported, result.GetBoolean(3));
            Assert.Equal(quarantineReason, result.IsDBNull(4) ? null : result.GetString(4));
        }
    }

    private static async Task VerifyWorkstationPartitionLockOrderAsync(SqlPostgresFixture fixture,
        NpgsqlConnection observer, AgentWorkstationInboxConsumer consumer, CancellationToken ct)
    {
        await using var holder = await fixture.Pg.OpenAsync(ct);
        await using var held = await holder.BeginTransactionAsync(ct);
        await using (var acquire = new NpgsqlCommand("select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'))", holder, held))
            await acquire.ExecuteNonQueryAsync(ct);

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(30));
        var importing = consumer.RunOnceAsync(10, deadline.Token);
        bool? holdsHotLock = null;
        try
        {
            await using var waiting = new NpgsqlCommand("""
                select exists(select 1 from pg_locks h where h.pid=w.pid and h.granted
                              and h.locktype='relation' and h.relation='public.event_hot'::regclass)
                from pg_locks w where not w.granted and w.locktype='advisory' and @holder=any(pg_blocking_pids(w.pid))
                """, observer);
            waiting.Parameters.AddWithValue("holder", holder.ProcessID);
            while (!importing.IsCompleted)
            {
                if (await waiting.ExecuteScalarAsync(deadline.Token) is bool hotLocked)
                {
                    holdsHotLock = hotLocked;
                    break;
                }
                await Task.Delay(TimeSpan.FromMilliseconds(25), deadline.Token);
            }
        }
        finally
        {
            await held.RollbackAsync(ct);
        }

        var imported = await importing;
        Assert.True(imported.Imported == 1, string.Join(", ", imported.PendingReasons));
        Assert.Equal(false, holdsHotLock);
    }

    private sealed class PackagedWorkstationLog(EventRow[] rows) : IEventLogSource
    {
        public SourceBatch Read(string channel, ChannelProgress progress, int limit) => new(rows);
    }

    private sealed class WorkstationFixtureLog(string expected, int record, string xml) : IEventLogSource
    {
        public SourceBatch Read(string channel, ChannelProgress progress, int limit)
        {
            Assert.Equal(expected, channel);
            return new([new(xml, $"<Bookmark Channel='{channel}' RecordId='{record}' IsCurrent='true'/>")]);
        }
    }

    internal static async Task<JsonObject> PostAsync(HttpClient client, SignedPacket packet, CancellationToken ct)
    {
        using var response = await client.PostAsync(Intake, new StringContent(packet.ToCanonical(), Encoding.UTF8, "application/json"), ct);
        return await ReadAsync(response, ct);
    }

    private static async Task<JsonObject> GetReportAsync(HttpClient client, string path, CancellationToken ct)
    {
        using var response = await client.GetAsync(path, ct);
        return await ReadAsync(response, ct);
    }

    private static async Task<JsonObject> ReadAsync(HttpResponseMessage response, CancellationToken ct)
    {
        string body = await response.Content.ReadAsStringAsync(ct);
        Assert.True(response.StatusCode == HttpStatusCode.OK, $"{(int)response.StatusCode}: {body}");
        return JsonNode.Parse(body)!.AsObject();
    }

    internal static Sample CaptureSample(DateTimeOffset now, string source, Guid hostId, int recordId = EventRecordId)
    {
        var catalog = EventCatalog.Load();
        var policy = AgentAdDcValidator.NormalizePolicy(new JsonObject {
            ["source_name"] = source,
            ["connect_address"] = source,
            ["channels"] = new JsonObject { ["Security"] = true, ["System"] = true, ["Directory Service"] = true }
        }, false);
        string xml = $"""
            <Event xmlns="{EventXml.Namespace}"><System>
            <Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>{EventKind}</EventID>
            <EventRecordID>{recordId}</EventRecordID><TimeCreated SystemTime="{Iso8601.Format(now.AddMinutes(-1))}"/>
            <Channel>Security</Channel><Computer>{source}</Computer></System><EventData>
            <Data Name="TargetUserSid">{ParticipantSid}</Data>
            <Data Name="TargetUserName">synthetic-replay-user</Data><Data Name="TargetDomainName">EXAMPLE</Data>
            </EventData></Event>
            """;
        var capture = new AdDcModule(hostId.ToString("D"), AdDcConfig.Parse(policy, catalog), new SyntheticSecurityLog(xml, recordId), catalog);
        return Assert.IsType<Sample>(capture.Collect(null, now, "Security").Sample);
    }

    private sealed class SyntheticSecurityLog(string xml, int recordId) : IEventLogSource
    {
        public SourceBatch Read(string channel, ChannelProgress progress, int limit)
        {
            Assert.Equal("Security", channel);
            return new([new(xml, $"<Bookmark Channel='Security' RecordId='{recordId}' IsCurrent='true'/>")]);
        }
    }
}
