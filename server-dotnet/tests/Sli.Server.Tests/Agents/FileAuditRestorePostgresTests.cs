using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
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
using Sli.Server.Agents.FileAudit;
using Sli.Server.Auth.Lifecycle.Security;
using Sli.Server.Infrastructure;
using Sli.Server.InstallationSetup;
using Sli.Server.Tests.Semantic;
using Xunit;

namespace Sli.Server.Tests.Agents;

[Collection("Semantic producer environment")]
public sealed class FileAuditRestorePostgresTests(ITestOutputHelper output)
{
    private const string Control = "/api/v1/admin/agents/file-audit";
    private const string AgentReport = "/api/v1/agent/file-audit-report";
    private const string AgentIdentity = "/api/v1/agent/identity";
    private const string Intake = "/api/v1/agent/packets";
    private const string Scope = "scope:files";

    [Fact]
    public async Task System_status_includes_the_recovered_object_and_the_current_conflict_after_unassignment()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow;
        using var cert = new CertificateRequest("CN=dc.example.test", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        await AdDcImportPerformanceTests.SeedAsync(db, fixture.Pg.Root, cert, ct,
            Convert.ToHexStringLower(SHA256.HashData(key.ExportSubjectPublicKeyInfo())));
        await using var seed = new NpgsqlCommand("""
            update public.sli_agents set file_audit='{
              "request":{"config":{"source_kind":"server"},"command":{"action":"restore"}},
              "scopes":{"files":{"state":"blocked","reason_code":"restore_conflict"}},
              "last_recovery":{"object_id":"1:2:3","observed_at_utc":"2026-11-14T01:15:30Z"}
            }' where id=@agent
            """,db);
        seed.Parameters.AddWithValue("agent",AdDcImportPerformanceTests.Agent);
        Assert.Equal(1, await seed.ExecuteNonQueryAsync(ct));
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string,string?> {
            ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user")
        }).Build();
        var database = new InstallationDatabase(new PostgresConnectionFactory(config));
        var agents = await database.ReadAsync(session => session.QueryAsync(InstallationService.Sql("setup-agents.sql"), ct), ct);
        var item = Assert.Single(SetupCollectionHealth.View(agents, [], now)["items"]!.AsArray())!;
        Assert.True(item["file_audit_blocked"]!.GetValue<bool>());
        Assert.Equal("1:2:3", item["file_audit_recovery"]!["object_id"]!.ToString());
        Assert.Equal("2026-11-14T01:15:30Z", item["file_audit_recovery"]!["observed_at_utc"]!.ToString());
        Assert.Null(item["file_audit_scopes"]);
    }

    [Fact]
    public async Task Applied_file_scope_can_be_checked_and_restored_without_widening_admission()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 457);
        using var environment = new SemanticProducerPostgresTests.Admission(mode: null);
        environment.Set("ADLOG_POSTGRES_IMPORT_QUEUE_LOCK", Path.Combine(fixture.Pg.Root, "post-collection.lock"));
        environment.Set("SLI_PLUGIN_RUNTIME_DIR", null);
        environment.Set("SLI_PLUGIN_LOCK_DIR", null);
        var token = await fixture.SeedOwnerAsync(ct);
        var agentId = AdDcImportPerformanceTests.Agent;
        var hostId = AdDcImportPerformanceTests.Host;
        using var certificates = new WriteSqlPostgresTests.Certificates();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=synthetic.example.test", key, HashAlgorithmName.SHA256);
        using var peer = certificates.Ca.Issue(request, agentId, hostId);
        var trustPath = Path.Combine(fixture.Pg.Root, "synthetic-agent-trust.pem");
        await File.WriteAllTextAsync(trustPath,
            certificates.Root.ExportCertificatePem() + "\n" + certificates.Issuer.ExportCertificatePem(), ct);
        environment.Set("ConnectionStrings__Sli", fixture.Dsn("adlog_user"));
        environment.Set("Sli__AgentMtlsCaFile", trustPath);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await AdDcImportPerformanceTests.SeedAsync(owner, fixture.Pg.Root, peer, ct,
            Convert.ToHexStringLower(SHA256.HashData(key.ExportSubjectPublicKeyInfo())));
        await using (var manage = new NpgsqlCommand("""
            update public.sli_agents set policy_revision=6, collection_policy=jsonb_set(collection_policy,'{manage_windows_audit}','true')
            where id=@agent
            """, owner))
        {
            manage.Parameters.AddWithValue("agent", agentId);
            await manage.ExecuteNonQueryAsync(ct);
        }

        var settings = new Dictionary<string, string?> {
            ["Sli:TrustedProxies"] = "",
            ["Sli:AuthRequired"] = "1",
            ["Sli:AllowUnauthenticated"] = "0",
            ["Sli:OwnerSetup"] = "0",
            ["Sli:ProjectRoot"] = PostCollectionPostgres.Repository(),
            ["Sli:DataDirectory"] = Path.Combine(fixture.Pg.Root, "data-runtime"),
            ["Sli:LogDirectory"] = Path.Combine(fixture.Pg.Root, "logs-runtime"),
            ["Sli:Storage:ArchiveRoot"] = fixture.Pg.Root,
            ["Sli:Storage:HistoryReadMode"] = "primary",
            ["Sli:AgentServerCaFile"] = Path.Combine(fixture.Pg.Root, "missing-server-ca.crt"),
            ["urls"] = "http://127.0.0.1:0"
        };
        using var host = new WebApplicationFactory<Program>().WithWebHostBuilder(builder => builder
            .UseTestServer()
            .ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(settings))
            .ConfigureLogging(logging => logging.ClearProviders())
            .ConfigureServices(services => {
                services.RemoveAll<IHostedService>();
                services.AddSingleton(certificates.Ca);
            }));
        HttpClient Client(X509Certificate2? cert = null) => new(host.Server.CreateHandler(context => {
            context.Features.Get<IHttpRequestFeature>()!.RawTarget = context.Request.Path + context.Request.QueryString;
            context.Connection.ClientCertificate = cert;
        })) { BaseAddress = new Uri("https://localhost") };
        using var admin = Client();
        admin.DefaultRequestHeaders.Add("Cookie", "adlog_session=" + token);
        using var agent = Client(peer);

        var (envelope, filePacket, filePolicy) = AgentFileAuditValidatorTests.ActionPacket("permissions", 4670);
        string sourceName = AdDcImportPerformanceTests.Source;
        var config = (JsonObject)filePolicy.Value.DeepClone();
        config["source_name"] = sourceName;
        var policy = FileAuditPolicy.Parse(config);
        filePacket["header"]!["source"] = sourceName;
        var fileEvent = filePacket["records"]![0]!["payload"]!.AsObject();
        fileEvent["computer_name"] = sourceName;
        var now = Iso8601.Truncate(DateTimeOffset.UtcNow);
        var minute = new DateTimeOffset(now.Year, now.Month, now.Day, now.Hour, now.Minute, 0, TimeSpan.Zero);
        fileEvent["minute_utc"] = Iso8601.Format(minute);
        fileEvent["time_created"] = Iso8601.Format(now);
        fileEvent["first_seen_utc"] = Iso8601.Format(now);
        fileEvent["last_seen_utc"] = Iso8601.Format(now);
        await using var runtime = new DirectAdDcRuntime(NpgsqlDataSource.Create(fixture.Dsn("sli_storage_login")),
            Path.Combine(PostCollectionPostgres.Repository(), "config", "event_catalog.json"));
        var consumer = new AgentWorkstationInboxConsumer(host.Services.GetRequiredService<IPostgresConnectionFactory>(), runtime);
        var signer = new EcdsaPacketSigner(key);
        string statusPath = Control + "?agent_id=" + agentId;

        async Task<JsonObject> Queue(string action, string commandId, long currentRevision, bool removeAssignment = false)
        {
            var command = new JsonObject {
                ["contract_id"] = "sli.file-audit.audit-command.v1", ["command_id"] = commandId, ["action"] = action,
                ["policy_revision"] = (currentRevision + 1).ToString(CultureInfo.InvariantCulture),
                ["collection_scope_ids"] = new JsonArray(Scope)
            };
            var body = new JsonObject {
                ["agent_id"] = agentId.ToString(), ["expected_revision"] = currentRevision,
                ["config"] = policy.Value.DeepClone(), ["command"] = command
            };
            if (action == "apply")
            {
                body["enabled"] = true;
                body["activate_collection"] = true;
            }
            if (removeAssignment)
                body["remove_assignment"] = true;
            using var response = await Post(admin, Control, body, ct);
            var result = await Read(response, HttpStatusCode.OK, ct);
            Assert.Equal(commandId, result["command_id"]!.ToString());
            Assert.Equal("pending", result["state"]!.ToString());
            return command;
        }

        JsonObject SignedFile(string revision, string scope)
        {
            var payload = (JsonObject)filePacket.DeepClone();
            var source = hostId.ToString("D");
            payload["header"]!["generation"] = source;
            payload["header"]!["observed_at_utc"] = Iso8601.Format(now);
            payload["context"]!["policy_revision"] = revision;
            payload["records"]![0]!["payload"]!["collection_scope_id"] = scope;
            var after = JsonNode.Parse(envelope.CursorAfter.Token)!.AsObject();
            after["generation"] = source;
            return Packets.Make(signer, agentId.ToString(), 1,
                new Sample("sli.file-audit", source, "Security", source,
                    envelope.CursorBefore, new Cursor("bookmark", after.ToJsonString()), payload, PolicyRevision: revision,
                    ContinuityState: "not_proven", FilteredCount: 0, LostCount: 0), now).ToJson();
        }

        async Task<JsonObject> SendPacket(JsonObject data)
        {
            using var response = await Post(agent, Intake, data, ct);
            return await Read(response, HttpStatusCode.OK, ct);
        }

        async Task Confirm(JsonObject report)
        {
            using var response = await Post(agent, AgentReport, report, ct);
            Assert.Equal("accepted", (await Read(response, HttpStatusCode.OK, ct))["status"]!.ToString());
        }

        async Task<(string ShareKey, string RootPath)> AssertSavedCommand(JsonObject command)
        {
            using var response = await admin.GetAsync(Control + "/catalog?agent_id=" + agentId, ct);
            var catalog = await Read(response, HttpStatusCode.OK, ct);
            var saved = Assert.IsType<JsonObject>(catalog["saved_command"]);
            foreach (string field in new[] { "command_id", "action", "policy_revision", "collection_scope_ids" })
                Assert.True(JsonNode.DeepEquals(command[field], saved[field]), $"Catalog returned a different {field}");
            var selection = Assert.IsType<JsonObject>(catalog["saved_selection"]);
            Assert.Equal(Scope, selection["collection_scope_id"]!.GetValue<string>());
            string rootPath = selection["path"]!.GetValue<string>();
            Assert.Equal(@"C:\Files", rootPath);
            string shareKey = catalog["saved_report_share_key"]!.GetValue<string>();
            var reportKey = JsonNode.Parse(shareKey)!.AsArray();
            Assert.Equal(new[] { agentId.ToString("D"), hostId.ToString("D"), Scope },
                reportKey.Select(value => value!.GetValue<string>()).ToArray());

            using var receipt = await admin.GetAsync(statusPath, ct);
            var status = await Read(receipt, HttpStatusCode.OK, ct);
            Assert.Equal(command["command_id"]!.GetValue<string>(), status["command"]!["command_id"]!.GetValue<string>());
            Assert.Equal("verified", status["state"]!.GetValue<string>());
            return (shareKey, rootPath);
        }

        var initial = await agent.GetFromJsonAsync<JsonObject>(AgentIdentity, ct);
        Assert.NotNull(initial);
        Assert.False(initial.ContainsKey("current_ca_sha256"));
        Assert.False(initial.ContainsKey("server_trust"));
        var adAssignment = initial["assigned_modules"]!.AsArray().Single(
            item => item?["module_id"]?.ToString() == "sli.windows.ad-dc")!.DeepClone();
        var applied = await Queue("apply", "synthetic-apply", initial["policy_revision"]!.GetValue<long>());
        var applyRevision = applied["policy_revision"]!.ToString();
        Assert.Equal("retry_later", (await SendPacket(SignedFile(applyRevision, Scope)))["status"]!.ToString());
        var appliedReport = Report(policy, applied, now);
        await Confirm(appliedReport);
        var (shareKey, rootPath) = await AssertSavedCommand(applied);
        // Continue from a native apply written before the server stored its origin separately.
        await using (var legacyApply = new NpgsqlCommand("""
            update public.sli_agents set file_audit=file_audit-'permissions_restore_origin' where id=@agent
            """, owner))
        {
            legacyApply.Parameters.AddWithValue("agent", agentId);
            Assert.Equal(1, await legacyApply.ExecuteNonQueryAsync(ct));
        }
        var otherScope = await SendPacket(SignedFile(applyRevision, "scope:other"));
        var beforeFileReceipt = await admin.GetFromJsonAsync<JsonObject>(statusPath, ct);
        Assert.Null(beforeFileReceipt!["last_event"]);
        var fileReceipt = await SendPacket(SignedFile(applyRevision, Scope));
        Assert.Equal("agent_file_audit_packet_invalid", otherScope["error_code"]!.ToString());
        Assert.True(fileReceipt["status"]!.ToString() == "committed", fileReceipt.ToJsonString());
        var afterFileReceipt = await admin.GetFromJsonAsync<JsonObject>(statusPath, ct);
        Assert.Equal(Scope, afterFileReceipt!["last_event"]?["collection_scope_id"]?.ToString());
        Assert.Equal(Iso8601.Format(now), afterFileReceipt["last_event"]?["observed_at"]?.ToString());
        Assert.Equal(fileReceipt["committed_at_utc"]?.ToString(), afterFileReceipt["last_event"]?["received_at"]?.ToString());
        var fileImport = await consumer.RunOnceAsync(1, ct);
        Assert.True(fileImport.Imported == 1, string.Join(", ", fileImport.PendingReasons));

        string window = $"period=custom&from={now.AddMinutes(-1).UtcDateTime:O}&to={now.AddMinutes(1).UtcDateTime:O}";
        string filter = $"source_kind=server&share={Uri.EscapeDataString(shareKey)}&path={Uri.EscapeDataString(rootPath)}&include_nested=true&operation=permissions";
        using (var response = await admin.GetAsync($"/api/v2/reports/file-audit.permission-changes/data?{window}&{filter}", ct))
        {
            var report = await Read(response, HttpStatusCode.OK, ct);
            var row = Assert.IsType<JsonObject>(Assert.Single(report["items"]!.AsArray()));
            Assert.Equal(agentId.ToString("D"), row["agent_id"]!.ToString());
            Assert.Equal(hostId.ToString("D"), row["source_instance_id"]!.ToString());
            Assert.Equal(Scope, row["collection_scope_id"]!.ToString());
            Assert.Equal(fileEvent["path"]!.ToString(), row["path"]!.ToString());
            Assert.Equal(now, DateTimeOffset.Parse(row["observed_at"]!.GetValue<string>(), CultureInfo.InvariantCulture));
            var evidence = Assert.IsType<JsonObject>(Assert.Single(row["evidence"]!.AsArray()));
            Assert.Equal(4670, evidence["event_id"]!.GetValue<int>());
            Assert.Equal(fileEvent["record_id"]!.ToString(), evidence["record_id"]!.ToString());
        }

        var recheck = await Queue("check", "synthetic-recheck", long.Parse(applyRevision, CultureInfo.InvariantCulture));
        var beforeRestore = await agent.GetFromJsonAsync<JsonObject>(AgentIdentity, ct);
        Assert.Equal("module_disabled", (await SendPacket(SignedFile(applyRevision, Scope)))["error_code"]!.ToString());
        var recheckReport = Report(policy, recheck, now.AddSeconds(1));
        using var checkedReport = await Post(agent, AgentReport, recheckReport, ct);
        output.WriteLine($"Repeat check report HTTP {(int)checkedReport.StatusCode}");
        await AssertSavedCommand(recheck);

        var restore = await Queue("restore", "synthetic-restore", beforeRestore!["policy_revision"]!.GetValue<long>(), removeAssignment: true);
        var restoring = await agent.GetFromJsonAsync<JsonObject>(AgentIdentity, ct);
        Assert.DoesNotContain(restoring!["assigned_modules"]!.AsArray(), item => item?["module_id"]?.ToString() == "sli.file-audit");
        Assert.True(JsonNode.DeepEquals(restore, restoring["file_audit"]?["command"]));
        var restoreReport = Report(policy, restore, now.AddSeconds(2));
        await Confirm(restoreReport);
        await Confirm(restoreReport);
        Assert.Equal("accepted", (await Read(checkedReport, HttpStatusCode.OK, ct))["status"]!.ToString());
        var restored = await admin.GetFromJsonAsync<JsonObject>(statusPath, ct);
        Assert.Equal("synthetic-restore", restored!["command"]!["command_id"]!.ToString());
        Assert.Equal("verified", restored["state"]!.ToString());
        Assert.NotNull(restored["reported_at"]);
        Assert.Equal("verified", restored["scopes"]![Scope]!["state"]!.ToString());
        Assert.False(restored["may_own_audit"]!.GetValue<bool>());

        var reapplied = await Queue("apply", "synthetic-pending-apply",
            long.Parse(restore["policy_revision"]!.ToString(), CultureInfo.InvariantCulture));
        var nextCheck = await Queue("check", "synthetic-pending-check",
            long.Parse(reapplied["policy_revision"]!.ToString(), CultureInfo.InvariantCulture));
        var lastCheck = await Queue("check", "synthetic-later-check",
            long.Parse(nextCheck["policy_revision"]!.ToString(), CultureInfo.InvariantCulture));
        var nextRestore = await Queue("restore", "synthetic-next-restore",
            long.Parse(lastCheck["policy_revision"]!.ToString(), CultureInfo.InvariantCulture), removeAssignment: true);
        var lateApply = Report(policy, reapplied, now.AddSeconds(3));
        var lateCheck = Report(policy, nextCheck, now.AddSeconds(4));
        var unrelated = (JsonObject)lateCheck.DeepClone();
        unrelated["command_id"] = "synthetic-unrequested";
        using (var refused = await Post(agent, AgentReport, unrelated, ct))
            Assert.Equal("file_audit_result_invalid", (await Read(refused, HttpStatusCode.BadRequest, ct))["error"]!.ToString());
        var otherReportScope = (JsonObject)lateCheck.DeepClone();
        otherReportScope["scopes"]![0]!["collection_scope_id"] = "scope:other";
        using (var refused = await Post(agent, AgentReport, otherReportScope, ct))
            Assert.Equal("file_audit_result_invalid", (await Read(refused, HttpStatusCode.BadRequest, ct))["error"]!.ToString());
        await Confirm(lateApply);
        await Confirm(lateCheck);
        var pending = await admin.GetFromJsonAsync<JsonObject>(statusPath, ct);
        Assert.Equal("synthetic-next-restore", pending!["command"]!["command_id"]!.ToString());
        Assert.Equal("pending", pending["state"]!.ToString());
        Assert.True(pending["may_own_audit"]!.GetValue<bool>());
        var ad = AgentPacketReportPostgresTests.CaptureSample(now, sourceName, hostId);
        var adReceipt = await SendPacket(Packets.Make(signer, agentId.ToString(), 1, ad, now).ToJson());
        Assert.True(adReceipt["status"]!.ToString() == "committed", adReceipt.ToJsonString());
        var adImport = await consumer.RunOnceAsync(1, ct);
        Assert.True(adImport.Imported == 1, string.Join(", ", adImport.PendingReasons));
        var oldRollback = Report(policy, nextRestore, now.AddSeconds(5));
        await Confirm(oldRollback);

        var final = await agent.GetFromJsonAsync<JsonObject>(AgentIdentity, ct);
        Assert.True(JsonNode.DeepEquals(adAssignment, final!["assigned_modules"]!.AsArray().Single(
            item => item?["module_id"]?.ToString() == "sli.windows.ad-dc")));
        await using var receipt = new NpgsqlCommand("""
            select (select count(*) from public.sli_agent_receipts where packet_id=@packet)=1
                and exists(select 1 from public.sli_agent_packet_inbox
                    where packet_id=@ad_packet and envelope->>'module_id'='sli.windows.ad-dc' and imported_at is not null)
                and (select count(*) from sli_plugin_file_audit.audit_receipts where agent_id=@agent
                     and command_id in ('synthetic-apply','synthetic-recheck','synthetic-restore','synthetic-next-restore'))=4
                and not exists (select 1 from sli_plugin_file_audit.audit_receipts where agent_id=@agent
                                and command_id in ('synthetic-pending-apply','synthetic-pending-check'))
            """, owner);
        receipt.Parameters.AddWithValue("packet", Guid.Parse(fileReceipt["packet_id"]!.ToString()));
        receipt.Parameters.AddWithValue("ad_packet", Guid.Parse(adReceipt["packet_id"]!.ToString()));
        receipt.Parameters.AddWithValue("agent", agentId);
        Assert.Equal(true, await receipt.ExecuteScalarAsync(ct));

        await VerifySupersededRollback(admin, agent, owner, oldRollback, ct);
    }

    private static async Task VerifySupersededRollback(HttpClient admin, HttpClient agent, NpgsqlConnection owner,
        JsonObject oldRollback, CancellationToken ct)
    {
        Assert.Equal("14", oldRollback["policy_revision"]!.ToString());
        var agentId = AdDcImportPerformanceTests.Agent;
        var source = AdDcImportPerformanceTests.Host.ToString("D");
        var scope = FileAuditCatalog.ScopeId(source, "Projects", @"C:\Projects");
        var statusPath = Control + "?agent_id=" + agentId;
        await using (var catalog = new NpgsqlCommand("""
            update public.sli_file_audit_smb_catalog set supported_until=now()+interval '15 minutes',
                cached_at=now(), cached_shares='[{"Name":"Projects","Path":"C:\\Projects"}]'
            where agent_id=@agent and source_id=@source
            """, owner))
        {
            catalog.Parameters.AddWithValue("agent", agentId);
            catalog.Parameters.AddWithValue("source", source);
            Assert.Equal(1, await catalog.ExecuteNonQueryAsync(ct));
        }

        async Task<JsonObject> Change(string action, int revision)
        {
            using var response = await Post(admin, Control, new JsonObject {
                ["agent_id"] = agentId.ToString(), ["source_instance_id"] = source, ["action"] = action,
                ["expected_revision"] = revision - 1, ["collection_scope_ids"] = new JsonArray(scope)
            }, ct);
            var queued = await Read(response, HttpStatusCode.OK, ct);
            var identity = await agent.GetFromJsonAsync<JsonObject>(AgentIdentity, ct);
            var request = identity!["file_audit"]!;
            Assert.Equal(queued["command_id"]!.ToString(), request["command"]!["command_id"]!.ToString());
            if (action == "restore")
                Assert.DoesNotContain(identity["assigned_modules"]!.AsArray(), m => m?["module_id"]?.ToString() == "sli.file-audit");
            return Report(FileAuditPolicy.Parse(request["config"]!.AsObject()), request["command"]!.AsObject(),
                Iso8601.Truncate(DateTimeOffset.UtcNow));
        }

        async Task ConfirmCurrent(JsonObject report)
        {
            using var response = await Post(agent, AgentReport, report, ct);
            Assert.Equal("accepted", (await Read(response, HttpStatusCode.OK, ct))["status"]!.ToString());
            var status = await admin.GetFromJsonAsync<JsonObject>(statusPath, ct);
            Assert.Equal(report["command_id"]!.ToString(), status!["command"]!["command_id"]!.ToString());
            Assert.Equal("verified", status["scopes"]![scope]!["state"]!.ToString());
            Assert.Equal(report["ownership_remaining"]!.GetValue<bool>(), status["may_own_audit"]!.GetValue<bool>());
        }

        await Change("apply", 15);
        var apply = await Change("apply", 16);
        using (var retry = await Post(agent, AgentReport, oldRollback, ct))
            Assert.True((await Read(retry, HttpStatusCode.OK, ct))["superseded"]!.GetValue<bool>());
        var rollback = await Change("restore", 17);
        var before = await admin.GetFromJsonAsync<JsonObject>(statusPath, ct);
        Assert.Equal("pending", before!["state"]!.ToString());
        Assert.True(before["may_own_audit"]!.GetValue<bool>());
        var forged = oldRollback.DeepClone().AsObject();
        forged["scopes"]![0]!["collection_scope_id"] = scope;
        using (var refused = await Post(agent, AgentReport, forged, ct))
            Assert.Equal("file_audit_result_invalid", (await Read(refused, HttpStatusCode.BadRequest, ct))["error"]!.ToString());
        var unknown = oldRollback.DeepClone().AsObject();
        unknown["command_id"] = "synthetic-unknown-restore";
        using (var refused = await Post(agent, AgentReport, unknown, ct))
            Assert.Equal("file_audit_result_invalid", (await Read(refused, HttpStatusCode.BadRequest, ct))["error"]!.ToString());
        foreach (var late in new[] { oldRollback, apply })
        {
            using var response = await Post(agent, AgentReport, late, ct);
            var ack = await Read(response, HttpStatusCode.OK, ct);
            Assert.Equal("accepted", ack["status"]!.ToString());
            Assert.True(ack["superseded"]!.GetValue<bool>());
        }
        Assert.True(JsonNode.DeepEquals(before, await admin.GetFromJsonAsync<JsonObject>(statusPath, ct)));
        await using var evidence = new NpgsqlCommand("""
            select not exists(select 1 from sli_plugin_file_audit.audit_receipts where agent_id=@agent
                              and command_id in (@apply,@rollback))
            """, owner);
        evidence.Parameters.AddWithValue("agent", agentId);
        evidence.Parameters.AddWithValue("apply", apply["command_id"]!.ToString());
        evidence.Parameters.AddWithValue("rollback", rollback["command_id"]!.ToString());
        Assert.Equal(true, await evidence.ExecuteScalarAsync(ct));
        await ConfirmCurrent(rollback);
        await ConfirmCurrent(rollback);
        await ConfirmCurrent(await Change("apply", 18));
        foreach (var (action, revision) in new[] { ("restore", 19), ("apply", 21) })
        {
            var blocked = await Change(action, revision);
            blocked["ownership_remaining"] = true;
            blocked["scopes"]![0]!["state"] = "blocked";
            blocked["scopes"]![0]!["reason_code"] = action == "restore" ? "restore_conflict" : "policy_blocked";
            using (var result = await Post(agent, AgentReport, blocked, ct))
                await Read(result, HttpStatusCode.OK, ct);
            var status = await admin.GetFromJsonAsync<JsonObject>(statusPath, ct);
            Assert.True(status!["can_accept_current"]!.GetValue<bool>());
            var accept = new JsonObject {
                ["agent_id"]=agentId.ToString(), ["expected_revision"]=revision, ["command_id"]=blocked["command_id"]!.DeepClone(),
                ["action"]="accept_current", ["confirm"]=false
            };
            using (var refused = await Post(admin, Control, accept, ct))
                Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
            accept["confirm"] = true;
            using var queued = await Post(admin, Control, accept, ct);
            var retry = await Read(queued, HttpStatusCode.OK, ct);
            Assert.Equal("pending",retry["state"]!.ToString());
            using (var stale = await Post(admin, Control, accept, ct))
                Assert.Equal(HttpStatusCode.Conflict, stale.StatusCode);
            var identity = await agent.GetFromJsonAsync<JsonObject>(AgentIdentity, ct);
            var request = FileAuditPolicy.ParseRequest(identity!["file_audit"]!.AsObject());
            Assert.Equal(blocked["command_id"]!.ToString(), request["accept_after"]!.ToString());
            var command = request["command"]!.AsObject();
            Assert.Equal(action, command["action"]!.ToString());
            Assert.Equal(retry["command_id"]!.ToString(), command["command_id"]!.ToString());
            Assert.Equal(scope, Assert.Single(command["collection_scope_ids"]!.AsArray())!.ToString());
            await using var logged = new NpgsqlCommand("""
                select count(*) from public.sli_agent_audit where target=@agent and action='file_audit_command'
                  and details->>'command_id'=@retry and details->>'previous_command_id'=@prior
                  and details->'accept_current'='true'::jsonb and actor like 'session:%'
                """, owner);
            logged.Parameters.AddWithValue("agent",agentId.ToString());
            logged.Parameters.AddWithValue("retry",command["command_id"]!.ToString());
            logged.Parameters.AddWithValue("prior",blocked["command_id"]!.ToString());
            Assert.Equal(1L, await logged.ExecuteScalarAsync(ct));
            await ConfirmCurrent(Report(FileAuditPolicy.Parse(request["config"]!.AsObject()),command,Iso8601.Truncate(DateTimeOffset.UtcNow)));
        }
        var healed = await Change("restore", 23);
        healed["recovered_object_id"] = "1:2:3";
        await ConfirmCurrent(healed);
        await using var recovered = new NpgsqlCommand("""
            select file_audit->'last_recovery' from public.sli_agents where id=@agent
            """, owner);
        recovered.Parameters.AddWithValue("agent",agentId);
        var entry = JsonNode.Parse((string)(await recovered.ExecuteScalarAsync(ct))!)!;
        Assert.Equal("1:2:3",entry["object_id"]!.ToString());
        Assert.Equal(healed["observed_at_utc"]!.ToString(),entry["observed_at_utc"]!.ToString());
    }

    private static async Task<HttpResponseMessage> Post(HttpClient client, string path, JsonObject body, CancellationToken ct)
    {
        using var content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");
        return await client.PostAsync(path, content, ct);
    }

    private static async Task<JsonObject> Read(HttpResponseMessage response, HttpStatusCode expected, CancellationToken ct)
    {
        string body = await response.Content.ReadAsStringAsync(ct);
        Assert.True(response.StatusCode == expected, $"Expected HTTP {(int)expected}, got {(int)response.StatusCode} {body}");
        return JsonNode.Parse(body)!.AsObject();
    }

    private static JsonObject Report(FileAuditPolicy policy, JsonObject command, DateTimeOffset observed)
    {
        var time = Iso8601.Format(observed);
        var commandId = command["command_id"]!.ToString();
        var revision = command["policy_revision"]!.ToString();
        var action = command["action"]!.ToString();
        var root = policy.Roots[0]!;
        var scope = root["collection_scope_id"]!.ToString();
        var masks = new JsonObject(policy.RequiredMasks().Select(mask =>
            new KeyValuePair<string, JsonNode?>(mask.Key, JsonValue.Create(mask.Value))));
        var snapshot = new JsonObject {
            ["contract_id"] = "sli.file-audit.inventory.v1", ["collection_scope_id"] = scope,
            ["policy_revision"] = revision, ["observed_at_utc"] = time,
            ["scan_id"] = AuthAudit.Uuid5(commandId + time).ToString(), ["page_number"] = 0,
            ["has_more"] = false, ["completeness"] = "complete", ["unread_objects"] = 0,
            ["share"] = new JsonObject { ["name"] = root["share_name"]!.DeepClone(), ["path"] = root["path"]!.DeepClone(), ["dacl"] = "", ["complete"] = true },
            ["local_groups"] = new JsonObject { ["complete"] = true, ["groups"] = new JsonArray() },
            ["objects"] = new JsonArray(new JsonObject { ["path"] = root["path"]!.DeepClone(), ["object_id"] = "fixture",
                ["object_type"] = "directory", ["owner_sid"] = "S-1-5-18", ["dacl"] = "", ["sacl"] = "",
                ["sacl_protected"] = false, ["sacl_missing"] = false })
        };
        string digest = Packets.Digest(snapshot);
        snapshot["snapshot_sha256"] = digest;
        snapshot["snapshot_id"] = AuthAudit.Uuid5(commandId + digest).ToString();
        return new JsonObject {
            ["contract_id"] = "sli.file-audit.audit-result.v1", ["command_id"] = commandId,
            ["action"] = action, ["policy_revision"] = revision, ["observed_at_utc"] = time,
            ["ownership_remaining"] = action == "apply",
            ["snapshots"] = new JsonArray(snapshot),
            ["scopes"] = new JsonArray(new JsonObject { ["collection_scope_id"] = scope, ["state"] = "verified",
                ["reason_code"] = "ok", ["required_masks"] = masks, ["actual_masks"] = masks.DeepClone() })
        };
    }
}
