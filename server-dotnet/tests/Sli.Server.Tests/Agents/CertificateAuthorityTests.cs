using System.Net;
using System.Text;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Access;
using Sli.Server.Agents.Certificates;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Registry;
using Sli.Server.Auth;
using Sli.Server.Hosting;
using Sli.Server.Tests.Domains;
using Xunit;
using static Sli.Agent.Core.CertificateAuthorityAudit;

namespace Sli.Server.Tests.Agents;

public sealed class CertificateAuthorityTests
{
    private static readonly Principal Admin = new("session", 1, "admin");
    private static readonly string[] Required = ["events.view", "field.security", "field.technical", "access.manage"];
    private static readonly object Global = new { kind = "all" };
    private static JsonElement Grant(object scope, string[] fields, string effect = "allow") =>
        JsonSerializer.SerializeToElement(new { report_key = "events.explorer", scope_json = scope,
            field_categories = fields, allowed_actions = new[] { "view" }, effect });
    private static AccessDecision Access(JsonElement[] reports, string? limited = null, object? scope = null, bool deny = false)
    {
        string[] fields = ["technical", "security"];
        var definition = JsonSerializer.SerializeToElement(new
        {
            report_key = "events.explorer", version = 1, dataset_version = 1,
            definition_json = new { field_categories = fields, required_capabilities = new[] { "events.view" }, actions = new[] { "view" } },
            fields_json = fields.Select(category => new { category }), actions_json = new[] { "view" },
        });
        var policies = Required.Select(key => JsonSerializer.SerializeToElement(new { capability_key = key, effect = "allow",
            scope_json = key == limited && !deny ? scope : Global })).ToList();
        if (deny) policies.Add(JsonSerializer.SerializeToElement(new { capability_key = limited, effect = "deny", scope_json = scope }));
        var facts = new AccessFacts(false, "admin", [], [], policies, [], [], reports, [definition]);
        return new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
    }
    private static readonly JsonElement Whole = Grant(Global, ["technical", "security"]);
    private static readonly AccessDecision Full = Access([Whole]);

    [Fact]
    public void Only_global_administration_and_security_access_can_inspect()
    {
        Assert.True(CertificateAuthorityControl.CanRead(Admin, Full));
        Assert.False(CertificateAuthorityControl.CanRead(new("api_key", 1, "admin"), Full));
        Assert.False(CertificateAuthorityControl.CanRead(new("session", 1, "viewer"), Full));
        Assert.False(CertificateAuthorityControl.CanRead(Admin, Access([])));
        Assert.False(CertificateAuthorityControl.CanRead(Admin,
            Access([Grant(Global, ["technical"]), Grant(Global, ["security"])])));
        Assert.False(CertificateAuthorityControl.CanRead(Admin,
            Access([Whole, Grant(Global, ["security"], "deny")])));
        foreach (object scope in new object[] { new { kind = "server", ids = new[] { 2 } },
            new { kind = "domain", ids = new[] { 3 } }, new { kind = "channel", values = new[] { "Security" } } })
        {
            Assert.False(CertificateAuthorityControl.CanRead(Admin, Access([Grant(scope, ["security", "technical"])])));
            Assert.False(CertificateAuthorityControl.CanRead(Admin,
                Access([Grant(Global, ["technical"]), Grant(scope, ["technical", "security"])])));
            foreach (string key in Required)
            {
                Assert.False(CertificateAuthorityControl.CanRead(Admin, Access([Whole], key, scope)));
                Assert.False(CertificateAuthorityControl.CanRead(Admin, Access([Whole], key, scope, deny: true)));
            }
        }
    }

    [Theory]
    [InlineData("domain_controller", "LanmanNT")]
    [InlineData("domain_controller", "ServerNT")]
    [InlineData("workstation", "WinNT")]
    [InlineData("file_server", "LanmanNT")]
    [InlineData("file_server", "WinNT")]
    [InlineData("file_server", null)]
    public void No_role_inference_from_event_id(string role, string? product)
    {
        var row = new JsonObject
        {
            ["machine_role"] = role, ["status"] = "active", ["assigned_modules"] = new JsonArray(),
            ["rights_probe"] = new JsonObject { ["windows_product_type"] = product, [Capability] = true },
            ["event_id"] = 4882,
        };
        Assert.False(CertificateAuthorityControl.Server(row));
        row["machine_role"] = "file_server";
        row["rights_probe"]!["windows_product_type"] = "ServerNT";
        Assert.True(CertificateAuthorityControl.Server(row));
        row["assigned_modules"] = new JsonArray(AdDcModule.ModuleId);
        Assert.False(CertificateAuthorityControl.Server(row));
    }

    [Fact]
    public void Dc_probe_requires_a_matching_active_registration_and_dc_module()
    {
        var probe = new JsonObject { ["windows_product_type"] = "LanmanNT" };
        var dc = new JsonObject { ["module_id"] = AdDcModule.ModuleId, ["enabled"] = true };
        var modules = new JsonArray(dc);
        var row = new JsonObject { ["status"] = "active", ["machine_role"] = "domain_controller",
            ["rights_probe"] = probe, ["assigned_modules"] = modules };
        Assert.True(CertificateAuthorityControl.Server(row));
        dc["enabled"] = false;
        Assert.False(CertificateAuthorityControl.Server(row));
        dc["enabled"] = true;
        probe["identity_conflict"] = "duplicate";
        Assert.False(CertificateAuthorityControl.Server(row));
        probe.Remove("identity_conflict");
        probe["certificate_reissue_required"] = true;
        Assert.False(CertificateAuthorityControl.Server(row));
        probe.Remove("certificate_reissue_required");
        row["status"] = "disabled";
        Assert.False(CertificateAuthorityControl.Server(row));
        row["status"] = "active";
        modules.Add(WorkstationsModule.ModuleId);
        Assert.False(CertificateAuthorityControl.Server(row));
    }

    private sealed class Journal(bool missing = false, bool dc = false) : IJournal
    {
        public Role Inspect() => missing ? new("missing") : new("available", new string('b', 64), dc ? new(true, true, false) : null);
        public Boundary Head() => new(1, DateTimeOffset.UnixEpoch, null);
        public IEnumerable<Entry> Read(DateTimeOffset from, DateTimeOffset to) =>
            [new(4882, 52, to, Channel, Provider, true), new(4885, 51, from, Channel, Provider, true)];
    }

    [Fact]
    public async Task Optional_ca_registration_uses_signed_agent_without_enabling_file_audit() =>
        await VerifyRegistrationAsync(dc: false);

    internal static async Task<JsonObject> VerifyRegistrationAsync(bool dc)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 609);
        await using var db = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await db.OpenAsync(ct);
        using var certificates = new WriteSqlPostgresTests.Certificates();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var audit = new AgentControlAudit();
        var identities = new AgentIdentityService(certificates.Ca);
        var control = new AgentClientControlService(audit, TimeProvider.System);
        var host = Guid.NewGuid();
        const string name = "ca-fixture.example.test";
        string product = dc ? "LanmanNT" : "ServerNT";
        if (dc)
        {
            await using var owner = await fixture.Pg.OpenAsync(ct);
            await using var seed = new NpgsqlCommand("""
                insert into servers(domain_id,hostname,fqdn,role)
                select id,@name,@name,'domain_controller' from domains where fqdn='example.test'
                """, owner);
            seed.Parameters.AddWithValue("name", name);
            await seed.ExecuteNonQueryAsync(ct);
        }
        Guid id;
        X509Certificate2 issued;
        await using (var tx = await db.BeginTransactionAsync(ct))
        {
            var token = await new AgentManagementService(audit).CreateTokenAsync(db, tx, JsonSerializer.SerializeToElement(new
            {
                host_id = host, registration_host_name = name,
                key_fingerprint = Convert.ToHexStringLower(SHA256.HashData(key.ExportSubjectPublicKeyInfo())),
            }), "session:1", ct);
            var enrollment = await new AgentEnrollmentService(certificates.Ca, identities).EnrollAsync(db, tx, new JsonObject
            {
                ["token"] = token.GetProperty("token").GetString(), ["reported_hostname"] = name,
                ["csr_pem"] = new CertificateRequest($"CN={host}", key, HashAlgorithmName.SHA256).CreateSigningRequestPem(),
                ["machine_role"] = dc ? "domain_controller" : "file_server", ["windows_product_type"] = product,
            }, ct);
            id = Guid.Parse(enrollment["agent_id"]!.ToString());
            issued = X509Certificate2.CreateFromPem(enrollment["certificate_pem"]!.ToString());
            await tx.CommitAsync(ct);
        }
        using var certificate = issued;
        using var publicKey = certificate.GetECDsaPublicKey();
        long revision = 0;
        async Task<JsonObject> CheckIn(bool capable = true, int skew = -45, bool sigma = true)
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            await AgentClientControlService.LockUpdateWavesAsync(db, tx, ct);
            var identity = await identities.AuthenticateAsync(db, tx, certificate, false, ct);
            var wire = await control.CheckInAsync(db, tx, identity, ct, agentClock: DateTimeOffset.UtcNow.AddSeconds(skew),
                workstationAuditClientV1: true, workstationSigma: sigma, certificateAuthority: capable,
                dcAuditClientV1: dc, templates: dc);
            Assert.Null(wire[WorkstationSigma.Key]);
            await using (var role = new NpgsqlCommand("""
                select (rights_probe ? @ca) = @expected and not (rights_probe ? @sigma) from public.sli_agents where id=@id
                """, db, tx))
            {
                role.Parameters.AddWithValue("id", id);
                role.Parameters.AddWithValue("ca", Capability);
                role.Parameters.AddWithValue("sigma", WorkstationSigma.Capability);
                role.Parameters.AddWithValue("expected", capable);
                Assert.True(await role.ExecuteScalarAsync(ct) is true);
            }
            var policy = AgentPolicy.Parse(wire, id.ToString(), EventCatalog.Load());
            revision = policy.Revision;
            if (dc) Assert.NotNull(policy.AdDc);
            else Assert.Empty(wire["assigned_modules"]!.AsArray());
            var report = policy.Report("active");
            report["windows_product_type"] = product;
            await control.ReportAsync(db, tx, identity, report, ct);
            await tx.CommitAsync(ct);
            return wire;
        }
        async Task<JsonObject> Plan(string action = "inspect", string? digest = null, long? expected = null, AccessDecision? access = null)
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            var input = new JsonObject { ["agent_id"] = id.ToString(), ["expected_revision"] = expected ?? revision, ["action"] = action };
            if (digest is not null) input["plan_sha256"] = digest;
            var answer = await CertificateAuthorityControl.ExecuteAsync(db, tx, JsonSerializer.SerializeToElement(input),
                Admin, access ?? Full, digest is not null, audit, ct);
            await tx.CommitAsync(ct);
            return JsonNode.Parse(answer.GetRawText())!.AsObject();
        }
        async Task Apply(string action)
        {
            var preview = await Plan(action);
            Assert.True(preview["can_apply"]!.GetValue<bool>(), preview.ToJsonString());
            string digest = preview["plan_sha256"]!.ToString();
            var partial = Access([Grant(Global, ["security"]), Grant(Global, ["technical"])]);
            Assert.Equal(403, (await Assert.ThrowsAsync<AgentControlException>(() => Plan(access: partial))).Status);
            Assert.Equal(403, (await Assert.ThrowsAsync<AgentControlException>(() => Plan(action, digest, access: partial))).Status);
            await Assert.ThrowsAsync<AgentControlException>(() => Plan(action, new string('0', 64)));
            var saved = await Plan(action, digest);
            Assert.Equal("saved", saved["status"]!.ToString());
            long savedRevision = saved["revision"]!.GetValue<long>();
            Assert.Equal(savedRevision, (await Plan(expected: savedRevision))["revision"]!.GetValue<long>());
            await Assert.ThrowsAsync<AgentControlException>(() => Plan(action, digest));
        }
        async Task<JsonObject> Packet(string command, bool missing = false, JsonObject? assignment = null)
        {
            var request = Assert.IsType<JsonObject>((assignment ?? await CheckIn())[Request]);
            Assert.Equal(command, request["command"]!.ToString());
            var stamp = Iso8601.ParseUtc(request["client_at"]!.ToString());
            return Assert.IsType<JsonObject>(Collect(request, id.ToString(), host.ToString(), revision,
                stamp, stamp.AddSeconds(1), new EcdsaPacketSigner(key), new Journal(missing, dc)));
        }
        async Task Receive(JsonObject packet)
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            var identity = await identities.AuthenticateAsync(db, tx, certificate, false, ct);
            using var doc = JsonDocument.Parse(packet.ToJsonString());
            var wire = Assert.IsType<JsonObject>(AgentClientJson.FromElement(doc.RootElement));
            await CertificateAuthorityControl.ReceiveAsync(db, tx, identity.Id, wire, publicKey, audit, ct);
            await tx.CommitAsync(ct);
        }

        Assert.Null((await CheckIn(capable: false, sigma: false))[Request]);
        Assert.Null((await CheckIn(capable: false, sigma: true))[Request]);
        Assert.Equal("upgrade", (await Plan())["state"]!.ToString());
        Assert.Null((await CheckIn(capable: true, sigma: false))[Request]);
        Assert.Equal("off", (await Plan())["state"]!.ToString());
        Assert.False((await Plan("subscribe"))["can_apply"]!.GetValue<bool>());
        await Assert.ThrowsAsync<AgentControlException>(() => Plan("probe", expected: revision + 1));
        await Apply("probe");
        await Receive(await Packet("probe", missing: true));
        Assert.Equal("missing", (await Plan())["state"]!.ToString());
        Assert.False((await Plan("subscribe"))["can_apply"]!.GetValue<bool>());
        if (dc) await TemplateConsent(db, audit, id, revision, false, ct);
        await Apply("probe");
        Assert.Null((await CheckIn(skew: -100))[Request]);
        var probe = await Packet("probe");
        Assert.Null((await CheckIn())[Request]);
        var badSignature = probe.DeepClone().AsObject();
        badSignature["signature"] = "AAAA";
        await Assert.ThrowsAsync<AgentControlException>(() => Receive(badSignature));
        async Task<string[]> ActiveChecks()
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            var rows = await CertificateAuthorityControl.ChecksAsync(db, tx, ct);
            await tx.CommitAsync(ct);
            return rows.Select(row => row!["check"]!.ToString()).Order().ToArray();
        }
        await Receive(probe);
        if (dc) Assert.Equal(new[] { "esc6", "esc7" }, await ActiveChecks());
        else Assert.Empty(await ActiveChecks());
        await Assert.ThrowsAsync<AgentControlException>(() => Receive(probe));
        Assert.Equal("available", (await Plan())["state"]!.ToString());
        Assert.Null((await CheckIn())[Request]);
        int[] caIds = [4870, 4882, 4885, 4886, 4887, 4898];
        int[] DcIds(JsonObject wire)
        {
            var catalog = EventCatalog.Load();
            var policy = AgentPolicy.Parse(wire, id.ToString(), catalog);
            var config = AdDcConfig.Parse(policy.AdDc, catalog);
            Assert.True(config.Channels[Channel]);
            foreach (int code in caIds) Assert.True(catalog.Contains(Channel, Provider, code));
            Assert.NotNull(config.AllowEventIds);
            return config.AllowEventIds.ToArray();
        }
        var before = dc ? DcIds(await CheckIn()) : [];
        Assert.Empty(before.Intersect(caIds));
        await Apply("subscribe");
        if (dc)
        {
            // Acknowledge the new assignment before the signed sample can be requested.
            var assignment = await CheckIn();
            Assert.Equal(before.Union(caIds).Order(), DcIds(assignment).Order());
        }
        var readAssignment = await CheckIn();
        var packet = await Packet("read", assignment: readAssignment);
        foreach (var field in new[] { "id", "record", "at", "extra" })
        {
            var bad = packet.DeepClone().AsObject();
            var report = bad[Report]!;
            report["observation"]!["events"]![1]![field] = field == "record" ? "52" : "invalid";
            bad["signature"] = Convert.ToBase64String(new EcdsaPacketSigner(key).Sign(CanonicalJson.ToBytes(report)));
            await Assert.ThrowsAsync<AgentControlException>(() => Receive(bad));
        }
        await Receive(packet);
        await Assert.ThrowsAsync<AgentControlException>(() => Receive(packet));
        var status = await Plan();
        Assert.Equal("read", status["state"]!.ToString());
        Assert.Equal(new[] { 4882, 4885 }, status["events"]!.AsArray().Select(row => row!["id"]!.GetValue<int>()));
        Assert.DoesNotContain("authority\"", status.ToJsonString());
        if (dc)
        {
            Assert.Equal(new[] { "esc6", "esc7" }, await ActiveChecks());
            await TemplateConsent(db, audit, id, revision, true, ct);
            Assert.Empty(await ActiveChecks());
            var next = await CheckIn();
            Assert.True(next["collection_policy"]![DcAuditPlan.TemplateConsent]?.GetValue<bool>());
            Assert.Empty(caIds.Except(DcIds(next)));
            await Apply("stop");
            var stopped = await CheckIn();
            Assert.Null(stopped["collection_policy"]![DcAuditPlan.TemplateConsent]);
            Assert.Empty(caIds.Intersect(DcIds(stopped)));
            Assert.Empty(before.Except(DcIds(stopped)));
            await fixture.AssertNoSqlErrorsAsync(ct);
            return readAssignment;
        }
        Assert.Null((await CheckIn())[Request]);
        await PostCollectionPostgres.Sql(db, "update public.sli_certificate_authority609 set received_at=now()-interval '4 hours'", ct);
        var stale = await Plan();
        Assert.Equal("stale", stale["state"]!.ToString());
        Assert.Empty(stale["events"]!.AsArray());
        await PostCollectionPostgres.Sql(db, "update public.sli_certificate_authority609 set received_at=now()-interval '25 hours'", ct);
        await using (var privilege = new NpgsqlCommand("""
            select not has_function_privilege('adlog_user','public.expire_certificate_authority609()','execute')
               and has_function_privilege('adlog_storage_lifecycle_delete','public.expire_certificate_authority609()','execute')
            """, db))
            Assert.True(await privilege.ExecuteScalarAsync(ct) is true);
        await using (var owner = await fixture.Pg.OpenAsync(ct))
        await using (var expire = new NpgsqlCommand("select public.expire_certificate_authority609()", owner))
            Assert.Equal(1, await expire.ExecuteScalarAsync(ct));
        var outstanding = await Packet("read");
        await Apply("stop");
        await Assert.ThrowsAsync<AgentControlException>(() => Receive(outstanding));
        Assert.Equal("off", (await Plan())["state"]!.ToString());
        Assert.Null((await CheckIn())[Request]);
        await Apply("probe");
        var legacy = await Packet("probe");
        Assert.Null((await CheckIn(capable: false, sigma: false))[Request]);
        await Assert.ThrowsAsync<AgentControlException>(() => Receive(legacy));
        Assert.Null((await CheckIn())[Request]);
        Assert.Equal("off", (await Plan())["state"]!.ToString());
        await VerifyRoutes(fixture, certificates, certificate, key, id, host, revision, ct);
        var paths = await fixture.RollbackAfterAsync(608, ct);
        Assert.Single(paths);
        Assert.Equal("hidden", (await Plan())["state"]!.ToString());
        Assert.Null((await CheckIn())[Request]);
        await fixture.Pg.ApplyFileAsync(paths[0], null, ct);
        Assert.Equal("off", (await Plan())["state"]!.ToString());
        await fixture.AssertNoSqlErrorsAsync(ct);
        return readAssignment;
    }

    private static async Task TemplateConsent(NpgsqlConnection db, AgentControlAudit audit, Guid id, long revision,
        bool subscribed, CancellationToken ct)
    {
        await using var tx = await db.BeginTransactionAsync(ct);
        var plan = new AgentDcAuditPlanService(new AgentModuleAssignmentService(audit), audit);
        var body = new JsonObject
        {
            ["agent_id"] = id.ToString(), ["expected_revision"] = revision,
            ["groups"] = new JsonArray(DcAuditPlan.CertificateTemplates),
            ["windows"] = new JsonObject { [DcAuditPlan.TemplateConsent] = true },
        };
        Task<JsonElement> Execute(bool apply) =>
            plan.ExecuteAsync(db, tx, JsonSerializer.SerializeToElement(body), "session:1", apply, ct);
        if (!subscribed)
        {
            Assert.Equal("agent_audit_plan_ca_required", (await Assert.ThrowsAsync<AgentControlException>(() => Execute(false))).Message);
            return;
        }
        var stamp = Iso8601.Format(DateTimeOffset.UtcNow.AddSeconds(-1));
        await using var report = new NpgsqlCommand("""
            update sli_agents set windows_audit=jsonb_build_object('dc_audit_support','v1',
                'policy_revision',policy_revision,'checked_at',@stamp,'reported_at',@stamp) where id=@id
            """, db, tx);
        report.Parameters.AddWithValue("id", id);
        report.Parameters.AddWithValue("stamp", stamp);
        await report.ExecuteNonQueryAsync(ct);
        var preview = await Execute(false);
        Assert.True(preview.GetProperty("can_apply").GetBoolean());
        body["plan_sha256"] = preview.GetProperty("plan_sha256").GetString();
        Assert.Equal("saved", (await Execute(true)).GetProperty("status").GetString());
        await tx.CommitAsync(ct);
    }

    // TestServer supplies the client certificate in memory. The registered identity, ECDSA
    // signature, control routes, consent transitions and database grants are all exercised.
    private static async Task VerifyRoutes(SqlPostgresFixture fixture, WriteSqlPostgresTests.Certificates certificates,
        X509Certificate2 peer, ECDsa key, Guid agent, Guid host, long revision, CancellationToken ct)
    {
        var owner = await fixture.SeedOwnerAsync(ct);
        var trust = Path.Combine(fixture.Pg.Root, "synthetic-agent-chain.pem");
        await File.WriteAllTextAsync(trust, certificates.Root.ExportCertificatePem() + "\n" + certificates.Issuer.ExportCertificatePem(), ct);
        using var transport = new AgentTlsTrust(trust);
        using var server = new WebApplicationFactory<Program>().WithWebHostBuilder(SafeTestEnvironment.ConfigureApiHost)
            .WithWebHostBuilder(builder => builder.UseTestServer().ConfigureLogging(logging => logging.ClearProviders())
                .ConfigureAppConfiguration((_, settings) => settings.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user"), ["Sli:AuthRequired"] = "1",
                    ["Sli:OwnerSetup"] = "0", ["Sli:AuthAllowInsecureHttp"] = "1", ["Sli:AgentMtlsCaFile"] = trust,
                    ["Sli:ProjectRoot"] = SqlPostgresFixture.Repository(), ["Sli:DataDirectory"] = Path.Combine(fixture.Pg.Root, "ca-app-data"),
                }))
                .ConfigureServices(services =>
                {
                    services.RemoveAll<AgentIssuingCa>();
                    services.AddSingleton(certificates.Ca);
                    services.AddSingleton(transport);
                }));
        static void Raw(HttpContext context) => context.Features.Get<IHttpRequestFeature>()!.RawTarget = context.Request.Path + context.Request.QueryString;
        using var admin = new HttpClient(server.Server.CreateHandler(Raw)) { BaseAddress = new Uri("https://localhost") };
        using var client = new HttpClient(server.Server.CreateHandler(context => { Raw(context); context.Connection.ClientCertificate = peer; }))
            { BaseAddress = admin.BaseAddress };
        // AuthJsonBody expects a fixed Content-Length, matching the installed agent and browser.
        static StringContent Payload(JsonObject value) => new(value.ToJsonString(), Encoding.UTF8, "application/json");
        using (var anonymous = await admin.PostAsync(CertificateAuthorityControl.PreviewPath, Payload(new()), ct))
            Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
        admin.DefaultRequestHeaders.Add("Cookie", "adlog_session=" + owner);
        using (var missing = await admin.PostAsync("/api/v1/agent/windows-audit-report", Payload(new()), ct))
            Assert.Equal(HttpStatusCode.Unauthorized, missing.StatusCode);

        async Task<JsonObject> Post(HttpClient http, string path, JsonObject input)
        {
            using var response = await http.PostAsync(path, Payload(input), ct);
            var text = await response.Content.ReadAsStringAsync(ct);
            Assert.True(response.IsSuccessStatusCode, $"{path}: {response.StatusCode} {text}");
            Assert.True(response.Headers.CacheControl?.NoStore);
            return JsonNode.Parse(text)!.AsObject();
        }
        JsonObject Body(string action) => new() { ["agent_id"] = agent.ToString(), ["expected_revision"] = revision, ["action"] = action };
        foreach (var action in new[] { "probe", "subscribe", "stop" })
        {
            var body = Body(action);
            var preview = await Post(admin, CertificateAuthorityControl.PreviewPath, body);
            Assert.True(preview["can_apply"]!.GetValue<bool>(), preview.ToJsonString());
            body["plan_sha256"] = preview["plan_sha256"]!.DeepClone();
            await Post(admin, CertificateAuthorityControl.ApplyPath, body);
            var sent = DateTimeOffset.UtcNow;
            using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/agent/identity");
            request.Headers.Add(Header, "1");
            request.Headers.Add(WorkstationSigma.Header, "1");
            request.Headers.Add(WorkstationAuditPlan.SupportHeader, "1");
            request.Headers.Add(AgentHttpClient.AgentClockHeader, sent.ToString("O", System.Globalization.CultureInfo.InvariantCulture));
            using var response = await client.SendAsync(request, ct);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var assignment = JsonNode.Parse(await response.Content.ReadAsStringAsync(ct))!.AsObject();
            Assert.Null(assignment[WorkstationSigma.Key]);
            if (action == "stop") { Assert.Null(assignment[Request]); continue; }
            var challenge = Assert.IsType<JsonObject>(assignment[Request]);
            var packet = Assert.IsType<JsonObject>(Collect(challenge, agent.ToString(), host.ToString(), revision, sent,
                DateTimeOffset.UtcNow, new EcdsaPacketSigner(key), new Journal()));
            var result = await Post(client, "/api/v1/agent/windows-audit-report", packet);
            Assert.True(result["accepted"]!.GetValue<bool>());
            var status = await Post(admin, CertificateAuthorityControl.PreviewPath, Body("inspect"));
            Assert.Equal(action == "probe" ? "available" : "read", status["state"]!.ToString());
        }
    }
}
