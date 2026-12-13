using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Diagnostics;
using Sli.Server.Agents.Registry;
using Sli.Server.Tests.Domains;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed class AgentWorkstationAuditPlanIntegrationTests
{
    [Fact]
    public async Task Workstation_audit_requires_existing_scope_explicit_consent_and_current_profile()
    {
        const string machine = "ws-audit-fixture.example.test";
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        string deniedToken = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
        await using (var owner = await fixture.Pg.OpenAsync(ct))
        {
            await PostCollectionPostgres.Sql(owner, """
                insert into servers(domain_id,hostname,fqdn,role)
                    select id,'ws-audit-fixture','ws-audit-fixture.example.test','workstation'
                    from domains where fqdn='example.test';
                update plugin_installations_v1 set desired_activation='enabled_manual',component_runtime='running'
                    where plugin_id='sli.workstations';
                """, ct);
            await using var denial = new NpgsqlCommand("""
                with denied as (
                    insert into auth_users(username,password_hash,role) values('ws-audit-denied','synthetic-unusable-hash','admin') returning id
                ), session as (
                    insert into auth_sessions(user_id,token_hash,expires_at)
                    select id,@token,now()+interval '1 hour' from denied
                ) insert into access_capability_assignments(subject_type,subject_id,capability_id,effect,business_reason)
                    select 'user',denied.id,c.id,'deny','synthetic explicit deny'
                    from denied cross join access_capabilities c where c.capability_key='access.manage';
                """, owner);
            denial.Parameters.AddWithValue("token", Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(deniedToken))));
            await denial.ExecuteNonQueryAsync(ct);
        }

        await using var db = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await db.OpenAsync(ct);
        using var certificates = new WriteSqlPostgresTests.Certificates();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var host = Guid.NewGuid();
        var audit = new AgentControlAudit();
        var identities = new AgentIdentityService(certificates.Ca);
        var management = new AgentManagementService(audit);
        var control = new AgentClientControlService(audit, TimeProvider.System);
        var diagnostics = new AgentDiagnosticsService(new AgentLifecycleService(management, audit), audit, TimeProvider.System);
        var assignments = new AgentModuleAssignmentService(audit);
        var catalog = EventCatalog.Load();
        X509Certificate2 issued;
        Guid id;
        await using (var tx = await db.BeginTransactionAsync(ct))
        {
            var token = await management.CreateTokenAsync(db, tx, JsonSerializer.SerializeToElement(new
            {
                host_id = host, registration_host_name = machine,
                key_fingerprint = Convert.ToHexStringLower(SHA256.HashData(key.ExportSubjectPublicKeyInfo())),
            }), "session:1", ct);
            var enrollment = await new AgentEnrollmentService(certificates.Ca, identities).EnrollAsync(db, tx, new JsonObject
            {
                ["token"] = token.GetProperty("token").GetString(), ["csr_pem"] = new CertificateRequest($"CN={host}", key, HashAlgorithmName.SHA256).CreateSigningRequestPem(),
                ["machine_role"] = "workstation", ["reported_hostname"] = machine, ["windows_product_type"] = "WinNT",
            }, ct);
            id = Guid.Parse(enrollment["agent_id"]!.ToString());
            issued = X509Certificate2.CreateFromPem(enrollment["certificate_pem"]!.ToString());
            await tx.CommitAsync(ct);
        }
        using var certificate = issued;
        var native = new ObservedWindows();
        var manager = new WindowsAuditManager(Path.Combine(fixture.Pg.Root, "ws-audit"), new PhysicalDurableFiles(), native);

        async Task<(AgentPolicy Policy, JsonObject Wire)> CheckIn(bool report, bool supports = true)
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            await AgentClientControlService.LockUpdateWavesAsync(db, tx, ct);
            var identity = await identities.AuthenticateAsync(db, tx, certificate, false, ct);
            var wire = await control.CheckInAsync(db, tx, identity, ct, workstationAuditClientV1: supports);
            var policy = AgentPolicy.Parse(wire, id.ToString("D"), catalog);
            if (report)
            {
                var acknowledgement = policy.Report("active");
                acknowledgement["windows_product_type"] = "WinNT";
                await control.ReportAsync(db, tx, identity, acknowledgement, ct);
                await diagnostics.WindowsAuditAsync(db, tx, identity, manager.Reconcile(policy, DateTimeOffset.UtcNow), ct);
            }
            await tx.CommitAsync(ct);
            return (policy, wire);
        }

        async Task<long> Assign(long revision, int[] events, int[] denied)
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            var assignment = await assignments.AssignAsync(db, tx, JsonSerializer.SerializeToElement(new
            {
                agent_id = id, expected_revision = revision, module_id = WorkstationsModule.ModuleId, enabled = true,
                config = new { allow_event_ids = events, deny_event_ids = denied },
            }), "session:1", ct);
            await tx.CommitAsync(ct);
            return assignment.GetProperty("policy_revision").GetInt64();
        }

        var initial = (await CheckIn(false)).Policy;
        long assigned = await Assign(initial.Revision, [4624, 4625, 4688, 4698, 6416], [6416]);
        await using (var tx = await db.BeginTransactionAsync(ct))
        {
            await new AgentPolicyService(audit).UpdateControlAsync(db, tx, JsonSerializer.SerializeToElement(new
            {
                agent_id = id, expected_revision = assigned, collection_policy = new { manage_windows_audit = false },
            }), "session:1", ct);
            await tx.CommitAsync(ct);
        }
        var first = await CheckIn(false, supports: false);

        string ownerToken = await fixture.SeedOwnerAsync(ct);
        using var server = new WebApplicationFactory<Program>().WithWebHostBuilder(SafeTestEnvironment.ConfigureApiHost)
            .WithWebHostBuilder(builder => builder.ConfigureAppConfiguration((_, settings) => settings.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user"), ["Sli:AuthRequired"] = "1",
                ["Sli:OwnerSetup"] = "0", ["Sli:AuthAllowInsecureHttp"] = "1",
                ["Sli:ProjectRoot"] = SqlPostgresFixture.Repository(), ["Sli:DataDirectory"] = Path.Combine(fixture.Pg.Root, "app-data"),
            })));
        server.UseKestrel(options => options.Listen(IPAddress.Loopback, 0));
        server.StartServer();
        string address = Assert.Single(server.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses);
        using var client = new HttpClient(new HttpClientHandler { UseCookies = false }) { BaseAddress = new Uri(address) };

        async Task<JsonObject> Send(JsonObject body, bool apply = false, HttpStatusCode status = HttpStatusCode.OK, string? session = "owner")
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, apply ? AgentWorkstationAuditPlanService.ApplyPath : AgentWorkstationAuditPlanService.PreviewPath)
                { Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json") };
            if (session is not null) request.Headers.Add("Cookie", "adlog_session=" + (session == "owner" ? ownerToken : session));
            using var response = await client.SendAsync(request, ct);
            string text = await response.Content.ReadAsStringAsync(ct);
            Assert.True(response.StatusCode == status, $"Expected {status}, received {response.StatusCode}: {text}");
            return JsonNode.Parse(text)!.AsObject();
        }

        JsonObject Request(long revision, string[] groups, bool? commandLine = null) => new()
        {
            ["agent_id"] = id.ToString("D"), ["expected_revision"] = revision,
            ["groups"] = JsonSerializer.SerializeToNode(groups), ["command_line"] = commandLine, ["restore"] = false,
        };

        var requestBody = Request(first.Policy.Revision, ["logons", "scheduled_tasks", "processes"]);
        await Send(requestBody, status: HttpStatusCode.Unauthorized, session: null);
        await Send(requestBody, status: HttpStatusCode.Forbidden, session: deniedToken);
        var preview = await Send(requestBody);
        Assert.Equal("agent_upgrade", preview["blocking_reason"]!.ToString());
        Assert.False(preview["can_apply"]!.GetValue<bool>());
        await CheckIn(false);
        await using (var tx = await db.BeginTransactionAsync(ct))
        {
            var rejection = await Assert.ThrowsAsync<AgentControlException>(() => new AgentPolicyService(audit).UpdateControlAsync(db, tx,
                JsonSerializer.SerializeToElement(new
                {
                    agent_id = id, expected_revision = first.Policy.Revision,
                    collection_policy = new { manage_windows_audit = true, audit_process_command_line = true },
                }), "session:1", ct));
            Assert.Equal("agent_audit_plan_required", rejection.Message);
        }
        Assert.Equal("agent_check_pending", (await Send(requestBody))["blocking_reason"]!.ToString());
        await CheckIn(true);
        Assert.Empty(native.Writes);
        preview = await Send(requestBody);
        Assert.True(preview["can_apply"]!.GetValue<bool>());
        Assert.Equal("not_admitted", preview["powershell_unavailable"]!.ToString());
        var usb = preview["groups"]!.AsArray().Single(option => option?["group"]?.ToString() == "usb")!;
        Assert.Equal("excluded_by_profile", usb["unavailable"]!.ToString());
        Assert.False((await Send(Request(first.Policy.Revision, ["usb"])))["can_apply"]!.GetValue<bool>());
        requestBody["plan_sha256"] = preview["plan_sha256"]!.ToString();
        await Send(requestBody, apply: true, status: HttpStatusCode.Unauthorized, session: null);
        await Send(requestBody, apply: true, status: HttpStatusCode.Forbidden, session: deniedToken);
        requestBody["plan_sha256"] = new string('0', 64);
        Assert.Equal("agent_audit_plan_changed", (await Send(requestBody, true, HttpStatusCode.Conflict))["error"]!.ToString());
        requestBody["plan_sha256"] = preview["plan_sha256"]!.ToString();
        await Send(requestBody, true);

        var written = await CheckIn(true);
        Assert.True(JsonNode.DeepEquals(first.Wire["assigned_modules"], written.Wire["assigned_modules"]));
        Assert.False(written.Policy.Control.ManageWindowsAudit);
        Assert.Null(written.Wire["collection_policy"]![AgentWorkstationAuditConsent.ProfileKey]);
        Assert.Null(native.CommandLine);
        Assert.Equal(3, native.Writes.Count);
        Assert.Contains(native.Writes, item => item.Value == 3);

        var command = Request(written.Policy.Revision, ["processes"], commandLine: true);
        command["plan_sha256"] = (await Send(command))["plan_sha256"]!.ToString();
        await Send(command, true);
        var commandEnabled = await CheckIn(true);
        Assert.Equal(1, native.CommandLine);
        Assert.Equal(3, native.Writes.Count);

        var restore = Request(commandEnabled.Policy.Revision, []);
        restore["restore"] = true;
        restore["plan_sha256"] = (await Send(restore))["plan_sha256"]!.ToString();
        await Send(restore, true);
        var restored = await CheckIn(true);
        Assert.True(JsonNode.DeepEquals(first.Wire["assigned_modules"], restored.Wire["assigned_modules"]));
        Assert.Empty(restored.Policy.Control.WorkstationAuditGroups!);
        Assert.Equal(6, native.Writes.Count);
        Assert.All(native.Writes.Skip(3), item => Assert.Equal(0, item.Value));
        Assert.Null(native.CommandLine);

        var reapply = Request(restored.Policy.Revision, ["logons", "scheduled_tasks", "processes"], commandLine: true);
        reapply["plan_sha256"] = (await Send(reapply))["plan_sha256"]!.ToString();
        await Send(reapply, true);
        var reapplied = await CheckIn(true);
        Assert.Equal(1, native.CommandLine);
        Assert.Equal(9, native.Writes.Count);
        await Assign(reapplied.Policy.Revision, [4624, 4625], []);
        var changedProfile = await CheckIn(true);
        Assert.Empty(changedProfile.Policy.Control.WorkstationAuditGroups!);
        Assert.False(changedProfile.Policy.Control.WorkstationAuditCommandLine);
        Assert.Equal(12, native.Writes.Count);
        Assert.All(native.Writes.Skip(9), item => Assert.Equal(0, item.Value));
        Assert.Null(native.CommandLine);
    }

    private sealed class ObservedWindows : IWindowsAuditApi
    {
        private readonly Dictionary<string, int> masks = [];
        public List<KeyValuePair<string, int>> Writes { get; } = [];
        public bool IsSystem => true;
        public int? CommandLine { get; set; }
        public string Ownership() => "ok";
        public string CommandLineOwnership() => "ok";
        public Dictionary<string, int> Query(IReadOnlyCollection<string> guids) => guids.ToDictionary(guid => guid, guid => masks.GetValueOrDefault(guid));
        public void Set(IReadOnlyDictionary<string, int> changes)
        {
            Writes.AddRange(changes);
            foreach (var (guid, mask) in changes) masks[guid] = mask;
        }
    }
}
