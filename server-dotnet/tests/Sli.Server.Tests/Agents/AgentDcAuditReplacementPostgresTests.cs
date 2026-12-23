using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Diagnostics;
using Sli.Server.Agents.Registry;
using Sli.Server.Tests.Domains;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed class AgentDcAuditReplacementPostgresTests
{
    [Fact]
    public async Task Runtime_replacement_keeps_collection_and_requires_new_windows_consent_before_any_writes()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        using var certificates = new WriteSqlPostgresTests.Certificates();
        var identities = new AgentIdentityService(certificates.Ca);
        var enrollment = new AgentEnrollmentService(certificates.Ca, identities);
        var audit = new AgentControlAudit();
        var management = new AgentManagementService(audit);
        var assignments = new AgentModuleAssignmentService(audit);
        var plan = new AgentDcAuditPlanService(assignments, audit);
        var client = new AgentClientControlService(audit, TimeProvider.System);
        var diagnostics = new AgentDiagnosticsService(new AgentLifecycleService(management, audit), audit, TimeProvider.System);
        var replacement = new AgentReplacementService();
        const string name = "replacement-dc.example.test";
        const string actor = "session:101";

        await using (var owner = await fixture.Pg.OpenAsync(ct))
        await using (var seed = new NpgsqlCommand("""
            insert into servers(domain_id,hostname,fqdn,role)
            select id,@name,@name,'domain_controller' from domains where fqdn='example.test'
            """, owner))
        {
            seed.Parameters.AddWithValue("name", name);
            await seed.ExecuteNonQueryAsync(ct);
        }
        await using var db = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await db.OpenAsync(ct);
        await using var tx = await db.BeginTransactionAsync(ct);

        async Task<(Guid Id, X509Certificate2 Cert)> Enroll(Guid? previous = null)
        {
            var host = Guid.NewGuid();
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new JsonObject
            {
                ["host_id"] = host.ToString("D"),
                ["key_fingerprint"] = Convert.ToHexStringLower(SHA256.HashData(key.ExportSubjectPublicKeyInfo())),
                ["registration_host_name"] = name,
            };
            if (previous is Guid oldId) request["replacement_for"] = oldId.ToString("D");
            var token = await management.CreateTokenAsync(db, tx, JsonSerializer.SerializeToElement(request), actor, ct);
            var csr = new CertificateRequest($"CN={host}", key, HashAlgorithmName.SHA256);
            var result = await enrollment.EnrollAsync(db, tx, new JsonObject
            {
                ["token"] = token.GetProperty("token").GetString(), ["csr_pem"] = csr.CreateSigningRequestPem(),
                ["machine_role"] = "domain_controller", ["reported_hostname"] = name,
            }, ct);
            return (Guid.Parse(result["agent_id"]!.ToString()), X509Certificate2.CreateFromPem(result["certificate_pem"]!.ToString()));
        }

        var original = await Enroll();
        using var originalCert = original.Cert;
        var next = await Enroll(original.Id);
        using var nextCert = next.Cert;
        var catalog = EventCatalog.Load();

        async Task<(JsonObject Wire, AgentPolicy Policy)> CheckIn((Guid Id, X509Certificate2 Cert) registration)
        {
            await AgentClientControlService.LockUpdateWavesAsync(db, tx, ct);
            var identity = await identities.AuthenticateAsync(db, tx, registration.Cert, false, ct);
            var wire = await client.CheckInAsync(db, tx, identity, ct, dcAuditClientV1: true);
            return (wire, AgentPolicy.Parse(wire, registration.Id.ToString("D"), catalog));
        }

        async Task Report((Guid Id, X509Certificate2 Cert) registration, AgentPolicy policy, JsonObject? auditResult = null)
        {
            var identity = await identities.AuthenticateAsync(db, tx, registration.Cert, false, ct);
            await client.ReportAsync(db, tx, identity, policy.Report(policy.Control.State == "active" ? "active" : "paused"), ct);
            if (auditResult is not null) await diagnostics.WindowsAuditAsync(db, tx, identity, auditResult, ct);
        }

        async Task<long> Authorize(Guid id, long revision, string[] groups)
        {
            var body = JsonSerializer.SerializeToNode(new
            {
                agent_id = id, expected_revision = revision, groups,
                windows = new { audit_event_channels = true, audit_powershell_script_block = true },
            })!.AsObject();
            var preview = await plan.ExecuteAsync(db, tx, JsonSerializer.SerializeToElement(body), actor, false, ct);
            Assert.True(preview.GetProperty("can_apply").GetBoolean());
            body["plan_sha256"] = preview.GetProperty("plan_sha256").GetString();
            var result = await plan.ExecuteAsync(db, tx, JsonSerializer.SerializeToElement(body), actor, true, ct);
            return result.GetProperty("policy_revision").GetInt64();
        }

        var enrolledPolicy = (await CheckIn(original)).Policy;
        var assigned = await assignments.AssignAsync(db, tx, JsonSerializer.SerializeToElement(new
        {
            agent_id = original.Id, expected_revision = enrolledPolicy.Revision, module_id = "sli.windows.ad-dc", enabled = true,
            config = new { source_name = name, connect_address = "localhost", initial_read_hours = 17,
                channels = new Dictionary<string, bool> { ["Directory Service"] = true, ["Security"] = true, ["System"] = true },
                allow_event_ids = new[] { 4624, 1102 } },
        }), actor, ct);
        await new AgentPolicyService(audit).UpdateControlAsync(db, tx, JsonSerializer.SerializeToElement(new
        {
            agent_id = original.Id, expected_revision = assigned.GetProperty("policy_revision").GetInt64(),
            collection_policy = new { manage_windows_audit = false, interval_seconds = 17 },
        }), actor, ct);

        var originalWindows = new ObservedWindows();
        var originalManager = new WindowsAuditManager(Path.Combine(fixture.Pg.Root, "original-audit"), new PhysicalDurableFiles(), originalWindows);
        var before = (await CheckIn(original)).Policy;
        await Report(original, before, originalManager.Reconcile(before, DateTimeOffset.UtcNow));
        await Authorize(original.Id, before.Revision, ["powershell", "scheduled_tasks"]);
        var originalCheckIn = await CheckIn(original);
        Assert.True(originalCheckIn.Policy.Control.ManageWindowsAudit);
        Assert.Null(originalCheckIn.Wire["collection_policy"]![AgentDcAuditConsent.RegistrationKey]);
        originalManager.Reconcile(originalCheckIn.Policy, DateTimeOffset.UtcNow);
        Assert.Equal(new[] { DcAuditPlan.PowerShell, DcAuditPlan.Scheduler, DcAuditPlan.ScriptBlock }.Order(), originalWindows.Writes.Order());

        async Task<string?> Switch(string phase) => (await replacement.ReplaceAsync(db, tx, JsonSerializer.SerializeToElement(new
        {
            old_agent_id = original.Id, new_agent_id = next.Id, phase, confirm = true,
        }), actor, ct)).GetProperty("state").GetString();

        Assert.Equal("draining", await Switch("prepare"));
        await Report(original, (await CheckIn(original)).Policy);
        await Report(next, (await CheckIn(next)).Policy);
        Assert.Equal("completed", await Switch("complete"));

        var first = await CheckIn(next);
        var control = first.Policy.Control;
        Assert.Equal(17, control.IntervalSeconds);
        Assert.True(JsonNode.DeepEquals(originalCheckIn.Wire["assigned_modules"], first.Wire["assigned_modules"]));
        Assert.Null(first.Wire["collection_policy"]![AgentDcAuditConsent.RegistrationKey]);
        Assert.False(control.ManageWindowsAudit);
        Assert.False(control.AuditProcessCommandLine);
        Assert.False(control.ManageDomainRootSacl);
        Assert.False(control.AuditPowershellScriptBlock);
        Assert.Null(control.DcAuditGroups);
        Assert.Empty(control.DcAuditManagedEventChannels);
        var nextWindows = new ObservedWindows();
        var nextManager = new WindowsAuditManager(Path.Combine(fixture.Pg.Root, "next-audit"), new PhysicalDurableFiles(), nextWindows);
        var nextAudit = nextManager.Reconcile(first.Policy, DateTimeOffset.UtcNow);
        Assert.Empty(nextWindows.Writes);
        Assert.Equal(0, nextWindows.SubcategoryWrites);
        Assert.Null(nextWindows.CommandLine);
        originalManager.Reconcile(first.Policy, DateTimeOffset.UtcNow);
        Assert.Equal(0, originalWindows.ReadDcSetting(DcAuditPlan.PowerShell));
        Assert.Equal(0, originalWindows.ReadDcSetting(DcAuditPlan.Scheduler));
        Assert.Null(originalWindows.ReadDcSetting(DcAuditPlan.ScriptBlock));
        await Report(next, first.Policy, nextAudit);

        await Authorize(next.Id, first.Policy.Revision, ["powershell"]);
        var authorized = (await CheckIn(next)).Policy;
        Assert.True(authorized.Control.ManageWindowsAudit);
        Assert.Equal(DcAuditPlan.PowerShell, Assert.Single(authorized.Control.DcAuditManagedEventChannels));
        nextManager.Reconcile(authorized, DateTimeOffset.UtcNow);
        Assert.Equal(new[] { DcAuditPlan.PowerShell, DcAuditPlan.ScriptBlock }.Order(), nextWindows.Writes.Order());
    }

    private sealed class ObservedWindows : IWindowsAuditApi
    {
        private readonly Dictionary<string, int> subcategories = [];
        private readonly Dictionary<string, int?> settings = new() { [DcAuditPlan.ScriptBlock] = null };
        public List<string> Writes { get; } = [];
        public int SubcategoryWrites { get; private set; }
        public bool IsSystem => true;
        public int? CommandLine { get; set; }
        public bool? DomainAuditPolicy() => false;
        public string Ownership() => "ok";
        public string CommandLineOwnership() => "ok";
        public string DcSettingOwnership(string name) => "ok";
        public DomainRootAuditSnapshot ReadDomainRootAudit() => new("example.test", "synthetic", false);
        public Dictionary<string, int> Query(IReadOnlyCollection<string> guids) => guids.ToDictionary(guid => guid, guid => subcategories.GetValueOrDefault(guid));
        public void Set(IReadOnlyDictionary<string, int> changes)
        {
            SubcategoryWrites += changes.Count;
            foreach (var (guid, mask) in changes) subcategories[guid] = mask;
        }
        public int? ReadDcSetting(string name) => settings.GetValueOrDefault(name, 0);
        public void SetDcSetting(string name, int? expected, int? value)
        {
            Assert.Equal(expected, ReadDcSetting(name));
            settings[name] = value;
            Writes.Add(name);
        }
    }
}
