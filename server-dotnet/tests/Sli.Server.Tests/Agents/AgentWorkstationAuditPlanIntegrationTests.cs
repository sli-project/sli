using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Sli.Server.Agents.Certificates;
using Sli.Server.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Consumer;
using Sli.Server.Agents.Ingress;
using Sli.Server.Infrastructure;
using Sli.Server.Storage.Direct;
using Sli.Server.Storage.Lifecycle;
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
                    from denied cross join access_capabilities c where c.capability_key in ('access.manage','events.view');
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
        var (id, issued) = await EnrollAsync(db, certificates, key, host, machine, management, identities, ct);
        using var certificate = issued;
        var native = new ObservedWindows();
        var manager = new WindowsAuditManager(Path.Combine(fixture.Pg.Root, "ws-audit"), new PhysicalDurableFiles(), native);

        async Task<(AgentPolicy Policy, JsonObject Wire)> CheckIn(bool report, bool supports = true, bool integrity = false, bool defender = false, bool sessions = false, bool firewallPlan = false, bool appControl = false, int clockOffset = 0, bool outlook = false, bool smb = false, bool adminEvents = false, bool groupOff = true, bool firewallState = false)
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            await AgentClientControlService.LockUpdateWavesAsync(db, tx, ct);
            var identity = await identities.AuthenticateAsync(db, tx, certificate, false, ct);
            var wire = await control.CheckInAsync(db, tx, identity, ct, agentClock: appControl ? DateTimeOffset.UtcNow.AddSeconds(clockOffset) : null, workstationAuditClientV1: supports, hostIntegrity: integrity, defender: defender, sessions: sessions, firewallPlan: firewallPlan, appControl: appControl, outlookNtlm: outlook, smbClient: smb, adminEvents: adminEvents, groupOff: groupOff, firewallState: firewallState);
            var policy = AgentPolicy.Parse(wire, id.ToString("D"), catalog);
            if (!groupOff) policy = policy with { WindowsAuditGroupOff = false };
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
        var appControlProbe = new JsonObject
        {
            ["agent_id"] = id.ToString("D"), ["expected_revision"] = first.Policy.Revision,
            ["app_control"] = "script", ["action"] = "probe",
        };
        await Send(appControlProbe, status: HttpStatusCode.Unauthorized, session: null);
        await Send(appControlProbe, status: HttpStatusCode.Forbidden, session: deniedToken);
        await WorkstationAppControlFixture.VerifyAsync(db, fixture, id, host, key, first.Policy.Revision,
            async (capable, offset) => (await CheckIn(false, appControl: capable, clockOffset: offset)).Wire,
            (body, apply, status) => Send(body, apply, status), ct);
        appControlProbe["app_control"] = WorkstationOutlookNtlm.Key;
        await Send(appControlProbe, status: HttpStatusCode.Unauthorized, session: null);
        await Send(appControlProbe, status: HttpStatusCode.Forbidden, session: deniedToken);
        // A 604-only agent still advertises App Control.
        await WorkstationAppControlFixture.VerifyAsync(db, fixture, id, host, key, first.Policy.Revision,
            async (capable, offset) => (await CheckIn(false, appControl: true, clockOffset: offset, outlook: capable)).Wire,
            (body, apply, status) => Send(body, apply, status), ct, outlook: true);
        appControlProbe["app_control"] = WorkstationSmbClient.Key;
        await Send(appControlProbe, status: HttpStatusCode.Unauthorized, session: null);
        await Send(appControlProbe, status: HttpStatusCode.Forbidden, session: deniedToken);
        await WorkstationAppControlFixture.VerifyAsync(db, fixture, id, host, key, first.Policy.Revision,
            async (capable, offset) => (await CheckIn(false, appControl: true, clockOffset: offset, outlook: true, smb: capable)).Wire,
            (body, apply, status) => Send(body, apply, status), ct, smb: true);
        await WorkstationDefenderFixture.VerifyAsync(db, fixture, id, host, key, first.Policy.Revision,
            async (capable, firewallState) =>
            {
                var combined = await CheckIn(false, integrity:true, defender:capable, firewallState:firewallState);
                Assert.True(combined.Policy.HostIntegrityReport);
                return combined.Wire;
            },
            (body,apply,status) => Send(body,apply,status),ct);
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

        int[] integrityIds = [4624, .. HostIntegrityAudit.EventIds];
        await CheckIn(true, integrity: true);
        int[] extendedIds = [.. integrityIds, .. WorkstationSessions.EventIds];
        await Assert.ThrowsAsync<AgentControlException>(()=>Assign(changedProfile.Policy.Revision, extendedIds, []));
        var integrityHint = await Assert.ThrowsAsync<AgentControlException>(() => Assign(changedProfile.Policy.Revision, [4104], []));
        Assert.Equal("workstation_journal_profile_unsupported", integrityHint.Message);
        int[] expectedIntegrityIds = [.. WorkstationJournalAdmission.EventIds.Union(WorkstationPolicy.AdditionalIds),
            .. HostIntegrityAudit.EventIds];
        Assert.Equal(expectedIntegrityIds, integrityHint.AllowedEventIds);
        await CheckIn(true, integrity:true, sessions:true);
        var sessionHint = await Assert.ThrowsAsync<AgentControlException>(() => Assign(changedProfile.Policy.Revision, [4104], []));
        Assert.Equal("workstation_journal_profile_unsupported", sessionHint.Message);
        Assert.Equal(integrityHint.AllowedEventIds!.Concat([4778, 4779]), sessionHint.AllowedEventIds);
        await Assign(changedProfile.Policy.Revision, extendedIds, []);
        var configured = (await CheckIn(true, integrity:true, sessions:true)).Policy;
        Assert.True(configured.SessionReport);
        Assert.True(WorkstationAuditPlan.Allows(WorkstationPolicy.Parse(configured.Workstations!),WorkstationSessions.Group));
        Assert.True(configured.HostIntegrityReport);
        Assert.All(HostIntegrityAudit.EventIds, kind => Assert.Contains(kind, WorkstationPolicy.Parse(configured.Workstations!).Value["allow_event_ids"]!.AsArray().Select(code => code!.GetValue<int>())));
        Assert.Equal(12, native.Writes.Count);
        var integrityRequest = Request(configured.Revision, [HostIntegrityAudit.Integrity, HostIntegrityAudit.Devices, WorkstationSessions.Group]);
        await Send(integrityRequest, status: HttpStatusCode.Forbidden, session: deniedToken);
        var integrityPreview = await Send(integrityRequest);
        Assert.True(integrityPreview["can_apply"]!.GetValue<bool>());
        var sessionCheck = Assert.Single(integrityPreview["groups"]!.AsArray().Single(item=>item?["group"]?.ToString()==WorkstationSessions.Group)!["checks"]!.AsArray())!;
        Assert.True(sessionCheck["success"]!.GetValue<bool>());
        Assert.False(sessionCheck["failure"]!.GetValue<bool>());
        Assert.DoesNotContain(integrityPreview["groups"]!.AsArray(), item => item?["group"]?.ToString() == HostIntegrityAudit.Boot);
        var integrityCheck = Assert.Single(integrityPreview["groups"]!.AsArray().Single(item => item?["group"]?.ToString() == HostIntegrityAudit.Integrity)!["checks"]!.AsArray())!;
        Assert.True(integrityCheck["failure"]!.GetValue<bool>());
        Assert.False(integrityCheck["actual_failure"]!.GetValue<bool>());
        integrityRequest["plan_sha256"] = integrityPreview["plan_sha256"]!.ToString();
        await Send(integrityRequest, apply: true);
        var managedIntegrity = (await CheckIn(true, integrity:true, sessions:true)).Policy;
        Assert.Contains(native.Writes,item => item.Key==WorkstationSessions.Requirement.Guid && item.Value==1);
        var rollbackState = Path.Combine(fixture.Pg.Root,"ws-audit","workstation-sessions.json");
        Assert.True(File.Exists(rollbackState));
        Assert.DoesNotContain(WorkstationSessions.Requirement.Guid,
            await File.ReadAllTextAsync(Path.Combine(fixture.Pg.Root,"ws-audit","state.json"),ct));
        Assert.Contains(native.Writes, item => item.Key == HostIntegrityAudit.IntegrityRequirement.Guid && item.Value == 2);
        Assert.Contains(native.Writes, item => item.Key == HostIntegrityAudit.DeviceRequirement.Guid && item.Value == 1);

        const string hidden = "private-workstation-integrity-fixture";
        const string classId = "45fa8d6b-f2b7-4642-ae40-2475f0c90350";
        var now = Iso8601.Truncate(DateTimeOffset.UtcNow);
        var packets = new AgentPacketService(TimeProvider.System, new AgentInboxLimits(1000,10_000_000,1000,10_000_000,1000,10_000_000,10_000_000),
            server.Services.GetRequiredService<AgentIngressDiagnostics>());
        var source = new IntegrityEvents(extendedIds.Skip(1).Prepend(4778).Select((kind, offset) => new EventRow($"""
            <Event xmlns="{EventXml.Namespace}"><System><Provider Name="{HostIntegrityAudit.Provider}"/><EventID>{kind}</EventID><Version>0</Version><Keywords>0x8020000000000000</Keywords>
            <EventRecordID>{offset + 1}</EventRecordID><TimeCreated SystemTime="{Iso8601.Format(now.AddMinutes(-1))}"/>
            <Channel>Security</Channel><Computer>{(offset == 0 ? "old.example.test" : machine)}</Computer></System><EventData>
            <Data Name="SessionName">{(kind==4778 ? "RDP-Tcp#3" : "Console")}</Data>
            <Data Name="ClientName">{hidden}</Data><Data Name="ClientAddress">{hidden}</Data><Data Name="AccountName">{hidden}</Data>
            <Data Name="TestSigning">%%1843</Data><Data Name="ClassId">{classId}</Data>
            <Data Name="FileName">{hidden}</Data><Data Name="DeviceId">{hidden}</Data></EventData></Event>
            """, $"book-{offset + 1}")).ToArray());
        var sample = Assert.IsType<Sample>(new WorkstationsModule(host.ToString("D"), WorkstationPolicy.Parse(managedIntegrity.Workstations!), source)
            .Collect(null, now, "Security").Sample);
        Assert.Equal(7, sample.Payload["records"]!.AsArray().Count);
        Assert.Contains("rdp_label",sample.Payload.ToJsonString());
        Assert.Contains("console",sample.Payload.ToJsonString());
        Assert.DoesNotContain("RDP-Tcp#",sample.Payload.ToJsonString());
        Assert.DoesNotContain(hidden, sample.Payload.ToJsonString());
        // Exercise a disabled tail and a retry on a new revision without advancing the later journal fixture.
        await using (var tx = await db.BeginTransactionAsync(ct))
        {
            var identity = await identities.AuthenticateAsync(db, tx, certificate, false, ct);
            Task<JsonObject> Receive(SignedPacket packet) => packets.ReceiveAsync(db, tx, identity, certificate, packet.ToJson(), ct);
            var signer = new EcdsaPacketSigner(key);
            var stale = await Receive(Packets.Make(signer, id.ToString(), 1, sample with { PolicyRevision = "1" }, now));
            Assert.Equal("retry_later", stale["status"]!.ToString());
            Assert.Equal(Receipt.WorkstationRevisionMismatch, stale["error_code"]!.ToString());
            Assert.True(await WorkstationJournalAdmission.SetAsync(db, tx, id, false, ct));
            using var queue = new FilePacketQueue(Path.Combine(fixture.Pg.Root, "ws-spool"), new PhysicalDurableFiles(), 1_000_000, 86400);
            var disabled = queue.Capture(signer, id.ToString(), sample, now);
            var rejection = await Receive(disabled);
            Assert.Equal("module_disabled", rejection["error_code"]!.ToString());
            Assert.True(queue.Acknowledge(disabled, rejection));
            Assert.True(await WorkstationJournalAdmission.SetAsync(db, tx, id, true, ct));
            var resumed = new WorkstationsModule(host.ToString(), WorkstationPolicy.Parse(managedIntegrity.Workstations!), new IntegrityEvents([]))
                .Collect(queue.Captured(WorkstationsModule.ModuleId), now).Sample!;
            var head = queue.Capture(signer, id.ToString(), resumed, now);
            Assert.Equal("agent_sequence_gap", (await Receive(head))["error_code"]!.ToString());
            var declared = queue.PrepareDelivery(head, signer);
            var accepted = await Receive(declared);
            Assert.Equal("committed", accepted["status"]!.ToString());
            Assert.Equal("1", accepted["sequence_gap"]!["from_sequence"]!.ToString());
            Assert.Equal("1", accepted["sequence_gap"]!["to_sequence"]!.ToString());
            Assert.True(queue.Acknowledge(declared, accepted));
            await tx.RollbackAsync(ct);
        }
        var signed = Packets.Make(new EcdsaPacketSigner(key), id.ToString("D"), 1, sample, now);
        await using (var tx = await db.BeginTransactionAsync(ct))
        {
            var identity = await identities.AuthenticateAsync(db, tx, certificate, false, ct);
            var receipt = await packets.ReceiveAsync(db, tx, identity, certificate, signed.ToJson(), ct);
            Assert.Equal("committed", receipt["status"]!.ToString());
            Assert.Equal(1, receipt["foreign_machine_count"]!.GetValue<int>());
            var duplicate = await packets.ReceiveAsync(db, tx, identity, certificate, signed.ToJson(), ct);
            Assert.Equal("duplicate", duplicate["status"]!.ToString());
            var card = await management.ListAgentsAsync(db, tx, id.ToString(), "session:1", ct);
            Assert.Equal(1, card.GetProperty("items")[0].GetProperty("workstation_foreign_machine_count").GetInt64());
            await tx.CommitAsync(ct);
        }

        await using (var owner = await fixture.Pg.OpenAsync(ct))
            await WorkerSqlPostgresTests.AuthorizeStorageAsync(owner, fixture.Pg.Root, ct);
        var catalogPath = Path.Combine(PostCollectionPostgres.Repository(), "config/event_catalog.json");
        await using var direct = new DirectAdDcRuntime(NpgsqlDataSource.Create(fixture.Dsn("sli_storage_login")), catalogPath);
        var importer = new AgentWorkstationInboxConsumer(server.Services.GetRequiredService<IPostgresConnectionFactory>(), direct);
        var imported = await importer.RunOnceAsync(10, ct);
        Assert.True(imported.Imported == 1, string.Join(", ", imported.PendingReasons));
        string period = $"period=custom&from={Uri.EscapeDataString(now.AddMinutes(-2).ToString("O"))}&to={Uri.EscapeDataString(now.AddMinutes(1).ToString("O"))}";
        async Task<JsonObject> Journal(string session, HttpStatusCode expected, bool station = false)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"/api/v2/reports/events.journal/data?{period}&view=all&collapse=off" +
                (station ? $"&source_plugin=sli.workstations&source_instance_id={host:D}" : ""));
            request.Headers.Add("Cookie", "adlog_session=" + session);
            using var response = await client.SendAsync(request, ct);
            string body = await response.Content.ReadAsStringAsync(ct);
            Assert.True(response.StatusCode == expected, body);
            return JsonNode.Parse(body)!.AsObject();
        }
        var journal = await Journal(ownerToken, HttpStatusCode.OK);
        Assert.Equal(extendedIds.Skip(1).Order(), journal["items"]!.AsArray().Select(row => int.Parse(row!["event_id"]!.ToString())).Order());
        Assert.DoesNotContain("RDP-Tcp#",journal.ToJsonString());
        var workstationJournal = await Journal(ownerToken,HttpStatusCode.OK,station:true);
        string? SessionLabel(int kind) => workstationJournal["items"]!.AsArray()
            .Single(row => row!["event_id"]!.ToString() == kind.ToString())?["workstation_event"]?["session_kind"]?.ToString();
        Assert.Equal("rdp_label", SessionLabel(4778));
        Assert.Equal("console", SessionLabel(4779));
        Assert.DoesNotContain(hidden,workstationJournal.ToJsonString());
        Assert.DoesNotContain("ClientAddress",workstationJournal.ToJsonString());
        await using (var owner = await fixture.Pg.OpenAsync(ct))
        await using (var read = new NpgsqlCommand("""
            select event_kind,fields->>'SessionKind' from public.event_hot where event_kind in (4778,4779) order by event_kind
            """,owner))
        await using (var rows = await read.ExecuteReaderAsync(ct))
        {
            Assert.True(await rows.ReadAsync(ct));
            Assert.Equal("rdp_label",rows.GetString(1));
            Assert.True(await rows.ReadAsync(ct));
            Assert.Equal("console",rows.GetString(1));
        }
        Assert.DoesNotContain(hidden, journal.ToJsonString());
        var denied = await Journal(deniedToken, HttpStatusCode.Forbidden);
        Assert.DoesNotContain(machine, denied.ToJsonString());

        // Changing the signed assignment must not renew Defender consent. Either capability can be absent.
        var compatible = await CheckIn(false, integrity:true, defender:true);
        Assert.True(compatible.Policy.HostIntegrityReport);
        Assert.False(compatible.Policy.SessionReport);
        Assert.DoesNotContain(WorkstationSessions.Group, compatible.Policy.Control.WorkstationAuditGroups!);
        Assert.Equal(integrityIds.Order(),compatible.Policy.Workstations!["allow_event_ids"]!.AsArray().Select(node=>node!.GetValue<int>()).Order());
        Assert.Null(compatible.Wire[WorkstationDefender.Request]);
        var defenderOnly = await CheckIn(false, defender:true);
        Assert.False(defenderOnly.Policy.HostIntegrityReport);
        Assert.Null(defenderOnly.Wire[WorkstationDefender.Request]);
        Assert.Equal(4624, Assert.Single(defenderOnly.Policy.Workstations!["allow_event_ids"]!.AsArray())!.GetValue<int>());
        var oldMsi = (await CheckIn(false)).Policy;
        Assert.False(oldMsi.HostIntegrityReport);
        Assert.Equal(4624, Assert.Single(oldMsi.Workstations!["allow_event_ids"]!.AsArray())!.GetValue<int>());
        Assert.DoesNotContain(HostIntegrityAudit.Integrity, oldMsi.Control.WorkstationAuditGroups!);
        var selected = await CheckIn(true, integrity:true, sessions:true);
        var restoreIntegrity = Request(selected.Policy.Revision, []);
        restoreIntegrity["restore"] = true;
        restoreIntegrity["plan_sha256"] = (await Send(restoreIntegrity))["plan_sha256"]!.ToString();
        await Send(restoreIntegrity, apply: true);
        var afterRestore = (await CheckIn(true, integrity:true, sessions:true)).Policy;
        Assert.Equal(0,native.Query([WorkstationSessions.Requirement.Guid])[WorkstationSessions.Requirement.Guid]);
        Assert.False(File.Exists(rollbackState));
        Assert.Empty(afterRestore.Control.WorkstationAuditGroups!);
        Assert.Equal(0, native.Query([HostIntegrityAudit.IntegrityRequirement.Guid])[HostIntegrityAudit.IntegrityRequirement.Guid]);
        Assert.True(JsonNode.DeepEquals(afterRestore.Workstations, selected.Policy.Workstations));

        var later = await fixture.RollbackAfterAsync(596, ct);
        Assert.Contains(later,path=>Path.GetFileName(path)=="598_workstation_sessions.sql");
        Assert.False((await CheckIn(false,integrity:true,sessions:true)).Policy.SessionReport);
        Assert.Contains(later, path => Path.GetFileName(path) == "597_workstation_defender_status.sql");
        string migration = MigrationDirectory.Read(596).Single(item => item.Version == 596).Path;
        Assert.True((await CheckIn(false, integrity: true, defender: true)).Policy.HostIntegrityReport);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        Assert.False((await CheckIn(false, integrity: true)).Policy.HostIntegrityReport);
        Assert.Equal(4624, Assert.Single((await CheckIn(false, integrity: true)).Policy.Workstations!["allow_event_ids"]!.AsArray())!.GetValue<int>());
        Assert.Equal(6, (await Journal(ownerToken, HttpStatusCode.OK))["items"]!.AsArray().Count);
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await fixture.Pg.ApplyMigrationsAsync(later.Reverse(), ct);
        Assert.Null((await CheckIn(false, integrity: true, defender: true)).Wire[WorkstationDefender.Request]);
        Assert.Equal(extendedIds.Order(),(await CheckIn(true,integrity:true,sessions:true)).Policy.Workstations!["allow_event_ids"]!.AsArray()
            .Select(node=>node!.GetValue<int>()).Order());
        Assert.Equal(6, (await Journal(ownerToken, HttpStatusCode.OK))["items"]!.AsArray().Count);
        Assert.Equal(integrityIds.Order(), (await CheckIn(true, integrity: true)).Policy.Workstations!["allow_event_ids"]!.AsArray()
            .Select(code => code!.GetValue<int>()).Order());

        async Task CommitFirewallPacket(Sample captured, int sequence)
        {
            var packet = Packets.Make(new EcdsaPacketSigner(key), id.ToString("D"), sequence, captured, now);
            await using var tx = await db.BeginTransactionAsync(ct);
            var identity = await identities.AuthenticateAsync(db, tx, certificate, false, ct);
            var receipt = await packets.ReceiveAsync(db, tx, identity, certificate, packet.ToJson(), ct);
            Assert.True(receipt["status"]!.ToString() == "committed", receipt.ToJsonString());
            await tx.CommitAsync(ct);
            var result = await importer.RunOnceAsync(10, ct);
            if (result.Imported != 1 && (captured.Payload["records"]!.AsArray().Count > 0 || result.PendingReasons.Count > 0))
            {
                var errors = (await fixture.Pg.DiagnosticsAsync(ct)).Split('\n')
                    .Where(line => line.Contains("ERROR:", StringComparison.Ordinal)).TakeLast(3);
                Assert.Fail($"{captured.Payload["header"]!["channel"]}: {string.Join(", ", result.PendingReasons)} {string.Join(", ", errors)}");
            }
        }
        await WorkstationFirewallFixture.VerifyAsync(db, fixture, id, client, ownerToken, deniedToken,
            compatible => CheckIn(true, integrity: true, sessions: true, firewallPlan: compatible),
            Assign, CommitFirewallPacket, () => Journal(ownerToken, HttpStatusCode.OK, station: true),
            unknown => native.UnknownFirewallOwner = unknown,
            sample, now, machine, ct);

        var beforeAdmin = await CheckIn(false, integrity: true, sessions: true, firewallPlan: true);
        long adminRevision = await Assign(beforeAdmin.Policy.Revision, WorkstationJournalAdmission.EventIds, []);
        var legacyAdmin = await CheckIn(false, firewallPlan: true);
        Assert.DoesNotContain(legacyAdmin.Policy.Workstations!["allow_event_ids"]!.AsArray(), id => id!.ToString() == "4720");
        await CheckIn(true, adminEvents: true, firewallPlan: true);
        var adminRequest = Request(adminRevision, [WorkstationAuditPlan.Accounts, WorkstationAuditPlan.Services, "scheduled_tasks"]);
        var adminPreview = await Send(adminRequest);
        Assert.True(adminPreview["can_apply"]!.GetValue<bool>());
        Assert.Contains(adminPreview["defender_event_ids"]!.AsArray(), id => id!.ToString() == "5007");
        adminRequest["plan_sha256"] = adminPreview["plan_sha256"]!.ToString();
        await Send(adminRequest, apply: true);
        await CheckIn(true, adminEvents: true, firewallPlan: true);
        foreach (string group in new[] { WorkstationAuditPlan.Accounts, WorkstationAuditPlan.Services, "scheduled_tasks" })
        {
            var requirement = Assert.Single(WorkstationAuditPlan.Requirements(group));
            Assert.Equal(1, native.Query([requirement.Guid])[requirement.Guid]);
        }
        var legacyPolicy = (await CheckIn(true, adminEvents: true, firewallPlan: true, groupOff: false)).Policy;
        var oldRemoval = Request(legacyPolicy.Revision, []);
        oldRemoval["remove_groups"] = new JsonArray(WorkstationAuditPlan.Accounts);
        var oldPlan = await Send(oldRemoval);
        Assert.False(oldPlan["can_apply"]!.GetValue<bool>());
        Assert.False(oldPlan["supports_group_removal"]!.GetValue<bool>());
        Assert.Equal("agent_upgrade", oldPlan["blocking_reason"]!.ToString());
        oldRemoval["plan_sha256"] = oldPlan["plan_sha256"]!.ToString();
        var deniedRemoval = await Send(oldRemoval, apply: true, status: HttpStatusCode.Conflict);
        Assert.Equal("agent_workstation_audit_agent_upgrade", deniedRemoval["error"]!.ToString());
        var active = (await CheckIn(true, adminEvents: true, firewallPlan: true)).Policy;
        Assert.Equal(legacyPolicy.Revision, active.Revision);
        Assert.Empty(active.RemovedAuditGroups);
        Assert.True(active.WindowsAuditGroupOff);
        foreach (var group in new[] { WorkstationAuditPlan.Accounts, WorkstationAuditPlan.Services, "scheduled_tasks" })
        {
            var removal = Request(active.Revision, []);
            removal["remove_groups"] = new JsonArray(group);
            var plan = await Send(removal);
            Assert.True(plan["supports_group_removal"]!.GetValue<bool>());
            Assert.True(plan["can_apply"]!.GetValue<bool>());
            removal["plan_sha256"] = plan["plan_sha256"]!.ToString();
            await Send(removal, apply: true);
            manager = new WindowsAuditManager(Path.Combine(fixture.Pg.Root, "ws-audit"), new PhysicalDurableFiles(), native);
            active = (await CheckIn(true, adminEvents: true, firewallPlan: true)).Policy;
            Assert.DoesNotContain(group, active.Control.WorkstationAuditGroups!);
            var guid = Assert.Single(WorkstationAuditPlan.Requirements(group)).Guid;
            Assert.Equal(0, native.Query([guid])[guid]);
        }
        Assert.Empty(active.Control.WorkstationAuditGroups!);
        await using (var owner = await fixture.Pg.OpenAsync(ct))
            await AgentDcAuditPlanIntegrationTests.CheckPrivateHistory(owner, id, active.Revision, true, ct);
    }

    [Fact]
    public async Task Legacy_workstation_audit_switches_groups_off_and_on_without_reviving_stale_consent()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        string deniedToken = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
        await using (var owner = await fixture.Pg.OpenAsync(ct))
        {
            await PostCollectionPostgres.Sql(owner, """
                insert into servers(domain_id,hostname,fqdn,role)
                    select id,'ws-legacy-remove','ws-legacy-remove.example.test','workstation'
                    from domains where fqdn='example.test';
                insert into servers(domain_id,hostname,fqdn,role)
                    select id,'ws-legacy-enable','ws-legacy-enable.example.test','workstation'
                    from domains where fqdn='example.test';
                insert into servers(domain_id,hostname,fqdn,role)
                    select id,'ws-legacy-restore','ws-legacy-restore.example.test','workstation'
                    from domains where fqdn='example.test';
                update plugin_installations_v1 set desired_activation='enabled_manual',component_runtime='running'
                    where plugin_id='sli.workstations';
                """, ct);
            await using var denial = new NpgsqlCommand("""
                with denied as (
                    insert into auth_users(username,password_hash,role) values('ws-legacy-denied','synthetic-unusable-hash','admin') returning id
                ), session as (
                    insert into auth_sessions(user_id,token_hash,expires_at)
                    select id,@token,now()+interval '1 hour' from denied
                ) insert into access_capability_assignments(subject_type,subject_id,capability_id,effect,business_reason)
                    select 'user',denied.id,c.id,'deny','synthetic explicit deny'
                    from denied cross join access_capabilities c where c.capability_key in ('access.manage','events.view');
                """, owner);
            denial.Parameters.AddWithValue("token", Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(deniedToken))));
            await denial.ExecuteNonQueryAsync(ct);
        }

        await using var db = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await db.OpenAsync(ct);
        using var certificates = new WriteSqlPostgresTests.Certificates();
        var audit = new AgentControlAudit();
        var identities = new AgentIdentityService(certificates.Ca);
        var management = new AgentManagementService(audit);
        var control = new AgentClientControlService(audit, TimeProvider.System);
        var diagnostics = new AgentDiagnosticsService(new AgentLifecycleService(management, audit), audit, TimeProvider.System);
        var assignments = new AgentModuleAssignmentService(audit);
        var catalog = EventCatalog.Load();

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

        static JsonObject Request(Guid agentId, long revision, string[] groups, bool? commandLine = null, bool restore = false, string[]? removeGroups = null)
        {
            var body = new JsonObject
            {
                ["agent_id"] = agentId.ToString("D"), ["expected_revision"] = revision,
                ["groups"] = JsonSerializer.SerializeToNode(groups), ["command_line"] = commandLine, ["restore"] = restore,
            };
            if (removeGroups is not null) body["remove_groups"] = JsonSerializer.SerializeToNode(removeGroups);
            return body;
        }

        static string[] Strings(JsonNode? node) => node!.AsArray().Select(item => item!.GetValue<string>()).ToArray();

        async Task<(AgentPolicy Policy, JsonObject Wire)> CheckIn(Guid agentId, X509Certificate2 cert, WindowsAuditManager manager, bool report = true)
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            await AgentClientControlService.LockUpdateWavesAsync(db, tx, ct);
            var identity = await identities.AuthenticateAsync(db, tx, cert, false, ct);
            var wire = await control.CheckInAsync(db, tx, identity, ct, workstationAuditClientV1: true, groupOff: true);
            var policy = AgentPolicy.Parse(wire, agentId.ToString("D"), catalog);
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

        async Task<long> Assign(Guid agentId, long revision, int[] events, int[] denied)
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            var assignment = await assignments.AssignAsync(db, tx, JsonSerializer.SerializeToElement(new
            {
                agent_id = agentId, expected_revision = revision, module_id = WorkstationsModule.ModuleId, enabled = true,
                config = new { allow_event_ids = events, deny_event_ids = denied },
            }), "session:1", ct);
            await tx.CommitAsync(ct);
            return assignment.GetProperty("policy_revision").GetInt64();
        }

        async Task<JsonObject> ReadControlAsync(Guid agentId)
        {
            await using var owner = await fixture.Pg.OpenAsync(ct);
            await using var read = new NpgsqlCommand("select collection_policy::text from sli_agents where id=@agent", owner);
            read.Parameters.AddWithValue("agent", agentId);
            return JsonNode.Parse((string)(await read.ExecuteScalarAsync(ct))!)!.AsObject();
        }

        async Task<(Guid Id, X509Certificate2 Cert, ObservedWindows Native, WindowsAuditManager Manager, long Revision)> PrepareLegacyAsync(string machine, ECDsa key, string stateFolder)
        {
            var (agentId, cert) = await EnrollAsync(db, certificates, key, Guid.NewGuid(), machine, management, identities, ct);
            var native = new ObservedWindows();
            var manager = new WindowsAuditManager(Path.Combine(fixture.Pg.Root, stateFolder), new PhysicalDurableFiles(), native);
            var initial = (await CheckIn(agentId, cert, manager, report: false)).Policy;
            long rev = await Assign(agentId, initial.Revision, [4624, 4625, 4688, 4698, 4732, 4733, 6416], [4732, 4733]);
            var current = (await CheckIn(agentId, cert, manager)).Policy;
            Assert.Equal(rev, current.Revision);
            Assert.True(current.Control.ManageWindowsAudit);
            Assert.Null(current.Control.WorkstationAuditGroups);
            return (agentId, cert, native, manager, current.Revision);
        }

        string[] admitted = ["logons", "scheduled_tasks", "processes", "usb"];
        string[] withoutUsb = ["logons", "scheduled_tasks", "processes"];

        using var key1 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (id1, cert1, native1, manager1, rev1) = await PrepareLegacyAsync("ws-legacy-remove.example.test", key1, "ws-legacy-remove");
        using var disposeCert1 = cert1;

        var preview = await Send(Request(id1, rev1, []));
        Assert.Null(preview["blocking_reason"]);
        Assert.True(preview["supports_group_removal"]!.GetValue<bool>());
        Assert.False(preview["can_apply"]!.GetValue<bool>());
        Assert.Equal(admitted, Strings(preview["active_groups"]));
        Assert.DoesNotContain("local_admins", Strings(preview["active_groups"]));
        Assert.Equal("excluded_by_profile", preview["groups"]!.AsArray().Single(item => item?["group"]?.ToString() == "local_admins")!["unavailable"]!.ToString());

        var removeUsb = Request(id1, rev1, [], removeGroups: ["usb"]);
        await Send(removeUsb, status: HttpStatusCode.Unauthorized, session: null);
        await Send(removeUsb, status: HttpStatusCode.Forbidden, session: deniedToken);
        Assert.Equal("agent_policy_revision_conflict",
            (await Send(Request(id1, rev1 + 1, [], removeGroups: ["usb"]), status: HttpStatusCode.Conflict))["error"]!.ToString());

        var removePreview = await Send(removeUsb);
        Assert.True(removePreview["can_apply"]!.GetValue<bool>());
        Assert.Equal(admitted, Strings(removePreview["active_groups"]));
        Assert.Equal(withoutUsb, Strings(removePreview["resulting_groups"]));
        removeUsb["plan_sha256"] = removePreview["plan_sha256"]!.ToString();
        await Send(removeUsb, apply: true, status: HttpStatusCode.Forbidden, session: deniedToken);
        var wrongApply = Request(id1, rev1 + 1, [], removeGroups: ["usb"]);
        wrongApply["plan_sha256"] = removePreview["plan_sha256"]!.ToString();
        Assert.Equal("agent_policy_revision_conflict", (await Send(wrongApply, apply: true, status: HttpStatusCode.Conflict))["error"]!.ToString());
        await Send(removeUsb, apply: true);

        var storedAfterUsb = await ReadControlAsync(id1);
        Assert.True(storedAfterUsb["manage_windows_audit"]!.GetValue<bool>());
        Assert.Equal(withoutUsb, Strings(storedAfterUsb[WorkstationAuditPlan.GroupsKey]));
        Assert.Equal(new[] { "usb" }, Strings(storedAfterUsb[AgentWorkstationAuditConsent.RemovedKey]));
        Assert.Equal(id1.ToString("D"), storedAfterUsb[AgentWorkstationAuditConsent.RegistrationKey]!.ToString());

        var afterUsb = (await CheckIn(id1, cert1, manager1)).Policy;
        Assert.True(afterUsb.Control.ManageWindowsAudit);
        Assert.Equal(withoutUsb, afterUsb.Control.WorkstationAuditGroups!);
        Assert.Equal(new[] { "usb" }, afterUsb.RemovedAuditGroups);
        var usbGuid = Assert.Single(WorkstationAuditPlan.Requirements("usb")).Guid;
        Assert.Equal(0, native1.Query([usbGuid])[usbGuid]);

        var afterUsbPreview = await Send(Request(id1, afterUsb.Revision, []));
        Assert.Equal(withoutUsb, Strings(afterUsbPreview["active_groups"]));
        Assert.DoesNotContain("usb", Strings(afterUsbPreview["active_groups"]));

        var current1 = afterUsb;
        foreach (string group in withoutUsb)
        {
            var removal = Request(id1, current1.Revision, [], removeGroups: [group]);
            var plan = await Send(removal);
            Assert.True(plan["can_apply"]!.GetValue<bool>());
            removal["plan_sha256"] = plan["plan_sha256"]!.ToString();
            await Send(removal, apply: true);
            current1 = (await CheckIn(id1, cert1, manager1)).Policy;
            Assert.DoesNotContain(group, current1.Control.WorkstationAuditGroups!);
            var guid = Assert.Single(WorkstationAuditPlan.Requirements(group)).Guid;
            Assert.Equal(0, native1.Query([guid])[guid]);
        }
        Assert.Empty(current1.Control.WorkstationAuditGroups!);
        Assert.True(current1.Control.ManageWindowsAudit);
        var emptyPreview = await Send(Request(id1, current1.Revision, []));
        Assert.Null(emptyPreview["blocking_reason"]);
        Assert.Empty(emptyPreview["active_groups"]!.AsArray());
        Assert.False((await Send(Request(id1, current1.Revision, [], restore: true)))["can_apply"]!.GetValue<bool>());

        using var key2 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (id2, cert2, _, manager2, rev2) = await PrepareLegacyAsync("ws-legacy-enable.example.test", key2, "ws-legacy-enable");
        using var disposeCert2 = cert2;

        var enableUsb = Request(id2, rev2, ["usb"]);
        var enablePreview = await Send(enableUsb);
        Assert.True(enablePreview["can_apply"]!.GetValue<bool>());
        Assert.Equal(admitted, Strings(enablePreview["active_groups"]));
        Assert.Equal(admitted, Strings(enablePreview["resulting_groups"]));
        enableUsb["plan_sha256"] = enablePreview["plan_sha256"]!.ToString();
        await Send(enableUsb, apply: true);

        var afterEnable = (await CheckIn(id2, cert2, manager2)).Policy;
        Assert.True(afterEnable.Control.ManageWindowsAudit);
        Assert.Equal(admitted, afterEnable.Control.WorkstationAuditGroups!);
        Assert.Equal(admitted, Strings((await Send(Request(id2, afterEnable.Revision, [])))["active_groups"]));

        await using (var owner = await fixture.Pg.OpenAsync(ct))
        {
            await using var foreign = new NpgsqlCommand("""
                update sli_agents
                set collection_policy = jsonb_set(collection_policy, '{workstation_audit_consent_agent_id}', to_jsonb(@foreign::text))
                where id = @agent
                """, owner);
            foreign.Parameters.AddWithValue("agent", id2);
            foreign.Parameters.AddWithValue("foreign", Guid.NewGuid().ToString("D"));
            await foreign.ExecuteNonQueryAsync(ct);
        }
        await CheckIn(id2, cert2, manager2);
        var foreignPreview = await Send(Request(id2, afterEnable.Revision, []));
        Assert.Null(foreignPreview["blocking_reason"]);
        Assert.Empty(foreignPreview["active_groups"]!.AsArray());
        await Send(Request(id2, afterEnable.Revision, [], removeGroups: ["usb"]), status: HttpStatusCode.BadRequest);

        await using (var owner = await fixture.Pg.OpenAsync(ct))
        {
            await using var restoreOwner = new NpgsqlCommand("""
                update sli_agents
                set collection_policy = jsonb_set(collection_policy, '{workstation_audit_consent_agent_id}', to_jsonb(@own::text))
                where id = @agent
                """, owner);
            restoreOwner.Parameters.AddWithValue("agent", id2);
            restoreOwner.Parameters.AddWithValue("own", id2.ToString("D"));
            await restoreOwner.ExecuteNonQueryAsync(ct);
        }
        await Assign(id2, afterEnable.Revision, [4624, 4625, 4688, 4698, 6416], []);
        var afterStale = (await CheckIn(id2, cert2, manager2)).Policy;
        var stalePreview = await Send(Request(id2, afterStale.Revision, []));
        Assert.Null(stalePreview["blocking_reason"]);
        Assert.Empty(stalePreview["active_groups"]!.AsArray());
        await Send(Request(id2, afterStale.Revision, [], removeGroups: ["usb"]), status: HttpStatusCode.BadRequest);

        await using (var owner = await fixture.Pg.OpenAsync(ct))
        {
            await using var disableManage = new NpgsqlCommand("""
                update sli_agents
                set collection_policy = (collection_policy - 'workstation_audit_groups' - 'workstation_audit_command_line'
                    - 'workstation_audit_consent_agent_id' - 'workstation_audit_consent_profile_sha256'
                    - 'workstation_audit_removed_groups') || '{"manage_windows_audit":false}'::jsonb
                where id = @agent
                """, owner);
            disableManage.Parameters.AddWithValue("agent", id2);
            await disableManage.ExecuteNonQueryAsync(ct);
        }
        await CheckIn(id2, cert2, manager2);
        var unmanagedPreview = await Send(Request(id2, afterStale.Revision, []));
        Assert.Null(unmanagedPreview["blocking_reason"]);
        Assert.Empty(unmanagedPreview["active_groups"]!.AsArray());
        await Send(Request(id2, afterStale.Revision, [], removeGroups: ["usb"]), status: HttpStatusCode.BadRequest);
        Assert.False((await Send(Request(id2, afterStale.Revision, [], restore: true)))["can_apply"]!.GetValue<bool>());

        using var key3 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (id3, cert3, native3, manager3, rev3) = await PrepareLegacyAsync("ws-legacy-restore.example.test", key3, "ws-legacy-restore");
        using var disposeCert3 = cert3;

        var restoreLegacy = Request(id3, rev3, [], restore: true);
        var restorePreview = await Send(restoreLegacy);
        Assert.True(restorePreview["can_apply"]!.GetValue<bool>());
        Assert.Equal(admitted, Strings(restorePreview["active_groups"]));
        Assert.Empty(restorePreview["resulting_groups"]!.AsArray());
        restoreLegacy["plan_sha256"] = restorePreview["plan_sha256"]!.ToString();
        await Send(restoreLegacy, apply: true);

        var afterRestore = (await CheckIn(id3, cert3, manager3)).Policy;
        Assert.Empty(afterRestore.Control.WorkstationAuditGroups!);
        foreach (string group in admitted)
        {
            var guid = Assert.Single(WorkstationAuditPlan.Requirements(group)).Guid;
            Assert.Equal(0, native3.Query([guid])[guid]);
        }
        var afterRestorePreview = await Send(Request(id3, afterRestore.Revision, []));
        Assert.Empty(afterRestorePreview["active_groups"]!.AsArray());
    }

    private static async Task<(Guid, X509Certificate2)> EnrollAsync(NpgsqlConnection db, WriteSqlPostgresTests.Certificates certificates,
        ECDsa key, Guid host, string machine, AgentManagementService management, AgentIdentityService identities, CancellationToken ct)
    {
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
        return (id, issued);
    }

    [Fact]
    public async Task AppliedAuditAcceptsMissingObservedOtherLogonButRequiresBaselineAndSelectedSessions()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await db.OpenAsync(ct);
        using var certificates = new WriteSqlPostgresTests.Certificates();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (id, issued) = await EnrollAsync(db, certificates, key, Guid.NewGuid(), "station.example.test",
            new AgentManagementService(new AgentControlAudit()), new AgentIdentityService(certificates.Ca), ct);
        using var certificate = issued;
        var config = new JsonObject { ["allow_event_ids"] = new JsonArray(4624, 4778, 4779) };
        var control = new JsonObject { ["manage_windows_audit"] = true, ["audit_process_command_line"] = false };
        async Task SetPlan()
        {
            await using var owner = await fixture.Pg.OpenAsync(ct);
            await using var update = new NpgsqlCommand("""
                update sli_agents set policy_revision=2, collection_policy=@control::jsonb,
                  rights_probe=rights_probe || '{"windows_product_type":"WinNT","workstation_audit_client_v1":true,"workstation_sessions_v1":true}'::jsonb,
                  assigned_modules=jsonb_build_array(jsonb_build_object('module_id','sli.workstations','enabled',true,'config',@config::jsonb))
                where id=@agent
                """, owner);
            update.Parameters.AddWithValue("agent", id);
            update.Parameters.AddWithValue("control", control.ToJsonString());
            update.Parameters.AddWithValue("config", config.ToJsonString());
            await update.ExecuteNonQueryAsync(ct);
        }
        await SetPlan();
        var trust = Path.Combine(fixture.Pg.Root, "synthetic-agent-chain.pem");
        await File.WriteAllTextAsync(trust, certificates.Root.ExportCertificatePem() + "\n" + certificates.Issuer.ExportCertificatePem(), ct);
        using var transport = new AgentTlsTrust(trust);
        using var server = new WebApplicationFactory<Program>().WithWebHostBuilder(SafeTestEnvironment.ConfigureApiHost)
            .WithWebHostBuilder(builder => builder.UseTestServer().ConfigureAppConfiguration((_, settings) =>
                settings.AddInMemoryCollection(new Dictionary<string,string?> {
                    ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user"), ["Sli:AuthRequired"] = "1",
                    ["Sli:OwnerSetup"] = "0", ["Sli:AgentMtlsCaFile"] = trust, ["Sli:ProjectRoot"] = SqlPostgresFixture.Repository(),
                    ["Sli:DataDirectory"] = Path.Combine(fixture.Pg.Root, "app-data")
                })).ConfigureServices(services => {
                    services.RemoveAll<AgentIssuingCa>();
                    services.AddSingleton(certificates.Ca);
                    services.AddSingleton(transport);
                }));
        using var client = new HttpClient(server.Server.CreateHandler(context => {
            context.Features.Get<IHttpRequestFeature>()!.RawTarget = context.Request.Path;
            context.Connection.ClientCertificate = certificate;
        })) { BaseAddress = new Uri("https://localhost") };
        var policy = new AgentPolicy(2, CollectionControl.Parse(control), [], null, config, null)
            { SessionReport = true, WorkstationAuditReportV1 = true };
        var manager = new WindowsAuditManager(Path.Combine(fixture.Pg.Root, "audit"), new PhysicalDurableFiles(), new ObservedWindows());
        var report = manager.Reconcile(policy, DateTimeOffset.UtcNow);
        var audit = report["windows_audit"]!;
        var logons = audit["families"]![WorkstationSessions.Family]!;
        Assert.Equal("applied", audit["management_state"]!.ToString());
        Assert.Equal("missing", logons["state"]!.ToString());
        async Task<HttpStatusCode> Post()
        {
            using var response = await client.PostAsync("/api/v1/agent/windows-audit-report",
                new StringContent(report.ToJsonString(), Encoding.UTF8, "application/json"), ct);
            return response.StatusCode;
        }
        Assert.Equal(HttpStatusCode.OK, await Post());
        var baseline = logons["required"]![0]!;
        baseline["actual_success"] = false;
        Assert.Equal(HttpStatusCode.BadRequest, await Post());
        baseline["actual_success"] = true;
        control[WorkstationAuditPlan.GroupsKey] = new JsonArray(WorkstationSessions.Group);
        control[AgentWorkstationAuditConsent.RegistrationKey] = id.ToString();
        control[AgentWorkstationAuditConsent.ProfileKey] = AgentWorkstationAuditConsent.ProfileSha256(config);
        await SetPlan();
        Assert.Equal(HttpStatusCode.BadRequest, await Post());
    }

    private sealed class IntegrityEvents(EventRow[] rows) : IEventLogSource
    {
        public SourceBatch Read(string channel, ChannelProgress progress, int limit) => new(rows.Take(limit).ToArray());
    }

    private sealed class ObservedWindows : IWindowsAuditApi
    {
        private readonly Dictionary<string, int> masks = [];
        public List<KeyValuePair<string, int>> Writes { get; } = [];
        public bool IsSystem => true;
        public int? CommandLine { get; set; }
        public bool? DomainAuditPolicy() => false;
        public string Ownership() => "ok";
        private int channel;
        public bool UnknownFirewallOwner { get; set; }
        public string DcSettingOwnership(string name) => name == DcFirewallAudit.Channel && !UnknownFirewallOwner ? "ok" : "unknown";
        public int? ReadDcSetting(string name) => name == DcFirewallAudit.Channel ? channel : throw new NotSupportedException();
        public void SetDcSetting(string name, int? expected, int? value)
        {
            Assert.Equal(DcFirewallAudit.Channel, name);
            Assert.Equal(expected, channel);
            channel = value!.Value;
        }
        public string CommandLineOwnership() => "ok";
        public Dictionary<string, int> Query(IReadOnlyCollection<string> guids) => guids.ToDictionary(guid => guid, guid => masks.GetValueOrDefault(guid));
        public void Set(IReadOnlyDictionary<string, int> changes)
        {
            Writes.AddRange(changes);
            foreach (var (guid, mask) in changes) masks[guid] = mask;
        }
    }
}
