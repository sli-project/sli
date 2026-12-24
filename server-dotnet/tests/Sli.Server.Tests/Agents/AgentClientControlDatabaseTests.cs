using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using NpgsqlTypes;
using Sli.Agent.Core;
using Sli.Server.Agents;
using Sli.Server.Agents.Certificates;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Registry;
using Sli.Server.Tests.Integration;
using Xunit;
namespace Sli.Server.Tests.Agents;

[Collection("Owned agent recovery")]
public sealed class AgentClientControlDatabaseTests
{
    private static JsonElement Json(object value)=>JsonSerializer.SerializeToElement(value);
    [Fact]
    public async Task RealEnrollmentAndCertificateBoundClientReportsReleaseReplacementWithoutSeededAcknowledgement()
    {
        var ct=TestContext.Current.CancellationToken;
        await using var fixture=await SyntheticDatabase.BorrowAsync(OwnedDatabaseBinding.FromEnvironment(),ct);
        await using var db=await fixture.OpenConnectionAsync(ct);await using var tx=await db.BeginTransactionAsync(ct);
        await using(var check=new NpgsqlCommand("select current_user",db,tx))Assert.Equal("adlog_user",await check.ExecuteScalarAsync(ct));
        using var rootKey=ECDsa.Create(ECCurve.NamedCurves.nistP256);using var root=CaRequest("CN=synthetic control root",rootKey,1).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1),DateTimeOffset.UtcNow.AddYears(2));
        using var issuerKey=ECDsa.Create(ECCurve.NamedCurves.nistP256);using var issuerPublic=CaRequest("CN=synthetic control issuer",issuerKey,0).Create(root,DateTimeOffset.UtcNow.AddHours(-1),DateTimeOffset.UtcNow.AddYears(1),RandomNumberGenerator.GetBytes(16));
        using var issuer=issuerPublic.CopyWithPrivateKey(issuerKey);using var ca=new AgentIssuingCa(root,issuer);
        var auth=new AgentIdentityService(ca);var audit=new AgentControlAudit();var management=new AgentManagementService(audit);
        var enrollment=new AgentEnrollmentService(ca,auth);var lifecycle=new AgentLifecycleService(management,audit);
        var service=new AgentClientControlService(audit,TimeProvider.System);var replacement=new AgentReplacementService();
        var ids=new List<Guid>();var tokens=new List<Guid>();var hosts=new List<Guid>();string name="control-"+Guid.NewGuid().ToString("N")+".example";
        async Task<(Guid Id,X509Certificate2 Cert)> Enroll(Guid? replaces=null,string? display=null) {
            using var key=ECDsa.Create(ECCurve.NamedCurves.nistP256);Guid host=Guid.NewGuid();hosts.Add(host);
            string registration=display ?? name;
            string fp=Convert.ToHexStringLower(SHA256.HashData(key.ExportSubjectPublicKeyInfo()));
            var input=new JsonObject { ["host_id"]=host.ToString("D"),["key_fingerprint"]=fp,["registration_host_name"]=registration };
            if(replaces is not null)input["replacement_for"]=replaces.Value.ToString("D");
            var token=await management.CreateTokenAsync(db,tx,Json(input),"session:101",ct);tokens.Add(token.GetProperty("id").GetGuid());
            var csr=new CertificateRequest($"CN={host}",key,HashAlgorithmName.SHA256);
            var result=await enrollment.EnrollAsync(db,tx,new JsonObject { ["token"]=token.GetProperty("token").GetString(),["csr_pem"]=csr.CreateSigningRequestPem(),["reported_hostname"]=registration },ct);
            Guid id=Guid.Parse(result["agent_id"]!.GetValue<string>());ids.Add(id);return(id,X509Certificate2.CreateFromPem(result["certificate_pem"]!.GetValue<string>()));
        }
        var old=await Enroll();using var oldCert=old.Cert;var next=await Enroll(old.Id);using var newCert=next.Cert;
        await lifecycle.RequestProbeAsync(db,tx,Json(new { agent_id=next.Id }),"session:101",ct);
        JsonElement Switch(string phase)=>Json(new { old_agent_id=old.Id,new_agent_id=next.Id,phase,confirm=true });
        Assert.Equal("draining",(await replacement.ReplaceAsync(db,tx,Switch("prepare"),"session:101",ct)).GetProperty("state").GetString());
        await tx.SaveAsync("not_ready",ct);Assert.Equal("agent_replacement_not_ready",(await Assert.ThrowsAsync<AgentControlException>(()=>replacement.ReplaceAsync(db,tx,Switch("complete"),"session:101",ct))).Message);await tx.RollbackAsync("not_ready",ct);
        foreach(var item in new[]{old,next}) {
            await AgentClientControlService.LockUpdateWavesAsync(db,tx,ct);var identity=await auth.AuthenticateAsync(db,tx,item.Cert,false,ct);
            var wire=await service.CheckInAsync(db,tx,identity,ct);Assert.Null(wire["agent_update"]);
            var policy=AgentPolicy.Parse(wire,item.Id.ToString("D"),EventCatalog.Load());Assert.Equal("drain",policy.Control.State);
            var applied=await service.ReportAsync(db,tx,identity,policy.Report("paused","allowed"),ct);
            Assert.Equal(policy.Revision,applied["applied_policy_revision"]!.GetValue<long>());Assert.Equal("paused",applied["applied_collection_state"]!.GetValue<string>());
            await service.ReportAsync(db,tx,identity,new JsonObject { ["delivery_diagnostics"]=new JsonArray() },ct);
            await service.ReportAsync(db,tx,identity,new JsonObject { ["applied_policy_revision"]=0,["collection_state"]="active" },ct);
        }
        Assert.Equal("completed",(await replacement.ReplaceAsync(db,tx,Switch("complete"),"session:101",ct)).GetProperty("state").GetString());
        Assert.Equal("completed",(await replacement.ReplaceAsync(db,tx,Switch("complete"),"session:101",ct)).GetProperty("state").GetString());
        await Assert.ThrowsAsync<AgentCertificateException>(()=>auth.AuthenticateAsync(db,tx,oldCert,false,ct));
        var newIdentity=await auth.AuthenticateAsync(db,tx,newCert,false,ct);var resumed=await service.CheckInAsync(db,tx,newIdentity,ct);
        Assert.Equal(hosts[0].ToString("D"),resumed["runtime_handoff"]!["source_host_id"]!.GetValue<string>());
        Assert.NotNull(AgentPolicy.Parse(resumed,next.Id.ToString("D"),EventCatalog.Load()).Handoff);
        await using(var count=new NpgsqlCommand("select count(*) from sli_agent_audit where target=any(@targets) and action='policy_ack'",db,tx)) {
            count.Parameters.AddWithValue("targets",ids.Select(x=>x.ToString("D")).ToArray());Assert.Equal(2L,await count.ExecuteScalarAsync(ct));
        }
        // A separate enrolled own agent proves the removal-only certificate path.
        var removed=await Enroll(display:"removal-"+name);using var removedCert=removed.Cert;
        await lifecycle.RequestRemovalAsync(db,tx,Json(new { operation_id=Guid.NewGuid(),agent_ids=new[]{removed.Id} }),"session:101",ct);
        await Assert.ThrowsAsync<AgentCertificateException>(()=>auth.AuthenticateAsync(db,tx,removedCert,false,ct));
        var removalIdentity=await auth.AuthenticateRemovalAsync(db,tx,removedCert,ct);var command=await AgentClientControlService.RemovalCommandAsync(db,tx,removalIdentity,ct);
        Assert.Equal("uninstall",command["agent_removal"]!["action"]!.GetValue<string>());
        await tx.RollbackAsync(ct);
        await using(var absent=new NpgsqlCommand("select (select count(*) from sli_agents where id=any(@ids)),(select count(*) from sli_agent_enrollment_tokens where id=any(@tokens)),(select count(*) from sli_agent_audit where target=any(@targets))",db)) {
            absent.Parameters.AddWithValue("ids",ids.ToArray());absent.Parameters.AddWithValue("tokens",tokens.ToArray());absent.Parameters.AddWithValue("targets",ids.Concat(tokens).Select(x=>x.ToString("D")).ToArray());
            await using var reader=await absent.ExecuteReaderAsync(ct);Assert.True(await reader.ReadAsync(ct));for(int i=0;i<3;i++)Assert.Equal(0L,reader.GetInt64(i));
        }
        if(Environment.GetEnvironmentVariable("SLI_AGENT_CLIENT_PROOF") is string proof)await File.WriteAllTextAsync(Path.Combine(proof,"database-result.json"),JsonSerializer.Serialize(new { ordinary_role="adlog_user",agents=ids,tokens,source296="completed",native_client_reports=true,manual_ack_seed=false,rollback_absent=true }),ct);
    }
    private static CertificateRequest CaRequest(string name,ECDsa key,int path) {
        var request=new CertificateRequest(name,key,HashAlgorithmName.SHA256);request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true,true,path,true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign|X509KeyUsageFlags.CrlSign,true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") },false));return request;
    }

    [Fact]
    public async Task Firewall_report_is_requested_only_for_ready_workstations_with_header()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);

        var wsId = Guid.NewGuid();
        var wsSource = Guid.NewGuid();
        var dcId = Guid.NewGuid();
        var dcSource = Guid.NewGuid();
        var wsPolicy = AgentModuleAssignmentRules.NormalizeWorkstation(new JsonObject { ["policy_revision"] = "1" }, true);
        var dcPolicy = new JsonObject
        {
            ["source_name"] = "dc-fw-req.example.test",
            ["connect_address"] = "localhost",
            ["channels"] = new JsonObject(DcCursor.Channels.Take(3)
                .Select(name => KeyValuePair.Create(name, (JsonNode?)JsonValue.Create(name == "Security")))),
        };

        await using (var seed = new NpgsqlCommand("""
            update public.plugin_installations_v1
            set desired_activation='enabled_manual', component_runtime='running'
            where plugin_id='sli.workstations';

            insert into public.servers(domain_id, hostname, fqdn, role)
            select d.id, v.host, v.host, v.role
            from public.domains d
            cross join (values
                ('ws-fw-req.example.test', 'workstation'),
                ('dc-fw-req.example.test', 'domain_controller')
            ) v(host, role)
            where d.fqdn = 'example.test';

            insert into public.sli_agents(id, host_id, key_fingerprint, registration_host_name, machine_role, status,
                policy_revision, applied_policy_revision, applied_collection_state, assigned_modules, last_seen, rights_probe)
            values
                (@ws, @ws_source, repeat('1',64), 'ws-fw-req.example.test', 'workstation', 'active',
                 1, 1, 'active',
                 jsonb_build_array(jsonb_build_object('module_id','sli.workstations','enabled',true,'config',@ws_policy)),
                 now(), '{"windows_product_type":"WinNT"}'::jsonb),
                (@dc, @dc_source, repeat('2',64), 'dc-fw-req.example.test', 'domain_controller', 'active',
                 1, 1, 'active',
                 jsonb_build_array(jsonb_build_object('module_id','sli.windows.ad-dc','enabled',true,'config',@dc_policy)),
                 now(), '{"windows_product_type":"LanmanNT"}'::jsonb);

            select public.set_workstation_journal_grant412(@ws, true);
            """, owner))
        {
            seed.Parameters.AddWithValue("ws", wsId);
            seed.Parameters.AddWithValue("ws_source", wsSource);
            seed.Parameters.AddWithValue("ws_policy", NpgsqlDbType.Jsonb, wsPolicy.ToJsonString());
            seed.Parameters.AddWithValue("dc", dcId);
            seed.Parameters.AddWithValue("dc_source", dcSource);
            seed.Parameters.AddWithValue("dc_policy", NpgsqlDbType.Jsonb, dcPolicy.ToJsonString());
            await seed.ExecuteNonQueryAsync(ct);
        }

        async Task<JsonObject> CheckInAsync(Guid id, Guid source, string fp, bool firewallReport, bool dcClient = false)
        {
            await using var db = await fixture.Pg.OpenAsync(ct, "adlog_user");
            await using var tx = await db.BeginTransactionAsync(ct);
            var service = new AgentClientControlService(new AgentControlAudit(), TimeProvider.System);
            var wire = await service.CheckInAsync(db, tx, new Sli.Server.Agents.AgentIdentity(id, source, fp, "active"), ct,
                dcAuditClientV1: dcClient, workstationAuditClientV1: true, firewallReport: firewallReport);
            await tx.CommitAsync(ct);
            return wire;
        }

        var asked = await CheckInAsync(wsId, wsSource, new string('1', 64), firewallReport: true);
        Assert.True(asked[WorkstationDefender.FirewallRequest]?.GetValue<bool>());

        var withoutHeader = await CheckInAsync(wsId, wsSource, new string('1', 64), firewallReport: false);
        Assert.False(withoutHeader.ContainsKey(WorkstationDefender.FirewallRequest));

        var dcWire = await CheckInAsync(dcId, dcSource, new string('2', 64), firewallReport: true, dcClient: true);
        Assert.False(dcWire.ContainsKey(WorkstationDefender.FirewallRequest));

        await using (var disable = new NpgsqlCommand("""
            update public.sli_agents
            set assigned_modules = jsonb_set(assigned_modules, '{0,enabled}', 'false'::jsonb)
            where id = @ws
            """, owner))
        {
            disable.Parameters.AddWithValue("ws", wsId);
            await disable.ExecuteNonQueryAsync(ct);
        }

        var moduleOff = await CheckInAsync(wsId, wsSource, new string('1', 64), firewallReport: true);
        Assert.False(moduleOff.ContainsKey(WorkstationDefender.FirewallRequest));

        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Firewall_state_is_stored_and_leaves_only_with_the_workstation_report()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);

        var wsId = Guid.NewGuid();
        var wsSource = Guid.NewGuid();
        var wsFp = new string('3', 64);
        var wsPolicy = AgentModuleAssignmentRules.NormalizeWorkstation(new JsonObject { ["policy_revision"] = "1" }, true);

        await using (var seed = new NpgsqlCommand("""
            update public.plugin_installations_v1
            set desired_activation='enabled_manual', component_runtime='running'
            where plugin_id='sli.workstations';

            insert into public.servers(domain_id, hostname, fqdn, role)
            select d.id, 'ws-fw-redact.example.test', 'ws-fw-redact.example.test', 'workstation'
            from public.domains d
            where d.fqdn = 'example.test';

            insert into public.sli_agents(id, host_id, key_fingerprint, registration_host_name, machine_role, status,
                policy_revision, applied_policy_revision, applied_collection_state, assigned_modules, last_seen, rights_probe)
            values
                (@ws, @ws_source, @fp, 'ws-fw-redact.example.test', 'workstation', 'active',
                 1, 1, 'active',
                 jsonb_build_array(jsonb_build_object('module_id','sli.workstations','enabled',true,'config',@ws_policy)),
                 now(), '{"windows_product_type":"WinNT"}'::jsonb);

            select public.set_workstation_journal_grant412(@ws, true);
            """, owner))
        {
            seed.Parameters.AddWithValue("ws", wsId);
            seed.Parameters.AddWithValue("ws_source", wsSource);
            seed.Parameters.AddWithValue("fp", wsFp);
            seed.Parameters.AddWithValue("ws_policy", NpgsqlDbType.Jsonb, wsPolicy.ToJsonString());
            await seed.ExecuteNonQueryAsync(ct);
        }

        async Task<JsonObject> ReadProbeAsync()
        {
            await using var read = new NpgsqlCommand("select rights_probe::text from public.sli_agents where id=@ws", owner);
            read.Parameters.AddWithValue("ws", wsId);
            return JsonNode.Parse((string)(await read.ExecuteScalarAsync(ct))!)!.AsObject();
        }

        var audit = new AgentControlAudit();
        var management = new AgentManagementService(audit);
        var lifecycle = new AgentLifecycleService(management, audit);
        var service = new AgentClientControlService(audit, TimeProvider.System);
        var identity = new Sli.Server.Agents.AgentIdentity(wsId, wsSource, wsFp, "active");
        var valid = new WorkstationDefender.Firewall(true, true, false, true, false, 5).ToJson();

        JsonObject firstOutput;
        await using (var db = await fixture.Pg.OpenAsync(ct, "adlog_user"))
        await using (var tx = await db.BeginTransactionAsync(ct))
        {
            firstOutput = await service.ReportAsync(db, tx, identity, new JsonObject
            {
                ["applied_policy_revision"] = 1,
                ["collection_state"] = "active",
                [WorkstationDefender.FirewallState] = valid.DeepClone(),
            }, ct);
            await tx.CommitAsync(ct);
        }

        Assert.DoesNotContain(WorkstationDefender.FirewallState, firstOutput.ToJsonString(), StringComparison.Ordinal);
        var firstProbe = await ReadProbeAsync();
        Assert.True(JsonNode.DeepEquals(valid, firstProbe[WorkstationDefender.FirewallState]?["state"]));

        JsonObject secondOutput;
        await using (var db = await fixture.Pg.OpenAsync(ct, "adlog_user"))
        await using (var tx = await db.BeginTransactionAsync(ct))
        {
            secondOutput = await service.ReportAsync(db, tx, identity, new JsonObject
            {
                ["applied_policy_revision"] = 1,
                ["collection_state"] = "active",
            }, ct);
            await tx.CommitAsync(ct);
        }

        Assert.DoesNotContain(WorkstationDefender.FirewallState, secondOutput.ToJsonString(), StringComparison.Ordinal);
        Assert.True((await ReadProbeAsync()).ContainsKey(WorkstationDefender.FirewallState));

        JsonElement probeResponse;
        await using (var db = await fixture.Pg.OpenAsync(ct, "adlog_user"))
        await using (var tx = await db.BeginTransactionAsync(ct))
        {
            probeResponse = await lifecycle.RequestProbeAsync(db, tx, Json(new { agent_id = wsId }), "session:101", ct);
            await tx.CommitAsync(ct);
        }

        Assert.DoesNotContain(WorkstationDefender.FirewallState, probeResponse.GetRawText(), StringComparison.Ordinal);
        Assert.True((await ReadProbeAsync()).ContainsKey(WorkstationDefender.FirewallState));

        JsonElement listResponse;
        await using (var db = await fixture.Pg.OpenAsync(ct, "adlog_user"))
        await using (var tx = await db.BeginTransactionAsync(ct))
        {
            listResponse = await management.ListAgentsAsync(db, tx, wsId.ToString("D"), "session:101", ct);
            await tx.CommitAsync(ct);
        }

        var items = listResponse.GetProperty("items");
        Assert.Equal(1, items.GetArrayLength());
        Assert.Equal(wsId.ToString("D"), items[0].GetProperty("id").GetString());
        Assert.DoesNotContain(WorkstationDefender.FirewallState, listResponse.GetRawText(), StringComparison.Ordinal);

        await fixture.AssertNoSqlErrorsAsync(ct);
    }
}
