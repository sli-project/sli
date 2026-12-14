using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Access;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.FileAudit;
using Sli.Server.Auth;
using Sli.Server.Infrastructure;
using Sli.Server.Reporting.V2;
using Sli.Server.Semantic;
using Sli.Server.Tests.Reporting;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed class FileServerSpnPostgresTests
{
    private sealed class PostgresConnections(SqlPostgresFixture fixture) : IPostgresConnectionFactory
    {
        public Task<NpgsqlConnection> OpenAsync(CancellationToken ct) => fixture.Pg.OpenAsync(ct, "adlog_user");
    }

    private static readonly Guid Agent = Guid.Parse("10000000-0000-4000-8000-000000000001");
    private static readonly Guid Source = Guid.Parse("20000000-0000-4000-8000-000000000002");
    private static readonly Principal Admin = new("session",7,"admin");
    private static AccessFacts Facts(bool narrow = false)
    {
        var facts = FileAuditReportTests.Facts("audit-state",scope:narrow
            ? """{"mode":"restricted","clauses":[{"collection_scope_ids":["projects"]}]}""" : """{"kind":"all"}""");
        var events = FileAuditReportTests.Facts("audit-state");
        JsonElement Rename(JsonElement row)
        {
            var copy = JsonNode.Parse(row.GetRawText())!.AsObject();
            copy["report_key"] = "events.explorer";
            return JsonSerializer.SerializeToElement(copy);
        }
        return facts with
        {
            Role = "admin", DirectCapabilities = [..facts.DirectCapabilities,
                ..new[] { "access.manage","file-audit.audit.manage","events.view" }.Select(name =>
                    JsonSerializer.SerializeToElement(new { capability_key=name, effect="allow", scope_json=new { kind="all" } }))],
            ReportAssignments = [..facts.ReportAssignments, ..events.ReportAssignments.Select(Rename)],
            Definitions = [..facts.Definitions, ..events.Definitions.Select(Rename)],
        };
    }

    private static AccessDecision Permissions(bool narrow = false)
    {
        var facts = Facts(narrow);
        return new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
    }

    [Fact]
    public void A_folder_grant_or_a_denied_source_never_confers_server_totals()
    {
        var allowed = Permissions();
        Assert.True(FileServerSpnControl.Allowed(allowed,Admin,Agent,Source));
        Assert.False(FileServerSpnControl.Allowed(Permissions(true),Admin,Agent,Source));
        foreach (var name in new[] { "field.security","events.view","file-audit.audit.manage","file-audit.view" })
        {
            var denied = allowed with { Capabilities = allowed.Capabilities with { Policies = [
                ..allowed.Capabilities.Policies, new(name,"deny",true,false,
                    JsonSerializer.SerializeToElement(new { kind="channel", values=new[] { "Security" } }))] } };
            Assert.False(FileServerSpnControl.Allowed(denied,Admin,Agent,Source));
        }
    }

    [Fact]
    public async Task Upgrade_requires_consent_accepts_one_signed_batch_and_expires_only_old_days()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion:593);
        string migration = Path.Combine(PostCollectionPostgres.Repository(),"config/postgres_migrations/594_file_server_spn_audit.sql");
        await fixture.Pg.ApplyFileAsync(migration,null,ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner,"""
            insert into public.sli_agents(id,host_id,key_fingerprint,registration_host_name,machine_role,policy_revision,applied_policy_revision,collection_policy,rights_probe,last_seen)
            values('10000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000002',
                repeat('a',64),'fs.example.test','file_server',1,1,'{"manage_windows_audit":true}','{"windows_product_type":"ServerNT"}',now());
            insert into public.sli_file_audit_smb_catalog(agent_id,source_id,supported_until,request_id,expires_at,cached_at,cached_shares)
            select id,host_id::text,now()+interval '15 minutes',id,now()-interval '1 minute',now(),
                '[{"Name":"Projects","Path":"C:\\Projects"}]'::jsonb from public.sli_agents
            where id='10000000-0000-4000-8000-000000000001';
            """,ct);
        await using var db = await fixture.Pg.OpenAsync(ct,"adlog_user");
        var audit = new AgentControlAudit();
        var permissions = Permissions();
        var adminBody = new JsonObject { ["agent_id"]=Agent.ToString(),["source_instance_id"]=Source.ToString(),
            ["action"]="file_server_spn",["enabled"]=true,["spn_revision"]=0,["expected_revision"]=2 };
        async Task Change(bool narrow = false)
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            await FileServerSpnControl.ChangeAsync(db,tx,adminBody,Admin,narrow?Permissions(true):permissions,audit,ct);
            await tx.CommitAsync(ct);
        }
        var control = new AgentClientControlService(audit,TimeProvider.System);
        async Task<JsonObject?> Poll(bool capable)
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            var result = await control.CheckInAsync(db,tx,new(Agent,Source,new string('a',64),"active"),ct,fileSpn:capable);
            await tx.CommitAsync(ct);
            return result[FileServerSpn.Request] as JsonObject;
        }
        var definition = new ReportDefinitionRegistry().Get("file-audit.audit-state");
        var report = new FileAuditReportReader(new SemanticDatabase(new PostgresConnections(fixture)));
        await using var app = await ReportFixture.Start(Facts(),definition,nativeReader:report);
        async Task<JsonObject?> Status()
        {
            using var response = await app.Client.GetAsync("/api/v2/reports/file-audit.audit-state/data?source_kind=server&source_instance_id="+Source,ct);
            response.EnsureSuccessStatusCode();
            var result = await ReportFixture.Body(response);
            Assert.All(result["items"]!.AsArray(), row => Assert.Null(row!["server_spn"]));
            return result["coverage"]?["server_spn"] as JsonObject;
        }
        await using (var tx = await db.BeginTransactionAsync(ct))
        {
            var service = new FileAuditControlService(audit);
            await service.ChangeResources(db,tx,new JsonObject
            {
                ["agent_id"]=Agent.ToString(),["source_instance_id"]=Source.ToString(),["action"]="apply",["expected_revision"]=1,
                ["collection_scope_ids"]=new JsonArray(FileAuditCatalog.ScopeId(Source.ToString(),"Projects",@"C:\Projects")),
            },Admin,permissions.Capabilities,ct);
            await tx.CommitAsync(ct);
        }
        await PostCollectionPostgres.Sql(owner,"""
            update public.sli_agents set applied_policy_revision=policy_revision,
                file_audit=jsonb_set(file_audit,'{state}','"verified"')
            where id='10000000-0000-4000-8000-000000000001';
            """,ct);
        Assert.Null(await Poll(false));
        await Assert.ThrowsAsync<AgentControlException>(()=>Change());
        Assert.Null(await Poll(true));
        await Assert.ThrowsAsync<AgentControlException>(()=>Change(true));
        Assert.Equal("off",(await Status())?["state"]?.ToString());
        await Change();
        await Assert.ThrowsAsync<AgentControlException>(()=>Change());
        var request = Assert.IsType<JsonObject>(await Poll(true));
        Assert.Null(await Poll(false));
        Assert.Equal("upgrade",(await Status())?["state"]?.ToString());
        Assert.True(JsonNode.DeepEquals(request,await Poll(true)));
        await PostCollectionPostgres.Sql(owner,"""
            update public.sli_agents set collection_policy=collection_policy ||
                '{"dc_audit_groups":["logons"],"dc_audit_consent_agent_id":"30000000-0000-4000-8000-000000000003"}'::jsonb
                where id='10000000-0000-4000-8000-000000000001';
            """,ct);
        Assert.Null(await Poll(true));
        Assert.Equal("blocked",(await Status())?["state"]?.ToString());
        await PostCollectionPostgres.Sql(owner,"""
            update public.sli_agents set collection_policy=collection_policy - 'dc_audit_groups' - 'dc_audit_consent_agent_id'
                where id='10000000-0000-4000-8000-000000000001';
            """,ct);
        Assert.True(JsonNode.DeepEquals(request,await Poll(true)));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow;
        var body = FileServerSpn.Collect(request,Agent.ToString(),Source.ToString(),2,now,new EcdsaPacketSigner(key),
            ()=>3,(_,_)=>new(1,3,[new(3,"Security",FileAuditPolicy.Provider,5168,0,0x0010000000000000,now)]))!;
        async Task Receive(JsonObject packet)
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            using var doc = JsonDocument.Parse(packet.ToJsonString());
            var wire = Assert.IsType<JsonObject>(AgentClientJson.FromElement(doc.RootElement));
            await FileServerSpnControl.ReceiveAsync(db,tx,Agent,wire,key,ct);
            await tx.CommitAsync(ct);
        }
        var tainted = body.DeepClone().AsObject();
        tainted[FileServerSpn.Report]!["through"] = 8;
        await Assert.ThrowsAsync<AgentControlException>(()=>Receive(tainted));
        tainted = body.DeepClone().AsObject();
        tainted[FileServerSpn.Report]!["extra"] = "forbidden";
        tainted["signature"] = Convert.ToBase64String(new EcdsaPacketSigner(key)
            .Sign(CanonicalJson.ToBytes(tainted[FileServerSpn.Report]!.AsObject())));
        await Assert.ThrowsAsync<AgentControlException>(()=>Receive(tainted));
        await Receive(body);
        await Assert.ThrowsAsync<AgentControlException>(()=>Receive(body));
        var status = Assert.IsType<JsonObject>(await Status());
        Assert.Equal("observed",status["state"]!.ToString());
        Assert.Equal("1",Assert.Single(status["days"]!.AsArray())!["count"]!.ToString());
        Assert.DoesNotContain("challenge",status.ToJsonString());
        await PostCollectionPostgres.Sql(owner,"""
            update public.sli_file_server_spn set received_at=now()-interval '1 hour';
            """,ct);
        var stale = Assert.IsType<JsonObject>(await Status());
        Assert.Equal("stale",stale["state"]!.ToString());
        Assert.Null(stale["policy_state"]);
        Assert.Null(stale["journal_state"]);
        app.Facts.Value = FileAuditReportTests.Facts("audit-state");
        Assert.Null(await Status());
        var next = Assert.IsType<JsonObject>(await Poll(true));
        Assert.Equal("3",next["record_id"]!.ToString());
        adminBody["enabled"]=false;
        adminBody["spn_revision"]=1;
        await Change();
        Assert.Null(await Poll(true));
        var delayed = FileServerSpn.Collect(next,Agent.ToString(),Source.ToString(),2,now,new EcdsaPacketSigner(key),
            ()=>3,(_,_)=>new(1,4,[]))!;
        await Assert.ThrowsAsync<AgentControlException>(()=>Receive(delayed));
        await PostCollectionPostgres.Sql(owner,"""
            insert into public.sli_file_server_spn_daily select agent_id,source_id,observed_day-7,5
            from public.sli_file_server_spn_daily;
            set role adlog_storage_lifecycle_delete;
            """,ct);
        await using (var expire = new NpgsqlCommand("select public.expire_file_server_spn594()",owner))
            Assert.Equal(1,await expire.ExecuteScalarAsync(ct));
        await PostCollectionPostgres.Sql(owner,"reset role",ct);
        await using (var retained = new NpgsqlCommand("select sum(failures)::bigint from public.sli_file_server_spn_daily",owner))
            Assert.Equal(1L,await retained.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration,".rollback.sql"),null,ct);
        await fixture.Pg.ApplyFileAsync(migration,null,ct);
        Assert.Null(await Poll(true));
    }
}
