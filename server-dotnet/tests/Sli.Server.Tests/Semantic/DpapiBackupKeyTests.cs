using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Problems;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Problems;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

public sealed class DpapiBackupKeyTests
{
    private const string Rule = "semantic.qw.dc-dpapi-backup-key";
    internal const string Sid = "S-1-5-21-100000001-200000002-300000003-1001";
    internal static Dictionary<string,string> Fields(string scenario)
    {
        var fields = new Dictionary<string,string> {
            ["SubjectUserName"]="DC$", ["SubjectUserSid"]=Sid, ["SubjectDomainName"]="EXAMPLE",
            ["SubjectLogonId"]="0x3e7", ["ObjectName"]=Dn, ["ObjectType"]="secret", ["AccessMask"]="0x10"
        };
        switch (scenario)
        {
            case "admin": fields["SubjectUserName"]="Administrator"; fields["SubjectUserSid"]=Sid[..^4]+"500"; break;
            case "system": fields["SubjectUserName"]="SYSTEM"; fields["SubjectUserSid"]="S-1-5-18"; fields["IpAddress"]="192.0.2.1"; break;
            case "remote": fields["IpAddress"]="192.0.2.2"; break;
            case "logon": fields["SubjectLogonId"]="0x123"; break;
            case "other-dc": fields["SubjectUserName"]="DC02$"; fields["SubjectUserSid"]=Sid+"2"; break;
            case "workstation": fields["SubjectUserName"]="PC$"; fields["SubjectUserSid"]=Sid+"3"; break;
            case "user": fields["SubjectUserName"]="reader$"; fields["SubjectUserSid"]=Sid+"4"; break;
            case "domain": fields["SubjectDomainName"]="other.example.test"; break;
            case "no-name": fields.Remove("SubjectUserName"); break;
            case "no-domain": fields.Remove("SubjectDomainName"); break;
            case "no-context": fields.Remove("SubjectLogonId"); break;
            case "missing": fields.Remove("SubjectUserSid"); break;
            case "empty": fields["SubjectUserSid"]=""; break;
            case "malformed": fields["SubjectUserSid"]=Sid+" "; break;
            case "mismatch": fields["SubjectUserSid"]=Sid+"1"; break;
        }
        return fields;
    }

    internal static readonly string[] Foreign = ["admin","system","remote","logon","other-dc","workstation",
        "user","domain","missing","empty","malformed","mismatch","no-name","no-domain","no-context"];

    [Fact]
    public void Only_verified_local_reads_leave_the_window_free()
    {
        var at = DateTimeOffset.Parse("2026-12-01T00:00:00Z");
        var scope = new PasswordScope(Guid.NewGuid().ToString(), "sli.windows.ad-dc", "dc", "v1", "");
        string proof = new JsonObject { ["sid"]=Sid, ["dns"]="dc.example.test", ["domain"]="example.test",
            ["domain_id"]=1, ["account"]="DC$", ["netbios"]="EXAMPLE" }.ToJsonString();
        var controller = DcAuditEvents.Controller.Resolve(proof,"dc","dc.example.test",1);
        Assert.NotNull(controller);
        DetectionRow Read(string scenario, int id)
        {
            var data = System.Text.Json.JsonSerializer.SerializeToNode(Fields(scenario))!.AsObject();
            data["NativeComputer"]="dc.example.test";
            data["DcSnapshot"]=proof;
            return new(new(scope,"core_event",id.ToString(),new string('b',64)),at.AddSeconds(id),4662,"dc.example.test",data)
                { Channel="Security", Provider="Microsoft-Windows-Security-Auditing" };
        }
        var own = Read("own",1);
        controller.LocalReads.Add(own.Ref.NativeId);
        Assert.Empty(AttackPrecursors.DetectEvents([own],at.AddMinutes(1),null,null,controller));
        foreach (string scenario in Foreign)
        {
            var foreign = Read(scenario,2);
            if (scenario is not ("logon" or "no-context")) controller.LocalReads.Add("2");
            else controller.LocalReads.Remove("2");
            var finding = Assert.Single(AttackPrecursors.DetectEvents([own,foreign],at.AddMinutes(1),null,null,controller));
            Assert.Equal("high",AttackPrecursors.PolicyDefinition(finding)["risk"].Text("class"));
            Assert.Equal("2",DetectionRef.Read(finding["evidence_refs"]![0]).NativeId);
        }
        Assert.Single(AttackPrecursors.DetectEvents([own with {Host="other.example.test"}],at.AddMinutes(1),null,null,controller));
        Assert.Null(DcAuditEvents.Controller.Resolve(proof,"other","dc",1));
        Assert.Null(DcAuditEvents.Controller.Resolve(proof,"dc","dc",2));
        Assert.Null(DcAuditEvents.Controller.Resolve(proof.Replace(Sid,Sid+"0x"),"dc","dc",1));
        Assert.Single(AttackPrecursors.DetectEvents([own],at.AddMinutes(1)));
        own.Fields!["keywords"]="0x8010000000000000";
        Assert.Empty(AttackPrecursors.DetectEvents([own],at.AddMinutes(1)));
    }

    [Fact]
    public void Native_xml_cannot_supply_a_controller_or_inventory_assertion()
    {
        var at = DateTimeOffset.Parse("2026-12-01T00:00:00Z");
        var scope = new PasswordScope(Guid.NewGuid().ToString(),"sli.windows.ad-dc","dc","v1","");
        var fields = Fields("own");
        fields["DcSnapshot"]="untrusted";
        fields["NativeComputer"]="other.example.test";
        fields["BackupKeyGuid"]=Guid.NewGuid().ToString();
        var xml = $"""
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
            <EventID>4662</EventID><TimeCreated SystemTime="{D.Stamp(at)}"/><Computer>dc.example.test</Computer>
            <Provider Name="Microsoft-Windows-Security-Auditing"/><Channel>Security</Channel></System>
            <EventData>{string.Concat(fields.Select(kv => $"<Data Name='{kv.Key}'>{kv.Value}</Data>"))}</EventData></Event>
            """;
        var row = Assert.Single(DetectionNative.ParseEvents(scope,[new JsonObject { ["source_xml"]=xml,
            ["event_id"]=4662, ["native_id"]="1", ["occurred_at_utc"]=D.Stamp(at), ["sha256"]=new string('a',64) }]));
        Assert.Equal(Sid,row.Get("SubjectUserSid"));
        Assert.Equal("0x3e7",row.Get("SubjectLogonId"));
        Assert.Equal("EXAMPLE",row.Get("SubjectDomainName"));
        Assert.Equal("dc.example.test",row.Host);
        Assert.Empty(row.Get("DcSnapshot"));
        Assert.Empty(row.Get("BackupKeyGuid"));
        Assert.Single(AttackPrecursors.DetectEvents([row],at));
    }
    private const string Dn = "CN=BCKUPKEY_PREFERRED,CN=System,DC=example,DC=test";

    [Fact]
    public void One_read_per_account_and_five_minute_window_including_machine_accounts()
    {
        var at = DateTimeOffset.Parse("2026-12-01T00:00:00Z");
        var scope = new PasswordScope(Guid.Empty.ToString(), "sli.windows.ad-dc", "dc", "v1", "");
        DetectionRow Read(int seconds, string account) => new(
            new DetectionRef(scope, "core_event", seconds.ToString(), new string('a', 64)),
            at.AddSeconds(seconds), 4662, "dc.example.test",
            new JsonObject { ["SubjectUserName"] = account, ["ObjectName"] = Dn, ["ObjectType"] = "secret", ["AccessMask"] = "0x10" })
            { Channel = "Security", Provider = "Microsoft-Windows-Security-Auditing" };
        var later = Read(90, "OPERATOR");
        later.Fields!["ObjectName"] = Dn.Replace("PREFERRED", "P");
        var signals = AttackPrecursors.DetectEvents([Read(1,"operator"), later, Read(91,"DC$"), Read(301,"operator")], at.AddHours(1));
        Assert.Equal(3, signals.Count);
        Assert.All(signals, s => {
            Assert.Equal(DcAuditEvents.BackupKey, s.Text("rule_id"));
            Assert.Equal("high", AttackPrecursors.PolicyDefinition(s)["risk"].Text("class"));
        });
        var unrelated = Read(2,"operator");
        unrelated.Fields!["ObjectName"] = "DC=example,DC=test";
        Assert.Empty(AttackPrecursors.DetectEvents([unrelated, Read(3,"operator") with { Channel = "System" },
            Read(4,"operator") with { Provider = "other" }], at.AddMinutes(1)));
    }

    [Theory]
    [InlineData("en", "Domain DPAPI backup key was read", "Account: operator · Object: BCKUPKEY_PREFERRED · Computer: dc.example.test")]
    [InlineData("ru", "Прочитан резервный ключ DPAPI домена", "Учётная запись: operator · Объект: BCKUPKEY_PREFERRED · Компьютер: dc.example.test")]
    public void Queue_names_the_account_object_and_computer(string locale, string title, string fact)
    {
        var finding = new JsonObject { ["id"] = 1, ["rule_code"] = Rule, ["severity"] = "high", ["deferred_until"] = null,
            ["actor"] = "operator", ["target"] = "BCKUPKEY_PREFERRED", ["source"] = "dc.example.test" };
        var row = ProblemPresentation.Finding(finding, ProblemLifecycleTests.Access("security.queue"), locale, queue: true);
        Assert.Equal(title, row.Text("title_text"));
        Assert.Equal(fact, row.Text("queue_fact"));
        var restricted = ProblemLifecycleTests.Access("security.queue", fields: ["security"]);
        Assert.Null(ProblemPresentation.Finding(finding, restricted, locale, queue: true)["queue_fact"]);
    }

    [Fact]
    public async Task Upgrade_accepts_verified_reads_across_batches_and_downgrade_preserves_findings()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 618);
        string migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/619_dpapi_backup_key.sql");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var dc = (Guid.NewGuid(), Guid.NewGuid(), 900001L, 1L);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, dc.Item1, dc.Item2, dc.Item3, dc.Item4,
            "dc.example.test", "Security", ct, completePolicy: true);
        var at = DateTimeOffset.UtcNow.AddMinutes(-1);
        await using var runtime = PasswordProducerRuntime.Create(
            key => key == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        async Task<int> Read(int sequence, string name, Guid? discovered = null)
        {
            var fields = new Dictionary<string, string> { ["SubjectUserName"] = discovered is null ? "operator" : "reader", ["SubjectLogonId"] = "0x123",
                ["ObjectName"] = name, ["ObjectType"] = "secret", ["AccessMask"] = "0x100" };
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture,
                await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [4662], registered: dc,
                    nativeFields: fields, occurredAt: at, packetId: Guid.NewGuid(), sequence: sequence,
                    firstRecordId: sequence * 100, backupKeys: discovered is Guid id ? new HashSet<Guid> { id } : null), ct);
            await using var tx = await worker.BeginTransactionAsync(ct);
            var sql = new DetectionSql(worker, tx);
            var source = Assert.Single(await sql.Rows("select source from public.t109_detection_sources()", ct))["source"]!.AsObject();
            var jobs = await DetectionProducer.RunPrecursors(sql, source, DateTimeOffset.UtcNow, ct);
            await tx.CommitAsync(ct);
            return jobs;
        }
        Assert.Equal(1, await Read(1, Dn));
        Assert.Equal(0, await Read(2, Dn.Replace("PREFERRED", "P")));
        var key = Guid.NewGuid();
        Assert.Equal(1, await Read(3, $"%{key:B}", key));
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(_ => null), SemanticRuntimeSettings.FindingsMode, 32);
        var results = await production.ProcessRisk(worker, ct, freshDetectionsOnly: true);
        Assert.Equal(0, results.Number("failed"));
        Assert.Equal(2, results.Number("published"));
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        await using var verify = new NpgsqlCommand("""
            select (select count(*) from findings where rule_code='semantic.qw.dc-dpapi-backup-key'
                and severity='high' and actor='operator' and target='BCKUPKEY_PREFERRED' and source='dc.example.test')=1
                and (select count(*) from findings where rule_code='semantic.qw.dc-dpapi-backup-key'
                    and severity='high' and actor='reader' and target=@key and source='dc.example.test')=1
                and not exists(select 1 from semantic_policy_admission where policy_id like 'default:qw.dc-dpapi-backup-key:%' and enabled)
            """, owner);
        verify.Parameters.AddWithValue("key", key.ToString("D"));
        Assert.Equal(true, await verify.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
    }
}
