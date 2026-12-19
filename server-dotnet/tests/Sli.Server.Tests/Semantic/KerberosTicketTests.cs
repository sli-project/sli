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

[Collection("Semantic producer environment")]
public sealed class KerberosTicketTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-12-12T12:00:00Z");
    private static readonly PasswordScope Scope = new("00000000-0000-0000-0000-000000000001", "sli.windows.ad-dc", "one", "1", "");
    private const string Sid = "S-1-5-21-100000001-200000002-300000003-1001";
    private const string A = "192.0.2.8", B = "198.51.100.8";
    private const string Dc = "dc.example.test", Peer = "peer.example.test";

    private static DetectionRow Event(int id, int kind, int seconds = 0, string ip = A, bool peer = false,
        string name = "tester", string status = "0", string encryption = "0x12") =>
        new(new(peer ? Scope with { SourceInstanceId = "two" } : Scope, "core_event", id.ToString(), new string('a', 64)),
            Now.AddSeconds(seconds), kind, peer ? Peer : Dc, new() {
                ["TargetDomainName"] = "EXAMPLE.TEST", ["TargetUserName"] = name, ["TargetUserSid"] = Sid,
                ["IpAddress"] = ip, ["Status"] = status, ["TicketEncryptionType"] = encryption,
                ["ServiceName"] = "HTTP/service.example.test", ["AuthenticationPackageName"] = "Kerberos", ["TargetLogonId"] = "0x42"
            }) { Channel = "Security", Provider = "Microsoft-Windows-Security-Auditing" };

    private static JsonObject Report(string host) => new() { ["computer"] = host, ["continuous"] = true,
        ["first_at"] = D.Stamp(Now.AddHours(-11)), ["last_at"] = D.Stamp(Now) };
    private static JsonObject Controller(string host, int? mask) => new() { ["kind"] = "ad_computer", ["uac"] = 8192,
        ["dns"] = host, ["encryption"] = mask, ["addresses"] = new JsonArray("203.0.113.1") };

    private static IReadOnlyList<JsonObject> Detect(DetectionRow[] events, int? mask = 28, JsonObject[]? reports = null) =>
        IdentityAttacks.EvaluateTickets(Scope, 1, events, [
            Controller(Dc, 24), Controller(Peer, mask),
            new() { ["kind"] = "ad_user", ["sam"] = "tester", ["sid"] = Sid, ["upn"] = "login@example.test" }
        ], reports ?? [Report(Dc), Report(Peer)], Now);

    private static JsonObject Check(string rule, params DetectionRow[] events)
    {
        var signal = Assert.Single(Detect(events, 24));
        IdentityAttacks.Validate(signal);
        Assert.Equal(rule, signal.Text("rule_id"));
        Assert.Equal(rule == IdentityAttacks.PassTicket ? "high" : "critical", signal.Text("effective_severity"));
        Assert.Equal(signal.Text("effective_severity"), IdentityAttacks.PolicyDefinition(Scope, rule)["risk"]!.Text("class"));
        foreach (string language in new[] { "en", "ru" })
        {
            var finding = new JsonObject { ["rule_code"] = "semantic." + rule };
            var shown = ProblemPresentation.Finding(finding, ProblemLifecycleTests.Access("security.queue"), language);
            Assert.Equal(DetectionMessages.Text("security.problems.presentation." + IdentityAttacks.Rules[rule] + "_title", language == "en"),
                shown.Text("title"));
        }
        return signal;
    }

    [Fact]
    public void TgtOnAnyControllerCountsThroughTenHoursButNotAfterTheRequest()
    {
        var request = Event(1, 4769, -1, name: "Tester@EXAMPLE.TEST");
        Check(IdentityAttacks.GoldenTicket, request);
        Check(IdentityAttacks.GoldenTicket, request, Event(2, 4768, -36002, peer: true));
        Check(IdentityAttacks.GoldenTicket, request, Event(2, 4768, -2, status: "0x6"));
        Check(IdentityAttacks.GoldenTicket, request, Event(2, 4768));
        Check(IdentityAttacks.GoldenTicket, request, Event(2, 4768, -2, name: "other"));
        Assert.Empty(Detect([request, Event(2, 4768, -36001, peer: true)]));
        Assert.Empty(Detect([Event(1, 4769, status: "0x6")]));
        Assert.Empty(Detect([Event(1, 4769, name: "tester@other.example.test")]));
    }

    [Fact]
    public void Rc4RequiresExplicitAesOnlyOnEveryController()
    {
        var issued = Event(1, 4768, -100);
        var rc4 = Event(2, 4769, encryption: "0x17");
        Check(IdentityAttacks.GoldenEncryption, issued, rc4);
        foreach (int? mask in new int?[] { 0, null, 28, 4 })
            Assert.Empty(Detect([issued, rc4], mask));
        Assert.Empty(Detect([issued, Event(2, 4769)], 24));
    }

    [Fact]
    public void MismatchRequiresKnownSidAndKerberosAndLinksOnlyTheSameLogon()
    {
        var logon = Event(1, 4624, name: "other");
        Check(IdentityAttacks.GoldenSid, logon);
        var groups = Event(2, 4627, name: "other");
        var joined = Check(IdentityAttacks.GoldenSid, logon, groups);
        Assert.Contains(groups.Ref, joined["evidence_refs"]!.AsArray().Select(DetectionRef.Read));
        groups.Fields!["TargetLogonId"] = "0x43";
        Assert.Single(Check(IdentityAttacks.GoldenSid, logon, groups)["evidence_refs"]!.AsArray());
        Assert.Empty(Detect([Event(1, 4624), Event(2, 4624, name: "login@example.test")]));
        logon.Fields!["AuthenticationPackageName"] = "NTLM";
        Assert.Empty(Detect([logon]));
        logon.Fields!["AuthenticationPackageName"] = "Kerberos";
        logon.Fields!["TargetUserSid"] = Sid + "1";
        Assert.Empty(Detect([logon]));
    }

    [Fact]
    public void ReuseNeedsTwoClientsAndOnlyOneIssuedAddressBeforeBothRequests()
    {
        var issue = Event(1, 4768, -600, "::ffff:" + A);
        var first = Event(2, 4769, -300);
        var second = Event(3, 4769, ip: B);
        var signal = Check(IdentityAttacks.PassTicket, second, first, issue);
        Assert.Equal(3, signal.Number("evidence_total"));
        Check(IdentityAttacks.PassTicket, issue, Event(2, 4769, -2, B, true), Event(3, 4769));
        Assert.Empty(Detect([issue, first, second, Event(4, 4768, -1, B, true)]));
        Assert.Empty(Detect([issue, Event(2, 4769, -301), second]));
        Assert.Empty(Detect([issue, first, Event(3, 4769, ip: "::ffff:" + A)]));
        Assert.Empty(Detect([issue, first, Event(3, 4769, ip: "-")]));
        Assert.Empty(Detect([Event(1, 4768, -600, ""), first, second]));
        Assert.Empty(Detect([Event(1, 4768, -600, "203.0.113.8"), first, second]));
    }

    [Fact]
    public void CoverageMustBracketTheWholeWindowOnEveryController()
    {
        DetectionRow[] rows = [Event(1, 4768, -600), Event(2, 4769, -1), Event(3, 4769, ip: B, encryption: "0x17"),
            Event(4, 4769, name: "missing"), Event(5, 4624, name: "other")];
        Assert.Empty(Detect(rows, 24, [Report(Dc)]));
        var peer = Report(Peer);
        peer["continuous"] = false;
        Assert.Empty(Detect(rows, 24, [Report(Dc), peer]));
        peer = Report(Peer);
        peer["first_at"] = D.Stamp(Now.AddHours(-9));
        Assert.Empty(Detect(rows, 24, [Report(Dc), peer]));
        peer = Report(Peer);
        peer["last_at"] = D.Stamp(Now.AddMinutes(-10));
        Assert.Empty(Detect(rows, 24, [Report(Dc), peer]));
        Assert.Empty(IdentityAttacks.EvaluateTickets(Scope, 1, rows, [], [], Now));
    }

    [Theory]
    [InlineData("krbtgt")]
    [InlineData("krbtgt@example.test")]
    [InlineData("client$@example.test")]
    [InlineData("PEER")]
    public void ExcludesInfrastructureAndRenewals(string account)
    {
        Assert.Empty(Detect([Event(1, 4769, name: account), Event(2, 4624, name: account)]));
        var renewal = Event(3, 4769);
        renewal.Fields!["ServiceName"] = "krbtgt/EXAMPLE.TEST";
        Assert.Empty(Detect([renewal, Event(4, 4769, ip: "203.0.113.1"), Event(5, 4769, ip: "::1")]));
    }

    [Fact]
    public async Task UpgradePublishesOnlyAfterBothControllersReportAndRollbackDisablesPolicies()
    {
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission();
        environment.Set("SLI_PLUGIN_LOCK_DIR", Path.Combine(PostCollectionPostgres.Repository(), "config/plugin_packages/v3"));
        var files = MigrationDirectory.Read();
        int previous = files.Where(m => m.Version < 664).Max(m => m.Version);
        string migration = files.Single(m => m.Version == 664).Path;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: previous);
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var now = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds()).AddSeconds(-10);
        var first = ShortEventAdmissionPostgresTests.Agent;
        var second = Guid.NewGuid();
        async Task Import(Guid agent, long server, string host, int sequence, int kind, int[] offsets, string[] names,
            string[]? addresses = null)
        {
            var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                registered: (agent, agent, server, 1), packetId: Guid.NewGuid(), sequence: sequence,
                firstRecordId: (agent == first ? 0 : 1000) + sequence * 100, hostName: host, eventKinds: Enumerable.Repeat(kind, offsets.Length).ToArray(),
                nativeTimestamps: offsets.Select(s => D.Stamp(now.AddSeconds(s))).ToArray(),
                nativeAccounts: names, nativeAddresses: addresses, nativeFields: kind switch
                {
                    4768 => new Dictionary<string, string> { ["Status"] = "0x0" },
                    4624 => new Dictionary<string, string> { ["AuthenticationPackageName"] = "Kerberos" },
                    _ => null
                });
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
        }
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, first, first, 900001, 1, Dc, "Security", ct);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, second, second, 900002, 1, Peer, "Security", ct);
        int[] hours = Enumerable.Range(0, 12).Select(i => -3600 * (11 - i)).ToArray();
        await Import(first, 900001, Dc, 1, 4768, hours, hours.Select(_ => "dc$").ToArray());
        await Import(first, 900001, Dc, 2, 4769, [-120, -90], ["tester", "no-tgt"], [B, B]);
        await Import(first, 900001, Dc, 3, 4624, [-80], ["different"]);
        await using (var seed = new NpgsqlCommand("""
            insert into ad_context_runs(run_id,source_pack_id,source_pack_version,domain_id,mode,observed_at_utc,bundle_sha256,status)
                values(@run,'sli.windows.ad-context','1',1,'full',@at,sha256('synthetic'::bytea),'completed');
            insert into ad_context_sections(run_id,section_name,status,record_count) values(@run,'directory_accounts','complete',3);
            insert into storage_v2_entity_type(value) values('ad_user'),('ad_computer') on conflict do nothing;
            with objects as (
                insert into entities_v2(entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
                select t.id,x.key,x.key,1,sha256(x.key::bytea)
                from (values ('dc','ad_computer'),('peer','ad_computer'),('tester','ad_user')) x(key,kind)
                join storage_v2_entity_type t on t.value=x.kind returning id,natural_key
            )
            insert into ad_context_entity_versions(entity_id,source_section,valid_from_utc,last_observed_at_utc,content_sha256,attributes_json,source_run_id)
            select id,'directory_accounts',@at,@at,sha256(natural_key::bytea),
                jsonb_build_object('record_key',natural_key,'identity',jsonb_build_object(
                    'kind',case when natural_key='tester' then 'ad_user' else 'ad_computer' end,
                    'object_sid',case when natural_key='tester' then @sid end),
                    'attributes',jsonb_build_object('user_account_control',8192,'sam_account_name',natural_key,
                        'dns_host_name',natural_key||'.example.test','msds_supported_encryption_types',28)),@run
            from objects;
            insert into ad_context_evidence(evidence_key,evidence_type,source_pack_id,source_run_id,observed_at_utc,locator_json,integrity_sha256)
            select key,'entity_observation','sli.windows.ad-context',@run,@at,
                jsonb_build_object('section','directory_accounts','record_key',key),sha256(key::bytea)
            from unnest(array['dc','peer','tester']) key
            """, owner))
        {
            seed.Parameters.AddWithValue("run", Guid.NewGuid());
            seed.Parameters.AddWithValue("at", now.AddHours(-12));
            seed.Parameters.AddWithValue("sid", Sid);
            await seed.ExecuteNonQueryAsync(ct);
        }
        await using var runtime = PasswordThresholdPostgresTests.Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        async Task<int> DetectDomain()
        {
            await using var tx = await worker.BeginTransactionAsync(ct);
            var sql = new DetectionSql(worker, tx);
            var sources = await sql.Rows("select source from public.default_detection_sources()", ct);
            var source = sources.Select(r => r["source"]!.AsObject()).Single(s =>
                s["scope"].Text("plugin_id") == "sli.windows.ad-dc" && s["scope"].Text("source_instance_id") == first.ToString());
            int jobs = await DetectionProducer.RunIdentity(sql, source, now, ct);
            await tx.CommitAsync(ct);
            return jobs;
        }
        Assert.Equal(0, await DetectDomain());
        await Import(second, 900002, Peer, 1, 4768, [..hours, -400], [..hours.Select(_ => "peer$"), "tester"],
            [..hours.Select(_ => A), A]);
        await Import(second, 900002, Peer, 2, 4769, [-150], ["tester"], [A]);
        Assert.Equal(3, await DetectDomain());
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(Environment.GetEnvironmentVariable),
            SemanticRuntimeSettings.FindingsMode, 16);
        var result = await production.ProcessRisk(worker, ct);
        Assert.Equal(0, result.Number("failed"));
        Assert.Equal(3, result.Number("published"));
        await using var check = new NpgsqlCommand("""
            select count(*) filter(where rule_code='semantic.qw.golden-ticket' and severity='critical')=1
                and count(*) filter(where rule_code='semantic.qw.golden-ticket-sid' and severity='critical')=1
                and count(*) filter(where rule_code='semantic.qw.pass-ticket' and severity='high')=1 from findings
            """, owner);
        Assert.Equal(true, await check.ExecuteScalarAsync(ct));
        await fixture.RollbackAfterAsync(previous, ct);
        await using var disabled = new NpgsqlCommand("""
            select bool_and(not enabled) from semantic_policy_admission
            where policy_id like 'default:qw.golden-ticket%' or policy_id like 'default:qw.pass-ticket:%'
            """, owner);
        Assert.Equal(true, await disabled.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(3, await DetectDomain());
    }
}
