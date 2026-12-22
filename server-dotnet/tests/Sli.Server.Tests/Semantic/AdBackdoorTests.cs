using System.Text.Json.Nodes;
using System.Xml.Linq;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Problems;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Ingress;
using Sli.Server.Agents.Registry;
using Microsoft.Extensions.Configuration;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Problems;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

public sealed class AdBackdoorTests
{
    private const string Dn = "CN=client,OU=Test,DC=example,DC=test";
    private const string Admin = "CN=AdminSDHolder,CN=System,DC=example,DC=test";
    private const string Computer = "%{bf967a86-0de6-11d0-a285-00aa003049e2}";
    private const string Sid = "S-1-5-21-100000001-200000002-300000003-1001";
    private static readonly Guid Attribute = Guid.NewGuid();
    private static readonly Guid Legacy = Guid.NewGuid();
    private static readonly HashSet<Guid> Schema = [Attribute, Legacy];

    private static Dictionary<string,string> Fields(int id, string attribute = "", string target = Dn,
        string operation = "%%14674", string type = "user")
    {
        var data = new Dictionary<string,string> {
            ["SubjectUserName"] = "operator", ["SubjectUserSid"] = Sid, ["SubjectDomainName"] = "EXAMPLE",
            ["SubjectLogonId"] = "0x153" };
        if (id == 5136)
        {
            data["ObjectDN"] = target;
            data["ObjectClass"] = type;
            data["ObjectGUID"] = Guid.NewGuid().ToString("B");
            data["AttributeLDAPDisplayName"] = attribute;
            data["OperationType"] = operation;
        }
        else if (id == 4662)
        {
            data["ObjectName"] = target;
            data["ObjectType"] = Computer;
            data["ObjectServer"] = "DS";
            data["AccessMask"] = "0x10";
            data["Properties"] = $"%%7684\n\t{Computer}\n\t\t{attribute}";
        }
        else
        {
            data["SourceSid"] = Sid;
            data["SourceAccountName"] = "previous";
            data["TargetSid"] = "S-1-5-21-100000001-200000002-300000003-1002";
            if (id == 4766) data["Status"] = "0xc0000022";
        }
        return data;
    }

    private static JsonObject Native(int id, Dictionary<string,string> data, string keywords = "0x8020000000000000", int record = 100)
    {
        var fields = string.Concat(data.Select(pair => new XElement("Data", new XAttribute("Name",pair.Key),pair.Value)));
        string xml = $"""
            <Event xmlns="{EventXml.Namespace}">
              <System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>{id}</EventID>
                <Keywords>{keywords}</Keywords><TimeCreated SystemTime="2026-12-18T12:00:00Z"/>
                <EventRecordID>{record}</EventRecordID><Channel>Security</Channel><Computer>dc.example.test</Computer>
              </System><EventData>{fields}</EventData>
            </Event>
            """;
        return EventXml.Parse(xml, "dc.example.test", "dc.example.test", "Security");
    }

    [Fact]
    public void Descriptor_replacement_matches_only_the_added_event()
    {
        var scope = new PasswordScope(Guid.Empty.ToString(), "sli.windows.ad-dc", "dc", "v1", "");
        var fields = Fields(5136, "nTSecurityDescriptor", Admin, type: "container");
        fields["OpCorrelationID"] = Guid.NewGuid().ToString("B");
        JsonObject Event(int record, string operation)
        {
            fields["OperationType"] = operation;
            var native = Native(5136, fields, record: record);
            return new JsonObject {
                ["source_xml"] = native["xml"]!.DeepClone(), ["event_id"] = 5136,
                ["native_id"] = record.ToString(), ["sha256"] = new string(record == 100 ? 'a' : 'b', 64),
                ["occurred_at_utc"] = native["time_created"]!.DeepClone() };
        }
        var rows = DetectionNative.ParseEvents(scope, [Event(100, "%%14675"), Event(101, "%%14674")]).ToArray();
        Assert.Equal(2, rows.Length);
        var match = Assert.Single(rows, row => DcAuditEvents.Match(row) is not null);
        Assert.Equal("%%14674", match.Get("OperationType"));
        Assert.Equal(DcAuditEvents.Admin, DcAuditEvents.Match(match)?.Rule);
    }

    [Theory]
    [InlineData("msDS-KeyCredentialLink", "user", "%%14674", Dn, DcAuditEvents.Shadow)]
    [InlineData("msDS-KeyCredentialLink", "computer", "%%14674", Dn, DcAuditEvents.Shadow)]
    [InlineData("msDS-KeyCredentialLink", "group", "%%14674", Dn, null)]
    [InlineData("msDS-KeyCredentialLink", "user", "%%14675", Dn, null)]
    [InlineData("nTSecurityDescriptor", "container", "%%14675", Admin, null)]
    [InlineData("nTSecurityDescriptor", "container", "Value Deleted", Admin, null)]
    [InlineData("nTSecurityDescriptor", "container", "%%14674", Admin, DcAuditEvents.Admin)]
    [InlineData("nTSecurityDescriptor", "container", "other", Admin, DcAuditEvents.Admin)]
    [InlineData("nTSecurityDescriptor", "container", null, Admin, DcAuditEvents.Admin)]
    [InlineData("nTSecurityDescriptor", "container", "%%14674", "CN=other," + Admin, null)]
    [InlineData("description", "container", "%%14674", Admin, null)]
    [InlineData("sIDHistory", "user", "%%14675", Dn, DcAuditEvents.History)]
    [InlineData("description", "user", "%%14674", Dn, null)]
    public void Directory_change_requires_the_specific_attribute_and_object(string attribute, string type,
        string? operation, string dn, string? rule)
    {
        var scope = new PasswordScope(Guid.Empty.ToString(), "sli.windows.ad-dc", "dc", "v1", "");
        var fields = Fields(5136, attribute, dn, operation ?? "", type);
        if (operation is null) fields.Remove("OperationType");
        var native = Native(5136, fields);
        var row = Assert.Single(DetectionNative.ParseEvents(scope, [new JsonObject {
            ["source_xml"] = native["xml"]!.DeepClone(), ["event_id"] = 5136, ["native_id"] = "100",
            ["occurred_at_utc"] = native["time_created"]!.DeepClone(), ["sha256"] = new string('a',64) }]));
        Assert.Equal(rule, DcAuditEvents.Match(row)?.Rule);
        Assert.Null(DcAuditEvents.Match(row with { Channel = "System" }));
        Assert.Null(DcAuditEvents.Match(row with { Provider = "other" }));
    }

    [Fact]
    public void Laps_filter_requires_an_audited_read_of_a_known_attribute_on_a_computer()
    {
        var catalog = EventCatalog.Load();
        foreach (var id in Schema)
        {
            var fields = Fields(4662, id.ToString("B"));
            var native = Native(4662, fields);
            Assert.True(catalog.AcceptsPayload(native, lapsAttributes: Schema));
            Assert.False(catalog.AcceptsPayload(native));
            Assert.False(catalog.AcceptsPayload(Native(4662, fields, "0x8010000000000000"), lapsAttributes: Schema));
            fields["ObjectType"] = "user";
            Assert.False(catalog.AcceptsPayload(Native(4662, fields), lapsAttributes: Schema));
            fields["ObjectType"] = "computer";
            fields["AccessMask"] = "0x20";
            Assert.False(catalog.AcceptsPayload(Native(4662, fields), lapsAttributes: Schema));
        }
        Assert.False(catalog.AcceptsPayload(Native(4662, Fields(4662, Guid.NewGuid().ToString("B"))), lapsAttributes: Schema));
    }

    private sealed class Source(string xml) : IEventLogSource
    {
        public SourceBatch Read(string channel, ChannelProgress progress, int limit) =>
            new([new EventRow(xml, "fixture-bookmark")]);
    }

    [Fact]
    public void Dc_packet_carries_only_the_matched_schema_guid_and_requires_it_on_ingress()
    {
        var host = Guid.NewGuid();
        var assignment = AgentEnrollmentService.DefaultModules(new ConfigurationBuilder().Build(), "domain_controller",
            host, "fixture", null)[0]!;
        var catalog = EventCatalog.Load();
        var config = AdDcConfig.Parse(assignment["config"]!.AsObject(), catalog);
        var xml = Native(4662, Fields(4662, Attribute.ToString("B")))["xml"]!.GetValue<string>();
        var sample = new AdDcModule(host.ToString(), config, new Source(xml), catalog, lapsSchema: () => Schema)
            .Collect(null, DateTimeOffset.Parse("2026-12-18T12:01:00Z"), "Security").Sample!;
        Envelope EnvelopeForPacket() => new(Guid.NewGuid().ToString(),host.ToString(),sample.SourceInstanceId,
            sample.ModuleId,sample.ModuleVersion,sample.PolicyRevision,sample.Channel,sample.Generation,1,
            sample.CursorBefore,sample.CursorAfter,CollectionPacket.Contract,Packets.Digest(sample.Payload),
            1,CanonicalJson.Length(sample.Payload),"2026-12-18T12:01:00+00:00",sample.ContinuityState,sample.FilteredCount,sample.LostCount);
        var context = sample.Payload["context"]!["ad_dc"]!.AsObject();
        Assert.Equal(Attribute, Assert.Single(DcBackupKeyAudit.ReadInventory(context[DcLapsAudit.Inventory])!));
        Assert.Single(AgentAdDcValidator.Validate(EnvelopeForPacket(), sample.Payload, config.ToJson(), "fixture"));
        context.Remove(DcLapsAudit.Inventory);
        Assert.Throws<ProtocolException>(() => AgentAdDcValidator.Validate(EnvelopeForPacket(), sample.Payload, config.ToJson(), "fixture"));
    }

    [Fact]
    public async Task Upgrade_publishes_localized_problems_and_rollback_preserves_them()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 657);
        string migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/660_ad_backdoors.sql");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var dc = (Guid.NewGuid(), Guid.NewGuid(), 900001L, 1L);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, dc.Item1, dc.Item2, dc.Item3, dc.Item4,
            "dc.example.test", "Security", ct, completePolicy: true);
        await using var runtime = PasswordProducerRuntime.Create(
            key => key == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(_ => null), SemanticRuntimeSettings.FindingsMode, 32);
        var at = DateTimeOffset.UtcNow.AddMinutes(-1);
        int sequence = 0;
        async Task Send(int id, Dictionary<string,string> fields, int jobs = 1)
        {
            sequence++;
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture,
                await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [id], registered: dc,
                    nativeFields: fields, occurredAt: at, packetId: Guid.NewGuid(), sequence: sequence,
                    firstRecordId: sequence * 100, lapsAttributes: id == 4662 ? Schema : null), ct);
            await using var tx = await worker.BeginTransactionAsync(ct);
            var sql = new DetectionSql(worker, tx);
            var source = Assert.Single(await sql.Rows("select source from public.t109_detection_sources()", ct))["source"]!.AsObject();
            Assert.Equal(jobs, await DetectionProducer.RunPrecursors(sql, source, DateTimeOffset.UtcNow, ct));
            await tx.CommitAsync(ct);
            var result = await production.ProcessRisk(worker, ct, freshDetectionsOnly: true);
            Assert.Equal(0, result.Number("failed"));
            Assert.Equal(jobs, result.Number("published"));
        }
        await Send(5136, Fields(5136, "msDS-KeyCredentialLink"));
        await Send(5136, Fields(5136, "nTSecurityDescriptor", Admin, type: "container"));
        await Send(4765, Fields(4765));
        await Send(4766, Fields(4766));
        await Send(5136, Fields(5136, "sIDHistory"));
        await Send(4662, Fields(4662, Attribute.ToString("B")));
        await Send(4662, Fields(4662, Legacy.ToString("B"), "CN=other,DC=example,DC=test"), 0);
        var another = Fields(4662, Legacy.ToString("B"));
        another["SubjectUserSid"] = "S-1-5-21-100000001-200000002-300000003-1003";
        another["SubjectUserName"] = "reader";
        await Send(4662, another);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        async Task Check(string rule, string severity, string target, string en, string ru)
        {
            await using var query = new NpgsqlCommand("""
                select jsonb_build_object('id',id,'rule_code',rule_code,'severity',severity,
                    'actor',actor,'target',target,'source',source,'deferred_until',null)::text
                from findings where rule_code=@rule and target=@target and actor='operator' limit 1
                """, owner);
            query.Parameters.AddWithValue("rule", "semantic." + rule);
            query.Parameters.AddWithValue("target", target);
            var finding = JsonNode.Parse(Assert.IsType<string>(await query.ExecuteScalarAsync(ct)))!.AsObject();
            Assert.Equal(severity, finding.Text("severity"));
            foreach (var language in new[] { "en", "ru" })
            {
                var row = ProblemPresentation.Finding(finding, ProblemLifecycleTests.Access("security.queue"), language, queue: true);
                Assert.Equal(language == "en" ? en : ru, row.Text("title_text"));
                var fact = row.Text("queue_fact");
                Assert.Contains("operator", fact);
                Assert.Contains(target, fact);
                Assert.Contains("dc.example.test", fact);
                var restricted = ProblemLifecycleTests.Access("security.queue", fields: ["security"]);
                Assert.Null(ProblemPresentation.Finding(finding, restricted, language, queue: true)["queue_fact"]);
            }
        }
        await Check(DcAuditEvents.Shadow, "high", Dn, "Passwordless sign-in key added (Shadow Credentials)", "Добавлен ключ входа без пароля (Shadow Credentials)");
        await Check(DcAuditEvents.Admin, "critical", Admin, "AdminSDHolder permissions changed", "Изменены разрешения AdminSDHolder");
        foreach (string target in new[] { Dn, "synthetic-user" })
            await Check(DcAuditEvents.History, "critical", target, "SID history change or attempted addition", "Изменение истории SID или попытка добавления SID");
        await Check(DcAuditEvents.Laps, "medium", Dn, "LAPS password read", "Прочитан пароль LAPS");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
    }
}
