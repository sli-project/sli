using System.Text.Json;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Access;
using Sli.Server.Ad;
using Sli.Server.Reporting.V2;
using Sli.Server.Semantic;
using Sli.Server.Storage.Direct;
using Sli.Server.Storage.EventReports;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Ad;

public sealed partial class DomainChangesColdFactsTests
{
    private const string TemplateGuid = "55555555-1111-4222-9000-555555555559";
    private const string TemplateOperation = "55555555-1111-4222-9000-555555555560";

    internal static ShortEventRow DirectoryEvent(string objectClass = "pKICertificateTemplate",
        string correlation = TemplateOperation, string operation = "%%14675", string sid = Actor,
        string provider = "Microsoft-Windows-Security-Auditing", int code = 5136, string? dn = null,
        string? display = null, string guid = TemplateGuid, string? attribute = null, string? value = null,
        long domain = 7, long server = 1)
    {
        XNamespace ns = EventXml.Namespace;
        var data = new Dictionary<string, string>
        {
            ["SubjectUserSid"] = sid, ["ObjectGUID"] = "{" + guid + "}",
            [code == 5139 ? "NewObjectDN" : "ObjectDN"] = dn ?? "CN=private-template,CN=Configuration,DC=example,DC=test", ["ObjectClass"] = objectClass,
            ["AttributeLDAPDisplayName"] = attribute ?? (display is null ? "pKIExtendedKeyUsage" : "displayName"),
            ["AttributeValue"] = value ?? display ?? "private-attribute",
            ["OpCorrelationID"] = correlation, ["OperationType"] = operation,
        };
        var xml = new XElement(ns + "Event", new XElement(ns + "System",
            new XElement(ns + "Provider", new XAttribute("Name", provider)),
            new XElement(ns + "EventID", code), new XElement(ns + "EventRecordID", 1),
            new XElement(ns + "TimeCreated", new XAttribute("SystemTime", AdJson.Iso(Period.Start))),
            new XElement(ns + "Channel", "Security"), new XElement(ns + "Computer", "dc01.example.test")),
            new XElement(ns + "EventData", data.Select(p => new XElement(ns + "Data", new XAttribute("Name", p.Key), p.Value))));
        var native = EventXml.Parse(xml.ToString(), "dc01.example.test", "dc01.example.test", "Security");
        return ShortEventRow.Create(7500, domain, native, Direct4624Projection.Create(native), server)!;
    }

    [Fact]
    public void Template_names_are_bounded_escaped_text_and_do_not_retain_other_attributes()
    {
        var row = DirectoryEvent(dn: @"CN=Test\, Lab\2B<C>,CN=Certificate Templates,DC=example,DC=test");
        var method = JsonNode.Parse(row.Method)!;
        Assert.Equal("Test, Lab+<C>", method["$template_cn"]!.ToString());
        Assert.DoesNotContain("<C>", row.Method);
        Assert.DoesNotContain("private-attribute", JsonSerializer.Serialize(row));
        Assert.DoesNotContain("Certificate Templates", row.Method);
        var name = DirectoryEvent(display: "A\r\n\u202e" + new string('b', 600));
        Assert.Equal("A" + new string('b', 511), JsonNode.Parse(name.Method)!["$template_display"]!.ToString());
        Assert.Null(name.Fields["AttributeValue"]);
    }

    private static async Task CheckDirectoryNamesAsync(NpgsqlConnection db, AdReportStore store, Connections connections,
        AccessDecision restricted, CancellationToken ct)
    {
        const string template = "CN=sli-test-tpl,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=example,DC=test";
        const string policy = "11111111-1111-4222-9000-555555555551";
        const string objectId = "22222222-1111-4222-9000-555555555552";
        const string dn = "CN={" + policy + "},CN=Policies,CN=System,DC=example,DC=test";
        var start = EventReadService.ShortBoundary(null).AddDays(-2);
        ShortEventRow Change(long id, int code, bool gpo = false, string? display = null) =>
            DirectoryEvent(gpo ? "groupPolicyContainer" : "pKICertificateTemplate", code: code, dn: gpo ? dn : template,
                guid: gpo ? objectId : TemplateGuid, operation: "%%14674", display: display)
                with { EventId = id, Time = start.UtcDateTime.AddSeconds(id - 7600) };
        var created = Change(7601, 5137);
        var deleted = Change(7606, 5141, true);
        await SeedCompact(db, [created, Change(7602, 5136), Change(7603, 5141), Change(7604, 5137, true), deleted], ct);
        await PostCollectionPostgres.Sql(db, """
            create table gpo_report_v2_source_snapshots(domain_id bigint,import_status text,collection_status text,
                schema_version text,source_completed_at_utc timestamptz,source_run_id uuid,payload_json jsonb);
            """, ct);
        async Task<JsonObject> TargetOf(long id, bool snapshot = true, AccessDecision? viewer = null)
        {
            var request = Request(filters: new JsonObject { ["changes_view"] = "all", ["event_db_id"] = id })
                with { Period = new(start.AddSeconds(id-7600), start.AddSeconds(id-7599)), IncludeChangeGpoNames = snapshot, SecurityAccess = viewer };
            var result = await store.ReadAsync(request, false, ct);
            return Assert.Single(result["items"]!.AsArray())!["affected_account"]!.AsObject();
        }
        foreach (long id in new long[] { 7601, 7602, 7603 })
            Assert.Equal("sli-test-tpl", AdJson.Text(await TargetOf(id), "display_name"));
        var unknown = await TargetOf(7604);
        Assert.Null(unknown["display_name"]);
        Assert.Equal("{" + objectId + "}", AdJson.Text(unknown, "name"));
        await AdJson.ReadAsync(db, """
            insert into gpo_report_v2_source_snapshots
            select d,'completed','complete','sli.ad-gpo.snapshot/1.0',now()+n*interval '1 second',gen_random_uuid(),body::jsonb
            from (values (7,0,$1),(7,1,'{"gpos":[]}'),(8,2,$2)) v(d,n,body)
            """, ct, JsonSerializer.Serialize(new { gpos = new[] { new { guid = policy, display_name = "Snapshot GPO" } } }),
            JsonSerializer.Serialize(new { gpos = new[] { new { guid = policy, display_name = "Other domain" } } }));
        Assert.Equal("Snapshot GPO", AdJson.Text(await TargetOf(7606), "display_name"));
        Assert.Null((await TargetOf(7606, false))["display_name"]);
        await SeedCompact(db, [Change(7600, 5136, display: "Template display"), Change(7605, 5136, true, "sli-test-5141")], ct);
        await PostCollectionPostgres.Sql(db, "delete from event_hot where event_id between 7600 and 7606", ct);
        foreach (long id in new long[] { 7601, 7602, 7603 })
            Assert.Equal("Template display", AdJson.Text(await TargetOf(id), "display_name"));
        foreach (long id in new long[] { 7604, 7605, 7606 })
            Assert.Equal("sli-test-5141", AdJson.Text(await TargetOf(id), "display_name"));

        var facts = Reporting.EventsJournalSemanticsTests.Facts();
        var access = new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
        using var services = new ServiceCollection().AddSingleton<ISemanticDatabase>(new SemanticDatabase(connections)).BuildServiceProvider();
        JsonObject Card(ShortEventRow row) => EventDetailProjection.Normalize(EventReadService.ShortRow(AdJson.Obj(new
        {
            id = row.EventId, event_id = row.Kind, domain_id = 7, server_id = 1, channel = "Security",
            provider_name = AdReportStore.SecurityProvider, time_created_utc = AdJson.Iso(start), actor = "operator",
            target = row.Target, method = row.Method, fields = row.Fields
        })), []);
        var cards = new[] { Card(created), Card(deleted) };
        await EventReadEndpoints.AddDirectoryNamesAsync(services, access, cards, ct);
        Assert.Equal("Template display", AdJson.Text(cards[0]["card_facts"], "account"));
        Assert.Equal("sli-test-5141", AdJson.Text(cards[1]["card_facts"], "account"));
        Assert.Equal("operator", AdJson.Text(cards[1]["card_facts"], "initiator"));

        // A pre-upgrade policy fact retains displayName only in the compact fields.
        await PostCollectionPostgres.Sql(db, """
            update event_cold_facts set method=method #- '{$gpo,display_name}' where event_id=7605;
            """, ct);
        Assert.Equal("sli-test-5141", AdJson.Text(await TargetOf(7606), "display_name"));
        await PostCollectionPostgres.Sql(db, """
            update event_cold_facts set method=jsonb_set(method,'{$server_id}','5') where event_id in (7600,7605);
            """, ct);
        Assert.Equal("sli-test-tpl", AdJson.Text(await TargetOf(7603, false, restricted), "display_name"));
        Assert.Null((await TargetOf(7606, false, restricted))["display_name"]);
    }

    [Fact]
    public void Only_native_class_identifies_a_template_and_other_object_evidence_survives()
    {
        var template = DirectoryEvent();
        Assert.Equal("confirmed", JsonNode.Parse(template.Method)!["$certificate_template"]!.ToString());
        Assert.Null(template.Fields["AttributeValue"]);
        Assert.Equal(TemplateGuid, template.Target);
        Assert.DoesNotContain("private-", JsonSerializer.Serialize(template));
        Assert.Equal("fragment", JsonNode.Parse(DirectoryEvent(correlation: Guid.Empty.ToString()).Method)!["$certificate_template"]!.ToString());
        var unknown = DirectoryEvent(operation: "unsupported");
        Assert.Equal("fragment", JsonNode.Parse(unknown.Method)!["$certificate_template"]!.ToString());
        Assert.Null(unknown.Fields["OperationType"]);
        var other = DirectoryEvent("groupPolicyContainer");
        Assert.Null(JsonNode.Parse(other.Method)!["$certificate_template"]);
        Assert.Equal("private-attribute", other.Fields["AttributeValue"]);
    }

    [Theory]
    [InlineData("")]
    [InlineData("S-1-0-0")]
    [InlineData("S-1-5-4294967296")]
    [InlineData("S-1-5-not-a-number")]
    public void Template_requires_a_valid_actor_sid_to_confirm_a_pair(string sid)
    {
        var row = DirectoryEvent(sid: sid);
        Assert.Equal("fragment", JsonNode.Parse(row.Method)!["$certificate_template"]!.ToString());
        Assert.DoesNotContain("private-", JsonSerializer.Serialize(row));
    }

    [Fact]
    public void Mixed_case_keeps_the_attested_provider_and_conflicting_classes_never_retain_template_content()
    {
        const string provider = "microsoft-windows-security-auditing";
        var item = DirectoryEvent("PKICERTIFICATETEMPLATE", provider: provider);
        var method = JsonNode.Parse(item.Method)!;
        Assert.Equal("confirmed", method["$certificate_template"]!.ToString());
        Assert.Equal(provider, method["$provider"]!.ToString());
        Assert.DoesNotContain("private-", JsonSerializer.Serialize(item));

        XNamespace ns = EventXml.Namespace;
        var root = new XElement(ns + "Event", new XElement(ns + "EventData",
            new XElement(ns + "Data", new XAttribute("Name", "ObjectClass"), "pKICertificateTemplate"),
            new XElement(ns + "Data", new XAttribute("Name", "ObjectClass"), "groupPolicyContainer")));
        var data = new Dictionary<string, string>
        {
            ["ObjectDN"] = "private-dn", ["ObjectName"] = "private-name", ["AttributeValue"] = "private-value"
        };
        Assert.Null(CertificateTemplateIdentity.Project(root, 5136, "Security", provider, data, out var cn, out var display));
        Assert.Null(cn);
        Assert.Null(display);
        Assert.Empty(data);
    }

    // Reuse the isolated compact-store fixture. Simulate only the source
    // dimensions stamped by packet admission, without reading event bodies.
    private static async Task CheckTemplatesAsync(NpgsqlConnection db, AdReportStore store, Connections connections, CancellationToken ct)
    {
        var boundary = EventReadService.ShortBoundary(null);
        var window = new AdPeriod(boundary.AddSeconds(-1), boundary.AddSeconds(1));
        await CreateEventPartitionsAsync(db, DateOnly.FromDateTime(window.Start.UtcDateTime),
            DateOnly.FromDateTime(window.End.UtcDateTime), ct);
        var sample = DirectoryEvent();
        var method = JsonNode.Parse(sample.Method)!.AsObject();
        method["$origin"] = new JsonObject
        {
            ["plugin_id"] = "sli.windows.ad-dc", ["collection_scope_id"] = "", ["log_source_id"] = 1,
            ["source_instance_id"] = "source", ["source_generation"] = "generation",
            ["agent_id"] = "55555555-1111-4222-9000-555555555562",
            ["installation_id"] = "55555555-1111-4222-9000-555555555563"
        };
        await AdJson.ReadAsync(db, """
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,target,computer,method,outcome,fields,event_record_id)
            select 7500+n,$1::timestamptz+(n-1)*interval '1 second',5136,7,$2,$3,'dc01.example.test',
                $4::jsonb,'{}', $5::jsonb || jsonb_build_object('OperationType',case n when 0 then '%%14675' else '%%14674' end),
                17500+n from generate_series(0,1) n
            """, ct, boundary.UtcDateTime, Actor, TemplateGuid, method.ToJsonString(), JsonSerializer.Serialize(sample.Fields));
        await PostCollectionPostgres.Sql(db, "insert into event_hot select * from event_cold_facts where event_id=7501", ct);
        var request = Request(filters: new JsonObject { ["changes_view"] = "all", ["repeat_mode"] = "collapsed", ["event_id"] = 5136 })
            with { Period = window, IncludeChangeGpoNames = true };

        async Task<JsonArray> Items(AdReportRequest r)
        {
            var result = await store.ReadAsync(r, false, ct);
            Assert.DoesNotContain("private-", result.ToJsonString());
            Assert.DoesNotContain(TemplateOperation, result.ToJsonString());
            Assert.DoesNotContain("source_generation", result.ToJsonString());
            Assert.Equal((long)result["items"]!.AsArray().Count, AdJson.Int(result["change_counts"], "all"));
            return result["items"]!.AsArray();
        }
        async Task VerifyPair()
        {
            var row = Assert.Single(await Items(request))!.AsObject();
            Assert.Equal("certificate_template", AdJson.Text(row["change"], "kind"));
            Assert.Equal("usage", AdJson.Text(row["change"], "template_attribute"));
            Assert.Equal("pair", AdJson.Text(row["change"], "operation"));
            Assert.Equal(7500L, AdJson.Int(Assert.Single(row["side_events"]!.AsArray()), "event_db_id"));
            Assert.DoesNotContain("Password policy", row.ToJsonString());
            SecurityEventsReader.Derived(row);
            Assert.Contains("5136.certificate_template", row["presentation_messages"]!.ToJsonString());
        }
        await VerifyPair();
        var later = Assert.Single(await Items(request with { Period = new(boundary, window.End) }));
        Assert.Equal("added", AdJson.Text(later!["change"], "operation"));
        var earlier = Assert.Single(await Items(request with { Period = new(window.Start, boundary) }));
        Assert.Equal("removed", AdJson.Text(earlier!["change"], "operation"));
        var single = request.Filters.DeepClone().AsObject();
        single["event_db_id"] = 7501;
        Assert.Null(Assert.Single(await Items(request with { Filters = single }))!["side_events"]);
        var individual = request.Filters.DeepClone().AsObject();
        individual["repeat_mode"] = "individual";
        Assert.Equal(2, (await Items(request with { Filters = individual })).Count);
        Assert.Equal(2, (await Items(request with { Export = true })).Count);
        await PostCollectionPostgres.Sql(db, "delete from event_hot where event_id=7501", ct);
        await VerifyPair();

        // Index 550 requires the canonical spelling. Do not manufacture it:
        // migration 570 binds the exact provider name in the signed projection.
        await using (var tx = await db.BeginTransactionAsync(ct))
        {
            await PostCollectionPostgres.Sql(db, """
                update event_cold_facts set method=jsonb_set(method,'{$provider}','"microsoft-windows-security-auditing"')
                where event_id=7501
                """, ct);
            var result = await AdSecurity.ReadAsync(db, request, ct, new Details([]));
            Assert.Equal("removed", AdJson.Text(Assert.Single(result["items"]!.AsArray())!["change"], "operation"));
            await tx.RollbackAsync(ct);
        }

        // No plausible substitute for a missing, conflicting or ambiguous component.
        foreach (string edit in new[]
        {
            "event_record_id=17000",
            "target='55555555-1111-4222-9000-555555555561'",
            "method=jsonb_set(method,'{$machine_name}','\"other.example.test\"')",
            "method=jsonb_set(method,'{$origin,agent_id}','\"00000000-0000-0000-0000-000000000000\"')",
            "method=method-'$origin'",
            "method=jsonb_set(method,'{$origin,source_generation}','\"changed\"')",
            "method=jsonb_set(method,'{$certificate_template}','\"fragment\"')",
            "method=jsonb_set(method,'{$principals,SubjectUserSid}','\"S-1-5-18\"')",
            "fields=fields-'OpCorrelationID'",
            "fields=jsonb_set(fields,'{OpCorrelationID}','\"55555555-1111-4222-9000-555555555561\"')",
            "fields=jsonb_set(fields,'{AttributeLDAPDisplayName}','\"displayName\"')",
            "fields=jsonb_set(fields,'{OperationType}','\"%%14675\"')"
        })
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            await PostCollectionPostgres.Sql(db, $"update event_cold_facts set {edit} where event_id=7501", ct);
            var result = await AdSecurity.ReadAsync(db, request, ct, new Details([]));
            Assert.Equal(2, result["items"]!.AsArray().Count);
            Assert.All(result["items"]!.AsArray(), row => Assert.Null(row!["side_events"]));
            await tx.RollbackAsync(ct);
        }
        await PostCollectionPostgres.Sql(db, """
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,target,computer,method,outcome,fields,event_record_id)
            select 7502,time_created_utc,event_kind,domain_id,actor,target,computer,method,outcome,fields,event_record_id+1
            from event_cold_facts where event_id=7501
            """, ct);
        Assert.Equal(3, (await Items(request)).Count);
        await PostCollectionPostgres.Sql(db, """
            insert into servers(id,domain_id,hostname,role) values (5,7,'hidden.example.test','domain_controller');
            update event_cold_facts set method=jsonb_set(method,'{$server_id}','5') where event_id in (7501,7502)
            """, ct);
        var access = new AccessDecision("viewer", new(false, new HashSet<string> {
            "events.view", "field.security", "field.technical", "field.raw_evidence", "evidence.exact"
        }, new HashSet<string>(), [new("field.technical","deny",true,false,
            JsonSerializer.SerializeToElement(new { kind = "server", ids = new[] { 5 } }))], new Dictionary<string,JsonElement>()),
            [new("security.events.chains",true,[new(JsonSerializer.SerializeToElement(new { kind = "domain", ids = new[] { 7 } }),
                new HashSet<string>(["security","technical","raw_evidence"]), new HashSet<string>(["view"]),1,1)])]);
        var restricted = Assert.Single(await Items(request with { SecurityAccess = access }));
        Assert.Equal("removed", AdJson.Text(restricted!["change"], "operation"));
        Assert.Null(restricted["side_events"]);
        await CheckDirectoryNamesAsync(db, store, connections, access, ct);
    }
}
