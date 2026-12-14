using System.Text.Json;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Access;
using Sli.Server.Ad;
using Sli.Server.Reporting.V2;
using Sli.Server.Storage.Direct;
using Sli.Server.Storage.EventReports;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Ad;

public sealed partial class DomainChangesColdFactsTests
{
    private const string TemplateGuid = "55555555-1111-4222-9000-555555555559";
    private const string TemplateOperation = "55555555-1111-4222-9000-555555555560";

    private static ShortEventRow TemplateEvent(string objectClass = "pKICertificateTemplate",
        string correlation = TemplateOperation, string operation = "%%14675", string sid = Actor,
        string provider = "Microsoft-Windows-Security-Auditing")
    {
        XNamespace ns = EventXml.Namespace;
        var data = new Dictionary<string, string>
        {
            ["SubjectUserSid"] = sid, ["ObjectGUID"] = "{" + TemplateGuid + "}",
            ["ObjectDN"] = "CN=private-template,CN=Configuration,DC=example,DC=test", ["ObjectClass"] = objectClass,
            ["AttributeLDAPDisplayName"] = "pKIExtendedKeyUsage", ["AttributeValue"] = "private-attribute",
            ["OpCorrelationID"] = correlation, ["OperationType"] = operation,
        };
        var xml = new XElement(ns + "Event", new XElement(ns + "System",
            new XElement(ns + "Provider", new XAttribute("Name", provider)),
            new XElement(ns + "EventID", 5136), new XElement(ns + "EventRecordID", 1),
            new XElement(ns + "TimeCreated", new XAttribute("SystemTime", AdJson.Iso(Period.Start))),
            new XElement(ns + "Channel", "Security"), new XElement(ns + "Computer", "dc01.example.test")),
            new XElement(ns + "EventData", data.Select(p => new XElement(ns + "Data", new XAttribute("Name", p.Key), p.Value))));
        var native = EventXml.Parse(xml.ToString(), "dc01.example.test", "dc01.example.test", "Security");
        return ShortEventRow.Create(7500, 7, native, Direct4624Projection.Create(native), 1)!;
    }

    [Fact]
    public void Only_native_class_identifies_a_template_and_other_object_evidence_survives()
    {
        var template = TemplateEvent();
        Assert.Equal("confirmed", JsonNode.Parse(template.Method)!["$certificate_template"]!.ToString());
        Assert.Null(template.Fields["AttributeValue"]);
        Assert.Equal(TemplateGuid, template.Target);
        Assert.DoesNotContain("private-", JsonSerializer.Serialize(template));
        Assert.Equal("fragment", JsonNode.Parse(TemplateEvent(correlation: Guid.Empty.ToString()).Method)!["$certificate_template"]!.ToString());
        var unknown = TemplateEvent(operation: "unsupported");
        Assert.Equal("fragment", JsonNode.Parse(unknown.Method)!["$certificate_template"]!.ToString());
        Assert.Null(unknown.Fields["OperationType"]);
        var other = TemplateEvent("groupPolicyContainer");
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
        var row = TemplateEvent(sid: sid);
        Assert.Equal("fragment", JsonNode.Parse(row.Method)!["$certificate_template"]!.ToString());
        Assert.DoesNotContain("private-", JsonSerializer.Serialize(row));
    }

    [Fact]
    public void Mixed_case_keeps_the_attested_provider_and_conflicting_classes_never_retain_template_content()
    {
        const string provider = "microsoft-windows-security-auditing";
        var item = TemplateEvent("PKICERTIFICATETEMPLATE", provider: provider);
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
        Assert.Null(CertificateTemplateIdentity.Project(root, "Security", provider, data));
        Assert.Empty(data);
    }

    // Reuse the isolated compact-store fixture. Simulate only the source
    // dimensions stamped by packet admission, without reading event bodies.
    private static async Task CheckTemplatesAsync(NpgsqlConnection db, AdReportStore store, CancellationToken ct)
    {
        var boundary = EventReadService.ShortBoundary(null);
        var window = new AdPeriod(boundary.AddSeconds(-1), boundary.AddSeconds(1));
        await CreateEventPartitionsAsync(db, DateOnly.FromDateTime(window.Start.UtcDateTime),
            DateOnly.FromDateTime(window.End.UtcDateTime), ct);
        var sample = TemplateEvent();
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
    }
}
