using System.Text.Json.Nodes;
using Sli.Agent.Protocol;
using Sli.Server.Ad;
using Sli.Server.Reporting.V2;
using Xunit;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Tests.Ad;

public sealed class AdCertificateTemplateTests
{
    const string Domain = "S-1-5-21-100000001-200000002-300000003";
    const string Observed = "2026-12-19T01:00:00Z";
    const string Client = "1.3.6.1.5.5.7.3.2";
    const string Server = "1.3.6.1.5.5.7.3.1";
    const string Any = "2.5.29.37.0";
    const string Agent = "1.3.6.1.4.1.311.20.2.1";

    static JsonObject Template(string name, string[] usages, string? enroll = null, string? write = null,
        int subject = 0, int? flags = 0, int? signatures = 0, bool published = true)
    {
        var guid = Guid.NewGuid();
        return Obj(new
        {
            record_type = "entity", record_key = $"ad:{Domain.ToLowerInvariant()}:{guid}", section = "domain_posture",
            observed_at_utc = Observed, identity = new { kind = "certificate_template", domain_sid = Domain, object_guid = guid },
            attributes = new
            {
                display_name = name, publishing_cas = published ? new[] { "CA1", "CA2" } : [],
                certificate_name_flags = subject, enrollment_flags = flags, ra_signatures = signatures,
                extended_key_usage = usages, enroll_trustees = enroll is null ? [] : new[] { enroll },
                write_trustees = write is null ? [] : new[] { write }
            }
        });
    }

    static List<JsonObject> Checks(params JsonObject[] records)
    {
        var snapshot = Obj(new
        {
            schema_version = "ad-context-bundle/v1", source_pack_id = "sli.windows.ad-context", source_pack_version = "0.9.0",
            run_id = Guid.NewGuid(), mode = "full", observed_at_utc = Observed,
            domain = new { sid = Domain, dns_name = "example.test" },
            scope = new { search_base = "DC=example,DC=test", collection_profile = "domain_posture_v1",
                privileged_group_sids = System.Array.Empty<string>(), vpn_group_sids = System.Array.Empty<string>() },
            sections = new[] { new { name = "domain_posture", status = "complete", record_count = records.Length, duration_ms = 0 } },
            records
        });
        var bundle = Sli.Server.Agents.SnapshotPublication.AdContextBundle.Normalize(snapshot);
        var validated = AdContextBundle.Normalize(bundle);
        var observations = validated["records"]!.AsArray().Select((r, index) => Obj(new
        {
            entity_id = index + 1, domain_id = 1, domain_name = "example.test", entity_type = r!["identity"].Text("kind"),
            display_name = r["attributes"].Text("display_name"), source_section = r.Text("section"),
            observed_at_utc = Observed, record = r.ToJsonString()
        })).ToArray();
        return AdInfrastructure.Compose(observations, new());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Only_published_exposures_name_the_template_and_trustee_in_ad_state(bool english)
    {
        var checks = Checks(
            Template("Login", [Client], "Domain Users", subject: 1),
            Template("ApprovedLogin", [Client], "Domain Users", subject: 1, flags: 2),
            Template("Universal", [Any], "Authenticated Users"),
            Template("Restricted", [Server], "Authenticated Users"),
            Template("RequestAgent", [Agent], "Everyone"),
            Template("PrivateAgent", [Agent]),
            Template("Editable", [Server], write: "Domain Users"),
            Template("ReadOnly", [Server]),
            Template("Draft", [Agent, Any], "Everyone", "Everyone", subject: 1, published: false));
        var report = Obj(new { report_key = "ad.infrastructure", items = checks });
        var rows = ReportPresentation.Apply(report, english)["items"]!.AsArray().OfType<JsonObject>().ToList();
        void Check(string id, string name, string trustee, string severity, string fact, string requirement)
        {
            var row = Assert.Single(rows, r => r.Text("control_id") == "adcs." + id);
            Assert.Equal("failed", row.Text("qualification"));
            Assert.Equal(severity, row.Text("severity"));
            Assert.Equal(name, row.Text("entity_name"));
            Assert.StartsWith(id.ToUpperInvariant(), row.Text("label"));
            Assert.Contains(trustee, row.Text("actual_text"));
            Assert.Contains(fact, row.Text("actual_text"));
            Assert.Equal(row.Text("actual_text"), row.Text("actual_value"));
            Assert.Equal(row.Text("actual_text"), row.Text("finding"));
            Assert.Contains(requirement, row.Text("expected_condition"));
        }
        Check("esc1", "Login", "Domain Users", "high", english ? "without manager approval" : "без одобрения", english ? "subject" : "имя");
        Check("esc2", "Universal", "Authenticated Users", "medium", english ? "any purpose" : "любых целей", english ? "purposes" : "назначение");
        Check("esc3", "RequestAgent", "Everyone", "high", english ? "enrollment agent" : "агента регистрации", english ? "designated" : "назначенным");
        Check("esc4", "Editable", "Domain Users", "medium", english ? "write access" : "менять шаблон", english ? "ownership" : "владение");
    }

    [Fact]
    public void Unrestricted_usage_can_overlap_and_missing_approval_data_is_not_zero()
    {
        var rows = Checks(
            Template("NoEKU", [], "Everyone", subject: 1),
            Template("Signature", [Client], "Everyone", subject: 1, signatures: 1),
            Template("UnknownSignature", [Client], "Everyone", subject: 1, signatures: null),
            Template("UnknownApproval", [Client], "Everyone", subject: 1, flags: null),
            Template("ServerOnly", [Server], "Everyone", subject: 1),
            Template("FromAD", [Client], "Everyone"),
            Template("Private", [Client], subject: 1));
        Assert.All(rows, row => Assert.Equal("NoEKU", row.Text("entity_name")));
        Assert.Contains(rows, row => row.Text("control_id") == "adcs.esc1");
        Assert.Contains(rows, row => row.Text("control_id") == "adcs.esc2");
    }

    [Fact]
    public void Smart_card_and_pkinit_usages_allow_client_authentication()
    {
        var rows = Checks(
            Template("SmartCard", ["1.3.6.1.4.1.311.20.2.2"], "Everyone", subject: 1),
            Template("PKINIT", ["1.3.6.1.5.2.3.4"], "Domain Users", subject: 1));
        Assert.Contains(rows, row => row.Text("entity_name") == "SmartCard" && row.Text("control_id") == "adcs.esc1");
        Assert.Contains(rows, row => row.Text("entity_name") == "PKINIT" && row.Text("control_id") == "adcs.esc1");
    }

    [Fact]
    public void Snapshot_rejects_unrecognized_trustees_and_raw_descriptors()
    {
        Assert.Throws<ProtocolException>(() => Checks(Template("Other", [Client], "Other")));
        var template = Template("Raw", [Client]);
        template["attributes"]!["nTSecurityDescriptor"] = "fixture";
        Assert.Throws<ProtocolException>(() => Checks(template));
    }
}
