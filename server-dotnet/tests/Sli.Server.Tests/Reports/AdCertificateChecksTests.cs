using System.Text.Json.Nodes;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Control;
using Sli.Server.Reports;
using Xunit;

namespace Sli.Server.Tests.Reports;

public sealed class AdCertificateChecksTests
{
    [Theory]
    [InlineData("esc5", "pki_broad_writes", "PKI", "изменение")]
    [InlineData("esc6", "applicant_san", "alternative", "альтернативные")]
    [InlineData("esc7", "broad_management", "management", "управления")]
    [InlineData("esc8", "unsafe_web", "Web enrollment", "Веб-служба")]
    public void Only_observed_exposures_are_reported_in_both_languages(string check, string field, string en, string ru)
    {
        var now = DateTimeOffset.UtcNow;
        var settings = new JsonObject();
        var attrs = new JsonObject();
        var domain = new JsonObject
        {
            ["record_key"] = "domain", ["identity"] = new JsonObject { ["kind"] = "domain" }, ["attributes"] = attrs
        };
        var data = new AdHardeningSnapshots([new JsonObject
        {
            ["domain_id"] = 1L, ["available"] = true, ["complete"] = true, ["observed_at_utc"] = now.ToString("O"),
            ["posture_run"] = "posture", ["objects"] = new JsonArray(domain), ["edges"] = new JsonArray()
        }], false);
        JsonArray Report(bool english) => AdHardeningReport.Render(data, now, english,
            authorities: AdHardening.AuthorityChecks(settings, "dc.example.test", JsonValue.Create(now.ToString("O"))!))
            ["collections"]!["ad_hardening"]!.AsArray();
        Assert.Empty(Report(true));
        if (check == "esc5") attrs[field] = new JsonArray();
        else settings[field] = false;
        Assert.Empty(Report(true));
        if (check == "esc5") attrs[field] = new JsonArray("NTAuthCertificates");
        else settings[field] = true;
        foreach (bool english in new[] { true, false })
        {
            var row = Assert.Single(Report(english))!;
            Assert.Equal(check, row["check"]!.ToString());
            Assert.Equal("high", row["severity"]!.ToString());
            Assert.Contains(english ? en : ru, row["title"]!.ToString());
            Assert.Equal(check == "esc5" ? "NTAuthCertificates" : "dc.example.test", row["objects"]![0]!.ToString());
            if (check == "esc5") Assert.Equal("posture", row["source_run_id"]!.ToString());
        }
    }

    [Fact]
    public void Configuration_requires_a_successful_probe_and_only_nullable_flags()
    {
        var sent = Iso8601.Truncate(DateTimeOffset.UtcNow);
        var request = new JsonObject { ["command"] = "probe" };
        var config = new JsonObject { ["applicant_san"] = true, ["broad_management"] = false, ["unsafe_web"] = null };
        var observation = new JsonObject
        {
            ["observed_at"] = Iso8601.Format(sent), ["from_utc"] = Iso8601.Format(sent.AddDays(-1)),
            ["channel"] = "Security", ["provider"] = "Microsoft-Windows-Security-Auditing",
            ["authority"] = new string('a', 64), ["events"] = new JsonArray(), ["status"] = "available",
        };
        void Validate() => CertificateAuthorityControl.ValidateObservation(observation, request, sent);
        Validate();
        observation["configuration"] = config;
        Validate();
        config["acl"] = "untrusted";
        Assert.Throws<AgentControlException>(Validate);
        config.Remove("acl");
        config["unsafe_web"] = "true";
        Assert.Throws<AgentControlException>(Validate);
        config["unsafe_web"] = null;
        observation["status"] = "denied";
        observation["authority"] = null;
        Assert.Throws<AgentControlException>(Validate);
    }
}
