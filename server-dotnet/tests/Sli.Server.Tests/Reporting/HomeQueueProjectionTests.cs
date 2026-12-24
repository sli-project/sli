using System.Text.Json.Nodes;
using Sli.Server.Problems;
using Sli.Server.Tests.Problems;
using Xunit;

namespace Sli.Server.Tests.Reporting;

public sealed class HomeQueueProjectionTests
{
    private static JsonObject Published(string rule) => new() {
        ["id"] = 7, ["rule_code"] = "semantic." + rule, ["status"] = "new", ["deferred_until"] = null,
        ["summary"] = "Early attack warning; review native evidence. {actor} {account}",
        ["actor"] = "operator", ["target"] = "alice", ["source"] = "192.0.2.8",
        ["evidence_count"] = 4, ["last_seen_utc"] = "2026-12-13T10:00:00Z"
    };

    private static JsonObject Queue(JsonObject finding, string locale = "ru") =>
        ProblemPresentation.Finding(finding, ProblemLifecycleTests.Access("security.queue"), locale, queue: true);

    [Theory]
    [InlineData("qw.password-brute-force")]
    [InlineData("qw.password-spray")]
    [InlineData("qw.password-success")]
    [InlineData("qw.disabled-account-logon")]
    [InlineData("qw.agent-tamper")]
    [InlineData("qw.agent-silenced")]
    [InlineData("qw.security-log-cleared")]
    [InlineData("qw.audit-disabled")]
    [InlineData("security.audit_controls_changed")]
    [InlineData("security.dc_scheduled_task_created")]
    [InlineData("qw.kerberoasting")]
    [InlineData("qw.asrep-roasting")]
    [InlineData("qw.privileged-group-addition")]
    public void HomeCardNamesTheRuleIndependentlyOfTheFinding(string code)
    {
        foreach (var locale in new[] { "en", "ru" }) {
            var finding = Published(code);
            if (code == "qw.audit-disabled")
                finding["presentation_facts"] = new JsonObject {
                    ["audit_settings"] = new JsonArray(new JsonObject { ["guid"] = "0cce9215-69ae-11d9-bed3-505054503030" })
                };
            var card = ProblemPresentation.Finding(finding, ProblemLifecycleTests.Access("security.queue"), locale,
                queue: true, includeDescription: true);
            string name = card["rule_name"]!.GetValue<string>();
            Assert.NotEmpty(name);
            Assert.DoesNotContain("semantic.", name);
            Assert.DoesNotContain("{", name);
            Assert.NotEqual(card["title_text"]?.GetValue<string>(), name);
            if (code == "qw.audit-disabled") {
                Assert.Equal(locale == "ru" ? "Отключение аудита" : "Audit deactivation", name);
                Assert.Contains(locale == "ru" ? "Вход" : "Logon", card["title_text"]!.GetValue<string>());
            }
            if (code == "qw.privileged-group-addition")
                Assert.Equal(locale == "ru" ? "Изменение состава привилегированной группы" : "Privileged group membership change", name);
        }
    }

    [Fact]
    public void GroupMemberCanBeNamedFromTheEventWhenItsSidIsMissingFromTheDirectory()
    {
        const string sid = "S-1-5-21-100000001-200000002-300000003-101";
        var finding = Published("qw.privileged-group-addition");
        ProblemRepository.AttachDetectionPresentation([finding], [new JsonObject {
            ["finding_id"] = 7, ["event_id"] = 4728,
            ["target_user_name"] = "Domain Admins", ["membership_member_sid"] = sid,
            ["membership_member_name"] = @"CN=Petrova\, Irina,OU=IT,DC=example,DC=test",
            ["subject_user_name"] = "operator"
        }]);
        var queue = Queue(finding);
        Assert.Equal("Petrova, Irina", queue["queue_participant"]!.ToString());
        Assert.Equal("Domain Admins", queue["queue_group"]!.ToString());
        Assert.Contains("Участник: Petrova, Irina", queue["queue_fact"]!.ToString());
        Assert.DoesNotContain(sid, queue.ToJsonString());
        Assert.DoesNotContain("OU=IT", queue.ToJsonString());
        var limited = ProblemPresentation.Finding(finding,
            ProblemLifecycleTests.Access("security.queue", fields: ["security"]), "ru", queue: true);
        Assert.Null(limited["queue_participant"]);
        Assert.DoesNotContain("Petrova", limited.ToJsonString());
    }

    [Fact]
    public void AgentFactProvidesTheTimestampForLocalFormatting()
    {
        var finding = Published("qw.agent-tamper");
        finding["target"] = "LAB-DC01";
        finding["actor"] = null;
        var queue = Queue(finding);
        Assert.Contains("LAB-DC01", queue["queue_fact"]!.ToString());
        Assert.DoesNotContain("UTC", queue["queue_fact"]!.ToString());
        Assert.Equal(DateTimeOffset.Parse("2026-12-13T10:00:00Z"), DateTimeOffset.Parse(queue["queue_fact_at_utc"]!.ToString()));
    }

    [Theory]
    [InlineData(@"CN=Petrova\, Irina,OU=")]
    [InlineData(@"CN=Petrova\")]
    public void UnparseableMemberDnIsNotUsedAsAName(string dn)
    {
        var finding = Published("qw.privileged-group-addition");
        ProblemRepository.AttachDetectionPresentation([finding], [new JsonObject {
            ["finding_id"] = 7, ["event_id"] = 4728, ["target_user_name"] = "Domain Admins", ["membership_member_name"] = dn
        }]);
        var queue = ProblemPresentation.Finding(finding, ProblemLifecycleTests.Access("security.queue"), "ru",
            queue: true, includeDescription: true);
        Assert.Null(queue["queue_participant"]);
        Assert.DoesNotContain("Petrova", queue.ToJsonString());
    }

    [Theory]
    [InlineData("192.0.2.8", 1)]
    [InlineData("DC01", null)]
    public void AttackAddressCountUsesKnownAddressesAndLeavesUnknownCountsEmpty(string source, int? expectedCount)
    {
        var finding = Published("qw.password-brute-force");
        finding["source"] = source;
        finding["presentation_facts"] = new JsonObject { ["version"] = 1, ["address_count"] = 0 };
        var attack = Queue(finding)["queue_attack"]!;
        Assert.Equal(expectedCount, attack["address_count"]?.GetValue<int>());
        Assert.Equal(expectedCount ?? 0, attack["addresses"]!.AsArray().Count);
        var limited = ProblemPresentation.Finding(finding,
            ProblemLifecycleTests.Access("security.queue", fields: ["security", "identity_basic"]), "ru", queue: true);
        Assert.Null(limited["queue_attack"]!["address_count"]);
    }
}
