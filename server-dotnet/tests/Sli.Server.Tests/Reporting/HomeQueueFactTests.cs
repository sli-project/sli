using System.Text.Json.Nodes;
using Sli.Server.Problems;
using Sli.Server.Tests.Problems;
using Xunit;

namespace Sli.Server.Tests.Reporting;

public sealed class HomeQueueFactTests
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
    [InlineData("qw.password-brute-force", "Учётная запись: alice", "Account: alice")]
    [InlineData("qw.password-spray", "Попыток: 42", "Attempts: 42")]
    [InlineData("qw.password-success", "Источник: 192.0.2.8", "Source: 192.0.2.8")]
    [InlineData("qw.disabled-account-logon", "Учётная запись: alice", "Account: alice")]
    [InlineData("qw.agent-tamper", "Компьютер: dc01", "Computer: dc01")]
    [InlineData("qw.agent-silenced", "Компьютер: dc01", "Computer: dc01")]
    [InlineData("qw.security-log-cleared", "Инициатор: operator", "Initiator: operator")]
    [InlineData("qw.audit-disabled", "Аудит: Вход", "Audit: Logon")]
    [InlineData("security.audit_controls_changed", "Аудит: Вход", "Audit: Logon")]
    [InlineData("security.dc_scheduled_task_created", @"Задача: \Updater", @"Task: \Updater")]
    [InlineData("qw.kerberoasting", "Служб: 27 · Минут: 4 · Шифрование: RC4", "Services: 27 · Minutes: 4 · Encryption: RC4")]
    [InlineData("qw.asrep-roasting", "Учётная запись: alice", "Account: alice")]
    [InlineData("qw.privileged-group-addition", "Участник: alice · Группа: admins", "Member: alice · Group: admins")]
    public void PublishedQueueRowsUseLocalizedObservations(string rule, string russian, string english)
    {
        var finding = Published(rule);
        if (rule == "security.dc_scheduled_task_created") finding["target"] = @"\Updater";
        finding["presentation_facts"] = new JsonObject {
            ["version"] = 1, ["attempts"] = 42, ["computer"] = "dc01", ["category_id"] = "logon",
            ["member"] = "alice", ["group"] = "admins", ["count"] = 27, ["minutes"] = 4, ["encryption"] = "RC4"
        };
        foreach (var (locale, expected) in new[] { ("ru", russian), ("en", english) }) {
            string fact = Queue(finding, locale)["queue_fact"]!.ToString();
            Assert.Contains(expected, fact);
            Assert.DoesNotContain("{", fact);
            Assert.DoesNotContain("Early attack warning", fact);
        }
    }

    [Fact]
    public async Task TaskUsesOnlyTheExecutableAndTheScopedSnapshotName()
    {
        const string sid = "S-1-5-21-100000001-200000002-300000003-101";
        var finding = Published("security.dc_scheduled_task_created");
        finding["actor"] = sid;
        finding["target"] = @"\Updater";
        finding["evidence"] = new JsonArray(new JsonObject { ["identity_domain_min"] = 1, ["identity_domain_max"] = 1 });
        ProblemRepository.AttachDetectionPresentation([finding], [new JsonObject {
            ["finding_id"] = 7, ["event_id"] = 4698,
            ["task_command"] = @"C:\update.exe", ["task_arguments"] = "private"
        }]);
        string fact = Queue(finding)["queue_fact"]!.ToString();
        Assert.Contains(@"Запуск: C:\update.exe", fact);
        Assert.Contains("Инициатор: —", fact);
        Assert.DoesNotContain("private", fact);
        Assert.DoesNotContain(sid, fact);
        await ProblemRepository.AttachQueueNames(new JsonArray(finding), (family, _, _) =>
            Task.FromResult<List<JsonObject>>(family == "users_v2" ? [new JsonObject {
                ["domain_id"] = 1, ["snapshot"] = new JsonObject {
                    ["users"] = new JsonArray(new JsonObject { ["sid"] = sid, ["samAccountName"] = "alice" })
                }
            }] : []), TestContext.Current.CancellationToken);
        Assert.Contains("Инициатор: alice", Queue(finding)["queue_fact"]!.ToString());
        var limited = ProblemPresentation.Finding(finding,
            ProblemLifecycleTests.Access("security.queue", fields: ["security"]), "ru", queue: true);
        Assert.Null(limited["queue_source"]);
        Assert.DoesNotContain("alice", limited["queue_fact"]!.ToString());
        Assert.DoesNotContain("update.exe", limited["queue_fact"]!.ToString());
    }
}
