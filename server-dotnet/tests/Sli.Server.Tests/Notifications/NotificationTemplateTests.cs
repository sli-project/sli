using System.Text;
using System.Text.Json.Nodes;
using Sli.Server.Notifications;
using Sli.Server.Tests.Problems;
using Xunit;

namespace Sli.Server.Tests.Notifications;

public sealed class NotificationTemplateTests
{
    private static readonly NotificationJob Job = new(Guid.Empty, Guid.Empty, 1, "semantic_finding",
        Guid.Empty, 1, 1, Guid.Empty, DateTime.UnixEpoch, "high", "live", 0);

    [Theory]
    [InlineData("en")]
    [InlineData("ru")]
    public void Offline_time_uses_server_zone(string language)
    {
        var details = new JsonObject { ["name"] = "dc.example.test", ["last_seen"] = "2026-12-23T23:03:00Z" };
        var data = new JsonObject { ["title"] = "agent_offline", ["subject"] = details.ToJsonString(), ["transition"] = "failed" };
        string result = NotificationMessage.Format(Job with { Kind = "system_status" }, "https://example.test", data,
            null, language, TimeZoneInfo.FindSystemTimeZoneById("Asia/Krasnoyarsk"));
        Assert.Contains("24.12 06:03", result);
        Assert.DoesNotContain("UTC", result);
    }

    [Theory]
    [InlineData("agent_offline", "Agent offline")]
    [InlineData("collection_failed", "Agent collection failed")]
    [InlineData("disk_full", "Server disk is low on space")]
    public void Built_in_preserves_original_messages(string kind, string headline)
    {
        var data = new JsonObject { ["title"] = kind, ["subject"] = "dc.example.test", ["transition"] = "failed" };
        string result = NotificationMessage.Format(Job with { Kind = "system_status" }, "https://example.test", data,
            null, template: NotificationTemplate.BuiltIn("en"));
        Assert.Equal(headline + " · dc.example.test\nhttps://example.test/app/admin/status", result);
    }

    [Fact]
    public void Aliases_render_once_and_obey_field_grants()
    {
        var finding = JsonNode.Parse("""
            {"id":42,"rule_code":"semantic.qw.password-brute-force","severity":"high",
             "first_seen_utc":"2026-12-19T00:00:00Z","last_seen_utc":"2026-12-19T00:12:00Z",
             "actor":"operator","controller":"dc.example.test","occurrence_count":12,
             "presentation_facts":{"account":"Administrator","source":"192.0.2.10","count":12}}
            """)!.AsObject();
        const string en = "{severity}|{problem}|{object}|{initiator}|{source_ip}|{dc}|{time}|{count}|{duration}|{fix}|{link}";
        const string ru = "{важность}|{проблема}|{объект}|{инициатор}|{источник_ip}|{контроллер}|{время}|{повторов}|{длительность}|{что_сделать}|{ссылка}";
        string Render(string template, params string[] fields) => NotificationMessage.Format(Job, "https://example.test", finding,
            ProblemLifecycleTests.Access("security.queue", fields: fields), "en", TimeZoneInfo.Utc, template);
        string message = Render(en, "security", "identity_basic", "technical");
        Assert.Equal(message, Render(ru, "security", "identity_basic", "technical"));
        Assert.StartsWith("High|", message);
        Assert.Contains("Administrator|operator|192.0.2.10|dc.example.test|19.12 00:12|12|12 min", message);
        Assert.All(message.Split('|'), value => Assert.NotEmpty(value));
        Assert.EndsWith("|https://example.test/app/report/security.problems?id=42", message);
        string redacted = Render(en, "security");
        foreach (string value in new[] { "Administrator", "operator", "192.0.2.10", "dc.example.test" })
            Assert.DoesNotContain(value, redacted);
        finding["controller"] = "<b>{link}</b>\r\nnew";
        Assert.Equal("<b>{link}</b>  new", Render("{dc}", "security", "technical"));
    }

    [Fact]
    public void Bound_both_input_and_expansion_without_splitting_emoji()
    {
        Assert.Throws<NotificationException>(() => NotificationTemplate.Render(new string('x', 4097)));
        Assert.Equal("{typo}", Assert.Throws<NotificationException>(() => NotificationTemplate.Render("{typo}")).Macro);
        Assert.Equal(new string('x', 4095), NotificationTemplate.Render("{object}{link}",
            new() { ["object"] = new string('x', 4095), ["link"] = "🔶" }));
        Assert.Equal(4096, NotificationTemplate.Render(new string('x', 4096)).Length);
    }

    [Fact]
    public void Webhook_preserves_json_fields_and_syslog_cannot_inject_a_second_record()
    {
        const string text = "A \"quote\" <b>\\\nsecond";
        var outbound = new OutboundProblem("42", "test", "Title", "high", "dc", DateTimeOffset.UnixEpoch,
            DateTimeOffset.UnixEpoch, "https://example.test") { Message = text };
        Assert.Equal(text, JsonNode.Parse(outbound.Json())!["message"]!.ToString());
        Assert.EndsWith(text.Replace('\n', ' '), Encoding.UTF8.GetString(outbound.Syslog()));
    }
}
