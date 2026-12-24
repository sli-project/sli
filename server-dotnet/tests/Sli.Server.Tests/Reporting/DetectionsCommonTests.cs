using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Sli.Server.Domains;
using Sli.Server.Problems;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Problems;
using Xunit;

namespace Sli.Server.Tests.Reporting;

public sealed class DetectionsCommonTests(ITestOutputHelper output)
{
    [Theory]
    [InlineData("en", "New local administrator")]
    [InlineData("ru", "Новый локальный администратор")]
    public void Local_admin_details_obey_identity_and_source_permissions(string language, string title)
    {
        var finding = new JsonObject { ["rule_code"] = WorkstationLocalAdmin.Finding, ["target"] = "member.one",
            ["source"] = "ws.example.test", ["last_seen_utc"] = "2026-12-23T12:00:00Z" };
        var full = ProblemLifecycleTests.Access("security.queue", fields: ["security", "identity_basic", "technical"]);
        var visible = ProblemPresentation.Finding(finding, full, language);
        Assert.Equal(title, visible["title_text"]!.ToString());
        Assert.Contains("member.one", visible["what_happened"]!.ToString());
        Assert.DoesNotContain("{actor}", visible["what_happened"]!.ToString());
        finding["actor"] = "operator.one";
        var restricted = ProblemPresentation.Finding(finding, ProblemLifecycleTests.Access("security.queue", fields: ["security"]), language);
        Assert.DoesNotContain("operator.one", restricted.ToJsonString());
        Assert.DoesNotContain("ws.example.test", restricted.ToJsonString());
        Assert.DoesNotContain("member.one", restricted.ToJsonString());
    }

    [Fact]
    public void Local_admin_queue_names_the_station_once()
    {
        var finding = new JsonObject { ["rule_code"] = WorkstationLocalAdmin.Finding, ["target"] = "member.one",
            ["actor"] = "operator.one", ["source"] = "WS-A", ["deferred_until"] = null };
        foreach (var (language, computer) in new[] { ("en", "Computer"), ("ru", "Компьютер") })
        {
            var limited = ProblemLifecycleTests.Access("security.queue", fields: ["security", "identity_basic"]);
            var full = ProblemLifecycleTests.Access("security.queue", fields: ["security", "identity_basic", "technical"]);
            Assert.DoesNotContain("WS-A", ProblemPresentation.Finding(finding, limited, language, queue: true).ToJsonString());
            var row = ProblemPresentation.Finding(finding, full, language, queue: true);
            Assert.Equal("WS-A", row["queue_source"]!.ToString());
            var fact = row["queue_fact"]!.ToString();
            Assert.Contains(computer + ": WS-A", fact);
            Assert.Single(Regex.Matches(fact, "WS-A"));
        }
    }

    [Theory]
    [InlineData("en", "Initiator")]
    [InlineData("ru", "Инициатор")]
    public void Local_admin_unknown_actor_requires_technical_access(string language, string label)
    {
        const string subjectUserSid = "S-1-5-21-100000001-200000002-300000003-1003";
        var finding = new JsonObject { ["rule_code"] = WorkstationLocalAdmin.Finding, ["target"] = "member.one",
            ["actor"] = subjectUserSid, ["source"] = "WS-A", ["deferred_until"] = null };
        foreach (bool technical in new[] { true, false })
        {
            var access = ProblemLifecycleTests.Access("security.queue", fields: technical
                ? ["security", "identity_basic", "technical"] : ["security", "identity_basic"]);
            var row = ProblemPresentation.Finding(finding, access, language, queue: true, includeDescription: true);
            string expected = technical ? subjectUserSid : "—";
            Assert.Contains(expected, row["what_happened"]!.ToString());
            Assert.Contains(label + ": " + expected, row["queue_fact"]!.ToString());
            if (!technical) Assert.DoesNotContain(subjectUserSid, row.ToJsonString());
        }
    }

    [Theory]
    [InlineData("en")]
    [InlineData("ru")]
    public void Local_admin_unnamed_member_requires_technical_access(string language)
    {
        const string sid = "S-1-5-21-100000001-200000002-300000003-1001";
        var finding = new JsonObject {
            ["id"] = 42, ["rule_code"] = WorkstationLocalAdmin.Finding, ["target"] = sid,
            ["actor"] = "operator.one", ["source"] = "WS-A", ["deferred_until"] = null,
            ["identity_context"] = new JsonObject { ["principal_states"] = new JsonObject { [sid] = "unverified" } },
            ["queue_links"] = new JsonArray(new JsonObject { ["label"] = sid, ["entity_id"] = 11 }),
            ["entities"] = new JsonArray(new JsonObject {
                ["entity_type"] = "user", ["entity_role"] = "target", ["display_name"] = sid }),
            ["problem_cohort"] = new JsonArray("queue", WorkstationLocalAdmin.Finding,
                "operator.one", sid, new JsonArray(sid), "2026-12-23")
        };
        foreach (var (technical, raw) in new[] { (false, false), (false, true), (true, true) })
        {
            var access = ProblemLifecycleTests.Access("security.queue", fields: technical
                ? ["security", "identity_basic", "technical"] : raw ? ["security", "identity_basic", "raw_evidence"] : ["security", "identity_basic"]);
            var list = ProblemPresentation.Finding(finding, access, language, queue: true);
            var card = ProblemPresentation.Finding(finding, access, language);
            var detail = ProblemPresentation.Finding(finding, access, language, queue: true, includeDescription: true);
            var home = HomePresentation.Finding(finding, language, technical: technical);
            foreach (var response in new[] { card, list, detail, home })
                if (technical) Assert.Contains(sid, response.ToJsonString());
                else Assert.DoesNotContain("S-1-", response.ToJsonString());
            string expected = technical ? sid : "—";
            Assert.Equal(expected, list["queue_participant"]?.ToString());
            Assert.Contains(expected, list["queue_fact"]!.ToString());
            Assert.Contains(expected, card["what_happened"]!.ToString());
            Assert.Contains(expected, home["what"]!.ToString());
        }
    }

    [Fact]
    public void FindingRuleCatalogHasRussianAndEnglishWording()
    {
        var scope = new PasswordScope("00000000-0000-0000-0000-000000000001", "sli.windows.ad-dc", "synthetic", "generation", "");
        var rules = DefaultDetectionDefinitions.Read().Select(p => p.Key)
            .Concat(IdentityAttacks.Rules.Keys).Concat(AttackPrecursors.Rules)
            .Concat(new[] { new PasswordRule(scope).Id, new PasswordRule(scope, "spray").Id }).ToHashSet();
        string seed = File.ReadAllText(Path.Combine(PostCollectionPostgres.Repository(), "deploy/linux/default_semantic_policy.sql"));
        foreach (Match match in Regex.Matches(seed, @"\$policy\$(.*?)\$policy\$", RegexOptions.Singleline))
            rules.Add(JsonNode.Parse(match.Groups[1].Value)!["scenario_kind"]!.GetValue<string>());
        var missing = new List<string>();
        foreach (string rule in rules.Order()) foreach (string language in new[] { "ru", "en" }) foreach (string suffix in new[] { "title", "what", "next" }) {
            if (!ProblemPresentation.HasRuleMessage("semantic." + rule, suffix, language)) missing.Add(rule + ":" + language + ":" + suffix);
            else {
                var row = ProblemPresentation.Finding(new() { ["rule_code"] = "semantic." + rule,
                    ["last_seen_utc"] = "2026-11-13T08:00:00Z", ["presentation_facts"] = new JsonObject {
                        ["actor"] = "example.test\\operator", ["member"] = "member", ["group"] = "Domain Admins",
                        ["computer"] = "dc.example.test", ["category_id"] = "logon", ["account"] = "synthetic-user",
                        ["source"] = "192.0.2.8", ["count"] = 10, ["minutes"] = 1, ["time"] = "2026-11-13T08:00:00Z" } }, ProblemLifecycleTests.Access("security.queue"), language);
                string field = suffix switch { "title" => "title_text", "what" => "what_happened", _ => "next_text" };
                Assert.False(string.IsNullOrWhiteSpace(row[field]?.ToString()), rule + ":" + language + ":" + suffix);
            }
        }
        // File audit and NPS are excluded from beta-1; expose their gaps without developing those rules.
        var outsideBeta = missing.Where(item => item.StartsWith("qw.file-", StringComparison.Ordinal) || item.StartsWith("qw.nps-", StringComparison.Ordinal)).ToArray();
        output.WriteLine("Outside beta-1, missing wording: " + string.Join(", ", outsideBeta));
        Assert.True(missing.Except(outsideBeta).Count() == 0, "Missing beta-1 rule wording: " + string.Join(", ", missing.Except(outsideBeta)));
    }

    [Theory]
    [InlineData("ru", "Агент SLI остановлен или отключён")]
    [InlineData("en", "The SLI agent was stopped or disabled")]
    public void StoredEnglishTitleIsReplacedInQueueAndHome(string language, string title)
    {
        var finding = new JsonObject { ["id"] = 1, ["rule_code"] = "semantic.qw.agent-tamper",
            ["title"] = "SLI agent service tampering", ["target"] = "dc.example.test" };
        var queue = ProblemPresentation.Finding(finding, ProblemLifecycleTests.Access("security.queue"), language);
        Assert.Equal(title, queue["title_text"]!.ToString());
        Assert.Equal(title, queue["title"]!.ToString());
        Assert.Equal(title, HomePresentation.Finding(finding, language)["title"]!.ToString());
    }

    [Theory]
    [InlineData("ru")]
    [InlineData("en")]
    public void MissingValuesDoNotLeavePlaceholdersOrInventAnActor(string language)
    {
        var finding = new JsonObject { ["id"] = 1, ["rule_code"] = "semantic.qw.agent-tamper" };
        var row = ProblemPresentation.Finding(finding, ProblemLifecycleTests.Access("security.queue"), language);
        Assert.Null(row["actor_text"]);
        Assert.DoesNotContain("{host}", row["what_happened"]!.ToString());
        Assert.DoesNotContain("Инициатор не определён", row.ToJsonString());
        var message = ProblemPresentation.Message("security.problems.presentation.asrep_observed", language,
            new() { ["source"] = "192.0.2.8" });
        Assert.DoesNotContain("{account}", message["text"]!.ToString());
        Assert.Equal("The service stopped;", ProblemPresentation.Render("The service stopped; changed by {actor}.", new()));
    }

    [Theory]
    [InlineData("en", "agent-tamper", "The agent service on dc.example.test was stopped at 08:59.")]
    [InlineData("ru", "agent-tamper", "Служба агента на dc.example.test остановлена в 08:59.")]
    [InlineData("en", "security-log-cleared", "The security log on dc.example.test was cleared at 08:59.")]
    [InlineData("ru", "security-log-cleared", "Журнал безопасности на dc.example.test очищен в 08:59.")]
    [InlineData("en", "audit-disabled", "Auditing on dc.example.test was turned off at 08:59.")]
    [InlineData("ru", "audit-disabled", "Аудит на dc.example.test отключён в 08:59.")]
    public void T109WithoutAnActorDescribesTheEventAndAction(string language, string rule, string expected)
    {
        var row = ProblemPresentation.Finding(new() { ["rule_code"] = "semantic.qw." + rule,
            ["computer"] = "dc.example.test", ["last_seen_utc"] = "08:59" },
            ProblemLifecycleTests.Access("security.queue"), language);
        Assert.Equal(expected, row["what_happened"]!.ToString());
        var next = row["next_text"]!.ToString();
        Assert.False(string.IsNullOrWhiteSpace(next));
        Assert.DoesNotContain("{actor}", next);
    }

    [Fact]
    public void KnownFactsReachWordingAndRespectFieldAccess()
    {
        var finding = new JsonObject { ["rule_code"] = "semantic.qw.audit-disabled", ["actor"] = "EXAMPLE\\operator",
            ["target"] = "synthetic-account", ["computer"] = "dc.example.test", ["source"] = "192.0.2.8",
            ["occurrence_count"] = 3, ["last_seen_utc"] = "2026-11-13T08:00:00Z",
            ["presentation_facts"] = new JsonObject { ["actor"] = "EXAMPLE\\operator", ["category_id"] = "logon" } };
        var row = ProblemPresentation.Finding(finding, ProblemLifecycleTests.Access("security.queue"), "en");
        Assert.Equal("EXAMPLE\\operator turned off auditing of Logon on dc.example.test at 2026-11-13T08:00:00Z.", row["what_happened"]!.ToString());
        row = ProblemPresentation.Finding(finding, ProblemLifecycleTests.Access("security.queue", fields: ["security"]), "en");
        foreach (string fact in new[] { "operator", "synthetic-account", "dc.example.test", "192.0.2.8" }) Assert.DoesNotContain(fact, row.ToJsonString());
        finding["presentation_facts"] = new JsonObject { ["source"] = "198.51.100.8" };
        finding.Remove("source");
        Assert.DoesNotContain("198.51.100.8", HomePresentation.Finding(finding, "en", technical: false).ToJsonString());
    }

    [Fact]
    public void UnknownRuleNeverReturnsSavedWording()
    {
        var row = ProblemPresentation.Finding(new() { ["rule_code"] = "synthetic.future", ["title"] = "Stored title",
            ["summary"] = "Stored summary" }, ProblemLifecycleTests.Access("security.queue"), "ru");
        Assert.Equal("synthetic.future", row["title_text"]!.ToString());
        Assert.Equal("synthetic.future", row["title"]!.ToString());
        Assert.DoesNotContain("Stored", row.ToJsonString());
    }
}
