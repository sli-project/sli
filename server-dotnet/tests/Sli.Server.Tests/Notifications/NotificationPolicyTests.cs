using System.Text;
using System.Text.Json.Nodes;
using Sli.Server.Notifications;
using Sli.Server.Problems;
using Sli.Server.Tests.Problems;
using Xunit;
namespace Sli.Server.Tests.Notifications;
public class NotificationPolicyTests
{
    [Theory]
    [InlineData("en")]
    [InlineData("ru")]
    public void Spray_journal_title_mentions_the_source_only_once(string language)
    {
        const string source = "192.0.2.10";
        var finding = JsonNode.Parse("""
            {"id":42,"rule_code":"semantic.qw.password-spray","severity":"high",
             "presentation_facts":{"version":1,"source":"192.0.2.10","attempts":13,"account_count":13,"address_count":1}}
            """)!.AsObject();
        var access = ProblemLifecycleTests.Access("security.queue", fields: ["security", "identity_basic", "technical"]);
        string title = NotificationMessage.ProblemHeadline(finding, "high", access, language);
        Assert.Equal(2, title.Split(source).Length);
        var restricted = ProblemLifecycleTests.Access("security.queue", fields: ["security"]);
        Assert.DoesNotContain(source, NotificationMessage.ProblemHeadline(finding, "high", restricted, language));
    }

    [Theory]
    [InlineData("en", "Severity increased", "Group Policy")]
    [InlineData("ru", "Важность повышена", "Групповые политики")]
    public void Escalations_and_failed_collections_are_named(string language, string raised, string collection)
    {
        var problem = new JsonObject { ["id"] = 1, ["rule_code"] = "semantic.qw.audit-disabled", ["severity_raised"] = true };
        Assert.Contains(raised, NotificationMessage.ProblemHeadline(problem, "critical", ProblemLifecycleTests.Access("security.queue"), language));
        var health = JsonNode.Parse("""
            {"items":[{"id":"00000000-0000-0000-0000-000000000001","name":"dc.example.test",
              "connection":"online","modules":[{"module_id":"sli.gpo-snapshot","channels":[{"state":"error"}]},
              {"module_id":"sli.windows.ad-dc","channels":[{"channel":"Security","state":"error"},{"channel":"System","state":"current"}]}]}]}
            """)!.AsObject();
        var issue = Assert.Single(SystemStatusNotifications.AgentIncidents([], health)!)!.AsObject();
        issue["transition"] = "failed";
        string title = NotificationMessage.SystemHeadline(issue, language);
        Assert.Contains(collection, title);
        Assert.Contains("dc.example.test", title);
        Assert.Contains("Security", title);
        Assert.DoesNotContain("System", title);
    }

    [Fact]
    public void One_hundred_updates_to_the_same_open_problem_admit_only_the_initial_alert()
    {
        const string severity = "medium";
        int admissions = ProblemNotification.IsTransition(true, false, "new", severity, severity) ? 1 : 0;
        string[] openStatuses = ["confirmed", "repeated", "active", "review"];
        for (int update = 0; update < 100; update++)
            if (ProblemNotification.IsTransition(false, false, openStatuses[update % openStatuses.Length], severity, severity)) admissions++;
        Assert.Equal(1, admissions);
    }

    [Theory] [InlineData(1,0,"retry",60)] [InlineData(2,600,"retry",600)] [InlineData(4,0,"retry",3600)] [InlineData(5,0,"failed",3600)]
    public void RetryScheduleAndLimit(int attempt,int provider,string expected,int delay)
    {Assert.Equal((expected,delay),TelegramWorker.Completion("retry",attempt,provider));}
    [Theory] [InlineData("accepted","accepted")] [InlineData("telegram_unavailable","retry")] [InlineData("telegram_outcome_unknown","delivery_unknown")] [InlineData("telegram_auth_failed","blocked")]
    public void OutcomesNeverGuessProviderAcceptance(string code,string state)=>Assert.Equal(state,TelegramWorker.OutcomeState(code));
    [Fact] public void ClaimIncludesReportsAndKeepsTelegramFencing()
    {
        Assert.Contains("channel='telegram'",TelegramWorker.ClaimSql);Assert.Contains("'test_problem','semantic_finding'",TelegramWorker.ClaimSql);
        Assert.Contains("for update skip locked",TelegramWorker.ClaimSql);Assert.Contains("lease_token=@token",TelegramWorker.ClaimSql);Assert.Contains("60 seconds",TelegramWorker.ClaimSql);
        Assert.Contains("report_schedule",TelegramWorker.ClaimSql);Assert.DoesNotContain("smtp",TelegramWorker.ClaimSql);
    }
    [Fact]
    public void Host_fields_cannot_add_a_line_or_a_scheme_and_are_bounded()
    {
        string input = "synthetic\n\u202Ehttps://example.test/" + new string('x', 400);
        var value = NotificationMessage.Line(input, 120);
        Assert.Equal(120, value.Length);
        Assert.StartsWith("synthetic https:∕∕example.test/", value);
        Assert.DoesNotContain('\u202E', value);
    }
    [Fact] public void SyntheticFileSettingsRequireSecretFileAndUserMapping()
    {
        var values=new Dictionary<string,string>{{"SLI_NOTIFICATION_TELEGRAM_CONFIG_FILE","config"},{"SLI_NOTIFICATION_TELEGRAM_TOKEN_FILE","token"}};
        byte[] Read(string key)=>Encoding.UTF8.GetBytes(key=="config"?"{\"base_url\":\"https://sli.invalid\",\"recipients\":{\"7\":\"-123\"}}":"1:synthetic\n");
        var setting=TelegramSettingsReader.Read(7,k=>values.GetValueOrDefault(k),Read);
        Assert.Equal("-123",setting.Chat);Assert.Equal("1:synthetic",setting.Token);
        values["SLI_NOTIFICATION_TELEGRAM_TOKEN"]="synthetic";
        Assert.Throws<FormatException>(()=>TelegramSettingsReader.Read(7,k=>values.GetValueOrDefault(k),Read));
    }
    [Fact] public void TestMessageContainsOnlyFixedReferences()
    {
        var j=new NotificationJob(Guid.Parse("00000000-0000-0000-0000-000000000001"),Guid.Empty,1,"test_problem",Guid.Parse("00000000-0000-0000-0000-000000000002"),7,1,Guid.Empty,new DateTime(2026,1,1,0,0,0,DateTimeKind.Utc),null,"live",0);
        Assert.Equal("SLI test message: alerts work.\nhttps://sli.invalid/app/report/notifications.deliveries",NotificationMessage.Format(j,"https://sli.invalid",null,null,"en"));
    }
    [Theory]
    [InlineData("en", "High", "First seen", "delivered 15 min late")]
    [InlineData("ru", "Высокая", "Впервые", "доставлено с задержкой на 15 мин")]
    public void BruteForceAlertUsesTheQueueTitleAndAction(string language, string severity, string firstSeen, string delay)
    {
        var j=new NotificationJob(Guid.Parse("00000000-0000-0000-0000-000000000001"),Guid.Empty,1,"semantic_finding",Guid.Parse("00000000-0000-0000-0000-000000000002"),7,1,Guid.Empty,new DateTime(2026,1,1,0,0,0,DateTimeKind.Utc),"high","pipeline_delay",15);
        var finding = JsonNode.Parse("""
            {"id":42,"rule_code":"semantic.qw.password-brute-force","severity":"high",
             "first_seen_utc":"2026-11-21T20:00:15.331082+00:00","occurrence_count":12,
             "presentation_facts":{"account":"Administrator","source":"192.0.2.10","count":12}}
            """)!.AsObject();
        var access = ProblemLifecycleTests.Access("security.queue", fields: ["security", "identity_basic", "technical"]);
        var queue = ProblemPresentation.Finding(finding, access, language, queue: true, includeDescription: true);
        string text = NotificationMessage.Format(j, "https://sli.invalid/app", finding, access, language, TimeZoneInfo.FindSystemTimeZoneById("Asia/Bangkok"));
        var lines = text.Split('\n');
        Assert.Equal(4, lines.Length);
        Assert.StartsWith($"{severity} · {queue["title_text"]}", lines[0]);
        Assert.Contains("Administrator", lines[0]); Assert.Contains("192.0.2.10", lines[0]);
        Assert.Contains("Administrator", lines[1]); Assert.Contains("192.0.2.10", lines[1]); Assert.Contains("12", lines[1]);
        Assert.Contains($"{firstSeen}: 22.11 03:00", lines[1]); Assert.Contains(delay, lines[1]);
        Assert.Equal(queue["next_text"]!.ToString(), lines[2]);
        Assert.Equal("https://sli.invalid/app/report/security.problems?id=42", lines[3]);
        Assert.DoesNotContain(j.Id.ToString(), text); Assert.DoesNotContain(j.ObjectId.ToString(), text);
        Assert.DoesNotContain("+00:00", text);
        var restricted = ProblemLifecycleTests.Access("security.queue", fields: ["security"]);
        var redacted = NotificationMessage.Format(j, "https://sli.invalid/app", finding, restricted, language);
        Assert.DoesNotContain("Administrator", redacted); Assert.DoesNotContain("192.0.2.10", redacted);
    }
    [Fact] public void RecipientRequiresAtomicGlobalSecurityQueueGrant()
    {
        var caps=new Sli.Server.Access.CapabilityDecisionSet(false,new HashSet<string>(),new HashSet<string>(),[],new Dictionary<string,System.Text.Json.JsonElement>());
        Sli.Server.Access.AccessDecision Decision(string scope,string field) => new("viewer",caps,[new("security.queue",true,[new(System.Text.Json.JsonSerializer.SerializeToElement(new {kind=scope}),new HashSet<string>{field},new HashSet<string>{"view"},1,1)])]);
        var fields=new HashSet<string>{"security"};
        Assert.True(Sli.Server.Access.ResourceAccessDecisions.ReportAction(Decision("all","security"),"security.queue","view",null,fields).Allowed);
        Assert.False(Sli.Server.Access.ResourceAccessDecisions.ReportAction(Decision("all","technical"),"security.queue","view",null,fields).Allowed);
        Assert.False(Sli.Server.Access.ResourceAccessDecisions.ReportAction(Decision("domain","security"),"security.queue","view",null,fields).Allowed);
    }

    [Theory]
    [InlineData("en", "Event: 29.11 06:12", "Detected: 29.11 08:20")]
    [InlineData("ru", "Событие: 29.11 06:12", "Обнаружено: 29.11 08:20")]
    public void Delayed_alert_shows_event_and_detection_times(string language, string eventTime, string detectedTime)
    {
        var detected = new DateTime(2026, 11, 29, 1, 20, 0, DateTimeKind.Utc);
        var job = new NotificationJob(Guid.Empty, Guid.Empty, 1, "semantic_finding", Guid.Empty, 1, 1,
            Guid.Empty, detected, "high", "pipeline_delay", 128);
        var finding = new JsonObject
        {
            ["id"] = 42, ["rule_code"] = "semantic.qw.password-brute-force",
            ["notification_evidence_at"] = "2026-11-28T23:12:00Z"
        };
        var access = ProblemLifecycleTests.Access("security.queue", fields: ["security"]);
        string message = NotificationMessage.Format(job, "https://sli.invalid", finding, access, language,
            TimeZoneInfo.FindSystemTimeZoneById("Asia/Bangkok"));
        Assert.Contains(eventTime, message);
        Assert.Contains(detectedTime, message);
        Assert.Contains("/report/security.problems?id=42", message);
    }
    [Theory] [InlineData("http://proxy.invalid:80",true)] [InlineData("http://999.1.1.1:80",false)] [InlineData("http://name_with_underscore:80",false)] [InlineData("http://proxy.invalid:80/",false)]
    public void ProxyMustMatchFrozenCredentialFreeContract(string proxy,bool valid)
    {
        var e=Record.Exception(()=>TelegramSettingsReader.ValidateProxy(proxy));Assert.Equal(valid,e is null);
    }}
