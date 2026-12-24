using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Abstractions;
using MimeKit;
using Npgsql;
using Sli.Server.Access;
using Sli.Server.Auth;
using Sli.Server.Infrastructure;
using Sli.Server.Notifications;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Problems;
using Xunit;

namespace Sli.Server.Tests.Notifications;

public sealed class ChannelTestPostgresTests
{
    private sealed class Factory(SqlPostgresFixture fixture) : IPostgresConnectionFactory
    {
        public Task<NpgsqlConnection> OpenAsync(CancellationToken ct) => fixture.Pg.OpenAsync(ct, "adlog_user");
    }

    private sealed class Mail : ISmtpSessionFactory, ISmtpSession
    {
        public List<string> Addresses { get; } = [];
        public ISmtpSession Create(Action progress) => this;
        public Task ConnectAsync(SmtpSettings settings, string tls, CancellationToken ct) => Task.CompletedTask;
        public Task AuthenticateAsync(SmtpSettings settings, CancellationToken ct) => Task.CompletedTask;
        public Task SendAsync(MimeMessage message, CancellationToken ct)
        {
            Addresses.Add(message.To.Mailboxes.Single().Address);
            return Task.CompletedTask;
        }
        public void Dispose() { }
    }

    private sealed class Bot : HttpMessageHandler, IHttpClientFactory
    {
        public string? Chat;
        public HttpClient CreateClient(string name) => new(this, false);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Chat = JsonNode.Parse(await request.Content!.ReadAsStringAsync(ct))!["chat_id"]!.ToString();
            return new(System.Net.HttpStatusCode.OK) { Content = new StringContent("""{"ok":true,"result":{"message_id":1}}""") };
        }
    }

    [Theory]
    [InlineData("smtp")]
    [InlineData("telegram")]
    [InlineData("syslog")]
    [InlineData("webhook")]
    public async Task SetupCreatesOneDefaultAndRespectsItsDeletion(string kind)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await fixture.SeedOwnerAsync(ct);
        await using var h = new NotificationHarness();
        var factory = new Factory(fixture);
        var access = new NotificationRecipientAccess(factory, new AccessFactsRepository(factory));
        var repository = new NotificationAdministrationRepository(factory, access);
        var admin = new NotificationAdministration(repository, h.Client, access);
        var actor = new Principal("session", 1, "admin", "platform-owner");
        async Task<JsonArray> Rules() => (await repository.RulesAsync(actor, "", null,
            ProblemLifecycleTests.Access("security.queue"), true, "en", ct))["items"]!.AsArray();
        async Task Save()
        {
            if (kind == "telegram")
            {
                var chats = await new NotificationAdministration(h.Repository, h.Client, access)
                    .TelegramAsync(actor, "chats", new(), ct);
                await admin.TelegramAsync(actor, "bind", new() { ["choice"] = chats["chats"]![0]!["choice"]!.DeepClone() }, ct);
                return;
            }
            if (kind == "smtp")
            {
                await SaveMail(admin, actor, await admin.SmtpAsync(actor, "status", new(), ct), ct);
                return;
            }
            var channel = (await repository.ChannelsAsync(ct)).Single(c => c!["kind"]!.ToString() == kind)!;
            var body = kind == "syslog"
                ? new JsonObject { ["host"] = "logs.example.test", ["port"] = 6514, ["tls_mode"] = "tls" }
                : new JsonObject { ["url"] = "https://example.test/hook", ["secret"] = "", ["clear_secret"] = false };
            body["revision"] = channel["revision"]!.DeepClone();
            body["enabled"] = true;
            body["minimum_severity"] = "high";
            await OutboundSetup.AdminAsync(repository, h.Client, actor, kind, "save", body, ct);
        }

        Assert.Empty(await Rules());
        await Save();
        var first = await Rules();
        Assert.Single(first, r => r!["options"]!["object_kind"]!.ToString() == "semantic_finding");
        // Migration 534 also subscribes the primary owner to system status on Telegram.
        if (kind == "telegram") Assert.Single(first, r => r!["options"]!["object_kind"]!.ToString() == "system_status");
        static string[] Ids(JsonArray rules) => rules.Select(r => r!["id"]!.ToString()).Order().ToArray();
        Assert.Equal("pending", (await admin.TestAsync(actor, kind, new(), ct))["state"]!.ToString());
        Assert.Equal(Ids(first), Ids(await Rules()));
        await Save();
        var current = await Rules();
        Assert.Equal(Ids(first), Ids(current));
        foreach (var rule in current.OfType<JsonObject>())
            await repository.RulesAsync(actor, rule["id"] + "/delete", new() { ["revision"] = rule["revision"]!.DeepClone() },
                ProblemLifecycleTests.Access("security.queue"), true, "en", ct);
        Assert.Empty(await Rules());
        await Save();
        Assert.Empty(await Rules());
        Assert.DoesNotContain(await repository.SetupSubscriptionsAsync(kind, ct), s => s!["enabled"]!.GetValue<bool>());
        Assert.Equal("pending", (await admin.TestAsync(actor, kind, new(), ct))["state"]!.ToString());
        Assert.Empty(await Rules());
        Assert.DoesNotContain(await repository.SetupSubscriptionsAsync(kind, ct), s => s!["enabled"]!.GetValue<bool>());
    }

    private static Task<JsonObject> SaveMail(NotificationAdministration admin, Principal actor, JsonObject form, CancellationToken ct)
    {
        var body = JsonNode.Parse(NotificationAdministrationEndpointTests.SmtpSave)!.AsObject();
        body["revision"] = form["revision"]!.DeepClone();
        body["host"] = $"mail{actor.Id}.example.test";
        body["sender"] = "sender@example.test";
        body["recipients"] = form["recipients"]!.DeepClone();
        body["recipients"]!.AsArray().Single(r => r!["user_id"]!.GetValue<long>() == actor.Id)!["mailbox"] = $"admin{actor.Id}@example.test";
        return admin.SmtpAsync(actor, "save", body, ct);
    }

    [Fact]
    public async Task ChangingMailServerPreservesAnotherAdministratorsAddressAfterRuleDeletion()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await fixture.SeedOwnerAsync(ct);
        await using var h = new NotificationHarness();
        var factory = new Factory(fixture);
        var access = new NotificationRecipientAccess(factory, new AccessFactsRepository(factory));
        var repository = new NotificationAdministrationRepository(factory, access);
        var admin = new NotificationAdministration(repository, h.Client, access);
        var b = new Principal("session", 1, "admin", "platform-owner");
        var a = new Principal("session", 2, "admin", "second-admin");
        await SaveMail(admin, b, await admin.SmtpAsync(b, "status", new(), ct), ct);
        var problems = ProblemLifecycleTests.Access("security.queue");
        var rule = Assert.Single((await repository.RulesAsync(b, "", null, problems, true, "en", ct))["items"]!.AsArray())!;
        await repository.RulesAsync(b, rule["id"] + "/delete", new() { ["revision"] = rule["revision"]!.DeepClone() }, problems, true, "en", ct);
        var other = new NotificationAdministration(repository, h.Client, h.Recipients);
        var form = await other.SmtpAsync(a, "status", new(), ct);
        static string Address(JsonObject status) => status["recipients"]!.AsArray()
            .Single(r => r!["user_id"]!.GetValue<long>() == 1)!["mailbox"]!.ToString();
        Assert.Equal("admin1@example.test", Address(form));
        await SaveMail(other, a, form, ct);
        var saved = await admin.SmtpAsync(b, "status", new(), ct);
        Assert.Equal("mail2.example.test", saved["host"]!.ToString());
        Assert.Equal("admin1@example.test", Address(saved));
        Assert.Equal("pending", (await admin.TestAsync(b, "smtp", new(), ct))["state"]!.ToString());
    }

    [Theory]
    [InlineData("smtp", "saved")]
    [InlineData("telegram", "saved")]
    [InlineData("syslog", "saved")]
    [InlineData("webhook", "saved")]
    [InlineData("smtp", "off")]
    [InlineData("smtp", "deleted")]
    [InlineData("smtp", "other")]
    [InlineData("smtp", "none")]
    [InlineData("smtp", "owner")]
    [InlineData("smtp", "legacy")]
    [InlineData("smtp", "edited")]
    [InlineData("smtp", "revoked")]
    public async Task TestsDeliverToAdministratorIndependentlyOfRules(string kind, string scenario)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        Task Sql(string sql) => PostCollectionPostgres.Sql(db, sql, ct);
        await Sql("update notification_channels set enabled=true");
        var factory = new Factory(fixture);
        var actor = new Principal("session", 1, "admin", "platform-owner");
        var access = new NotificationRecipientAccess(factory, new AccessFactsRepository(factory));
        var repository = new NotificationAdministrationRepository(factory, access);
        await using var h = new NotificationHarness();
        h.Client.Status = NotificationSetupStub.Configured(kind, actor.Id);
        var admin = new NotificationAdministration(repository, h.Client, access);
        Task<JsonObject> Test() => admin.TestAsync(actor, kind, new(), ct);
        Task<JsonObject> Rules(string path = "", JsonObject? body = null) =>
            new NotificationAdministrationRepository(factory, new NotificationRecipientsStub()).RulesAsync(
                actor, path, body?.DeepClone().AsObject(), ProblemLifecycleTests.Access("security.queue"), true, "en", ct);
        var rule = JsonNode.Parse("""
            {"name":"Security","enabled":true,"object_kind":"semantic_finding","minimum_severity":"critical",
             "recipients":[{"channel":"smtp","recipient_user_id":1}]}
            """)!.AsObject();
        rule["recipients"]![0]!["channel"] = kind;
        if (scenario == "other") rule["recipients"]![0]!["recipient_user_id"] = 2;
        if (scenario == "off") rule["enabled"] = false;
        string? id = null;
        if (scenario == "legacy")
        {
            await Sql("insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled) values(gen_random_uuid(),1,1,'smtp',true)");
            id = (await Rules())["items"]![0]!["id"]!.ToString();
        }
        else if (scenario != "none") id = (await Rules("", rule))["id"]!.ToString();
        if (scenario == "deleted") await Rules(id + "/delete", new() { ["revision"] = 1 });
        if (scenario == "owner")
        {
            await Sql("update notification_subscriptions set owner_user_id=2; update auth_users set is_active=false where id=2");
            await Assert.ThrowsAsync<NotificationException>(() => access.RequireAsync(2, ct));
        }
        var before = (await Rules())["items"];
        var jobs = scenario == "none" ? await Task.WhenAll(Test(), Test()) : new[] { await Test() };
        Assert.True(JsonNode.DeepEquals(before, (await Rules())["items"]));
        await using var count = new NpgsqlCommand("""
            select count(*) from notification_subscriptions where recipient_user_id=1 and channel=@kind
            """, db);
        count.Parameters.AddWithValue("kind", kind);
        Assert.Equal(1L, await count.ExecuteScalarAsync(ct));
        if (scenario is "none" or "other" or "deleted")
        {
            await using var hidden = new NpgsqlCommand("select not enabled and rule_id is not null from notification_subscriptions where recipient_user_id=1", db);
            Assert.True((bool)(await hidden.ExecuteScalarAsync(ct))!);
            Assert.DoesNotContain(await repository.SubscriptionsAsync(ct), s => s!["recipient_user_id"]!.ToString() == "1");
        }
        async Task State(JsonObject job, string expected)
        {
            await using var state = new NpgsqlCommand("select state from notification_outbox where id=@id and recipient_user_id=1 and rule_id is null", db);
            state.Parameters.AddWithValue("id", Guid.Parse(job["job_id"]!.ToString()));
            Assert.Equal(expected, await state.ExecuteScalarAsync(ct));
        }
        if (scenario is "legacy" or "edited")
        {
            rule["revision"] = 1;
            rule["enabled"] = false;
            await Rules(id!, rule);
            await State(jobs[0], scenario == "legacy" ? "cancelled" : "pending");
            before = (await Rules())["items"];
            var next = await Test();
            jobs = scenario == "legacy" ? [next] : [jobs[0], next];
        }
        if (scenario == "revoked")
        {
            await Sql("update auth_users set is_active=false where id=1");
            await Assert.ThrowsAsync<NotificationException>(Test);
        }
        await using var runtime = new NotificationDatabase(fixture.Dsn("sli_notification_login"));
        var mail = new Mail();
        using var bot = new Bot();
        string? outbound = null;
        var smtp = new SmtpWorker(runtime, new SmtpSender(mail), NullLogger<SmtpWorker>.Instance)
        {
            ReadSettings = (user, _) => new("mail.example.test", 587, "fixture", "alerts@example.test",
                h.Client.Status["recipients"]![user.ToString()]!.ToString(), "https://example.test", "", "")
        };
        var telegram = new TelegramWorker(runtime, new TelegramSender(bot, new TelegramRequestState()))
        {
            ReadSettings = user => new("https://example.test", user.ToString(), "1:" + Guid.NewGuid().ToString("N"), ""),
            ReadOutbound = (_, _) => new() { ["base_url"] = "https://example.test" },
            SendOutbound = (problem, channel, _, _, _) =>
            {
                outbound = problem.Kind + "/" + channel;
                return Task.FromResult("accepted");
            }
        };
        var worker = new NotificationDeliveryWorker(runtime, smtp, telegram);
        foreach (var job in jobs) Assert.True(await worker.ProcessAsync(ct));
        foreach (var job in jobs) await State(job, scenario == "revoked" ? "blocked" : "accepted");
        if (scenario == "revoked") Assert.Empty(mail.Addresses);
        else if (kind == "smtp") Assert.Equal(Enumerable.Repeat("admin@example.test", jobs.Length), mail.Addresses);
        else if (kind == "telegram") Assert.Equal("1", bot.Chat);
        else Assert.Equal("test_problem/" + kind, outbound);
        Assert.True(JsonNode.DeepEquals(before, (await Rules())["items"]));
        if (scenario == "off")
        {
            await TelegramUpdatePostgresTests.SeedAlertAsync(fixture, new(
                Guid.NewGuid(), Guid.NewGuid(), 1, "test_problem", Guid.NewGuid(), 1, 1, Guid.NewGuid(), DateTime.UtcNow, null, "live", 0), ct);
            await Sql("""
                insert into notification_outbox(id,subscription_id,subscription_revision,object_kind,object_id,
                    recipient_user_id,channel,object_severity,publication_scenario_id,rule_id)
                select gen_random_uuid(),s.id,s.revision,'semantic_finding',p.scenario_id,1,'smtp','high',p.scenario_id,s.rule_id
                from notification_subscriptions s cross join semantic_finding_publications p where s.channel='smtp'
                """);
            Assert.True(await worker.ProcessAsync(ct));
            await using var cancelled = new NpgsqlCommand("select state from notification_outbox where object_kind='semantic_finding' and channel='smtp'", db);
            Assert.Equal("cancelled", await cancelled.ExecuteScalarAsync(ct));
            Assert.Single(mail.Addresses);
        }
    }
}
