using System.Diagnostics;
using System.Text.Json.Nodes;
using Sli.Server.Access.Administration;
using Npgsql;
using Sli.Server.Auth;
using Sli.Server.Infrastructure;
using Sli.Server.Notifications;
using Sli.Server.Problems;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Problems;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Notifications;

public sealed class NotificationRulePostgresTests
{
    private sealed class Factory(SqlPostgresFixture fixture) : IPostgresConnectionFactory
    {
        public Task<NpgsqlConnection> OpenAsync(CancellationToken ct) => fixture.Pg.OpenAsync(ct, "adlog_user");
    }

    private static Task<JsonObject> Call(SqlPostgresFixture fixture, string action = "", JsonObject? body = null)
        => new NotificationAdministrationRepository(new Factory(fixture), new NotificationRecipientsStub()).RulesAsync(
            new Principal("session", 1, "admin", "platform-owner"), action, body?.DeepClone().AsObject(),
            ProblemLifecycleTests.Access("security.queue"), true, "en", TestContext.Current.CancellationToken);

    [Fact]
    public async Task New_local_administrator_is_selectable_as_an_endpoint_problem()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var catalog = (await Call(fixture))["catalog"]!.AsArray();
        Assert.Contains(catalog, row => row?["category"]?.ToString() == "endpoints" &&
            row["kind"]?.ToString() == "qw.workstation-local-admin");
    }

    [Fact]
    public async Task Journal_resolves_one_page_in_the_requested_language_within_the_readers_domains()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await TelegramUpdatePostgresTests.SeedAlertAsync(fixture, new(
            Guid.NewGuid(), Guid.NewGuid(), 1, "test_problem", Guid.NewGuid(), 1, 1, Guid.NewGuid(), DateTime.UtcNow, null, "live", 0), ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            update findings set rule_code='semantic.security.dc_scheduled_task_created',title='Stored title' where id=42;
            insert into action_journal673(actor_kind,actor_name,section,action,object_kind,object_key,object_name,result)
            select 'user','admin','problems','problem_decision','problem','42','Stored title','done'
            from generate_series(1,49);
            """, ct);
        var service = new AccessReadService(new Factory(fixture));
        var access = ProblemLifecycleTests.Access("security.queue");
        await new ProblemRepository(new Factory(fixture), TimeProvider.System).QueueDecisionAsync(
            new([42], "active", null, false, null, null, null), access, new("session", 1, "admin", "platform-owner"), ct);
        async Task<JsonArray> Page(string language, ProblemAccess reader) =>
            (await service.JournalAsync(DateTime.UtcNow.AddDays(-1), DateTime.UtcNow.AddMinutes(1),
                0, [], "problems", "", "", ct, reader.Decision, language))["items"]!.AsArray();

        using var scope = new Activity("journal-page").Start();
        int queries = 0;
        using var listener = new ActivityListener {
            ShouldListenTo = source => source.Name == "Npgsql",
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllData,
            ActivityStarted = activity => {
                if (activity.TraceId == scope.TraceId && activity.Kind == ActivityKind.Client)
                    Interlocked.Increment(ref queries);
            }
        };
        ActivitySource.AddActivityListener(listener);
        // Include the same connection setup and fixture ownership checks in both measurements.
        var denied = await Page("ru", ProblemLifecycleTests.Access("watch.registry"));
        Assert.All(denied, row => Assert.Equal("Stored title", row!["object_name"]!.ToString()));
        int baseline = Interlocked.Exchange(ref queries, 0);
        var rows = await Page("ru", access);
        Assert.Equal(50, rows.Count);
        Assert.All(rows, row => Assert.Equal("На контроллере домена появилась новая задача", row!["object_name"]!.ToString()));
        Assert.Equal(baseline + 1, queries);
        Assert.All(await Page("en", access), row => Assert.Equal("New scheduled task on a domain controller", row!["object_name"]!.ToString()));
        var restricted = ProblemLifecycleTests.Access("security.queue", """{"kind":"domain","ids":[99999]}""");
        Assert.All(await Page("ru", restricted), row => Assert.Equal("Stored title", row!["object_name"]!.ToString()));
        await PostCollectionPostgres.Sql(db, """
            insert into action_journal673(actor_kind,actor_name,section,action,object_kind,object_key,object_name,result)
            values('user','admin','problems','problem_decision','problem','99999','Deleted finding','done')
            """, ct);
        Assert.Equal("Deleted finding", (await Page("ru", access))[0]!["object_name"]!.ToString());
    }

    [Fact]
    public async Task Journal_records_request_addresses_from_mutation_endpoints()
    {
        const string address = "192.0.2.45";
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var job = await TelegramUpdatePostgresTests.SeedAlertAsync(fixture, new(
            Guid.NewGuid(), Guid.NewGuid(), 1, "test_problem", Guid.NewGuid(), 1, 1, Guid.NewGuid(), DateTime.UtcNow, null, "live", 0), ct);
        var factory = new Factory(fixture);
        await using var problems = await ProblemEndpointTests.Fixture.Start(
            repository: new ProblemRepository(factory, TimeProvider.System), address: address);
        Assert.Equal(200, (await problems.Send("POST", "/api/findings/queue-decisions", """{"ids":[42],"state":"active"}""")).Status);
        Assert.Equal(200, (await problems.Send("POST", "/api/findings/42/status", """{"status":"review","note":"Checking"}""")).Status);

        var repository = new NotificationAdministrationRepository(factory, new NotificationRecipientsStub());
        await using var notifications = new NotificationHarness {
            DatabaseRepository = repository, Address = address, Principal = new("session", 1, "admin", "platform-owner")
        };
        async Task Post(string path, string body)
        {
            using var response = await notifications.Request("POST", path, body);
            Assert.True(response.IsSuccessStatusCode, await response.Content.ReadAsStringAsync(ct));
        }
        await Post(NotificationAdministrationEndpoints.Rules + "/templates",
            """{"kind":"default","language":"en","body":"Updated {object}"}""");
        var smtp = (await repository.ChannelsAsync(ct)).OfType<JsonObject>().Single(x => x["kind"]!.ToString() == "smtp");
        await Post(NotificationAdministrationEndpoints.Channels + "/smtp", new JsonObject {
            ["enabled"] = !smtp["enabled"]!.GetValue<bool>(), ["tls_mode"] = "tls",
            ["revision"] = smtp["revision"]!.DeepClone(), ["secret_ref"] = "SLI_NOTIFY_SMTP_PASSWORD"
        }.ToJsonString());
        notifications.Client.Status = NotificationSetupStub.Configured("telegram", 1);
        await using (var owner = await fixture.Pg.OpenAsync(ct))
            await PostCollectionPostgres.Sql(owner, "update notification_channels set enabled=true where kind='telegram'", ct);
        await Post(NotificationAdministrationEndpoints.Channels + "/telegram/setup/test", "{}");
        await Post(NotificationAdministrationEndpoints.Rules, Rule().ToJsonString());
        await using var db = await factory.OpenAsync(ct);
        await using var command = new NpgsqlCommand("select action from action_journal673 where ip=@ip order by id", db);
        command.Parameters.AddWithValue("ip", address);
        await using var reader = await command.ExecuteReaderAsync(ct);
        var actions = new List<string>();
        while (await reader.ReadAsync(ct)) actions.Add(reader.GetString(0));
        Assert.Equal(["problem_decision", "problem_decision", "notification_template_saved",
            "notification_channel_update", "notification_test", "notification_subscription_update"], actions);
    }

    [Theory]
    [InlineData("queue", "problems", "problem_decision", "Synthetic finding")]
    [InlineData("card", "problems", "problem_decision", "Synthetic finding")]
    [InlineData("template", "notifications", "notification_template_saved", "Default · EN")]
    [InlineData("channel", "notifications", "notification_channel_update", "Email")]
    [InlineData("test", "notifications", "notification_test", "Telegram")]
    public async Task Journal_records_only_committed_changes(string operation, string section, string action, string name)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var job = await TelegramUpdatePostgresTests.SeedAlertAsync(fixture, new(
            Guid.NewGuid(), Guid.NewGuid(), 1, "test_problem", Guid.NewGuid(), 1, 1, Guid.NewGuid(), DateTime.UtcNow, null, "live", 0), ct);
        var actor = new Principal("session", 1, "admin", "platform-owner");
        var factory = new Factory(fixture);
        var notifications = new NotificationAdministrationRepository(factory, new NotificationRecipientsStub());
        var problems = new ProblemRepository(factory, TimeProvider.System);
        await using var db = await factory.OpenAsync(ct);
        async Task<JsonArray> Single(string key)
        {
            await using var cmd = new NpgsqlCommand("""
                select section,actor_kind,actor_name,object_name,changes::text from action_journal673 where action=@key
                """, db);
            cmd.Parameters.AddWithValue("key", key);
            await using var reader = await cmd.ExecuteReaderAsync(ct);
            Assert.True(await reader.ReadAsync(ct));
            Assert.Equal(section, reader.GetString(0));
            Assert.Equal("user", reader.GetString(1));
            Assert.Equal("platform-owner", reader.GetString(2));
            Assert.Equal(name, reader.GetString(3));
            string changes = reader.GetString(4);
            Assert.DoesNotContain("synthetic-private", changes);
            Assert.False(await reader.ReadAsync(ct));
            return JsonNode.Parse(changes)!.AsArray();
        }

        switch (operation)
        {
            case "queue":
                var access = ProblemLifecycleTests.Access("security.queue");
                await problems.QueueDecisionAsync(new([42], "active", null, false, null, null, "synthetic-private"), access, actor, ct);
                await problems.QueueDecisionAsync(new([42], "active", null, false, null, null, null), access, actor, ct);
                break;
            case "card":
                var input = FindingStatusInput.Parse(new() { ["status"] = "active", ["note"] = "synthetic-private" }, actor.Username!);
                await problems.StatusAsync(42, input with { JournalActor = actor }, actor.Username!, ct);
                break;
            case "template":
                var template = new JsonObject { ["kind"] = "default", ["language"] = "en", ["body"] = "synthetic-private {object}" };
                await Call(fixture, "templates", template);
                await Call(fixture, "templates", template);
                template["body"] = NotificationTemplate.BuiltIn("en");
                await Call(fixture, "templates", template);
                await Call(fixture, "templates", template);
                Assert.True(JsonNode.DeepEquals(await Single("notification_template_reset"), JsonNode.Parse("""[{"field":"text","redacted":true}]""")));
                break;
            case "channel":
                var smtp = (await notifications.ChannelsAsync(ct)).OfType<JsonObject>().Single(x => x["kind"]!.ToString() == "smtp");
                var metadata = new JsonObject { ["revision"] = smtp["revision"]!.DeepClone(),
                    ["enabled"] = smtp["enabled"]!.DeepClone(), ["tls_mode"] = smtp["tls_mode"]!.DeepClone(),
                    ["changes"] = JsonNode.Parse("""[{"setting":"smtp_password","secret":true,"value":"synthetic-private-password"}]""") };
                await notifications.SmtpSaveAsync(actor, metadata, () => Task.CompletedTask, _ => Task.CompletedTask, ct);
                break;
            case "test":
                await using (var owner = await fixture.Pg.OpenAsync(ct))
                    await PostCollectionPostgres.Sql(owner, "update notification_channels set enabled=true where kind='telegram'", ct);
                var telegram = (await notifications.ChannelsAsync(ct)).OfType<JsonObject>().Single(x => x["kind"]!.ToString() == "telegram");
                await notifications.EnqueueTestAsync(actor, "telegram", telegram["revision"]!.GetValue<long>(), ct);
                break;
        }
        var changes = await Single(action);
        if (section == "problems")
        {
            Assert.Contains(changes, c => c!["field"]!.ToString() == "state" && c["before"]!.ToString() == "new" && c["after"]!.ToString() == "active");
            Assert.Contains(changes, c => c!["field"]!.ToString() == "comment" && c["redacted"]!.GetValue<bool>());
        }
        else if (operation == "test") Assert.Empty(changes);
        else
        {
            var field = Assert.Single(changes)!;
            Assert.Equal(operation == "template" ? "text" : "smtp_password", field["field"]!.ToString());
            Assert.True(field["redacted"]!.GetValue<bool>());
        }
    }

    [Fact]
    public async Task Token_changes_are_redacted_and_rolled_back_journal_entries_are_invisible()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var factory = new Factory(fixture);
        var repository = new NotificationAdministrationRepository(factory, new NotificationRecipientsStub());
        var actor = new Principal("session", 1, "admin", "platform-owner");
        await repository.AuditSetupAsync(actor, "telegram", "token", "completed", ct,
            JsonNode.Parse("""[{"setting":"telegram_token","secret":true,"value":"synthetic-private-token"}]""")!.AsArray());
        await using var db = await factory.OpenAsync(ct);
        await using var read = new NpgsqlCommand("""
            select changes::text from action_journal673 where action='notification_channel_update' and object_name='Telegram'
            """, db);
        await using (var tx = await db.BeginTransactionAsync(ct))
        {
            await Sli.Server.Access.Administration.ActionJournal.AppendAsync(tx, actor.Type, actor.Id, actor.Username,
                null, "notifications", "notification_channel_update", "notification_channel", "telegram", "Telegram", null, new(), ct);
            await tx.RollbackAsync(ct);
        }
        await using var rows = await read.ExecuteReaderAsync(ct);
        Assert.True(await rows.ReadAsync(ct));
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse("""[{"field":"telegram_token","redacted":true}]"""), JsonNode.Parse(rows.GetString(0))));
        Assert.False(await rows.ReadAsync(ct));
    }

    private static JsonObject Rule() => JsonNode.Parse("""
        {"name":"Ops' team","enabled":true,"object_kind":"semantic_finding","minimum_severity":"high",
         "categories":["logons"],"domains":["EXAMPLE.test"],"objects":["Administrator"],
         "recipients":[{"channel":"smtp","recipient_user_id":1}]}
        """)!.AsObject();

    [Fact]
    public async Task Templates_upgrade_preview_and_delivery_use_the_selected_kind_and_language()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        string migration = (await fixture.RollbackAfterAsync(684, ct)).Single(p => Path.GetFileName(p).StartsWith("703_", StringComparison.Ordinal));
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        var job = await TelegramUpdatePostgresTests.SeedAlertAsync(fixture, new(
            Guid.NewGuid(), Guid.NewGuid(), 1, "test_problem", Guid.NewGuid(), 1, 1, Guid.NewGuid(), DateTime.UtcNow, null, "live", 0), ct);
        JsonObject Input(string kind, string language, string text) => new() { ["kind"] = kind, ["language"] = language, ["body"] = text };
        const string kind = "qw.password-brute-force";
        var body = Input(kind, "en", "{object} {source_ip} {dc} {time}");
        var error = await Assert.ThrowsAsync<NotificationException>(() => Call(fixture, "templates", Input(kind, "en", "{missing}")));
        Assert.Equal("{missing}", error.Macro);
        var preview = (await Call(fixture, "templates/preview", body))["preview"]!;
        Assert.Contains("Administrator", preview["text"]!.ToString());
        Assert.Contains("192.0.2.10", preview["text"]!.ToString());
        Assert.Contains("dc01.example.test", preview["text"]!.ToString());
        Assert.EndsWith("id=42", preview["link"]!.ToString());
        Assert.Null((await Call(fixture, "templates/preview", Input("qw.password-spray", "en", "{object}")))["preview"]);
        Assert.Empty((await Call(fixture, "templates"))["items"]!.AsArray());
        await Call(fixture, "templates", Input("default", "en", "Default {source_ip}"));
        await Call(fixture, "templates", Input(kind, "ru", "RU {объект}"));
        await using (var app = await new Factory(fixture).OpenAsync(ct))
        await using (var saved = new NpgsqlCommand("""
            select object_name from action_journal673 where action='notification_template_saved'
                and object_key='qw.password-brute-force:ru'
            """, app))
            Assert.Equal("Подбор паролей · RU", await saved.ExecuteScalarAsync(ct));
        await using var delivery = new NotificationDatabase(fixture.Dsn("sli_notification_login"));
        await using var worker = await delivery.OpenAsync(ct);
        await using var tx = await worker.BeginTransactionAsync(ct);
        Task<string> Format() => NotificationAlert.FormatAsync(worker, tx, job, "https://sli.example.test",
            ProblemLifecycleTests.Access("security.queue"), null, ct);
        Assert.Equal("Default 192.0.2.10", await Format());
        await Call(fixture, "templates", body);
        Assert.Equal(preview["text"]!.ToString(), await Format());
        await using var db = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            insert into public.notification_failures681(event_id,observed_at,subject_key,payload)
            values(gen_random_uuid(),'2026-12-19T00:00Z','test','{"title":"agent_offline","transition":"failed","subject":"dc.example.test"}')
            """, ct);
        var status = (await Call(fixture, "templates/preview", Input("agent_offline", "ru", "{объект}")))["preview"]!;
        Assert.Equal("dc.example.test", status["text"]!.ToString());
        Assert.Equal("/app/admin/status", status["link"]!.ToString());
        var latest = (await Call(fixture, "templates/preview", Input("default", "en", "{object}")))["preview"]!;
        Assert.Equal("dc.example.test", latest["text"]!.ToString());
        await tx.RollbackAsync(ct);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
    }

    [Fact]
    public async Task Upgrade_preserves_subscriptions_and_rollback_restores_the_previous_publisher()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        string path = (await fixture.RollbackAfterAsync(667, ct)).Single(p => Path.GetFileName(p).StartsWith("681_", StringComparison.Ordinal));
        await using var db = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            update notification_channels set minimum_severity='medium' where kind='smtp';
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled,object_kind)
            values(gen_random_uuid(),1,2,'smtp',true,'semantic_finding'),(gen_random_uuid(),1,3,'telegram',false,'system_status')
            """, ct);
        await fixture.Pg.ApplyFileAsync(path, null, ct);
        var rules = (await Call(fixture))["items"]!.AsArray().Select(r => r!["options"]!).ToArray();
        var security = Assert.Single(rules, r => r["object_kind"]!.ToString() == "semantic_finding");
        Assert.Equal("medium", security["minimum_severity"]!.ToString());
        Assert.Equal("smtp", security["recipients"]![0]!["channel"]!.ToString());
        Assert.Equal(2, security["recipients"]![0]!["recipient_user_id"]!.GetValue<long>());
        Assert.False(Assert.Single(rules, r => r["object_kind"]!.ToString() == "system_status")["enabled"]!.GetValue<bool>());
        var migrated = (await Call(fixture))["items"]!.AsArray().Single(r => r!["options"]!["object_kind"]!.ToString() == "semantic_finding")!;
        var edit = security.DeepClone().AsObject();
        edit["revision"] = migrated["revision"]!.DeepClone();
        edit["name"] = "Edited";
        await Call(fixture, migrated["id"]!.ToString(), edit);
        Assert.Contains((await Call(fixture))["items"]!.AsArray(), r => r!["options"]!["name"]!.ToString() == "Edited");
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(path, ".rollback.sql"), null, ct);
        await using var read = new NpgsqlCommand("select max(version) from schema_migrations", db);
        Assert.Equal(667, await read.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task Rules_match_each_filter_deduplicate_and_stop_followups_after_acceptance()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var job = await TelegramUpdatePostgresTests.SeedAlertAsync(fixture, new(
            Guid.NewGuid(), Guid.NewGuid(), 1, "test_problem", Guid.NewGuid(), 1, 1, Guid.NewGuid(), DateTime.UtcNow, null, "live", 0), ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            update notification_subscriptions set enabled=false;
            update findings set first_seen_utc=(now()-interval '5 minutes')::text,last_seen_utc=now()::text where id=42;
            """, ct);
        var invalid = Rule();
        invalid["name"] = new string('x', 129);
        await Assert.ThrowsAsync<NotificationException>(() => Call(fixture, "", invalid));
        var rule = Rule();
        foreach (var (key, value) in new[] { ("domains","other.example.test"), ("objects","Other"), ("categories","tickets"),
                     ("kinds","qw.password-spray") })
        {
            var unmatched = Rule();
            unmatched.Remove("categories");
            unmatched[key] = new JsonArray(value);
            Assert.Empty((await Call(fixture, "preview", unmatched))["items"]!.AsArray());
        }
        var ou = Rule();
        ou["objects"] = new JsonArray("OU=Operations,DC=example,DC=test");
        ou["kinds"] = new JsonArray("qw.password-brute-force");
        ou.Remove("categories");
        await PostCollectionPostgres.Sql(db, """
            update finding_event_copies337 set fields='{"ObjectDN":"CN=Test,OU=Operations,DC=example,DC=test"}' where finding_id=42
            """, ct);
        Assert.Single((await Call(fixture, "preview", ou))["items"]!.AsArray());
        var critical = Rule();
        critical["minimum_severity"] = "critical";
        Assert.Empty((await Call(fixture, "preview", critical))["items"]!.AsArray());
        var message = Assert.Single((await Call(fixture, "preview", rule))["items"]!.AsArray())!;
        Assert.Equal("Administrator", message["object"]!.ToString());
        Assert.NotNull(message["problem_title"]);
        Assert.NotNull(message["time"]);
        await using var count = new NpgsqlCommand("select count(*) from notification_outbox", db);
        Assert.Equal(1L, await count.ExecuteScalarAsync(ct));

        var first = (await Call(fixture, "", rule))["id"]!.ToString();
        rule["name"] = "Priority";
        rule["reminder_hours"] = 4;
        rule["escalation"] = new JsonObject { ["minutes"] = 30, ["channel"] = "telegram", ["recipient_user_id"] = 2 };
        var second = (await Call(fixture, "", rule))["id"]!.ToString();
        var old = (await Call(fixture))["items"]![0]!["id"]!.ToString();
        await Call(fixture, "reorder", new JsonObject { ["ids"] = new JsonArray(second, first, old) });
        await PostCollectionPostgres.Sql(db, "set role adlog_storage_owner", ct);
        await using var enqueue = new NpgsqlCommand("""
            select public.insert_problem_notification423(@scenario,'problem:'||gen_random_uuid(),'high','live',now())
            """, db);
        enqueue.Parameters.AddWithValue("scenario", job.ObjectId);
        Assert.Equal(3, await enqueue.ExecuteScalarAsync(ct));
        Assert.Equal(0, await enqueue.ExecuteScalarAsync(ct));
        await using var raised = new NpgsqlCommand("""
            select public.insert_problem_notification423(@scenario,'problem:'||gen_random_uuid(),'critical','live',now())
            """, db);
        raised.Parameters.AddWithValue("scenario", job.ObjectId);
        Assert.Equal(0, await raised.ExecuteScalarAsync(ct));
        await using var jobs = new NpgsqlCommand("""
            select array_agg(rule_stage||':'||recipient_user_id||':'||extract(epoch from available_at-created_at)::int
                order by available_at) from notification_outbox where rule_name='Priority'
            """, db);
        Assert.Equal(new[] { "initial:1:0", "escalation:2:1800", "reminder:1:14400" },
            Assert.IsType<string[]>(await jobs.ExecuteScalarAsync(ct)));
        var list = (await Call(fixture))["items"]!.AsArray();
        Assert.Equal(second, list[0]!["id"]!.ToString());
        Assert.NotNull(list[0]!["fired_at"]);
        Assert.NotNull(list[1]!["problem_title"]);
        Assert.Null(list[0]!["smtp_failure_code"]);
        await PostCollectionPostgres.Sql(db, """
            reset role;
            insert into notification_outbox(id,subscription_id,subscription_revision,object_kind,object_id,recipient_user_id,
                channel,rule_id,rule_stage,created_at)
            select gen_random_uuid(),subscription_id,1,'test_problem',gen_random_uuid(),1,'smtp',rule_id,'initial',created_at
            from notification_outbox where rule_stage='initial';
            insert into notification_attempts(job_id,attempt,state,result_code)
                select id,1,'failed','smtp_rejected' from notification_outbox where object_kind='test_problem' and rule_id is not null;
            update notification_outbox set state='failed' where object_kind='test_problem' and rule_id is not null;
            """, ct);
        Assert.Null((await Call(fixture))["items"]![0]!["smtp_failure_code"]);
        await PostCollectionPostgres.Sql(db, """
            insert into notification_attempts(job_id,attempt,state,result_code)
            select id,1,'cancelled','subscription_changed' from notification_outbox where rule_stage='initial' and object_kind='semantic_finding';
            """, ct);
        Assert.Null((await Call(fixture))["items"]![0]!["smtp_failure_code"]);
        await PostCollectionPostgres.Sql(db, """
            insert into notification_attempts(job_id,attempt,state,result_code)
            select id,2,'retry','smtp_unavailable' from notification_outbox where rule_stage='initial' and object_kind='semantic_finding';
            insert into notification_attempts(job_id,attempt,state,result_code)
            select id,1,'failed','smtp_rejected' from notification_outbox where rule_stage='reminder';
            """, ct);
        list = (await Call(fixture))["items"]!.AsArray();
        Assert.Equal("smtp_unavailable", list[0]!["smtp_failure_code"]!.ToString());
        var refusalAt = list[0]!["smtp_failure_at"]!.ToString();
        await PostCollectionPostgres.Sql(db, """
            insert into notification_attempts(job_id,attempt,state,result_code)
            select id,3,'cancelled','subscription_changed' from notification_outbox where rule_stage='initial' and object_kind='semantic_finding';
            """, ct);
        list = (await Call(fixture))["items"]!.AsArray();
        Assert.Equal("smtp_unavailable", list[0]!["smtp_failure_code"]?.ToString());
        Assert.Equal(refusalAt, list[0]!["smtp_failure_at"]?.ToString());
        Assert.NotNull(list[0]!["smtp_failure_at"]);
        Assert.Null(list[1]!["smtp_failure_code"]); // deduplicated destination
        await PostCollectionPostgres.Sql(db, """
            update notification_last681 set fired_at=fired_at+interval '1 second';
            """, ct);
        Assert.Null((await Call(fixture))["items"]![0]!["smtp_failure_code"]);
        await PostCollectionPostgres.Sql(db, "update notification_last681 set fired_at=fired_at-interval '1 second'", ct);
        var hidden = await new NotificationAdministrationRepository(new Factory(fixture), new NotificationRecipientsStub())
            .RulesAsync(new Principal("session", 1, "admin", "platform-owner"), "", null, null, true, "en", ct);
        Assert.DoesNotContain(hidden["items"]![0]!.AsObject(), p => p.Key is "fired_at" or "smtp_failure_code" or "smtp_failure_at");
        await PostCollectionPostgres.Sql(db, """
            insert into notification_attempts(job_id,attempt,state,result_code)
            select id,4,'accepted','accepted' from notification_outbox where rule_stage='initial' and object_kind='semantic_finding';
            """, ct);
        Assert.Null((await Call(fixture))["items"]![0]!["smtp_failure_code"]);
        await PostCollectionPostgres.Sql(db, """
            reset role;
            update findings set status='active' where id=42;
            update notification_outbox set available_at=now()-interval '1 minute' where rule_stage is not null;
            set role adlog_storage_owner;
            select public.notification_maintain560();
            """, ct);
        await using var pending = new NpgsqlCommand("select rule_stage from notification_outbox where state='pending'", db);
        await using (var read = await pending.ExecuteReaderAsync(ct))
        {
            Assert.True(await read.ReadAsync(ct));
            Assert.Equal("initial", read.GetString(0));
            Assert.False(await read.ReadAsync(ct));
        }
        rule["revision"] = 1;
        rule["enabled"] = false;
        await Call(fixture, second, rule);
        await Call(fixture, second + "/delete", new JsonObject { ["revision"] = 2 });
        Assert.DoesNotContain((await Call(fixture))["items"]!.AsArray(), r => r!["id"]!.ToString() == second);
    }

    [Fact]
    public async Task Mixed_destinations_and_legacy_initial_keep_their_own_mail_failures()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var job = await TelegramUpdatePostgresTests.SeedAlertAsync(fixture, new(
            Guid.NewGuid(), Guid.NewGuid(), 1, "test_problem", Guid.NewGuid(), 1, 1, Guid.NewGuid(), DateTime.UtcNow, null, "live", 0), ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            update notification_subscriptions set enabled=false;
            update findings set first_seen_utc=(now()-interval '5 minutes')::text,last_seen_utc=now()::text where id=42;
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled,object_kind)
                values(gen_random_uuid(),1,2,'smtp',true,'semantic_finding');
            """, ct);
        var rule = Rule();
        rule["recipients"]!.AsArray().Add(new JsonObject { ["channel"] = "telegram", ["recipient_user_id"] = 1 });
        var id = (await Call(fixture, "", rule))["id"]!.ToString();
        await using var enqueue = new NpgsqlCommand("""
            select public.insert_problem_notification423(@scenario,'problem:'||gen_random_uuid(),'high','live',now())
            """, db);
        enqueue.Parameters.AddWithValue("scenario", job.ObjectId);
        await PostCollectionPostgres.Sql(db, "set role adlog_storage_owner", ct);
        Assert.Equal(3, await enqueue.ExecuteScalarAsync(ct));
        await PostCollectionPostgres.Sql(db, """
            reset role;
            insert into notification_attempts(job_id,attempt,state,result_code)
            select id,1,'failed',case when rule_stage is null then 'smtp_unavailable' else 'smtp_rejected' end
            from notification_outbox where channel='smtp';
            insert into notification_attempts(job_id,attempt,state,result_code)
            select id,1,'accepted','accepted' from notification_outbox where channel='telegram' and rule_stage='initial';
            """, ct);
        var rows = (await Call(fixture))["items"]!.AsArray();
        Assert.Equal("smtp_unavailable", Assert.Single(rows, r => r!["legacy"]!.GetValue<bool>() && r["fired_at"] is not null)!["smtp_failure_code"]!.ToString());
        Assert.Equal("smtp_rejected", Assert.Single(rows, r => r!["id"]!.ToString() == id)!["smtp_failure_code"]!.ToString());
        await PostCollectionPostgres.Sql(db, """
            insert into notification_attempts(job_id,attempt,state,result_code)
            select id,2,'accepted','accepted' from notification_outbox where channel='smtp' and rule_stage is null;
            """, ct);
        rows = (await Call(fixture))["items"]!.AsArray();
        Assert.Equal("smtp_rejected", Assert.Single(rows, r => r!["id"]!.ToString() == id)!["smtp_failure_code"]!.ToString());
        Assert.All(rows.Where(r => r!["legacy"]!.GetValue<bool>()), r => Assert.Null(r!["smtp_failure_code"]));
    }

    [Fact]
    public async Task Failure_subtypes_and_local_digest_respect_the_working_calendar()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            insert into platform_settings(key,value,updated_by) values('security.working_time',
                '{"timezone":"Asia/Bangkok","weekdays":[0,1,2,3,4],"start":"08:00","end":"18:00","excluded_dates":[],"exceptions":[]}', 'test');
            update notification_channels set enabled=true where kind='smtp';
            """, ct);
        var rule = JsonNode.Parse("""
            {"name":"Storage","object_kind":"system_status","enabled":true,"schedule":"working_hours",
            "subtypes":["disk_full","backup_failed"],"recipients":[{"channel":"smtp","recipient_user_id":1}]}
            """)!.AsObject();
        await Call(fixture, "", rule);
        rule["name"] = "Urgent";
        rule["outside"] = "critical_only";
        rule["recipients"]![0]!["recipient_user_id"] = 2;
        await Call(fixture, "", rule);
        await PostCollectionPostgres.Sql(db, """
            select publish_system_status534('storage',
                '[{"row_key":"backup_run","title":"backup_failed","subject":"2026-12-17T15:00:00Z|backupRuns.failed"},
                  {"row_key":"data","title":"disk_full","subject":"data"},
                  {"row_key":"logs","title":"disk_forecast","subject":"logs"}]',
                '2026-12-17 22:00:00+07','24 hours');
            """, ct);
        await using var results = new NpgsqlCommand("""
            select array_agg(rule_name||':'||(system_status->>'title')||':'||
                to_char(available_at at time zone 'Asia/Bangkok','DD HH24:MI') order by rule_name,system_status->>'title')
            from notification_outbox
            """, db);
        Assert.Equal(new[] { "Storage:backup_failed:18 09:00", "Storage:disk_full:18 09:00", "Urgent:disk_full:17 22:00" },
            Assert.IsType<string[]>(await results.ExecuteScalarAsync(ct)));

        await PostCollectionPostgres.Sql(db, """
            update notification_outbox set available_at=now()-interval '1 minute' where rule_stage='digest';
            update notification_outbox set available_at=now()+interval '1 day' where rule_stage='initial';
            """, ct);
        await PostCollectionPostgres.Sql(db, """
            insert into notification_attempts(job_id,attempt,state,result_code)
            select j.id,1,'failed','smtp_rejected' from notification_outbox j join notification_last681 l
              on l.rule_id=j.rule_id and l.system_status<>j.system_status where rule_stage='digest';
            """, ct);
        Assert.Null((await Call(fixture))["items"]![0]!["smtp_failure_code"]);
        await PostCollectionPostgres.Sql(db, """
            insert into notification_attempts(job_id,attempt,state,result_code)
            select j.id,1,'retry','smtp_unavailable' from notification_outbox j join notification_last681 l
              on l.rule_id=j.rule_id and l.system_status=j.system_status where rule_stage='digest';
            """, ct);
        Assert.Equal("smtp_unavailable", (await Call(fixture))["items"]![0]!["smtp_failure_code"]!.ToString());
        var restricted = await new NotificationAdministrationRepository(new Factory(fixture), new NotificationRecipientsStub())
            .RulesAsync(new Principal("session", 1, "admin", "platform-owner"), "", null, null, false, "en", ct);
        Assert.DoesNotContain(restricted["items"]![0]!.AsObject(), p => p.Key is "fired_at" or "smtp_failure_code" or "smtp_failure_at");
        await PostCollectionPostgres.Sql(db, "update notification_outbox set attempts=1 where rule_stage='digest'", ct);
        await using var delivery = new NotificationDatabase(fixture.Dsn("sli_notification_login"));
        await using var worker = await delivery.OpenAsync(ct);
        await using var tx = await worker.BeginTransactionAsync(ct);
        NotificationJob job;
        await using (var claim = new NpgsqlCommand(NotificationDeliveryWorker.ClaimSql, worker, tx))
        await using (var row = await claim.ExecuteReaderAsync(ct))
        {
            Assert.True(await row.ReadAsync(ct));
            job = new(row.GetGuid(0), row.GetGuid(1), row.GetInt64(2), row.GetString(3), row.GetGuid(4),
                row.GetInt64(5), row.GetInt32(6), row.GetGuid(7), row.GetDateTime(8), row.GetString(9),
                row.GetString(10), row.GetInt32(11)) { Channel = row.GetString(12), RuleStage = row.GetString(13) };
        }
        Assert.Equal("digest", job.RuleStage);
        job = await NotificationDigest.ClaimAsync(worker, tx, job, ct);
        Assert.Single(job.Digest);
        string text = await NotificationAlert.FormatAsync(worker, tx, job, "https://sli.example.test", null, null, ct);
        Assert.Contains("data", text);
        Assert.Contains("17.12", text);
        await using var finish = new NpgsqlCommand("""
            update notification_outbox set state='accepted',result_code='accepted',lease_token=null,lease_until=null
            where id=@id
            """, worker, tx);
        finish.Parameters.AddWithValue("id", job.Id);
        await finish.ExecuteNonQueryAsync(ct);
        await NotificationDigest.FinishAsync(worker, tx, job, ct);
        await tx.CommitAsync(ct);
        await using var accepted = new NpgsqlCommand("select count(*) from notification_outbox where state='accepted'", db);
        Assert.Equal(2L, await accepted.ExecuteScalarAsync(ct));
    }
}
