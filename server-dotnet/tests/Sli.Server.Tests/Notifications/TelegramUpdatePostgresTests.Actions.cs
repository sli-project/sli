using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Notifications;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Problems;
using Xunit;

namespace Sli.Server.Tests.Notifications;

public sealed partial class TelegramUpdatePostgresTests
{
    [Fact]
    public void ProblemCallbacksOnlyAcceptOpaqueButtonNonces()
    {
        var rows = new TelegramProblemActions(42, "en").Keyboard("https://example.test/app")["inline_keyboard"]!;
        string data = rows[0]![0]!["callback_data"]!.ToString();
        Assert.NotNull(TelegramProblemActions.Parse(data));
        Assert.NotEqual(data, rows[0]![1]!["callback_data"]!.ToString());
        Assert.Null(TelegramProblemActions.Parse(data + "x"));
        Assert.Null(TelegramProblemActions.Parse("sli:p:42:active"));
        Assert.Null(TelegramProblemActions.Parse("sli:language:ru"));
        Assert.Null(TelegramProblemActions.Parse(null));
    }

    [Fact]
    public async Task ProblemButtonsRequireCurrentRightsConsumeOnceAndUpdateQueueAndJournals()
    {
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(Ct);
        var migration = (await fixture.RollbackAfterAsync(707, Ct)).Single(path => Path.GetFileName(path).StartsWith("708_", StringComparison.Ordinal));
        await fixture.Pg.ApplyFileAsync(migration, null, Ct);
        await fixture.SeedOwnerAsync(Ct);
        var job = await SeedAlertAsync(fixture, new(Guid.NewGuid(), Guid.NewGuid(), 1, "test_problem",
            Guid.NewGuid(), 1, 1, Guid.NewGuid(), DateTime.UtcNow, null, "live", 0), Ct);
        await using var owner = await fixture.Pg.OpenAsync(Ct);
        await using var database = new NotificationDatabase(fixture.Dsn("sli_notification_login"));
        await using var worker = await database.OpenAsync(Ct);
        var bot = new Bot();
        var settings = new TelegramBotSettings("https://example.test/app", "1:synthetic", "http://proxy.invalid:8080", new() { [1] = 123 });
        var telegram = new TelegramSettings(settings.BaseUrl, "123", settings.Token, settings.Proxy);
        string generation = TelegramSettingsReader.BotGeneration(settings.Token);
        await NotificationLanguages.SetChatAsync(worker, "1", 123, "ru", Ct);
        Task Sql(string sql) => PostCollectionPostgres.Sql(owner, sql, Ct);
        async Task<object?> Read(string sql)
        {
            await using var cmd = new NpgsqlCommand(sql, owner);
            return await cmd.ExecuteScalarAsync(Ct);
        }

        async Task<JsonNode> Bind(long message)
        {
            await using var tx = await worker.BeginTransactionAsync(Ct);
            var actions = new TelegramProblemActions(42, "ru");
            if (message == 10)
            {
                var rendered = await NotificationAlert.RenderAsync(worker, tx, job, settings.BaseUrl,
                    ProblemLifecycleTests.Access("security.queue"), telegram, Ct);
                actions = Assert.IsType<TelegramProblemActions>(rendered.Actions);
            }
            await actions.BindAsync(worker, tx, job.Id, telegram, message, Ct);
            await tx.CommitAsync(Ct);
            return actions.Keyboard(settings.BaseUrl)["inline_keyboard"]!;
        }

        async Task Press(JsonNode button, long message, long chat = 123, long sender = 123)
        {
            var update = Callback(1, chat, button["callback_data"]!.ToString());
            var query = update["callback_query"]!;
            query["from"]!["id"] = sender;
            query["message"]!["message_id"] = message;
            query["message"]!["text"] = "<literal>";
            bot.Replies.Clear();
            await TelegramUpdateWorker.HandleAsync(worker, update, settings, generation, bot, Ct, database);
        }
        void Denied()
        {
            var answer = Assert.Single(bot.Replies);
            Assert.Equal("answerCallbackQuery", answer.Method);
            Assert.Equal("Нет прав", answer.Body["text"]!.ToString());
        }
        void Edited(string label, long id)
        {
            var edit = Assert.Single(bot.Replies, reply => reply.Method == "editMessageText").Body;
            Assert.Equal(id, edit["message_id"]!.GetValue<long>());
            Assert.Equal(123L, edit["chat_id"]!.GetValue<long>());
            Assert.Empty(edit["reply_markup"]!["inline_keyboard"]!.AsArray());
            Assert.StartsWith("<literal>\n\nplatform-owner · " + label + " · ", edit["text"]!.ToString());
            Assert.EndsWith(" UTC", edit["text"]!.ToString());
            Assert.Null(edit["parse_mode"]);
        }

        void Ignored()
        {
            var answer = Assert.Single(bot.Replies);
            Assert.Equal("answerCallbackQuery", answer.Method);
            Assert.Null(answer.Body["text"]);
        }

        var buttons = await Bind(10);
        await Sql("""
            update notification_outbox set state='accepted',result_code='accepted',lease_token=null,lease_until=null;
            insert into notification_outbox(id,subscription_id,subscription_revision,object_kind,object_id,
                recipient_user_id,channel,object_severity,publication_scenario_id,rule_stage,change_key)
            select gen_random_uuid(),subscription_id,subscription_revision,object_kind,object_id,
                recipient_user_id,channel,object_severity,publication_scenario_id,stage,'problem:'||gen_random_uuid()
            from notification_outbox cross join unnest(array['reminder','escalation']) stage;
            """);
        var take = buttons[0]![0]!;
        await Press(take, 10, 999, 999);
        Denied();
        await Press(take, 10, sender: 999);
        Denied();
        await Press(take, 11);
        Ignored();
        settings.Recipients.Add(2, 123);
        await Press(take, 10);
        Denied();
        settings.Recipients.Remove(2);
        await Sql("update auth_users set role='viewer' where id=1");
        await Press(take, 10);
        Denied();
        await Sql("update auth_users set role='admin' where id=1; update telegram_problem_actions708 set issued_at=now()-interval '25 hours'");
        await Press(take, 10);
        Ignored();
        Assert.Equal("new", await Read("select status from findings where id=42"));
        Assert.Equal(0L, await Read("select count(*) from action_journal673 where actor_kind='telegram'"));
        await Sql("update telegram_problem_actions708 set issued_at=now()");
        await Press(buttons[0]![1]!, 10);
        Edited("Отложить 1 ч", 10);
        Assert.Equal(true, await Read("""
            select d.until_at=h.changed_at+interval '1 hour' and f.status='new'
            from finding_queue_deferrals d join finding_status_history h using(finding_id)
            join findings f on f.id=d.finding_id where d.finding_id=42 and h.new_status='deferred'
            """));
        await Press(buttons[0]![1]!, 10);
        Ignored();
        await Press(take, 10);
        Assert.Equal(1L, await Read("select count(*) from action_journal673 where actor_kind='telegram'"));

        await Sql("update finding_queue_deferrals set until_at=now()-interval '1 minute' where finding_id=42");
        buttons = await Bind(11);
        await Press(buttons[0]![0]!, 11);
        Edited("Взял в работу", 11);
        Assert.Equal("active", await Read("select status from findings where id=42"));
        Assert.Equal(0L, await Read("select count(*) from finding_queue_deferrals where finding_id=42"));
        Assert.Equal(2L, await Read("select count(*) from notification_outbox where rule_stage in ('reminder','escalation') and state='cancelled'"));

        await Sql("update findings set status='new' where id=42");
        buttons = await Bind(12);
        await Press(buttons[1]![0]!, 12);
        Edited("Это норма", 12);
        Assert.Equal("closed:expected", await Read("select status||':'||status_reason from findings where id=42"));
        Assert.Equal(3L, await Read("""
            select count(*) from access_audit_v4 where actor_type='telegram' and actor_id=1 and target_key='42'
                and action='finding_queue_decision' and details_json#>>'{decision,telegram_user_id}'='123'
                and details_json#>>'{decision,sli_user_id}'='1'
            """));
        Assert.Equal(3L, await Read("""
            select count(distinct action) from action_journal673 where actor_kind='telegram'
                and actor_name='123 · platform-owner' and object_key='42' and result='done'
            """));
    }
}
