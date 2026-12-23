using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Sli.Server.Notifications;
using Xunit;

namespace Sli.Server.Tests.Notifications;

public sealed class WeeklyTelegramSetupTests
{
    [Fact]
    public async Task Weekly_confirmation_requires_current_private_chat_control_and_rejects_old_destinations()
    {
        var ct = TestContext.Current.CancellationToken;
        var files = new PrivateFiles();
        var bot = new FakeBot();
        var clock = new TestClock();
        var setup = new NotificationSetupService(files, bot, "https://sli.example.test", native: true, clock: clock);
        async Task<JsonObject> Call(string action, long user = 7, string? code = null)
        {
            var input = new JsonObject { ["action"] = action, ["user_id"] = user };
            if (code is not null) input["code"] = code;
            return await setup.HandleAsync(input, ct);
        }
        files.Recipients("""{"7":"80001","8":"80002","9":"-90001"}""");
        Assert.Null((await Call("weekly_binding"))["binding_revision"]);
        await Assert.ThrowsAsync<NotificationException>(() => Call("weekly_begin", 9));
        Assert.Empty(bot.Messages);
        Assert.Equal("challenge_sent", (await Call("weekly_begin"))["status"]!.GetValue<string>());
        var first = Assert.Single(bot.Messages);
        var firstCode = first.Text.Split('\n')[1];
        await Assert.ThrowsAsync<NotificationException>(() => Call("weekly_confirm", 8, firstCode));
        await Assert.ThrowsAsync<NotificationException>(() => Call("weekly_confirm", 7, "INVALIDCODE1"));
        clock.Now = clock.Now.AddMinutes(6);
        await Assert.ThrowsAsync<NotificationException>(() => Call("weekly_confirm", 7, firstCode));
        await Call("weekly_begin");
        var secondCode = bot.Messages[1].Text.Split('\n')[1];
        Assert.Equal("confirmed", (await Call("weekly_confirm", 7, secondCode))["status"]!.GetValue<string>());
        await Assert.ThrowsAsync<NotificationException>(() => Call("weekly_confirm", 7, secondCode));
        var grant = Guid.Parse((await Call("weekly_binding"))["binding_revision"]!.GetValue<string>());
        Assert.DoesNotContain(secondCode, Encoding.UTF8.GetString(files.Read(TelegramWeeklyBinding.FileName)), StringComparison.Ordinal);
        var summary = new WeeklyTelegramSummary(null, new(2, 3, 4), new(1, 0, true));
        var wire = JsonSerializer.SerializeToUtf8Bytes(new
        {
            language = "en", zone = "UTC", from = "2026-12-07T00:00:00Z", to = "2026-12-14T00:00:00Z", payload = summary.Store(),
        });
        Assert.Equal("accepted", (await setup.DeliverWeeklyAsync(7, grant, wire, ct)).Status);
        Assert.Contains("marked fixed 2", bot.Messages[^1].Text, StringComparison.Ordinal);
        Assert.Equal(80001, bot.Messages[^1].Chat);
        Assert.DoesNotContain("80001", bot.Messages[^1].Text, StringComparison.Ordinal);
        Assert.Equal("denied", (await setup.DeliverWeeklyAsync(8, grant, wire, ct)).Status);
        files.Recipients("""{"7":"80001","8":"80001"}""");
        Assert.Equal("denied", (await setup.DeliverWeeklyAsync(7, grant, wire, ct)).Status);
        await Assert.ThrowsAsync<NotificationException>(() => Call("weekly_begin"));
        files.Recipients("""{"7":"80003","8":"80002"}""");
        Assert.Equal("denied", (await setup.DeliverWeeklyAsync(7, grant, wire, ct)).Status);
        await Call("weekly_revoke");
        Assert.Null((await Call("weekly_binding"))["binding_revision"]);
        Assert.Equal(3, bot.Messages.Count);
    }

    [Theory]
    [InlineData("2026-03-09T20:00:00Z", 167)]
    [InlineData("2026-11-02T20:00:00Z", 169)]
    public void Weekly_schedule_only_sends_complete_local_days_after_opt_in(string current, int hours)
    {
        var now = DateTimeOffset.Parse(current);
        var input = new WeeklyTelegramInput(1, Guid.NewGuid(), "America/New_York", "09:00", 0, "ru", true, 1);
        var slot = new WeeklyTelegramSchedule(1, input, 1, 1, Guid.NewGuid(), now.AddDays(-2));
        var window = Assert.IsType<ValueTuple<DateTimeOffset, Sli.Server.Domains.HomeWindow>>(slot.Due(now));
        Assert.Equal(hours, window.Item2.To.Subtract(window.Item2.From).TotalHours);
        Assert.Null((slot with { ActivatedAt = now }).Due(now));
        Assert.Null((slot with { Input = input with { Enabled = false } }).Due(now));
    }

    [Fact]
    public async Task A_bad_schedule_or_delivery_does_not_stop_other_work_in_the_same_cycle()
    {
        List<string> trace = [];
        var input = new WeeklyTelegramInput(1, Guid.NewGuid(), "UTC", "09:00", 0, "en", true, 1);
        var first = new WeeklyTelegramSchedule(1, input, 1, 1, Guid.NewGuid(), DateTimeOffset.UnixEpoch);
        var sameBatch = first with { Owner = 2 };
        var pending = new Queue<Func<bool>>(new Func<bool>[]
        {
            () => throw new IOException("Synthetic transport failure"),
            () => { trace.Add("already queued"); return true; },
            () => false,
            () => { trace.Add("newly queued"); return true; },
            () => false,
        });
        var cycle = new WeeklyTelegramHealth.Cycle(TimeProvider.System);
        await WeeklyTelegramProducer.RunCycleAsync(
            (after, _) => after == 0 ? Task.FromResult(new[] { first, sameBatch })
                : Task.FromException<WeeklyTelegramSchedule[]>(new IOException("Synthetic batch read failure")),
            (schedule, _) =>
            {
                if (schedule.Owner == first.Owner) throw new FormatException("Synthetic invalid schedule time");
                trace.Add("following schedule");
                return Task.FromResult(true);
            },
            _ => Task.FromResult(pending.Dequeue()()),
            cycle,
            TestContext.Current.CancellationToken);
        Assert.Equal(new[] { "already queued", "following schedule", "newly queued" }, trace);
        Assert.Equal("unexpected_failure", cycle.Failures["delivery"].Reason);
        Assert.Equal("invalid_configuration", cycle.Failures["schedule"].Reason);
        Assert.Equal("unexpected_failure", cycle.Failures["scan"].Reason);
    }

    [Theory]
    [InlineData("""{"status":"delivery_unknown"}""", null)]
    [InlineData("""{"status":"delivery_unknown","cause":"synthetic-private-value"}""", "helper_unavailable")]
    public async Task Delivery_accepts_old_replies_and_filters_unknown_causes(string reply, string? cause)
    {
        // Reserve the first three bytes for the outgoing "{}" and newline.
        await using var lease = new WeeklyTelegramBindingLease(Guid.NewGuid(),
            new MemoryStream(Encoding.UTF8.GetBytes("   " + reply)));
        var result = await lease.SendAsync("{}", TestContext.Current.CancellationToken);
        Assert.Equal("delivery_unknown", result.Status);
        Assert.Equal(cause, result.Cause);
    }

    internal sealed class PrivateFiles : INotificationSetupFiles
    {
        private readonly Dictionary<string, byte[]> files = new() { ["notification_telegram_token"] = "1:synthetic"u8.ToArray() };
        public bool Exists(string name) => files.ContainsKey(name);
        internal bool Unreadable;
        public byte[] Read(string name) => Unreadable && name == TelegramWeeklyBinding.FileName
            ? throw new UnauthorizedAccessException("synthetic-private-value") : files[name].ToArray();
        public void Publish(string name, byte[] content) => files[name] = content.ToArray();
        public void Remove(string name) => files.Remove(name);
        public IDisposable LockWeeklyBinding(bool exclusive) => new MemoryStream();
        internal void Recipients(string recipients) => files["telegram.json"] = JsonSerializer.SerializeToUtf8Bytes(
            new JsonObject { ["base_url"] = "https://sli.example.test/app", ["recipients"] = JsonNode.Parse(recipients), ["names"] = new JsonObject() });
    }

    internal sealed class FakeBot : INotificationSetupBot
    {
        internal Exception? Failure;
        internal List<(long Chat, string Text)> Messages { get; } = [];
        public Task<JsonNode> RequestAsync(string token, string method, JsonObject values, string proxy, CancellationToken ct)
        {
            Assert.Equal("1:synthetic", token);
            Assert.Equal("sendMessage", method);
            Messages.Add((values["chat_id"]!.GetValue<long>(), values["text"]!.GetValue<string>()));
            if (Failure is not null) throw Failure;
            return Task.FromResult<JsonNode>(new JsonObject { ["message_id"] = 5L });
        }
    }

    private sealed class TestClock : TimeProvider
    {
        internal DateTimeOffset Now { get; set; } = new(2026, 12, 14, 15, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }
}
