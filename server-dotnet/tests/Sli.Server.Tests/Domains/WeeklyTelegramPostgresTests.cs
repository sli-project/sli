using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Sli.Server.Tests.Notifications;
using Npgsql;
using Sli.Server.Auth;
using Sli.Server.Domains;
using Sli.Server.Notifications;
using Sli.Server.Storage.Lifecycle;
using Sli.Server.Tests.Storage;
using Xunit;
using static Sli.Server.Domains.HomeJson;

namespace Sli.Server.Tests.Domains;

public sealed partial class HomeSummaryEndpointTests
{
    [Fact]
    public async Task Weekly_telegram_helper_failures_preserve_outcomes_and_never_retry()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var admin = await fixture.Pg.OpenAsync(ct);
        await ScoreSeed(admin, ct, """
            update notification_channels set enabled=true,tls_mode='tls' where kind='telegram';
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled,object_kind)
            values('00000000-0000-4000-8000-000000000001',1,1,'telegram',true,'semantic_finding');
            """);
        var connections = new ScoreConnections(fixture);
        var score = WithWeeklyCapabilities(Report("ad.infrastructure", ids: [1]));
        var grant = WithWeeklyCapabilities(Report(HomeWeeklyReview.PrintKey, fields: ["security"], ids: [1]), export: true);
        grant = grant with { Rule = grant.Rule with { RequiredFields = new HashSet<string> { "security" } } };
        var reports = new WeeklyTestReports { Current = [score, grant] };
        var clock = new WeeklyTestClock();
        var files = new WeeklyTelegramSetupTests.PrivateFiles();
        files.Recipients("""{"1":"80001"}""");
        var data = new JsonObject();
        TelegramWeeklyBinding.Confirm(data, 1, "80001", TelegramSettingsReader.BotGeneration("1:synthetic"));
        void Restore() => files.Publish(TelegramWeeklyBinding.FileName, JsonSerializer.SerializeToUtf8Bytes(data));
        Restore();
        var bot = new WeeklyTelegramSetupTests.FakeBot();
        var helper = new NotificationSetupService(files, bot, "https://sli.example.test", native: true, clock: clock);
        var path = Path.Combine(Path.GetTempPath(), "weekly-" + Guid.NewGuid().ToString("N")[..12]);
        using var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        listener.Bind(new UnixDomainSocketEndPoint(path));
        listener.Listen(4);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var serving = NotificationSetupCommand.ServeAsync(listener, helper, true, stop.Token);
        try
        {
            var client = new NotificationSetupClient { SocketPath = path };
            var reader = new WeeklyTelegramBindingReader(client);
            using var host = WeeklyTelegramProducerTests.Graph(connections, reports, reader, clock);
            await using var scope = host.Services.CreateAsyncScope();
            var service = scope.ServiceProvider.GetRequiredService<WeeklyTelegramService>();
            var health = host.Services.GetRequiredService<WeeklyTelegramHealth>();
            var log = new WeeklyTelegramProducerTests.Log();
            var worker = new WeeklyTelegramProducer(host.Services.GetRequiredService<IServiceScopeFactory>(), health, log);
            var schedule = await service.ConfigureAsync(1, new(1, new Guid("00000000-0000-4000-8000-000000000001"),
                "UTC", "09:00", 0, "en", true, 0), ct);
            clock.Now = clock.Now.AddDays(1);

            async Task Deliver(Action change, string state, string? reason, int sends)
            {
                Assert.True(await service.ProduceAsync(schedule, ct));
                int before = bot.Messages.Count;
                change();
                await worker.TickAsync(ct);
                await using var read = new NpgsqlCommand("select state from public.weekly_telegram_jobs order by slot desc limit 1", admin);
                Assert.Equal(state, await read.ExecuteScalarAsync(ct));
                Assert.Equal(reason, health.Current?.Reason);
                Assert.Equal(reason is null ? null : "delivery", health.Current?.Step);
                await worker.TickAsync(ct);
                Assert.Equal(reason, health.Current?.Reason);
                Assert.Equal(before + sends, bot.Messages.Count);
                clock.Now = clock.Now.AddDays(7);
            }

            await Deliver(() => bot.Failure = new HttpRequestException("synthetic-private-value"), "delivery_unknown", "telegram_unavailable", 1);
            await Deliver(() => bot.Failure = new TaskCanceledException(), "delivery_unknown", "telegram_unavailable", 1);
            await Deliver(() => bot.Failure = null, "accepted", null, 1);
            var blocked = Assert.Throws<NotificationException>(() => NotificationSetupBot.Parse("sendMessage", 403,
                """{"ok":false,"error_code":403}"""u8.ToArray()));
            await Deliver(() => bot.Failure = blocked, "delivery_unknown", null, 1);
            await Deliver(() => reports.Current = [score], "denied", null, 0);
            reports.Current = [score, grant];
            await Deliver(() => files.Unreadable = true, "denied", "binding_file_unavailable", 0);
            files.Unreadable = false;
            await Deliver(() => files.Remove(TelegramWeeklyBinding.FileName), "denied", "binding_file_unavailable", 0);
            await worker.TickAsync(ct);
            Assert.Equal("schedule", health.Current?.Step);
            Assert.Equal("binding_file_unavailable", health.Current?.Reason);
            Restore();
            await Deliver(() => { stop.Cancel(); listener.Dispose(); }, "denied", "helper_unavailable", 0);
            await worker.TickAsync(ct);
            Assert.Equal("schedule", health.Current?.Step);
            Assert.Equal("helper_unavailable", health.Current?.Reason);
            Assert.DoesNotContain("synthetic-private-value", string.Join(" ", log.Lines));
        }
        finally
        {
            stop.Cancel();
            try { await serving; }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
            catch (SocketException) when (listener.SafeHandle.IsClosed) { }
            File.Delete(path);
        }
    }

    [Fact]
    public async Task Weekly_telegram_uses_one_slot_and_rechecks_access_and_binding_before_test_transport()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var admin = await fixture.Pg.OpenAsync(ct);
        await ScoreSeed(admin, ct, """
            update notification_channels set enabled=true,tls_mode='tls' where kind='telegram';
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled,object_kind)
            values('00000000-0000-4000-8000-000000000001',1,1,'telegram',true,'semantic_finding');
            """);
        var connections = new ScoreConnections(fixture);
        var score = WithWeeklyCapabilities(Report("ad.infrastructure", ids: [1]));
        var grant = WithWeeklyCapabilities(Report(HomeWeeklyReview.PrintKey, fields: ["security"], ids: [1]), export: true);
        grant = grant with { Rule = grant.Rule with { RequiredFields = new HashSet<string> { "security" } } };
        var reports = new WeeklyTestReports { Current = [score, grant] };
        var bindings = new WeeklyTestBinding();
        var store = new WeeklyTelegramStore(connections);
        var access = new WeeklyTelegramAuthorization(connections, reports);
        var clock = new WeeklyTestClock();
        var home = new HomeSummaryService(reports, new DomainRepository(connections), new(new HomeSummaryRepository(connections)));
        var service = new WeeklyTelegramService(store, access, bindings, home, clock);
        var delivery = new WeeklyTelegramDelivery(store, access, bindings, clock);
        var input = new WeeklyTelegramInput(1, new Guid("00000000-0000-4000-8000-000000000001"), "UTC", "09:00", 0, "en", true, 0);

        Assert.Equal(new[] { input.Subscription }, await store.DestinationsAsync(1, ct));
        await Assert.ThrowsAsync<ReportScheduleException>(() => service.ConfigureAsync(1, input with { Domain = 9999 }, ct));
        var schedule = await service.ConfigureAsync(1, input, ct);
        Assert.True(await store.HasWorkAsync(ct));
        using (var host = WeeklyTelegramProducerTests.Graph(connections, reports, bindings, clock))
        {
            var scope = host.Services.CreateScope();
            scope.ServiceProvider.GetRequiredService<WeeklyTelegramService>();
            scope.ServiceProvider.GetRequiredService<WeeklyTelegramDelivery>();
            var error = Assert.Throws<InvalidOperationException>(scope.Dispose);
            var cycle = new WeeklyTelegramHealth.Cycle(clock);
            cycle.Fail("scope_dispose", error);
            Assert.Equal("async_disposal_required", cycle.Failures["scope_dispose"].Reason);
            var log = new WeeklyTelegramProducerTests.Log();
            var worker = new WeeklyTelegramProducer(host.Services.GetRequiredService<IServiceScopeFactory>(),
                host.Services.GetRequiredService<WeeklyTelegramHealth>(), log);
            await worker.TickAsync(ct);
            Assert.Empty(log.Lines);
            Assert.Empty(bindings.Delivered);
        }
        Assert.False(await service.ProduceAsync(schedule, ct));
        clock.Now = clock.Now.AddDays(1);
        var outcomes = await Task.WhenAll(service.ProduceAsync(schedule, ct), service.ProduceAsync(schedule, ct));
        Assert.Single(outcomes, value => value);
        bindings.OnHold = () => reports.Current = [score]; // Revoke the report grant after claim and before the authorization used for delivery.
        Assert.True(await delivery.ProcessAsync(ct));
        Assert.Empty(bindings.Delivered);
        Assert.Equal("denied", await LatestState());
        reports.Current = [score, grant];
        bindings.OnHold = null;

        clock.Now = clock.Now.AddDays(7);
        Assert.True(await service.ProduceAsync(schedule, ct));
        var previousBinding = bindings.Current;
        bindings.Current = Guid.NewGuid();
        Assert.True(await delivery.ProcessAsync(ct));
        Assert.Empty(bindings.Delivered);
        Assert.Equal("denied", await LatestState());
        Assert.NotEqual(previousBinding, bindings.Current);

        clock.Now = clock.Now.AddDays(-1);
        schedule = await service.ConfigureAsync(1, input with { Revision = schedule.Input.Revision }, ct);
        clock.Now = clock.Now.AddDays(8);
        Assert.True(await service.ProduceAsync(schedule, ct));
        bindings.Outcome = "delivery_unknown";
        Assert.True(await delivery.ProcessAsync(ct));
        var sent = Assert.Single(bindings.Delivered);
        Assert.DoesNotContain("chat_id", sent, StringComparison.Ordinal);
        Assert.DoesNotContain("sensitive", sent, StringComparison.Ordinal);
        Assert.Contains("no confirmed snapshot", WeeklyTelegramWire.Render(System.Text.Encoding.UTF8.GetBytes(sent), clock.Now), StringComparison.Ordinal);
        Assert.Equal("delivery_unknown", await LatestState());
        Assert.False(await delivery.ProcessAsync(ct));
        Assert.False(await service.ProduceAsync(schedule, ct));

        await using (var jobs = new NpgsqlCommand("select count(*),count(payload) from public.weekly_telegram_jobs", admin))
        await using (var rows = await jobs.ExecuteReaderAsync(ct))
        {
            Assert.True(await rows.ReadAsync(ct));
            Assert.Equal(3L, rows.GetInt64(0));
            Assert.Equal(0L, rows.GetInt64(1));
        }
        await ScoreSeed(admin, ct, """
            insert into public.weekly_telegram_jobs(owner_user_id,slot,schedule_revision,period_from,period_to,state)
            values(1,now()-interval '1 day',1,now()-interval '9 days',now()-interval '2 days','accepted');
            """);
        using var state = new StorageLifecycleTests.State();
        await using var lifecycle = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(fixture.Dsn("sli_storage_lifecycle_delete_login"))
            { Options = "-c role=adlog_storage_lifecycle_delete" }.ConnectionString);
        var retention = new InboxRetention(lifecycle, state.Files);
        Assert.Equal(3, LifecycleJson.Number(await retention.RunAsync(DateTime.UtcNow.AddDays(-7), Guid.Empty, 1000, ct), "weekly_telegram_jobs_deleted"));
        Assert.Equal(0, LifecycleJson.Number(await retention.RunAsync(DateTime.UtcNow.AddDays(-7), Guid.Empty, 1000, ct), "weekly_telegram_jobs_deleted"));
        Assert.False(await service.ProduceAsync(schedule, ct)); // The durable slot remains after the queue is purged.
        Assert.False(await delivery.ProcessAsync(ct));
        Assert.Single(bindings.Delivered);
        await using (var retained = new NpgsqlCommand("select count(*) from public.weekly_telegram_jobs where payload is null", admin))
            Assert.Equal(1L, await retained.ExecuteScalarAsync(ct));

        var publishedSlot = schedule.Due(clock.Now)!.Value.Slot;
        schedule = await service.ConfigureAsync(1, input with { Revision = schedule.Input.Revision }, ct);
        Assert.True(await store.AlreadyEnqueuedAsync(1, publishedSlot, ct));
        await store.DisableAsync(1, schedule.Input.Revision, ct);
        var disabled = Assert.IsType<WeeklyTelegramSchedule>(await store.GetAsync(1, ct));
        Assert.False(disabled.Input.Enabled);
        Assert.False(await store.HasWorkAsync(ct));
        Assert.True(await store.AlreadyEnqueuedAsync(1, publishedSlot, ct));
        schedule = await service.ConfigureAsync(1, input with { Revision = disabled.Input.Revision }, ct);
        Assert.True(await store.AlreadyEnqueuedAsync(1, publishedSlot, ct));
        Assert.False(await service.ProduceAsync(schedule, ct));
        Assert.False(await delivery.ProcessAsync(ct));
        Assert.Single(bindings.Delivered);
        clock.Now = clock.Now.AddDays(7);
        var nextSlot = schedule.Due(clock.Now)!.Value.Slot;
        Assert.True(nextSlot > publishedSlot);
        Assert.False(await store.AlreadyEnqueuedAsync(1, nextSlot, ct));
        bindings.Outcome = "accepted";
        Assert.True(await service.ProduceAsync(schedule, ct));
        Assert.False(await service.ProduceAsync(schedule, ct));
        Assert.True(await delivery.ProcessAsync(ct));
        Assert.False(await delivery.ProcessAsync(ct));
        Assert.Equal(2, bindings.Delivered.Count);

        clock.Now = clock.Now.AddDays(7);
        Assert.True(await service.ProduceAsync(schedule, ct));
        await store.DisableAsync(1, schedule.Input.Revision, ct);
        Assert.True(await store.HasWorkAsync(ct)); // Pending job without an enabled schedule.
        disabled = Assert.IsType<WeeklyTelegramSchedule>(await store.GetAsync(1, ct));
        schedule = await service.ConfigureAsync(1, input with { Revision = disabled.Input.Revision }, ct);
        clock.Now = clock.Now.AddDays(7);
        Assert.True(await service.ProduceAsync(schedule, ct));
        Assert.True(await delivery.ProcessAsync(ct)); // A rejected old revision is still a consumed queue row.
        Assert.Equal(2, bindings.Delivered.Count);
        Assert.True(await delivery.ProcessAsync(ct));
        Assert.Equal(3, bindings.Delivered.Count);
        Assert.False(await delivery.ProcessAsync(ct));

        clock.Now = clock.Now.AddDays(7);
        Assert.True(await service.ProduceAsync(schedule, ct));
        Assert.NotNull((await store.ClaimAsync(ct)).Job);
        await store.DisableAsync(1, schedule.Input.Revision, ct);
        Assert.True(await store.HasWorkAsync(ct)); // Only the interrupted send remains.
        await ScoreSeed(admin, ct, """
            update public.weekly_telegram_jobs set started_at=clock_timestamp()-interval '6 minutes' where state='sending';
            """);
        Assert.False(await delivery.ProcessAsync(ct));
        Assert.False(await store.HasWorkAsync(ct));
        Assert.Equal(3, bindings.Delivered.Count);
        await using (var recovered = new NpgsqlCommand("select state from public.weekly_telegram_jobs where started_at is not null order by slot desc limit 1", admin))
            Assert.Equal("delivery_unknown", await recovered.ExecuteScalarAsync(ct));
        disabled = Assert.IsType<WeeklyTelegramSchedule>(await store.GetAsync(1, ct));
        schedule = await service.ConfigureAsync(1, input with { Revision = disabled.Input.Revision }, ct);

        // Existing subscriptions can be disabled, reconfigured and removed in place.
        await ScoreSeed(admin, ct, "update notification_subscriptions set enabled=false,revision=revision+1 where owner_user_id=1");
        Assert.False(await store.IsCurrentAsync(schedule, ct));
        await ScoreSeed(admin, ct, "update notification_subscriptions set enabled=true,revision=revision+1 where owner_user_id=1");
        Assert.False(await store.IsCurrentAsync(schedule, ct));
        await ScoreSeed(admin, ct, "delete from notification_subscriptions where owner_user_id=1");
        Assert.Empty(await store.DestinationsAsync(1, ct));
        Assert.False(await store.IsCurrentAsync(schedule, ct));
        await store.DisableAsync(1, schedule.Input.Revision, ct);
        clock.Now = clock.Now.AddDays(7);
        Assert.False(await service.ProduceAsync(schedule, ct));
        await using var policy = new NpgsqlCommand("""
            select not has_table_privilege('adlog_notification_worker','public.weekly_telegram_jobs','SELECT')
               and not has_table_privilege('adlog_notification_worker','public.weekly_telegram_schedules','SELECT')
               and not has_table_privilege('adlog_storage_lifecycle_delete','public.weekly_telegram_jobs','SELECT')
               and has_function_privilege('adlog_storage_lifecycle_delete','public.expire_weekly_telegram595()','EXECUTE')
               and not has_function_privilege('adlog_user','public.expire_weekly_telegram595()','EXECUTE')
            """, admin);
        Assert.Equal(true, await policy.ExecuteScalarAsync(ct));

        async Task<string> LatestState()
        {
            await using var command = new NpgsqlCommand("select state from public.weekly_telegram_jobs order by slot desc limit 1", admin);
            return Assert.IsType<string>(await command.ExecuteScalarAsync(ct));
        }
    }

    [Fact]
    public async Task Weekly_telegram_migration_uses_native_storage_owner_and_rolls_back_only_595()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture(nativeEmptyDomain: true);
        await fixture.StartAsync(ct, throughVersion: 594);
        var forward = MigrationDirectory.Read(595).Single(migration => migration.Version == 595).Path;
        var rollback = Path.ChangeExtension(forward, ".rollback.sql");
        var store = new WeeklyTelegramStore(new ScoreConnections(fixture));
        Assert.False(await store.IsReadyAsync(ct));
        var services = new ServiceCollection();
        services.AddSingleton<Sli.Server.Infrastructure.IPostgresConnectionFactory>(new ScoreConnections(fixture));
        services.AddWeeklyTelegram();
        await using var root = services.BuildServiceProvider();
        var log = new WeeklyTelegramProducerTests.Log();
        var worker = new WeeklyTelegramProducer(root.GetRequiredService<IServiceScopeFactory>(),
            root.GetRequiredService<WeeklyTelegramHealth>(), log);
        await worker.TickAsync(ct);
        Assert.Empty(log.Lines);
        await ApplyAsNativePeer(forward);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await using var command = new NpgsqlCommand("""
            select (select max(version) from schema_migrations),
                to_regclass('public.weekly_telegram_schedules') is not null,
                to_regclass('public.sli_file_server_spn') is not null
            """, db);
        await AssertSchema(595, true);
        Assert.True(await store.IsReadyAsync(ct));
        await ApplyAsNativePeer(rollback);
        await AssertSchema(594, false);
        Assert.False(await store.IsReadyAsync(ct));
        await ApplyAsNativePeer(forward);
        await AssertSchema(595, true);

        async Task AssertSchema(int schema, bool weekly)
        {
            await using var rows = await command.ExecuteReaderAsync(ct);
            Assert.True(await rows.ReadAsync(ct));
            Assert.Equal(schema, rows.GetInt32(0));
            Assert.Equal(weekly, rows.GetBoolean(1));
            Assert.True(rows.GetBoolean(2));
        }

        async Task ApplyAsNativePeer(string source)
        {
            // The installed bootstrap runs as the PostgreSQL peer and enters the storage owner role before DDL.
            string script = Path.Combine(fixture.Pg.Root, "weekly-native-entry.sql");
            await File.WriteAllTextAsync(script, "set role adlog_storage_owner;\n" + await File.ReadAllTextAsync(source, ct), ct);
            await fixture.Pg.ApplyFileAsync(script, null, ct);
        }
    }

    private sealed class WeeklyTestReports : IHomeSummaryAccess
    {
        internal HomeReport[] Current { get; set; } = [];
        public Task<IReadOnlyList<HomeReport>> LoadAsync(Principal principal, CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<HomeReport>>(Current);
    }

    private sealed class WeeklyTestBinding : IWeeklyTelegramBinding
    {
        internal Guid Current { get; set; } = Guid.NewGuid();
        internal Action? OnHold { get; set; }
        internal string Outcome { get; set; } = "accepted";
        internal List<string> Delivered { get; } = [];
        public Task<Guid?> CurrentAsync(long user, CancellationToken ct, Action<string>? fail = null) => Task.FromResult<Guid?>(Current);
        public Task<WeeklyTelegramBindingLease?> HoldAsync(long user, CancellationToken ct, Action<string>? fail = null)
        {
            OnHold?.Invoke();
            return Task.FromResult<WeeklyTelegramBindingLease?>(new(Current, send: (payload, _) =>
            {
                Delivered.Add(payload);
                return Task.FromResult(Outcome);
            }));
        }
    }

    private sealed class WeeklyTestClock : TimeProvider
    {
        private static DateTimeOffset CandidateSunday()
        {
            var today = DateTime.UtcNow.Date;
            return new DateTimeOffset(today.AddDays(-70 - (int)today.DayOfWeek).AddHours(12), TimeSpan.Zero);
        }
        internal DateTimeOffset Now { get; set; } = CandidateSunday();
        public override DateTimeOffset GetUtcNow() => Now;
    }
}
