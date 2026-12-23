using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Npgsql;
using Sli.Server.Ad;
using Sli.Server.Domains;
using Sli.Server.Infrastructure;
using Sli.Server.Notifications;
using Sli.Server.Storage.EventReports;
using Xunit;

namespace Sli.Server.Tests.Notifications;

public sealed class WeeklyTelegramProducerTests
{
    private const string Marker = "synthetic-private-value";

    internal sealed class Log : ILogger<WeeklyTelegramProducer>
    {
        internal List<string> Lines { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel level) => true;
        void ILogger.Log<TState>(LogLevel level, EventId id, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            Assert.Null(exception);
            Lines.Add(formatter(state, exception));
        }
    }

    private sealed class Database(SqlPostgresFixture? fixture = null) : IPostgresConnectionFactory, IAsyncDisposable
    {
        internal int Opens;
        internal bool FailDispose;
        public Task<NpgsqlConnection> OpenAsync(CancellationToken cancellationToken)
        {
            Opens++;
            return fixture?.Pg.OpenAsync(cancellationToken, "adlog_user") ?? throw new UnauthorizedAccessException(Marker);
        }
        public ValueTask DisposeAsync() => FailDispose ? throw new InvalidOperationException(Marker) : ValueTask.CompletedTask;
    }

    internal static IHost Graph(IPostgresConnectionFactory database, IHomeSummaryAccess reports, IWeeklyTelegramBinding bindings, TimeProvider clock)
        => new HostBuilder().ConfigureServices(services =>
        {
            services.AddSingleton(database);
            services.AddSingleton(reports);
            services.AddSingleton(bindings);
            services.AddSingleton(clock);
            services.AddScoped<IDomainRepository, DomainRepository>();
            services.AddScoped<IHomeSummaryRepository, HomeSummaryRepository>();
            services.AddScoped<HomeSummaryReaders>();
            services.AddScoped<HomeSummaryService>();
            services.AddEventReads();
            services.AddAdReports();
            services.AddWeeklyTelegram();
        }).Build();

    private sealed class Clock : TimeProvider
    {
        internal DateTimeOffset Now = new(2026, 12, 23, 10, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    [Fact]
    public async Task Empty_ticks_skip_report_graph_and_work_check_recovers_independently()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var database = new Database(fixture);
        var services = new ServiceCollection();
        var clock = new Clock();
        services.AddSingleton<TimeProvider>(clock);
        services.AddSingleton<IPostgresConnectionFactory>(database);
        services.AddWeeklyTelegram();
        int resolutions = 0;
        services.AddScoped<WeeklyTelegramService>(_ => { resolutions++; throw new Exception(Marker); });
        services.AddScoped<WeeklyTelegramDelivery>(_ => { resolutions++; throw new Exception(Marker); });
        await using var root = services.BuildServiceProvider();
        var health = root.GetRequiredService<WeeklyTelegramHealth>();
        var log = new Log();
        var worker = new WeeklyTelegramProducer(root.GetRequiredService<IServiceScopeFactory>(), health, log);
        await worker.TickAsync(ct);
        await worker.TickAsync(ct);
        Assert.Empty(log.Lines);

        void FailWorkCheck(Exception error)
        {
            var cycle = new WeeklyTelegramHealth.Cycle();
            cycle.Fail("work_check", error);
            health.Publish(cycle, log);
        }

        FailWorkCheck(new PostgresException(Marker, "ERROR", "ERROR", "42501"));
        Assert.Equal(clock.Now, health.Current?.OccurredAt);
        clock.Now = clock.Now.AddHours(2);
        FailWorkCheck(new PostgresException(Marker, "ERROR", "ERROR", "42501"));
        Assert.Equal(clock.Now, health.Current?.OccurredAt);
        Assert.Contains("step=work_check reason=access_denied", Assert.Single(log.Lines));
        var opens = database.Opens;
        await worker.TickAsync(ct, upgrading: true);
        await worker.TickAsync(new CancellationToken(true));
        Assert.Equal(opens, database.Opens);
        Assert.Equal("access_denied", health.Current?.Reason);
        FailWorkCheck(new NpgsqlException(Marker));
        Assert.Equal("connection_failed", health.Current?.Reason);
        await worker.TickAsync(ct);
        Assert.Null(health.Current);
        FailWorkCheck(new NpgsqlException(Marker));
        Assert.Equal(3, log.Lines.Count);
        Assert.DoesNotContain(Marker, string.Join(" ", log.Lines));
        Assert.Equal(0, resolutions);
    }

    [Fact]
    public void Delivery_distinguishes_database_telegram_and_named_file_failures()
    {
        var cycle = new WeeklyTelegramHealth.Cycle();
        cycle.Fail("delivery", new NpgsqlException(Marker));
        cycle.Fail("delivery", new HttpRequestException(Marker));
        cycle.Fail("delivery", new UnauthorizedAccessException(TelegramWeeklyBinding.FileName));
        cycle.Fail("delivery", new UnauthorizedAccessException(Marker));
        Assert.Contains(("delivery", "connection_failed"), cycle.Failures);
        Assert.Contains(("delivery", "telegram_unavailable"), cycle.Failures);
        Assert.Contains(("delivery", "binding_file_unavailable"), cycle.Failures);
        Assert.Contains(("delivery", "access_denied"), cycle.Failures);
    }

    [Fact]
    public async Task Disposal_does_not_mask_work_and_unrelated_invalid_operation_is_not_async_only()
    {
        var services = new ServiceCollection();
        services.AddScoped<IPostgresConnectionFactory>(_ => new Database { FailDispose = true });
        services.AddWeeklyTelegram();
        await using var root = services.BuildServiceProvider();
        var health = root.GetRequiredService<WeeklyTelegramHealth>();
        var log = new Log();
        var worker = new WeeklyTelegramProducer(root.GetRequiredService<IServiceScopeFactory>(), health, log);
        await worker.TickAsync(TestContext.Current.CancellationToken);
        await worker.TickAsync(TestContext.Current.CancellationToken);
        Assert.Equal(2, log.Lines.Count);
        Assert.Contains(log.Lines, line => line.Contains("step=readiness reason=access_denied"));
        Assert.Contains(log.Lines, line => line.Contains("step=scope_dispose reason=unexpected_failure"));
        Assert.DoesNotContain(Marker, string.Join(" ", log.Lines));
    }

    [Fact]
    public async Task Both_drains_share_failure_transitions_and_skipped_steps_keep_their_state()
    {
        var health = new WeeklyTelegramHealth(TimeProvider.System);
        var log = new Log();
        for (int i = 0; i < 2; i++)
        {
            var cycle = new WeeklyTelegramHealth.Cycle();
            int attempts = 0;
            await WeeklyTelegramProducer.RunCycleAsync((_, _) => Task.FromResult(Array.Empty<WeeklyTelegramSchedule>()),
                (_, _) => throw new Exception(), _ => ++attempts % 3 == 0 ? Task.FromResult(false) : throw new FormatException(Marker),
                cycle, TestContext.Current.CancellationToken);
            Assert.Equal(6, attempts);
            health.Publish(cycle, log);
        }
        Assert.Contains("weekly_telegram_stage_unavailable delivery step=delivery reason=invalid_configuration", Assert.Single(log.Lines));
        health.Publish(new(), log);
        Assert.Equal("delivery", health.Current?.Step);
        health.Publish(new() { Attempted = { "delivery" } }, log);
        Assert.Null(health.Current);
    }
}
