using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;
using Sli.Server.Access;
using Sli.Server.Access.Administration;
using Sli.Server.Auth;
using Sli.Server.Domains;
using Sli.Server.Infrastructure;

namespace Sli.Server.Notifications;

internal sealed record WeeklyTelegramDomain(long Id, string Name);

internal interface IWeeklyTelegramBinding
{
    Task<Guid?> CurrentAsync(long user, CancellationToken ct, Action<string>? fail = null);
    Task<WeeklyTelegramBindingLease?> HoldAsync(long user, CancellationToken ct, Action<string>? fail = null);
}

internal sealed class WeeklyTelegramBindingReader(INotificationSetupClient setup) : IWeeklyTelegramBinding
{
    public Task<WeeklyTelegramBindingLease?> HoldAsync(long user, CancellationToken ct, Action<string>? fail = null) => setup.HoldWeeklyAsync(user, ct, fail);
    public async Task<Guid?> CurrentAsync(long user, CancellationToken ct, Action<string>? fail = null)
    {
        try
        {
            var response = await setup.RequestAsync("weekly_binding", user, new(), ct);
            return NotificationSetupClient.WeeklyRevision(response, fail);
        }
        catch (NotificationException) { fail?.Invoke("helper_unavailable"); return null; }
    }
}

internal sealed class WeeklyTelegramAuthorization(IPostgresConnectionFactory database, IHomeSummaryAccess reports)
{
    internal async Task<WeeklyTelegramDomain[]> PermittedDomainsAsync(Principal actor, CancellationToken ct)
    {
        IReadOnlyList<HomeReport> allowed;
        try { allowed = await reports.LoadWeeklyAsync(actor, ct); }
        catch (HomeQueryException error) when (error.Status == 403) { return []; }
        await using var db = await database.OpenAsync(ct);
        await using var read = new Npgsql.NpgsqlCommand("select id,fqdn from public.domains where not is_archived order by fqdn,id", db);
        await using var rows = await read.ExecuteReaderAsync(ct);
        var domains = new List<WeeklyTelegramDomain>();
        while (await rows.ReadAsync(ct))
        {
            long id = rows.GetInt64(0);
            if (HomeWeeklyReview.PrintedSections(allowed, id) != WeeklyReviewSections.None) domains.Add(new(id, rows.GetString(1)));
        }
        return domains.ToArray();
    }
    internal async Task<(Principal? Actor, WeeklyReviewSections Sections)> ReadAsync(long user, long domain, CancellationToken ct)
    {
        var actor = await new AccessReadService(database).FindUserAsync(user, ct);
        if (actor?.Role != "admin") return (null, WeeklyReviewSections.None);
        var authority = await ReportScheduleAuthority.LoadAsync(database, user, ct);
        if (authority is null || !ReportScheduleAccess.Configure(authority, "configure_channel")) return (null, WeeklyReviewSections.None);
        await using var db = await database.OpenAsync(ct);
        await using var check = new Npgsql.NpgsqlCommand("select exists(select 1 from public.domains where id=@id and not is_archived)", db);
        check.Parameters.AddWithValue("id", domain);
        if (await check.ExecuteScalarAsync(ct) is not true) return (null, WeeklyReviewSections.None);
        try { return (actor, HomeWeeklyReview.PrintedSections(await reports.LoadWeeklyAsync(actor, ct), domain)); }
        catch (HomeQueryException error) when (error.Status == 403) { return (null, WeeklyReviewSections.None); }
    }
}

internal sealed class WeeklyTelegramService(WeeklyTelegramStore store, WeeklyTelegramAuthorization authorization, IWeeklyTelegramBinding bindings,
    HomeSummaryService home, TimeProvider clock)
{
    internal async Task<WeeklyTelegramSchedule> ConfigureAsync(long owner, WeeklyTelegramInput input, CancellationToken ct)
    {
        if (!input.Enabled) throw new ReportScheduleException("invalid_notification_request");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        await using var binding = await bindings.HoldAsync(owner, deadline.Token)
            ?? throw new ReportScheduleException("weekly_telegram_binding_unavailable");
        var access = await authorization.ReadAsync(owner, input.Domain, deadline.Token);
        if (access.Sections == WeeklyReviewSections.None) throw new ReportScheduleException("notifications_access_denied");
        return await store.SaveAsync(owner, input, binding.Revision, clock.GetUtcNow(), deadline.Token);
    }

    internal async Task<string> StatusAsync(WeeklyTelegramSchedule schedule, CancellationToken ct)
    {
        if (!schedule.Input.Enabled) return "disabled";
        if (!await store.IsCurrentAsync(schedule, ct) || await bindings.CurrentAsync(schedule.Owner, ct) != schedule.BindingRevision)
            return "binding_unavailable";
        return (await authorization.ReadAsync(schedule.Owner, schedule.Input.Domain, ct)).Sections == WeeklyReviewSections.None ? "denied" : "enabled";
    }

    internal async Task<bool> ProduceAsync(WeeklyTelegramSchedule schedule, CancellationToken ct, Action<string>? fail = null)
    {
        var now = clock.GetUtcNow();
        if (schedule.Due(now) is not { } window || await store.AlreadyEnqueuedAsync(schedule.Owner, window.Slot, ct)
            || !await store.IsCurrentAsync(schedule, ct) || await bindings.CurrentAsync(schedule.Owner, ct, fail) != schedule.BindingRevision) return false;
        var (actor, allowed) = await authorization.ReadAsync(schedule.Owner, schedule.Input.Domain, ct);
        if (actor is null || allowed == WeeklyReviewSections.None) return false;

        var query = HomeSummaryQuery.Parse(new QueryCollection(new Dictionary<string, StringValues> { ["contract"] = "v5",
            ["section"] = "weekly-print", ["domain_id"] = schedule.Input.Domain.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["tz"] = schedule.Input.Timezone }), window.Slot) with { Now = now, Current = window.Period, Language = schedule.Input.Language };
        var review = await home.BuildAsync(actor, query, ct);
        var summary = WeeklyTelegramSummary.FromReview(review);
        if (summary.Sections == WeeklyReviewSections.None || (summary.Sections & allowed) != summary.Sections) return false;
        // Materializing the report may take time. Revalidate before publishing the immutable projection.
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        budget.CancelAfter(TimeSpan.FromSeconds(5));
        await using var binding = await bindings.HoldAsync(schedule.Owner, budget.Token, fail);
        if (binding?.Revision != schedule.BindingRevision) return false;
        var fresh = await authorization.ReadAsync(schedule.Owner, schedule.Input.Domain, budget.Token);
        if ((summary.Sections & fresh.Sections) != summary.Sections) return false;
        return await store.EnqueueAsync(schedule, window.Slot, window.Period, summary, budget.Token);
    }
}

internal sealed class WeeklyTelegramProducer(IServiceScopeFactory scopes, WeeklyTelegramHealth health, ILogger<WeeklyTelegramProducer> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
                await TickAsync(stoppingToken, Environment.GetEnvironmentVariable("SLI_NATIVE_UPGRADE_TESTING") == "1");
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { }
    }

    internal async Task TickAsync(CancellationToken ct, bool upgrading = false)
    {
        if (upgrading || ct.IsCancellationRequested) return;
        var cycle = health.BeginCycle();
        string step = "scope_create";
        try
        {
            cycle.Attempted.Add(step);
            await using var scope = scopes.CreateAsyncScope();
            try
            {
                cycle.Attempted.Add(step = "store_resolve");
                var store = scope.ServiceProvider.GetRequiredService<WeeklyTelegramStore>();
                cycle.Attempted.Add(step = "readiness");
                if (!await store.IsReadyAsync(ct)) return;
                cycle.Attempted.Add(step = "work_check");
                if (!await store.HasWorkAsync(ct)) return;
                cycle.Attempted.Add(step = "producer_resolve");
                var producer = scope.ServiceProvider.GetRequiredService<WeeklyTelegramService>();
                cycle.Attempted.Add(step = "delivery_resolve");
                var delivery = scope.ServiceProvider.GetRequiredService<WeeklyTelegramDelivery>();
                await RunCycleAsync(store.ScanAsync,
                    (schedule, token) => producer.ProduceAsync(schedule, token, cause => cycle.Fail("schedule", cause)),
                    token => delivery.ProcessAsync(token, cause => cycle.Fail("delivery", cause)), cycle, ct);
            }
            catch (Exception error) when (!ct.IsCancellationRequested) { cycle.Fail(step, error); }
            finally { cycle.Attempted.Add(step = "scope_dispose"); }
        }
        catch (Exception error) when (!ct.IsCancellationRequested) { cycle.Fail(step, error); }
        finally
        {
            if (!ct.IsCancellationRequested) health.Publish(cycle, logger);
        }
    }

    internal static async Task RunCycleAsync(Func<long, CancellationToken, Task<WeeklyTelegramSchedule[]>> scan,
        Func<WeeklyTelegramSchedule, CancellationToken, Task<bool>> produce, Func<CancellationToken, Task<bool>> deliver,
        WeeklyTelegramHealth.Cycle cycle, CancellationToken ct)
    {
        int attempts = 16;
        await DrainAsync();
        try
        {
            cycle.Attempted.Add("scan");
            long after = 0;
            while (await scan(after, ct) is { Length: > 0 } schedules)
            {
                foreach (var schedule in schedules)
                {
                    ct.ThrowIfCancellationRequested();
                    using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    deadline.CancelAfter(TimeSpan.FromSeconds(30));
                    cycle.Attempted.Add("schedule");
                    try { await produce(schedule, deadline.Token); }
                    catch (Exception error) when (!ct.IsCancellationRequested) { cycle.Fail("schedule", error); }
                }
                after = schedules[^1].Owner;
            }
        }
        catch (Exception error) when (!ct.IsCancellationRequested) { cycle.Fail("scan", error); }
        await DrainAsync();

        async Task DrainAsync()
        {
            while (attempts-- > 0)
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    if (!await deliver(ct)) break;
                    cycle.Attempted.Add("delivery");
                }
                catch (Exception error) when (!ct.IsCancellationRequested) { cycle.Fail("delivery", error); }
            }
        }
    }
}
