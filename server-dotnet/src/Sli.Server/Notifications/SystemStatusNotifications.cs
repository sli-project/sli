using System.Text.Json.Nodes;
using Npgsql;
using NpgsqlTypes;
using Sli.Server.Infrastructure;
using Sli.Server.InstallationSetup;
using Sli.Server.Operations;

namespace Sli.Server.Notifications;

internal sealed class SystemStatusNotifications(IServiceScopeFactory scopes, TimeProvider clock,
    ILogger<SystemStatusNotifications> logger) : BackgroundService
{
    internal const string EnabledSql = """
        select exists(select 1 from public.notification_subscriptions s join public.notification_channels c on c.kind=s.channel
            where s.enabled and c.enabled and to_jsonb(s)->>'object_kind'='system_status')
        """;
    internal const string PublishSql = "select public.publish_system_status534(@area,@rows,@observed,@reminder)";
    internal const string AgentsSql = "select * from public.notification_agent_health534";
    internal const string DomainsSql = "select * from public.notification_domains534";
    internal const string StreamsSql = "select * from public.notification_collection_health534(@requested::jsonb)";

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1), clock);
        do
        {
            try { await ObserveAsync(ct); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
            catch (Exception) { logger.LogWarning("system_status_notification_cycle_failed"); }
        } while (await timer.WaitForNextTickAsync(ct));
    }

    internal async Task ObserveAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var services = scope.ServiceProvider;
        var database = services.GetRequiredService<IPostgresConnectionFactory>();
        await using (var db = await database.OpenAsync(ct))
        await using (var check = new NpgsqlCommand(EnabledSql, db))
            if (await check.ExecuteScalarAsync(ct) is not true) return;

        var queries = services.GetRequiredService<IOperationsQueries>();
        var operations = services.GetRequiredService<OperationsService>();
        var observed = clock.GetUtcNow();
        await PublishAsync(database, "agents", await AgentProblemsAsync(queries, observed, ct), observed, ct);
        await PublishAsync(database, "storage", operations.StorageOverview()["storage"]?["status_problems"] as JsonArray, observed, ct);
        var workers = await operations.WorkersAsync(ct, includeStatusDetails: false);
        if (workers["status_problems"] is JsonArray workerProblems)
        {
            SystemStatusProblems.AddNotificationCounterProblem(workerProblems, await operations.NotificationIntentsDroppedAsync(ct));
            await PublishAsync(database, "workers", workerProblems, observed, ct);
        }
    }

    private static async Task<JsonArray?> AgentProblemsAsync(IOperationsQueries queries, DateTimeOffset observed, CancellationToken ct)
    {
        try
        {
            var agents = await queries.ReadAsync(AgentsSql, ct);
            var domains = await queries.ReadAsync(DomainsSql, ct);
            var requested = SetupCollectionHealth.Requested(agents);
            var streams = requested.Count == 0 ? new JsonArray()
                : await queries.ReadAsync(StreamsSql, ct, ("requested", requested.ToJsonString()));
            return SystemStatusProblems.Agents(domains, SetupCollectionHealth.View(agents, streams, observed));
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            return null;
        }
    }

    private static async Task PublishAsync(IPostgresConnectionFactory database, string area, JsonArray? problems,
        DateTimeOffset observed, CancellationToken ct)
    {
        if (problems is null) return;
        await using var db = await database.OpenAsync(ct);
        await using var command = new NpgsqlCommand(PublishSql, db);
        command.Parameters.AddWithValue("area", area);
        command.Parameters.AddWithValue("rows", NpgsqlDbType.Jsonb, problems.ToJsonString());
        command.Parameters.AddWithValue("observed", observed);
        command.Parameters.AddWithValue("reminder", ProblemNotification.ResumptionInterval);
        await command.ExecuteScalarAsync(ct);
    }
}
