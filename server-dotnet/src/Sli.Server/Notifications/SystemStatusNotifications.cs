using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using NpgsqlTypes;
using Sli.Server.Infrastructure;
using Sli.Server.InstallationSetup;
using Sli.Server.Operations;
using Sli.Server.Storage.Lifecycle;
using static Sli.Server.Operations.OpsJson;

namespace Sli.Server.Notifications;

internal sealed class SystemStatusNotifications(IServiceScopeFactory scopes, TimeProvider clock,
    ILogger<SystemStatusNotifications> logger) : BackgroundService
{
    internal const string EnabledSql = """
        select to_regclass('public.notification_failures681') is not null or exists(select 1 from public.notification_subscriptions s join public.notification_channels c on c.kind=s.channel
            where s.enabled and c.enabled and to_jsonb(s)->>'object_kind'='system_status')
        """;
    internal const string PublishSql = "select public.publish_system_status534(@area,@rows,@observed,@reminder)";
    internal const string AgentsSql = "select * from public.notification_agent_health534";
    internal const string DomainsSql = "select * from public.notification_domains534";
    internal const string StreamsSql = "select * from public.notification_collection_health534(@requested::jsonb)";
    private static readonly TimeSpan StatusInterval = TimeSpan.FromMinutes(1);
    private readonly SystemStatusIncidents agents = new();
    private readonly SystemStatusIncidents storage = new();
    private readonly SystemStatusIncidents workers = new();
    private readonly Dictionary<string, string> published = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTimeOffset?> lastWorkerFailure = new(StringComparer.Ordinal);
    private const string StateFile = "system-status-notification-incidents.json";
    private bool stateLoaded;
    private string? savedState;
    private bool counterRaised;
    private string? workerIncidentSubject;

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(StatusInterval, clock);
        try
        {
            do
            {
                try { await ObserveAsOwnerAsync(timer, ct); }
                catch (Exception) when (!ct.IsCancellationRequested) { logger.LogWarning("system_status_notification_observer_unavailable"); }
            } while (await timer.WaitForNextTickAsync(ct));
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
    }

    private async Task ObserveAsOwnerAsync(PeriodicTimer timer, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var database = scope.ServiceProvider.GetRequiredService<IPostgresConnectionFactory>();
        await using var db = await database.OpenAsync(ct);
        const string lockKey = "hashtextextended('sli.system_status.notification_observer',0)";
        await using var claim = new NpgsqlCommand($"select pg_try_advisory_lock({lockKey})", db);
        if (await claim.ExecuteScalarAsync(ct) is not true) return;
        try
        {
            published.Clear();
            lastWorkerFailure.Clear();
            do
            {
                try
                {
                    await using var observation = scopes.CreateAsyncScope();
                    await ObserveAsync(observation.ServiceProvider, db, ct);
                }
                catch (Exception) when (!ct.IsCancellationRequested && db.State == System.Data.ConnectionState.Open)
                {
                    workers.InterruptRecovery();
                    logger.LogWarning("system_status_notification_cycle_failed");
                }
            } while (await timer.WaitForNextTickAsync(ct));
        }
        finally
        {
            if (db.State == System.Data.ConnectionState.Open)
            {
                await using var release = new NpgsqlCommand($"select pg_advisory_unlock({lockKey})", db);
                await release.ExecuteScalarAsync(CancellationToken.None);
            }
        }
    }

    internal async Task ObserveAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var services = scope.ServiceProvider;
        await using var db = await services.GetRequiredService<IPostgresConnectionFactory>().OpenAsync(ct);
        await ObserveAsync(services, db, ct);
    }

    private async Task ObserveAsync(IServiceProvider services, NpgsqlConnection db, CancellationToken ct)
    {
        await using (var check = new NpgsqlCommand(EnabledSql, db))
            if (await check.ExecuteScalarAsync(ct) is not true)
            {
                published.Clear();
                agents.InterruptRecovery();
                storage.InterruptRecovery();
                workers.InterruptRecovery();
                return;
            }

        var queries = services.GetRequiredService<IOperationsQueries>();
        var operations = services.GetRequiredService<OperationsService>();
        var files = services.GetRequiredService<OperationsFiles>();
        if (!stateLoaded) Restore(files);
        var observed = clock.GetUtcNow();
        if (await AgentProblemsAsync(queries, observed, ct) is { } agentProblems)
            await PublishAsync(db, files, "agents", agents.Observe(agentProblems, observed, StatusInterval), observed, ct);
        else agents.InterruptRecovery();

        var disk = operations.StorageOverview()["storage"];
        if (disk?["status_problems"] is JsonArray diskProblems && disk["places"] is JsonArray places)
        {
            var measured = places.OfType<JsonObject>().Where(row => row["free_bytes"] is not null)
                .Select(row => S(row["place"])).ToHashSet(StringComparer.Ordinal);
            if (S(disk["backup_status"]) == "ok") measured.Add("backup_run");
            await PublishAsync(db, files, "storage", storage.Observe(diskProblems, observed, StatusInterval,
                key => measured.Contains(key) ? new(StatusInterval, observed) : new(StatusInterval, null, Unavailable: true)), observed, ct);
        }
        else storage.InterruptRecovery();

        var workerStatus = await operations.WorkersAsync(ct, includeStatusDetails: false);
        if (workerStatus["status_problems"] is not JsonArray workerProblems)
        {
            workers.InterruptRecovery();
            return;
        }

        var items = ((JsonArray)workerStatus["items"]!).OfType<JsonObject>()
            .ToDictionary(row => S(row["worker_name"]), StringComparer.Ordinal);
        foreach (var component in OperationsService.Components)
        {
            if (component.StatusTitle is not { } title || !items.TryGetValue(component.Name, out var worker)) continue;
            var cycle = WorkerRecovery(worker);
            bool unseenFailure = cycle.LastFailure is { } failure && lastWorkerFailure.TryGetValue(component.Name, out var known)
                && (known is null || failure > known);
            if (cycle.ConsecutiveSuccesses is not null) lastWorkerFailure[component.Name] = cycle.LastFailure;
            if ((unseenFailure && cycle.ConsecutiveSuccesses < 2 || cycle.ConsecutiveSuccesses == 0)
                && !workerProblems.Any(problem => S(problem?["row_key"]) == component.Name))
                workerProblems.Add(new JsonObject { ["row_key"] = component.Name, ["title"] = "worker_failed", ["subject"] = title });
        }
        long? dropped = await operations.NotificationIntentsDroppedAsync(ct);
        if (dropped > 0) counterRaised = true;
        SystemStatusProblems.AddNotificationCounterProblem(workerProblems, dropped);

        var open = workers.Observe(workerProblems, observed, StatusInterval, key =>
        {
            if (key == "notification_counter_unreadable" || key == "notification_delivery" && counterRaised)
                return new(StatusInterval, dropped is not null ? observed : null, Unavailable: dropped is null);
            items.TryGetValue(key, out var worker);
            return WorkerRecovery(worker);
        });
        if (!open.Any(problem => S(problem?["row_key"]) == "notification_delivery")) counterRaised = false;
        var incidents = GroupWorkers(open, ref workerIncidentSubject);
        if (AddUpdates(incidents, "/var/lib/sli-upgrade/incident.json",
                services.GetRequiredService<IConfiguration>().GetValue<bool>("Sli:Notifications:UpdateAvailable")))
            await PublishAsync(db, files, "workers", incidents, observed, ct);
        Save(files);
    }

    internal static bool AddUpdates(JsonArray rows, string path, bool notifyAvailable)
    {
        try
        {
            if (!File.Exists(path)) return true;
            var status = JsonNode.Parse(File.ReadAllBytes(path))!.AsObject();
            foreach (string field in new[] { "failed", "available" })
            {
                if (field == "available" && !notifyAvailable) continue;
                if (status[field] is not JsonValue value || !value.TryGetValue<string>(out var release)
                    || release.Length > 128 || !release.All(c => char.IsAsciiLetterOrDigit(c) || ".+-~".Contains(c))) continue;
                string title = "update_" + field;
                rows.Add(new JsonObject { ["row_key"] = title + ":" + release, ["title"] = title, ["subject"] = release });
            }
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException or InvalidOperationException)
        {
            return false; // An unreadable observation cannot prove recovery.
        }
    }

    internal static SystemStatusRecovery WorkerRecovery(JsonObject? worker)
    {
        var outcome = worker?["cycle_outcome"] as JsonObject;
        var interval = TimeSpan.FromSeconds(Math.Clamp(N(outcome?["interval_seconds"], N(worker?["expected_interval_seconds"], 1)), 1, int.MaxValue));
        if (S(worker?["state"]) != "active") return new(interval, null, Unavailable: true);
        if (outcome is not null)
            return new(interval, Time(outcome["completed_at"]), Time(outcome["last_failure_at"]),
                N(outcome["consecutive_successes"]), Time(outcome["streak_started_at"]));
        string status = S(worker?["status"]), phase = S(worker?["phase"]);
        bool completed = status is "ok" or "success" or "published" or "replayed_existing"
            || status == "idle" && phase is not ("initial_delay" or "lock_busy" or "acquisition_disabled")
            || status == "running" && phase is "production_drain" or "drain";
        return new(interval, completed ? Time(worker?["heartbeat_at"]) : null);
    }

    internal static JsonArray GroupWorkers(JsonArray rows, ref string? workerIncidentSubject)
    {
        // The status page lists the affected services. Overlapping service failures
        // share a notification until every affected service has recovered.
        var service = rows.FirstOrDefault(row => S(row?["title"]) == "worker_failed" && S(row?["row_key"]) != "notification_delivery");
        workerIncidentSubject = service is null ? null : workerIncidentSubject ?? S(service["subject"]);
        var result = new JsonArray(rows.Where(row => S(row?["title"]) != "worker_failed"
            || S(row?["row_key"]) == "notification_delivery").Select(row => row!.DeepClone()).ToArray());
        if (workerIncidentSubject is not null)
            result.Add(new JsonObject { ["row_key"] = "worker_incident", ["title"] = "worker_failed", ["subject"] = workerIncidentSubject });
        return result;
    }

    private void Restore(OperationsFiles files)
    {
        var state = files.Json("data/runtime/" + StateFile);
        try
        {
            agents.Restore(state?["agents"]);
            storage.Restore(state?["storage"]);
            workers.Restore(state?["workers"]);
            counterRaised = B(state?["counter_raised"]);
            workerIncidentSubject = S(state?["worker_subject"], "") is { Length: > 0 } subject ? subject : null;
            // Outcomes recorded while the observer was down must establish recovery again.
            agents.InterruptRecovery();
            storage.InterruptRecovery();
            workers.InterruptRecovery();
        }
        catch (JsonException)
        {
            agents.Restore(null);
            storage.Restore(null);
            workers.Restore(null);
            logger.LogWarning("system_status_incident_state_invalid");
        }
        stateLoaded = true;
    }

    private void Save(OperationsFiles files)
    {
        var state = new JsonObject
        {
            ["agents"] = agents.Snapshot(), ["storage"] = storage.Snapshot(), ["workers"] = workers.Snapshot(),
            ["counter_raised"] = counterRaised, ["worker_subject"] = workerIncidentSubject
        };
        string snapshot = state.ToJsonString();
        if (savedState == snapshot) return;
        try
        {
            new LifecycleFiles(files.DataRoot).Write(StateFile, state);
            savedState = snapshot;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            logger.LogWarning("system_status_incident_state_write_failed");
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
            return AgentIncidents(domains, SetupCollectionHealth.View(agents, streams, observed));
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            return null;
        }
    }

    internal static JsonArray? AgentIncidents(JsonArray? domains, JsonObject health)
    {
        var problems = SystemStatusProblems.Agents(domains, health);
        if (problems is null) return null;
        var items = (health["items"] as JsonArray ?? []).OfType<JsonObject>()
            .ToDictionary(item => S(item["id"]), StringComparer.OrdinalIgnoreCase);
        foreach (var row in problems.OfType<JsonObject>())
        {
            if (!items.TryGetValue(S(row["row_key"]), out var agent)) continue;
            var details = new JsonObject { ["name"] = S(row["subject"]) };
            row["object"] = NotificationMessage.Line(S(row["subject"]), 160);
            row["domains"] = agent["domains"]?.DeepClone();
            if (S(row["title"]) == "agent_offline")
                details["last_seen"] = agent["last_seen"]?.DeepClone();
            else
            {
                var failed = new JsonArray();
                foreach (var module in (agent["modules"] as JsonArray ?? []).OfType<JsonObject>())
                {
                    string id = S(module["module_id"]);
                    if (id is not ("sli.windows.ad-dc" or "sli.ad-snapshot" or "sli.gpo-snapshot")) continue;
                    foreach (var channel in (module["channels"] as JsonArray ?? []).OfType<JsonObject>())
                        if (S(channel["state"]) == "error")
                            failed.Add(new JsonObject { ["module"] = id, ["channel"] = NotificationMessage.Line(S(channel["channel"]), 80) });
                }
                details["failed"] = failed;
            }
            row["subject"] = details.ToJsonString();
        }
        return problems;
    }

    private async Task PublishAsync(NpgsqlConnection db, OperationsFiles files, string area, JsonArray problems,
        DateTimeOffset observed, CancellationToken ct)
    {
        string rows = problems.ToJsonString();
        if (problems.Count == 0 && published.TryGetValue(area, out var previous) && previous == rows) return;
        Save(files);
        await using var command = new NpgsqlCommand(PublishSql, db);
        command.Parameters.AddWithValue("area", area);
        command.Parameters.AddWithValue("rows", NpgsqlDbType.Jsonb, rows);
        command.Parameters.AddWithValue("observed", observed);
        command.Parameters.AddWithValue("reminder", ProblemNotification.ResumptionInterval);
        await command.ExecuteScalarAsync(ct);
        published[area] = rows;
    }
}
