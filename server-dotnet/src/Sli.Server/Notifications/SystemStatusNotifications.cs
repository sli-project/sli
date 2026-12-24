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
    private readonly Dictionary<string, string> agentErrors = new(StringComparer.Ordinal);
    private (string Source, string Type, string? SqlState)? agentReadError;
    private readonly SystemStatusIncidents storage = new();
    private readonly SystemStatusIncidents workers = new();
    private readonly Dictionary<string, string> published = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTimeOffset?> lastWorkerFailure = new(StringComparer.Ordinal);
    private const string StateFile = "system-status-notification-incidents.json";
    private DateTimeOffset listeningSince;
    private DateTimeOffset? previousObservation;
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

    internal void BeginObservation(DateTimeOffset observed)
    {
        if (previousObservation is null || observed - previousObservation.Value > 3 * StatusInterval)
            listeningSince = observed;
        previousObservation = observed;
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
        BeginObservation(observed);
        if (await AgentProblemsAsync(queries, observed, ct) is { } agentProblems)
            await PublishAsync(db, files, "agents", agentProblems, observed, ct);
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

        long? dropped = await operations.NotificationIntentsDroppedAsync(ct);
        var incidents = ObserveWorkers(workerStatus["items"]!.AsArray(), workerProblems, observed, dropped);
        if (AddUpdates(incidents, "/var/lib/sli-upgrade/incident.json",
                services.GetRequiredService<IConfiguration>().GetValue<bool>("Sli:Notifications:UpdateAvailable")))
            await PublishAsync(db, files, "workers", incidents, observed, ct);
        Save(files);
    }

    internal JsonArray ObserveWorkers(JsonArray rows, JsonArray workerProblems, DateTimeOffset observed, long? dropped)
    {
        var items = rows.OfType<JsonObject>()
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
        if (observed - listeningSince < TimeSpan.FromSeconds(SetupCollectionHealth.ContactBudgetSeconds(60)))
        {
            for (int i = workerProblems.Count - 1; i >= 0; i--)
            {
                var problem = workerProblems[i];
                string key = S(problem?["row_key"]);
                if (S(problem?["title"]) == "worker_failed" && key != "notification_delivery" && !workers.IsOpen(key))
                    workerProblems.RemoveAt(i);
            }
        }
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
        return GroupWorkers(open, ref workerIncidentSubject);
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

    private async Task<JsonArray?> AgentProblemsAsync(IOperationsQueries queries, DateTimeOffset observed, CancellationToken ct)
    {
        string source = "agents";
        var unavailable = new HashSet<string>(StringComparer.Ordinal);
        void Invalid(string id, Exception error)
        {
            unavailable.Add(id);
            string type = error.GetType().Name;
            if (agentErrors.TryGetValue(id, out var previous) && previous == type) return;
            agentErrors[id] = type;
            logger.LogWarning("system_status_agent_unavailable {AgentId} {ErrorType}", id, type);
        }

        try
        {
            var rows = await queries.ReadAsync(AgentsSql, ct);
            source = "domains";
            var domains = await queries.ReadAsync(DomainsSql, ct);
            var candidates = new List<(string Id, JsonArray Agent)>();
            var requested = new JsonArray();
            foreach (var row in rows.OfType<JsonObject>())
            {
                string id = S(row["id"]);
                try
                {
                    var modules = row["assigned_modules"] as JsonArray ?? [];
                    var visible = A(modules.OfType<JsonObject>().Where(m => SystemStatusProblems.SourceModules.Contains(S(m["module_id"]))));
                    if (modules.Count > 0 && visible.Count == 0) continue;
                    row["assigned_modules"] = visible;
                    var agent = new JsonArray(row.DeepClone());
                    foreach (var request in SetupCollectionHealth.Requested(agent)) requested.Add(request?.DeepClone());
                    candidates.Add((id, agent));
                }
                catch (Exception error) when (!ct.IsCancellationRequested) { Invalid(id, error); }
            }

            source = "streams";
            var streams = requested.Count == 0 ? new JsonArray()
                : await queries.ReadAsync(StreamsSql, ct, ("requested", requested.ToJsonString()));
            agentReadError = null;
            var byAgent = streams.OfType<JsonObject>().ToLookup(s => S(s["agent_id"]));
            var problems = new JsonArray();
            foreach (var (id, agent) in candidates)
            {
                try
                {
                    var health = SetupCollectionHealth.View(agent, A(byAgent[id]), observed);
                    var incidents = AgentIncidents(domains, health);
                    if (incidents is null) return null;
                    var interval = N(agent[0]?["collection_policy"]?["interval_seconds"], 60);
                    foreach (var incident in incidents.OfType<JsonObject>())
                    {
                        if (observed - listeningSince <= TimeSpan.FromSeconds(SetupCollectionHealth.ContactBudgetSeconds(interval))
                            && AgeOnly(incident, health))
                            unavailable.Add(id);
                        else problems.Add(incident.DeepClone());
                    }
                }
                catch (Exception error) when (!ct.IsCancellationRequested) { Invalid(id, error); }
            }
            foreach (string id in agentErrors.Keys.Where(id => !unavailable.Contains(id)).ToArray()) agentErrors.Remove(id);
            return agents.Observe(problems, observed, StatusInterval,
                id => new(StatusInterval, observed, Unavailable: unavailable.Contains(id)));
        }
        catch (Exception error) when (!ct.IsCancellationRequested)
        {
            var reason = (source, error.GetType().Name, (error as PostgresException)?.SqlState);
            if (agentReadError != reason)
                logger.LogWarning("system_status_agent_read_failed {Source} {ErrorType} {SqlState}", source, reason.Name, reason.SqlState);
            agentReadError = reason;
            return null;
        }
    }

    internal static bool AgeOnly(JsonObject incident, JsonObject health)
    {
        if (S(incident["title"]) == "agent_offline") return true;
        if (S(incident["title"]) != "collection_failed") return false;
        // AgentProblemsAsync builds one health view per agent, limited to source modules.
        return health["items"]!.AsArray().SelectMany(agent => agent!["modules"]!.AsArray())
            .SelectMany(module => module!["channels"]!.AsArray())
            .Where(channel => S(channel!["state"]) == "error")
            .All(channel => S(channel!["failure_reason"]) is "packet_missing" or "packet_stale" or "import_overdue");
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
                    if (!SystemStatusProblems.SourceModules.Contains(id)) continue;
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
