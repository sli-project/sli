using System.Globalization;
using Microsoft.Extensions.Primitives;
using Sli.Server.Access;
using Sli.Server.Auth;
using Sli.Server.Infrastructure;
using Sli.Server.Storage.EventReports;
using Sli.Server.Workstations;

namespace Sli.Server.Reporting.V2;

internal sealed class JournalWarmupService(IServiceScopeFactory scopes, IHostApplicationLifetime lifetime,
    TimeProvider clock, ILogger<JournalWarmupService> logger) : BackgroundService
{
    internal static async Task WarmCardAndQueueAsync(IReportDatabase database, DateTimeOffset now, CancellationToken ct)
    {
        // Populate a pooled backend's relation and index descriptors.
        // Never cache a user's rows, scope or query plans.
        await using var db = await database.OpenAsync(false, ct);
        await db.QueryAsync("set local jit=off; set local constraint_exclusion=off; set local statement_timeout='5000ms'", [], ct);
        // Today and the preceding fifteen UTC days, independent of retention.
        var start = new DateTimeOffset(now.UtcDateTime.Date.AddDays(-15), TimeSpan.Zero);
        // Touch a bounded prefix of each logon index. Only constants cross
        // the database boundary, even on a busy installation.
        await db.QueryAsync("set local enable_seqscan=off; set local enable_bitmapscan=off", [], ct);
        const string logons = """
            select 1 from event_hot
            where time_created_utc>=@p0 and time_created_utc<@p1
                and method#>>'{$origin,plugin_id}'='sli.workstations'
                and method->>'$channel'='Security' and event_kind in (4624,4625)
            """;
        const string local = "public.ws_card_local653(event_kind,method,fields,outcome,source)";
        await db.QueryAsync($"""
            ({logons} and {local} offset 32767 limit 1)
            union all
            ({logons} and not {local} offset 1023 limit 1)
            """, [start, now], ct);
        await db.QueryAsync("set local enable_seqscan=default; set local enable_bitmapscan=default", [], ct);
        await db.QueryAsync("""
            explain (costs off) select 1 from event_cold_facts
            where time_created_utc>=@p0 and time_created_utc<@p1
                and method#>>'{$origin,plugin_id}'='sli.workstations'
                and method->>'$channel'='Security' and event_kind=6416 limit 1
            """, [start, now], ct);
        await db.QueryAsync("""
            select 1 from workstation_program_daily562 where day>=@p0 offset 4095 limit 1
            """, [DateOnly.FromDateTime(start.UtcDateTime)], ct);
        await db.QueryAsync("""
            explain (costs off) select 1 from workstation_hardware_latest465 i
            join workstation_hardware_changes465 c using(server_id,domain_id,source_id)
            where c.observed_at>=@p0 and c.observed_at<@p1 limit 1
            """, [start, now], ct);
        await db.QueryAsync("explain (costs off) " + WorkstationWorkspaceReader.Population + " select * from bound limit 1", [], ct);
        await db.QueryAsync("explain (costs off) select id from problem_queue_visible543 limit 1", [], ct);
        await db.CommitAsync(ct);
        _ = WorkstationActivity.Rank([], now, now, "").ToJson();
    }

    internal static async Task WarmFleetAsync(IPostgresConnectionFactory connections, DateTimeOffset now,
        DateTimeOffset boundary, CancellationToken ct)
    {
        await using var db = await connections.OpenAsync(ct);
        await using var tx = await db.BeginTransactionAsync(System.Data.IsolationLevel.RepeatableRead, ct);
        await Ws.Exec(db, """
            set transaction read only; set local statement_timeout='5000ms'; set local jit=off;
            set local constraint_exclusion=off; set local time zone 'UTC'
            """, ct);
        // Planning opens the partition and index descriptors on this backend.
        // No user scope, event rows or prepared plans survive the transaction.
        // The first launch of a program can predate the requested seven days.
        await Ws.Exec(db, """
            explain (costs off) select 1 from event_hot where event_kind=4688
            union all select 1 from event_cold_facts where event_kind=4688
            union all select 1 from event_cold_daily where event_kind=4624
            """, ct);
        await Ws.Exec(db, "explain (costs off) " + WorkstationWorkspaceReader.Population + " select * from bound limit 1", ct);
        await using var cmd = new Npgsql.NpgsqlCommand("explain (costs off) " + WorkstationControlsReader.EventSql, db, tx);
        cmd.Parameters.AddWithValue("scopes", NpgsqlTypes.NpgsqlDbType.Jsonb, "[]");
        cmd.Parameters.AddWithValue("from", now.AddDays(-7));
        cmd.Parameters.AddWithValue("to", now);
        cmd.Parameters.AddWithValue("boundary", boundary);
        await cmd.ExecuteNonQueryAsync(ct);
        await tx.CommitAsync(ct);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var registration = lifetime.ApplicationStarted.Register(() => started.TrySetResult());
        await started.Task.WaitAsync(stoppingToken);
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var services = scope.ServiceProvider;
            var database = services.GetRequiredService<IReportDatabase>();
            try { await WarmCardAndQueueAsync(database, clock.GetUtcNow(), stoppingToken); }
            catch (Exception) when (!stoppingToken.IsCancellationRequested)
            {
                logger.LogWarning("workstation_card_and_queue_warmup_failed");
            }
            // Fleet and controls open independent connections on the first visit.
            try
            {
                var connections = services.GetRequiredService<IPostgresConnectionFactory>();
                var boundary = EventReadService.ShortBoundary(services.GetService<IConfiguration>());
                var stamp = clock.GetUtcNow();
                await Task.WhenAll(WarmFleetAsync(connections, stamp, boundary, stoppingToken),
                    WarmFleetAsync(connections, stamp, boundary, stoppingToken));
            }
            catch (Exception) when (!stoppingToken.IsCancellationRequested)
            {
                logger.LogWarning("workstation_fleet_warmup_failed");
            }
            long[] domains;
            await using (var db = await database.OpenAsync(false, stoppingToken))
                domains = (await db.QueryAsync("select id from domains where not is_archived order by id", [], stoppingToken))
                    .Select(row => row.Number("id")).ToArray();
            if (domains.Length == 0) return;

            // Use only installed viewer grants, without a session or any user's identity.
            var principal = new Principal("warmup", 0, "viewer");
            var facts = await services.GetRequiredService<IAccessFactsRepository>().LoadAsync(principal, stoppingToken);
            var access = new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
            var definition = services.GetRequiredService<IReportDefinitionRegistry>().Get("events.journal")!;
            var grant = access.Reports.FirstOrDefault(r => r.ReportKey == definition.AccessKey && r.Allowed);
            if (grant is null) return;
            var projection = new ReportAccess(definition, access);
            var catalog = services.GetRequiredService<IReportCatalogProvider>().Capture();
            var rule = catalog.Rules.Single(r => r.RegistryKey == definition.Key && r.ReportKey == definition.AccessKey);
            var reader = services.GetRequiredService<ReportV2Dispatcher>().Resolve(rule);
            if (reader is null) return;

            foreach (long domain in domains)
            {
                stoppingToken.ThrowIfCancellationRequested();
                try
                {
                    var query = new QueryCollection(new Dictionary<string, StringValues>
                    {
                        ["domain"] = domain.ToString(CultureInfo.InvariantCulture),
                        ["period"] = "24h", ["view"] = "all", ["collapse"] = "on"
                    });
                    var now = clock.GetUtcNow();
                    var (parameters, paging) = ReportParameters.Parse(projection.VisibleDefinition(), query, now);
                    projection.Validate(query, paging.Tab, paging.Sort, false);
                    var context = new ReportQueryContext(definition, access, principal, parameters, paging,
                        projection.Restrict(parameters), null, "view", projection.FieldsAllowed, grant.Grants) { RequestTime = now };
                    var payload = projection.Project(await reader.QueryAsync(context, stoppingToken), false);
                    EventsJournalReader.Localize(payload, false);
                    _ = ReportPresentation.Apply(payload, false);
                }
                catch (Exception) when (!stoppingToken.IsCancellationRequested)
                {
                    logger.LogWarning("journal_domain_warmup_failed");
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { }
        catch (Exception) { logger.LogWarning("journal_warmup_failed"); }
    }
}
