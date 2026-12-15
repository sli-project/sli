using System.Globalization;
using Microsoft.Extensions.Primitives;
using Sli.Server.Access;
using Sli.Server.Auth;

namespace Sli.Server.Reporting.V2;

internal sealed class JournalWarmupService(IServiceScopeFactory scopes, IHostApplicationLifetime lifetime,
    TimeProvider clock, ILogger<JournalWarmupService> logger) : BackgroundService
{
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
