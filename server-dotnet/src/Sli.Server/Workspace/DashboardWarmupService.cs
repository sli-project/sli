using Sli.Server.Operations;

namespace Sli.Server.Workspace;

// BackgroundService runs off the startup path. Optional cache warmup must not
// delay HTTP startup or make an unavailable component stop the server.
public sealed class DashboardWarmupService(OperationsFiles files, TimeProvider time,
    ILogger<DashboardWarmupService> logger) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try { _ = files.RuntimeStorage(false, time.GetUtcNow()); }
        catch { logger.LogWarning("system_health_storage_warmup_failed"); }
        return Task.CompletedTask;
    }
}
