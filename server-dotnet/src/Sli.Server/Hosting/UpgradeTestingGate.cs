using Sli.Server.Domains;

namespace Sli.Server.Hosting;

// A candidate release is health-tested before the upgrade is durably committed.
// Until then a rollback restores the pre-upgrade checkpoint, so anything an
// agent writes now would be lost after the agent has already deleted its copy.
// Agents get a retryable 503 and keep their queue.
public static class UpgradeTestingGate
{
    public const string Setting = "SLI_NATIVE_UPGRADE_TESTING";

    public static bool Active(IConfiguration configuration) => configuration[Setting] == "1";

    public static bool IsAgentWrite(HttpRequest request)
    {
        if (HttpMethods.IsGet(request.Method) || HttpMethods.IsHead(request.Method) || HttpMethods.IsOptions(request.Method)) return false;
        string path = request.Path.Value ?? "";
        const string prefix = "/api/v1/agent";
        return path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
            && (path.Length == prefix.Length || path[prefix.Length] == '/');
    }

    public static IApplicationBuilder UseUpgradeTestingGate(this IApplicationBuilder app, IConfiguration configuration)
    {
        if (!Active(configuration)) return app;
        return app.Use(async (context, next) =>
        {
            if (!IsAgentWrite(context.Request)) { await next(context); return; }
            context.Response.Headers.RetryAfter = "30";
            context.Response.Headers.CacheControl = "no-store";
            await DomainHttp.WriteAsync(context, new { error = "upgrade_in_progress" }, StatusCodes.Status503ServiceUnavailable, context.RequestAborted);
        });
    }
}
