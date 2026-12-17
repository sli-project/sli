using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http.Features;
using Sli.Agent.Core;
using Sli.Server.Agents.Certificates;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Registry;
using Sli.Server.Agents.Updates;
using Sli.Server.Auth.Lifecycle;
using Sli.Server.Domains;
using Sli.Server.Hosting;
using Sli.Server.Infrastructure;
namespace Sli.Server.Agents;

public static class AgentUpdateEndpoints
{
    public static IServiceCollection AddAgentUpdates(this IServiceCollection services)
    {services.AddScoped<AgentUpdateService>();services.AddSingleton<AgentPackageCache>();return services;}
    public static IEndpointRouteBuilder MapAgentUpdateEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/api/v1/agent/package",c=>HandleAsync(c,false));
        endpoints.MapPost("/api/v1/agent/update-result",c=>HandleAsync(c,true));return endpoints;
    }
    internal static async Task HandleAsync(HttpContext context,bool report)
    {
        var ct=context.RequestAborted;string route=report?"/api/v1/agent/update-result":"/api/v1/agent/package";
        string raw=(context.Features.Get<IHttpRequestFeature>()?.RawTarget ?? context.Request.Path.Value ?? "").Split('?',2)[0];
        if(raw!=route){await DomainHttp.WriteAsync(context,new { error="not_implemented" },501,ct);return;}
        JsonObject? body=null;
        try {if(report){using var document=await AuthJsonBody.ReadAsync(context,ct);body=AgentClientJson.FromElement(document.RootElement)!.AsObject();}}
        catch(AuthInputException error){await DomainHttp.WriteAsync(context,new { error=error.Code },error.StatusCode,ct);return;}
        context.Response.Headers.CacheControl="no-store";
        try {
            var peer=context.Request.IsHttps?await context.Connection.GetClientCertificateAsync(ct):null;
            if(peer is null || context.RequestServices.GetService<AgentTlsTrust>() is null)throw new AgentCertificateException("agent_mtls_required",401);
            var services=context.RequestServices;
            if (!report)
            {
                await SendPackageAsync(context, peer, ct);
                return;
            }
            await using var db=await services.GetRequiredService<IPostgresConnectionFactory>().OpenAsync(ct);
            await using var tx=await db.BeginTransactionAsync(ct);
            await AgentClientControlService.LockUpdateWavesAsync(db,tx,ct);
            var agent=await services.GetRequiredService<AgentIdentityService>().AuthenticateAsync(db,tx,peer,false,ct);
            var service=services.GetRequiredService<AgentUpdateService>();
            var agentClock = AgentUpdateInput.ReadAgentClock(context.Request.Headers[AgentHttpClient.AgentClockHeader].ToString());
            var result=await service.ReportAsync(db,tx,agent,body!,ct,agentClock);await tx.CommitAsync(ct);await DomainHttp.WriteAsync(context,result,200,ct);
        }
        catch(AgentCertificateException error){await DomainHttp.WriteAsync(context,new { error=error.Code },error.Status,ct);}
        catch(AgentControlException error){await DomainHttp.WriteAsync(context,new { error=error.Message },error.Status,ct);}
        catch(OperationCanceledException) when(ct.IsCancellationRequested){}
        catch(Exception) when(!context.Response.HasStarted){context.Response.ContentLength=null;await DomainHttp.WriteAsync(context,new { error="agent_service_unavailable" },503,ct);}
    }

    private static async Task SendPackageAsync(HttpContext context, X509Certificate2 peer, CancellationToken ct)
    {
        var services = context.RequestServices;
        var connections = services.GetRequiredService<IPostgresConnectionFactory>();
        var identity = services.GetRequiredService<AgentIdentityService>();
        var logger = services.GetRequiredService<ILogger<AgentUpdateService>>();
        var watch = new Stopwatch();
        await using var db = await connections.OpenAsync(ct);
        string digest;
        // Authenticate before parsing the query. Roll back the preliminary last_seen
        // change and release the registry rows before waiting for a shared file.
        await using (var tx = await db.BeginTransactionAsync(ct))
        {
            var agent = await identity.AuthenticateAsync(db, tx, peer, false, ct);
            digest = AgentUpdateInput.PackageQuery(context.Request.QueryString.Value ?? "");
            await AgentUpdateService.AssignedContentTypeAsync(db, tx, agent, digest, ct);
            await tx.RollbackAsync(ct);
        }

        watch.Start();
        await using var content = await services.GetRequiredService<AgentPackageCache>().OpenAsync(db, digest, ct);
        double prepareMs = watch.Elapsed.TotalMilliseconds;
        string contentType;
        double waitMs;
        await using (var tx = await db.BeginTransactionAsync(ct))
        {
            watch.Restart();
            await AgentClientControlService.LockUpdateWavesAsync(db, tx, ct);
            waitMs = watch.Elapsed.TotalMilliseconds;
            var agent = await identity.AuthenticateAsync(db, tx, peer, false, ct);
            contentType = await AgentUpdateService.AssignedContentTypeAsync(db, tx, agent, digest, ct);
            await AgentUpdateService.RecordIssueAsync(db, tx, agent, digest, contentType, ct);
            await tx.CommitAsync(ct);
        }
        await db.CloseAsync();

        // Range and conditional headers never change the assigned, full response.
        ct.ThrowIfCancellationRequested();
        context.Response.StatusCode = 200;
        context.Response.ContentType = contentType;
        context.Response.ContentLength = content.Length;
        watch.Restart();
        try { await content.CopyToAsync(context.Response.Body, ct); }
        finally
        {
            logger.LogInformation("Agent package prepare {PrepareMs:F2} ms, wave lock wait {WaitMs:F2} ms, HTTP copy {CopyMs:F2} ms",
                prepareMs, waitMs, watch.Elapsed.TotalMilliseconds);
        }
    }
}
