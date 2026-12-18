using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Npgsql;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Sli.Agent.Core;
using Sli.Server.Access;
using Sli.Server.Auth;
using Sli.Server.Auth.Lifecycle;
using Sli.Server.Domains;
using Sli.Server.Infrastructure;

namespace Sli.Server.Agents.Control;

public static class AgentControlEndpoints
{
    private const string ConsoleTokens = "/api/v1/admin/agent-console-tokens";
    public static IServiceCollection AddAgentControl(this IServiceCollection services)
    {
        services.TryAddScoped<IAccessFactsRepository, AccessFactsRepository>();
        services.TryAddSingleton<AgentInstallPackages>();
        services.TryAddScoped<IAgentControlAudit, AgentControlAudit>(); services.AddScoped<AgentManagementService>(); services.AddScoped<IAgentPolicyService, AgentPolicyService>(); services.AddScoped<AgentModuleAssignmentService>();
        services.AddScoped<AgentDcAuditPlanService>();
        services.AddScoped<AgentWorkstationAuditPlanService>();
        services.AddScoped<AgentFirewallAuditPlanService>();
        services.AddScoped<AgentNpsAuditPlanService>();
        return services;
    }
    public static IEndpointRouteBuilder MapAgentControlEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet(AgentInstallPackages.SettingsPath, context => HandleAsync(context, AgentInstallPackages.SettingsPath, noStoreOnly: true));
        endpoints.MapPost(AgentInstallPackages.SettingsPath, context => HandleAsync(context, AgentInstallPackages.SettingsPath, noStoreOnly: true));
        endpoints.MapPost(AgentInstallPackages.SettingsPath + "/revoke", context => HandleAsync(context, AgentInstallPackages.SettingsPath + "/revoke", noStoreOnly: true));
        endpoints.MapGet(AgentInstallPackages.DownloadPath, context => HandleAsync(context, AgentInstallPackages.DownloadPath, noStoreOnly: true));
        endpoints.MapPost("/api/v1/admin/agents/role", context => HandleAsync(context, "/api/v1/admin/agents/role"));
        endpoints.MapGet(AgentDcGapHistory.Path, context => HandleAsync(context, AgentDcGapHistory.Path, noStoreOnly: true));
        endpoints.MapPost(CertificateAuthorityControl.PreviewPath, context => HandleAsync(context, CertificateAuthorityControl.PreviewPath, maxBodyBytes: 4096, noStoreOnly: true));
        endpoints.MapPost(CertificateAuthorityControl.ApplyPath, context => HandleAsync(context, CertificateAuthorityControl.ApplyPath, maxBodyBytes: 4096, noStoreOnly: true));
        endpoints.MapPost(AgentDcAuditPlanService.PreviewPath, context => HandleAsync(context, AgentDcAuditPlanService.PreviewPath, maxBodyBytes: 4096, noStoreOnly: true));
        endpoints.MapPost(AgentDcAuditPlanService.ApplyPath, context => HandleAsync(context, AgentDcAuditPlanService.ApplyPath, maxBodyBytes: 4096, noStoreOnly: true));
        endpoints.MapPost(AgentWorkstationAuditPlanService.PreviewPath, context => HandleAsync(context, AgentWorkstationAuditPlanService.PreviewPath, maxBodyBytes: 4096, noStoreOnly: true));
        endpoints.MapPost(AgentWorkstationAuditPlanService.ApplyPath, context => HandleAsync(context, AgentWorkstationAuditPlanService.ApplyPath, maxBodyBytes: 4096, noStoreOnly: true));
        endpoints.MapPost(AgentFirewallAuditPlanService.PreviewPath, context => HandleAsync(context, AgentFirewallAuditPlanService.PreviewPath, maxBodyBytes: 4096, noStoreOnly: true));
        endpoints.MapPost(AgentFirewallAuditPlanService.ApplyPath, context => HandleAsync(context, AgentFirewallAuditPlanService.ApplyPath, maxBodyBytes: 4096, noStoreOnly: true));
        endpoints.MapPost(AgentNpsAuditPlanService.Path, context => HandleAsync(context, AgentNpsAuditPlanService.Path, maxBodyBytes: 4096, noStoreOnly: true));
        endpoints.MapPost(AgentNpsAuditPlanService.ApplyPath, context => HandleAsync(context, AgentNpsAuditPlanService.ApplyPath, maxBodyBytes: 4096, noStoreOnly: true));
        endpoints.MapGet(ConsoleTokens, context => HandleAsync(context, ConsoleTokens, noStoreOnly: true));
        endpoints.MapPost(ConsoleTokens, context => HandleAsync(context, ConsoleTokens, noStoreOnly: true));
        endpoints.MapGet(ConsoleTokens + "/settings", context => HandleAsync(context, ConsoleTokens + "/settings", noStoreOnly: true));
        endpoints.MapPost(ConsoleTokens + "/revoke", context => HandleAsync(context, ConsoleTokens + "/revoke", noStoreOnly: true));
        endpoints.MapGet(AgentConsolePackage.DownloadPath, AgentConsolePackage.DownloadAsync).AllowAnonymous();
        foreach (string route in new[] { "/api/v1/admin/agents", "/api/v1/admin/agent-tokens" }) endpoints.MapGet(route, ctx => HandleAsync(ctx, route));
        foreach (string route in new[] { "/api/v1/admin/agent-tokens", "/api/v1/admin/agent-tokens/revoke", "/api/v1/admin/agents/revoke", "/api/v1/admin/agents/disable", "/api/v1/admin/agents/policy", "/api/v1/admin/agents/modules" }) endpoints.MapPost(route, ctx => HandleAsync(ctx, route));
        return endpoints;
    }
    internal delegate Task<JsonElement> ControlOperation(NpgsqlConnection db, NpgsqlTransaction tx, JsonElement payload, string actor, CancellationToken ct);
    internal delegate Task<JsonElement> ControlAuthorizedOperation(NpgsqlConnection db, NpgsqlTransaction tx, JsonElement payload, Principal principal, CapabilityDecisionSet access, CancellationToken ct);
    internal delegate Task<JsonElement> ControlRawOperation(NpgsqlConnection db, NpgsqlTransaction tx, string actor, CancellationToken ct);

    internal static async Task HandleAsync(HttpContext context, string route, ControlOperation? operation = null, bool platformOwnerOnly = false, ControlRawOperation? rawOperation = null, int maxBodyBytes = 65536, bool noStoreOnly = false, ControlAuthorizedOperation? authorizedOperation = null)
    {
        var ct = context.RequestAborted;
        bool executing = false;
        try
        {
            var services = context.RequestServices;
            string raw = (context.Features.Get<IHttpRequestFeature>()?.RawTarget ?? context.Request.Path.Value ?? "").Split('?', 2)[0];
            if (raw != route) { await DomainHttp.WriteAsync(context, new { error = "not_implemented" }, 501, ct); return; }
            var transport = services.GetRequiredService<TransportGate>(); var failure = transport.CheckTransport(context);
            if (failure is not null) { await AuthResponse.ErrorAsync(context, failure.Code, failure.StatusCode, ct); return; }
            var policy = services.GetRequiredService<AuthRequestPolicy>(); bool mutation = HttpMethods.IsPost(context.Request.Method);
            if (mutation && !policy.OriginAllowed(context, policy.Resolve(context))) { await AuthResponse.ErrorAsync(context, "cross_origin_request_rejected", 403, ct); return; }
            if (mutation && !policy.AuthRequired)
            {
                string expected = AgentControlJson.Strip(services.GetRequiredService<IConfiguration>()["Sli:OperatorToken"] ?? Environment.GetEnvironmentVariable("ADLOG_OPERATOR_TOKEN") ?? "");
                if (expected.Length > 0 && !CryptographicOperations.FixedTimeEquals(SHA256.HashData(Encoding.UTF8.GetBytes(expected)), SHA256.HashData(Encoding.UTF8.GetBytes(context.Request.Headers["X-ADLog-Operator-Token"].ToString()))))
                { await DomainHttp.WriteAsync(context, new { error = "operator_token_required" }, 401, ct); return; }
            }
            // Source _owner always requires a real user/key principal, including
            // auth-off deployments, then platform owner OR access.manage.
            var result = await services.GetRequiredService<IPrincipalAuthenticator>().AuthenticateAsync(context, ct);
            if (!result.Succeeded) { await AuthResponse.ErrorAsync(context, result.Failure?.Code ?? "authentication_required", result.Failure?.StatusCode ?? 401, ct); return; }
            var principal = result.Principal!; failure = TransportGate.CheckViewerRole(principal);
            if (failure is not null) { await AuthResponse.ErrorAsync(context, failure.Code, failure.StatusCode, ct); return; }
            var facts = await services.GetRequiredService<IAccessFactsRepository>().LoadAsync(principal, ct);
            if (!facts.IsOwner)
            {
                var decision = new CapabilityComposer().Compose(facts).Decide("access.manage");
                if (!decision.Allowed) { await DomainHttp.WriteAsync(context, new { error = decision.Reason, required_capability = "access.manage" }, 403, ct); return; }
            }
            if (platformOwnerOnly && !facts.IsOwner)
            { await DomainHttp.WriteAsync(context, new { error = "platform_owner_required" }, 403, ct); return; }
            string actor = principal.Type + ":" + principal.Id.ToString(System.Globalization.CultureInfo.InvariantCulture);
            using var body = mutation && rawOperation is null ? await AuthJsonBody.ReadAsync(context, ct, maxBodyBytes) : null;
            // Like source's synchronous _execute, accepted operations commit all
            // their writes/audit before any token/result is returned.
            var durable = mutation ? CancellationToken.None : ct;
            if (noStoreOnly) context.Response.Headers.CacheControl = "no-store";
            executing = true;
            await using var db = await services.GetRequiredService<IPostgresConnectionFactory>().OpenAsync(durable);
            await using var tx = await db.BeginTransactionAsync(durable);
            var management = services.GetRequiredService<AgentManagementService>();
            var packages = services.GetRequiredService<AgentInstallPackages>();
            if (route.StartsWith(AgentInstallPackages.SettingsPath, StringComparison.Ordinal) && !context.Request.IsHttps)
                throw new AgentControlException("agent_console_https_required", 403);
            if (route == AgentInstallPackages.DownloadPath)
            {
                var download = await packages.OpenDownloadAsync(db, tx, context.Request.Query["revision"].ToString(), ct);
                await using var file = download.FileStream;
                await tx.CommitAsync(ct);
                await download.ExecuteAsync(context);
                return;
            }
            if (!mutation && route == AgentInstallPackages.SettingsPath)
            {
                var settings = await packages.ReadSettingsAsync(db, tx, ct);
                await tx.CommitAsync(ct);
                settings = await packages.PreferRequestOriginAsync(settings, policy.Resolve(context), context.Connection.LocalIpAddress, ct);
                await DomainHttp.WriteAsync(context, settings, 200, ct);
                return;
            }
            if (mutation && (route == AgentInstallPackages.SettingsPath || route == AgentInstallPackages.SettingsPath + "/revoke"))
            {
                Guid? revoke = route.EndsWith("/revoke", StringComparison.Ordinal)
                    ? AgentControlJson.Id(AgentControlJson.Get(body!.RootElement, "id")) : null;
                var prepared = await packages.PrepareAsync(db, tx, revoke is null ? body!.RootElement : default, revoke, actor, durable);
                await tx.CommitAsync(durable);
                AgentInstallPackages.DeleteRetiredFiles(prepared.RetiredMsi, prepared.RetiredKey);
                await DomainHttp.WriteAsync(context, prepared.Body, 200, ct);
                return;
            }
            var output = authorizedOperation is not null ? await authorizedOperation(db, tx, body is null ? default : body.RootElement, principal, new CapabilityComposer().Compose(facts), durable) : rawOperation is not null ? await rawOperation(db, tx, actor, durable) : operation is not null ? await operation(db, tx, body is null ? default : body.RootElement, actor, durable) : (context.Request.Method, route) switch
            {
                ("GET", "/api/v1/admin/agents") => await management.ListAgentsAsync(db, tx, Values(context, "agent_id").FirstOrDefault(), actor, durable,
                    Values(context, "after").FirstOrDefault(), Values(context, "history_before").FirstOrDefault()),
                ("GET", AgentDcGapHistory.Path) => await AgentDcGapHistory.ReadAsync(db, tx, context.Request.Query,
                    services.GetRequiredService<IAgentControlAudit>(), actor, AgentControlJson.Now(), durable),
                ("GET", ConsoleTokens) => await management.ListConsoleTokensAsync(db, tx, actor, durable),
                ("GET", ConsoleTokens + "/settings") => await management.ReadConsoleSettingsAsync(db, tx, durable),
                ("GET", _) => await management.ListTokensAsync(db, tx, actor, durable),
                ("POST", ConsoleTokens) => await management.CreateConsoleTokenAsync(db, tx, body!.RootElement, actor, context, durable),
                ("POST", ConsoleTokens + "/revoke") => await management.RevokeConsoleTokenAsync(db, tx, body!.RootElement, actor, durable),
                ("POST", "/api/v1/admin/agent-tokens") => await management.CreateTokenAsync(db, tx, body!.RootElement, actor, durable),
                ("POST", "/api/v1/admin/agent-tokens/revoke") => await management.RevokeTokenAsync(db, tx, body!.RootElement, actor, durable),
                ("POST", "/api/v1/admin/agents/policy") => await UpdatePolicyAsync(services, db, tx, body!.RootElement, actor, durable),
                ("POST", "/api/v1/admin/agents/modules") => await services.GetRequiredService<AgentModuleAssignmentService>().AssignAsync(db, tx, body!.RootElement, actor, durable),
                ("POST", "/api/v1/admin/agents/role") => await management.SetMachineRoleAsync(db, tx, body!.RootElement, actor, durable),
                ("POST", CertificateAuthorityControl.PreviewPath or CertificateAuthorityControl.ApplyPath) =>
                    await CertificateAuthorityControl.ExecuteAsync(db, tx, body!.RootElement, principal,
                        new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts)), route == CertificateAuthorityControl.ApplyPath,
                        services.GetRequiredService<IAgentControlAudit>(), durable),
                ("POST", AgentDcAuditPlanService.PreviewPath or AgentDcAuditPlanService.ApplyPath) =>
                    await services.GetRequiredService<AgentDcAuditPlanService>().ExecuteAsync(db, tx, body!.RootElement, actor, route == AgentDcAuditPlanService.ApplyPath, durable),
                ("POST", AgentWorkstationAuditPlanService.PreviewPath or AgentWorkstationAuditPlanService.ApplyPath)
                    when body!.RootElement.ValueKind == JsonValueKind.Object && body.RootElement.TryGetProperty(WorkstationSysmon.Key, out _) =>
                    await WorkstationSysmonControl.ExecuteAsync(db, tx, body.RootElement, principal, facts,
                        route == AgentWorkstationAuditPlanService.ApplyPath, services.GetRequiredService<IAgentControlAudit>(), durable),
                ("POST", AgentWorkstationAuditPlanService.PreviewPath or AgentWorkstationAuditPlanService.ApplyPath)
                    when body!.RootElement.ValueKind == JsonValueKind.Object && body.RootElement.TryGetProperty(WorkstationSigma.Key, out _) =>
                    await WorkstationSigmaControl.ExecuteAsync(db, tx, body.RootElement, principal, facts,
                        route == AgentWorkstationAuditPlanService.ApplyPath, services.GetRequiredService<IAgentControlAudit>(), durable),
                ("POST", AgentWorkstationAuditPlanService.PreviewPath or AgentWorkstationAuditPlanService.ApplyPath)
                    when body!.RootElement.ValueKind == JsonValueKind.Object && body.RootElement.TryGetProperty("app_control", out _) =>
                    await WorkstationAppControlService.ExecuteAsync(db, tx, body.RootElement, principal, facts,
                        route == AgentWorkstationAuditPlanService.ApplyPath, services.GetRequiredService<IAgentControlAudit>(), durable),
                ("POST", AgentWorkstationAuditPlanService.PreviewPath or AgentWorkstationAuditPlanService.ApplyPath)
                    when body!.RootElement.ValueKind == JsonValueKind.Object && body.RootElement.TryGetProperty("defender_observation",out _) =>
                    await WorkstationDefenderControl.ExecuteAsync(db,tx,body.RootElement,principal,facts,
                        route==AgentWorkstationAuditPlanService.ApplyPath,services.GetRequiredService<IAgentControlAudit>(),durable),
                ("POST", AgentWorkstationAuditPlanService.PreviewPath or AgentWorkstationAuditPlanService.ApplyPath) =>
                    await services.GetRequiredService<AgentWorkstationAuditPlanService>().ExecuteAsync(db, tx, body!.RootElement, actor, route == AgentWorkstationAuditPlanService.ApplyPath, durable),
                ("POST", AgentFirewallAuditPlanService.PreviewPath or AgentFirewallAuditPlanService.ApplyPath) =>
                    await services.GetRequiredService<AgentFirewallAuditPlanService>().ExecuteAsync(db, tx, body!.RootElement, actor, route == AgentFirewallAuditPlanService.ApplyPath, durable),
                ("POST", AgentNpsAuditPlanService.Path or AgentNpsAuditPlanService.ApplyPath) =>
                    await services.GetRequiredService<AgentNpsAuditPlanService>().ExecuteAsync(db, tx, body!.RootElement, actor, route == AgentNpsAuditPlanService.ApplyPath, durable),
                _ => await management.RevokeAsync(db, tx, body!.RootElement, actor, route.EndsWith("/disable", StringComparison.Ordinal), durable)
            };
            bool plan = route is AgentDcAuditPlanService.ApplyPath or AgentWorkstationAuditPlanService.ApplyPath
                or AgentFirewallAuditPlanService.ApplyPath or CertificateAuthorityControl.ApplyPath;
            if (mutation && (plan || route is "/api/v1/admin/agents/policy" or "/api/v1/admin/agents/modules" or "/api/v1/admin/agents/role")
                && body!.RootElement.TryGetProperty("agent_id", out var target) && target.TryGetGuid(out var agentId)
                && services.GetRequiredService<IAgentControlAudit>() is AgentControlAudit request)
            {
                await request.RecordAsync(tx, principal, policy.Resolve(context).Address, agentId, plan, durable);
            }
            await tx.CommitAsync(durable); await DomainHttp.WriteAsync(context, output, 200, ct);
        }
        catch (AgentControlException error)
        {
            object body = error switch
            {
                { AllowedHosts: { } hosts } => new { error = error.Message, allowed_hosts = hosts },
                { AllowedEventIds: { } ids } => new { error = error.Message, allowed_event_ids = ids },
                _ => new { error = error.Message }
            };
            await DomainHttp.WriteAsync(context, body, error.Status, ct);
        }
        catch (AuthInputException error) { await DomainHttp.WriteAsync(context, new { error = error.Code }, error.StatusCode, ct); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception error)
        {
            if (context.Response.HasStarted) throw;
            if (executing) await DomainHttp.WriteAsync(context, new { error = "agent_service_unavailable" }, 503, ct);
            else await DomainHttp.WriteUnexpectedAsync(context, context.RequestServices.GetRequiredService<ILogger<AgentManagementService>>(), error, ct, route);
        }
    }
    private static Task<JsonElement> UpdatePolicyAsync(IServiceProvider services, NpgsqlConnection db, NpgsqlTransaction tx,
        JsonElement body, string actor, CancellationToken ct)
    {
        var policy = services.GetRequiredService<IAgentPolicyService>();
        return body.ValueKind == JsonValueKind.Object && body.TryGetProperty("collection_editor", out _)
            ? services.GetRequiredService<AgentModuleAssignmentService>().UpdateCollectionAsync(db, tx, policy, body, actor, ct)
            : policy.UpdateControlAsync(db, tx, body, actor, ct);
    }

    private static string[] Values(HttpContext context, string key) => (context.Request.QueryString.Value is { Length: > 0 } query ? query[1..] : "")
        .Split('&').Select(pair => pair.Split('=', 2)).Where(pair => pair.Length == 2 && WebUtility.UrlDecode(pair[0]) == key)
        .Select(pair => WebUtility.UrlDecode(pair[1])).Where(value => value.Length > 0).ToArray();
}

