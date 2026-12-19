using Microsoft.AspNetCore.Http.Features;
using Sli.Server.Access;
using Sli.Server.Access.Administration;
using Sli.Server.Infrastructure;
using Sli.Server.Auth;
using Sli.Server.Auth.Lifecycle;
using Sli.Server.Domains;

namespace Sli.Server.Operations;

internal static class BackupSettingsEndpoints
{
    private const string Path = "/api/v1/admin/backup-settings";
    private const string BackupsPath = "/api/v1/admin/backups";
    private const int BodyLimit = 16 * 1024;
    private static readonly BackupSettingsState Unavailable = new(new(false, null, null), "unavailable");

    internal static IEndpointRouteBuilder MapBackupSettings(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet(Path, context => HandleAsync(context, mutation: false, ReadSettings));
        endpoints.MapPut(Path, context => HandleAsync(context, mutation: true, WriteSettings));
        endpoints.MapGet(BackupsPath, context => HandleAsync(context, mutation: false, ListBackups));
        endpoints.MapPost(BackupsPath + "/run", context => HandleAsync(context, mutation: true, RunBackup));
        endpoints.MapGet("/api/v1/operations/backup-settings", context => HandleAsync(context, false, ReadSettings, ownerOnly: false));
        endpoints.MapGet("/api/v1/operations/backups", context => HandleAsync(context, false, ListBackups, ownerOnly: false));
        return endpoints;
    }

    private static async Task HandleAsync(HttpContext context, bool mutation,
        Func<HttpContext, BackupSettingsClient, CancellationToken, Task> handle, bool ownerOnly = true)
    {
        var services = context.RequestServices;
        var ct = context.RequestAborted;
        try
        {
            var transport = services.GetRequiredService<TransportGate>();
            if (transport.CheckTransport(context) is { } failure)
            {
                await DomainHttp.WriteFailureAsync(context, failure, ct);
                return;
            }
            if (mutation)
            {
                var policy = services.GetRequiredService<AuthRequestPolicy>();
                if (context.Request.Headers.Origin.Count != 1 || !policy.OriginAllowed(context, policy.Resolve(context)))
                {
                    await Error(context, "cross_origin_request_rejected", 403, ct);
                    return;
                }
            }

            var authentication = await services.GetRequiredService<IPrincipalAuthenticator>().AuthenticateAsync(context, ct);
            if (!authentication.Succeeded)
            {
                await DomainHttp.WriteFailureAsync(context, authentication.Failure ?? new(401, "authentication_required"), ct);
                return;
            }
            var principal = authentication.Principal!;
            if (principal is not { Type: "session", Id: > 0 })
            {
                await Error(context, "platform_owner_required", 403, ct);
                return;
            }
            var facts = await services.GetRequiredService<IAccessFactsRepository>().LoadAsync(principal, ct);
            if (ownerOnly && !facts.IsOwner)
            {
                await Error(context, "platform_owner_required", 403, ct);
                return;
            }
            if (!ownerOnly && !new CapabilityComposer().Compose(facts).Decide("operations.view").Allowed)
            {
                await Error(context, "insufficient_permissions", 403, ct);
                return;
            }

            if (handle == RunBackup) context.Items[typeof(BackupRun)] = principal;
            await handle(context, services.GetRequiredService<BackupSettingsClient>(), ct);
        }
        catch (AuthInputException error)
        {
            await Error(context, BackupSettingsClient.Invalid, error.StatusCode, ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception error)
        {
            await DomainHttp.WriteUnexpectedAsync(context, services.GetRequiredService<ILoggerFactory>()
                .CreateLogger(nameof(BackupSettingsEndpoints)), error, ct, context.Request.Path);
        }
    }

    private static async Task ReadSettings(HttpContext context, BackupSettingsClient client, CancellationToken ct)
    {
        var state = (await client.GetAsync(ct)).State ?? Unavailable;
        if (context.Request.Path.StartsWithSegments("/api/v1/operations"))
            state = state with { Values = state.Values with { Revision = null } };
        await WriteState(context, state, ct);
    }

    private static async Task WriteSettings(HttpContext context, BackupSettingsClient client, CancellationToken ct)
    {
        using var body = await AuthJsonBody.ReadAsync(context, ct, BodyLimit);
        if (BackupSettingsClient.ReadUpdate(body.RootElement) is not { } update)
        {
            await Error(context, BackupSettingsClient.Invalid, 400, ct);
            return;
        }
        var reply = await client.SetAsync(update, ct);
        if (reply.State is { } saved) await WriteState(context, saved, ct);
        else await Error(context, reply.Error ?? BackupSettingsClient.Unavailable,
            BackupSettingsClient.ErrorStatus(reply.Error) ?? 503, ct);
    }

    private static Task ListBackups(HttpContext context, BackupSettingsClient client, CancellationToken ct) =>
        WriteBackupReply(context, client.ListAsync, 200, ct);

    private static Task RunBackup(HttpContext context, BackupSettingsClient client, CancellationToken ct) =>
        WriteBackupReply(context, client.RunAsync, 202, ct);

    private static async Task WriteBackupReply<T>(HttpContext context,
        Func<CancellationToken, Task<BackupReply<T>>> request, int status, CancellationToken ct) where T : class
    {
        if (context.Request.QueryString.HasValue || (context.Features.Get<IHttpRequestBodyDetectionFeature>()?.CanHaveBody
            ?? context.Request.ContentLength is > 0))
        {
            await Error(context, BackupSettingsClient.Invalid, 400, ct);
            return;
        }
        var reply = await request(ct);
        if (context.Items[typeof(BackupRun)] is Principal actor)
        {
            await using var db = await context.RequestServices.GetRequiredService<IPostgresConnectionFactory>().OpenAsync(CancellationToken.None);
            await using var tx = await db.BeginTransactionAsync(CancellationToken.None);
            await ActionJournal.AppendAsync(tx, actor.Type, actor.Id, actor.Username,
                context.RequestServices.GetRequiredService<AuthRequestPolicy>().Resolve(context).Address,
                "storage", "backup", "backup", "manual", "SLI", "/app/operations", new(), CancellationToken.None,
                reply.Data is null ? "error" : "done");
            await tx.CommitAsync(CancellationToken.None);
        }
        if (reply.Data is { } data) await DomainHttp.WriteAsync(context, data, status, ct);
        else
        {
            var error = reply.Error ?? BackupSettingsClient.Unavailable;
            await DomainHttp.WriteAsync(context, new { error, message = BackupSettingsClient.MessageFor(error) },
                BackupSettingsClient.BackupErrorStatus(error) ?? 503, ct);
        }
    }

    private static Task WriteState(HttpContext context, BackupSettingsState state, CancellationToken ct) =>
        DomainHttp.WriteAsync(context, new
        {
            enabled = state.Values.Enabled,
            path = state.Values.Path,
            revision = state.Values.Revision,
            time = state.Values.Time ?? (state.Values.Revision is null && state.StorageStatus == "unavailable" ? null : "03:00"),
            copies = state.Values.Copies ?? (state.Values.Revision is null && state.StorageStatus == "unavailable" ? (int?)null : 7),
            storage_status = state.StorageStatus,
        }, 200, ct);

    private static Task Error(HttpContext context, string code, int status, CancellationToken ct) =>
        DomainHttp.WriteAsync(context, new { error = code }, status, ct);
}
