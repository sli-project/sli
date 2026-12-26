using System.Data;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using NpgsqlTypes;
using Sli.Server.Access;
using Sli.Server.Access.Administration;
using Sli.Server.Agents.Control;
using Sli.Server.Auth;
using Sli.Server.Auth.Lifecycle;
using Sli.Server.Domains;
using Sli.Server.Hosting;
using Sli.Server.Infrastructure;
using Sli.Server.Reporting.V2;
using Sli.Server.Storage.EventReports;

namespace Sli.Server.Workstations;

internal static class WorkstationControlsEndpoints
{
    private const string Prefix = "/api/v2/reports/workstations.overview";
    internal const string ControlsRoute = Prefix + "/controls";
    internal const string CategoriesRoute = Prefix + "/unwanted-software/categories";
    internal const string CategoryRoute = CategoriesRoute + "/{categoryId}";
    internal const string CategoryCardRoute = CategoryRoute + "/card";
    internal const string ExceptionsRoute = Prefix + "/unwanted-software/exceptions";
    internal const string ExceptionRoute = ExceptionsRoute + "/{exceptionId}";
    internal const string FolderAuditsRoute = Prefix + "/folder-audits";
    internal const string FolderAuditRoute = FolderAuditsRoute + "/{targetId}";

    internal static void Map(IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet(ControlsRoute, HandleGetControlsAsync);
        endpoints.MapGet(CategoriesRoute, CategoryRequest(CategoryContract.Editor, service => service.ListAsync()));
        endpoints.MapGet(CategoryRoute + "/delete-preview", CategoryRequest(CategoryContract.Editor, service => service.DeletePreviewAsync()));
        endpoints.MapPost(CategoriesRoute, CategoryRequest(CategoryContract.Editor, service => service.CreateAsync()));
        endpoints.MapPut(CategoryCardRoute, CategoryRequest(CategoryContract.Editor, service => service.SaveAsync(legacy: false)));
        endpoints.MapPut(CategoryRoute, CategoryRequest(CategoryContract.Legacy, service => service.SaveAsync(legacy: true)));
        endpoints.MapPost(ExceptionsRoute, CategoryRequest(CategoryContract.Station, service => service.CreateExceptionAsync()));
        endpoints.MapDelete(ExceptionRoute, CategoryRequest(CategoryContract.Station, service => service.DeleteExceptionAsync()));
        endpoints.MapPost(FolderAuditsRoute, HandleCreateFolderAuditAsync);
        endpoints.MapDelete(FolderAuditRoute, HandleDeleteFolderAuditAsync);
    }

    private static bool CanMutate(Principal principal) =>
        !principal.RestrictedReportKey && string.Equals(principal.Role, "admin", StringComparison.Ordinal);

    private static string ActorText(Principal principal) =>
        principal.Id > 0 ? principal.Type + ":" + principal.Id.ToString(CultureInfo.InvariantCulture) : principal.Type;

    private static AssignmentActor AuditActor(Principal principal) =>
        new(principal.Type, principal.Id > 0 ? principal.Id : null);

    private static async Task<(Principal Principal, AccessFacts Facts, AccessDecision Access)?> AuthorizeAsync(
        HttpContext context, bool mutation, bool sharedCategory, CancellationToken ct)
    {
        var services = context.RequestServices;
        if (services.GetRequiredService<TransportGate>().CheckTransport(context) is { } transport)
        {
            await DomainHttp.WriteFailureAsync(context, transport, ct);
            return null;
        }
        var policy = services.GetRequiredService<AuthRequestPolicy>();
        if (mutation && !policy.OriginAllowed(context, policy.Resolve(context)))
            throw new WorkstationException("cross_origin_request_rejected", 403);

        Principal principal = new("local", 0, mutation ? "admin" : "operator");
        if (policy.AuthRequired)
        {
            var authentication = await services.GetRequiredService<IPrincipalAuthenticator>().AuthenticateAsync(context, ct);
            if (!authentication.Succeeded)
            {
                await DomainHttp.WriteFailureAsync(context, authentication.Failure ?? new(401, "authentication_required"), ct);
                return null;
            }
            principal = authentication.Principal!;
            if (TransportGate.CheckViewerRole(principal) is { } role)
            {
                await DomainHttp.WriteFailureAsync(context, role, ct);
                return null;
            }
        }
        else if (mutation)
        {
            string expected = (services.GetRequiredService<IConfiguration>()["Sli:OperatorToken"]
                ?? Environment.GetEnvironmentVariable("ADLOG_OPERATOR_TOKEN") ?? "").Trim();
            if (sharedCategory && expected.Length == 0)
                throw new WorkstationException("operator_token_required", 401);
            if (expected.Length > 0 && !CryptographicOperations.FixedTimeEquals(
                SHA256.HashData(Encoding.UTF8.GetBytes(expected)),
                SHA256.HashData(Encoding.UTF8.GetBytes(context.Request.Headers["X-ADLog-Operator-Token"].ToString()))))
                throw new WorkstationException("operator_token_required", 401);
        }

        if (mutation && !CanMutate(principal))
            throw new WorkstationException("insufficient_permissions", 403);

        var facts = await services.GetRequiredService<IAccessFactsRepository>().LoadAsync(principal, ct);
        var access = new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
        WorkstationReportContract.Admit(access, WorkstationWorkspaceReader.Key);
        return (principal, facts, access);
    }

    private enum CategoryContract { Editor, Legacy, Station }

    private static RequestDelegate CategoryRequest(CategoryContract contract,
        Func<WorkstationSoftwareCategories, Task<(int Status, JsonObject Body)>> work) =>
        context => ExecuteGuardedAsync(context, mutation: true, async (principal, facts, access, db, tx) =>
        {
            // Editor GET needs mutation rights but remains available during upgrade testing.
            bool writesPaused = !HttpMethods.IsGet(context.Request.Method)
                && UpgradeTestingGate.Active(context.RequestServices.GetRequiredService<IConfiguration>());
            var service = new WorkstationSoftwareCategories(context, facts, access, db, tx,
                AuditActor(principal), ActorText(principal), writesPaused);
            try { return await work(service); }
            catch (WorkstationSoftwareCategories.InvalidField e) when (contract != CategoryContract.Editor)
            {
                throw new WorkstationException(e.Message, 400);
            }
            catch (AuthInputException e) when (contract == CategoryContract.Editor && e.StatusCode == 400)
            {
                throw new WorkstationSoftwareCategories.InvalidField("body", e.Code);
            }
        }, sharedCategory: contract != CategoryContract.Station);

    private static async Task ExecuteGuardedAsync(HttpContext context, bool mutation,
        Func<Principal, AccessFacts, AccessDecision, NpgsqlConnection, NpgsqlTransaction, Task<(int Status, JsonObject Body)>> work,
        bool sharedCategory = false)
    {
        var ct = context.RequestAborted;
        context.Response.Headers.CacheControl = "no-store";
        try
        {
            if (await AuthorizeAsync(context, mutation, sharedCategory, ct) is not { } auth) return;
            if (sharedCategory && !WorkstationSoftwareCategories.CanEdit(auth.Access))
                throw new WorkstationException("insufficient_permissions", 403);
            var services = context.RequestServices;
            await using var db = await services.GetRequiredService<IPostgresConnectionFactory>().OpenAsync(ct);
            // Editor GET requires the same authorization as a write, but reads one consistent snapshot.
            bool readOnly = !mutation || HttpMethods.IsGet(context.Request.Method);
            await using var tx = await db.BeginTransactionAsync(readOnly ? IsolationLevel.RepeatableRead : IsolationLevel.ReadCommitted, ct);
            if (readOnly)
                await Ws.Exec(db, "set transaction read only; set local statement_timeout='5000ms'; set local constraint_exclusion=off", ct);
            await Ws.Exec(db, "set local time zone 'UTC'; set local jit=off", ct);

            var (status, body) = await work(auth.Principal, auth.Facts, auth.Access, db, tx);
            await tx.CommitAsync(ct);
            await DomainHttp.WriteAsync(context, body, status, ct);
        }
        catch (WorkstationSoftwareCategories.InvalidField e)
        { await DomainHttp.WriteAsync(context, new { error = e.Message, field = e.Field }, 400, ct); }
        catch (WorkstationException e) { await DomainHttp.WriteAsync(context, new { error = e.Message }, e.Status, ct); }
        catch (AgentControlException e) { await DomainHttp.WriteAsync(context, new { error = e.Message }, e.Status, ct); }
        catch (ReportRequestException e) { await DomainHttp.WriteAsync(context, new { error = e.Message }, e.Status, ct); }
        catch (AuthInputException e) { await DomainHttp.WriteAsync(context, new { error = e.Code }, e.StatusCode, ct); }
        catch (PostgresException e) when (e.SqlState == "57014")
        { await DomainHttp.WriteAsync(context, new { error = "report_read_timeout", state = "unavailable" }, 503, ct); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (NpgsqlException) when (!context.Response.HasStarted)
        { await DomainHttp.WriteAsync(context, new { error = "workstation_controls_unavailable", state = "error" }, 503, ct); }
    }

    private static Task HandleGetControlsAsync(HttpContext context) =>
        ExecuteGuardedAsync(context, mutation: false, async (principal, facts, access, db, tx) =>
        {
            var services = context.RequestServices;
            var clock = services.GetService<TimeProvider>() ?? TimeProvider.System;
            var now = clock.GetUtcNow();
            var (period, from, to) = WorkstationControlsReader.ParsePeriod(context.Request.Query, now);
            long? domainId = WorkstationControlsReader.ParseDomain(context.Request.Query);
            var boundary = EventReadService.ShortBoundary(services.GetService<IConfiguration>());
            string? category = null;
            if (context.Request.Query.TryGetValue("category", out var values))
            {
                if (values.Count != 1) throw new WorkstationException("report_parameter_invalid:category", 400);
                category = values[0] ?? "";
            }
            string collection = context.Request.Query["collection"].ToString();
            if (collection is not ("" or "all" or "enabled" or "disabled" or "unbound"))
                throw new WorkstationException("report_parameter_invalid:collection", 400);
            var result = await WorkstationControlsReader.ReadAsync(db, tx, facts, access, domainId, period, from, to, boundary, now,
                context.RequestAborted, collection: collection, principal: principal, category: category);
            return (200, result);
        });

    private static Task HandleCreateFolderAuditAsync(HttpContext context) =>
        ExecuteGuardedAsync(context, mutation: true, async (principal, facts, _, db, tx) =>
        {
            var ct = context.RequestAborted;
            using var body = await AuthJsonBody.ReadAsync(context, ct, 4096);
            var root = body.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                throw new WorkstationException("folder_audit_request_invalid", 400);

            string[] allowedKeys =
                ["station_key", "local_path", "recursive", "audit_read", "audit_write_delete", "audit_permissions", "audit_denials"];
            if (root.EnumerateObject().Any(p => !allowedKeys.Contains(p.Name))
                || !root.TryGetProperty("station_key", out var stEl) || stEl.ValueKind != JsonValueKind.String
                || !root.TryGetProperty("local_path", out var pathEl) || pathEl.ValueKind != JsonValueKind.String)
                throw new WorkstationException("folder_audit_request_invalid", 400);

            string rawStation = (stEl.GetString() ?? "").Trim();
            if (rawStation.Length is 0 or > 128)
                throw new WorkstationException("folder_audit_request_invalid", 400);

            string path = pathEl.GetString()!.Trim();
            string normalizedPath;
            try
            {
                normalizedPath = WorkstationFolderAuditPathValidator.ValidateAndNormalize(path);
            }
            catch (WorkstationException e) when (e.Message is "folder_audit_path_root_forbidden" or "folder_audit_path_system_forbidden")
            {
                string kind = e.Message == "folder_audit_path_root_forbidden" ? "drive root" : "system folder";
                return (400, new JsonObject
                {
                    ["error"] = e.Message,
                    ["message"] = $"Folder auditing is not allowed on the {kind} {path}."
                });
            }

            bool BoolFlag(string key, bool fallback)
            {
                if (!root.TryGetProperty(key, out var prop)) return fallback;
                if (prop.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                    throw new WorkstationException("folder_audit_request_invalid", 400);
                return prop.GetBoolean();
            }

            bool recursive = BoolFlag("recursive", true);
            bool auditRead = BoolFlag("audit_read", false);
            bool auditWriteDelete = BoolFlag("audit_write_delete", true);
            bool auditPermissions = BoolFlag("audit_permissions", true);
            bool auditDenials = BoolFlag("audit_denials", true);

            if (!auditRead && !auditWriteDelete && !auditPermissions && !auditDenials)
                throw new WorkstationException("folder_audit_operations_required", 400);

            var station = await WorkstationWorkspaceReader.ResolveStationAsync(db, tx, facts, rawStation, ct);
            string stationKey = station.Text("station_id")!;
            long? domainId = station.Number("ad_domain_id") > 0 ? station.Number("ad_domain_id")
                : station.Number("domain_id") > 0 ? station.Number("domain_id") : null;
            Guid? agentId = null;
            if (Guid.TryParse(station.Text("source_instance_id"), out var sourceId) && sourceId != Guid.Empty)
            {
                await using var findAgent = new NpgsqlCommand("""
                    select id from public.sli_agents
                    where status <> 'replaced'
                      and (coalesce(source_host_id, host_id) = @source or coalesce(source_agent_id, id)::text = @station_key)
                    limit 1
                    """, db, tx);
                findAgent.Parameters.AddWithValue("source", sourceId);
                findAgent.Parameters.AddWithValue("station_key", stationKey);
                if (await findAgent.ExecuteScalarAsync(ct) is Guid g)
                    agentId = g;
            }
            else if (Guid.TryParse(stationKey, out var directAgent))
            {
                await using var checkAgent = new NpgsqlCommand(
                    "select id from public.sli_agents where status <> 'replaced' and coalesce(source_agent_id, id) = @id limit 1", db, tx);
                checkAgent.Parameters.AddWithValue("id", directAgent);
                if (await checkAgent.ExecuteScalarAsync(ct) is Guid g)
                    agentId = g;
            }

            await using (var lockCmd = new NpgsqlCommand(
                "select pg_advisory_xact_lock(hashtext('ws2_folder_audit:' || @station_key))", db, tx))
            {
                lockCmd.Parameters.AddWithValue("station_key", stationKey);
                await lockCmd.ExecuteNonQueryAsync(ct);
            }

            await using (var countCmd = new NpgsqlCommand("""
                select count(*) from public.workstation_folder_audit_targets625
                where station_key = @station_key and revoked_at is null
                """, db, tx))
            {
                countCmd.Parameters.AddWithValue("station_key", stationKey);
                long active = (long)(await countCmd.ExecuteScalarAsync(ct))!;
                if (active >= WorkstationFolderAuditPathValidator.MaxTargetsPerStation)
                    throw new WorkstationException("folder_audit_target_limit_exceeded", 400);
            }

            string? json;
            try
            {
                await using var insert = new NpgsqlCommand("""
                    insert into public.workstation_folder_audit_targets625
                        (agent_id, station_key, domain_id, local_path, recursive,
                         audit_read, audit_write_delete, audit_permissions, audit_denials, status, created_by)
                    values (@agent_id, @station_key, @domain_id, @local_path, @recursive,
                            @audit_read, @audit_write_delete, @audit_permissions, @audit_denials, 'pending', @actor)
                    returning jsonb_build_object(
                        'target_id', target_id::text,
                        'agent_id', agent_id::text,
                        'station_key', station_key,
                        'domain_id', domain_id,
                        'local_path', local_path,
                        'recursive', recursive,
                        'audit_read', audit_read,
                        'audit_write_delete', audit_write_delete,
                        'audit_permissions', audit_permissions,
                        'audit_denials', audit_denials,
                        'status', status,
                        'status_detail', status_detail,
                        'created_at_utc', created_at,
                        'created_by', created_by,
                        'updated_at_utc', updated_at
                    )::text
                    """, db, tx);
                insert.Parameters.AddWithValue("agent_id", NpgsqlDbType.Uuid, (object?)agentId ?? DBNull.Value);
                insert.Parameters.AddWithValue("station_key", stationKey);
                insert.Parameters.AddWithValue("domain_id", NpgsqlDbType.Bigint, (object?)domainId ?? DBNull.Value);
                insert.Parameters.AddWithValue("local_path", normalizedPath);
                insert.Parameters.AddWithValue("recursive", recursive);
                insert.Parameters.AddWithValue("audit_read", auditRead);
                insert.Parameters.AddWithValue("audit_write_delete", auditWriteDelete);
                insert.Parameters.AddWithValue("audit_permissions", auditPermissions);
                insert.Parameters.AddWithValue("audit_denials", auditDenials);
                insert.Parameters.AddWithValue("actor", ActorText(principal));
                json = (string?)await insert.ExecuteScalarAsync(ct);
            }
            catch (PostgresException ex) when (ex.SqlState == PostgresErrorCodes.UniqueViolation)
            {
                throw new WorkstationException("folder_audit_target_already_exists", 409);
            }

            var result = JsonNode.Parse(json!)!.AsObject();
            await AssignmentAudit.AppendEventAsync(
                tx,
                AuditActor(principal),
                "workstation_folder_audit_created",
                null,
                null,
                "workstation_folder_audit",
                result.Text("target_id"),
                null,
                new
                {
                    station_key = stationKey,
                    local_path = normalizedPath,
                    recursive,
                    audit_read = auditRead,
                    audit_write_delete = auditWriteDelete,
                    audit_permissions = auditPermissions,
                    audit_denials = auditDenials,
                },
                context.Connection.RemoteIpAddress?.ToString(),
                ct);
            return (201, result);
        });

    private static Task HandleDeleteFolderAuditAsync(HttpContext context) =>
        ExecuteGuardedAsync(context, mutation: true, async (principal, facts, _, db, tx) =>
        {
            var ct = context.RequestAborted;
            if (!Guid.TryParseExact(context.Request.RouteValues["targetId"]?.ToString(), "D", out var targetId))
                throw new WorkstationException("folder_audit_target_not_found", 404);

            string? existingStation = null;
            string? existingPath = null;
            await using (var select = new NpgsqlCommand("""
                select station_key, local_path
                from public.workstation_folder_audit_targets625
                where target_id = @id and revoked_at is null
                for update
                """, db, tx))
            {
                select.Parameters.AddWithValue("id", targetId);
                await using var reader = await select.ExecuteReaderAsync(ct);
                if (await reader.ReadAsync(ct))
                {
                    existingStation = reader.GetString(0);
                    existingPath = reader.GetString(1);
                }
            }
            if (existingStation is null)
                throw new WorkstationException("folder_audit_target_not_found", 404);

            try
            {
                await WorkstationWorkspaceReader.ResolveStationAsync(db, tx, facts, existingStation, ct);
            }
            catch (ReportRequestException ex) when (ex.Status == 404)
            {
                throw new WorkstationException("folder_audit_target_not_found", 404);
            }

            await using (var revoke = new NpgsqlCommand("""
                update public.workstation_folder_audit_targets625
                set revoked_at = statement_timestamp(),
                    revoked_by = @actor,
                    status = 'revoked',
                    status_detail = '',
                    updated_at = statement_timestamp()
                where target_id = @id and revoked_at is null
                """, db, tx))
            {
                revoke.Parameters.AddWithValue("id", targetId);
                revoke.Parameters.AddWithValue("actor", ActorText(principal));
                if (await revoke.ExecuteNonQueryAsync(ct) != 1)
                    throw new WorkstationException("folder_audit_target_not_found", 404);
            }

            await AssignmentAudit.AppendEventAsync(
                tx,
                AuditActor(principal),
                "workstation_folder_audit_revoked",
                null,
                null,
                "workstation_folder_audit",
                targetId.ToString("D"),
                null,
                new { station_key = existingStation, local_path = existingPath },
                context.Connection.RemoteIpAddress?.ToString(),
                ct);
            return (200, new JsonObject { ["revoked"] = true, ["target_id"] = targetId.ToString("D") });
        });
}
