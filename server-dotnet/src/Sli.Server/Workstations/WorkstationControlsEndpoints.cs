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
using Sli.Server.Infrastructure;
using Sli.Server.Reporting.V2;
using Sli.Server.Storage.EventReports;

namespace Sli.Server.Workstations;

internal static class WorkstationControlsEndpoints
{
    private const string Prefix = "/api/v2/reports/workstations.overview";
    internal const string ControlsRoute = Prefix + "/controls";
    internal const string CategoryRoute = Prefix + "/unwanted-software/categories/{categoryId}";
    internal const string ExceptionsRoute = Prefix + "/unwanted-software/exceptions";
    internal const string ExceptionRoute = ExceptionsRoute + "/{exceptionId}";
    internal const string FolderAuditsRoute = Prefix + "/folder-audits";
    internal const string FolderAuditRoute = FolderAuditsRoute + "/{targetId}";

    private static readonly HashSet<string> AllowedSeverities = ["critical", "high", "medium", "low"];

    internal static void Map(IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet(ControlsRoute, HandleGetControlsAsync);
        endpoints.MapPut(CategoryRoute, HandleUpdateCategoryAsync);
        endpoints.MapPost(ExceptionsRoute, HandleCreateExceptionAsync);
        endpoints.MapDelete(ExceptionRoute, HandleDeleteExceptionAsync);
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
        HttpContext context, bool mutation, CancellationToken ct)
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

    private static async Task ExecuteGuardedAsync(HttpContext context, bool mutation,
        Func<Principal, AccessFacts, AccessDecision, NpgsqlConnection, NpgsqlTransaction, Task<(int Status, JsonObject Body)>> work)
    {
        var ct = context.RequestAborted;
        context.Response.Headers.CacheControl = "no-store";
        try
        {
            if (await AuthorizeAsync(context, mutation, ct) is not { } auth) return;
            var services = context.RequestServices;
            await using var db = await services.GetRequiredService<IPostgresConnectionFactory>().OpenAsync(ct);
            await using var tx = await db.BeginTransactionAsync(mutation ? IsolationLevel.ReadCommitted : IsolationLevel.RepeatableRead, ct);
            if (!mutation)
                await Ws.Exec(db, "set transaction read only; set local statement_timeout='5000ms'; set local constraint_exclusion=off", ct);
            await Ws.Exec(db, "set local time zone 'UTC'; set local jit=off", ct);

            var (status, body) = await work(auth.Principal, auth.Facts, auth.Access, db, tx);
            await tx.CommitAsync(ct);
            await DomainHttp.WriteAsync(context, body, status, ct);
        }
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
            string collection = context.Request.Query["collection"].ToString();
            if (collection is not ("" or "all" or "enabled" or "disabled" or "unbound"))
                throw new WorkstationException("report_parameter_invalid:collection", 400);
            var result = await WorkstationControlsReader.ReadAsync(db, tx, facts, access, domainId, period, from, to, boundary, now,
                context.RequestAborted, collection: collection, principal: principal);
            return (200, result);
        });

    private static Task HandleUpdateCategoryAsync(HttpContext context) =>
        ExecuteGuardedAsync(context, mutation: true, async (principal, _, _, db, tx) =>
        {
            var ct = context.RequestAborted;
            string categoryId = (context.Request.RouteValues["categoryId"]?.ToString() ?? "").Trim();
            if (categoryId.Length is 0 or > 64)
                throw new WorkstationException("unwanted_category_not_found", 404);

            using var body = await AuthJsonBody.ReadAsync(context, ct, 16 * 1024);
            var root = body.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                throw new WorkstationException("unwanted_category_update_invalid", 400);

            string[] allowedKeys = ["enabled", "severity", "patterns"];
            if (root.EnumerateObject().Any(p => !allowedKeys.Contains(p.Name)) || !root.EnumerateObject().Any())
                throw new WorkstationException("unwanted_category_update_invalid", 400);

            bool? enabled = null;
            if (root.TryGetProperty("enabled", out var enabledEl))
            {
                if (enabledEl.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                    throw new WorkstationException("unwanted_category_update_invalid", 400);
                enabled = enabledEl.GetBoolean();
            }

            string? severity = null;
            if (root.TryGetProperty("severity", out var sevEl))
            {
                if (sevEl.ValueKind != JsonValueKind.String || sevEl.GetString() is not { } sevStr
                    || !AllowedSeverities.Contains(sevStr))
                    throw new WorkstationException("unwanted_category_update_invalid", 400);
                severity = sevStr;
            }

            string[]? patterns = null;
            if (root.TryGetProperty("patterns", out var patEl))
            {
                if (patEl.ValueKind != JsonValueKind.Array || patEl.GetArrayLength() > 64)
                    throw new WorkstationException("unwanted_category_update_invalid", 400);
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var list = new List<string>();
                foreach (var item in patEl.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.String)
                        throw new WorkstationException("unwanted_category_update_invalid", 400);
                    string p = (item.GetString() ?? "").Trim();
                    if (p.Length is 0 or > 256 || p.Any(char.IsControl))
                        throw new WorkstationException("unwanted_category_update_invalid", 400);
                    if (seen.Add(p))
                        list.Add(p);
                }
                patterns = list.ToArray();
            }

            await using var cmd = new NpgsqlCommand("""
                update public.workstation_unwanted_software_categories625
                set enabled = coalesce(@enabled, enabled),
                    severity = coalesce(@severity, severity),
                    severity_chosen = severity_chosen or @severity is not null,
                    version = version + 1,
                    patterns = coalesce(@patterns, patterns),
                    updated_at = statement_timestamp(),
                    updated_by = @actor
                where category_id = @id
                returning jsonb_build_object(
                    'category_id', category_id,
                    'display_name_en', display_name_en,
                    'display_name_ru', display_name_ru,
                    'severity', severity,
                    'enabled', enabled,
                    'action_mode', action_mode,
                    'patterns', patterns,
                    'sort_order', sort_order,
                    'updated_at_utc', updated_at,
                    'updated_by', updated_by
                )::text
                """, db, tx);
            cmd.Parameters.AddWithValue("id", categoryId);
            cmd.Parameters.AddWithValue("enabled", NpgsqlDbType.Boolean, (object?)enabled ?? DBNull.Value);
            cmd.Parameters.AddWithValue("severity", NpgsqlDbType.Text, (object?)severity ?? DBNull.Value);
            cmd.Parameters.AddWithValue("patterns", NpgsqlDbType.Jsonb,
                patterns is null ? DBNull.Value : JsonSerializer.Serialize(patterns));
            cmd.Parameters.AddWithValue("actor", ActorText(principal));

            if (await cmd.ExecuteScalarAsync(ct) is not string json)
                throw new WorkstationException("unwanted_category_not_found", 404);

            var result = JsonNode.Parse(json)!.AsObject();
            await AssignmentAudit.AppendEventAsync(
                tx,
                AuditActor(principal),
                "workstation_unwanted_category_updated",
                null,
                null,
                "workstation_unwanted_category",
                categoryId,
                null,
                new
                {
                    enabled = result["enabled"]!.GetValue<bool>(),
                    severity = result.Text("severity"),
                    pattern_count = result["patterns"]!.AsArray().Count,
                },
                context.Connection.RemoteIpAddress?.ToString(),
                ct);
            return (200, result);
        });

    private static async Task AdvanceCategoryVersionAsync(
        NpgsqlConnection db, NpgsqlTransaction tx, string categoryId, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("""
            update public.workstation_unwanted_software_categories625
            set version = version + 1 where category_id = @id
            """, db, tx);
        cmd.Parameters.AddWithValue("id", categoryId);
        if (await cmd.ExecuteNonQueryAsync(ct) != 1)
            throw new WorkstationException("unwanted_category_not_found", 404);
    }

    private static Task HandleCreateExceptionAsync(HttpContext context) =>
        ExecuteGuardedAsync(context, mutation: true, async (principal, facts, _, db, tx) =>
        {
            var ct = context.RequestAborted;
            using var body = await AuthJsonBody.ReadAsync(context, ct, 4096);
            var root = body.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                throw new WorkstationException("unwanted_exception_invalid", 400);

            string[] allowedKeys = ["station_key", "category_id", "pattern", "reason"];
            if (root.EnumerateObject().Any(p => !allowedKeys.Contains(p.Name))
                || !root.TryGetProperty("station_key", out var stEl) || stEl.ValueKind != JsonValueKind.String
                || !root.TryGetProperty("category_id", out var catEl) || catEl.ValueKind != JsonValueKind.String
                || !root.TryGetProperty("pattern", out var patEl) || patEl.ValueKind != JsonValueKind.String)
                throw new WorkstationException("unwanted_exception_invalid", 400);

            string rawStation = (stEl.GetString() ?? "").Trim();
            string categoryId = (catEl.GetString() ?? "").Trim();
            string pattern = (patEl.GetString() ?? "").Trim();
            string reason = "";
            if (root.TryGetProperty("reason", out var reasonEl))
            {
                if (reasonEl.ValueKind == JsonValueKind.String)
                    reason = (reasonEl.GetString() ?? "").Trim();
                else if (reasonEl.ValueKind != JsonValueKind.Null)
                    throw new WorkstationException("unwanted_exception_invalid", 400);
            }

            if (rawStation.Length is 0 or > 128 || categoryId.Length is 0 or > 64
                || pattern.Length is 0 or > 256 || pattern.Any(char.IsControl)
                || reason.Length > 500 || reason.Any(char.IsControl))
                throw new WorkstationException("unwanted_exception_invalid", 400);

            var station = await WorkstationWorkspaceReader.ResolveStationAsync(db, tx, facts, rawStation, ct);
            string canonicalStationKey = station.Text("station_id")!;

            await AdvanceCategoryVersionAsync(db, tx, categoryId, ct);

            string? json;
            try
            {
                await using var insert = new NpgsqlCommand("""
                    insert into public.workstation_unwanted_software_exceptions625
                        (station_key, category_id, pattern, reason, created_by)
                    values (@station, @category, @pattern, @reason, @actor)
                    returning jsonb_build_object(
                        'exception_id', exception_id::text,
                        'station_key', station_key,
                        'category_id', category_id,
                        'pattern', pattern,
                        'reason', reason,
                        'created_at_utc', created_at,
                        'created_by', created_by
                    )::text
                    """, db, tx);
                insert.Parameters.AddWithValue("station", canonicalStationKey);
                insert.Parameters.AddWithValue("category", categoryId);
                insert.Parameters.AddWithValue("pattern", pattern);
                insert.Parameters.AddWithValue("reason", reason);
                insert.Parameters.AddWithValue("actor", ActorText(principal));
                json = (string?)await insert.ExecuteScalarAsync(ct);
            }
            catch (PostgresException ex) when (ex.SqlState == PostgresErrorCodes.UniqueViolation)
            {
                throw new WorkstationException("unwanted_exception_already_exists", 409);
            }

            var result = JsonNode.Parse(json!)!.AsObject();
            await AssignmentAudit.AppendEventAsync(
                tx,
                AuditActor(principal),
                "workstation_unwanted_exception_created",
                null,
                null,
                "workstation_unwanted_exception",
                result.Text("exception_id"),
                reason.Length > 0 ? reason : null,
                new { station_key = canonicalStationKey, category_id = categoryId, pattern },
                context.Connection.RemoteIpAddress?.ToString(),
                ct);
            return (201, result);
        });

    private static Task HandleDeleteExceptionAsync(HttpContext context) =>
        ExecuteGuardedAsync(context, mutation: true, async (principal, facts, _, db, tx) =>
        {
            var ct = context.RequestAborted;
            if (!Guid.TryParseExact(context.Request.RouteValues["exceptionId"]?.ToString(), "D", out var exceptionId))
                throw new WorkstationException("unwanted_exception_not_found", 404);

            string? existingStation = null;
            string? existingCat = null;
            string? existingPattern = null;
            await using (var select = new NpgsqlCommand("""
                select station_key, category_id, pattern
                from public.workstation_unwanted_software_exceptions625
                where exception_id = @id
                for update
                """, db, tx))
            {
                select.Parameters.AddWithValue("id", exceptionId);
                await using var reader = await select.ExecuteReaderAsync(ct);
                if (await reader.ReadAsync(ct))
                {
                    existingStation = reader.GetString(0);
                    existingCat = reader.GetString(1);
                    existingPattern = reader.GetString(2);
                }
            }
            if (existingStation is null)
                throw new WorkstationException("unwanted_exception_not_found", 404);

            try
            {
                await WorkstationWorkspaceReader.ResolveStationAsync(db, tx, facts, existingStation, ct);
            }
            catch (ReportRequestException ex) when (ex.Status == 404)
            {
                throw new WorkstationException("unwanted_exception_not_found", 404);
            }

            await AdvanceCategoryVersionAsync(db, tx, existingCat!, ct);
            await using (var del = new NpgsqlCommand(
                "delete from public.workstation_unwanted_software_exceptions625 where exception_id = @id", db, tx))
            {
                del.Parameters.AddWithValue("id", exceptionId);
                if (await del.ExecuteNonQueryAsync(ct) != 1)
                    throw new WorkstationException("unwanted_exception_not_found", 404);
            }

            await AssignmentAudit.AppendEventAsync(
                tx,
                AuditActor(principal),
                "workstation_unwanted_exception_deleted",
                null,
                null,
                "workstation_unwanted_exception",
                exceptionId.ToString("D"),
                null,
                new { station_key = existingStation, category_id = existingCat, pattern = existingPattern },
                context.Connection.RemoteIpAddress?.ToString(),
                ct);
            return (200, new JsonObject { ["deleted"] = true, ["exception_id"] = exceptionId.ToString("D") });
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
