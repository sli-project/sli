using System.Data;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Access;
using Sli.Server.Access.Administration;
using Sli.Server.Agents.Control;
using Sli.Server.Auth;
using Sli.Server.Auth.Lifecycle;
using Sli.Server.Domains;
using Sli.Server.Infrastructure;
using Sli.Server.Reporting.V2;

namespace Sli.Server.Workstations;

internal static class WorkstationSoftwareEndpoints
{
    internal const string Route = "/api/v2/reports/workstations.overview/rows/{station}/software";

    internal static void Map(IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet(Route, HandleAsync);
        endpoints.MapPost(Route + "/changes/{change}/review", HandleAsync);
    }

    private static bool CanReview(Principal principal) => !principal.RestrictedReportKey && principal.Role is "admin" or "operator";

    private static async Task HandleAsync(HttpContext context)
    {
        var ct = context.RequestAborted;
        context.Response.Headers.CacheControl = "no-store";
        var services = context.RequestServices;
        bool mutation = HttpMethods.IsPost(context.Request.Method);
        try
        {
            if (services.GetRequiredService<TransportGate>().CheckTransport(context) is { } transport)
            {
                await DomainHttp.WriteFailureAsync(context, transport, ct);
                return;
            }
            var policy = services.GetRequiredService<AuthRequestPolicy>();
            if (mutation && !policy.OriginAllowed(context, policy.Resolve(context)))
                throw new WorkstationException("cross_origin_request_rejected", 403);

            Principal principal = new("local", 0, "operator");
            if (policy.AuthRequired)
            {
                var authentication = await services.GetRequiredService<IPrincipalAuthenticator>().AuthenticateAsync(context, ct);
                if (!authentication.Succeeded)
                {
                    await DomainHttp.WriteFailureAsync(context, authentication.Failure ?? new(401, "authentication_required"), ct);
                    return;
                }
                principal = authentication.Principal!;
                if (TransportGate.CheckViewerRole(principal) is { } role)
                {
                    await DomainHttp.WriteFailureAsync(context, role, ct);
                    return;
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

            bool canReview = CanReview(principal);
            if (mutation && !canReview) throw new WorkstationException("insufficient_permissions", 403);
            var facts = await services.GetRequiredService<IAccessFactsRepository>().LoadAsync(principal, ct);
            await using var db = await services.GetRequiredService<IPostgresConnectionFactory>().OpenAsync(ct);
            await using var tx = await db.BeginTransactionAsync(mutation ? IsolationLevel.ReadCommitted : IsolationLevel.RepeatableRead, ct);
            if (!mutation) await Ws.Exec(db, "set transaction read only", ct);
            await Ws.Exec(db, "set local time zone 'UTC'; set local jit=off", ct);
            var station = await WorkstationWorkspaceReader.ResolveStationAsync(db, tx, facts, context.Request.RouteValues["station"]!.ToString()!, ct);
            if (!await WorkstationSoftwareInventory.AvailableAsync(db, tx, ct))
                throw new WorkstationException("workstation_software_unavailable", 503);

            JsonObject result;
            if (mutation)
            {
                using var body = await AuthJsonBody.ReadAsync(context, ct, 1024);
                if (body.RootElement.EnumerateObject().Count() != 1 || !body.RootElement.TryGetProperty("reviewed", out var value)
                    || value.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                    throw new WorkstationException("workstation_software_review_invalid");
                if (!Guid.TryParseExact(context.Request.RouteValues["change"]?.ToString(), "D", out var id))
                    throw new WorkstationException("workstation_software_change_not_found", 404);
                result = await ReviewAsync(db, tx, station, id, value.GetBoolean(), principal, context.Connection.RemoteIpAddress?.ToString(), ct);
            }
            else
                result = await WorkstationSoftwareReader.ReadAsync(db, tx, station, WorkstationSoftwareQuery.Parse(context.Request.Query), canReview, ct);
            await tx.CommitAsync(ct);
            await DomainHttp.WriteAsync(context, result, 200, ct);
        }
        catch (WorkstationException e) { await DomainHttp.WriteAsync(context, new { error = e.Message }, e.Status, ct); }
        catch (AgentControlException e) { await DomainHttp.WriteAsync(context, new { error = e.Message }, e.Status, ct); }
        catch (ReportRequestException e) { await DomainHttp.WriteAsync(context, new { error = e.Message }, e.Status, ct); }
        catch (AuthInputException e) { await DomainHttp.WriteAsync(context, new { error = e.Code }, e.StatusCode, ct); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (NpgsqlException) when (!context.Response.HasStarted)
        { await DomainHttp.WriteAsync(context, new { error = "workstation_software_unavailable", state = "error" }, 503, ct); }
    }

    private static async Task<JsonObject> ReviewAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonObject station,
        Guid id, bool reviewed, Principal principal, string? address, CancellationToken ct)
    {
        if (!Guid.TryParse(station.Text("source_instance_id"), out var source) || station.Number("server_id") <= 0)
            throw new WorkstationException("workstation_software_change_not_found", 404);
        await using var command = new NpgsqlCommand("""
            with current as materialized (
                select id,reviewed_at,reviewed_by,coalesce(after_entry->>'name',before_entry->>'name') as program
                from public.workstation_software_changes566
                where id=@id and server_id=@server and domain_id=@domain and source_id=@source for update
            ), updated as (
                update public.workstation_software_changes566 c
                set reviewed_at=case when @reviewed then statement_timestamp() end,reviewed_by=case when @reviewed then @actor end
                from current where c.id=current.id and (current.reviewed_at is not null)<>@reviewed
                returning c.id,c.reviewed_at,c.reviewed_by,current.program,true as changed
            ), result as (
                select * from updated
                union all select current.*,false from current where not exists(select 1 from updated)
            )
            select jsonb_build_object('change_id',id,'review_state',case when reviewed_at is null then 'not_reviewed' else 'reviewed' end,
                'reviewed_at_utc',reviewed_at,'reviewed_by',reviewed_by,'changed',changed,
                'program',program)::text from result
            """, db, tx);
        WorkstationSoftwareInventory.BindStation(command, station.Number("server_id"), station.Number("domain_id"), source);
        command.Parameters.AddWithValue("id", id);
        command.Parameters.AddWithValue("reviewed", reviewed);
        command.Parameters.AddWithValue("actor", principal.Id > 0 ? principal.Type + ":" + principal.Id.ToString(CultureInfo.InvariantCulture) : "local");
        if (await command.ExecuteScalarAsync(ct) is not string json)
            throw new WorkstationException("workstation_software_change_not_found", 404);
        var result = JsonNode.Parse(json)!.AsObject();
        if (result["changed"]!.GetValue<bool>())
        {
            await AssignmentAudit.AppendEventAsync(tx, new(principal.Type, principal.Id > 0 ? principal.Id : null),
                "workstation_software_review_changed", null, null, "workstation_software_change", id.ToString("D"), null,
                new { station_id = station.Text("station_id"), reviewed }, address, ct);
            await ActionJournal.AppendAsync(tx, principal.Type, principal.Id, principal.Username, address,
                "workstations", "workstation_software_review_changed", "workstation_software_change", id.ToString("D"),
                result["program"]?.ToString() ?? "Software", null,
                ActionJournal.Diff(new() { ["reviewed"] = !reviewed }, new() { ["reviewed"] = reviewed }), ct);
        }
        result.Remove("program");
        result.Remove("changed");
        return result;
    }
}
