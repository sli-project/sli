using System.Globalization;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Entities;
using Sli.Server.Storage.EventReports;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Ad;

// Historical counts only. Scope by the Security log on each readable controller
// before aggregation and never select an account, a machine, or raw provider data.
internal static class AdDpapiActivity
{
    internal static async Task<JsonObject> ReadAsync(NpgsqlConnection db, AdV2Request request,
        IConfiguration configuration, CancellationToken ct)
    {
        if (!int.TryParse(request.Cursor ?? "0", NumberStyles.None, CultureInfo.InvariantCulture, out int offset)
            || offset > int.MaxValue - request.Limit)
            throw new AdInputException("report_cursor_invalid");
        var sources = await AdAuditSources.ResolveAsync(db, request, DcDpapiAudit.Channel, ct);
        var period = request.Params["period"]!;
        var rows = sources.Allowed.Length == 0 ? [] : await AdJson.ReadAsync(db, $"""
            with observations as (
                select date_trunc('hour',e.time_created_utc,'UTC') as hour_utc, e.event_id,
                       case e.outcome->>'keywords'
                            when '{DcDpapiAudit.Success}' then 'audit_success'
                            when '{DcDpapiAudit.Failure}' then 'audit_failure'
                            else 'unknown' end as outcome
                from ({EntityShortSql.Source("$1", daily:false)}) e
                join servers s on s.id=e.server_id and s.domain_id=e.domain_id and s.role='domain_controller'
                where e.server_id=any($2) and e.domain_id=any($3)
                  and e.time_created_utc >= $4 and e.time_created_utc < $5
                  and e.event_id in (4692,4693) and e.channel='Security'
                  and lower(e.provider_name)='microsoft-windows-security-auditing'
            )
            select hour_utc, event_id, outcome, count(*) as occurrences,
                   concat(extract(epoch from hour_utc),':',event_id,':',outcome) as row_id
            from observations group by hour_utc, event_id, outcome
            order by hour_utc desc, event_id, outcome limit $6 offset $7
            """, ct, EventReadService.ShortBoundary(configuration), sources.Allowed, request.Domains,
            period.Time("from_utc"), period.Time("to_utc"), request.Limit + 1, offset);
        var more = rows.Count > request.Limit;
        if (more) rows.RemoveAt(request.Limit);
        var result = AdV2Store.Result(request.Key, sources.Limited ? "partial" : rows.Count == 0 ? "empty" : "ok",
            coverage: Obj(new { scope_limited = sources.Limited }));
        result["collections"]![DcDpapiAudit.Group] = Array(rows);
        result["has_more"] = more;
        result["next_cursor"] = more ? (offset + rows.Count).ToString(CultureInfo.InvariantCulture) : null;
        result["window"] = Obj(new { from_utc = period.Text("from_utc"), to_utc_exclusive = period.Text("to_utc") });
        return result;
    }
}
