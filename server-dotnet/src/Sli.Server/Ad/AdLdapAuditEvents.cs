using System.Globalization;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Entities;
using Sli.Server.Storage.EventReports;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Ad;

internal static class AdLdapAuditEvents
{
    internal static async Task<JsonObject> ReadAsync(NpgsqlConnection db, AdV2Request request,
        IConfiguration configuration, CancellationToken ct)
    {
        if (!int.TryParse(request.Cursor ?? "0", NumberStyles.None, CultureInfo.InvariantCulture, out int offset)
            || offset > int.MaxValue - request.Limit)
            throw new AdInputException("report_cursor_invalid");
        var sources = await AdAuditSources.ResolveAsync(db, request, DcLdapAudit.Channel, ct);
        var period = request.Params["period"]!;
        var rows = sources.Allowed.Length == 0 ? [] : await AdJson.ReadAsync(db, $"""
            with observed as (
                select e.server_id, e.event_id, e.time_created_utc,
                       case when e.server_id=any($6) then coalesce(nullif(s.fqdn,''),s.hostname) end as controller,
                       case when e.event_id=2889 and e.server_id=any($7) then e.fields->>'LdapClientIp' end as client_ip,
                       case e.event_id
                         when 2889 then case e.fields->>'LdapBindType'
                           when '0' then 'unsigned_sasl' when '1' then 'cleartext_simple' else 'unspecified_bind' end
                         when 3039 then 'cbt_failure' when 3074 then 'cbt_invalid_compat' when 3075 then 'cbt_missing_compat'
                       end as observation
                from ({EntityShortSql.Source("$1", daily:false)}) e
                join servers s on s.id=e.server_id and s.domain_id=e.domain_id and s.role='domain_controller'
                where e.server_id=any($2) and e.time_created_utc>=$3 and e.time_created_utc<$4
                  and e.channel='{DcLdapAudit.Channel}' and lower(e.provider_name)='{DcLdapAudit.Provider.ToLowerInvariant()}'
                  and e.event_id=any($5)
            ), counted as (
                select controller, client_ip, event_id, observation, count(*) as occurrences,
                       max(time_created_utc) as observed_at_utc,
                       case when controller is not null then server_id end as visible_server
                from observed group by controller, client_ip, event_id, observation, visible_server
            )
            select controller, client_ip, event_id, observation, occurrences, observed_at_utc,
                   (row_number() over(order by observed_at_utc desc, visible_server, event_id, observation, client_ip))::text as row_id
            from counted order by observed_at_utc desc, visible_server, event_id, observation, client_ip limit $8 offset $9
            """, ct, EventReadService.ShortBoundary(configuration), sources.Allowed, period.Time("from_utc"), period.Time("to_utc"),
            DcLdapAudit.EventIds, sources.Named, sources.Technical, request.Limit + 1, offset);

        var coverage = await sources.CoverageAsync(db, ldap: true, ct);
        var more = rows.Count > request.Limit;
        if (more) rows.RemoveAt(request.Limit);
        bool partial = coverage["policy_incomplete"]?.GetValue<bool>() == true || rows.Count == 0 && sources.Limited;
        var result = AdV2Store.Result(request.Key, partial ? "partial" : rows.Count > 0 ? "ok" : "empty", coverage: coverage);
        result["collections"]!["ldap_audit"] = Array(rows);
        result["has_more"] = more;
        result["next_cursor"] = more ? (offset + rows.Count).ToString(CultureInfo.InvariantCulture) : null;
        result["window"] = Obj(new { from_utc = period.Text("from_utc"), to_utc_exclusive = period.Text("to_utc") });
        return result;
    }
}
