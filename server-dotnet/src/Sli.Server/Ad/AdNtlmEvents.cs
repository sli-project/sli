using System.Globalization;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Entities;
using Sli.Server.Storage.EventReports;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Ad;

// A history of observed DC events. These rows do not change the result of a current
// infrastructure check, and carry no raw payload, user, directory DN or event link.
internal static class AdNtlmEvents
{
    internal static async Task<JsonObject> ReadAsync(NpgsqlConnection db, AdV2Request request,
        IConfiguration configuration, CancellationToken ct)
    {
        if (!int.TryParse(request.Cursor ?? "0", NumberStyles.None, CultureInfo.InvariantCulture, out int offset)
            || offset > int.MaxValue - request.Limit)
            throw new AdInputException("report_cursor_invalid");

        var sources = await AdAuditSources.ResolveAsync(db, request, DcCursor.Ntlm, ct);
        var period = request.Params["period"]!;
        var start = period.Time("from_utc");
        var end = period.Time("to_utc");
        // The agent canonicalizes accepted unsigned 32-bit flags. Classify the
        // negotiated SIGN bit independently of event severity and authentication outcome.
        var rows = sources.Allowed.Length == 0 ? [] : await AdJson.ReadAsync(db, $"""
            with observed as (
                select e.domain_id, s.id as server_id, coalesce(nullif(s.fqdn,''),s.hostname) as controller,
                       e.event_id, e.time_created_utc,
                       case when e.event_id=8004 then e.fields->>'WorkstationName'
                            when e.event_id in (4022,4023) then e.fields->>'RemoteClientMachine'
                            else e.fields->>'AccountMachine' end as client,
                       case when e.event_id=8004 then e.fields->>'SChannelName'
                            when e.event_id in (4022,4023) then coalesce(nullif(s.fqdn,''),s.hostname)
                            else e.fields->>'ServerName' end as target,
                       case when e.event_id=8004 then 'not_available'
                            when length(e.fields->>'NegotiatedFlags')=10 and e.fields->>'NegotiatedFlags' ~ '^0x[0-9A-F]+$' then
                              case when substring(e.fields->>'NegotiatedFlags' from 9 for 1) in ('1','3','5','7','9','B','D','F')
                                   then 'negotiated' else 'absent' end
                            else 'unparsed' end as signing
                from ({EntityShortSql.Source("$1", daily:false)}) e
                join servers s on s.id=e.server_id and s.domain_id=e.domain_id and s.role='domain_controller'
                where e.server_id=any($2) and e.time_created_utc>=$3 and e.time_created_utc<$4
                  and e.channel='Microsoft-Windows-NTLM/Operational'
                  and ((e.event_id in (4022,4023) and lower(e.provider_name)='microsoft-windows-ntlm')
                    or (e.event_id in (8004,4030,4031,4032,4033) and lower(e.provider_name)='microsoft-windows-security-netlogon'))
            )
            select d.fqdn as domain_name, o.controller, o.event_id, o.client, o.target, o.signing,
                   case when o.event_id=8004 then 'domain' when o.event_id in (4022,4023) then 'receiving_server'
                        when o.event_id in (4030,4031) then 'account_dc' else 'server_dc' end as observation,
                   count(*) as occurrences, max(o.time_created_utc) as observed_at_utc,
                   concat(o.domain_id,':',o.server_id,':',o.event_id,':',o.signing,':',o.client,':',o.target) as row_id
            from observed o join domains d on d.id=o.domain_id
            group by o.domain_id, d.fqdn, o.server_id, o.controller, o.event_id, o.client, o.target, o.signing
            order by observed_at_utc desc, o.domain_id, o.server_id, o.event_id, o.client, o.target, o.signing
            limit $5 offset $6
            """, ct, EventReadService.ShortBoundary(configuration), sources.Allowed, start, end, request.Limit + 1, offset);

        var more = rows.Count > request.Limit;
        if (more) rows.RemoveAt(request.Limit);
        var coverage = await sources.CoverageAsync(db, ldap: false, ct);
        // Current MSI reports the channel, never the OS policies that generate NTLM events.
        var result = AdV2Store.Result(request.Key, "partial", coverage: coverage);
        result["collections"]!["ntlm_events"] = Array(rows);
        result["has_more"] = more;
        result["next_cursor"] = more ? (offset + rows.Count).ToString(CultureInfo.InvariantCulture) : null;
        result["window"] = Obj(new { from_utc = period.Text("from_utc"), to_utc_exclusive = period.Text("to_utc") });
        return result;
    }
}
