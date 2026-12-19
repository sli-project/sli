using System.Globalization;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;

namespace Sli.Server.Workstations;

internal sealed record WorkstationSoftwareQuery(string Mode, string Window, string Filter, string Scope, string Search, int Page, int Limit)
{
    internal static WorkstationSoftwareQuery Parse(IQueryCollection query)
    {
        string Get(string key, string fallback = "") => query.TryGetValue(key, out var values) ? values.ToString() : fallback;
        string mode = Get("mode", "all"), window = Get("window", "latest"), filter = Get("filter", "all"),
            scope = Get("scope"), search = Get("search").Trim();
        if (mode is not ("all" or "changes") || window is not ("latest" or "unreviewed") || mode == "all" && window != "latest"
            || filter is not ("all" or "appeared" or "version_changed" or "not_found" or "not_reviewed")
            || mode == "all" && filter == "not_found"
            || scope is not ("" or "machine" or "user" or "appx") && !(scope.Length is > 5 and <= 64
                && (scope.StartsWith("user:", StringComparison.Ordinal) || scope.StartsWith("appx:", StringComparison.Ordinal))
                && WorkstationSoftware.IsUserSid(scope[5..]))
            || search.Length > 256 || search.Any(char.IsControl)
            || !int.TryParse(Get("page", "1"), NumberStyles.None, CultureInfo.InvariantCulture, out int page) || page < 1
            || !int.TryParse(Get("limit", "50"), NumberStyles.None, CultureInfo.InvariantCulture, out int limit)
            || limit is not (25 or 50 or 100 or 200))
            throw new WorkstationException("workstation_software_query_invalid");
        return new(mode, window, filter, scope, search, page, limit);
    }
}

internal static class WorkstationSoftwareReader
{
    internal static async Task<JsonObject> ReadAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonObject station,
        WorkstationSoftwareQuery query, bool canReview, CancellationToken ct)
    {
        var server = station.Number("server_id");
        var domain = station.Number("domain_id");
        Guid.TryParse(station.Text("source_instance_id"), out var source);
        var sourceRows = query.Mode == "all" ? CurrentRows : query.Window == "latest" ? LatestChanges : OpenChanges;
        await using var command = new NpgsqlCommand(Basis + sourceRows + Result, db, tx);
        WorkstationSoftwareInventory.BindStation(command, server, domain, source);
        command.Parameters.AddWithValue("profile_domain", station.Number("ad_domain_id"));
        command.Parameters.AddWithValue("scope", query.Scope);
        command.Parameters.AddWithValue("search", query.Search);
        command.Parameters.AddWithValue("filter", query.Filter);
        command.Parameters.AddWithValue("limit", query.Limit);
        command.Parameters.AddWithValue("offset", (query.Page - 1L) * query.Limit);
        var result = JsonNode.Parse((string)(await command.ExecuteScalarAsync(ct))!)!.AsObject();
        result["station_id"] = station.Text("station_id");
        result["mode"] = query.Mode;
        result["window"] = query.Window;
        result["page"] = query.Page;
        result["limit"] = query.Limit;
        result["can_review"] = canReview && server > 0 && source != Guid.Empty;
        result["agent_last_contact_utc"] = station["last_seen"]?.DeepClone();
        return result;
    }

    private const string Basis = """
        with latest as (
            select checked_at,received_at,compared_at,previous_at from public.workstation_software_checks566
            where server_id=@server and domain_id=@domain and source_id=@source
        ), scopes as materialized (
            select s.scope,s.status,s.attempted_at,s.successful_at,s.previous_at,
                s.attempted_at=s.latest_check as included_in_last_check,
                coalesce(names.profile_name,s.profile_name) as profile_name,nullif(split_part(s.scope,':',2),'') as profile_sid
            from (
                select s.scope,s.status,s.attempted_at,s.successful_at,s.previous_at,s.profile_name,l.checked_at as latest_check
                from public.workstation_software_scopes566 s cross join latest l
                where s.server_id=@server and s.domain_id=@domain and s.source_id=@source
            ) s
            left join lateral (
                select min(coalesce(nullif(v.attributes_json#>>'{attributes,display_name}',''),
                    nullif(v.attributes_json#>>'{attributes,sam_account_name}',''),
                    nullif(d.attributes_json->>'display_name',''),nullif(d.attributes_json->>'sam_account_name',''),
                    nullif(d.attributes_json->>'name',''),nullif(d.attributes_json->>'samAccountName',''))) as profile_name
                from public.ad_context_entity_aliases a join public.entities_v2 e on e.id=a.entity_id
                join public.storage_v2_entity_type kind on kind.id=e.entity_type_id
                left join public.entity_details_v2 d on d.entity_id=e.id
                left join public.ad_context_entity_versions v on v.entity_id=e.id and v.source_section='directory_accounts'
                    and v.valid_to_utc is null
                where a.domain_id=@profile_domain and a.alias_type='object_sid'
                    and a.normalized_value=lower(nullif(split_part(s.scope,':',2),''))
                    and e.domain_id=@profile_domain and kind.value='ad_user' and public.entity_v2_is_active(e.id)
                having count(distinct e.id)=1
            ) names on true
        ), station_rows as (

        """;
    internal const string VisibleChange =
        "lower(trim(coalesce(c.after_entry->>'name', c.before_entry->>'name', ''))) <> 'sli agent .net'";
    private const string CurrentRows = $"""
        select e.scope,e.entry_id,e.entry,c.id,c.kind,c.before_entry,c.after_entry,c.reviewed_at,c.reviewed_by,
            c.previous_at,c.checked_at
        from public.workstation_software_entries566 e
        left join public.workstation_software_changes566 c on c.id=e.latest_change and {VisibleChange}
            and (c.server_id,c.domain_id,c.source_id,c.scope,c.entry_id)=(e.server_id,e.domain_id,e.source_id,e.scope,e.entry_id)
        where e.server_id=@server and e.domain_id=@domain and e.source_id=@source
        """;
    private const string Changes = """
        select c.scope,c.entry_id,coalesce(c.after_entry,c.before_entry) as entry,c.id,c.kind,c.before_entry,c.after_entry,
            c.reviewed_at,c.reviewed_by,c.previous_at,c.checked_at
        from public.workstation_software_changes566 c
        where c.server_id=@server and c.domain_id=@domain and c.source_id=@source
        """ + " and " + VisibleChange + " and ";
    private const string LatestChanges = Changes + "c.checked_at=(select compared_at from latest)";
    private const string OpenChanges = Changes + "c.reviewed_at is null";
    private const string Result = """

        ), searched as materialized (
            select r.*,s.profile_name,s.profile_sid,s.successful_at,
                case r.kind when 'appeared' then 0 when 'version_changed' then 1 when 'not_found' then 2 else 3 end as rank
            from station_rows r join scopes s using(scope)
            where (@scope='' or r.scope=@scope or split_part(r.scope,':',1)=@scope)
                and (@search='' or exists (
                    select 1 from unnest(array[r.entry->>'name',r.entry->>'publisher',r.entry->>'version',
                        r.before_entry->>'name',r.before_entry->>'publisher',r.before_entry->>'version',r.scope,s.profile_name]) as fields(value)
                    where strpos(lower(fields.value collate pg_catalog.pg_unicode_fast),
                        lower(@search collate pg_catalog.pg_unicode_fast))>0))
        ), filtered as (
            select * from searched
            where @filter='all' or kind=@filter or @filter='not_reviewed' and id is not null and reviewed_at is null
        ), page as (
            select * from filtered
            order by rank,reviewed_at is not null,entry->>'name',scope,entry_id,checked_at desc,id
            limit @limit offset @offset
        )
        select jsonb_build_object(
            'state',case when not exists(select 1 from scopes where successful_at is not null) then 'not_collected'
                         when not exists(select 1 from filtered) then 'empty' else 'ok' end,
            'last_check_utc',(select checked_at from latest),'received_at_utc',(select received_at from latest),
            'compared_check_utc',(select compared_at from latest),'previous_comparable_check_utc',(select previous_at from latest),
            'scopes',coalesce((select jsonb_agg(jsonb_build_object(
                'scope',scope,'profile_name',coalesce(profile_name,profile_sid),'status',status,'attempted_at_utc',attempted_at,
                'successful_at_utc',successful_at,'previous_comparable_check_utc',previous_at,
                'included_in_last_check',included_in_last_check) order by scope) from scopes),'[]'::jsonb),
            'counts',(select jsonb_build_object('all',count(*),'appeared',count(*) filter(where kind='appeared'),
                'version_changed',count(*) filter(where kind='version_changed'),'not_found',count(*) filter(where kind='not_found'),
                'not_reviewed',count(*) filter(where id is not null and reviewed_at is null)) from searched),
            'total',(select count(*) from filtered),
            'items',coalesce((select jsonb_agg(jsonb_build_object(
                'scope',scope,'entry_id',entry_id,'entry',entry,'change_id',id,'kind',kind,
                'before',before_entry,'after',after_entry,'checked_at_utc',coalesce(checked_at,successful_at),'previous_check_utc',previous_at,
                'review_state',case when id is null then null when reviewed_at is null then 'not_reviewed' else 'reviewed' end,
                'reviewed_at_utc',reviewed_at,'reviewed_by',reviewed_by,
                'source',jsonb_build_object('type',case when scope like 'appx:%' then 'appx' else 'registry' end,
                    'registry_view',entry->>'view','profile_sid',profile_sid,'profile_name',coalesce(profile_name,profile_sid)))
                order by rank,reviewed_at is not null,entry->>'name',scope,entry_id,checked_at desc,id)
                from page),'[]'::jsonb))::text
        """;
}
