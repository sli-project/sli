using System.Text.Json.Nodes;
using Sli.Server.Entities;

namespace Sli.Server.Storage.EventReports;

internal sealed partial class EventReadService
{
    async Task<JsonObject> ShortEntitiesAsync(long id,
        Func<string,IReadOnlyDictionary<string,object>,CancellationToken,Task<List<JsonObject>>> query,CancellationToken ct)
    {
        string cte="with short_events as ("+EntityShortSql.Source("@boundary",daily:false)+") ";
        var args=new Dictionary<string,object> { ["id"]=id,["boundary"]=ShortBoundary(config) };
        var rows=await query(cte+"""
            , anchor as materialized (
                select e.domain_id,e.event_id,e.actor,e.target,e.source,e.computer,e.method,e.fields
                from short_events e join servers s on s.id=e.server_id and s.domain_id=e.domain_id
                where e.id=@id
            ), related as (
                select distinct entity.id,kind.value as type,entity.natural_key,entity.display_name,link.link_role,1.0 as confidence
                from anchor e
                cross join lateral public.short_event_entity_links339(e.event_id,e.actor,e.target,e.source,e.computer,e.method,e.fields) link
                cross join lateral public.event_entities_by_key506(e.domain_id,link.natural_key) entity
                join storage_v2_entity_type kind on kind.id=entity.entity_type_id
                order by entity.id,link.link_role limit 30
            )
            select related.*
            from (select 1 from anchor limit 1) present
            left join related on true
            order by related.id,related.link_role
            """,args,ct);
        bool found=rows.Count>0;
        var items=new JsonArray();
        foreach(var row in rows)
            if(row["id"] is not null) items.Add(row);
        return new() { ["api_version"]="v1",["event_db_id"]=id,["event_found"]=found,
            ["evidence_status"]=found?items.Count>0?"present":"zero_extracted":"event_not_found",
            ["items"]=items,["limit"]=30,["warning"]=null };
    }
}
