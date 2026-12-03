with requested as (
    select distinct unnest(@p0::text[]) as module_id
), receipts as (
    select requested.module_id,latest.received_at
    from requested cross join lateral (
        select r.received_at from sli_agent_receipts r where r.module_id=requested.module_id
        order by r.received_at desc limit 1
    ) latest
)
select module_id,max(last_received_at) as last_received_at,max(last_imported_at) as last_imported_at,
       max(last_snapshot_completed_at) as last_snapshot_completed_at
from (
    select r.module_id,r.received_at as last_received_at,i.imported_at as last_imported_at,
           null::timestamptz as last_snapshot_completed_at
    from receipts r left join public.latest_plugin_imports543(@p0::text[]) i using(module_id)
    union all
    select module_id,null::timestamptz,
           max(published_at) filter(where publication_state='published'),
           max(completed_at) filter(where transport_state='complete')
    from sli_agent_snapshot_cycles where module_id=any(@p1::text[])
    group by module_id
) facts group by module_id
