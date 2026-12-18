begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstations_v2_pattern_aliases655'));

do $preflight$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not pg_has_role(session_user,'adlog_user','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=654 and name='journal_buckets')
       or exists(select 1 from public.schema_migrations where version>=655)
       or to_regclass('public.workstation_unwanted_software_categories625') is null then
        raise exception 'workstations_v2_pattern_aliases655_preflight' using errcode='55000';
    end if;
end $preflight$;

set local role adlog_storage_owner;

update public.workstation_unwanted_software_categories625 c
set patterns = (
    select coalesce(jsonb_agg(val order by ord), '[]'::jsonb)
    from (
        select val, min(ord) as ord
        from (
            select elem as val, idx as ord
            from jsonb_array_elements(c.patterns) with ordinality t(elem, idx)
            union all
            select to_jsonb(alias), 1000 + a.idx
            from unnest(v.aliases) with ordinality a(alias, idx)
        ) combined
        group by val
    ) deduped
)
from (values
    ('ai', array['ChatGPT','Claude']),
    ('cloud', array['Telegram Desktop']),
    ('tunnels', array['Happ']),
    ('p2p', array['uTorrent'])
) as v(category_id, aliases)
where c.category_id = v.category_id
  and c.updated_by = 'migration:625';

reset role;
insert into public.schema_migrations(version,name) values(655,'workstations_v2_pattern_aliases');
commit;
