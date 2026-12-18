begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstations_v2_pattern_aliases655'));

do $preflight$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not pg_has_role(session_user,'adlog_user','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=658 and name='workstations_v2_pattern_aliases')
       or exists(select 1 from public.schema_migrations where version>658)
       or to_regclass('public.workstation_unwanted_software_categories625') is null then
        raise exception 'workstations_v2_pattern_aliases655_rollback_preflight' using errcode='55000';
    end if;
end $preflight$;

set local role adlog_storage_owner;

update public.workstation_unwanted_software_categories625 c
set patterns = (
    select coalesce(jsonb_agg(elem order by idx), '[]'::jsonb)
    from jsonb_array_elements(c.patterns) with ordinality t(elem, idx)
    where not ((elem #>> '{}') = any(v.aliases))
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
delete from public.schema_migrations where version=658;
commit;
