begin;
select pg_advisory_xact_lock(hashtext('sli_dc_catalog_live536'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=536 and name='dc_catalog_live')
       or exists(select 1 from public.schema_migrations where version>536) then
        raise exception 'dc_catalog_live536_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

drop function public.read_live_dc_catalog536(text,integer);
drop index public.event_hot_dc_catalog_live536;
delete from public.schema_migrations where version=536 and name='dc_catalog_live';
commit;
