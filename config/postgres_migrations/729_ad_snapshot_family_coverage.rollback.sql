begin;
select pg_advisory_xact_lock(hashtext('sli_ad_snapshot_change_history_v1'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=729 and name='ad_snapshot_family_coverage')
       or exists(select 1 from public.schema_migrations where version>729) then
        raise exception 'ad_snapshot_family_coverage729_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

alter table public.ad_snapshot_history_confirmations drop column family_coverage_state;
delete from public.schema_migrations where version=729 and name='ad_snapshot_family_coverage';
reset role;
commit;
