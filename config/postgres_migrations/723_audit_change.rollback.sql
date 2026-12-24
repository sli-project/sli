begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_audit_change723'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=723 and name='audit_change')
       or exists(select 1 from public.schema_migrations where version>723) then
        raise exception 'audit_change723_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
do $$ declare original text;
begin
    for original in select definition from public.audit_restore723 loop execute original; end loop;
end $$;
-- A campaign born after upgrade resumes under its first known subcategory.
-- Keep the whole evidence set and restore every pre-upgrade key exactly.
update public.problem_campaigns444 c set group_key=coalesce(
    (select old_key from public.audit_keys723 where finding_id=c.finding_id),
    (select public.audit_campaign_key444(e.method,e.fields) from public.finding_event_copies337 e
     where e.finding_id=c.finding_id and e.event_kind=4719 and public.audit_campaign_key444(e.method,e.fields) is not null
     order by e.time_created_utc,e.event_id limit 1),c.group_key)
where c.group_key ~ '^audit:[0-9]+$';
drop function public.audit_join723(bigint,timestamptz),public.notification_audit723(uuid,uuid),
    public.audit_removed723(bigint,timestamptz),public.audit_change723(bigint,timestamptz);
drop table public.audit_keys723,public.audit_restore723;
delete from public.schema_migrations where version=723;
reset role;
commit;
