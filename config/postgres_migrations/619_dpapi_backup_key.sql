begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_dpapi_backup_key619'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=610 and name='workstation_sysmon')
       or exists(select 1 from public.schema_migrations where version>=619) then
        raise exception 'dpapi_backup_key619_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Extend only the Security/Auditing branch and the existing scoped DC policy
-- allow-list. Only backup key reads retain ObjectName on a 4662 short row.
do $patch$
declare
    reader regprocedure:='public.short_t109_events337(jsonb,timestamptz,timestamptz)'::regprocedure;
    policy regprocedure:='public.ensure_default_qw_policy_v262(text,integer,text)'::regprocedure;
    body text;
    old_reader constant text:='h.event_kind in(4612,4616,4621,4702,4704,4705,4794,4865,4866,4867,4906,4907,4912)';
    new_reader constant text:='('||old_reader||' or (h.event_kind=4662 and h.fields->>''ObjectName'' is not null))';
    old_rule constant text:=$rule$'qw.dc-dsrm-password'$rule$;
    new_rule constant text:=$rule$'qw.dc-dpapi-backup-key','qw.dc-dsrm-password'$rule$;
begin
    body:=pg_get_functiondef(reader);
    if strpos(body,old_reader)=0 then raise exception 'dpapi_reader_shape619'; end if;
    execute replace(body,old_reader,new_reader);
    body:=pg_get_functiondef(policy);
    if strpos(body,old_rule)=0 then raise exception 'dpapi_policy_shape619'; end if;
    execute replace(body,old_rule,new_rule);
end $patch$;

update public.semantic_policy_admission set enabled=true,updated_by='system:defaults',updated_at=now()
where not enabled and policy_id like 'default:qw.dc-dpapi-backup-key:%' and updated_by='system:dpapi-rollback619';

insert into public.schema_migrations(version,name) values(619,'dpapi_backup_key');
reset role;
commit;
