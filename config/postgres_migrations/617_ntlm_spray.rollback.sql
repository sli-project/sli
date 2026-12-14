begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_threshold418'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=617 and name='ntlm_spray')
       or exists(select 1 from public.schema_migrations where version>617) then
        raise exception 'ntlm_spray617_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
do $$ declare saved record;
begin
    if exists(select 1 from public.failed_logon_spray_inputs555 where workstation is not null or validation_kind=4776) then
        raise exception 'ntlm_spray617_inputs_retained' using errcode='55000';
    end if;
    for saved in select definition from public.ntlm_spray_restore617 loop execute saved.definition; end loop;
end $$;
drop function public.ntlm_history617(jsonb,text[],timestamptz,timestamptz,bigint,boolean,text[],bigint);
drop table public.ntlm_spray_restore617;
create or replace view public.password_threshold_inputs555 as
    select time_created_utc,event_id,event_record_id,event_kind,domain_id,actor,target,source,computer,
        method,outcome,fields,source_sha256,method#>>'{$origin,source_instance_id}' as source_instance_id,false as counted
    from public.event_hot
    union all
    -- Match event_hot's column types so evidence joins can use both event ID indexes.
    select time_created_utc,event_id,event_record_id,4625,domain_id,
        null::varchar(512),account::varchar(512),source::varchar(512),computer::varchar(512),
        jsonb_build_object('$origin',origin,'$channel','Security','$provider',provider,
            '$principals',jsonb_build_object('TargetUserName',account,'TargetDomainName',account_domain,'IpAddress',source)),
        jsonb_build_object('Status',status,'SubStatus','0xc0000064'),
        '{}'::jsonb,source_sha256,origin->>'source_instance_id',true
    from public.failed_logon_spray_inputs555;
alter table public.failed_logon_spray_inputs555 drop column validation_kind, drop column workstation;
reset role;
delete from public.schema_migrations where version=617 and name='ntlm_spray';
commit;
