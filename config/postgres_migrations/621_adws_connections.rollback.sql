begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_adws_connections621'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=621 and name='adws_connections')
       or exists(select 1 from public.schema_migrations where version>621) then
        raise exception 'adws_connections621_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

do $patch$
declare
    reader regprocedure:='public.short_t109_events337(jsonb,timestamptz,timestamptz)'::regprocedure;
    policy regprocedure:='public.ensure_default_qw_policy_v262(text,integer,text)'::regprocedure;
    body text;
    old_reader constant text:='h.event_kind in(4612,4616,4621,4702,4704,4705,4794,4865,4866,4867,4906,4907,4912)';
    new_reader constant text:='('||old_reader||' or h.event_kind=5156)';
    old_rule constant text:=$rule$'qw.dc-dsrm-password'$rule$;
    new_rule constant text:=$rule$'qw.dc-adws-client','qw.dc-dsrm-password'$rule$;
begin
    body:=pg_get_functiondef(reader);
    if strpos(body,new_reader)=0 then raise exception 'adws_reader_shape621'; end if;
    execute replace(body,new_reader,old_reader);
    body:=pg_get_functiondef(policy);
    if strpos(body,new_rule)=0 then raise exception 'adws_policy_shape621'; end if;
    execute replace(body,new_rule,old_rule);
end $patch$;

update public.semantic_policy_admission set enabled=false,updated_by='system:adws-rollback621',updated_at=now()
where enabled and policy_id like 'default:qw.dc-adws-client:%';

drop trigger adws_consent621 on public.sli_agents;
drop function public.adws_consent621();
drop function public.adws_observe621(jsonb,bigint,timestamptz,text);
drop table public.adws_clients621,public.adws_learning621;
delete from public.schema_migrations where version=621 and name='adws_connections';
reset role;
commit;
