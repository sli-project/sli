begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_kerberos_tickets664'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=664 and name='kerberos_tickets')
       or exists(select 1 from public.schema_migrations where version>664) then
        raise exception 'kerberos_tickets664_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

do $patch$
declare
    policy regprocedure:='public.ensure_default_qw_policy_v262(text,integer,text)'::regprocedure;
    body text;
    old_rule constant text:=$rule$'qw.dcsync'$rule$;
    new_rule constant text:=$rule$'qw.golden-ticket','qw.golden-ticket-encryption','qw.golden-ticket-sid','qw.pass-ticket','qw.dcsync'$rule$;
begin
    body:=pg_get_functiondef(policy);
    if strpos(body,new_rule)=0 then raise exception 'ticket_policy_shape664'; end if;
    execute replace(body,new_rule,old_rule);
end $patch$;

update public.semantic_policy_admission set enabled=false,updated_by='system:ticket-rollback664',updated_at=now()
where enabled and updated_by='system:defaults' and split_part(policy_id,':',1)='default'
  and split_part(policy_id,':',2) in ('qw.golden-ticket','qw.golden-ticket-encryption','qw.golden-ticket-sid','qw.pass-ticket');

delete from public.schema_migrations where version=664 and name='kerberos_tickets';
reset role;
commit;
