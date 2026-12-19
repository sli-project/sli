begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_kerberos_tickets664'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=659 and name='workstation_folder_audit_journal')
       or exists(select 1 from public.schema_migrations where version>=664) then
        raise exception 'kerberos_tickets664_preflight' using errcode='55000';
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
    if strpos(body,old_rule)=0 then raise exception 'ticket_policy_shape664'; end if;
    execute replace(body,old_rule,new_rule);
end $patch$;

update public.semantic_policy_admission set enabled=true,updated_by='system:defaults',updated_at=now()
where not enabled and split_part(policy_id,':',1)='default'
  and split_part(policy_id,':',2) in ('qw.golden-ticket','qw.golden-ticket-encryption','qw.golden-ticket-sid','qw.pass-ticket') and updated_by='system:ticket-rollback664';

insert into public.schema_migrations(version,name) values(664,'kerberos_tickets');
reset role;
commit;
