begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_directory_defaults633'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=632 and name='workstation_controls_legacy')
       or exists(select 1 from public.schema_migrations where version>=633) then
        raise exception 'directory_defaults633_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

do $patch$
declare
    policy regprocedure:='public.ensure_default_qw_policy_v262(text,integer,text)'::regprocedure;
    body text;
    old_rule constant text:=$rule$'qw.dc-dsrm-password'$rule$;
    new_rule constant text:=$rule$'qw.dcsync','qw.new-account-admin','qw.dc-dsrm-password'$rule$;
begin
    body:=pg_get_functiondef(policy);
    if strpos(body,old_rule)=0 then raise exception 'directory_policy_shape633'; end if;
    execute replace(body,old_rule,new_rule);
end $patch$;

update public.semantic_policy_admission set enabled=true,updated_by='system:defaults',updated_at=now()
where not enabled and (policy_id like 'default:qw.dcsync:%' or policy_id like 'default:qw.new-account-admin:%') and updated_by='system:directory-rollback633';

insert into public.schema_migrations(version,name) values(633,'directory_defaults');
reset role;
commit;
