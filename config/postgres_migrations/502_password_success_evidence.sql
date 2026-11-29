begin;
select pg_advisory_xact_lock(hashtext('sli_password_success_evidence502'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=492 and name='workstation_fleet_indexes')
       or exists(select 1 from public.schema_migrations where version>=502) then
        raise exception 'password_success_evidence502_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create table public.password_success_evidence_restore502(definition text not null);
revoke all on public.password_success_evidence_restore502 from public;

do $$
declare original text; patched text;
begin
    original:=pg_get_functiondef('public.publish_password_threshold_facts418(bigint,uuid)'::regprocedure);
    insert into public.password_success_evidence_restore502 values(original);
    -- Keep the earliest matching success in the recent sample alongside the failures.
    -- The sample retains its existing 10 + 40 row bound.
    patched:=replace(original,$old$order by c.time_created_utc desc,c.event_id desc limit 40$old$,
        $new$order by (c.event_id is not distinct from (
             select success.event_id from public.finding_event_copies337 success
             where success.finding_id=p_finding and success.evidence_role='semantic_scenario' and success.event_kind=4624
               and doc->>'rule_id'='qw.password-brute-force'
             order by success.time_created_utc,success.event_id limit 1)) desc,
             c.time_created_utc desc,c.event_id desc limit 40$new$);
    if patched=original then
        raise exception 'password_success_evidence502_function_shape' using errcode='55000';
    end if;
    execute patched;
end $$;

insert into public.schema_migrations(version,name) values(502,'password_success_evidence');
commit;
