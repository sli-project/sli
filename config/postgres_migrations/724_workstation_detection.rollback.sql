begin;
select pg_advisory_xact_lock(hashtext('sli_workstation_detection724'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select from public.schema_migrations where version=724 and name='workstation_detection')
       or exists(select from public.schema_migrations where version>724) then
        raise exception 'workstation_detection724_rollback_preflight';
    end if;
end $$;
set local role adlog_storage_owner;
do $block$
declare r record;
begin
    lock table public.workstation_pending724 in access exclusive mode;
    if exists(select from public.workstation_pending724)
       or exists(select from public.finding_evidence_refs where plugin_id='sli.workstations' and storage_kind='core_event')
       or exists(select from public.semantic_qw_signals where document_json->>'rule_id'='qw.workstation-local-admin')
       or exists(select from public.semantic_risk_policies where definition_json->>'scenario_kind'='qw.workstation-local-admin') then
        raise exception 'workstation_detection724_in_use';
    end if;
    for r in select * from public.workstation_restore724 loop
        if not exists(select from pg_proc where oid=r.signature and proowner=r.owner_oid
            and proacl is not distinct from r.acl and pg_get_functiondef(oid)=r.installed) then
            raise exception 'workstation_function_changed724 %',r.signature;
        end if;
        execute r.prior;
    end loop;
    -- Bindings may have rotated since installation. Remove all workstation core-event
    -- bindings only after the evidence and pending-work guards above have passed.
    delete from public.finding_evidence_source_bindings where plugin_id='sli.workstations' and storage_kind='core_event';
    for r in select * from public.workstation_constraints724 loop
        if not exists(select from pg_constraint where conrelid=r.rel and conname=r.con and pg_get_constraintdef(oid)=r.installed)
            then raise exception 'workstation_constraint_changed724'; end if;
        execute format('alter table %s drop constraint %I, add constraint %I %s',r.rel,r.con,r.con,r.prior);
    end loop;
end $block$;
drop function public.workstation_claim724(jsonb),public.workstation_sources724(),
    public.workstation_proof724(jsonb,text,text),public.workstation_active724(jsonb);
drop table public.workstation_restore724,public.workstation_constraints724,public.workstation_pending724,public.workstation_scopes724;
delete from public.notification_kinds681 where kind='qw.workstation-local-admin';
delete from public.schema_migrations where version=724;
reset role;
commit;
