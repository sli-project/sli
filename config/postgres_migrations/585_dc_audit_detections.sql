begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_dc_audit_detections585'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=584 and name='qw_signal_evidence_retention')
       or exists(select 1 from public.schema_migrations where version>=585) then
        raise exception 'dc_audit_detections585_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create table public.dc_audit_restore585(signature regprocedure primary key,definition text not null);
revoke all on public.dc_audit_restore585 from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

-- Keep the existing scope binding, short_ref_allowed337 verification, replay
-- window and seen ledger. Restrict the additional inputs to their DC channels.
do $patch$
declare
    reader regprocedure:='public.short_t109_events337(jsonb,timestamptz,timestamptz)'::regprocedure;
    policy regprocedure:='public.ensure_default_qw_policy_v262(text,integer,text)'::regprocedure;
    body text;
    previous constant text:='h.event_kind in(1102,104,4719,4688,4104,7036,7040,7045)';
    admitted constant text:=$rules$'qw.dc-dsrm-password',
        'qw.dc-log-cleared',
        'qw.dc-task-updated',
        'qw.dc-security-log-full',
        'qw.dc-eventlog-error',
        'qw.dc-audit-loss',
        'qw.dc-audit-recovery',
        'qw.dc-audit-fail-disabled',
        'qw.dc-right-assigned',
        'qw.dc-right-removed',
        'qw.dc-forest-entry-added',
        'qw.dc-forest-entry-removed',
        'qw.dc-forest-entry-changed',
        'qw.dc-sacl-changed',
        'qw.dc-user-audit-changed',
        'qw.dc-time-changed'$rules$;
    guard constant text:='or public.finding_evidence_scope_allowed(';
begin
    body:=pg_get_functiondef(reader);
    if strpos(body,previous)=0 then raise exception 'dc_audit_reader_shape585'; end if;
    insert into public.dc_audit_restore585 values(reader,body);
    execute replace(body,previous,$new$(
          h.event_kind in(1102,4719,4688,4104,7036,7040,7045)
          or (h.event_kind=104 and h.method->>'$channel'='System'
              and h.method->>'$provider'='Microsoft-Windows-Eventlog')
          or (h.method->>'$channel'='Security' and (
              (h.event_kind in(1104,1108) and h.method->>'$provider'='Microsoft-Windows-Eventlog')
              or (h.event_kind in(4612,4616,4621,4702,4704,4705,4794,4865,4866,4867,4906,4907,4912)
                  and h.method->>'$provider'='Microsoft-Windows-Security-Auditing')
          ))
      )$new$);

    body:=pg_get_functiondef(policy);
    if strpos(body,'''qw.agent-tamper'',')=0 or strpos(body,guard)=0 then
        raise exception 'dc_audit_policy_shape585';
    end if;
    insert into public.dc_audit_restore585 values(policy,body);
    body:=replace(body,'''qw.agent-tamper'',','''qw.agent-tamper'','||admitted||',');
    execute replace(body,guard,$new$or (pin->>'rule_id' like 'qw.dc-%' and (
           s->>'plugin_id' is distinct from 'sli.windows.ad-dc' or s->>'collection_scope_id' is distinct from ''
           or pin->>'kind' is distinct from 'threshold' or pin->>'rule_version' is distinct from '1'
           or d->>'scenario_kind' is distinct from pin->>'rule_id' or d#>>'{risk,class}' is distinct from 'high'
           or d->>'expected_evidence_count' is distinct from '1'))
       or public.finding_evidence_scope_allowed($new$);
end $patch$;

-- Only resume policies deactivated by the corresponding downgrade.
update public.semantic_policy_admission set enabled=true,updated_by='system:defaults',updated_at=now()
where not enabled and policy_id like 'default:qw.dc-%' and updated_by='system:dc-audit-rollback585';

insert into public.schema_migrations(version,name) values(585,'dc_audit_detections');
reset role;
commit;
