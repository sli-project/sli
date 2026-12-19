begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_agent_ad_binding_issuer_v274'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=664 and name='kerberos_tickets')
       or exists(select 1 from public.schema_migrations where version>665)
       or exists(select 1 from public.schema_migrations where version=665) then
        raise exception 'dc_print_driver665_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Preserve the existing short-event scope, replay and evidence guards.
do $patch$
declare
    reader regprocedure := 'public.short_t109_events337(jsonb,timestamptz,timestamptz)'::regprocedure;
    policy regprocedure := 'public.ensure_default_qw_policy_v262(text,integer,text)'::regprocedure;
    issuer regprocedure := 'public.agent_ad_issue_binding()'::regprocedure;
    body text;
    before_read constant text := 'h.event_kind in(1102,4719,4688,4104,7036,7040,7045)';
    after_read constant text := $read$(
          h.event_kind in(1102,4719,4688,4104,7036,7040,7045)
          or (h.event_kind in (316,808) and h.method->>'$channel'='Microsoft-Windows-PrintService/Admin'
              and h.method->>'$provider'='Microsoft-Windows-PrintService')
          or (h.event_kind=4697 and h.method->>'$channel'='Security'
              and h.method->>'$provider'='Microsoft-Windows-Security-Auditing'))$read$;
    before_rule constant text := $rule$'qw.dc-dsrm-password'$rule$;
    after_rule constant text := $rule$'qw.dc-printnightmare','qw.dc-dsrm-password'$rule$;
    before_risk constant text := $risk$d#>>'{risk,class}' is distinct from case pin->>'rule_id'
        when 'qw.dc-adminsdholder' then 'critical' when 'qw.dc-sid-history' then 'critical'
        when 'qw.dc-laps-read' then 'medium' else 'high' end$risk$;
    after_risk constant text := $risk$d#>>'{risk,class}' is distinct from case pin->>'rule_id'
        when 'qw.dc-printnightmare' then 'critical'
        when 'qw.dc-adminsdholder' then 'critical' when 'qw.dc-sid-history' then 'critical'
        when 'qw.dc-laps-read' then 'medium' else 'high' end$risk$;
    before_test constant text := $test$(c->'channels') ? 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'$test$;
    after_test constant text := $test$(c->'channels') ?| array['Microsoft-Windows-PrintService/Admin','Microsoft-Windows-Windows Firewall With Advanced Security/Firewall']$test$;
    before_keys constant text := $keys$'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall']) k)$keys$;
    after_keys constant text := $keys$'Microsoft-Windows-PrintService/Admin','Microsoft-Windows-Windows Firewall With Advanced Security/Firewall']) k)$keys$;
begin
    body := pg_get_functiondef(reader);
    if strpos(body,before_read)=0 then raise exception 'dc_print_reader_shape665'; end if;
    execute replace(body,before_read,after_read);
    body := pg_get_functiondef(policy);
    if strpos(body,before_rule)=0 or strpos(body,before_risk)=0 then raise exception 'dc_print_policy_shape665'; end if;
    execute replace(replace(body,before_rule,after_rule),before_risk,after_risk);
    body := pg_get_functiondef(issuer);
    if length(body)-length(replace(body,before_test,''))<>2*length(before_test)
       or length(body)-length(replace(body,before_keys,''))<>2*length(before_keys) then
        raise exception 'dc_print_issuer_shape665';
    end if;
    execute replace(replace(body,before_test,after_test),before_keys,after_keys);
end $patch$;

-- Index 13 follows the frozen 13-channel rotation. Keep older wrap positions valid.
alter table public.sli_agent_receipts drop constraint sli_agent_receipts_dc_gap607_check,
    add constraint sli_agent_receipts_dc_gap607_check check (dc_gap607 is null or (
        module_id='sli.windows.ad-dc' and envelope->>'module_id'=module_id
        and envelope->>'channel'='ad-dc' and envelope->>'continuity_state'='gap' and receipt->>'status'='committed'
        and dc_gap607 between 1 and 28671 and (dc_gap607 & 2047)>0
        and ((dc_gap607 & 2047)>>4)<=64
        and jsonb_typeof(envelope->'record_count')='number'
        and jsonb_typeof(envelope->'filtered_count')='number'
        and case when envelope->>'record_count' ~ '^(0|[1-9][0-9]{0,2})$'
                  and envelope->>'filtered_count' ~ '^(0|[1-9][0-9]{0,2})$'
            then (envelope->>'filtered_count')::int >= ((dc_gap607 & 2047)>>4)
             and (envelope->>'record_count')::int+(envelope->>'filtered_count')::int<=128
            else false end
        and ((dc_gap607 & 1)=0 or (envelope->>'record_count'='0' and envelope->>'filtered_count'='0'))
        and ((dc_gap607 & 4)=0 or (dc_gap607 & 3)=0)
        and envelope->'lost_count'=case when (dc_gap607 & 2039)=0 then '0'::jsonb else 'null'::jsonb end
        and envelope#>>'{cursor_after,strategy}'='bookmark'
        and case when length(envelope#>>'{cursor_after,token}') between 1 and 4096
                  and pg_input_is_valid(envelope#>>'{cursor_after,token}','jsonb')
            then jsonb_typeof((envelope#>>'{cursor_after,token}')::jsonb->'channels')='object'
            and jsonb_typeof((envelope#>>'{cursor_after,token}')::jsonb->'next')='number'
            and (envelope#>>'{cursor_after,token}')::jsonb->'channels' ? (array[
                'Security','System','Directory Service','Microsoft-Windows-PowerShell/Operational',
                'Microsoft-Windows-TaskScheduler/Operational','DNS Server','DFS Replication',
                'Microsoft-Windows-LAPS/Operational','Microsoft-Windows-DNSServer/Audit',
                'Microsoft-Windows-NTLM/Operational',
                'Microsoft-Windows-Authentication/AuthenticationPolicyFailures-DomainController',
                'Microsoft-Windows-SMBServer/Audit','Microsoft-Windows-Windows Firewall With Advanced Security/Firewall','Microsoft-Windows-PrintService/Admin'
            ])[(dc_gap607>>11)+1]
            and ((dc_gap607>>11)<13 and (envelope#>>'{cursor_after,token}')::jsonb->>'next'=((dc_gap607>>11)+1)::text
                 or (dc_gap607>>11) in (2,5,6,8,9,11,12,13) and (envelope#>>'{cursor_after,token}')::jsonb->>'next'='0')
            else false end
    ) is true) not valid;

update public.semantic_policy_admission set enabled=true,updated_by='system:defaults',updated_at=now()
where not enabled and policy_id like 'default:qw.dc-printnightmare:%' and updated_by='system:print-rollback665';
reset role;
insert into public.schema_migrations(version,name) values(665,'dc_print_driver');
commit;
