begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_ad_backdoors660'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=657 and name='sigma_pilot')
       or exists(select 1 from public.schema_migrations where version>=660) then
        raise exception 'ad_backdoors660_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Preserve source binding and the Security/Auditing guard. Only the three
-- relevant 5136 attributes enter the detection window. LAPS uses the same
-- bounded ObjectName path as backup-key reads.
do $patch$
declare
    reader regprocedure:='public.short_t109_events337(jsonb,timestamptz,timestamptz)'::regprocedure;
    policy regprocedure:='public.ensure_default_qw_policy_v262(text,integer,text)'::regprocedure;
    body text;
    old_reader constant text:='h.event_kind in(4612,4616,4621,4702,4704,4705,4794,4865,4866,4867,4906,4907,4912)';
    new_reader constant text:='('||old_reader||$filter$ or h.event_kind in(4765,4766)
        or (h.event_kind=5136 and lower(h.fields->>'AttributeLDAPDisplayName')
            in ('msds-keycredentiallink','ntsecuritydescriptor','sidhistory')))$filter$;
    old_rule constant text:=$rule$'qw.dc-dsrm-password'$rule$;
    new_rule constant text:=$rule$'qw.dc-shadow-credentials','qw.dc-adminsdholder','qw.dc-sid-history','qw.dc-laps-read','qw.dc-dsrm-password'$rule$;
    old_risk constant text:=$risk$d#>>'{risk,class}' is distinct from 'high'$risk$;
    new_risk constant text:=$risk$d#>>'{risk,class}' is distinct from case pin->>'rule_id'
        when 'qw.dc-adminsdholder' then 'critical' when 'qw.dc-sid-history' then 'critical'
        when 'qw.dc-laps-read' then 'medium' else 'high' end$risk$;
begin
    body:=pg_get_functiondef(reader);
    if strpos(body,old_reader)=0 then raise exception 'ad_backdoors_reader_shape660'; end if;
    execute replace(body,old_reader,new_reader);
    body:=pg_get_functiondef(policy);
    if strpos(body,old_rule)=0 or strpos(body,old_risk)=0 then raise exception 'ad_backdoors_policy_shape660'; end if;
    execute replace(replace(body,old_rule,new_rule),old_risk,new_risk);
end $patch$;

update public.semantic_policy_admission set enabled=true,updated_by='system:defaults',updated_at=now()
where not enabled and split_part(policy_id,':',1)='default' and split_part(policy_id,':',2) in
    ('qw.dc-shadow-credentials','qw.dc-adminsdholder','qw.dc-sid-history','qw.dc-laps-read') and updated_by='system:ad-backdoors-rollback660';

insert into public.schema_migrations(version,name) values(660,'ad_backdoors');
reset role;
commit;
