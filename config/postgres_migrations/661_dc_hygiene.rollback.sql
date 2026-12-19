begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_dc_hygiene661'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=661 and name='dc_hygiene')
       or exists(select 1 from public.schema_migrations where version>661) then
        raise exception 'dc_hygiene661_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Filter the high-volume successful logons before the reader's window limit.
do $patch$
declare
    reader regprocedure:='public.short_t109_events337(jsonb,timestamptz,timestamptz)'::regprocedure;
    policy regprocedure:='public.ensure_default_qw_policy_v262(text,integer,text)'::regprocedure;
    body text;
    old_reader constant text:='h.event_kind in(1102,4719,4688,4104,7036,7040,7045)';
    new_reader constant text:=old_reader||$filter$
          or (h.event_kind=4624 and h.method->>'$channel'='Security'
              and h.method->>'$provider'='Microsoft-Windows-Security-Auditing'
              and upper(h.fields->>'LmPackageName')='NTLM V1')
          or (h.event_kind between 5827 and 5831 and h.method->>'$channel'='System'
              and lower(h.method->>'$provider')='netlogon')$filter$;
    old_rule constant text:=$rule$'qw.dc-dsrm-password'$rule$;
    new_rule constant text:=$rule$'qw.dc-ntlmv1','qw.dc-zerologon','qw.dc-dsrm-password'$rule$;
begin
    body:=pg_get_functiondef(reader);
    if strpos(body,new_reader)=0 then raise exception 'dc_hygiene_reader_shape661'; end if;
    execute replace(body,new_reader,old_reader);
    body:=pg_get_functiondef(policy);
    if strpos(body,new_rule)=0 then raise exception 'dc_hygiene_policy_shape661'; end if;
    execute replace(body,new_rule,old_rule);
end $patch$;

update public.semantic_policy_admission set enabled=false,updated_by='system:dc-hygiene-rollback661',updated_at=now()
where enabled
  and (policy_id like 'default:qw.dc-ntlmv1:%' or policy_id like 'default:qw.dc-zerologon:%');

delete from public.schema_migrations where version=661 and name='dc_hygiene';
reset role;
commit;
