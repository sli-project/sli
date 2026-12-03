begin;
select pg_advisory_xact_lock(hashtext('sli_failed_logon_qualified_ntlm540'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=540 and name='failed_logon_qualified_ntlm')
       or exists(select 1 from public.schema_migrations where version>540) then
        raise exception 'failed_logon_qualified_ntlm540_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

do $rollback540$
declare signature constant regprocedure:='public.partition_failed_logons535(jsonb)';
    definition text:=pg_get_functiondef(signature);
    previous constant text:=$old$        -- An unresolved UPN or qualified name can still map to a watched
        -- identity through the normalizer. Keep that evidence intact.
        if display_name_input is not null then
            if folded is null or length(display_name_input)>256 or length(folded)>768
                or strpos(display_name_input,'@')>0 or strpos(display_name_input,chr(92))>0 then
                full_rows:=full_rows||jsonb_build_array(raw); continue;
            end if;
            protection_key:=h.domain_id||':'||folded;
            if not protected_intervals ? protection_key then
                protected_intervals:=jsonb_set(protected_intervals,array[protection_key],
                    to_jsonb(public.failed_logon_account_intervals535(h.domain_id,folded)::text));
            end if;$old$;
    installed constant text:=$new$        -- Unknown NTLM credentials can carry a qualified name. Check both
        -- the exact name (including a UPN) and the account after the domain.
        if display_name_input is not null then
            if folded is null or length(display_name_input)>256 or length(folded)>768
                or (h.event_kind<>4776 and (strpos(display_name_input,'@')>0 or strpos(display_name_input,chr(92))>0)) then
                full_rows:=full_rows||jsonb_build_array(raw); continue;
            end if;
            protection_key:=h.domain_id||':'||folded;
            if not protected_intervals ? protection_key then
                protected_intervals:=jsonb_set(protected_intervals,array[protection_key],to_jsonb((
                    public.failed_logon_account_intervals535(h.domain_id,folded)
                    + case when h.event_kind=4776 and strpos(folded,chr(92))>0 then
                        public.failed_logon_account_intervals535(h.domain_id,
                            regexp_replace(split_part(folded,chr(92),-1) collate pg_catalog.pg_unicode_fast,
                                '^[[:space:]]+|[[:space:]]+$','','g'))
                      else '{}'::tstzmultirange end)::text));
            end if;$new$;
begin
    if length(definition)-length(replace(definition,installed,''))<>length(installed) then
        raise exception 'failed_logon_qualified_ntlm540_rollback_classifier_shape' using errcode='55000';
    end if;
    execute replace(definition,installed,previous);
end $rollback540$;

delete from public.schema_migrations where version=540 and name='failed_logon_qualified_ntlm';
reset role;
commit;
