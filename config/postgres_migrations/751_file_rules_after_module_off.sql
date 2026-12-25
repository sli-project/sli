-- A packet that will never be imported (module switched off, or quarantined) must
-- not stop the file activity rules for the rest of its generation.
begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_file_rules_after_module_off751'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=750 and name='file_actions_fast_page')
       or exists(select 1 from public.schema_migrations where version>=751)
       or not pg_has_role(session_user,'adlog_file_audit_owner','MEMBER') then
        raise exception 'file_rules_after_module_off751_preflight' using errcode='55000';
    end if;
end $$;

set local role adlog_storage_owner;
grant select(received_at,module_disabled_at) on public.sli_agent_packet_inbox to adlog_file_audit_owner;
grant select(packet_id) on public.sli_agent_packet_quarantine to adlog_file_audit_owner;
reset role;
set local role adlog_file_audit_owner;

do $patch$
declare
    definition text;
    target record;
begin
    for target in select * from (values
        -- Found actions are positive evidence, a skipped packet can only lower the count.
        ('sli_plugin_file_audit.rule_context(uuid,uuid,timestamptz,timestamptz)',
         $sql$i.envelope->>'generation'=v_envelope->>'generation' and i.imported_at is null$sql$,
         $sql$i.envelope->>'generation'=v_envelope->>'generation' and i.imported_at is null and i.module_disabled_at is null and not exists(select 1 from public.sli_agent_packet_quarantine q where q.packet_id=i.packet_id)$sql$),
        -- A packet received before the window holds only older events.
        ('sli_plugin_file_audit.collection_context_for_packet(uuid,uuid,timestamptz,timestamptz,jsonb)',
         $sql$i.envelope->>'generation'=v_generation and i.imported_at is null$sql$,
         $sql$i.envelope->>'generation'=v_generation and i.imported_at is null and (i.received_at>=p_start or i.module_disabled_at is null and not exists(select 1 from public.sli_agent_packet_quarantine q where q.packet_id=i.packet_id))$sql$),
        ('sli_plugin_file_audit.collection_context(uuid,uuid,timestamptz,timestamptz)',
         $sql$i.envelope->>'generation'=v_generation and i.imported_at is null$sql$,
         $sql$i.envelope->>'generation'=v_generation and i.imported_at is null and (i.received_at>=p_start or i.module_disabled_at is null and not exists(select 1 from public.sli_agent_packet_quarantine q where q.packet_id=i.packet_id))$sql$)
    ) patches(signature,old_text,new_text)
    loop
        definition := pg_get_functiondef(target.signature::regprocedure);
        -- Exactly one occurrence, and not patched already.
        if length(definition)-length(replace(definition,target.old_text,''))<>length(target.old_text)
           or strpos(definition,target.new_text)>0 then
            raise exception 'file_rules_after_module_off751_shape: %',target.signature using errcode='55000';
        end if;
        execute replace(definition,target.old_text,target.new_text);
    end loop;
end $patch$;

reset role;
set local role adlog_storage_owner;
insert into public.schema_migrations(version,name) values(751,'file_rules_after_module_off');
reset role;
commit;
