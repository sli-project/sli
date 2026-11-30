begin;
select pg_advisory_xact_lock(hashtext('sli_semantic_pending_source516'));
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=516 and name='semantic_pending_source')
       or exists(select 1 from public.schema_migrations where version>516) then
        raise exception 'semantic_pending_source516_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

do $$ declare definition text; patched text; begin
    select pg_get_functiondef('public.expire_short_storage_partitions342(timestamptz,timestamptz,timestamptz)'::regprocedure) into strict definition;
    patched:=replace(definition,E'    perform public.compact_semantic_source516(); -- semantic_pending_source516\n','');
    if patched=definition then raise exception 'semantic_pending_source516_rollback_expiry_shape' using errcode='55000'; end if;
    execute patched;
end $$;

do $$ declare parent text; trigger_name text; begin
    foreach parent in array array['event_hot','event_cold_facts'] loop
        foreach trigger_name in array array['insert','update','truncate'] loop
            execute format('drop trigger %I on public.%I','semantic_source_'||trigger_name||'516',parent);
        end loop;
    end loop;
end $$;
drop function public.semantic_pending_ids516(int8multirange,integer);
drop function public.track_semantic_source516();
drop function public.semantic_source_partition516(text,timestamptz);
drop function public.compact_semantic_source516();
drop view public.semantic_source_partitions516;
drop table public.semantic_source_ids516;
alter table public.semantic_producer_coverage drop column undecided_ids516;
delete from public.schema_migrations where version=516 and name='semantic_pending_source';
reset role;
commit;
