begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_problem_object_links688'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not pg_has_role(session_user,'adlog_user','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=688 and name='problem_object_links')
       or exists(select 1 from public.schema_migrations where version>688) then
        raise exception 'problem_object_links688_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
-- Existing links are valid data in the preceding schema. Preserve them on downgrade.
drop trigger attach_problem_objects688 on public.problem_queue_pending543;
drop function public.link_problem_objects688();
drop function public.problem_object688(bigint,text,text,text,text);
drop index public.problem_computer_dns688;
set local role adlog_user;
revoke select(id),update(entity_id),insert(finding_id,entity_id,entity_type,entity_role,display_name)
    on public.finding_entities from adlog_storage_owner;
revoke usage on sequence public.finding_entities_id_seq from adlog_storage_owner;
reset role;
delete from public.schema_migrations where version=688 and name='problem_object_links';
commit;
