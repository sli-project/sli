begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_problem_queue_rows543'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=543 and name='problem_queue_rows')
       or exists(select 1 from public.schema_migrations where version>543) then
        raise exception 'problem_queue_rows543_rollback_preflight' using errcode='55000';
    end if;
end $$;

lock table public.findings,public.finding_event_copies337,public.problem_queue_scenarios443,
    public.finding_entities,public.password_queue_context399,public.password_queue_source_resets399,
    public.sli_agent_receipts,public.sli_agent_packet_inbox in share row exclusive mode;
drop trigger mark_problem_queue_finding543 on public.findings;
drop trigger mark_problem_queue_entity_insert543 on public.finding_entities;
drop trigger mark_problem_queue_entity_update543 on public.finding_entities;
drop trigger mark_problem_queue_entity_delete543 on public.finding_entities;
drop trigger mark_problem_queue_entity_truncate543 on public.finding_entities;
set local role adlog_storage_owner;
drop trigger sync_plugin_packet_import543 on public.sli_agent_packet_inbox;
drop trigger sync_plugin_packet_module543 on public.sli_agent_receipts;
drop trigger truncate_plugin_packet_import543 on public.sli_agent_packet_inbox;
drop function public.latest_plugin_imports543(text[]),public.sync_plugin_packet_import543();
drop table public.plugin_packet_imports543;
drop trigger mark_problem_queue_evidence_insert543 on public.finding_event_copies337;
drop trigger mark_problem_queue_evidence_update543 on public.finding_event_copies337;
drop trigger mark_problem_queue_evidence_delete543 on public.finding_event_copies337;
drop trigger mark_problem_queue_evidence_truncate543 on public.finding_event_copies337;
drop trigger mark_problem_queue_scenario543 on public.problem_queue_scenarios443;
drop trigger mark_problem_queue_context543 on public.password_queue_context399;
drop trigger mark_problem_queue_reset543 on public.password_queue_source_resets399;
drop view public.problem_queue_visible543;
drop table public.problem_queue_pending543,public.problem_queue_rows;
drop function public.refresh_problem_queue_rows543(bigint[]),public.flush_problem_queue_row543(),
    public.mark_problem_queue_finding543(),public.mark_problem_queue_evidence543(),
    public.mark_problem_queue_scenario543(),public.mark_problem_queue_context543();
reset role;
revoke select(finding_id,entity_id,entity_type,display_name,entity_role) on public.finding_entities from adlog_storage_owner;
delete from public.schema_migrations where version=543 and name='problem_queue_rows';
commit;
