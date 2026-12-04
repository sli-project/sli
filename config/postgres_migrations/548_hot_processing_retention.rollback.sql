begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_hot_processing_retention548'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=548 and name='hot_processing_retention')
       or exists(select 1 from public.schema_migrations where version>548) then
        raise exception 'hot_processing_retention548_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Leave the recorded cutoff and its admission guards in force. A rollback
-- stops further cleanup, but cannot bring deleted identities back.
drop function public.prune_hot_processing548(text,timestamptz,integer,timestamptz,uuid,bigint),
    public.advance_hot_processing_retention548(timestamptz),
    public.hot_processing_action_referenced548(uuid);

-- An active cutoff can still quarantine packets after rollback. Restore the
-- old constraint only before the cutoff has ever been advanced.
do $$ begin
    if (select cutoff='-infinity' from public.hot_processing_watermark548 where singleton) then
        alter table public.sli_agent_packet_quarantine drop constraint sli_agent_packet_quarantine_reason_code_check;
        alter table public.sli_agent_packet_quarantine add constraint sli_agent_packet_quarantine_reason_code_check
            check(reason_code in ('source_event_allocation_hash_mismatch','published_source_event_hash_mismatch',
                                 'short_event_summary_conflict','short_event_attestation_failed'));
    end if;
end $$;

drop index public.canonical_actions_retention548,public.normalized_events_retention548,public.event_allocations_retention548,
    public.scenario_steps_action_retention548,public.risk_contributions_action_retention548,public.dispatch_events_retention548,
    public.identity_replay_old_event_retention548,public.identity_replay_new_event_retention548,
    public.current_state_event_retention548,public.finding_native_event_retention548;
delete from public.schema_migrations where version=548 and name='hot_processing_retention';
reset role;
drop index public.entity_states_retention548;
revoke select(evidence_event_id) on public.entity_states from adlog_storage_owner;
commit;
