begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_cold_idx_and_domain_cache624'));
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=624 and name='cold_idx_and_domain_cache')
       or exists(select 1 from public.schema_migrations where version>624) then
        raise exception 'cold_idx_and_domain_cache624_rollback_preflight' using errcode='55070';
    end if;
end $$;
set local role adlog_storage_owner;

drop trigger sync_file_audit_receipt_source_inbox_ins624 on public.sli_agent_packet_inbox;
drop trigger sync_file_audit_receipt_source_inbox_upd624 on public.sli_agent_packet_inbox;
drop trigger sync_file_audit_receipt_source_inbox_del624 on public.sli_agent_packet_inbox;
drop trigger truncate_file_audit_receipt_source_inbox624 on public.sli_agent_packet_inbox;
drop trigger sync_file_audit_receipt_source_rcpt_ins624 on public.sli_agent_receipts;
drop trigger sync_file_audit_receipt_source_rcpt_upd624 on public.sli_agent_receipts;
drop trigger sync_file_audit_receipt_source_rcpt_del624 on public.sli_agent_receipts;
drop trigger truncate_file_audit_receipt_source_rcpt624 on public.sli_agent_receipts;

do $$ declare previous public.domain_cache_restore624%rowtype; begin
    select * into strict previous from public.domain_cache_restore624;
    if not exists(select 1 from pg_proc p where p.oid='public.semantic_finding_in_domains_v265(bigint,bigint[])'::regprocedure
        and pg_get_functiondef(p.oid)=previous.installed_definition and p.proowner=previous.owner_oid
        and p.proacl is not distinct from previous.acl) then
        raise exception 'cold_idx_and_domain_cache624_rollback_scope_changed' using errcode='55070';
    end if;
    execute previous.definition;
end $$;

drop trigger sync_file_audit_source_host_row624 on public.file_audit_receipt_sources624;
drop trigger truncate_file_audit_source_host624 on public.file_audit_receipt_sources624;
drop function public.sync_file_audit_source_host624();
drop function public.sync_file_audit_receipt_source624();
drop index public.finding_evidence_source_bindings_scope624;
drop table public.file_audit_source_hosts624;
drop table public.file_audit_receipt_sources624;
drop table public.domain_cache_restore624;
drop index public.event_cold_facts_domain_kind_time624;
drop index public.event_cold_daily_domain_kind_day624;

delete from public.schema_migrations where version=624 and name='cold_idx_and_domain_cache';
reset role;
commit;
