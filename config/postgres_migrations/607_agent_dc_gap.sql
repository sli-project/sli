begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_agent_dc_gap607'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=606 and name='workstation_smb_client')
       or exists(select 1 from public.schema_migrations where version>=607) then
        raise exception 'agent_dc_gap607_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
-- One nullable fixed-width value. No default, backfill, index build or scan of old receipts.
-- Bits 11..14: frozen DC channel ordinal. Bits 4..10: count of oversized markers.
-- Bits 0..3: read failure, generation reset, bookmark recovery, transport gap.
alter table public.sli_agent_receipts
    add column dc_gap607 smallint,
    add constraint sli_agent_receipts_dc_gap607_check check (dc_gap607 is null or (
        module_id='sli.windows.ad-dc' and envelope->>'module_id'=module_id
        and envelope->>'channel'='ad-dc' and envelope->>'continuity_state'='gap' and receipt->>'status'='committed'
        and dc_gap607 between 1 and 26623 and (dc_gap607 & 2047)>0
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
                'Microsoft-Windows-SMBServer/Audit','Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'
            ])[(dc_gap607>>11)+1]
            and ((dc_gap607>>11)<12 and (envelope#>>'{cursor_after,token}')::jsonb->>'next'=((dc_gap607>>11)+1)::text
                 or (dc_gap607>>11) in (2,5,6,8,9,11,12) and (envelope#>>'{cursor_after,token}')::jsonb->>'next'='0')
            else false end
    ) is true) not valid;
reset role;
insert into public.schema_migrations(version,name) values(607,'agent_dc_gap');
commit;
