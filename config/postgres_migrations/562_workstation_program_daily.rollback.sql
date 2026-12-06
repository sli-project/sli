begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_program_daily562'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=562 and name='workstation_program_daily')
       or exists(select 1 from public.schema_migrations where version>562) then
        raise exception 'workstation_program_daily562_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
drop trigger workstation_program_daily562 on public.event_hot;
drop function public.capture_workstation_programs562(),public.backfill_workstation_program_day562(integer),
    public.trim_workstation_program_days562(integer),public.merge_workstation_program_variants562(jsonb,jsonb),
    public.workstation_program_key562(text),public.workstation_program_dimensions562(jsonb,jsonb,text);
drop view public.workstation_program_coverage562;
drop table public.workstation_program_days562,public.workstation_program_daily562;
delete from public.schema_migrations where version=562 and name='workstation_program_daily';
set local role sli_job_owner;
revoke execute on function public.core_workstation_job_write_allowed_v1() from adlog_storage_owner;
reset role;
commit;
