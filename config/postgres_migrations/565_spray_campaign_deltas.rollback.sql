begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_spray_campaign_deltas565'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=565 and name='spray_campaign_deltas')
       or exists(select 1 from public.schema_migrations where version>565) then
        raise exception 'spray_campaign_deltas565_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

do $restore$
declare original text;
begin
    for original in select definition from public.spray_campaign_restore565 order by signature loop
        execute original;
    end loop;
end $restore$;
drop trigger invalidate_retired_spray_names565 on public.problem_campaigns444;
drop trigger invalidate_spray_campaign_members565 on public.problem_campaign_sources444;
drop index public.problem_campaign_deadline565;
drop function public.invalidate_spray_campaign_members565(),public.invalidate_retired_spray_names565(),
    public.apply_spray_campaign_delta565(bigint,jsonb);
drop table public.spray_campaign_names565,public.spray_campaign_totals565,public.spray_campaign_restore565;
delete from public.schema_migrations where version=565 and name='spray_campaign_deltas';
reset role;
commit;
