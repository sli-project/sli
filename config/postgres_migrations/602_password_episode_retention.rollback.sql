begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_episode_retention602'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=602 and name='password_episode_retention')
       or exists(select 1 from public.schema_migrations where version>602) then
        raise exception 'password_episode_retention602_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
-- Stop expiration. Already expired inputs cannot be recreated. Publication
-- anchors, immutable budgets and the independent evidence remain intact.
-- Retain only the private replay fence if it protects expired parts.
do $restore$ begin
    if not exists(select from public.password_retired602) then
        drop trigger password_retired_fence602 on public.semantic_qw_signals;
        drop function public.reject_retired_password602();
        drop table public.password_retired602;
    end if;
end $restore$;
drop function public.prune_password_episode602(timestamptz,uuid);
drop table public.password_retention_cursor602;
reset role;
delete from public.schema_migrations where version=602 and name='password_episode_retention';
commit;
