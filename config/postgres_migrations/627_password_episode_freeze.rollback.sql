begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_episode_freeze627'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select from public.schema_migrations where version=627 and name='password_episode_freeze')
       or exists(select from public.schema_migrations where version>627) then
        raise exception 'password_episode_freeze627_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
drop function public.freeze_password_episodes627(timestamptz);
do $$ declare original name; body text;
begin
    for body in select definition from public.password_restore627 loop execute body; end loop;
    -- Never unfreeze a retired ledger or claim that it exhausted its budget.
    if not exists(select from public.semantic_password_episode_budgets where frozen_reason='retention_expired') then
        select conname into strict original from pg_constraint
        where conrelid='public.semantic_password_episode_budgets'::regclass and contype='c'
          and pg_get_constraintdef(oid) like '%episode_evidence_budget_exhausted%';
        execute format('alter table public.semantic_password_episode_budgets drop constraint %I',original);
        execute format($ddl$alter table public.semantic_password_episode_budgets add constraint %I check(
            (not frozen and frozen_at is null and frozen_reason is null and not barrier_unresolved)
            or (frozen and frozen_at is not null and frozen_reason='episode_evidence_budget_exhausted'))$ddl$,original);
    end if;
end $$;
drop table public.password_restore627;
update public.password_retention_cursor602 set scope_digest=''::bytea,pin='',episode_key='',ticket=null,due_at='-infinity';
delete from public.schema_migrations where version=627 and name='password_episode_freeze';
reset role;
commit;
