begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_qw_and_update_package_retention583'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=583 and name='qw_and_update_package_retention')
       or exists(select 1 from public.schema_migrations where version>583) then
        raise exception 'qw_and_update_package_retention583_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

drop function public.prune_qw_signals583(timestamptz,integer,timestamptz,text),
    public.prune_agent_update_packages583(integer),
    public.restore_agent_update_package_archive583(text,bytea);

create or replace function public.reject_qw_signal_mutation() returns trigger
language plpgsql set search_path=pg_catalog,pg_temp as $$ begin
    raise exception 'qw inputs are immutable';
end $$;
revoke all on function public.reject_qw_signal_mutation() from public;

create or replace function public.password_schedule_episode384() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare k bytea; p text; e text; d jsonb; previous public.semantic_password_episode_budgets; freeze_before bigint;
begin
    if tg_table_name='semantic_password_episode_budgets' then
        k:=new.scope_digest; p:=new.pin; e:=new.episode_key;
        if tg_op='UPDATE' then
            previous:=old;
            if not old.frozen and new.frozen and new.last_sequence>0 then freeze_before:=old.admitted_revision; end if;
        end if;
    elsif tg_table_name='semantic_qw_signals' then
        d:=new.document_json;
    else
        select q.document_json into d from public.semantic_qw_signals q
            where q.signal_id=coalesce(new.qw_signal_id,old.qw_signal_id);
    end if;
    if tg_table_name<>'semantic_password_episode_budgets' then
        if not public.password_v2_managed(d) then return null; end if;
        k:=public.password_v2_scope_key(d#>'{evidence_refs,0,scope}');
        p:=d#>>'{password_context,pin}'; e:=d#>>'{password_context,episode_key}';
    end if;
    insert into public.password_episode_checks384 as q(scope_digest,pin,episode_key,previous_ledger,freeze_revision)
        values(k,p,e,previous,freeze_before) on conflict(scope_digest,pin,episode_key) do update
        set checked_ledger=null,freeze_revision=greatest(q.freeze_revision,excluded.freeze_revision);
    return null;
end $$;
revoke all on function public.password_schedule_episode384() from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

drop index public.semantic_qw_signals_retention583,
    public.semantic_risk_evaluation_jobs_qw_retention583,
    public.semantic_scenario_steps_qw_retention583,
    public.semantic_risk_contributions_qw_retention583;

do $$ begin
    if not exists(select 1 from public.sli_agent_update_packages where archive is null) then
        alter table public.sli_agent_update_packages
            drop constraint sli_agent_update_packages_archive_check,
            add constraint sli_agent_update_packages_archive_check
                check(octet_length(archive) between 1 and 268435456),
            alter column archive set not null;
    end if;
end $$;

delete from public.schema_migrations where version=583 and name='qw_and_update_package_retention';
reset role;
commit;
