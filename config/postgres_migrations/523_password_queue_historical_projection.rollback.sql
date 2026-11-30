begin;
select pg_advisory_xact_lock(hashtext('sli_password_queue_historical_projection523'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=523 and name='password_queue_historical_projection')
       or exists(select 1 from public.schema_migrations where version>523) then
        raise exception 'password_queue_historical_projection523_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create or replace function public.refresh_stale_password_queue399() returns void
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare finding bigint; resets uuid[]:=public.password_queue_source_resets399();
begin
    for finding in select f.id from public.findings f
        left join public.password_queue_projection399 c on c.finding_id=f.id
        left join public.password_queue_evidence_versions399 e on e.finding_id=f.id
        where f.rule_code in ('semantic.qw.password-brute-force','semantic.qw.password-spray')
          and (c.rule_code is distinct from f.rule_code or not public.password_queue_projection_current399(c,e.revision,resets))
          and case when pg_input_is_valid(f.last_seen_utc,'timestamp with time zone')
                   then f.last_seen_utc::timestamptz>=statement_timestamp()-interval '7 days' else false end
          and public.is_semantic_finding_published_v1(f.id)
        order by c.attempted_at nulls first,f.id limit 4 loop
        perform public.refresh_password_queue_presentation399(finding);
    end loop;
end $$;

delete from public.schema_migrations where version=523;
reset role;
commit;
