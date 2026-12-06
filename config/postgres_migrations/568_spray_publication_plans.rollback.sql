begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_spray_publication_plans568'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=568 and name='spray_publication_plans')
       or exists(select 1 from public.schema_migrations where version>568) then
        raise exception 'spray_publication_plans568_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

do $$ declare original text;
begin
    for original in select definition from public.spray_publication_restore568 order by signature loop
        execute original;
    end loop;
end $$;
drop function public.password_spray_pass568(jsonb,text,timestamptz,boolean),
    public.password_spray_eligible568(jsonb,public.finding_evidence_source_bindings,timestamptz,timestamptz,text,boolean,bigint,bigint),
    public.password_spray_gaps568(jsonb,public.finding_evidence_source_bindings,timestamptz,text,boolean,bigint,bigint,bigint),
    public.password_spray_due568(jsonb,public.finding_evidence_source_bindings,jsonb),
    public.password_spray_campaign_facts568(bigint,boolean),public.password_spray_stored_facts568(bigint,boolean,boolean),
    public.password_evidence_bounds568(jsonb),public.password_spray_route_proof568(bigint,bytea,bigint,timestamptz,timestamptz);
drop table public.spray_publication_restore568;
delete from public.schema_migrations where version=568 and name='spray_publication_plans';
reset role;
commit;
