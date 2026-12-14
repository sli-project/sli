begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_dc_task_proof600'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=600 and name='dc_task_proof')
       or exists(select 1 from public.schema_migrations where version>600)
       or to_regclass('public.dc_task_proof_saved600') is not null then
        raise exception 'dc_task_proof600_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
-- A rollback vault is private, owner-controlled and FK bound. A changed owner,
-- unexpected ACL (including a column grant), rule or user trigger fails closed.
do $guard$
declare
    rel constant regclass:=to_regclass('public.dc_task_proof600');
begin
    if rel is null then raise exception 'dc_task_proof600_missing'; end if;
    lock table public.dc_task_proof600 in access exclusive mode;
    if not exists(select 1 from pg_class where oid=rel and relkind='r' and relpersistence='p'
           and relowner='adlog_storage_owner'::regrole and not relrowsecurity and not relispartition)
       or exists(select 1 from pg_class c cross join lateral aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
           where c.oid=rel and a.grantee<>c.relowner)
       or exists(select 1 from pg_attribute where attrelid=rel and attacl is not null)
       or exists(select 1 from pg_trigger where tgrelid=rel and not tgisinternal)
       or exists(select 1 from pg_rewrite where ev_class=rel)
       or not exists(select 1 from pg_constraint where conrelid=rel and contype='f' and confdeltype='c'
           and confrelid='public.semantic_risk_evaluation_jobs'::regclass and convalidated)
    then raise exception 'dc_task_proof600_private_state_invalid' using errcode='55000'; end if;
end $guard$;
do $$ declare original text;
begin
    for original in select definition from public.dc_task_restore600 loop
        execute original;
    end loop;
end $$;
drop table public.dc_task_restore600;
drop trigger dc_task_complete600 on public.semantic_risk_evaluation_jobs;
drop trigger dc_task_enqueue600 on public.semantic_risk_evaluation_jobs;
drop function public.claim_dc_task600(uuid),public.link_dc_task600(uuid,uuid,bigint,uuid),
    public.read_dc_task600(uuid,uuid,text),public.on_dc_task600();
drop function public.checked_dc_task600(uuid,uuid),public.capture_dc_task600(public.semantic_risk_evaluation_jobs);
drop function public.dc_task_retired600(text);
-- Preserve queued proofs and previous failure causes, still owner-only and FK-bound.
alter table public.dc_task_proof600 rename to dc_task_proof_saved600;
reset role;
delete from public.schema_migrations where version=600 and name='dc_task_proof';
commit;
