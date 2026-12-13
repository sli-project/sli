do $$ begin
    if not pg_try_advisory_lock(hashtext('sli_gpo_policy_event_reads589')) then
        raise exception 'gpo_policy_event_reads589_busy' using errcode='55070';
    end if;
end $$;
begin;
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=588 and name='ad_dc_dfs_replication')
       or exists(select 1 from public.schema_migrations where version>=589) then
        raise exception 'gpo_policy_event_reads589_preflight' using errcode='55070';
    end if;
end $$;
set local role adlog_storage_owner;
set local lock_timeout='2s';

-- Only events carrying an exact, native GPO identity can appear in the
-- policy card. Keep the JSON and any account or policy names out of the index.
create index if not exists gpo_policy_event589 on only public.event_cold_facts
    (domain_id,time_created_utc desc,event_id desc)
    where event_kind in (5136,5137,5141,6144,6145,1058) and method ? '$gpo';
set local lock_timeout to default;
commit;
set role adlog_storage_owner;
set lock_timeout='2s';

-- A cancelled concurrent build leaves an invalid index. Rebuild only unattached leaves.
select format('drop index concurrently %s',i.indexrelid::regclass)
from pg_inherits t
join pg_class child on child.oid=t.inhrelid
join pg_class ix on ix.relnamespace=child.relnamespace and ix.relname='gpe589_'||child.relname
join pg_index i on i.indexrelid=ix.oid and i.indrelid=child.oid
where t.inhparent='public.event_cold_facts'::regclass and not (i.indisvalid and i.indisready)
    and substring(pg_get_indexdef(i.indexrelid) from ' USING .*$') =
        substring(pg_get_indexdef('public.gpo_policy_event589'::regclass) from ' USING .*$')
    and not exists(select 1 from pg_inherits a where a.inhrelid=i.indexrelid)
order by child.oid
\gexec

select format('create index concurrently if not exists %I on %s%s',
    'gpe589_'||child.relname,child.oid::regclass,
    substring(pg_get_indexdef('public.gpo_policy_event589'::regclass) from ' USING .*$'))
from pg_inherits t join pg_class child on child.oid=t.inhrelid
where t.inhparent='public.event_cold_facts'::regclass
    and not exists(select 1 from pg_inherits a join pg_index i on i.indexrelid=a.inhrelid
        where a.inhparent='public.gpo_policy_event589'::regclass and i.indrelid=child.oid)
order by child.oid
\gexec
reset role;
reset lock_timeout;

begin;
set local role adlog_storage_owner;
set local lock_timeout='2s';
set local statement_timeout='10s';
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
do $$
declare child record;
begin
    for child in
        select c.relname,c.relnamespace from pg_inherits t join pg_class c on c.oid=t.inhrelid
        where t.inhparent='public.event_cold_facts'::regclass
            and not exists(select 1 from pg_inherits a join pg_index i on i.indexrelid=a.inhrelid
                where a.inhparent='public.gpo_policy_event589'::regclass and i.indrelid=c.oid)
        order by c.oid
    loop
        -- If maintenance added an unindexed leaf during the build, abort the
        -- metadata transaction. A retry builds the missing leaf concurrently.
        execute format('alter index public.gpo_policy_event589 attach partition %I.%I',
            child.relnamespace::regnamespace::text,'gpe589_'||child.relname);
    end loop;
    if not exists(select 1 from pg_index where indexrelid='public.gpo_policy_event589'::regclass
        and indisvalid and indisready) then
        raise exception 'gpo_policy_event_reads589_invalid' using errcode='55070';
    end if;
end $$;
insert into public.schema_migrations(version,name) values(589,'gpo_policy_event_reads');
set local lock_timeout to default;
set local statement_timeout to default;
commit;
select pg_advisory_unlock(hashtext('sli_gpo_policy_event_reads589'));
