do $$ begin
    if not pg_try_advisory_lock(hashtext('sli_disabled_account_refusal_reads587')) then
        raise exception 'disabled_account_refusal_reads587_busy' using errcode='55070';
    end if;
end $$;
begin;
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=586 and name='ad_dc_six_channels')
       or exists(select 1 from public.schema_migrations where version>=587) then
        raise exception 'disabled_account_refusal_reads587_preflight' using errcode='55070';
    end if;
end $$;
set local role adlog_storage_owner;
set local lock_timeout='2s';

-- Match the exact refusal predicate in AdDisabledAccountActivity. The parent
-- holds metadata only. Online builds scan existing leaves without fencing writers.
create index if not exists disabled_account_refusal587 on only public.event_cold_daily(domain_id,day)
    where (case when event_kind in (4625,4776) then
        outcome->>'Status' in ('0xc0000072','0xC0000072','0Xc0000072','0XC0000072','c0000072','C0000072')
        or outcome->>'SubStatus' in ('0xc0000072','0xC0000072','0Xc0000072','0XC0000072','c0000072','C0000072')
    when event_kind in (4768,4771) then
        lower(coalesce(outcome->>'ResultCode',outcome->>'FailureCode',outcome->>'Status')) ~ '^(0x)?0*12$'
    else false end)
    and method->>'$channel'='Security' and method->>'$provider'='Microsoft-Windows-Security-Auditing';
set local lock_timeout to default;
commit;
set role adlog_storage_owner;
set lock_timeout='2s';

-- A cancelled concurrent build leaves an invalid index. Rebuild only unattached leaves.
select format('drop index concurrently %s',i.indexrelid::regclass)
from pg_inherits t
join pg_class child on child.oid=t.inhrelid
join pg_class ix on ix.relnamespace=child.relnamespace and ix.relname='dar587_'||child.relname
join pg_index i on i.indexrelid=ix.oid and i.indrelid=child.oid
where t.inhparent='public.event_cold_daily'::regclass and not (i.indisvalid and i.indisready)
    and not exists(select 1 from pg_inherits a where a.inhrelid=i.indexrelid)
order by child.oid
\gexec

select format('create index concurrently if not exists %I on %s%s',
    'dar587_'||child.relname,child.oid::regclass,
    substring(pg_get_indexdef('public.disabled_account_refusal587'::regclass) from ' USING .*$'))
from pg_inherits t join pg_class child on child.oid=t.inhrelid
where t.inhparent='public.event_cold_daily'::regclass
    and not exists(select 1 from pg_inherits a join pg_index i on i.indexrelid=a.inhrelid
        where a.inhparent='public.disabled_account_refusal587'::regclass and i.indrelid=child.oid)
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
        where t.inhparent='public.event_cold_daily'::regclass
            and not exists(select 1 from pg_inherits a join pg_index i on i.indexrelid=a.inhrelid
                where a.inhparent='public.disabled_account_refusal587'::regclass and i.indrelid=c.oid)
        order by c.oid
    loop
        -- If maintenance added an unindexed leaf during the build, abort the
        -- metadata transaction. A retry builds the missing leaf concurrently.
        execute format('alter index public.disabled_account_refusal587 attach partition %I.%I',
            child.relnamespace::regnamespace::text,'dar587_'||child.relname);
    end loop;
    if not exists(select 1 from pg_index where indexrelid='public.disabled_account_refusal587'::regclass
        and indisvalid and indisready) then
        raise exception 'disabled_account_refusal_reads587_invalid' using errcode='55070';
    end if;
end $$;
insert into public.schema_migrations(version,name) values(587,'disabled_account_refusal_reads');
set local lock_timeout to default;
set local statement_timeout to default;
commit;
select pg_advisory_unlock(hashtext('sli_disabled_account_refusal_reads587'));
