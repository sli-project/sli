select pg_advisory_lock(hashtext('sli_home_security_clocks640'));
begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=635 and name='workstation_controls_copies')
       or exists(select 1 from public.schema_migrations where version>=640) then
        raise exception 'home_security_clocks640_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create index if not exists home_hot_security640 on only public.event_hot
    (domain_id,((method->>'$server_id')::bigint),time_created_utc desc)
    where method->>'$channel'='Security';
create index if not exists home_fact_security640 on only public.event_cold_facts
    (domain_id,((method->>'$server_id')::bigint),time_created_utc desc)
    where method->>'$channel'='Security';
create index if not exists home_daily_security640 on only public.event_cold_daily
    (domain_id,((method->>'$server_id')::bigint),day desc,last_seen_utc desc)
    where method->>'$channel'='Security';
create index if not exists home_failures640 on only public.failed_logon_counts
    (domain_id,server_id,last_at desc);
commit;

-- Build existing leaves online. New partitions inherit the parent indexes.
set role adlog_storage_owner;
set lock_timeout='5s';
select format('drop index concurrently %s',leaf.indexrelid::regclass)
from pg_index parent
join pg_inherits t on t.inhparent=parent.indrelid
join pg_class c on c.oid=t.inhrelid
join pg_class idx on idx.relnamespace=c.relnamespace and idx.relname='home640_'||c.relname
join pg_index leaf on leaf.indexrelid=idx.oid and leaf.indrelid=c.oid
where parent.indexrelid in ('public.home_hot_security640'::regclass,'public.home_fact_security640'::regclass,
                            'public.home_daily_security640'::regclass,'public.home_failures640'::regclass)
  and not (leaf.indisready and leaf.indisvalid)
  and not exists(select 1 from pg_inherits a where a.inhrelid=leaf.indexrelid)
\gexec

select format('create index concurrently if not exists %I on %s%s','home640_'||c.relname,
              c.oid::regclass,substring(pg_get_indexdef(i.indexrelid) from ' USING .*$'))
from pg_index i
join pg_inherits t on t.inhparent=i.indrelid
join pg_class c on c.oid=t.inhrelid
where i.indexrelid in ('public.home_hot_security640'::regclass,'public.home_fact_security640'::regclass,
                       'public.home_daily_security640'::regclass,'public.home_failures640'::regclass)
  and not exists(select 1 from pg_inherits a join pg_index leaf on leaf.indexrelid=a.inhrelid
                 where a.inhparent=i.indexrelid and leaf.indrelid=c.oid)
order by i.indexrelid,c.oid
\gexec
reset role;
reset lock_timeout;

begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
set local role adlog_storage_owner;
do $$
declare idx regclass; child record;
begin
    foreach idx in array array['public.home_hot_security640'::regclass,'public.home_fact_security640'::regclass,
                               'public.home_daily_security640'::regclass,'public.home_failures640'::regclass]
    loop
        for child in
            select c.relnamespace,c.relname from pg_index i
            join pg_inherits t on t.inhparent=i.indrelid
            join pg_class c on c.oid=t.inhrelid
            where i.indexrelid=idx and not exists(
                select 1 from pg_inherits a join pg_index leaf on leaf.indexrelid=a.inhrelid
                where a.inhparent=idx and leaf.indrelid=c.oid)
        loop
            execute format('alter index %s attach partition %I.%I',idx,child.relnamespace::regnamespace::text,'home640_'||child.relname);
        end loop;
        if not exists(select 1 from pg_index where indexrelid=idx and indisvalid and indisready) then
            raise exception 'home_security_clocks640_invalid_index %',idx using errcode='55000';
        end if;
    end loop;
end $$;
insert into public.schema_migrations(version,name) values(640,'home_security_clocks');
commit;
select pg_advisory_unlock(hashtext('sli_home_security_clocks640'));
