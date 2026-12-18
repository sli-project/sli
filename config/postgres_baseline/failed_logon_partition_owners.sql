-- Run before 542 alters the table, 640 indexes individual leaves, or 651
-- fixes the creator on newer installations. Only hand off our own leaves.
begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
do $$
declare leaf record;
begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select from public.schema_migrations where version=535 and name='failed_logon_counts') then
        raise exception 'failed_logon_partition_owner_preflight' using errcode='55000';
    end if;
    for leaf in
        select c.relname,c.relowner
        from pg_catalog.pg_inherits i
        join pg_catalog.pg_class p on p.oid=i.inhparent
        join pg_catalog.pg_class c on c.oid=i.inhrelid
        where p.oid in ('public.failed_logon_counts'::regclass,'public.spray_finding_names'::regclass,
                        to_regclass('public.failed_logon_spray_inputs555'))
          and p.relowner='adlog_storage_owner'::regrole
          and c.relnamespace=p.relnamespace and c.relispartition and c.relkind='r'
          and c.relname ~ ('^'||p.relname||'_d[0-9]{8}$') and c.relowner<>p.relowner
        order by c.oid
    loop
        if leaf.relowner<>current_user::regrole then
            raise exception 'failed_logon_partition_unexpected_owner' using errcode='55000';
        end if;
        execute format('alter table only public.%I owner to adlog_storage_owner',leaf.relname);
    end loop;
end $$;
commit;
