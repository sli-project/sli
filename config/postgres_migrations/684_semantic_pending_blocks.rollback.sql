begin;
select pg_advisory_xact_lock(hashtext('sli_semantic_pending_blocks684'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=684 and name='semantic_pending_blocks')
       or exists(select 1 from public.schema_migrations where version>684) then
        raise exception 'semantic_pending_blocks684_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create or replace function public.semantic_pending_ids516(p_undecided int8multirange,p_limit integer) returns setof bigint
language plpgsql stable security definer set search_path=pg_catalog,pg_temp as $$
declare available int8multirange; span int8range; event bigint; remaining integer:=p_limit;
begin
    if remaining not between 1 and 500 then
        raise exception 'semantic_pending_ids516_limit' using errcode='22023';
    end if;
    for available in
        select range_agg(s.ids) from public.semantic_source_ids516 s
        join public.semantic_source_partitions516 p using(partition_name)
        group by s.id_block order by s.id_block
    loop
        -- Expand only IDs observed in this source block. The exact view
        -- recheck handles rows removed or superseded within a live partition.
        for span in select r from unnest(available*p_undecided) r order by lower(r) loop
            for event in
                select e.id from public.semantic_event_source355 e
                where e.id>=lower(span) and e.id<=coalesce(upper(span)-1,9223372036854775807)
                order by e.id limit remaining
            loop
                return next event;
                remaining:=remaining-1;
            end loop;
            if remaining=0 then return; end if;
        end loop;
    end loop;
end $$;
delete from public.schema_migrations where version=684 and name='semantic_pending_blocks';
reset role;
commit;
