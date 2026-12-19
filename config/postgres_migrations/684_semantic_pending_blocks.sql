begin;
select pg_advisory_xact_lock(hashtext('sli_semantic_pending_blocks684'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=667 and name='notification_incidents')
       or exists(select 1 from public.schema_migrations where version>=684) then
        raise exception 'semantic_pending_blocks684_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create or replace function public.semantic_pending_ids516(p_undecided int8multirange,p_limit integer) returns setof bigint
language plpgsql stable security definer set search_path=pg_catalog,pg_temp as $$
declare
    -- Each writer contributes only IDs in its block. Union the attached
    -- copies before expanding each multirange in ascending range order.
    sources no scroll cursor for
        select unnest(range_agg(s.ids)) from public.semantic_source_ids516 s
        join public.semantic_source_partitions516 p using(partition_name)
        group by s.id_block order by s.id_block;
    available int8range;
    gap int8range;
    span int8range;
    event bigint;
    remaining integer:=p_limit;
begin
    if remaining is null or remaining not between 1 and 500 then
        raise exception 'semantic_pending_ids516_limit' using errcode='22023';
    end if;
    open sources;
    fetch sources into available;
    if found then
        -- Target-list unnest streams the mask once, without a sort or a
        -- materialized function scan. A gap can span any number of blocks.
        <<gaps>>
        for gap in select unnest(p_undecided) loop
            while not (gap << available) loop
                if gap && available then
                    span:=gap*available;
                    -- Directory entries can outlive deleted or superseded rows.
                    for event in
                        select e.id from public.semantic_event_source355 e
                        where e.id>=lower(span) and e.id<=coalesce(upper(span)-1,9223372036854775807)
                        order by e.id limit remaining
                    loop
                        return next event;
                        remaining:=remaining-1;
                        exit gaps when remaining=0;
                    end loop;
                end if;
                -- Keep the source range if the gap ends first.
                exit when gap &< available;
                fetch sources into available;
                exit gaps when not found;
            end loop;
        end loop;
    end if;
    close sources;
end $$;

insert into public.schema_migrations(version,name) values(684,'semantic_pending_blocks');
reset role;
commit;
