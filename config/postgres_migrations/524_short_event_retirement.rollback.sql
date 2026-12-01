begin;
select pg_advisory_xact_lock(hashtext('sli_short_event_retirement524'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=524 and name='short_event_retirement')
       or exists(select 1 from public.schema_migrations where version>524) then
        raise exception 'short_event_retirement524_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

do $patch$
declare
    definition text;
    addition text;
begin
    select pg_get_functiondef('public.create_event_storage_partitions(date,date)'::regprocedure)
    into strict definition;
    addition:=$added$            perform public.register_short_event_partition524(d,format('public.%I',child)::regclass);
$added$;
    if length(definition)-length(replace(definition,addition,''))<>length(addition) then
        raise exception 'short_event_retirement524_rollback_partition_creation_shape' using errcode='55000';
    end if;
    execute replace(definition,addition,'');

    select pg_get_functiondef('public.expire_short_storage_partitions342(timestamptz,timestamptz,timestamptz)'::regprocedure)
    into strict definition;
    addition:=$added$            if child.parent='event_hot' then
                update public.short_event_generation524 set retired=true where day=upper_day-1 and not retired;
                hot_partitions:=hot_partitions+1;$added$;
    if length(definition)-length(replace(definition,addition,''))<>length(addition) then
        raise exception 'short_event_retirement524_rollback_expiry_shape' using errcode='55000';
    end if;
    execute replace(definition,addition,$original$            if child.parent='event_hot' then hot_partitions:=hot_partitions+1;$original$);

    select pg_get_functiondef('public.write_workstation_journal412(uuid,jsonb)'::regprocedure) into strict definition;
    addition:=$added$ written record; retired_rows jsonb;$added$;
    if length(definition)-length(replace(definition,addition,''))<>length(addition) then
        raise exception 'short_event_retirement524_rollback_workstation_declare_shape' using errcode='55000';
    end if;
    definition:=replace(definition,addition,' written record;');
    addition:=$added$    -- The preceding loop already verified the complete authenticated packet.
    select coalesce(jsonb_agg(value order by ordinal) filter (where retired_candidate),'[]'::jsonb),
           coalesce(jsonb_agg(value order by ordinal) filter (where not retired_candidate),'[]'::jsonb)
    into retired_rows,p_rows
    from (
        select value,ordinal,value->'retired_candidate' is not distinct from 'true'::jsonb as retired_candidate
        from jsonb_array_elements(p_rows) with ordinality j(value,ordinal)
    ) candidates;
    -- The active writer can create partitions. Run it before acquiring any
    -- hot-relation lock to verify the worker's retirement hints.
    if jsonb_array_length(p_rows)>0 then
        select * into strict written from public.write_short_events349(p_rows);
    end if;
    perform public.verify_short_event_retirement524(retired_rows,true);
    if jsonb_array_length(p_rows)=0 then return; end if;$added$;
    if length(definition)-length(replace(definition,addition,''))<>length(addition) then
        raise exception 'short_event_retirement524_rollback_workstation_writer_shape' using errcode='55000';
    end if;
    definition:=replace(definition,addition,$original$    select * into strict written from public.write_short_events349(p_rows);$original$);
    addition:=$added$    for incoming in select r.*,(r.method->>'$packet_ordinal')::integer as packet_ordinal from jsonb_array_elements(p_rows)$added$;
    if length(definition)-length(replace(definition,addition,''))<>length(addition) then
        raise exception 'short_event_retirement524_rollback_workstation_ordinal_shape' using errcode='55000';
    end if;
    execute replace(definition,addition,$original$    for incoming in select r.*,j.ordinal-1 as packet_ordinal from jsonb_array_elements(p_rows)$original$);

    select pg_get_functiondef('public.write_short_events349(jsonb)'::regprocedure) into strict definition;
    addition:=$added$    lock table only public.event_hot in row exclusive mode;
    perform public.verify_short_event_retirement524(p_rows,false);
$added$;
    if length(definition)-length(replace(definition,addition,''))<>length(addition) then
        raise exception 'short_event_retirement524_rollback_writer_shape' using errcode='55000';
    end if;
    definition:=replace(definition,addition,'');
    addition:=$added$            ), publications as (
                insert into public.short_event_retirement524(generation,event_ids)
                select g.generation,range_agg(int8range(h.event_id,nullif(h.event_id,9223372036854775807)+1,'[)'))
                from inserted h
                left join public.short_event_generation524 g on g.day=(h.time_created_utc at time zone 'UTC')::date and not g.retired
                group by g.generation,h.event_id>>12
$added$;
    if length(definition)-length(replace(definition,addition,''))<>length(addition) then
        raise exception 'short_event_retirement524_rollback_publication_shape' using errcode='55000';
    end if;
    execute replace(definition,addition,'');

end $patch$;

drop function public.verify_short_event_retirement524(jsonb,boolean);
drop function public.register_short_event_partition524(date,regclass);
revoke all on public.short_event_generation524,public.short_event_retirement524 from public,adlog_user,adlog_storage_worker;
alter table public.short_event_retirement524 rename to short_event_retirement_rollback524;
alter table public.short_event_generation524 rename to short_event_generation_rollback524;
delete from public.schema_migrations where version=524;
reset role;
commit;
