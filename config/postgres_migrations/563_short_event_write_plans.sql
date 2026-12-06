begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_short_event_write_plans563'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=562 and name='workstation_program_daily')
       or exists(select 1 from public.schema_migrations where version>=563) then
        raise exception 'short_event_write_plans563_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

do $patch$
declare
    definition text;
    retirement_anchor constant text:=$old$begin
    if exists(
        select 1
        from jsonb_to_recordset(p_rows) as incoming(event_id bigint,time_created_utc timestamptz)$old$;
    retirement_fast_path constant text:=$new$begin
    -- A normal packet can only have a retired identity on a day that retired.
    -- Avoid planning the hot partition probe until such a day is present.
    if p_expected_retired is false and not exists (
        select 1 from jsonb_to_recordset(p_rows) r(event_id bigint,time_created_utc timestamptz)
        join public.short_event_generation524 g on g.day=(r.time_created_utc at time zone 'UTC')::date and g.retired
    ) then return; end if;
    if exists(
        select 1
        from jsonb_to_recordset(p_rows) as incoming(event_id bigint,time_created_utc timestamptz)$new$;
    writer_anchor constant text:=$old$    p_rows:=split.full_rows;
    perform public.verify_short_event_retirement524(p_rows,false);$old$;
    writer_fast_path constant text:=$new$    p_rows:=split.full_rows;
    -- The counting function has already admitted and published these rows.
    if jsonb_array_length(p_rows)=0 then
        return query select 0::bigint,0::bigint,split.counted;
        return;
    end if;
    perform public.verify_short_event_retirement524(p_rows,false);$new$;
    witness_anchor constant text:='cross join lateral (select i.event_rows->admission_ordinal::integer as doc) native';
    witness_once constant text:='cross join lateral (select i.event_rows->admission_ordinal::integer as doc offset 0) native';
begin
    select pg_get_functiondef('public.verify_short_event_retirement524(jsonb,boolean)'::regprocedure) into strict definition;
    if length(definition)-length(replace(definition,retirement_anchor,''))<>length(retirement_anchor) then
        raise exception 'short_event_write_plans563_retirement_shape' using errcode='55000';
    end if;
    execute replace(definition,retirement_anchor,retirement_fast_path);

    select pg_get_functiondef('public.write_short_events349(jsonb)'::regprocedure) into strict definition;
    if length(definition)-length(replace(definition,writer_anchor,''))<>length(writer_anchor) then
        raise exception 'short_event_write_plans563_writer_shape' using errcode='55000';
    end if;
    execute replace(definition,writer_anchor,writer_fast_path);

    -- Keep the native record as a single projected value. Inlining this
    -- expression repeatedly decompresses the retained packet for its fields.
    select pg_get_functiondef('public.attest_short_event_input535(public.event_hot,public.event_hot,text)'::regprocedure)
        into strict definition;
    if length(definition)-length(replace(definition,witness_anchor,''))<>length(witness_anchor) then
        raise exception 'short_event_write_plans563_witness_shape' using errcode='55000';
    end if;
    execute replace(definition,witness_anchor,witness_once);
end $patch$;

-- Each packet uses the same bounded, keyed statements. Reuse their plans on
-- each connection instead of replanning against the partition tree on warm-up.
alter function public.write_short_events349(jsonb) set plan_cache_mode='force_generic_plan';

insert into public.schema_migrations(version,name) values(563,'short_event_write_plans');
reset role;
commit;
