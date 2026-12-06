begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_short_event_write_plans563'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=563 and name='short_event_write_plans')
       or exists(select 1 from public.schema_migrations where version>563) then
        raise exception 'short_event_write_plans563_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

do $patch$
declare
    definition text;
    retirement_fast_path constant text:=$new$    -- A normal packet can only have a retired identity on a day that retired.
    -- Avoid planning the hot partition probe until such a day is present.
    if p_expected_retired is false and not exists (
        select 1 from jsonb_to_recordset(p_rows) r(event_id bigint,time_created_utc timestamptz)
        join public.short_event_generation524 g on g.day=(r.time_created_utc at time zone 'UTC')::date and g.retired
    ) then return; end if;
$new$;
    writer_fast_path constant text:=$new$    -- The counting function has already admitted and published these rows.
    if jsonb_array_length(p_rows)=0 then
        return query select 0::bigint,0::bigint,split.counted;
        return;
    end if;
$new$;
    witness_anchor constant text:='cross join lateral (select i.event_rows->admission_ordinal::integer as doc) native';
    witness_once constant text:='cross join lateral (select i.event_rows->admission_ordinal::integer as doc offset 0) native';
begin
    select pg_get_functiondef('public.verify_short_event_retirement524(jsonb,boolean)'::regprocedure) into strict definition;
    if length(definition)-length(replace(definition,retirement_fast_path,''))<>length(retirement_fast_path) then
        raise exception 'short_event_write_plans563_rollback_retirement_shape' using errcode='55000';
    end if;
    execute replace(definition,retirement_fast_path,'');

    select pg_get_functiondef('public.write_short_events349(jsonb)'::regprocedure) into strict definition;
    if length(definition)-length(replace(definition,writer_fast_path,''))<>length(writer_fast_path) then
        raise exception 'short_event_write_plans563_rollback_writer_shape' using errcode='55000';
    end if;
    execute replace(definition,writer_fast_path,'');

    select pg_get_functiondef('public.attest_short_event_input535(public.event_hot,public.event_hot,text)'::regprocedure)
        into strict definition;
    if length(definition)-length(replace(definition,witness_once,''))<>length(witness_once) then
        raise exception 'short_event_write_plans563_rollback_witness_shape' using errcode='55000';
    end if;
    execute replace(definition,witness_once,witness_anchor);
end $patch$;

alter function public.write_short_events349(jsonb) reset plan_cache_mode;

delete from public.schema_migrations where version=563 and name='short_event_write_plans';
reset role;
commit;
