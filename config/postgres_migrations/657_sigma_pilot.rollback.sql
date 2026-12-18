begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_sigma_pilot657'));
select pg_advisory_xact_lock(hashtext('sli_sigma_live433_worker'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=657 and name='sigma_pilot')
       or exists(select 1 from public.schema_migrations where version>657) then
        raise exception 'sigma_pilot657_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Retain immutable revisions and match history. Discard only pending pilot publications.
do $rollback$
declare
    pilot uuid[] := array[
            '259a9cdf-c4dd-4fa2-b243-2269e5ab18a2',
            '51e33403-2a37-4d66-a574-1fda1782cc31',
            '0f63e1ef-1eb9-4226-9d54-8927ca08520a',
            '1bbf25b9-8038-4154-a50b-118f2a32be27',
            '6c130acd-0adb-4545-bcc4-2e85d0883c9a',
            '52a85084-6989-40c3-8f32-091e12e13f09',
            'e97d9903-53b2-41fc-8cb9-889ed4093e80',
            '4976aa50-8f41-45c6-8b15-ab3fc10e79ed',
            'a2e5019d-a658-4c6a-92bf-7197b54e2cae',
            'a27e5fa9-c35e-4e3d-b7e0-1ce2af66ad12',
            '31c51af6-e7aa-4da7-84d4-8f32cc580af2',
            '91c49341-e2ef-40c0-ac45-49ec5c3fe26c',
            '5e993621-67d4-488a-b9ae-b420d08b96cb',
            '70f00d10-60b2-4f34-b9a0-dc3df3fe762a',
            '060c3ef1-fd0a-4091-bf46-e7d625f60b73',
            '189e3b02-82b2-4b90-9662-411eb64486d4',
            'e0d6c087-2d1c-47fd-8799-3904103c5a98',
            'cdfa73b6-3c9d-4bb8-97f8-ddbd8921f5c5',
            'c1337eb8-921a-4b59-855b-4ba188ddcc42',
            'c1344fa2-323b-4d2e-9176-84b4d4821c88']::uuid[];
begin
    insert into public.semantic_control_audit(action,target,actor,details)
    select 'sigma_pilot_rollback657',rule_id::text,'system:sigma-pilot-rollback',jsonb_build_object('enabled',enabled)
    from public.sigma_live_rules433 where rule_id=any(pilot);
    update public.sigma_live_rules433 set enabled=false,enabled_at=clock_timestamp()
    where rule_id=any(pilot);
    update public.sigma_live_hits433 set document=null where rule_id=any(pilot) and document is not null;
    update public.semantic_policy_admission set enabled=false,updated_by='system:sigma-rollback',updated_at=now()
    where enabled and exists(select 1 from unnest(pilot) as p(id)
        where policy_id like 'default:sigma:'||p.id::text||':%');
end $rollback$;

-- The reader and toggle guard hide retained revisions once this marker is removed.
delete from public.schema_migrations where version=657 and name='sigma_pilot';
reset role;
commit;
