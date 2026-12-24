begin;
select pg_advisory_xact_lock(hashtext('sli_ad_snapshot_change_history_v1'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=720 and name='file_outside_hours')
       or exists(select 1 from public.schema_migrations where version>=729) then
        raise exception 'ad_snapshot_family_coverage729_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

alter table public.ad_snapshot_history_confirmations add column family_coverage_state text
    check (family_coverage_state in ('complete','partial'));

-- The ALTER holds an exclusive lock through commit. Only paired sources can establish coverage.
alter table public.ad_snapshot_history_confirmations disable trigger ad_snapshot_history_confirmation_immutable;
update public.ad_snapshot_history_confirmations h
set family_coverage_state = case when cur.source_state='complete' and prev.source_state='complete'
                                 then 'complete' else 'partial' end
from public.ad_snapshot_manifest_sources cur
join public.ad_snapshot_manifest_sources prev on prev.family=cur.family
where cur.manifest_id=h.manifest_id and cur.family=h.family and prev.manifest_id=h.previous_manifest_id;
alter table public.ad_snapshot_history_confirmations enable trigger ad_snapshot_history_confirmation_immutable;

insert into public.schema_migrations(version,name) values(729,'ad_snapshot_family_coverage');
reset role;
commit;
