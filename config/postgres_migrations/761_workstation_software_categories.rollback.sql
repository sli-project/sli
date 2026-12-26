begin;
-- The guard needs a fresh snapshot after waiting for concurrent category edits.
set transaction isolation level read committed;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_software_categories761'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=761 and name='workstation_software_categories')
       or exists(select 1 from public.schema_migrations where version>761) then
        raise exception 'workstation_software_categories761_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Schema 760 cannot distinguish an explicit high from the automatic default.
-- Serialize with category edits before checking the choice or dropping its marker.
lock table public.workstation_unwanted_software_categories625 in access exclusive mode;
do $$ begin
    if exists(select from public.workstation_unwanted_software_categories625
              where category_id='unsigned_user' and severity_chosen and severity='high') then
        raise exception 'workstation_software_categories761_rollback_explicit_high' using errcode='55000';
    end if;
end $$;

update public.workstation_unwanted_software_categories625 c
set display_name_en=r.display_name_en, display_name_ru=r.display_name_ru
from public.workstation_software_names_restore761 r
join public.workstation_software_originals761 o using(category_id)
where c.category_id=r.category_id
  and c.display_name_en=o.display_name_en and c.display_name_ru=o.display_name_ru;

drop table public.workstation_software_names_restore761, public.workstation_software_originals761;
alter table public.workstation_unwanted_software_categories625 drop column severity_chosen, drop column version;
delete from public.schema_migrations where version=761 and name='workstation_software_categories';
reset role;
commit;
