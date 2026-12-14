begin;
set local lock_timeout='5s';

do $$ begin
    if exists(select 1 from public.schema_migrations where version>593) then
        raise exception 'weekly_domain_print593_rollback_order' using errcode='55000';
    end if;
end $$;

-- Existing explicit assignments become dormant without a published definition.
delete from public.report_registry_v4 where report_key='home.weekly-review' and version=1
    and dataset_id in (select id from public.report_datasets_v4 where dataset_key='home.weekly-review' and version=1);
delete from public.report_datasets_v4 where dataset_key='home.weekly-review' and version=1;
delete from public.schema_migrations where version=593 and name='weekly_domain_print';
commit;
