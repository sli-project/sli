begin;
set local lock_timeout='5s';

do $$ begin
    if not exists(select 1 from public.schema_migrations where version=592 and name='ad_dc_auth_smb')
       or exists(select 1 from public.schema_migrations where version>592) then
        raise exception 'weekly_domain_print593_preflight' using errcode='55000';
    end if;
end $$;

insert into public.report_datasets_v4(dataset_key,version,name,object_type,fields_json,filters_json,actions_json,status)
values('home.weekly-review',1,'Печатный недельный обзор домена','domain',
    '[{"key":"weekly_summary","category":"security"}]'::jsonb,'[]'::jsonb,'["view","export"]'::jsonb,'published');

insert into public.report_registry_v4(report_key,version,name,owner_name,purpose,dataset_id,
    definition_json,sensitivity,status,published_at,discoverable,requestable)
select 'home.weekly-review',1,'Печатный недельный обзор домена','SLI',
    'Печать сводных наблюдений и классификаций по назначенному домену',id,
    '{"target_path":"/","required_capabilities":["reports.export"],"field_categories":["security"],
      "actions":["view","export"],"export_policy":"summary_only"}'::jsonb,
    'restricted','published',now(),false,false
from public.report_datasets_v4 where dataset_key='home.weekly-review' and version=1;

insert into public.schema_migrations(version,name) values(593,'weekly_domain_print');
commit;
