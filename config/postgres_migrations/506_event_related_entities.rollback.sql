begin;
select pg_advisory_xact_lock(hashtext('sli_event_related_entities506'));
set local role adlog_storage_owner;

drop function public.event_entities_by_key506(bigint,text);
drop index public.event_entity_merge_key506;
drop index public.event_entity_detail_alias506;
drop function public.event_entity_alias_keys506(jsonb);
delete from public.schema_migrations where version=506 and name='event_related_entities';
commit;
