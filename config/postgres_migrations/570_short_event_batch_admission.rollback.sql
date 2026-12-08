begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_short_event_batch_admission570'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=570 and name='short_event_batch_admission')
       or exists(select 1 from public.schema_migrations where version>570) then
        raise exception 'short_event_batch_admission570_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

drop trigger sigma_enqueue_ins570 on public.event_hot;
drop trigger sigma_enqueue_upd570 on public.event_hot;
create trigger sigma_enqueue433 after insert or update of source_sha256 on public.event_hot
    for each row execute function public.sigma_enqueue433();

drop trigger catalog_detection_hot_ins570 on public.event_hot;
drop trigger catalog_detection_hot_upd570 on public.event_hot;
drop trigger catalog_detection_hot_del570 on public.event_hot;
create trigger catalog_detection_hot451 after insert or update or delete on public.event_hot
    for each row execute function public.catalog_detection_event451('hot');

drop trigger guard_failed_logon_representation_ins570 on public.event_source_representations_v2;
drop trigger guard_failed_logon_representation_upd570 on public.event_source_representations_v2;
create or replace trigger guard_failed_logon_representation555 before insert or update on public.event_source_representations_v2
    for each row execute function public.guard_failed_logon_representation555();

do $restore$
declare original text;
begin
    for original in select definition from public.short_event_batch_restore570 order by signature loop
        execute original;
    end loop;
end $restore$;

drop function public.sigma_enqueue_stmt570(),
    public.catalog_detection_hot_stmt570(),
    public.event_hot_partition_oid570(timestamptz),
    public.guard_failed_logon_representation_stmt570(),
    public.partition_failed_logons_batch570(jsonb,jsonb),
    public.replay_short_events570(jsonb,timestamptz,timestamptz),
    public.existing_hot_events570(jsonb,timestamptz,timestamptz),
    public.attest_short_event_batch570(jsonb);

drop table public.short_event_batch_proof570,public.short_event_batch_restore570;

delete from public.schema_migrations where version=570 and name='short_event_batch_admission';
reset role;
commit;
