-- This restores the schema, not publications already deleted.
begin;
-- Native upgrades enter as storage owner. The immutable triggers belong to the installer.
reset role;
select pg_advisory_xact_lock(hashtext('sli_ad_snapshot_expiry729'));
select pg_advisory_xact_lock(hashtext('sli_ad_snapshot_change_history_v1'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select from public.schema_migrations where version=729 and name='ad_snapshot_expiry')
       or exists(select from public.schema_migrations where version>729) then raise exception 'ad_snapshot_expiry729_rollback'; end if;
end $$;

-- Replace only verified fragments. Preserve all other retention lanes, ACLs and owners.
do $patch$
declare r record; original text;
begin
    for r in select * from (values
        ('public.ad_snapshot_manifest_reject_mutation()',$src$and session_user = 'adlog_user' then
    return null;
  end if;
  if tg_op = 'DELETE' and current_user='adlog_storage_lifecycle_guard'
     and pg_has_role(session_user,'adlog_storage_lifecycle_delete','MEMBER') then$src$,$dst$and session_user = 'adlog_user' then$dst$),
        ('public.ad_snapshot_projection_output_reject_mutation()',$src$and session_user = 'adlog_user' then
    return null;
  end if;
  if tg_op = 'DELETE' and current_user='adlog_storage_lifecycle_guard'
     and pg_has_role(session_user,'adlog_storage_lifecycle_delete','MEMBER') then$src$,$dst$and session_user = 'adlog_user' then$dst$),
        ('public.expire_ad_snapshot_change_partitions(timestamptz)',$src$perform pg_advisory_xact_lock(hashtext('sli_ad_snapshot_change_history_v1'));
    perform pg_advisory_xact_lock(hashtext('sli_ad_snapshot_change_partitions_v338'));$src$,$dst$perform pg_advisory_xact_lock(hashtext('sli_ad_snapshot_change_partitions_v338'));$dst$),
        ('public.expire_short_storage_partitions342(timestamptz,timestamptz,timestamptz)',$src$perform pg_advisory_xact_lock(hashtext('sli_ad_snapshot_change_history_v1'));
    perform pg_advisory_xact_lock(hashtext('sli_ad_snapshot_change_partitions_v338'));$src$,$dst$perform pg_advisory_xact_lock(hashtext('sli_ad_snapshot_change_partitions_v338'));$dst$),
        ('public.expire_ad_snapshot_change_partitions(timestamptz)',$src$<= p_cutoff and not public.ad_snapshot_month729(child.relname) then$src$,$dst$<= p_cutoff then$dst$),
        ('public.expire_short_storage_partitions342(timestamptz,timestamptz,timestamptz)',$src$if actual_upper<=cutoff and (child.parent<>'ad_snapshot_change_history' or not public.ad_snapshot_month729(child.relname)) then$src$,$dst$if actual_upper<=cutoff then$dst$),
        ('public.expire_storage_lifecycle_confirmations_v319(timestamptz)',$src$h.observed_at<p_cutoff and not public.ad_snapshot_needed729(h.manifest_id,h.observed_at)$src$,$dst$h.observed_at<p_cutoff$dst$)
    ) changes(signature,needle,replacement) loop
        original:=pg_get_functiondef(r.signature::regprocedure);
        if array_length(string_to_array(original,r.needle),1) is distinct from 2 then
            raise exception 'ad_snapshot_expiry729_shape %',r.signature;
        end if;
        execute replace(original,r.needle,r.replacement);
    end loop;
end $patch$;

drop index public.ad_snapshot_expiry_slot729,public.ad_snapshot_expiry_source729,public.ad_snapshot_expiry_cycle729;
drop function public.ad_snapshot_plan729(uuid,timestamptz);
drop function public.expire_ad_snapshot729(uuid,timestamptz);
drop function public.ad_snapshot_month729(text);
drop function public.ad_snapshot_needed729(uuid,timestamptz);
drop function public.ad_snapshot_digest729(text);
drop function public.ad_snapshot_json729(jsonb);
do $$
declare r record;
begin
    for r in select * from public.ad_snapshot_grants729 loop
        if r.privilege='UPDATE' then
            execute format('revoke update(%I) on %s from adlog_storage_lifecycle_guard',r.col,r.rel);
        elsif r.privilege in ('SELECT','DELETE') then
            execute format('revoke %s on %s from adlog_storage_lifecycle_guard',r.privilege,r.rel);
        end if;
    end loop;
end $$;
set local role adlog_storage_owner;
drop table public.ad_snapshot_cursor729,public.ad_snapshot_grants729;
delete from public.schema_migrations where version=729 and name='ad_snapshot_expiry';
reset role;
commit;
