begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_t109_unseen_before_proof678'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=678 and name='t109_unseen_before_proof')
       or exists(select 1 from public.schema_migrations where version>678) then
        raise exception 't109_unseen_before_proof678_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
do $patch$
declare
    reader regprocedure := 'public.short_t109_events337(jsonb,timestamptz,timestamptz)'::regprocedure;
    body text := pg_get_functiondef(reader);
    binding constant text := 'perform public.password_v2_source_binding(s);';
    marker constant text := E'end if; -- pending678\n';
    finish integer := strpos(body,marker);
begin
    if strpos(body,binding)=0 or finish<=strpos(body,binding)
       or strpos(substr(body,finish),'and public.short_ref_allowed337(')=0 then
        raise exception 't109_unseen_before_proof678_rollback_shape';
    end if;
    execute split_part(body,binding,1)||binding||substr(body,finish+length(marker));
end $patch$;
reset role;
delete from public.schema_migrations where version=678 and name='t109_unseen_before_proof';
commit;
