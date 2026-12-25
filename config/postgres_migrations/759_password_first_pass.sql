begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_threshold418'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=758 and name='notify_audit_change')
       or exists(select 1 from public.schema_migrations where version>=759) then
        raise exception 'password_first_pass759_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- The agent starts reading its log 24 hours back, so on a new installation every
-- delivered event is hours old. The first history pass must reach that far.
create table public.password_first_pass_restore759(signature regprocedure primary key,definition text not null);
revoke all on public.password_first_pass_restore759 from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

do $patch$
declare signature regprocedure; original text;
    old constant text:=$old$when cursor_id=0 then t-interval '10 minutes'$old$;
begin
    foreach signature in array array[
        'public.password_threshold_pass539(jsonb,text,timestamptz,boolean)',
        'public.password_spray_pass568(jsonb,text,timestamptz,boolean)'
    ]::regprocedure[] loop
        original:=pg_get_functiondef(signature);
        if length(original)-length(replace(original,old,''))<>length(old) then
            raise exception 'password_first_pass759_function_shape: %',signature using errcode='55000';
        end if;
        insert into public.password_first_pass_restore759 values(signature,original);
        execute replace(original,old,$new$when cursor_id=0 then t-interval '25 hours'$new$);
    end loop;
end $patch$;

insert into public.schema_migrations(version,name) values(759,'password_first_pass');
reset role;
commit;
