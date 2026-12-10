begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_threshold418'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','SET')
       or not exists(select 1 from public.schema_migrations where version=573 and name='password_kerberos_failures')
       or exists(select 1 from public.schema_migrations where version>573) then
        raise exception 'password_kerberos_failures573_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

do $$ declare original text;
begin
    for original in select definition from public.password_kerberos_restore573 order by signature loop
        execute original;
    end loop;
end $$;
drop function public.spray_campaign_names573(bigint);
drop index public.spray_campaign_names_priority573;
alter table public.spray_campaign_names565 drop column first_at;
update public.spray_campaign_totals565 set valid=false where sample->0 ? 'first_at';
drop view public.password_threshold_inputs573;
drop index public.event_hot_password_kerberos_time573,public.event_hot_password_kerberos_cursor573;
drop function public.password_kerberos_bad_password573(jsonb,jsonb,jsonb);
drop table public.password_kerberos_restore573;
delete from public.schema_migrations where version=573 and name='password_kerberos_failures';
reset role;
commit;
