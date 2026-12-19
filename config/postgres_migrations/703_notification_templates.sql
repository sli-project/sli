begin;
select pg_advisory_xact_lock(hashtext('sli_notification_templates703'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=684 and name='semantic_pending_blocks')
       or exists(select 1 from public.schema_migrations where version>=703) then
        raise exception 'notification_templates703_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
create table public.notification_templates703(
    kind text not null check(length(kind) between 1 and 128),
    language text not null check(language in ('en','ru')),
    body text not null check(length(body) between 1 and 4096),
    primary key(kind,language)
);
revoke all on public.notification_templates703 from public;
grant select,insert,update,delete on public.notification_templates703 to adlog_user;
grant select on public.notification_templates703 to adlog_notification_worker;
insert into public.schema_migrations(version,name) values(703,'notification_templates');
reset role;
commit;
