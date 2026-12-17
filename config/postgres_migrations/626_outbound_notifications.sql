begin;
select pg_advisory_xact_lock(hashtext('sli_outbound_notifications626'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=625 and name='workstations_v2_controls')
       or exists(select 1 from public.schema_migrations where version>=626) then
        raise exception 'outbound_notifications626_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

alter table public.notification_channels
    drop constraint notification_channels_kind_check,
    drop constraint notification_channels_check,
    add constraint notification_channels_kind_check check(kind in ('smtp','telegram','syslog','webhook')),
    add constraint notification_channels_check check(
        (kind='smtp' and tls_mode in ('starttls','tls') and secret_ref='SLI_NOTIFY_SMTP_PASSWORD')
        or (kind='telegram' and tls_mode='tls' and secret_ref='SLI_NOTIFY_TELEGRAM_TOKEN')
        or (kind='syslog' and tls_mode in ('tls','udp') and secret_ref='')
        or (kind='webhook' and tls_mode='tls' and secret_ref='SLI_NOTIFY_WEBHOOK_SECRET'));
insert into public.notification_channels(kind,tls_mode,secret_ref) values
    ('syslog','tls',''), ('webhook','tls','SLI_NOTIFY_WEBHOOK_SECRET');
create unique index notification_outbound_recipient626 on public.notification_subscriptions(channel)
    where channel in ('syslog','webhook') and enabled;
alter table public.notification_outbox drop constraint notification_outbox_provider_acceptance_check,
    add constraint notification_outbox_provider_acceptance_check
    check((state='accepted')=(result_code is not distinct from 'accepted')
        and (state<>'accepted' or channel in ('smtp','telegram','syslog','webhook')));

-- Keep all existing outcomes and the fair claim policy, including interrupted-send handling.
do $$ declare item record; begin
    for item in select conname,conrelid::regclass as rel,pg_get_expr(conbin,conrelid) as expr
        from pg_constraint where (conrelid,conname) in (
            ('public.notification_outbox'::regclass,'notification_outbox_result_code_check'),
            ('public.notification_attempts'::regclass,'notification_attempts_result_code_check'))
    loop
        execute format('alter table %s drop constraint %I, add constraint %I check ((%s)
            or result_code in (''syslog_outcome_unknown'',''webhook_outcome_unknown''))',
            item.rel,item.conname,item.conname,item.expr);
    end loop;
end $$;
reset role;
do $$ declare original text; patched text; fn regprocedure; begin
    foreach fn in array array['public.notification_claim_fair()'::regprocedure,'public.notification_maintain560()'::regprocedure]
    loop
        original:=pg_get_functiondef(fn);
        patched:=replace(original,'channel in (''smtp'',''telegram'')','channel in (''smtp'',''telegram'',''syslog'',''webhook'')');
        if patched=original then raise exception 'outbound_notifications626_claim_shape'; end if;
        execute patched;
    end loop;
end $$;
insert into public.schema_migrations(version,name) values(626,'outbound_notifications');
commit;
