begin;
select pg_advisory_xact_lock(hashtext('sli_outbound_notifications630'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=630 and name='outbound_notifications')
       or exists(select 1 from public.schema_migrations where version>630)
       or exists(select 1 from public.notification_subscriptions where channel in ('syslog','webhook'))
       or exists(select 1 from public.notification_channels where kind in ('syslog','webhook') and revision<>1) then
        raise exception 'outbound_notifications630_rollback_unsafe' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
drop index public.notification_outbound_recipient630;
delete from public.notification_channels where kind in ('syslog','webhook');
alter table public.notification_channels
    drop constraint notification_channels_kind_check,
    drop constraint notification_channels_check,
    add constraint notification_channels_kind_check check(kind in ('smtp','telegram')),
    add constraint notification_channels_check check(
        (kind='smtp' and tls_mode in ('starttls','tls') and secret_ref='SLI_NOTIFY_SMTP_PASSWORD')
        or (kind='telegram' and tls_mode='tls' and secret_ref='SLI_NOTIFY_TELEGRAM_TOKEN'));
alter table public.notification_outbox drop constraint notification_outbox_result_code_check;
alter table public.notification_outbox add constraint notification_outbox_result_code_check
    check(result_code in ('simulated','subscription_changed','recipient_denied','access_unavailable',
        'transport_unavailable','accepted','smtp_not_configured','smtp_auth_failed','smtp_rejected',
        'smtp_unavailable','smtp_outcome_unknown','telegram_not_configured','telegram_auth_failed',
        'telegram_chat_denied','telegram_rejected','telegram_rate_limited','telegram_unavailable',
        'telegram_outcome_unknown','historical_replay','history_import'));
alter table public.notification_attempts drop constraint notification_attempts_result_code_check;
alter table public.notification_attempts add constraint notification_attempts_result_code_check
    check(result_code in ('simulated','subscription_changed','recipient_denied','access_unavailable',
        'transport_unavailable','accepted','smtp_not_configured','smtp_auth_failed','smtp_rejected',
        'smtp_unavailable','smtp_outcome_unknown','telegram_not_configured','telegram_auth_failed',
        'telegram_chat_denied','telegram_rejected','telegram_rate_limited','telegram_unavailable',
        'telegram_outcome_unknown'));
alter table public.notification_outbox drop constraint notification_outbox_provider_acceptance_check;
alter table public.notification_outbox add constraint notification_outbox_provider_acceptance_check
    check((state='accepted')=(result_code is not distinct from 'accepted')
          and (state<>'accepted' or channel in ('smtp','telegram')));
reset role;
do $$ declare original text; patched text; fn regprocedure; begin
    foreach fn in array array['public.notification_claim_fair()'::regprocedure,'public.notification_maintain560()'::regprocedure]
    loop
        original:=pg_get_functiondef(fn);
        patched:=replace(original,'channel in (''smtp'',''telegram'',''syslog'',''webhook'')','channel in (''smtp'',''telegram'')');
        if patched=original then raise exception 'outbound_notifications630_claim_shape'; end if;
        execute patched;
    end loop;
end $$;
delete from public.schema_migrations where version=630;
commit;
