begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_notification_rules681'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=681 and name='notification_rules')
       or exists(select 1 from public.schema_migrations where version>681) then
        raise exception 'notification_rules681_rollback_preflight' using errcode='55000';
    end if;
end $$;
drop trigger notification_accepted681 on public.finding_status_history;
set local role adlog_storage_owner;
drop function public.notification_accepted681();
do $$ declare saved record; begin
    for saved in select definition from public.notification_restore681 loop execute saved.definition; end loop;
end $$;
drop trigger notification_legacy681 on public.notification_subscriptions;
drop function public.notification_legacy681();
drop function public.notification_route681(uuid,bigint,jsonb,text,text,text,integer,timestamptz,timestamptz,boolean);
drop function public.notification_open681(text,uuid);
drop function public.notification_plan681(jsonb,text,timestamptz,boolean);
drop function public.notification_due681(jsonb,text,timestamptz);
drop function public.notification_match681(jsonb,text,text,text[],text[]);
drop function public.notification_facts681(bigint,jsonb);
drop function public.notification_status_severity681(text);
drop view public.notification_rule_list681;
drop table public.notification_last681,public.notification_failures681,public.notification_rules681,
    public.notification_kinds681,public.notification_restore681;
-- Never turn a conditional destination into an unrestricted subscription.
update public.notification_subscriptions set enabled=false,revision=revision+1,object_kind='semantic_finding'
where rule_id is not null;
update public.notification_outbox set state='cancelled',result_code='subscription_changed'
where rule_stage is not null and state in ('pending','retry');
alter table public.notification_outbox drop column rule_id,drop column rule_name,drop column rule_stage;
alter table public.notification_subscriptions drop column rule_id;
create unique index notification_system_recipient534 on public.notification_subscriptions(recipient_user_id,channel)
    where object_kind='system_status';
create unique index notification_outbound_recipient630 on public.notification_subscriptions(channel)
    where channel in ('syslog','webhook') and enabled;
delete from public.schema_migrations where version=681 and name='notification_rules';
commit;
