begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_action_journal673'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not pg_has_role(session_user,'adlog_user','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=659)
       or exists(select 1 from public.schema_migrations where version>=673) then
        raise exception 'action_journal673_preflight';
    end if;
end $$;
set local role adlog_storage_owner;

create table public.action_journal673 (
    id bigint generated always as identity primary key,
    occurred_at timestamptz not null default clock_timestamp(),
    actor_kind text not null check(actor_kind in ('user','telegram','sli','agent')),
    actor_name varchar(256) not null,
    ip varchar(64),
    section varchar(64) not null,
    action varchar(128) not null,
    object_kind varchar(80) not null,
    object_key varchar(256) not null,
    object_name varchar(256) not null,
    link varchar(512) check(link like '/app/%'),
    result text not null check(result in ('done','denied','error')),
    changes jsonb not null default '[]' check(jsonb_typeof(changes)='array')
);
create index action_journal673_time on public.action_journal673(occurred_at desc,id desc);
revoke all on public.action_journal673 from public,adlog_user;
grant select,insert on public.action_journal673 to adlog_user;

create function public.expire_action_journal673() returns void
language sql security definer set search_path=pg_catalog,pg_temp as $$
    delete from public.action_journal673 where occurred_at < now() - interval '365 days';
$$;
revoke all on function public.expire_action_journal673() from public,adlog_user;
grant execute on function public.expire_action_journal673() to adlog_storage_lifecycle_delete;

-- The installer inserts an epoch once per committed restore, including on retries.
create function public.record_restore673() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    insert into public.action_journal673(actor_kind,actor_name,section,action,object_kind,object_key,object_name,link,result,changes)
    values('sli','SLI','storage','restore','backup',new.restore_id::text,new.captured_at::text,'/app/operations','done',
           jsonb_build_array(jsonb_build_object('field','captured_at','after',new.captured_at)));
    return new;
end $$;
revoke all on function public.record_restore673() from public,adlog_user;
create trigger action_restore673 after insert on public.sli_agent_restore_epochs
    for each row execute function public.record_restore673();

-- Import the same sources as the old tab. Never copy free-form reasons, authentication
-- suffixes, credentials or unreviewed JSON from these older records.
set local role adlog_user;
insert into public.action_journal673(occurred_at,actor_kind,actor_name,ip,section,action,
    object_kind,object_key,object_name,result,changes)
select a.created_at,case when a.actor_type='system' then 'sli' else 'user' end,
    left(coalesce(u.username,k.label,a.actor_type),256),left(a.remote_address::text,64),
    case when a.action='agent_collection_update' then 'agents'
         when a.action like 'setup_%' then 'sources'
         when a.action='platform_setting_update' then 'platform'
         when a.action like 'notification_%' then 'notifications' else 'access' end,
    left(a.action,128),left(coalesce(a.target_type,a.subject_type,'sli'),80),
    left(coalesce(a.target_key,a.subject_id::text,''),256),
    left(coalesce(nullif(a.details_json->>'object_name',''),nullif(a.target_key,''),subject.username,'SLI'),256),
    case a.outcome when 'ok' then 'done' when 'failed' then 'error' else 'denied' end,
    coalesce((select jsonb_agg(jsonb_build_object('field',left(c->>'setting',100),'redacted',true))
        from jsonb_array_elements(case when jsonb_typeof(a.details_json->'changes')='array'
            then a.details_json->'changes' else '[]'::jsonb end) c where c->>'setting' is not null),'[]')
from public.access_audit_v4 a
left join public.auth_users u on a.actor_type='session' and u.id=a.actor_id
left join public.auth_api_keys k on a.actor_type='api_key' and k.id=a.actor_id
left join public.auth_users subject on a.subject_type='user' and subject.id=a.subject_id
where a.created_at>=now()-interval '365 days';

insert into public.action_journal673(occurred_at,actor_kind,actor_name,ip,section,action,
    object_kind,object_key,object_name,result)
select a.created_at,'user',left(coalesce(u.username,a.actor_type),256),left(a.remote_address::text,64),
    'access',split_part(a.action,':',1),'user',split_part(a.action,':',2),
    case when split_part(a.action,':',3) ~ '^[A-Za-z0-9][A-Za-z0-9_.-]{2,63}$'
        then split_part(a.action,':',3) else coalesce(subject.username,u.username,'SLI') end,
    case a.outcome when 'ok' then 'done' else 'denied' end
from public.auth_audit a
left join public.auth_users u on a.actor_type='session' and u.id=a.actor_id
left join public.auth_users subject on subject.id::text=split_part(a.action,':',2)
where a.created_at>=now()-interval '365 days' and (a.action='password_changed'
    or a.action ~ '^user_(created|password_reset|role_changed|disabled|enabled|deleted|updated):[0-9]*:');

reset role;
insert into public.access_packages(package_key,name,description)
values('action_auditor','Action auditor','Read the SLI action journal');
insert into public.access_package_capabilities(package_id,capability_id)
select p.id,c.id from public.access_packages p cross join public.access_capabilities c
where p.package_key='action_auditor' and c.capability_key in ('workspace.view','reports.catalog','administrative.activity.view');
insert into public.schema_migrations(version,name) values(673,'action_journal');
commit;
