begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_episode_freeze627'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select from public.schema_migrations where version=627 and name='password_episode_freeze')
       or exists(select from public.schema_migrations where version>=647) then
        raise exception 'password_freeze_page647_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create table public.password_restore647(definition text not null);
revoke all on public.password_restore647 from public,adlog_user,adlog_semantic_worker,
    adlog_storage_worker,adlog_storage_lifecycle_delete;
insert into public.password_restore647
select pg_get_functiondef('public.freeze_password_episodes627(timestamptz)'::regprocedure);

-- Lock each checkpoint once per page. Expand both active and closed admissions
-- once under that lock, retaining the full scope/pin/key for the anti-join.
do $$ declare body text; original text; replacement text;
begin
    select definition into strict body from public.password_restore647;
    original:=$old$    ), candidates as materialized (
        select b.scope_digest,b.pin,b.episode_key,b.reserved_portions
        from page b join public.semantic_password_checkpoints c using(scope_digest,pin)
        where not b.barrier_unresolved and c.active_token=c.last_observed_token
          and c.scope_json=b.scope_json and c.execution_json=b.execution_json
          and jsonb_typeof(c.state_document->'episodes')='array'
          and not exists(select from public.password_state_episodes385(c.state_document) e
                         where e->>'key'=b.episode_key)
          and (b.tracking_through is null or b.tracking_through<p_cutoff)
          and (b.last_admitted_endpoint->>'at')::timestamptz<p_cutoff
          and not exists(select from public.password_episode_checks384 d
                         where (d.scope_digest,d.pin,d.episode_key)=(b.scope_digest,b.pin,b.episode_key))
          and pg_try_advisory_xact_lock(public.password_v2_entity_key(b.scope_digest,b.pin,b.entity))
        for share of c skip locked$old$;
    replacement:=$new$    ), checkpoints as materialized (
        select c.scope_digest,c.pin,c.scope_json,c.execution_json,c.state_document
        from public.semantic_password_checkpoints c
        join (select distinct scope_digest,pin from page where not barrier_unresolved) p using(scope_digest,pin)
        where c.active_token=c.last_observed_token and jsonb_typeof(c.state_document->'episodes')='array'
        for share of c skip locked
    ), held as materialized (
        select c.scope_digest,c.pin,e->>'key' as episode_key
        from checkpoints c cross join lateral public.password_state_episodes385(c.state_document) e
    ), candidates as materialized (
        select b.scope_digest,b.pin,b.episode_key,b.reserved_portions
        from page b join checkpoints c using(scope_digest,pin)
        where not b.barrier_unresolved
          and c.scope_json=b.scope_json and c.execution_json=b.execution_json
          and not exists(select from held h
                         where (h.scope_digest,h.pin,h.episode_key)=(b.scope_digest,b.pin,b.episode_key))
          and (b.tracking_through is null or b.tracking_through<p_cutoff)
          and (b.last_admitted_endpoint->>'at')::timestamptz<p_cutoff
          and not exists(select from public.password_episode_checks384 d
                         where (d.scope_digest,d.pin,d.episode_key)=(b.scope_digest,b.pin,b.episode_key))
          and pg_try_advisory_xact_lock(public.password_v2_entity_key(b.scope_digest,b.pin,b.entity))$new$;
    if strpos(body,original)=0 then raise exception 'password_freeze_page647_shape'; end if;
    execute replace(body,original,replacement);
end $$;

insert into public.schema_migrations(version,name) values(647,'password_freeze_page');
reset role;
commit;
