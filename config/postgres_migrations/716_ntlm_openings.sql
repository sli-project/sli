begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_ntlm_openings716'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=714 and name='file_alert_facts')
       or exists(select 1 from public.schema_migrations where version>=716) then
        raise exception 'ntlm_openings716_preflight' using errcode='55000';
    end if;
end $$;

set local role adlog_storage_owner;
create function public.read_ntlm_openings716(s jsonb,p_through timestamptz)
returns table(entity_key text,episode_key text,first_at timestamptz,last_failure timestamptz)
language plpgsql stable security definer set search_path=pg_catalog,pg_temp as $$
declare sk text:=public.password_threshold_scope418(s,'qw.password-spray');
begin
    return query
    select distinct on(e.entity_key) e.entity_key,e.episode_key,t.first_at,t.last_failure
    from public.semantic_identity_attack_episodes_v301 e
    join public.findings f on f.id=e.password_finding418 and f.status in ('new','confirmed','repeated','active','review')
    cross join lateral (select
        least((e.password_state418->>'first')::timestamptz,(e.password_live519->>'first')::timestamptz) first_at,
        greatest((e.password_state418->>'last_failure')::timestamptz,(e.password_live519->>'last_failure')::timestamptz) last_failure) t
    where e.scope_key=sk and e.rule_id='qw.password-spray' and f.password_threshold_facts418 ? 'workstation'
      and t.first_at<=p_through
    order by e.entity_key,t.last_failure desc nulls last,e.episode_key;
end $$;
revoke all on function public.read_ntlm_openings716(jsonb,timestamptz) from public;
grant execute on function public.read_ntlm_openings716(jsonb,timestamptz) to adlog_semantic_worker;

do $patch$
declare original text:=pg_get_functiondef('public.publish_password_threshold_facts418(bigint,uuid)'::regprocedure);
    patched text:=replace(original,$old$    elsif current_facts is null or ((facts->>'last')$old$,$new$    elsif facts ? 'workstation' and current_facts is not null then
        if (facts->>'attempts')::bigint < (current_facts->>'attempts')::bigint then
            current_facts:=current_facts||jsonb_build_object(
                'last',case when (facts->>'last')::timestamptz > (current_facts->>'last')::timestamptz
                    then facts->'last' else current_facts->'last' end,
                'last_failure',case when (facts->>'last_failure')::timestamptz > (current_facts->>'last_failure')::timestamptz
                    then facts->'last_failure' else current_facts->'last_failure' end);
        elsif (facts->>'last')::timestamptz >= (current_facts->>'last')::timestamptz then
            if (current_facts->>'first')::timestamptz < (facts->>'first')::timestamptz then
                facts:=jsonb_set(facts,'{first}',current_facts->'first');
            end if;
            current_facts:=facts;
        end if;
        if (facts->>'first')::timestamptz < (current_facts->>'first')::timestamptz then
            current_facts:=jsonb_set(current_facts,'{first}',facts->'first');
        end if;
        update public.findings set password_threshold_facts418=current_facts where id=p_finding
          and password_threshold_facts418 is distinct from current_facts;
    elsif current_facts is null or ((facts->>'last')$new$);
begin
    if patched=original then raise exception 'ntlm_openings716_publisher_shape' using errcode='55000'; end if;
    execute patched;
end $patch$;

insert into public.schema_migrations(version,name) values(716,'ntlm_openings');
reset role;
commit;
