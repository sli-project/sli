begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_ntlm_openings716'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=716 and name='ntlm_openings')
       or exists(select 1 from public.schema_migrations where version>716) then
        raise exception 'ntlm_openings716_rollback_preflight' using errcode='55000';
    end if;
end $$;

set local role adlog_storage_owner;
drop function public.read_ntlm_openings716(jsonb,timestamptz);

do $patch$
declare original text:=pg_get_functiondef('public.publish_password_threshold_facts418(bigint,uuid)'::regprocedure);
    patched text:=replace(original,$old$    elsif facts ? 'workstation' and current_facts is not null then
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
    elsif current_facts is null or ((facts->>'last')$old$,$new$    elsif current_facts is null or ((facts->>'last')$new$);
begin
    if patched=original then raise exception 'ntlm_openings716_publisher_shape' using errcode='55000'; end if;
    execute patched;
end $patch$;

delete from public.schema_migrations where version=716 and name='ntlm_openings';
reset role;
commit;
