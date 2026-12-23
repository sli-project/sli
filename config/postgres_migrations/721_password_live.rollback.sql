begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_threshold418'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=721 and name='password_live')
       or exists(select 1 from public.schema_migrations where version>721) then
        raise exception 'password_live721_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

do $$ declare body text; begin
    for body in select definition from public.password_restore721 loop execute body; end loop;
end $$;
drop function public.ntlm_absorbed721(jsonb,bigint[]),public.ntlm_states721(jsonb,jsonb),public.ntlm_work721(jsonb,boolean,bigint,jsonb),public.ntlm_inputs721(jsonb,boolean,jsonb);
drop function public.ntlm_initial721(jsonb,timestamptz,bigint);
drop table public.ntlm_initial721,public.ntlm_work721;
drop table public.password_restore721;
drop function public.password_live_pass721(jsonb,text,timestamptz),
    public.complete_password_live721(jsonb,text,bigint,timestamptz),
    public.read_live_spray721(jsonb,timestamptz),
    public.open_password_window721;
drop function public.repair_spray721(),public.spray_duplicates721(bigint[],timestamptz[],timestamptz[]),
    public.spray_connected721(timestamptz,timestamptz,timestamptz,timestamptz,interval,boolean);
-- Do not split repaired episodes or rewind either cursor.
alter table public.semantic_identity_attack_episodes_v301 drop column spray_live_facts721;
delete from public.password_threshold_live_checkpoints519 where cursor_id=0;
alter table public.password_threshold_live_checkpoints519
    drop constraint password_threshold_live_checkpoints519_cursor_id_check,
    add check(cursor_id>0), drop column started_at;
delete from public.schema_migrations where version=721;
reset role;
commit;
