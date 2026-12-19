begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_threshold418'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=702 and name='ntlm_history')
       or exists(select 1 from public.schema_migrations where version>702) then
        raise exception 'ntlm_history702_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

drop function public.ntlm_history620(jsonb,jsonb,bigint,boolean,jsonb),
    public.ntlm_rows702(jsonb,bigint,boolean,jsonb),public.ntlm_resume702(jsonb,boolean),
    public.ntlm_stage702(jsonb,boolean,integer,text,timestamptz,jsonb);
drop table public.ntlm_pages702;
drop function public.ntlm_keys702(jsonb,text,text,text,boolean,boolean,bigint,text,text[],timestamptz,timestamptz,bigint,timestamptz,bigint,integer);
drop index public.ntlm_hot702,public.ntlm_compact702;
drop function public.ntlm_station702(jsonb,jsonb),public.ntlm_fold702(text);
delete from public.schema_migrations where version=702 and name='ntlm_history';
reset role;
commit;
