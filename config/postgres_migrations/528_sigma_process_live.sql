-- Exact reviewed SigmaHQ rules at 7d8b152a5fc062ebd309f62ae4d8276aca2786af.
-- Detection Rule License 1.1; original YAML, authors and upstream provenance retained.
begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_sigma_process_live528'));
select pg_advisory_xact_lock(hashtext('sli_sigma_live433_worker'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=527 and name='short_event_publication_recovery')
       or exists(select 1 from public.schema_migrations where version>=528) then
        raise exception 'sigma_process_live528_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Preserve the execution provenance of existing and deferred matches before
-- expanding the catalog. This nullable column also permits an older installer
-- to re-create a rule; the reader keeps its original aggregate fallback.
alter table public.sigma_live_rules433 add column if not exists manifest_sha256 text
    check(manifest_sha256 ~ '^[a-f0-9]{64}$');
update public.sigma_live_rules433 set manifest_sha256=(
    select encode(sha256(convert_to(string_agg(raw_sha256,'' order by rule_id),'UTF8')),'hex')
    from public.sigma_live_rules433)
where manifest_sha256 is null;

-- Transactional staging requires schema CREATE, not database TEMP privilege.
create unlogged table public.sigma_process_seed528(
    rule_id uuid primary key, sha text not null, path text not null, yaml text not null, canonical jsonb not null,
    installation_id uuid,
    check(encode(sha256(convert_to(yaml,'UTF8')),'hex')=sha)
);
revoke all on public.sigma_process_seed528 from public,adlog_user,adlog_semantic_worker,adlog_storage_worker;
insert into public.sigma_process_seed528(rule_id,sha,path,yaml,canonical) values
('ffa6861c-4461-4f59-8a41-578c39f3f23e','9cba6985f4ce5abd6c4a8f3c57917ce729382c909b68af58819d82d1c6f77002','rules/windows/process_creation/proc_creation_win_susp_lsass_dmp_cli_keywords.yml',$sigma$title: LSASS Dump Keyword In CommandLine
id: ffa6861c-4461-4f59-8a41-578c39f3f23e
related:
    - id: a5a2d357-1ab8-4675-a967-ef9990a59391
      type: derived
status: test
description: |
    Detects the presence of the keywords "lsass" and ".dmp" in the commandline, which could indicate a potential attempt to dump or create a dump of the lsass process.
references:
    - https://github.com/Hackndo/lsassy
    - https://medium.com/@markmotig/some-ways-to-dump-lsass-exe-c4a75fdc49bf
    - https://github.com/elastic/detection-rules/blob/c76a39796972ecde44cb1da6df47f1b6562c9770/rules/windows/credential_access_lsass_memdump_file_created.toml
    - https://www.whiteoaksecurity.com/blog/attacks-defenses-dumping-lsass-no-mimikatz/
    - https://github.com/helpsystems/nanodump
    - https://github.com/CCob/MirrorDump
author: E.M. Anhaus, Tony Lambert, oscd.community, Nasreddine Bencherchali (Nextron Systems)
date: 2019-10-24
modified: 2023-08-29
tags:
    - attack.credential-access
    - attack.t1003.001
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        - CommandLine|contains:
              - 'lsass.dmp'
              - 'lsass.zip'
              - 'lsass.rar'
              - 'Andrew.dmp'
              - 'Coredump.dmp'
              - 'NotLSASS.zip'  # https://github.com/CCob/MirrorDump
              - 'lsass_2'  # default format of procdump v9.0 is lsass_YYMMDD_HHmmss.dmp
              - 'lsassdump'
              - 'lsassdmp'
        - CommandLine|contains|all:
              - 'lsass'
              - '.dmp'
        - CommandLine|contains|all:
              - 'SQLDmpr'
              - '.mdmp'
        - CommandLine|contains|all:
              - 'nanodump'
              - '.dmp'
    condition: selection
falsepositives:
    - Unlikely
level: high
regression_tests_path: regression_data/rules/windows/process_creation/proc_creation_win_susp_lsass_dmp_cli_keywords/info.yml
$sigma$,$canonical${"title":"LSASS Dump Keyword In CommandLine","id":"ffa6861c-4461-4f59-8a41-578c39f3f23e","related":[{"id":"a5a2d357-1ab8-4675-a967-ef9990a59391","type":"derived"}],"status":"test","description":"Detects the presence of the keywords \"lsass\" and \".dmp\" in the commandline, which could indicate a potential attempt to dump or create a dump of the lsass process.\n","references":["https://github.com/Hackndo/lsassy","https://medium.com/@markmotig/some-ways-to-dump-lsass-exe-c4a75fdc49bf","https://github.com/elastic/detection-rules/blob/c76a39796972ecde44cb1da6df47f1b6562c9770/rules/windows/credential_access_lsass_memdump_file_created.toml","https://www.whiteoaksecurity.com/blog/attacks-defenses-dumping-lsass-no-mimikatz/","https://github.com/helpsystems/nanodump","https://github.com/CCob/MirrorDump"],"author":"E.M. Anhaus, Tony Lambert, oscd.community, Nasreddine Bencherchali (Nextron Systems)","date":"2019-10-24","modified":"2023-08-29","tags":["attack.credential-access","attack.t1003.001"],"logsource":{"category":"process_creation","product":"windows"},"detection":{"selection":[{"CommandLine|contains":["lsass.dmp","lsass.zip","lsass.rar","Andrew.dmp","Coredump.dmp","NotLSASS.zip","lsass_2","lsassdump","lsassdmp"]},{"CommandLine|contains|all":["lsass",".dmp"]},{"CommandLine|contains|all":["SQLDmpr",".mdmp"]},{"CommandLine|contains|all":["nanodump",".dmp"]}],"condition":"selection"},"falsepositives":["Unlikely"],"level":"high","regression_tests_path":"regression_data/rules/windows/process_creation/proc_creation_win_susp_lsass_dmp_cli_keywords/info.yml"}$canonical$::jsonb),
('89ca78fd-b37c-4310-b3d3-81a023f83936','a322faf0fb4a712c7abfdfacbf30add737391a6ed686e5e87055e59b8b562368','rules/windows/process_creation/proc_creation_win_schtasks_system.yml',$sigma$title: Schtasks Creation Or Modification With SYSTEM Privileges
id: 89ca78fd-b37c-4310-b3d3-81a023f83936
status: test
description: Detects the creation or update of a scheduled task to run with "NT AUTHORITY\SYSTEM" privileges
references:
    - https://www.elastic.co/security-labs/exploring-the-qbot-attack-pattern
    - https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks
author: Nasreddine Bencherchali (Nextron Systems)
date: 2022-07-28
modified: 2025-02-15
tags:
    - attack.privilege-escalation
    - attack.execution
    - attack.persistence
    - attack.t1053.005
logsource:
    product: windows
    category: process_creation
detection:
    selection_root:
        Image|endswith: '\schtasks.exe'
        CommandLine|contains:
            - ' /change '
            - ' /create '
    selection_run:
        CommandLine|contains: '/ru '
    selection_user:
        CommandLine|contains:
            - 'NT AUT' # This covers the usual NT AUTHORITY\SYSTEM
            - ' SYSTEM ' # SYSTEM is a valid value for schtasks hence it gets it's own value with space
    filter_optional_teamviewer:
        # FP from test set in SIGMA
        # Cannot use ParentImage on all OSes for 4688 events
        # ParentImage|contains|all:
        #     - '\AppData\Local\Temp\'
        #     - 'TeamViewer_.exe'
        Image|endswith: '\schtasks.exe'
        CommandLine|contains|all:
            - '/TN TVInstallRestore'
            - '\TeamViewer_.exe'
    filter_optional_office:
        CommandLine|contains|all:
            # https://answers.microsoft.com/en-us/msoffice/forum/all/office-15-subscription-heartbeat-task-created-on/43ab5e53-a9fb-47c6-8c14-44889974b9ff
            - 'Subscription Heartbeat'
            - '\HeartbeatConfig.xml'
            - '\Microsoft Shared\OFFICE'
    filter_optional_avira:
        CommandLine|contains:
            - '/Create /F /RU System /SC WEEKLY /TN AviraSystemSpeedupVerify /TR '
            - ':\Program Files (x86)\Avira\System Speedup\setup\avira_speedup_setup.exe'
            - '/VERIFY /VERYSILENT /NOSTART /NODOTNET /NORESTART" /RL HIGHEST'
    condition: all of selection_* and not 1 of filter_optional_*
falsepositives:
    - Unknown
level: high
regression_tests_path: regression_data/rules/windows/process_creation/proc_creation_win_schtasks_system/info.yml
$sigma$,$canonical${"title":"Schtasks Creation Or Modification With SYSTEM Privileges","id":"89ca78fd-b37c-4310-b3d3-81a023f83936","status":"test","description":"Detects the creation or update of a scheduled task to run with \"NT AUTHORITY\\SYSTEM\" privileges","references":["https://www.elastic.co/security-labs/exploring-the-qbot-attack-pattern","https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks"],"author":"Nasreddine Bencherchali (Nextron Systems)","date":"2022-07-28","modified":"2025-02-15","tags":["attack.privilege-escalation","attack.execution","attack.persistence","attack.t1053.005"],"logsource":{"product":"windows","category":"process_creation"},"detection":{"selection_root":{"Image|endswith":"\\schtasks.exe","CommandLine|contains":[" /change "," /create "]},"selection_run":{"CommandLine|contains":"/ru "},"selection_user":{"CommandLine|contains":["NT AUT"," SYSTEM "]},"filter_optional_teamviewer":{"Image|endswith":"\\schtasks.exe","CommandLine|contains|all":["/TN TVInstallRestore","\\TeamViewer_.exe"]},"filter_optional_office":{"CommandLine|contains|all":["Subscription Heartbeat","\\HeartbeatConfig.xml","\\Microsoft Shared\\OFFICE"]},"filter_optional_avira":{"CommandLine|contains":["/Create /F /RU System /SC WEEKLY /TN AviraSystemSpeedupVerify /TR ",":\\Program Files (x86)\\Avira\\System Speedup\\setup\\avira_speedup_setup.exe","/VERIFY /VERYSILENT /NOSTART /NODOTNET /NORESTART\" /RL HIGHEST"]},"condition":"all of selection_* and not 1 of filter_optional_*"},"falsepositives":["Unknown"],"level":"high","regression_tests_path":"regression_data/rules/windows/process_creation/proc_creation_win_schtasks_system/info.yml"}$canonical$::jsonb);
update public.sigma_process_seed528 set installation_id=(select installation_id from public.semantic_default_installation);
grant select on public.sigma_process_seed528 to adlog_sigma_owner;
set local role adlog_sigma_owner;
insert into sli_sigma.sigma_rule_revisions(
    installation_id,plugin_id,source_instance_id,rule_id,raw_yaml,canonical_rule,
    upstream_commit,status,level,tags,author,license,source_uri)
select installation_id,'sli.sigma','starter',rule_id,yaml,canonical,
    '7d8b152a5fc062ebd309f62ae4d8276aca2786af',canonical->>'status',canonical->>'level',
    canonical->'tags',canonical->>'author','DRL-1.1',
    'https://github.com/SigmaHQ/sigma/blob/7d8b152a5fc062ebd309f62ae4d8276aca2786af/'||path
from public.sigma_process_seed528 on conflict do nothing;
set local role adlog_storage_owner;
do $$ begin
    if exists(select 1 from public.sigma_live_rules433 r join public.sigma_process_seed528 s using(rule_id)
              where r.raw_sha256<>s.sha) then
        raise exception 'sigma_process_live528_revision_conflict' using errcode='55000';
    end if;
end $$;
insert into public.sigma_live_rules433(rule_id,raw_sha256,enabled)
select s.rule_id,s.sha,coalesce(a.enabled,true) from public.sigma_process_seed528 s
left join lateral (
    select (details->>'enabled')::boolean as enabled from public.semantic_control_audit
    where action in ('sigma_rule_live','sigma_process_rollback528') and target=s.rule_id::text
    order by id desc limit 1
) a on true
on conflict(rule_id) do update set enabled=excluded.enabled,enabled_at=clock_timestamp();
update public.sigma_live_rules433 set manifest_sha256=(
    select encode(sha256(convert_to(string_agg(raw_sha256,'' order by rule_id),'UTF8')),'hex')
    from public.sigma_live_rules433)
where manifest_sha256 is null;
drop table public.sigma_process_seed528;

create or replace function public.sigma_starter433()
returns table(rule_id uuid,raw_sha256 text,raw_yaml text,title text,level text,author text,license text,
    source_uri text,enabled boolean,enabled_at timestamptz,manifest_sha256 text)
language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    select r.rule_id,r.raw_sha256,r.raw_yaml,r.canonical_rule->>'title',r.level,r.author,r.license,
        r.source_uri,c.enabled,c.enabled_at,
        coalesce(c.manifest_sha256,
            (select encode(sha256(convert_to(string_agg(raw_sha256,'' order by rule_id),'UTF8')),'hex')
                from public.sigma_live_rules433))
    from public.semantic_default_installation i
    join sli_sigma.sigma_rule_revisions r on r.installation_id=i.installation_id
        and r.plugin_id='sli.sigma' and r.source_instance_id='starter'
    join public.sigma_live_rules433 c using(rule_id,raw_sha256)
    where c.rule_id not in ('ffa6861c-4461-4f59-8a41-578c39f3f23e','89ca78fd-b37c-4310-b3d3-81a023f83936')
        or exists(select 1 from public.schema_migrations where version=528 and name='sigma_process_live')
    order by r.rule_id
$$;

-- Downgrade retains the rows for provenance, but must not advertise an
-- executable process rule or accept a stale enable request while 528 is absent.
create or replace function public.sigma_live_toggle433(p_rule uuid,p_enabled boolean,p_actor text) returns boolean
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    perform pg_advisory_xact_lock(hashtext('sli_sigma_live433_worker'));
    if p_rule in ('ffa6861c-4461-4f59-8a41-578c39f3f23e','89ca78fd-b37c-4310-b3d3-81a023f83936')
       and not exists(select 1 from public.schema_migrations where version=528 and name='sigma_process_live') then
        return false;
    end if;
    if not exists(select 1 from public.sigma_live_rules433 where rule_id=p_rule) then return false; end if;
    update public.sigma_live_rules433 set enabled=p_enabled,enabled_at=clock_timestamp()
        where rule_id=p_rule and enabled<>p_enabled;
    if found then
        update public.sigma_live_hits433 set document=null where rule_id=p_rule and document is not null;
        insert into public.semantic_control_audit(action,target,actor,details)
            values('sigma_rule_live',p_rule::text,p_actor,jsonb_build_object('rule_id',p_rule,'enabled',p_enabled));
    end if;
    return true;
end $$;

-- The existing admitted AD/DC source boundary and queue bounds stay intact.
-- Do not queue high-volume process events when both process rules are disabled.
create or replace function public.sigma_enqueue433() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    if tg_op='UPDATE' and new.source_sha256 is not distinct from old.source_sha256 then
        return null;
    end if;
    if new.source_sha256 is not null and new.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
       and ((new.event_kind in (1102,4624,4698,4720,4732,4781) and new.method->>'$channel'='Security')
         or (new.event_kind=7045 and new.method->>'$channel'='System')
         or (new.event_kind=4104 and new.method->>'$channel'='Microsoft-Windows-PowerShell/Operational')
         or (new.event_kind=4688 and new.method->>'$channel'='Security'
             and exists(select 1 from public.sigma_live_rules433 where enabled and rule_id in (
                 'ffa6861c-4461-4f59-8a41-578c39f3f23e','89ca78fd-b37c-4310-b3d3-81a023f83936'))))
       and exists(select 1 from public.plugin_installations_v1 where plugin_id='sli.sigma'
           and package_lifecycle='registered' and desired_activation='enabled_manual' and component_runtime='running') then
        insert into public.sigma_live_inbox433(event_id,occurred_at) values(new.event_id,new.time_created_utc)
        on conflict do nothing;
    end if;
    return null;
end $$;

insert into public.schema_migrations(version,name) values(528,'sigma_process_live');
reset role;
commit;
