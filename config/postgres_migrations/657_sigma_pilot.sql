begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_sigma_pilot657'));
select pg_advisory_xact_lock(hashtext('sli_sigma_live433_worker'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=654 and name='journal_buckets')
       or exists(select 1 from public.schema_migrations where version>=657) then
        raise exception 'sigma_pilot657_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Transactional staging requires schema CREATE, not database TEMP privilege.
create unlogged table public.sigma_pilot_seed657(
    rule_id uuid primary key, sha text not null, path text not null, yaml text not null, canonical jsonb not null,
    installation_id uuid,
    check(encode(sha256(convert_to(yaml,'UTF8')),'hex')=sha)
);
revoke all on public.sigma_pilot_seed657 from public,adlog_user,adlog_semantic_worker,adlog_storage_worker;
insert into public.sigma_pilot_seed657(rule_id,sha,path,yaml,canonical) values
('259a9cdf-c4dd-4fa2-b243-2269e5ab18a2','f3c46882236eac078b1ce36b2caf3f92c2454de9a760852bab7c96864a12bc62','rules/windows/builtin/security/account_management/win_security_successful_external_remote_rdp_login.yml',$sigma$title: External Remote RDP Logon from Public IP
id: 259a9cdf-c4dd-4fa2-b243-2269e5ab18a2
related:
    - id: 78d5cab4-557e-454f-9fb9-a222bd0d5edc
      type: derived
status: test
description: Detects successful logon from public IP address via RDP. This can indicate a publicly-exposed RDP port.
references:
    - https://www.inversecos.com/2020/04/successful-4624-anonymous-logons-to.html
    - https://twitter.com/Purp1eW0lf/status/1616144561965002752
author: Micah Babinski (@micahbabinski), Zach Mathis (@yamatosecurity)
date: 2023-01-19
modified: 2024-03-11
tags:
    - attack.privilege-escalation
    - attack.persistence
    - attack.initial-access
    - attack.credential-access
    - attack.stealth
    - attack.t1133
    - attack.t1078
    - attack.t1110
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4624
        LogonType: 10
    filter_main_local_ranges:
        IpAddress|cidr:
            - '::1/128'  # IPv6 loopback
            - "10.0.0\u002e0/8"
            - '127.0.0.0/8'
            - "172.16.0\u002e0/12"
            - "192.168.0\u002e0/16"
            - "169.254.0\u002e0/16"
            - 'fc00::/7'  # IPv6 private addresses
            - 'fe80::/10'  # IPv6 link-local addresses
    filter_main_empty:
        IpAddress: '-'
    condition: selection and not 1 of filter_main_*
falsepositives:
    - Legitimate or intentional inbound connections from public IP addresses on the RDP port.
level: medium
$sigma$,$canonical${"title":"External Remote RDP Logon from Public IP","id":"259a9cdf-c4dd-4fa2-b243-2269e5ab18a2","related":[{"id":"78d5cab4-557e-454f-9fb9-a222bd0d5edc","type":"derived"}],"status":"test","description":"Detects successful logon from public IP address via RDP. This can indicate a publicly-exposed RDP port.","references":["https://www.inversecos.com/2020/04/successful-4624-anonymous-logons-to.html","https://twitter.com/Purp1eW0lf/status/1616144561965002752"],"author":"Micah Babinski (@micahbabinski), Zach Mathis (@yamatosecurity)","date":"2023-01-19","modified":"2024-03-11","tags":["attack.privilege-escalation","attack.persistence","attack.initial-access","attack.credential-access","attack.stealth","attack.t1133","attack.t1078","attack.t1110"],"logsource":{"product":"windows","service":"security"},"detection":{"selection":{"EventID":4624,"LogonType":10},"filter_main_local_ranges":{"IpAddress|cidr":["::1/128","10.0.0\u002e0/8","127.0.0.0/8","172.16.0\u002e0/12","192.168.0\u002e0/16","169.254.0\u002e0/16","fc00::/7","fe80::/10"]},"filter_main_empty":{"IpAddress":"-"},"condition":"selection and not 1 of filter_main_*"},"falsepositives":["Legitimate or intentional inbound connections from public IP addresses on the RDP port."],"level":"medium"}$canonical$),
('51e33403-2a37-4d66-a574-1fda1782cc31','c68da48f26841d8eddfe7bc1322c9251092afb75531ae4cd4c4891a1358ad33a','rules/windows/builtin/security/account_management/win_security_rdp_localhost_login.yml',$sigma$title: RDP Login from Localhost
id: 51e33403-2a37-4d66-a574-1fda1782cc31
status: test
description: RDP login with localhost source address may be a tunnelled login
references:
    - https://www.fireeye.com/blog/threat-research/2019/01/bypassing-network-restrictions-through-rdp-tunneling.html
author: Thomas Patzke
date: 2019-01-28
modified: 2022-10-09
tags:
    - attack.lateral-movement
    - car.2013-07-002
    - attack.t1021.001
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4624
        LogonType: 10
        IpAddress:
            - '::1'
            - '127.0.0.1'
    condition: selection
falsepositives:
    - Unknown
level: high
$sigma$,$canonical${"title":"RDP Login from Localhost","id":"51e33403-2a37-4d66-a574-1fda1782cc31","status":"test","description":"RDP login with localhost source address may be a tunnelled login","references":["https://www.fireeye.com/blog/threat-research/2019/01/bypassing-network-restrictions-through-rdp-tunneling.html"],"author":"Thomas Patzke","date":"2019-01-28","modified":"2022-10-09","tags":["attack.lateral-movement","car.2013-07-002","attack.t1021.001"],"logsource":{"product":"windows","service":"security"},"detection":{"selection":{"EventID":4624,"LogonType":10,"IpAddress":["::1","127.0.0.1"]},"condition":"selection"},"falsepositives":["Unknown"],"level":"high"}$canonical$),
('0f63e1ef-1eb9-4226-9d54-8927ca08520a','476b371e5a0af1baebcd7ba5553bc36a4e0949aab8226ec23e5f4ed54eca31d7','rules/windows/builtin/security/account_management/win_security_admin_rdp_login.yml',$sigma$title: Admin User Remote Logon
id: 0f63e1ef-1eb9-4226-9d54-8927ca08520a
status: test
description: Detect remote login by Administrator user (depending on internal pattern).
references:
    - https://car.mitre.org/wiki/CAR-2016-04-005
author: juju4
date: 2017-10-29
modified: 2022-10-09
tags:
    - attack.privilege-escalation
    - attack.persistence
    - attack.lateral-movement
    - attack.initial-access
    - attack.stealth
    - attack.t1078.001
    - attack.t1078.002
    - attack.t1078.003
    - car.2016-04-005
logsource:
    product: windows
    service: security
    definition: 'Requirements: Identifiable administrators usernames (pattern or special unique character. ex: "Admin-*"), internal policy mandating use only as secondary account'
detection:
    selection:
        EventID: 4624
        LogonType: 10
        AuthenticationPackageName: Negotiate
        TargetUserName|startswith: 'Admin'
    condition: selection
falsepositives:
    - Legitimate administrative activity.
level: low
$sigma$,$canonical${"title":"Admin User Remote Logon","id":"0f63e1ef-1eb9-4226-9d54-8927ca08520a","status":"test","description":"Detect remote login by Administrator user (depending on internal pattern).","references":["https://car.mitre.org/wiki/CAR-2016-04-005"],"author":"juju4","date":"2017-10-29","modified":"2022-10-09","tags":["attack.privilege-escalation","attack.persistence","attack.lateral-movement","attack.initial-access","attack.stealth","attack.t1078.001","attack.t1078.002","attack.t1078.003","car.2016-04-005"],"logsource":{"product":"windows","service":"security","definition":"Requirements: Identifiable administrators usernames (pattern or special unique character. ex: \"Admin-*\"), internal policy mandating use only as secondary account"},"detection":{"selection":{"EventID":4624,"LogonType":10,"AuthenticationPackageName":"Negotiate","TargetUserName|startswith":"Admin"},"condition":"selection"},"falsepositives":["Legitimate administrative activity."],"level":"low"}$canonical$),
('1bbf25b9-8038-4154-a50b-118f2a32be27','0fa7466e4a173159464746d4720a958024b15a7507514391d7c45a764d6e14c0','rules/windows/builtin/security/win_security_susp_local_anon_logon_created.yml',$sigma$title: Suspicious Windows ANONYMOUS LOGON Local Account Created
id: 1bbf25b9-8038-4154-a50b-118f2a32be27
status: test
description: Detects the creation of suspicious accounts similar to ANONYMOUS LOGON, such as using additional spaces. Created as an covering detection for exclusion of Logon Type 3 from ANONYMOUS LOGON accounts.
references:
    - https://twitter.com/SBousseaden/status/1189469425482829824
author: James Pemberton / @4A616D6573
date: 2019-10-31
modified: 2022-10-09
tags:
    - attack.persistence
    - attack.t1136.001
    - attack.t1136.002
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4720
        SamAccountName|contains|all:
            - 'ANONYMOUS'
            - 'LOGON'
    condition: selection
falsepositives:
    - Unknown
level: high
$sigma$,$canonical${"title":"Suspicious Windows ANONYMOUS LOGON Local Account Created","id":"1bbf25b9-8038-4154-a50b-118f2a32be27","status":"test","description":"Detects the creation of suspicious accounts similar to ANONYMOUS LOGON, such as using additional spaces. Created as an covering detection for exclusion of Logon Type 3 from ANONYMOUS LOGON accounts.","references":["https://twitter.com/SBousseaden/status/1189469425482829824"],"author":"James Pemberton / @4A616D6573","date":"2019-10-31","modified":"2022-10-09","tags":["attack.persistence","attack.t1136.001","attack.t1136.002"],"logsource":{"product":"windows","service":"security"},"detection":{"selection":{"EventID":4720,"SamAccountName|contains|all":["ANONYMOUS","LOGON"]},"condition":"selection"},"falsepositives":["Unknown"],"level":"high"}$canonical$),
('6c130acd-0adb-4545-bcc4-2e85d0883c9a','314a9126c64875ea5de195924644690d832100cf7db000e46b42873c00a2c3c8','rules-emerging-threats/2024/Malware/kapeka/win_security_malware_kapeka_backdoor_scheduled_task_creation.yml',$sigma$title: Kapeka Backdoor Scheduled Task Creation
id: 6c130acd-0adb-4545-bcc4-2e85d0883c9a
related:
    - id: 64a871dd-83f6-4e5f-80fc-5a7ca3a8a819
      type: similar
status: test
description: Detects Kapeka backdoor scheduled task creation based on attributes such as paths, commands line flags, etc.
references:
    - https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4698
    - https://labs.withsecure.com/publications/kapeka
    - https://app.any.run/tasks/1efb3ed4-cc0f-4690-a0ed-24516809bc72/
    - https://www.virustotal.com/gui/file/bd07fb1e9b4768e7202de6cc454c78c6891270af02085c51fce5539db1386c3f/behavior
author: Swachchhanda Shrawan Poudel
date: 2024-07-03
tags:
    - attack.execution
    - attack.privilege-escalation
    - attack.persistence
    - attack.t1053.005
    - detection.emerging-threats
logsource:
    product: windows
    service: security
    definition: 'Requirements: The Advanced Audit Policy setting Object Access > Audit Other Object Access Events has to be configured to trigger this detection.'
detection:
    selection_eid:
        EventID: 4698
    selection_paths:
        TaskContent|contains:
            - ':\ProgramData\'
            - '\AppData\Local\'
    selection_command:
        TaskContent|contains|all:
            - 'rundll32'
            - '.wll'
            - '#1'
    selection_taskname:
        TaskContent|contains:
            - 'OneDrive' # The scheduled task was called “OneDrive” instead of “Sens Api” in some cases
            - 'Sens Api'
    condition: all of selection_*
falsepositives:
    - Unknown
level: high
$sigma$,$canonical${"title":"Kapeka Backdoor Scheduled Task Creation","id":"6c130acd-0adb-4545-bcc4-2e85d0883c9a","related":[{"id":"64a871dd-83f6-4e5f-80fc-5a7ca3a8a819","type":"similar"}],"status":"test","description":"Detects Kapeka backdoor scheduled task creation based on attributes such as paths, commands line flags, etc.","references":["https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4698","https://labs.withsecure.com/publications/kapeka","https://app.any.run/tasks/1efb3ed4-cc0f-4690-a0ed-24516809bc72/","https://www.virustotal.com/gui/file/bd07fb1e9b4768e7202de6cc454c78c6891270af02085c51fce5539db1386c3f/behavior"],"author":"Swachchhanda Shrawan Poudel","date":"2024-07-03","tags":["attack.execution","attack.privilege-escalation","attack.persistence","attack.t1053.005","detection.emerging-threats"],"logsource":{"product":"windows","service":"security","definition":"Requirements: The Advanced Audit Policy setting Object Access > Audit Other Object Access Events has to be configured to trigger this detection."},"detection":{"selection_eid":{"EventID":4698},"selection_paths":{"TaskContent|contains":[":\\ProgramData\\","\\AppData\\Local\\"]},"selection_command":{"TaskContent|contains|all":["rundll32",".wll","#1"]},"selection_taskname":{"TaskContent|contains":["OneDrive","Sens Api"]},"condition":"all of selection_*"},"falsepositives":["Unknown"],"level":"high"}$canonical$),
('52a85084-6989-40c3-8f32-091e12e13f09','38f1b0758327c40523569062e0621acaded6f9184a56828a3c9bdd45d2091175','rules/windows/builtin/system/service_control_manager/win_system_hack_smbexec.yml',$sigma$title: smbexec.py Service Installation
id: 52a85084-6989-40c3-8f32-091e12e13f09
status: test
description: Detects the use of smbexec.py tool by detecting a specific service installation
references:
    - https://blog.ropnop.com/using-credentials-to-own-windows-boxes-part-2-psexec-and-services/
    - https://github.com/fortra/impacket/blob/33058eb2fde6976ea62e04bc7d6b629d64d44712/examples/smbexec.py#L286-L296
    - https://github.com/fortra/impacket/blob/edef71f17bc1240f9f8c957bbda98662951ac3ec/examples/smbexec.py#L60 # Old service name
author: Omer Faruk Celik
date: 2018-03-20
modified: 2023-11-09
tags:
    - attack.lateral-movement
    - attack.execution
    - attack.t1021.002
    - attack.t1569.002
logsource:
    product: windows
    service: system
detection:
    selection_eid:
        Provider_Name: 'Service Control Manager'
        EventID: 7045
    selection_service_name:
        ServiceName: 'BTOBTO'
    selection_service_image:
        ImagePath|contains:
            - '.bat & del '
            - '__output 2^>^&1 >'
    condition: selection_eid and 1 of selection_service_*
falsepositives:
    - Unknown
level: high
$sigma$,$canonical${"title":"smbexec.py Service Installation","id":"52a85084-6989-40c3-8f32-091e12e13f09","status":"test","description":"Detects the use of smbexec.py tool by detecting a specific service installation","references":["https://blog.ropnop.com/using-credentials-to-own-windows-boxes-part-2-psexec-and-services/","https://github.com/fortra/impacket/blob/33058eb2fde6976ea62e04bc7d6b629d64d44712/examples/smbexec.py#L286-L296","https://github.com/fortra/impacket/blob/edef71f17bc1240f9f8c957bbda98662951ac3ec/examples/smbexec.py#L60"],"author":"Omer Faruk Celik","date":"2018-03-20","modified":"2023-11-09","tags":["attack.lateral-movement","attack.execution","attack.t1021.002","attack.t1569.002"],"logsource":{"product":"windows","service":"system"},"detection":{"selection_eid":{"Provider_Name":"Service Control Manager","EventID":7045},"selection_service_name":{"ServiceName":"BTOBTO"},"selection_service_image":{"ImagePath|contains":[".bat & del ","__output 2^>^&1 >"]},"condition":"selection_eid and 1 of selection_service_*"},"falsepositives":["Unknown"],"level":"high"}$canonical$),
('e97d9903-53b2-41fc-8cb9-889ed4093e80','1b6a80ea33311fb86631d9b742ec7e453117cfbca3560bdd8109fb323546a719','rules/windows/builtin/system/service_control_manager/win_system_krbrelayup_service_installation.yml',$sigma$title: KrbRelayUp Service Installation
id: e97d9903-53b2-41fc-8cb9-889ed4093e80
status: test
description: Detects service creation from KrbRelayUp tool used for privilege escalation in Windows domain environments where LDAP signing is not enforced (the default settings)
references:
    - https://github.com/Dec0ne/KrbRelayUp
author: Sittikorn S, Tim Shelton
date: 2022-05-11
modified: 2022-10-05
tags:
    - attack.persistence
    - attack.privilege-escalation
    - attack.t1543
logsource:
    product: windows
    service: system
detection:
    selection:
        EventID: 7045
        ServiceName: 'KrbSCM'
    condition: selection
falsepositives:
    - Unknown
level: high
$sigma$,$canonical${"title":"KrbRelayUp Service Installation","id":"e97d9903-53b2-41fc-8cb9-889ed4093e80","status":"test","description":"Detects service creation from KrbRelayUp tool used for privilege escalation in Windows domain environments where LDAP signing is not enforced (the default settings)","references":["https://github.com/Dec0ne/KrbRelayUp"],"author":"Sittikorn S, Tim Shelton","date":"2022-05-11","modified":"2022-10-05","tags":["attack.persistence","attack.privilege-escalation","attack.t1543"],"logsource":{"product":"windows","service":"system"},"detection":{"selection":{"EventID":7045,"ServiceName":"KrbSCM"},"condition":"selection"},"falsepositives":["Unknown"],"level":"high"}$canonical$),
('4976aa50-8f41-45c6-8b15-ab3fc10e79ed','11d2c4467d57c69c7479cca53b1a4d2dd68ddb590de94885c53b8bd03f32d887','rules/windows/builtin/system/service_control_manager/win_system_mal_creddumper.yml',$sigma$title: Credential Dumping Tools Service Execution - System
id: 4976aa50-8f41-45c6-8b15-ab3fc10e79ed
status: test
description: Detects well-known credential dumping tools execution via service execution events
references:
    - https://www.slideshare.net/heirhabarov/hunting-for-credentials-dumping-in-windows-environment
author: Florian Roth (Nextron Systems), Teymur Kheirkhabarov, Daniil Yugoslavskiy, oscd.community
date: 2017-03-05
modified: 2022-11-29
tags:
    - attack.credential-access
    - attack.execution
    - attack.t1003.001
    - attack.t1003.002
    - attack.t1003.004
    - attack.t1003.005
    - attack.t1003.006
    - attack.t1569.002
    - attack.s0005
logsource:
    product: windows
    service: system
detection:
    selection:
        Provider_Name: 'Service Control Manager'
        EventID: 7045
        ImagePath|contains:
            - 'cachedump'
            - 'dumpsvc'
            - 'fgexec'
            - 'gsecdump'
            - 'mimidrv'
            - 'pwdump'
            - 'servpw'
    condition: selection
falsepositives:
    - Legitimate Administrator using credential dumping tool for password recovery
level: high
$sigma$,$canonical${"title":"Credential Dumping Tools Service Execution - System","id":"4976aa50-8f41-45c6-8b15-ab3fc10e79ed","status":"test","description":"Detects well-known credential dumping tools execution via service execution events","references":["https://www.slideshare.net/heirhabarov/hunting-for-credentials-dumping-in-windows-environment"],"author":"Florian Roth (Nextron Systems), Teymur Kheirkhabarov, Daniil Yugoslavskiy, oscd.community","date":"2017-03-05","modified":"2022-11-29","tags":["attack.credential-access","attack.execution","attack.t1003.001","attack.t1003.002","attack.t1003.004","attack.t1003.005","attack.t1003.006","attack.t1569.002","attack.s0005"],"logsource":{"product":"windows","service":"system"},"detection":{"selection":{"Provider_Name":"Service Control Manager","EventID":7045,"ImagePath|contains":["cachedump","dumpsvc","fgexec","gsecdump","mimidrv","pwdump","servpw"]},"condition":"selection"},"falsepositives":["Legitimate Administrator using credential dumping tool for password recovery"],"level":"high"}$canonical$),
('a2e5019d-a658-4c6a-92bf-7197b54e2cae','db4e9b40abc87785cb924559de65de64b506cc2ac8a746522ce20d0d51737b6c','rules/windows/builtin/system/service_control_manager/win_system_powershell_script_installed_as_service.yml',$sigma$title: PowerShell Scripts Installed as Services
id: a2e5019d-a658-4c6a-92bf-7197b54e2cae
status: test
description: Detects powershell script installed as a Service
references:
    - https://speakerdeck.com/heirhabarov/hunting-for-powershell-abuse
author: oscd.community, Natalia Shornikova
date: 2020-10-06
modified: 2022-12-25
tags:
    - attack.execution
    - attack.t1569.002
logsource:
    product: windows
    service: system
detection:
    selection:
        Provider_Name: 'Service Control Manager'
        EventID: 7045
        ImagePath|contains:
            - 'powershell'
            - 'pwsh'
    condition: selection
falsepositives:
    - Unknown
level: high
$sigma$,$canonical${"title":"PowerShell Scripts Installed as Services","id":"a2e5019d-a658-4c6a-92bf-7197b54e2cae","status":"test","description":"Detects powershell script installed as a Service","references":["https://speakerdeck.com/heirhabarov/hunting-for-powershell-abuse"],"author":"oscd.community, Natalia Shornikova","date":"2020-10-06","modified":"2022-12-25","tags":["attack.execution","attack.t1569.002"],"logsource":{"product":"windows","service":"system"},"detection":{"selection":{"Provider_Name":"Service Control Manager","EventID":7045,"ImagePath|contains":["powershell","pwsh"]},"condition":"selection"},"falsepositives":["Unknown"],"level":"high"}$canonical$),
('a27e5fa9-c35e-4e3d-b7e0-1ce2af66ad12','b5e893f85cff65fc4ca342701ce4a5da934576f2f13ad2d1dca6efce1de7b4e8','rules/windows/builtin/system/service_control_manager/win_system_service_install_csexecsvc.yml',$sigma$title: CSExec Service Installation
id: a27e5fa9-c35e-4e3d-b7e0-1ce2af66ad12
status: test
description: Detects CSExec service installation and execution events
references:
    - https://github.com/malcomvetter/CSExec
author: Nasreddine Bencherchali (Nextron Systems)
date: 2023-08-07
tags:
    - attack.execution
    - attack.t1569.002
logsource:
    product: windows
    service: system
detection:
    selection_eid:
        Provider_Name: 'Service Control Manager'
        EventID: 7045
    selection_service:
        - ServiceName: 'csexecsvc'
        - ImagePath|endswith: '\csexecsvc.exe'
    condition: all of selection_*
falsepositives:
    - Unknown
level: medium

$sigma$,$canonical${"title":"CSExec Service Installation","id":"a27e5fa9-c35e-4e3d-b7e0-1ce2af66ad12","status":"test","description":"Detects CSExec service installation and execution events","references":["https://github.com/malcomvetter/CSExec"],"author":"Nasreddine Bencherchali (Nextron Systems)","date":"2023-08-07","tags":["attack.execution","attack.t1569.002"],"logsource":{"product":"windows","service":"system"},"detection":{"selection_eid":{"Provider_Name":"Service Control Manager","EventID":7045},"selection_service":[{"ServiceName":"csexecsvc"},{"ImagePath|endswith":"\\csexecsvc.exe"}],"condition":"all of selection_*"},"falsepositives":["Unknown"],"level":"medium"}$canonical$),
('31c51af6-e7aa-4da7-84d4-8f32cc580af2','4e0d5bfb263492abcefc892db666c4b868692dfdeca725bfa2b931fb46f0afb5','rules/windows/builtin/system/service_control_manager/win_system_service_install_sliver.yml',$sigma$title: Sliver C2 Default Service Installation
id: 31c51af6-e7aa-4da7-84d4-8f32cc580af2
status: test
description: Detects known malicious service installation that appear in cases in which a Sliver implants execute the PsExec commands
references:
    - https://github.com/BishopFox/sliver/blob/79f2d48fcdfc2bee4713b78d431ea4b27f733f30/client/command/commands.go#L1231
    - https://www.microsoft.com/security/blog/2022/08/24/looking-for-the-sliver-lining-hunting-for-emerging-command-and-control-frameworks/
author: Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems)
date: 2022-08-25
tags:
    - attack.persistence
    - attack.execution
    - attack.privilege-escalation
    - attack.t1543.003
    - attack.t1569.002
logsource:
    product: windows
    service: system
detection:
    selection_eid:
        Provider_Name: 'Service Control Manager'
        EventID: 7045
    selection_service_1:
        ImagePath|re: '^[a-zA-Z]:\\windows\\temp\\[a-zA-Z0-9]{10}\.exe'
    selection_service_2:
        ServiceName:
            - 'Sliver'
            - 'Sliver implant'
    condition: selection_eid and 1 of selection_service_*
falsepositives:
    - Unknown
level: high
$sigma$,$canonical${"title":"Sliver C2 Default Service Installation","id":"31c51af6-e7aa-4da7-84d4-8f32cc580af2","status":"test","description":"Detects known malicious service installation that appear in cases in which a Sliver implants execute the PsExec commands","references":["https://github.com/BishopFox/sliver/blob/79f2d48fcdfc2bee4713b78d431ea4b27f733f30/client/command/commands.go#L1231","https://www.microsoft.com/security/blog/2022/08/24/looking-for-the-sliver-lining-hunting-for-emerging-command-and-control-frameworks/"],"author":"Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems)","date":"2022-08-25","tags":["attack.persistence","attack.execution","attack.privilege-escalation","attack.t1543.003","attack.t1569.002"],"logsource":{"product":"windows","service":"system"},"detection":{"selection_eid":{"Provider_Name":"Service Control Manager","EventID":7045},"selection_service_1":{"ImagePath|re":"^[a-zA-Z]:\\\\windows\\\\temp\\\\[a-zA-Z0-9]{10}\\.exe"},"selection_service_2":{"ServiceName":["Sliver","Sliver implant"]},"condition":"selection_eid and 1 of selection_service_*"},"falsepositives":["Unknown"],"level":"high"}$canonical$),
('91c49341-e2ef-40c0-ac45-49ec5c3fe26c','bd1d903332c223439d5eb4fc2ab857048b6c990c35fe1a93f99599c5662a5d5b','rules/windows/builtin/system/service_control_manager/win_system_susp_rtcore64_service_install.yml',$sigma$title: RTCore Suspicious Service Installation
id: 91c49341-e2ef-40c0-ac45-49ec5c3fe26c
status: test
description: Detects the installation of RTCore service. Which could be an indication of Micro-Star MSI Afterburner vulnerable driver abuse
references:
    - https://github.com/br-sn/CheekyBlinder/blob/e1764a8a0e7cda8a3716aefa35799f560686e01c/CheekyBlinder/CheekyBlinder.cpp
author: Nasreddine Bencherchali (Nextron Systems)
date: 2022-08-30
tags:
    - attack.persistence
logsource:
    product: windows
    service: system
detection:
    selection:
        Provider_Name: 'Service Control Manager'
        EventID: 7045
        ServiceName: 'RTCore64'
    condition: selection
falsepositives:
    - Unknown
level: high
$sigma$,$canonical${"title":"RTCore Suspicious Service Installation","id":"91c49341-e2ef-40c0-ac45-49ec5c3fe26c","status":"test","description":"Detects the installation of RTCore service. Which could be an indication of Micro-Star MSI Afterburner vulnerable driver abuse","references":["https://github.com/br-sn/CheekyBlinder/blob/e1764a8a0e7cda8a3716aefa35799f560686e01c/CheekyBlinder/CheekyBlinder.cpp"],"author":"Nasreddine Bencherchali (Nextron Systems)","date":"2022-08-30","tags":["attack.persistence"],"logsource":{"product":"windows","service":"system"},"detection":{"selection":{"Provider_Name":"Service Control Manager","EventID":7045,"ServiceName":"RTCore64"},"condition":"selection"},"falsepositives":["Unknown"],"level":"high"}$canonical$),
('5e993621-67d4-488a-b9ae-b420d08b96cb','8424581d4aabd06ef013df41b998e2caf1b02321acd7aa3723140b4310eff89d','rules/windows/builtin/system/service_control_manager/win_system_susp_service_installation_folder.yml',$sigma$title: Service Installation in Suspicious Folder
id: 5e993621-67d4-488a-b9ae-b420d08b96cb
status: test
description: Detects service installation in suspicious folder appdata
author: pH-T (Nextron Systems)
references:
    - Internal Research
date: 2022-03-18
modified: 2024-01-18
tags:
    - attack.persistence
    - attack.privilege-escalation
    - car.2013-09-005
    - attack.t1543.003
logsource:
    product: windows
    service: system
detection:
    selection:
        Provider_Name: 'Service Control Manager'
        EventID: 7045
        ImagePath|contains:
            - '\AppData\'
            - '\\\\127.0.0.1'
            - '\\\\localhost'
    filter_optional_zoom:
        ServiceName: 'Zoom Sharing Service'
        ImagePath|contains: ':\Program Files\Common Files\Zoom\Support\CptService.exe'
    condition: selection and not 1 of filter_optional_*
falsepositives:
    - Unknown
level: medium
$sigma$,$canonical${"title":"Service Installation in Suspicious Folder","id":"5e993621-67d4-488a-b9ae-b420d08b96cb","status":"test","description":"Detects service installation in suspicious folder appdata","author":"pH-T (Nextron Systems)","references":["Internal Research"],"date":"2022-03-18","modified":"2024-01-18","tags":["attack.persistence","attack.privilege-escalation","car.2013-09-005","attack.t1543.003"],"logsource":{"product":"windows","service":"system"},"detection":{"selection":{"Provider_Name":"Service Control Manager","EventID":7045,"ImagePath|contains":["\\AppData\\","\\\\\\\\127.0.0.1","\\\\\\\\localhost"]},"filter_optional_zoom":{"ServiceName":"Zoom Sharing Service","ImagePath|contains":":\\Program Files\\Common Files\\Zoom\\Support\\CptService.exe"},"condition":"selection and not 1 of filter_optional_*"},"falsepositives":["Unknown"],"level":"medium"}$canonical$),
('70f00d10-60b2-4f34-b9a0-dc3df3fe762a','e56edcd49c5dd552a4c8d6000b8dd9d9f3731988b89af0e98b26c6e89a75b27a','rules/windows/builtin/system/service_control_manager/win_system_susp_service_installation_script.yml',$sigma$title: Suspicious Service Installation Script
id: 70f00d10-60b2-4f34-b9a0-dc3df3fe762a
status: test
description: Detects suspicious service installation scripts
references:
    - Internal Research
author: pH-T (Nextron Systems)
date: 2022-03-18
modified: 2024-03-05
tags:
    - attack.persistence
    - attack.privilege-escalation
    - car.2013-09-005
    - attack.t1543.003
logsource:
    product: windows
    service: system
detection:
    selection_eid:
        Provider_Name: 'Service Control Manager'
        EventID: 7045
    selection_cmd_flags:
        ImagePath|contains|windash:
            - ' -c '
            - ' -r '
            - ' -k '
    selection_binaries:
        ImagePath|contains:
            - 'cscript'
            - 'mshta'
            - 'powershell'
            - 'pwsh'
            - 'regsvr32'
            - 'rundll32'
            - 'wscript'
    condition: all of selection_*
falsepositives:
    - Unknown
level: high
$sigma$,$canonical${"title":"Suspicious Service Installation Script","id":"70f00d10-60b2-4f34-b9a0-dc3df3fe762a","status":"test","description":"Detects suspicious service installation scripts","references":["Internal Research"],"author":"pH-T (Nextron Systems)","date":"2022-03-18","modified":"2024-03-05","tags":["attack.persistence","attack.privilege-escalation","car.2013-09-005","attack.t1543.003"],"logsource":{"product":"windows","service":"system"},"detection":{"selection_eid":{"Provider_Name":"Service Control Manager","EventID":7045},"selection_cmd_flags":{"ImagePath|contains|windash":[" -c "," -r "," -k "]},"selection_binaries":{"ImagePath|contains":["cscript","mshta","powershell","pwsh","regsvr32","rundll32","wscript"]},"condition":"all of selection_*"},"falsepositives":["Unknown"],"level":"high"}$canonical$),
('060c3ef1-fd0a-4091-bf46-e7d625f60b73','1c16637dcc1856265d673c0ff0e116ff3e3940e25ca4b3290a322c3d7634ddd9','rules/windows/powershell/powershell_script/posh_ps_get_adreplaccount.yml',$sigma$title: Suspicious Get-ADReplAccount
id: 060c3ef1-fd0a-4091-bf46-e7d625f60b73
status: test
description: |
    The DSInternals PowerShell Module exposes several internal features of Active Directory and Azure Active Directory.
    These include FIDO2 and NGC key auditing, offline ntds.dit file manipulation, password auditing, DC recovery from IFM backups and password hash calculation.
references:
    - https://www.powershellgallery.com/packages/DSInternals
    - https://github.com/redcanaryco/atomic-red-team/blob/f339e7da7d05f6057fdfcdd3742bfcf365fee2a9/atomics/T1003.006/T1003.006.md#atomic-test-2---run-dsinternals-get-adreplaccount
author: frack113
date: 2022-02-06
tags:
    - attack.credential-access
    - attack.t1003.006
logsource:
    product: windows
    category: ps_script
    definition: 'Requirements: Script Block Logging must be enabled'
detection:
    selection:
        ScriptBlockText|contains|all:
            - Get-ADReplAccount
            - '-All '
            - '-Server '
    condition: selection
falsepositives:
    - Legitimate PowerShell scripts
level: medium
regression_tests_path: regression_data/rules/windows/powershell/powershell_script/posh_ps_get_adreplaccount/info.yml
$sigma$,$canonical${"title":"Suspicious Get-ADReplAccount","id":"060c3ef1-fd0a-4091-bf46-e7d625f60b73","status":"test","description":"The DSInternals PowerShell Module exposes several internal features of Active Directory and Azure Active Directory.\nThese include FIDO2 and NGC key auditing, offline ntds.dit file manipulation, password auditing, DC recovery from IFM backups and password hash calculation.\n","references":["https://www.powershellgallery.com/packages/DSInternals","https://github.com/redcanaryco/atomic-red-team/blob/f339e7da7d05f6057fdfcdd3742bfcf365fee2a9/atomics/T1003.006/T1003.006.md#atomic-test-2---run-dsinternals-get-adreplaccount"],"author":"frack113","date":"2022-02-06","tags":["attack.credential-access","attack.t1003.006"],"logsource":{"product":"windows","category":"ps_script","definition":"Requirements: Script Block Logging must be enabled"},"detection":{"selection":{"ScriptBlockText|contains|all":["Get-ADReplAccount","-All ","-Server "]},"condition":"selection"},"falsepositives":["Legitimate PowerShell scripts"],"level":"medium","regression_tests_path":"regression_data/rules/windows/powershell/powershell_script/posh_ps_get_adreplaccount/info.yml"}$canonical$),
('189e3b02-82b2-4b90-9662-411eb64486d4','ffdef7d6ca47bfe873bf3142dde9b9d8d11e0a438c3a966c941670875df1027e','rules/windows/powershell/powershell_script/posh_ps_potential_invoke_mimikatz.yml',$sigma$title: Potential Invoke-Mimikatz PowerShell Script
id: 189e3b02-82b2-4b90-9662-411eb64486d4
status: test
description: Detects Invoke-Mimikatz PowerShell script and alike. Mimikatz is a credential dumper capable of obtaining plaintext Windows account logins and passwords.
references:
    - https://www.elastic.co/guide/en/security/current/potential-invoke-mimikatz-powershell-script.html#potential-invoke-mimikatz-powershell-script
author: Tim Rauch, Elastic (idea)
date: 2022-09-28
tags:
    - attack.credential-access
    - attack.t1003
logsource:
    category: ps_script
    product: windows
detection:
    selection_1:
        ScriptBlockText|contains|all:
            - 'DumpCreds'
            - 'DumpCerts'
    selection_2:
        ScriptBlockText|contains: 'sekurlsa::logonpasswords'
    selection_3:
        ScriptBlockText|contains|all:
            - 'crypto::certificates'
            - 'CERT_SYSTEM_STORE_LOCAL_MACHINE'
    condition: 1 of selection*
falsepositives:
    - Mimikatz can be useful for testing the security of networks
level: high
regression_tests_path: regression_data/rules/windows/powershell/powershell_script/posh_ps_potential_invoke_mimikatz/info.yml
$sigma$,$canonical${"title":"Potential Invoke-Mimikatz PowerShell Script","id":"189e3b02-82b2-4b90-9662-411eb64486d4","status":"test","description":"Detects Invoke-Mimikatz PowerShell script and alike. Mimikatz is a credential dumper capable of obtaining plaintext Windows account logins and passwords.","references":["https://www.elastic.co/guide/en/security/current/potential-invoke-mimikatz-powershell-script.html#potential-invoke-mimikatz-powershell-script"],"author":"Tim Rauch, Elastic (idea)","date":"2022-09-28","tags":["attack.credential-access","attack.t1003"],"logsource":{"category":"ps_script","product":"windows"},"detection":{"selection_1":{"ScriptBlockText|contains|all":["DumpCreds","DumpCerts"]},"selection_2":{"ScriptBlockText|contains":"sekurlsa::logonpasswords"},"selection_3":{"ScriptBlockText|contains|all":["crypto::certificates","CERT_SYSTEM_STORE_LOCAL_MACHINE"]},"condition":"1 of selection*"},"falsepositives":["Mimikatz can be useful for testing the security of networks"],"level":"high","regression_tests_path":"regression_data/rules/windows/powershell/powershell_script/posh_ps_potential_invoke_mimikatz/info.yml"}$canonical$),
('e0d6c087-2d1c-47fd-8799-3904103c5a98','db8c99ec1d92ccc85eb20937601127d60e14b5801c1d7ce31d246cb35e3d8f85','rules/windows/powershell/powershell_script/posh_ps_amsi_bypass_pattern_nov22.yml',$sigma$title: AMSI Bypass Pattern Assembly GetType
id: e0d6c087-2d1c-47fd-8799-3904103c5a98
status: test
description: Detects code fragments found in small and obfuscated AMSI bypass PowerShell scripts
references:
    - https://www.mdsec.co.uk/2018/06/exploring-powershell-amsi-and-logging-evasion/
    - https://twitter.com/cyb3rops/status/1588574518057979905?s=20&t=A7hh93ONM7ni1Rj1jO5OaA
author: Florian Roth (Nextron Systems)
date: 2022-11-09
tags:
    - attack.defense-impairment
    - attack.t1685
    - attack.execution
logsource:
    product: windows
    category: ps_script
    definition: 'Requirements: Script Block Logging must be enabled'
detection:
    selection:
        ScriptBlockText|contains|all:
            - '[Ref].Assembly.GetType'
            - 'SetValue($null,$true)'
            - 'NonPublic,Static'
    condition: selection
falsepositives:
    - Unknown
level: high
$sigma$,$canonical${"title":"AMSI Bypass Pattern Assembly GetType","id":"e0d6c087-2d1c-47fd-8799-3904103c5a98","status":"test","description":"Detects code fragments found in small and obfuscated AMSI bypass PowerShell scripts","references":["https://www.mdsec.co.uk/2018/06/exploring-powershell-amsi-and-logging-evasion/","https://twitter.com/cyb3rops/status/1588574518057979905?s=20&t=A7hh93ONM7ni1Rj1jO5OaA"],"author":"Florian Roth (Nextron Systems)","date":"2022-11-09","tags":["attack.defense-impairment","attack.t1685","attack.execution"],"logsource":{"product":"windows","category":"ps_script","definition":"Requirements: Script Block Logging must be enabled"},"detection":{"selection":{"ScriptBlockText|contains|all":["[Ref].Assembly.GetType","SetValue($null,$true)","NonPublic,Static"]},"condition":"selection"},"falsepositives":["Unknown"],"level":"high"}$canonical$),
('cdfa73b6-3c9d-4bb8-97f8-ddbd8921f5c5','9c4e3c3b76a3868032b1988af9c50364984fe354f8a984c5b4c6911d50242cd3','rules/windows/powershell/powershell_script/posh_ps_potential_unconstrained_delegation_discovery.yml',$sigma$title: Potential Unconstrained Delegation Discovery Via Get-ADComputer - ScriptBlock
id: cdfa73b6-3c9d-4bb8-97f8-ddbd8921f5c5
status: experimental
description: Detects the use of the "Get-ADComputer" cmdlet in order to identify systems which are configured for unconstrained delegation.
references:
    - https://pentestlab.blog/2022/03/21/unconstrained-delegation/
    - https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adcomputer?view=windowsserver2022-ps
author: frack113
date: 2025-03-05
tags:
    - attack.reconnaissance
    - attack.discovery
    - attack.credential-access
    - attack.t1018
    - attack.t1558
    - attack.t1589.002
logsource:
    product: windows
    category: ps_script
    definition: 'Requirements: Script Block Logging must be enable'
detection:
    selection:
        ScriptBlockText|contains:
            - '-Properties*TrustedForDelegation'
            - '-Properties*TrustedToAuthForDelegation'
            - '-Properties*msDS-AllowedToDelegateTo'
            - '-Properties*PrincipalsAllowedToDelegateToAccount'
            - '-LDAPFilter*(userAccountControl:1.2.840.113556.1.4.803:=524288)'
    condition: selection
falsepositives:
    - Legitimate use of the library for administrative activity
level: medium
regression_tests_path: regression_data/rules/windows/powershell/powershell_script/posh_ps_potential_unconstrained_delegation_discovery/info.yml
$sigma$,$canonical${"title":"Potential Unconstrained Delegation Discovery Via Get-ADComputer - ScriptBlock","id":"cdfa73b6-3c9d-4bb8-97f8-ddbd8921f5c5","status":"experimental","description":"Detects the use of the \"Get-ADComputer\" cmdlet in order to identify systems which are configured for unconstrained delegation.","references":["https://pentestlab.blog/2022/03/21/unconstrained-delegation/","https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adcomputer?view=windowsserver2022-ps"],"author":"frack113","date":"2025-03-05","tags":["attack.reconnaissance","attack.discovery","attack.credential-access","attack.t1018","attack.t1558","attack.t1589.002"],"logsource":{"product":"windows","category":"ps_script","definition":"Requirements: Script Block Logging must be enable"},"detection":{"selection":{"ScriptBlockText|contains":["-Properties*TrustedForDelegation","-Properties*TrustedToAuthForDelegation","-Properties*msDS-AllowedToDelegateTo","-Properties*PrincipalsAllowedToDelegateToAccount","-LDAPFilter*(userAccountControl:1.2.840.113556.1.4.803:=524288)"]},"condition":"selection"},"falsepositives":["Legitimate use of the library for administrative activity"],"level":"medium","regression_tests_path":"regression_data/rules/windows/powershell/powershell_script/posh_ps_potential_unconstrained_delegation_discovery/info.yml"}$canonical$),
('c1337eb8-921a-4b59-855b-4ba188ddcc42','bfdfb814422c0b977157c8bbc5ce2a767bad930c1848c7f90ed6d141340fc894','rules/windows/powershell/powershell_script/posh_ps_susp_win32_shadowcopy_deletion.yml',$sigma$title: Deletion of Volume Shadow Copies via WMI with PowerShell - PS Script
id: c1337eb8-921a-4b59-855b-4ba188ddcc42
related:
    - id: e17121b4-ef2a-4418-8a59-12fb1631fa9e
      type: derived
    - id: 21ff4ca9-f13a-41ad-b828-0077b2af2e40
      type: similar
status: test
description: Detects deletion of Windows Volume Shadow Copies with PowerShell code and Get-WMIObject. This technique is used by numerous ransomware families such as Sodinokibi/REvil
references:
    - https://github.com/redcanaryco/atomic-red-team/blob/f339e7da7d05f6057fdfcdd3742bfcf365fee2a9/atomics/T1490/T1490.md#atomic-test-5---windows---delete-volume-shadow-copies-via-wmi-with-powershell
    - https://www.elastic.co/guide/en/security/current/volume-shadow-copy-deletion-via-powershell.html
author: Tim Rauch, frack113
date: 2022-09-20
modified: 2022-12-02
tags:
    - attack.impact
    - attack.t1490
logsource:
    category: ps_script
    product: windows
detection:
    selection_get:
        ScriptBlockText|contains:
            - 'Get-WmiObject'
            - 'gwmi'
            - 'Get-CimInstance'
            - 'gcim'
    selection_shadowcopy:
        ScriptBlockText|contains: 'Win32_ShadowCopy'
    selection_delete:
        ScriptBlockText|contains:
            - '.Delete()'
            - 'Remove-WmiObject'
            - 'rwmi'
            - 'Remove-CimInstance'
            - 'rcim'
    condition: all of selection*
falsepositives:
    - Unknown
level: high
regression_tests_path: regression_data/rules/windows/powershell/powershell_script/posh_ps_susp_win32_shadowcopy_deletion/info.yml
$sigma$,$canonical${"title":"Deletion of Volume Shadow Copies via WMI with PowerShell - PS Script","id":"c1337eb8-921a-4b59-855b-4ba188ddcc42","related":[{"id":"e17121b4-ef2a-4418-8a59-12fb1631fa9e","type":"derived"},{"id":"21ff4ca9-f13a-41ad-b828-0077b2af2e40","type":"similar"}],"status":"test","description":"Detects deletion of Windows Volume Shadow Copies with PowerShell code and Get-WMIObject. This technique is used by numerous ransomware families such as Sodinokibi/REvil","references":["https://github.com/redcanaryco/atomic-red-team/blob/f339e7da7d05f6057fdfcdd3742bfcf365fee2a9/atomics/T1490/T1490.md#atomic-test-5---windows---delete-volume-shadow-copies-via-wmi-with-powershell","https://www.elastic.co/guide/en/security/current/volume-shadow-copy-deletion-via-powershell.html"],"author":"Tim Rauch, frack113","date":"2022-09-20","modified":"2022-12-02","tags":["attack.impact","attack.t1490"],"logsource":{"category":"ps_script","product":"windows"},"detection":{"selection_get":{"ScriptBlockText|contains":["Get-WmiObject","gwmi","Get-CimInstance","gcim"]},"selection_shadowcopy":{"ScriptBlockText|contains":"Win32_ShadowCopy"},"selection_delete":{"ScriptBlockText|contains":[".Delete()","Remove-WmiObject","rwmi","Remove-CimInstance","rcim"]},"condition":"all of selection*"},"falsepositives":["Unknown"],"level":"high","regression_tests_path":"regression_data/rules/windows/powershell/powershell_script/posh_ps_susp_win32_shadowcopy_deletion/info.yml"}$canonical$),
('c1344fa2-323b-4d2e-9176-84b4d4821c88','09201109f75762aa798a91cecf91270de0a16d3cc5afe73ff9da12ff3e999f38','rules/windows/powershell/powershell_script/posh_ps_win_defender_exclusions_added.yml',$sigma$title: Windows Defender Exclusions Added - PowerShell
id: c1344fa2-323b-4d2e-9176-84b4d4821c88
related:
    - id: 17769c90-230e-488b-a463-e05c08e9d48f
      type: similar
status: test
description: Detects modifications to the Windows Defender configuration settings using PowerShell to add exclusions
references:
    - https://www.elastic.co/guide/en/security/current/windows-defender-exclusions-added-via-powershell.html
author: Tim Rauch, Elastic (idea)
date: 2022-09-16
modified: 2022-11-26
tags:
    - attack.defense-impairment
    - attack.t1685
    - attack.execution
    - attack.t1059
logsource:
    category: ps_script
    product: windows
    definition: 'Requirements: Script Block Logging must be enabled'
detection:
    selection_args_exc:
        ScriptBlockText|contains:
            - ' -ExclusionPath '
            - ' -ExclusionExtension '
            - ' -ExclusionProcess '
            - ' -ExclusionIpAddress '
    selection_args_pref:
        ScriptBlockText|contains:
            - 'Add-MpPreference '
            - 'Set-MpPreference '
    condition: all of selection*
falsepositives:
    - Unknown
level: medium
$sigma$,$canonical${"title":"Windows Defender Exclusions Added - PowerShell","id":"c1344fa2-323b-4d2e-9176-84b4d4821c88","related":[{"id":"17769c90-230e-488b-a463-e05c08e9d48f","type":"similar"}],"status":"test","description":"Detects modifications to the Windows Defender configuration settings using PowerShell to add exclusions","references":["https://www.elastic.co/guide/en/security/current/windows-defender-exclusions-added-via-powershell.html"],"author":"Tim Rauch, Elastic (idea)","date":"2022-09-16","modified":"2022-11-26","tags":["attack.defense-impairment","attack.t1685","attack.execution","attack.t1059"],"logsource":{"category":"ps_script","product":"windows","definition":"Requirements: Script Block Logging must be enabled"},"detection":{"selection_args_exc":{"ScriptBlockText|contains":[" -ExclusionPath "," -ExclusionExtension "," -ExclusionProcess "," -ExclusionIpAddress "]},"selection_args_pref":{"ScriptBlockText|contains":["Add-MpPreference ","Set-MpPreference "]},"condition":"all of selection*"},"falsepositives":["Unknown"],"level":"medium"}$canonical$);
update public.sigma_pilot_seed657 set installation_id=(select installation_id from public.semantic_default_installation);
grant select on public.sigma_pilot_seed657 to adlog_sigma_owner;
set local role adlog_sigma_owner;
insert into sli_sigma.sigma_rule_revisions(
    installation_id,plugin_id,source_instance_id,rule_id,raw_yaml,canonical_rule,
    upstream_commit,status,level,tags,author,license,source_uri)
select installation_id,'sli.sigma','starter',rule_id,yaml,canonical,
    '7d8b152a5fc062ebd309f62ae4d8276aca2786af',canonical->>'status',canonical->>'level',
    canonical->'tags',canonical->>'author','DRL-1.1',
    'https://github.com/SigmaHQ/sigma/blob/7d8b152a5fc062ebd309f62ae4d8276aca2786af/'||path
from public.sigma_pilot_seed657 on conflict do nothing;
set local role adlog_storage_owner;
do $$ begin
    if exists(select 1 from public.sigma_live_rules433 r join public.sigma_pilot_seed657 s using(rule_id)
              where r.raw_sha256<>s.sha) then
        raise exception 'sigma_pilot657_revision_conflict' using errcode='55000';
    end if;
end $$;
-- Restore only choices saved on downgrade. First installation is opt-in.
insert into public.sigma_live_rules433(rule_id,raw_sha256,enabled)
select s.rule_id,s.sha,coalesce(a.enabled,false) from public.sigma_pilot_seed657 s
left join lateral (
    select (details->>'enabled')::boolean as enabled from public.semantic_control_audit
    where action='sigma_pilot_rollback657' and target=s.rule_id::text
    order by id desc limit 1
) a on true
on conflict(rule_id) do update set enabled=excluded.enabled,enabled_at=clock_timestamp();
update public.sigma_live_rules433 set manifest_sha256=(
    select encode(sha256(convert_to(string_agg(raw_sha256,'' order by rule_id),'UTF8')),'hex')
    from public.sigma_live_rules433)
where manifest_sha256 is null and rule_id in (select rule_id from public.sigma_pilot_seed657);
drop table public.sigma_pilot_seed657;

create or replace function public.sigma_starter433()
returns table(rule_id uuid,raw_sha256 text,raw_yaml text,title text,level text,author text,license text,
    source_uri text,enabled boolean,enabled_at timestamptz,manifest_sha256 text)
language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    select r.rule_id,r.raw_sha256,r.raw_yaml,r.canonical_rule->>'title',
        case when r.rule_id='89ca78fd-b37c-4310-b3d3-81a023f83936' then 'medium' else r.level end,r.author,r.license,
        r.source_uri,c.enabled,c.enabled_at,
        coalesce(c.manifest_sha256,
            (select encode(sha256(convert_to(string_agg(raw_sha256,'' order by rule_id),'UTF8')),'hex')
                from public.sigma_live_rules433))
    from public.semantic_default_installation i
    join sli_sigma.sigma_rule_revisions r on r.installation_id=i.installation_id
        and r.plugin_id='sli.sigma' and r.source_instance_id='starter'
    join public.sigma_live_rules433 c using(rule_id,raw_sha256)
    where (c.rule_id not in ('ffa6861c-4461-4f59-8a41-578c39f3f23e','89ca78fd-b37c-4310-b3d3-81a023f83936')
        or exists(select 1 from public.schema_migrations where version=544 and name='sigma_process_live'))
      and (exists(select 1 from public.schema_migrations where version=657 and name='sigma_pilot')
        or c.rule_id not in (
            '259a9cdf-c4dd-4fa2-b243-2269e5ab18a2',
            '51e33403-2a37-4d66-a574-1fda1782cc31',
            '0f63e1ef-1eb9-4226-9d54-8927ca08520a',
            '1bbf25b9-8038-4154-a50b-118f2a32be27',
            '6c130acd-0adb-4545-bcc4-2e85d0883c9a',
            '52a85084-6989-40c3-8f32-091e12e13f09',
            'e97d9903-53b2-41fc-8cb9-889ed4093e80',
            '4976aa50-8f41-45c6-8b15-ab3fc10e79ed',
            'a2e5019d-a658-4c6a-92bf-7197b54e2cae',
            'a27e5fa9-c35e-4e3d-b7e0-1ce2af66ad12',
            '31c51af6-e7aa-4da7-84d4-8f32cc580af2',
            '91c49341-e2ef-40c0-ac45-49ec5c3fe26c',
            '5e993621-67d4-488a-b9ae-b420d08b96cb',
            '70f00d10-60b2-4f34-b9a0-dc3df3fe762a',
            '060c3ef1-fd0a-4091-bf46-e7d625f60b73',
            '189e3b02-82b2-4b90-9662-411eb64486d4',
            'e0d6c087-2d1c-47fd-8799-3904103c5a98',
            'cdfa73b6-3c9d-4bb8-97f8-ddbd8921f5c5',
            'c1337eb8-921a-4b59-855b-4ba188ddcc42',
            'c1344fa2-323b-4d2e-9176-84b4d4821c88'))
    order by r.rule_id
$$;

-- Use the same eligibility check for listing, execution and stale toggle requests.
create or replace function public.sigma_live_toggle433(p_rule uuid,p_enabled boolean,p_actor text) returns boolean
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    perform pg_advisory_xact_lock(hashtext('sli_sigma_live433_worker'));
    if not exists(select 1 from public.sigma_starter433() where rule_id=p_rule) then return false; end if;
    update public.sigma_live_rules433 set enabled=p_enabled,enabled_at=clock_timestamp()
        where rule_id=p_rule and enabled<>p_enabled;
    if found then
        update public.sigma_live_hits433 set document=null where rule_id=p_rule and document is not null;
        insert into public.semantic_control_audit(action,target,actor,details)
            values('sigma_rule_live',p_rule::text,p_actor,jsonb_build_object('rule_id',p_rule,'enabled',p_enabled));
    end if;
    return true;
end $$;

insert into public.schema_migrations(version,name) values(657,'sigma_pilot');
reset role;
commit;
