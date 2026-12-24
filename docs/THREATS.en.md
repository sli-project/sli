# SLI threat coverage

| Status | Threats |
| --- | ---: |
| Verified in the lab | 38 |
| In product, unverified | 135 |
| Partial | 32 |
| Not covered | 1 |

Verification applies only to the scenario shown. Journal and report entries can require manual review. Sigma rules require activation.

## Passwords and logons

| Threat | How SLI sees it | Data needed | Status | Gap |
| --- | --- | --- | --- | --- |
| Internet password guessing<br>T1110.001 | Password guessing against an account<br>`qw.password-brute-force`<br>Events 4625 | DC Security | Verified in the lab<br>2026-12-18<br>Seen daily on a lab domain controller. | — |
| Kerberos password guessing<br>T1110.001 | Password guessing against an account<br>`qw.password-brute-force`<br>Events 4771, 4625<br>4771 with status 0x18. | DC Security | In product, unverified | — |
| NTLM password guessing without a client IP<br>T1110.001 | Password guessing against an account<br>`qw.password-brute-force`<br>Events 4776 | DC Security | Verified in the lab<br>2026-12-17<br>Stand, 4776 without IP. | — |
| Kerberos password spraying<br>T1110.003 | Sign-in attempts across multiple accounts<br>`qw.password-spray`<br>Events 4771, 4625<br>Many accounts from one address. | DC Security | In product, unverified | — |
| NTLM password spraying<br>T1110.003 | NTLM password spraying from …<br>`qw.password-spray`<br>Events 4776, 4625<br>4776 needs a workstation name. | DC Security | Partial | SLI flagged a multi-account 4776 episode on the stand, but 12 failed validations in the lab raised no problem and the fix has not been retested on Windows. |
| Successful logon after password guessing<br>T1078 | Sign-in succeeded after password guessing<br>`qw.password-success`<br>Events 4625, 4771, 4776, 4624 | DC Security | In product, unverified | — |
| Attempt to sign in with a disabled account<br>T1078 | Sign-in attempted with a disabled account<br>`qw.disabled-account-logon`<br>Events 4625, 4776 | DC Security | In product, unverified | — |
| Successful logon after account disablement<br>T1078 | Disabled account logon<br>`users.disabled_logon`<br>Events 4725, 4624<br>`userAccountControl` | DC Security, AD snapshot | In product, unverified | — |
| Logon with an expired account<br>T1078 | Account expired / failed logon<br>`user.account_expired`<br>Events 4625<br>`accountExpires` | AD snapshot, Workstation | Partial | Expiry and failed logons are visible separately. No dedicated DC alert. |
| Rapid logons to many computers<br>T1078 | One account rapidly signed in to several computers<br>`qw.logon-fanout`<br>Events 4624 | DC Security | Partial | SLI recorded network logons on two computers in the journal, short of the four required in ten minutes to trigger the alert. |
| Interactive logon by a service account<br>T1078 | Interactive service account logon<br>`users.service_interactive_logon`<br>Events 4624<br>`serviceAccountType` | DC Security, AD snapshot | In product, unverified | — |
| Decoy account used<br>T1078 | Registered decoy account used<br>`qw.account-decoy`<br>Events 4624, 4625, 4768, 4769, 4771, 4776 | DC Security | In product, unverified | — |
| Activity by a watched account | Activity of an account under watch<br>`qw.account-watch`<br>Events 4624, 4625, 4768, 4769, 4771, 4776, 4634, 4647, 4648, 4672, 4740, 4767, 4770, 4720, 4722, 4725, 4726, 4738, 4781, 4723, 4724, 4728, 4732, 4756, 4729, 4733, 4757 | DC Security | In product, unverified | — |
| Repeated NPS denials | NPS denial threshold<br>`qw.nps-denials`<br>Events 6273 | NPS Security | Partial | Requires an NPS source and threshold rule outside the beta scope. |
| User signs in on a new computer | New user–computer pairs<br>`ad.new-logon-pairs`<br>Events 4624 | DC Security | In product, unverified | — |
| RDP Logon from a Public IP Address<br>T1133, T1078, T1110 | RDP Logon from a Public IP Address<br>Sigma `259a9cdf-c4dd-4fa2-b243-2269e5ab18a2`<br>Events 4624 | DC Security | In product, unverified | — |
| RDP Logon from the Same Computer<br>T1021.001 | RDP Logon from the Same Computer<br>Sigma `51e33403-2a37-4d66-a574-1fda1782cc31`<br>Events 4624 | DC Security | In product, unverified | — |
| RDP Logon with an Account Starting with Admin<br>T1078.001, T1078.002, T1078.003 | RDP Logon with an Account Starting with Admin<br>Sigma `0f63e1ef-1eb9-4226-9d54-8927ca08520a`<br>Events 4624 | DC Security | In product, unverified | — |

## Kerberos, NTLM and delegation

| Threat | How SLI sees it | Data needed | Status | Gap |
| --- | --- | --- | --- | --- |
| Kerberoasting<br>T1558.003 | An account requested tickets for many services<br>`qw.kerberoasting`<br>Events 4769<br>Successful RC4 requests for distinct services. | DC Security | In product, unverified | — |
| AS-REP roasting<br>T1558.004 | Ticket requested for an account without pre-authentication<br>`qw.asrep-roasting`<br>Events 4768<br>Success with PreAuthType 0. | DC Security | In product, unverified | — |
| Kerberos pre-authentication disabled<br>T1558.004 | Kerberos pre-authentication is disabled on an account<br>`qw.ad-preauth-disabled`<br>`users.kerberos_no_preauth`, `user.kerberos_no_preauth`<br>`userAccountControl` | AD snapshot | Verified in the lab<br>2026-12-19, round 13<br>The AD check identified the account with Kerberos pre-authentication disabled. A finding was raised for the rule. | — |
| Forged Kerberos ticket (Golden Ticket)<br>T1558.001 | Possible forged Kerberos ticket<br>`qw.golden-ticket`, `qw.golden-ticket-encryption`, `qw.golden-ticket-sid`<br>Events 4768, 4769, 4624<br>`objectSid`, `sAMAccountName`, `msDS-SupportedEncryptionTypes`<br>All DCs must report. No TGT in 10 hours, RC4 with AES-only DCs, or a Kerberos sign-in name that disagrees with its SID. | DC Security, AD snapshot | Partial | The RC4 check needs msDS-SupportedEncryptionTypes for every DC. The computer collector does not request this attribute. |
| Forged service ticket (Silver Ticket)<br>T1558.002 | — | Workstation | Not covered | No validation against service-side logons. |
| Overpass-the-hash<br>T1550.002 | Successful Overpass the Hash Attempt<br>Sigma `192a0330-c20b-4356-90b6-7b7049ae0b87`<br>Events 4624 | DC Security | Partial | Sigma matches a logon pattern. It cannot establish how the ticket was obtained. |
| Pass-the-hash<br>T1550.002 | Pass the Hash Activity 2<br>Sigma `8eef149c-bd26-49f2-9e5a-9b00e3af499b`<br>Events 4624 | DC Security | Partial | Sigma matches logon fields only. No proof of hash reuse. |
| Pass-the-ticket<br>T1550.003 | Possible Kerberos ticket reuse<br>`qw.pass-ticket`<br>Events 4768, 4769<br>All DCs must report. Service ticket requests from two addresses within five minutes, with a TGT issued only to one in the preceding 10 hours. | DC Security, AD snapshot | In product, unverified | — |
| Local Kerberos relay over LDAP<br>T1548 | Potential Privilege Escalation via Local Kerberos Relay over LDAP<br>Sigma `749c9f5e-b353-4b90-a9c1-05243357ca4b`<br>Events 4624 | DC Security | Partial | Sigma checks the logon pattern only. |
| NTLM relay<br>T1557.001 | NTLM<br>`ad.infrastructure`<br>Events 4022, 4023, 4030, 4031, 4032, 4033, 8004 | Other DC logs | Partial | The NTLM report shows negotiated signing where available. No relay correlation. |
| NTLMv1 authentication | Sign-in using obsolete NTLMv1<br>`qw.dc-ntlmv1`<br>Events 4624<br>`LmPackageName` | DC Security | In product, unverified | — |
| Unconstrained delegation abuse | Unconstrained delegation<br>`computers.unconstrained_delegation`, `ad_hardening.unconstrained`, `computer.unconstrained_delegation`<br>`userAccountControl` | AD snapshot | Partial | Checks delegation settings only. No detection of their misuse. |
| Constrained delegation abuse | Review delegation to sensitive services<br>`ad_hardening.constrained`<br>`msDS-AllowedToDelegateTo` | AD snapshot | Partial | Checks delegation settings only. No detection of their misuse. |
| Resource-based delegation abuse (RBCD) | Delegation to this computer<br>`computers.rbcd`<br>`msDS-AllowedToActOnBehalfOfOtherIdentity` | AD snapshot | Partial | Checks delegation settings only. No detection of their misuse. |
| PowerShell Search for AD Delegation Settings<br>T1018, T1558, T1589.002 | PowerShell Search for AD Delegation Settings<br>Sigma `cdfa73b6-3c9d-4bb8-97f8-ddbd8921f5c5`<br>Events 4104 | Other DC logs | In product, unverified | — |

## Replication, backdoors and privileges

| Threat | How SLI sees it | Data needed | Status | Gap |
| --- | --- | --- | --- | --- |
| Directory replication by a non-DC (DCSync)<br>T1003.006 | Directory replication requested by a non-domain controller<br>`qw.dcsync`<br>Events 4662<br>`userAccountControl`, `primaryGroupID`<br>No drill because of risk to the DC pair. | DC Security, AD snapshot | In product, unverified | — |
| Rogue domain controller (DCShadow)<br>T1207 | Replication<br>`ad.infrastructure`<br>Events 4930 | DC Security | Partial | Replication source changes are visible. No rogue controller identification. |
| AdminSDHolder or SDProp abuse<br>T1098 | AdminSDHolder permissions changed<br>`qw.dc-adminsdholder`<br>Events 5136<br>`nTSecurityDescriptor`<br>Changes to AdminSDHolder only. Its ACL is absent from the AD snapshot. | DC Security | Verified in the lab<br>2026-12-19<br>Changing and restoring AdminSDHolder permissions produced four Windows 5136 events and four critical problems in SLI. | — |
| SID history injection<br>T1134.005 | SID history change or attempted addition<br>`qw.dc-sid-history`<br>Events 4765, 4766, 5136<br>`sIDHistory`<br>Includes failed additions (4766). The AD snapshot omits SID history. | DC Security | In product, unverified | — |
| Shadow Credentials<br>T1098 | Passwordless sign-in key added (Shadow Credentials)<br>`qw.dc-shadow-credentials`<br>Events 5136<br>`msDS-KeyCredentialLink`<br>Value added on a user or computer. | DC Security | In product, unverified | — |
| Overdue krbtgt password reset | krbtgt password older than 180 days<br>`domain.krbtgt`<br>`pwdLastSet` | AD snapshot | In product, unverified | — |
| Possible theft of the domain DPAPI backup key<br>T1555 | Domain DPAPI backup key was read<br>`qw.dc-dpapi-backup-key`<br>Events 4662<br>A read of the object does not establish theft of the key. | DC Security | Verified in the lab<br>2026-12-17<br>Reading only the metadata of the domain DPAPI backup key produced two 4662 events and a high-severity problem in SLI. | — |
| DPAPI backup or recovery attempts | DPAPI<br>`ad.infrastructure`<br>Events 4692, 4693 | DC Security | Partial | Hourly counts only. Actor and target are unavailable. |
| New account immediately added to administrators<br>T1136.002, T1098.007 | New account added to an administrators group shortly after creation<br>`qw.new-account-admin`<br>Events 4720, 4728, 4732, 4756 | DC Security | Verified in the lab<br>2026-12-18, round 5<br>New account added to Domain Admins. | — |
| New privileged group member<br>T1098.007 | An account was added to an administrators group<br>`qw.privileged-group-addition`, `security.privileged_group_member_added`<br>`users.new_privileged`<br>Events 4728, 4732, 4756<br>`member` | DC Security, AD snapshot | Verified in the lab<br>2026-12-19, round 13<br>The journal and AD report showed membership added to three privileged groups. | — |
| Brief membership in a monitored group<br>T1098.007 | Brief membership in monitored groups<br>`user.temporary_membership`<br>Events 4728, 4729, 4732, 4733, 4756, 4757 | DC Security | Verified in the lab<br>2026-12-19, round 13<br>Three temporary memberships matched the corresponding addition and removal events and initiator SIDs. | — |
| Group Policy changed or misused<br>T1484.001 | Domain changes / Group policies<br>`security.events.chains`, `ad.gpo.v2`<br>Events 5136, 5137, 5141<br>`gPLink`, `gPOptions`, `versionNumber` | DC Security, AD snapshot | Partial | Domain changes showed GPO creation and deletion (5137 and 5141) by identifier only, without the policy name or a verdict on malicious intent. |
| LAPS password read<br>T1552 | LAPS password read<br>`qw.dc-laps-read`<br>Events 4662<br>`ms-Mcs-AdmPwd`, `msLAPS-Password`<br>One alert per reader and DC per five-minute window. | DC Security | Partial | Requires successful Directory Service Access auditing and a success SACL for Read Property / Control Access on the LAPS password attributes of computer objects. SLI does not set this SACL. |
| Account password reset attempt<br>T1098 | Domain changes<br>`security.events.chains`<br>Events 4724 | DC Security | Verified in the lab<br>2026-12-19, round 13<br>Event 4724 identified the initiator and target of the password reset attempt. | — |
| Account deleted<br>T1531 | Domain changes<br>`security.events.chains`<br>Events 4726 | DC Security | Verified in the lab<br>2026-12-19, round 13<br>After 12 test accounts were deleted, Domain changes showed all 12 Windows 4726 events. The journal showed the deleted account and initiator in 4726. | — |
| PowerShell Request to Replicate All AD Accounts<br>T1003.006 | PowerShell Request to Replicate All AD Accounts<br>Sigma `060c3ef1-fd0a-4091-bf46-e7d625f60b73`<br>Events 4104 | Other DC logs | In product, unverified | — |

## Active Directory Certificate Services

| Threat | How SLI sees it | Data needed | Status | Gap |
| --- | --- | --- | --- | --- |
| Certificate template changed<br>T1649 | Certificate template change<br>`security.events.chains`<br>Events 5136 | DC Security | Verified in the lab<br>2026-12-18, round 5<br>Template change, event 5136. | — |
| Certificate issued | Event journal<br>`events.journal`<br>Events 4886, 4887 | CA Security | Verified in the lab<br>2026-12-18, round 9<br>The event journal showed the certificate request and issuance (4886 and 4887) with the template name in both languages. | — |
| Certificate revoked | Event journal<br>`events.journal`<br>Events 4870 | CA Security | Partial | In round 10 the journal showed event 4870 and the revocation reason, but the row still cut off the end of the serial number. |
| ESC1 · Applicant chooses another identity<br>T1649 | AD State · ESC1 · Applicant-supplied subject<br>`adcs.esc1`<br>`msPKI-Certificate-Name-Flag`, `msPKI-Enrollment-Flag`, `msPKI-RA-Signature`, `pKIExtendedKeyUsage`, `nTSecurityDescriptor`, `certificateTemplates` | AD snapshot | In product, unverified | — |
| ESC2 · Certificate usable for any purpose<br>T1649 | AD State · ESC2 · Unrestricted certificate purposes<br>`adcs.esc2`<br>`pKIExtendedKeyUsage`, `nTSecurityDescriptor`, `certificateTemplates` | AD snapshot | In product, unverified | — |
| ESC3 · Enrolment on behalf of another user<br>T1649 | AD State · ESC3 · Enrollment agent certificate<br>`adcs.esc3`<br>`pKIExtendedKeyUsage`, `nTSecurityDescriptor`, `certificateTemplates` | AD snapshot | In product, unverified | — |
| ESC4 · Excessive rights to edit templates<br>T1649 | AD State · ESC4 · Certificate template permissions<br>`adcs.esc4`<br>`nTSecurityDescriptor`, `certificateTemplates` | AD snapshot | In product, unverified | — |
| ESC5 · Excessive rights over certificate infrastructure<br>T1649 | ESC5 · Broad write access to PKI objects<br>`ad_hardening.esc5`<br>`nTSecurityDescriptor`, `dNSHostName` | AD snapshot | In product, unverified | — |
| ESC6 · CA accepts applicant-supplied alternative names<br>T1649 | ESC6 · CA accepts applicant-supplied alternative names<br>`ad_hardening.esc6`<br>`EDITF_ATTRIBUTESUBJECTALTNAME2` | CA settings | In product, unverified | — |
| ESC7 · Excessive CA management rights<br>T1649 | ESC7 · Broad CA management permissions<br>`ad_hardening.esc7`<br>`ManageCA`, `ManageCertificates` | CA settings | In product, unverified | — |
| ESC8 · NTLM relay to web enrolment<br>T1557.001, T1649 | ESC8 · Web enrollment lacks relay protection<br>`ad_hardening.esc8`<br>`certsrv`, `windowsAuthentication`, `sslFlags`, `tokenChecking` | CA settings | Partial | Checks local IIS /certsrv on a probed CA. Separate web enrollment hosts and relay correlation are outside the probe. |

## Changes on domain controllers

| Threat | How SLI sees it | Data needed | Status | Gap |
| --- | --- | --- | --- | --- |
| New service on a DC<br>T1543.003 | New service on a domain controller<br>`security.dc_service_installed`<br>Events 4697, 7045 | DC Security, Other DC logs | In product, unverified | — |
| New scheduled task on a DC<br>T1053.005 | New scheduled task on a domain controller<br>`security.dc_scheduled_task_created`<br>Events 4698 | DC Security | In product, unverified | — |
| Audit policy changed<br>T1685 | Windows audit policy changed<br>`security.audit_controls_changed`<br>Events 4719 | DC Security | Verified in the lab<br>2026-12-15<br>SLI raised a high-severity problem for an audit policy change recorded in Windows event 4719. | — |
| Audit settings removed<br>T1685 | Auditing was turned off on a computer<br>`qw.audit-disabled`<br>Events 4719 | DC Security | Verified in the lab<br>2026-12-15<br>When auditing was reduced, SLI raised a separate high-severity problem for weakened auditing from event 4719. | — |
| Security log cleared<br>T1685.005 | Security log cleared<br>`qw.security-log-cleared`<br>Sigma `d99b79d2-0a6f-4f46-ad8b-260b6e17f982`<br>Events 1102, 104<br>System 104 must name Security. | DC Security, Other DC logs | Verified in the lab<br>2026-12-19<br>The Problems queue showed a Security log clearing problem with the initiator from Windows event 1102. | — |
| SLI agent stopped or disabled<br>T1685 | The SLI agent was stopped or disabled<br>`qw.agent-tamper`<br>Events 7036, 7040, 7045, 4688, 4104 | DC Security, Other DC logs | In product, unverified | — |
| SLI stops reporting after a dangerous event<br>T1685 | SLI delivery stopped after a dangerous event<br>`qw.agent-silenced`<br>Events 1102, 104, 4719, 4688, 4104<br>`heartbeat` | DC Security, Other DC logs | In product, unverified | — |
| New ADWS client or burst of connections | New ADWS client on controller …<br>`qw.dc-adws-client`<br>Events 5156 | DC Security | In product, unverified | — |
| Attempt to reset the recovery administrator password<br>T1098 | DSRM administrator password reset attempted<br>`qw.dc-dsrm-password`<br>Events 4794 | DC Security | Verified in the lab<br>2026-12-14<br>A recovery administrator password reset attempt generated event 4794 and a high-severity problem on Home. | — |
| Windows log other than Security cleared<br>T1685.005 | Windows event log cleared<br>`qw.dc-log-cleared`<br>Events 104 | Other DC logs | Verified in the lab<br>2026-12-14<br>Clearing the System log generated event 104 and a high-severity log clearing problem on Home. | — |
| Scheduled task changed<br>T1053.005 | Scheduled task updated<br>`qw.dc-task-updated`<br>Events 4702 | DC Security | Verified in the lab<br>2026-12-19, round 13<br>The Problems queue combined 38 findings for scheduled task changes (4702) into one group. Event 4702 and the finding identified the updated task. | — |
| Security log full | Security log full<br>`qw.dc-security-log-full`<br>Events 1104 | DC Security | In product, unverified | — |
| Event logging failed | Event logging service error<br>`qw.dc-eventlog-error`<br>Events 1108 | DC Security | In product, unverified | — |
| Audit records lost | Audit records lost<br>`qw.dc-audit-loss`<br>Events 4612 | DC Security | In product, unverified | — |
| Audit resumed after a failure | Recovery after audit failure<br>`qw.dc-audit-recovery`<br>Events 4621 | DC Security | In product, unverified | — |
| Shutdown on audit failure disabled<br>T1685 | CrashOnAuditFail disabled<br>`qw.dc-audit-fail-disabled`<br>Events 4906 | DC Security | Verified in the lab<br>2026-12-14<br>Turning off shutdown on audit failure generated two 4906 events and a high-severity problem on Home. | — |
| User right granted<br>T1098 | User right assigned<br>`qw.dc-right-assigned`<br>Events 4704 | DC Security | Verified in the lab<br>2026-12-19, round 13<br>Granting a user right generated event 4704 and a high-severity problem on Home. The journal showed the initiator, recipient and SeTimeZonePrivilege in 4704. | — |
| User right removed | User right removed<br>`qw.dc-right-removed`<br>Events 4705 | DC Security | Verified in the lab<br>2026-12-19, round 13<br>Revoking a user right generated event 4705 and a high-severity problem on Home. The journal showed the initiator, recipient and SeTimeZonePrivilege in 4705. | — |
| Trusted forest entry added<br>T1484.002 | Trusted forest entry added<br>`qw.dc-forest-entry-added`<br>Events 4865 | DC Security | In product, unverified | — |
| Trusted forest entry removed<br>T1484.002 | Trusted forest entry removed<br>`qw.dc-forest-entry-removed`<br>Events 4866 | DC Security | In product, unverified | — |
| Trusted forest entry changed<br>T1484.002 | Trusted forest entry changed<br>`qw.dc-forest-entry-changed`<br>Events 4867 | DC Security | In product, unverified | — |
| Object auditing changed<br>T1685 | Object audit settings changed<br>`qw.dc-sacl-changed`<br>Events 4907 | DC Security | Verified in the lab<br>2026-12-19, round 13<br>Changing folder auditing generated two 4907 events and two high-severity problems on Home. Both 4907 events identified the folder and initiator. | — |
| Per-user auditing changed<br>T1685 | Per-user audit policy changed<br>`qw.dc-user-audit-changed`<br>Events 4912 | DC Security | Verified in the lab<br>2026-12-14<br>Changing per-user audit settings generated two 4912 events and a high-severity problem on Home. | — |
| System time changed | System clock changed<br>`qw.dc-time-changed`<br>Events 4616 | DC Security | Verified in the lab<br>2026-12-14<br>Changing the controller clock generated four 4616 events and a high-severity problem on Home. | — |
| Scheduled Task with Signs of Kapeka<br>T1053.005 | Scheduled Task with Signs of Kapeka<br>Sigma `6c130acd-0adb-4545-bcc4-2e85d0883c9a`<br>Events 4698 | DC Security | In product, unverified | — |

## Exploits and weak settings

| Threat | How SLI sees it | Data needed | Status | Gap |
| --- | --- | --- | --- | --- |
| Zerologon (CVE-2020-1472)<br>T1210 | Vulnerable Netlogon connection attempt (Zerologon)<br>`qw.dc-zerologon`<br>Events 5827, 5828, 5829, 5830, 5831 | Other DC logs | In product, unverified | — |
| PrintNightmare<br>T1210 | Possible PrintNightmare activity on a domain controller<br>`qw.dc-printnightmare`<br>Events 316, 808, 4697, 7045 | DC Security, Other DC logs | In product, unverified | — |
| Print Spooler running on a DC | Print Spooler is running on a domain controller<br>`dc.spooler`<br>Events 7036, 7040 | Other DC logs | Partial | Only a recorded state transition establishes the last state. A startup type change alone does not show whether the service is running. |
| Missing DC security update | Domain controller security updates<br>`dc.security_updates`<br>`dc_patch` | AD snapshot | Verified in the lab<br>2026-12-18<br>Stand, missing November update. | — |
| Weak AD settings across domain controllers | Verified AD settings score<br>`ad-controls-v1`<br>`domain_posture`, `domain_health` | AD snapshot | Verified in the lab<br>2026-12-18, round 4<br>Score on two DCs. | — |
| LDAP signing not required | LDAP signing requirement<br>`domain.ldap_signing`<br>`ldap_signing_requirement` | AD snapshot | Verified in the lab<br>2026-12-18, round 4<br>The AD snapshot showed that LDAP signing was optional, and Home marked the signing check as failed. | — |
| LDAP channel binding not enforced | LDAP channel binding requirement<br>`domain.ldap_channel_binding`<br>`ldap_channel_binding_requirement` | AD snapshot | Verified in the lab<br>2026-12-18, round 4<br>With no channel binding setting on either controller running build 20348, Home applied the default of never and failed the LDAP channel binding check. | — |
| Unprotected LDAP binds | LDAP audit<br>`ad.infrastructure`, `events.journal`<br>Events 2887, 2889<br>2887 in the journal, 2889 in the LDAP audit. | Other DC logs | Verified in the lab<br>2026-12-15<br>An unprotected LDAP bind generated event 2889, which appeared in the SLI event journal. | — |
| Missing or invalid LDAP channel binding | LDAP audit<br>`ad.infrastructure`<br>Events 3039, 3074, 3075 | Other DC logs | In product, unverified | — |
| SMB signing not required | Group policies<br>`ad.gpo.v2`<br>`RequireSecuritySignature` | AD snapshot | Partial | GPO values only. No check of effective SMB signing on each host. |
| DC fails to advertise its services | Controller advertising<br>`dc.advertising`<br>`advertising_state` | AD snapshot | In product, unverified | — |
| DC connectivity failure | Controller connectivity<br>`dc.connectivity`<br>`connectivity_state` | AD snapshot | In product, unverified | — |
| Required DC service unavailable | Required services<br>`dc.services`<br>`services_state` | AD snapshot | In product, unverified | — |
| SYSVOL unavailable | Group Policy share<br>`dc.sysvol`<br>`sysvol_state` | AD snapshot | In product, unverified | — |
| NETLOGON unavailable | Sign-in scripts share<br>`dc.netlogon`<br>`netlogon_state` | AD snapshot | In product, unverified | — |
| DC DNS failure | DNS<br>`dc.dns`<br>`dns_state` | AD snapshot | Verified in the lab<br>2026-12-18<br>The AD snapshot recorded a DNS failure on a controller, and the DNS check failed in the domain score on Home. | — |
| DC replication failure | Replication state<br>`dc.replication`<br>`replication_state` | AD snapshot | Partial | This check only identifies domains with one DC. Link checks show failures. |
| Unhealthy replication link | Replication state<br>`replication.state`<br>`replication_state` | AD snapshot | In product, unverified | — |
| Last replication failed | Last replication result code<br>`replication.result_code`<br>`last_replication_result` | AD snapshot | In product, unverified | — |
| Repeated replication failures | Consecutive replication failures<br>`replication.consecutive_failures`<br>`consecutive_failure_count` | AD snapshot | In product, unverified | — |
| Replication overdue | Last successful replication freshness<br>`replication.last_success_freshness`<br>`last_replication_success_utc` | AD snapshot | In product, unverified | — |
| Low domain functional level | Domain functional level<br>`domain.functional_level`<br>`domain_mode` | AD snapshot | In product, unverified | — |
| Low forest functional level | Forest functional level<br>`forest.functional_level`<br>`forest_mode` | AD snapshot | In product, unverified | — |
| Short passwords allowed | Minimum password length<br>`password.minimum_length`<br>`password_min_length` | AD snapshot | In product, unverified | — |
| Passwords can be reused too soon | Password history<br>`password.history_length`<br>`password_history_length` | AD snapshot | In product, unverified | — |
| Password can be changed too soon | Minimum password age<br>`password.minimum_age`<br>`password_min_age` | AD snapshot | In product, unverified | — |
| Passwords can remain valid too long | Maximum password age<br>`password.maximum_age`<br>`password_max_age` | AD snapshot | In product, unverified | — |
| Weak password complexity requirements | Password complexity<br>`password.properties`<br>`password_properties` | AD snapshot | In product, unverified | — |
| Account lockout too short | Lockout duration<br>`password.lockout_duration`<br>`lockout_duration` | AD snapshot | In product, unverified | — |
| Failure counter resets too soon | Reset lockout counter after<br>`password.lockout_observation_window`<br>`lockout_observation_window` | AD snapshot | In product, unverified | — |
| Weak or disabled account lockout | Lockout threshold<br>`password.lockout_threshold`, `ad_hardening.lockout_threshold`<br>`lockout_threshold` | AD snapshot | In product, unverified | — |
| Users can join computers to the domain | Users can create computer accounts<br>`ad_hardening.machine_account_quota`, `domain.machine_account_quota`<br>`ms-DS-MachineAccountQuota` | AD snapshot | In product, unverified | — |
| Unsupported DC operating system | Controller operating system<br>`dc.operating_system`, `dc.operating_system_version`<br>`operating_system`, `operating_system_version` | AD snapshot | In product, unverified | — |
| AD Recycle Bin disabled | Active Directory Recycle Bin<br>`domain.recycle_bin`<br>`recycle_bin_enabled` | AD snapshot | Partial | State shown without an enforced requirement. |
| Unsafe domain trust settings | Trust direction<br>`trust.direction`, `trust.type`, `trust.attributes`<br>`trust_direction`, `trust_type`, `trust_attributes` | AD snapshot | Partial | Direction, type and flags are shown without a safety verdict. |
| DC update sequence number rolled back | Replication<br>`ad.infrastructure`<br>Events 2095 | Other DC logs | In product, unverified | — |
| Lingering objects or excessive replication delay | Replication<br>`ad.infrastructure`<br>Events 1988, 2042 | Other DC logs | In product, unverified | — |
| Replication partner DNS lookup failed | Replication<br>`ad.infrastructure`<br>Events 2087, 2088 | Other DC logs | In product, unverified | — |
| DFS replication paused or stopped | Replication<br>`ad.infrastructure`<br>Events 4012, 2213 | Other DC logs | In product, unverified | — |

## Users and computers

| Threat | How SLI sees it | Data needed | Status | Gap |
| --- | --- | --- | --- | --- |
| Enabled user inactive for over 90 days | Enabled account inactive over 90 days<br>`users.inactive_enabled`, `user.inactive_threshold`<br>`lastLogonTimestamp`, `userAccountControl` | AD snapshot | In product, unverified | — |
| Inactive or disabled privileged account | Disabled or inactive privileged account<br>`users.inactive_privileged`, `ad_hardening.inactive_privileged`<br>`lastLogonTimestamp`, `userAccountControl`, `member` | AD snapshot | Verified in the lab<br>2026-12-19, round 13<br>The AD check identified a disabled privileged account. | — |
| Password stored with reversible encryption | Reversible password encryption<br>`users.reversible_password`<br>`userAccountControl` | AD snapshot | Verified in the lab<br>2026-12-19, round 13<br>The AD check identified the account with reversible password encryption enabled. | — |
| Account does not require a password | Password not required<br>`users.password_not_required`, `user.password_not_required`<br>`userAccountControl` | AD snapshot | Verified in the lab<br>2026-12-19, round 13<br>The AD check identified the account that did not require a password. | — |
| Account locked out | Locked accounts<br>`users.locked_out`, `user.locked_out`<br>`lockoutTime` | AD snapshot | In product, unverified | — |
| Password unchanged for over a year | Password older than one year<br>`users.old_password`, `user.password_age`<br>`pwdLastSet` | AD snapshot | In product, unverified | — |
| Password never expires | Non-expiring password<br>`users.password_never_expires`, `user.password_never_expires`<br>`userAccountControl` | AD snapshot | Verified in the lab<br>2026-12-19, round 13<br>The AD check identified the account whose password never expires. | — |
| Privileged password never expires | Non-expiring privileged password<br>`users.privileged_password_never_expires`, `ad_hardening.privileged_nonexpiring`, `user.privileged_password_never_expires`<br>`userAccountControl`, `member` | AD snapshot | In product, unverified | — |
| Too many administrators | Administrative groups have too many members<br>`ad_hardening.admin_group_size`<br>`member` | AD snapshot | In product, unverified | — |
| Service name on a user account | User accounts with SPNs<br>`ad_hardening.spn_users`<br>`servicePrincipalName` | AD snapshot | In product, unverified | — |
| Service name on a privileged account | SPN on a privileged account<br>`users.spn_privileged`, `user.spn_privileged`<br>`servicePrincipalName`, `member` | AD snapshot | Verified in the lab<br>2026-12-19, round 13<br>The AD check found an SPN on a Domain Admins member. | — |
| Service account supports RC4 without AES | Accounts with weak Kerberos encryption risk<br>`ad_hardening.rc4`<br>`msDS-SupportedEncryptionTypes`, `servicePrincipalName` | AD snapshot | In product, unverified | — |
| Service password overdue for rotation | Service account passwords have not been rotated<br>`ad_hardening.old_service_password`, `user.spn_old_password`<br>`servicePrincipalName`, `pwdLastSet` | AD snapshot | In product, unverified | — |
| Computer runs an unsupported OS | OS outside Microsoft support<br>`computers.unsupported_os`, `computer.unsupported_os`<br>`operatingSystem`, `operatingSystemVersion` | AD snapshot | In product, unverified | — |
| Computer recently joined the domain | New domain computers<br>`computers.new_computer`<br>`whenCreated` | AD snapshot | In product, unverified | — |
| Local administrator password overdue for rotation | LAPS password overdue<br>`computers.laps`, `computer.laps_expired`<br>`msLAPS-PasswordExpirationTime`, `ms-Mcs-AdmPwdExpirationTime` | AD snapshot | In product, unverified | — |
| No LAPS expiry metadata | Review LAPS deployment<br>`ad_hardening.laps`<br>`msLAPS-PasswordExpirationTime`, `ms-Mcs-AdmPwdExpirationTime` | AD snapshot | In product, unverified | — |
| Enabled computer without an SLI agent | Enabled computers without an SLI agent<br>`computers.no_sli_agent`<br>`userAccountControl`, `sli_agent` | AD snapshot | Verified in the lab<br>2026-12-19<br>Of 43 enabled computers in the AD snapshot, only one matched an agent and the Computers check flagged the other 42. | — |
| Enabled computer inactive for over 90 days | Enabled computer inactive over 90 days<br>`computers.inactive_enabled`, `computer.stale_activity`<br>`lastLogonTimestamp`, `userAccountControl` | AD snapshot | In product, unverified | — |
| Computer password older than 60 days | Machine password older than 60 days<br>`computers.old_machine_password`<br>`pwdLastSet` | AD snapshot | In product, unverified | — |
| Password expired | Expired password<br>`user.password_expired`<br>`msDS-UserPasswordExpiryTimeComputed` | AD snapshot | In product, unverified | — |
| DES-only encryption or sensitive delegation and password flags | Account flags<br>`user.sensitive_uac_flag`<br>`userAccountControl` | AD snapshot | In product, unverified | — |
| Duplicate service names | SPN collisions<br>`ad.infrastructure`<br>`servicePrincipalName` | AD snapshot | In product, unverified | — |
| New Account Named Like ANONYMOUS LOGON<br>T1136.001, T1136.002 | New Account Named Like ANONYMOUS LOGON<br>Sigma `1bbf25b9-8038-4154-a50b-118f2a32be27`<br>Events 4720 | DC Security | In product, unverified | — |

## File servers and recovery

| Threat | How SLI sees it | Data needed | Status | Gap |
| --- | --- | --- | --- | --- |
| File access and changes on a DC share | File actions<br>`file-audit.actions`<br>Events 4656, 4663, 4658, 4660, 5145 | File server | Verified in the lab<br>2026-12-18, round 7<br>Full file audit lifecycle on a DC. | — |
| File permissions changed<br>T1222.001 | Permission changes<br>`file-audit.permission-changes`<br>Events 4670 | File server | Verified in the lab<br>2026-12-18, round 7<br>Granting and revoking read access to a file produced two 4670 events, both listed in the Permission changes report. | — |
| Everyone can write to a folder | Write permissions granted to a broad group<br>`qw.file-acl-broad-write`<br>`DACL` | File server | In product, unverified | — |
| Decoy file accessed | Decoy file touched<br>`qw.file-decoy`<br>Events 4663 | File server | In product, unverified | — |
| Mass file reads or access checks<br>T1039 | Mass file reads or read access checks<br>`qw.mass-file-read`<br>Events 4663 | File server | In product, unverified | — |
| Mass file changes or deletions<br>T1486 | Mass file changes<br>`qw.file-ransom`<br>Events 4663, 4660<br>Volume alone cannot confirm encryption. | File server | In product, unverified | — |
| Rapid mass file changes<br>T1486 | Rapid mass file changes<br>`qw.file-ransom-fast`<br>Events 4663, 4660 | File server | In product, unverified | — |
| Commands to delete backups or disable recovery<br>T1490 | Ransomware preparation detected<br>`qw.ransom-precursor`<br>Events 4688, 4104 | DC Security, Other DC logs | In product, unverified | — |
| Network share added, changed or deleted | File actions<br>`file-audit.actions`<br>Events 5142, 5143, 5144 | File server | In product, unverified | — |
| File audit settings changed | File actions<br>`file-audit.actions`<br>Events 4907 | File server | In product, unverified | — |
| SMB service name check failed | SMB service name check failure (5168)<br>`file-audit.actions`<br>Events 5168 | File server | In product, unverified | — |
| File access denied | Access denials<br>`file-audit.access-denials`<br>Events 4656, 5145 | File server | In product, unverified | — |
| File access outside working hours | Out of hours<br>`file-audit.out-of-hours`<br>Events 4663 | File server | In product, unverified | — |

## Processes, services and workstations

| Threat | How SLI sees it | Data needed | Status | Gap |
| --- | --- | --- | --- | --- |
| Possible LSASS memory dump<br>T1003.001 | Possible LSASS memory dump attempt<br>Sigma `ffa6861c-4461-4f59-8a41-578c39f3f23e`<br>Events 4688 | DC Security, Workstation | Partial | Sigma checks command-line keywords. Workstation hits do not confirm memory access. |
| Credential theft tools on workstations<br>T1003 | Suspicious process launch<br>`C04`<br>Sigma `ffa6861c-4461-4f59-8a41-578c39f3f23e`<br>Events 4688 | Workstation | Partial | Suspicious paths and LSASS keywords only. No general tool identification. |
| Scheduled task command running as SYSTEM<br>T1053.005 | Possible scheduled task creation or change as SYSTEM<br>Sigma `89ca78fd-b37c-4310-b3d3-81a023f83936`<br>Events 4688 | DC Security, Workstation | In product, unverified | — |
| PowerShell changes Defender settings<br>T1685 | Tamper Windows Defender - ScriptBlockLogging<br>Sigma `14c71865-6cd3-44ae-adaa-1db923fae5f2`<br>Events 4104 | Other DC logs | In product, unverified | — |
| Hidden local user created<br>T1136.001 | Hidden Local User Creation<br>Sigma `7b449a5e-1db5-4dd0-a2dc-4e3a67282538`<br>Events 4720 | DC Security | In product, unverified | — |
| Dollar sign added to an account name<br>T1036 | New or Renamed User Account with '$' Character<br>Sigma `cfeed607-6aa4-4bbd-9627-b637deb723c8`<br>Events 4720, 4781 | DC Security | In product, unverified | — |
| Suspicious scheduled task<br>T1053.005 | Suspicious Scheduled Task Creation<br>Sigma `3a734d25-df5c-4b99-8034-af1ddb5883a4`<br>Events 4698 | DC Security | In product, unverified | — |
| Addition to local administrators<br>T1098.007 | User Added to Local Administrator Group<br>Sigma `c265cf08-3f99-46c1-8d59-328247057d57`<br>Events 4732 | DC Security | In product, unverified | — |
| Suspicious service installation<br>T1543.003 | Suspicious Service Installation<br>Sigma `1d61f71d-59d2-479e-9562-4ff5f4ead16b`<br>Events 7045 | Other DC logs | In product, unverified | — |
| PsExec service installation<br>T1569.002 | PsExec Service Installation<br>Sigma `42c575ea-e41e-41f1-b248-8093c3e82a28`<br>Events 7045 | Other DC logs | In product, unverified | — |
| Boot configuration changed | Boot configuration modified (BCD)<br>`boot_config_changed`<br>Events 4826 | Workstation | In product, unverified | — |
| Code integrity check failed | Code integrity verification failed<br>`code_integrity_failure`<br>Events 5038 | Workstation | In product, unverified | — |
| Device installation blocked | PnP / USB device installation restricted<br>`pnp_device_blocked`<br>Events 6423 | Workstation | In product, unverified | — |
| Outlook uses legacy authentication | Legacy Outlook NTLM / Basic auth detected<br>`outlook_ntlm_auth`<br>Events 4020, 4021 | Workstation | In product, unverified | — |
| Insecure SMB connection rejected | SMB client insecure connection rejected<br>`smb_client_rejected`<br>Events 31017 | Workstation | In product, unverified | — |
| Audited folder access or permission change | Audited folder access or ACL change<br>`folder_audit_access`<br>Events 4660, 4663, 4670 | Workstation | Partial | The workstation report showed file access and permission changes, but SLI lost deletion event 4660 when it arrived in a different batch from event 4663. |
| Defender disabled or changed | Windows Defender protection disabled or modified<br>`defender_tampered`<br>Events 5001, 5007, 5010, 5012 | Workstation | In product, unverified | — |
| Process launched from an unusual path | Process launch in user profile or non-standard path<br>`C04`<br>`suspicious_process`<br>Events 4688<br>The Threats tab groups by event ID. Check C04 evaluates the path. | Workstation | In product, unverified | — |
| New local administrator | Member added to local privileged group<br>`qw.workstation-local-admin`<br>`C02`<br>`local_admin_added`<br>Events 4732<br>The Threats tab groups by event ID. Check C02 evaluates membership. | Workstation | In product, unverified | — |
| New workstation service | New Windows service installed<br>`C05`<br>`service_installed`<br>Events 7045, 4697 | Workstation | In product, unverified | — |
| Endpoint protection disabled | Protection disabled<br>`C01`<br>`antivirus_enabled`, `real_time_protection_enabled` | Workstation | In product, unverified | — |
| Repeated password failures on a workstation<br>T1110.001 | Repeated password failures on a workstation<br>`C03`<br>Events 4625 | Workstation | In product, unverified | — |
| Workstation scheduled task changed<br>T1053.005 | New service or scheduled task<br>`security.scheduled_task_created`<br>`C05`<br>Events 4698, 4699, 4700, 4701, 4702 | Workstation | In product, unverified | — |
| New removable device | New removable media<br>`C06`<br>Events 6416, 400, 410, 420, 2003, 2100, 2101 | Workstation | In product, unverified | — |
| Logon outside allowed hours | Sign-in outside policy<br>`C07`<br>Events 4624 | Workstation | In product, unverified | — |
| Protection data older than a day | Protection data older than one day<br>`C09`<br>`observed_at` | Workstation | In product, unverified | — |
| Server stopped reporting | Server not reporting<br>`C08`<br>`heartbeat` | Workstation | Partial | Report option present. No dedicated finding producer identified. |
| Workstation stopped reporting | Workstation not reporting<br>`C10`<br>`heartbeat` | Workstation | Partial | Report option present. No dedicated finding producer identified. |
| Remote desktop sessions<br>T1021.001 | Remote sessions<br>`workstations.overview`<br>Events 4624, 4778, 4779 | Workstation | Partial | Sessions or process names are visible. No check for authorization. |
| Remote share access<br>T1021.002 | Remote sessions<br>`workstations.overview`<br>Events 5140, 5145 | Workstation | Partial | Sessions or process names are visible. No check for authorization. |
| Remote administration tools<br>T1219 | Remote sessions<br>`workstations.overview`<br>Events 4688 | Workstation | Partial | Sessions or process names are visible. No check for authorization. |
| Remote management via WinRM<br>T1021.006 | Remote sessions<br>`workstations.overview`<br>Events 4688 | Workstation | Partial | Host process name only. No check for authorization. |
| Service Installation with Signs of smbexec.py<br>T1021.002, T1569.002 | Service Installation with Signs of smbexec.py<br>Sigma `52a85084-6989-40c3-8f32-091e12e13f09`<br>Events 7045 | Other DC logs | In product, unverified | — |
| KrbRelayUp Service Installation on a Domain Controller<br>T1543 | KrbRelayUp Service Installation on a Domain Controller<br>Sigma `e97d9903-53b2-41fc-8cb9-889ed4093e80`<br>Events 7045 | Other DC logs | In product, unverified | — |
| Service Linked to Credential Dumping Tools<br>T1003.001, T1003.002, T1003.004, T1003.005, T1003.006, T1569.002 | Service Linked to Credential Dumping Tools<br>Sigma `4976aa50-8f41-45c6-8b15-ab3fc10e79ed`<br>Events 7045 | Other DC logs | In product, unverified | — |
| PowerShell Installed as a Service<br>T1569.002 | PowerShell Installed as a Service<br>Sigma `a2e5019d-a658-4c6a-92bf-7197b54e2cae`<br>Events 7045 | Other DC logs | In product, unverified | — |
| CSExec Service Installation<br>T1569.002 | CSExec Service Installation<br>Sigma `a27e5fa9-c35e-4e3d-b7e0-1ce2af66ad12`<br>Events 7045 | Other DC logs | In product, unverified | — |
| Service Installation with Signs of Sliver<br>T1543.003, T1569.002 | Service Installation with Signs of Sliver<br>Sigma `31c51af6-e7aa-4da7-84d4-8f32cc580af2`<br>Events 7045 | Other DC logs | In product, unverified | — |
| RTCore64 Driver Service Installation | RTCore64 Driver Service Installation<br>Sigma `91c49341-e2ef-40c0-ac45-49ec5c3fe26c`<br>Events 7045 | Other DC logs | In product, unverified | — |
| Service Installed from an Unusual Location<br>T1543.003 | Service Installed from an Unusual Location<br>Sigma `5e993621-67d4-488a-b9ae-b420d08b96cb`<br>Events 7045 | Other DC logs | In product, unverified | — |
| Service Installed with a Suspicious Script Command<br>T1543.003 | Service Installed with a Suspicious Script Command<br>Sigma `70f00d10-60b2-4f34-b9a0-dc3df3fe762a`<br>Events 7045 | Other DC logs | In product, unverified | — |
| Signs of Mimikatz in PowerShell<br>T1003 | Signs of Mimikatz in PowerShell<br>Sigma `189e3b02-82b2-4b90-9662-411eb64486d4`<br>Events 4104 | Other DC logs | In product, unverified | — |
| Signs of an AMSI Bypass in PowerShell<br>T1685 | Signs of an AMSI Bypass in PowerShell<br>Sigma `e0d6c087-2d1c-47fd-8799-3904103c5a98`<br>Events 4104 | Other DC logs | In product, unverified | — |
| PowerShell Command to Delete Shadow Copies<br>T1490 | PowerShell Command to Delete Shadow Copies<br>Sigma `c1337eb8-921a-4b59-855b-4ba188ddcc42`<br>Events 4104 | Other DC logs | In product, unverified | — |
| PowerShell Command to Add Defender Exclusions<br>T1685, T1059 | PowerShell Command to Add Defender Exclusions<br>Sigma `c1344fa2-323b-4d2e-9176-84b4d4821c88`<br>Events 4104 | Other DC logs | In product, unverified | — |

Generated from [config/threat_catalog.json](../config/threat_catalog.json) · `python tools/threat_catalog.py`
