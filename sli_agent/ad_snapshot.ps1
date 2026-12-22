# SPDX-License-Identifier: Apache-2.0
# Service credentials only. Policy is data on stdin, never executable code.
param($Policy, [string]$LocalDc, [string]$LocalHost)

$captureStage = 'setup'
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Add-Type -AssemblyName System.DirectoryServices
if ($null -eq $Policy) {
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    [Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
    $Policy = [Console]::In.ReadToEnd() | ConvertFrom-Json
}
$auth = [DirectoryServices.AuthenticationTypes]::Secure -bor
    [DirectoryServices.AuthenticationTypes]::Signing -bor [DirectoryServices.AuthenticationTypes]::Sealing
$timeout = [TimeSpan]::FromSeconds([Math]::Min(30, [int]$policy.capture_seconds))
$objects = [Collections.Generic.List[object]]::new()
$surveys = [Collections.Generic.List[object]]::new()
$states = @{}
$limit = [int]$policy.max_objects
$clock = [Diagnostics.Stopwatch]::StartNew()
$attributes = @($policy.ldap_attributes)
$server = if (@($policy.dc).Count) { [string]$policy.dc[0] } elseif ($LocalDc) { $LocalDc } else { [string]$policy.domain_dns }

function New-Entry([string]$Dc, [string]$Dn) {
    if ($Dc -notmatch '^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$') { throw 'agent_ad_endpoint_invalid' }
    $entry = [DirectoryServices.DirectoryEntry]::new(('LDAP://' + $Dc + '/' + $Dn))
    if ($Dc -ieq $LocalDc) { $auth = $auth -bor [DirectoryServices.AuthenticationTypes]::ServerBind }
    $entry.PSBase.AuthenticationType = $auth
    return $entry
}

function Convert-Value([string]$Name, $Value) {
    if ($Name -eq 'msds-allowedtoactonbehalfofotheridentity') {
        # Only a digest and bounded allow-ACE trustees leave this process.
        # This is configured delegation evidence, not an effective ACL check.
        $result = @{ present = $true; status = 'parse_error'; sids = $null; descriptor_sha256 = $null }
        try {
            if ($Value -isnot [byte[]] -or $Value.Length -eq 0) { return $result }
            $sha = [Security.Cryptography.SHA256]::Create()
            try { $result.descriptor_sha256 = ([BitConverter]::ToString($sha.ComputeHash($Value))).Replace('-', '').ToLowerInvariant() }
            finally { $sha.Dispose() }
            $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new([byte[]]$Value, 0)
            if ($null -eq $descriptor.DiscretionaryAcl) { return $result }
            $sids = [Collections.Generic.List[string]]::new()
            $result.status = 'observed'
            foreach ($ace in $descriptor.DiscretionaryAcl) {
                # Denies, callback/object ACEs and inheritance need a full ACL
                # evaluation. Never report their omission as a complete list.
                if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.IsCallback -or
                    [string]$ace.AceQualifier -ne 'AccessAllowed' -or [int]$ace.AceFlags -ne 0) {
                    $result.status = 'partial'; continue
                }
                # RBCD checks the control-access right (or generic all).
                if (($ace.AccessMask -band 0x100) -eq 0 -and ($ace.AccessMask -band 0x10000000) -eq 0) { continue }
                if ($sids.Count -ge 256) { $result.status = 'partial'; break }
                $sids.Add($ace.SecurityIdentifier.Value)
            }
            $result.sids = @($sids | Sort-Object -Unique)
        } catch { $result.status = 'parse_error'; $result.sids = $null }
        return $result
    }
    if ($Name -in 'objectguid','invocationid') { return [Guid]::new([byte[]]$Value).ToString() }
    if ($Name -in @('objectsid', 'sidhistory')) { return [Security.Principal.SecurityIdentifier]::new([byte[]]$Value, 0).Value }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString('o') }
    if ($Value -is [byte[]]) { return $null } # No arbitrary binary fields.
    if ($Value -is [string] -or $Value -is [ValueType]) { return $Value }
    # ADSI large integers on DirectoryEntry (SearchResult supplies Int64).
    if ($null -ne $Value.PSObject.Properties['HighPart']) {
        return ([long]$Value.HighPart -shl 32) -bor ([long]$Value.LowPart -band 0xffffffffL)
    }
    return $null
}

# Resolve only the three broad trustees. Never send the descriptor or other SIDs.
function Read-TemplateRights([byte[]]$Bytes) {
    $sd = [Security.AccessControl.RawSecurityDescriptor]::new($Bytes, 0)
    $trustees = @{
        'S-1-1-0' = 'Everyone'
        'S-1-5-11' = 'Authenticated Users'
        ($policy.domain_sid + '-513') = 'Domain Users'
    }
    $enroll = [Collections.Generic.List[string]]::new()
    $write = [Collections.Generic.List[string]]::new()
    if ($sd.Owner -and $trustees.ContainsKey($sd.Owner.Value)) { $write.Add($trustees[$sd.Owner.Value]) }
    if ($null -eq $sd.DiscretionaryAcl) {
        # A null DACL grants full access. An empty DACL does not.
        $enroll.Add('Everyone')
        $write.Add('Everyone')
    } else {
        $denied = @{}
        foreach ($ace in $sd.DiscretionaryAcl) {
            if ($ace -isnot [Security.AccessControl.QualifiedAce] -or ([int]$ace.AceFlags -band 8)) { continue }
            $sid = $ace.SecurityIdentifier.Value
            if (!$trustees.ContainsKey($sid)) { continue }
            $mask = $ace.AccessMask
            if ($mask -band 0x10000000) { $mask = $mask -bor 0xf01ff } # GenericAll
            if ($mask -band 0x40000000) { $mask = $mask -bor 0x20 } # GenericWrite
            $scope = [Guid]::Empty
            if ($ace -is [Security.AccessControl.ObjectAce] -and ([int]$ace.ObjectAceFlags -band 1)) {
                $scope = $ace.ObjectAceType
            }
            # Enroll is a specific control-access right. Autoenroll alone is insufficient.
            if ($scope -ne [Guid]::Empty -and $scope -ne [Guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55') {
                $mask = $mask -band (-bnot 0x100)
            }
            if ([string]$ace.AceQualifier -eq 'AccessDenied') {
                foreach ($target in $trustees.Keys) {
                    if ($target -ne $sid -and $sid -ne 'S-1-1-0' -and
                        !($sid -eq 'S-1-5-11' -and $target -eq ($policy.domain_sid + '-513'))) { continue }
                    $denied[$target] = [int]$denied[$target] -bor ($mask -band (-bnot 0x20))
                    $key = "$target/$scope"
                    $denied[$key] = [int]$denied[$key] -bor ($mask -band 0x20)
                }
            } elseif ([string]$ace.AceQualifier -eq 'AccessAllowed' -and !$ace.IsCallback) {
                $deny = [int]$denied[$sid] -bor [int]$denied["$sid/$scope"] -bor [int]$denied["$sid/$([Guid]::Empty)"]
                $mask = $mask -band (-bnot $deny)
                if ($mask -band 0x100) { $enroll.Add($trustees[$sid]) }
                if ($mask -band 0xc0020) { $write.Add($trustees[$sid]) } # WriteOwner, WriteDacl, WriteProperty
            }
        }
    }
    return @{ enroll = @($enroll | Sort-Object -Unique); write = @($write | Sort-Object -Unique) }
}

function Read-Properties($Properties, $Names = $attributes) {
    $result = @{}
    foreach ($name in $Properties.PropertyNames) {
        $lower = ([string]$name).ToLowerInvariant()
        if ($lower -match '^(certificatetemplates|pkiextendedkeyusage);range=') { throw 'agent_ad_pki_range_incomplete' }
        if ($lower -notin $Names -and $lower -notmatch '^member;range=\d+-(\d+|\*)$') { continue }
        if ($lower -eq 'ntsecuritydescriptor') {
            try { $result[$lower] = Read-TemplateRights $Properties[$name][0] }
            catch { $states['domain_posture'] = 'partial' }
            continue
        }
        # Operational XML is parsed locally into bounded replication fields;
        # raw XML must never leave the PowerShell process.
        if ($lower -in @('msds-replattributemetadata', 'msds-ncreplinboundneighbors')) { continue }
        $values = @($Properties[$name] | ForEach-Object { Convert-Value $lower $_ })
        if ($lower -in @('certificatetemplates', 'pkiextendedkeyusage', 'member', 'memberof', 'serviceprincipalname', 'sidhistory', 'proxyaddresses',
                         'othertelephone', 'msds-allowedtodelegateto', 'objectclass', 'msds-hasmasterncs', 'msds-enabledfeature') -or
            $lower.StartsWith('member;range=')) { $result[$lower] = $values }
        elseif ($values.Count) { $result[$lower] = $values[0] }
    }
    return $result
}

function Search-Rows([string]$Dc, [string]$Base, [string]$Filter, [string[]]$Names, [bool]$BaseOnly = $false) {
    $entry = New-Entry $Dc $Base
    $searcher = [DirectoryServices.DirectorySearcher]::new($entry)
    $results = $null
    try {
        $searcher.Filter = $Filter
        $searcher.PageSize = 500
        $searcher.SizeLimit = $limit + 1
        $searcher.ServerTimeLimit = $timeout
        $searcher.ClientTimeout = $timeout
        $searcher.ReferralChasing = [DirectoryServices.ReferralChasingOption]::None
        if ($BaseOnly) { $searcher.SearchScope = [DirectoryServices.SearchScope]::Base }
        if ('ntsecuritydescriptor' -in $Names) {
            $searcher.SecurityMasks = [DirectoryServices.SecurityMasks]::Owner -bor [DirectoryServices.SecurityMasks]::Dacl
        }
        [void]$searcher.PropertiesToLoad.AddRange($Names)
        $results = $searcher.FindAll()
        $allowed = if ('invocationid' -in $Names -or 'ntsecuritydescriptor' -in $Names -or 'certificatetemplates' -in $Names) { $Names } else { $attributes }
        foreach ($row in $results) { Read-Properties $row.Properties $allowed }
        if ($results.Count -gt $limit) { throw 'agent_ad_size_limit' }
    } finally {
        if ($null -ne $results) { $results.Dispose() }
        $searcher.Dispose()
        $entry.PSBase.Dispose()
    }
}

function Complete-Members($Properties) {
    $ranges = @($Properties.Keys | Where-Object { $_ -like 'member;range=*' })
    if (-not $ranges.Count) { return }
    $entry = New-Entry $server ([string]$Properties.distinguishedname)
    try {
        $current = [string]$ranges[0]
        $count = @($Properties[$current]).Count
        while ($current -notmatch '-\*$') {
            $match = [regex]::Match($current, '^member;range=(\d+)-(\d+)$')
            if (-not $match.Success) { throw 'agent_ad_member_range_invalid' }
            $start = [int]$match.Groups[2].Value + 1
            $requested = 'member;range=' + $start + '-' + ($start + 1499)
            $entry.PSBase.RefreshCache(@($requested))
            $returned = @($entry.PSBase.Properties.PropertyNames | Where-Object { $_ -match ('^member;range=' + $start + '-(\d+|\*)$') })
            if ($returned.Count -ne 1) { throw 'agent_ad_member_range_invalid' }
            $current = [string]$returned[0]
            $values = @($entry.PSBase.Properties[$current] | ForEach-Object { [string]$_ })
            $Properties[$current] = $values
            $count += $values.Count
            if ($count -gt $limit) { throw 'agent_ad_size_limit' }
        }
    } finally { $entry.PSBase.Dispose() }
}

function Collect([string]$Base, [string]$Filter, [string]$Kind, [string]$Section) {
    try {
        $names = $attributes
        if ($Kind -eq 'domain_controller') { $names = $attributes + 'invocationid' }
        foreach ($properties in @(Search-Rows $server $Base $Filter $names)) {
            if ($objects.Count -ge $limit) { throw 'agent_ad_size_limit' }
            if ($Kind -eq 'ad_group') {
                try { Complete-Members $properties } catch { $states['directory_group_graph'] = 'partial' }
            }
            $objects.Add(@{ kind = $Kind; properties = $properties })
        }
    } catch { $states[$Section] = 'partial' }
}

$healthDeadline = [int]$policy.capture_seconds - 6
function Test-HealthBudget {
    return $clock.Elapsed.TotalSeconds -lt $healthDeadline
}

function Read-LocalHealth($Checks) {
    $services = @{}
    try {
        foreach ($service in Get-Service) { $services[$service.Name] = [string]$service.Status }
        $required = @('NTDS', 'DNS', 'Netlogon', 'KDC', 'W32Time', 'DFSR')
        if (@($required | Where-Object { $services[$_] -ne 'Running' }).Count) { $Checks.services_state = 'failed' }
        else { $Checks.services_state = 'passed' }
    } catch { }
    try {
        $shares = @(Get-SmbShare | ForEach-Object { $_.Name })
        $Checks.netlogon_state = if ('NETLOGON' -in $shares) { 'passed' } else { 'failed' }
        if ('SYSVOL' -notin $shares) { $Checks.sysvol_state = 'failed'; return }
        $netlogon = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
        $ready = $netlogon.PSObject.Properties['SysVolReady']
        if ($null -eq $ready -or $ready.Value -notin @(0, 1)) { return }
        if ($ready.Value -eq 0) { $Checks.sysvol_state = 'failed'; return }
        if (-not (Test-HealthBudget)) { return }

        # SysVolReady is also the publication signal on legacy FRS domains.
        if ($services['NtFrs'] -eq 'Running' -and $services['DFSR'] -ne 'Running') {
            $Checks.sysvol_state = 'passed'
            return
        }
        $folders = @(Get-CimInstance -Namespace 'root\MicrosoftDFS' -ClassName DfsrReplicatedFolderInfo -OperationTimeoutSec 2 -Filter "ReplicatedFolderName = 'SYSVOL Share'")
        if ($folders.Count -eq 1 -and $folders[0].State -in @(0, 1, 2, 3, 4, 5)) {
            $Checks.sysvol_state = if ($folders[0].State -eq 4) { 'passed' } else { 'failed' }
        } elseif ($folders.Count -eq 0 -and $services['NtFrs'] -eq 'Running') {
            $Checks.sysvol_state = 'passed'
        }
    } catch { }
}

$localOnly = $null -ne $policy.PSObject.Properties['local_health_only'] -and $policy.local_health_only
$captureStage = 'ldap_root_dse'
$root = New-Entry $server 'RootDSE'
try {
    $root.PSBase.RefreshCache(@('defaultNamingContext', 'configurationNamingContext', 'schemaNamingContext', 'rootDomainNamingContext'))
    if ($localOnly) {
        $root.PSBase.RefreshCache(@('serverName', 'dnsHostName'))
        $serverDn = [string]$root.PSBase.Properties['serverName'][0]
        if ($root.PSBase.Properties['dnsHostName'][0] -ine $LocalHost) { throw 'agent_ad_endpoint_invalid' }
    }
    $domainNc = [string]$root.PSBase.Properties['defaultNamingContext'][0]
    $configNc = [string]$root.PSBase.Properties['configurationNamingContext'][0]
    $schemaNc = [string]$root.PSBase.Properties['schemaNamingContext'][0]
    $forestNc = [string]$root.PSBase.Properties['rootDomainNamingContext'][0]
} finally { $root.PSBase.Dispose() }
$captureStage = 'ldap_domain'
$domainRows = @(Search-Rows $server $domainNc '(objectClass=domainDNS)' $attributes $true)
if ($localOnly) {
    # Follow this DC's own server reference, without enumerating the domain.
    $servers = @(Search-Rows $server $serverDn '(objectClass=server)' @('serverreference') $true)
    if ($servers.Count -ne 1 -or -not $servers[0]['serverreference']) { throw 'agent_ad_endpoint_invalid' }
    $computer = @(Search-Rows $server $servers[0]['serverreference'] '(objectClass=computer)' @('objectguid','dnshostname') $true)
    if ($domainRows.Count -ne 1 -or -not $domainRows[0]['objectsid'] -or $computer.Count -ne 1 -or
        -not $computer[0]['objectguid'] -or $computer[0]['dnshostname'] -ine $LocalHost) {
        throw 'agent_ad_endpoint_invalid'
    }
    $checks = @{ services_state = $null; sysvol_state = $null; netlogon_state = $null }
    Read-LocalHealth $checks
    @{ domain_sid = $domainRows[0].objectsid; dc_id = $computer[0].objectguid; host = $LocalHost;
       checked_at = [DateTime]::UtcNow.ToString('o'); checks = $checks } | ConvertTo-Json -Depth 3 -Compress
    return
}
if ($domainRows.Count -ne 1 -or $domainRows[0]['objectsid'] -ne $policy.domain_sid) {
    $captureStage = 'domain_mismatch'
    throw 'agent_ad_domain_mismatch'
}
# Validate both domain identities, including a service bound to another forest.
$domainDns = ($domainNc -split ',' | ForEach-Object { $_ -replace '^DC=', '' }) -join '.'
if ($domainDns -ne $policy.domain_dns) {
    $captureStage = 'domain_mismatch'
    throw 'agent_ad_domain_mismatch'
}
$domain = @{ sid = $domainRows[0].objectsid; dns_name = $domainDns; default_nc = $domainNc;
             configuration_nc = $configNc; schema_nc = $schemaNc; forest_nc = $forestNc }
$captureStage = 'ldap_inventory'
$schemaAttributes = @{}
$metadataNames = @('mslaps-passwordexpirationtime', 'ms-mcs-admpwdexpirationtime', 'msds-allowedtoactonbehalfofotheridentity')
try {
    $schemaRows = @(Search-Rows $server $schemaNc '(&(objectClass=attributeSchema)(|(lDAPDisplayName=msLAPS-PasswordExpirationTime)(lDAPDisplayName=ms-Mcs-AdmPwdExpirationTime)(lDAPDisplayName=msDS-AllowedToActOnBehalfOfOtherIdentity)))' @('ldapdisplayname'))
    foreach ($name in $metadataNames) { $schemaAttributes[$name] = 'absent' }
    foreach ($row in $schemaRows) { $schemaAttributes[([string]$row.ldapdisplayname).ToLowerInvariant()] = 'present' }
} catch {
    foreach ($name in $metadataNames) { $schemaAttributes[$name] = 'not_evaluated' }
}
$objects.Add(@{ kind = 'domain'; properties = $domainRows[0] })
$bases = if (@($policy.search_bases).Count) { @($policy.search_bases) } else { @($domainNc) }
foreach ($base in $bases) {
    if ($base -ne $domainNc -and -not $base.EndsWith(',' + $domainNc, [StringComparison]::OrdinalIgnoreCase)) {
        $captureStage = 'scope_mismatch'
        throw 'agent_ad_search_base_invalid'
    }
    Collect $base '(|(&(objectCategory=person)(objectClass=user))(objectClass=msDS-ManagedServiceAccount)(objectClass=msDS-GroupManagedServiceAccount))' 'ad_user' 'directory_accounts'
    Collect $base '(&(objectCategory=computer)(!(objectClass=msDS-ManagedServiceAccount))(!(objectClass=msDS-GroupManagedServiceAccount)))' 'ad_computer' 'directory_accounts'
}
# Group resolution is domain-wide even when accounts have a narrower search base.
Collect $domainNc '(objectCategory=group)' 'ad_group' 'directory_group_graph'
Collect $domainNc '(objectClass=foreignSecurityPrincipal)' 'security_principal' 'directory_group_graph'
Collect $domainNc '(objectClass=organizationalUnit)' 'security_principal' 'domain_posture'
Collect $domainNc '(objectClass=trustedDomain)' 'domain_trust' 'domain_posture'
# The default password policy lives on the domain object. Fine-grained PSOs
# have their own GUIDs and policy fields, read without managed password secrets.
Collect $domainNc '(objectClass=msDS-PasswordSettings)' 'password_policy' 'domain_posture'
Collect ('CN=Sites,' + $configNc) '(objectClass=site)' 'security_principal' 'domain_posture'
Collect ('CN=Sites,' + $configNc) '(objectClass=nTDSDSA)' 'domain_controller' 'domain_health'
Collect ('CN=Sites,' + $configNc) '(objectClass=nTDSConnection)' 'replication_link' 'domain_health'
# FSMO owners on domain, RID manager, infrastructure, schema and partitions.
$fsmo = @{}
foreach ($spec in @(@('pdc_emulator', $domainNc), @('rid_master', ('CN=RID Manager$,CN=System,' + $domainNc)),
                    @('infrastructure_master', ('CN=Infrastructure,' + $domainNc)), @('schema_master', $schemaNc),
                    @('domain_naming_master', ('CN=Partitions,' + $configNc)))) {
    try {
        $rows = @(Search-Rows $server $spec[1] '(objectClass=*)' @('fsmoroleowner') $true)
        $ownerDn = [string]$rows[0]['fsmoroleowner']
        $serverDn = $ownerDn.Substring($ownerDn.IndexOf(',') + 1)
        $owners = @(Search-Rows $server $serverDn '(objectClass=server)' @('dnshostname') $true)
        if ($owners.Count -ne 1 -or -not $owners[0].ContainsKey('dnshostname')) { throw 'agent_ad_fsmo_unresolved' }
        $fsmo[$spec[0]] = $owners[0]['dnshostname']
    } catch { $states['domain_posture'] = 'partial' }
}
$collectHealth = 'ad_domain_health' -in $policy.families
$collectPosture = 'ad_domain_posture' -in $policy.families
# Read only the DACL. Resolve enterprise CA computers by exact DNS name in this domain.
function Read-PkiAcl([string]$base, [string]$filter, [DirectoryServices.SearchScope]$scope) {
    $entry = New-Entry $server $base
    $query = [DirectoryServices.DirectorySearcher]::new($entry)
    $results = $null
    try {
        $query.SearchScope = $scope
        $query.Filter = $filter
        $query.SecurityMasks = [DirectoryServices.SecurityMasks]::Dacl
        $query.ReferralChasing = [DirectoryServices.ReferralChasingOption]::None
        $query.ServerTimeLimit = $timeout
        $query.ClientTimeout = $timeout
        $query.SizeLimit = 256
        [void]$query.PropertiesToLoad.AddRange([string[]]@('name','dNSHostName','ntSecurityDescriptor'))
        $results = $query.FindAll()
        foreach ($result in $results) {
            $p = $result.Properties
            if ($p['ntsecuritydescriptor'].Count -eq 0) { continue }
            $label = [string]$p['name'][0]
            $dns = if ($p['dnshostname'].Count) { [string]$p['dnshostname'][0] }
            if ($base -eq $domainNc) { $label = $dns }
            if ($pki.Count -lt 256) {
                $pki.Add(@{ name = $label; acl = [Convert]::ToBase64String($p['ntsecuritydescriptor'][0]) })
            }
            if ($base -ne $domainNc -and $dns -match '^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$') {
                [void]$caHosts.Add($dns)
            }
        }
    } finally {
        if ($null -ne $results) { $results.Dispose() }
        $query.Dispose()
        $entry.PSBase.Dispose()
    }
}
$pki = [Collections.Generic.List[object]]::new()
if ($collectPosture) {
    $caHosts = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $pkiBase = 'CN=Public Key Services,CN=Services,' + $configNc
    foreach ($prefix in @('', 'CN=NTAuthCertificates,', 'CN=Enrollment Services,')) {
        try { Read-PkiAcl ($prefix + $pkiBase) '(objectClass=*)' 'Base' } catch { continue }
    }
    try { Read-PkiAcl ('CN=Enrollment Services,' + $pkiBase) '(objectClass=pKIEnrollmentService)' 'OneLevel' } catch {}
    foreach ($dnsName in $caHosts) {
        if ($pki.Count -ge 256) { break }
        try { Read-PkiAcl $domainNc ('(&(objectCategory=computer)(dNSHostName=' + $dnsName + '))') 'Subtree' } catch { continue }
    }
}
$templates = @()
$authorities = @()
if ($collectPosture) {
    try {
        $authorities = @(Search-Rows $server ('CN=Enrollment Services,' + $pkiBase) '(objectClass=pKIEnrollmentService)' @('cn', 'certificateTemplates'))
        $templates = @(Search-Rows $server ('CN=Certificate Templates,' + $pkiBase) '(objectClass=pKICertificateTemplate)' @(
            'objectGUID', 'cn', 'msPKI-Certificate-Name-Flag', 'msPKI-Enrollment-Flag',
            'pKIExtendedKeyUsage', 'msPKI-RA-Signature', 'nTSecurityDescriptor'))
    } catch {
        # Forests without AD CS may have no PKI containers (ERROR_DS_NO_SUCH_OBJECT).
        if ($_.Exception.GetBaseException().HResult -ne 0x80072030 -or $authorities.Count) {
            $states['domain_posture'] = 'partial'
        }
    }
}
$collectLogon = $null -ne $policy.expensive_flags.PSObject.Properties['exact_last_logon'] -and $policy.expensive_flags.exact_last_logon
$controllers = @()
$expectedDcIds = @()
$dcEnumerationComplete = $false
if ($collectHealth -or $collectPosture -or $collectLogon) {
    # Include writable and read-only DC computer accounts in the domain census.
    $controllers = @(Search-Rows $server $domainNc '(&(objectCategory=computer)(|(userAccountControl:1.2.840.113556.1.4.803:=8192)(userAccountControl:1.2.840.113556.1.4.803:=67108864)))' $attributes)
    $expectedDcIds = @($controllers | ForEach-Object { $_['objectguid'] } | Where-Object { $_ } | Sort-Object -Unique)
    $dcEnumerationComplete = $controllers.Count -gt 0 -and $controllers.Count -eq $expectedDcIds.Count
    if (-not $dcEnumerationComplete) { $states['domain_health'] = 'partial' }
}
$dcs = @(@($controllers | ForEach-Object { $_['dnshostname'] }) + @($policy.dc) | Where-Object { $_ } | Sort-Object -Unique)
if ($dcs.Count -gt 64) { throw 'agent_ad_dc_limit' }
$health = [Collections.Generic.List[object]]::new()
$replication = [Collections.Generic.List[object]]::new()
$ldapPosture = @{}
$dcMetadata = @{}
$hostByDn = @{}
$hostByInvocation = @{}
foreach ($controller in $controllers) {
    if ($controller['distinguishedname'] -and $controller['dnshostname'] -match '^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$') {
        $hostByDn[$controller['distinguishedname']] = $controller['dnshostname']
    }
}
foreach ($settings in @($objects | Where-Object { $_.kind -eq 'domain_controller' })) {
    try {
        $p = $settings.properties
        $invocation = $p['invocationid']
        $p.Remove('invocationid')
        $settingsDn = [string]$p.distinguishedname
        $parentDn = $settingsDn.Substring($settingsDn.IndexOf(',') + 1)
        $parents = @(Search-Rows $server $parentDn '(objectClass=server)' @('serverreference') $true)
        $computerDn = [string]$parents[0]['serverreference']
        if ($invocation -and $invocation -ne [Guid]::Empty.ToString() -and $hostByDn[$computerDn]) {
            $hostByInvocation[$invocation] = $hostByDn[$computerDn]
        }
        $siteDn = ($settingsDn -split ',CN=Sites,', 2)[0]
        $dcMetadata[$computerDn.ToLowerInvariant()] = @{
            site_name = ($siteDn -split ',CN=')[-1]
            is_global_catalog = $p.ContainsKey('options') -and (([int]$p.options -band 1) -ne 0)
            is_read_only = if ($p.ContainsKey('msds-isrodc')) { [bool]$p['msds-isrodc'] } else { $null }
        }
    } catch { $states['domain_health'] = 'partial' }
}
function Read-LdapPosture([string]$Dc) {
    $result = @{ dc = $Dc; channel_binding_status = 'unreadable' }
    $key = $null
    try {
        $key = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
        try {
            $signing = $key.GetValue('LDAPServerIntegrity')
            if ($signing -is [int]) {
                $result.ldap_signing_requirement = switch ($signing) {
                    1 { 'not_required' }
                    2 { 'require_signing' }
                }
            }
        } catch { }
        $name = 'LdapEnforceChannelBinding'
        if ($name -notin $key.GetValueNames()) {
            $result.channel_binding_status = 'absent'
            return $result
        }
        $result.channel_binding_type = $key.GetValueKind($name).ToString()
        if ($result.channel_binding_type -ne 'DWord') {
            $result.channel_binding_status = 'invalid_type'
            return $result
        }
        $binding = $key.GetValue($name)
        if ($binding -isnot [int]) { return $result }
        $result.channel_binding_value = $binding
        if ($binding -lt 0 -or $binding -gt 2) {
            $result.channel_binding_status = 'out_of_range'
            return $result
        }
        $result.channel_binding_status = 'present'
        $result.ldap_channel_binding_requirement = @('never', 'when_supported', 'always')[$binding]
    } catch { }
    finally { if ($null -ne $key) { $key.Dispose() } }
    return $result
}

function Invoke-DcLocator([string]$Dc) {
    $binary = Join-Path $env:SystemRoot 'System32\nltest.exe'
    if (-not [IO.File]::Exists($binary)) { return }
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $binary
    $info.Arguments = '/dsgetdc:' + $domainDns + ' /force /ds'
    if ($Dc -ine $LocalHost) { $info.Arguments = '/server:' + $Dc + ' ' + $info.Arguments }
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $info
    try {
        if (-not $process.Start()) { return }
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(5000)) {
            $process.Kill()
            return
        }
        return @{ code = $process.ExitCode; output = $stdout.Result + $stderr.Result }
    } catch { }
    finally { $process.Dispose() }
}

function Read-Advertising([string]$Dc) {
    $locator = Invoke-DcLocator $Dc
    if ($null -eq $locator) { return }
    if ($locator.code -eq 0) {
        # Parse only the DNS name on the controller line. The field caption is localized.
        $hostMatch = [regex]::Match($locator.output, '(?m)^[^\r\n:]+:\s*\\\\([a-zA-Z0-9.-]+)\s*$')
        if ($hostMatch.Success -and $hostMatch.Groups[1].Value.TrimEnd('.') -ieq $Dc) { return 'passed' }
    } elseif ($locator.output -match '\b1355\s+0x54b\b') {
        return 'failed'
    }
}

function Read-DcRootDse([string]$Dc) {
    if (-not ('System.DirectoryServices.Protocols.LdapConnection' -as [type])) {
        Add-Type -AssemblyName System.DirectoryServices.Protocols
    }
    $serverId = [DirectoryServices.Protocols.LdapDirectoryIdentifier]::new($Dc, 389, $true, $false)
    $connection = [DirectoryServices.Protocols.LdapConnection]::new($serverId)
    try {
        $connection.AuthType = [DirectoryServices.Protocols.AuthType]::Negotiate
        $connection.Timeout = [TimeSpan]::FromSeconds(2)
        $connection.SessionOptions.ProtocolVersion = 3
        $connection.SessionOptions.ReferralChasing = [DirectoryServices.Protocols.ReferralChasingOptions]::None
        $connection.SessionOptions.Signing = $true
        $connection.SessionOptions.Sealing = $true
        $request = [DirectoryServices.Protocols.SearchRequest]::new(
            '', '(objectClass=*)', [DirectoryServices.Protocols.SearchScope]::Base, [string[]]@('dnsHostName'))
        $response = $connection.SendRequest($request)
        if ($response.Entries.Count -eq 1 -and $response.Entries[0].Attributes.Contains('dnsHostName')) {
            return $response.Entries[0].Attributes['dnsHostName'].GetValues([string])[0]
        }
    } finally { $connection.Dispose() }
}

function Read-Connectivity([string]$Dc) {
    try {
        $actualDc = Read-DcRootDse $Dc
        if ($actualDc -ieq $Dc) { return 'passed' }
    } catch {
        $failure = $_.Exception.GetBaseException()
        if ($failure.GetType().FullName -eq 'System.DirectoryServices.Protocols.LdapException' -and $failure.ErrorCode -eq 81) { return 'failed' }
    }
}

function Read-DcSrvTargets {
    try {
        $records = @(Resolve-DnsName -DnsOnly -QuickTimeout -Name ('_ldap._tcp.dc._msdcs.' + $domainDns + '.') -Type SRV)
        $answers = @($records | Where-Object { $_.Type -eq 'SRV' })
        if (-not $answers.Count) { return @{ targets = @(); failure = 'dns_no_records' } }
        return @{ failure = 'dns_target_or_port_mismatch'; targets = @($answers | Where-Object { $_.Port -eq 389 } |
            ForEach-Object { $_.NameTarget.TrimEnd('.') }) }
    } catch {
        if ($_.FullyQualifiedErrorId -match '^DNS_INFO_NO_RECORDS(,|$)') {
            return @{ targets = @(); failure = 'dns_no_records' }
        }
        if ($_.FullyQualifiedErrorId -match '^DNS_ERROR_RCODE_NAME_ERROR(,|$)') {
            return @{ targets = @(); failure = 'dns_name_error' }
        }
    }
}

function Read-LocalPatchLevel {
    $patch = @{}
    try {
        $version = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name CurrentBuild,UBR,ProductName,EditionID -ErrorAction SilentlyContinue
        foreach ($name in 'CurrentBuild','UBR','ProductName','EditionID') {
            $property = $version.PSObject.Properties[$name]
            if ($null -eq $property) { continue }
            $value = $property.Value
            if ($name -eq 'CurrentBuild') {
                if ($value -is [string] -and $value -match '^[1-9][0-9]{0,5}$') { $patch.build = [int]$value }
            } elseif ($name -eq 'UBR') {
                if ($value -is [int] -and $value -ge 0) { $patch.ubr = $value }
            } elseif ($value -is [string] -and $value.Length -le 128 -and $value -notmatch '[\x00-\x1f]') {
                if ($name -eq 'ProductName') { $patch.product_name = $value }
                else { $patch.edition_id = $value }
            }
        }
    } catch { }
    try {
        # Windows Update Client event 19 records successful installations, newest first.
        $event = Get-WinEvent -FilterHashtable @{ LogName='System'; ProviderName='Microsoft-Windows-WindowsUpdateClient'; Id=19 } -MaxEvents 1
        if ($null -ne $event.TimeCreated) { $patch.last_install_utc = $event.TimeCreated.ToUniversalTime().ToString('o') }
    } catch { }
    return $patch
}

function Read-ReplicationNeighbors([string]$Dc) {
    $context = [DirectoryServices.ActiveDirectory.DirectoryContext]::new(
        [DirectoryServices.ActiveDirectory.DirectoryContextType]::DirectoryServer, $Dc)
    $dcObject = [DirectoryServices.ActiveDirectory.DomainController]::GetDomainController($context)
    try { $dcObject.GetAllReplicationNeighbors() }
    finally { $dcObject.Dispose() }
}

# Native directory RPC cannot be cancelled by stopping a PowerShell pipeline.
# Resolve lazy properties inside the killable process as well.
function Invoke-ReplicationRead([string]$Dc, [int]$Remaining) {
    $start = $clock.Elapsed.TotalMilliseconds
    $share = ($healthDeadline * 1000.0 - $start) / $Remaining
    $worker = {
        $ErrorActionPreference = 'Stop'
        [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
        Add-Type -AssemblyName System.DirectoryServices
        Set-StrictMode -Version Latest
        Read-ReplicationNeighbors $env:SLI_REPLICATION_DC | ForEach-Object {
            $n = $_
            $attempt = $n.LastAttemptedSync
            $success = $n.LastSuccessfulSync
            $row = @{ source_dc = $null; destination_dc = $env:SLI_REPLICATION_DC
               naming_context = [string]$n.PartitionName
               last_replication_attempt_utc = if ($attempt.Year -gt 1601) { $attempt.ToUniversalTime().ToString('o') } else { $null };
               last_replication_success_utc = if ($success.Year -gt 1601) { $success.ToUniversalTime().ToString('o') } else { $null };
               consecutive_failure_count = [int]$n.ConsecutiveFailureCount
               last_replication_result = [int]$n.LastSyncResult
               source_invocation_id = [string]$n.SourceInvocationId }
            # Commit the facts first. A name line only updates the preceding row.
            [Console]::Out.WriteLine(($row | ConvertTo-Json -Compress))
            [Console]::Out.Flush()
            try { $name = [string]$n.SourceServer } catch { $name = '' }
            if ($name -match '^CN=NTDS Settings,CN=([^,]+),') { $name = $Matches[1] }
            if ($name -match '^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$') {
                [Console]::Out.WriteLine(('name:' + $name))
                [Console]::Out.Flush()
            }
        }
    }
    $command = ${function:Read-ReplicationNeighbors}.Ast.Extent.Text + "`n" + $worker.ToString()
    $process = [Diagnostics.Process]::new()
    $info = $process.StartInfo
    $info.FileName = Join-Path $PSHOME 'powershell.exe'
    $info.Arguments = '-NoProfile -NonInteractive -EncodedCommand ' + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
    $info.EnvironmentVariables['SLI_REPLICATION_DC'] = $Dc
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.StandardOutputEncoding = [Text.Encoding]::UTF8
    $started = $false
    try {
        # Include setup and leave a fraction of the same share for teardown.
        $until = $start + $share * 0.97
        if ($clock.Elapsed.TotalMilliseconds -ge $until) { return }
        try { $started = $process.Start() } catch { return }
        if (-not $started) { return }
        $process.StandardInput.Close()
        $output = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null)
        $wait = [Math]::Max(0.0, $until - $clock.Elapsed.TotalMilliseconds)
        $finished = $process.WaitForExit([int]$wait)
        if (-not $finished) { $process.Kill() }
        $failed = -not $finished -or $process.ExitCode -ne 0
        $lines = $output.GetAwaiter().GetResult().Split([char]10)
        $rows = [Collections.Generic.List[object]]::new()
        # Only newline-terminated records survived the worker.
        for ($i = 0; $i -lt $lines.Length - 1; $i++) {
            $line = $lines[$i].TrimEnd([char]13)
            if ($line.StartsWith('name:')) {
                $rows[-1].source_dc = $line.Substring(5)
            } else {
                $row = $line | ConvertFrom-Json
                $row.source_dc = $hostByInvocation[$row.source_invocation_id]
                $rows.Add($row)
            }
        }
        @{ rows = $rows.ToArray(); failed = $failed -or $lines[-1].Length -gt 0 }
    } finally {
        if ($started -and -not $process.HasExited) { $process.Kill() }
        $process.Dispose()
    }
}

if ($collectHealth -and (Test-HealthBudget)) { $srv = Read-DcSrvTargets } else { $srv = $null }
$controllers = @($controllers | Sort-Object { $_['dnshostname'] -ine $LocalHost }, { $_['dnshostname'] })
$remaining = $controllers.Count
foreach ($controller in $controllers) {
    $readCount = $remaining--
    $dc = [string]$controller['dnshostname']
    if (-not $controller['objectguid'] -or $dc -notmatch '^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$') {
        $states['domain_health'] = 'partial'
        continue
    }
    $isLocal = $dc -ieq $LocalHost
    if ($collectPosture -and $isLocal -and (Test-HealthBudget)) { $ldapPosture = Read-LdapPosture $dc }
    if (-not $collectHealth) { continue }

    $checks = @{ advertising_state = $null; connectivity_state = $null; services_state = $null;
                 netlogon_state = $null; sysvol_state = $null; dns_state = $null }
    if ($null -ne $srv) { $checks.dns_state = if ($dc -in $srv.targets) { 'passed' } else { 'failed' } }
    if ($isLocal -and (Test-HealthBudget)) { Read-LocalHealth $checks }
    if (Test-HealthBudget) { $checks.connectivity_state = Read-Connectivity $dc }
    $down = -not $isLocal -and $checks.connectivity_state -eq 'failed'
    if (-not $down -and (Test-HealthBudget)) { $checks.advertising_state = Read-Advertising $dc }
    if (@($checks.Values | Where-Object { $null -eq $_ }).Count) { $states['domain_health'] = 'partial' }

    $replicationError = 'replication_budget_exhausted'
    $linkCountBefore = $replication.Count
    if ($down) {
        $replicationError = 'replication_unavailable'
    } elseif (Test-HealthBudget) {
        try {
            $read = Invoke-ReplicationRead $dc $readCount
            if ($null -ne $read) {
                $neighbors = $read.rows
                $replicationError = if ($read.failed) { $states['domain_health'] = 'partial'; 'replication_unavailable' }
                                    elseif ($controllers.Count -gt 1 -and -not $neighbors.Count) { 'replication_no_neighbors' }
                if (-not $read.failed -and $controllers.Count -eq 1 -and $neighbors.Count -eq 0) { $checks.replication_state = 'single_controller' }
                foreach ($neighbor in $neighbors) {
                    if ($replication.Count -ge $limit) { $replicationError = 'replication_limit'; $states['domain_health'] = 'partial'; break }
                    $replication.Add($neighbor)
                }
            }
        } catch { $replicationError = 'replication_unavailable'; $states['domain_health'] = 'partial' }
    }
    if ($replication.Count -eq $linkCountBefore -and -not $checks.ContainsKey('replication_state')) {
        $checks.replication_state = $null
        $states['domain_health'] = 'partial'
    }
    $metadata = $dcMetadata[([string]$controller['distinguishedname']).ToLowerInvariant()]
    if ($null -eq $metadata) { $states['domain_health'] = 'partial'; $metadata = @{} }
    $metadata['operation_master_roles'] = @($fsmo.Keys | Where-Object { $fsmo[$_] -eq $dc } | Sort-Object)
    $patch = if ($isLocal) { Read-LocalPatchLevel }
    $dnsError = if ($checks.dns_state -eq 'failed') { $srv.failure }
    $health.Add(@{ properties = $controller; checks = $checks; metadata = $metadata; dc_patch = $patch; dns_error = $dnsError; replication_error = $replicationError })
}
if ($collectPosture -and ($null -eq $ldapPosture['ldap_signing_requirement'] -or $null -eq $ldapPosture['ldap_channel_binding_requirement'])) {
    $states['domain_posture'] = 'partial'
}
if ($collectLogon) {
    foreach ($dc in $dcs) {
        $values = @{}
        $status = 'complete'
        try {
            foreach ($row in @(Search-Rows $dc $domainNc '(|(&(objectCategory=person)(objectClass=user))(objectCategory=computer)(objectClass=msDS-ManagedServiceAccount)(objectClass=msDS-GroupManagedServiceAccount))' @('objectguid', 'lastlogon'))) {
                $values[$row['objectguid']] = $row['lastlogon']
            }
        } catch { $status = 'failed'; $values = @{} }
        $surveys.Add(@{ dc = $dc; status = $status; values = $values })
    }
}
# Optional adapters return explicit states. No external diagnostic text is sent.
$optional = @{}
foreach ($flag in @('dns', 'ad_site', 'inventory')) {
    $requested = $null -ne $policy.expensive_flags.PSObject.Properties[$flag] -and $policy.expensive_flags.$flag
    $optional[$flag] = @{ status = if ($requested) { 'not_evaluated' } else { 'not_collected' }; values = @{} }
}
if ($null -ne $policy.expensive_flags.PSObject.Properties['dns'] -and $policy.expensive_flags.dns) {
    $optional['dns'].status = 'observed'
    foreach ($computer in @($objects | Where-Object { $_.kind -eq 'ad_computer' })) {
        $p = $computer.properties
        $addresses = @()
        $status = 'not_evaluated'
        if ($p.ContainsKey('dnshostname') -and $p.dnshostname -match '^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$') {
            try {
                $task = [Net.Dns]::GetHostAddressesAsync([string]$p.dnshostname)
                if (-not $task.Wait(5000)) { throw 'agent_ad_dns_timeout' }
                $addresses = @($task.Result | ForEach-Object { $_.ToString() } | Sort-Object -Unique)
                $status = if ($addresses.Count) { 'observed' } else { 'no_record' }
            } catch { $status = 'failed'; $optional['dns'].status = 'partial' }
        }
        $optional['dns'].values[$p.objectguid] = @{ status = $status; value = $addresses }
    }
}
if ($null -ne $policy.expensive_flags.PSObject.Properties['ad_site'] -and $policy.expensive_flags.ad_site) {
    try {
        $attributes += 'siteobject'
        $optional['ad_site'].subnets = @(Search-Rows $server ('CN=Subnets,CN=Sites,' + $configNc) '(objectClass=subnet)' @('name', 'siteobject'))
        $optional['ad_site'].status = 'observed'
    } catch { $optional['ad_site'].status = 'failed' }
}
if ($null -ne $policy.expensive_flags.PSObject.Properties['inventory'] -and $policy.expensive_flags.inventory) {
    Add-Type -AssemblyName System.Management
    $optional['inventory'].status = 'observed'
    foreach ($computer in @($objects | Where-Object { $_.kind -eq 'ad_computer' })) {
        $p = $computer.properties
        $disks = @()
        $status = 'not_evaluated'
        if ($p.ContainsKey('dnshostname') -and $p.dnshostname -match '^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$') {
            $searcher = $null
            $results = $null
            try {
                $options = [Management.ConnectionOptions]::new()
                $options.Authentication = [Management.AuthenticationLevel]::PacketPrivacy
                $options.Timeout = [TimeSpan]::FromSeconds(5)
                $scope = [Management.ManagementScope]::new(('\\' + $p.dnshostname + '\root\cimv2'), $options)
                $query = [Management.ObjectQuery]::new('SELECT DeviceID,Size,FreeSpace FROM Win32_LogicalDisk WHERE DriveType=3')
                $enumeration = [Management.EnumerationOptions]::new()
                $enumeration.Timeout = [TimeSpan]::FromSeconds(5)
                $searcher = [Management.ManagementObjectSearcher]::new($scope, $query, $enumeration)
                $results = $searcher.Get()
                $disks = @($results | Select-Object -First 64 | ForEach-Object {
                    @{ device_id = [string]$_.DeviceID; size = [long]$_.Size; free_space = [long]$_.FreeSpace }
                })
                $status = 'observed'
            } catch { $status = 'failed'; $optional['inventory'].status = 'partial' }
            finally {
                if ($null -ne $results) { $results.Dispose() }
                if ($null -ne $searcher) { $searcher.Dispose() }
            }
        }
        $optional['inventory'].values[$p.objectguid] = @{ status = $status; value = $disks }
    }
}
$captureStage = 'serialize'
@{ domain = $domain; objects = @($objects.ToArray()); states = $states; surveys = @($surveys.ToArray());
   certificate_templates = $templates; enrollment_services = $authorities;
   fsmo = $fsmo; optional = $optional; query_dc = $server; health = @($health.ToArray());
   expected_dc_ids = $expectedDcIds; dc_enumeration_complete = $dcEnumerationComplete
   replication = @($replication.ToArray()); pki_acls = @($pki.ToArray()); ldap_posture = $ldapPosture; schema_attributes = $schemaAttributes } | ConvertTo-Json -Depth 12 -Compress
