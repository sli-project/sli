using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Sli.Agent.Core;
using Sli.Agent.Windows;
using Sli.Agent.Tests.Support;
using Xunit;

namespace Sli.Agent.Tests;

public sealed class DirectorySnapshotReaderTests(Xunit.Abstractions.ITestOutputHelper output)
{
    private const string Domain = "example.test";
    private const string LocalDc = "dc.example.test";
    private const string GpoGuid = "440C6E5E-25AA-4BC0-A94C-5442EEF94A1B";
    private const string RootDse = """
        class FixtureRoot {
            [hashtable]$Properties
            [void] RefreshCache([string[]]$names) { }
            [void] Dispose() { }
        }
        function New-Entry {
            if ($server -ne 'dc.example.test') { throw 'Unexpected LDAP endpoint' }
            $entry = [FixtureRoot]::new()
            $entry.Properties = @{
                defaultNamingContext = @('DC=example,DC=test')
                configurationNamingContext = @('CN=Configuration,DC=example,DC=test')
                schemaNamingContext = @('CN=Schema,CN=Configuration,DC=example,DC=test')
                rootDomainNamingContext = @('DC=example,DC=test')
                dnsHostName = @('dc.example.test')
            }
            $entry | Add-Member NoteProperty Properties $null -Force
            $entry | Add-Member ScriptMethod RefreshCache { throw 'Adapted member' } -Force
            $entry
        }
        """;

    [Fact]
    public async Task LocalHealthUsesOnlyTheLocalServerReferenceAndReportsItsOwnGuid()
    {
        if (!OperatingSystem.IsWindows()) return;
        var request = DirectorySnapshotReader.LocalHealthRequest(LocalDc);
        ReplaceFunction(request, "New-Entry", RootDse.Replace("dnsHostName =", "serverName = @('CN=DC,CN=Servers'); dnsHostName ="));
        ReplaceFunction(request, "Search-Rows", """
            function Search-Rows($Dc,$Base,$Filter,$Names,$BaseOnly) {
                if (-not $BaseOnly) { throw 'Unexpected directory scan' }
                $row = switch ($Base) {
                    'DC=example,DC=test' {
                        $sid = [Security.Principal.SecurityIdentifier]::new('S-1-5-21-100000001-200000002-300000003')
                        $bytes = [byte[]]::new($sid.BinaryLength)
                        $sid.GetBinaryForm($bytes, 0)
                        @{ objectsid=,$bytes }
                    }
                    'CN=DC,CN=Servers' { @{ serverreference='CN=DC,DC=example,DC=test' } }
                    'CN=DC,DC=example,DC=test' {
                        @{ objectguid=,([Guid]'440c6e5e-25aa-4bc0-a94c-5442eef94a11').ToByteArray(); dnshostname='dc.example.test' }
                    }
                    default { throw 'Unexpected directory object' }
                }
                $row | Add-Member NoteProperty PropertyNames @($row.Keys | Where-Object { $_ -in $Names })
                Read-Properties $row
            }
            """);
        ReplaceFunction(request, "Read-LocalHealth", """
            function Read-LocalHealth($Checks) {
                $Checks.services_state = 'passed'
                $Checks.sysvol_state = 'failed'
            }
            """);
        var report = await DirectorySnapshotReader.RunCollectorAsync(SnapshotPolicy.Ad, request, CancellationToken.None);
        Assert.Equal(LocalDc, report["host"]?.ToString());
        Assert.Equal("440c6e5e-25aa-4bc0-a94c-5442eef94a11", report["dc_id"]?.ToString());
        Assert.Equal("S-1-5-21-100000001-200000002-300000003", report["domain_sid"]?.ToString());
        Assert.True(Sli.Agent.Protocol.Iso8601.TryParseUtc(report["checked_at"]?.ToString(), out _));
        Assert.Equal("passed", report["checks"]?["services_state"]?.ToString());
        Assert.Equal("failed", report["checks"]?["sysvol_state"]?.ToString());
        Assert.Null(report["checks"]?["netlogon_state"]);
    }

    [Fact]
    public async Task PublishedTemplatesUseTheCommonNameAndOnlyApplicableAccessRights()
    {
        if (!OperatingSystem.IsWindows()) return;
        var policy = Policy();
        var request = DirectorySnapshotReader.Request(policy);
        request["local_dc"] = LocalDc;
        ReplaceFunction(request, "New-Entry", RootDse);
        ReplaceFunction(request, "Search-Rows", """
            function Search-Rows($Dc, $Base, $Filter, $Names) {
                $pki = 'CN=Public Key Services,CN=Services,CN=Configuration,DC=example,DC=test'
                if ($Filter -eq '(objectClass=domainDNS)') {
                    return @{ objectsid=$policy.domain_sid; objectguid='440c6e5e-25aa-4bc0-a94c-5442eef94a10' }
                }
                if ($Base -eq ('CN=Enrollment Services,' + $pki) -and $Filter -eq '(objectClass=pKIEnrollmentService)') {
                    foreach ($ca in 'CA2','CA1') {
                        $row = @{ cn=$ca; certificateTemplates=@('login') }
                        $row | Add-Member NoteProperty PropertyNames @($row.Keys)
                        Read-Properties $row $Names
                    }
                }
                if ($Base -ne ('CN=Certificate Templates,' + $pki) -or $Filter -ne '(objectClass=pKICertificateTemplate)') { return }
                $du = $policy.domain_sid + '-513'
                $enroll = '0e10c968-78fb-11d2-90d4-00c04f79dc55'
                $acls = @{
                    Login = "O:WDD:(OA;;CR;$enroll;;$du)(OA;;CR;a05b8cc2-17bc-4802-a710-e7c15ab866a2;;AU)(A;;WD;;;AU)"
                    Private = "O:SYD:(D;;CR;;;WD)(A;;CR;;;$du)(A;CIIO;GA;;;AU)(A;;GA;;;SY)"
                    Admin = "O:SYD:(A;;GA;;;AU)(A;;GW;;;$du)"
                }
                foreach ($name in $acls.Keys) {
                    $sd = [Security.AccessControl.RawSecurityDescriptor]::new($acls[$name])
                    $bytes = [byte[]]::new($sd.BinaryLength)
                    $sd.GetBinaryForm($bytes, 0)
                    $row = @{ cn=$name; objectGUID=,([Guid]::NewGuid().ToByteArray()); nTSecurityDescriptor=,$bytes
                        'msPKI-Certificate-Name-Flag'=1; 'msPKI-Enrollment-Flag'=0; 'msPKI-RA-Signature'=0
                        pKIExtendedKeyUsage=@('1.3.6.1.5.5.7.3.2') }
                    $row | Add-Member NoteProperty PropertyNames @($row.Keys)
                    Read-Properties $row $Names
                }
            }
            """);
        var raw = await DirectorySnapshotReader.RunCollectorAsync(policy.ModuleId, request, CancellationToken.None);
        var snapshot = AdSnapshotModule.Normalize(raw, policy, Helpers.Now)["ad_domain_posture"].Data;
        var templates = snapshot["records"]!.AsArray().Where(r => r?["identity"]?["kind"]?.ToString() == "certificate_template")
            .ToDictionary(r => r!["attributes"]!["display_name"]!.ToString(), r => r!["attributes"]!);
        var login = templates["Login"];
        Assert.Equal(["CA1", "CA2"], login["publishing_cas"]!.AsArray().Select(n => n!.ToString()));
        Assert.Equal("1", login["certificate_name_flags"]!.ToString());
        Assert.Equal("0", login["enrollment_flags"]!.ToString());
        Assert.Equal("0", login["ra_signatures"]!.ToString());
        Assert.Equal("1.3.6.1.5.5.7.3.2", Assert.Single(login["extended_key_usage"]!.AsArray())!.ToString());
        Assert.Equal("Domain Users", Assert.Single(login["enroll_trustees"]!.AsArray())!.ToString());
        Assert.Equal(["Authenticated Users", "Everyone"], login["write_trustees"]!.AsArray().Select(n => n!.ToString()));
        Assert.Empty(templates["Private"]["publishing_cas"]!.AsArray());
        Assert.Empty(templates["Private"]["enroll_trustees"]!.AsArray());
        Assert.Empty(templates["Private"]["write_trustees"]!.AsArray());
        Assert.Equal("Authenticated Users", Assert.Single(templates["Admin"]["enroll_trustees"]!.AsArray())!.ToString());
        Assert.Equal(["Authenticated Users", "Domain Users"], templates["Admin"]["write_trustees"]!.AsArray().Select(n => n!.ToString()));
    }

    [Fact]
    public async Task EmbeddedAdCollectorReadsPolicyAndProducesInventoryThroughTheLocalDcEndpoint()
    {
        if (!OperatingSystem.IsWindows()) return;
        var policy = Policy();
        var request = DirectorySnapshotReader.Request(policy);
        request["local_dc"] = LocalDc;
        ReplaceFunction(request, "New-Entry", RootDse);
        ReplaceFunction(request, "Search-Rows", """
            function Search-Rows([string]$Dc, [string]$Base, [string]$Filter, [string[]]$Names) {
                switch -Wildcard ($Filter) {
                    '(objectClass=domainDNS)' { @{ objectsid=$policy.domain_sid; objectguid='440c6e5e-25aa-4bc0-a94c-5442eef94a10'; objectclass=@('domainDNS') } }
                    '*objectCategory=person*' { @{ objectguid='440c6e5e-25aa-4bc0-a94c-5442eef94a11'; objectclass=@('user'); name='Fixture User' } }
                    '*objectCategory=computer*ManagedServiceAccount*' {
                        $computer = @{ objectguid='440c6e5e-25aa-4bc0-a94c-5442eef94a12'; objectclass=@('computer'); name='Fixture Computer' }
                        if ('operatingsystem' -in $Names) { $computer.operatingsystem = 'Windows 11 Pro' }
                        if ('useraccountcontrol' -in $Names) { $computer.useraccountcontrol = 4096 }
                        if ('lastlogontimestamp' -in $Names) { $computer.lastlogontimestamp = [DateTimeOffset]::Parse('2026-08-29T12:00:00Z').ToFileTime() }
                        $computer
                    }
                    '(objectCategory=group)' { @{ objectguid='440c6e5e-25aa-4bc0-a94c-5442eef94a13'; objectclass=@('group'); name='Fixture Group' } }
                }
            }
            """);
        var result = await DirectorySnapshotReader.RunCollectorAsync(policy.ModuleId, request, CancellationToken.None);
        Assert.Equal(LocalDc, result["query_dc"]!.GetValue<string>());
        var families = AdSnapshotModule.Normalize(result, policy, Helpers.Now);
        var kinds = families["ad_context_base"].Data["records"]!.AsArray().Select(row => row?["identity"]?["kind"]?.GetValue<string>()).ToArray();
        Assert.Contains("ad_user", kinds);
        Assert.Contains("ad_computer", kinds);
        Assert.Contains("ad_group", kinds);
        var computer = Assert.Single(families["computers_v6"].Data["objects"]!.AsArray())!;
        Assert.Equal("Windows 11 Pro", computer["osName"]!.ToString());
        Assert.Equal("workstation", computer["deviceType"]!.ToString());
        Assert.Equal(4096L, computer["userAccountControl"]!.GetValue<long>());
        Assert.Equal(DateTimeOffset.Parse("2026-08-29T12:00:00Z"), DateTimeOffset.Parse(computer["lastLogonTimestamp"]!.ToString()));
    }

    [Theory]
    [InlineData("healthy", "passed", "passed", "passed", "passed", "single_controller", "require_signing", "when_supported", 0)]
    [InlineData("healthy", "passed", "passed", "passed", "passed", "single_controller", "require_signing", "always", 0)]
    [InlineData("deviation", "failed", "failed", "failed", "failed", null, "not_required", "never", 1, "present", "dns_target_or_port_mismatch")]
    [InlineData("unavailable", null, null, null, null, null, null, null, 0, "unreadable")]
    [InlineData("healthy", "passed", "passed", "passed", "failed", "single_controller", "not_required", null, 0, "absent", "dns_no_records")]
    [InlineData("healthy", "passed", "passed", "passed", "failed", "single_controller", "not_required", null, 0, "invalid_type", "dns_name_error")]
    [InlineData("healthy", "passed", "passed", "passed", "failed", "single_controller", "not_required", null, 0, "out_of_range", "dns_target_or_port_mismatch")]
    [InlineData("healthy", "passed", "passed", "passed", "passed", "single_controller", "not_required", null, 0, "unreadable")]
    public async Task EmbeddedAdCollectorNormalizesRecordedDcSources(
        string scenario, string? advertising, string? services, string? shares, string? dns,
        string? replication, string? signing, string? channelBinding, int neighborCount,
        string bindingStatus = "present", string? dnsError = null)
    {
        if (!OperatingSystem.IsWindows()) return;
        var policy = Policy();
        var request = DirectorySnapshotReader.Request(policy);
        request["local_dc"] = LocalDc;
        request["local_host"] = LocalDc;
        ReplaceFunction(request, "New-Entry", RootDse);
        ReplaceFunction(request, "Search-Rows", $$"""
            function Search-Rows([string]$Dc, [string]$Base, [string]$Filter, [string[]]$Names) {
                switch -Wildcard ($Filter) {
                    '(objectClass=domainDNS)' { @{ objectsid=$policy.domain_sid; objectguid='440c6e5e-25aa-4bc0-a94c-5442eef94a10'; objectclass=@('domainDNS') } }
                    '*userAccountControl*' {
                        @{ objectguid='440c6e5e-25aa-4bc0-a94c-5442eef94a11'; objectclass=@('computer'); dnshostname='dc.example.test'; name='DC'; distinguishedname='CN=DC,OU=Domain Controllers,DC=example,DC=test' }
                    }
                    '(objectClass=nTDSDSA)' {
                        @{ objectguid='440c6e5e-25aa-4bc0-a94c-5442eef94a12'; objectclass=@('nTDSDSA'); name='NTDS Settings'; distinguishedname='CN=NTDS Settings,CN=DC,CN=Servers,CN=Site,CN=Sites,CN=Configuration,DC=example,DC=test' }
                    }
                    '(objectClass=server)' {
                        @{ serverreference='CN=DC,OU=Domain Controllers,DC=example,DC=test'; dnshostname='dc.example.test' }
                    }
                    '(objectClass=*)' {
                        if ($Filter -eq '(objectClass=*)') {
                            @{ fsmoroleowner='CN=NTDS Settings,CN=DC,CN=Servers,CN=Site,CN=Sites,CN=Configuration,DC=example,DC=test' }
                        }
                    }
                }
            }
            function Get-Item {
                param($LiteralPath)
                if ('{{scenario}}' -eq 'unavailable') { throw [UnauthorizedAccessException]::new() }
                $key = [pscustomobject]@{}
                $key | Add-Member ScriptMethod GetValueNames {
                    if ('{{bindingStatus}}' -ne 'absent') { 'LdapEnforceChannelBinding' }
                    'LDAPServerIntegrity'
                }
                $key | Add-Member ScriptMethod GetValueKind {
                    if ('{{bindingStatus}}' -eq 'invalid_type') { return 'String' }
                    'DWord'
                }
                $key | Add-Member ScriptMethod GetValue {
                    param($name)
                    if ($name -eq 'LDAPServerIntegrity') {
                        if ('{{scenario}}' -eq 'healthy' -and '{{bindingStatus}}' -eq 'present') { return 2 }
                        return 1
                    }
                    if ('{{bindingStatus}}' -eq 'unreadable') { throw [UnauthorizedAccessException]::new() }
                    if ('{{bindingStatus}}' -eq 'out_of_range') { return 3 }
                    if ('{{channelBinding}}' -eq 'always') { return 2 }
                    if ('{{scenario}}' -eq 'healthy') { return 1 }
                    return 0
                }
                $key | Add-Member ScriptMethod Dispose { }
                $key
            }
            function Get-ItemProperty {
                param($LiteralPath, $Name)
                if ('{{scenario}}' -eq 'unavailable') { throw [UnauthorizedAccessException]::new() }
                if ($LiteralPath -eq 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion') {
                    return [pscustomobject]@{ CurrentBuild='20348'; UBR=1234; ProductName='Windows Server 2022 Standard'; EditionID='ServerStandard' }
                }
                [pscustomobject]@{ SysVolReady=1 }
            }
            function Get-WinEvent {
                param($FilterHashtable, $MaxEvents)
                if ('{{scenario}}' -ne 'healthy' -or $FilterHashtable.LogName -ne 'System' -or
                    $FilterHashtable.ProviderName -ne 'Microsoft-Windows-WindowsUpdateClient' -or
                    $FilterHashtable.Id -ne 19 -or $MaxEvents -ne 1) { throw 'No successful installation' }
                [pscustomobject]@{ TimeCreated=[datetime]'2026-11-12T03:04:05Z' }
            }
            function Get-SmbShare {
                if ('{{scenario}}' -eq 'unavailable') { throw [UnauthorizedAccessException]::new() }
                [pscustomobject]@{ Name='SYSVOL' }
                if ('{{scenario}}' -eq 'healthy') { [pscustomobject]@{ Name='NETLOGON' } }
            }
            function Get-Service {
                if ('{{scenario}}' -eq 'unavailable') { throw [UnauthorizedAccessException]::new() }
                'NTDS','DNS','Netlogon','KDC','W32Time','DFSR' | ForEach-Object {
                    [pscustomobject]@{ Name=$_; Status=if ($_ -eq 'KDC' -and '{{scenario}}' -eq 'deviation') { 'Stopped' } else { 'Running' } }
                }
            }
            function Get-CimInstance {
                [pscustomobject]@{ State=if ('{{scenario}}' -eq 'healthy') { 4 } else { 5 } }
            }
            function Resolve-DnsName {
                if ('{{scenario}}' -eq 'unavailable') { throw [TimeoutException]::new() }
                if ('{{dnsError}}' -eq 'dns_no_records') { Write-Error -ErrorId DNS_INFO_NO_RECORDS -Message 'No records' }
                if ('{{dnsError}}' -eq 'dns_name_error') { Write-Error -ErrorId DNS_ERROR_RCODE_NAME_ERROR -Message 'Name error' }
                $target = if ('{{scenario}}' -eq 'healthy') { 'dc.example.test.' } else { 'dc2.example.test.' }
                [pscustomobject]@{ NameTarget=$target; Type='SRV'; Port=if ('{{bindingStatus}}' -eq 'out_of_range') { 636 } else { 389 } }
            }
            """);
        ReplaceFunction(request, "Invoke-DcLocator", $$"""
            function Invoke-DcLocator {
                switch ('{{scenario}}') {
                    'healthy' { @{ code=0; output="           DC: \\dc.example.test" } }
                    'deviation' { @{ code=1; output='Status = 1355 0x54b' } }
                }
            }
            """);
        ReplaceFunction(request, "Read-DcRootDse", $$"""
            function Read-DcRootDse {
                Add-Type -AssemblyName System.DirectoryServices.Protocols
                switch ('{{scenario}}') {
                    'healthy' { 'dc.example.test' }
                    'deviation' { throw [DirectoryServices.Protocols.LdapException]::new(81) }
                    'unavailable' { throw [DirectoryServices.Protocols.LdapException]::new(85) }
                }
            }
            """);
        ReplaceFunction(request, "Read-ReplicationNeighbors", $$"""
            function Read-ReplicationNeighbors {
                switch ('{{scenario}}') {
                    'unavailable' { throw [UnauthorizedAccessException]::new() }
                    'deviation' {
                        [pscustomobject]@{ SourceServer='dc2.example.test'; PartitionName='DC=example,DC=test';
                            LastAttemptedSync=[datetime]'2026-11-28T17:00:00Z'; LastSuccessfulSync=[datetime]::MinValue;
                            ConsecutiveFailureCount=2; LastSyncResult=1722; SourceInvocationId=[guid]::Empty }
                    }
                }
            }
            """);
        var raw = await DirectorySnapshotReader.RunCollectorAsync(policy.ModuleId, request, CancellationToken.None);
        var families = AdSnapshotModule.Normalize(raw, policy, Helpers.Now);
        var scope = families["ad_domain_health"].Data["scope"]!;
        Assert.True(scope["dc_enumeration_complete"]!.GetValue<bool>());
        Assert.Equal("440c6e5e-25aa-4bc0-a94c-5442eef94a11", Assert.Single(scope["expected_dc_ids"]!.AsArray())!.ToString());
        var health = families["ad_domain_health"].Data["records"]!.AsArray();
        var controller = Assert.Single(health, item => item?["attributes"]?["dns_host_name"]?.ToString() == LocalDc)!["attributes"]!;
        foreach (var (field, value) in new (string, string?)[]
        {
            ("advertising_state", advertising), ("connectivity_state", advertising), ("services_state", services),
            ("netlogon_state", shares), ("sysvol_state", shares), ("dns_state", dns)
        }) Assert.Equal(value, controller[field]?.ToString());
        if (dnsError is not null)
            Assert.Contains(controller["health_error_codes"]!.AsArray(), code => code?.ToString() == dnsError);
        Assert.Equal(replication, controller["replication_state"]?.ToString());
        var patch = controller["dc_patch"]!.AsObject();
        if (scenario == "unavailable") Assert.Empty(patch);
        else
        {
            Assert.Equal(20348, patch["build"]!.GetValue<int>());
            Assert.Equal(1234, patch["ubr"]!.GetValue<int>());
            Assert.Equal("Windows Server 2022 Standard", patch["product_name"]?.ToString());
            Assert.Equal("ServerStandard", patch["edition_id"]?.ToString());
            Assert.Equal(scenario == "healthy" ? "2026-11-12T03:04:05.0000000Z" : null, patch["last_install_utc"]?.ToString());
        }
        Assert.DoesNotContain(health, row => row?["identity"]?["kind"]?.ToString() == "domain_controller" && row["attributes"]!.AsObject().ContainsKey("netlogon_state"));
        var neighbors = health.Where(row => row?["attributes"]?["last_replication_result"] is not null).ToArray();
        Assert.Equal(neighborCount, neighbors.Length);
        if (neighborCount > 0)
        {
            Assert.Equal(1722, neighbors[0]!["attributes"]!["last_replication_result"]!.GetValue<int>());
            Assert.Null(neighbors[0]!["attributes"]!["last_replication_success_utc"]);
        }
        var posture = families["ad_domain_posture"].Data["records"]!.AsArray();
        var domain = Assert.Single(posture, item => item?["identity"]?["kind"]?.ToString() == "domain")!["attributes"]!;
        Assert.Equal(signing, domain["ldap_signing_requirement"]?.ToString());
        Assert.Equal(channelBinding, domain["ldap_channel_binding_requirement"]?.ToString());
        Assert.Equal(bindingStatus, raw["ldap_posture"]!["channel_binding_status"]?.ToString());
        Assert.Equal(LocalDc, domain["ldap_policy_dc"]?.ToString());
        if (bindingStatus != "present")
        {
            Assert.Equal("partial", families["ad_domain_posture"].Data["sections"]![0]!["status"]?.ToString());
            Assert.Equal("ldap_channel_binding_" + bindingStatus, Assert.Single(domain["health_error_codes"]!.AsArray())?.ToString());
        }
        if (bindingStatus is "present" or "out_of_range")
        {
            Assert.Equal("DWord", raw["ldap_posture"]!["channel_binding_type"]?.ToString());
            Assert.Equal(channelBinding switch { "always" => 2, "when_supported" => 1, "never" => 0, _ => 3 },
                raw["ldap_posture"]!["channel_binding_value"]!.GetValue<int>());
        }
    }

    [Theory]
    [InlineData("example.test", "observed", 131075, "unavailable", "partial")]
    [InlineData("different.example.test", "parse_error", null, "unavailable", "partial")]
    [InlineData("example.test", "observed", 131075, "both", "complete")]
    [InlineData("example.test", "observed", 131075, "missing_user", "partial")]
    [InlineData("example.test", "observed", 131075, "both", "partial", true)]
    public async Task EmbeddedGpoCollectorReadsOwnerAndDaclAndDistinguishesMissingSettings(
        string uncHost, string state, int? version, string report, string collectionStatus, bool failAcl = false)
    {
        if (!OperatingSystem.IsWindows()) return;
        var sysvol = Helpers.TempDirectory();
        try
        {
            var gptDir = Path.Combine(sysvol, Domain, "Policies", "{" + GpoGuid + "}");
            Directory.CreateDirectory(gptDir);
            File.WriteAllText(Path.Combine(gptDir, "GPT.INI"), "[General]\nVersion=131075\n");
            var policy = Policy("gpo-full");
            var request = DirectorySnapshotReader.Request(policy);
            request["local_dc"] = LocalDc;
            request["local_sysvol"] = sysvol;
            var userElement = report == "missing_user" ? "" : "<User><Enabled>true</Enabled></User>";
            ReplaceFunction(request, "Import-GroupPolicyCommands", report == "unavailable"
                ? "function Import-GroupPolicyCommands { return $false }"
                : $$"""
                    function Import-GroupPolicyCommands { return $true }
                    function Get-GPOReport { '<GPO><Computer><Enabled>true</Enabled></Computer>{{userElement}}</GPO>' }
                    function Get-GPPermission { }
                    """);
            ReplaceFunction(request, "New-Entry", RootDse.Replace("function New-Entry {", $$"""
                class FixtureAcl {
                    [hashtable]$Options = @{ SecurityMasks = 0 }
                    [object]$Descriptor
                    [object]$ObjectSecurity
                    [void] RefreshCache([string[]]$names) {
                        if ($this.PSBase.Options.SecurityMasks -ne ([DirectoryServices.SecurityMasks]::Owner -bor [DirectoryServices.SecurityMasks]::Dacl) -or
                            $names -notcontains 'ntSecurityDescriptor') { throw 'Expected an owner and DACL read' }
                        if (${{(failAcl ? "true" : "false")}}) { throw [InvalidOperationException]::new('fixture private LDAP details') }
                        $this.PSBase.ObjectSecurity = $this.Descriptor
                    }
                    [void] Dispose() { }
                }
                function New-Entry([string]$Dn) {
                    if ($Dn -ne 'RootDSE') {
                        $raw = [Security.AccessControl.RawSecurityDescriptor]::new(
                            'O:S-1-5-21-100000001-200000002-300000003-512D:(A;CIIOID;RP;;;S-1-5-21-100000001-200000002-300000003-1001)')
                        $bytes = New-Object byte[] $raw.BinaryLength
                        $raw.GetBinaryForm($bytes, 0)
                        $descriptor = [DirectoryServices.ActiveDirectorySecurity]::new()
                        $descriptor.SetSecurityDescriptorBinaryForm($bytes)
                        $entry = [FixtureAcl]::new()
                        $entry.Descriptor = $descriptor
                        # Shadow CLR members as the Windows PowerShell ADSI adapter does.
                        $entry | Add-Member NoteProperty Options $null -Force
                        $entry | Add-Member NoteProperty ObjectSecurity $null -Force
                        $entry | Add-Member ScriptMethod RefreshCache { throw 'Adapted member' } -Force
                        return $entry
                    }
                """));
            ReplaceFunction(request, "Resolve-SidName", """
                function Resolve-SidName($Sid) {
                    switch ($Sid.Value) {
                        'S-1-5-21-100000001-200000002-300000003-512' { 'Example Owner' }
                        'S-1-5-21-100000001-200000002-300000003-1001' { 'Example Reader' }
                    }
                }
                """);
            ReplaceFunction(request, "Search", $$"""
                function Search([string]$Base, [string]$Filter) {
                    if ($script:overflow) { return }
                    if ($Filter -eq '(objectClass=domainDNS)') {
                        @{ objectsid=$policy.domain_sid; distinguishedname='DC=example,DC=test'; name='example' }
                    } elseif ($Filter -eq '(objectClass=groupPolicyContainer)') {
                        @{
                            name='{ {{GpoGuid}} }'.Replace(' ', '')
                            objectguid='{{GpoGuid}}'
                            distinguishedname='CN={ {{GpoGuid}} },CN=Policies,CN=System,DC=example,DC=test'.Replace(' ', '')
                            gpcfilesyspath='\\{{uncHost}}\SYSVOL\example.test\Policies\{ {{GpoGuid}} }'.Replace(' ', '')
                            displayname='Fixture GPO'
                            flags=0
                        }
                    }
                }
                """);
            var result = await DirectorySnapshotReader.RunCollectorAsync(policy.ModuleId, request, CancellationToken.None);
            var families = GpoSnapshotModule.Normalize(result, policy);
            Assert.Single(families["ad_gpo_governance"].Data["records"]!.AsArray());
            var snapshot = families["gpo_v2"].Data;
            Assert.Equal(collectionStatus, snapshot["collection_status"]!.GetValue<string>());
            Assert.Equal(collectionStatus, families["ad_gpo_governance"].Data["sections"]![0]!["status"]!.GetValue<string>());
            var row = Assert.Single(snapshot["gpos"]!.AsArray())!;
            Assert.Equal(report switch { "unavailable" => "not_collected", "missing_user" => "partial", _ => "observed" },
                row["source_states"]!["report"]!["status"]!.GetValue<string>());
            if (failAcl)
            {
                Assert.Equal("failed", row["source_states"]!["acl"]!["status"]!.GetValue<string>());
                Assert.Empty(snapshot["acl"]!.AsArray());
                var error = Assert.Single(snapshot["collection_errors"]!.AsArray())!;
                Assert.Equal("agent_gpo_acl_failed", error["code"]!.GetValue<string>());
                Assert.Equal("InvalidOperationException", error["message"]!.GetValue<string>());
                Assert.DoesNotContain("fixture private", result.ToJsonString());
                return;
            }
            Assert.Equal("observed", row["source_states"]!["acl"]!["status"]!.GetValue<string>());
            Assert.Equal("Example Owner", row["owner"]!["name"]!.GetValue<string>());
            Assert.Equal("S-1-5-21-100000001-200000002-300000003-512", row["owner"]!["sid"]!.GetValue<string>());
            var ace = Assert.Single(snapshot["acl"]!.AsArray())!;
            Assert.Equal("Example Reader", ace["trustee_name"]!.GetValue<string>());
            Assert.Equal("S-1-5-21-100000001-200000002-300000003-1001", ace["trustee_sid"]!.GetValue<string>());
            Assert.Equal(16, ace["access_mask"]!.GetValue<int>());
            Assert.True(ace["inherited"]!.GetValue<bool>());
            Assert.Equal(2, ace["propagation_flags"]!.GetValue<int>());
            Assert.Equal(state, row["gpt"]!["status"]!.GetValue<string>());
            Assert.Equal(version, row["gpt"]!["ini_version"]?.GetValue<int>());
        }
        finally { Directory.Delete(sysvol, recursive: true); }
    }

    [Fact]
    public async Task EmbeddedTemplatesKeepLegacyIdsAndGovernanceFacts()
    {
        if (!OperatingSystem.IsWindows()) return;
        var policy = Policy("gpo-full");
        var request = DirectorySnapshotReader.Request(policy);
        request["collector"] = """
            param($Policy, $LocalDc, $LocalSysvol)
            $x = '<GPO><Computer><ExtensionData><Extension><Policy><Name>Sample</Name><State>Enabled</State><Category>System/Scripts</Category><Explain>Demo</Explain><Supported>Demo</Supported><Numeric><Name>Count:</Name><Value>42</Value></Numeric></Policy></Extension></ExtensionData></Computer></GPO>'
            function Rows($xml) {
                (ConvertTo-SLIGpoV2Settings -Xml ([xml]$xml) -GpoId fixture -GpoName Fixture -Side computer -Maximum 50 -ObservedAt now).rows
            }
            $second = '<Policy><Name>Other</Name><State>Disabled</State><Category>Display</Category></Policy>'
            $two = $x.Replace('</Extension>', "$second</Extension>")
            $captionA = $x.Replace('</Policy>', '<Text><Name>Caption A</Name></Text></Policy>')
            $captionB = $captionA.Replace('Caption A','Caption B')
            $duplicate = $captionA.Replace('</Extension>', ([xml]$captionB).SelectSingleNode('//Policy').OuterXml + '</Extension>')
            $nested = @'
            <DropDownList><Name>Color:</Name><Value><Name>Blue</Name></Value></DropDownList>
            <EditText><Name>Title</Name><Value>Test</Value></EditText>
            <CheckBox><Name>Show</Name><State>Disabled</State></CheckBox>
            <ListBox><Name>Items</Name><ExplicitValue>true</ExplicitValue><Additive>true</Additive><Value>
            <Element><Name>A</Name><Data>1</Data></Element><Element><Data>2</Data></Element></Value></ListBox>
            <MultiText><Value><String>One</String><String>Two</String></Value></MultiText>
            <Text><Name>Caption</Name></Text><EditText><Name>Example password</Name><Value>invented-private</Value></EditText>
            '@
            [ordered]@{
                engine = $PSVersionTable.PSVersion.ToString()
                single = Rows $x
                captions = @(Rows $duplicate)
                captionA = (Rows $captionA).part_ids
                captionB = (Rows $captionB).part_ids
                changed = Rows ($x.Replace('Enabled','Disabled'))
                two = @(Rows $two)
                equal = @(Rows ($two.Replace('Disabled','Enabled')))
                conflict = @(Rows ($two.Replace('Other','Sample').Replace('Display','System/Scripts')))
                nested = Rows ($x.Replace('</Policy>', "$nested</Policy>"))
                facts = (ConvertFrom-SLIGpoReportXml $x).attributes.gpo_settings
            } | ConvertTo-Json -Depth 12 -Compress
            """;
        var result = await DirectorySnapshotReader.RunCollectorAsync(policy.ModuleId, request, CancellationToken.None);
        Assert.StartsWith("5.1.", result["engine"]!.ToString());
        var single = result["single"]!;
        var merged = Assert.Single(result["captions"]!.AsArray())!;
        var expected = result["captionA"]!.AsArray().Concat(result["captionB"]!.AsArray()).Select(id => id!.ToString()).Distinct();
        Assert.Equal(expected, merged["part_ids"]!.AsArray().Select(id => id!.ToString()));
        Assert.Equal("Policy", single["path"]!.ToString());
        Assert.Equal(single["id"]!.ToString(), result["changed"]!["id"]!.ToString());
        Assert.Equal(new[] {
            "setting-047ca226-48a6-4a5c-be04-cf4ffc3eddf3", "setting-d337b506-1bd2-866a-d43a-391739b1b5be",
            "setting-31b83a95-48f0-97c2-1cf0-fd47236707db", "setting-5af4ad94-4c8c-64d1-077e-4f75a186d525",
            "setting-f5703cb5-d990-1dde-2eb1-d36e15075e6d"
        }, single["part_ids"]!.AsArray().Select(id => id!.ToString()));
        Assert.Equal("c24bdaf78444bd5c6bc094901ce2bad80cb0a2cc4ef53ab3aa9f844de05e42b4",
            Assert.Single(result["facts"]!.AsArray())!["sha256"]!.ToString());
        Assert.Equal(new[] { "System/Scripts", "Display" }, result["two"]!.AsArray().Select(r => r!["category"]!.ToString()));
        Assert.Equal("Disabled", result["two"]![1]!["value_display"]!.ToString());
        Assert.Equal(2, result["equal"]!.AsArray().Count);
        Assert.Equal(2, result["conflict"]!.AsArray().Select(r => r!["id"]!.ToString()).Distinct().Count());
        Assert.Equal("Enabled\nCount: 42\nColor: Blue\nTitle: Test\nShow: Disabled\nItems: A = 1, 2\nOne, Two",
            result["nested"]!["value_display"]!.ToString());
        Assert.DoesNotContain("invented-private", result.ToJsonString());
    }

    [Fact]
    public async Task EmbeddedGpoNormalizerKeepsAuditModesAndEachRightWithItsMembers()
    {
        if (!OperatingSystem.IsWindows()) return;
        var policy = Policy("gpo-full");
        var request = DirectorySnapshotReader.Request(policy);
        request["collector"] = """
            param($Policy, $LocalDc, $LocalSysvol)
            [xml]$fixture = @'
            <GPO><Computer><ExtensionData><Extension>
                <AuditSetting><SubcategoryGuid>0cce9215-69ae-11d9-bed3-505054503030</SubcategoryGuid><SettingValue>0</SettingValue></AuditSetting>
                <AuditSetting><SubcategoryGuid>0cce9216-69ae-11d9-bed3-505054503030</SubcategoryGuid><InclusionSetting>Success</InclusionSetting></AuditSetting>
                <AuditSetting><SubcategoryGuid>0cce9217-69ae-11d9-bed3-505054503030</SubcategoryGuid><SettingValue>2</SettingValue></AuditSetting>
                <AuditSetting><SubcategoryGuid>0cce921b-69ae-11d9-bed3-505054503030</SubcategoryGuid><InclusionSetting>Success and Failure</InclusionSetting></AuditSetting>
                <AuditSetting><SubcategoryGuid>0cce921c-69ae-11d9-bed3-505054503030</SubcategoryGuid><SettingValue>2</SettingValue></AuditSetting>
                <AuditSetting><SubcategoryGuid>0cce9224-69ae-11d9-bed3-505054503030</SubcategoryGuid></AuditSetting>
                <UserRightsAssignment><Name>SeServiceLogonRight</Name><Member><Name>LOCAL SERVICE</Name></Member><Member><Name>NETWORK SERVICE</Name></Member></UserRightsAssignment>
                <UserRightsAssignment><Name>SeBatchLogonRight</Name><Member><Name>LOCAL SERVICE</Name></Member><Member><SID>S-1-5-21-100000001-200000002-300000003-1001</SID></Member></UserRightsAssignment>
            </Extension></ExtensionData></Computer></GPO>
            '@
            ConvertTo-SLIGpoV2Settings -Xml $fixture -GpoId fixture -GpoName 'Fixture GPO' -Side computer -Maximum 50 -ObservedAt '2026-11-27T10:00:00Z' |
                ConvertTo-Json -Depth 12 -Compress
            """;

        var result = await DirectorySnapshotReader.RunCollectorAsync(policy.ModuleId, request, CancellationToken.None);
        var auditRows = result["rows"]!.AsArray().Where(row => row?["setting_name"]?.ToString() == "SubcategoryGuid")
            .ToDictionary(row => row!["value_display"]!.ToString()[4..8], row => row!["audit_mode"]?.ToString());

        Assert.Equal("0", auditRows["9215"]);
        Assert.Equal("1", auditRows["9216"]);
        Assert.Equal("2", auditRows["9217"]);
        Assert.Equal("3", auditRows["921b"]);
        Assert.Equal("2", auditRows["921c"]);
        Assert.Null(auditRows["9224"]);

        var rights = result["rows"]!.AsArray().Where(row => row?["category"]?.ToString() == "User Rights Assignment")
            .ToDictionary(row => row!["setting_name"]!.ToString(), row => row!["value_display"]!.ToString());
        Assert.Equal(2, rights.Count);
        Assert.Equal("LOCAL SERVICE\nNETWORK SERVICE", rights["SeServiceLogonRight"]);
        Assert.Equal("LOCAL SERVICE\nS-1-5-21-100000001-200000002-300000003-1001", rights["SeBatchLogonRight"]);
    }

    [Fact]
    public async Task CollectorMapsNativeFailuresWithoutIncludingExceptionText()
    {
        if (!OperatingSystem.IsWindows()) return;
        var policy = Policy();
        var request = DirectorySnapshotReader.Request(policy);
        ReplaceFunction(request, "New-Entry", """
            function New-Entry {
                throw [ComponentModel.Win32Exception]::new(5, 'fixture private LDAP details')
            }
            """);
        var error = await Assert.ThrowsAsync<SnapshotCaptureException>(() =>
            DirectorySnapshotReader.RunCollectorAsync(policy.ModuleId, request, CancellationToken.None));
        Assert.Equal("agent_ad_ldap_root_dse_failed", error.Code);
        Assert.Contains("LDAP RootDSE", error.Detail);
        Assert.Contains("Win32Exception, HResult 0x80004005, native error 5", error.Detail);
        Assert.DoesNotContain("fixture private", error.Detail);
    }

    [Fact]
    public async Task ReplicationReaderUsesWindowsNeighborProperties()
    {
        if (!OperatingSystem.IsWindows()) return;
        var policy = Policy();
        var request = DirectorySnapshotReader.Request(policy);
        request["reader"] = request["collector"]!.DeepClone();
        request["collector"] = """
            param($Policy, $LocalDc, $LocalHost)
            Add-Type -AssemblyName System.DirectoryServices
            $type = [DirectoryServices.ActiveDirectory.ReplicationNeighbor]
            $reader = [scriptblock]::Create($request.reader).Ast.Find({
                param($node)
                $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-ReplicationRead'
            }, $true)
            $properties = $reader.FindAll({
                param($node)
                $node -is [Management.Automation.Language.MemberExpressionAst] -and $node.Expression.Extent.Text -eq '$n'
            }, $true) | ForEach-Object { $_.Member.Value }
            @{ requested = @($properties); unknown = @($properties | Where-Object { $_ -notin $type.GetProperties().Name }) } | ConvertTo-Json -Compress
            """;
        var result = await DirectorySnapshotReader.RunCollectorAsync(policy.ModuleId, request, CancellationToken.None);
        Assert.NotEmpty(result["requested"]!.AsArray());
        Assert.Empty(result["unknown"]!.AsArray());
    }

    [Theory]
    [InlineData("down", true)]
    [InlineData("hangRemote", false)]
    [InlineData("hangLocal", true)]
    [InlineData("healthy", true)]
    [InlineData("healthy", false)]
    [InlineData("denied", true)]
    [InlineData("missing", false)]
    public async Task PartnerReplication(string scenario, bool remoteFirst)
    {
        if (!OperatingSystem.IsWindows()) return;
        const int seconds = 14;
        const string remote = "aa.example.test";
        var policy = Policy();
        var request = DirectorySnapshotReader.Request(policy);
        request["local_dc"] = LocalDc;
        request["local_host"] = LocalDc;
        request["policy"]!["capture_seconds"] = seconds;
        ReplaceFunction(request, "New-Entry", RootDse);
        ReplaceFunction(request, "Search-Rows", $$"""
            function Search-Rows($Dc,$Base,$Filter) {
                if ($Filter -eq '(objectClass=domainDNS)') {
                    @{ objectsid=$policy.domain_sid; objectguid='440c6e5e-25aa-4bc0-a94c-5442eef94a10'; objectclass=@('domainDNS') }
                }
                if ('{{scenario}}' -eq 'missing') {
                    if ($Filter -eq '(objectClass=nTDSDSA)' -and 'invocationid' -in $args[0]) {
                        @{ distinguishedname='CN=NTDS Settings,CN=AA,CN=Servers,CN=Site,CN=Sites,DC=example,DC=test';
                           objectguid='440c6e5e-25aa-4bc0-a94c-5442eef94a13'; invocationid='440c6e5e-25aa-4bc0-a94c-5442eef94a14' }
                    }
                    if ($Filter -eq '(objectClass=server)') { @{ serverreference='CN=AA,DC=example,DC=test' } }
                }
                if ($Filter -like '*userAccountControl*') {
                    $a = @{ objectguid='440c6e5e-25aa-4bc0-a94c-5442eef94a11'; objectclass=@('computer'); dnshostname='{{LocalDc}}'; name='DC'; distinguishedname='CN=DC,DC=example,DC=test' }
                    $b = @{ objectguid='440c6e5e-25aa-4bc0-a94c-5442eef94a12'; objectclass=@('computer'); dnshostname='{{remote}}'; name='AA'; distinguishedname='CN=AA,DC=example,DC=test' }
                    if (${{(remoteFirst ? "true" : "false")}}) { $b; $a } else { $a; $b }
                }
            }
            """);
        foreach (var name in new[] { "Read-LocalHealth", "Read-LocalPatchLevel", "Read-DcSrvTargets" })
            ReplaceFunction(request, name, $"function {name} {{ @{{}} | Out-Null }}");
        ReplaceFunction(request, "Read-DcRootDse", $$"""
            function Read-DcRootDse($Dc) {
                if ($Dc -eq '{{remote}}') {
                    Add-Type -AssemblyName System.DirectoryServices.Protocols
                    if ('{{scenario}}' -eq 'down') { throw [DirectoryServices.Protocols.LdapException]::new(81) }
                    if ('{{scenario}}' -eq 'denied') { throw [UnauthorizedAccessException]::new() }
                }
                $Dc
            }
            """);
        ReplaceFunction(request, "Read-LdapPosture", "function Read-LdapPosture { @{} }");
        var marker = Path.GetTempFileName();
        var path = marker.Replace("'", "''");
        try
        {
            ReplaceFunction(request, "Invoke-DcLocator", $$"""
                function Invoke-DcLocator($Dc) {
                    [IO.File]::AppendAllText('{{path}}', "locator:$Dc;")
                }
                """);
            ReplaceFunction(request, "Read-ReplicationNeighbors", $$"""
                function Read-ReplicationNeighbors($Dc) {
                    [IO.File]::AppendAllText('{{path}}', "read:$Dc;")
                    $local = $Dc -eq '{{LocalDc}}'
                    $hang = (('{{scenario}}' -eq 'hangLocal' -and $local) -or ('{{scenario}}' -eq 'hangRemote' -and !$local))
                    $source = if ($local) { '{{remote}}' } else { '{{LocalDc}}' }
                    $failed = '{{scenario}}' -eq 'down'
                    foreach ($part in 'DC=example','CN=Configuration','CN=Schema','DC=DomainDnsZones','DC=ForestDnsZones') {
                        $row = [pscustomobject]@{ SourceServer=$source; PartitionName=$part;
                            SourceInvocationId=[guid]'440c6e5e-25aa-4bc0-a94c-5442eef94a14';
                            LastAttemptedSync=[datetime]'2026-11-28T17:00:00Z'; LastSuccessfulSync=[datetime]'2026-11-28T16:00:00Z';
                            ConsecutiveFailureCount=2*[int]$failed; LastSyncResult=1722*[int]$failed }
                        if ($hang -and $part -eq 'CN=Configuration') {
                            if ($local) {
                                [Console]::Out.Write('{"naming_context":')
                                [Console]::Out.Flush()
                                [IO.File]::AppendAllText('{{path}}', 'after-first;')
                                [Threading.Thread]::Sleep(60000)
                            }
                            $row | Add-Member -Force ScriptProperty SourceServer {
                                [IO.File]::AppendAllText('{{path}}', 'second-name;')
                                [Threading.Thread]::Sleep(60000)
                            }
                        }
                        if ('{{scenario}}' -eq 'missing' -and $local) {
                            $row.SourceServer = ''
                            $row
                            $row = $row.PSObject.Copy()
                            $row.SourceInvocationId = [guid]'440c6e5e-25aa-4bc0-a94c-5442eef94a15'
                            $row
                            $row = $row.PSObject.Copy()
                            $row.SourceInvocationId = [guid]'440c6e5e-25aa-4bc0-a94c-5442eef94a16'
                            $row.LastSyncResult = 1722
                            $row | Add-Member -Force ScriptProperty SourceServer { throw 'unavailable' }
                        }
                        $row
                    }
                }
                """);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(seconds + 3));
            var timer = System.Diagnostics.Stopwatch.StartNew();
            var raw = await DirectorySnapshotReader.RunCollectorAsync(policy.ModuleId, request, timeout.Token);
            timer.Stop();
            output.WriteLine($"{scenario} completed in {timer.Elapsed.TotalSeconds:F3} s");
            Assert.StartsWith($"locator:{LocalDc};read:{LocalDc};", File.ReadAllText(marker));
            var trace = File.ReadAllText(marker);
            var health = raw["health"]!.AsArray();
            Assert.Equal(LocalDc, health[0]!["properties"]!["dnshostname"]!.ToString());
            var rows = raw["replication"]!.AsArray();
            if (scenario == "down")
            {
                Assert.DoesNotContain(remote, trace);
                Assert.Null(health[1]!["checks"]!["advertising_state"]);
                Assert.Equal("failed", health[1]!["checks"]!["connectivity_state"]!.ToString());
                Assert.All(rows, row => {
                    Assert.Equal(1722, row!["last_replication_result"]!.GetValue<int>());
                    Assert.Equal(2, row["consecutive_failure_count"]!.GetValue<int>());
                });
            }
            if (scenario is "down" or "hangRemote" or "hangLocal")
            {
                var localHang = scenario == "hangLocal";
                if (scenario != "down") Assert.Contains("read:" + (localHang ? LocalDc : remote), trace);
                Assert.Equal("replication_unavailable", health[localHang ? 0 : 1]!["replication_error"]!.ToString());
                if (scenario != "down")
                {
                    Assert.Contains(localHang ? "after-first;" : "second-name;", trace);
                    var partial = rows.Where(r => r!["destination_dc"]!.ToString() == (localHang ? LocalDc : remote)).ToArray();
                    Assert.Equal(localHang ? 1 : 2, partial.Length);
                    Assert.Equal("DC=example", partial[0]!["naming_context"]!.ToString());
                    Assert.Equal(localHang ? remote : LocalDc, partial[0]!["source_dc"]!.ToString());
                    if (!localHang)
                    {
                        Assert.Null(partial[1]!["source_dc"]);
                        Assert.Equal("CN=Configuration", partial[1]!["naming_context"]!.ToString());
                        Assert.Equal(0, partial[1]!["last_replication_result"]!.GetValue<int>());
                    }
                }
                Assert.Equal(5, rows.Count(row => row!["destination_dc"]!.ToString() == (localHang ? remote : LocalDc)));
                return;
            }
            Assert.Contains("read:" + remote, trace);
            if (scenario != "missing")
            {
                string[] partitions = ["DC=example", "CN=Configuration", "CN=Schema", "DC=DomainDnsZones", "DC=ForestDnsZones"];
                var expected = new[] { (remote, LocalDc), (LocalDc, remote) }
                    .SelectMany(pair => partitions.Select(part => (pair.Item1, pair.Item2, part)));
                Assert.Equal(expected.Order(), rows.Select(r => (r!["source_dc"]!.ToString(),
                    r["destination_dc"]!.ToString(), r["naming_context"]!.ToString())).Order());
                return;
            }
            JsonNode?[] Links() => AdSnapshotModule.Normalize(raw, policy, Helpers.Now)["ad_domain_health"].Data["records"]!.AsArray()
                .Where(r => r!["identity"]!["kind"]!.ToString() == "replication_link").ToArray();
            var links = Links();
            static string[] AnonymousKeys(JsonNode?[] records) => records
                .Where(r => r!["attributes"]!["source_dc"] is null)
                .Select(r => $"{r!["attributes"]!["naming_context"]}|{r["attributes"]!["last_replication_result"]}|{r["record_key"]}|{r["identity"]!["object_guid"]}")
                .Order().ToArray();
            raw["replication"] = new JsonArray(rows.Reverse().Select(r => r!.DeepClone()).ToArray());
            Assert.Equal(AnonymousKeys(links), AnonymousKeys(Links()));
            Assert.Equal(20, links.Select(r => r!["identity"]!["object_guid"]!.ToString()).Distinct().Count());
            Assert.Equal(10, links.Count(r => string.IsNullOrEmpty(r!["attributes"]!["source_dc"]?.ToString())));
            Assert.Contains(links, r => r!["attributes"]!["source_dc"]?.ToString() == remote &&
                r["attributes"]!["last_replication_success_utc"]?.ToString() == "2026-11-28T16:00:00.0000000Z");
        }
        finally { File.Delete(marker); }
    }

    private static SnapshotPolicy Policy(string name = "ad-full")
    {
        var policy = SnapshotModuleTests.Policy(name);
        var config = policy.Config;
        config["domain_dns"] = Domain;
        config["dc"] = new JsonArray();
        config["search_bases"] = new JsonArray();
        config["expensive_flags"] = new JsonObject();
        return SnapshotPolicy.Parse(policy.ModuleId, config);
    }

    private static void ReplaceFunction(JsonObject request, string name, string replacement)
    {
        var collector = request["collector"]!.GetValue<string>();
        var function = Regex.Match(collector, $"(?ms)^function {Regex.Escape(name)}\\b.*?^}}[ \\t]*\\r?$");
        Assert.True(function.Success);
        request["collector"] = collector.Remove(function.Index, function.Length).Insert(function.Index, replacement);
    }
}
