using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Security.AccessControl;
using System.Diagnostics;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Win32;
using Microsoft.VisualBasic.FileIO;
using Sli.Agent.Core;

namespace Sli.Agent.Windows;

[SupportedOSPlatform("windows")]
public sealed class NativeWindowsAudit : IWindowsAudit
{
    private readonly WindowsAuditApi _api = new();
    private readonly WindowsAuditManager _manager;
    private readonly WorkstationFolderAuditManager _folderAudit;
    public NativeWindowsAudit(string directory, IDurableFiles files)
        : this(directory, files, new NativeFileAuditApi(), null) { }
    internal NativeWindowsAudit(string directory, IDurableFiles files, IFileAuditApi fileApi, IWindowsAuditApi? auditApi = null)
    {
        _manager = new(directory, files, auditApi ?? _api);
        _folderAudit = new(directory, files, fileApi);
    }
    public string? ReadbackError => _api.BackupKeyError ?? _api.ReadbackError;
    public Guid[]? BackupKeyObjects() => _manager.BackupKeyObjects();
    public void RefreshPolicyReadback() => _manager.RefreshPolicyReadback();
    public JsonObject Reconcile(AgentPolicy policy, DateTimeOffset now)
    {
        var previous = ReadbackError;
        var report = _manager.Reconcile(policy, now);
        var folderTargets = _folderAudit.Reconcile(policy, now);
        if (folderTargets.Count > 0 && report["windows_audit"] is JsonObject windowsAudit)
            windowsAudit[WorkstationFolderAudit.ReportKey] = folderTargets;
        if (ReadbackError is { } error && error != previous)
        {
            try { EventLog.WriteEntry("SLIAgentNet", error, EventLogEntryType.Warning); }
            catch (Exception ex) when (ex is not OperationCanceledException) { Trace.TraceWarning(error); }
        }
        return report;
    }
}

/// <summary>Native audit calls and fixed local ADSI operations; no server supplied commands.</summary>
[SupportedOSPlatform("windows")]
public sealed partial class WindowsAuditApi : IWindowsAuditApi
{
    public static bool HasDomainRootAudit(string sddl)
    {
        var acl = new RawSecurityDescriptor(sddl).SystemAcl;
        return acl is not null && acl.Cast<GenericAce>().Any(ace => ace is QualifiedAce rule
            && !rule.IsCallback && rule.AceQualifier == AceQualifier.SystemAudit
            && (rule.AceFlags & (AceFlags.SuccessfulAccess | AceFlags.ContainerInherit)) == (AceFlags.SuccessfulAccess | AceFlags.ContainerInherit)
            && (rule.AceFlags & AceFlags.NoPropagateInherit) == 0
            && (rule.AccessMask & (0x20 | 0x10000000 | 0x40000000)) != 0
            && (rule.SecurityIdentifier.IsWellKnown(WellKnownSidType.WorldSid) || rule.SecurityIdentifier.IsWellKnown(WellKnownSidType.AuthenticatedUserSid))
            && (rule is not ObjectAce obj || obj.ObjectAceFlags == ObjectAceFlags.None));
    }

    public string WithDomainRootAudit(string sddl)
    {
        if (HasDomainRootAudit(sddl)) return sddl;
        var descriptor = new RawSecurityDescriptor(sddl);
        descriptor.SystemAcl ??= new RawAcl(GenericAcl.AclRevisionDS, 1);
        int index = 0;
        while (index < descriptor.SystemAcl.Count && (descriptor.SystemAcl[index].AceFlags & AceFlags.Inherited) == 0) index++;
        descriptor.SystemAcl.InsertAce(index, new CommonAce(AceFlags.ContainerInherit | AceFlags.SuccessfulAccess,
            AceQualifier.SystemAudit, 0x20, new SecurityIdentifier(WellKnownSidType.WorldSid, null), false, null));
        descriptor.SetFlags(descriptor.ControlFlags | ControlFlags.SystemAclPresent);
        return descriptor.GetSddlForm(AccessControlSections.Audit);
    }

    public DomainRootAuditSnapshot? ReadDomainRootAudit()
    {
        var result = DomainRootRequest(new JsonObject());
        string domain = result["domain"]!.GetValue<string>(), sddl = result["sddl"]!.GetValue<string>();
        // The legacy WriteProperty journal and the replication journal own
        // disjoint entries on the same object. Keep the latter out of legacy
        // comparisons, and always merge their actual state back at write time.
        var baseline = WithDirectoryMask(DcAuditPlan.ReplicationRights, sddl, 0);
        return new(domain, baseline, HasDomainRootAudit(baseline));
    }

    public void SetDomainRootAudit(string domain, string expected, string sddl)
    {
        if (!IsSystem) throw new AgentException("agent_audit_system_required");
        var data = DomainRootRequest(new JsonObject());
        string current = data["sddl"]!.ToString();
        const string name = DcAuditPlan.ReplicationRights;
        if (data["domain"]!.ToString() != domain || WithDirectoryMask(name, current, 0) != expected)
            throw new AgentException("agent_audit_setting_changed");
        DomainRootRequest(new JsonObject { ["identity"] = data["identity"]!.ToString(), ["domain"] = domain,
            ["expected"] = current, ["sddl"] = WithDirectoryMask(name, sddl, DirectoryAuditMask(name, current)) });
    }

    internal const string TemplateContainerScript = """
                if ($request.templateContainer -eq $true) {
                    $domain = [string]$dse.Properties['configurationNamingContext'][0]
                    if ([string]::IsNullOrWhiteSpace($domain)) { throw 'configuration' }
                    $dn = 'CN=Certificate Templates,CN=Public Key Services,CN=Services,' + $domain
                }
            """;

    internal const string DomainAuditScript = """
            $ErrorActionPreference = 'Stop'
            [Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
            [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
            $step = 'bind'
            try {
                $request = [Console]::In.ReadToEnd() | ConvertFrom-Json
                $auth = [DirectoryServices.AuthenticationTypes]::Secure -bor [DirectoryServices.AuthenticationTypes]::Signing -bor [DirectoryServices.AuthenticationTypes]::Sealing
                $backup = $request.listBackupKeys -or $null -ne $request.backupKey
                $serverBind = $request.lapsSchema -eq $true -or $backup -or $request.systemContainer -eq $true -or $request.templateContainer -eq $true
                $server = 'LDAP://localhost/'
                if ($serverBind) {
                    $auth = $auth -bor [DirectoryServices.AuthenticationTypes]::ServerBind
                    $server = 'LDAP://' + [Environment]::MachineName + '/'
                }
                $dse = [DirectoryServices.DirectoryEntry]::new(($server + 'RootDSE'), [NullString]::Value, [NullString]::Value, $auth)
                $domain = [string]$dse.Properties['defaultNamingContext'][0]
                if ([string]::IsNullOrWhiteSpace($domain)) { throw 'domain' }
                $dn = if ($request.policyContainer -eq $true) { 'CN=Policies,CN=System,' + $domain } else { $domain }
                if ($serverBind) {
                    $hostName = [string]$dse.Properties['dnsHostName'][0]
                    if ([Uri]::CheckHostName($hostName) -ne [UriHostNameType]::Dns) { throw 'host' }
                    $server = 'LDAP://' + $hostName + '/'
                }
            """ + "\n" + TemplateContainerScript + "\n" + """
                if ($request.localController) {
                    # Follow the local DSA's server reference, never a name from the event.
                    $hostName = [string]$dse.Properties['dnsHostName'][0]
                    $machine = [Environment]::MachineName
                    if ($hostName.Split('.')[0] -ine $machine -or $dse.Properties['isSynchronized'][0] -ne 'TRUE') { throw 'host' }
                    $entry = [DirectoryServices.DirectoryEntry]::new(($server + $dse.Properties['serverName'][0]), [NullString]::Value, [NullString]::Value, $auth)
                    $entry.PSBase.RefreshCache([string[]]@('serverReference'))
                    $root = [DirectoryServices.DirectoryEntry]::new(($server + $entry.PSBase.Properties['serverReference'][0]), [NullString]::Value, [NullString]::Value, $auth)
                    $root.PSBase.RefreshCache([string[]]@('objectSid','objectClass','dNSHostName','sAMAccountName','userAccountControl'))
                    $props = $root.PSBase.Properties
                    if ($props['objectClass'] -notcontains 'computer' -or $props['dnsHostName'][0] -ine $hostName -or
                        $props['samAccountName'][0] -ine ($machine + '$') -or ([int]$props['userAccountControl'][0] -band 8194) -ne 8192) { throw 'host' }
                    $sid = [Security.Principal.SecurityIdentifier]::new([byte[]]$props['objectSid'][0], 0)
                    $account = $sid.Translate([Security.Principal.NTAccount]).Value.Split('\')
                    if ($account.Count -ne 2 -or $account[1] -ine ($machine + '$')) { throw 'host' }
                    @{ sid = $sid.Value; hostName = $hostName; netbios = $account[0] } | ConvertTo-Json -Compress
                    return
                }
                if ($request.lapsSchema -eq $true) {
                    $schemaDn = [string]$dse.Properties['schemaNamingContext'][0]
                    if ([string]::IsNullOrWhiteSpace($schemaDn)) { throw 'schema' }
                    $container = [DirectoryServices.DirectoryEntry]::new(($server + $schemaDn), [NullString]::Value, [NullString]::Value, $auth)
                    $search = [DirectoryServices.DirectorySearcher]::new($container)
                    $search.SearchScope = [DirectoryServices.SearchScope]::OneLevel
                    $search.ReferralChasing = [DirectoryServices.ReferralChasingOption]::None
                    $search.Filter = '(&(objectClass=attributeSchema)(|(lDAPDisplayName=ms-Mcs-AdmPwd)(lDAPDisplayName=msLAPS-Password)))'
                    [void]$search.PropertiesToLoad.Add('schemaIDGUID')
                    $results = $search.FindAll()
                    $ids = @(foreach ($result in $results) {
                        ([Guid]::new([byte[]]$result.Properties['schemaidguid'][0])).ToString('D')
                    })
                    @{ ids = $ids } | ConvertTo-Json -Compress
                    return
                }
                if ($request.systemContainer -eq $true) {
                    $dn = 'CN=System,' + $domain
                    $schemaDn = [string]$dse.Properties['schemaNamingContext'][0]
                    if ([string]::IsNullOrWhiteSpace($schemaDn)) { throw 'schema' }
                    $container = [DirectoryServices.DirectoryEntry]::new(($server + $schemaDn), [NullString]::Value, [NullString]::Value, $auth)
                    $step = 'search'
                    $search = [DirectoryServices.DirectorySearcher]::new($container)
                    $search.SearchScope = [DirectoryServices.SearchScope]::OneLevel
                    $search.ReferralChasing = [DirectoryServices.ReferralChasingOption]::None
                    $search.Filter = '(&(objectClass=classSchema)(lDAPDisplayName=secret))'
                    [void]$search.PropertiesToLoad.Add('schemaIDGUID')
                    $class = $search.FindOne()
                    if ($null -eq $class) { throw 'schema' }
                    $secretClass = ([Guid]::new([byte[]]$class.Properties['schemaidguid'][0])).ToString('D')
                    if ($request.sddl -and $request.secretClass -cne $secretClass) { throw 'conflict' }
                    $step = 'bind'
                }
                if ($request.listBackupKeys) {
                    $container = [DirectoryServices.DirectoryEntry]::new(($server + 'CN=System,' + $domain), [NullString]::Value, [NullString]::Value, $auth)
                    $container.RefreshCache([string[]]@('distinguishedName'))
                    $step = 'search'
                    $search = [DirectoryServices.DirectorySearcher]::new($container)
                    $search.SearchScope = [DirectoryServices.SearchScope]::OneLevel
                    $search.ReferralChasing = [DirectoryServices.ReferralChasingOption]::None
                    $search.Filter = '(&(objectClass=secret)(cn=BCKUPKEY*))'
                    [void]$search.PropertiesToLoad.Add('distinguishedName')
                    [void]$search.PropertiesToLoad.Add('objectGUID')
                    $search.PageSize = 100
                    $results = $search.FindAll()
                    $ids = @(foreach ($result in $results) {
                        $keyDn = [string]$result.Properties['distinguishedname'][0]
                        if ($keyDn -notmatch $request.secretPattern) { continue }
                        ([Guid]::new([byte[]]$result.Properties['objectguid'][0])).ToString('D')
                    })
                    @{ objects = $ids } | ConvertTo-Json -Compress
                    return
                }
                if ($backup) {
                    $id = ([Guid]::ParseExact($request.backupKey, 'D')).ToString('D')
                    $dn = '<GUID=' + $id + '>'
                }
                $root = [DirectoryServices.DirectoryEntry]::new(($server + $dn), [NullString]::Value, [NullString]::Value, $auth)
                # Bypass the Windows PowerShell ADSI adapter for DirectoryEntry members.
                if ($backup) {
                    # Revalidate the journal target without enumerating its siblings.
                    $root.PSBase.RefreshCache([string[]]@('objectGUID','distinguishedName','objectClass'))
                    $keyDn = [string]$root.PSBase.Properties['distinguishedName'][0]
                    if ($root.PSBase.Guid.ToString('D') -cne $id -or $keyDn -notmatch $request.secretPattern -or
                        -not $keyDn.EndsWith((',CN=System,' + $domain), [StringComparison]::OrdinalIgnoreCase) -or
                        $root.PSBase.Properties['objectClass'] -notcontains 'secret') { throw 'conflict' }
                } else { $root.PSBase.RefreshCache([string[]]@('objectGUID')) }
                $step = 'SACL read'
                $root.PSBase.Options.SecurityMasks = [DirectoryServices.SecurityMasks]::Sacl
                $root.PSBase.RefreshCache([string[]]@('ntSecurityDescriptor'))
                $security = $root.PSBase.ObjectSecurity
                $sddl = $security.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Audit)
                if ($null -ne $request.sddl) {
                    $step = 'SACL write'
                    if ($request.domain -cne $domain -or $request.expected -cne $sddl -or
                        ($request.identity -and $request.identity -cne $root.PSBase.Guid.ToString('D'))) { throw 'conflict' }
                    $security.SetSecurityDescriptorSddlForm([string]$request.sddl, [Security.AccessControl.AccessControlSections]::Audit)
                    $root.PSBase.ObjectSecurity = $security
                    $root.PSBase.CommitChanges()
                    $step = 'SACL read'
                    $root.PSBase.RefreshCache([string[]]@('ntSecurityDescriptor'))
                    $sddl = $root.PSBase.ObjectSecurity.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Audit)
                }
                @{ domain = $domain; identity = $root.PSBase.Guid.ToString('D'); sddl = $sddl; secretClass = $secretClass } | ConvertTo-Json -Compress
            } catch {
                $cause = $_.Exception.GetBaseException()
                $type = $cause.GetType().Name
                if ($type -cnotin @('COMException','DirectoryServicesCOMException','UnauthorizedAccessException','InvalidOperationException','SecurityException','RuntimeException','MethodException')) { $type = 'Exception' }
                @{ step = $step; result = $cause.HResult; type = $type } | ConvertTo-Json -Compress
            }
            finally {
                if ($null -ne $entry) { try { $entry.PSBase.Dispose() } catch {} }
                if ($null -ne $results) { try { $results.Dispose() } catch {} }
                if ($null -ne $search) { try { $search.Dispose() } catch {} }
                if ($null -ne $container) { try { $container.PSBase.Dispose() } catch {} }
                if ($null -ne $root) { try { $root.PSBase.Dispose() } catch {} }
                if ($null -ne $dse) { try { $dse.PSBase.Dispose() } catch {} } }
            """;

    public static LocalController? ReadLocalController()
    {
        try
        {
            var row = DomainRootRequest(new JsonObject { ["localController"] = true });
            return new(row["sid"]!.ToString(), row["hostName"]!.ToString(), row["netbios"]!.ToString());
        }
        catch (Exception error) when (error is not OperationCanceledException) { return null; }
    }

    private static IReadOnlySet<Guid>? _lapsAttributes;
    private static long _refreshLaps;

    // Called on the DC collection loop only. A missing extension or a failed
    // schema lookup must not prevent collection of other 4662 events.
    public static IReadOnlySet<Guid>? LapsAttributes()
    {
        if (Environment.TickCount64 < _refreshLaps) return _lapsAttributes;
        try
        {
            var result = DomainRootRequest(new JsonObject { ["lapsSchema"] = true });
            _lapsAttributes = DcBackupKeyAudit.ReadInventory(result["ids"]);
        }
        catch (BackupKeyAuditException) { _lapsAttributes = null; }
        _refreshLaps = Environment.TickCount64 + (_lapsAttributes is { Count: > 0 } ? 3600000 : 60000);
        return _lapsAttributes;
    }

    private static readonly DirectoryReads Reads = new(() => Environment.TickCount64);

    private static JsonObject DomainRootRequest(JsonObject request) => Reads.Run(request, RunDomainRootRequest);

    private static JsonObject RunDomainRootRequest(JsonObject request)
    {
        bool backup = request["listBackupKeys"] is not null || request["backupKey"] is not null;
        if (backup) request["secretPattern"] = DcBackupKeyAudit.SecretPattern;
        // Enable SeSecurityPrivilege on the process token before starting ADSI under that token.
        SecurityPrivilege EnablePrivilege()
        {
            try { return new SecurityPrivilege(); }
            catch (FileAuditNativeReadException error)
            {
                throw new BackupKeyAuditException("privilege", unchecked((int)(0x80070000u | error.NativeStatus)), nameof(FileAuditNativeReadException));
            }
        }
        using var privilege = request["lapsSchema"] is null && request["localController"] is null ? EnablePrivilege() : null;
        using var process = new Process { StartInfo = new ProcessStartInfo {
            FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(false), StandardOutputEncoding = new UTF8Encoding(false) } };
        foreach (var arg in new[] { "-NoProfile", "-NonInteractive", "-EncodedCommand", Convert.ToBase64String(Encoding.Unicode.GetBytes(DomainAuditScript)) }) process.StartInfo.ArgumentList.Add(arg);
        try
        {
            if (!process.Start()) throw new AgentException("agent_domain_audit_failed");
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            throw new BackupKeyAuditException("helper start", error.HResult, error.GetType().Name);
        }
        try
        {
            var errors = process.StandardError.BaseStream.CopyToAsync(Stream.Null);
            process.StandardInput.Write(request.ToJsonString()); process.StandardInput.Close();
            var output = new StringBuilder(); var buffer = new char[4096]; int count;
            while ((count = process.StandardOutput.Read(buffer, 0, buffer.Length)) > 0)
            {
                if (output.Length + count > 1024 * 1024) throw new AgentException("agent_domain_audit_failed");
                output.Append(buffer, 0, count);
            }
            process.WaitForExit(); errors.GetAwaiter().GetResult();
            return BackupKeyResponse(process.ExitCode, output.ToString());
        }
        catch (Exception error) when (error is not (BackupKeyAuditException or OperationCanceledException))
        {
            throw new BackupKeyAuditException("helper exit", error.HResult, error.GetType().Name);
        }
        finally { if (!process.HasExited) { process.Kill(entireProcessTree: true); process.WaitForExit(); } }
    }

    internal static JsonObject BackupKeyResponse(int exitCode, string output)
    {
        if (exitCode != 0)
            throw new BackupKeyAuditException("helper exit", exitCode is > 0 and <= 65535
                ? unchecked((int)0x80070000) | exitCode : exitCode);
        var response = JsonNode.Parse(output.TrimStart('\uFEFF'))!.AsObject();
        if (response["step"] is { } step)
            throw new BackupKeyAuditException(step.ToString(), response["result"]!.GetValue<int>(), response["type"]?.ToString());
        return response;
    }

    private Dictionary<string, string>? _scopedPolicies;
    internal string? ReadbackError { get; private set; }
    private const string CommandKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit";
    private const string CommandValue = "ProcessCreationIncludeCmdLine_Enabled";
    private const string AuditCse = "{f3ccc681-b74c-4060-9f26-cd84525dca2a}";
    public bool IsSystem => WindowsIdentity.GetCurrent().User?.IsWellKnown(WellKnownSidType.LocalSystemSid) == true;

    public Dictionary<string, int> Query(IReadOnlyCollection<string> guids)
    {
        var result = new Dictionary<string, int>();
        if (guids.Count == 0) return result;
        var ids = guids.Select(Guid.Parse).Order().ToArray();
        using var privilege = new SecurityPrivilege();
        if (!AuditQuerySystemPolicy(ids, (uint)ids.Length, out var buffer))
            throw new FileAuditNativeReadException("agent_audit_query_failed", unchecked((uint)Marshal.GetLastPInvokeError()));
        try
        {
            var size = Marshal.SizeOf<PolicyInformation>();
            for (var i = 0; i < ids.Length; i++)
            {
                var row = Marshal.PtrToStructure<PolicyInformation>(buffer + i * size);
                var id = row.Subcategory.ToString("D");
                if (row.Mask > 4 || !guids.Contains(id) || !result.TryAdd(id, (int)(row.Mask & 3))) throw new AgentException("agent_audit_query_invalid");
            }
            if (result.Count != guids.Count) throw new AgentException("agent_audit_query_invalid");
            return result;
        }
        finally { AuditFree(buffer); }
    }

    public void Set(IReadOnlyDictionary<string, int> changes)
    {
        if (!IsSystem) throw new AgentException("agent_audit_system_required");
        var rows = changes.Select(pair => new PolicyInformation { Subcategory = Guid.Parse(pair.Key), Mask = pair.Value == 0 ? 4u : (uint)pair.Value }).ToArray();
        using var privilege = new SecurityPrivilege();
        if (DomainAuditPolicy() != false) throw new AgentException("agent_audit_policy_changed");
        if (!AuditSetSystemPolicy(rows, (uint)rows.Length)) throw new AgentException("agent_audit_set_failed");
    }

    private static RegistryKey Machine() => RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);

    public (int Build, int Ubr)? ReadDcPatch()
    {
        const string path = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        try
        {
            using var root = Machine();
            using var key = root.OpenSubKey(path);
            if (key?.GetValue("CurrentBuild") is string { Length: >= 1 and <= 6 } text
                && text[0] != '0' && text.All(char.IsAsciiDigit)
                && ReadDword(path, "UBR") is int ubr && ubr >= 0)
                return (int.Parse(text, System.Globalization.CultureInfo.InvariantCulture), ubr);
        }
        catch (Exception failure) when (failure is System.Security.SecurityException or UnauthorizedAccessException or IOException or AgentException)
        {
            // A missing registry observation must not block the rest of the signed report.
        }
        return null;
    }

    public DcLdapAudit.RegistryObservation ReadLdapAudit()
    {
        const string ntds = @"SYSTEM\CurrentControlSet\Services\NTDS\";
        return new(Read("Diagnostics", "16 LDAP Interface Events", 0, 5),
            Read("Parameters", "LDAPServerIntegrity", 1, 2), Read("Parameters", "LdapEnforceChannelBinding", 0, 2));

        static int? Read(string key, string value, int minimum, int maximum)
        {
            try { return ReadDword(ntds + key, value) is int observed && observed >= minimum && observed <= maximum ? observed : null; }
            catch (Exception failure) when (failure is System.Security.SecurityException or UnauthorizedAccessException or IOException or AgentException)
            {
                return null;
            }
        }
    }

    private static int? ReadDword(string path, string name)
    {
        using var root = Machine();
        using var key = root.OpenSubKey(path);
        var value = key?.GetValue(name);
        if (value is null) return null;
        if (value is not int number) throw new AgentException("agent_audit_registry_invalid");
        return number;
    }

    public int? CommandLine
    {
        get
        {
            var value = ReadDword(CommandKey, CommandValue);
            if (value is not (null or 0 or 1)) throw new AgentException("agent_audit_registry_invalid");
            return value;
        }
        set
        {
            if (!IsSystem || value is not (null or 0 or 1)) throw new AgentException("agent_audit_system_required");
            using var root = Machine();
            using var key = root.CreateSubKey(CommandKey);
            if (value is null) key.DeleteValue(CommandValue, false);
            else key.SetValue(CommandValue, value.Value, RegistryValueKind.DWord);
        }
    }

    private static Dictionary<string, (string Path, string? Display)> ReadAuditHistory()
    {
        using var root = Machine();
        using var history = root.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\History\" + AuditCse);
        Dictionary<string, (string, string?)> policies = [];
        if (history is null) return policies;
        if (history.SubKeyCount > 1024) throw new InvalidDataException();
        foreach (var key in history.GetSubKeyNames())
        {
            using var item = history.OpenSubKey(key);
            if (item?.GetValue("FileSysPath") is not string path || string.IsNullOrWhiteSpace(path))
                throw new InvalidDataException();
            if (path.StartsWith(@"\\", StringComparison.Ordinal))
                policies[key] = (path, item.GetValue("DisplayName") as string);
        }
        return policies;
    }

    public bool? DomainAuditPolicy()
    {
        try { return ReadAuditHistory().Count != 0; }
        catch (Exception error) when (error is not OperationCanceledException) { return null; }
    }

    public string Ownership()
    {
        ReadbackError = null;
        try
        {
            var domain = DomainAuditPolicy();
            if (domain != false) return domain == true ? "managed_by_gpo" : "unknown";
            var force = ReadDword(@"SYSTEM\CurrentControlSet\Control\Lsa", "SCENoApplyLegacyAuditPolicy");
            return ReadRsop(force, commandOnly: false);
        }
        catch (Exception exception) when (exception is not OperationCanceledException) { return "unknown"; }
    }

    public string Ownership(IReadOnlyCollection<string> guids)
    {
        ReadbackError = null;
        _scopedPolicies = null;
        // Legacy category policy cannot safely be resolved per subcategory.
        if (ReadDword(@"SYSTEM\CurrentControlSet\Control\Lsa", "SCENoApplyLegacyAuditPolicy") != 1) return Ownership();
        try
        {
            var policies = ReadAuditHistory();
            if (policies.Count == 0) return Ownership();
            return ResolvePolicies(policies.Keys, key =>
            {
                var (directory, display) = policies[key];
                if (display is null) throw new InvalidDataException();
                var path = Path.Combine(directory, @"Microsoft\Windows NT\Audit\audit.csv");
                if (new FileInfo(path).Length > 1024 * 1024) throw new InvalidDataException();
                return (display, new TextFieldParser(path));
            }, guids);
        }
        catch (Exception exception) when (exception is not OperationCanceledException) { return "unknown"; }
    }

    internal string ResolvePolicies(IEnumerable<string> keys, Func<string, (string, TextFieldParser)> open,
        IReadOnlyCollection<string> guids)
    {
        var owners = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        bool complete = true;
        foreach (var key in keys)
        {
            try
            {
                var (display, reader) = open(key);
                using var parser = reader;
                if (string.IsNullOrWhiteSpace(display) || display.Length > 200 || display.Any(char.IsControl))
                    throw new InvalidDataException();
                ReadPolicy(parser, display, owners, guids);
            }
            catch (Exception error) when (error is not OperationCanceledException) { complete = false; }
        }
        _scopedPolicies = owners;
        // Partial attribution can explain a block, never authorize an unlisted GUID.
        return !complete ? "unknown" : owners.Count > 0 ? "managed_by_gpo" : "ok";
    }

    private static void ReadPolicy(TextFieldParser parser, string display, Dictionary<string, string> owners,
        IReadOnlyCollection<string> guids)
    {
        parser.TextFieldType = FieldType.Delimited;
        parser.HasFieldsEnclosedInQuotes = true;
        parser.SetDelimiters(",");
        var header = parser.ReadFields() ?? [];
        int guidColumn = Array.FindIndex(header, h => h.Equals("Subcategory GUID", StringComparison.OrdinalIgnoreCase));
        int valueColumn = Array.FindIndex(header, h => h.Equals("Setting Value", StringComparison.OrdinalIgnoreCase));
        if (guidColumn < 0 || valueColumn < 0) throw new InvalidDataException();
        while (!parser.EndOfData)
        {
            var fields = parser.ReadFields() ?? [];
            if (fields.Length != header.Length || !Guid.TryParse(fields[guidColumn], out var id)
                || !int.TryParse(fields[valueColumn], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var mask)
                || mask is < 0 or > 3) throw new InvalidDataException();
            string guid = id.ToString("D");
            if (!guids.Contains(guid)) continue;
            // Multiple contributing policies are named without guessing precedence.
            owners[guid] = owners.TryGetValue(guid, out var previous) && previous != display ? (previous + "; " + display)[..Math.Min(200, previous.Length + display.Length + 2)] : display;
        }
    }

    public IReadOnlyDictionary<string, string> PolicyNames(IReadOnlyCollection<string> guids) =>
        _scopedPolicies ?? new Dictionary<string, string>();

    public string CommandLineOwnership() => ReadRsop(null, commandOnly: true);

    public JsonObject PowershellLogging()
    {
        using var channel = new System.Diagnostics.Eventing.Reader.EventLogConfiguration("Microsoft-Windows-PowerShell/Operational");
        var flag = ReadDword(@"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging");
        if (flag is not (null or 0 or 1)) throw new AgentException("agent_audit_registry_invalid");
        return new JsonObject { ["channel_enabled"] = channel.IsEnabled, ["script_block_logging_enabled"] = flag == 1 };
    }

    // A COM array may arrive as either string[] or object[]. Never infer local
    // ownership from a value that could not be read.
    private static bool? MatchesRsopText(object? value, Func<string, bool> matches, bool allowEmpty = false)
    {
        if (value is string text) return matches(text);
        if (value is not object[] values || (!allowEmpty && values.Length == 0)) return null;
        bool found = false;
        foreach (var item in values)
        {
            if (item is not string part) return null;
            found |= matches(part);
        }
        return found;
    }

    private string RsopFailure(string type, string member, Exception error)
    {
        ReadbackError = $"Windows audit read-back failed. Group Policy {type}.{member}: {error.GetType().Name} (HRESULT 0x{error.HResult:X8}).";
        return "unknown";
    }

    private static void ReleaseRsop(object? item)
    {
        if (item is not null && Marshal.IsComObject(item)) Marshal.FinalReleaseComObject(item);
    }

    internal string RsopRowOwnership(object record, bool commandOnly)
    {
        string type = commandOnly ? "RSOP_RegistryPolicySetting" : "RSOP_GPO";
        string member = "Properties_";
        object? properties = null;
        object? Read(string name)
        {
            member = name;
            object property;
            try { property = ((dynamic)properties!).Item(name); }
            // WBEM_E_NOT_FOUND applies only to lookup, never to reading Value.
            catch (COMException ex) when (name == "extensionIds" && ex.HResult == unchecked((int)0x80041002))
            {
                return Array.Empty<string>();
            }
            try { return ((dynamic)property).Value; }
            finally { ReleaseRsop(property); }
        }

        try
        {
            properties = ((dynamic)record).Properties_;
            if (commandOnly)
                return MatchesRsopText(Read("registryKey"), key => key.EndsWith(CommandKey, StringComparison.OrdinalIgnoreCase)) switch
                {
                    true => "managed_by_gpo", false => "ok", null => Invalid("registryKey")
                };
            if (Read("enabled") is not bool enabled) return Invalid("enabled");
            if (!enabled) return "ok";
            if (Read("accessDenied") is not bool denied) return Invalid("accessDenied");
            if (denied) return "ok";
            if (Read("filterAllowed") is not bool allowed) return Invalid("filterAllowed");
            if (!allowed) return "ok";
            var domain = MatchesRsopText(Read("fileSystemPath"), path => path.StartsWith(@"\\", StringComparison.Ordinal));
            if (domain is null) return Invalid("fileSystemPath");
            if (!domain.Value) return "ok";
            return MatchesRsopText(Read("extensionIds"), id => id.Contains(AuditCse, StringComparison.OrdinalIgnoreCase)
                || id.Equals(AuditCse[1..^1], StringComparison.OrdinalIgnoreCase), allowEmpty: true) switch
            {
                true => "managed_by_gpo", false => "ok", null => Invalid("extensionIds")
            };
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            return RsopFailure(type, member, error);
        }
        finally { ReleaseRsop(properties); }

        string Invalid(string property) => RsopFailure(type, property, new InvalidCastException());
    }

    internal string AuditPolicyOwnership(object rows)
    {
        try
        {
            object count = ((dynamic)rows).Count;
            return count switch
            {
                0 => "ok",
                int n when n > 0 => "managed_by_gpo",
                _ => throw new InvalidCastException()
            };
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            return RsopFailure("RSOP_AuditPolicy", "Count", error);
        }
    }

    private string ReadRsop(int? force, bool commandOnly)
    {
        object? locator = null, service = null, rows = null, legacy = null;
        string type = commandOnly ? "RSOP_RegistryPolicySetting" : "RSOP_GPO";
        string member = "ConnectServer";
        try
        {
            locator = Activator.CreateInstance(Type.GetTypeFromProgID("WbemScripting.SWbemLocator")!);
            service = ((dynamic)locator!).ConnectServer(".", @"root\RSOP\Computer");
            member = "ExecQuery";
            rows = ((dynamic)service).ExecQuery(commandOnly
                ? "SELECT * FROM RSOP_RegistryPolicySetting WHERE valueName='ProcessCreationIncludeCmdLine_Enabled'"
                : "SELECT * FROM RSOP_GPO");
            member = "_NewEnum";
            foreach (object row in (System.Collections.IEnumerable)rows)
            {
                try
                {
                    var owner = RsopRowOwnership(row, commandOnly);
                    if (owner != "ok") return owner;
                }
                finally { Marshal.FinalReleaseComObject(row); }
            }
            if (!commandOnly && force != 1)
            {
                type = "RSOP_AuditPolicy";
                member = "ExecQuery";
                legacy = ((dynamic)service).ExecQuery("SELECT * FROM RSOP_AuditPolicy");
                return AuditPolicyOwnership(legacy);
            }
            return "ok";
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            if (commandOnly || force != 1 || NetGetJoinInformation(null, out var name, out var status) != 0)
                return RsopFailure(type, member, exception);
            try { return status == 3 ? RsopFailure(type, member, exception) : "ok"; }
            finally { NetApiBufferFree(name); }
        }
        finally
        {
            foreach (var item in new[] { legacy, rows, service, locator }) if (item is not null && Marshal.IsComObject(item)) Marshal.FinalReleaseComObject(item);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PolicyInformation { public Guid Subcategory; public uint Mask; public Guid Category; }
    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct TokenPrivilege { public uint Count; public long Luid; public uint Attributes; }

    internal sealed class SecurityPrivilege : IDisposable
    {
        private readonly IntPtr _token;
        private TokenPrivilege _previous;
        public SecurityPrivilege()
        {
            if (!OpenProcessToken(System.Diagnostics.Process.GetCurrentProcess().Handle, 0x28, out _token))
                throw new FileAuditNativeReadException("agent_audit_privilege_unavailable", unchecked((uint)Marshal.GetLastPInvokeError()));
            if (!LookupPrivilegeValue(null, "SeSecurityPrivilege", out var luid))
            {
                uint status = unchecked((uint)Marshal.GetLastPInvokeError());
                CloseHandle(_token);
                throw new FileAuditNativeReadException("agent_audit_privilege_unavailable", status);
            }
            var desired = new TokenPrivilege { Count = 1, Luid = luid, Attributes = 2 };
            bool adjusted = AdjustTokenPrivileges(_token, false, ref desired, Marshal.SizeOf<TokenPrivilege>(), out _previous, out _);
            uint error = unchecked((uint)Marshal.GetLastPInvokeError());
            if (!adjusted || error != 0)
            {
                CloseHandle(_token);
                throw new FileAuditNativeReadException("agent_audit_privilege_unavailable", error);
            }
        }
        public void Dispose() { AdjustTokenPrivileges(_token, false, ref _previous, 0, out _, out _); CloseHandle(_token); }
    }

    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AuditQuerySystemPolicy([In] Guid[] ids, uint count, out IntPtr policies);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AuditSetSystemPolicy([In] PolicyInformation[] policies, uint count);
    [DllImport("advapi32.dll")] private static extern void AuditFree(IntPtr buffer);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LookupPrivilegeValue(string? system, string name, out long luid);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AdjustTokenPrivileges(IntPtr token, [MarshalAs(UnmanagedType.Bool)] bool disable, ref TokenPrivilege desired, int size, out TokenPrivilege previous, out int length);
    [DllImport("kernel32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CloseHandle(IntPtr handle);
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)] private static extern int NetGetJoinInformation(string? server, out IntPtr name, out int status);
    [DllImport("netapi32.dll")] private static extern int NetApiBufferFree(IntPtr buffer);
}
