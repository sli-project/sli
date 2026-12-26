using System.Diagnostics;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;

namespace Sli.Agent.Windows;

[SupportedOSPlatform("windows")]
internal sealed class WindowsDcAuditDirectory : IDcAuditDirectory
{
    public DcAuditDomain Identify() => Invoke<DcAuditDomain>("identify", null, null, "", 0, "")
        ?? throw new InvalidDataException();

    public DcAuditObject? Read(DcAuditDomain domain) => Invoke<DcAuditObject>("read", domain, null, "", 0, "");

    public void Change(DcAuditDomain domain, string step, DcAuditObject? expected, string marker, uint version, string extensions, DcAuditPolicyFiles? files = null)
    {
        if (!Invoke<bool>(step, domain, expected, marker, version, extensions, files)) throw new IOException();
    }

    // The script and module path are fixed. Only typed JSON travels through stdin.
    private static T? Invoke<T>(string step, DcAuditDomain? domain, DcAuditObject? expected, string marker,
        uint version, string extensions, DcAuditPolicyFiles? files = null)
    {
        var shell = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0");
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo(Path.Combine(shell, "powershell.exe"))
            {
                UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Environment.SystemDirectory,
                RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8, StandardInputEncoding = new UTF8Encoding(false),
                ArgumentList = { "-NoLogo", "-NonInteractive", "-NoProfile", "-EncodedCommand",
                    Convert.ToBase64String(Encoding.Unicode.GetBytes(Script)) }
            }
        };
        process.StartInfo.Environment["PSModulePath"] = Path.Combine(shell, "Modules");
        if (!process.Start()) throw new IOException();
        var output = process.StandardOutput.ReadToEndAsync();
        var errors = process.StandardError.ReadToEndAsync();
        static string? Hash(byte[]? data) => data == null ? null : Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(data));
        var hashes = files == null ? null : new[] { Hash(files.Ini), Hash(files.Audit), Hash(files.Template) };
        process.StandardInput.Write(JsonSerializer.Serialize(new { step, domain, expected, marker, version, extensions, hashes }));
        process.StandardInput.Close();
        process.WaitForExit();
        var json = output.GetAwaiter().GetResult();
        if (process.ExitCode != 0 || errors.GetAwaiter().GetResult().Length != 0 || json.Length > 65536)
            throw new IOException();
        return JsonSerializer.Deserialize<T>(json);
    }

    internal const string Script = """
        $ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        $WarningPreference = 'SilentlyContinue'
        [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
        $q = [Console]::In.ReadToEnd() | ConvertFrom-Json
        function Emit($value) { [Console]::Write(($value | ConvertTo-Json -Depth 5 -Compress)) }
        Import-Module ActiveDirectory
        $computer = Get-CimInstance -ClassName Win32_ComputerSystem
        if ($computer.DomainRole -notin 4,5) { throw 'role' }
        $server = $computer.DNSHostName + '.' + $computer.Domain
        if ($server -notmatch '^[a-z0-9-]+(\.[a-z0-9-]+)+$') { throw 'host' }
        $root = Get-ADRootDSE -Server $server
        $domain = Get-ADDomain -Server $server
        $ou = $domain.DomainControllersContainer
        if ($root.dnsHostName -ne $server -or $domain.DNSRoot -ne $computer.Domain -or
            $ou -ne ('OU=Domain Controllers,' + $domain.DistinguishedName)) { throw 'domain' }
        $controllers = @(Get-ADDomainController -Filter * -Server $server)
        $local = @($controllers | Where-Object HostName -eq $server)
        if ($local.Count -ne 1 -or $local[0].IsReadOnly -ne $false) { throw 'writer' }
        $machines = @(Get-ADComputer -Filter * -SearchBase $ou -Server $server)
        if ($machines.Count -ne $controllers.Count) { throw 'scope' }
        foreach ($item in $controllers) {
            if ($item.ComputerObjectDN -notin $machines.DistinguishedName) { throw 'scope' }
        }
        $me = $machines | Where-Object DistinguishedName -eq $local[0].ComputerObjectDN
        $ids = @($machines | ForEach-Object { $_.ObjectGUID.ToString() } | Sort-Object)
        $base = '\\' + $server + '\SYSVOL\' + $domain.DNSRoot + '\Policies'
        if ($q.step -eq 'identify') {
            Emit @{DomainId=$domain.ObjectGUID.ToString();ControllerId=$me.ObjectGUID.ToString();Controllers=$ids;Root=$base}
            exit
        }
        if ($domain.ObjectGUID -ne [guid]$q.domain.DomainId -or $me.ObjectGUID -ne [guid]$q.domain.ControllerId -or
            $base -ne $q.domain.Root -or ($ids -join ',') -ne ($q.domain.Controllers -join ',')) { throw 'changed' }
        Import-Module GroupPolicy
        $container = 'CN=Policies,CN=System,' + $domain.DistinguishedName
        $matched = @(Get-ADObject -Server $server -SearchBase $container -SearchScope OneLevel -LDAPFilter '(&(objectClass=groupPolicyContainer)(displayName=SLI Audit))' -Properties displayName,description,flags,gPCFunctionalityVersion,versionNumber,gPCMachineExtensionNames,gPCUserExtensionNames,gPCFileSysPath,gPCWQLFilter,nTSecurityDescriptor)
        if ($matched.Count -eq 0) {
            if ($q.step -eq 'read') { [Console]::Write('null'); exit }
            if ($q.step -ne 'create' -or $null -ne $q.expected) { throw 'missing' }
            New-GPO -Server $server -Domain $domain.DNSRoot -Name 'SLI Audit' -Comment $q.marker | Out-Null
            Emit $true
            exit
        }
        if ($matched.Count -ne 1) { throw 'collision' }
        $g = $matched[0]
        $id = [guid]$g.Name
        $path = '\\' + $domain.DNSRoot + '\SYSVOL\' + $domain.DNSRoot + '\Policies\' + $g.Name
        if ($g.displayName -cne 'SLI Audit' -or $g.gPCFileSysPath -ne $path -or $g.flags -ne 0 -or
            $g.gPCFunctionalityVersion -ne 2 -or $g.gPCUserExtensionNames -or $g.gPCWQLFilter -or
            !$g.nTSecurityDescriptor.Sddl -or $g.description -cnotmatch '^SLI Audit [0-9a-f]{32}$') { throw 'metadata' }
        $filter = '(gPLink=*' + $id.ToString('B') + '*)'
        $links = @(Get-ADObject -Server $server -LDAPFilter $filter -Properties gPLink)
        $links += @(Get-ADObject -Server $server -SearchBase $root.configurationNamingContext -LDAPFilter $filter -Properties gPLink)
        $link = 'none'
        if ($links.Count) {
            if ($links.Count -ne 1 -or $links[0].DistinguishedName -ne $ou) { throw 'scope' }
            $ourLink = @(Get-GPInheritance -Server $server -Domain $domain.DNSRoot -Target $ou |
                Select-Object -ExpandProperty GpoLinks | Where-Object GpoId -eq $id)
            if ($ourLink.Count -ne 1 -or $ourLink[0].Order -ne 1 -or $ourLink[0].Enforced) { throw 'order' }
            $link = if ($ourLink[0].Enabled) { 'first' } else { 'disabled' }
        }
        $security = [Convert]::ToBase64String([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($g.nTSecurityDescriptor.Sddl)))
        $current = @{Id=$id.ToString();Marker=[string]$g.description;Version=[long]$g.versionNumber -band 4294967295L;
            Extensions=[string]$g.gPCMachineExtensionNames;Link=$link;Security=$security}
        if ($q.step -eq 'read') { Emit $current; exit }
        foreach ($field in $current.Keys) {
            if ($current[$field] -cne $q.expected.$field) { throw 'drift' }
        }
        # Recheck on this controller immediately before the directory mutation.
        # Module startup and directory lookup can take time after the caller's read.
        $folder = Join-Path $base $g.Name
        $paths = @('GPT.INI','Machine\Microsoft\Windows NT\Audit\audit.csv','Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf')
        $pending = New-Object System.Collections.Stack
        $pending.Push($folder)
        $seen = @{}
        while ($pending.Count -gt 0) {
            $dir = $pending.Pop()
            if ([IO.File]::GetAttributes($dir) -band [IO.FileAttributes]::ReparsePoint) { throw 'redirect' }
            foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($dir)) {
                $attrs = [IO.File]::GetAttributes($entry)
                if ($attrs -band [IO.FileAttributes]::ReparsePoint) { throw 'redirect' }
                $relative = $entry.Substring($folder.Length + 1)
                if ($attrs -band [IO.FileAttributes]::Directory) {
                    if ($relative -notin 'User','Machine','Machine\Microsoft','Machine\Microsoft\Windows NT',
                        'Machine\Microsoft\Windows NT\Audit','Machine\Microsoft\Windows NT\SecEdit') { throw 'extra directory' }
                    $pending.Push($entry)
                } else {
                    if ($relative -notin $paths) { throw 'extra file' }
                    $seen[$relative] = (Get-FileHash -LiteralPath $entry -Algorithm SHA256).Hash
                }
            }
        }
        for ($i=0; $i -lt $paths.Count; $i++) {
            if ($seen[$paths[$i]] -ne $q.hashes[$i]) { throw 'file drift' }
        }
        switch ($q.step) {
            'disable' { Set-GPLink -Server $server -Domain $domain.DNSRoot -Guid $id -Target $ou -LinkEnabled No | Out-Null }
            'link' { New-GPLink -Server $server -Domain $domain.DNSRoot -Guid $id -Target $ou -LinkEnabled Yes -Enforced No -Order 1 | Out-Null }
            'enable' { Set-GPLink -Server $server -Domain $domain.DNSRoot -Guid $id -Target $ou -LinkEnabled Yes -Enforced No -Order 1 | Out-Null }
            'unlink' { Remove-GPLink -Server $server -Domain $domain.DNSRoot -Guid $id -Target $ou -Confirm:$false | Out-Null }
            'delete' {
                if ($link -ne 'none') { throw 'linked' }
                Remove-GPO -Server $server -Domain $domain.DNSRoot -Guid $id -Confirm:$false
                if (Get-ADObject -Server $server -SearchBase $container -LDAPFilter ('(cn=' + $id.ToString('B') + ')')) { throw 'delete' }
            }
            'version' {
                if ($link -eq 'first') { throw 'active' }
                $number = [BitConverter]::ToInt32([BitConverter]::GetBytes([uint32]$q.version),0)
                Set-ADObject -Server $server -Identity $g.DistinguishedName -Replace @{gPCMachineExtensionNames=[string]$q.extensions;versionNumber=$number}
            }
            default { throw 'operation' }
        }
        Emit $true
        """;
}
