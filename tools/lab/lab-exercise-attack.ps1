<# Dot-source only. Invoked by lab-exercise.py locally on LAB-DC01 or over SSH.
   No credentials are accepted, read from disk, or written to the result. #>
#Requires -Version 5.1

function Write-ExerciseStageError([string]$Stage, $ErrorRecord) {
    # One JSON line on stderr: stage name, exception type and fixed codes only.
    # Never the message text: directory/LDAP errors can contain private data.
    $exception = $ErrorRecord
    if ($ErrorRecord -is [Management.Automation.ErrorRecord]) { $exception = $ErrorRecord.Exception }
    $outer = $exception
    while ($exception -is [Management.Automation.MethodInvocationException] -and $exception.InnerException) {
        $exception = $exception.InnerException
    }
    $type = $exception.GetType().FullName
    $entry = [ordered]@{ stage = $Stage; exception_type = $type }
    $text = [string]$outer.Message
    if ($outer -is [Management.Automation.RuntimeException] -and $text -cmatch '^(?:exercise|lab)_[a-z0-9_]{1,60}$') {
        $entry.code = $text
    }
    if ($exception -is [ComponentModel.Win32Exception]) { $entry.native_error = $exception.NativeErrorCode }
    elseif ($type -ceq 'System.DirectoryServices.Protocols.LdapException') { $entry.native_error = $exception.ErrorCode }
    elseif ($type -ceq 'System.DirectoryServices.Protocols.DirectoryOperationException' -and $exception.Response) {
        $entry.native_error = [int]$exception.Response.ResultCode
    }
    if ($exception.HResult) { $entry.hresult = $exception.HResult }
    [Console]::Error.WriteLine(($entry | ConvertTo-Json -Compress))
}

function Get-ExerciseAuditSetting([string]$Csv) {
    # auditpol /r: Machine Name,Policy Target,Subcategory,Subcategory GUID,
    # Inclusion Setting,Exclusion Setting[,Setting Value]. Windows Server 2019
    # has no Setting Value column, so read the Inclusion Setting text.
    $rows = @($Csv -split "`r?`n" | Where-Object { $_.Trim() } | ConvertFrom-Csv)
    if ($rows.Count -ne 1) { throw 'exercise_audit_read_failed' }
    $values = @($rows[0].PSObject.Properties | ForEach-Object { [string]$_.Value })
    if ($values.Count -lt 5) { throw 'exercise_audit_read_failed' }
    switch ($values[4].Trim()) {
        'No Auditing' { return 0 }
        'Success' { return 1 }
        'Failure' { return 2 }
        'Success and Failure' { return 3 }
    }
    $last = $values[-1].Trim()
    if ($last -cmatch '^[0-3]$') { return [int]$last }
    throw 'exercise_audit_read_failed'
}

function Invoke-LabExerciseAttack([int]$Number, $Inventory) {
    try {
        Assert-LabAdministrator
        $domain = Assert-LabDomain
        if ($env:COMPUTERNAME -cne 'LAB-DC01' -or $domain.DomainMode -eq $null -or
            $Inventory.domain -cne $domain.DNSRoot -or $Inventory.netbios -cne $domain.NetBIOSName -or
            $Inventory.marker -cne $script:LabMarker) { throw 'exercise_lab_required' }
    } catch { Write-ExerciseStageError 'preflight' $_; throw }
    $mutex = New-Object Threading.Mutex($false, 'Global\SLI-Lab-Day')
    $locked = $false
    $created = New-Object Collections.ArrayList
    $result = @{ executed = $false; restored = $true; reason = 'attack_failed'; match_values = @() }
    $stage = 'preflight'
    try {
        try { $locked = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked = $true }
        if (-not $locked) { $result.reason = 'lab_simulation_busy'; return $result }
        $result.started_at_utc = [datetime]::UtcNow.ToString('o')
        $result.match_values = @($env:COMPUTERNAME, $domain.PDCEmulator)
        $templates = @($Inventory.users | Where-Object { $_.enabled -and -not $_.service })
        if ($templates.Count -lt 15 -or @($templates | Where-Object {
            $_.marker -cne $script:LabMarker -or $_.sam -cnotmatch '^lab\.u[0-9]{3}$'
        }).Count -gt 0) { throw 'exercise_inventory_invalid' }

        function New-ExerciseUser([int]$Index, [switch]$NoPreauth, [string[]]$Spns = @()) {
            # Clone only a synthetic manifest template; fresh passwords stay in memory.
            $template = $templates[$Index]
            $sam = 'lab.x' + [guid]::NewGuid().ToString('N').Substring(0, 14)
            $password = New-LabPassword
            $user = New-ADUser -Name $sam -SamAccountName $sam -DisplayName $template.display_name `
                -Path $domain.UsersContainer -Description $script:LabMarker -Enabled $true `
                -AccountPassword (ConvertTo-SecureString $password -AsPlainText -Force) -PassThru
            $null = $created.Add($user)
            Set-ADAccountControl -Identity $user -DoesNotRequirePreAuth ([bool]$NoPreauth)
            if ($Spns.Count -gt 0) {
                # The AD module rejects PSObject-wrapped strings from a bound array
                # (ParameterBindingValidationException); pass each SPN as a plain string.
                foreach ($spn in $Spns) {
                    Set-ADUser -Identity $user -ServicePrincipalNames @{ Add = [string]$spn.PSObject.BaseObject }
                }
                Set-ADUser -Identity $user -KerberosEncryptionType RC4
            }
            return @{ User = $user; Password = $password; Sam = $sam }
        }
        function Invoke-ExerciseBind($Account, [bool]$Success) {
            Add-Type -AssemblyName System.DirectoryServices.Protocols
            $identifier = New-Object DirectoryServices.Protocols.LdapDirectoryIdentifier($domain.PDCEmulator, 389)
            $password = if ($Success) { $Account.Password } else { New-LabPassword }
            $credential = New-Object Net.NetworkCredential($Account.Sam, $password, $domain.NetBIOSName)
            $connection = New-Object DirectoryServices.Protocols.LdapConnection($identifier, $credential,
                [DirectoryServices.Protocols.AuthType]::Negotiate)
            try {
                $connection.SessionOptions.Signing = $true
                $connection.SessionOptions.Sealing = $true
                $connection.Bind()
                if (-not $Success) { throw 'exercise_failed_logon_succeeded' }
            } catch [DirectoryServices.Protocols.LdapException] {
                # Rethrow the original: its type and LDAP result code are reported, never its text.
                if ($Success -or $_.Exception.ErrorCode -ne 49) { throw }
            } finally { $connection.Dispose(); $password = $null }
        }
        function Request-ExerciseTickets($Account, [string[]]$Spns) {
            Add-Type -AssemblyName System.IdentityModel
            if (-not ('SliLabExerciseLogon' -as [type])) {
                Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class SliLabExerciseLogon {
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    public static extern bool LogonUser(string user, string domain, string password,
        int logonType, int provider, out IntPtr token);
    [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr token);
}
'@
            }
            $token = [IntPtr]::Zero
            $identity = $null
            $impersonation = $null
            try {
                if (-not [SliLabExerciseLogon]::LogonUser($Account.Sam, $domain.NetBIOSName,
                    $Account.Password, 9, 3, [ref]$token)) { throw 'exercise_logon_failed' }
                $identity = New-Object Security.Principal.WindowsIdentity($token)
                $impersonation = $identity.Impersonate()
                foreach ($spn in $Spns) {
                    $ticket = New-Object IdentityModel.Tokens.KerberosRequestorSecurityToken($spn)
                    $null = $ticket.GetRequest()
                }
            } finally {
                if ($impersonation) { $impersonation.Undo(); $impersonation.Dispose() }
                if ($identity) { $identity.Dispose() }
                if ($token -ne [IntPtr]::Zero) { $null = [SliLabExerciseLogon]::CloseHandle($token) }
            }
        }
        switch ($Number) {
            { $_ -in 1, 2, 3 } {
                # The server counts a brute force from 20 failures per account in 10 minutes.
                $count = if ($Number -in 2, 3) { 15 } else { 1 }
                $attempts = if ($Number -in 2, 3) { 1 } else { 25 }
                for ($i = 0; $i -lt $count; $i++) {
                    $stage = 'create_user'
                    $account = New-ExerciseUser $i
                    $stage = 'failed_bind'
                    for ($j = 0; $j -lt $attempts; $j++) { Invoke-ExerciseBind $account $false }
                    if ($Number -eq 3 -and $i -eq ($count - 1)) {
                        $stage = 'unlock'
                        Unlock-ADAccount -Identity $account.User
                        $stage = 'success_bind'
                        Invoke-ExerciseBind $account $true
                    }
                }
            }
            4 {
                $stage = 'create_user'
                $requester = New-ExerciseUser 0
                $spns = @()
                for ($i = 1; $i -le 10; $i++) {
                    $spn = 'HTTP/lab-exercise-' + [guid]::NewGuid().ToString('N') + '.' + $domain.DNSRoot
                    $stage = 'create_service_user'
                    $null = New-ExerciseUser $i -Spns @($spn)
                    $spns += $spn
                }
                $stage = 'service_ticket'
                Request-ExerciseTickets $requester $spns
            }
            5 {
                $stage = 'create_user'
                $account = New-ExerciseUser 0 -NoPreauth
                $stage = 'service_ticket'
                Request-ExerciseTickets $account @('ldap/' + $domain.PDCEmulator)
            }
            6 {
                $stage = 'create_user'
                $account = New-ExerciseUser 0
                $stage = 'group_add'
                $group = Get-ADGroup ($domain.DomainSID.Value + '-512')
                try { Add-ADGroupMember $group $account.User }
                finally {
                    try { Remove-ADGroupMember $group $account.User -Confirm:$false }
                    catch {
                        Write-ExerciseStageError 'group_restore' $_
                        $result.restored = $false; throw 'exercise_group_restore_failed'
                    }
                }
            }
            7 {
                # Owner decision 10.12: clear the real Security log each drill so the
                # domain controller writes event 1102 and the server's
                # security-log-cleared rule fires. Export the log to disk and verify
                # the file first; abort before clearing if the backup fails. A cleared
                # Security log cannot be restored, so the on-disk backup is the safety.
                $wevtutil = Join-Path $env:WINDIR 'System32\wevtutil.exe'
                $stage = 'log_backup'
                $backupDir = Join-Path $env:SystemDrive 'SLI-Lab\security-backup'
                New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
                $backupFile = Join-Path $backupDir ('Security-' + [datetime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ') + '.evtx')
                $export = Invoke-LabProcess $wevtutil @('epl', 'Security', $backupFile)
                if ($export.ExitCode -ne 0) { throw 'exercise_security_backup_failed' }
                $backup = Get-Item -LiteralPath $backupFile -ErrorAction SilentlyContinue
                if (-not $backup -or $backup.Length -le 0) { throw 'exercise_security_backup_failed' }
                $result.security_backup_path = $backupFile
                # Keep only the ten newest backups.
                Get-ChildItem -LiteralPath $backupDir -Filter 'Security-*.evtx' -ErrorAction SilentlyContinue |
                    Sort-Object LastWriteTimeUtc -Descending | Select-Object -Skip 10 |
                    ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
                $stage = 'log_clear'
                $clear = Invoke-LabProcess $wevtutil @('cl', 'Security')
                if ($clear.ExitCode -ne 0) { throw 'exercise_security_clear_failed' }
            }
            8 {
                $stage = 'audit_read'
                $guid = '{0cce9215-69ae-11d9-bed3-505054503030}'
                $get = Invoke-LabProcess (Join-Path $env:WINDIR 'System32\auditpol.exe') @('/get', "/subcategory:$guid", '/r')
                if ($get.ExitCode -ne 0) { throw 'exercise_audit_read_failed' }
                $setting = Get-ExerciseAuditSetting ([string]$get.Stdout)
                if ($setting -lt 1 -or $setting -gt 3) { throw 'exercise_audit_already_disabled' }
                $stage = 'audit_disable'
                try { Invoke-LabAudit $guid 'disable' 'disable' }
                finally {
                    try {
                        $success = if ($setting -band 1) { 'enable' } else { 'disable' }
                        $failure = if ($setting -band 2) { 'enable' } else { 'disable' }
                        Invoke-LabAudit $guid $success $failure
                    } catch {
                        Write-ExerciseStageError 'audit_restore' $_
                        $result.restored = $false; throw 'exercise_audit_restore_failed'
                    }
                }
            }
            9 {
                $stage = 'agent_stop'
                $service = Get-Service -Name SLIAgentNet
                if ($service.Status -ne 'Running') { throw 'exercise_agent_not_running' }
                try { Stop-Service -Name SLIAgentNet }
                finally {
                    try { Start-Service -Name SLIAgentNet }
                    catch {
                        Write-ExerciseStageError 'agent_restore' $_
                        $result.restored = $false; throw 'exercise_agent_restore_failed'
                    }
                }
            }
            10 {
                $stage = 'task_register'
                $task = 'SLI-Lab-Exercise-' + [guid]::NewGuid().ToString('N')
                $registered = $false
                try {
                    $action = New-ScheduledTaskAction -Execute "$env:WINDIR\System32\cmd.exe" -Argument '/c exit 0'
                    $trigger = New-ScheduledTaskTrigger -Once -At ([datetime]::Now.AddDays(1))
                    Register-ScheduledTask -TaskName $task -Action $action -Trigger $trigger -User SYSTEM | Out-Null
                    $registered = $true
                } finally {
                    if ($registered) {
                        try { Unregister-ScheduledTask -TaskName $task -Confirm:$false }
                        catch {
                            Write-ExerciseStageError 'task_restore' $_
                            $result.restored = $false; throw 'exercise_task_restore_failed'
                        }
                    }
                }
                $result.match_values += $task
            }
            default { throw 'exercise_attack_invalid' }
        }
        $result.executed = $true
        $result.reason = ''
    } catch {
        # The stage and exception type go to stderr; the message text never leaves the DC.
        Write-ExerciseStageError $stage $_
        $result.reason = 'attack_failed'
    } finally {
        if ($created.Count -gt 0) { $result.match_values = @() }
        foreach ($user in $created) {
            $result.match_values += @($user.SamAccountName, $user.SID.Value, $user.DistinguishedName)
            try {
                $owned = Get-ADUser -Identity $user.ObjectGUID -Properties Description
                Assert-LabOwned $owned
                Remove-ADUser -Identity $owned -Confirm:$false
            } catch {
                Write-ExerciseStageError 'cleanup' $_
                $result.restored = $false; $result.reason = 'cleanup_failed'
            }
        }
        if ($locked) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
    return $result
}
