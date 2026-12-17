# Run on the release owner's Windows PC. Gpg4win handles pinentry.
param([Parameter(Mandatory, Position = 0)][string]$OutDir)

$ErrorActionPreference = 'Stop'
$fingerprint = '6DD39ED72726D68B5078C223EDD1447F0481C4B4'
$keyringHash = '5545C3E5A8C98F32E7111117BFBC01F62B0647049592D63113AEE732A8772782'
$stage = $null
$ok = $false

function Invoke-ArchiveTool([string]$Tool, [string[]]$Arguments) {
    # Windows PowerShell treats gpgv's success messages on stderr as errors.
    $ErrorActionPreference = 'Continue'
    $global:LASTEXITCODE = -1
    & $Tool @Arguments *> $null
    if ($LASTEXITCODE -ne 0) { throw 'Archive operation failed' }
}

try {
    $directory = (Get-Item -LiteralPath $OutDir).FullName
    $release = Join-Path $directory 'Release'
    if (!(Test-Path -LiteralPath $release -PathType Leaf)) { throw 'Missing Release' }

    # Prefer Gpg4win even when Git for Windows comes first on PATH.
    $gpg = Join-Path $env:ProgramFiles 'GnuPG\bin\gpg.exe'
    if (!(Test-Path -LiteralPath $gpg)) {
        $gpg = Join-Path ${env:ProgramFiles(x86)} 'GnuPG\bin\gpg.exe'
    }
    if (!(Test-Path -LiteralPath $gpg)) {
        $gpg = (Get-Command gpg.exe -CommandType Application)[0].Source
    }
    $gpgv = Join-Path (Split-Path $gpg) 'gpgv.exe'
    $stage = New-Item -ItemType Directory -Path (Join-Path $directory ([guid]::NewGuid().ToString()))
    $keyring = Join-Path $PSScriptRoot 'sli-archive-keyring.gpg'
    if (!(Test-Path -LiteralPath $keyring)) {
        # The standalone copy sits beside the owner's ASCII public key.
        $keyring = Join-Path $stage.FullName 'sli-archive-keyring.gpg'
        $armored = Join-Path $PSScriptRoot 'sli-archive-keyring.asc'
        Invoke-ArchiveTool $gpg @('--no-options', '--batch', '--output', $keyring, '--dearmor', $armored)
    }
    if ((Get-FileHash -LiteralPath $keyring -Algorithm SHA256).Hash -ne $keyringHash) {
        throw 'Unexpected archive keyring'
    }

    $inline = Join-Path $stage.FullName 'InRelease'
    $detached = Join-Path $stage.FullName 'Release.gpg'
    $sign = @('--no-options', '--local-user', $fingerprint)
    Invoke-ArchiveTool $gpg ($sign + @('--output', $inline, '--clearsign', $release))
    Invoke-ArchiveTool $gpg ($sign + @('--output', $detached, '--armor', '--detach-sign', $release))
    Invoke-ArchiveTool $gpgv @('--keyring', $keyring, $inline)
    Invoke-ArchiveTool $gpgv @('--keyring', $keyring, $detached, $release)

    Move-Item -LiteralPath $detached -Destination $directory -Force
    Move-Item -LiteralPath $inline -Destination $directory -Force
    $ok = $true
} catch {
    $ok = $false
} finally {
    if ($stage) {
        Remove-Item -LiteralPath $stage.FullName -Recurse -Force -ErrorAction SilentlyContinue
    }
}
if (!$ok) { Write-Output 'FAIL'; exit 1 }
Write-Output 'OK'
