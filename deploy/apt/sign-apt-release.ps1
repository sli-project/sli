# Run on the release owner's Windows PC. Gpg4win handles pinentry.
param(
    [Parameter(Mandatory, Position = 0, ParameterSetName = 'Local')][string]$OutDir,
    [Parameter(Mandatory, ParameterSetName = 'GitHub')][ValidatePattern('^[1-9][0-9]*$')][string]$Run,
    [Parameter(ParameterSetName = 'GitHub')][ValidateNotNullOrEmpty()][string]$Prefetched
)

$ErrorActionPreference = 'Stop'
$fingerprint = '6DD39ED72726D68B5078C223EDD1447F0481C4B4'
$keyringHash = '5545C3E5A8C98F32E7111117BFBC01F62B0647049592D63113AEE732A8772782'
$stage = $null
$download = $null
$repository = 'sli-project/sli'
$ok = $false

function Invoke-ArchiveTool([string]$Tool, [string[]]$Arguments) {
    # Windows PowerShell treats gpgv's success messages on stderr as errors.
    $ErrorActionPreference = 'Continue'
    $global:LASTEXITCODE = -1
    & $Tool @Arguments *> $null
    if ($LASTEXITCODE -ne 0) { throw 'Archive operation failed' }
}

function Invoke-ReleaseCommand([string[]]$Arguments) {
    & gh @Arguments --repo $repository
    if ($LASTEXITCODE -ne 0) { throw 'GitHub release command failed' }
}

function Test-ArchiveFile([string]$Name, [string]$Digest, [long]$Size) {
    $file = Get-Item -LiteralPath (Join-Path $directory $Name)
    if ($file.Length -ne $Size -or (Get-FileHash -LiteralPath $file.FullName).Hash -ne $Digest) {
        throw 'Archive checksum mismatch'
    }
}

try {
    if ($Run) {
        $info = gh api "repos/$repository/actions/runs/$Run" | ConvertFrom-Json
        if ($LASTEXITCODE -ne 0 -or $info.path -cne '.github/workflows/apt-repo.yml' -or
            $info.event -cne 'workflow_dispatch' -or $info.head_branch -cne 'main' -or
            $info.conclusion -cne 'success') { throw 'Expected a successful apt-repo run on main' }
        if ($Prefetched) {
            $OutDir = $Prefetched
        } else {
            $download = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString()))
            $OutDir = $download.FullName
            Invoke-ReleaseCommand @('run', 'download', $Run, '--name', 'apt-repo-unsigned', '--dir', $OutDir)
        }
    }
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
    if ($Run) {
        $keyring = Join-Path $directory 'sli-archive-keyring.gpg'
        if (!(Test-Path -LiteralPath $keyring -PathType Leaf)) { throw 'Missing archive keyring' }
        $runFile = Join-Path $directory '.apt-run'
        if ((Test-Path -LiteralPath $runFile) -and [IO.File]::ReadAllText($runFile).Trim() -cne $Run) {
            throw 'Different artifact run'
        }
        $metadata = [IO.File]::ReadAllText($release)
        foreach ($index in 'Packages', 'Packages.gz') {
            $pattern = '(?m)^ ([a-f0-9]{64}) +([0-9]+) ' + [regex]::Escape($index) + '$'
            if ($metadata -cnotmatch $pattern) { throw 'Missing index checksum' }
            Test-ArchiveFile $index $Matches[1] $Matches[2]
        }
        $debs = foreach ($record in ([IO.File]::ReadAllText((Join-Path $directory 'Packages')).Trim() -split "\n\n+")) {
            if ($record -cnotmatch '(?m)^Filename: (?:\./)?([a-zA-Z0-9][a-zA-Z0-9._-]*\.deb)$') {
                throw 'Invalid package filename'
            }
            $name = $Matches[1]
            if ($record -cnotmatch '(?m)^Size: ([0-9]+)$') { throw 'Missing package size' }
            $size = $Matches[1]
            if ($record -cnotmatch '(?m)^SHA256: ([a-f0-9]{64})$') { throw 'Missing package checksum' }
            Test-ArchiveFile $name $Matches[1] $size
            $name
        }
        if (!($debs -clike 'sli_*.deb')) { throw 'Missing sli package' }
        foreach ($package in Get-ChildItem -LiteralPath $directory -Filter '*.deb' -File -Force) {
            if ($debs -cnotcontains $package.Name) { throw 'Unindexed package' }
        }
    }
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
    if ($Run) {
        $assets = @($debs) + @('sli-archive-keyring.gpg', 'Packages', 'Packages.gz', 'Release', 'Release.gpg', 'InRelease')
        $assets | Write-Host
        if ((Read-Host 'Опубликовать? (да/нет)').Trim() -eq 'да') {
            Push-Location -LiteralPath $directory
            try {
                & gh release view apt --repo $repository --json tagName *> $null
                if ($LASTEXITCODE -ne 0) {
                    $notes = "Signed SLI APT repository for Debian 13 amd64.`nUse the SLI archive keyring to verify updates."
                    Invoke-ReleaseCommand @('release', 'create', 'apt', '--prerelease', '--title', 'APT repository', '--notes', $notes)
                }
                # Publish the signed entry point only after the payload and indexes.
                Invoke-ReleaseCommand (@('release', 'upload', 'apt', '--clobber') + @($debs))
                Invoke-ReleaseCommand @('release', 'upload', 'apt', '--clobber', 'sli-archive-keyring.gpg', 'Packages', 'Packages.gz')
                Invoke-ReleaseCommand @('release', 'upload', 'apt', '--clobber', 'Release', 'Release.gpg', 'InRelease')
            } finally {
                Pop-Location
            }
        } else { Write-Host 'Publication cancelled.' }
    }
    $ok = $true
} catch {
    if ($Run) { Write-Warning "APT operation failed at line $($_.InvocationInfo.ScriptLineNumber)" }
    $ok = $false
} finally {
    if ($stage) {
        Remove-Item -LiteralPath $stage.FullName -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($download) {
        Remove-Item -LiteralPath $download.FullName -Recurse -Force -ErrorAction SilentlyContinue
    }
}
if (!$ok) { Write-Output 'FAIL'; exit 1 }
Write-Output 'OK'
