# Run with pwsh on Windows. No network, key store or signing tools required.
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
$original = $env:ProgramFiles
$repo = Join-Path $root 'unsigned'
$bin = Join-Path $root 'GnuPG\bin'
$signer = Join-Path $PSScriptRoot 'sign-apt-release.ps1'
$calls = [Collections.Generic.List[string]]::new()

function gh {
    $global:LASTEXITCODE = 0
    $calls.Add($args[0])
    switch ($args[0]) {
        'api' {
            $branch = if ($args[1] -like '*/456') { 'other' } else { 'main' }
            @{path='.github/workflows/apt-repo.yml'; event='workflow_dispatch'
              head_branch=$branch; conclusion='success'} | ConvertTo-Json
        }
        'run' {
            Copy-Item "$repo\*" -Destination $args[6]
        }
        'release' { $calls.Add($args[1]) }
        default { throw 'Unexpected gh command' }
    }
}

function Invoke-FakeGpg {
    $calls.Add('gpg')
    $global:LASTEXITCODE = 0
    $index = [array]::IndexOf($args, '--output')
    if ($index -ge 0) { [IO.File]::WriteAllText($args[$index + 1], 'fixture') }
}

function Read-Host {
    $calls.Add('prompt')
    return [string][char]0x434 + [char]0x430
}

function Assert-Rejected([string]$RunId) {
    $calls.Clear()
    $result = & $signer -Run $RunId -Prefetched $repo -WarningAction SilentlyContinue
    if ($result -ne 'FAIL' -or ($calls -join ',') -ne 'api') {
        throw "Expected rejection before signing or publishing ($calls)"
    }
}

try {
    $env:ProgramFiles = $root
    New-Item -ItemType Directory -Path $repo, $bin | Out-Null
    foreach ($tool in 'gpg.exe', 'gpgv.exe') {
        $path = Join-Path $bin $tool
        New-Item -ItemType File -Path $path | Out-Null
        Set-Alias -Name $path -Value Invoke-FakeGpg
    }
    Copy-Item "$PSScriptRoot\sli-archive-keyring.gpg" $repo
    [IO.File]::WriteAllText("$repo\sli_test.deb", 'demo')
    $hash = (Get-FileHash "$repo\sli_test.deb").Hash.ToLowerInvariant()
    [IO.File]::WriteAllText("$repo\Packages", "Filename: ./sli_test.deb`nSize: 4`nSHA256: $hash`n")
    [IO.File]::WriteAllText("$repo\Packages.gz", 'compressed fixture')
    $lines = foreach ($file in 'Packages', 'Packages.gz') {
        $hash = (Get-FileHash "$repo\$file").Hash.ToLowerInvariant()
        " $hash $((Get-Item "$repo\$file").Length) $file"
    }
    [IO.File]::WriteAllText("$repo\Release", "SHA256:`n" + ($lines -join "`n") + "`n")

    Assert-Rejected 456
    [IO.File]::WriteAllText("$repo\.apt-run", '123')
    Assert-Rejected 789
    [IO.File]::WriteAllText("$repo\extra.deb", 'extra')
    Assert-Rejected 123
    Remove-Item -LiteralPath "$repo\extra.deb"
    foreach ($file in 'Packages', 'Packages.gz', 'sli_test.deb', 'sli-archive-keyring.gpg') {
        $bytes = [IO.File]::ReadAllBytes("$repo\$file")
        $bytes[0] = $bytes[0] -bxor 1
        [IO.File]::WriteAllBytes("$repo\$file", $bytes)
        Assert-Rejected 123
        $bytes[0] = $bytes[0] -bxor 1
        [IO.File]::WriteAllBytes("$repo\$file", $bytes)
    }
    foreach ($options in @(@{}, @{Prefetched=$repo})) {
        $calls.Clear()
        $result = & $signer -Run 123 @options
        if ($result -ne 'OK' -or !$calls.Contains('prompt') -or !$calls.Contains('upload') -or
            $calls.Contains('run') -eq $options.ContainsKey('Prefetched')) {
            throw "Unexpected publication flow ($calls)"
        }
    }
    'OK'
} finally {
    $env:ProgramFiles = $original
    Remove-Item -LiteralPath $root -Recurse -Force
}
