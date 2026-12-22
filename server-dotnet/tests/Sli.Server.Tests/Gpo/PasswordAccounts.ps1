$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$source = Join-Path $PSScriptRoot '../../../../scripts/ad_context'
Import-Module (Join-Path $source GpoReportContract.psm1) -Force
# Load only pure functions from the exporter, without domain dependencies.
$ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $source Export-AdGpoV2Snapshot.ps1), [ref]$null, [ref]$null)
foreach ($name in 'Convert-GpoReportSettings','Get-XmlNodePath','Get-Sha256Hex','New-StableId','New-SourceState') {
    $function = $ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name}, $true)
    . ([scriptblock]::Create($function.Extent.Text))
}
$script:ObservedAt = '2026-12-23T00:00:00Z'
$argsV2 = @{ GpoId='synthetic-policy'; GpoName='Default Domain Policy'; Side='computer'; Maximum=100 }
[xml]$xml = '<GPO><Computer><ExtensionData><Extension>
<Account><Name>MinimumPasswordLength</Name><Type>Number</Type><SettingNumber>7</SettingNumber></Account>
<Account><Name>PasswordComplexity</Name><SettingBoolean>true</SettingBoolean></Account>
<Account><Name>PasswordHistorySize</Name><SettingNumber>24</SettingNumber></Account>
<Account><Name>MinimumPasswordAge</Name><SettingNumber>1</SettingNumber></Account>
<Account><Name>mAximumPasswordAge</Name><SettingNumber>42</SettingNumber></Account>
<Account><Name>ClearTextPassword</Name><SettingBoolean>false</SettingBoolean></Account>
<Account><Name>MinimumPasswordLength</Name><SettingNumber>Qwerty123</SettingNumber></Account>
<Account><Name>PasswordComplexity</Name><SettingBoolean>7;password=x</SettingBoolean></Account>
<Account><Name>PasswordHistorySize</Name><SettingNumber>12345678901</SettingNumber></Account>
<Account extra="x"><Name>MinimumPasswordLength</Name><SettingNumber>88</SettingNumber></Account>
<Account><Name>MinimumPasswordLength</Name><Extra>x</Extra><SettingNumber>88</SettingNumber></Account>
<Secret><Account><Name>MinimumPasswordLength</Name><SettingNumber>88</SettingNumber></Account></Secret>
</Extension></ExtensionData></Computer></GPO>'
$extension = $xml.SelectSingleNode('//Extension')
foreach ($tag in 'RegistrySetting','Preference','Task','Script','UserRightsAssignment') {
    $node = $xml.CreateElement($tag)
    $node.InnerXml = '<Name>MinimumPasswordLength</Name><SettingNumber>88</SettingNumber>'
    $null = $extension.AppendChild($node)
}
foreach ($name in '','MinimumPasswordLength2','Password','cpassword','DefaultPassword',' MinimumPasswordLength') {
    $node = $xml.CreateElement('Account')
    $node.InnerXml = "<Name>$name</Name><SettingNumber>88</SettingNumber>"
    $null = $extension.AppendChild($node)
}
$fact = & (Get-Module GpoReportContract) { param($node) ConvertTo-SLIGpoSettingFact $node computer (Get-SLIGpoReportContract) } $extension.FirstChild
$normal = ConvertTo-SLIGpoV2Settings -Xml $xml @argsV2 -ObservedAt $script:ObservedAt
$export = Convert-GpoReportSettings -Xml $xml @argsV2
$extension.FirstChild.SettingNumber = '12'
$changed = ConvertTo-SLIGpoV2Settings -Xml $xml @argsV2 -ObservedAt $script:ObservedAt
@{ normal=$normal.rows; export=$export.rows; changed=$changed.rows; fact=$fact } | ConvertTo-Json -Compress -Depth 10
