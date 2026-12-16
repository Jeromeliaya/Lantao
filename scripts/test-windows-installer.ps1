param([Parameter(Mandatory = $true)][string]$Binary)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$tokens = $null
$errors = $null
$connector = Join-Path $PSScriptRoot 'connect-client.ps1'
$ast = [System.Management.Automation.Language.Parser]::ParseFile($connector, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
# Load only function definitions: never execute connector startup or registry code.
foreach ($definition in $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
    . ([scriptblock]::Create($definition.Extent.Text))
}
$versionText = (& $Binary --version | Out-String).Trim()
if ($versionText -notmatch '^lantao-client (\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?)$') { throw "Unexpected binary: $versionText" }
$current = 'v' + $Matches[1]
$script:RequestedLatest = $current
function Invoke-RestMethod { param($Uri, $TimeoutSec) if ($script:RequestedLatest -eq 'fail') { throw 'simulated API failure' }; return @{ tag_name = $script:RequestedLatest } }
function Invoke-DownloadFile { param($Uri, $OutFile, $TimeoutSec) throw 'simulated download failure' }
function Assert-Throws { param([scriptblock]$Action, [string]$Expected) try { & $Action | Out-Null } catch { if ($_.Exception.Message -notlike "*$Expected*") { throw }; return }; throw "Expected failure: $Expected" }
$temp = Join-Path ([IO.Path]::GetTempPath()) ('lantao-ps-test-' + [Guid]::NewGuid().ToString('N'))
try {
    $binDir = Join-Path $temp 'bin'
    New-Item -ItemType Directory -Path $binDir -Force | Out-Null
    $installed = Join-Path $binDir 'lantao-client.exe'
    Copy-Item -LiteralPath $Binary -Destination $installed
    $before = (Get-FileHash -LiteralPath $installed).Hash
    if (-not (Test-ClientBinaryVersion -Path $installed -Requested $current)) { throw 'Current version rejected' }
    if (Test-ClientBinaryVersion -Path $installed -Requested 'v999.0.0') { throw 'Mismatched version accepted' }
    $selectionArgs = @{ InstallRoot = $temp; LocalRepoRoot = ''; RepoName = 'example/project'; ReleaseTag = 'latest'; DirectUrl = '' }
    if ($current -match '^v\d+\.\d+\.\d+$') {
        if ((Resolve-ClientBinary @selectionArgs) -ne $installed) { throw 'Resolved latest did not reuse matching version' }
    } else {
        # A GitHub latest response must never select the installed RC.
        Assert-Throws { Resolve-ClientBinary @selectionArgs } 'Cannot resolve latest stable Release'
        $script:RequestedLatest = ($current -split '[-+]')[0]
        Assert-Throws { Resolve-ClientBinary @selectionArgs } 'Failed to download prebuilt'
    }
    $script:RequestedLatest = 'fail'
    Assert-Throws { Resolve-ClientBinary @selectionArgs } 'Cannot resolve latest stable Release'
    $script:RequestedLatest = 'invalid-tag'
    Assert-Throws { Resolve-ClientBinary @selectionArgs } 'Cannot resolve latest stable Release'
    $script:RequestedLatest = 'v999.0.0'
    Assert-Throws { Resolve-ClientBinary @selectionArgs } 'Failed to download prebuilt'
    $selectionArgs.ReleaseTag = $current
    if ((Resolve-ClientBinary @selectionArgs) -ne $installed) { throw 'Pinned version not reused' }
    $selectionArgs.ReleaseTag = 'v999.0.0'
    Assert-Throws { Resolve-ClientBinary @selectionArgs -SkipBuildMode } 'No runnable client matches'
    $selectionArgs.ReleaseTag = 'latest'
    $selectionArgs.DirectUrl = 'https://example.invalid/releases'
    Assert-Throws { Resolve-ClientBinary @selectionArgs } 'Direct release archive unavailable'
    if ((Get-FileHash -LiteralPath $installed).Hash -ne $before) { throw 'Failure changed installed binary' }
    Write-Host 'PowerShell parser and 8 version-selection/failure checks passed; no proxy or registry changes.'
} finally {
    # Only the uniquely created test directory is removed.
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force }
}
