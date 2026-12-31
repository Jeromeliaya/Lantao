# Exercise the connector with a temporary installation and in-memory WinINet
# and process state. Do not run the installer, binaries or real Windows APIs.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'connect-client.ps1'), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
foreach ($definition in $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
    . ([scriptblock]::Create($definition.Extent.Text))
}
# Reuse the real parameter defaults and main function, without top-level initialization.
$connector = [scriptblock]::Create($ast.ParamBlock.Extent.Text + [Environment]::NewLine + '$script:ScriptBoundParameters = $PSBoundParameters; Invoke-Main')
$testParent = (Resolve-Path -LiteralPath ([IO.Path]::GetTempPath())).Path.TrimEnd('\')
$root = Join-Path $testParent ('lantao-proxy-test-' + [guid]::NewGuid().ToString('N'))
$stateDir = Join-Path $root 'lantao-proxy'
$config = Join-Path $stateDir 'client.toml'
$backupFile = Join-Path $stateDir 'system-proxy.backup.json'
$pidFile = Join-Path $stateDir 'client.pid'
$installed = Join-Path $root 'bin\lantao-client.exe'
$original = @{ ProxyEnable = 1; ProxyServer = 'office.test:8080'; AutoConfigURL = ('file:///' + [char]0x4e2d + '.pac') }
$registry = $original.Clone()
$writes = 0
$running = $false
$failure = ''
$pidCounter = 20

function Get-AppDataRoot { return $script:root }
function Write-Host {}
function Get-LocalRepoRoot { return '' }
function Test-IsWindowsPlatform { return $true }
function Test-Path {
    param($LiteralPath, $PathType = 'Any')
    if ($LiteralPath -like 'HKCU:*') { return $true }
    return Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath -PathType $PathType
}
function Get-RegistryPropertyState {
    param($RegPath, $Name)
    return @{ Exists = $script:registry.ContainsKey($Name); Value = $script:registry[$Name] }
}
function Set-ItemProperty {
    param($LiteralPath, $Name, $Value, $Type)
    if ($script:failure -eq $Name) {
        $script:failure = ''
        throw "simulated $Name write error"
    }
    $script:writes++
    $script:registry[$Name] = $Value
}
function Remove-ItemProperty {
    param($LiteralPath, $Name)
    $script:writes++
    $script:registry.Remove($Name)
}
function Invoke-WinInetRefresh {}
function Enable-WindowsAutoStart { throw 'simulated AutoStart failure' }
function Remove-WindowsAutoStart {}
function Get-Process {
    param($Id)
    if (-not $script:running -or $Id -ne $script:pidCounter) { return $null }
    $proc = [pscustomobject]@{ Id = $Id; ProcessName = 'lantao-client' }
    $proc | Add-Member ScriptMethod WaitForExit { return (-not $script:running) }
    return $proc
}
function Stop-Process { $script:running = $false }
function Start-Process {
    if ($script:running) { throw 'Old process still running' }
    $script:running = $true
    $script:pidCounter++
    $proc = [pscustomobject]@{ Id = $script:pidCounter; Handle = 1; HasExited = $false }
    $proc | Add-Member ScriptMethod Kill { $script:running = $false }
    $proc | Add-Member ScriptMethod Dispose {}
    return $proc
}
function Wait-ProxyReady { if ($script:failure -eq 'start') { throw 'simulated startup timeout' } }
function Invoke-RestMethod { throw 'Unexpected metadata lookup' }
function Invoke-DownloadFile {
    param($Uri, $OutFile)
    if ($script:failure -eq 'download') { throw 'simulated network outage' }
    if ($Uri -like '*/SHA256SUMS') {
        $hash = (Get-FileHash -LiteralPath (Join-Path (Split-Path $OutFile) 'lantao-proxy-windows-x86_64.zip')).Hash
        if ($script:failure -eq 'checksum') { $hash = '0' * 64 }
        Set-Content -LiteralPath $OutFile -Value "$hash  lantao-proxy-windows-x86_64.zip" -Encoding ASCII
    } else {
        Set-Content -LiteralPath $OutFile -Value 'mock archive'
    }
}
function Expand-Archive {
    param($LiteralPath, $DestinationPath)
    Set-Content -LiteralPath (Join-Path $DestinationPath 'lantao-client.exe') -Value 'new'
}
function Test-ClientBinaryVersion { return ($script:failure -ne 'version') }

function Assert-OriginalProxy {
    if ($script:registry.Count -ne $script:original.Count) { throw 'Unexpected number of registry properties' }
    foreach ($key in $script:original.Keys) {
        if ($script:registry[$key] -cne $script:original[$key]) { throw "Lost original $key" }
    }
}
function Assert-Failure {
    param([scriptblock]$Action, [string]$Expected)
    try { & $Action } catch { if ($_.Exception.Message -notlike "*$Expected*") { throw }; return }
    throw "Expected failure: $Expected"
}

try {
    Write-Utf8NoBom -Path $config -Content 'socks_listen = "127.0.0.1:1080"'
    Write-Utf8NoBom -Path $installed -Content 'old'
    $local = @{ ConfigPath = $config; InstallDir = $root; SkipBuild = $true }
    $upgrade = @{ ConfigPath = $config; InstallDir = $root; Background = $true; ForceDownload = $true; Version = 'v1.0.0' }

    & $connector @local -Background -NoSystemProxy
    & $connector @local -Stop
    & $connector @local -UnsetSystemProxy
    if ($writes -or $running) { throw 'Stopping an unmanaged proxy changed WinINet or left a process' }

    & $connector @local -Background
    if ($registry.ProxyServer -ne '127.0.0.1:1080') { throw 'Proxy was not enabled' }
    $failure = 'AutoConfigURL'
    Assert-Failure { & $connector @local -Stop } 'simulated AutoConfigURL'
    if (-not (Test-Path $backupFile) -or -not $running) { throw 'Failed restore lost backup or stopped the listener' }
    & $connector @local -Stop
    Assert-OriginalProxy
    $before = $writes
    & $connector @local -Stop
    if ($writes -ne $before -or (Test-Path $backupFile)) { throw 'Repeated stop was not a no-op' }

    & $connector @local -Background
    $registry.ProxyServer = 'changed.test:3128'
    $before = $writes
    & $connector @local -Stop
    if ($writes -ne $before -or $registry.ProxyServer -ne 'changed.test:3128') { throw 'Manual override was overwritten' }
    Write-Utf8NoBom -Path $backupFile -Content '{}'
    Assert-Failure { & $connector @local -UnsetSystemProxy } 'Backup kept'
    if (-not (Test-Path $backupFile) -or $writes -ne $before) { throw 'Invalid backup was discarded or applied' }
    Remove-Item -LiteralPath $backupFile
    $registry = $original.Clone()

    & $connector @local -Background
    $oldPid = $pidCounter
    $failure = 'download'
    Assert-Failure { & $connector @upgrade } 'simulated network outage'
    $failure = 'checksum'
    Assert-Failure { & $connector @upgrade } 'SHA-256 mismatch'
    $failure = 'version'
    Assert-Failure { & $connector @upgrade } 'does not match'
    if (-not $running -or $pidCounter -ne $oldPid -or $registry.ProxyServer -ne '127.0.0.1:1080' -or
        (Get-Content -LiteralPath $installed) -ne 'old') { throw 'Failed preparation interrupted the old client' }

    $failure = 'start'
    Assert-Failure { & $connector @upgrade } 'simulated startup timeout'
    Assert-OriginalProxy
    if ($running -or (Test-Path $pidFile) -or (Get-Content -LiteralPath $installed) -ne 'new') { throw 'Incorrect upgrade cleanup' }
    $failure = 'ProxyOverride'
    Assert-Failure { & $connector @local -Background } 'simulated ProxyOverride'
    Assert-OriginalProxy
    Assert-Failure { & $connector @local -Background -AutoStart } 'simulated AutoStart'
    Assert-OriginalProxy
    if ($running -or (Test-Path $pidFile) -or (Test-Path $backupFile)) { throw 'Startup failure left client state' }
    Write-Output 'Windows proxy lifecycle and upgrade recovery checks passed.'
} finally {
    if (Test-Path $root) {
        $resolved = (Resolve-Path -LiteralPath $root).Path
        if ($resolved -ne $root -or (Split-Path $resolved -Parent) -ne $testParent) {
            throw 'Unexpected test cleanup directory'
        }
        Remove-Item -LiteralPath $resolved -Force -Recurse
    }
}
