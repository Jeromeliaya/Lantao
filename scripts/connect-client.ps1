<#
.SYNOPSIS
One-click Windows client connector for Lantao.

.DESCRIPTION
Downloads (or builds from a local checkout) lantao-client.exe, imports an
lantao:// node link or invitation.json (or reuses an existing client.toml),
starts the mixed SOCKS5 + HTTP/HTTPS listener, writes PowerShell/CMD proxy
environment helpers, and configures Windows WinINet per-user system proxy
(with automatic backup and clean restore on Ctrl+C or -Stop).
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [Alias('Source')]
    [string]$Link = '',

    [Alias('Output', 'Config')]
    [string]$ConfigPath = $(
        if ($env:APPDATA) {
            Join-Path $env:APPDATA 'lantao-proxy\client.toml'
        } elseif ($HOME) {
            Join-Path $HOME '.config\lantao-proxy\client.toml'
        } else {
            'client.toml'
        }
    ),

    [Alias('Prefix')]
    [string]$InstallDir = $(
        if ($env:LOCALAPPDATA) {
            Join-Path $env:LOCALAPPDATA 'lantao-proxy'
        } elseif ($HOME) {
            Join-Path $HOME '.local\lantao-proxy'
        } else {
            '.lantao-proxy'
        }
    ),

    [string]$Socks = '',
    [switch]$PreferTcp,
    [switch]$DisableQuic,
    [ValidateSet('default', 'high')]
    [string]$QuicWindowProfile = 'default',

    [Alias('Daemon')]
    [switch]$Background,

    [switch]$AutoStart,
    [switch]$RemoveAutoStart,
    [switch]$SystemProxy,
    [switch]$NoSystemProxy,

    [Alias('DisableSystemProxy')]
    [switch]$UnsetSystemProxy,

    [switch]$Stop,
    [switch]$Status,
    [switch]$ImportOnly,

    [string]$Repo = 'Jeromeliaya/Lantao',
    [string]$Version = 'latest',
    [string]$ReleaseUrl = '',

    [switch]$SkipBuild,
    [switch]$ForceDownload,
    [switch]$DryRun,

    [Alias('h')]
    [switch]$Help
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$script:ScriptBoundParameters = @{}
foreach ($boundKey in $PSBoundParameters.Keys) {
    $script:ScriptBoundParameters[$boundKey] = $PSBoundParameters[$boundKey]
}

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
}

function Test-IsWindowsPlatform {
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        return $true
    }
    return [bool]$IsWindows
}

function Get-ScriptRootSafe {
    $val = Get-Variable -Name 'PSScriptRoot' -ValueOnly -ErrorAction SilentlyContinue
    if ($null -eq $val) { return '' }
    return [string]$val
}

function Get-ScriptCommandPathSafe {
    $val = Get-Variable -Name 'PSCommandPath' -ValueOnly -ErrorAction SilentlyContinue
    if ($null -eq $val) { return '' }
    return [string]$val
}

function Resolve-FullPath {
    param([Parameter(Mandatory = $true)][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) {
        return $Path
    }
    return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
}

function Get-AppDataRoot {
    if (-not [string]::IsNullOrWhiteSpace($env:APPDATA)) {
        return $env:APPDATA
    }
    if (Test-IsWindowsPlatform) {
        $folder = [Environment]::GetFolderPath('ApplicationData')
        if (-not [string]::IsNullOrWhiteSpace($folder)) {
            return $folder
        }
    }
    if ($HOME) {
        return (Join-Path $HOME '.config')
    }
    return '.'
}

function Get-LocalRepoRoot {
    $scriptRoot = Get-ScriptRootSafe
    if (-not [string]::IsNullOrEmpty($scriptRoot)) {
        $candidate = Split-Path -Parent $scriptRoot
        if ($candidate -and (Test-Path -LiteralPath (Join-Path $candidate 'Cargo.toml') -PathType Leaf)) {
            return $candidate
        }
    }
    $cwd = (Get-Location).Path
    if ($cwd -and (Test-Path -LiteralPath (Join-Path $cwd 'Cargo.toml') -PathType Leaf) -and (Test-Path -LiteralPath (Join-Path $cwd 'src\bin\lantao-client.rs') -PathType Leaf)) {
        return $cwd
    }
    return ''
}

function Write-Utf8NoBom {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Content
    )
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $enc)
}

function Show-Usage {
    $usageText = @'
Usage:
  .\scripts\connect-client.ps1 [-Link] <SOURCE> [OPTIONS]
  .\scripts\connect-client.ps1 -Stop [-RemoveAutoStart]
  .\scripts\connect-client.ps1 -Status
  .\scripts\connect-client.ps1 -UnsetSystemProxy

Remote one-liner:
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/Jeromeliaya/Lantao/main/scripts/connect-client.ps1))) -Link 'lantao://...'
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/Jeromeliaya/Lantao/main/scripts/connect-client.ps1))) -Link 'lantao://...' -Background

Install lantao-client.exe, import an lantao:// node link or invitation.json
(or reuse an existing client.toml), start the local mixed SOCKS5 + HTTP/HTTPS
proxy, and enable Windows per-user WinINet system proxy by default.

Options:
  -Link, -Source <source>       lantao:// node link (otter:// supported) or invitation.json
  -ConfigPath, -Output, -Config Client TOML path (default: %APPDATA%\lantao-proxy\client.toml)
  -InstallDir, -Prefix <dir>    Install directory (default: %LOCALAPPDATA%\lantao-proxy)
  -Socks <addr>                 Override local mixed SOCKS5/HTTP listen address
  -PreferTcp                    Prefer TCP/TLS+Mux over QUIC as primary carrier
  -QuicWindowProfile <default|high> QUIC windows: 8M/32M/16M or 16M/64M/32M
  -DisableQuic                  Disable QUIC and use TCP/TLS+Mux only
  -Background, -Daemon          Run lantao-client.exe detached in the background
  -AutoStart                    Register HKCU Run startup entry (with -Background)
  -RemoveAutoStart              Remove HKCU Run startup entry
  -SystemProxy                  Enable Windows WinINet system proxy (default on Windows)
  -NoSystemProxy                Do not modify Windows system proxy settings
  -UnsetSystemProxy             Restore the system proxy if managed by Lantao and exit
  -Stop                         Restore Lantao-managed proxy, stop background client, clean AutoStart
  -Status                       Show client process, Windows proxy, and admin status
  -ImportOnly                   Import config and exit without starting lantao-client.exe
  -Repo <owner/repo>            GitHub repository (default: Jeromeliaya/Lantao)
  -Version <tag>                Release tag to download (default: latest)
  -ReleaseUrl <url>             Direct base URL containing lantao-proxy-windows-x86_64.zip
  -SkipBuild                    Reuse existing binary without downloading/building
  -ForceDownload                Re-download prebuilt lantao-client.exe even if installed
  -DryRun                       Print planned steps without modifying files, registry, or processes
  -Help, -h                     Show this help message
'@
    Write-Host $usageText
}

function Invoke-DownloadFile {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [Parameter(Mandatory = $true)][string]$OutFile,
        [int]$TimeoutSec = 60
    )
    $savedProgress = $ProgressPreference
    try {
        $ProgressPreference = 'SilentlyContinue'
        $iwrParams = @{
            Uri        = $Uri
            OutFile    = $OutFile
            TimeoutSec = $TimeoutSec
        }
        $iwrCmd = Get-Command 'Invoke-WebRequest' -ErrorAction Stop
        if ($iwrCmd.Parameters.ContainsKey('UseBasicParsing')) {
            $iwrParams['UseBasicParsing'] = $true
        }
        Invoke-WebRequest @iwrParams
    } finally {
        $ProgressPreference = $savedProgress
    }
}

function Get-ReleaseBaseUrl {
    param(
        [string]$RepoName,
        [string]$ReleaseTag,
        [string]$DirectUrl
    )
    if (-not [string]::IsNullOrWhiteSpace($DirectUrl)) {
        return $DirectUrl.TrimEnd('/')
    }
    if ($ReleaseTag -eq 'latest' -or [string]::IsNullOrWhiteSpace($ReleaseTag)) {
        return "https://github.com/$RepoName/releases/latest/download"
    }
    return "https://github.com/$RepoName/releases/download/$ReleaseTag"
}

function Find-ExistingClientBinary {
    param(
        [string]$TargetBin,
        [string]$LocalRepoRoot
    )
    if (-not [string]::IsNullOrWhiteSpace($TargetBin) -and (Test-Path -LiteralPath $TargetBin -PathType Leaf)) {
        return $TargetBin
    }
    if (-not [string]::IsNullOrWhiteSpace($LocalRepoRoot)) {
        $repoRelease = Join-Path $LocalRepoRoot 'target\release\lantao-client.exe'
        if (Test-Path -LiteralPath $repoRelease -PathType Leaf) {
            return $repoRelease
        }
    }
    $fromPath = Get-Command 'lantao-client.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $fromPath -and -not [string]::IsNullOrWhiteSpace($fromPath.Source)) {
        return $fromPath.Source
    }
    return ''
}

function Test-ClientBinaryVersion {
    param([string]$Path, [string]$Requested = 'latest')
    try {
        $output = (& $Path --version 2>&1 | Out-String).Trim()
        if ($LASTEXITCODE -ne 0 -or $output -notmatch '^lantao-client\s+v?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?)$') { return $false }
        return ($Requested -eq 'latest' -or $Requested.TrimStart('v') -eq $Matches[1])
    } catch { return $false }
}

function Publish-StagedFile {
    param([string]$Staged, [string]$Target)
    # Both files live in the same directory. A failed replacement must not
    # truncate the previous binary or the only copy of a proxy backup.
    if ([IO.File]::Exists($Target)) {
        [IO.File]::Replace($Staged, $Target, [NullString]::Value)
    } else {
        [IO.File]::Move($Staged, $Target)
    }
}

function Install-ClientBinary {
    param([string]$Source, [string]$Target, [scriptblock]$BeforeReplace)
    $binDir = Split-Path -Parent $Target
    if (-not (Test-Path -LiteralPath $binDir)) {
        New-Item -ItemType Directory -Path $binDir -Force | Out-Null
    }
    # Keep the old listener available for downloads, validation and staging.
    # Windows requires the running executable to be released before replacement.
    $staged = Join-Path $binDir ('.lantao-client.exe.tmp.' + [guid]::NewGuid().ToString('N'))
    try {
        Copy-Item -LiteralPath $Source -Destination $staged
        if ($BeforeReplace) { & $BeforeReplace }
        Publish-StagedFile -Staged $staged -Target $Target
    } finally {
        if (Test-Path -LiteralPath $staged -PathType Leaf) {
            Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue
        }
    }
}

function Resolve-ClientBinary {
    param(
        [string]$InstallRoot,
        [string]$LocalRepoRoot,
        [string]$RepoName,
        [string]$ReleaseTag,
        [string]$DirectUrl,
        [switch]$SkipBuildMode,
        [switch]$ForceDownloadMode,
        [switch]$DryRunMode,
        [scriptblock]$BeforeReplace
    )
    $binDir = Join-Path $InstallRoot 'bin'
    $targetBin = Join-Path $binDir 'lantao-client.exe'
    $repoReleaseBin = if (-not [string]::IsNullOrWhiteSpace($LocalRepoRoot)) { Join-Path $LocalRepoRoot 'target\release\lantao-client.exe' } else { '' }

    # SkipBuild is an explicit local/offline choice and never claims latest.
    if ($SkipBuildMode) {
        $existing = Find-ExistingClientBinary -TargetBin $targetBin -LocalRepoRoot $LocalRepoRoot
        if ($existing -and (Test-ClientBinaryVersion -Path $existing -Requested $ReleaseTag)) { return $existing }
        if ($DryRunMode) { return $targetBin }
        throw 'No runnable client matches -Version in -SkipBuild mode; no remote latest check was performed.'
    }
    $directLatest = (-not [string]::IsNullOrWhiteSpace($DirectUrl)) -and ($ReleaseTag -eq 'latest')
    if (($ReleaseTag -eq 'latest' -or [string]::IsNullOrWhiteSpace($ReleaseTag)) -and -not $DirectUrl -and -not $DryRunMode) {
        try {
            $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$RepoName/releases/latest" -TimeoutSec 20
            $ReleaseTag = [string]$release.tag_name
            if ($ReleaseTag -notmatch '^v?\d+\.\d+\.\d+$') { throw 'Invalid stable release tag' }
            Write-Host "Resolved latest stable Release: $ReleaseTag"
        } catch { throw "Cannot resolve latest stable Release; retry or use -Version explicitly: $_" }
    }
    if (-not $ForceDownloadMode -and -not $directLatest -and -not $DryRunMode) {
        foreach ($candidate in @($targetBin, $repoReleaseBin)) {
            if ($candidate -and (Test-Path -LiteralPath $candidate -PathType Leaf) -and (Test-ClientBinaryVersion -Path $candidate -Requested $ReleaseTag)) { return $candidate }
        }
    }

    $baseUrl = Get-ReleaseBaseUrl -RepoName $RepoName -ReleaseTag $ReleaseTag -DirectUrl $DirectUrl
    $assetName = 'lantao-proxy-windows-x86_64.zip'
    $archiveUrl = "$baseUrl/$assetName"
    $sumsUrl = "$baseUrl/SHA256SUMS"

    if ($DryRunMode) {
        Write-Host ("[dry-run] download {0} -> {1}" -f $archiveUrl, $targetBin)
        if ($LocalRepoRoot) {
            Write-Host ("[dry-run] fallback if download unavailable: cargo build --release --bin lantao-client (in {0})" -f $LocalRepoRoot)
        }
        return $targetBin
    }

    $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ('lantao-dl-' + [System.Guid]::NewGuid().ToString('N'))
    $zipPath = Join-Path $tmpDir $assetName
    $sumsPath = Join-Path $tmpDir 'SHA256SUMS'
    $extractDir = Join-Path $tmpDir 'extract'
    $downloadSucceeded = $false
    $downloadError = ''

    try {
        New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
        Write-Host ("Downloading {0}..." -f $archiveUrl)
        try {
            Invoke-DownloadFile -Uri $archiveUrl -OutFile $zipPath -TimeoutSec 90
            $downloadSucceeded = Test-Path -LiteralPath $zipPath -PathType Leaf
        } catch {
            $downloadSucceeded = $false
            $downloadError = $_.Exception.Message
        }

        if ($downloadSucceeded) {
            $sumsDownloaded = $false
            try {
                Invoke-DownloadFile -Uri $sumsUrl -OutFile $sumsPath -TimeoutSec 20
                $sumsDownloaded = Test-Path -LiteralPath $sumsPath -PathType Leaf
            } catch {
                $sumsDownloaded = $false
            }

            if ($sumsDownloaded) {
                $expectedHash = ''
                foreach ($line in @(Get-Content -LiteralPath $sumsPath -ErrorAction Stop)) {
                    if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
                        $sumFile = $Matches[2]
                        if ($sumFile -eq $assetName -or $sumFile -eq "./$assetName") {
                            $expectedHash = $Matches[1].ToLowerInvariant()
                            break
                        }
                    }
                }
                if ($expectedHash) {
                    $actualHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
                    if ($actualHash -ne $expectedHash) {
                        throw "SHA-256 mismatch for $assetName (expected $expectedHash, got $actualHash)"
                    }
                    Write-Host ("Verified SHA-256 checksum for {0}" -f $assetName)
                }
            }

            New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
            Expand-Archive -LiteralPath $zipPath -DestinationPath $extractDir -Force
            $extractedBin = Get-ChildItem -LiteralPath $extractDir -Filter 'lantao-client.exe' -Recurse -File -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($null -eq $extractedBin) {
                throw "Downloaded archive $assetName did not contain lantao-client.exe"
            }

            if (-not (Test-ClientBinaryVersion -Path $extractedBin.FullName -Requested $ReleaseTag)) {
                throw "Downloaded lantao-client.exe cannot run or does not match $ReleaseTag"
            }
            Install-ClientBinary -Source $extractedBin.FullName -Target $targetBin -BeforeReplace $BeforeReplace
            Write-Host ("Installed prebuilt lantao-client.exe to {0}" -f $targetBin)
            return $targetBin
        }
    } finally {
        if (Test-Path -LiteralPath $tmpDir) {
            Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    if ($directLatest) {
        throw 'Direct release archive unavailable; cannot infer latest from local source.'
    }
    if (-not [string]::IsNullOrWhiteSpace($LocalRepoRoot)) {
        $cargoCmd = Get-Command 'cargo' -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -ne $cargoCmd) {
            Write-Host ("Prebuilt archive unavailable at {0}; building locally with cargo..." -f $archiveUrl)
            Push-Location $LocalRepoRoot
            try {
                & cargo build --release --locked --bin lantao-client
                if ($LASTEXITCODE -ne 0) {
                    throw "cargo build --release --bin lantao-client failed with exit code $LASTEXITCODE"
                }
            } finally {
                Pop-Location
            }
            if ((Test-Path -LiteralPath $repoReleaseBin -PathType Leaf) -and (Test-ClientBinaryVersion -Path $repoReleaseBin -Requested $ReleaseTag)) {
                Install-ClientBinary -Source $repoReleaseBin -Target $targetBin -BeforeReplace $BeforeReplace
                Write-Host ("Installed locally built lantao-client.exe to {0}" -f $targetBin)
                return $targetBin
            }
        }
    }

    $reason = if ($downloadError) { " ($downloadError)" } else { '' }
    throw ("Failed to download prebuilt {0}{1}. Check -ReleaseUrl / -Version '{2}' (ensure a release publishing {3} exists), or run inside a local checkout with Rust installed and build via: cargo build --release --bin lantao-client" -f $archiveUrl, $reason, $ReleaseTag, $assetName)
}

function Read-SocksListenFromToml {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Client config file not found: $Path"
    }
    foreach ($line in @(Get-Content -LiteralPath $Path -ErrorAction Stop)) {
        if ($line -match '^\s*\[') {
            break
        }
        if ($line -match '^\s*socks_listen\s*=\s*([''"])([^''"]+)\1') {
            return $Matches[2]
        }
    }
    throw "Could not read socks_listen from $Path"
}

function Parse-HostPort {
    param([Parameter(Mandatory = $true)][string]$Address)
    $h = ''
    $p = 1080
    if ($Address -match '^\[([^\]]+)\]:([0-9]+)$') {
        $h = $Matches[1]
        $p = [int]$Matches[2]
    } elseif ($Address -match '^([^:]+):([0-9]+)$') {
        $h = $Matches[1]
        $p = [int]$Matches[2]
    } else {
        throw "Invalid host:port address '$Address'"
    }

    if ($h -eq '0.0.0.0' -or [string]::IsNullOrWhiteSpace($h)) {
        $h = '127.0.0.1'
    } elseif ($h -eq '::') {
        $h = '::1'
    }

    $urlHost = if ($h -match ':' -and $h -notmatch '^\[.*\]$') { "[$h]" } else { $h }
    return [pscustomobject]@{
        Host      = $h
        Port      = $p
        UrlHost   = $urlHost
        Authority = ("{0}:{1}" -f $urlHost, $p)
    }
}

function Invoke-WinInetRefresh {
    if (-not (Test-IsWindowsPlatform)) {
        return
    }
    $typeName = 'Lantao.WinInetNative'
    if (-not ($typeName -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

namespace Lantao {
    public static class WinInetNative {
        [DllImport("wininet.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool InternetSetOptionW(
            IntPtr hInternet,
            int dwOption,
            IntPtr lpBuffer,
            int dwBufferLength
        );
    }
}
'@ -ErrorAction Stop
    }
    [void][Lantao.WinInetNative]::InternetSetOptionW([IntPtr]::Zero, 39, [IntPtr]::Zero, 0)
    [void][Lantao.WinInetNative]::InternetSetOptionW([IntPtr]::Zero, 37, [IntPtr]::Zero, 0)
}

function Get-RegistryPropertyState {
    param(
        [Parameter(Mandatory = $true)][string]$RegPath,
        [Parameter(Mandatory = $true)][string]$Name
    )
    $key = Get-Item -LiteralPath $RegPath -ErrorAction SilentlyContinue
    if ($null -eq $key) {
        return [ordered]@{ Exists = $false; Value = $null }
    }
    try {
        $names = @($key.GetValueNames())
        if ($names -contains $Name) {
            $val = $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            return [ordered]@{ Exists = $true; Value = $val }
        }
        return [ordered]@{ Exists = $false; Value = $null }
    } finally {
        try { $key.Close() } catch {}
    }
}

function Get-ObjectPropertySafe {
    param(
        $Obj,
        [string]$Name,
        $DefaultValue = $null
    )
    if ($null -eq $Obj) {
        return $DefaultValue
    }
    if ($Obj -is [System.Collections.IDictionary]) {
        if ($Obj.Contains($Name)) {
            return $Obj[$Name]
        }
        return $DefaultValue
    }
    foreach ($prop in $Obj.PSObject.Properties) {
        if ($prop.Name -eq $Name) {
            return $prop.Value
        }
    }
    return $DefaultValue
}

function Restore-RegistryProperty {
    param(
        [Parameter(Mandatory = $true)][string]$RegPath,
        [Parameter(Mandatory = $true)][string]$Name,
        $StateObj
    )
    if ($null -eq $StateObj) {
        return
    }
    $exists = [bool](Get-ObjectPropertySafe -Obj $StateObj -Name 'Exists' -DefaultValue $false)
    if ($exists) {
        $val = Get-ObjectPropertySafe -Obj $StateObj -Name 'Value' -DefaultValue $null
        if ($Name -eq 'ProxyEnable') {
            $intVal = if ($null -eq $val) { 0 } else { [int]$val }
            Set-ItemProperty -LiteralPath $RegPath -Name $Name -Value $intVal -Type DWord
        } else {
            $strVal = if ($null -eq $val) { '' } else { [string]$val }
            Set-ItemProperty -LiteralPath $RegPath -Name $Name -Value $strVal -Type String
        }
    } else {
        $cur = Get-RegistryPropertyState -RegPath $RegPath -Name $Name
        if ($cur.Exists) {
            Remove-ItemProperty -LiteralPath $RegPath -Name $Name -ErrorAction Stop
        }
    }
}

function Read-WindowsProxyBackup {
    param([string]$Path)
    # Backups are UTF-8 without a BOM, including on Windows PowerShell 5.1.
    $backup = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    if ([string]::IsNullOrWhiteSpace((Get-ObjectPropertySafe -Obj $backup -Name 'LantaoServer'))) {
        throw "Missing Lantao server in proxy backup: $Path"
    }
    foreach ($name in @('ProxyEnable', 'ProxyServer', 'ProxyOverride', 'AutoConfigURL')) {
        $state = Get-ObjectPropertySafe -Obj $backup -Name $name
        if ((Get-ObjectPropertySafe -Obj $state -Name 'Exists') -isnot [bool] -or
            ($state.Exists -and $null -eq (Get-ObjectPropertySafe -Obj $state -Name 'Value'))) {
            throw "Invalid $name state in proxy backup: $Path"
        }
    }
    return $backup
}

function Enable-WindowsSystemProxy {
    param(
        [Parameter(Mandatory = $true)][string]$ProxyAuthority,
        [Parameter(Mandatory = $true)][string]$BackupFilePath,
        [Parameter(Mandatory = $true)][string]$InetRegPath
    )
    if (-not (Test-IsWindowsPlatform)) {
        Write-Warning 'Windows system proxy configuration is only supported on Windows.'
        return
    }
    if (-not (Test-Path -LiteralPath $InetRegPath)) {
        New-Item -Path $InetRegPath -Force | Out-Null
    }
    $backupObj = $null
    if (Test-Path -LiteralPath $BackupFilePath -PathType Leaf) {
        $saved = Read-WindowsProxyBackup -Path $BackupFilePath
        $current = Get-RegistryPropertyState -RegPath $InetRegPath -Name 'ProxyServer'
        if ($current.Exists -and $current.Value -eq $saved.LantaoServer) {
            $backupObj = $saved
        }
    }
    if ($null -eq $backupObj) {
        $backupObj = [ordered]@{
            ProxyEnable      = (Get-RegistryPropertyState -RegPath $InetRegPath -Name 'ProxyEnable')
            ProxyServer      = (Get-RegistryPropertyState -RegPath $InetRegPath -Name 'ProxyServer')
            ProxyOverride    = (Get-RegistryPropertyState -RegPath $InetRegPath -Name 'ProxyOverride')
            AutoConfigURL    = (Get-RegistryPropertyState -RegPath $InetRegPath -Name 'AutoConfigURL')
            LantaoServer     = $ProxyAuthority
        }
    }
    $backupObj.LantaoServer = $ProxyAuthority
    $stagedBackup = $BackupFilePath + '.tmp.' + [guid]::NewGuid().ToString('N')
    try {
        Write-Utf8NoBom -Path $stagedBackup -Content ($backupObj | ConvertTo-Json -Depth 4)
        Publish-StagedFile -Staged $stagedBackup -Target $BackupFilePath
    } finally {
        if (Test-Path -LiteralPath $stagedBackup -PathType Leaf) {
            Remove-Item -LiteralPath $stagedBackup -Force -ErrorAction SilentlyContinue
        }
    }

    $proxyOverride = 'localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;169.254.*;*.local;<local>'
    # Set the ownership marker first so partial changes can also be rolled back.
    Set-ItemProperty -LiteralPath $InetRegPath -Name 'ProxyServer' -Value $ProxyAuthority -Type String
    Set-ItemProperty -LiteralPath $InetRegPath -Name 'ProxyOverride' -Value $proxyOverride -Type String
    $acState = Get-RegistryPropertyState -RegPath $InetRegPath -Name 'AutoConfigURL'
    if ($acState.Exists) {
        Remove-ItemProperty -LiteralPath $InetRegPath -Name 'AutoConfigURL' -ErrorAction Stop
    }
    Set-ItemProperty -LiteralPath $InetRegPath -Name 'ProxyEnable' -Value 1 -Type DWord
    Invoke-WinInetRefresh
    Write-Host ("Windows system proxy enabled (HTTP + HTTPS -> {0})" -f $ProxyAuthority)
}

function Disable-WindowsSystemProxy {
    param(
        [Parameter(Mandatory = $true)][string]$BackupFilePath,
        [Parameter(Mandatory = $true)][string]$InetRegPath
    )
    if (-not (Test-IsWindowsPlatform)) {
        return
    }
    # The configured listen port alone does not imply that we own WinINet.
    if (-not (Test-Path -LiteralPath $BackupFilePath -PathType Leaf)) {
        return
    }
    try {
        $backup = Read-WindowsProxyBackup -Path $BackupFilePath
        $current = Get-RegistryPropertyState -RegPath $InetRegPath -Name 'ProxyServer'
        if (-not $current.Exists -or $current.Value -ne $backup.LantaoServer) {
            Write-Warning "System proxy changed outside Lantao. Current settings preserved, backup kept at $BackupFilePath."
            return
        }
        # Restore ProxyServer last so an interrupted restore can be retried.
        foreach ($name in @('ProxyOverride', 'AutoConfigURL', 'ProxyEnable', 'ProxyServer')) {
            Restore-RegistryProperty -RegPath $InetRegPath -Name $name -StateObj $backup.$name
        }
        Invoke-WinInetRefresh
        Remove-Item -LiteralPath $BackupFilePath -Force -ErrorAction Stop
        Write-Host 'Windows system proxy restored from pre-Lantao backup.'
    } catch {
        throw "Could not restore Windows system proxy. Backup kept at $BackupFilePath. $_"
    }
}

function Write-ShellEnvHelpers {
    param(
        [Parameter(Mandatory = $true)][string]$Authority,
        [Parameter(Mandatory = $true)][string]$EnvPs1Path,
        [Parameter(Mandatory = $true)][string]$EnvCmdPath
    )
    $ps1Content = @"
`$env:http_proxy = "http://$Authority"
`$env:https_proxy = "http://$Authority"
`$env:HTTP_PROXY = "http://$Authority"
`$env:HTTPS_PROXY = "http://$Authority"
`$env:all_proxy = "socks5h://$Authority"
`$env:ALL_PROXY = "socks5h://$Authority"
`$env:no_proxy = "localhost,127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
`$env:NO_PROXY = `$env:no_proxy
"@
    $cmdLines = @(
        '@echo off',
        ('set "http_proxy=http://{0}"' -f $Authority),
        ('set "https_proxy=http://{0}"' -f $Authority),
        ('set "HTTP_PROXY=http://{0}"' -f $Authority),
        ('set "HTTPS_PROXY=http://{0}"' -f $Authority),
        ('set "all_proxy=socks5h://{0}"' -f $Authority),
        ('set "ALL_PROXY=socks5h://{0}"' -f $Authority),
        'set "no_proxy=localhost,127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"',
        'set "NO_PROXY=%no_proxy%"',
        ''
    )
    Write-Utf8NoBom -Path $EnvPs1Path -Content $ps1Content
    Write-Utf8NoBom -Path $EnvCmdPath -Content ($cmdLines -join "`r`n")
}

function Test-TcpEndpoint {
    param(
        [Parameter(Mandatory = $true)][string]$TargetHost,
        [Parameter(Mandatory = $true)][int]$Port,
        [int]$TimeoutMs = 150
    )
    $tcp = $null
    try {
        $ipObj = $null
        if ([System.Net.IPAddress]::TryParse($TargetHost, [ref]$ipObj)) {
            $tcp = New-Object System.Net.Sockets.TcpClient($ipObj.AddressFamily)
            $iar = $tcp.BeginConnect($ipObj, $Port, $null, $null)
        } else {
            $tcp = New-Object System.Net.Sockets.TcpClient
            $iar = $tcp.BeginConnect($TargetHost, $Port, $null, $null)
        }
        $waitOk = $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)
        if (-not $waitOk) {
            return $false
        }
        $tcp.EndConnect($iar)
        return $true
    } catch {
        return $false
    } finally {
        if ($null -ne $tcp) {
            try { $tcp.Close() } catch {}
        }
    }
}

function Wait-ProxyReady {
    param(
        [System.Diagnostics.Process]$Process,
        [Parameter(Mandatory = $true)][string]$TargetHost,
        [Parameter(Mandatory = $true)][int]$Port,
        [int]$TimeoutSeconds = 5,
        [string]$ErrLogPath = ''
    )
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if ($null -ne $Process -and $Process.HasExited) {
            $details = ''
            if (-not [string]::IsNullOrWhiteSpace($ErrLogPath) -and (Test-Path -LiteralPath $ErrLogPath -PathType Leaf)) {
                $tail = @(Get-Content -LiteralPath $ErrLogPath -Tail 20 -ErrorAction SilentlyContinue)
                if ($tail.Count -gt 0) {
                    $details = "`n" + ($tail -join "`n")
                }
            }
            throw ("lantao-client.exe exited prematurely with exit code {0}.{1}" -f $Process.ExitCode, $details)
        }
        if (Test-TcpEndpoint -TargetHost $TargetHost -Port $Port -TimeoutMs 150) {
            return
        }
        Start-Sleep -Milliseconds 100
    }
    throw ("Timed out waiting for lantao-client.exe to listen on {0}:{1} after {2}s." -f $TargetHost, $Port, $TimeoutSeconds)
}

function Get-TrackedClientProcess {
    param([Parameter(Mandatory = $true)][string]$PidFilePath)
    if (-not (Test-Path -LiteralPath $PidFilePath -PathType Leaf)) {
        return $null
    }
    $raw = Get-Content -LiteralPath $PidFilePath -ErrorAction SilentlyContinue | Select-Object -First 1
    if ([string]::IsNullOrWhiteSpace($raw)) {
        return $null
    }
    $parsedPid = 0
    if (-not [int]::TryParse($raw.Trim(), [ref]$parsedPid) -or $parsedPid -le 0) {
        return $null
    }
    $proc = Get-Process -Id $parsedPid -ErrorAction SilentlyContinue
    if ($null -eq $proc) {
        return $null
    }
    if ($proc.ProcessName -ieq 'lantao-client' -or $proc.ProcessName -ieq 'lantao-client.exe') {
        return $proc
    }
    return $null
}

function Stop-TrackedClient {
    param([Parameter(Mandatory = $true)][string]$PidFilePath)
    $hadPidFile = Test-Path -LiteralPath $PidFilePath -PathType Leaf
    $proc = Get-TrackedClientProcess -PidFilePath $PidFilePath
    if ($null -ne $proc) {
        Stop-Process -Id $proc.Id -Force -ErrorAction Stop
        if (-not $proc.WaitForExit(3000)) { throw "Timed out stopping lantao-client.exe (PID: $($proc.Id))" }
        Write-Host ("Stopped background lantao-client.exe (PID: {0})" -f $proc.Id)
    } elseif ($hadPidFile) {
        Write-Host 'Background lantao-client.exe is not running (cleaned stale PID file).'
    }
    if ($hadPidFile) {
        Remove-Item -LiteralPath $PidFilePath -Force -ErrorAction SilentlyContinue
    }
}

function Enable-WindowsAutoStart {
    param(
        [Parameter(Mandatory = $true)][string]$ClientBin,
        [Parameter(Mandatory = $true)][string]$ConfigFilePath,
        [Parameter(Mandatory = $true)][string]$InstallRoot,
        [Parameter(Mandatory = $true)][string]$PidFilePath,
        [Parameter(Mandatory = $true)][string]$RunRegPath,
        [Parameter(Mandatory = $true)][string]$RunValueName,
        [switch]$NoSysProxy
    )
    if (-not (Test-IsWindowsPlatform)) {
        return
    }
    if (-not (Test-Path -LiteralPath $RunRegPath)) {
        New-Item -Path $RunRegPath -Force | Out-Null
    }
    $localScript = Get-ScriptCommandPathSafe
    if (-not [string]::IsNullOrEmpty($localScript) -and (Test-Path -LiteralPath $localScript -PathType Leaf)) {
        $cmd = 'powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + $localScript + '" -ConfigPath "' + $ConfigFilePath + '" -InstallDir "' + $InstallRoot + '" -SkipBuild -Background'
        if ($NoSysProxy) {
            $cmd += ' -NoSystemProxy'
        }
    } else {
        $cfgDir = Split-Path -Parent $ConfigFilePath
        if ([string]::IsNullOrWhiteSpace($cfgDir)) {
            $cfgDir = $InstallRoot
        }
        $escBin = $ClientBin.Replace("'", "''")
        $escCfg = $ConfigFilePath.Replace("'", "''")
        $escDir = $cfgDir.Replace("'", "''")
        $escPid = $PidFilePath.Replace("'", "''")
        $inner = "`$p = Start-Process -FilePath '$escBin' -ArgumentList ('run --config ' + [char]34 + '$escCfg' + [char]34) -WorkingDirectory '$escDir' -WindowStyle Hidden -PassThru; if (`$p) { [System.IO.File]::WriteAllText('$escPid', [string]`$p.Id) }"
        $cmd = 'powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -Command "' + $inner + '"'
    }
    Set-ItemProperty -LiteralPath $RunRegPath -Name $RunValueName -Value $cmd -Type String
    Write-Host ("Enabled Windows AutoStart ({0}\{1})" -f $RunRegPath, $RunValueName)
}

function Remove-WindowsAutoStart {
    param(
        [Parameter(Mandatory = $true)][string]$RunRegPath,
        [Parameter(Mandatory = $true)][string]$RunValueName
    )
    if (-not (Test-IsWindowsPlatform)) {
        return
    }
    $existing = Get-RegistryPropertyState -RegPath $RunRegPath -Name $RunValueName
    if ($existing.Exists) {
        Remove-ItemProperty -LiteralPath $RunRegPath -Name $RunValueName -ErrorAction SilentlyContinue
        Write-Host ("Removed Windows AutoStart ({0}\{1})" -f $RunRegPath, $RunValueName)
    }
}

function Show-ClientStatus {
    param(
        [string]$ConfigFilePath,
        [string]$InstallRoot,
        [string]$LocalRepoRoot,
        [string]$PidFilePath,
        [string]$BackupFilePath,
        [string]$InetRegPath,
        [string]$RunRegPath,
        [string]$RunValueName,
        [switch]$DryRunMode
    )
    $tracked = Get-TrackedClientProcess -PidFilePath $PidFilePath
    $allProcs = @(Get-Process -Name 'lantao-client' -ErrorAction SilentlyContinue)
    if ($null -ne $tracked) {
        Write-Host ("Background client : running (PID: {0})" -f $tracked.Id)
    } elseif ($allProcs.Count -gt 0) {
        $pids = ($allProcs | ForEach-Object { $_.Id }) -join ', '
        Write-Host ("Client process    : running untracked (PID: {0})" -f $pids)
    } else {
        Write-Host 'Background client : not running'
    }

    if (Test-IsWindowsPlatform) {
        $pe = Get-RegistryPropertyState -RegPath $InetRegPath -Name 'ProxyEnable'
        $ps = Get-RegistryPropertyState -RegPath $InetRegPath -Name 'ProxyServer'
        $po = Get-RegistryPropertyState -RegPath $InetRegPath -Name 'ProxyOverride'
        $ac = Get-RegistryPropertyState -RegPath $InetRegPath -Name 'AutoConfigURL'
        $enabledText = if ($pe.Exists -and ([int]$pe.Value -eq 1)) { 'enabled' } else { 'disabled' }
        $serverText = if ($ps.Exists -and -not [string]::IsNullOrWhiteSpace([string]$ps.Value)) { [string]$ps.Value } else { '<none>' }
        $pacText = if ($ac.Exists -and -not [string]::IsNullOrWhiteSpace([string]$ac.Value)) { [string]$ac.Value } else { '<none>' }
        $hasBackup = Test-Path -LiteralPath $BackupFilePath -PathType Leaf
        $autoStartState = Get-RegistryPropertyState -RegPath $RunRegPath -Name $RunValueName
        Write-Host ("Windows proxy     : {0} (ProxyServer={1}, AutoConfigURL={2}, backup={3})" -f $enabledText, $serverText, $pacText, $hasBackup)
        if ($po.Exists -and -not [string]::IsNullOrWhiteSpace([string]$po.Value)) {
            Write-Host ("Proxy bypass      : {0}" -f [string]$po.Value)
        }
        Write-Host ("AutoStart         : {0}" -f $(if ($autoStartState.Exists) { 'enabled' } else { 'disabled' }))
    }

    Write-Host ("Config path       : {0} (exists={1})" -f $ConfigFilePath, (Test-Path -LiteralPath $ConfigFilePath -PathType Leaf))

    $targetBin = Join-Path (Join-Path $InstallRoot 'bin') 'lantao-client.exe'
    $clientBin = Find-ExistingClientBinary -TargetBin $targetBin -LocalRepoRoot $LocalRepoRoot
    if ($clientBin -and (Test-Path -LiteralPath $ConfigFilePath -PathType Leaf)) {
        if ($DryRunMode) {
            Write-Host ("[dry-run] `"{0}`" status --config `"{1}`"" -f $clientBin, $ConfigFilePath)
            return
        }
        Write-Host ("Running `{0} status --config {1}`..." -f $clientBin, $ConfigFilePath)
        try {
            & $clientBin status --config $ConfigFilePath
            if ($LASTEXITCODE -ne 0) {
                Write-Host 'Admin status      : unavailable (client may not be listening on admin_listen)'
            }
        } catch {
            Write-Host 'Admin status      : unavailable (client may not be listening on admin_listen)'
        }
    }
}

function Invoke-Main {
    if ($Help) {
        Show-Usage
        return
    }

    if (-not $script:ScriptBoundParameters.ContainsKey('Repo') -and -not [string]::IsNullOrWhiteSpace($env:LANTAO_REPO)) {
        $Repo = $env:LANTAO_REPO
    }
    if (-not $script:ScriptBoundParameters.ContainsKey('Version') -and -not [string]::IsNullOrWhiteSpace($env:LANTAO_VERSION)) {
        $Version = $env:LANTAO_VERSION
    }
    if (-not $script:ScriptBoundParameters.ContainsKey('ReleaseUrl') -and -not [string]::IsNullOrWhiteSpace($env:LANTAO_RELEASE_URL)) {
        $ReleaseUrl = $env:LANTAO_RELEASE_URL
    }

    if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
        throw '-ConfigPath must not be empty.'
    }
    if ([string]::IsNullOrWhiteSpace($InstallDir)) {
        throw '-InstallDir must not be empty.'
    }
    if ($SystemProxy -and $NoSystemProxy) {
        throw 'Cannot combine -SystemProxy and -NoSystemProxy.'
    }
    if ($ImportOnly -and $Background) {
        throw 'Cannot combine -ImportOnly and -Background.'
    }
    if ($Socks -match '[\r\n]') {
        throw '-Socks must be a single-line address.'
    }

    $ConfigPath = Resolve-FullPath -Path $ConfigPath
    $InstallDir = Resolve-FullPath -Path $InstallDir
    $localRepoRoot = Get-LocalRepoRoot
    $localScriptPath = Get-ScriptCommandPathSafe

    $stateDir = Join-Path (Get-AppDataRoot) 'lantao-proxy'
    $backupFile = Join-Path $stateDir 'system-proxy.backup.json'
    $pidFile = Join-Path $stateDir 'client.pid'
    $logDir = Join-Path $stateDir 'logs'
    $outLog = Join-Path $logDir 'client.out.log'
    $errLog = Join-Path $logDir 'client.err.log'
    $envPs1 = Join-Path $stateDir 'env.ps1'
    $envCmd = Join-Path $stateDir 'env.cmd'
    $inetRegPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $runRegPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    $runValueName = 'LantaoClient'

    if ($Stop -or $UnsetSystemProxy) {
        if ($DryRun) {
            Write-Host ("[dry-run] restore Lantao-managed Windows proxy ({0})" -f $inetRegPath)
            if ($Stop) {
                Write-Host ("[dry-run] stop tracked lantao-client.exe and remove PID file: {0}" -f $pidFile)
                Write-Host ("[dry-run] remove Windows AutoStart registry entry {0}\{1} if present" -f $runRegPath, $runValueName)
            }
            return
        }
        Disable-WindowsSystemProxy -BackupFilePath $backupFile -InetRegPath $inetRegPath
        if ($Stop) {
            Stop-TrackedClient -PidFilePath $pidFile
            Remove-WindowsAutoStart -RunRegPath $runRegPath -RunValueName $runValueName
        }
        return
    }

    if ($RemoveAutoStart -and [string]::IsNullOrWhiteSpace($Link) -and -not $Status -and -not $Background) {
        if ($DryRun) {
            Write-Host ("[dry-run] remove Windows AutoStart registry entry {0}\{1} if present" -f $runRegPath, $runValueName)
            return
        }
        Remove-WindowsAutoStart -RunRegPath $runRegPath -RunValueName $runValueName
        return
    }

    if ($Status) {
        Show-ClientStatus `
            -ConfigFilePath $ConfigPath `
            -InstallRoot $InstallDir `
            -LocalRepoRoot $localRepoRoot `
            -PidFilePath $pidFile `
            -BackupFilePath $backupFile `
            -InetRegPath $inetRegPath `
            -RunRegPath $runRegPath `
            -RunValueName $runValueName `
            -DryRunMode:$DryRun
        return
    }

    $hasSource = -not [string]::IsNullOrWhiteSpace($Link)
    if (-not $hasSource -and -not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
        throw "Provide -Link <lantao://...> (or an existing -ConfigPath <client.toml>)."
    }

    $useSystemProxy = $false
    if (-not $ImportOnly) {
        if ($NoSystemProxy) {
            $useSystemProxy = $false
        } elseif ($SystemProxy) {
            $useSystemProxy = $true
        } else {
            $useSystemProxy = Test-IsWindowsPlatform
        }
    }

    $stopPrevious = $null
    if ($Background -and -not $DryRun) {
        $stopPrevious = {
            if (Test-Path -LiteralPath $pidFile -PathType Leaf) {
                # If the new client cannot start, WinINet must not point at a dead listener.
                Disable-WindowsSystemProxy -BackupFilePath $backupFile -InetRegPath $inetRegPath
                Stop-TrackedClient -PidFilePath $pidFile
            }
        }
    }

    $clientBin = Resolve-ClientBinary `
        -InstallRoot $InstallDir `
        -LocalRepoRoot $localRepoRoot `
        -RepoName $Repo `
        -ReleaseTag $Version `
        -DirectUrl $ReleaseUrl `
        -SkipBuildMode:$SkipBuild `
        -ForceDownloadMode:$ForceDownload `
        -BeforeReplace $stopPrevious `
        -DryRunMode:$DryRun

    $importArgs = @()
    if ($hasSource) {
        $importSource = $Link
        if (-not ($Link.StartsWith('lantao://', [System.StringComparison]::OrdinalIgnoreCase) -or $Link.StartsWith('otter://', [System.StringComparison]::OrdinalIgnoreCase))) {
            $importSource = Resolve-FullPath -Path $Link
        }
        $importArgs = @('import', $importSource, '--output', $ConfigPath)
        if ($script:ScriptBoundParameters.ContainsKey('QuicWindowProfile')) {
            $importArgs += @('--quic-window-profile', $QuicWindowProfile.ToLowerInvariant())
        }
        if (-not [string]::IsNullOrWhiteSpace($Socks)) {
            $importArgs += @('--socks', $Socks)
        }
        if ($PreferTcp) {
            $importArgs += '--prefer-tcp'
        }
        if ($DisableQuic) {
            $importArgs += '--disable-quic'
        }
    }

    if ($DryRun) {
        $drySocks = if (-not [string]::IsNullOrWhiteSpace($Socks)) {
            $Socks
        } elseif (Test-Path -LiteralPath $ConfigPath -PathType Leaf) {
            Read-SocksListenFromToml -Path $ConfigPath
        } else {
            '127.0.0.1:1080'
        }
        $ep = Parse-HostPort -Address $drySocks
        Write-Host ("[dry-run] install dir: {0}" -f $InstallDir)
        Write-Host ("[dry-run] config: {0}" -f $ConfigPath)
        Write-Host ("[dry-run] system_proxy: {0}" -f $useSystemProxy)
        if ($importArgs.Count -gt 0) {
            Write-Host ("[dry-run] `"{0}`" {1}" -f $clientBin, ($importArgs -join ' '))
        } else {
            Write-Host ("[dry-run] reuse existing config: {0}" -f $ConfigPath)
        }
        if (-not $ImportOnly) {
            Write-Host ("[dry-run] write shell env helpers: {0}, {1}" -f $envPs1, $envCmd)
            if ($Background) {
                Write-Host ("[dry-run] start hidden background process -> PID {0}, logs {1}" -f $pidFile, $logDir)
                if ($AutoStart) {
                    Write-Host ("[dry-run] set HKCU Run AutoStart entry {0}\{1}" -f $runRegPath, $runValueName)
                }
            }
            if ($useSystemProxy) {
                Write-Host ("[dry-run] backup and enable Windows WinINet proxy: {0} (backup: {1})" -f $ep.Authority, $backupFile)
            }
            if (-not $Background) {
                Write-Host ("[dry-run] run foreground: `"{0}`" run --config `"{1}`"" -f $clientBin, $ConfigPath)
            }
        }
        return
    }

    if ($importArgs.Count -gt 0) {
        & $clientBin @importArgs
        if ($LASTEXITCODE -ne 0) {
            throw "lantao-client.exe import failed with exit code $LASTEXITCODE"
        }
    } else {
        Write-Host ("Reusing existing client config: {0}" -f $ConfigPath)
    }

    $socksAddr = Read-SocksListenFromToml -Path $ConfigPath
    $ep = Parse-HostPort -Address $socksAddr

    if (-not $ImportOnly) {
        Write-ShellEnvHelpers -Authority $ep.Authority -EnvPs1Path $envPs1 -EnvCmdPath $envCmd
    }

    Write-Host ("SOCKS5 address: {0}" -f $socksAddr)
    Write-Host ("HTTP/SOCKS5 mixed proxy: http://{0} | socks5h://{0}" -f $ep.Authority)
    Write-Host ("Quick test: curl.exe -x socks5h://{0} https://api.ipify.org" -f $ep.Authority)
    Write-Host ("PowerShell env helper: . `"{0}`"" -f $envPs1)
    Write-Host ("CMD env helper: call `"{0}`"" -f $envCmd)
    Write-Host ("Status command: `"{0}`" status --config `"{1}`"" -f $clientBin, $ConfigPath)
    Write-Host ("Migrate TCP command: `"{0}`" migrate tcp --config `"{1}`"" -f $clientBin, $ConfigPath)
    Write-Host ("Migrate QUIC command: `"{0}`" migrate quic --config `"{1}`"" -f $clientBin, $ConfigPath)

    if ($ImportOnly) {
        return
    }

    $cfgDir = Split-Path -Parent $ConfigPath
    if ([string]::IsNullOrWhiteSpace($cfgDir)) {
        $cfgDir = (Get-Location).Path
    }
    $runArgString = 'run --config "' + $ConfigPath + '"'

    if ($Background) {
        # Reused binaries did not run the replacement callback.
        & $stopPrevious
        if (-not (Test-Path -LiteralPath $logDir)) {
            New-Item -ItemType Directory -Path $logDir -Force | Out-Null
        }
        $proc = $null
        $startedOk = $false
        $proxyAttempted = $false
        try {
            $proc = Start-Process -FilePath $clientBin -ArgumentList $runArgString -WorkingDirectory $cfgDir -WindowStyle Hidden -RedirectStandardOutput $outLog -RedirectStandardError $errLog -PassThru
            $null = $proc.Handle
            Write-Utf8NoBom -Path $pidFile -Content ([string]$proc.Id)
            Wait-ProxyReady -Process $proc -TargetHost $ep.Host -Port $ep.Port -TimeoutSeconds 5 -ErrLogPath $errLog
            if ($useSystemProxy) {
                $proxyAttempted = $true
                Enable-WindowsSystemProxy -ProxyAuthority $ep.Authority -BackupFilePath $backupFile -InetRegPath $inetRegPath
            }
            if ($AutoStart) {
                Enable-WindowsAutoStart -ClientBin $clientBin -ConfigFilePath $ConfigPath -InstallRoot $InstallDir -PidFilePath $pidFile -RunRegPath $runRegPath -RunValueName $runValueName -NoSysProxy:$NoSystemProxy
            } elseif ($RemoveAutoStart) {
                Remove-WindowsAutoStart -RunRegPath $runRegPath -RunValueName $runValueName
            }
            $startedOk = $true
            Write-Host ("Started lantao-client.exe in background (PID: {0})" -f $proc.Id)
            Write-Host ("Logs: {0} | {1}" -f $outLog, $errLog)
            if (-not [string]::IsNullOrEmpty($localScriptPath) -and (Test-Path -LiteralPath $localScriptPath -PathType Leaf)) {
                Write-Host ("Stop & restore system proxy: `"{0}`" -Stop" -f $localScriptPath)
            } else {
                Write-Host ("Stop & restore system proxy: & ([scriptblock]::Create((irm https://raw.githubusercontent.com/{0}/main/scripts/connect-client.ps1))) -Stop" -f $Repo)
            }
        } finally {
            if (-not $startedOk) {
                if ($proxyAttempted) {
                    try {
                        Disable-WindowsSystemProxy -BackupFilePath $backupFile -InetRegPath $inetRegPath
                    } catch {
                        Write-Warning $_.Exception.Message
                    }
                }
                if ($null -ne $proc) {
                    try {
                        if (-not $proc.HasExited) {
                            $proc.Kill()
                        }
                    } catch {}
                }
                if (Test-Path -LiteralPath $pidFile -PathType Leaf) {
                    Remove-Item -LiteralPath $pidFile -Force -ErrorAction SilentlyContinue
                }
            }
            if ($null -ne $proc) {
                try { $proc.Dispose() } catch {}
            }
        }
        return
    }

    if ($useSystemProxy) {
        $proc = $null
        $proxyAttempted = $false
        try {
            $proc = Start-Process -FilePath $clientBin -ArgumentList $runArgString -WorkingDirectory $cfgDir -NoNewWindow -PassThru
            $null = $proc.Handle
            Wait-ProxyReady -Process $proc -TargetHost $ep.Host -Port $ep.Port -TimeoutSeconds 5
            $proxyAttempted = $true
            Enable-WindowsSystemProxy -ProxyAuthority $ep.Authority -BackupFilePath $backupFile -InetRegPath $inetRegPath
            Write-Host 'System proxy active (press Ctrl+C to stop client and automatically restore Windows system proxy)'
            while (-not $proc.HasExited) {
                [void]$proc.WaitForExit(200)
            }
            if ($proc.ExitCode -ne 0) {
                throw ("lantao-client.exe exited with code {0}" -f $proc.ExitCode)
            }
        } finally {
            if ($proxyAttempted) {
                try {
                    Disable-WindowsSystemProxy -BackupFilePath $backupFile -InetRegPath $inetRegPath
                } catch {
                    Write-Warning ("Failed to restore Windows system proxy: {0}" -f $_.Exception.Message)
                }
            }
            if ($null -ne $proc) {
                try {
                    if (-not $proc.HasExited) {
                        $proc.Kill()
                        [void]$proc.WaitForExit(3000)
                    }
                } catch {}
                try { $proc.Dispose() } catch {}
            }
        }
        return
    }

    & $clientBin run --config $ConfigPath
    if ($LASTEXITCODE -ne 0) {
        throw "lantao-client.exe exited with code $LASTEXITCODE"
    }
}

Invoke-Main
