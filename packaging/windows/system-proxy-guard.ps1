[CmdletBinding()]
param(
    [ValidateSet('activate', 'reconcile', 'restore')]
    [string]$Action = 'reconcile',
    [ValidateSet('healthy', 'unhealthy')]
    [string]$GuardState = 'unhealthy',
    [string]$InstallDir = 'C:\ProgramData\AgenticGuard',
    [switch]$RefreshBaseline
)

$ErrorActionPreference = 'Stop'
$guardProxyServer = '127.0.0.1:18080'
$statePath = Join-Path $InstallDir 'system-proxy-state.json'
$settingsRelativePath = 'Software\Microsoft\Windows\CurrentVersion\Internet Settings'

function Test-LoopbackProxyServer([string]$server) {
    if (-not $server -or $server.Contains('=') -or $server.Contains(';')) {
        return $false
    }
    try {
        $uri = [Uri]::new($(if ($server -match '://') { $server } else { 'http://' + $server }))
        if ($uri.Port -le 0) { return $false }
        if ($uri.Host -ieq 'localhost') { return $true }
        $address = $null
        return [Net.IPAddress]::TryParse($uri.Host, [ref]$address) -and
            [Net.IPAddress]::IsLoopback($address)
    } catch {
        return $false
    }
}

function Get-ProxySettings([string]$sid) {
    $key = [Microsoft.Win32.Registry]::Users.OpenSubKey("$sid\$settingsRelativePath", $false)
    if (-not $key) {
        return $null
    }
    try {
        $enabled = 0
        $rawEnabled = $key.GetValue('ProxyEnable', 0)
        if ($null -ne $rawEnabled) { $enabled = [int]$rawEnabled }
        return [ordered]@{
            enabled = $enabled
            server = [string]$key.GetValue('ProxyServer', '')
        }
    } finally {
        $key.Close()
    }
}

function Set-ProxySettings([string]$sid, [int]$enabled, [string]$server) {
    $key = [Microsoft.Win32.Registry]::Users.OpenSubKey("$sid\$settingsRelativePath", $true)
    if (-not $key) {
        throw "Internet Settings registry key is unavailable for $sid"
    }
    try {
        $key.SetValue('ProxyEnable', $enabled, [Microsoft.Win32.RegistryValueKind]::DWord)
        if ([string]::IsNullOrEmpty($server)) {
            $key.DeleteValue('ProxyServer', $false)
        } else {
            $key.SetValue('ProxyServer', $server, [Microsoft.Win32.RegistryValueKind]::String)
        }
    } finally {
        $key.Close()
    }
}

if (-not ('AgenticGuardWinInetRefresh' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class AgenticGuardWinInetRefresh
{
    [DllImport("wininet.dll", SetLastError = true)]
    private static extern bool InternetSetOption(IntPtr handle, int option, IntPtr buffer, int length);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr SendMessageTimeout(
        IntPtr window, uint message, IntPtr wparam, string lparam,
        uint flags, uint timeout, out IntPtr result);

    public static void Apply()
    {
        InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0);
        InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0);
        IntPtr result;
        SendMessageTimeout(
            new IntPtr(0xffff), 0x001A, IntPtr.Zero,
            "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
            0x0002, 1000, out result);
    }
}
'@
}

function Publish-ProxyChange {
    [AgenticGuardWinInetRefresh]::Apply()
}

function Read-State {
    if (-not (Test-Path -LiteralPath $statePath -PathType Leaf)) {
        return $null
    }
    return Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
}

function Grant-StateUserAccess([string]$path, [string]$sid) {
    if ($sid -notmatch '^S-1-[0-9-]+$') {
        throw "invalid system proxy state user SID: $sid"
    }
    & icacls.exe $path /grant ("*" + $sid + ':(M)') | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "failed to grant system proxy state access to $sid"
    }
}

function Enter-StateLock([string]$sid) {
    $lockPath = $statePath + '.lock'
    if (-not [System.IO.File]::Exists($lockPath)) {
        [System.IO.File]::WriteAllText($lockPath, '')
        Grant-StateUserAccess $lockPath $sid
    }
    $deadline = [DateTimeOffset]::UtcNow.AddSeconds(10)
    while ($true) {
        try {
            return [System.IO.File]::Open(
                $lockPath,
                [System.IO.FileMode]::Open,
                [System.IO.FileAccess]::ReadWrite,
                [System.IO.FileShare]::None
            )
        } catch [System.IO.IOException] {
            if ([DateTimeOffset]::UtcNow -ge $deadline) {
                throw
            }
            Start-Sleep -Milliseconds 50
        }
    }
}

function Write-State($state) {
    $temporary = $statePath + '.tmp-' + [guid]::NewGuid().ToString('N')
    $state | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $temporary -Encoding UTF8
    Grant-StateUserAccess $temporary ([string]$state.user_sid)
    $deadline = [DateTimeOffset]::UtcNow.AddSeconds(5)
    $lastError = $null
    while ($true) {
        try {
            if ([System.IO.File]::Exists($statePath)) {
                # File.Replace is atomic on NTFS and works when the lifecycle
                # controller and the independent safety task update state at
                # the same time. Move-Item -Force can fail on an existing
                # destination under Windows PowerShell.
                [System.IO.File]::Replace(
                    $temporary,
                    $statePath,
                    [System.Management.Automation.Language.NullString]::Value
                )
            } else {
                [System.IO.File]::Move($temporary, $statePath)
            }
            return
        } catch [System.IO.IOException] {
            $lastError = $_
            if ([DateTimeOffset]::UtcNow -ge $deadline) {
                break
            }
            Start-Sleep -Milliseconds 50
        }
    }
    Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue
    throw $lastError
}

$currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$bootstrapState = Read-State
$stateUserSid = if ($bootstrapState -and $bootstrapState.user_sid) {
    [string]$bootstrapState.user_sid
} else {
    $currentSid
}
# Hold an exclusive file lock for the full read/decide/write transaction.
# The handle is released automatically when this short-lived script exits.
$stateLock = Enter-StateLock $stateUserSid
$state = Read-State

if ($Action -eq 'activate') {
    $sid = if ($state -and $state.user_sid) { [string]$state.user_sid } else { $currentSid }
    $current = Get-ProxySettings $sid
    if (-not $current) {
        exit 0
    }
    $alreadyPointingAtGuard = $current.enabled -eq 1 -and
        [string]::Equals($current.server, $guardProxyServer, [StringComparison]::OrdinalIgnoreCase)
    if (-not $state -or $RefreshBaseline) {
        if (-not $alreadyPointingAtGuard) {
            if ($current.enabled -ne 1 -or -not (Test-LoopbackProxyServer $current.server)) {
                exit 0
            }
            $state = [ordered]@{
                schema_version = 1
                user_sid = $sid
                original_proxy_enable = [int]$current.enabled
                original_proxy_server = [string]$current.server
                guard_proxy_server = $guardProxyServer
                managed = $true
                active = $false
                auto_restore = $false
            }
        }
    }
    if (-not $state) {
        exit 0
    }
    $state.active = $true
    $state.auto_restore = $false
    Write-State $state
    if (-not $alreadyPointingAtGuard) {
        Set-ProxySettings $sid 1 $guardProxyServer
        Publish-ProxyChange
    }
    exit 0
}

if (-not $state -or -not $state.managed -or -not $state.user_sid) {
    exit 0
}
$sid = [string]$state.user_sid
$current = Get-ProxySettings $sid
if (-not $current) {
    exit 0
}
$guardActive = $current.enabled -eq 1 -and
    [string]::Equals($current.server, $guardProxyServer, [StringComparison]::OrdinalIgnoreCase)
$originalPresent = $current.enabled -eq [int]$state.original_proxy_enable -and
    [string]::Equals($current.server, [string]$state.original_proxy_server, [StringComparison]::OrdinalIgnoreCase)
$guardHealthy = $Action -eq 'reconcile' -and $GuardState -eq 'healthy'

if ($guardHealthy) {
    if ($state.active -and -not $guardActive) {
        # The user explicitly changed or disabled the system proxy. Relinquish
        # management instead of repeatedly forcing protection back on.
        $state.active = $false
        $state.auto_restore = $false
        Write-State $state
        exit 0
    }
    if (-not $state.active -and $state.auto_restore -and $originalPresent) {
        $state.active = $true
        $state.auto_restore = $false
        Write-State $state
        Set-ProxySettings $sid 1 $guardProxyServer
        Publish-ProxyChange
    }
    exit 0
}

if ($state.active) {
    if ($guardActive) {
        Set-ProxySettings $sid ([int]$state.original_proxy_enable) ([string]$state.original_proxy_server)
        Publish-ProxyChange
        $state.active = $false
        $state.auto_restore = $true
    } else {
        # A user override wins over restoration.
        $state.active = $false
        $state.auto_restore = $false
    }
    Write-State $state
}
