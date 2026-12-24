# AgenticGuard Windows 一键部署
#
# 做四件事：
#   1. 把 guard.exe、Desktop、mTLS/MITM 证书复制到安装目录（默认 C:\ProgramData\AgenticGuard）
#   2. 创建每终端本地 MITM CA，并连同平台 MITM CA 装入本机“受信任的根证书颁发机构”
#   3. 部署签名 WinDivert 运行库并用 guard install 注册 Guard 计划任务
#   4. 启用网络级 TCP 接管、终端回注和网络安全熔断
#
# 用法：
#   pwsh -NoProfile -File .\scripts\deploy-windows.ps1                     # 默认网关 gateway.example
#   pwsh -NoProfile -File .\scripts\deploy-windows.ps1 -DryRun             # 只打印计划
#   pwsh -NoProfile -File .\scripts\deploy-windows.ps1 -InstallDir D:\AG    # 自定义安装目录
#   pwsh -NoProfile -File .\scripts\deploy-windows.ps1 -UseLegacySteer   # 仅调试旧 Hook
param(
    [string]$Gateway = 'gateway.example:8443',
    [string]$GatewayServerName = 'gateway',
    [string]$AppID = 'com.example.agent',
    [string]$TeamID = '',
    [string]$TerminalID = '',
    [string]$PkiDirectory = '',
    [string]$InstallDir = 'C:\ProgramData\AgenticGuard',
    [string]$LocalMITMDirectory = '',
    [string]$GuardExecutable = '',
    [string]$HookDllDirectory = '',
    [ValidateRange(0.1, 10.0)]
    [double]$AssetCPUBudget = 3.0,
    [long]$DBMaxBytes = 1073741824,
    [string]$DBRetention = '168h',
    [int]$DBRetainSessions = 0,
    [string[]]$SteerApp = @(),
    [string]$WinDivertDirectory = '',
    [string]$NetworkInterceptPorts = '1:65535',
    [string]$NetworkInterceptHosts = 'any',
    [string]$DesktopExecutable = '',
    [switch]$SkipDesktop,
    [switch]$SkipCA,
    [switch]$SkipFence,
    [switch]$SkipSteer,
    [switch]$UseLegacySteer,
    [bool]$NetworkIntercept = $true,
    [switch]$Force,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
if (-not $PkiDirectory) { $PkiDirectory = Join-Path $root 'gateway-pki' }
if (-not $LocalMITMDirectory) {
    $LocalMITMDirectory = Join-Path $InstallDir 'config\certs\local-mitm'
}
if (-not $HookDllDirectory) { $HookDllDirectory = Join-Path $root 'guard\platform\windows\hook\out' }
if (-not $UseLegacySteer) { $SkipSteer = $true }
if (-not $WinDivertDirectory) {
    $WinDivertDirectory = $env:AGENTICGUARD_WINDIVERT_DIR
}
if (-not $WinDivertDirectory) {
    foreach ($candidate in @(
        (Join-Path $root 'bin'),
        (Join-Path $root '.gotmp\windows-package-stage\bin')
    )) {
        if (Test-Path -LiteralPath (Join-Path $candidate 'WinDivert.dll') -PathType Leaf) {
            $WinDivertDirectory = $candidate
            break
        }
    }
}
if (-not $GuardExecutable) {
    $candidate = Join-Path $root 'bin\guard.exe'
    if (Test-Path $candidate) { $GuardExecutable = $candidate } else { $GuardExecutable = (Get-Command guard.exe -ErrorAction SilentlyContinue).Source }
}
if (-not $GuardExecutable) {
    throw "未找到 guard.exe；请先构建：go build -o bin\guard.exe .\guard（或用 -GuardExecutable 指定）"
}

function Write-Step([string]$text) { Write-Host ("[deploy] " + $text) }
function Assert-Elevated {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw '需要管理员权限：请以“管理员身份”运行此脚本（或加 -DryRun 只查看计划）'
    }
}
function Assert-File([string]$path, [string]$label) {
    if (-not (Test-Path $path)) { throw "缺少 $label：$path" }
}
function Install-DesktopShortcuts([string]$target) {
    $shell = New-Object -ComObject WScript.Shell
    $shortcutPaths = @(
        (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\AgenticGuard.lnk'),
        (Join-Path $env:PUBLIC 'Desktop\AgenticGuard.lnk')
    )
    foreach ($shortcutPath in $shortcutPaths) {
        $parent = Split-Path -Parent $shortcutPath
        New-Item -ItemType Directory -Force $parent | Out-Null
        $shortcut = $shell.CreateShortcut($shortcutPath)
        $shortcut.TargetPath = $target
        $shortcut.WorkingDirectory = Split-Path -Parent $target
        $shortcut.IconLocation = "$target,0"
        $shortcut.Description = 'AgenticGuard local AI asset and proxy console'
        $shortcut.Save()
    }
}
function Get-InstalledBrowserApps {
    $candidates = @(
        'C:\Program Files\Google\Chrome\Application\chrome.exe',
        'C:\Program Files (x86)\Google\Chrome\Application\chrome.exe',
        'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe',
        'C:\Program Files\Microsoft\Edge\Application\msedge.exe'
    )
    return @($candidates | Where-Object { Test-Path $_ } | Select-Object -Unique)
}

function Get-LocalProxyPorts {
    $settings = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
    if (-not $settings -or [int]$settings.ProxyEnable -eq 0 -or -not $settings.ProxyServer) {
        return @()
    }
    $ports = [System.Collections.Generic.HashSet[int]]::new()
    foreach ($entry in ([string]$settings.ProxyServer).Split(';')) {
        $address = ($entry -split '=', 2)[-1].Trim()
        if (-not $address) { continue }
        try {
            $uri = [Uri]::new($(if ($address -match '://') { $address } else { 'http://' + $address }))
            $parsedAddress = $null
            $isIpAddress = [System.Net.IPAddress]::TryParse($uri.Host, [ref]$parsedAddress)
            if ([string]::Equals($uri.Host, 'localhost', [StringComparison]::OrdinalIgnoreCase) -or
                ($isIpAddress -and [System.Net.IPAddress]::IsLoopback($parsedAddress))) {
                [void]$ports.Add($uri.Port)
            }
        } catch { }
    }
    return @($ports | Sort-Object)
}

function Test-GatewayMtlSHealth {
    param(
        [string]$GuardExecutable,
        [string]$Gateway,
        [string]$ServerName,
        [string]$CAFile,
        [string]$ClientFile,
        [string]$KeyFile
    )
    & $GuardExecutable gateway-check `
        --gateway $Gateway `
        --server-name $ServerName `
        --gateway-ca $CAFile `
        --client-cert $ClientFile `
        --client-key $KeyFile `
        --timeout 5s | Out-Null
    return $LASTEXITCODE -eq 0
}

function Grant-TaskLifecycleAccess([string]$taskName) {
    # The desktop App runs unelevated. Grant only its current user permission
    # to query/run/stop these two task objects; the tasks still execute with
    # their own Highest principal.
    $service = New-Object -ComObject Schedule.Service
    $service.Connect()
    $task = $service.GetFolder('\').GetTask($taskName)
    $sddl = $task.GetSecurityDescriptor(0xF)
    $descriptor = [System.Security.AccessControl.RawSecurityDescriptor]::new([string]$sddl)
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    # Task Scheduler maps task permissions to file-system-style access masks.
    # Read (0x120089) and Write (0x120116) cover enumeration and stopping.
    # ExecuteFile (0x20) is additionally required for the current user to run
    # the Highest/SYSTEM task object. The previous small private masks could be
    # written successfully but granted neither enumeration nor control.
    $taskLifecycleRights = 0x001201BF
    $ace = [System.Security.AccessControl.CommonAce]::new(
        [Security.AccessControl.AceFlags]::None,
        [Security.AccessControl.AceQualifier]::AccessAllowed,
        $taskLifecycleRights,
        $sid,
        $false,
        $null)
    $descriptor.DiscretionaryAcl.InsertAce(0, $ace)
    $task.SetSecurityDescriptor(
        $descriptor.GetSddlForm([Security.AccessControl.AccessControlSections]::All),
        0)
}

Write-Step "网关 $Gateway（TLS server name: $GatewayServerName），应用身份 $AppID"
if (-not $SkipSteer -and $SteerApp.Count -eq 0) {
    $SteerApp = @(Get-InstalledBrowserApps)
}

# ---------------------------------------------------------------- 前置检查 ---
Assert-File $GuardExecutable 'guard.exe'
$hasManagementCredentials = $true
foreach ($name in 'transport-ca.crt','guard-client.crt','guard-client.key','mitm-ca.crt') {
    if (-not (Test-Path -LiteralPath (Join-Path $PkiDirectory $name) -PathType Leaf)) {
        $hasManagementCredentials = $false
    }
}
if ($hasManagementCredentials) {
    foreach ($name in 'transport-ca.crt','guard-client.crt','guard-client.key','mitm-ca.crt') {
        Assert-File (Join-Path $PkiDirectory $name) "证书 $name"
    }
} else {
    Write-Step '未发现管理平台凭据；安装为独立终端模式，本地识别和统计不依赖管理平台'
}
if (-not $UseLegacySteer) {
    if (-not $WinDivertDirectory -or
        -not (Test-Path -LiteralPath $WinDivertDirectory -PathType Container)) {
        throw '缺少 WinDivert 运行目录；请通过 -WinDivertDirectory 或 AGENTICGUARD_WINDIVERT_DIR 指定'
    }
    foreach ($name in 'WinDivert.dll','WinDivert64.sys') {
        Assert-File (Join-Path $WinDivertDirectory $name) "WinDivert runtime $name"
    }
}
if (-not $SkipSteer) {
    foreach ($name in 'agenticguard_hook64.dll','agenticguard_hook32.dll') {
        Assert-File (Join-Path $HookDllDirectory $name) "Hook DLL $name"
    }
}
if (-not $SkipDesktop -and -not $DryRun) {
    Assert-File $DesktopExecutable 'AgenticGuard Desktop App'
}
if ($DryRun) {
    Write-Step "DryRun：将执行以下操作（不做任何修改）"
    Write-Step "  复制 guard.exe / 证书 -> $InstallDir"
    Write-Step "  创建每终端本地 MITM CA -> $LocalMITMDirectory"
    Write-Step "  安装平台与本地 MITM CA 到 LocalMachine Root（跳过：$SkipCA）"
    Write-Step "  Guard 使用 WinDivert 捕获并在终端分类，仅将确认的 AI 流量上送网关：$WinDivertDirectory"
    if (-not $SkipDesktop) {
        Write-Step "  安装 Desktop App -> $InstallDir\desktop\AgenticGuard.exe 并创建开始菜单/公共桌面快捷方式"
    }
    Write-Step "  guard install --system --gateway $Gateway --gateway-server-name $GatewayServerName"
    if (-not $SkipSteer) {
        $steerApps = ''
        if ($SteerApp) { $steerApps = ' --app ' + ($SteerApp -join ',') }
        Write-Step ("  注册 Steer 任务：--bridge-socket <state>\guard.sock --dll-dir $InstallDir\hook-<content-hash>" + $steerApps)
    }
    return
}
Assert-Elevated

$effectiveNetworkIntercept = $NetworkIntercept
if ($effectiveNetworkIntercept -and $hasManagementCredentials) {
    if (-not (Test-GatewayMtlSHealth `
        -GuardExecutable $GuardExecutable `
        -Gateway $Gateway `
        -ServerName $GatewayServerName `
        -CAFile (Join-Path $PkiDirectory 'transport-ca.crt') `
        -ClientFile (Join-Path $PkiDirectory 'guard-client.crt') `
        -KeyFile (Join-Path $PkiDirectory 'guard-client.key'))) {
        # The local classifier and direct data path do not depend on management
        # availability. Keep interception enabled so AI requests can fall back
        # locally during a management-plane outage; normal business traffic is
        # classified and forwarded locally without contacting the gateway.
        Write-Warning 'Gateway mTLS preflight failed; local interception will start and AI traffic will use local fallback until the platform recovers'
    }
}

# ------------------------------------------------------------------ 安装目录 ---
Write-Step "创建安装目录 $InstallDir"
New-Item -ItemType Directory -Force $InstallDir | Out-Null
New-Item -ItemType Directory -Force (Join-Path $InstallDir 'pki') | Out-Null
$installedGuardPath = Join-Path $InstallDir 'guard.exe'
$guardBackupPath = Join-Path $InstallDir ('guard.exe.bak-' + (Get-Date -Format 'yyyyMMddHHmmss'))
$guardTaskName = 'AgenticGuard Guard'
$guardTask = Get-ScheduledTask -TaskName $guardTaskName -ErrorAction SilentlyContinue
$guardWasRunning = $guardTask -and $guardTask.State -eq 'Running'
if (Test-Path -LiteralPath $installedGuardPath) {
    Copy-Item -LiteralPath $installedGuardPath -Destination $guardBackupPath -Force
}
if ($guardWasRunning) {
    Stop-ScheduledTask -TaskName $guardTaskName
}
$guardStopDeadline = (Get-Date).AddSeconds(20)
while ((Get-Date) -lt $guardStopDeadline) {
    $runningGuard = @(Get-Process -Name guard -ErrorAction SilentlyContinue)
    if ($runningGuard.Count -eq 0) { break }
    Start-Sleep -Milliseconds 250
}
if ($runningGuard.Count -gt 0) {
    $runningGuard | ForEach-Object {
        Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Seconds 1
}
if ($effectiveNetworkIntercept -and -not $UseLegacySteer) {
    foreach ($name in 'WinDivert.dll','WinDivert64.sys') {
        Copy-Item -LiteralPath (Join-Path $WinDivertDirectory $name) `
            -Destination (Join-Path $InstallDir $name) -Force
    }
    $windivertLicense = Join-Path $WinDivertDirectory 'WinDivert-LICENSE.txt'
    if (Test-Path -LiteralPath $windivertLicense -PathType Leaf) {
        Copy-Item -LiteralPath $windivertLicense `
            -Destination (Join-Path $InstallDir 'WinDivert-LICENSE.txt') -Force
    }
}
try {
    Copy-Item -LiteralPath $GuardExecutable -Destination $installedGuardPath -Force
} catch {
    if (Test-Path -LiteralPath $guardBackupPath) {
        Copy-Item -LiteralPath $guardBackupPath -Destination $installedGuardPath -Force
    }
    if ($guardWasRunning) {
        Start-ScheduledTask -TaskName $guardTaskName -ErrorAction SilentlyContinue
    }
    throw
}
$LocalMITMDirectory = [System.IO.Path]::GetFullPath($LocalMITMDirectory)
New-Item -ItemType Directory -Force -Path $LocalMITMDirectory | Out-Null
$localMITMCA = Join-Path $LocalMITMDirectory 'local-mitm-ca.crt'
$localMITMKey = Join-Path $LocalMITMDirectory 'local-mitm-ca.key'
icacls $LocalMITMDirectory /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' 2>&1 | Out-Null
if (Test-Path -LiteralPath $localMITMKey) {
    # Restore elevated-deploy write access before guard re-opens and tightens
    # an authority created by an earlier or interrupted installation.
    icacls $localMITMKey /inheritance:r /grant:r 'SYSTEM:(F)' 'Administrators:(F)' 2>&1 | Out-Null
}
$localMITMCreateArguments = @('local-mitm', 'init', '--dir', $LocalMITMDirectory)
if ($TerminalID) {
    $localMITMCreateArguments += @('--terminal-id', $TerminalID)
}
& $installedGuardPath @localMITMCreateArguments
if ($LASTEXITCODE -ne 0) {
    throw "terminal-local MITM CA initialization failed (exit $LASTEXITCODE)"
}
Assert-File $localMITMCA 'terminal-local MITM CA certificate'
Assert-File $localMITMKey 'terminal-local MITM CA private key'
# Guard re-applies its private-key mode on every start. Give the SYSTEM task
# enough access to complete that operation while keeping Administrators
# read-only on the terminal-local authority key.
icacls $localMITMKey /inheritance:r /grant:r 'SYSTEM:(F)' 'Administrators:(R)' 2>&1 | Out-Null
Write-Step "终端本地 MITM CA 已就绪：$localMITMCA"

# WinDivert reflects the original client tuple before it reaches the user-mode
# bridge. After the IP swap, the listener sees a real local interface address,
# not 127.0.0.1, so a loopback-only LocalAddress predicate would drop the
# reflected SYN or SYN-ACK. Limit the rule to the installed Guard image and the
# dedicated bridge port; the Guard route table rejects any stream that was not
# first observed and approved by the reflector.
$bridgeFirewallRuleName = $null
if ($effectiveNetworkIntercept -and -not $UseLegacySteer) {
    $bridgeFirewallRuleName = 'AgenticGuard WinDivert Bridge'
    Get-NetFirewallRule -DisplayName $bridgeFirewallRuleName -ErrorAction SilentlyContinue |
        Remove-NetFirewallRule -ErrorAction SilentlyContinue
    New-NetFirewallRule `
        -DisplayName $bridgeFirewallRuleName `
        -Group 'AgenticGuard' `
        -Description 'Allow the installed AgenticGuard Guard to receive WinDivert-reflected TCP/18082 connections.' `
        -Direction Inbound `
        -Action Allow `
        -Protocol TCP `
        -LocalPort 18082 `
        -Program $installedGuardPath `
        -Profile Any `
        -Enabled True | Out-Null
} elseif (-not $UseLegacySteer) {
    Get-NetFirewallRule -DisplayName 'AgenticGuard WinDivert Bridge' -ErrorAction SilentlyContinue |
        Remove-NetFirewallRule -ErrorAction SilentlyContinue
}
$controlSource = Join-Path $root 'packaging\windows\agenticguard-control.ps1'
Assert-File $controlSource 'AgenticGuard lifecycle controller'
Copy-Item $controlSource (Join-Path $InstallDir 'agenticguard-control.ps1') -Force
$watchdogSource = Join-Path $root 'packaging\windows\desktop-watchdog.ps1'
Assert-File $watchdogSource 'AgenticGuard desktop watchdog'
$installedWatchdog = Join-Path $InstallDir 'desktop-watchdog.ps1'
Copy-Item $watchdogSource $installedWatchdog -Force
$networkSafetySource = Join-Path $root 'packaging\windows\network-safety.ps1'
Assert-File $networkSafetySource 'AgenticGuard network safety watchdog'
$installedNetworkSafety = Join-Path $InstallDir 'network-safety.ps1'
Copy-Item $networkSafetySource $installedNetworkSafety -Force
$systemProxyGuardSource = Join-Path $root 'packaging\windows\system-proxy-guard.ps1'
Assert-File $systemProxyGuardSource 'AgenticGuard system proxy handoff guard'
$installedSystemProxyGuard = Join-Path $InstallDir 'system-proxy-guard.ps1'
Copy-Item $systemProxyGuardSource $installedSystemProxyGuard -Force
$installedDesktop = Join-Path $InstallDir 'desktop\AgenticGuard.exe'
$desktopWatchdogTaskName = 'AgenticGuard Desktop Watchdog'
$desktopWatchdogTask = Get-ScheduledTask -TaskName $desktopWatchdogTaskName -ErrorAction SilentlyContinue
$desktopWatchdogWasRunning = $desktopWatchdogTask -and $desktopWatchdogTask.State -eq 'Running'
if (-not $SkipDesktop) {
    $desktopSource = (Resolve-Path -LiteralPath $DesktopExecutable).Path
    New-Item -ItemType Directory -Force (Split-Path -Parent $installedDesktop) | Out-Null
    $desktopBackup = Join-Path $InstallDir ('desktop\AgenticGuard.exe.bak-' + (Get-Date -Format 'yyyyMMddHHmmss'))
    if (Test-Path -LiteralPath $installedDesktop) {
        Copy-Item -LiteralPath $installedDesktop -Destination $desktopBackup -Force
    }
    if ($desktopWatchdogWasRunning) {
        Stop-ScheduledTask -TaskName $desktopWatchdogTaskName
    }
    Get-Process AgenticGuard -ErrorAction SilentlyContinue | Stop-Process -Force
    $desktopStopDeadline = (Get-Date).AddSeconds(10)
    do {
        $runningDesktop = @(Get-Process AgenticGuard -ErrorAction SilentlyContinue)
        if ($runningDesktop.Count -eq 0) { break }
        Start-Sleep -Milliseconds 250
    } while ((Get-Date) -lt $desktopStopDeadline)
    try {
        # Package bootstrap may already have copied Desktop to its final path.
        # Copying that path onto itself is an error on Windows and rolling back
        # would then replace the newly staged binary with its own backup.
        if (-not [string]::Equals(
            $desktopSource,
            $installedDesktop,
            [StringComparison]::OrdinalIgnoreCase)) {
            Copy-Item -LiteralPath $desktopSource -Destination $installedDesktop -Force
            $desktopRuntimeDirectory = Split-Path -Parent $desktopSource
            foreach ($runtimeFile in @(Get-ChildItem -LiteralPath $desktopRuntimeDirectory -Filter '*.dll' -File)) {
                Copy-Item -LiteralPath $runtimeFile.FullName -Destination (Join-Path (Split-Path -Parent $installedDesktop) $runtimeFile.Name) -Force
            }
        }
    } catch {
        if (Test-Path -LiteralPath $desktopBackup) {
            Copy-Item -LiteralPath $desktopBackup -Destination $installedDesktop -Force
        }
        if ($desktopWatchdogWasRunning) {
            Start-ScheduledTask -TaskName $desktopWatchdogTaskName -ErrorAction SilentlyContinue
        }
        throw
    }
    Unblock-File -LiteralPath $installedDesktop -ErrorAction SilentlyContinue
    Install-DesktopShortcuts $installedDesktop
}
# 上一次部署把私钥收紧成 SYSTEM:(R)，直接覆盖会 Access denied。先恢复到可写再复制。
$installedKey = Join-Path $InstallDir 'pki\guard-client.key'
if (Test-Path $installedKey) {
    icacls $installedKey /inheritance:e /grant:r 'Administrators:(F)' 2>&1 | Out-Null
}
if ($hasManagementCredentials) {
    foreach ($name in 'transport-ca.crt','guard-client.crt','guard-client.key','mitm-ca.crt') {
        $sourceCertificate = [System.IO.Path]::GetFullPath((Join-Path $PkiDirectory $name))
        $destinationCertificate = [System.IO.Path]::GetFullPath((Join-Path $InstallDir "pki\$name"))
        if (-not [string]::Equals(
            $sourceCertificate,
            $destinationCertificate,
            [StringComparison]::OrdinalIgnoreCase)) {
            Copy-Item -LiteralPath $sourceCertificate -Destination $destinationCertificate -Force
        }
    }
}
$effectiveMitmCA = if ($hasManagementCredentials) {
    Join-Path $PkiDirectory 'mitm-ca.crt'
} else {
    $localMITMCA
}
# OpenSSL-based desktop apps normally read SSL_CERT_FILE. The Hook creates a
# per-process bundle from this complete Windows root snapshot, the app's
# existing bundle and the MITM root, so adding AgenticGuard never means
# replacing the application's private roots with a partial hand-built list.
$windowsCABundle = Join-Path $InstallDir 'pki\windows-root-ca.pem'
$windowsCAParts = [System.Collections.Generic.List[string]]::new()
$windowsCAThumbprints = [System.Collections.Generic.HashSet[string]]::new(
    [StringComparer]::OrdinalIgnoreCase)
foreach ($storeName in 'LocalMachine', 'CurrentUser') {
    $store = [Security.Cryptography.X509Certificates.X509Store]::new(
        'Root', [Security.Cryptography.X509Certificates.StoreLocation]$storeName)
    try {
        $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
        foreach ($certificate in $store.Certificates) {
            if (-not $certificate.Thumbprint -or
                $certificate.Subject -match 'CN=AgenticGuard MITM Root CA' -or
                -not $windowsCAThumbprints.Add($certificate.Thumbprint)) {
                continue
            }
            $encoded = [Convert]::ToBase64String(
                $certificate.Export(
                    [Security.Cryptography.X509Certificates.X509ContentType]::Cert),
                [Base64FormattingOptions]::InsertLineBreaks)
            $windowsCAParts.Add(
                "-----BEGIN CERTIFICATE-----`n$encoded`n-----END CERTIFICATE-----")
        }
    } finally {
        $store.Close()
    }
}
if ($windowsCAParts.Count -eq 0) {
    throw 'Windows Root 证书库为空，无法生成完整 TLS 信任基线'
}
# The terminal-local root is intentionally not the shared platform MITM root.
# Add the active local authority explicitly; stale local roots with the same
# subject were skipped above and are removed before the new trust set is saved.
$localMITMCertificate = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($localMITMCA)
$windowsCAParts.Add((Get-Content -LiteralPath $localMITMCA -Raw))
Set-Content -LiteralPath $windowsCABundle -Value ($windowsCAParts -join "`n") -Encoding ascii
# Node/Electron applications commonly use their own TLS trust store instead of
# the Windows Root store. NODE_EXTRA_CA_CERTS extends that store without
# replacing the system roots. Preserve an existing bundle by copying its
# certificates into the managed bundle before adding the AgenticGuard MITM CA.
$nodeCABundle = Join-Path $InstallDir 'pki\node-extra-ca.pem'
$existingNodeCA = [Environment]::GetEnvironmentVariable('NODE_EXTRA_CA_CERTS', 'User')
$nodeCAOriginal = ''
$previousStatePath = Join-Path $InstallDir 'install-state.json'
if (Test-Path -LiteralPath $previousStatePath) {
    try {
        $previousState = Get-Content -LiteralPath $previousStatePath -Raw | ConvertFrom-Json
        if ($previousState.node_extra_ca_certs_original) {
            $nodeCAOriginal = [string]$previousState.node_extra_ca_certs_original
        }
    } catch { }
}
if ($existingNodeCA -and
    -not [string]::Equals($existingNodeCA, $nodeCABundle, [StringComparison]::OrdinalIgnoreCase)) {
    $nodeCAOriginal = $existingNodeCA
}
$nodeCAParts = [System.Collections.Generic.List[string]]::new()
if ($existingNodeCA -and
    -not [string]::Equals($existingNodeCA, $nodeCABundle, [StringComparison]::OrdinalIgnoreCase) -and
    (Test-Path -LiteralPath $existingNodeCA)) {
    $nodeCAParts.Add((Get-Content -LiteralPath $existingNodeCA -Raw))
}
$nodeCAParts.Add((Get-Content -LiteralPath $windowsCABundle -Raw))
if ($hasManagementCredentials) {
    $nodeCAParts.Add((Get-Content -LiteralPath $effectiveMitmCA -Raw))
}
Set-Content -LiteralPath $nodeCABundle -Value (($nodeCAParts -join "`n")) -Encoding ascii
[Environment]::SetEnvironmentVariable('NODE_EXTRA_CA_CERTS', $nodeCABundle, 'User')
$existingSSLFile = [Environment]::GetEnvironmentVariable('SSL_CERT_FILE', 'User')
$sslFileOriginal = ''
if ($previousStatePath -and (Test-Path -LiteralPath $previousStatePath)) {
    try {
        $previousSSLState = Get-Content -LiteralPath $previousStatePath -Raw | ConvertFrom-Json
        if ($previousSSLState.PSObject.Properties.Name -contains 'ssl_cert_file_original') {
            $sslFileOriginal = [string]$previousSSLState.ssl_cert_file_original
        }
    } catch { }
}
if ($existingSSLFile -and
    -not [string]::Equals($existingSSLFile, $nodeCABundle, [StringComparison]::OrdinalIgnoreCase) -and
    -not $sslFileOriginal) {
    $sslFileOriginal = $existingSSLFile
}
# Rust/OpenSSL clients such as Codex do not use NODE_EXTRA_CA_CERTS. Point the
# user-level OpenSSL bundle at the merged system roots plus AgenticGuard CA.
[Environment]::SetEnvironmentVariable('SSL_CERT_FILE', $nodeCABundle, 'User')

# Keep the legacy unhashed directory only as a process-local compatibility path.
# The Hook's complete merged SSL_CERT_FILE is the authoritative mechanism for
# OpenSSL/Rust clients; this directory must not be written to the user profile.
$sslCertDir = Join-Path $InstallDir 'pki\ssl-cert-dir'
New-Item -ItemType Directory -Path $sslCertDir -Force | Out-Null
if ($hasManagementCredentials) {
    Copy-Item -LiteralPath $effectiveMitmCA `
        -Destination (Join-Path $sslCertDir 'agenticguard-mitm-ca.pem') -Force
}
Copy-Item -LiteralPath $localMITMCA `
    -Destination (Join-Path $sslCertDir 'agenticguard-local-mitm-ca.pem') -Force
$existingSSLDir = [Environment]::GetEnvironmentVariable('SSL_CERT_DIR', 'User')
$sslDirHasOriginal = $previousState -and
    $previousState.PSObject.Properties.Name -contains 'ssl_cert_dir_original'
$sslDirOriginal = if ($sslDirHasOriginal) {
    [string]$previousState.ssl_cert_dir_original
} else {
    ''
}
$sslDirBeforeManaged = [System.Collections.Generic.List[string]]::new()
if ($existingSSLDir) {
    foreach ($entry in $existingSSLDir.Split([IO.Path]::PathSeparator)) {
        $trimmed = $entry.Trim()
        if (-not $trimmed -or
            [string]::Equals($trimmed, $sslCertDir, [StringComparison]::OrdinalIgnoreCase)) {
            continue
        }
        $sslDirBeforeManaged.Add($trimmed)
    }
}
if (-not $sslDirHasOriginal) {
    $sslDirOriginal = $sslDirBeforeManaged -join [IO.Path]::PathSeparator
}
$sslDirContainsManaged = $existingSSLDir -and
    @($existingSSLDir.Split([IO.Path]::PathSeparator) | Where-Object {
        [string]::Equals($_.Trim(), $sslCertDir, [StringComparison]::OrdinalIgnoreCase)
    }).Count -gt 0
if ($sslDirContainsManaged) {
    # Older builds wrote the unhashed compatibility directory into the user
    # environment globally. That can suppress an OpenSSL client's default CA
    # directory even when it is unrelated to Guard. Hook now applies it only to
    # selected processes, so restore the original user value during upgrades.
    $restoredSSLDir = if ($sslDirHasOriginal) {
        $sslDirOriginal
    } else {
        $remaining = $sslDirBeforeManaged -join [IO.Path]::PathSeparator
        if ($remaining) { $remaining } else { $null }
    }
    Write-Step ("恢复旧版全局 SSL_CERT_DIR -> " + $(if ($restoredSSLDir) { $restoredSSLDir } else { '<未设置>'}))
    [Environment]::SetEnvironmentVariable('SSL_CERT_DIR', $restoredSSLDir, 'User')
}
$hookHash = ''
$hookDirectory = ''
if (-not $SkipSteer) {
    $hookHash = (Get-FileHash -Algorithm SHA256 `
        (Join-Path $HookDllDirectory 'agenticguard_hook64.dll')).Hash.Substring(0, 12).ToLowerInvariant()
    $hookDirectory = Join-Path $InstallDir ("hook-" + $hookHash)
    New-Item -ItemType Directory -Force $hookDirectory | Out-Null
    foreach ($name in 'agenticguard_hook64.dll','agenticguard_hook32.dll') {
        $destination = Join-Path $hookDirectory $name
        if (-not (Test-Path -LiteralPath $destination)) {
            Copy-Item -LiteralPath (Join-Path $HookDllDirectory $name) `
                -Destination $destination -Force
        }
    }
}
# 私钥只允许 SYSTEM / Administrators 读取
if (Test-Path -LiteralPath (Join-Path $InstallDir 'pki\guard-client.key')) {
    icacls (Join-Path $InstallDir 'pki\guard-client.key') /inheritance:r /grant:r 'SYSTEM:(R)' 'Administrators:(R)' 2>&1 | Out-Null
}
icacls $InstallDir /grant '*S-1-15-2-1:(X)' 2>&1 | Out-Null
if (-not $SkipSteer) {
    # Legacy Hook helpers need AppContainer-readable files.
    $hookLog = Join-Path $InstallDir 'hook.log'
    $hookToken = Join-Path $InstallDir 'hook.token'
    $localProxyFile = Join-Path $InstallDir 'hook.local-proxy'
    icacls $hookDirectory /grant '*S-1-5-32-545:(OI)(CI)(RX)' '*S-1-15-2-1:(OI)(CI)(RX)' 2>&1 | Out-Null
    if (-not (Test-Path $hookLog)) { New-Item -ItemType File -Force $hookLog | Out-Null }
    icacls $hookLog /grant '*S-1-5-32-545:(M)' '*S-1-15-2-1:(M)' 2>&1 | Out-Null
    if (-not (Test-Path $hookToken)) {
        Set-Content -Path $hookToken -Value ([guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')) -Encoding ASCII -NoNewline
    }
    icacls $hookToken /grant '*S-1-5-32-545:(R)' '*S-1-15-2-1:(R)' 2>&1 | Out-Null
    $localProxyPorts = @(Get-LocalProxyPorts)
    if ($localProxyPorts.Count -gt 0) {
        Set-Content -LiteralPath $localProxyFile -Value ($localProxyPorts -join ',') -Encoding ASCII
        icacls $localProxyFile /grant '*S-1-5-32-545:(R)' '*S-1-15-2-1:(R)' 2>&1 | Out-Null
    } elseif (Test-Path -LiteralPath $localProxyFile) {
        Remove-Item -LiteralPath $localProxyFile -Force
    }
}
Write-Step "文件已复制（guard-client.key 仅 SYSTEM/Administrators 可读；hook 目录对 AppContainer 可读）"

$installedGuard = Join-Path $InstallDir 'guard.exe'

# ------------------------------------------------------------------- MITM CA ---
$mitmThumbprint = ''
$localMitmThumbprint = ''
if (-not $SkipCA) {
    $localMitmThumbprint = $localMITMCertificate.Thumbprint
    $currentMitmThumbprints = [System.Collections.Generic.HashSet[string]]::new(
        [StringComparer]::OrdinalIgnoreCase)
    [void]$currentMitmThumbprints.Add($localMitmThumbprint)
    if ($hasManagementCredentials) {
        $mitmCertificate = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2((Join-Path $InstallDir 'pki\mitm-ca.crt'))
        $mitmThumbprint = $mitmCertificate.Thumbprint
        [void]$currentMitmThumbprints.Add($mitmThumbprint)
    }
    $oldMitmThumbprints = [System.Collections.Generic.HashSet[string]]::new(
        [StringComparer]::OrdinalIgnoreCase)
    foreach ($storeName in 'LocalMachine', 'CurrentUser') {
        $store = [Security.Cryptography.X509Certificates.X509Store]::new(
            'Root', [Security.Cryptography.X509Certificates.StoreLocation]$storeName)
        try {
            $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
            $managedCertificates = @($store.Certificates | Where-Object {
                $_.Subject -match 'CN=AgenticGuard MITM Root CA' -and
                $_.Subject -match '(^|, )O=AgenticGuard(,|$)' -and
                $_.Issuer -eq $_.Subject
            })
            foreach ($certificate in $managedCertificates) {
                if ($currentMitmThumbprints.Contains($certificate.Thumbprint)) {
                    continue
                }
                $store.Remove($certificate)
                [void]$oldMitmThumbprints.Add($certificate.Thumbprint)
            }
        } finally {
            $store.Close()
        }
    }
    if ($oldMitmThumbprints.Count -gt 0) {
        Write-Step ("清理旧 AgenticGuard MITM Root：" + ($oldMitmThumbprints -join ', '))
    }
    $mitmAuthorities = @()
    if ($hasManagementCredentials) {
        $mitmAuthorities += @{ Label = '平台 MITM CA'; Path = (Join-Path $InstallDir 'pki\mitm-ca.crt'); Thumbprint = $mitmThumbprint }
    }
    $mitmAuthorities += @{ Label = '终端本地 MITM CA'; Path = $localMITMCA; Thumbprint = $localMitmThumbprint }
    foreach ($ca in $mitmAuthorities) {
        certutil -store Root $ca.Thumbprint 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Step ("安装" + $ca.Label + "到 LocalMachine Root（" + $ca.Thumbprint + "）")
            certutil -addstore -f Root $ca.Path | Out-Null
            if ($LASTEXITCODE -ne 0) { throw ($ca.Label + '安装失败') }
        } else {
            Write-Step ($ca.Label + "已存在于 Root（" + $ca.Thumbprint + "），跳过")
        }
        Write-Step ("验证" + $ca.Label)
        certutil -store Root $ca.Thumbprint | Out-Null
        if ($LASTEXITCODE -ne 0) { throw ($ca.Label + '校验失败') }
    }
} else {
    Write-Step "按参数跳过 MITM CA 安装"
}

# ------------------------------------------------------- guard install（任务）---
$installArguments = @(
    'install', '--system',
    '--executable', $installedGuard,
    '--app-id', $AppID,
    '--gateway', $Gateway,
    '--gateway-server-name', $GatewayServerName,
    '--gateway-ca', (Join-Path $InstallDir 'pki\transport-ca.crt'),
    '--client-cert', (Join-Path $InstallDir 'pki\guard-client.crt'),
    '--client-key', (Join-Path $InstallDir 'pki\guard-client.key'),
    '--local-mitm-dir', $LocalMITMDirectory,
    '--state-file', (Join-Path $InstallDir 'guard-state.json'),
    '--state-db', (Join-Path $InstallDir 'guard.db'),
    '--db-max-bytes', $DBMaxBytes.ToString([Globalization.CultureInfo]::InvariantCulture),
    '--db-retention', $DBRetention,
    '--db-retain-sessions', $DBRetainSessions.ToString([Globalization.CultureInfo]::InvariantCulture),
    '--bridge-socket', (Join-Path $InstallDir 'guard.sock'),
    '--network-intercept-mode', 'windivert',
    ('--network-intercept=' + $effectiveNetworkIntercept.ToString().ToLowerInvariant()),
    '--network-intercept-listen', '127.0.0.1:18082',
    '--network-intercept-ipv6=true',
    '--network-intercept-ports', $NetworkInterceptPorts,
    '--network-intercept-hosts', $NetworkInterceptHosts,
    '--pass-through-tcp-ports', '22,3389',
    '--asset-cpu-budget', $AssetCPUBudget.ToString([Globalization.CultureInfo]::InvariantCulture),
    # The deploy script replaces the compatibility task below with explicit
    # Task Scheduler settings, so let the CLI register only. Starting here and
    # then force-replacing the running task races the newly launched Guard.
    '--load=false',
    '--yes'
)
if ($TeamID) { $installArguments += @('--team-id', $TeamID) }
if ($TerminalID) { $installArguments += @('--terminal-id', $TerminalID) }
if ($Force) { $installArguments += '--force' }
Write-Step ("guard install: " + ($installArguments -join ' '))
& $installedGuard @installArguments
if ($LASTEXITCODE -ne 0) { throw "guard install 失败（exit $LASTEXITCODE）" }

# guard install uses schtasks for compatibility. Replace the task with an
# explicit Task Scheduler definition so battery and crash-recovery settings are
# deterministic, then verify the task itself is actually running.
$guardLauncher = Join-Path $InstallDir 'guard-run.cmd'
$guardAction = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument ('/c "' + $guardLauncher + '"')
$guardSettings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -RestartCount 3 `
    -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit ([TimeSpan]::Zero)
$guardPrincipal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
# A GUI-independent boot trigger is required on headless hosts. The short
# delay leaves the independent safety task time to enter its recovery loop;
# agenticguard-control.ps1 also starts and verifies that task whenever Guard is
# started interactively.
$guardBootTrigger = New-ScheduledTaskTrigger -AtStartup
$guardBootTrigger.Delay = 'PT10S'
Register-ScheduledTask `
    -TaskName 'AgenticGuard Guard' `
    -Action $guardAction `
    -Trigger $guardBootTrigger `
    -Settings $guardSettings `
    -Principal $guardPrincipal `
    -Force | Out-Null
Grant-TaskLifecycleAccess 'AgenticGuard Guard'
$hookDisabledMarker = Join-Path $InstallDir 'hook.disabled'
if ($SkipSteer) {
    New-Item -ItemType File -Path $hookDisabledMarker -Force | Out-Null
} elseif (Test-Path -LiteralPath $hookDisabledMarker) {
    Remove-Item -LiteralPath $hookDisabledMarker -Force
}
Start-ScheduledTask -TaskName 'AgenticGuard Guard'

if ($SkipSteer) {
    Stop-ScheduledTask -TaskName 'AgenticGuard Steer' -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName 'AgenticGuard Steer' -Confirm:$false -ErrorAction SilentlyContinue
}

# --------------------------------------------------------------- Steer 任务 ---
if (-not $SkipSteer) {
    $steerArguments = @(
        'steer',
        '--guard-address', '127.0.0.1:18080',
        '--bridge-socket', (Join-Path $InstallDir 'guard.sock'),
        '--dll-dir', $hookDirectory,
        '--hook-log', (Join-Path $InstallDir 'hook.log'),
        '--hook-token-file', (Join-Path $InstallDir 'hook.token'),
        # A selected desktop App may delegate model traffic to helpers outside
        # its image path (for example Codex delegates to codex.exe). Treat the
        # selected App as a process tree so no helper silently bypasses Guard.
        '--include-children'
    )
    foreach ($app in $SteerApp) { $steerArguments += @('--app', $app) }
    # schtasks 的 /TR 有 261 字符上限，因此把完整参数写进启动器 .cmd，任务只引用它。
    $steerLauncher = Join-Path $InstallDir 'steer-run.cmd'
    $steerStdout = Join-Path $InstallDir 'steer.stdout.log'
    $steerStderr = Join-Path $InstallDir 'steer.stderr.log'
    $quoted = $steerArguments | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }
    $launcherLines = @(
        '@echo off',
        ('"' + $installedGuard + '" ' + ($quoted -join ' ') +
            ' 1>>"' + $steerStdout + '" 2>>"' + $steerStderr + '"')
    )
    Set-Content -Path $steerLauncher -Value $launcherLines -Encoding ASCII
    Write-Step "注册 Steer 按需计划任务（最高权限、异常自动重启）"
    $existing = schtasks /Query /TN 'AgenticGuard Steer' 2>$null
    if ($LASTEXITCODE -eq 0) { schtasks /Delete /TN 'AgenticGuard Steer' /F | Out-Null }
    $steerAction = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument ('/c "' + $steerLauncher + '"')
    $steerSettings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -StartWhenAvailable `
        -RestartInterval (New-TimeSpan -Minutes 1) `
        -RestartCount 3 `
        -MultipleInstances IgnoreNew `
        -ExecutionTimeLimit ([TimeSpan]::Zero)
    $steerPrincipal = New-ScheduledTaskPrincipal `
        -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) `
        -LogonType Interactive `
        -RunLevel Highest
    Register-ScheduledTask `
        -TaskName 'AgenticGuard Steer' `
        -Action $steerAction `
        -Settings $steerSettings `
        -Principal $steerPrincipal `
        -Force | Out-Null
    Grant-TaskLifecycleAccess 'AgenticGuard Steer'
}

$watchdogAction = New-ScheduledTaskAction -Execute 'powershell.exe' `
    -Argument ('-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + $installedWatchdog + '"')
$watchdogSettings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit ([TimeSpan]::Zero)
$watchdogUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$watchdogPrincipal = New-ScheduledTaskPrincipal `
    -UserId $watchdogUser `
    -LogonType Interactive `
    -RunLevel Limited
$watchdogTrigger = New-ScheduledTaskTrigger -AtLogOn -User $watchdogUser
Register-ScheduledTask `
    -TaskName $desktopWatchdogTaskName `
    -Action $watchdogAction `
    -Trigger $watchdogTrigger `
    -Settings $watchdogSettings `
    -Principal $watchdogPrincipal `
    -Force | Out-Null
Grant-TaskLifecycleAccess 'AgenticGuard Desktop Watchdog'
$networkSafetyTaskName = 'AgenticGuard Network Safety'
$networkSafetyAction = New-ScheduledTaskAction -Execute 'powershell.exe' `
    -Argument ('-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "' +
        $installedNetworkSafety + '" -InstallDir "' + $InstallDir + '"')
$networkSafetySettings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -RestartCount 999 `
    -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit ([TimeSpan]::Zero)
$networkSafetyPrincipal = New-ScheduledTaskPrincipal `
    -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$existingNetworkSafetyTask = Get-ScheduledTask -TaskName $networkSafetyTaskName -ErrorAction SilentlyContinue
if ($existingNetworkSafetyTask -and $existingNetworkSafetyTask.State -eq 'Running') {
    # Register-ScheduledTask -Force replaces the definition but does not stop
    # an already-running script instance. Without an explicit restart an
    # upgrade can overwrite network-safety.ps1 while the old in-memory loop
    # keeps enforcing the previous circuit-breaker behavior indefinitely.
    Write-Step '停止旧版网络安全任务，加载更新后的熔断脚本'
    Stop-ScheduledTask -TaskName $networkSafetyTaskName -ErrorAction SilentlyContinue
    $safetyStopDeadline = (Get-Date).AddSeconds(10)
    do {
        Start-Sleep -Milliseconds 250
        $existingNetworkSafetyTask = Get-ScheduledTask -TaskName $networkSafetyTaskName -ErrorAction SilentlyContinue
    } while ($existingNetworkSafetyTask -and
        $existingNetworkSafetyTask.State -eq 'Running' -and
        (Get-Date) -lt $safetyStopDeadline)
    if ($existingNetworkSafetyTask -and $existingNetworkSafetyTask.State -eq 'Running') {
        throw '旧版网络安全任务未能在部署前停止'
    }
}
Register-ScheduledTask `
    -TaskName $networkSafetyTaskName `
    -Action $networkSafetyAction `
    -Trigger (New-ScheduledTaskTrigger -AtStartup) `
    -Settings $networkSafetySettings `
    -Principal $networkSafetyPrincipal `
    -Force | Out-Null
Grant-TaskLifecycleAccess $networkSafetyTaskName
Start-ScheduledTask -TaskName $networkSafetyTaskName

# -------------------------------------------------------------------- 状态 ---
Start-Sleep -Seconds 3
Write-Step "任务状态"
$statusTasks = @('AgenticGuard Guard')
if (-not $SkipSteer) { $statusTasks += 'AgenticGuard Steer' }
foreach ($name in $statusTasks) {
    $query = schtasks /Query /TN $name /FO LIST 2>$null | Select-String -Pattern '状态|Status|任务名|TaskName'
    if ($query) { Write-Step ("  " + $name + " : " + (($query | Select-Object -First 1).Line.Trim())) }
}
Write-Step "等待 guard 健康检查…"
$healthy = $false
$localLiveUrl = 'http://127.0.0.1:18080/livez'
for ($attempt = 0; $attempt -lt 45; $attempt++) {
    Start-Sleep -Seconds 2
    try {
        $liveResponse = Invoke-WebRequest -Uri $localLiveUrl -UseBasicParsing -TimeoutSec 2
        if ($liveResponse.StatusCode -ge 200 -and $liveResponse.StatusCode -lt 300) {
            $healthy = $true
        }
    } catch { }
    $leasePath = Join-Path $InstallDir 'guard-state.json'
    if (Test-Path $leasePath) {
        try {
            $lease = Get-Content $leasePath -Raw | ConvertFrom-Json
            if ($lease.gateway_ok) {
                Write-Step ("guard 就绪：gateway=" + $lease.gateway + " terminal=" + $lease.terminal_id)
            } elseif ($healthy) {
                Write-Warning ("Guard 本地健康，但管理平台暂不可达；保持直连并自动重连：" +
                    $lease.gateway_error)
            } else {
                Write-Step ("  未就绪：" + $lease.gateway_error)
            }
        } catch { }
    }
    if ($healthy) { break }
}
if (-not $healthy) {
    throw "Guard 本地健康检查未通过；请检查 $InstallDir\guard.stderr.log"
}
if ($effectiveNetworkIntercept) {
    $networkReady = $false
    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        Start-Sleep -Seconds 1
        $snapshot = Invoke-RestMethod -Uri 'http://127.0.0.1:18081/api/snapshot' -TimeoutSec 10
        $network = $snapshot.network_intercept
        if ($network.mode -eq 'windivert' -and $network.ready -and
            (@($network.pass_through_ports) -contains 22) -and
            (@($network.pass_through_ports) -contains 3389)) {
            $networkReady = $true
            Write-Step ("WinDivert ready: ports=" + $network.destination_ports +
                " pass-through=" + (@($network.pass_through_ports) -join ',') +
                " ipv6=" + $network.ipv6)
            break
        }
        if ($network.message) { Write-Step ("WinDivert not ready: " + $network.message) }
    }
    if (-not $networkReady) {
        $networkSnapshot = (Invoke-RestMethod -Uri 'http://127.0.0.1:18081/api/snapshot' -TimeoutSec 10).network_intercept
        if ($networkSnapshot.mode -eq 'windivert' -and $networkSnapshot.state -eq 'degraded') {
            Write-Warning ('WinDivert is safely degraded: ' + $networkSnapshot.message)
        } else {
            throw 'WinDivert did not reach ready state within 30 seconds; check guard.stderr.log'
        }
    }
} else {
    $networkSnapshot = (Invoke-RestMethod -Uri 'http://127.0.0.1:18081/api/snapshot' -TimeoutSec 10).network_intercept
    if ($networkSnapshot.enabled) {
        throw 'WinDivert interception is enabled despite safe direct mode'
    }
    Write-Step 'WinDivert safely disabled; Guard heartbeat and direct network routing remain active'
}
if ($effectiveNetworkIntercept) {
    foreach ($name in 'WinDivert.dll','WinDivert64.sys') {
        Assert-File (Join-Path $InstallDir $name) "installed WinDivert runtime $name"
    }
}
Write-Step 'Sysmon runtime capture remains off until the management platform distributes the collector plugin'
$proxyHandoffOutput = & powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden `
    -ExecutionPolicy Bypass -File $installedSystemProxyGuard `
    -Action activate -RefreshBaseline -InstallDir $InstallDir 2>&1
if ($LASTEXITCODE -ne 0) {
    throw ('Windows system proxy handoff failed: ' + (($proxyHandoffOutput | Out-String).Trim()))
}
$systemProxyStatePath = Join-Path $InstallDir 'system-proxy-state.json'
if (Test-Path -LiteralPath $systemProxyStatePath) {
    try {
        $systemProxyState = Get-Content -LiteralPath $systemProxyStatePath -Raw | ConvertFrom-Json
        if ($systemProxyState.user_sid) {
            # The lifecycle controller runs as the bound desktop user while
            # Guard and its watchdog run as SYSTEM. Preserve access for both.
            icacls $systemProxyStatePath /grant ("*" + $systemProxyState.user_sid + ':(M)') 2>&1 | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "failed to grant system proxy state access to $($systemProxyState.user_sid)"
            }
        }
        if ($systemProxyState.active) {
            Write-Step ("系统代理已转交给 Guard：原 " + $systemProxyState.original_proxy_server +
                " -> " + $systemProxyState.guard_proxy_server + "；停止或熔断时自动恢复")
        } else {
            Write-Step '当前系统代理不符合本地无认证回环代理条件，保持用户原配置'
        }
    } catch { }
}
if (-not $SkipSteer) {
    Write-Step "立即启动 Steer 任务"
    Start-ScheduledTask -TaskName 'AgenticGuard Steer'
}

$desktopInteractiveSession = $false
if (-not $SkipDesktop) {
    $currentSessionId = (Get-Process -Id $PID).SessionId
    $desktopInteractiveSession = $currentSessionId -ne 0 -and
        [Environment]::UserInteractive
    if ($desktopInteractiveSession) {
        # The user-level, logon-triggered watchdog owns interactive Desktop
        # recovery. Starting it here gives Desktop the user's normal token and
        # keeps installation, logon recovery, and crash recovery on one path.
        Start-ScheduledTask -TaskName $desktopWatchdogTaskName
        $desktopReadyDeadline = (Get-Date).AddSeconds(30)
        do {
            Start-Sleep -Milliseconds 250
            # Get-Process.Path can be empty across the elevated installer and
            # the medium-integrity process launched through Explorer. CIM
            # exposes the executable path and session id consistently for this
            # check, so use both to verify the intended process actually runs.
            $desktopProcess = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
                Where-Object {
                    $_.Name -ieq 'AgenticGuard.exe' -and
                    $_.SessionId -eq $currentSessionId -and
                    $_.ExecutablePath -and
                    [string]::Equals(
                        [string]$_.ExecutablePath,
                        $installedDesktop,
                        [StringComparison]::OrdinalIgnoreCase)
                })
        } while ($desktopProcess.Count -eq 0 -and (Get-Date) -lt $desktopReadyDeadline)
        if ($desktopProcess.Count -eq 0) {
            throw "Desktop App 未在当前交互会话 $currentSessionId 中启动：$installedDesktop"
        }
        $watchdogReadyDeadline = (Get-Date).AddSeconds(10)
        do {
            Start-Sleep -Milliseconds 250
            $desktopWatchdog = Get-ScheduledTask -TaskName $desktopWatchdogTaskName
        } while ($desktopWatchdog.State -ne 'Running' -and (Get-Date) -lt $watchdogReadyDeadline)
        if ($desktopWatchdog.State -ne 'Running') {
            throw 'AgenticGuard Desktop Watchdog 未在 Desktop 启动后进入运行状态'
        }
        Write-Step ("Desktop App 已在交互会话 " + $currentSessionId +
            " 以用户权限启动；桌面看门狗运行正常")
    } else {
        Write-Step '当前位于无显示会话；按启动契约仅启动 Guard、看门狗与运行时采集'
    }
}

Start-Sleep -Seconds 3
$taskNames = @('AgenticGuard Guard', $networkSafetyTaskName)
if (-not $SkipDesktop) { $taskNames += $desktopWatchdogTaskName }
if (-not $SkipSteer) { $taskNames += 'AgenticGuard Steer' }
$installedTasks = @(Get-ScheduledTask -TaskName $taskNames -ErrorAction SilentlyContinue)
if ($installedTasks.Count -ne $taskNames.Count) {
    throw 'AgenticGuard 计划任务不完整'
}
$requiredRunningTasks = @('AgenticGuard Guard', $networkSafetyTaskName)
if ($desktopInteractiveSession) {
    $requiredRunningTasks += $desktopWatchdogTaskName
}
if (-not $SkipSteer) { $requiredRunningTasks += 'AgenticGuard Steer' }
$notRunning = @($installedTasks | Where-Object {
    $requiredRunningTasks -contains $_.TaskName -and $_.State -ne 'Running'
})
if ($notRunning.Count -gt 0) {
    throw ('AgenticGuard 计划任务未运行：' + (($notRunning.TaskName) -join ', '))
}
# Keep rollback copies bounded. Every repair previously created another full
# guard.exe backup, which could consume the entire 1-GiB product disk budget
# even though only the current binary and a small rollback set are useful.
$guardBackups = @(Get-ChildItem -LiteralPath $InstallDir -Filter 'guard.exe.bak-*' -File |
    Sort-Object LastWriteTime -Descending)
foreach ($staleBackup in @($guardBackups | Select-Object -Skip 3)) {
    Remove-Item -LiteralPath $staleBackup.FullName -Force
}
$desktopBackupDirectory = Join-Path $InstallDir 'desktop'
if (Test-Path -LiteralPath $desktopBackupDirectory) {
    $desktopBackups = @(Get-ChildItem -LiteralPath $desktopBackupDirectory `
        -Filter 'AgenticGuard.exe.bak-*' -File | Sort-Object LastWriteTime -Descending)
    foreach ($staleBackup in @($desktopBackups | Select-Object -Skip 2)) {
        Remove-Item -LiteralPath $staleBackup.FullName -Force
    }
}

# WinDivert's production ingress is TCP. Chromium browsers otherwise use
# HTTP/3 over UDP for AI sites and bypass the capture path entirely. Disable
# QUIC only for installed Chromium browsers, preserving the exact pre-product
# policy values so uninstall can restore them without leaving managed state.
$previousBrowserQuicPolicies = $null
if (Test-Path -LiteralPath $previousStatePath) {
    try {
        $policyState = Get-Content -LiteralPath $previousStatePath -Raw | ConvertFrom-Json
        if ($policyState.PSObject.Properties.Name -contains 'browser_quic_policies') {
            $previousBrowserQuicPolicies = $policyState.browser_quic_policies
        }
    } catch { }
}
$browserQuicPolicies = [ordered]@{}
$browserPolicyTargets = @(
    @{
        Name = 'Edge'
        Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
        Installed = (Test-Path -LiteralPath (Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe')) -or
            (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'Microsoft\Edge\Application\msedge.exe'))
    },
    @{
        Name = 'Chrome'
        Path = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
        Installed = (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'Google\Chrome\Application\chrome.exe')) -or
            (Test-Path -LiteralPath (Join-Path ${env:ProgramFiles(x86)} 'Google\Chrome\Application\chrome.exe')) -or
            (Test-Path -LiteralPath (Join-Path $env:LOCALAPPDATA 'Google\Chrome\Application\chrome.exe'))
    }
)
foreach ($target in $browserPolicyTargets) {
    if (-not $target.Installed) { continue }
    $keyExisted = Test-Path -LiteralPath $target.Path
    $currentPolicy = if ($keyExisted) {
        Get-ItemProperty -Path $target.Path -ErrorAction SilentlyContinue
    } else { $null }
    $currentHasQuic = $currentPolicy -and
        ($currentPolicy.PSObject.Properties.Name -contains 'QuicAllowed')
    $original = [ordered]@{
        key_existed = [bool]$keyExisted
        quic_allowed_present = [bool]$currentHasQuic
        quic_allowed = $(if ($currentHasQuic) { [int]$currentPolicy.QuicAllowed } else { 0 })
    }
    if ($previousBrowserQuicPolicies -and
        $previousBrowserQuicPolicies.PSObject.Properties.Name -contains $target.Name) {
        $previous = $previousBrowserQuicPolicies.($target.Name)
        $original = [ordered]@{
            key_existed = [bool]$previous.key_existed
            quic_allowed_present = [bool]$previous.quic_allowed_present
            quic_allowed = [int]$previous.quic_allowed
        }
    }
    New-Item -Path $target.Path -Force | Out-Null
    New-ItemProperty -Path $target.Path -Name 'QuicAllowed' `
        -PropertyType DWord -Value 0 -Force | Out-Null
    $browserQuicPolicies[$target.Name] = $original
}

$installState = [ordered]@{
    schema_version = 1
    install_dir = $InstallDir
    gateway = $Gateway
    app_id = $AppID
    terminal_id = $TerminalID
    mitm_ca_thumbprint = $mitmThumbprint
    local_mitm_directory = $LocalMITMDirectory
    local_mitm_ca_thumbprint = $localMitmThumbprint
    node_extra_ca_certs = $nodeCABundle
    node_extra_ca_certs_original = $nodeCAOriginal
    ssl_cert_file = $nodeCABundle
    ssl_cert_file_original = $sslFileOriginal
    ssl_cert_dir = $sslCertDir
    ssl_cert_dir_original = $sslDirOriginal
    browser_quic_policies = $browserQuicPolicies
    network_intercept_mode = 'windivert'
    network_intercept_requested = $NetworkIntercept
    network_intercept_effective = $effectiveNetworkIntercept
    win_divert_runtime = @('WinDivert.dll', 'WinDivert64.sys')
    network_bridge_firewall_rule = $bridgeFirewallRuleName
    hook_directory = $hookDirectory
    hook_hash = $hookHash
    guard_task = 'AgenticGuard Guard'
    network_safety_task = $networkSafetyTaskName
    steer_task = $(if (-not $SkipSteer) { 'AgenticGuard Steer' } else { $null })
    desktop_watchdog_task = 'AgenticGuard Desktop Watchdog'
    desktop_executable = $(if (-not $SkipDesktop) { $installedDesktop } else { $null })
    desktop_interactive_session = $desktopInteractiveSession
    desktop_running = $(if ($desktopInteractiveSession) { $desktopProcess.Count -gt 0 } else { $false })
    installed_at = (Get-Date).ToUniversalTime().ToString('o')
}
$installState | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $InstallDir 'install-state.json') -Encoding UTF8
Write-Step '部署完成。仪表盘：http://127.0.0.1:18081/'
Write-Step '卸载：pwsh -NoProfile -File .\scripts\uninstall-windows.ps1'
