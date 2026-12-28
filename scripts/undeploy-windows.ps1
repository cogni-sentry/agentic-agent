# AgenticGuard Windows complete uninstall.
#
# Removes scheduled tasks, services, guard/Steer processes, Hook-injected
# applications, certificates, registry configuration, legacy firewall/system
# proxy state and installed data directories, then verifies that no product
# residue remains.

[CmdletBinding()]
param(
    [string]$InstallDir = 'C:\ProgramData\AgenticGuard',
    [string]$PkiDirectory = '',
    [switch]$KeepFiles,
    [switch]$KeepCA,
    [switch]$KeepSteerTask,
    [switch]$Yes,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
if (-not $PkiDirectory) { $PkiDirectory = Join-Path $root 'gateway-pki' }

function Write-Step([string]$text) { Write-Host ("[uninstall] " + $text) }
function Test-Elevated {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Get-ProductWatchdogProcesses {
    $watchdogScripts = @(
        (Join-Path $InstallDir 'desktop-watchdog.ps1'),
        (Join-Path $InstallDir 'network-safety.ps1')
    )
    return @(Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object {
        if ($_.ProcessId -eq $PID -or -not $_.CommandLine) { return $false }
        $processName = [IO.Path]::GetFileNameWithoutExtension([string]$_.Name)
        if ($processName -notin @('powershell', 'pwsh')) { return $false }
        $commandLine = [string]$_.CommandLine
        foreach ($scriptPath in $watchdogScripts) {
            if ($commandLine.IndexOf(
                $scriptPath,
                [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                return $true
            }
        }
        return $false
    })
}
function Stop-ProductWatchdogProcesses {
    $deadline = (Get-Date).AddSeconds(15)
    do {
        $remaining = @(Get-ProductWatchdogProcesses)
        if ($remaining.Count -eq 0) { return }
        foreach ($watchdog in $remaining) {
            Write-Step ("停止产品看门狗 pid=" + $watchdog.ProcessId)
            Stop-Process -Id $watchdog.ProcessId -Force -ErrorAction SilentlyContinue
        }
        if ((Get-Date) -ge $deadline) { break }
        Start-Sleep -Milliseconds 250
    } while ($true)
    $remaining = @(Get-ProductWatchdogProcesses)
    if ($remaining.Count -gt 0) {
        throw (
            'pid ' + (($remaining | ForEach-Object { $_.ProcessId }) -join ', ') +
            ' still running after 15 seconds')
    }
}
function Get-AgenticGuardTasks {
    return @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {
        $task = $_
        $task.TaskName -like 'AgenticGuard*' -or
        @($task.Actions | Where-Object {
            ($_.Execute + ' ' + $_.Arguments) -match '(?i)AgenticGuard|guard\.exe.*steer|guard\.exe.*run'
        }).Count -gt 0
    })
}
function Get-HookedProcessIds {
    $ids = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($process in @(Get-Process -ErrorAction SilentlyContinue)) {
        try {
            foreach ($module in @($process.Modules)) {
                if ($module.ModuleName -match '^agenticguard_hook(32|64)\.dll$') {
                    [void]$ids.Add($process.Id)
                    break
                }
            }
        } catch {
            # Protected processes cannot be enumerated. Never infer injection
            # from a process name: ordinary Chrome/Edge/WebView processes must
            # remain running during an AgenticGuard uninstall.
        }
    }
    return @($ids)
}
function Get-CAThumbprints {
    $thumbprints = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $candidates = @(
        (Join-Path $InstallDir 'pki\mitm-ca.crt'),
        (Join-Path $PkiDirectory 'mitm-ca.crt')
    )
    $statePath = Join-Path $InstallDir 'install-state.json'
    $fingerprintPath = Join-Path $InstallDir 'pki\ca-fingerprints.txt'
    if (Test-Path -LiteralPath $fingerprintPath) {
        foreach ($fingerprint in @(Get-Content -LiteralPath $fingerprintPath | Where-Object { $_ })) {
            [void]$thumbprints.Add([string]$fingerprint)
        }
    }
    if (Test-Path -LiteralPath $statePath) {
        try {
            $state = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
            if ($state.mitm_ca_thumbprint) { [void]$thumbprints.Add([string]$state.mitm_ca_thumbprint) }
        } catch {
            Write-Warning ("无法读取安装状态 $statePath : " + $_.Exception.Message)
        }
    }
    foreach ($candidate in $candidates) {
        if (-not (Test-Path -LiteralPath $candidate)) { continue }
        try {
            $certificate = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($candidate)
            if ($certificate.Thumbprint) { [void]$thumbprints.Add($certificate.Thumbprint) }
        } catch {
            Write-Warning ("无法读取 CA $candidate : " + $_.Exception.Message)
        }
    }
    # Rotated deployments may leave older AgenticGuard roots with the same
    # subject. They are product-managed roots, so uninstall removes all of them,
    # not just the thumbprint in the current state file.
    foreach ($storeName in 'LocalMachine', 'CurrentUser') {
        try {
            $store = [Security.Cryptography.X509Certificates.X509Store]::new(
                'Root', [Security.Cryptography.X509Certificates.StoreLocation]$storeName)
            $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
            foreach ($certificate in $store.Certificates) {
                if ($certificate.Subject -match 'CN=AgenticGuard MITM Root CA' -and
                    $certificate.Subject -match '(^|, )O=AgenticGuard(,|$)' -and
                    $certificate.Issuer -eq $certificate.Subject) {
                    [void]$thumbprints.Add($certificate.Thumbprint)
                }
            }
            $store.Close()
        } catch {
            Write-Warning ("无法扫描 $storeName Root 中的 AgenticGuard CA : " + $_.Exception.Message)
        }
    }
    return @($thumbprints)
}
function Test-GuardProxyString([string]$value) {
    return $value -match '(?i)(127\.0\.0\.1|localhost):18080'
}
function Get-TemporaryProductPaths {
    $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
    if (-not (Test-Path -LiteralPath $tempRoot -PathType Container)) {
        return @()
    }
    # Only remove paths with product-owned names directly under the user's
    # temporary directory. Never use a broad AgenticGuard* recursive wildcard.
    return @(Get-ChildItem -LiteralPath $tempRoot -Force -ErrorAction SilentlyContinue |
        Where-Object {
            $_.Name -match (
                '^(?i:agenticguard-(ai-captures|deepskills-cache|sysmon-download|' +
                'credentials-[0-9a-f-]+|skill-cache-.*|windivert-[0-9a-f]+|' +
                'export-.*|indexeddb-.*)|' +
                'AgenticGuard-installer-uninstall\.log|' +
                'agenticguard-uninstall-[0-9a-f]+\.(exe|log))$') -and
            [string]::Equals(
                [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($_.FullName)),
                $tempRoot,
                [StringComparison]::OrdinalIgnoreCase)
        } |
        ForEach-Object { [IO.Path]::GetFullPath($_.FullName) })
}

$tasks = @()
if (-not $KeepSteerTask) {
    $tasks = Get-AgenticGuardTasks
} else {
    $tasks = @(Get-AgenticGuardTasks | Where-Object TaskName -notlike 'AgenticGuard Steer')
}
$hookedPids = @(Get-HookedProcessIds)
$caThumbprints = @(Get-CAThumbprints)
$installDirs = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($directory in @(
    $InstallDir,
    (Join-Path $env:ProgramData 'AgenticGuard'),
    (Join-Path $env:LOCALAPPDATA 'AgenticGuard'),
    (Join-Path $env:APPDATA 'AgenticGuard'),
    (Join-Path $env:LOCALAPPDATA 'com.agenticguard.desktop')
)) {
    if ($directory) { [void]$installDirs.Add([IO.Path]::GetFullPath($directory)) }
}
$temporaryProductPaths = @(Get-TemporaryProductPaths)

$firewallRules = @()
try { $firewallRules = @(Get-NetFirewallRule -Group 'AgenticGuard' -ErrorAction SilentlyContinue) } catch { }
$services = @(Get-Service -ErrorAction SilentlyContinue | Where-Object {
    $_.Name -like '*AgenticGuard*' -or $_.DisplayName -like '*AgenticGuard*'
})
$guardProcesses = @(Get-Process guard -ErrorAction SilentlyContinue)
$desktopProcesses = @(Get-Process AgenticGuard -ErrorAction SilentlyContinue)
$watchdogProcesses = @(Get-ProductWatchdogProcesses)
$nodeCABundle = Join-Path $InstallDir 'pki\node-extra-ca.pem'
$nodeCAOriginal = ''
$sslCertDir = Join-Path $InstallDir 'pki\ssl-cert-dir'
$sslDirOriginal = ''
$sslDirHasOriginal = $false
$sslFileOriginal = ''
$sslFileHasOriginal = $false
$installStatePath = Join-Path $InstallDir 'install-state.json'
$browserPolicyState = $null
$browserQuicPolicyState = $null
if (Test-Path -LiteralPath $installStatePath) {
    try {
        $installState = Get-Content -LiteralPath $installStatePath -Raw | ConvertFrom-Json
        if ($installState.node_extra_ca_certs_original) {
            $nodeCAOriginal = [string]$installState.node_extra_ca_certs_original
        }
        if ($installState.PSObject.Properties.Name -contains 'ssl_cert_dir_original') {
            $sslDirHasOriginal = $true
            $sslDirOriginal = [string]$installState.ssl_cert_dir_original
        }
        if ($installState.PSObject.Properties.Name -contains 'ssl_cert_file_original') {
            $sslFileHasOriginal = $true
            $sslFileOriginal = [string]$installState.ssl_cert_file_original
        }
        if ($installState.PSObject.Properties.Name -contains 'browser_proxy_policies') {
            $browserPolicyState = $installState.browser_proxy_policies
        }
        if ($installState.PSObject.Properties.Name -contains 'browser_quic_policies') {
            $browserQuicPolicyState = $installState.browser_quic_policies
        }
    } catch { }
}
$currentNodeCA = [Environment]::GetEnvironmentVariable('NODE_EXTRA_CA_CERTS', 'User')
$nodeCAIsManaged = $currentNodeCA -and
    [string]::Equals($currentNodeCA, $nodeCABundle, [StringComparison]::OrdinalIgnoreCase)
$currentSSLDir = [Environment]::GetEnvironmentVariable('SSL_CERT_DIR', 'User')
$sslDirIsManaged = $currentSSLDir -and
    (@($currentSSLDir.Split([IO.Path]::PathSeparator)) |
        Where-Object { [string]::Equals($_.Trim(), $sslCertDir, [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0
$currentSSLFile = [Environment]::GetEnvironmentVariable('SSL_CERT_FILE', 'User')
$sslFileIsManaged = $currentSSLFile -and
    [string]::Equals($currentSSLFile, $nodeCABundle, [StringComparison]::OrdinalIgnoreCase)

if ($DryRun) {
    Write-Step 'DryRun：将执行以下操作（不做任何修改）'
    Write-Step ("  删除计划任务：" + $(if ($tasks.Count) { ($tasks.TaskName -join ', ') } else { '无' }))
    Write-Step ("  停止服务：" + $(if ($services.Count) { ($services.Name -join ', ') } else { '无' }))
    Write-Step ("  停止 guard 进程：" + $(if ($guardProcesses.Count) { ($guardProcesses.Id -join ', ') } else { '无' }))
    Write-Step ("  停止看门狗进程：" + $(if ($watchdogProcesses.Count) { ($watchdogProcesses.ProcessId -join ', ') } else { '无' }))
    Write-Step ("  关闭 Desktop App：" + $(if ($desktopProcesses.Count) { ($desktopProcesses.Id -join ', ') } else { '无' }))
    Write-Step ("  停止已注入进程/浏览器：" + $(if ($hookedPids.Count) { ($hookedPids -join ', ') } else { '无' }))
    Write-Step ("  删除 MITM CA 指纹：" + $(if ($caThumbprints.Count) { ($caThumbprints -join ', ') } else { '无' }))
    Write-Step '  删除 HKCU/HKLM/已加载用户 Hive 下的 Software\AgenticGuard'
    Write-Step ("  删除旧防火墙规则：" + $firewallRules.Count + ' 条')
    Write-Step '  若系统代理/WinHTTP 指向 127.0.0.1:18080，则恢复为未配置'
    Write-Step ("  若 NODE_EXTRA_CA_CERTS 指向托管 bundle，则" + $(if ($nodeCAOriginal) { "恢复为 $nodeCAOriginal" } else { '清除' }))
    Write-Step ("  若 SSL_CERT_DIR 包含托管目录，则" + $(if ($sslDirOriginal) { "恢复为 $sslDirOriginal" } else { '清除' }))
    Write-Step ("  若 SSL_CERT_FILE 指向托管 bundle，则" + $(if ($sslFileOriginal) { "恢复为 $sslFileOriginal" } else { '清除' }))
    Write-Step ("  删除目录：" + $(if (-not $KeepFiles) { ($installDirs -join ', ') } else { '按参数保留' }))
    Write-Step ("  删除临时缓存与日志：" + $(if (-not $KeepFiles -and $temporaryProductPaths.Count) { ($temporaryProductPaths -join ', ') } else { '无/按参数保留' }))
    return
}

if (-not (Test-Elevated)) {
    throw '需要管理员权限：请运行 scripts\uninstall-windows.ps1（它会自动请求 UAC）'
}
if (-not $Yes) {
    $answer = Read-Host '确认完整卸载 AgenticGuard，并关闭已注入 Hook 的浏览器？输入 yes 继续'
    if ($answer -ne 'yes') { Write-Step '已取消'; return }
}

$cleanupErrors = New-Object 'System.Collections.Generic.List[string]'
function Add-CleanupError([string]$operation, $failure) {
    $detail = if ($failure -is [System.Management.Automation.ErrorRecord]) {
        $failure.Exception.Message
    } elseif ($failure -is [System.Exception]) {
        $failure.Message
    } else {
        [string]$failure
    }
    $message = "${operation}: ${detail}"
    Write-Warning $message
    [void]$cleanupErrors.Add($message)
}

# Stop the independent watchdogs before closing Desktop. Unregistering a task
# does not terminate an already running PowerShell action; if Desktop exits
# first, the Desktop watchdog restarts it while uninstall is deleting files.
try {
    foreach ($taskName in @(
        'AgenticGuard Desktop Watchdog',
        'AgenticGuard Network Safety'
    )) {
        Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    }
    Write-Step '停止独立安全看门狗进程'
    Stop-ProductWatchdogProcesses
} catch {
    Add-CleanupError '停止独立安全看门狗进程' $_
}

# Stop Steer and disable Hook. Injected processes refresh registry
# configuration every 5 seconds; stopping Guard first leaves them retrying a
# dead redirect endpoint and can break network access.
try {
    foreach ($process in @(Get-Process AgenticGuard -ErrorAction SilentlyContinue)) {
        try { [void]$process.CloseMainWindow() } catch { }
    }
    $desktopDeadline = (Get-Date).AddSeconds(8)
    while ((Get-Process AgenticGuard -ErrorAction SilentlyContinue) -and
        (Get-Date) -lt $desktopDeadline) {
        Start-Sleep -Milliseconds 250
    }
    Get-Process AgenticGuard -ErrorAction SilentlyContinue | Stop-Process -Force
    Stop-ScheduledTask -TaskName 'AgenticGuard Steer' -ErrorAction SilentlyContinue
    $hookDisabledMarker = Join-Path $InstallDir 'hook.disabled'
    if (Test-Path -LiteralPath $InstallDir) {
        New-Item -ItemType File -Path $hookDisabledMarker -Force | Out-Null
    }
    $hookKey = 'HKCU:\Software\AgenticGuard\Hook'
    if (Test-Path $hookKey) {
        Write-Step '禁用 Hook 配置并等待注入进程回退直连'
        Set-ItemProperty -Path $hookKey -Name 'Enabled' -Type DWord -Value 0
        Start-Sleep -Seconds 6
    }
} catch {
    Add-CleanupError '安全禁用 Hook' $_
}

$systemProxyGuardPath = Join-Path $InstallDir 'system-proxy-guard.ps1'
if (Test-Path -LiteralPath $systemProxyGuardPath -PathType Leaf) {
    try {
        Write-Step '恢复转交给 Guard 前的系统代理配置'
        & powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden `
            -ExecutionPolicy Bypass -File $systemProxyGuardPath `
            -Action restore -GuardState unhealthy -InstallDir $InstallDir | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "system-proxy-guard exit $LASTEXITCODE"
        }
    } catch {
        Add-CleanupError '恢复系统代理交接' $_
    }
}

# Stop and remove every registered task before deleting executables.
foreach ($task in $tasks) {
    try {
        Write-Step ("停止并删除任务：" + $task.TaskName)
        Stop-ScheduledTask -TaskName $task.TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $task.TaskName -Confirm:$false
    } catch {
        Add-CleanupError ("删除任务 " + $task.TaskName) $_
    }
}

foreach ($service in $services) {
    try {
        Write-Step ("停止并删除服务：" + $service.Name)
        Stop-Service -Name $service.Name -Force -ErrorAction SilentlyContinue
        & sc.exe delete $service.Name | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "sc.exe delete 返回 $LASTEXITCODE" }
    } catch {
        Add-CleanupError ("删除服务 " + $service.Name) $_
    }
}

# Closing Hooked processes is required because a loaded DLL cannot be unloaded
# remotely without leaving the process in an inconsistent state.
foreach ($pidValue in @($hookedPids + @($guardProcesses.Id) | Select-Object -Unique)) {
    $process = Get-Process -Id $pidValue -ErrorAction SilentlyContinue
    if (-not $process) { continue }
    try {
        Write-Step ("停止进程 " + $process.ProcessName + " pid=" + $pidValue)
        Stop-Process -Id $pidValue -Force -ErrorAction SilentlyContinue
    } catch {
        Add-CleanupError ("停止进程 " + $pidValue) $_
    }
}
$guardStopDeadline = (Get-Date).AddSeconds(15)
do {
    $remainingGuards = @(Get-Process guard -ErrorAction SilentlyContinue)
    if ($remainingGuards.Count -eq 0) { break }
    foreach ($guardProcess in $remainingGuards) {
        Stop-Process -Id $guardProcess.Id -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Milliseconds 250
} while ((Get-Date) -lt $guardStopDeadline)
$remainingGuards = @(Get-Process guard -ErrorAction SilentlyContinue)
if ($remainingGuards.Count -gt 0) {
    Add-CleanupError '停止 Guard 进程' (
        'pid ' + (($remainingGuards | ForEach-Object { $_.Id }) -join ', ') +
        ' still running after 15 seconds')
}

$shortcutPaths = @(
    (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\AgenticGuard.lnk'),
    (Join-Path $env:PUBLIC 'Desktop\AgenticGuard.lnk'),
    (Join-Path ([Environment]::GetFolderPath('Desktop')) 'AgenticGuard.lnk')
) | Where-Object { $_ } | Select-Object -Unique
foreach ($shortcutPath in $shortcutPaths) {
    if (-not (Test-Path -LiteralPath $shortcutPath)) { continue }
    try {
        Write-Step ("删除 Desktop 快捷方式：" + $shortcutPath)
        Remove-Item -LiteralPath $shortcutPath -Force
    } catch {
        Add-CleanupError ("删除快捷方式 " + $shortcutPath) $_
    }
}

# Run the uninstaller from a temporary copy. Executing guard.exe from the
# install directory keeps that image locked until process exit and makes the
# following recursive directory removal fail on Windows.
$sourceGuard = Join-Path $InstallDir 'guard.exe'
if (-not (Test-Path -LiteralPath $sourceGuard)) { $sourceGuard = Join-Path $root 'bin\guard.exe' }
$temporaryGuard = Join-Path ([IO.Path]::GetTempPath()) ('agenticguard-uninstall-' + [guid]::NewGuid().ToString('N') + '.exe')
if (Test-Path -LiteralPath $sourceGuard) {
    try {
        Copy-Item -LiteralPath $sourceGuard -Destination $temporaryGuard -Force
        Write-Step '执行 guard uninstall'
        & $temporaryGuard uninstall --system --yes --state-file (Join-Path $InstallDir 'guard-state.json') 2>&1 |
            ForEach-Object { Write-Step ('  ' + $_) }
        if ($LASTEXITCODE -ne 0) { throw "guard uninstall 返回 $LASTEXITCODE" }
    } catch {
        Add-CleanupError 'guard uninstall' $_
    } finally {
        if (Test-Path -LiteralPath $temporaryGuard) {
            Remove-Item -LiteralPath $temporaryGuard -Force -ErrorAction SilentlyContinue
        }
    }
}

if (-not $KeepCA) {
    foreach ($thumbprint in $caThumbprints) {
        foreach ($location in 'LocalMachine', 'CurrentUser') {
            try {
                $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root', $location)
                $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
                $matches = @($store.Certificates | Where-Object Thumbprint -eq $thumbprint)
                foreach ($certificate in $matches) {
                    Write-Step ("删除 " + $location + " 根证书 " + $thumbprint)
                    $store.Remove($certificate)
                }
                $store.Close()
            } catch {
                Add-CleanupError ("删除证书 " + $thumbprint + ' @ ' + $location) $_
            }
        }
    }
}

$registryRoots = @(
    'Registry::HKEY_CURRENT_USER\Software\AgenticGuard',
    'Registry::HKEY_LOCAL_MACHINE\Software\AgenticGuard',
    'Registry::HKEY_USERS\.DEFAULT\Software\AgenticGuard'
)
foreach ($hive in @(Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue)) {
    if ($hive.PSChildName -match '^S-1-5-21-') {
        $registryRoots += ('Registry::HKEY_USERS\' + $hive.PSChildName + '\Software\AgenticGuard')
    }
}
foreach ($registryPath in @($registryRoots | Select-Object -Unique)) {
    if (-not (Test-Path $registryPath)) { continue }
    try {
        Write-Step ("删除注册表 " + $registryPath)
        Remove-Item -LiteralPath $registryPath -Recurse -Force
    } catch {
        Add-CleanupError ("删除注册表 " + $registryPath) $_
    }
}

if ($firewallRules.Count -gt 0) {
    try {
        Write-Step ("删除旧防火墙规则 " + $firewallRules.Count + ' 条')
        Remove-NetFirewallRule -Group 'AgenticGuard' -ErrorAction SilentlyContinue
    } catch {
        Add-CleanupError '删除防火墙规则' $_
    }
}

$internetSettings = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
try {
    $proxy = Get-ItemProperty -Path $internetSettings -ErrorAction SilentlyContinue
    if ($proxy -and (Test-GuardProxyString ([string]$proxy.ProxyServer))) {
        Write-Step '恢复被旧版 guard 修改的用户系统代理'
        Set-ItemProperty -Path $internetSettings -Name ProxyEnable -Value 0 -Type DWord
        Remove-ItemProperty -Path $internetSettings -Name ProxyServer -ErrorAction SilentlyContinue
        $refresh = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections'
        Remove-ItemProperty -Path $refresh -Name DefaultConnectionSettings -ErrorAction SilentlyContinue
        Write-Step '系统代理注册表已恢复；登录会话可能需要重新打开浏览器'
    }
    $winhttp = (& netsh winhttp show proxy 2>&1 | Out-String)
    if (Test-GuardProxyString $winhttp) {
        Write-Step '恢复被旧版 guard 修改的 WinHTTP 代理'
        & netsh winhttp reset proxy | Out-Null
    }
} catch {
    Add-CleanupError '恢复系统代理' $_
}

if ($nodeCAIsManaged) {
    try {
        $restoredNodeCA = if ($nodeCAOriginal -and (Test-Path -LiteralPath $nodeCAOriginal)) {
            $nodeCAOriginal
        } else {
            $null
        }
        Write-Step ("恢复用户环境变量 NODE_EXTRA_CA_CERTS -> " + $(if ($restoredNodeCA) { $restoredNodeCA } else { '<未设置>' }))
        [Environment]::SetEnvironmentVariable('NODE_EXTRA_CA_CERTS', $restoredNodeCA, 'User')
    } catch {
        Add-CleanupError '恢复 NODE_EXTRA_CA_CERTS' $_
    }
}

if ($sslDirIsManaged) {
    try {
        $restoredSSLDir = if ($sslDirHasOriginal) {
            $sslDirOriginal
        } else {
            $remainingSSLDir = @($currentSSLDir.Split([IO.Path]::PathSeparator) |
                Where-Object {
                    $entry = $_.Trim()
                    $entry -and -not [string]::Equals(
                        $entry, $sslCertDir, [StringComparison]::OrdinalIgnoreCase)
                })
            if ($remainingSSLDir.Count -gt 0) {
                $remainingSSLDir -join [IO.Path]::PathSeparator
            } else {
                $null
            }
        }
        Write-Step ("恢复用户环境变量 SSL_CERT_DIR -> " + $(if ($restoredSSLDir) { $restoredSSLDir } else { '<未设置>' }))
        [Environment]::SetEnvironmentVariable('SSL_CERT_DIR', $restoredSSLDir, 'User')
    } catch {
        Add-CleanupError '恢复 SSL_CERT_DIR' $_
    }
}

if ($sslFileIsManaged) {
    try {
        $restoredSSLFile = if ($sslFileHasOriginal -and $sslFileOriginal -and
            (Test-Path -LiteralPath $sslFileOriginal)) {
            $sslFileOriginal
        } else {
            $null
        }
        Write-Step ("恢复用户环境变量 SSL_CERT_FILE -> " + $(if ($restoredSSLFile) { $restoredSSLFile } else { '<未设置>' }))
        [Environment]::SetEnvironmentVariable('SSL_CERT_FILE', $restoredSSLFile, 'User')
    } catch {
        Add-CleanupError '恢复 SSL_CERT_FILE' $_
    }
}

foreach ($policy in @(
    @{ Name = 'Chrome'; Path = 'HKLM:\SOFTWARE\Policies\Google\Chrome' },
    @{ Name = 'Edge'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' }
)) {
    try {
        $current = Get-ItemProperty -Path $policy.Path -ErrorAction SilentlyContinue
        if ($browserQuicPolicyState -and
            $browserQuicPolicyState.PSObject.Properties.Name -contains $policy.Name) {
            $restore = $browserQuicPolicyState.($policy.Name)
            if ($restore.quic_allowed_present) {
                if (-not (Test-Path -LiteralPath $policy.Path)) {
                    New-Item -Path $policy.Path -Force | Out-Null
                }
                New-ItemProperty -Path $policy.Path -Name 'QuicAllowed' `
                    -PropertyType DWord -Value ([int]$restore.quic_allowed) -Force | Out-Null
            } elseif (Test-Path -LiteralPath $policy.Path) {
                Remove-ItemProperty -Path $policy.Path -Name 'QuicAllowed' `
                    -ErrorAction SilentlyContinue
            }
            if (-not [bool]$restore.key_existed -and
                (Test-Path -LiteralPath $policy.Path)) {
                $remaining = Get-ItemProperty -Path $policy.Path -ErrorAction SilentlyContinue
                $otherProperties = @($remaining.PSObject.Properties | Where-Object {
                    $_.Name -notlike 'PS*' -and $_.Name -ne 'QuicAllowed'
                })
                $childKeys = @(Get-ChildItem -LiteralPath $policy.Path `
                    -ErrorAction SilentlyContinue)
                if ($otherProperties.Count -eq 0 -and $childKeys.Count -eq 0) {
                    Remove-Item -LiteralPath $policy.Path -Force
                }
            }
            Write-Step ("恢复 " + $policy.Name + " QUIC 策略")
            continue
        }
        # Backward compatibility for installations created before exact QUIC
        # policy state was recorded.
        if (-not $current -or
            [string]$current.ProxyMode -ne 'direct' -or
            [int]$current.QuicAllowed -ne 0) {
            continue
        }
        $previous = if ($browserPolicyState) { $browserPolicyState.($policy.Name) } else { $null }
        if ($previous -and $null -ne $previous.proxy_mode) {
            Set-ItemProperty -Path $policy.Path -Name ProxyMode -Value ([string]$previous.proxy_mode)
        } else {
            Remove-ItemProperty -Path $policy.Path -Name ProxyMode -ErrorAction SilentlyContinue
        }
        if ($previous -and $null -ne $previous.quic_allowed) {
            Set-ItemProperty -Path $policy.Path -Name QuicAllowed -Type DWord -Value ([int]$previous.quic_allowed)
        } else {
            Remove-ItemProperty -Path $policy.Path -Name QuicAllowed -ErrorAction SilentlyContinue
        }
        Write-Step ("恢复 " + $policy.Name + " 代理/QUIC 策略")
    } catch {
        Add-CleanupError ("恢复 " + $policy.Name + " 代理策略") $_
    }
}

if (-not $KeepFiles) {
    foreach ($directory in $installDirs) {
        if (-not (Test-Path -LiteralPath $directory)) { continue }
        $leaf = Split-Path -Leaf $directory
        $parent = Split-Path -Parent $directory
        if ($leaf -notin @('AgenticGuard', 'com.agenticguard.desktop') -or -not $parent) {
            Add-CleanupError ("拒绝删除非 AgenticGuard 目录 " + $directory) (New-Object Exception('目录安全校验失败'))
            continue
        }
        try {
            Write-Step ("删除目录 " + $directory)
            # The terminal private key deliberately has a restrictive ACL that
            # denies unlink even to an elevated administrator until ownership
            # is taken. This is the exact verified AgenticGuard product root,
            # never a shared or computed parent directory.
            & takeown.exe /F $directory /R /A /D Y | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "takeown 返回 $LASTEXITCODE"
            }
            & icacls.exe $directory /reset /T /C /Q | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "icacls reset 返回 $LASTEXITCODE"
            }
            & icacls.exe $directory /grant '*S-1-5-18:(OI)(CI)F' `
                '*S-1-5-32-544:(OI)(CI)F' /T /C /Q | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "icacls grant 返回 $LASTEXITCODE"
            }
            for ($attempt = 1; $attempt -le 3; $attempt++) {
                if (-not (Test-Path -LiteralPath $directory)) { break }
                Get-ChildItem -LiteralPath $directory -Recurse -Force -ErrorAction SilentlyContinue |
                    ForEach-Object {
                        try { $_.Attributes = $_.Attributes -band (-bnot [IO.FileAttributes]::ReadOnly) } catch { }
                    }
                try {
                    Remove-Item -LiteralPath $directory -Recurse -Force -ErrorAction Stop
                    break
                } catch {
                    if ($attempt -eq 3) { throw }
                    Start-Sleep -Milliseconds (500 * $attempt)
                }
            }
            if (Test-Path -LiteralPath $directory) {
                throw "目录仍存在: $directory"
            }
        } catch {
            Add-CleanupError ("删除目录 " + $directory) $_
        }
    }
    foreach ($temporaryPath in $temporaryProductPaths) {
        if (-not (Test-Path -LiteralPath $temporaryPath)) { continue }
        try {
            Write-Step ("删除临时缓存或日志 " + $temporaryPath)
            Remove-Item -LiteralPath $temporaryPath -Recurse -Force -ErrorAction Stop
        } catch {
            Add-CleanupError ("删除临时缓存或日志 " + $temporaryPath) $_
        }
    }
}

Start-Sleep -Milliseconds 500
$residualTasks = @(Get-AgenticGuardTasks)
$residualServices = @(Get-Service -ErrorAction SilentlyContinue | Where-Object {
    $_.Name -like '*AgenticGuard*' -or $_.DisplayName -like '*AgenticGuard*'
})
$installedDesktop = [IO.Path]::GetFullPath(
    (Join-Path $InstallDir 'desktop\AgenticGuard.exe'))
$residualDesktopProcesses = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
    Where-Object {
        $_.ExecutablePath -and
        [string]::Equals(
            $_.ExecutablePath,
            $installedDesktop,
            [StringComparison]::OrdinalIgnoreCase)
    })
$residualWatchdogs = @(Get-ProductWatchdogProcesses)
$residualProcesses = @(
    @(Get-Process guard -ErrorAction SilentlyContinue) +
    $residualDesktopProcesses +
    $residualWatchdogs
)
$residualDirs = if ($KeepFiles) { @() } else { @($installDirs | Where-Object { Test-Path -LiteralPath $_ }) }
$residualTemporaryPaths = if ($KeepFiles) { @() } else { @(Get-TemporaryProductPaths) }
$residualRegistry = @($registryRoots | Where-Object { Test-Path $_ } | Select-Object -Unique)
$residualRules = @()
try { $residualRules = @(Get-NetFirewallRule -Group 'AgenticGuard' -ErrorAction SilentlyContinue) } catch { }
$residualNodeCA = [Environment]::GetEnvironmentVariable('NODE_EXTRA_CA_CERTS', 'User')
$residualSSLDir = [Environment]::GetEnvironmentVariable('SSL_CERT_DIR', 'User')
$residualSSLFile = [Environment]::GetEnvironmentVariable('SSL_CERT_FILE', 'User')
foreach ($check in @(
    @{ Name = '计划任务'; Items = $residualTasks },
    @{ Name = '服务'; Items = $residualServices },
    @{ Name = 'guard/Desktop/看门狗进程'; Items = $residualProcesses },
    @{ Name = '安装目录'; Items = $residualDirs },
    @{ Name = '临时缓存或日志'; Items = $residualTemporaryPaths },
    @{ Name = '注册表'; Items = $residualRegistry },
    @{ Name = '防火墙规则'; Items = $residualRules },
    @{ Name = 'NODE_EXTRA_CA_CERTS'; Items = @($residualNodeCA | Where-Object {
        $_ -and [string]::Equals($_, $nodeCABundle, [StringComparison]::OrdinalIgnoreCase)
    }) },
    @{ Name = 'SSL_CERT_DIR'; Items = @($residualSSLDir | Where-Object {
        $_ -and (@($_.Split([IO.Path]::PathSeparator)) |
            Where-Object { [string]::Equals($_.Trim(), $sslCertDir, [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0
    }) },
    @{ Name = 'SSL_CERT_FILE'; Items = @($residualSSLFile | Where-Object {
        $_ -and [string]::Equals($_, $nodeCABundle, [StringComparison]::OrdinalIgnoreCase)
    }) }
)) {
    if ($check.Items.Count -gt 0) { [void]$cleanupErrors.Add($check.Name + ' 仍有残留') }
}

if ($cleanupErrors.Count -gt 0) {
    throw ("AgenticGuard 卸载未完全成功：" + ($cleanupErrors -join '; '))
}

Write-Step '所有 AgenticGuard 计划任务、服务、Hook 进程、证书、注册表配置、代理残留和安装目录均已清理。'
Write-Step 'AGENTICGUARD_UNINSTALL_OK'
