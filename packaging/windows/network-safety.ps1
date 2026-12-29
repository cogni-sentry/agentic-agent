[CmdletBinding()]
param(
    [string]$InstallDir = 'C:\ProgramData\AgenticGuard',
    [string]$GuardTaskName = 'AgenticGuard Guard',
    [string]$GuardExecutable = '',
    [int]$FailureThreshold = 3,
    [int]$CooldownSeconds = 30,
    [switch]$Once
)

$ErrorActionPreference = 'Stop'
$guardTask = $GuardTaskName
$failurePath = Join-Path $InstallDir 'network-safety-failures.txt'
$recoveryPath = Join-Path $InstallDir 'network-safety-recovery.json'
$directMarkerPath = Join-Path $InstallDir 'network-safety-direct.txt'
$heartbeatPath = Join-Path $InstallDir 'network-safety-heartbeat.json'
$logPath = Join-Path $InstallDir 'network-safety.log'
$controlStatusUrl = 'http://127.0.0.1:18081/api/control-status'
$healthUrl = 'http://127.0.0.1:18080/healthz'
$guardPath = if ($GuardExecutable) { $GuardExecutable } else { Join-Path $InstallDir 'guard.exe' }
$systemProxyGuardPath = Join-Path $InstallDir 'system-proxy-guard.ps1'
$systemProxyStatePath = Join-Path $InstallDir 'system-proxy-state.json'
$settingsRelativePath = 'Software\Microsoft\Windows\CurrentVersion\Internet Settings'

function Write-SafetyLog([string]$message) {
    $line = (Get-Date).ToUniversalTime().ToString('o') + ' ' + $message
    Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
}

function Get-ConsecutiveFailures {
    if (-not (Test-Path -LiteralPath $failurePath)) {
        return 0
    }
    try {
        return [int]((Get-Content -LiteralPath $failurePath -Raw).Trim())
    } catch {
        return 0
    }
}

function Set-ConsecutiveFailures([int]$value) {
    if ($value -le 0) {
        Remove-Item -LiteralPath $failurePath -Force -ErrorAction SilentlyContinue
        return
    }
    Set-Content -LiteralPath $failurePath -Value ([string]$value) -Encoding ASCII
}

function Test-LocalGuardHealth {
    $client = $null
    try {
        # HttpWebRequest's synchronous timeout is not reliable in Windows
        # PowerShell when the peer is suspended after accepting TCP. A tiny
        # loopback HTTP request gives each phase a hard socket timeout, works
        # without any proxy, and does not depend on the management plane.
        $client = New-Object System.Net.Sockets.TcpClient
        $client.NoDelay = $true
        # Asset metadata scans are intentionally CPU-bounded and can briefly
        # delay a loopback response. Allow one request up to five seconds total;
        # three consecutive failures still open the independent safety circuit.
        $client.SendTimeout = 2500
        $client.ReceiveTimeout = 2500
        $connect = $client.BeginConnect('127.0.0.1', 18080, $null, $null)
        if (-not $connect.AsyncWaitHandle.WaitOne(2500)) {
            return $false
        }
        $client.EndConnect($connect)
        $stream = $client.GetStream()
        $requestText = "GET /healthz HTTP/1.1`r`nHost: 127.0.0.1`r`nConnection: close`r`n`r`n"
        $requestBytes = [System.Text.Encoding]::ASCII.GetBytes($requestText)
        $stream.Write($requestBytes, 0, $requestBytes.Length)
        $buffer = New-Object byte[] 4096
        $responseText = ''
        while ($responseText.Length -lt 8192) {
            $read = $stream.Read($buffer, 0, $buffer.Length)
            if ($read -le 0) { break }
            $responseText += [System.Text.Encoding]::ASCII.GetString($buffer, 0, $read)
        }
        return ($responseText -match '^HTTP/1\.[01] 2\d\d\b' -and
            $responseText -match '"local_ready"\s*:\s*true')
    } catch {
        return $false
    } finally {
        if ($client) {
            $client.Close()
        }
    }
}

function Test-NetworkCaptureReady {
    try {
        $status = Invoke-RestMethod -Uri $controlStatusUrl -TimeoutSec 2
        if ($null -eq $status.network_intercept_ready) {
            return $false
        }
        return [bool]$status.network_intercept_ready
    } catch {
        # If the lightweight status feed is unavailable the process may be
        # wedged with an open WinDivert handle. Keep the conservative path.
        return $true
    }
}

function Stop-BrokenGuard {
    try {
        Stop-ScheduledTask -TaskName $guardTask -ErrorAction SilentlyContinue
    } catch { }
    Get-CimInstance Win32_Process |
        Where-Object {
            $_.ExecutablePath -and
            [string]::Equals(
                $_.ExecutablePath,
                $guardPath,
                [StringComparison]::OrdinalIgnoreCase)
        } |
        ForEach-Object {
            Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
        }
}

function Reconcile-SystemProxy([string]$state) {
    if (-not (Test-Path -LiteralPath $systemProxyGuardPath -PathType Leaf)) {
        return
    }
    try {
        & powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden `
            -ExecutionPolicy Bypass -File $systemProxyGuardPath `
            -Action reconcile -GuardState $state -InstallDir $InstallDir | Out-Null
    } catch {
        Write-SafetyLog ('system proxy reconciliation failed: ' + $_.Exception.Message)
    }
}

function Test-SystemProxyReconcileNeeded([string]$guardState) {
    if (-not (Test-Path -LiteralPath $systemProxyStatePath -PathType Leaf)) {
        return $false
    }
    try {
        $state = Get-Content -LiteralPath $systemProxyStatePath -Raw | ConvertFrom-Json
        if (-not $state.managed -or -not $state.user_sid) {
            return $false
        }
        $key = [Microsoft.Win32.Registry]::Users.OpenSubKey(
            "$($state.user_sid)\$settingsRelativePath",
            $false
        )
        if (-not $key) {
            return $false
        }
        try {
            $rawEnabled = $key.GetValue('ProxyEnable', 0)
            $enabled = if ($null -eq $rawEnabled) { 0 } else { [int]$rawEnabled }
            $server = [string]$key.GetValue('ProxyServer', '')
        } finally {
            $key.Close()
        }
        $guardActive = $enabled -eq 1 -and
            [string]::Equals(
                $server,
                [string]$state.guard_proxy_server,
                [StringComparison]::OrdinalIgnoreCase
            )
        if ($state.active -and -not $guardActive) {
            # A third-party proxy (for example Clash) may restore its endpoint
            # while Guard itself remains healthy. Reconcile the persisted state
            # so it does not keep claiming ownership of a proxy it no longer
            # controls. WinDivert remains the network-wide discovery path.
            return $true
        }
        $originalPresent = $enabled -eq [int]$state.original_proxy_enable -and
            [string]::Equals(
                $server,
                [string]$state.original_proxy_server,
                [StringComparison]::OrdinalIgnoreCase
            )
        return $guardState -eq 'healthy' -and
            -not $state.active -and
            [bool]$state.auto_restore -and
            $originalPresent
    } catch {
        return $false
    }
}

function Write-SafetyHeartbeat {
    $temporary = $heartbeatPath + '.tmp-' + [guid]::NewGuid().ToString('N')
    [ordered]@{
        pid = $PID
        updated_at = (Get-Date).ToUniversalTime().ToString('o')
    } | ConvertTo-Json | Set-Content -LiteralPath $temporary -Encoding UTF8
    if (Test-Path -LiteralPath $heartbeatPath) {
        try {
            [System.IO.File]::Replace(
                $temporary,
                $heartbeatPath,
                [System.Management.Automation.Language.NullString]::Value
            )
        } catch [System.IO.IOException] {
            Move-Item -LiteralPath $temporary -Destination $heartbeatPath -Force
        }
    } else {
        [System.IO.File]::Move($temporary, $heartbeatPath)
    }
}

$lastProxyGuardState = ''
do {
    $localGuardHealthy = $false
    try {
        $task = Get-ScheduledTask -TaskName $guardTask -ErrorAction SilentlyContinue
        if ($task -and $task.State -eq 'Running') {
            # Gateway readiness is deliberately not a network-safety condition.
            # A reachable terminal with local_ready remains healthy while the
            # management plane is unavailable and must not be repeatedly killed.
            # The state-file lease is intentionally not used as a fallback: it
            # can remain fresh for several seconds after a Guard freeze and
            # would delay opening the capture circuit.
            if (Test-LocalGuardHealth) {
                $localGuardHealthy = $true
                Set-ConsecutiveFailures 0
                Remove-Item -LiteralPath $recoveryPath -Force -ErrorAction SilentlyContinue
                Remove-Item -LiteralPath $directMarkerPath -Force -ErrorAction SilentlyContinue
            } elseif (-not (Test-NetworkCaptureReady)) {
                # Gateway loss is not itself a network hazard. WinDivert has
                # already switched to pass-through/direct mode, so keep Guard
                # alive to retry the control plane automatically.
                Set-ConsecutiveFailures 0
                if (-not (Test-Path -LiteralPath $directMarkerPath)) {
                    Write-SafetyLog 'gateway unavailable; direct routing is active, keeping Guard online'
                    Set-Content -LiteralPath $directMarkerPath -Value 'direct' -Encoding ASCII
                }
            } else {
                Remove-Item -LiteralPath $directMarkerPath -Force -ErrorAction SilentlyContinue
                $failures = (Get-ConsecutiveFailures) + 1
                Set-ConsecutiveFailures $failures
                Write-SafetyLog "guard health failure $failures/$FailureThreshold"
                if ($failures -ge $FailureThreshold) {
                    Write-SafetyLog 'opening network safety circuit and stopping Guard'
                    Stop-BrokenGuard
                    Set-ConsecutiveFailures 0
                    [ordered]@{
                        due_at = (Get-Date).ToUniversalTime().AddSeconds($CooldownSeconds).ToString('o')
                    } | ConvertTo-Json | Set-Content -LiteralPath $recoveryPath -Encoding UTF8
                    Write-SafetyLog "network capture closed; direct recovery starts after $CooldownSeconds seconds"
                }
            }
        } elseif (Test-Path -LiteralPath $recoveryPath) {
            try {
                $recovery = Get-Content -LiteralPath $recoveryPath -Raw | ConvertFrom-Json
                if ([DateTimeOffset]::UtcNow -ge [DateTimeOffset]::Parse([string]$recovery.due_at)) {
                    Write-SafetyLog 'cooldown elapsed; restarting Guard for a recovery probe'
                    Start-ScheduledTask -TaskName $guardTask
                    Remove-Item -LiteralPath $recoveryPath -Force -ErrorAction SilentlyContinue
                }
            } catch {
                Remove-Item -LiteralPath $recoveryPath -Force -ErrorAction SilentlyContinue
            }
        }
    } catch {
        Write-SafetyLog ('network safety error: ' + $_.Exception.Message)
    }
    $proxyGuardState = if ($localGuardHealthy) { 'healthy' } else { 'unhealthy' }
    if ($proxyGuardState -ne $lastProxyGuardState -or
        (Test-SystemProxyReconcileNeeded $proxyGuardState)) {
        Reconcile-SystemProxy $proxyGuardState
        $lastProxyGuardState = $proxyGuardState
    }
    try {
        Write-SafetyHeartbeat
    } catch {
        Write-SafetyLog ('write safety heartbeat failed: ' + $_.Exception.Message)
    }
    Start-Sleep -Seconds 3
} while (-not $Once)
