[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('start', 'stop', 'status', 'import-credentials')]
    [string]$Action,
    [string]$InstallDir = 'C:\ProgramData\AgenticGuard',
    [int]$ReadyTimeoutSeconds = 30,
    [Parameter(Position = 1)]
    [string]$CAFile = '',
    [Parameter(Position = 2)]
    [string]$MTLSFile = '',
    [switch]$Elevated
)

$ErrorActionPreference = 'Stop'
$guardTask = 'AgenticGuard Guard'
$steerTask = 'AgenticGuard Steer'
$networkSafetyTask = 'AgenticGuard Network Safety'
$guardPath = Join-Path $InstallDir 'guard.exe'
$hookMarker = Join-Path $InstallDir 'hook.disabled'
$healthUrl = 'http://127.0.0.1:18080/healthz'

function Test-Elevated {
    $principal = New-Object Security.Principal.WindowsPrincipal(
        [Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Install-Credentials {
    if (-not $CAFile -or -not $MTLSFile) {
        throw 'CA and mTLS bundle paths are required'
    }
    $CAFile = (Resolve-Path -LiteralPath $CAFile).Path
    $MTLSFile = (Resolve-Path -LiteralPath $MTLSFile).Path
    if (Select-String -LiteralPath $CAFile -Pattern 'PRIVATE KEY' -Quiet) {
        throw 'CA bundle must not contain a private key'
    }
    if (-not (Select-String -LiteralPath $MTLSFile -Pattern 'PRIVATE KEY' -Quiet)) {
        throw 'mTLS bundle contains no client private key'
    }
    $pki = Join-Path $InstallDir 'pki'
    New-Item -ItemType Directory -Force $pki | Out-Null

    $certificates = New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection
    $certificates.Import($CAFile)
    if ($certificates.Count -eq 0) {
        throw 'CA bundle contains no certificate'
    }
    $clientCertificates = New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection
    $clientCertificates.Import($MTLSFile)
    if ($clientCertificates.Count -eq 0) {
        throw 'mTLS bundle contains no client certificate'
    }
    $fingerprintFile = Join-Path $pki 'ca-fingerprints.txt'
    if (Test-Path -LiteralPath $fingerprintFile) {
        foreach ($fingerprint in @(Get-Content -LiteralPath $fingerprintFile | Where-Object { $_ })) {
            certutil -delstore Root $fingerprint | Out-Null
        }
    }

    Copy-Item -LiteralPath $CAFile -Destination (Join-Path $pki 'ca.pem') -Force
    Copy-Item -LiteralPath $MTLSFile -Destination (Join-Path $pki 'mtls.pem') -Force
    foreach ($name in 'transport-ca.crt', 'mitm-ca.crt') {
        Copy-Item -LiteralPath $CAFile -Destination (Join-Path $pki $name) -Force
    }
    foreach ($name in 'guard-client.crt', 'guard-client.key') {
        Copy-Item -LiteralPath $MTLSFile -Destination (Join-Path $pki $name) -Force
    }
    icacls (Join-Path $pki 'guard-client.key') `
        /inheritance:r /grant:r 'SYSTEM:(R)' 'Administrators:(R)' | Out-Null
    certutil -addstore -f Root $CAFile | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'failed to install CA bundle' }
    @($certificates | ForEach-Object { $_.Thumbprint }) |
        Set-Content -LiteralPath $fingerprintFile -Encoding ASCII

    $packageRoot = Join-Path $InstallDir 'app'
    $configPath = Join-Path $packageRoot 'package-config.json'
    if (-not (Test-Path -LiteralPath $configPath)) {
        throw "package configuration is missing: $configPath"
    }
    $config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
    $arguments = @{
        Elevated = $true
        SkipBuild = $true
        Gateway = [string]$config.gateway
        GatewayServerName = [string]$config.gateway_server_name
        AppID = [string]$config.app_id
        PkiDirectory = $pki
        InstallDir = $InstallDir
        # The package bootstrap may already have copied these binaries to the
        # install root. Keep the import path's source and destination distinct;
        # copying WinDivert from the install root onto itself fails fresh
        # certificate installs before Guard tasks can be registered.
        WinDivertDirectory = Join-Path $packageRoot 'bin'
        DesktopExecutable = Join-Path $packageRoot 'bin\desktop\AgenticGuard.exe'
        LogPath = Join-Path $InstallDir 'credential-import.log'
    }
    if ($config.team_id) { $arguments.TeamID = [string]$config.team_id }
    & (Join-Path $packageRoot 'scripts\install-windows.ps1') @arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Guard task setup failed with exit code $LASTEXITCODE"
    }
    Remove-Item -LiteralPath (Join-Path $InstallDir 'credentials.pending') `
        -Force -ErrorAction SilentlyContinue
}

function Test-GuardHealthy {
    try {
        $response = Invoke-WebRequest -Uri $healthUrl -UseBasicParsing -TimeoutSec 1
        return $response.StatusCode -ge 200 -and $response.StatusCode -lt 300
    } catch {
        return $false
    }
}

function Wait-GuardHealthy {
    $deadline = (Get-Date).AddSeconds($ReadyTimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if (Test-GuardHealthy) {
            return
        }
        Start-Sleep -Milliseconds 250
    }
    throw "Guard was not ready within $ReadyTimeoutSeconds seconds"
}

function Set-HookEnabled([bool]$enabled) {
    $hookKey = 'HKCU:\Software\AgenticGuard\Hook'
    if (Test-Path $hookKey) {
        Set-ItemProperty -Path $hookKey -Name 'Enabled' -Type DWord `
            -Value $(if ($enabled) { 1 } else { 0 })
        if (-not $enabled) {
            Set-ItemProperty -Path $hookKey -Name 'InjectChildren' -Type DWord -Value 0
        }
    }
}

function Request-GuardShutdown {
    try {
        $page = (Invoke-WebRequest -Uri 'http://127.0.0.1:18081/' -UseBasicParsing -TimeoutSec 2).Content
        $match = [regex]::Match([string]$page, 'name="guard-ui-token"\s+content="([^"]+)"')
        if (-not $match.Success) {
            throw 'local Guard control token unavailable'
        }
        Invoke-WebRequest -Uri 'http://127.0.0.1:18081/api/shutdown' `
            -Method Post `
            -Headers @{ 'X-AgenticGuard-UI-Token' = $match.Groups[1].Value } `
            -UseBasicParsing `
            -TimeoutSec 3 | Out-Null
        return $true
    } catch {
        return $false
    }
}

function Restore-ManagedSystemProxy {
    $systemProxyGuardPath = Join-Path $InstallDir 'system-proxy-guard.ps1'
    if (-not (Test-Path -LiteralPath $systemProxyGuardPath -PathType Leaf)) {
        return
    }
    & powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden `
        -ExecutionPolicy Bypass -File $systemProxyGuardPath `
        -Action restore -GuardState unhealthy -InstallDir $InstallDir | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "system proxy restore failed with exit code $LASTEXITCODE"
    }
}

function Assert-HighestPrivilege($task, [string]$expectedUser) {
    if ($task.Principal.RunLevel -ne 'Highest') {
        throw "$($task.TaskName) is not running at the Highest level"
    }
    if ($expectedUser -and
        -not [string]::Equals($task.Principal.UserId, $expectedUser, [StringComparison]::OrdinalIgnoreCase)) {
        throw "$($task.TaskName) is not running as $expectedUser"
    }
}

function Ensure-NetworkSafetyTask {
    $safety = Get-ScheduledTask -TaskName $networkSafetyTask -ErrorAction SilentlyContinue
    if (-not $safety) {
        throw "$networkSafetyTask is not installed"
    }
    Assert-HighestPrivilege $safety 'SYSTEM'
    if ($safety.State -eq 'Running') {
        return
    }
    Start-ScheduledTask -TaskName $networkSafetyTask
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
        $safety = Get-ScheduledTask -TaskName $networkSafetyTask -ErrorAction Stop
        if ($safety.State -eq 'Running') {
            return
        }
        Start-Sleep -Milliseconds 250
    }
    throw "$networkSafetyTask did not start"
}

switch ($Action) {
    'import-credentials' {
        if (-not (Test-Elevated)) {
            $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass ' +
                "-File `"$PSCommandPath`" import-credentials `"$CAFile`" `"$MTLSFile`" " +
                "-InstallDir `"$InstallDir`" -Elevated"
            $process = Start-Process -FilePath (Get-Process -Id $PID).Path `
                -ArgumentList $arguments -Verb RunAs -Wait -PassThru
            exit $process.ExitCode
        }
        Install-Credentials
    }
    'start' {
        if (Test-Path -LiteralPath (Join-Path $InstallDir 'credentials.pending')) {
            # Missing platform credentials degrade management connectivity only.
            # Local MITM, WinDivert, asset inventory, UI, and the independent
            # safety watchdog are valid standalone capabilities and must still
            # recover when the user starts Desktop after a prior standalone
            # install or after credentials are removed.
            Write-Output 'CA/mTLS credentials are pending; starting AgenticGuard in standalone mode'
        }
        # Starting Guard without its independent SYSTEM watchdog would leave
        # WinDivert/system-proxy recovery dependent on the process it must
        # protect. Restore the watchdog first for both GUI and headless starts.
        Ensure-NetworkSafetyTask
        $guard = Get-ScheduledTask -TaskName $guardTask -ErrorAction Stop
        Assert-HighestPrivilege $guard 'SYSTEM'
        if ($guard.State -ne 'Running' -and -not (Test-GuardHealthy)) {
            Start-ScheduledTask -TaskName $guardTask
        }
        Wait-GuardHealthy
        $steer = Get-ScheduledTask -TaskName $steerTask -ErrorAction SilentlyContinue
        if ($steer -and $steer.State -ne 'Running') {
            Start-ScheduledTask -TaskName $steerTask
            $steerDeadline = (Get-Date).AddSeconds(10)
            while ((Get-Date) -lt $steerDeadline) {
                $steer = Get-ScheduledTask -TaskName $steerTask -ErrorAction Stop
                if ($steer.State -eq 'Running') {
                    break
                }
                Start-Sleep -Milliseconds 250
            }
            if ($steer.State -ne 'Running') {
                throw 'AgenticGuard Steer did not start'
            }
        }

        # WinDivert is the production ingress. Keep any previously loaded Hook
        # DLL in disabled pass-through mode when Steer is not deployed.
        Set-HookEnabled ([bool]$steer)
        if ($steer) {
            Remove-Item -LiteralPath $hookMarker -Force -ErrorAction SilentlyContinue
        } elseif (-not (Test-Path -LiteralPath $hookMarker)) {
            New-Item -ItemType File -Path $hookMarker | Out-Null
        }
    }
    'stop' {
        Stop-ScheduledTask -TaskName $steerTask -ErrorAction SilentlyContinue
        Set-HookEnabled $false

        # Hooked sandbox processes need a short window to switch to pass-through.
        Start-Sleep -Seconds 6
        if (Test-GuardHealthy -and -not (Request-GuardShutdown)) {
            Write-Warning 'Guard graceful shutdown failed; stopping the scheduled task'
        }
        $stopDeadline = (Get-Date).AddSeconds(12)
        while ((Get-Date) -lt $stopDeadline -and (Test-GuardHealthy)) {
            Start-Sleep -Milliseconds 250
        }
        Stop-ScheduledTask -TaskName $guardTask -ErrorAction SilentlyContinue
        Get-CimInstance Win32_Process |
            Where-Object {
                $_.ExecutablePath -and
                [string]::Equals(
                    $_.ExecutablePath, $guardPath,
                    [StringComparison]::OrdinalIgnoreCase)
            } |
            ForEach-Object {
                Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
            }
        if (Test-GuardHealthy) {
            throw 'Guard is still listening'
        }

        # Do not leave applications pointed at the now-closed Guard listener
        # while waiting for the independent watchdog's next polling cycle.
        # The restore action preserves an explicit user override and only
        # restores a proxy handoff that this installation still owns.
        Restore-ManagedSystemProxy
    }
    'status' {
        if (-not (Test-GuardHealthy)) {
            exit 1
        }
        Ensure-NetworkSafetyTask
        $guard = Get-ScheduledTask -TaskName $guardTask -ErrorAction Stop
        Assert-HighestPrivilege $guard 'SYSTEM'
        if ($guard.State -ne 'Running') {
            exit 1
        }
        $steer = Get-ScheduledTask -TaskName $steerTask -ErrorAction SilentlyContinue
        if ($steer -and $steer.State -ne 'Running') {
            exit 1
        }
    }
}
