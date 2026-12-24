param(
    [string]$Gateway = 'gateway.example:8443',
    [string]$GatewayServerName = 'gateway',
    [string]$AppID = 'com.example.agent',
    [string]$TeamID = '',
    [string]$TerminalID = '',
    [string]$PkiDirectory = '',
    [string]$InstallDir = 'C:\ProgramData\AgenticGuard',
    [ValidateRange(0.1, 10.0)]
    [double]$AssetCPUBudget = 10.0,
    [long]$DBMaxBytes = 1073741824,
    [string]$DBRetention = '168h',
    [int]$DBRetainSessions = 0,
    [string]$WinDivertDirectory = '',
    [string]$DesktopExecutable = '',
    [switch]$SkipDesktop,
    [switch]$SkipCA,
    [switch]$UseLegacySteer,
    [bool]$NetworkIntercept = $true,
    [string]$NetworkInterceptPorts = '1:65535',
    [string]$NetworkInterceptHosts = 'any'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$log = Join-Path $root 'deploy-repair.log'

# Never stop any process until we know this invocation can complete the repair.
# The previous order killed the user's Steer, then failed while trying to stop
# the protected SYSTEM guard, leaving the machine half-managed.
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw '需要管理员权限：请从管理员 PowerShell 运行 deploy-windows-repair.ps1'
}

$deployArguments = @{
    Gateway = $Gateway
    GatewayServerName = $GatewayServerName
    AppID = $AppID
    InstallDir = $InstallDir
    AssetCPUBudget = $AssetCPUBudget
    DBMaxBytes = $DBMaxBytes
    DBRetention = $DBRetention
    DBRetainSessions = $DBRetainSessions
    WinDivertDirectory = $WinDivertDirectory
    UseLegacySteer = [bool]$UseLegacySteer
    Force = $true
    SkipCA = [bool]$SkipCA
    SkipDesktop = [bool]$SkipDesktop
    NetworkIntercept = $NetworkIntercept
    NetworkInterceptPorts = $NetworkInterceptPorts
    NetworkInterceptHosts = $NetworkInterceptHosts
}
if ($DesktopExecutable) { $deployArguments.DesktopExecutable = $DesktopExecutable }
if ($TeamID) { $deployArguments.TeamID = $TeamID }
if ($TerminalID) { $deployArguments.TerminalID = $TerminalID }
if ($PkiDirectory) { $deployArguments.PkiDirectory = $PkiDirectory }

# Validate paths, certificates, DLLs and the deploy plan before stopping services.
& (Join-Path $root 'scripts\deploy-windows.ps1') @deployArguments -DryRun

Start-Transcript -Path $log -Force | Out-Null
try {
    # Suppress the desktop-exit watchdog before closing the UI. Otherwise its
    # normal lifecycle stop races the repair deployment and can shut down the
    # freshly started Guard task.
    Stop-ScheduledTask -TaskName 'AgenticGuard Desktop Watchdog' -ErrorAction SilentlyContinue
    $desktop = Get-Process AgenticGuard -ErrorAction SilentlyContinue
    if ($desktop) {
        foreach ($process in @($desktop)) {
            try { [void]$process.CloseMainWindow() } catch { }
        }
        $deadline = (Get-Date).AddSeconds(20)
        while ((Get-Process AgenticGuard -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) {
            Start-Sleep -Milliseconds 250
        }
        Get-Process AgenticGuard -ErrorAction SilentlyContinue | Stop-Process -Force
    }
    Stop-ScheduledTask -TaskName 'AgenticGuard Steer' -ErrorAction SilentlyContinue
    $hookDisabledMarker = Join-Path $InstallDir 'hook.disabled'
    New-Item -ItemType File -Path $hookDisabledMarker -Force | Out-Null
    if (Test-Path 'HKCU:\Software\AgenticGuard\Hook') {
        Set-ItemProperty -Path 'HKCU:\Software\AgenticGuard\Hook' -Name 'Enabled' -Type DWord -Value 0
        Set-ItemProperty -Path 'HKCU:\Software\AgenticGuard\Hook' -Name 'InjectChildren' -Type DWord -Value 0
    }
    # Sandboxed injected helpers refresh the file-based fuse every five seconds.
    Start-Sleep -Seconds 6
    Stop-ScheduledTask -TaskName 'AgenticGuard Guard' -ErrorAction SilentlyContinue
    Get-Process guard -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep -Seconds 2
    foreach ($stale in 'guard-state.json', 'guard.sock') {
        $path = Join-Path $InstallDir $stale
        if (Test-Path -LiteralPath $path) {
            Remove-Item -LiteralPath $path -Force
        }
    }
    & (Join-Path $root 'scripts\deploy-windows.ps1') @deployArguments
    if ($UseLegacySteer) {
        Start-ScheduledTask -TaskName 'AgenticGuard Steer'
    } else {
        Unregister-ScheduledTask -TaskName 'AgenticGuard Steer' -Confirm:$false -ErrorAction SilentlyContinue
    }
    Start-Sleep -Seconds 8
    $taskNames = @('AgenticGuard Guard')
    if ($UseLegacySteer) { $taskNames += 'AgenticGuard Steer' }
    $tasks = @(Get-ScheduledTask -TaskName $taskNames -ErrorAction SilentlyContinue)
    $tasks | Select-Object TaskName, State, @{n='UserId';e={$_.Principal.UserId}} | Format-Table -AutoSize
    if ($tasks.Count -ne $taskNames.Count) { throw 'scheduled tasks missing' }
    Write-Host 'AGENTICGUARD_REPAIR_OK'
}
catch {
    Write-Warning ("repair failed: " + $_.Exception.Message)
    # A failed deployment must not leave the installed Guard stopped.
    foreach ($taskName in 'AgenticGuard Guard') {
        $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        if ($task) {
            try { Start-ScheduledTask -TaskName $taskName -ErrorAction Stop } catch {
                Write-Warning ("restart $taskName failed: " + $_.Exception.Message)
            }
        }
    }
    throw
}
finally {
    Stop-Transcript | Out-Null
}
