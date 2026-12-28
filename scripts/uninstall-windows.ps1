# AgenticGuard Windows one-click complete uninstaller.
#
# Requests UAC elevation, removes every AgenticGuard task/process/reg/cert/data
# residue, then verifies that the installed product is gone.

[CmdletBinding()]
param(
    [string]$InstallDir = 'C:\ProgramData\AgenticGuard',
    [string]$PkiDirectory = '',
    [switch]$KeepFiles,
    [switch]$KeepCA,
    [switch]$KeepSteerTask,
    [switch]$DryRun,
    [switch]$Elevated,
    [string]$LogPath = ''
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
if (-not $PkiDirectory) { $PkiDirectory = Join-Path $root 'gateway-pki' }

function Test-Elevated {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Quote-Argument([string]$value) {
    if ($value -match '[\s"]') {
        return '"' + $value.Replace('"', '\"') + '"'
    }
    return $value
}

$arguments = @{
    InstallDir = $InstallDir
    PkiDirectory = $PkiDirectory
    KeepFiles = [bool]$KeepFiles
    KeepCA = [bool]$KeepCA
    KeepSteerTask = [bool]$KeepSteerTask
}

if ($DryRun) {
    & (Join-Path $root 'scripts\undeploy-windows.ps1') @arguments -Yes -DryRun
    return
}

if (-not (Test-Elevated)) {
    Write-Host '[uninstall] 请求管理员权限（Windows UAC）'
    $argumentList = @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass',
        '-File', $PSCommandPath,
        '-Elevated',
        '-LogPath', $(if ($LogPath) { $LogPath } else { Join-Path $root 'uninstall-windows.log' }),
        '-InstallDir', $InstallDir,
        '-PkiDirectory', $PkiDirectory
    )
    if ($KeepFiles) { $argumentList += '-KeepFiles' }
    if ($KeepCA) { $argumentList += '-KeepCA' }
    if ($KeepSteerTask) { $argumentList += '-KeepSteerTask' }
    $argumentLine = ($argumentList | ForEach-Object { Quote-Argument $_ }) -join ' '
    try {
        $process = Start-Process -FilePath (Get-Process -Id $PID).Path `
            -ArgumentList $argumentLine -Verb RunAs -Wait -PassThru
    } catch {
        throw '管理员授权被取消或失败，卸载未执行'
    }
    $effectiveLog = if ($LogPath) { $LogPath } else { Join-Path $root 'uninstall-windows.log' }
    if (Test-Path -LiteralPath $effectiveLog) {
        Write-Host ("[uninstall] 提权卸载日志：" + $effectiveLog)
        Get-Content -LiteralPath $effectiveLog -Tail 120
    }
    if ($process.ExitCode -ne 0) {
        Write-Error ("卸载失败（exit " + $process.ExitCode + "），请查看 " + $effectiveLog)
    } else {
        Write-Host 'AGENTICGUARD_UNINSTALL_OK'
    }
    exit $process.ExitCode
}

if (-not $LogPath) { $LogPath = Join-Path $root 'uninstall-windows.log' }
Start-Transcript -Path $LogPath -Force | Out-Null
try {
    & (Join-Path $root 'scripts\undeploy-windows.ps1') @arguments -Yes
    Write-Host 'AGENTICGUARD_UNINSTALL_OK'
} catch {
    $failureLine = if ($_.InvocationInfo) {
        [string]$_.InvocationInfo.ScriptLineNumber
    } else {
        '?'
    }
    Write-Host (
        '[uninstall] 失败：' + $_.Exception.Message +
        '（行 ' + $failureLine + '）')
    throw
} finally {
    Stop-Transcript | Out-Null
}
