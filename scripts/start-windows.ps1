# Starts the installed Guard and Steer tasks without asking for UAC again.

[CmdletBinding()]
param(
    [string]$InstallDir = 'C:\ProgramData\AgenticGuard',
    [int]$ReadyTimeoutSeconds = 30
)

$ErrorActionPreference = 'Stop'
$control = Join-Path $InstallDir 'agenticguard-control.ps1'
if (-not (Test-Path -LiteralPath $control)) {
    throw "缺少生命周期控制器：$control；请先完成安装"
}

& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass `
    -File $control start -InstallDir $InstallDir -ReadyTimeoutSeconds $ReadyTimeoutSeconds
if ($LASTEXITCODE -ne 0) {
    throw "AgenticGuard 启动失败（exit $LASTEXITCODE）"
}
Write-Host 'AGENTICGUARD_START_OK'
