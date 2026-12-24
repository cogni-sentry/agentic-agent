# Stops Guard and Steer without asking for UAC again. Hooked processes switch
# to pass-through before Guard exits.

[CmdletBinding()]
param(
    [string]$InstallDir = 'C:\ProgramData\AgenticGuard'
)

$ErrorActionPreference = 'Stop'
$control = Join-Path $InstallDir 'agenticguard-control.ps1'
if (-not (Test-Path -LiteralPath $control)) {
    throw "缺少生命周期控制器：$control；请先完成安装"
}

& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass `
    -File $control stop -InstallDir $InstallDir
if ($LASTEXITCODE -ne 0) {
    throw "AgenticGuard 停止失败（exit $LASTEXITCODE）"
}
Write-Host 'AGENTICGUARD_STOP_OK'
