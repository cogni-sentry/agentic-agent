[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$principal = [Security.Principal.WindowsPrincipal](
    [Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Windows Sysmon E2E requires an elevated Administrator or SYSTEM shell.'
}
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$logDirectory = Join-Path $root '.gotmp'
New-Item -ItemType Directory -Force $logDirectory | Out-Null
$logPath = Join-Path $logDirectory 'sysmon-runtime-e2e.log'
$env:AGENTICGUARD_SYSMON_E2E = '1'
Push-Location $root
try {
    & go test ./internal/sysmon `
        -run 'TestWindowsSysmonEventSourceE2E|TestFullSysmonRuntimePipelineE2E' `
        -v -count=1 2>&1 | Tee-Object -FilePath $logPath
    if ($LASTEXITCODE -ne 0) {
        throw "Windows Sysmon E2E failed with exit code $LASTEXITCODE"
    }
} finally {
    Pop-Location
}
