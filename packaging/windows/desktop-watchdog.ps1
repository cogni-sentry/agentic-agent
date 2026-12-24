[CmdletBinding()]
param(
    [string]$InstallDir = 'C:\ProgramData\AgenticGuard'
)

$ErrorActionPreference = 'SilentlyContinue'
$desktopPath = Join-Path $InstallDir 'desktop\AgenticGuard.exe'
$watchdogLog = Join-Path $InstallDir 'desktop-watchdog.log'
$missingSince = $null
$absenceGrace = [TimeSpan]::FromSeconds(5)
$restartBackoff = [TimeSpan]::FromSeconds(30)
$lastRestartAt = [DateTime]::MinValue

while ($true) {
    $running = @(Get-CimInstance Win32_Process | Where-Object {
        $_.ExecutablePath -and
        [string]::Equals($_.ExecutablePath, $desktopPath, [StringComparison]::OrdinalIgnoreCase)
    })
    if ($running.Count -eq 0) {
        $now = Get-Date
        if ($null -eq $missingSince) {
            $missingSince = $now
        } elseif ($now - $missingSince -ge $absenceGrace -and
            ($lastRestartAt -eq [DateTime]::MinValue -or
                $now - $lastRestartAt -ge $restartBackoff)) {
            # Desktop is the required interactive console. Recover it without
            # weakening Guard or its independent Network Safety watchdog.
            $lastRestartAt = $now
            Start-Process -FilePath $desktopPath `
                -WorkingDirectory (Split-Path -Parent $desktopPath)
            Add-Content -LiteralPath $watchdogLog -Encoding UTF8 -Value (
                '{0} Desktop was absent for at least {1}; restart requested' -f
                $now.ToUniversalTime().ToString('o'), $absenceGrace)
            $missingSince = $null
        }
    } else {
        $missingSince = $null
    }
    Start-Sleep -Milliseconds 250
}
