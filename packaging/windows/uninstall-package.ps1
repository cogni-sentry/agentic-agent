[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$InstallRoot,
    [string]$LogPath = ''
)

$ErrorActionPreference = 'Stop'
$packageRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (-not $LogPath) {
    $LogPath = Join-Path $InstallRoot 'uninstall-package.log'
}

# Remove Sysmon only when the installed service points at the AgenticGuard
# managed copy. A pre-existing system or third-party Sysmon installation is
# intentionally left untouched.
$managedSysmonDirectories = @(
    (Join-Path $InstallRoot 'plugins\runtime\sysmon'),
    (Join-Path $InstallRoot 'sysmon')
)
foreach ($managedSysmonDirectory in $managedSysmonDirectories) {
    $managedSysmon = Join-Path $managedSysmonDirectory 'Sysmon64.exe'
    if (-not (Test-Path -LiteralPath $managedSysmon -PathType Leaf)) {
        continue
    }
    try {
        $managedServices = Get-CimInstance Win32_Service -ErrorAction Stop |
            Where-Object {
                $_.Name -match '^sysmon(64a?)?$' -and
                $_.PathName -and
                $_.PathName.IndexOf(
                    $managedSysmonDirectory,
                    [StringComparison]::OrdinalIgnoreCase) -ge 0
            }
        foreach ($service in $managedServices) {
            & $managedSysmon -u force | Out-Null
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "managed Sysmon uninstall returned $LASTEXITCODE for $($service.Name)"
            }
        }
        if (Test-Path -LiteralPath $managedSysmonDirectory) {
            Remove-Item -LiteralPath $managedSysmonDirectory -Recurse -Force
        }
    } catch {
        Write-Warning ("could not remove managed Sysmon: " + $_.Exception.Message)
    }
}

# The transcript cannot live under InstallRoot: it keeps the log file open and
# prevents the verified zero-residue directory removal. Keep it in TEMP while
# the uninstall is running, surface it on failure, and remove it on success.
$effectiveLogPath = Join-Path ([IO.Path]::GetTempPath()) (
    'AgenticGuard-uninstall-' + [guid]::NewGuid().ToString('N') + '.log')
try {
    & (Join-Path $packageRoot 'scripts\uninstall-windows.ps1') `
        -Elevated `
        -InstallDir $InstallRoot `
        -PkiDirectory (Join-Path $packageRoot 'gateway-pki') `
        -LogPath $effectiveLogPath
} catch {
    $failureDetail = if ($_.Exception) {
        $_.Exception.Message
    } else {
        [string]$_
    }
    if (Test-Path -LiteralPath $effectiveLogPath) {
        Add-Content -LiteralPath $effectiveLogPath -Encoding UTF8 -Value (
            '[uninstall-package] failed: ' + $failureDetail)
        Get-Content -LiteralPath $effectiveLogPath -Tail 160 |
            ForEach-Object { Write-Output $_ }
        try {
            $requestedParent = Split-Path -Parent $LogPath
            if ($requestedParent -and
                (Test-Path -LiteralPath $requestedParent -PathType Container)) {
                Copy-Item -LiteralPath $effectiveLogPath -Destination $LogPath -Force
            }
        } catch { }
    } else {
        Write-Output ('[uninstall-package] failed: ' + $failureDetail)
    }
    throw
} finally {
    if (Test-Path -LiteralPath $effectiveLogPath) {
        # The transcript has already been stopped by uninstall-windows.ps1.
        Remove-Item -LiteralPath $effectiveLogPath -Force -ErrorAction SilentlyContinue
    }
}
