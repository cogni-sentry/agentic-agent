[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Installer,
    [string]$InstallDir = 'C:\ProgramData\AgenticGuard',
    [ValidatePattern('^[0-9a-fA-F]{64}$')]
    [string]$ExpectedSHA256 = '',
    [switch]$ReplaceExisting,
    [switch]$KeepFailedInstall
)

$ErrorActionPreference = 'Stop'
if (-not $IsWindows -and $env:OS -ne 'Windows_NT') {
    throw 'Windows installer mode E2E requires Windows.'
}
$principal = [Security.Principal.WindowsPrincipal](
    [Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Windows installer mode E2E requires an elevated Administrator shell.'
}
if (-not (Test-Path -LiteralPath $Installer -PathType Leaf)) {
    throw "Installer was not found: $Installer"
}
$Installer = (Resolve-Path -LiteralPath $Installer).Path
$InstallDir = [IO.Path]::GetFullPath($InstallDir)
if ($InstallDir -match '\s') {
    throw 'InstallDir must not contain whitespace for unattended NSIS /D= invocation.'
}
if ($ExpectedSHA256) {
    $actualSHA256 = (
        Get-FileHash -LiteralPath $Installer -Algorithm SHA256
    ).Hash.ToLowerInvariant()
    if ($actualSHA256 -ne $ExpectedSHA256.ToLowerInvariant()) {
        throw "Installer SHA-256 mismatch: expected $ExpectedSHA256, got $actualSHA256"
    }
}

$uninstallKey = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\AgenticGuard'

function Get-ProductResidue {
    $residue = New-Object System.Collections.Generic.List[string]
    foreach ($directory in @(
        $InstallDir,
        (Join-Path $env:ProgramData 'AgenticGuard'),
        (Join-Path $env:LOCALAPPDATA 'AgenticGuard'),
        (Join-Path $env:APPDATA 'AgenticGuard'),
        (Join-Path $env:LOCALAPPDATA 'com.agenticguard.desktop')
    ) | Select-Object -Unique) {
        if ($directory -and (Test-Path -LiteralPath $directory)) {
            [void]$residue.Add("directory:$directory")
        }
    }
    foreach ($task in @(Get-ScheduledTask -ErrorAction SilentlyContinue |
            Where-Object TaskName -like 'AgenticGuard*')) {
        [void]$residue.Add("task:$($task.TaskName)")
    }
    foreach ($service in @(Get-Service -ErrorAction SilentlyContinue |
            Where-Object {
                $_.Name -like '*AgenticGuard*' -or
                $_.DisplayName -like '*AgenticGuard*'
            })) {
        [void]$residue.Add("service:$($service.Name)")
    }
    foreach ($process in @(
        Get-Process guard,AgenticGuard -ErrorAction SilentlyContinue
    )) {
        [void]$residue.Add("process:$($process.ProcessName):$($process.Id)")
    }
    foreach ($path in @(
        $uninstallKey,
        'HKCU:\Software\AgenticGuard',
        'HKLM:\Software\AgenticGuard'
    )) {
        if (Test-Path -LiteralPath $path) {
            [void]$residue.Add("registry:$path")
        }
    }
    foreach ($rule in @(Get-NetFirewallRule -Group 'AgenticGuard' `
            -ErrorAction SilentlyContinue)) {
        [void]$residue.Add("firewall:$($rule.Name)")
    }
    foreach ($store in @(
        'Cert:\LocalMachine\Root',
        'Cert:\CurrentUser\Root'
    )) {
        foreach ($certificate in @(Get-ChildItem -LiteralPath $store |
                Where-Object Subject -match '(?i)CN=AgenticGuard MITM Root CA')) {
            [void]$residue.Add(
                "certificate:${store}:$($certificate.Thumbprint)")
        }
    }
    return @($residue | Sort-Object -Unique)
}

function Invoke-InstallerMode {
    param([ValidateSet('INSTALL', 'UNINSTALL')][string]$Mode)

    $arguments = @('/S', "/$Mode", "/D=$InstallDir")
    $process = Start-Process -FilePath $Installer -ArgumentList $arguments `
        -Wait -PassThru
    if ($process.ExitCode -ne 0) {
        throw "Installer /$Mode failed with exit code $($process.ExitCode)"
    }
}

function Wait-ForProductReady {
    $deadline = (Get-Date).AddSeconds(75)
    do {
        try {
            $live = Invoke-RestMethod -Uri 'http://127.0.0.1:18081/livez' `
                -TimeoutSec 3
            if ($live) {
                return
            }
        } catch {
            Start-Sleep -Milliseconds 500
        }
    } while ((Get-Date) -lt $deadline)
    throw 'Installed Guard did not become ready at http://127.0.0.1:18081/livez'
}

$initialResidue = @(Get-ProductResidue)
if ($initialResidue.Count -gt 0) {
    if (-not $ReplaceExisting) {
        throw (
            'Existing AgenticGuard state was found; pass -ReplaceExisting to ' +
            'run the uninstall branch before testing installation: ' +
            ($initialResidue -join ', ')
        )
    }
    Invoke-InstallerMode UNINSTALL
    $resumeResidue = @(Get-ProductResidue)
    if ($resumeResidue.Count -gt 0) {
        throw (
            'Existing AgenticGuard state was not fully removed: ' +
            ($resumeResidue -join ', ')
        )
    }
}

$failure = $null
$installed = $false
try {
    Invoke-InstallerMode INSTALL
    $installed = $true
    foreach ($path in @(
        (Join-Path $InstallDir 'guard.exe'),
        (Join-Path $InstallDir 'WinDivert.dll'),
        (Join-Path $InstallDir 'WinDivert64.sys'),
        (Join-Path $InstallDir 'desktop\AgenticGuard.exe'),
        (Join-Path $InstallDir 'AgenticGuard-Uninstall.exe')
    )) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Installed file is missing: $path"
        }
    }
    if (-not (Test-Path -LiteralPath $uninstallKey)) {
        throw 'Installed product did not register its Windows uninstall entry.'
    }
    $registered = Get-ItemProperty -LiteralPath $uninstallKey
    if ([string]$registered.InstallLocation -ne $InstallDir) {
        throw (
            "Registered install location = $($registered.InstallLocation), " +
            "want $InstallDir"
        )
    }
    $taskNames = @(
        Get-ScheduledTask -ErrorAction SilentlyContinue |
            Where-Object TaskName -like 'AgenticGuard*' |
            Select-Object -ExpandProperty TaskName
    )
    foreach ($expectedTask in @(
        'AgenticGuard Guard',
        'AgenticGuard Network Safety'
    )) {
        if ($taskNames -notcontains $expectedTask) {
            throw "Installed scheduled task is missing: $expectedTask"
        }
    }
    Wait-ForProductReady

    Invoke-InstallerMode UNINSTALL
    $installed = $false
    $residue = @(Get-ProductResidue)
    if ($residue.Count -gt 0) {
        throw (
            'Installer mode uninstall left AgenticGuard residue: ' +
            ($residue -join ', ')
        )
    }
} catch {
    $failure = $_
} finally {
    if ($failure -and $installed -and -not $KeepFailedInstall) {
        try {
            Invoke-InstallerMode UNINSTALL
        } catch {
            Write-Warning (
                'Cleanup after the failed E2E run did not complete: ' +
                $_.Exception.Message
            )
        }
    }
}

if ($failure) {
    throw $failure
}

Write-Output 'WINDOWS_INSTALLER_MODE_E2E_OK'
