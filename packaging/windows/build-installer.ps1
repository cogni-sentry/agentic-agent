[CmdletBinding()]
param(
    [string]$Version = '',
    [string]$Gateway = 'gateway.example:8443',
    [string]$GatewayServerName = 'gateway',
    [string]$AppID = 'com.example.agent',
    [string]$TeamID = '',
    [string]$WinDivertDirectory = '',
    [string]$NetworkInterceptPorts = '1:65535',
    [string]$NetworkInterceptHosts = 'any',
    [bool]$NetworkIntercept = $true,
    [string]$DesktopExecutable = '',
    [string]$CredentialPackage = '',
    [string]$OutputDirectory = '',
    [string]$MakeNsisExecutable = '',
    [string]$SigningCertificateThumbprint = '',
    [string]$TimestampServer = ''
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (-not $Version) {
    $Version = (Get-Content -LiteralPath (Join-Path $root 'packaging\macos\VERSION') -Raw).Trim()
}
if (-not $OutputDirectory) {
    $OutputDirectory = Join-Path $root 'dist'
}
$OutputDirectory = [System.IO.Path]::GetFullPath($OutputDirectory)
if (-not (Test-Path -LiteralPath $OutputDirectory)) {
    New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
}

if (-not $IsWindows -and $env:OS -ne 'Windows_NT') {
    throw 'Windows installers must be built on Windows because Desktop and NSIS are native'
}
$go = Get-Command go -ErrorAction Stop
$npm = Get-Command npm -ErrorAction Stop
if (-not $WinDivertDirectory) {
    $WinDivertDirectory = $env:AGENTICGUARD_WINDIVERT_DIR
}
if (-not $WinDivertDirectory) {
    foreach ($candidate in @(
        (Join-Path $root 'bin'),
        (Join-Path $root 'WinDivert'),
        (Join-Path $root '.gotmp\windivert')
    )) {
        if (Test-Path -LiteralPath (Join-Path $candidate 'WinDivert.dll') -PathType Leaf) {
            $WinDivertDirectory = $candidate
            break
        }
    }
}
if (-not $WinDivertDirectory) {
    $preparedWinDivert = Join-Path $root '.gotmp\windivert'
    Write-Host '[package] Preparing pinned WinDivert 2.2.2 runtime'
    & (Join-Path $root 'scripts\prepare-windivert.ps1') `
        -OutputDirectory $preparedWinDivert
    $WinDivertDirectory = $preparedWinDivert
}
if (-not (Test-Path -LiteralPath $WinDivertDirectory -PathType Container)) {
    throw 'WinDivert directory does not exist; pass -WinDivertDirectory or set AGENTICGUARD_WINDIVERT_DIR'
}
$WinDivertDirectory = (Resolve-Path -LiteralPath $WinDivertDirectory).Path
$WinDivertRuntimeFiles = @('WinDivert.dll', 'WinDivert64.sys')
foreach ($name in $WinDivertRuntimeFiles) {
    $path = Join-Path $WinDivertDirectory $name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "WinDivert runtime file is required: $path"
    }
}

if (-not $CredentialPackage) {
    $CredentialPackage = $env:AGENTICGUARD_CREDENTIAL_PACKAGE
}
if ($CredentialPackage) {
    if (-not (Test-Path -LiteralPath $CredentialPackage -PathType Leaf)) {
        throw "Credential package is required as a file: $CredentialPackage"
    }
    $CredentialPackage = (Resolve-Path -LiteralPath $CredentialPackage).Path
    $packageBytes = [System.IO.File]::ReadAllBytes($CredentialPackage)
    $magic = "AGCRED1`n"
    if ($packageBytes.Length -lt $magic.Length -or
        [System.Text.Encoding]::ASCII.GetString(
            $packageBytes, 0, $magic.Length) -ne $magic) {
        throw "Credential package is not an AgenticGuard .agcred file: $CredentialPackage"
    }
    if ($packageBytes.Length -gt 4MB) {
        throw "Credential package exceeds the 4 MiB limit: $CredentialPackage"
    }
}

if (-not $DesktopExecutable) {
    if (-not (Test-Path -LiteralPath (Join-Path $root 'desktop\node_modules'))) {
        Push-Location (Join-Path $root 'desktop')
        try {
            & $npm.Source ci --no-audit --no-fund
            if ($LASTEXITCODE -ne 0) { throw "desktop dependency install failed: $LASTEXITCODE" }
        } finally {
            Pop-Location
        }
    }
    & (Join-Path $root 'scripts\build-desktop-windows.ps1') -SkipInstall
    if ($LASTEXITCODE -ne 0) { throw "desktop build failed: $LASTEXITCODE" }
}
if (-not $DesktopExecutable) {
    foreach ($candidate in @(
        (Join-Path $root 'desktop\src-tauri\target\release\AgenticGuard.exe'),
        (Join-Path $root 'desktop\src-tauri\target\release\agenticguard-desktop.exe')
    )) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            $DesktopExecutable = $candidate
            break
        }
    }
}
if (-not $DesktopExecutable -or
    -not (Test-Path -LiteralPath $DesktopExecutable -PathType Leaf)) {
    throw 'AgenticGuard Desktop executable was not produced'
}
$DesktopExecutable = (Resolve-Path -LiteralPath $DesktopExecutable).Path

if (-not $MakeNsisExecutable) {
    $MakeNsisExecutable = $env:AGENTICGUARD_MAKENSIS
}
if (-not $MakeNsisExecutable) {
    $command = Get-Command makensis.exe -ErrorAction SilentlyContinue
    if ($command) { $MakeNsisExecutable = $command.Source }
}
if (-not $MakeNsisExecutable -and
    (Test-Path -LiteralPath 'C:\Program Files (x86)\NSIS\makensis.exe')) {
    $MakeNsisExecutable = 'C:\Program Files (x86)\NSIS\makensis.exe'
}
if (-not $MakeNsisExecutable -or
    -not (Test-Path -LiteralPath $MakeNsisExecutable -PathType Leaf)) {
    throw 'NSIS is required; install it with: winget install NSIS.NSIS'
}
$MakeNsisExecutable = (Resolve-Path -LiteralPath $MakeNsisExecutable).Path

if (-not $SigningCertificateThumbprint) {
    $SigningCertificateThumbprint = $env:AGENTICGUARD_WINDOWS_SIGNING_THUMBPRINT
}
if (-not $TimestampServer) {
    $TimestampServer = $env:AGENTICGUARD_WINDOWS_SIGNING_TIMESTAMP
}
if (-not $TimestampServer) {
    $TimestampServer = 'http://timestamp.digicert.com'
}
$SignToolPath = ''
if ($SigningCertificateThumbprint) {
    $SigningCertificateThumbprint = $SigningCertificateThumbprint.Replace(' ', '').ToUpperInvariant()
    if ($SigningCertificateThumbprint -notmatch '^[0-9A-F]{40}$') {
        throw 'Windows signing certificate thumbprint must be a SHA-1 thumbprint'
    }
    $signingCertificate = Get-Item `
        -LiteralPath "Cert:\CurrentUser\My\$SigningCertificateThumbprint" `
        -ErrorAction SilentlyContinue
    if (-not $signingCertificate -or -not $signingCertificate.HasPrivateKey) {
        throw "Windows signing certificate with private key was not found: $SigningCertificateThumbprint"
    }

    if ($env:AGENTICGUARD_SIGNTOOL) {
        $SignToolPath = $env:AGENTICGUARD_SIGNTOOL
    } else {
        $signToolCommand = Get-Command signtool.exe -ErrorAction SilentlyContinue
        if ($signToolCommand) {
            $SignToolPath = $signToolCommand.Source
        }
    }
    if (-not $SignToolPath) {
        $kitsRoot = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
        if (Test-Path -LiteralPath $kitsRoot -PathType Container) {
            foreach ($kit in (Get-ChildItem -LiteralPath $kitsRoot -Directory |
                    Sort-Object Name -Descending)) {
                $candidate = Join-Path $kit.FullName 'x64\signtool.exe'
                if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                    $SignToolPath = $candidate
                    break
                }
            }
        }
    }
    if (-not $SignToolPath -or -not (Test-Path -LiteralPath $SignToolPath -PathType Leaf)) {
        throw 'signtool.exe is required when Windows installer signing is enabled'
    }
    $SignToolPath = (Resolve-Path -LiteralPath $SignToolPath).Path
}

function Invoke-AgenticGuardSign {
    param([Parameter(Mandatory = $true)][string]$Path)

    if (-not $SignToolPath) {
        return
    }
    Write-Host "[package] Signing $(Split-Path -Leaf $Path)"
    & $SignToolPath sign /sha1 $SigningCertificateThumbprint /fd SHA256 `
        /tr $TimestampServer /td SHA256 $Path
    if ($LASTEXITCODE -ne 0) {
        throw "signtool sign failed for ${Path}: $LASTEXITCODE"
    }
    & $SignToolPath verify /pa /q $Path
    if ($LASTEXITCODE -ne 0) {
        throw "signtool verify failed for ${Path}: $LASTEXITCODE"
    }
}

$stage = Join-Path $root '.gotmp\windows-package-stage'
if (Test-Path -LiteralPath $stage) {
    Remove-Item -LiteralPath $stage -Recurse -Force
}
foreach ($directory in @(
    (Join-Path $stage 'bin\desktop'),
    (Join-Path $stage 'scripts'),
    (Join-Path $stage 'packaging\windows'),
    (Join-Path $stage 'credentials')
)) {
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
}

$node = Get-Command node -ErrorAction Stop
& $node.Source (Join-Path $root 'scripts\sync-desktop-web.mjs')
if ($LASTEXITCODE -ne 0) { throw "shared web console sync failed: $LASTEXITCODE" }

Write-Host '[package] Building guard.exe'
Push-Location $root
try {
    & $go.Source build -trimpath -ldflags "-s -w -X main.Version=$Version" `
        -o (Join-Path $stage 'bin\guard.exe') .\guard
    if ($LASTEXITCODE -ne 0) { throw "guard build failed: $LASTEXITCODE" }
} finally {
    Pop-Location
}

Copy-Item -LiteralPath $DesktopExecutable `
    -Destination (Join-Path $stage 'bin\desktop\AgenticGuard.exe') -Force
Invoke-AgenticGuardSign (Join-Path $stage 'bin\guard.exe')
Invoke-AgenticGuardSign (Join-Path $stage 'bin\desktop\AgenticGuard.exe')
foreach ($name in $WinDivertRuntimeFiles) {
    Copy-Item -LiteralPath (Join-Path $WinDivertDirectory $name) `
        -Destination (Join-Path $stage "bin\$name") -Force
}
$WinDivertLicense = Join-Path $WinDivertDirectory 'WinDivert-LICENSE.txt'
if (Test-Path -LiteralPath $WinDivertLicense -PathType Leaf) {
    Copy-Item -LiteralPath $WinDivertLicense `
        -Destination (Join-Path $stage 'bin\WinDivert-LICENSE.txt') -Force
}
foreach ($file in @(
    'install-windows.ps1',
    'deploy-windows.ps1',
    'deploy-windows-repair.ps1',
    'uninstall-windows.ps1',
    'undeploy-windows.ps1'
)) {
    Copy-Item -LiteralPath (Join-Path $root "scripts\$file") `
        -Destination (Join-Path $stage "scripts\$file") -Force
}
foreach ($file in @('agenticguard-control.ps1', 'desktop-watchdog.ps1', 'network-safety.ps1', 'system-proxy-guard.ps1')) {
    Copy-Item -LiteralPath (Join-Path $root "packaging\windows\$file") `
        -Destination (Join-Path $stage "packaging\windows\$file") -Force
}
Copy-Item -LiteralPath (Join-Path $root 'packaging\windows\install-package.ps1') `
    -Destination (Join-Path $stage 'packaging\windows\install-package.ps1') -Force
Copy-Item -LiteralPath (Join-Path $root 'packaging\windows\uninstall-package.ps1') `
    -Destination (Join-Path $stage 'packaging\windows\uninstall-package.ps1') -Force
if ($CredentialPackage) {
    Copy-Item -LiteralPath $CredentialPackage `
        -Destination (Join-Path $stage 'credentials\terminal.agcred') -Force
}

$config = [ordered]@{
    version = $Version
    gateway = $Gateway
    gateway_server_name = $GatewayServerName
    app_id = $AppID
    team_id = $TeamID
    network_intercept = $NetworkIntercept
    network_intercept_ports = $NetworkInterceptPorts
    network_intercept_hosts = $NetworkInterceptHosts
}
$config | ConvertTo-Json | Set-Content `
    -LiteralPath (Join-Path $stage 'package-config.json') -Encoding UTF8

$template = [System.IO.File]::ReadAllText(
    (Join-Path $root 'packaging\windows\installer.nsi.in'),
    [System.Text.Encoding]::UTF8)
$outputFile = Join-Path $OutputDirectory "AgenticGuard-$Version-windows-x64-setup.exe"
$iconFile = Join-Path $root 'desktop\src-tauri\icons\icon.ico'
$generated = $template.Replace('@VERSION@', $Version)
$generated = $generated.Replace('@SOURCE_DIR@', $stage)
$generated = $generated.Replace('@OUTPUT_FILE@', $outputFile)
$generated = $generated.Replace('@ICON_FILE@', $iconFile)
$generated = $generated.Replace(
    '@HAS_CREDENTIAL_PACKAGE@',
    $(if ($CredentialPackage) { '1' } else { '0' }))
$generatedPath = Join-Path $root '.gotmp\agenticguard-installer.nsi'
Set-Content -LiteralPath $generatedPath -Value $generated -Encoding UTF8

Write-Host '[package] Building one-click NSIS installer'
& $MakeNsisExecutable /V4 /INPUTCHARSET UTF8 $generatedPath
if ($LASTEXITCODE -ne 0) { throw "NSIS failed: $LASTEXITCODE" }
if (-not (Test-Path -LiteralPath $outputFile -PathType Leaf)) {
    throw "installer was not produced: $outputFile"
}
Invoke-AgenticGuardSign $outputFile

$hash = (Get-FileHash -LiteralPath $outputFile -Algorithm SHA256).Hash.ToLowerInvariant()
$hashFile = "$outputFile.sha256"
"$hash  $(Split-Path -Leaf $outputFile)" | Set-Content -LiteralPath $hashFile -Encoding ASCII
Write-Host "Installer: $outputFile"
Write-Host "SHA256: $hash"
Write-Host 'Components: guard, desktop, WinDivert, PKI, lifecycle control'
if ($CredentialPackage) {
    Write-Host 'Credential package: embedded; the installer will prompt only for the distribution password'
} else {
    Write-Host 'Credential package: not embedded; credentials must be imported from Desktop after installation'
}
