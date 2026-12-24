[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$InstallRoot,
    [string]$LogPath = '',
    [string]$CredentialPackage = '',
    [string]$PasswordFile = '',
    [string]$CAFile = '',
    [string]$MTLSFile = '',
    [string]$TerminalID = ''
)

$ErrorActionPreference = 'Stop'
function Test-InstallerElevated {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
if (-not (Test-InstallerElevated)) {
    throw 'AgenticGuard Windows installation requires administrator authorization through UAC'
}
$packageRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$configPath = Join-Path $packageRoot 'package-config.json'
if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
    throw "package configuration is missing: $configPath"
}
$config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
if (-not $LogPath) {
    $LogPath = Join-Path $InstallRoot 'install-package.log'
}
function Write-PackageLog([string]$message) {
    try {
        $parent = Split-Path -Parent $LogPath
        if ($parent -and -not (Test-Path -LiteralPath $parent)) {
            New-Item -ItemType Directory -Path $parent -Force | Out-Null
        }
        Add-Content -LiteralPath $LogPath -Encoding UTF8 -Value (
            '{0} {1}' -f (Get-Date).ToUniversalTime().ToString('o'), $message)
    } catch {
        # Logging must not hide the original installation error.
    }
}
Write-PackageLog (
    '[install-package] input flags: credential_package={0} password_file={1} ca_file={2} mtls_file={3}' -f
    [bool]$CredentialPackage,
    [bool]$PasswordFile,
    [bool]$CAFile,
    [bool]$MTLSFile)
Write-PackageLog '[install-package] phase=preflight platform=windows authorization=elevated'
Write-PackageLog '[install-package] phase=authorize-install platform=windows mechanism=uac-administrator state=complete'
Write-PackageLog '[install-package] phase=deploy platform=windows post_install_authorization=none'
if ($CAFile -or $MTLSFile) {
    if (-not $CAFile -or -not $MTLSFile) {
        throw 'CAFile and MTLSFile must be supplied together'
    }
    if ($CredentialPackage) {
        throw 'CredentialPackage cannot be combined with CAFile/MTLSFile'
    }
    $CAFile = (Resolve-Path -LiteralPath $CAFile).Path
    $MTLSFile = (Resolve-Path -LiteralPath $MTLSFile).Path
    foreach ($path in @($CAFile, $MTLSFile)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "credential bundle is missing: $path"
        }
    }
}

$pkiDirectory = Join-Path $packageRoot 'gateway-pki'
$credentialWorkDirectory = $null

try {
    if ($CredentialPackage) {
        if (-not (Test-Path -LiteralPath $CredentialPackage -PathType Leaf)) {
            throw "credential package is missing: $CredentialPackage"
        }
        if (-not $PasswordFile -or
            -not (Test-Path -LiteralPath $PasswordFile -PathType Leaf)) {
            throw 'the credential package password was not provided'
        }
        $CredentialPackage = (Resolve-Path -LiteralPath $CredentialPackage).Path
        $PasswordFile = (Resolve-Path -LiteralPath $PasswordFile).Path
        $packageBytes = [System.IO.File]::ReadAllBytes($CredentialPackage)
        $magic = "AGCRED1`n"
        if ($packageBytes.Length -lt $magic.Length -or
            [System.Text.Encoding]::ASCII.GetString(
                $packageBytes, 0, $magic.Length) -ne $magic) {
            throw 'the selected file is not an AgenticGuard credential package'
        }
        if ($packageBytes.Length -gt 4MB) {
            throw 'the AgenticGuard credential package exceeds 4 MiB'
        }

        $credentialWorkDirectory = Join-Path ([System.IO.Path]::GetTempPath()) `
            ('agenticguard-credentials-' + [Guid]::NewGuid())
        New-Item -ItemType Directory -Path $credentialWorkDirectory -Force | Out-Null
        $currentUserSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        & icacls.exe $credentialWorkDirectory /inheritance:r `
            /grant:r '*S-1-5-18:(OI)(CI)F' `
            '*S-1-5-32-544:(OI)(CI)F' `
            "*${currentUserSid}:(OI)(CI)F" | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw 'failed to protect the temporary credential directory'
        }

        $passwordBytes = [System.IO.File]::ReadAllBytes($PasswordFile)
        if ($passwordBytes.Length -ge 2 -and
            $passwordBytes[0] -eq 0xFF -and $passwordBytes[1] -eq 0xFE) {
            $password = [System.Text.Encoding]::Unicode.GetString(
                $passwordBytes, 2, $passwordBytes.Length - 2)
        } elseif ($passwordBytes.Length -ge 2 -and
            $passwordBytes[0] -eq 0xFE -and $passwordBytes[1] -eq 0xFF) {
            $password = [System.Text.Encoding]::BigEndianUnicode.GetString(
                $passwordBytes, 2, $passwordBytes.Length - 2)
        } elseif ($passwordBytes.Length -ge 3 -and
            $passwordBytes[0] -eq 0xEF -and
            $passwordBytes[1] -eq 0xBB -and
            $passwordBytes[2] -eq 0xBF) {
            $password = [System.Text.Encoding]::UTF8.GetString(
                $passwordBytes, 3, $passwordBytes.Length - 3)
        } else {
            $password = [System.Text.Encoding]::UTF8.GetString($passwordBytes)
        }
        $password = $password.TrimEnd([char[]]@("`r", "`n"))
        $normalizedPasswordFile = Join-Path $credentialWorkDirectory 'package-password'
        [System.IO.File]::WriteAllText(
            $normalizedPasswordFile,
            $password,
            [System.Text.UTF8Encoding]::new($false))

        $unpacked = Join-Path $credentialWorkDirectory 'credentials'
        $guard = Join-Path $packageRoot 'bin\guard.exe'
        & $guard credentials unpack `
            --package $CredentialPackage `
            --password-file $normalizedPasswordFile `
            --output-dir $unpacked
        if ($LASTEXITCODE -ne 0) {
            throw 'credential package import failed; check the distribution password'
        }
        $manifestPath = Join-Path $unpacked 'manifest.json'
        if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
            throw 'credential package did not contain manifest.json'
        }
        $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
        if (-not $manifest.gateway_address -or -not $manifest.gateway_server_name) {
            throw 'credential package contains an invalid gateway configuration'
        }
        if (-not $manifest.terminal_id) {
            throw 'credential package contains no terminal identity'
        }
        foreach ($name in @(
            'ca.pem',
            'mtls.pem',
            'transport-ca.crt',
            'mitm-ca.crt',
            'guard-client.crt',
            'guard-client.key'
        )) {
            if (-not (Test-Path -LiteralPath (Join-Path $unpacked $name) -PathType Leaf)) {
                throw "credential package is missing $name"
            }
        }

        $pkiDirectory = $unpacked
        $config.gateway = [string]$manifest.gateway_address
        $config.gateway_server_name = [string]$manifest.gateway_server_name
        $TerminalID = [string]$manifest.terminal_id
    }

    # File paths for credentials bundled inside this installer are separate
    # from the -CAFile/-MTLSFile command-line parameters. PowerShell variable
    # names are case-insensitive, so reusing those names would overwrite the
    # caller's parameters with gateway-pki paths and make every generic
    # upgrade enter the credential-import branch.
    $bundledCAFile = Join-Path $pkiDirectory 'ca.pem'
    $bundledMTLSFile = Join-Path $pkiDirectory 'mtls.pem'
    $credentialsBundled =
        (Test-Path -LiteralPath $bundledCAFile -PathType Leaf) -and
        (Test-Path -LiteralPath $bundledMTLSFile -PathType Leaf)

    if ($credentialsBundled) {
        $networkIntercept = if ($null -ne $config.PSObject.Properties['network_intercept']) {
            [bool]$config.network_intercept
        } else {
            $true
        }
        $arguments = @{
            Elevated = $true
            SkipBuild = $true
            Gateway = [string]$config.gateway
            GatewayServerName = [string]$config.gateway_server_name
            AppID = [string]$config.app_id
            PkiDirectory = $pkiDirectory
            InstallDir = $InstallRoot
            WinDivertDirectory = Join-Path $packageRoot 'bin'
            DesktopExecutable = Join-Path $packageRoot 'bin\desktop\AgenticGuard.exe'
            NetworkInterceptPorts = $(if ($config.network_intercept_ports) { [string]$config.network_intercept_ports } else { '1:65535' })
            NetworkInterceptHosts = $(if ($config.network_intercept_hosts) { [string]$config.network_intercept_hosts } else { 'any' })
            DisableNetworkIntercept = -not $networkIntercept
            LogPath = $LogPath
        }
        if ($config.team_id) {
            $arguments.TeamID = [string]$config.team_id
        }
        if ($TerminalID) {
            $arguments.TerminalID = $TerminalID
        }
        & (Join-Path $packageRoot 'scripts\install-windows.ps1') @arguments
        if ($LASTEXITCODE -ne 0) {
            throw "AgenticGuard installation failed with exit code $LASTEXITCODE"
        }
        return
    }

    # The platform PKI is intentionally separate from the installer. Bootstrap
    # Desktop and binaries first; the user can import a generic .agcred package
    # from Desktop when the installer was not built for one terminal.
    $desktopTarget = Join-Path $InstallRoot 'desktop'
    New-Item -ItemType Directory -Force $desktopTarget | Out-Null
    Write-PackageLog '[install-package] starting generic package upgrade'
    if (Test-Path -LiteralPath (Join-Path $InstallRoot 'agenticguard-control.ps1')) {
        try {
            & (Join-Path $InstallRoot 'agenticguard-control.ps1') stop
        } catch {
            Write-Warning ("could not stop previous Guard before package upgrade: " + $_.Exception.Message)
        }
    }
    # The Desktop close button minimizes to the tray, so CloseMainWindow does
    # not release AgenticGuard.exe. Guard has already been stopped and restored
    # to a safe state above; stop the Desktop watchdog first, then terminate the
    # exact installed Desktop process before replacing either executable.
    # Without this step a generic package upgrade can replace guard.exe and then
    # fail on the running Desktop, leaving a partially upgraded installation.
    Stop-ScheduledTask -TaskName 'AgenticGuard Desktop Watchdog' -ErrorAction SilentlyContinue
    $desktopExecutable = Join-Path $desktopTarget 'AgenticGuard.exe'
    $runningDesktop = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
        Where-Object {
            $_.ExecutablePath -and
            [string]::Equals(
                [string]$_.ExecutablePath,
                $desktopExecutable,
                [StringComparison]::OrdinalIgnoreCase)
        })
    foreach ($desktopProcess in $runningDesktop) {
        Stop-Process -Id ([int]$desktopProcess.ProcessId) -Force -ErrorAction SilentlyContinue
    }
    $desktopReleaseDeadline = (Get-Date).AddSeconds(10)
    do {
        $stillRunning = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
            Where-Object {
                $_.ExecutablePath -and
                [string]::Equals(
                    [string]$_.ExecutablePath,
                    $desktopExecutable,
                    [StringComparison]::OrdinalIgnoreCase)
            })
        if ($stillRunning.Count -eq 0) { break }
        Start-Sleep -Milliseconds 250
    } while ((Get-Date) -lt $desktopReleaseDeadline)
    if ($stillRunning.Count -gt 0) {
        throw "Desktop executable is still running before package replacement: $desktopExecutable"
    }
    foreach ($target in @(
        (Join-Path $InstallRoot 'guard.exe'),
        $desktopExecutable,
        (Join-Path $InstallRoot 'WinDivert.dll'),
        (Join-Path $InstallRoot 'WinDivert64.sys')
    )) {
        if (-not (Test-Path -LiteralPath $target -PathType Leaf)) { continue }
        $stream = $null
        try {
            $stream = [System.IO.File]::Open(
                $target,
                [System.IO.FileMode]::Open,
                [System.IO.FileAccess]::ReadWrite,
                [System.IO.FileShare]::None)
        } catch {
            throw "Package target is still locked before replacement: $target. $($_.Exception.Message)"
        } finally {
            if ($stream) { $stream.Dispose() }
        }
    }
    Copy-Item -LiteralPath (Join-Path $packageRoot 'bin\guard.exe') `
        -Destination (Join-Path $InstallRoot 'guard.exe') -Force
    foreach ($name in @('WinDivert.dll', 'WinDivert64.sys')) {
        Copy-Item -LiteralPath (Join-Path $packageRoot "bin\$name") `
            -Destination (Join-Path $InstallRoot $name) -Force
    }
    Copy-Item -LiteralPath (Join-Path $packageRoot 'bin\desktop\AgenticGuard.exe') `
        -Destination (Join-Path $desktopTarget 'AgenticGuard.exe') -Force
    Copy-Item -LiteralPath `
        (Join-Path $packageRoot 'packaging\windows\agenticguard-control.ps1') `
        -Destination (Join-Path $InstallRoot 'agenticguard-control.ps1') -Force
    Copy-Item -LiteralPath `
        (Join-Path $packageRoot 'packaging\windows\desktop-watchdog.ps1') `
        -Destination (Join-Path $InstallRoot 'desktop-watchdog.ps1') -Force
    Copy-Item -LiteralPath `
        (Join-Path $packageRoot 'packaging\windows\network-safety.ps1') `
        -Destination (Join-Path $InstallRoot 'network-safety.ps1') -Force
    Copy-Item -LiteralPath `
        (Join-Path $packageRoot 'packaging\windows\system-proxy-guard.ps1') `
        -Destination (Join-Path $InstallRoot 'system-proxy-guard.ps1') -Force
    Write-PackageLog '[install-package] staged binaries replaced'
    Get-ChildItem -LiteralPath $desktopTarget -Filter '*.exe' |
        Unblock-File -ErrorAction SilentlyContinue
    $installedPki = Join-Path $InstallRoot 'pki'
    $existingCABundle = Join-Path $installedPki 'ca.pem'
    $existingMTLSBundle = Join-Path $installedPki 'mtls.pem'
    $existingCredentialBundles =
        (Test-Path -LiteralPath $existingCABundle -PathType Leaf) -and
        (Test-Path -LiteralPath $existingMTLSBundle -PathType Leaf)
    # Older terminal packages stored the same credentials as four split PEM
    # files. Recognize that installed layout as a first-class upgrade source;
    # treating it as standalone leaves the post-copy deployment without a PKI
    # directory and produces a partially upgraded installation.
    $existingCredentialFiles = $true
    foreach ($name in @(
        'transport-ca.crt',
        'mitm-ca.crt',
        'guard-client.crt',
        'guard-client.key'
    )) {
        if (-not (Test-Path -LiteralPath (Join-Path $installedPki $name) -PathType Leaf)) {
            $existingCredentialFiles = $false
            break
        }
    }
    $existingCredentials = $existingCredentialBundles -or $existingCredentialFiles
    Write-PackageLog (
        '[install-package] existing credentials: bundles={0} split_files={1}' -f
        $existingCredentialBundles,
        $existingCredentialFiles)
    $pendingCredentialsMarker = Join-Path $InstallRoot 'credentials.pending'
    if ($existingCredentials) {
        # A previous standalone attempt may have left this marker behind.
        # Valid installed credentials supersede it; keeping it would make the
        # lifecycle controller refuse every later user-session App start.
        Remove-Item -LiteralPath $pendingCredentialsMarker -Force -ErrorAction SilentlyContinue
    } else {
        Set-Content -LiteralPath $pendingCredentialsMarker `
            -Value 'pending' -Encoding ASCII
    }

    $shell = New-Object -ComObject WScript.Shell
    foreach ($shortcutPath in @(
        (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\AgenticGuard.lnk'),
        (Join-Path $env:PUBLIC 'Desktop\AgenticGuard.lnk')
    )) {
        $parent = Split-Path -Parent $shortcutPath
        New-Item -ItemType Directory -Force $parent | Out-Null
        $shortcut = $shell.CreateShortcut($shortcutPath)
        $shortcut.TargetPath = Join-Path $desktopTarget 'AgenticGuard.exe'
        $shortcut.WorkingDirectory = $desktopTarget
        $shortcut.Description = 'AgenticGuard local AI asset and proxy console'
        $shortcut.Save()
    }

    if ($CAFile -or $MTLSFile) {
        $control = Join-Path $InstallRoot 'agenticguard-control.ps1'
        & $control -Action import-credentials -CAFile $CAFile -MTLSFile $MTLSFile -Elevated
        Write-Host '[install] Installed AgenticGuard with installer-provided CA/mTLS credentials'
        return
    }

    if ($existingCredentials) {
        foreach ($name in 'transport-ca.crt', 'mitm-ca.crt') {
            $target = Join-Path $installedPki $name
            if (-not (Test-Path -LiteralPath $target)) {
                Copy-Item -LiteralPath $existingCABundle -Destination $target -Force
            }
        }
        foreach ($name in 'guard-client.crt', 'guard-client.key') {
            $target = Join-Path $installedPki $name
            if (-not (Test-Path -LiteralPath $target)) {
                Copy-Item -LiteralPath $existingMTLSBundle -Destination $target -Force
            }
        }
        $networkIntercept = if ($null -ne $config.PSObject.Properties['network_intercept']) {
            [bool]$config.network_intercept
        } else {
            $true
        }
        $arguments = @{
            Elevated = $true
            SkipBuild = $true
            Gateway = [string]$config.gateway
            GatewayServerName = [string]$config.gateway_server_name
            AppID = [string]$config.app_id
            PkiDirectory = $installedPki
            InstallDir = $InstallRoot
            WinDivertDirectory = Join-Path $packageRoot 'bin'
            DesktopExecutable = Join-Path $packageRoot 'bin\desktop\AgenticGuard.exe'
            NetworkInterceptPorts = $(if ($config.network_intercept_ports) { [string]$config.network_intercept_ports } else { '1:65535' })
            NetworkInterceptHosts = $(if ($config.network_intercept_hosts) { [string]$config.network_intercept_hosts } else { 'any' })
            DisableNetworkIntercept = -not $networkIntercept
            LogPath = $LogPath
        }
        if ($config.team_id) { $arguments.TeamID = [string]$config.team_id }
        if ($TerminalID) { $arguments.TerminalID = $TerminalID }
        & (Join-Path $packageRoot 'scripts\install-windows.ps1') @arguments
        if ($LASTEXITCODE -ne 0) {
            throw "AgenticGuard upgrade failed with exit code $LASTEXITCODE"
        }
        Write-Host '[install] Installed AgenticGuard upgrade; preserving imported CA/mTLS credentials'
    } else {
        $networkIntercept = if ($null -ne $config.PSObject.Properties['network_intercept']) {
            [bool]$config.network_intercept
        } else {
            $true
        }
        $arguments = @{
            Elevated = $true
            SkipBuild = $true
            AppID = [string]$config.app_id
            InstallDir = $InstallRoot
            WinDivertDirectory = Join-Path $packageRoot 'bin'
            DesktopExecutable = Join-Path $packageRoot 'bin\desktop\AgenticGuard.exe'
            NetworkInterceptPorts = $(if ($config.network_intercept_ports) { [string]$config.network_intercept_ports } else { '1:65535' })
            NetworkInterceptHosts = $(if ($config.network_intercept_hosts) { [string]$config.network_intercept_hosts } else { 'any' })
            DisableNetworkIntercept = -not $networkIntercept
            LogPath = $LogPath
        }
        if ($TerminalID) { $arguments.TerminalID = [string]$TerminalID }
        & (Join-Path $packageRoot 'scripts\install-windows.ps1') @arguments
        if ($LASTEXITCODE -ne 0) {
            throw "AgenticGuard standalone installation failed with exit code $LASTEXITCODE"
        }
        Write-Host '[install] Installed AgenticGuard in standalone mode; management credentials can be imported later'
    }
} catch {
    Write-PackageLog ('[install-package] ERROR: ' + ($_ | Out-String))
    throw
} finally {
    if ($credentialWorkDirectory -and (Test-Path -LiteralPath $credentialWorkDirectory)) {
        Remove-Item -LiteralPath $credentialWorkDirectory -Recurse -Force -ErrorAction SilentlyContinue
    }
}
