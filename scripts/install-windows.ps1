# AgenticGuard Windows one-click installer.
#
# Builds the current guard and Desktop app, requests UAC elevation, deploys the
# artifacts, registers the recoverable Guard task and verifies the WinDivert
# network path plus gateway state. Pass -UseLegacySteer when endpoint security
# software explicitly blocks the signed WinDivert driver; that switches network
# interception to the in-process Steer/Hook backend.

[CmdletBinding()]
param(
    [string]$Gateway = 'gateway.example:8443',
    [string]$GatewayServerName = 'gateway',
    [string]$AppID = 'com.example.agent',
    [string]$TeamID = '',
    [string]$TerminalID = '',
    [string]$PkiDirectory = '',
    [string]$InstallDir = 'C:\ProgramData\AgenticGuard',
    [ValidateRange(0.1, 10.0)]
    [double]$AssetCPUBudget = 3.0,
    [long]$DBMaxBytes = 1073741824,
    [string]$DBRetention = '168h',
    [int]$DBRetainSessions = 0,
    [string]$WinDivertDirectory = '',
    [string]$NetworkInterceptPorts = '1:65535',
    [string]$NetworkInterceptHosts = 'any',
    [string]$DesktopExecutable = '',
    [switch]$SkipBuild,
    [switch]$SkipDesktop,
    [switch]$SkipCA,
    [switch]$UseLegacySteer,
    [switch]$DisableNetworkIntercept,
    [switch]$DryRun,
    [switch]$Elevated,
    [string]$LogPath = ''
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Write-Host '[install] phase=preflight platform=windows authorization=none'
if (-not $PkiDirectory) { $PkiDirectory = Join-Path $root 'gateway-pki' }
if (-not $WinDivertDirectory) {
    $WinDivertDirectory = Join-Path $root 'bin'
}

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

function Build-Artifacts {
    $go = Get-Command go -ErrorAction SilentlyContinue
    if (-not $go) { throw '未找到 go；请安装 Go，或使用 -SkipBuild 使用现有 bin\guard.exe' }
    Write-Host '[install] 构建 guard.exe'
    Push-Location $root
    try {
        & $go.Source build -o (Join-Path $root 'bin\guard.exe') .\guard
        if ($LASTEXITCODE -ne 0) { throw "guard 构建失败（exit $LASTEXITCODE）" }
    } finally {
        Pop-Location
    }

    if ($UseLegacySteer) {
        $hookBuild = Join-Path $root 'guard\platform\windows\hook\build.ps1'
        if (-not (Test-Path -LiteralPath $hookBuild -PathType Leaf)) {
            throw "缺少 Hook 构建脚本：$hookBuild"
        }
        Write-Host '[install] 构建 Windows Steer Hook'
        & (Get-Process -Id $PID).Path -NoProfile -ExecutionPolicy Bypass `
            -File $hookBuild -Configuration Release -Platform all
        if ($LASTEXITCODE -ne 0) {
            throw "Windows Steer Hook 构建失败（exit $LASTEXITCODE）"
        }
    }
}

function Resolve-DesktopArtifact {
    if ($DesktopExecutable) {
        if (-not (Test-Path -LiteralPath $DesktopExecutable -PathType Leaf)) {
            throw "Desktop App 不存在：$DesktopExecutable"
        }
        $script:DesktopExecutable = (Resolve-Path -LiteralPath $DesktopExecutable).Path
        return
    }
    foreach ($candidate in @(
        (Join-Path $root 'desktop\src-tauri\target\release\AgenticGuard.exe'),
        (Join-Path $root 'desktop\src-tauri\target\release\agenticguard-desktop.exe')
    )) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            $script:DesktopExecutable = (Resolve-Path -LiteralPath $candidate).Path
            return
        }
    }
}

function Build-DesktopArtifact {
    if ($SkipDesktop) { return }
    if ($DesktopExecutable) {
        Resolve-DesktopArtifact
        return
    }
    $buildScript = Join-Path $root 'scripts\build-desktop-windows.ps1'
    if (-not (Test-Path -LiteralPath $buildScript -PathType Leaf)) {
        throw "缺少 Desktop 构建脚本：$buildScript"
    }
    Write-Host '[install] 构建 Desktop App'
    & (Get-Process -Id $PID).Path -NoProfile -ExecutionPolicy Bypass `
        -File $buildScript -SkipInstall
    if ($LASTEXITCODE -ne 0) { throw "Desktop App 构建失败（exit $LASTEXITCODE）" }
    Resolve-DesktopArtifact
    if (-not $script:DesktopExecutable) {
        throw 'Desktop App 构建完成但未找到 AgenticGuard.exe'
    }
}

if (-not $SkipBuild -and -not $DryRun -and -not $Elevated) {
    Build-Artifacts
}
if (-not $DryRun -and -not $Elevated -and -not $SkipDesktop) {
    if ($SkipBuild) {
        Resolve-DesktopArtifact
    } else {
        Build-DesktopArtifact
    }
    if (-not $script:DesktopExecutable) {
        throw '未找到 Desktop App 构建产物；请先执行 npm run tauri -- build --no-bundle'
    }
}

$deployArguments = @{
    Gateway = $Gateway
    GatewayServerName = $GatewayServerName
    AppID = $AppID
    PkiDirectory = $PkiDirectory
    InstallDir = $InstallDir
    AssetCPUBudget = $AssetCPUBudget
    DBMaxBytes = $DBMaxBytes
    DBRetention = $DBRetention
    DBRetainSessions = $DBRetainSessions
    WinDivertDirectory = $WinDivertDirectory
    NetworkInterceptPorts = $NetworkInterceptPorts
    NetworkInterceptHosts = $NetworkInterceptHosts
    UseLegacySteer = [bool]$UseLegacySteer
    SkipCA = [bool]$SkipCA
    SkipDesktop = [bool]$SkipDesktop
    NetworkIntercept = -not [bool]$DisableNetworkIntercept
}
if ($script:DesktopExecutable) { $deployArguments.DesktopExecutable = $script:DesktopExecutable }
if ($TeamID) { $deployArguments.TeamID = $TeamID }
if ($TerminalID) { $deployArguments.TerminalID = $TerminalID }

if ($DryRun) {
    & (Join-Path $root 'scripts\deploy-windows.ps1') @deployArguments -DryRun
    return
}

if (-not (Test-Elevated)) {
    Write-Host '[install] phase=authorize-install platform=windows mechanism=uac-administrator'
    Write-Host '[install] 请求管理员权限（Windows UAC）'
    $arguments = @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass',
        '-File', $PSCommandPath,
        '-Elevated', '-SkipBuild',
        '-LogPath', $(if ($LogPath) { $LogPath } else { Join-Path $root 'install-windows.log' }),
        '-Gateway', $Gateway,
        '-GatewayServerName', $GatewayServerName,
        '-AppID', $AppID,
        '-PkiDirectory', $PkiDirectory,
        '-InstallDir', $InstallDir,
        '-AssetCPUBudget', $AssetCPUBudget.ToString([Globalization.CultureInfo]::InvariantCulture),
        '-DBMaxBytes', $DBMaxBytes.ToString([Globalization.CultureInfo]::InvariantCulture),
        '-DBRetention', $DBRetention,
        '-DBRetainSessions', $DBRetainSessions.ToString([Globalization.CultureInfo]::InvariantCulture),
        '-WinDivertDirectory', $WinDivertDirectory,
        '-NetworkInterceptPorts', $NetworkInterceptPorts,
        '-NetworkInterceptHosts', $NetworkInterceptHosts
    )
    if ($DisableNetworkIntercept) { $arguments += '-DisableNetworkIntercept' }
    if ($UseLegacySteer) { $arguments += '-UseLegacySteer' }
    if ($TeamID) { $arguments += @('-TeamID', $TeamID) }
    if ($TerminalID) { $arguments += @('-TerminalID', $TerminalID) }
    if ($SkipCA) { $arguments += '-SkipCA' }
    if ($SkipDesktop) {
        $arguments += '-SkipDesktop'
    } elseif ($script:DesktopExecutable) {
        $arguments += @('-DesktopExecutable', $script:DesktopExecutable)
    }
    $argumentLine = ($arguments | ForEach-Object { Quote-Argument $_ }) -join ' '
    try {
        $process = Start-Process -FilePath (Get-Process -Id $PID).Path `
            -ArgumentList $argumentLine -Verb RunAs -Wait -PassThru
    } catch {
        throw '管理员授权被取消或失败，安装未执行'
    }
    $effectiveLog = if ($LogPath) { $LogPath } else { Join-Path $root 'install-windows.log' }
    if (Test-Path -LiteralPath $effectiveLog) {
        Write-Host ("[install] 提权安装日志：" + $effectiveLog)
        Get-Content -LiteralPath $effectiveLog -Tail 120
    }
    if ($process.ExitCode -ne 0) {
        Write-Error ("安装失败（exit " + $process.ExitCode + "），请查看 " + $effectiveLog)
    } else {
        Write-Host '[install] phase=complete platform=windows'
        Write-Host '[install] post-install-authorization=none platform=windows'
        Write-Host 'AGENTICGUARD_INSTALL_OK'
        Write-Host '仪表盘：http://127.0.0.1:18081/'
    }
    exit $process.ExitCode
}

$repairArguments = @{
    Gateway = $Gateway
    GatewayServerName = $GatewayServerName
    AppID = $AppID
    PkiDirectory = $PkiDirectory
    InstallDir = $InstallDir
    AssetCPUBudget = $AssetCPUBudget
    DBMaxBytes = $DBMaxBytes
    DBRetention = $DBRetention
    DBRetainSessions = $DBRetainSessions
    WinDivertDirectory = $WinDivertDirectory
    NetworkInterceptPorts = $NetworkInterceptPorts
    NetworkInterceptHosts = $NetworkInterceptHosts
    UseLegacySteer = [bool]$UseLegacySteer
    SkipCA = [bool]$SkipCA
    SkipDesktop = [bool]$SkipDesktop
    NetworkIntercept = -not [bool]$DisableNetworkIntercept
}
if ($script:DesktopExecutable) { $repairArguments.DesktopExecutable = $script:DesktopExecutable }
if ($TeamID) { $repairArguments.TeamID = $TeamID }
if ($TerminalID) { $repairArguments.TerminalID = $TerminalID }
if (-not $LogPath) { $LogPath = Join-Path $root 'install-windows.log' }
Write-Host '[install] phase=deploy platform=windows authorization=elevated'
Start-Transcript -Path $LogPath -Force | Out-Null
try {
    & (Join-Path $root 'scripts\deploy-windows-repair.ps1') @repairArguments
    Write-Host '[install] phase=complete platform=windows'
    Write-Host '[install] post-install-authorization=none platform=windows'
    Write-Host 'AGENTICGUARD_INSTALL_OK'
    Write-Host '仪表盘：http://127.0.0.1:18081/'
} finally {
    Stop-Transcript | Out-Null
}
