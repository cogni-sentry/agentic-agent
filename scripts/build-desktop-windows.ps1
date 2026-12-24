[CmdletBinding()]
param(
    [string]$CargoRegistryIndex = '',
    [string]$LogPath = '',
    [switch]$SkipInstall
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$desktop = Join-Path $root 'desktop'
$buildTemp = Join-Path $root '.gotmp\desktop-build'
New-Item -ItemType Directory -Force -Path $buildTemp | Out-Null
$env:TEMP = $buildTemp
$env:TMP = $buildTemp
if ($LogPath) { Start-Transcript -Path $LogPath -Force | Out-Null }
try {

$npm = Get-Command npm -ErrorAction SilentlyContinue
if (-not $npm) {
    $npmCandidate = Join-Path $env:ProgramFiles 'nodejs\npm.cmd'
    if (Test-Path -LiteralPath $npmCandidate) {
        $npm = Get-Item -LiteralPath $npmCandidate
    }
}
if (-not $npm) {
    throw '未找到 npm；请安装 Node.js 22 或更新版本'
}

if (-not $SkipInstall -and -not (Test-Path (Join-Path $desktop 'node_modules'))) {
    Push-Location $desktop
    try {
        & $npm.Source ci --no-audit --no-fund
        if ($LASTEXITCODE -ne 0) { throw "桌面依赖安装失败（exit $LASTEXITCODE）" }
    } finally {
        Pop-Location
    }
}

if ($CargoRegistryIndex) {
    $env:CARGO_REGISTRIES_CRATES_IO_INDEX = 'sparse+' + $CargoRegistryIndex.TrimEnd('/') + '/'
}
$env:CARGO_HTTP_MULTIPLEXING = 'false'
$env:NO_PROXY = '*'
$env:no_proxy = '*'
$rustup = Get-Command rustup -ErrorAction SilentlyContinue
if ($rustup) {
    $toolchains = @(& $rustup.Source toolchain list)
    if ($toolchains -match '^stable-x86_64-pc-windows-msvc') {
        $env:RUSTUP_TOOLCHAIN = 'stable-x86_64-pc-windows-msvc'
    }
}

Push-Location $desktop
try {
    & $npm.Source run tauri:build
    if ($LASTEXITCODE -ne 0) { throw "Desktop App 构建失败（exit $LASTEXITCODE）" }
} finally {
    Pop-Location
}

$artifact = @(
    (Join-Path $desktop 'src-tauri\target\release\AgenticGuard.exe'),
    (Join-Path $desktop 'src-tauri\target\release\agenticguard-desktop.exe')
) | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
if (-not $artifact -or -not (Test-Path -LiteralPath $artifact -PathType Leaf)) {
    throw '未找到 Desktop App 产物（AgenticGuard.exe / agenticguard-desktop.exe）'
}
$hash = (Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Output ("AGENTICGUARD_DESKTOP_BUILD_OK path=$artifact sha256=$hash")
} catch {
    Write-Error $_
    throw
} finally {
    if ($LogPath) { Stop-Transcript | Out-Null }
}
