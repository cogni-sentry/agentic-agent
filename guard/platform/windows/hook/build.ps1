# 构建 AgenticGuard Hook DLL（x64 与 x86）。
#
# 依赖 Visual Studio Build Tools（MSVC + Windows SDK）。Detours 源码随仓库放在
# third_party/detours，只编译 inline-hook 核心（detours.cpp / modules.cpp /
# disasm.cpp），与 ProxyLane 的构建方式一致。
#
# 每次构建都会把 cl 的完整输出写到 out/build-<arch>.log，便于在无法交互的
# 会话里定位失败（MSVC 的本地化提示不会被解析，只看退出码与日志）。
param(
    [string]$Configuration = 'Release',
    [string]$OutDir = '',
    [string]$Platform = 'all'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $OutDir) { $OutDir = Join-Path $root 'out' }
$OutDir = (New-Item -ItemType Directory -Force $OutDir).FullName

$vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path $vswhere)) { throw 'vswhere.exe not found; install Visual Studio Build Tools' }
$installation = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $installation) { throw 'MSVC C++ toolset not found' }
$vcvars = Join-Path $installation 'VC\Auxiliary\Build\vcvarsall.bat'
if (-not (Test-Path $vcvars)) { throw "vcvarsall.bat not found at $vcvars" }

$sources = @(
    (Join-Path $root 'agenticguard_hook.cpp'),
    (Join-Path $root 'third_party\detours\src\detours.cpp'),
    (Join-Path $root 'third_party\detours\src\modules.cpp'),
    (Join-Path $root 'third_party\detours\src\disasm.cpp')
)
foreach ($source in $sources) { if (-not (Test-Path $source)) { throw "missing source: $source" } }

$flags = @(
    '/nologo', '/LD', '/EHa', '/O2', '/DNDEBUG', '/W3',
    '/DWIN32_LEAN_AND_MEAN', '/D_WIN32_WINNT=0x0601', '/D_USRDLL',
    ('/I"' + (Join-Path $root 'third_party\detours\src') + '"'),
    ('/I"' + $root + '"'),
    ('/Fo"' + $OutDir + '\\"')
)

function Build-Arch([string]$arch, [string]$output) {
    $log = Join-Path $OutDir ("build-$arch.log")
    $script = Join-Path $OutDir ("build-$arch.cmd")
    $arguments = ($flags + $sources + @('/link', ('/OUT:"{0}"' -f $output), 'ws2_32.lib', 'advapi32.lib', 'user32.lib')) -join ' '
    $lines = @(
        '@echo off',
        ('call "' + $vcvars + '" ' + $arch + ' >nul 2>&1'),
        'if errorlevel 1 exit /b 2',
        ('cd /d "' + $root + '"'),
        ('cl ' + $arguments + ' > "' + $log + '" 2>&1'),
        'exit /b %ERRORLEVEL%'
    )
    Set-Content -Path $script -Value $lines -Encoding ASCII
    Write-Host "== building $arch -> $output"
    & cmd.exe /c ('"' + $script + '"') | Out-Null
    $code = $LASTEXITCODE
    if ($code -ne 0) {
        Write-Host (Get-Content $log -Raw -ErrorAction SilentlyContinue)
        throw "build failed for $arch (exit $code); see $log"
    }
    if (-not (Test-Path $output)) { throw "expected output missing: $output" }
    Write-Host ("== ok " + (Split-Path -Leaf $output) + " " + (Get-Item $output).Length + " bytes")
}

if ($Platform -eq 'all' -or $Platform -eq 'x64') {
    Build-Arch 'x64' (Join-Path $OutDir 'agenticguard_hook64.dll')
}
if ($Platform -eq 'all' -or $Platform -eq 'x86') {
    Build-Arch 'x86' (Join-Path $OutDir 'agenticguard_hook32.dll')
}
Get-ChildItem $OutDir -Filter 'agenticguard_hook*.dll' | Select-Object Name, Length | Format-Table -AutoSize
