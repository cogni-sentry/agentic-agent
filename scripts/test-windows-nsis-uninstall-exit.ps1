[CmdletBinding()]
param(
    [string]$MakeNsisExecutable = ''
)

$ErrorActionPreference = 'Stop'
if (-not $IsWindows -and $env:OS -ne 'Windows_NT') {
    throw 'This test requires Windows and NSIS'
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
    throw 'NSIS is required'
}

$work = Join-Path ([IO.Path]::GetTempPath()) (
    'agenticguard-nsis-uninstall-test-' + [guid]::NewGuid().ToString('N'))
$installDir = Join-Path $work 'installed'
$installer = Join-Path $work 'installer.exe'
$scriptPath = Join-Path $work 'installer.nsi'
$registryKey = 'Software\AgenticGuardNsisFailureTest'

try {
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    $source = @"
Unicode true
OutFile "$installer"
InstallDir "$installDir"
RequestExecutionLevel user
Section
    SetOutPath "`$INSTDIR"
    WriteUninstaller "`$INSTDIR\uninstall.exe"
    WriteRegStr HKCU "$registryKey" "Present" "1"
SectionEnd
Section "Uninstall"
    SetErrorLevel 2
    Abort
    DeleteRegKey HKCU "$registryKey"
SectionEnd
"@
    [IO.File]::WriteAllText($scriptPath, $source, [Text.UTF8Encoding]::new($false))
    & $MakeNsisExecutable /V2 $scriptPath
    if ($LASTEXITCODE -ne 0) { throw "makensis failed: $LASTEXITCODE" }

    $install = Start-Process -FilePath $installer -ArgumentList '/S' -Wait -PassThru
    if ($install.ExitCode -ne 0) {
        throw "fixture installation failed: $($install.ExitCode)"
    }
    $uninstaller = Join-Path $installDir 'uninstall.exe'
    # NSIS normally bootstraps a temporary copy and exits that bootstrap with
    # zero before the real uninstaller finishes. _?= runs it in place so the
    # documented error level can be observed by automation.
    $uninstall = Start-Process -FilePath $uninstaller `
        -ArgumentList @('/S', "_?=$installDir") -Wait -PassThru
    if ($uninstall.ExitCode -ne 2) {
        throw "uninstall Abort returned $($uninstall.ExitCode), expected 2"
    }
    if (-not (Test-Path -LiteralPath "HKCU:\$registryKey")) {
        throw 'uninstall removed registry state after setting a failure exit code'
    }
    Write-Output 'NSIS_UNINSTALL_FAILURE_EXIT_OK'
} finally {
    if (Test-Path -LiteralPath "HKCU:\$registryKey") {
        Remove-Item -LiteralPath "HKCU:\$registryKey" -Recurse -Force
    }
    if (Test-Path -LiteralPath $work) {
        $resolvedWork = [IO.Path]::GetFullPath($work)
        $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
        if (-not $resolvedWork.StartsWith(
            $tempRoot,
            [StringComparison]::OrdinalIgnoreCase)) {
            throw "Refusing to remove unexpected test directory: $resolvedWork"
        }
        Remove-Item -LiteralPath $resolvedWork -Recurse -Force
    }
}
