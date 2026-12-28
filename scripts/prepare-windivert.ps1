[CmdletBinding()]
param(
    [string]$OutputDirectory = ''
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$version = '2.2.2'
$archiveName = "WinDivert-$version-A.zip"
$downloadUrl = "https://github.com/basil00/WinDivert/releases/download/v$version/$archiveName"
$expectedSha256 = '63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15'
$root = Split-Path -Parent $PSScriptRoot

if (-not $OutputDirectory) {
    $OutputDirectory = Join-Path $root '.gotmp\windivert'
}
$OutputDirectory = [System.IO.Path]::GetFullPath($OutputDirectory)
$cacheDirectory = Join-Path $root ".gotmp\windivert-$version"
$cachedArchive = Join-Path $cacheDirectory $archiveName
$work = Join-Path ([System.IO.Path]::GetTempPath()) (
    "agenticguard-windivert-$([System.Guid]::NewGuid().ToString('N'))")

try {
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    New-Item -ItemType Directory -Path $cacheDirectory -Force | Out-Null
    $archive = ''
    if (Test-Path -LiteralPath $cachedArchive -PathType Leaf) {
        $cachedSha256 = (Get-FileHash -LiteralPath $cachedArchive -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($cachedSha256 -eq $expectedSha256) {
            $archive = $cachedArchive
            Write-Host "Reusing verified WinDivert $version archive"
        } else {
            Write-Warning 'Cached WinDivert archive checksum mismatch; downloading a fresh copy'
        }
    }
    if (-not $archive) {
        $downloadedArchive = Join-Path $work $archiveName
        Invoke-WebRequest -Uri $downloadUrl -OutFile $downloadedArchive
        $actualSha256 = (Get-FileHash -LiteralPath $downloadedArchive -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualSha256 -ne $expectedSha256) {
            throw "WinDivert archive SHA-256 mismatch: expected $expectedSha256, got $actualSha256"
        }
        Copy-Item -LiteralPath $downloadedArchive -Destination $cachedArchive -Force
        $archive = $cachedArchive
    }

    $expanded = Join-Path $work 'expanded'
    Expand-Archive -LiteralPath $archive -DestinationPath $expanded
    $packageRoot = Join-Path $expanded "WinDivert-$version-A"
    $runtimeSource = Join-Path $packageRoot 'x64'
    $licenseSource = Join-Path $packageRoot 'LICENSE'
    if (-not (Test-Path -LiteralPath $licenseSource -PathType Leaf)) {
        throw "WinDivert license is missing from $archiveName"
    }

    New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
    foreach ($name in @('WinDivert.dll', 'WinDivert64.sys')) {
        $source = Join-Path $runtimeSource $name
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
            throw "WinDivert runtime file is missing from $archiveName`: $name"
        }
        Copy-Item -LiteralPath $source -Destination (Join-Path $OutputDirectory $name) -Force
    }
    Copy-Item -LiteralPath $licenseSource `
        -Destination (Join-Path $OutputDirectory 'WinDivert-LICENSE.txt') -Force
    @(
        "source=$downloadUrl"
        "version=$version"
        "archive_sha256=$expectedSha256"
    ) | Set-Content -LiteralPath (Join-Path $OutputDirectory 'SOURCE.txt') -Encoding UTF8

    if ($env:GITHUB_ENV) {
        "AGENTICGUARD_WINDIVERT_DIR=$OutputDirectory" |
            Out-File -FilePath $env:GITHUB_ENV -Append -Encoding utf8
    }
    Write-Host "Prepared WinDivert $version in $OutputDirectory"
    Write-Host "Archive SHA256: $expectedSha256"
} finally {
    if (Test-Path -LiteralPath $work) {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}
