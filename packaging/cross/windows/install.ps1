[CmdletBinding()]
param(
    [string]$PackageFile = '',
    [string]$PasswordFile = '',
    [string]$CAFile = '',
    [string]$MTLSFile = '',
    [string]$Gateway = $(if ($env:AGENTICGUARD_GATEWAY) { $env:AGENTICGUARD_GATEWAY } else { 'gateway.example:8443' }),
    [string]$GatewayServerName = $(if ($env:AGENTICGUARD_GATEWAY_SERVER_NAME) { $env:AGENTICGUARD_GATEWAY_SERVER_NAME } else { 'gateway' }),
    [string]$TerminalID = $(if ($env:AGENTICGUARD_TERMINAL_ID) { $env:AGENTICGUARD_TERMINAL_ID } else { 'com.agenticguard.windows' })
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Guard = Join-Path $Root 'guard.exe'

if ($CAFile -or $MTLSFile) {
    if (-not $CAFile -or -not $MTLSFile) {
        throw 'CAFile and MTLSFile must be supplied together'
    }
    if ($PackageFile) {
        throw 'PackageFile cannot be combined with CAFile/MTLSFile'
    }
    $CAFile = (Resolve-Path -LiteralPath $CAFile).Path
    $MTLSFile = (Resolve-Path -LiteralPath $MTLSFile).Path
}

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    if ($PackageFile) { $arguments += " -PackageFile `"$PackageFile`"" }
    if ($PasswordFile) { $arguments += " -PasswordFile `"$PasswordFile`"" }
    if ($CAFile) { $arguments += " -CAFile `"$CAFile`"" }
    if ($MTLSFile) { $arguments += " -MTLSFile `"$MTLSFile`"" }
    $arguments += " -Gateway `"$Gateway`" -GatewayServerName `"$GatewayServerName`" -TerminalID `"$TerminalID`""
    Start-Process powershell.exe -Verb RunAs -ArgumentList $arguments -Wait
    exit $LASTEXITCODE
}

if ($CAFile -or $MTLSFile) {
    $CAFile = (Resolve-Path -LiteralPath $CAFile).Path
    $MTLSFile = (Resolve-Path -LiteralPath $MTLSFile).Path
    & $Guard ca install --cert $CAFile --system
    if ($LASTEXITCODE -ne 0) { throw 'MITM CA installation failed' }
    & $Guard install --system --yes --force `
        --executable $Guard `
        --gateway $Gateway `
        --gateway-server-name $GatewayServerName `
        --gateway-ca $CAFile `
        --client-cert $MTLSFile `
        --client-key $MTLSFile `
        --app-id com.agenticguard.windows `
        --terminal-id $TerminalID `
    if ($LASTEXITCODE -ne 0) { throw 'Guard installation failed' }
    Write-Host 'AgenticGuard terminal installed.'
    Write-Host 'Local proxy: 127.0.0.1:18080'
    Write-Host 'Local console: http://127.0.0.1:18081/'
    exit 0
}

if (-not $PackageFile) {
    $PackageFile = Read-Host 'AgenticGuard encrypted package path'
}
$PackageFile = (Resolve-Path -LiteralPath $PackageFile).Path
$Work = Join-Path $env:TEMP ("agenticguard-install-" + [Guid]::NewGuid())
New-Item -ItemType Directory -Path $Work -Force | Out-Null
try {
    $Unpacked = Join-Path $Work 'credentials'
    if (-not $PasswordFile) {
        $secure = Read-Host 'Credential package password' -AsSecureString
        $PasswordFile = Join-Path $Work 'package-password'
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try {
            $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
            Set-Content -LiteralPath $PasswordFile -Value $plain -Encoding ASCII
        } finally {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }
    & $Guard credentials unpack --package $PackageFile --password-file $PasswordFile --output-dir $Unpacked
    if ($LASTEXITCODE -ne 0) { throw 'credential package import failed' }
    $manifest = Get-Content -LiteralPath (Join-Path $Unpacked 'manifest.json') -Raw | ConvertFrom-Json
    & $Guard ca install --cert (Join-Path $Unpacked 'mitm-ca.crt') --system
    if ($LASTEXITCODE -ne 0) { throw 'MITM CA installation failed' }
    & $Guard install --system --yes --force `
        --executable $Guard `
        --gateway ([string]$manifest.gateway_address) `
        --gateway-server-name ([string]$manifest.gateway_server_name) `
        --gateway-ca (Join-Path $Unpacked 'transport-ca.crt') `
        --client-cert (Join-Path $Unpacked 'guard-client.crt') `
        --client-key (Join-Path $Unpacked 'guard-client.key') `
        --app-id com.agenticguard.windows `
        --terminal-id ([string]$manifest.terminal_id) `
    if ($LASTEXITCODE -ne 0) { throw 'Guard installation failed' }
    Write-Host 'AgenticGuard terminal installed.'
    Write-Host 'Local proxy: 127.0.0.1:18080'
    Write-Host 'Local console: http://127.0.0.1:18081/'
} finally {
    Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction SilentlyContinue
}
