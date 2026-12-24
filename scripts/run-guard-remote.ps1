# 以远端网关 gateway.example:8443 启动本机 guard。
#
# 背景：
#   * 网关服务端证书 SAN 只有 localhost / gateway / 127.0.0.1 / ::1，不含公网 IP，
#     因此必须使用 --gateway-server-name gateway 才能通过 mTLS 校验（证书链仍由
#     transport-ca.crt 校验）。
#   * 证书由运维通过 SSH 从网关的 /opt/agenticguard/gateway-pki 取出，放在
#     gateway-pki/（该目录已被 .gitignore 忽略，私钥不会入库）。
#   * MITM CA 已安装到本机“受信任的根证书颁发机构”（LocalMachine Root），
#     HTTPS 解密需要它；换机部署时需重新执行安装。
#
# 用法：
#   pwsh -NoProfile -File .\scripts\run-guard-remote.ps1
param(
    [string]$Gateway = 'gateway.example:8443',
    [string]$GatewayServerName = 'gateway',
    [string]$PkiDirectory = '',
    [string]$StateDirectory = ''
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
if (-not $PkiDirectory) { $PkiDirectory = Join-Path $root 'gateway-pki' }
if (-not $StateDirectory) { $StateDirectory = Join-Path $root 'guard-state' }
New-Item -ItemType Directory -Force $StateDirectory | Out-Null

$guard = Join-Path $root 'bin\guard.exe'
if (-not (Test-Path $guard)) { throw "guard.exe not found: $guard (run 'go build -o bin\guard.exe .\guard')" }

$arguments = @(
    'run',
    '--app-id', 'com.example.agent',
    '--gateway', $Gateway,
    '--gateway-server-name', $GatewayServerName,
    '--gateway-ca', (Join-Path $PkiDirectory 'transport-ca.crt'),
    '--client-cert', (Join-Path $PkiDirectory 'guard-client.crt'),
    '--client-key', (Join-Path $PkiDirectory 'guard-client.key'),
    '--listen', '127.0.0.1:18080',
    '--ui-listen', '127.0.0.1:18081',
    '--state-file', (Join-Path $StateDirectory 'guard-state.json'),
    '--state-db', (Join-Path $StateDirectory 'guard.db')
)
Write-Host ("guard run --gateway " + $Gateway + " (server name " + $GatewayServerName + ")")
& $guard @arguments
