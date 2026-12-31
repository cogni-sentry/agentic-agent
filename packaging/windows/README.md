# Windows 完整终端安装包

在 Windows 构建机执行：

```powershell
winget install NSIS.NSIS
make package PLATFORM=windows
```

或：

```powershell
pwsh -NoProfile -File .\packaging\windows\build-installer.ps1 `
  -Gateway gateway.example:8443 `
  -GatewayServerName gateway `
  -WinDivertDirectory .\bin `
  -CredentialPackage 'D:\Downloads\agenticguard-work_win.agcred'
```

构建机需要 Go、Node/npm、官方 `stable-x86_64-pc-windows-msvc` Rust
toolchain、Visual Studio C++ Build Tools 和 NSIS。

Windows 网络入口只使用签名 WinDivert。构建目录必须包含：

```text
WinDivert.dll
WinDivert64.sys
WinDivert-LICENSE.txt
```

可通过 `-WinDivertDirectory` 或 `AGENTICGUARD_WINDIVERT_DIR` 指定目录。

产物：

```text
dist/AgenticGuard-<version>-windows-x64-setup.exe
dist/AgenticGuard-<version>-windows-x64-setup.exe.sha256
```

校验并安装：

```powershell
Get-FileHash .\dist\AgenticGuard-<version>-windows-x64-setup.exe -Algorithm SHA256
.\dist\AgenticGuard-<version>-windows-x64-setup.exe
```

如果构建时通过 `-CredentialPackage` 或 `AGENTICGUARD_CREDENTIAL_PACKAGE` 指定
终端 `.agcred`，安装器会嵌入加密凭据。静默安装时使用：

```powershell
Start-Process .\dist\AgenticGuard-<version>-windows-x64-setup.exe `
  -ArgumentList '/S', '/CREDPASSWORDFILE=C:\secure\agenticguard-password.txt' -Wait
```

通用安装包也可在启动时提供 PEM：

```powershell
Start-Process .\dist\AgenticGuard-<version>-windows-x64-setup.exe `
  -ArgumentList '/S', '/CA=C:\secure\ca-bundle.pem', `
  '/MTLS=C:\secure\mtls-client.pem' -Wait
```

`/CA` 必须包含 MITM Root CA 与 Transport Root CA，`/MTLS` 必须包含终端身份
证书和私钥。两个参数必须同时提供。

没有嵌入 `.agcred`、安装参数没有提供 `/CA` 与 `/MTLS`，或者原凭据暂时不可读时，
安装与启动仍会完成。Guard 创建终端本地 MITM CA 并以独立模式运行，本地显式代理、
AI/非 AI 分类、资产/Skill 清点和 Desktop 继续工作。后续从 Desktop 导入管理身份后，
控制器重启 Guard 并启用管理平台心跳、审计上报与可选决策等待。

安装器请求一次 UAC，默认部署：

```text
C:\ProgramData\AgenticGuard\guard.exe
C:\ProgramData\AgenticGuard\WinDivert.dll
C:\ProgramData\AgenticGuard\WinDivert64.sys
C:\ProgramData\AgenticGuard\desktop\AgenticGuard.exe
```

UAC 是 Windows 唯一的安装授权阶段：提权后由安装脚本再次校验管理员身份，然后部署
Guard、Desktop、WinDivert、服务、计划任务和看门狗。安装完成后不会再次请求管理员
凭据，也不需要 macOS 式“完全磁盘访问”或逐个文件夹授权。分发密码只用于解密
`.agcred`，不代表管理员授权。完整约定见[跨平台安装流程](../../docs/installer-flow.md)。

Guard 以 SYSTEM/Highest 运行，WinDivert 捕获非回环 TCP，特殊放行端口为
`22,3389`。Guard 在终端本地完成 TLS MITM 和 AI/非 AI 分类；源站连接和响应交付
始终由终端使用当前网络/VPN/HTTP 代理路径完成。确认的 AI 在平台可用时通过 mTLS
上报明文审计并接收可选 `allow/block` 决策，Gateway 不代理或回注模型消息；
`non_ai` 不上报正文。

WinDivert 还读取出站 UDP/443。QUIC 降级默认关闭；显式开启后，Guard 丢弃匹配报文并注入
ICMPv4/ICMPv6 Port Unreachable，使支持回退的客户端改用 TCP/TLS；关闭后 UDP/443
原样回注。该开关由桌面保护策略和管理平台策略热更新，Guard 不建立 UDP 监听，也不
解析 QUIC/HTTP3 明文。旧预览版写入浏览器的 `QuicAllowed=0` 机器策略会在升级时
恢复一次，后续不再由安装器修改。

构建时可指定 `-NetworkIntercept:$false`，Windows 将使用安全直连模式，仍保留
心跳、资产发现和自动重连。默认启用 WinDivert 时，启用条件是本地 MITM、证书信任、
驱动、网络看门狗和本机数据路径预检通过；Gateway 凭据或连通性不是条件。管理平台
短暂不可用时 Guard 保持 WinDivert 和本地回源，恢复后自动继续明文审计上报。
独立 `network-safety.ps1` 只读取轻量 `/api/control-status`，不会在健康检查循环中
触发资源采样、分析库查询或完整快照序列化。

安装后从开始菜单或公共桌面启动 **AgenticGuard**。生命周期和日志：

```powershell
pwsh -NoProfile -File 'C:\ProgramData\AgenticGuard\agenticguard-control.ps1' status
pwsh -NoProfile -File 'C:\ProgramData\AgenticGuard\agenticguard-control.ps1' start
pwsh -NoProfile -File 'C:\ProgramData\AgenticGuard\agenticguard-control.ps1' stop
Get-Content 'C:\ProgramData\AgenticGuard\guard.stderr.log' -Tail 100
Get-Content 'C:\ProgramData\AgenticGuard\install-package.log' -Tail 100
```

升级时运行新版本安装器。新的安装包在首屏提供“安装或升级 AgenticGuard”和
“卸载 AgenticGuard”两个选项。选择卸载会使用当前安装包内嵌的完整清理逻辑，
不依赖旧版已安装卸载器是否包含最新修复。

静默模式的默认行为仍是安装，以兼容现有自动化；显式卸载使用 `/UNINSTALL`：

```powershell
Start-Process .\dist\AgenticGuard-<version>-windows-x64-setup.exe `
  -ArgumentList '/S', '/UNINSTALL' -Wait
```

卸载也可从“设置 → 应用 → AgenticGuard”执行，或：

```powershell
Start-Process 'C:\ProgramData\AgenticGuard\AgenticGuard-Uninstall.exe'
```

NSIS 默认先启动一个临时副本，原始启动器会立即返回 `0`，不能用来判断卸载是否
成功。自动化若需要真实退出码，应先复制卸载器，再使用 NSIS 的 `_?=安装目录`
参数原地等待：

```powershell
$installDir = 'C:\ProgramData\AgenticGuard'
$uninstaller = Copy-Item "$installDir\AgenticGuard-Uninstall.exe" `
    (Join-Path $env:TEMP 'AgenticGuard-Uninstall.exe') -PassThru
$process = Start-Process $uninstaller.FullName `
    -ArgumentList @('/S', "_?=$installDir") -Wait -PassThru
Remove-Item $uninstaller.FullName -Force -ErrorAction SilentlyContinue
if ($process.ExitCode -ne 0) { throw "卸载失败（exit $($process.ExitCode)）" }
```

卸载器在内部失败时返回非零退出码，并保留卸载注册项，便于排查后重试。

Windows 管理员级端到端验收使用同一安装包依次执行安装和卸载，并验证安装文件、
任务、Guard 健康、数据库/配置目录以及卸载残留：

```powershell
pwsh -NoProfile -File .\e2e\windows\installer-mode-e2e.ps1 `
  -Installer .\dist\AgenticGuard-<version>-windows-x64-setup.exe
```

该脚本要求管理员 PowerShell，默认拒绝覆盖已有 AgenticGuard 安装；测试机已有历史
安装时可显式传入 `-ReplaceExisting`。脚本会用卸载模式先清理，再验证安装，最后
验证卸载完成。
