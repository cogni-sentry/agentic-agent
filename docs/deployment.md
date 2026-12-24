# 部署与生命周期

## 支持平台

| 平台 | 网络入口 | 完整安装包 |
| --- | --- | --- |
| Linux | eBPF，回退 nftables | 自解压 `.run` |
| Windows | WinDivert | NSIS `.exe` |
| macOS | PF | `.pkg` 与便携 ZIP |

完整安装包必须在目标平台构建，包含 Guard、Desktop 和原生生命周期控制。
平台 CA、mTLS 证书和私钥是独立的终端身份，不属于通用安装包。Windows 和部分兼容
安装流程可以选择嵌入加密 `.agcred`，macOS/Linux 构建也可以显式提供 PEM；这些
凭据没有提供时，系统必须进入独立模式而不是阻断安装或启动。

## 安装

三端安装器使用相同的预检、授权、部署、启动验证、安装后授权和完成阶段；权限细节见
[跨平台安装流程与平台授权边界](installer-flow.md)。

```bash
# Linux
sudo ./AgenticGuard-<version>-linux-x86_64.run --yes

# Windows
.\AgenticGuard-<version>-windows-x64-setup.exe

# macOS
sudo installer -pkg AgenticGuard-<version>.pkg -target /
```

各平台具体参数和构建方法见[安装包](packaging.md)及对应 `packaging/*/README.md`。

安装完成且存在真实图形会话时，完整安装包会启动 Desktop、Guard 和独立网络看门狗。
无显示会话只启动 Guard 与看门狗，不残留隐藏 GUI 进程。Guard 启动不等待管理平台：

- 没有 CA/mTLS 身份时，创建终端本地 MITM CA，进入独立模式；
- 管理平台暂时不可达时，保持本地 MITM、网络捕获、AI/非 AI 识别和本地回源；
- 只有本地数据面、证书、透明路径或安全看门狗异常才降级直连。

通用完整安装包不把 CA/mTLS 凭据写入应用包或日志；显式构建的预置包只把身份保存到
权限受控的终端配置目录。已安装环境可以在 Desktop“诊断 → 上游连接 / CA 与 mTLS
凭据”中导入，或使用受限控制器导入。

## 运行路径

```text
/usr/local/agenticguard/bin/guard
/usr/local/agenticguard/bin/agenticguard-control
/usr/local/agenticguard/config/install.env

Linux 状态：  /var/lib/agenticguard/
Linux 日志：  /var/log/agenticguard/
macOS 状态：  /Library/Application Support/AgenticGuard/
macOS 日志：  /Library/Logs/AgenticGuard/
Windows 状态：C:\ProgramData\AgenticGuard\
```

macOS Desktop 位于 `/Applications/AgenticGuard.app`；Linux 图形安装位于
`/opt/agenticguard/desktop/AgenticGuard`；Windows 位于
`C:\ProgramData\AgenticGuard\desktop\AgenticGuard.exe`。

## 生命周期

Linux/macOS 使用安装后的受限控制器：

```bash
sudo /usr/local/agenticguard/bin/agenticguard-control status
sudo /usr/local/agenticguard/bin/agenticguard-control start
sudo /usr/local/agenticguard/bin/agenticguard-control stop
```

Desktop 通过受限控制器启动 Guard，并持续检查 `/healthz`。关闭主窗口只隐藏窗口，
应用继续驻留托盘；“退出并停止保护”停止 Guard 和本机网络接管。Guard 意外退出时，
Desktop、平台生命周期服务和独立网络看门狗各自按职责恢复或 fail-open，不依赖窗口
持续可见。

独立安全看门狗不是 Guard 业务进程的普通子进程：

- macOS 使用 `com.agenticguard.network-safety` 与 `com.agenticguard.network-fence`；
- Linux 使用 `agenticguard-network-watch.service`；
- Windows 使用计划任务和独立网络安全脚本。

## 独立模式与平台故障

`gateway.configured=false` 表示终端没有可用管理身份。Guard 仍提供显式代理、本地
MITM、本地规则、资产/Skill 清点、SQLite 分析与 Desktop UI，不启动心跳、平台升级、
中心策略、origin relay 或上传型运行时采集。

存在管理身份但连接失败时进入“管理平台不可用、本地自治”。网络捕获保持不变，
确认的 AI 请求走 `local_ai_fallback`，平台恢复后自动继续审计上报和可选
`allow/block` 决策等待。管理平台不是模型消息代理，不得回注请求或响应。

`network_intercept.configured=false` 与以上两种状态不同：它表示系统级捕获没有生效，
其他应用不会自动经过 Guard。Desktop 必须显示“系统级保护未就绪”，不能把显式代理
健康等同于完整保护。

## 升级

1. 执行 `agenticguard-control stop` 并确认网络规则已清理。
2. 保留当前 `install.env`、SQLite 数据、有效终端身份和上一版安装包。
3. 使用新版本安装包原地升级。
4. 启动后检查 `/livez`、`/healthz`、`/api/snapshot`、Desktop、安全看门狗和实际网络。

升级不得用通用包默认值覆盖终端自己的 Gateway、证书路径、App ID 或代理策略。

## 卸载

```bash
# Linux
sudo /usr/local/agenticguard/uninstall.sh --yes

# macOS
sudo installer -pkg AgenticGuard-Uninstaller-<version>.pkg -target /

# Windows
.\AgenticGuard-Uninstall.exe
```

卸载器停止 Guard/Desktop 和网络接管，删除 Guard、Desktop、服务、状态库、日志、
终端证书、产品 CA、Node/curl CA 段、生命周期权限与安装回执。它不删除其他产品配置，
也不删除未由本产品创建的证书或名称仅偶然相同的用户文件。

macOS 故障、清理和回滚步骤见[macOS 网络接管运维手册](macos-network-safety-runbook.md)。
