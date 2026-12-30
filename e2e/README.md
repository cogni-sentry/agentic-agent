# End-to-End Tests

所有需要启动完整 Guard、Desktop、安装包或操作系统网络后端的可执行 E2E 均集中在这里。
依赖包内私有符号的 Go 回归测试仍与实现同目录，便于使用 `go test` 直接运行。

```text
e2e/
├── desktop/  Playwright 页面回归、模拟 Guard 服务与截图工具
├── linux/    Linux 安装包和 nftables 实机网络回归
├── macos/    隔离 PF 与系统代理实机回归
└── windows/  WinDivert 验收与需显式授权的运行时采集回归
```

常用入口：

```bash
make desktop-e2e
make desktop-live-e2e
npm --prefix e2e run test:desktop
(cd e2e && npx playwright install webkit)
PLAYWRIGHT_WEBKIT=1 npm --prefix e2e run test:desktop
npm --prefix e2e run readme:gif
npm --prefix e2e run readme:screenshots
make package-linux-e2e

sudo -E bash e2e/linux/proxy-circuit.sh
sudo AGENTICGUARD_E2E_BIN=./bin/guard-linux \
  bash e2e/linux/nftables-quic-smoke.sh

sudo ./e2e/macos/isolated-network-e2e.sh
sudo ./e2e/macos/isolated-system-proxy-e2e.sh

pwsh -NoProfile -File .\e2e\windows\installer-mode-e2e.ps1 `
  -Installer .\dist\AgenticGuard-<version>-windows-x64-setup.exe
```

macOS 隔离脚本必须使用已受系统信任的本地 MITM 目录，默认读取
`/usr/local/agenticguard/config/certs/local-mitm`；也可通过
`AGENTICGUARD_E2E_LOCAL_MITM_DIR` 指向测试安装的等价目录。脚本不会临时修改系统根证书信任。

没有现成管理平台时，macOS 隔离脚本可使用仓库内的最小 mTLS Gateway 夹具：

```bash
go run ./e2e/macos/isolated-gateway \
  --listen 127.0.0.1:28443 --cert server.pem --key server.key --client-ca client-ca.pem
```

再按脚本中的 `AGENTICGUARD_E2E_GATEWAY`、`AGENTICGUARD_E2E_SERVER_NAME` 和
`AGENTICGUARD_CREDENTIALS_DIR` 变量指向该夹具与对应证书。夹具只应答隔离测试所需的
健康检查、HTTP/2 AI 审计及证书上传，不提供生产管理能力。

`readme:screenshots` 会明确更新中英文 README 使用的截图。普通 `test:desktop` 只把
截图写入被忽略的 `test-results/`，不会修改仓库文档。

Linux 网络回归必须设置 `AGENTICGUARD_E2E_NETWORK_MODE=nftables`。Windows 脚本位于
`e2e/windows/`，需要从
仓库根目录以管理员 PowerShell 运行。所有实机脚本都只能使用各自隔离的端口、状态目录、
systemd unit 或 PF anchor，不能接管生产终端流量。
