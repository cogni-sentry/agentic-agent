# End-to-End Tests

所有需要启动完整 Guard、Desktop、安装包或操作系统网络后端的可执行 E2E 均集中在这里。
依赖包内私有符号的 Go 回归测试仍与实现同目录，便于使用 `go test` 直接运行。

```text
e2e/
├── desktop/  Playwright 页面回归、模拟 Guard 服务与截图工具
├── linux/    Linux 安装包和 eBPF/nftables 实机网络回归
├── macos/    隔离 PF 与系统代理实机回归
└── windows/  WinDivert 验收与需显式授权的运行时采集回归
```

常用入口：

```bash
make desktop-e2e
npm --prefix e2e run test:desktop
npm --prefix e2e run readme:gif
npm --prefix e2e run readme:screenshots
make package-linux-e2e

sudo -E bash e2e/linux/proxy-circuit.sh

sudo ./e2e/macos/isolated-network-e2e.sh
sudo ./e2e/macos/isolated-system-proxy-e2e.sh
```

`readme:screenshots` 会明确更新中英文 README 使用的截图。普通 `test:desktop` 只把
截图写入被忽略的 `test-results/`，不会修改仓库文档。

Linux 网络回归必须分别设置 `AGENTICGUARD_E2E_NETWORK_MODE=ebpf` 和
`AGENTICGUARD_E2E_NETWORK_MODE=nftables`。Windows 脚本位于 `e2e/windows/`，需要从
仓库根目录以管理员 PowerShell 运行。所有实机脚本都只能使用各自隔离的端口、状态目录、
systemd unit 或 PF anchor，不能接管生产终端流量。
