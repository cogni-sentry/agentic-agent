# AgenticGuard macOS 便携安装包

版本：@VERSION@

本目录可以整体复制到 Intel 或 Apple Silicon Mac，安装时不需要源码仓库、
`gateway-pki`、Go、Rust、npm、Homebrew、Node.js、SQLite 或 Docker。
Guard、桌面 App 和运行配置包含在 `.pkg` 内。安全管理平台签发的 CA 与 mTLS
凭据不在包内，可在安装脚本中直接指定，或首次启动 Desktop 后单独导入。

## 直接安装

双击 `AgenticGuard-@VERSION@.pkg`，或在本目录执行：

```bash
./install.sh
# 直接提供平台 CA 与 mTLS
./install.sh --ca ./ca-bundle.pem --mtls ./mtls-client.pem
```

安装需要一次管理员授权。安装器会部署 Guard 生命周期控制和桌面 App。macOS 使用
系统 PF，不安装第三方流量桥接器。使用 `--ca`/`--mtls` 时，同一授权事务会完成
凭据校验、当前用户根证书写入和 Guard 启动；未提供时 Guard 使用终端本地 MITM CA
进入独立模式，安装后打开 Desktop 仍可继续本地保护并可选导入管理身份。

完整 Skill 与受保护目录资产清点需要一次“完全磁盘访问”授权；标准 AI/MCP 路径和
网络流量可在授权前先行发现。代理与会话保护不依赖该隐私授权。

## 卸载

双击 `AgenticGuard-Uninstaller-@VERSION@.pkg`，或在本目录执行：

```bash
./uninstall.sh
```

## 完整性校验

```bash
shasum -a 256 -c SHA256SUMS
```

## 说明

- 支持 macOS 10.13 及以上，包含 `x86_64` 与 `arm64` 两个架构。
- 导入 CA/mTLS 后 Guard 监听 `127.0.0.1:18080`，控制台位于
  `http://127.0.0.1:18081/`。
- 本制品默认使用 ad-hoc 签名，未做 Developer ID 签名和公证。需要跨版本稳定保留
  macOS 隐私授权时，应在构建时设置 `AGENTICGUARD_APP_IDENTITY`。如果系统阻止
  打开，可在“系统设置 → 隐私与安全性”中允许，或在终端运行 `./install.sh`。
- Desktop 导入的 mTLS bundle 包含设备私钥；凭据必须通过受控渠道单独分发，
  不得放入安装包或公开共享。
- 使用 macOS 系统 PF 作为网络流量入口；
  Keychain、launchd 和 WebKit 使用 macOS 系统能力。
