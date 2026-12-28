# 安装包

macOS、Linux 与 Windows 共用同一套逻辑安装阶段；平台权限与安装后访问授权单独
定义，见[跨平台安装流程与平台授权边界](installer-flow.md)。

## 统一入口

完整包使用当前平台的本地 Tauri 构建，不能从 Linux 交叉生成 Windows/macOS Desktop
安装包：

GitHub Actions 的三端构建、签名和 Release 发布配置见
[GitHub Release 发布](releasing.md)。

```bash
make package PLATFORM=linux
make package PLATFORM=windows
make package PLATFORM=macos
```

也可以使用等价的 `make package-linux`、`make package-windows` 或
`make package-macos`。版本号默认来自 `packaging/macos/VERSION`，可通过
`AGENTICGUARD_VERSION` 覆盖。通用安装包包含 Guard、Desktop、平台原生网络入口、
生命周期控制和运行时采集资产，不包含生产 CA、mTLS 证书或私钥。

## Linux

```bash
make package-linux
```

自解压 `.run` 安装 Guard、`agenticguard-control`、网络看门狗和可选的 Tauri
Desktop。存在 X11/Wayland 会话时部署 Desktop；无显示环境只部署 headless 组件。
安装和卸载不会调用 `apt`、`dnf`、`rpm` 或 `dpkg` 安装额外系统包。

详细参数、原地升级和验证命令见 [Linux 安装包](../packaging/linux/README.md)。

## Windows

```powershell
make package PLATFORM=windows
```

NSIS 安装包包含 Guard、Desktop、计划任务和 WinDivert，不包含外部运行时插件。
构建机需要
Go、Node/npm、Rust MSVC 工具链、Visual Studio C++ Build Tools 和 NSIS。WinDivert
文件可由 `AGENTICGUARD_WINDIVERT_DIR` 或 `-WinDivertDirectory` 指定。
安装包首屏可选择安装/升级或完整卸载；静默卸载使用 `/S /UNINSTALL`。

详见 [Windows 安装包](../packaging/windows/README.md)。

## macOS

```bash
make package-macos
```

脚本构建 `x86_64 + arm64` universal Guard 和 Desktop，生成：

```text
dist/AgenticGuard-<version>.pkg
dist/AgenticGuard-Uninstaller-<version>.pkg
dist/AgenticGuard-<version>-macos/AgenticGuard-<version>.pkg
dist/AgenticGuard-<version>-macos/AgenticGuard-Uninstaller-<version>.pkg
dist/AgenticGuard-<version>-macos.zip
```

主 `.pkg` 安装 Guard、Desktop、受限生命周期控制器和两个独立网络安全看门狗，不安装
第三方 Network Extension。便携 ZIP 中的 `install.sh`、`uninstall.sh`、README 和
`SHA256SUMS` 不依赖源码或构建工具。

macOS 凭据可选。需要把目标终端身份随包交付时显式设置：

```bash
AGENTICGUARD_CREDENTIALS_DIR=/secure/terminal-onboarding \
  make package-macos
```

该目录必须包含 `ca.pem` 与非空私钥的 `mtls.pem`。未设置时安装仍会成功，Guard 创建
终端本地 MITM CA 并以独立模式运行；之后可从 Desktop 导入 CA/mTLS，安装器不要求
管理员在首次应用启动时再次输入凭据。

默认使用 ad-hoc 签名以便内部测试。公开互联网分发需要配置 Developer ID 签名和公证，
否则 Gatekeeper 策略与正式发布不同；不能把内部 ad-hoc `.pkg` 报告为已公证制品。

详细安装、卸载、CA 与运行路径见 [macOS 安装包](../packaging/macos/README.md)。

## Guard-only 便携归档

```bash
make package-cross-linux
```

`packaging/cross` 仍生成只包含 Guard 及安装脚本的受控评测/恢复归档，不包含 Desktop、
完整生命周期控制或运行时采集。它适合恢复到已配置环境，不是面向普通用户的完整
安装包；正式交付使用上面的平台完整包。

## 发布验证

至少执行：

```bash
make test
make desktop-build
make desktop-test
make desktop-e2e
```

安装包还必须在目标平台执行真实安装、启动、平台断连、捕获后端、故障降级和卸载验收。
测试分层见[测试](testing.md)。
