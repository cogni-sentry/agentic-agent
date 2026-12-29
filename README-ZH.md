# Agentic Agent

[![开源协议：Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-D22128?logo=apache&logoColor=white)](LICENSE)
[![Go 1.26.11+](https://img.shields.io/badge/Go-1.26.11%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![Desktop：Tauri](https://img.shields.io/badge/Desktop-Tauri-24C8DB?logo=tauri&logoColor=white)](desktop/README.md)
![macOS](https://img.shields.io/badge/macOS-supported-000000?logo=apple&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-supported-FCC624?logo=linux&logoColor=black)
![Windows](https://img.shields.io/badge/Windows-supported-0078D4?logo=windows&logoColor=white)

[English](README.md) | [简体中文](README-ZH.md)

Agentic Agent 是 AgenticGuard 的终端独立仓库，包含 Guard 数据面、管理平台下发的
运行时采集插件分发、生命周期控制、Desktop 应用，以及 macOS、Linux、Windows 安装包工具。

它面向不希望理解网络协议、代理或抓包原理的普通用户：自动发现本机正在使用的 AI
应用，默认检查这些应用与 AI 服务之间的连接，并把结果翻译成“是否受保护、发现了
什么、需要怎么处理”。

![AgenticGuard Desktop 中文界面演示：保护状态、AI 应用与会话历史、安全检查结果、近期动态和处理证据、保护设置](docs/assets/agenticguard-demo-zh.gif)

> 动图使用内置演示数据，循环展示保护状态、应用会话历史、安全检查结果、
> 近期动态证据和保护设置等主要用户流程。

## 试用未签名预览版

AgenticGuard 目前处于早期未签名预览阶段。macOS、Linux 和 Windows 预构建安装包及
对应的校验文件可从 [GitHub Releases](https://github.com/cogni-sentry/agentic-agent/releases)
获取。当前安装包标记为 `Unsigned Preview`：macOS 使用 ad-hoc 签名，Windows 安装器
没有 Authenticode 签名，因此 Gatekeeper 或 SmartScreen 可能会警告。

本预览版用于评估，不应作为生产环境的安全边界。安装需要管理员或 root 权限，并会配置
系统级网络接管、本地证书信任、服务和生命周期控制。请在安装前阅读
[跨平台安装流程与授权边界](docs/installer-flow.md)。当前系统级网络检查范围覆盖兼容的
HTTP/TLS AI 流量；Guard 不检查 QUIC/HTTP3 明文、DNS 或 UDP/443 以外的 UDP。默认情况下，
平台网络层对出站 UDP/443 返回 ICMP Port Unreachable，促使支持回退的客户端改用可检查的
TCP/TLS；该 QUIC 降级可在终端或管理策略中关闭，关闭后 UDP/443 恢复原始路径。非 AI
或无法识别的连接，以及捕获后端故障，均按文档中的回源或 fail-open 规则处理。
AgenticGuard 不能替代操作系统隔离、最小权限、短期最小范围凭据，或重要操作前的人工审批。

## 项目价值

- **看得清**：自动汇总正在使用的 AI 应用、访问过的 AI 网站、会话和扩展，不需要
  用户手工维护资产清单或阅读原始日志。
- **默认保护**：发现到的 AI 应用自动纳入安全检查，不需要学习代理规则或逐个配置
  网站；暂停保护也不会阻止应用正常联网。
- **结论可行动**：把检测结果整理成发生了什么、意味着什么、建议如何处理，并明确
  区分“需要确认”“检查未完成”和普通连接失败，避免把线索误报成攻击。
- **本机优先**：识别、规则检查、会话整理和统计都在终端本地完成；无法确认的连接
  直接放行，不把技术可见性不足伪装成安全通过。
- **开箱可用**：没有管理平台凭据时仍可独立运行；需要集中管理时再通过 mTLS 接入，
  不把平台可用性变成终端联网和保护的前提。
- **跨平台交付**：同一套用户界面和保护能力覆盖 macOS、Linux 与 Windows，并随
  安装包提供 Desktop、Guard 和独立网络安全看护。

## 当前能力

- 自动发现本机 AI Agent、桌面应用、浏览器中的 AI 使用、相关网站、配置与本地会话。
- 通过管理平台策略或显式配置的独立 DeepSkills 端点扫描发现的 Skill，并保留文件
  位置、检查结论、引擎标识以及不完整和限流等待状态。
- 在本机检查 AI 连接，识别请求、响应、工具调用和返回结果，非 AI 或无法识别的连接
  立即回源，网络异常时优先保证正常联网。
- 提供面向普通用户的安全检查页，集中呈现内容线索、AI 扩展风险和可选的综合分析。
- 提供应用、网站和保护状态视图，可按应用暂停或恢复保护，并解释每项保护的生效范围。
- 将连接整理为近期动态和行动时间线，帮助用户理解 AI 最近做了什么。
- 支持本地独立运行、可选管理平台协同、简体中文/英文界面和受控的本地数据留存。
- 提供 Guard、Desktop、生命周期控制、网络看护和安装/卸载工具，覆盖三大桌面平台。

## 代码范围

- `guard/`：本地 MITM、AI/非 AI 识别、系统级网络接管、管理连接状态、内部故障网络
  熔断和托管运行。
- `internal/`：终端采集、策略、持久化以及共享客户端协议契约。可选的运行时插件包
  由管理平台集中保存并通过 mTLS 下发，不在终端构建包内。
- `desktop/`：负责 Guard 生命周期、本地诊断和凭据管理的 Tauri 桌面应用。
- `packaging/`：Linux `.run`、macOS `.pkg`、Windows NSIS 和跨平台便携包。

外部管理服务不属于本仓库设计范围。Guard 只保留可选的版本化 HTTPS/mTLS 客户端接入
契约，不携带或依赖服务端实现。没有管理凭据时自动进入本地独立模式；AI/非 AI 分流、
内容边界、本地资产与会话、资源趋势和 SQLite 统计继续工作。

统计分析使用独立 `guard.db.analytics`，默认保留七天。主库、WAL 与分析库共享
768 MiB，AI capture、暂存文件与待补传 outbox 共享余下 256 MiB，使产品数据目录
保持在 1 GiB 预算内。任一分配超限时，每次维护清理最老约 20% 的可清理数据，
活动会话、配置与当前连接不会被删除。源站回源始终由终端本地完成。

系统级捕获、管理服务可达性和捕获后端失败属于不同状态。服务离线不撤销本地捕获；
捕获后端预检或运行中探针失败必须 fail-open。状态语义和运维步骤见：

- [网络接管](docs/network-interception.md)
- [跨平台网络可用性](docs/network-safety-cross-platform.md)
- [macOS 网络接管故障处理手册](docs/macos-network-safety-runbook.md)

Desktop 支持简体中文与英文界面切换，所选语言会保存在本机。

## 产品界面

### 本机 AI 安全态势

![中文 Desktop 首页，展示本机 AI 安全状态、保护覆盖与待处理事项](docs/assets/screenshots/zh/home.jpg)

### AI 应用发现与保护

![中文 Desktop AI 应用页，展示发现的应用和逐应用保护控制](docs/assets/screenshots/zh/apps.jpg)

### 运行时与资产总览

![中文 Desktop 运行总览，展示 AI 资产构成、连接趋势与资源占用](docs/assets/screenshots/zh/overview.jpg)

### 网络与进程可见性

![中文 Desktop 网络与进程页，展示 AI 连接、流量趋势和热门目标](docs/assets/screenshots/zh/network.jpg)

## 构建与测试

要求 Go 1.26.11 以上。Desktop 还需要 Node.js 22 以上、npm、Rust 和对应平台的
Tauri 构建依赖。

```bash
make build
make test
make desktop-web
```

原生 Guard 二进制输出到：

```text
bin/guard
```

Guard 本地 Web 控制台直接嵌入 Desktop 的同一构建产物。单独重新构建前端时运行：

```bash
make desktop-web
```

`npm --prefix desktop run build` 也会自动同步嵌入 Web 资源。

构建 Linux Guard 目标：

```bash
make build-guard-linux
```

Desktop、控制器和生命周期测试不会启用生产 PF。macOS 真实 PF 脚本必须在生产 Guard
停止后运行隔离 anchor，执行前请阅读故障处理手册。

验证 Desktop：

```bash
make desktop-install
make desktop-build
make desktop-test
make desktop-e2e
```

构建安装包：

```bash
make package-linux
make package-windows
make package-macos
```

在干净的 Docker 环境中构建 Linux 安装包，宿主机不需要安装 Go、Node.js、Rust
或 Tauri 系统库：

```bash
make docker-build
make docker-build-clean
```

`docker-build` 复用 Docker 层缓存；`docker-build-clean` 使用 `--pull --no-cache`
强制从零构建。两种方式都会把安装包及 SHA-256 文件写入 `dist/`。受限网络可通过
`APT_MIRROR`、`GOPROXY`、`GOSUMDB`、`NPM_REGISTRY` 和 `CARGO_SPARSE_INDEX`
传入构建参数，工具链镜像替换参数见 [Dockerfile](Dockerfile) 顶部。构建网络使用
私有 CA 时，可通过 BuildKit secret 传入，例如
`DOCKER_BUILD_ARGS="--secret id=build_ca,src=/path/to/ca-bundle.pem"`。

三端安装器使用统一的预检、授权、部署、启动验证、安装后授权和完成阶段；macOS 的
完全磁盘访问、Linux 的 sudo/root 与 Windows 的 UAC 按平台独立处理。详见
[跨平台安装流程与平台授权边界](docs/installer-flow.md)。

端到端执行器统一位于 [`e2e/`](e2e/README.md)。Linux 安装包测试需要测试 PKI；若
仓库本地没有 `gateway-pki`，请设置 `AGENTICGUARD_E2E_PKI_DIR`。

详细说明见[终端文档](docs/README.md)。

## 开源协议

Agentic Agent 采用 [Apache License 2.0](LICENSE) 开源协议。你可以依据该协议使用、
修改、分发本项目并将其用于商业用途；分发时需保留许可证以及适用的版权和署名声明。
第三方组件仍遵循其各自的许可证。
