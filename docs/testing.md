# 测试

## Go

```bash
make test
```

覆盖 Guard、网络后端、资产发现、运行时采集插件分发、策略、协议和 Desktop 支撑代码。

平台检查：

```bash
make test-linux
make test-windows
make test-race
```

文档与本地链接：

```bash
make docs-check
```

交叉构建：

```bash
make build
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./...
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./...
```

外部运行时插件由管理平台独立维护。终端仓库只验证插件下载、大小与 SHA-256、
ZIP 安全性、本地安装和生命周期控制：

```bash
go test ./internal/runtimeplugin -count=1
```

## E2E 目录

需要启动 Guard、Desktop、安装包或系统网络后端的可执行 E2E 统一位于
[`e2e/`](../e2e/README.md)。依赖包内私有符号的 Go 回归仍与实现同目录，以免为目录
形式复制生产逻辑。

## Desktop 应用

```bash
make desktop-build
make desktop-test
make desktop-e2e
cd desktop && npm run tauri:build
```

Desktop 回归必须覆盖真实 Tauri WebView 与真实本机 Guard 的连接，而不能只依赖
mock 页面：

- 未授予完全磁盘访问时，后台会话 watcher 不进入受保护的豆包容器目录；
- watcher 在工作线程执行，同一时刻最多一个检查，不得阻塞窗口主线程；
- `0001-01-01T00:00:00Z` 等未设置时间显示为“—”或“从未”，不能显示极大天数；
- `network_intercept.configured=false` 显示“未启用/显式代理”，不能误报为已完整
  保护或“Guard 未集成”；
- 中英文模式在空数据和真实资产数据下逐页检查，除语言切换按钮外不得残留中文；
- 暂停与恢复保护必须从 Desktop 成功写入并回读真实 Guard 状态。
- 新增的高风险或需要确认告警必须在窗口右下角弹出；同一告警刷新后不得重复，低级别提示和检查覆盖缺口不得触发告警弹窗。

## 安装包

在目标平台构建安装包。Linux 安装 E2E：

```bash
AGENTICGUARD_E2E_PKI_DIR=/secure/test-pki make package-linux-e2e
```

## 终端整改回归

分析库、AI 内容边界、资源采样和独立模式的核心自动化：

```bash
go test ./internal/telemetry ./internal/explicit ./internal/ui ./guard
```

AI 外链发现、离线规则和请求阻断的聚焦回归：

```bash
go test ./internal/proxypolicy ./internal/telemetry -run 'TestExternalAccess'
go test ./internal/explicit -run 'TestLocalExternalAccess|TestLocalMITMBlocksDisallowedExternalAPI|TestPublishPendingNetworkSessionsUploadsMetadataOnce'
cd desktop && npm run test && npm run build
```

其中 `internal/explicit/external_access_test.go` 会经过本地 MITM 的 HTTP 请求
处理链访问受控 TLS 源站：放行用例校验源站收到原始请求体，阻断用例校验请求在
回源前得到 `403`。`internal/telemetry` 用例同时关闭平台连接，验证终端仍能展示、
决策并在重启后恢复本机规则。

相关用例必须覆盖：

- 主库与分析库分离，首页统计仅从分析库桶读取；
- 会话增量、7 天保留和主库/分析库共享容量；
- AI 内容长度、脱敏、SSE 提取，以及非 AI 内容不落库；
- AI 请求的 gzip、deflate、zstd 和多层 Content-Encoding 必须使用同一有界解码路径；已解码内容不得二次解压，解码失败必须区分编码不支持、数据不完整、解压超限和解码错误；
- 供应商协议矩阵必须通过终端本地 MITM 到受控 TLS 源站实测 OpenAI Chat Completions、OpenAI Responses、Anthropic Messages、DeepSeek、Gemini 和豆包；逐项验证源站线上字节不变、模型与双向消息解析、协议识别，以及请求和响应规则检查完整；
- 单元测试不得探测或重置宿主机的真实网络连接；系统级副作用通过显式适配器注入，
  只有 Guard 守护进程装配真实实现；
- Desktop 未打开时资源样本仍持久化；
- 缺少管理凭据时 `/livez`、`/healthz`、独立模式和本地识别后直接回源可用；
- Desktop 色谱、图表、AI/非 AI 筛选与内容展开的 Playwright 回归。
- Guard Web 与 Desktop 使用同一嵌入资源，入口 token 可执行本地控制，路径刷新与
  浏览器前进后退保持对应页面。
- `network_intercept.configured=false` 时 Desktop 不把显式代理误报为完整保护，普通
  E2E 必须显示“系统级保护未就绪”。
- PF 透明路径金丝雀失败后立即回退直连；冷却期结束后后台守护仍不得自动重装，显式
  启动成功后才重新启用。

Linux 网络整改必须分别运行两种真实后端，不能只跑 `auto`：

```bash
AGENTICGUARD_E2E_NETWORK_MODE=ebpf \
  sudo -E bash e2e/linux/proxy-circuit.sh

AGENTICGUARD_E2E_NETWORK_MODE=nftables \
  sudo -E bash e2e/linux/proxy-circuit.sh
```

两套矩阵都验证在线双向消息（请求/响应）审计由终端上报、源站始终由终端本地回源、
非 AI 本地处理、平台断网与恢复、
临时 Guard 被 SIGSTOP 后的独立 watchdog 熔断、捕获规则清理和原服务恢复。eBPF
客户端进入隔离 cgroup；nftables 客户端以 UID `1000-65534` 的普通用户运行，
不能通过捕获 root 流量绕过真实策略。

macOS 的 PF/系统代理、Linux 的 eBPF/nftables 和 Windows 的 WinDivert 熔断仍需在
各自系统执行真实生命周期脚本。当前验收范围要求 macOS 和 Linux 实机矩阵；Windows
不要求原生 WinDivert E2E 作为阻塞项，但必须保持构建和测试二进制可交叉编译。
交叉编译不能表述为实机网络验证。

macOS 控制器和隔离数据面回归至少执行：

```bash
./packaging/macos/scripts/tests/lifecycle-control.sh
./e2e/macos/isolated-network-e2e.sh
./e2e/macos/isolated-system-proxy-e2e.sh
```

真实 PF 脚本不得与生产 Guard 共用 anchor。若生产接管仍在，先执行
`agenticguard-control stop`；失败后必须验证普通网络恢复，不能只检查测试进程退出。

## 发布门禁

- Go 测试和交叉构建通过；
- Desktop 前端、单测、Playwright 和 Tauri 构建通过；
- 外部运行时插件管理测试通过；
- Linux 安装包 E2E 通过；
- Guard 能通过 mTLS 连接管理服务并完成 HTTPS 请求。
