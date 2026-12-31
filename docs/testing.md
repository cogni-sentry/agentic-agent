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

网络代理与回源专项矩阵：

```bash
make test-network-proxy
```

该目标固定运行透明桥、显式 MITM、系统代理回注、证书/传输旁路、回源失败回退、
PF 规则和进程归属的竞态与静态检查。完成安装并停止生产 Guard 后，可在 macOS
执行真实隔离数据面矩阵：

```bash
AGENTICGUARD_E2E_GUARD=$PWD/bin/guard \
AGENTICGUARD_E2E_GATEWAY=127.0.0.1:28443 \
AGENTICGUARD_E2E_SERVER_NAME=gateway \
AGENTICGUARD_CREDENTIALS_DIR=/secure/test-pki \
  make test-network-proxy-e2e
```

后者顺序验证动态本地代理回注与端口切换、真实 PF 本地回源/fail-open，以及显式
HTTP/SOCKS5 代理、平台在线/离线和 fence 清理。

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
make desktop-native-test
make desktop-e2e
make desktop-live-e2e
make desktop-package
```

`make desktop-e2e` 是浏览器级 UI 契约回归，使用 Vite 和 mock Guard，不能当作真实
终端数据链路证明。`make desktop-live-e2e` 启动当前源码构建的真实 Guard，页面直接
加载 Guard 嵌入的同一套 Web 资源，并通过真实控制 API 验证全局保护和 QUIC 开关
往返；它仍不替代 Tauri 原生桥的编译测试。发布安装包前必须运行 `cargo test` 和
Tauri 构建，并在目标系统启动安装后的 Tauri 应用，连接真实 Guard 做一次人工或平台
原生自动化 smoke；不得用 mock Playwright 结果宣称已经验证真实 Tauri WebView。

Desktop E2E 在每条用例前通过 `e2e/desktop/mockGuard.ts` 的独立回环短连接重置
mock Guard；reset 是幂等测试基础设施操作，只允许对连接/超时做有界重试，HTTP
非 200 必须立即失败，不得跳过或放宽产品断言。

回归必须覆盖：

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
go test ./internal/pfuid ./internal/windivert -run 'QUIC|UDP'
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
- 文件级 AIMatch 的单个解码内容单元上限为 16 MiB；未变更单元必须复用摘要缓存，超限单元必须返回 `incomplete/content_unit_exceeds_match_limit` 且不能阻止同一捕获中其他有界单元继续扫描，不得把未扫描内容写成完整检查；
- 供应商协议矩阵必须通过终端本地 MITM 到受控 TLS 源站实测 OpenAI Chat Completions、OpenAI Responses、Anthropic Messages、DeepSeek、Gemini 和豆包；逐项验证源站线上字节不变、模型与双向消息解析、协议识别，以及请求和响应规则检查完整；
- 每条内置 AI 正则的协议回归必须覆盖原始、LF、CRLF 和 Unicode 格式控制变体；恶意变体命中目标规则，良性白样本不得命中任何规则，且命中区间/证据保留原始解码内容；
- 每个 AIMatch 结果必须携带引擎、规范化器、规则包版本与规则包指纹；读取快照和会话时，身份不匹配的旧结果必须隔离为 `incomplete/ruleset_changed_recheck_required` 或同等覆盖缺口，保留 SQLite 历史原文但不得计入当前完整检查/当前告警；本地历史状态必须包含完整身份并在变化后幂等重评；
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
- QUIC 降级规则必须分别验证默认关闭、显式开启后的 ICMP 拒绝、关闭后恢复原始路径、热更新无需重启 Guard，
  以及 ICMP 拒绝不会被伪装成已解析的 AI 会话；Guard 不得新增 UDP 数据面监听。
- Linux nftables E2E 必须从普通用户发起实际 UDP/443 探测：显式开启后被内核拒绝
  （本地 socket 可能表现为 `EPERM` 或 `ECONNREFUSED`），通过认证控制 API 关闭后应
  投递到受控 UDP/443 监听器，再开启后重新被拒绝，且 Guard PID 不变化。
- macOS 安装态可显式运行真实 PF 端口不可达与 TLS 回退用例：

  ```bash
  AGENTICGUARD_LIVE_PF_QUIC_TEST=1 \
    go test ./internal/pfuid -run 'TestLivePFQUIC' -count=1
  ```

  该用例把 UDP/443 探测与后续 TLS 连接固定到同一个解析地址，并要求 TLS 响应的叶证书
  由已安装的 AgenticGuard 本地 MITM CA 签发；如果只绕过 PF 直连源站则失败。

  Linux nftables 与 Windows WinDivert 的规则测试和交叉编译通过，仍不能替代对应
  系统上的实机网络验收。

Linux 网络整改必须显式运行当前生产后端 nftables，不能只跑 `auto`：

```bash
AGENTICGUARD_E2E_NETWORK_MODE=nftables \
  sudo -E bash e2e/linux/proxy-circuit.sh
```

在隔离的特权 Linux 容器中可先运行聚焦的网络层用例，验证真实 nftables 规则和
QUIC 开关往返：

```bash
sudo AGENTICGUARD_E2E_BIN=./bin/guard-linux \
  bash e2e/linux/nftables-quic-smoke.sh
```

该矩阵验证在线双向消息（请求/响应）审计由终端上报、源站始终由终端本地回源、
非 AI 本地处理、QUIC 降级开关往返、平台断网与恢复、临时 Guard 被 SIGSTOP 后的
独立 watchdog 熔断、捕获规则清理和原服务恢复。客户端以 UID `1000-65534` 的普通
用户运行，不能通过捕获 root 流量绕过真实策略。

macOS 的 PF/系统代理、Linux 的 nftables 和 Windows 的 WinDivert 熔断仍需在
各自系统执行真实生命周期脚本。当前验收范围要求 macOS 和 Linux 实机矩阵；Windows
不要求原生 WinDivert E2E 作为阻塞项，但必须保持构建和测试二进制可交叉编译。
Windows 独立看门狗必须通过 `/api/control-status` 判断捕获状态，不得读取
`/api/snapshot`。交叉编译不能表述为实机网络验证。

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
- Desktop 前端、单测、mock Playwright、真实 Guard Web UI E2E 和 Tauri 构建通过；
- 外部运行时插件管理测试通过；
- Linux 安装包 E2E 通过；
- Guard 能通过 mTLS 连接管理服务并完成 HTTPS 请求。
