# 使用与本地开发

## 构建

要求：

- Go 1.26.11 以上；
- Desktop、前端构建和 Playwright 需要 Node.js 22 以上；
- Desktop 原生构建需要 Rust、Tauri 和当前平台工具链。

```bash
make build
make desktop-web
```

Guard 输出到 `bin/guard`。`make desktop-web` 构建 `desktop/src` 并同步同一产物到
`internal/ui/desktopweb`，Guard 通过 `go:embed` 提供本地 Web UI。

## 独立运行与连接管理平台

没有 CA/mTLS 凭据时，直接启动 Guard 会进入独立模式：

```bash
./bin/guard run \
  --listen 127.0.0.1:18080 \
  --ui-listen 127.0.0.1:18081 \
  --local-mitm-dir ./state/local-mitm \
  --state-file ./state/guard-state.json \
  --state-db ./state/guard.db \
  --bridge-socket ./state/guard.sock
```

独立模式继续提供显式代理、本地 MITM、AI/非 AI 分类、本地 AI 正则、资产和 Skill
清点、SQLite 分析与 Desktop/Web UI；不会启动管理心跳、软件升级、中心策略、
origin relay 或上传型运行时采集。

连接管理平台时由平台签发终端身份。生产凭据应放在受保护目录，不应提交 Git：

```bash
./bin/guard run \
  --gateway gateway.example:8443 \
  --gateway-server-name gateway.example \
  --gateway-ca ./certs/ca.pem \
  --client-cert ./certs/mtls.pem \
  --client-key ./certs/mtls.pem \
  --local-mitm-dir ./state/local-mitm \
  --app-id com.example.target \
  --state-file ./state/guard-state.json \
  --state-db ./state/guard.db \
  --bridge-socket ./state/guard.sock
```

主要参数：

| 参数 | 默认值 | 用途 |
| --- | --- | --- |
| `--listen` | `127.0.0.1:18080` | 本地显式代理 |
| `--ui-listen` | `127.0.0.1:18081` | 本地 UI/API |
| `--network-intercept` | `true` | 请求系统级网络接管 |
| `--network-intercept-mode` | 平台默认 | `auto`、`nftables`、`pf` 或 `windivert`；当前 Guard 的动态 QUIC 开关所用的 Linux 后端为 nftables |
| `--pass-through-tcp-ports` | `22,3389` | SSH/RDP 直通端口 |
| `--runtime-capture` | 默认关闭 | 启用由管理平台显式下发的可选运行时插件 |
| `--gateway-failure-mode` | `fail-open` | 兼容开关；平台网络中断始终本地回源，显式策略仍可阻断 |

`--app-id` 是 AgenticGuard 自身向管理平台上报时使用的身份，不是未识别进程的
默认应用。无法解析进程 `AppID` 时，会话保留并展示实际 PID、进程名和可执行路径；
这些信息也无法取得时才显示为未知，不会改写成命令行配置的 `--app-id`。

平台原生捕获失败或安全看门狗不可用时，Guard 应保持或降级为直连模式，不能继续报告
系统级接管 ready。安全直连构建可使用：

```bash
AGENTICGUARD_NETWORK_INTERCEPT=false make package-macos
```

## 本地 UI

```bash
./bin/guard ui
```

有 Desktop 时优先打开原生 App；没有时访问 `http://127.0.0.1:18081/`。页面路径、
控制 token 和保护状态语义见[Desktop 与本地控制台](guard-ui.md)。

## 查看状态

```bash
./bin/guard status --state-file ./state/guard-state.json

./bin/guard status \
  --state-file "/Library/Application Support/AgenticGuard/guard-state.json" \
  --system

curl --noproxy '*' -fsS http://127.0.0.1:18080/healthz
curl --noproxy '*' -fsS http://127.0.0.1:18081/api/snapshot
```

租约包含 Guard 存活、PID、Gateway、终端身份和平台。`/healthz` 分开报告
`local_ready` 与 `platform_available`；平台不可用但 `local_ready=true` 是正常的本地
自治状态。

## 已安装生命周期控制

Linux 和 macOS：

```bash
sudo /usr/local/agenticguard/bin/agenticguard-control status
sudo /usr/local/agenticguard/bin/agenticguard-control start
sudo /usr/local/agenticguard/bin/agenticguard-control stop
sudo /usr/local/agenticguard/bin/agenticguard-control quit
```

修改管理上游使用受限的 `configure --gateway HOST:PORT --server-name NAME`。Desktop
会先用现有 mTLS 身份验证新地址，成功后再原子更新配置并重启；失败时恢复旧配置。

Windows 使用安装目录下的 `agenticguard-control.ps1` 和 Desktop。生命周期和部署细节
见[部署与生命周期](deployment.md)。

## Desktop 与测试

```bash
make desktop-install
make desktop-build
make desktop-test
make desktop-e2e
```

完整测试分层和发布门禁见[测试](testing.md)。

## 故障排查

1. 先检查 `/livez` 和 `/healthz` 的 `local_ready`。
2. 平台不可用时查看 `platform_available=false`，不要据此停止本地代理。
3. `network_intercept.configured=false` 表示系统级保护未生效，先看诊断和看门狗。
4. 检查本地 MITM CA、Transport CA、终端证书有效期和系统信任。
5. 出现 PF/nftables/WinDivert 异常时执行 `agenticguard-control stop`，先确认
   捕获规则、系统代理和普通网络恢复，再调查内部故障。
6. 安全看门狗或捕获金丝雀失败后不要连续强制重启；修复原因后再显式 `start`。
