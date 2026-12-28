# AgenticGuard Desktop

AgenticGuard Desktop 是当前终端的本地控制应用，通过 Guard 本机 `/api/*` 接口读取状态、资产、策略和诊断信息。

Desktop 不登录远端管理平台，也不直接持有 root 私钥。上游 Gateway 只作为 Guard 心跳和路由状态显示；没有管理凭据时仍以独立模式工作。

## 产品边界

- 一个 Desktop 实例只管理本机 Guard。
- Desktop 启动时通过受限生命周期控制器启动 Guard。
- 退出并停止保护时停止 Guard 和本机网络接管。
- 安装后，后续启动不再要求管理员密码。
- 使用 Tauri 2 和系统 WebView，不打开浏览器页面。
- Guard 的 `127.0.0.1:18081` 直接嵌入本目录的同一构建产物，不维护第二套 Web UI。
- 原生桥只接受回环 HTTP 和白名单 Guard API。

## 主要页面

默认界面面向使用 AI 应用的普通用户，保留四个入口：

- 首页：先显示“有多少 AI 连接有检查记录、看懂多少工具行动、保护多少应用和网站”这些实际价值，再把保护缺口、未完整检查的连接、扫描线索、待检查插件和普通连接异常分开呈现。每项问题都包含发生了什么、对用户意味着什么、Guard 看到的证据和可执行动作。
- 我的 AI 应用：把 Agent 与进程、策略和网站规则整理为应用、连接过的网站和相关 Skill；应用概览与会话历史使用 Tab 切换，历史会话由服务端分页。MITM 成功取得的会话优先；没有对应 MITM 明文时，才用主动清点得到的本机文件或数据库历史回退。两者写入同一会话库，应用页与高级控制台读取同一数据源。浏览器 helper 按 bundle 家族归回所属浏览器，可执行路径也可反向关联资产；仍无法识别的网络会话保留并直接展示进程名。浏览器使用只有在精确主机的流量内容结构得到确认后才显示，域名本身不作为分类证据，同公司域名的其他子域也不会被合并进来。
- 网络采集默认覆盖全部非豁免 TCP 并先尝试 MITM；仅目标端口 22、3389、管理平台、内部防环路和经真实握手确认的 MITM 不兼容连接允许直接回源。Chrome、Safari 等已确认浏览器与所有 AI Agent 不要求手工开启才尝试检查。
- 安全检查：把 AI 请求/响应的正则结果、AI 插件与 Skill 风险结果、管理平台结合上下文的综合判断放在同一页，按来源分别显示覆盖、命中、未完成与结论边界。这是安全产品，普通视图直接展示命中的敏感信息和可核验依据，不做脱敏展示。
- 近期动态：把会话翻译成连接结果，并提供“AI 应用 → Guard 观察层 → 网站”的安全路径和 Agent 行动时间线。时间线按消息顺序展示请求、工具调用、工具结果和回答；普通视图不展开提示词、工具载荷或回答正文。
- 普通首页的状态提示采用完整、可读的主语和结果，例如“codex的连接没有经过检查”；非紧急的保护不可用状态使用紧凑提示条，并只提供“查看原因”，技术细节留在诊断页。

原有专业能力完整保留在“高级控制台”：

- 运行总览：保护状态、AI 资产环形统计、24 小时会话趋势、资源趋势和 AI/非 AI 会话分流。
- 告警管理：复用安全检查的本地事实，提供告警列表、分页、全文搜索，以及处置状态、检查来源和风险级别过滤；单条告警可展开影响、建议和本地证据。
- 资产清单：Agent、MCP、其他资产、证据、访问域名和本地代理控制；详情会显示跨客户端部署谱系、一致副本或变体数量。
- 网络与进程：只展示能由 AI 资产、经内容确认的浏览器 AI 使用、策略或 AI 会话证明与 AI 使用相关的进程与网络会话。会话详情会显示请求/响应协议、传输方式、工具调用、推理和服务端工具等规范化协议画像，即使记录中没有对话正文也不会显示为空。页面复用简洁视图的 AI 应用、AI 使用统计和会话范围，不再展示非 AI 进程或非 AI 会话。
- 保护策略：全局暂停、网关检查、App 条件、域名条件和路由仿真。
- 检查与修复：本机服务、网络接管范围、存储、心跳、资产覆盖和运行时采集。

窗口关闭后应用继续驻留托盘并保持本机保护；“退出并停止保护”才会停止 Guard 与网络接管。

只有 `network_intercept.configured=true`、`enabled=true`、`ready=true` 且状态无错误时，
界面才显示系统级保护生效。PF/其他捕获后端预检失败或熔断后，即使 Guard 显式代理仍
可用，界面也明确显示“系统级保护未就绪”，不再显示“本地保护中”。

Desktop 启动时会向受限控制器登记 Guard 和退出 watchdog，并在运行期间持续探测本机
Guard `/healthz`；Guard 意外消失时自动按退避策略重新请求启动。完成 Full Disk Access
确认后会先注销旧 Desktop 的 watchdog，再重启 Desktop，避免旧 watchdog 在重启空档误停
Guard。macOS 的 `network-safety` 周期恢复任务通过 `AbandonProcessGroup=true` 保留由它
启动的 Guard 子进程，确保 Desktop 监督被暂停或 Recovery 路径接管时 Guard 仍能持续运行。

## 开发

```bash
npm install
npm run dev
```

开发服务把 `/api` 转发到 `http://127.0.0.1:18081`。浏览器写入操作需要 `window.__AGENTICGUARD_UI_TOKEN__`；打包后的 Desktop 通过原生桥获得令牌。
正式 `npm run build` 会把同一产物同步到 `internal/ui/desktopweb`，由 Guard 提供并注入本次启动的本地令牌。

## 验证

```bash
npm run build
npm test
npm --prefix ../e2e install
npm --prefix ../e2e run test:desktop

source "$HOME/.cargo/env"
cd src-tauri
cargo test --lib
```

Playwright 使用内存 Guard 契约服务验证概览、资产、MCP 详情、Skill 预览、策略、网络会话、网关检查和断连恢复。

连接管理平台时，Guard 每 15 秒同步当前终端最近 24 小时的管理平台安全检查结论。该接口只返回风险级别、动作、类别、摘要和建议，不返回完整对话、原始证据引用或匹配正文；断网时保留上次结果并单独标记同步错误。

## 打包

```bash
source "$HOME/.cargo/env"
npm run tauri:app
```

正式安装包从仓库根目录生成：

```bash
make package-linux
make package-windows
make package-macos
```

安装包包含 Guard、Desktop、平台原生网络入口和生命周期控制。CA 与 mTLS 凭据单独由管理平台签发。

## 凭据导入

未在安装阶段提供凭据时，Guard 和 Desktop 进入独立模式，不显示阻断页面；后续可在诊断中可选导入：

```text
CA bundle：MITM Root CA + Transport Root CA
mTLS bundle：客户端证书 + 匹配私钥
```

原生桥校验大小、PEM 内容和私钥边界，写入仅当前用户可访问的临时文件，调用受限控制器后删除临时文件。独立模式的本地 MITM CA、会话、配置、资产和统计不依赖这一步。

## 平台差异

- macOS：使用 root Guard、受限 sudoers 控制器和系统 PF。
- Linux：使用 root 生命周期控制器、eBPF/nftables 和 WebKitGTK/GTK。
- Windows：使用计划任务、WinDivert，以及安装后的 Desktop 与 Guard 监督关系。

各平台安装与卸载见[安装包文档](../docs/packaging.md)。
