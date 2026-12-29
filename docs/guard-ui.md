# Guard 桌面与本地控制台

AgenticGuard Desktop 和 Guard Web 使用 `desktop/src` 的同一套 React 构建产物。
Desktop 通过受限原生桥访问本机控制 API；Guard 直接把同一产物嵌入
`127.0.0.1:18081`。不要维护第二套 Web UI。

## 打开方式

正式安装后从开始菜单、应用目录或 macOS“应用程序”打开 AgenticGuard。需要在本机
浏览器查看时访问：

```text
http://127.0.0.1:18081/
```

`guard ui` 会优先打开当前终端的原生 App；未安装 Desktop 或显式传入 `--url` 时，
回退到浏览器。UI 只允许绑定回环地址，自定义监听端口示例：

```bash
./bin/guard run --ui-listen 127.0.0.1:19081 ...
./bin/guard ui --url http://127.0.0.1:19081/
```

完全禁用 Web UI 时传入 `--ui-listen=""`。

## 普通用户入口

普通界面保留四个入口：

| 路径 | 页面 | 内容 |
| --- | --- | --- |
| `/` | 首页 | 保护结论、需要处理的问题、AI 使用概览和行动入口 |
| `/apps` | 我的 AI 应用 | 应用、网站和 Skill 的保护范围；应用概览与统一会话历史分 Tab，历史会话由服务端分页 |
| `/security` | 安全检查 | 本地正则、终端插件/Skill 检查和管理平台结论 |
| `/activity` | 近期动态 | 按会话说明 AI 使用、检查结果和 Agent 行动轨迹 |

普通页面不展开提示词、工具载荷和回答正文。普通视图中的检查结果仍区分“已经检查”、
“未完整检查”、“等待平台结论”和“仅发现线索”，不把扫描不到内容写成安全或禁止联网。

AI 会话按以下顺序形成一条统一记录：

1. MITM 取得明文并确认是 AI 会话时，立即写入终端会话库，再按 `app_id`、
   浏览器 bundle 家族、进程名和可执行路径反向关联 AI 资产。
2. 主动清点仍会持续识别终端 AI 资产；针对同一应用会话，如果 MITM 没有取得
   对应明文，才从该应用的本机文件或数据库读取历史并写入同一会话库。之后
   MITM 成功取得同一会话时，本机回退记录会被替换。
3. 网络会话暂时无法关联资产时仍保留原始进程名；资产身份解析出来后，详情采用
   同一套归属规则展示。

资产目录只保存应用身份、能力和证据，不再保存第二份会话正文。应用页与高级
控制台都通过 `/api/sessions` 查询统一会话库。

网络层默认对全部非豁免 TCP 先执行有界协议探测并尝试 MITM。除目标端口
`22`、`3389`、管理平台地址、内部防环路连接和经真实握手确认不兼容的连接外，
`proxy_enabled=false`、应用未选中、历史 `non_ai` 记录和资产旁路策略都不能在
探测前跳过连接。Chrome、Safari 等已确认浏览器与所有 AI Agent 默认进入 MITM
尝试；无法 MITM 时沿应用原系统代理、VPN 或直连路径回源，再由对应显式本机
适配器补充文件/数据库会话。

QUIC 降级默认开启，并在“高级 → 保护策略”中提供与 Guard 状态绑定的开关。开启时
UDP/443 返回 ICMP Port Unreachable，客户端回退后的 TLS 才会进入检查；关闭时
UDP/443 保持原始路径。界面和诊断页不得把 ICMP 降级显示成 QUIC 明文已受检查。

Guard 的会话、完整 AI 消息账本和分析数据默认保留 7 天。主库、WAL 和分析库的
容量分配为 768 MiB，AI capture 目录（包括暂存和待补传 outbox）为 256 MiB，
产品数据目录总预算为 1 GiB。任一分配超过上限时，Guard 每 30 秒维护时只清理
该类别最老约 20% 的可清理数据：SQLite 先删已关闭会话，再处理正文、旧消息和非
活动分析数据；capture 与引用它的待补传文档成对删除。active 会话、当前配置和
连接不会被删除；容量压力下活动会话的大段历史正文可被截断，但会话身份、状态和
安全结论继续保留。不到相应上限且未超过保留时间的数据不会提前清理。

## 高级控制台

专业能力通过“高级控制台”进入：

| 路径 | 兼容路径 | 页面 |
| --- | --- | --- |
| `/advanced/overview` | — | 运行总览、资产与流量分析、资源趋势 |
| `/advanced/alerts` | `/alerts` | 告警管理、搜索过滤、分页与证据展开 |
| `/advanced/assets` | `/agents`、`/skills` | AI 资产、MCP、插件和 Skill |
| `/advanced/network` | `/network` | AI 进程和 AI 网络会话 |
| `/advanced/policy` | `/domains` | 应用与网站保护规则、路由仿真 |
| `/advanced/diagnostics` | `/diagnostics` | 本机服务、平台连接、网络接管和修复 |

兼容路径只用于旧书签和深链接，新集成使用 `/advanced/*`。

告警管理复用安全检查的同一份本地事实，不维护第二套告警数据。列表支持按处置
状态、检查来源和风险级别过滤，结合全文搜索、每页数量和稳定分页定位告警；展开
单条后可核对影响、建议和未脱敏本地证据。检查未完成项显示为“待补检查”，不能
视为已通过检查或安全。

AI 会话详情按一次完整模型调用展示：请求历史、助手工具调用、工具结果和当前模型响应按
同一顺序合并到一条时间线，并由一套分页控制。旧记录中拆开的流式助手片段会先合并，
不能再把请求和响应拆成上下两组独立分页。

## 保护状态

界面以 Guard 快照为准，不能只看进程是否存在：

- `guard.ready=true` 表示 Guard 本地 API 已可用。
- `gateway.configured=false` 表示没有可用管理身份，终端进入独立模式，但本地保护
  仍应由网络接管状态确认。
- `gateway.configured=true` 且心跳失败表示管理平台不可达。只要本机数据面健康，
  Guard、本地分类和 AI 本地回源继续运行。
- `network_intercept.configured=true`、`enabled=true`、`ready=true` 且没有错误，
  才表示系统级网络接管生效。
- `network_intercept.configured=false` 表示当前只有 Guard 显式代理或安全直连，
  不能显示成完整系统保护。PF/捕获后端预检或运行中熔断后，界面明确显示“系统级
  保护未就绪”。
- `guard.quic_downgrade_enabled` 表示 UDP/443 的降级控制。缺失该字段的旧快照按
  默认开启处理；它不表示 Guard 能够解密或审计 QUIC 本身。

关闭主窗口后 Desktop 驻留托盘并继续监督本机保护。“退出并停止保护”会停止 Guard
和本机网络接管；它不等同于关闭窗口。

## 本地 API 与安全边界

Guard 每次启动生成随机本地控制 token。修改状态的请求必须携带：

```text
X-AgenticGuard-UI-Token: <当前 Guard 启动生成的 token>
```

打包后的 Desktop 通过原生桥取得 token。浏览器开发服务由 Vite 代理 `/api` 时使用
当前 Guard 注入的 token；token 不属于持久配置，也不能用于远程设备。

Desktop 的原生桥只接受回环 HTTP 和白名单 Guard API。不要在局域网或公网暴露
`18080`/`18081`，也不要从插件页面或跨站页面调用本地写接口。

## 构建与验证

```bash
make desktop-web
npm --prefix desktop test
npm --prefix desktop run test:e2e
```

`make desktop-web` 先构建 `desktop/src`，再把同一产物同步到
`internal/ui/desktopweb`。Playwright 使用内存 Guard 契约服务，覆盖普通首页、应用、
安全检查、近期动态、高级控制台的告警管理列表/分页/搜索/过滤/证据展开、独立模式、
平台断连、网络接管回退和本地控制 token。

实现与生命周期说明见[Desktop README](../desktop/README.md)。
