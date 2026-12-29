# 终端可视化、分析库与独立运行

本文只约束 Guard 和 Desktop 的终端侧展示与数据路径。外部管理连接始终是可选的：
凭据缺失、损坏或服务暂时不可达，都不能阻止 Guard 启动、本地识别或业务联网。

## 1. 视觉与信息结构

Desktop 维护独立的明暗语义色令牌：

| 语义 | 浅色 | 深色 | 用途 |
| --- | --- | --- | --- |
| 画布 / 表面 | `#f6f7f9` / `#ffffff` | `#0c111b` / `#151c29` | 页面与卡片 |
| 主色 | `#0b57d0` | `#4c8dff` | 主操作、AI、选中态、图表主线 |
| 辅助工具 | `#0f766e` | `#5eead4` | MCP、内存趋势 |
| 成功 / 警告 / 危险 | `#1e7a3c` / `#8a5a00` / `#c62828` | `#68d39a` / `#f3c46d` / `#ff8585` | 保护、风险和错误 |

新增语义色必须复用本文定义的色板，不能在业务组件中写入另一套硬编码颜色。

普通界面先回答“当前是否受保护、有哪些需要处理的问题、AI 如何使用”，再给出行动：

- 首页展示保护结论、保护缺口、待确认线索、AI 使用和 Agent 行动摘要；
- “我的 AI 应用”按应用、网站和 Skill 组织保护范围；
- “安全检查”合并本地正则、终端插件/Skill 检查和管理平台补充结论；
- “近期动态”用普通语言展示会话结果，不展开提示词、工具载荷和回答正文。

完整遥测保留在高级控制台：

- 运行总览展示 24 小时 AI/非 AI 会话、AI 资产环图、资源仪表和三条历史趋势线；
- AI 资产页显示类别构成、运行、保护、网络证据、风险和 Skill 扫描覆盖；
- 网络与进程页显示 AI 进程画像、会话构成、流量体量、热门去向和会话明细；
- 全流量桑基图展示“本地应用 → 实际路由 → 目标”，可切换真实字节量或会话数、
  AI 会话或全部网络会话；纯 IPv4/IPv6 目标保留为独立“IP 直连”节点；
- 资源区显示 CPU、Guard 进程内存和终端数据卷的当前值及历史趋势。

Guard 的 `http://127.0.0.1:18081/` 与 Desktop 不是两套维护页面。Desktop 的
`desktop/src` 是唯一前端来源：`npm --prefix desktop run build` 生成静态包后由
`scripts/sync-desktop-web.mjs` 同步到 `internal/ui/desktopweb`，Guard 通过
`go:embed` 原样提供同一个 HTML、CSS 和 JavaScript。旧 `dashboard.html` 已删除，
不得重新增加只用于浏览器的第二套页面。

Guard 只在提供入口 HTML 时注入本次启动的随机控制 token；静态资产保持构建产物
原样，并带一年 immutable 缓存。页面复用相同的 `--canvas`、`--accent`、成功、
警告、危险和中性色。浏览器导航使用以下路径，刷新或前进后退时恢复对应页面：

| 页面 | Guard 路径 |
| --- | --- |
| 首页 | `/` |
| 我的 AI 应用 | `/apps` |
| 安全检查 | `/security` |
| 近期动态 | `/activity` |
| 高级运行总览 | `/advanced/overview` |
| 高级 AI 资产 | `/advanced/assets`、兼容 `/agents`、`/skills` |
| 高级网络与进程 | `/advanced/network`、兼容 `/network` |
| 高级保护策略 | `/advanced/policy`、兼容 `/domains` |
| 高级检查与修复 | `/advanced/diagnostics`、兼容 `/diagnostics` |

`make desktop-web` 会执行构建与同步。Tauri、Linux、macOS 和 Windows 安装包构建
也会在编译 Guard 前同步同一产物，避免 App 已更新而 Web 页面仍是旧版本。

## 2. 会话内容边界

Guard 在本地 MITM 内先分类再决定是否保存内容：

- **AI 会话**保存模型名称和完整结构化消息对。确认 AI 后请求/响应分别在 8 MiB
  窗口内保留全部角色与工具内容，不对单条消息或 4096 字符预览做截断；旧版纯文本
  预览继续保留 4096 字符兼容上限。流式 SSE 按事件拼接，令牌等字段先脱敏；
- **非 AI 会话**只保留识别阶段已有的应用、目标、方法、路径、路由、原因、状态、
  时长和字节数，不保存请求或响应正文；
- 未命中已知大模型消息格式的内容确定性归类为 **非 AI 会话**，不保存正文；
- 请求分类和内容分析会先解码可还原的 HTTP `Content-Encoding`，响应捕获支持
  SSE、gzip、deflate 和 zstd，解码后最多保留 8 MiB；只有达到绝对窗口上限时才
  标记截断。解码只作用于分类、存储和审计副本，原始线缆字节仍原样回源；
- WorkBuddy 的 `POST /v2/chat/completions` 使用 gzip 压缩的 OpenAI 兼容
  `model/messages/tools` JSON。Guard 在分类前解压并将 `X-Conversation-ID`
  作为会话来源标识，因此其模型消息由 MITM 采集并保持与本地会话 ID 对齐；
- WebSocket 单帧、中继缓冲和消息重组共享 8 MiB 硬边界；缓冲区按实际数据增量
  增长，避免突发流量为每条连接预分配大块内存或复制多份相同 payload；
- Desktop 的 AI 表格按模型、API 格式、流式状态和角色消息展示请求与响应，不再直接
  渲染截断 JSON；旧记录只有原始预览时也必须兼容解析。非 AI 表格只显示识别元数据；
- 分类预算（前 6 个请求/消息、8 MiB）与展示采集分离：确认 AI 后使用有界完整请求流
  和响应流，保留上下文开头以及最新 user/tool 消息，并解码 JSON、SSE、gzip/deflate/
  zstd 响应，在同一详情中按“请求 → 模型响应”配对展示；
- AI 会话详情聚焦应用、路由和完整消息对，不重复展示具体连接列表；单条客户端取消
  或历史中断不能把包含正常完成连接的聚合行标成异常；
- 首页只放最近少量会话卡片，完整回顾使用分页 API，不把全部历史加载到页面。

正文预览只用于本机可视化，不上传为新字段。管理平台可用时仍使用既有 AI 审计协议，
平台离线时预览保留在本地 SQLite，并按同一保留策略清理。

AI 消息采用终端全局的 **MITM 优先、本地存储回退** 策略，按应用和提供商会话 ID
仲裁：同一会话已有 `capture_source=mitm` 的 AI 记录时，本地 JSONL 或数据库快照
不再导入；MITM 晚于本地回退到达时，以 MITM 记录替换回退副本并删除旧行；之后的
资产刷新也不得重建回退副本。只有 MITM 没有取得该会话的 AI 消息时才导入本地历史。
Electron 应用的 `.helper` / network-service bundle ID 归并到所属应用 ID 参与仲裁。

## 3. 专用分析数据库

终端使用两个 SQLite 文件：

```text
guard.db             会话、配置、资产清单、策略等事实数据
guard.db.analytics   全局统计与分析数据
```

会话、资源和资产的写路径在同一操作中更新分析库中的小时或 15 分钟桶：

- `traffic_hourly`：按 UTC 小时和 AI 类别维护会话数、活动数、字节数增量；
- `session_facts`：记录每个会话上一次计入桶的值，用于把关闭、字节增长或类别
  变化转换为增量，避免重算全表；
- `resource_buckets`：保存 CPU 总和/峰值、内存总和/峰值、主机内存总量、
  磁盘使用/总量；
- `asset_state` / `asset_kinds`：资产变化时覆盖当前已清点的汇总值。

`/api/snapshot` 的 `analytics` 只读取分析库中的桶和当前资产汇总。首页不得对
`sessions`、配置或资产事实表执行 `COUNT`、全表聚合或为了画图加载全表。会话列表
即使支持按条件分页，也属于明细分页路径，不能替代统计路径。

分析库与主库使用不同的 SQLite 连接。运行中遇到分析读写错误时，Guard 记录并显示
存储错误，不能因此切断网络；若启动阶段发现存储无法初始化，控制器必须保持或恢复
直连模式，不能留下半初始化的系统捕获规则。

从旧版本升级且分析库不存在时，启动阶段执行一次 `sessions_backfill_v1` 对账：只读取
保留窗口内和仍活动的会话，按会话 ID 重放增量，因此重跑或分析库只写入部分数据时
也不会重复计数。迁移完成后在分析库记录版本，后续页面刷新和会话列表不会扫描事实表
做全局统计。

主库保存或删除会话时，会在主库事务内写入分析对账标记，成功的分析库更新完成后
才清除该标记。数据库繁忙、跨库更新中断或进程重启留下标记时，下一次维护从主库
重建缺失的 `session_facts`，同时删除主库已经不存在或超出保留窗口的孤儿事实；
`session_facts_reconcile_v2` 首次运行还会修复旧版本已经产生的历史漂移。分析失败
不能只留下无法再次定位的孤儿统计，首页统计和会话分页必须以同一条主库事实为准。

网络记录明细直接由主库按状态、路由、AI 分类、搜索词和排序字段执行 SQLite 分页，
不受 Guard 内存缓存条数限制。分类页签显示完整保留周期的汇总，`/api/sessions` 的
`total` 必须与对应汇总一致；24 小时指标和图表仍使用窗口字段。删除会话、清理已关闭
会话以及条数/容量维护会在删除主库事实后同步撤销分析事实并扣减趋势桶。

## 4. 资源采样与持久化

Guard 每 15 秒采样一次资源，不依赖 Desktop 是否打开：

- CPU：Guard 进程累计 CPU 时间在两次采样间的增量；
- 内存：Guard 进程 resident set，相对 500 MiB 产品预算展示；
- 磁盘：AgenticGuard 自有数据目录（数据库、WAL/SHM、分析库与本地状态），不读取
  整机卷占用；
- 原始快照还保留 Go heap、Goroutine 和活动会话数。

15 分钟窗口写入分析库后，图表读取窗口内平均值或高水位。macOS、Linux 和 Windows
分别使用本机 API 读取进程与主机数据，缺少某项指标时记录为零并在详情中保留
已经采到的其他指标，不阻止 Guard 启动。首页绘制最近 24 小时 CPU、内存、终端数据
三条波动曲线。性能验收目标为 Guard 不超过 `0.2 CPU`、常驻内存不超过 `500 MiB`、
产品数据目录不超过 `1 GiB`；这是产品目标和实机验收阈值，不表示三个平台都由内核
强制执行同一个 CPU 上限。

平台硬背板不同：Linux 把 Guard 放入 `0.5 CPU`、`500 MiB` 的 cgroup 硬额度，
Windows 使用 `0.2 CPU` 的 Guard Job Object，macOS 不提供等价的进程 CPU 硬配额，
通过把 Guard 的 Go 调度并行度限制为 `GOMAXPROCS=1`、持续采样和安装态交互负载验证
控制峰值。`GOMAXPROCS=1` 把 Go 执行并行度限制为一核量级，仍不等同于 0.5 核硬配额。
SQLite 的 `768 MiB` 与 AI capture 的 `256 MiB` 分配共同构成 `1 GiB` 产品数据
目录预算，由 Guard 在所有平台执行。

`0.2 CPU` 阈值用于常规交互负载和安装态验收，例如首页、策略页、空闲看门狗和普通
应用连接同时运行；不能把它描述成任意饱和压测下的硬限制。最大吞吐压测必须单独
记录吞吐、延迟、CPU 和内存峰值，不得用常规负载结果代替饱和容量结论。

## 5. 数据容量与时间配置

默认同时执行以下策略：

- 保留时间：**7 天**；
- 产品数据目录总预算：**1 GiB**；
- 主库、WAL 和分析库合计：**768 MiB**（`--db-max-bytes` 超过时自动回落）；
- AI capture 目录（完整内容、暂存和待补传 outbox）：**256 MiB**。

记录超过 7 天时按保留时间清理。SQLite 超过 **768 MiB** 时，每次 30 秒维护只删除
最老约 20% 的可清理数据：先删除最旧的已关闭会话；如果仍超限，再以相同比例处理
最旧会话正文、完整 AI 消息账本中的旧消息和非活动分析桶。AI capture 目录超过
**256 MiB** 时，同样每次从最老内容开始清理约 20%，并同步删除引用该文件的待补传
outbox 文档；刚写入一分钟内的 capture 有保护期。不到各自阈值且未超过 7 天的历史
数据不会因预留其他文件空间而提前删除。

活动会话、当前配置、资产身份和当前连接不会被容量清理删除；如果只剩活动会话
仍超过阈值，Guard 会从最旧的会话开始，清除占用最大的请求/响应正文结构并标记为
已截断，同时保留会话身份、状态、型号和已经形成的安全检查结论。
完整 AI 消息账本也受同一时间和容量限制；删除后，如果仍在使用的对话再次提交历史，
Guard 会把缺失消息按完整消息重新检查并幂等上报。清理后执行 WAL 截断与增量压缩；
旧版本留下的完整主库备份会在成功维护后删除，不重复占用配额。

所有平台都可直接配置 `guard run`：

```text
--state-db <path>
--db-max-bytes 805306368
--db-retention 168h
--db-retain-sessions 0
```

`--db-retain-sessions=0` 表示仅使用时间和容量限制；需要更小的会话清单时可设置正数，
它与其余限制同时生效。`--db-max-bytes` 是主库、WAL 与分析库的共享上限，最大为
768 MiB；capture 的 256 MiB 分配独立执行，保证两者合计不超过 1 GiB。

托管安装的配置入口：

| 平台 | 容量 | 时间 | 可选的关闭会话硬上限 |
| --- | --- | --- | --- |
| macOS PKG 构建 | `AGENTICGUARD_DB_MAX_BYTES` | `AGENTICGUARD_DB_RETENTION` | `AGENTICGUARD_DB_RETAIN_SESSIONS` |
| Linux `.run` 构建 | `AGENTICGUARD_DB_MAX_BYTES` | `AGENTICGUARD_DB_RETENTION` | `AGENTICGUARD_DB_RETAIN_SESSIONS` |
| Linux 安装 | `install.env` 中 `GUARD_DB_MAX_BYTES` | `GUARD_DB_RETENTION` | `GUARD_DB_RETAIN_SESSIONS` |
| Windows 脚本 | `-DBMaxBytes` | `-DBRetention` | `-DBRetainSessions` |
| Windows `guard install` | `--db-max-bytes` | `--db-retention` | `--db-retain-sessions` |

修改 `install.env` 后必须通过对应生命周期控制器重启 Guard，不能只重启 Desktop。

## 6. 独立运行

Guard 判定可选管理连接是否可用时，同时检查服务地址、Transport CA、客户端证书和
私钥。文件缺失、不可读或解析失败时进入“独立模式”，并将不可用原因放入快照的
`gateway.error`；只有服务地址但没有凭据不算完成配置。

独立模式下：

- Guard 的 `/healthz`、本地 MITM、资产发现、进程策略、会话分页、SQLite、资源趋势
  和 Desktop 正常工作；
- 未提供 `--local-mitm-dir` 时，在状态库同目录创建终端专用 `local-mitm` CA；
- 安装器生成并信任该终端专用根证书；根 CA 不属于管理平台凭据，卸载时一并清理；
- 确认 AI 使用 `local_ai_fallback` 在终端本地访问源站，非 AI 使用 `local_direct`
  本地回源；两者都继续遵循当前直连、系统代理或 VPN 出口路径；
- 不启动心跳、软件升级、中心策略、origin relay 和需要上传的运行时采集等依赖外部
  管理连接的后台任务；
- Desktop 显示“独立模式 · 本地保护”，不把缺少管理连接显示成配置失败或网络故障。

依赖管理连接的 Skill 扫描、中心策略和软件升级保持“未连接”状态，本地资产、
会话、资源和保护策略不因此停用。后续导入有效终端凭据后，控制器重启 Guard 并自动
恢复连接能力。

## 7. 异常熔断

配置错误、证书错误、管理平台不可达和 Guard 内部异常必须分开处理：

1. 管理凭据错误只降级为独立模式，不启动不完整的 mTLS 客户端。
2. 平台不可达时保留本地 MITM 与系统捕获，AI 在终端直接回源。
3. Guard panic、MITM/透明桥异常、本地健康检查连续失败、看门狗丢失或捕获状态无法
   验证时，立即撤销 PF、nftables 或 WinDivert。
4. 撤销前先恢复被 Guard 接管的原始系统代理；不能简单关闭用户原有 VPN 代理。
5. 生命周期控制器错误退出也必须进入清理路径，Guard 卡死由独立看门狗清理同一终端
   的网络规则，不能等待管理平台恢复。

独立模式启用网络接管前仍须通过本地 CA 信任、显式代理、透明桥和独立看门狗检查；
任一预检失败就退回安全直连。

## 8. 验证要求

至少覆盖：

```bash
go test ./internal/telemetry ./internal/ui ./internal/explicit ./guard
npm --prefix desktop test
npm --prefix desktop run build
npm --prefix desktop run test:e2e
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./...
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./...
```

分析库测试必须证明：独立文件可单独读取、会话关闭和字节增长不重复计数、资产布局
不重复计数、资源无需打开页面也会写入、7 天与共享容量清理生效、非 AI 正文不落库、
AI 内容有界且脱敏。生命周期测试必须覆盖无凭据启动、平台断网时保持本地代理，以及
Guard 被强制停止或冻结后的规则清理。真实 PF、nftables、WinDivert 和系统代理
恢复仍需分别在对应操作系统执行，不能以交叉编译代替。

Linux 必须以 `AGENTICGUARD_E2E_NETWORK_MODE=nftables` 运行真实链路矩阵。nftables
用例从 UID `1000-65534` 发起普通用户流量，并验证平台断网回退、QUIC 降级开关、
规则清理与 SIGSTOP 后的独立 watchdog 熔断；不得用 `auto` 选择结果替代显式模式
验证。
