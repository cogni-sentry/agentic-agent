# AI 资产发现

Guard 从本机发现 AI 应用、Agent、MCP Server、Skill、浏览器扩展、IDE 集成、RAG 组件和模型运行时。发现结果以证据为基础，不把配置声明直接当作进程正在运行。

## 发现来源

- 运行进程和进程树；
- 应用包和可执行文件元数据；
- Claude、Codex、Cursor、VS Code、Cline、Windsurf、Continue 等 MCP 配置；
- Agent 和 Skill 目录；
- IDE 扩展和浏览器扩展；
- 包清单和已知 SDK 依赖；
- 经授权的资产 API 导出。

## 资产模型

终端上报：

- 稳定身份和显示名称；
- 类别和资产类型；
- 发现来源和证据；
- 安装路径和可执行路径；
- 进程存活状态；
- MCP 传输方式和能力声明；
- Skill 名称和受限内容；
- 已访问域名和网络活动；
- 代理资格和本地策略状态。

置信度只使用 `confirmed`、`possible` 和 `ghost`。存活状态区分配置声明和当前可观察进程。

密钥不会进入证据。MCP 配置解析只记录环境变量名、请求头名和能力声明，不记录对应值。

## MCP Server

每个 `mcpServers` 或 `mcp_servers` 条目都会成为独立资产。Guard 记录：

- Server 名称；
- 去除凭据和查询密钥后的命令或 URL；
- 传输方式；
- 声明的 tools、resources、prompts 和 resource templates；
- 认证声明；
- 提供证据的配置路径。

## 配置与本地数据存储

本机 AI 应用的配置、数据库和会话存储统一进入同一份资产清单，不再只作为进程
资产的附带证据：

- `asset_type=config`、`category=ai_configuration`：应用配置文件和配置目录；
- `asset_type=database`、`category=ai_database`：应用数据库和其他持久化数据库；
- `asset_type=database`、`category=ai_conversation_store`：会话记录或索引存储目录。

发现结果只记录规范化路径、存储种类、所属客户端和作用范围，不读取或上传文件
正文。Desktop 按应用把配置和数据存储聚合展示，高级控制台保留原始资产条目。
当前内置规则覆盖 Codex、DeepSeek Harness、WorkBuddy 和豆包；共享数据库、MCP
声明和凭据提示仍保持各自独立身份，不能因为路径相同而互相覆盖或重复归类。

## 代理选择

具有本地进程策略的应用/Agent 可以在资产页单独启用或关闭代理；精确域名和通配域名
也可以通过域名策略独立开启代理、强制直连或恢复观察状态。扩展、网络服务等没有可执行
进程策略 ID 的资产会显示为不可代理，但仍可用于资产展示和网络证据关联。

手动策略只决定连接是否进入 Guard 检查及其后续处理；是否显示为 AI 会话仍由本地内容
分类器确认。无法确认的进程不会作为已审计 AI Agent 展示。

## 受限清单上传

Guard 通过管理 mTLS 通道上报有界资产快照。默认不包含文件正文和大型 Skill 归档。快照包含覆盖状态和扫描问题，使不完整发现可被识别。

本地完整扫描的 CPU 工作受预算限制。连续扫描默认使用 3% 预算，可配置为
1%–10%；进程/增量扫描间隔为 30 秒，完整扫描超时为 2 小时；上述值可通过参数或
安装配置覆盖。

一次性用户态 `guard asset-scan` 的 `--cpu-budget 0` 表示不启用 CPU 节流；非零值
可在 1%–10% 内继续按指定预算节流。扫描只把普通文件作为可读取证据，FIFO、套接字、
设备和符号链接不会进入递归内容扫描，避免特殊文件阻塞或触发异常 I/O。

## 本地明文历史与证书固定应用

部分桌面 AI 应用会固定服务端证书、使用专有请求格式，或在连接中只提供不可解析的
模型封套。Guard 优先通过本地 MITM 解码并采集 AI 消息；只有 MITM 未能取得对应
会话的消息时，才由显式适配器读取应用已经落盘的会话明文，再由 `internal/explicit`
转换为与本地 MITM 相同的标准模型请求/响应，进入统一的本地正则、终端会话、管理
和平台审计链路。适配器属于 AI 资产清点，不改变网络流量的 `ai` / `non_ai` 分类和
回源路由。

该回退是终端全局策略，按应用与提供商会话 ID 仲裁：同一会话的 `capture_source=mitm`
记录存在时，本地文件或数据库快照不得重复导入；MITM 晚到时替换并删除本地回退副本。
Electron Helper 的 bundle ID 以 `.helper` 等后缀归并到所属应用，归属暂时缺失但会话
ID 明确相同的 MITM 记录仍优先于本地回退。

- 适配器位于 `internal/assets/assetdiscovery`，当前实现为 WorkBuddy 本地 JSONL
  适配器和豆包 Chromium IndexedDB 适配器。后续应用接入同一个
  `localConversationAdapter` 契约，不得各自定义第二套消息结构。
- 数据目录在 macOS、Windows、Linux 上按用户 Profile 动态定位，不依赖固定
  文件名。采集器会搜索有界目录，并在 WorkBuddy 分支/更新文件、豆包文件轮换、
  活跃写入和平滑重启后继续发现会话。
- WorkBuddy 适配器只在 `~/.workbuddy/projects` 及平台对应的应用数据根目录下识别
  带会话 ID、角色和文本内容块的 `.jsonl` 记录；`ai-title`、`cwd`、模型和
  `reasoning` 记录经过结构校验后分别进入标题、工作区、模型和安全分析视图，
  不凭扩展名或任意 JSON 字段猜测明文。
- WorkBuddy 的正常模型调用优先走 MITM：其 `POST /v2/chat/completions` 请求以
  gzip 压缩 OpenAI 兼容 `model/messages/tools` JSON，并携带
  `X-Conversation-ID`。Guard 在分类和结构提取前解码请求，保留上游原始压缩体，
  用该会话 ID 与本地 JSONL 的 `sessionId` 对齐；本地适配器在对应 MITM 捕获存在时
  不生成 `local_history` 副本。
- 活跃 LevelDB 写日志通过有界 WAL 解析读取；已压缩的不可变表被复制到权限受限
  的临时快照目录后只读打开。Guard 不获取正在运行应用的数据库锁，也不修改其
  文件。
- 提取出的角色、正文和时间被转换为与本地 MITM 相同的
  `AIContentStructure` / `AIMessagePreview`，沿用 `BoundAIContentStructureForStorage`
  的消息数和字节上限，并由现有 AI 消息组件展示。逐条消息的 `role` 保持为
  `user`、`assistant` 等既有角色。
- 本机会话只关联到拥有该本地存储的应用或进程。共享 App ID 的 MCP/插件配置，
  以及仅与通用显示名同名的浏览器扩展不得继承会话，避免跨资产重复计数。
- 持久化审计结构必须直接保留 `event`、工具名、调用 ID、错误标志和结构化参数，
  不能先转成合成模型请求再解析而丢失事件语义。存储窗口裁掉旧消息、工具或长
  正文时，顶层 `truncated` 必须为真，不能把不完整窗口报告成完整会话。
- 历史窗口只裁掉更早轮次时，保留消息仍可构成完整请求或响应的检查对象；完整性按
  实际保留且进入检查的消息分别判断。只有某个方向的保留消息本身被截断，该方向才
  能报告“检查未完成”；旧轮次省略保留在窗口覆盖元数据中，不连带否定当前完整回复。
- 会话标题只有在完整的会话对象结构同时存在时才采用；当应用只保留了消息或
  嵌入元数据时使用带会话 ID 后八位的通用名称，不把权限、工具或内部字段误当
  标题。
- 资产清单中的 `local_sessions` 只保留有界、脱敏的展示副本，不进入管理平台资产
  清单。安全分析使用独立的内存快照，保留未经预览脱敏的正文；资产适配器在每次
  清点后将其交给统一安全管线，转换为标准 Chat Completions 请求/响应，执行与
  MITM 相同的本地规则并生成 `mode=local_history` 的终端 AI 会话。
- 隔离的用户会话扫描子进程只通过父子进程管道把未经脱敏的瞬时快照交给 Guard
  主进程；快照不写入扫描日志、资产数据库或管理平台资产清单。
- 管理平台已配置时，本地会话通过与网络 AI 审计相同的 `allow/block` 上报协议和
  去重标识进入平台语义审计；平台离线时仍完成本地正则和终端安全处理，并沿用
  可靠 outbox。每次只重新处理内容摘要、规则版本或本地审计修订发生变化的会话。
  未变化的轮询和 Guard 重启不会重复产生平台任务。
- 单个 WAL 文件读取上限为 32 MiB，单库快照上限为 256 MiB，单次最多处理
  250,000 条写入；WorkBuddy 单次最多读取 256 个 JSONL 文件、单文件 64 MiB、
  合计 128 MiB；单次交给安全管线的瞬时快照合计最多 32 MiB，以留在 Desktop
  64 MiB 的父子进程/IPC 传输上限内。每个资产保留最近 50 个会话；展示副本和
  瞬时安全分析副本分别受各自的消息数与字节上限约束。
- 新的应用适配器必须先验证自身的数据结构，再输出规范化消息；不得仅凭 JSON
  形状、域名或“AI”字样猜测明文。

## 配置

```text
--asset-discovery=true|false
--asset-full-scan=true|false
--asset-interval 30s
--asset-full-interval 15m
--asset-timeout 2h
--asset-cpu-budget 3
--asset-home PATH
--asset-export surface=/directory
--asset-api-source FILE
```

## 限制

- macOS 和 Windows 的受保护目录需要相应隐私或访问权限。
- TCC 或 ACL 失败会表现为覆盖缺口。
- 极短生命周期进程可能在下一轮扫描前退出。
- AI 产品目录和配置格式变化后需要更新发现规则。
