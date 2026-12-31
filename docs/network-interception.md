# 网络接管

Agentic Guard 使用操作系统原生网络接管后端，不依赖第三方网络桥接器。

## 通用流程

1. 操作系统网络接管后端只把符合条件的 TCP 连接送到 Guard。QUIC 降级开启时，
   内核在 UDP/443 出站路径直接返回 ICMP Port Unreachable；Guard 不接收或回源 UDP。
2. Guard 把连接归属到进程或 AI 资产，并读取进程保护策略。未开启保护的应用在
   TLS 终止前恢复原始 TLS/TCP 字节流，不会因为全量接管而进入 MITM。
3. 对开启保护的进程，Guard 完成本地 TLS 终止、HTTP/1.1 或 HTTP/2 解析和
   `ai` / `non_ai` 二态识别。AI 分类只看客户端请求方向：
   标准 `system`、`developer`、`user`、`assistant`、`model`、`tool`、`function`
   消息、等价的 OpenAI/Anthropic/Gemini/Responses/MCP/A2A 调用结构，或第一方浏览器
   AI provider 目录中的域名与已解密通用生成操作同时匹配。静态资源、登录、设置、
   心跳、遥测、非生成 API 和相似域名不能仅凭 Provider 归属进入 AI 路径。
4. 请求侧消息必须在去压缩、还原分片等处理后参与分类；服务器响应不得反向确认 AI
   会话。首个参与检查的请求确认不是 AI 消息后，该请求及后续内容走 `local_direct`，
   不再继续读取或分类；同进程同目标连续出现传输不兼容时，后续连接恢复原始
   TLS/TCP。单个请求最多检查 8 MiB；超过预算且未命中标准消息时按 `non_ai` 处理。
5. `non_ai` 由终端沿原网络链路本地回源，不上报请求/响应正文，也不进入 Gateway
   的 AI 消息审计处理链。
6. 只有由请求确认的 `ai` 在平台可用时使用终端 mTLS 向管理平台上报明文请求和响应。
   响应采集只发生在会话已经由请求确认 AI 之后；SSE 会重建完整响应，WebSocket
   会合并传输分片并重建可审计的逻辑响应。
   平台接口只返回 `allow/block`，不代理或回注 AI 消息；终端始终本地回源并负责把
   响应交付应用。默认策略是异步上报后立即透传，不等待平台结果；管理员可在 Web
   页面开启“AI 决策等待”，开启后请求发送前和响应交付前各自最多等待 3 秒，超时
   或接口异常时直接继续业务，保证业务可靠性。
7. 平台可配置审计或防护模式：审计模式即使发现攻击也只记录、不阻断；防护模式命中
   指定告警时返回 `block`，由终端终止对应请求或响应。`non_ai` 始终由终端直接回源；
   管理平台不可用时，确认的 AI 也由终端本地回源，PF/nftables/WinDivert 和本地 MITM
   保持运行。
8. 只有 Guard、MITM、透明桥或本地数据面内部故障才触发网络熔断并清理捕获规则。

## 管理面与数据面边界

管理平台只提供控制、资产与会话元数据、AI 审计、策略和决策能力，不承担终端到
目标站点的源站连接。Guard 的 `GatewayAddress` 是管理面客户端协议地址，不是业务
流量必须经过的出口。

| 流量或状态 | 源站连接由谁建立 | 管理平台参与方式 |
| --- | --- | --- |
| 已确认 `non_ai` | 终端，沿原直连、VPN 或本机代理路径 | 不发送请求/响应正文，不参与回源 |
| 已确认 `ai`，平台在线 | 终端本地 MITM 后直接连接源站 | 接收明文审计并返回 `allow/block`；不代理、不回注正文 |
| 已确认 `ai`，平台离线 | 终端本地直接回源 | 仅保留待补传队列，不阻塞业务 |
| Opaque TCP、无 SNI TLS | 终端沿原网络路径直通 | 只显示终端观测到的连接元数据 |
| 证书或 mTLS 不兼容 | 终端用原始 TLS/TCP 直接回源 | 不接收原始连接，也不重建代理侧 TLS |
| 显式访问管理平台端点 | 终端直连管理平台 | 用于心跳、上传和决策接口，不访问第三方目标 |

会话中的 `local_ai_gateway` 表示“终端本地 MITM + 可用时走 AI 审计/决策协议”，不是
把请求或响应交给管理平台代理。管理平台 Web 中看到的目标站点、进程和会话信息来自
终端上报，不能据此推断管理平台连接过该目标。

仓库中为兼容历史版本保留的 `openGatewayConnect` 等 gateway CONNECT 兼容入口不属于
当前启用的本地数据路径；当前 PF/nftables/WinDivert 流程必须先完成本地协议探测，并把
AI、非 AI、opaque 和证书直通分别交给本地回源。`origin relay` 默认关闭，当前部署也
明确关闭其域名转发；后续回归必须继续验证活跃路径不会选择管理平台作为源站代理。

AI 资产、Provider、MCP/A2A、会话和流量类型只由终端分类器识别。Gateway 不再根据
域名、路径、JSON 消息或消息对重新识别 AI；它只接收终端确认的 `ai` 结论，执行
消息审计、访问策略、阻断和留痕。`non_ai` 在终端直接回源；Gateway 会拒绝未确认
AI 的本地 MITM 上送，不能借用平台识别器补判。
从旧分类版本升级时，Guard 会清除仅由 Provider 域名或任意路径确认的 AI 会话正文与
网络 AI 资产；带有消息结构、角色、RPC 方法，或“第一方浏览器 provider + 通用生成
操作”证据的历史记录会保留。

macOS 同时发现系统代理里的本地 HTTP、HTTPS 与 SOCKS 监听端口。无认证 SOCKS5
CONNECT 会在透明桥内还原目标域名，再保留应用身份进入本地 MITM；SOCKS4、认证型
SOCKS、UDP ASSOCIATE 和非 TLS AI 端口不截断握手，原样交给本地代理，确保网络
连续性。PF 健康检查同时核对 filter 与 NAT/rdr 两张规则表，任一缺失都会清理残留
规则并降级直连。

尚未命中标准消息或预算耗尽仍未命中的请求都确定为 `non_ai`，并路由到终端本地回源
（直连，或复用原来的系统代理/VPN 出口）。
Guard 不使用“应用 + 主机”缓存绕过后续连接的 MITM，因为同一主机可能同时提供
非 AI 与 AI 接口；每个新 TLS 连接仍由终端本地解析和分类，确认非 AI 的请求不上送
Gateway。低 UID 和后端系统服务同样进入策略判断与有界协议探测；无法识别协议或
无法取得明文时直接回源，不因 UID 整体跳过审核。

操作系统重定向规则只能接管新连接。Guard 每次从尚未接管进入网络接管 ready 时，
都会枚举已建立的非回环 TCP 连接并重置其中尚未确认需要直通或回源的连接，使浏览器
重新建连后进入本地 MITM；管理平台离线不影响这一步。Guard 自身及其子进程、
管理平台端点、Guard 保留源端口、SSH/RDP 等硬直通端口和显式
`--network-intercept-bypass-process` 不参与重置。历史 `non_ai`、应用未选中或
`proxy_enabled=false` 都不是已确认的放行结论，不能阻止重置和随后的有界协议探测。

确认 AI 后，终端同时创建或更新本地 `terminal_network` 资产。资产包含
Provider、协议（HTTP 模型 API、MCP、A2A、Embedding、WebSocket）、进程、
主机、时间和分类证据，并由现有终端 inventory 通道准确上报管理平台。平台只
接收、去重和展示该结果，不根据 Gateway 流量再次识别 AI 资产。

当前 TLS 连接一旦完成本地证书交换，不能在链路中途无状态地切回原始 TLS，因此
本地 MITM 会覆盖该连接内的后续请求，并逐请求确认本地回源及是否执行 AI 审计/决策。
终端会话页
展示分类原因、本地路由和流量；因策略直连或客户端证书拒绝而产生的历史 bypass
仍单独标记，但不会基于非 AI 结论缓存整台主机。

## QUIC 降级与 TLS 接管

Guard 不终止或回源 QUIC，而是采用内核级降级方案，让应用主动回到可检查的 TCP/TLS：

- macOS PF 对出站 UDP/443 使用 `block return-icmp(port-unr)`，IPv6 使用
  `return-icmp6(port-unr)`。
- Linux nftables 在独立 filter output chain 对 UDP/443 使用
  `reject with icmpx type port-unreachable`。本机发包路径可能同步返回 `EPERM`
  或 `ECONNREFUSED`，两种结果都表示 QUIC 降级已生效，客户端应回退 TCP/TLS。
- Windows WinDivert 丢弃匹配的出站 UDP/443，并构造带原始报文引用的 IPv4 ICMP
  Destination Unreachable 或 IPv6 ICMPv6 Destination Unreachable 回送本机发送端。

支持回退的客户端会立即把该 HTTPS 操作切换到 TCP/TLS，随后由对应用户开启保护的
进程进入本地 MITM。Guard 不打开 UDP 监听、不保存 QUIC 状态、不做 HTTP/3 终止或
独立 QUIC 回源。QUIC 降级默认关闭，可在终端“高级 → 保护策略”或管理平台的代理策略
中显式开启；关闭后 UDP/443 恢复原始路径且不再返回 ICMP。管理平台下发新策略和终端
修改都会持久化并热更新规则，无需重启 Guard。

该方案要求客户端支持从 QUIC 回退到 TCP/TLS。只提供 HTTP/3、WebTransport 或私有
QUIC 的服务会在降级开启时不可用；可通过开关关闭。UDP/443 以外的 UDP 和 DNS 不在
降级或 TLS 检查范围内。

## 显式非 AI 白名单

对明确只承载非 AI 流量的目标，管理平台代理策略和终端 `/api/non-ai-bypass` 可以
配置白名单。规则必须同时指定应用身份（`app_id` 或 `process_path`）与精确
`host:port`；若同时填写 `app_id` 和 `process_path`，两者都必须匹配。不允许
Provider 通配符或自动域名旁路，单终端最多 500 条。Guard 完成有界的 TLS SNI
探测后命中规则，保留原始 TLS 字节直连源站，不再执行本地 TLS 终止和内容分类；
会话显示为 `mode=non_ai_whitelist`。

白名单不应填写同时承载模型 API 的共享主机。例如豆包的版本化模型主机虽然也承载
控制接口，仍不可整站加入白名单；只能用于管理员确认整台主机或端口均为非 AI 的
专用目标。

## macOS

- PF 把业务 TCP 的目标端口 `1:65535` 重定向到回环桥；完整审核规则不得增加
  root、低 UID 或 VPN 网卡/端口整体豁免。
- 已有连接对账中，Chromium Network Service 和 Safari 的
  `com.apple.WebKit.Networking` 辅助进程会被终止并由应用自动重建连接；Guard
  不退出 Safari、Chrome 主程序。无法在不影响用户进程的前提下精确重置的普通连接
  只记录带 PID 和目标地址的错误，不做猜测性杀进程。
- 透明目标使用专用 `127.0.0.2:18082`，避免清理 state 时影响使用 `127.0.0.1` 的本地服务；Guard 管理 `lo0` 上的该别名。
- 仅 SSH `22`、RDP `3389`、管理平台目标，以及 Guard 自己的精确监听端点和
  内部出源端口池明确直通；不得整段放行 `127.0.0.0/8`、`::1` 或 VPN 网卡。
  Guard 的内部端口池为 `33000-35047` 与 `35048-37095`，低于正常系统临时端口
  范围。两个连续池各提供 2048 个端口，避免浏览器网络进程重建连接时耗尽保留端口。
  系统代理监听端点会按动态发现的端口应用单独回环 `rdr pass` 规则，防止
  系统代理流量绕过检查；应用访问其他回环业务服务仍进入审核。
- 运行中每 2 秒重新核对可达的回环代理端点。透明桥的端点判断、代理进程/
  连接识别和 PF 规则消费同一份并发安全快照；VPN 或本机代理在 Guard 启动后
  出现或切换端口时，新端点无需重启 Guard 即可进入透明检查路径。
- 对已识别的 VPN 进程，Guard 同时直通其在隧道地址上监听的 TCP 控制 RPC 和已经
  建立的 VPN 控制连接。不能等待客户端连接建立后才发现端点，否则建连阶段的短 RPC
  可能先被 PF 接管，形成 VPN 尚未连上因而无法获得豁免的循环。
- macOS 通过 `net.Interfaces` 和接口地址 API 枚举 VPN 接口，不启动 `ifconfig`
  子进程；只有进程身份与控制连接归属仍使用一次 `ps`/限定 VPN 进程族的 `lsof`
  快照，避免扫描无关 TCP 连接。
- 透明桥恢复原始目标后再执行资产策略。
- 只有本地 MITM、系统信任链、显式代理和透明路径预检均通过后才安装 PF 规则；管理平台 ready 不是安装条件。
- 安装时会确认 PF 主规则实际引用 `com.apple/*`，不能只凭子 anchor 中存在规则就报告 ready。
- 运行中每 2 秒同时核对主规则引用和当前终端的
  `com.apple/agenticguard-<terminal-hash>` 子规则。规则被
  其他进程清空时立即恢复；PF 查询失败时按内部数据面故障处理，先清空并解除
  捕获，不能继续保持虚假的 ready 状态。
- 透明桥完成有界协议探测；HTTP/TLS 之外的 opaque TCP 在策略判断后立即使用独立
  源端口回源，不二次交给 Guard，也不等待默认的 10 秒拨号超时。

## Linux

- Linux 只使用 nftables。旧 eBPF 后端无法表达 UDP/443 的 ICMP Port Unreachable，
  已从 Guard、安装器和 E2E 中删除；`auto` 与显式 `nftables` 选择同一实现，
  显式 `--network-intercept-mode=ebpf` 会在参数校验阶段被拒绝。
- nftables 使用 `REDIRECT` 和 `SO_ORIGINAL_DST` 还原 TCP 原始目标，并用独立
  `quic_downgrade` output chain 对 UDP/443 执行
  `reject with icmpx type port-unreachable`。开关热更新只重建这一精确表，不启动
  UDP 监听或把 QUIC 报文送入 Guard。
- TCP 进程识别通过 Linux `inet_diag` netlink 读取 socket inode，并以限频缓存
  扫描 `/proc/<pid>/fd` 映射 PID；`sock_diag` 不可用时退回所有 Linux 版本都提供
  的 `/proc/net/tcp*`。
- 进程快照最多每 5 秒刷新一次，失败后 30 秒退避；cache miss 不会触发
  `lsof`、`ss` 或逐连接 `/proc` 扫描。本地代理监听进程识别也使用同一
  netlink/procfs 路径。
- 运行时采集可使用独立 cgroup 子树。
- SSH `22` 和 RDP `3389` 默认直通，保护远程管理。
- 不使用 origin relay 承载或回注 AI 消息；终端保持本地回源，只在管理平台可用时
  上报明文。默认上报后立即透传；开启 Web 决策等待后最多等待 3 秒的放行/阻断决定。

## Windows

- WinDivert 把符合条件的 TCP 反射到 Guard。
- TCP owner-PID 用于关联 AI 应用和进程树。
- 管理平台不可用时仍保留 WinDivert、本地 MITM 和确认 AI 的本地回源路径；
  `non_ai` 不依赖平台。
- WinDivert 同时读取出站 UDP/443。降级开关开启时，它丢弃匹配的 QUIC 报文并注入
  引用原报文的 ICMPv4/ICMPv6 Port Unreachable；关闭时把 UDP 报文原样回注。Guard
  不保留 UDP socket 或 QUIC 会话状态。
- 网络看门狗在出现多次快速失败后撤销接管。
- SSH 和 RDP 默认直通。

## 显式代理

显式代理用于 curl、自动化和隔离测试：

```bash
./bin/guard run \
  --listen 127.0.0.1:18080 \
  --network-intercept=false \
  --gateway gateway.example:8443 \
  --gateway-ca ./certs/ca.pem \
  --client-cert ./certs/mtls.pem \
  --client-key ./certs/mtls.pem \
  --app-id com.example.client

curl --proxy http://127.0.0.1:18080 \
  --cacert ./certs/mitm-ca.crt \
  https://example.com/
```

正式安装包使用平台原生入口。

## 故障行为

- PF 只有在独立的 `com.agenticguard.network-safety` root 看门狗存活时才会启用；
  安装事务中断或看门狗缺失时直接进入直连模式。
- macOS 另外运行独立常驻观测器 `com.agenticguard.network-fence`。它不调用 Guard 或主控制器，只检查本地 `/healthz`；异常时先按产品状态文件恢复被接管的原始系统代理，再读取 terminal-scoped anchor 租约仅清当前终端策略。无状态文件时只清理指向 AgenticGuard 端口的旧配置，绝不误关用户的第三方代理。
- 启用 PF 前验证直连透明路径、本地 MITM、系统信任链和显式代理数据路径。默认
  `GUARD_MANAGE_SYSTEM_PROXY=false` 保持用户原系统/VPN 代理不变，由 PF 捕获应用
  到本地代理端点及本地代理的出站连接；Guard 回源时复用动态发现的本机 HTTP
  CONNECT 代理。
- 仅显式启用 `GUARD_MANAGE_SYSTEM_PROXY=true` 的兼容模式会把符合条件的无认证
  HTTP/HTTPS 手动系统代理交接给 Guard，并保存原始 server/port/enabled 供停止、
  卡死或熔断时恢复。PAC、认证代理、SOCKS 系统配置和不匹配的上游不会被改写。
- 持续运行时公网/用户代理探测不是本地数据面健康的唯一依据。外部探针失败时先限频并
  保留已健康的 Guard/PF，避免公共站点抖动造成接管重建；本地 `/healthz` 连续失败、
  PF anchor 连续缺失、系统代理指向 Guard 自身形成回环、MITM CA 失效或本地健康路径
  明确故障时，才清理规则并进入直连/恢复流程。
- PF 安装后的透明路径金丝雀若确认普通应用无法经 PF 联网，立即回退直连并记录失败。
  后台网络守护按 60 秒起、逐次翻倍且最多 30 分钟的指数退避重新执行完整验证，
  避免秒级重装循环，同时允许瞬时代理/VPN 或启动竞态在恢复后自动重新接管；显式
  启动或重新配置可立即重试。
- 所有实际启用 PF 的路径（手动启动、安装自动启动、桌面启动和升级交接）都必须执行
  同一透明路径金丝雀，不能只等待 anchor 存在。控制器或独立安全组件清空当前终端
  anchor 后，Guard 必须把它视为权威的 fail-open 信号，保持直连直到新进程显式重启；
  漂移检查不得自动恢复刚被安全组件撤下的规则。
- 管理平台首次心跳失败只更新“平台不可用”状态，不撤销 PF/nftables/WinDivert。
- 独立看门狗只允许调用轻量 `/api/control-status` 判断 Guard 与捕获状态，不得在
  周期循环中读取会采样资源、查询分析库并组装完整会话列表的 `/api/snapshot`。
- 平台不可用期间，终端继续识别 AI/非 AI，确认 AI 流量自动本地回源，其他流量
  继续沿原终端网络/VPN/代理路径回源。
- 平台不可用时的本地回源沿原终端的 VPN/系统路由工作。检测到本机 HTTP CONNECT
  代理时，本地源站访问复用该代理；Guard 使用 PF 保留源端口段，确保代理出口
  不会再次命中捕获。这样 VPN 仅能经本机代理出网时，终端仍可在平台离线时自治。
- 平台可用时，本地回源同样把原始主机名交给本地 HTTP CONNECT 代理，不要求本机
  DNS 能解析 VPN 分流域名。本机解析成功时仍执行管理平台地址同 IP 环路检查；
  只有代理连接失败且本机解析和地址策略均允许时才尝试直连回退。
- 平台恢复后自动恢复 AI 明文上报和放行/阻断决策；源站连接始终留在终端本地。
- 平台可用时，HTTP 请求、HTTP 响应和 WebSocket 双向帧仍沿
  `应用 → 终端 MITM → 本地源站` 往返。默认异步上报后立即继续业务；只有管理员
  开启“AI 决策等待”时，终端才在请求发送前和响应交付前分别最多等待 3 秒取得
  `allow/block`。终端把响应限定为决策结果，不接受模型消息回注；超时即继续业务。
- MITM 配置、证书初始化、透明桥、内核接管、内部 panic 或持续本地数据面阻塞时，立即清空网络捕获规则并 fail-open。
- Guard 正常退出、异常重启或 watchdog 接管时，必须按租约幂等清理当前终端的
  `com.apple/agenticguard-<terminal-hash>`，不得使用固定共享 anchor 全量清理策略。
- 清规则之外还必须终止目的地为 `127.0.0.2` / `::1` 的透明重定向 state；只删 anchor 会把长连接留在已关闭或复用的监听端口上。
- 客户端拒绝本地 MITM 证书，或原站拒绝 Guard 的代理侧 TLS、要求客户端证书
  （如 `bad certificate`、`certificate required`、`unknown CA`）时，按规范化
  “应用身份 + 目标主机”直接透传，避免固定证书/mTLS 应用反复握手失败拖垮网络；
  这类流量只保留进程/主机级观测，不能提供明文消息审计，也绝不能再送入管理平台
  gateway 重建代理侧 TLS。
- 已取得规范化应用身份的证书拒绝证据与当前终端本地 MITM CA 指纹绑定，持续有效，不会
  因普通 30 分钟缓存 TTL 到期而被遗忘；更换或重建本地 CA 会自动失效旧进程级证据。
  无法取得进程身份时仍只使用 2 分钟的内存重连兜底，Guard 重启后重新验证，不能把一次
  匿名拒绝扩大成主机级持久直通。
- 命中持久证书证据的原始控制连接不能由普通 MITM 会话 TTL 或定期重校验强制关闭。
  证据与原始连接必须在同一生命周期边界保持一致，否则同步关闭后会立即重连到一个已被
  确认无法 MITM 的 mTLS 服务，造成 502 并拖垮业务控制面。
- 客户端握手返回 `EOF`、connection reset、broken pipe 或 TLS alert 时同样触发该
  直连。每次拒绝都在终端 App 的网络会话中显示为“证书拒绝·本地直连”，并记录应用、
  主机和原因，不能静默消失。同一应用身份在同一 CA 生命周期内发往该目标的所有后续
  控制连接和不同端口都必须直接走原始 TLS/TCP 回源。
- 网络熔断不会等待管理平台恢复，优先恢复业务网络。
- QUIC 降级开启时，UDP/443 由 PF 直接返回 ICMP Port Unreachable；关闭时 UDP/443
  恢复原始路径。其他 UDP 和 DNS 不在 Guard HTTP/TLS 检查范围内。

macOS 可使用 `e2e/macos/isolated-network-e2e.sh` 做单目标
验收。该脚本禁用本机代理端口发现，只捕获一个固定测试地址，验证真实 PF、
本地 MITM、AI 决策上报与本地回源，并在强杀 Guard 后要求独立 fence 清理规则、
state 和回环别名。
