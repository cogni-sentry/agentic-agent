# 跨平台探针网络可用性整改

## 统一原则

- 管理平台 endpoint、TCP `22` 和 TCP `3389` 直连；其他业务流量进入 Guard。
- 终端完成本地分类；非 AI 和平台不可用时的 AI 流量在终端本地回源。
- 只有解码内容命中已知大模型消息格式的 AI 流量才上报管理平台；终端始终本地回源，
  origin relay 默认关闭且不参与模型消息代理。其余内容确定性归类为 `non_ai` 并在终端
  直接转发，不进入平台审计。
- 终端分别上报明文请求和明文响应。默认不等待管理平台结果，上报后立即本地回源并
  透传；管理员在 Web 页面开启“AI 决策等待”后，每次最多等待 3 秒取得
  `allow/block`。平台只返回决策，不返回、代理或回注原始模型消息；超时、断连或
  异常时终端立即继续业务。
- 客户端每次新建 TCP/TLS 并重复提交完整会话历史时，终端仍完整转发请求，但必须
  基于显式会话 ID 和完整消息前缀指纹识别增量：首个请求或任何无法证明前缀一致的
  情况发送完整基线，确认后的后续连接只处理和上报新增消息。上一报告未确认、平台
  断连或恢复、历史
  压缩或改写、规则版本变化、正文截断和重启后无状态都必须回退完整基线；正则规则
  仍对每个进入上报范围的消息完整执行，不得以增量状态跳过。
- 平台审计模式只记录攻击，不阻断；防护模式命中指定告警时返回 `block`，终端在请求
  发送前或响应交付前执行阻断。
- 管理平台地址由 Gateway 地址、TLS ServerName 和显式 management endpoint
  动态解析，不使用私网 CIDR 作为通配直连。
- 终端代理端口不得硬编码。启动时从当前系统配置发现本机 HTTP/HTTPS 回环端点，
  PF 接管前探测监听端口可达性；系统代理开关存在但端口未监听时不能把该端点写入
  PF 规则。安全 GET/HEAD 经本地代理回源失败时，仍按实现执行受控直连回退，但不得
  自动重放可能产生副作用的方法。
- 本机代理进程的上游连接属于代理链基础设施，必须按实际监听 PID 动态识别，
  防止 PF/WinDivert 再次劫持代理上游而形成回注自环。
- Gateway mTLS 不可达只表示平台不可用，不阻止终端安装本地拦截规则。
- 安装 PF/捕获规则前验证本地 MITM、显式代理和透明路径；内部探针失败时禁止启用捕获。
- 管理平台不可达时保持 Guard、MITM、AI 识别和本地回源路径运行。
- 没有管理地址、证书缺失或管理凭据无效时以本地独立模式启动；本地 MITM CA、识别、
  资产、会话、SQLite 与 Desktop 不依赖管理平台，凭据错误不能被当作继续使用不完整
  mTLS 配置的理由。
- 终端内部故障触发 fail-open，立即清理 PF/nftables/WinDivert，优先恢复业务网络。
- Guard 不接收 UDP、不解密 QUIC。UDP/443 默认保持原始路径；显式开启 QUIC 降级后，三个平台才对 UDP/443 返回
  ICMP Port Unreachable，等待支持回退的客户端自行改用 TCP/TLS；关闭开关后
  UDP/443 恢复原始路径。该机制不是 QUIC 内容检查，也不能覆盖仅支持 QUIC 的客户端。
- PF 透明金丝雀失败后保持直连；2 秒网络守护采用 60 秒起、逐次翻倍且最多 30 分钟
  的指数退避重新验证，不得形成秒级重启循环。瞬时代理/VPN 或启动竞态恢复后可自动
  重新接管，显式启动可立即重试。
- 平台离线不等于网络故障；不得在流量捕获已经停止后继续停止 Guard。
- 启动失败必须终止子进程并清理平台相关网络规则。
- 退出或卸载后 PF、nftables、WinDivert 句柄、防火墙规则、系统代理和临时凭据不得残留。
- 终端分类优先使用实际应用内容；第一方浏览器 AI provider 必须同时匹配集中的厂商
  目录和通用生成操作或模型会话 WebSocket，不能仅凭域名、普通 API 路径或遥测请求
  归类。每个会话最多检查前 6 个请求/消息或累计 8 MiB；`non_ai` 只在当前会话沿
  原网络链路本地回源，不按主机缓存绕过后续连接的 MITM。
- macOS 系统代理若使用本地 SOCKS 端口，透明桥必须解析无认证 SOCKS5 CONNECT
  的目标域名并保留原应用身份；其他 SOCKS 命令、认证方式和非 TLS AI 端口保持原始
  字节直通。PF filter 与 NAT/rdr 必须同时存在，否则主动撤销残留规则并恢复直连。
- AI 内容预览只在确认 `ai` 后保存，并限制长度、先做秘密字段脱敏；无法解码的私有或
  加密载荷不得伪装成明文预览。`non_ai` 只保留识别元数据，不保存正文。
- VPN、系统代理与终端直连使用同一条受管出口。检测到本机 HTTP CONNECT 代理时，
  在线和离线 AI 本地回源都必须复用它；Guard 使用保留源端口段，确保复用代理的出站
  socket 不会被再次捕获。
- VPN split DNS 域名可能只能由系统代理解析；终端本地回源必须优先按原始 host 发起
  CONNECT，不得因终端本机 DNS 解析失败而提前拒绝。可解析时仍拒绝指向管理平台的
  环路目标。

## 平台差异

| 平台 | 流量入口 | 启动预检 | 平台离线策略 | 崩溃/退出清理 |
| --- | --- | --- | --- | --- |
| macOS | PF | 本地 MITM + 系统信任链 + 显式数据路径 + PF 透明金丝雀；管理凭据不是前置条件 | 保持 PF/本地 MITM，AI 流量直接回源 | Guard 退出立即清锚点 + 主安全看门狗 + 独立常驻 `network-fence` |
| Linux | nftables + 动态 QUIC filter chain | 本地 MITM 与后端自检；管理凭据不是前置条件 | 保持本地代理，AI 流量直接回源 | SIGTERM backend.Close + 控制器清理 nft table + 单服务内独立 `agenticguard-network-watch` 子进程（TERM+CONT，超时 KILL） |
| Windows | WinDivert | 本地 MITM、终端 CA 信任与驱动自检；管理凭据不是前置条件 | 保持本地代理，AI 流量直接回源 | 过滤器关闭 + network-safety 清理 |

## 直连例外

```text
management endpoints
TCP 22
TCP 3389
```

`22/3389` 由所有平台的拦截后端强制执行，不能通过配置追加其他端口。
管理平台地址解析失败时宁可不启用捕获，也不扩大私网直连范围。

## 本地回源与审计决策

应用流量由系统捕获进入 Guard。Guard 在本地完成 MITM 和 AI 识别；确认 `ai` 后，
终端始终自己连接源站并负责把响应交付应用。平台可用时，终端另外通过 mTLS 把明文
请求和响应上报 Gateway，用于消息审计和可选的 `allow/block` 决策。Gateway 不代理、
不原样返回也不回注模型请求/响应；旧 origin relay 默认关闭，不参与模型消息传输。

管理平台也不是非 AI 或 opaque TCP 的回源代理。除已明确禁用的历史兼容入口外，活跃
路径不得建立 `终端 → 管理平台 Gateway → 目标站点` 的业务 CONNECT。平台列表中的
目标、路径、进程和会话由终端上报，只证明终端观察到该连接，不证明平台访问了目标。
完整路由矩阵见[管理面与数据面边界](network-interception.md#管理面与数据面边界)。

Gateway 不再执行 AI 识别、非 AI 学习或识别规则下发。它只接收终端确认 AI 的
审计报告并执行权限管控。终端可按管理协议同步已确认的非 AI 会话元数据供平台展示，
但非 AI 正文不进入消息审计。

本机代理是终端原始网络链路的一部分。当 PF/捕获规则也命中本机代理自己的上游
socket 时，Guard 动态识别代理监听 PID 和对应 established socket，只放行该基础
设施连接的原生出口，避免形成
`应用 → Guard → 本机代理 → Guard` 自环；普通应用流量仍经过 Guard，代理上游
基础设施连接不按业务流量重复解密。

macOS 默认保持用户原系统/VPN 代理设置不变，由 PF 捕获应用到本地代理端点的连接
以及代理出站，并由 Guard 在本地回源时复用同一本机 HTTP CONNECT 代理。仅显式设置
`GUARD_MANAGE_SYSTEM_PROXY=true` 的兼容模式会把符合条件的无认证手动 HTTP/HTTPS
系统代理交接给 Guard，并把原代理保存在 root-only 状态文件中；Guard 不健康或
退出时先恢复原值，再清 PF。PAC、认证代理和其他不匹配的服务不接管。

### 平台自治与内部熔断

- 终端本地分类器只从解码后的标准 LLM/MCP/A2A 消息中识别 AI，不根据域名或路径猜测；
  SSE 事件和 WebSocket 帧会在 8 MiB 预算内还原后再判定。
- AI 请求增量处理属于 macOS、Linux、Windows 共用数据面，必须在
  `internal/explicit` 的本地 MITM 管线中实现并进行三端构建/平台测试；PF、
  nftables、WinDivert 只提供流量入口，不得各自维护不同增量语义。
- `non_ai` 在终端沿原网络链路回源；只有匹配已知模型消息格式的 `ai` 在平台可用时
  向 Gateway 上报明文审计。
- 平台可用时，源站连接和响应交付仍由终端完成；请求发送前和响应交付前是否等待
  `allow/block` 由平台下发的 AI 决策等待策略控制，默认异步透传，开启后每次最多
  等待 3 秒。WebSocket 双向帧同样在终端本地往返，并按策略上报审核。
- 平台不可用时，确认 AI 继续本地回源，App 只提示平台不可用；`non_ai` 路由不受
  平台状态影响。
- 平台恢复后自动恢复明文上报和可选的 AI 决策等待，不改变终端本地回源主体。
- MITM 异常、内部 panic、捕获后端异常或持续本地网络阻塞触发熔断，清空系统捕获规则。
- Guard 正常退出、异常退出和 watchdog 兜底都必须幂等清空 PF/nftables/WinDivert。
- 独立看门狗状态采集统一使用轻量 `/api/control-status`；周期守护不得读取完整
  `/api/snapshot`，避免高负载时因资源采样、分析查询和大 JSON 序列化误判 Guard。
- macOS 的常驻观测器只清理网络策略并辅助终止同一个持续无响应的 PID；新启动 PID 拥有独立宽限期，避免与正常重启竞争。
- PF 子 anchor 有规则不代表已生效，必须确认主规则集引用了 Apple anchors。
- macOS 透明桥使用 `127.0.0.2` 专用回环别名；Guard、主看门狗、独立观测器、安装器和卸载器清规则时必须同步终止该重定向状态，避免旧 state 指向已停止或复用的端口。

## 安全直连构建

三个平台统一使用：

```text
AGENTICGUARD_NETWORK_INTERCEPT=false
```

Windows 构建脚本也支持：

```powershell
.\packaging\windows\build-installer.ps1 -NetworkIntercept:$false
```

## 验收矩阵

- macOS：`./scripts/verify-macos-agent.sh`
- Linux：`./packaging/linux/test-control.sh`、`test-network-watch.sh`，以及设置
  `AGENTICGUARD_E2E_NETWORK_MODE=nftables` 运行 `./e2e/linux/proxy-circuit.sh`。
  nftables 模式必须独立验证在线双向
  审计、平台断网、SIGSTOP 熔断、规则清理和原服务恢复；完整安装包使用
  `make package-linux-e2e`。
- Windows：`pwsh -NoProfile -File .\e2e\windows\windivert-e2e.ps1`

Windows 原生 WinDivert 实机 E2E 当前不列为阻塞项，但仍要求 Windows 全量交叉构建
和测试二进制编译通过；不得把交叉编译表述成 Windows 实机验证。

任何平台在验收失败时，应先执行对应生命周期控制器的 `stop`，确认网络规则为空，
再恢复上一版本或切换到安全直连模式。
