# 豆包 QUIC 降级与 TLS 明文覆盖

> 状态：macOS 已部署并实测。Guard 默认对 UDP/443 返回 ICMP Port Unreachable，
> 豆包回退后的 `api5-pc-lq.doubao.com/chat/completion` 通过本地 TLS MITM，响应正文
> 已解析到 `ai_content`。Linux nftables 与 Windows WinDivert 采用同一语义，已通过
> 交叉编译和规则构造测试，仍需分别在对应系统上做实机网络验收。

## 设计

Guard 不建立 QUIC/HTTP3 数据面。三个平台只在内核或抓包层完成强制降级：

| 平台 | UDP/443 处理 |
| --- | --- |
| macOS PF | `block return-icmp(port-unr)` / `return-icmp6(port-unr)` |
| Linux nftables | filter output `reject with icmpx type port-unreachable` |
| Windows WinDivert | 丢弃出站 UDP/443，注入引用原报文的 ICMPv4/ICMPv6 Port Unreachable |

支持回退的客户端收到端口不可达后改用 TCP/TLS；Guard 仅保留既有 TCP TLS MITM。
非 AI 请求继续原路直连，只有请求内容或精确第一方模型操作确认的 AI 流量进入明文
采集和审计。非 AI 判定不按域名缓存，后续 API 仍会独立判断。

## 控制与优先级

代理策略新增：

```json
{"quic_downgrade_enabled": true}
```

- 缺失该字段的旧策略和首次安装默认开启。
- 管理平台保存并发布策略后，Guard 通过版本同步接收该值。
- 终端 Advanced/Protection Settings 的“QUIC 连接降级”开关可即时修改。
- 两个入口写入同一持久化状态；最后写入的有效值生效，Guard 重启后保持。
- 规则热更新不重启 Guard。关闭后 UDP/443 原始路径恢复，不影响 TCP TLS 监听。

## 豆包精确分类

豆包桌面端会按版本切换模型网关主机。当前以精确主机加精确操作识别：

- `api3-pc-lq.doubao.com`
- `api5-pc-lq.doubao.com`
- `api5-normal-lq.doubao.com`
- `api5-normal.doubao.com`
- 仅 `POST /chat/completion` 且请求体非空

内容结构分类始终先于该端点回退。控制、IM 同步、设置、通知、遥测、静态资源和同域
其他 API 仍为 `non_ai`。网页模型入口 `www.doubao.com/chat/completion` 沿用既有
provider 生成操作规则。

## 验收证据

macOS 安装版验证：

1. 默认状态快照为 `quic_downgrade_enabled=true`。
2. 真实 UDP/443 socket 立即收到 `ECONNREFUSED`，证明内核返回了 ICMP Port Unreachable。
3. 通过终端 API 关闭后，UDP/443 不再返回端口不可达；重新开启后立即恢复，无需重启。
4. 同一目标的 HTTPS/TLS 1.3 重试成功，Guard 记录 `mode=local_mitm`。
5. 豆包实际发送无敏感信息的固定标记后，Guard 记录：
   - 主机 `api5-pc-lq.doubao.com`
   - `POST /chat/completion`
   - `mode=local_mitm`
   - `traffic_class=ai`
   - `capture_source=mitm`
   - `ai_content.response_structure` 与 timeline 中的助手明文为测试标记

## 平台限制

强制降级依赖客户端实现 TCP/TLS 回退。只有 QUIC/HTTP3 的服务会暂时不可用，管理员
可以关闭该开关。该方案不提供 QUIC 明文检查，也不把 ICMP 拒绝记录伪装成 AI 会话；
只有随后实际建立的 TLS 会话才进入分类和审计。
