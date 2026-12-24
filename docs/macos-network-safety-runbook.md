# macOS 网络接管故障处理与运维

本手册适用于当前使用 PF、`guard run`、`agenticguard-control` 和两个独立安全守护的
macOS 版本。跨平台原则见[跨平台网络可用性整改](network-safety-cross-platform.md)。

## 安全原则

- PF 是系统级故障域。任何测试或升级都先保存当前网络状态，并准备恢复直连。
- 管理平台凭据或连通性不是 PF 启用条件；管理平台不可用时，PF 和本地回源保持运行。
- 本地 MITM、系统信任、显式代理、透明路径、看门狗和 PF 主规则引用全部验证成功，
  才能报告 `network_intercept.ready=true`。
- PF 安装后的透明路径金丝雀失败，必须立即清空当前终端 PF anchor 并回到直连。
- 金丝雀确认失败后，后台 `network-safety` 不得在冷却期结束后续装 PF；只有显式
  `start` 或 `configure` 才会重新执行完整验证。
- 界面只有在 `network_intercept.configured=true`、`enabled=true`、`ready=true`
  且没有错误时显示“系统级保护运行中”。配置为 `false` 表示显式代理/直连状态，不能
  显示成完整系统保护。

## 出现断网时立即处理

1. 不要反复重启 Desktop 或连续执行 `start`。每次强制提升 PF 都可能再次打断正在使用
   的连接。
2. 停止 Guard 并清理它拥有的网络接管：

   ```bash
   sudo /usr/local/agenticguard/bin/agenticguard-control stop
   ```

3. 确认 Guard 和 Desktop 没有继续自动拉起；如果 Desktop 仍在运行，从托盘选择
   “退出并停止保护”。
4. 先验证普通网络恢复，再检查产品状态：

   ```bash
   curl --noproxy '*' -I --max-time 5 https://www.apple.com
   curl --noproxy '*' -fsS --max-time 2 http://127.0.0.1:18080/livez
   ```

   停止成功后第二条连接失败是预期结果；第一条必须恢复 200。
5. 保留 Guard/网络看门狗日志和 `runtime/pf-anchor` 租约，再调查根因。不要在其他
   PF anchor、用户系统代理或 mTLS 私钥仍处于活动/可读状态时运行不受控测试。

只有显式验证了网络恢复且修复了具体原因，才重新执行 `agenticguard-control start`。

## 状态判断

```bash
curl --noproxy '*' -fsS http://127.0.0.1:18080/healthz
curl --noproxy '*' -fsS http://127.0.0.1:18081/api/snapshot
```

- `/healthz` 的 `local_ready=true`、`platform_available=false`：本地数据面健康，
  仅管理平台不可达，继续本地自治。
- `network_intercept.configured=false`：当前没有系统级捕获，只能通过显式代理访问；
  Desktop 应显示“系统级保护未就绪”。
- `configured=true`、`ready=false`：正在加载、迁移或降级，检查 `state` 与 `message`。
- `configured=true`、`ready=true`：继续确认实际公网、目标 AI 应用和原有系统代理/VPN
  路径可用；健康标志不能替代真实请求。

## 看门狗与租约

- `com.agenticguard.network-safety` 每 2 秒检查本机 Guard，恢复意外退出的 Guard，并在
  本地数据面明确故障时撤销 PF。它不因管理平台暂时不可用而停止 Guard。
- `com.agenticguard.network-fence` 独立清理当前终端租约对应的 PF anchor、透明重定向
  state 和 `127.0.0.2` 回环别名。它不修改其他产品的 anchor。
- 当前 PF anchor 名来自 `runtime/pf-anchor`，格式为
  `com.apple/agenticguard-<terminal-hash>`。控制器和 fence 不得退回固定共享 anchor。
- LaunchDaemon 必须保留：

  ```xml
  <key>AbandonProcessGroup</key>
  <true/>
  ```

升级后检查：

```bash
plutil -extract AbandonProcessGroup raw -o - \
  /Library/LaunchDaemons/com.agenticguard.network-safety.plist
```

输出必须为 `true`。

## 安全直连模式

网络连续性优先或正在排查 PF 故障时，可构建/启动不安装 PF 的版本：

```bash
AGENTICGUARD_NETWORK_INTERCEPT=false \
AGENTICGUARD_GATEWAY=gateway.example:8443 \
AGENTICGUARD_GATEWAY_SERVER_NAME=gateway \
make package-macos
```

已安装环境显式运行一次安全直连：

```bash
sudo env AGENTICGUARD_NETWORK_INTERCEPT=false \
  /usr/local/agenticguard/bin/agenticguard-control start
```

安全直连仍可启动 Guard、Desktop、本地显式代理、管理心跳和资产发现，但不会自动接管
其他应用；界面必须如实显示系统级保护未就绪。

## 验收

先在无生产 Guard/PF 的机器或明确停止生产接管后运行隔离测试：

```bash
./packaging/macos/scripts/tests/lifecycle-control.sh
./e2e/macos/isolated-network-e2e.sh
./e2e/macos/isolated-system-proxy-e2e.sh
```

`lifecycle-control.sh` 覆盖金丝雀失败回退、指数退避期间不重启循环、退避到期后自动
重新接管、显式启动重试、看门狗恢复和原系统代理恢复。真实 PF 测试必须同时观察
普通 HTTPS、平台不可达时的本地回源、AI 请求、SIGKILL/SIGSTOP 清理和直接代理。

部署后验收：

```bash
./scripts/verify-macos-agent.sh

AGENTICGUARD_EXPECT_NETWORK_INTERCEPT=true \
AGENTICGUARD_EXPECT_MTLS=auto \
AGENTICGUARD_STABILITY_SECONDS=60 \
  ./scripts/verify-macos-agent.sh
```

`AGENTICGUARD_EXPECT_MTLS=auto` 在未配置管理凭据的独立模式下跳过 mTLS 文件检查，
但发现 CA/mTLS 只有一个文件时会判定凭据不完整。需要强制检查平台接入时设置为
`true`。设置 `AGENTICGUARD_STABILITY_SECONDS` 后，验收会持续采样 Guard PID、健康状态
和期望的网络接管状态，防止只在首次查询时正确、随后自动回退到直连。

## 升级与回滚

1. 保留上一版 `.pkg`、当前 `install.env` 和数据库备份。
2. 执行 `agenticguard-control stop`，确认 PF anchor、重定向 state、系统代理和普通网络
   均已恢复。
3. 安装升级包并显式启动；先观察本地健康，再确认 PF 金丝雀、真实公网和业务应用。
4. 启动或业务路径失败时再次执行 `stop`，恢复上一版包和 `install.env`，重新启动并
   复验网络。

不要在故障处理过程中保存管理员密码、mTLS 私钥副本或临时 CA 文件；安装完成后
`/var/tmp/agenticguard-deploy.*` 必须不存在。
