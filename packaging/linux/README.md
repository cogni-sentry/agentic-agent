# Linux 完整终端安装包

从仓库根目录生成统一安装包：

```bash
make package PLATFORM=linux
# 或
make package-linux
```

产物：

```text
dist/AgenticGuard-<version>-linux-<arch>.run
dist/AgenticGuard-<version>-linux-<arch>.run.sha256
```

也可以在只安装 Docker 的宿主机上从零构建：

```bash
make docker-build
# 强制拉取工具链镜像并绕过全部缓存
make docker-build-clean
```

`Dockerfile` 会把 Go 1.26.11、Node.js 22、Rust/Tauri 和 WebKitGTK 构建依赖固定在
Linux 构建阶段，`.dockerignore` 排除本机 `node_modules`、Rust `target`、旧二进制
和旧安装包；因此构建容器内的依赖树从空目录开始。产物架构与 Docker 构建平台一致。
受限网络可通过 `DOCKER_BUILD_ARGS` 传入镜像源参数；使用私有 CA 时可添加
`--secret id=build_ca,src=/path/to/ca-bundle.pem`，证书仅在该构建阶段用于系统信任库。

安装后只启用一个 systemd 服务 `agenticguard-guard.service`，其主进程是
`agenticguard-service`。该服务统一托管 Guard、网络熔断子进程，并在目标
用户存在活动 X11/Wayland 会话时启动 Desktop；没有图形会话时不会创建 Desktop
进程。Desktop 和 Guard 仍分别位于既定 CPU 额度对应的 cgroup 中。外部运行时插件
不随终端包分发，只能由管理平台通过 mTLS 显式下发到终端运行时目录。

网络熔断是单服务内部的独立子进程，直接探测本地 `/healthz`，不依赖 Guard
事件循环；连续失败后恢复并终止卡死的 Guard PID，随后删除精确的
`inet agenticguard_guard` 表并恢复直连，避免 SIGSTOP/内部阻塞让流量长时间停在
失效后端。

Linux 使用 nftables；`auto` 与显式 `nftables` 选择同一后端，已移除的 `ebpf`
参数会被拒绝。nftables 不按 UID 过滤，会捕获整机所有进程主动发起且平台支持的
IPv4/IPv6 TCP。UDP/443 默认保持原始路径；用户或管理策略显式开启后，独立 chain
才会返回 ICMP Port Unreachable。只有目标端口 `22`、`3389`、管理平台地址、
无法透明代理的特殊网络，以及经握手确认 MITM 不兼容的连接保持直通。

`.run` 是单文件可执行自解压安装器，内部携带压缩 payload。安装：

```bash
VERSION="$(cat packaging/macos/VERSION)"
PACKAGE="dist/AgenticGuard-${VERSION}-linux-x86_64.run"
(cd dist && sha256sum -c "$(basename "$PACKAGE").sha256")
"$PACKAGE" --check
sudo "$PACKAGE" --yes
```

后续命令沿用这两个变量。

预检和授权是两个独立阶段：`--check` 以普通用户校验签名内容、依赖和 payload，不
请求 sudo；只有预检通过后，实际安装才通过 `sudo/root` 获取一次系统写入权限。Linux
没有安装后的“完全磁盘访问”授权步骤；Guard 所需权限由一次性提权的 root 服务持有，
Desktop 后续只调用窄范围生命周期控制器。完整约定见[跨平台安装流程](../../docs/installer-flow.md)。

安装器默认部署 Desktop 组件，但终端服务只会在检测到活动 X11/Wayland 会话时
启动它。无显示器的服务器可以直接使用 `--without-desktop` 不部署 Desktop
可执行文件和桌面入口：

```bash
sudo "$PACKAGE" --yes --without-desktop
sudo "$PACKAGE" --yes --with-desktop
```

默认安装不包含管理平台 CA 与 mTLS 凭据。可在安装时提供两个 PEM bundle：

```bash
cat mitm-ca.crt transport-ca.crt > ca-bundle.pem
cat guard-client.crt guard-client.key > mtls-client.pem
sudo "$PACKAGE" --yes \
  --ca ./ca-bundle.pem --mtls ./mtls-client.pem
```

未提供时安装仍会成功，Guard 创建终端本地 MITM CA 并以独立模式启动，本地显式代理、
本地识别、资产/Skill 清点和 UI 继续工作。图形环境可稍后在 AgenticGuard Desktop
中导入凭据；headless 环境通过
`agenticguard-control import-credentials --ca ... --mtls ...` 导入。控制器完成
校验、系统 CA 安装和 Guard 重启，随后启用管理平台心跳与审计上报。

它不会调用 `apt`、`dnf`、`yum`、`rpm` 或 `dpkg`，也不会自动安装系统软件包。
执行时校验内嵌 SHA-256，解压到临时目录后安装固定路径。

存在活动图形会话时，终端服务会自动启动 Desktop；桌面菜单和
`agenticguard-desktop` 仍可用于打开或恢复同一实例。单服务中的 Guard、
Desktop 和网络熔断子进程由安装期配置的窄权限控制器管理：

```bash
sudo /usr/local/agenticguard/bin/agenticguard-control status
sudo /usr/local/agenticguard/bin/agenticguard-control start
sudo /usr/local/agenticguard/bin/agenticguard-control stop
```

运行状态：

```text
Guard UI       http://127.0.0.1:18081/
Guard liveness http://127.0.0.1:18080/livez
数据与状态     /var/lib/agenticguard/
日志           /var/log/agenticguard/guard.log
```

升级时运行新版本 `.run`，安装器会替换组件并保留数据。卸载：

```bash
sudo "$PACKAGE" --uninstall --yes
```

安装后目录：

```text
/usr/local/agenticguard/bin/guard
/usr/local/agenticguard/bin/agenticguard-control
/usr/local/agenticguard/bin/agenticguard-service
/opt/agenticguard/desktop/AgenticGuard      # --without-desktop 时省略
/usr/local/bin/agenticguard-desktop          # --without-desktop 时省略
/usr/local/agenticguard/config/install.env
/usr/local/agenticguard/config/certs/ca.pem        # 导入后
/usr/local/agenticguard/config/certs/mtls.pem      # 导入后，0600
```

`install.env` 固定设置 `GUARD_NETWORK_INTERCEPT_MODE=auto`，Guard 生命周期
控制器选择支持运行时 QUIC 降级的 nftables 后端。Desktop 启动项和
当前 sudo 用户可用于 `agenticguard-control` 的窄权限规则在安装时写入；系统 CA
只在导入凭据后写入。

构建时可设置 `AGENTICGUARD_NETWORK_INTERCEPT=false` 使用安全直连模式。该模式
保留心跳、资产发现和自动重连，但不启用 nftables 流量接管。配置为
`true` 时，控制器先验证本地 MITM、显式代理、透明路径和独立看门狗；Gateway
凭据或连通性不是网络捕获的启用条件。平台不可达时 Guard 继续本地自治，确认的
AI 流量在终端回源；只有本地数据面启动失败才自动清理原生规则并以直连模式重试。

Linux 包默认启用网络级 TCP 捕获；UDP/443 默认保持原始路径，可由用户显式开启
QUIC 降级。Guard
不接收 UDP 或解析 QUIC 明文；只有客户端收到 ICMP Port Unreachable 后改用 TCP/TLS，
才进入本地 MITM。终端确认的 AI 请求始终由终端本机回源并将响应交付应用；平台可用
时，终端另通过 mTLS 上送明文请求和响应用于审计及可选的 `allow/block` 决策。
Gateway 不代理或回注模型消息。原地升级会保留现有
`install.env`，不会用通用包默认值覆盖终端的 Gateway、App ID、证书路径或代理策略。
捕获和普通本地回源不依赖旧 origin relay；新安装保持它关闭：

```text
GUARD_PASS_THROUGH_TCP_PORTS='22,3389'
GUARD_ORIGIN_RELAY_ENABLED='false'
GUARD_ORIGIN_RELAY_ALL_PORTS='false'
```

只有显式设置 `GUARD_ORIGIN_RELAY_ENABLED=true` 才会注册遗留兼容入口；它不承载模型
消息，也不能作为网络接管、平台审计或本地回源的前置条件。

Guard 原生入口会在 nftables 规则最前面放行 TCP/22、TCP/3389，保证
SSH/RDP 不依赖 Guard 或 Gateway 状态。
生命周期控制器配置管理上游使用：

```bash
sudo /usr/local/agenticguard/bin/agenticguard-control configure \
  --gateway gateway.example:8443 \
  --server-name gateway
```

Linux 兼容控制器仍接受 `--egress-proxy` 和 `--direct-egress`，它们只影响显式启用的
遗留 origin relay。普通本地回源始终按当前网络/代理路径执行。完整方案见
[终端网络接管](../../docs/network-interception.md)。

Linux 运行资源分为三个独立硬额度：Guard 使用 `0.5 CPU`，AgenticGuard Desktop
使用 `0.1 CPU`，管理平台下发并启用的外部运行时插件使用 `0.1 CPU`；用户受管
AI Agent 和应用本身不纳入上述限速。资产和 Skill 扫描运行在独立子进程，并限制为
`0.025 CPU`。
Desktop cgroup 对账已经合并进 Guard，每 10 秒执行一次，不再安装单独的
`agenticguard-product-cpu.service` 或 `.timer`。
Guard 停止或异常退出时，
`agenticguard-cgroup-release` 会把受管进程移出限速 slice，避免终端应用残留受限。

构建机需要 `go`、`npm`、Rust/Tauri 和 WebKitGTK/GTK。打包默认校验最终文件头、
自解压归档和 `MANIFEST.sha256`，不要求构建机安装目标机才需要的 `sudo`、
`systemd`、`runuser` 等命令。部署前由安装器 `--check` 校验目标机运行时依赖；
如需在构建机上同时预检这些依赖，可显式设置
`AGENTICGUARD_PACKAGE_TARGET_CHECK=true`。
构建过程不需要 `gateway-pki`，产物也不含任何终端凭据。
安装端只需要系统已有的标准命令和 Desktop 的 WebKitGTK/GTK 运行时，不修改
系统包管理状态。完整端到端验证：

```bash
make package-linux-e2e
```

验证会真实执行 `.run` 并分别覆盖图形安装与 `--without-desktop` headless 安装，
检查 Guard 健康、Desktop 可选部署、系统 CA、生命周期 stop/start、原生入口配置，
并最后卸载安装包。

## 生命周期控制

Linux Desktop 与 macOS、Windows 使用相同的 Tauri 生命周期契约：

```text
agenticguard-control start|stop|status|configure|import-credentials
```

安装器必须把 Guard 放到 `/usr/local/agenticguard/bin/guard`，把启动配置写入
`/usr/local/agenticguard/config/install.env`，安装
`packaging/linux/agenticguard-control`，并以 root 执行一次
`packaging/linux/install-lifecycle-control.sh`。

终端包不内置运行时插件，默认不启用。管理平台显式下发并校验通过后，由 Guard 激活。

一次性安装步骤写入 `/etc/sudoers.d/agenticguard`，只允许当前 Desktop 用户调用
控制器的 `start`、`stop`、`status`、经过校验的 `configure` 和
`import-credentials`。控制器以 root 运行 Guard，保留证书、桥接 socket 和网络
控制能力。后续 Desktop 启动不再提示管理员凭据。

凭据导入器把 CA bundle 写入
`/usr/local/share/ca-certificates/agenticguard-ca-bundle.crt`，执行
`update-ca-certificates`，确认根证书进入系统 bundle 后再启动 Guard。

控制器在有效 UID 不是 root 时拒绝运行。这是代理和证书访问的硬要求，并与
非特权 Desktop 进程隔离。

## 代理与熔断回归

```bash
make test-linux-control
bash e2e/linux/proxy-circuit.sh
```

实机脚本在临时 systemd 单元和隔离 cgroup 上验证：

- loopback VPN/系统代理作为 Guard 本地回源出口；AI 明文上报平台审计并取得可选
  放行/阻断，源站连接和响应交付始终由终端本地完成；
- Gateway 请求 marker 和源站响应 marker 均可在管理平台 payload audit 中找到；
- 同主机 non-AI、超预算仍未命中模型格式的流量归类为 non-AI 并走
  `local_direct` 本地回源；
- 精确阻断 Gateway IP 后 AI 自动 `local_ai_fallback`，离线 marker 不进入 Gateway；
- SIGSTOP Guard 后服务内独立 network-watch 子进程完成熔断并清除 nftables 表，公网恢复；
- 清理测试规则、临时 unit 和 cgroup，并恢复原安装服务。
