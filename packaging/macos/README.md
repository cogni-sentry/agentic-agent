# macOS 统一打包

macOS 使用系统 PF 和 `guard run` 作为唯一网络数据面：

- `guard run`：提供本机显式代理、策略、分类、审计和 UI；
- PF：把当前终端的 TCP 流量定向到 Guard 本机透明入口，覆盖经本地代理出站的
  连接；
- 独立 `network-safety` 与 `network-fence`：Guard 消失、卡死或数据路径验证失败
  时清理当前终端 PF anchor，并恢复原始系统代理，保证原生直连。

PF 对业务 TCP 执行有界的身份和协议探测；未开启保护的应用在 TLS 终止前恢复原始
连接。UDP/443 默认保持原始路径。只有用户或管理策略显式开启 QUIC 降级后，才会
使用 ICMP Port Unreachable 促使支持回退的客户端转入 TCP/TLS，该设置可热更新。
Guard 不建立 UDP 监听，也不解析 QUIC/HTTP3 明文。

启用 PF 前必须验证根 CA 信任、显式代理数据路径、透明路径、本地回源路径和独立
安全看门狗；管理平台凭据和 Gateway 可达性不是局部数据面的启用前置条件。终止、
错误退出和安装升级失败时必须先恢复直连。macOS 产品不安装或依赖第三方
Network Extension、系统扩展或额外网络内核组件。

Guard 和 Desktop App 打包在同一个 `.pkg` 中；Desktop 安装到
`/Applications/AgenticGuard.app`。安装包与安全管理平台分离，不包含 CA 或
mTLS 客户端凭据。
安装后只生成 `com.agenticguard.guard` 静态配置，且 `RunAtLoad=false`。
Desktop App 通过 `agenticguard-control` 直接启动 Guard 进程；App 退出时终止
Guard、清理 PF 规则并还原本产品拥有的系统代理配置。App 生命周期不调用
`launchctl` 启停服务。

Desktop 的“诊断 → 上游连接”可修改 Gateway 与 TLS ServerName。控制器会先用
现有 mTLS 证书验证新 Gateway，再原子更新受限的 `install.env` 并重启 Guard；
验证或启动失败会回滚旧配置。

安装需要一次管理员授权；安装器同时为当前用户写入仅允许该控制脚本
`start`/`quit`/`stop`/`configure` 的 sudoers 规则。之后关闭主窗口时 Desktop 留在菜单栏
后台运行；选择“退出并停止保护”才会完整退出 Guard 和网络接管。

macOS 完整资产/Skill 清点需要一次“完全磁盘访问”授权。标准 AI/MCP 路径和网络
发现不等待该权限；授权后 Desktop 自动使用完整用户目录扫描覆盖桌面、文档、下载
和项目目录。辅助功能和系统扩展仍不需要。
正常安装包含 Guard + Desktop 安装授权、产品根 CA 信任和一次完全磁盘访问权限。
包内签名可使用 ad-hoc，不依赖 Apple Developer 证书；公开互联网分发如需
Gatekeeper/公证，再另行配置 Developer ID。企业 MDM 可通过 PPPC 预授权完全
磁盘访问。

安装授权与访问授权严格分开：系统 Installer 通过管理员授权部署程序和服务，但不会
读取用户桌面、文稿或下载目录；安装后由 AgenticGuard Desktop 自己显示引导并打开
当前系统版本的“完全磁盘访问”设置页。用户确认前不运行用户目录扫描。完整约定见
[跨平台安装流程](../../docs/installer-flow.md)。

安装后的本地控制 API 默认位于 `http://127.0.0.1:18081/`。

## 产物

```text
dist/AgenticGuard-<version>.pkg
dist/AgenticGuard-Uninstaller-<version>.pkg
dist/AgenticGuard-<version>-macos/
dist/AgenticGuard-<version>-macos.zip
```

`AgenticGuard-<version>-macos.zip` 是推荐迁移和安装制品。解压后包含安装包、
卸载包、不依赖源码树的 `install.sh`/`uninstall.sh`、README 和 SHA-256 校验和。
目标 Mac 不需要构建工具、`gateway-pki`、Homebrew、Node.js 或 SQLite。

## 构建

在 macOS 构建机上只需要执行：

```bash
make package-macos
```

脚本会自动安装缺失的两个 Rust target，并在需要时执行 `npm ci`。macOS 构建

可以使用统一入口显式选择 macOS：

```bash
make package PLATFORM=macos
```

完全离线构建时，设置
`AGENTICGUARD_AUTO_INSTALL_BUILD_DEPS=false` 和
预先安装 Rust target 和 Desktop 依赖。

macOS 入口独立于 Linux 和 Windows。新增的一键准备逻辑只在
`packaging/macos/build-pkg.sh` 中执行，不改变其他平台的脚本、工具链和产物。

构建脚本使用 Tauri 的 `universal-apple-darwin` target 生成双架构桌面 App，
并把 Guard 构建为 x86_64/arm64 universal binary。任一产物缺少双架构时构建失败。
版本号来自 `packaging/macos/VERSION`，并同步写入桌面 App 与便携 README。

## 一键安装与卸载

构建机不需要 `gateway-pki`；产物不包含终端 CA/mTLS 凭据。目标 Mac 只接收
便携 ZIP，不需要源码、Go、Rust、npm 或 `gateway-pki`。

在解压后的便携目录中：

```bash
./install.sh
# 或在安装事务内直接导入 CA/mTLS
./install.sh --ca ./ca-bundle.pem --mtls ./mtls-client.pem
./uninstall.sh
```

也可以直接双击目录中的主安装包或卸载包。

使用 `--ca`/`--mtls` 时，一次管理员授权会同时完成 `.pkg` 安装、凭据校验、
当前登录用户的根证书信任写入和 Guard 启动。未提供凭据时，安装仍会完成：Guard 创建
终端本地 MITM CA，并以独立模式运行本地显式代理、识别、资产/Skill 清点和 Desktop。
之后可以在“诊断 → CA 与 mTLS 凭据”中可选导入：

```text
CA bundle：包含 MITM Root CA 与 Transport Root CA 的 PEM
mTLS bundle：合并 guard-client.crt 与 guard-client.key 的 PEM
```

导入成功后两个根 CA 写入当前登录用户、系统钥匙串和系统 curl CA bundle，
mTLS bundle 保存为 root-only `0600`，Guard 随后启动。卸载器会移除产品写入的
系统 CA bundle 段，不影响系统或其他产品证书。

构建时可设置 `AGENTICGUARD_NETWORK_INTERCEPT=false` 使用安全直连模式。该模式
保留心跳、资产发现和自动重连，但不安装 PF 流量接管规则，适用于企业 VPN、
系统代理或网络连续性要求高的终端。配置为 `true` 时，Gateway 不可达不会阻止
终端启动本地 MITM 和 PF；Guard 以“管理平台不可用、本地自治”状态继续工作，
平台恢复后自动恢复明文审计和决策上报。

网络接管固定直通管理平台、TCP `22` 和 TCP `3389`；其他业务 TCP 进入 Guard。
UDP/443 不进入 Guard：降级开启时由 PF 返回端口不可达，关闭时保持原始路径。
Guard 在本地完成 MITM 和分类；确认 AI 时通过 mTLS 向平台上报明文并接收可选的
`allow/block` 决策，但源站连接与响应交付始终由终端本地完成，Gateway 不回注模型
消息。默认异步上报、立即透传；管理员开启“AI 决策等待”后，请求和响应阶段各自
最多等待 3 秒。平台不可用时 AI 继续本地回源，不撤销 PF。

终端 HTTP CONNECT 端口在 Guard 启动时从 macOS 系统代理配置动态发现，`7890`
只是示例，不是固定端口。Guard 本地回源复用发现到的 HTTP/HTTPS 回环代理，并使用
PF 保留源端口范围避免回源 socket 再次被捕获。系统代理开关存在但端口不可用时不
作为回源出口。

macOS 默认不修改系统代理，保持用户原 VPN/系统代理不变，由 PF 捕获应用到本地代理
端点和代理出站。只有显式配置 `GUARD_MANAGE_SYSTEM_PROXY=true` 的兼容模式才会把
符合条件的无认证手动 HTTP/HTTPS 系统代理交接给 Guard，并保存原始
server/port/enabled；Guard 停止、卡死或内部熔断时由控制脚本和独立 fence 精确恢复，
不简单关闭用户代理，也不修改 PAC、认证代理或 SOCKS 配置。PF 生效后还会执行透明
路径和系统代理金丝雀，失败立即回退直连。透明路径金丝雀确认失败后，后台守护按
60 秒起、逐次翻倍且最多 30 分钟的指数退避重新验证；代理或 VPN 路径恢复后自动
恢复 PF，持续故障也不会形成秒级重启循环。显式启动或重新配置可立即重新验证。

macOS 不提供本地运行时插件后端；相关能力由管理平台按其支持范围独立管理。
macOS 仍会默认将识别到的 AI Agent 纳入网络代理策略。

部署后使用 `./scripts/verify-macos-agent.sh` 验收。完整故障整改、清理和回滚
流程见[macOS 网络接管故障整改与运维手册](../../docs/macos-network-safety-runbook.md)。
独立模式无需 mTLS，验收脚本默认自动识别；开启保护真实接管后应同时设置
`AGENTICGUARD_EXPECT_NETWORK_INTERCEPT=true` 和
`AGENTICGUARD_STABILITY_SECONDS=60`，确认网络接管不会在部署后自动降级。

`install.sh` 安装系统 `.pkg`，写入 Guard 静态配置和生命周期控制权限；
CA 在 Desktop 导入凭据时写入当前登录用户的受信任证书设置。
`uninstall.sh` 使用随包 Uninstaller 删除 Guard 进程、配置、SQLite 数据、日志
和所有 AgenticGuard 命名空间内的系统/登录钥匙串 CA，包括旧版共享根 CA、当前
每终端本地 MITM CA 和名称形如 `AgenticGuard Local MITM CA <terminal>` 的历史
残留。卸载还会恢复 `NODE_EXTRA_CA_CERTS`、`CODEX_CA_CERTIFICATE`，移除系统
curl CA 中本产品标记区段、
LaunchAgent/LaunchDaemon、sudoers、安装回执，以及所有本地用户下列出的
AgenticGuard Desktop 缓存、偏好、WebKit/HTTP 存储和旧状态目录；不会删除源码
目录或名称仅偶然包含 AgenticGuard 的其他应用数据。
卸载末尾会复核进程、launchd 服务、精确路径、系统/用户钥匙串、curl CA、
临时文件、崩溃报告和安装回执；任一残留都会使卸载返回失败并记录到系统日志。

macOS 不会在 Finder/Launchpad 删除 App 时执行安装包脚本。因此安装包会把同一
清理器部署到 `/usr/local/agenticguard/bin/agenticguard-uninstall`，由已安装的
`network-safety` 在 `/Applications/AgenticGuard.app` 连续消失约 15 秒后自动
触发完整清理，并在清理和复核成功后注销自身。应用短暂替换或升级时不会立即触发；
如清理失败，清理器和安全守护会保留并在下一个周期重试。普通升级仍应安装完整
`.pkg`，该流程会先停用安全守护，避免在替换 App 时触发自动清理。

macOS 重启不会启动 Guard。安装包会部署一个低频网络安全守护：Guard 不健康时
自动清空 PF 规则并恢复直连，防止此前被接管的应用被导向已停止的本地 Guard。

安装包生成每终端 MITM 根证书后，会为当前登录用户配置 Node/Electron 与 Codex 的信任链：
`/usr/local/agenticguard/config/certs/node-extra-ca.pem` 保留原有
`NODE_EXTRA_CA_CERTS`、`CODEX_CA_CERTIFICATE` 与 `SSL_CERT_FILE` 内容并追加本产品
MITM CA。Node/Electron 与 Codex 使用各自的 CA 环境变量，避免继续依赖只覆盖
System.keychain 的信任方式。这些值同时写入登录会话和
`~/Library/LaunchAgents/com.agenticguard.node-extra-ca.plist`，因此重新登录后
仍然生效；卸载时恢复安装前的值或清除。

升级安装会先清理旧版可能遗留的用户状态与过期的 AgenticGuard CA，但保留现有的
SQLite 业务库、平台 CA 和 mTLS 凭据；只有当前版本仍需使用的精确 CA 指纹会留在
系统钥匙串，已失效的共享根或本地 CA 会被删除。

## 内容

```text
build-pkg.sh                 统一构建安装包和卸载包
portable/install.sh          便携目录的一键安装入口
portable/uninstall.sh        便携目录的一键卸载入口
installer/                   安装欢迎页、说明、许可证和 Distribution
uninstaller/                 卸载欢迎页、说明和 Distribution
scripts/installer/           安装脚本
scripts/uninstaller/         卸载脚本
VERSION                      制品和桌面 App 的版本来源
```

安装包只部署 `guard`、`agenticguard-control`、`import-credentials.sh` 和
Desktop。控制脚本以 root 运行，并在非 root 时直接失败；因此 Guard 读取系统
证书和加载 PF 规则所需的权限不会因 Desktop App 以普通用户启动而降低。
