# GitHub Release 发布

仓库使用 [Release Installers](../.github/workflows/release.yml) 在推送版本 tag 时
构建并发布三端安装包。工作流只在 macOS、Windows 和 Linux 全部构建与校验成功后
创建 Release，避免发布不完整的版本。

默认构建未签名的预览版，并把 Release 标记为 `Unsigned Preview` 和 prerelease。
未签名预览不需要证书或签名 Secrets；macOS App 使用 ad-hoc 签名，Windows 安装器
不带 Authenticode 签名。公开分发前仍建议配置签名，避免 macOS Gatekeeper 和
Windows SmartScreen 警告。

## 可选：启用正式签名

在 GitHub 仓库的 **Settings → Secrets and variables → Actions** 配置以下内容。
只有启用签名时才需要设置这些内容。

Repository variables：

| 名称 | 说明 |
| --- | --- |
| `RELEASE_SIGNING_ENABLED` | 设置为 `true` 时启用 macOS 签名与公证、Windows 代码签名；不设置时发布未签名预览 |
| `AGENTICGUARD_GATEWAY` | 写入安装包的网关地址，例如 `gateway.example:8443` |
| `AGENTICGUARD_GATEWAY_SERVER_NAME` | 网关 TLS 服务名 |
| `AGENTICGUARD_APP_ID` | 产品应用标识，不使用脚本里的示例值 |
| `AGENTICGUARD_TEAM_ID` | 可选；组织或租户标识 |
| `MACOS_APP_SIGNING_IDENTITY` | `Developer ID Application: ...` 完整名称 |
| `MACOS_INSTALLER_SIGNING_IDENTITY` | `Developer ID Installer: ...` 完整名称 |
| `APPLE_API_KEY_ID` | App Store Connect Team API Key 的 Key ID |
| `APPLE_API_ISSUER_ID` | App Store Connect Team API Key 的 Issuer ID |

Repository secrets：

| 名称 | 说明 |
| --- | --- |
| `MACOS_SIGNING_CERTIFICATE_P12` | 含 Developer ID Application 与 Developer ID Installer 证书及私钥的 `.p12`，Base64 编码为单行 |
| `MACOS_SIGNING_CERTIFICATE_PASSWORD` | 上述 `.p12` 的密码 |
| `APPLE_API_PRIVATE_KEY_P8` | 具备 Developer ID 公证权限的 App Store Connect Team API 私钥，Base64 编码为单行 |
| `WINDOWS_SIGNING_CERTIFICATE_PFX` | Windows 代码签名 `.pfx` 证书及私钥，Base64 编码为单行 |
| `WINDOWS_SIGNING_CERTIFICATE_PASSWORD` | 上述 `.pfx` 的密码 |

证书私钥只导入当前构建任务的临时钥匙串或当前用户证书库，任务结束后删除。工作流不会
在启用签名后悄悄降级为未签名制品；`RELEASE_SIGNING_ENABLED=true` 时缺少任何签名
配置都会在构建前失败。未设置签名开关时发布会明确标记为未签名预览。

生成 Base64 单行内容：

```bash
base64 < certificate.p12 | tr -d '\n' > certificate.p12.base64
base64 < AuthKey_XXXXXXXXXX.p8 | tr -d '\n' > auth-key.p8.base64
base64 < certificate.pfx | tr -d '\n' > certificate.pfx.base64
```

Apple API Key 必须来自团队账号，因为工作流同时传入 Key ID 和 Issuer ID。GitHub
Release 对登录用户和证书私钥使用 GitHub Secrets；网关等会写进安装包的配置使用
Repository variables。

## Windows WinDivert

工作流通过 [prepare-windivert.ps1](../scripts/prepare-windivert.ps1) 下载官方
WinDivert 2.2.2 A 版 x64 运行时，并校验固定归档 SHA-256：

```text
63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15
```

校验通过后只提取 `WinDivert.dll`、`WinDivert64.sys` 和许可证。签名流程会重新签名
Guard、Desktop 和最终 NSIS 安装器；WinDivert 保留官方驱动签名，不会被改写。

## 发布版本

1. 同步更新 Desktop 与安装包版本，并运行 `npm --prefix desktop run check:version`。
2. 提交版本变更。
3. 创建与版本完全一致的 tag 并推送：

```bash
git tag -a v0.3.32 -m "AgenticGuard v0.3.32"
git push origin v0.3.32
```

只有 `v<安装包版本>` 形式的 tag 可以发布。例如安装包版本为 `0.3.32` 时，tag 必须
是 `v0.3.32`；不匹配时工作流会在构建前失败。

工作流会生成以下 Release assets：

- macOS 主安装包、卸载包、便携 ZIP 和 `SHA256SUMS-macos.txt`
- Windows x64 NSIS 安装器及其 `.sha256`
- Linux x86_64 自解压安装器及其 `.sha256`

Release 创建后重新运行工作流会覆盖同名 assets，不会重复创建 Release。发布标签、
工作流版本和签名凭据应受到保护，避免未审核提交获得发布密钥。

私有仓库的 Release assets 只对具有仓库读取权限的用户可见。需要匿名公开下载时，
仓库本身必须公开，或使用单独的制品分发服务。
