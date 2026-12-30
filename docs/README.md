# Agentic Agent 文档

本目录是 Agentic Agent 终端仓库的文档入口，描述 Guard、Desktop、运行时采集、网络
接管和安装包。文档以当前源码和安装脚本为准；历史版本验收记录保存在 Git 历史中，
不再作为当前行为说明维护。本目录不定义管理服务的内部架构、数据存储、管理 API、
Web 控制台或后台任务，只记录可选管理连接所需的终端客户端协议。

## 开始使用

- [系统架构](architecture.md)
- [使用与本地开发](usage.md)
- [部署与生命周期](deployment.md)
- [桌面与本地控制台](guard-ui.md)
- [安装包](packaging.md)
- [跨平台安装流程与平台授权边界](installer-flow.md)
- [测试与发布门禁](testing.md)

## 安全与数据面

- [网络接管](network-interception.md)
- [跨平台网络可用性与 fail-open](network-safety-cross-platform.md)
- [macOS 网络接管运维手册](macos-network-safety-runbook.md)
- [授权与信任边界](authorization.md)
- [终端可视化、分析库与独立运行](terminal-analytics.md)
- [AI 智能体外链发现与管控](external-access.md)

## 终端能力

- [AI 请求增量处理](ai-request-incremental.md)
- [AI 资产发现](agent-assets.md)
- [本地会话数据库动态监听预选方案](local-conversation-watch.md)
- [Skill 安全扫描引擎](skill-scan-engines.md)

## 兼容性

终端通过版本化 HTTPS/mTLS 协议连接管理平台。协议变更必须兼容分阶段升级，管理平台
不可用或未配置管理凭据时不得阻止本地数据面启动。

旧 origin relay 只保留显式兼容入口，不承载 AI 请求/响应，也不是网络接管的前提。
