# AI 资产发现

[![Go Version](https://img.shields.io/badge/Go-1.26.1+-00ADD8?style=flat&logo=go)](https://go.dev/)
AI 资产发现是一款轻量级的 **AI 智能体资产清点工具**，能够自动扫描系统中的 AI 编程助手、IDE 扩展、桌面 AI 应用、Agent 框架及 LLM SDK，并提取每个 Agent 的能力（Skills）、配置文件等元信息。

## ✨ 特性

- **多维度检测**：原生已安装应用、软件包数据库、进程指纹、文件系统、IDE/浏览器扩展、MCP 配置、PATH 二进制、命令探测、技能文件
- **跨平台**：Linux / macOS / Windows 全平台支持（路径自动适配，进程扫描三平台均已实现）
- **规则驱动**：YAML 定义的检测规则，易于扩展和定制
- **置信度分级**：`confirmed`（确认）/ `possible`（可能）/ `ghost`（痕迹）三级置信度
- **Skill 发现**：自动发现 Agent 的技能文件并提取工具、参数、提示模板
- **零误报设计**：过滤自身进程、Shell 包装器等干扰项

## 🚀 快速开始

### 编译

```bash
# 在 Agentic Agent 仓库中执行
cd plugins/ai-asset-discovery
CGO_ENABLED=0 go build -o discovery ./cmd/discovery/
```

### 运行

```bash
# 使用默认规则扫描并输出 JSON 结果
./discovery --rules rules/ --pretty=false

# 输出到文件
./discovery --rules rules/ --output result.json

# 带格式化输出（默认）
./discovery --rules rules/
```

### 命令行参数

| 参数 | 说明 | 默认值 |
|------|------|--------|
| `--rules` | 规则文件或目录路径 | `rules` |
| `--output` | JSON 结果输出文件路径 | 标准输出 |
| `--pretty` | 是否格式化 JSON 输出 | `true` |

## 📊 输出格式

```json
{
  "summary": {
    "total_agents": 5,
    "confirmed_agents": 1,
    "possible_agents": 3,
    "ghost_agents": 1,
    "total_skills": 12,
    "by_type": {
      "process": 2,
      "ide_extension": 1,
      "file": 1,
      "package": 1,
      "binary": 1,
      "probe": 1
    }
  },
  "agents": [
    {
      "name": "cline",
      "display_name": "Cline",
      "confidence": "confirmed",
      "asset_type": "ide_extension",
      "process": {
        "pid": 12345,
        "name": "code",
        "cmdline": "/usr/share/code/code --extensionDevelopmentPath=...",
        "cwd": "/home/user/project",
        "executable": "/usr/share/code/code"
      },
      "skills": [
        {
          "name": "code-review",
          "description": "Review code changes",
          "file_path": "~/.cline/skills/review.md",
          "tools": ["Bash", "Read", "Edit"],
          "parameters": { "depth": "full" }
        }
      ]
    }
  ]
}
```

## 📋 支持的检测类别

| 类别 | 说明 | 示例 |
|------|------|------|
| `cli_agent` | 命令行 AI Agent | Claude Code, Gemini CLI, Aider, Codex |
| `ide_extension` | IDE / 编辑器扩展 | GitHub Copilot, Cline, Continue, Tabnine |
| `desktop_app` | 桌面 AI 应用 | ChatGPT Desktop, Windsurf |
| `desktop_assistant` | 桌面 AI 助手 | WorkBuddy, Kimi, 豆包 |
| `browser_agent` | 浏览器 AI Agent | Manus, Fellou, Genspark |
| `web_tool` | Web 端 AI 工具 | Bolt.new, Replit Agent |
| `agent_framework` | Agent 开发框架 | LangChain, AutoGen, CrewAI, Dify, Coze |
| `sdk_detection` | LLM SDK 依赖检测 | 通用 LLM SDK 痕迹检测 |
| `mcp_server` | MCP Server 配置 | Claude Desktop、Cursor、Codex、VS Code MCP |
| `ai_browser_extension` | 浏览器 AI 扩展 | ChatGPT、Monica、Sider、Merlin、MaxAI |
| `rag_platform` | RAG 平台 | Open WebUI、RAGFlow、AnythingLLM、Flowise、Langflow |
| `model_runtime` | 本地模型运行时 | Ollama、LM Studio |
| `model_gateway` | 模型服务网关 | LocalAI、vLLM |

扫描结果同时保留 `category`（资产语义）、`asset_type`（发现方式）和证据路径。
一个 MCP 客户端配置中的每个 Server 会作为独立 `mcp_server` 资产输出，而不是只
把 MCP Host 记为 Agent。

### 已安装应用与软件包

`application` 证据读取操作系统维护的软件清单，不依赖进程是否正在运行：

- macOS：`/Applications`、`~/Applications`、系统应用及兼容 iOS 的包装应用；
  从应用包 `Info.plist` 读取 Bundle ID、显示名、版本和可执行文件；
- Windows：HKLM/HKCU 卸载注册表项，过滤更新补丁与系统组件，读取版本、发布者和安装位置；
- Linux：`/usr/share/applications`、用户桌面入口、Flatpak/Snap 应用元数据，并复用
  dpkg-query、apt、rpm、pacman、snap、Homebrew 与用户态包目录数据。

已知应用按稳定应用 ID、包 ID 或规则中的进程产品名精确匹配；未知应用只有在名称、
描述或分类出现明确 AI 信号时才以 `possible` 级进入目录。应用清单只证明“已安装”，
与运行进程合并后才升级为 `confirmed/running`。

### ADR 发现能力对齐

- MCP 支持 JSON、TOML、YAML，输出配置作用域、传输方式、版本固定判定和稳定身份；
- 同一同名 Server 在不同声明位置保持可区分，企业管理配置对相同启动声明具有优先级；
- 资产包含多通道结构化证据、`identity`、`liveness` 和 `install_path`；
- Skill 使用整目录 SHA-256，附带脚本或引用文件变化会改变内容指纹；
- 命令、子代理定义、插件、Hook、指令文件和输出风格作为 `ai_artifact` 清点；
- 扫描结果随附 `coverage` 和未命中已知规则的 `review_queue`；
- 环境变量值与 Header 值不会进入资产结果，Hook 命令中的常见凭据参数会脱敏。

### 跨 Agent 部署关联与原生资产覆盖

资产不再只是按配置文件孤立计数。扫描器会保留每次声明的客户端、路径、作用域、
运行状态和内容指纹，并为同一逻辑对象生成稳定的 `correlation`：

- `mirrored`：多个 Agent 引用同一 MCP 启动声明，或多个 Skill 目录内容完全一致；
- `variants`：名称相同但启动参数、Skill 整目录哈希或可编程产物内容不同；
- `deployments`：组内全部客户端和配置位置，合并和去重不会丢失声明来源。

当前还覆盖 Pi Coding Agent，以及 Gemini CLI、Antigravity、Qwen Code、Qoder、
Pi、oh-my-pi、Droid、Trae、Juggler、Crush、CodeBuddy、Alma 和 Kimi Code 的
MCP 配置。Hook 清点同时解析 Claude/Codex/Gemini 的嵌套组、Cursor v1 扁平项、
ZCode `hooks.events` 和 Antigravity 命名 Hook；只保存脱敏后的命令及不可逆语义
指纹，不携带原始秘密；MCP 指纹包含环境变量和 Header 名称而不包含其值，
因此轮换凭据不会把同一逻辑资产管理成不同变体。

### 配置驱动的场景适配

厂商路径、启动器、项目根、插件布局、开放世界信号和脱敏关键字均放在
`rules/agents.yaml` 的顶层 `discovery` 中。代码只实现通用的解析、匹配、
身份合并和风险计算；新增客户目录、内部 MCP 安装器或内部 AI 服务不需要修改
Go 代码。示例：

```yaml
discovery:
  limits:
    max_assets: 2000
    max_review_items: 500
    max_coverage_issues: 500
  scope:
    project_roots: [worktrees]
    enterprise_markers: ["/tenant/managed/"]
  mcp:
    server_keys: [custom_servers]
    package_launchers:
      - { command: tenant-installer }
    mutable_versions: [rolling]
  review:
    minimum_score: 4
    signals:
      - { value: tenant-ai, weight: 4, match: delimited }
  redaction:
    secret_args: [--tenant-secret]
```

## 📝 规则编写指南

规则以 YAML 定义，每条规则描述一个 AI Agent 的检测方式。完整的规则编写指南请参阅：

- **[规则编写与使用指南 (docs/rule-guide.md)](docs/rule-guide.md)** — 字段详解、匹配逻辑、实战案例、常见陷阱
- **[项目架构与流程文档 (docs/architecture.md)](docs/architecture.md)** — 架构图、扫描流程、时序图、扩展点

### 快速示例

```yaml
- name: claude-code                    # 唯一标识符（小写、短横线连接）
  display_name: "Claude Code"          # 显示名称
  category: "cli_agent"               # 分类
  min_confidence: possible            # 最低置信度
  paths:
    - path: ~/.claude-code
    - path: ~/.claude
  features:
    processes:
      - claude-code
    binaries:
      - claude
    packages:
      - "@anthropic-ai/claude-code"
    version_regex: "([0-9]+\\.[0-9]+\\.[0-9]+)"
  probe:
    command: claude
    args: ["--version"]
    version_regex: "([0-9]+\\.[0-9]+\\.[0-9]+)"
  skills:
    enabled: true
    scan_paths:
      - ~/.claude/skills
      - ~/.claude-code/skills
    auto_discover: true
```

> 完整规则语法、全部字段说明及最佳实践见 [docs/rule-guide.md](docs/rule-guide.md)。

## 🏗️ 项目架构

```
.
├── cmd/discovery/main.go        # CLI 入口
├── docs/
│   ├── rule-guide.md            # 规则编写详细指南
│   └── architecture.md          # 架构、流程、时序图文档
├── internal/
│   ├── config/config.go         # 配置与路径解析
│   ├── discovery/engine.go      # 扫描引擎（编排各 Scanner）
│   ├── ide/scanner.go           # IDE 扩展扫描器
│   ├── model/
│   │   ├── rule.go              # 规则数据结构定义
│   │   └── types.go             # Agent / Skill 等数据类型
│   ├── rule/loader.go           # YAML 规则加载器
│   ├── scanner/
│   │   ├── filesystem.go        # 文件系统扫描器
│   │   ├── process.go           # 进程扫描器（跨平台接口）
│   │   ├── process_linux.go     # Linux /proc 实现
│   │   ├── process_darwin.go    # macOS ps 实现
│   │   ├── process_windows.go   # Windows 实现
│   │   ├── package.go           # 包管理器扫描器
│   │   ├── binary.go            # PATH 二进制扫描器
│   │   └── probe.go             # 命令探测扫描器
│   ├── skill/discoverer.go      # Skill 发现器
│   ├── platform/paths.go        # 平台路径工具函数
├── rules/agents.yaml            # 检测规则（70+ Agent）
└── test/containers/             # Docker 容器化端到端测试
    ├── run-tests.sh
    ├── dockerfiles/
    └── fixtures/
```

> 详细架构说明、扫描流程与 Mermaid 时序图见 [docs/architecture.md](docs/architecture.md)。

## 🧪 测试

```bash
# 运行单元测试
go test ./...

# 运行容器化端到端测试
cd test/containers && bash run-tests.sh
```

## 📄 License

MIT License

## 🤝 贡献

欢迎提交 Issue 和 Pull Request。新增 Agent 检测规则请直接修改 `rules/agents.yaml`，格式参考上方规则编写指南。
