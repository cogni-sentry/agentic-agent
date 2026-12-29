# Agentic Agent

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-D22128?logo=apache&logoColor=white)](LICENSE)
[![Go 1.26.11+](https://img.shields.io/badge/Go-1.26.11%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![Desktop: Tauri](https://img.shields.io/badge/Desktop-Tauri-24C8DB?logo=tauri&logoColor=white)](desktop/README.md)
![macOS](https://img.shields.io/badge/macOS-supported-000000?logo=apple&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-supported-FCC624?logo=linux&logoColor=black)
![Windows](https://img.shields.io/badge/Windows-supported-0078D4?logo=windows&logoColor=white)

[English](README.md) | [简体中文](README-ZH.md)

Agentic Agent is the standalone terminal repository for AgenticGuard. It contains the
Guard data plane, lifecycle controls, platform-owned runtime collector plugin
distribution, the Desktop app, and installer tooling for macOS, Linux, and Windows.

It is designed for people who should not need to understand proxy rules, packet
capture, or network protocols before using AI safely. AgenticGuard discovers the AI
apps in use, protects their AI connections by default, and turns the results into
plain answers: whether protection is active, what it found, and what the user should
do next.

![AgenticGuard Desktop English interface demo: protection status, AI apps and session history, security findings, recent activity evidence, and protection settings](docs/assets/agenticguard-demo-en.gif)

> The animation uses built-in demonstration data and loops through protection
> status, app session history, security findings, recent activity evidence, and
> protection settings.

## Try the unsigned preview

AgenticGuard is currently an early, unsigned preview. Prebuilt macOS, Linux, and
Windows packages and their published checksum files are available from
[GitHub Releases](https://github.com/cogni-sentry/agentic-agent/releases). The
current packages are marked `Unsigned Preview`: macOS uses ad-hoc signing and the
Windows installer is not Authenticode-signed, so Gatekeeper or SmartScreen may
warn.

This preview is intended for evaluation, not as a production security boundary.
Installation requires administrator or root privileges and configures system
network interception, local certificate trust, services, and lifecycle controls.
Read the [cross-platform installation flow and authorization boundaries](docs/installer-flow.md)
before installing. The current system-level network scope covers compatible
HTTP/TLS AI traffic. Guard does not inspect QUIC/HTTP3, DNS, or UDP other than
port 443. By default, the platform network layer answers outbound UDP/443 with
ICMP Port Unreachable so clients that support fallback reconnect over
inspectable TCP/TLS; this QUIC downgrade can be disabled from the terminal or
management policy, after which UDP/443 follows its original path. Non-AI or
unrecognized connections and capture failures follow the documented
pass-through or fail-open behavior. AgenticGuard does not replace OS isolation,
least-privilege access, scoped short-lived credentials, or approval gates for
consequential actions.

## Why AgenticGuard

- **Clear visibility**: automatically summarizes the AI apps, visited AI websites,
  conversations, and extensions in use without asking users to maintain inventories
  or read raw logs.
- **Protection by default**: discovered AI apps enter security checks automatically;
  users do not need to learn proxy rules or configure sites one by one. Pausing
  protection never blocks normal app connectivity.
- **Actionable results**: explains what happened, what it means, and what to do next,
  while separating items that need review, incomplete checks, and ordinary network
  failures so clues are not presented as confirmed attacks.
- **Local first**: identification, rule checks, session normalization, and statistics
  run on the device. Connections that cannot be identified pass through instead of
  being misrepresented as checked.
- **Useful without a server**: Guard works in standalone mode without management
  credentials. Optional mTLS integration adds shared policy and review without
  making server availability a prerequisite for local protection or connectivity.
- **Cross-platform delivery**: the same user experience and protection model cover
  macOS, Linux, and Windows, with packaged Guard, Desktop, lifecycle control, and
  independent network safety supervision.

## Current Capabilities

- Discover local AI agents, desktop apps, browser-delivered AI use, related websites,
  configuration, and local conversation history. Native MCP servers, skills, hooks,
  commands, subagents, instructions and plugins are attributed to their owning client;
  mirrored copies and same-name variants share a deployment lineage.
- Scan discovered Skills through a management-platform policy or an explicitly
  configured standalone DeepSkills endpoint, preserving file locations, findings,
  engine identifiers, and incomplete/rate-limited states.
- Inspect AI connections on-device, understand requests, responses, tool calls, and
  tool results, and fall back immediately for non-AI or unrecognized traffic. The
  protocol analysis identifies OpenAI Chat, OpenAI Responses, Anthropic Messages,
  Gemini, MCP and A2A shapes, including reasoning, signed/opaque content, server tools,
  stop reasons and errors without storing provider error bodies.
- Present findings in a user-facing Security center covering content signals, AI
  extension risks, and optional contextual review.
- Show app, website, and protection status; let users pause or resume protection for
  one app or globally, with a clear explanation of what remains covered.
- Organize connections into Recent Activity and an action timeline that explains what
  an AI app recently did.
- Support standalone operation, optional management integration, Simplified Chinese
  and English interfaces, and bounded local data retention.
- Ship Guard, Desktop, lifecycle controls, independent network supervision, and
  install/uninstall tooling for all three desktop platforms.

## Repository Scope

- `guard/`: local MITM, AI/non-AI classification, system-wide traffic interception,
  management-connectivity state, fail-open network protection, and managed runtime.
- `internal/`: terminal discovery, policy, persistence, and shared client protocol
  contracts. Optional runtime-plugin packages are stored and distributed by the
  management service over mTLS and are not included in terminal builds.
- `desktop/`: Tauri desktop app for Guard lifecycle, local diagnostics, and credential
  management.
- `packaging/`: Linux `.run`, macOS `.pkg`, Windows NSIS, and cross-platform portable
  packages.

The external management service is outside this repository. Guard only implements the
optional versioned HTTPS/mTLS client contract and does not contain server-side code or
depend on a server implementation package. When management credentials are absent,
Guard starts in standalone mode; AI/non-AI routing, local assets and sessions, resource
trends, and SQLite statistics continue to work.

Statistics use a separate `guard.db.analytics` database. The default retention period
is seven days. The primary database, WAL, and analytics database share a 768 MiB
allocation; AI captures, staged data, and pending audit outbox files share the remaining
256 MiB allocation, keeping the product data directory within 1 GiB. When either
allocation is exceeded, each maintenance pass removes approximately the oldest 20% of
eligible data while preserving active sessions, configuration, and current connections.
Origin connections are always made by the terminal.

System-wide capture, management-service reachability, and capture-backend failures are
distinct states. A service outage does not remove local capture. A failed capture
backend preflight or runtime probe must fail open. See:

- [Network interception](docs/network-interception.md)
- [Cross-platform network availability](docs/network-safety-cross-platform.md)
- [macOS network recovery runbook](docs/macos-network-safety-runbook.md)

The Desktop app supports switching the interface between Simplified Chinese and
English. The selected language is saved locally.

## Product Interface

### Local AI security posture

![English Desktop home page showing local AI security posture, protection coverage, and action items](docs/assets/screenshots/en/home.jpg)

### AI app discovery and protection

![English Desktop AI apps page showing discovered applications and per-app protection controls](docs/assets/screenshots/en/apps.jpg)

### Runtime and asset overview

![English Desktop overview showing AI asset composition, connection trends, and resource usage](docs/assets/screenshots/en/overview.jpg)

### Network and process visibility

![English Desktop network page showing AI connections, traffic trends, and top destinations](docs/assets/screenshots/en/network.jpg)

## Build and Test

Go 1.26.11 or newer is required. Desktop builds also require Node.js 22 or newer, npm,
Rust, and the Tauri build dependencies for the target platform.

```bash
make build
make test
make desktop-web
```

The native Guard binary is written to:

```text
bin/guard
```

The local Guard web console is built from the same source and assets as the Desktop
app. To rebuild only the frontend:

```bash
make desktop-web
```

`npm --prefix desktop run build` also synchronizes the embedded web assets.

Build the Linux Guard target:

```bash
make build-guard-linux
```

Desktop, controller, and lifecycle tests do not enable production PF. Real macOS PF
scripts must run in an isolated anchor after production Guard is stopped. Read the
runbook before running them.

Validate Desktop:

```bash
make desktop-install
make desktop-build
make desktop-test
make desktop-e2e
```

Build installers:

```bash
make package-linux
make package-windows
make package-macos
```

Build the Linux installer in a clean Docker environment without installing Go,
Node.js, Rust, or Tauri libraries on the host:

```bash
make docker-build
make docker-build-clean
```

`docker-build` reuses Docker layer cache. `docker-build-clean` forces a complete
rebuild with `--pull --no-cache`. Both write the installer and its SHA-256 file
to `dist/`. Optional build arguments such as `APT_MIRROR`, `GOPROXY`, `GOSUMDB`,
`NPM_REGISTRY`, and `CARGO_SPARSE_INDEX` are available for restricted networks;
toolchain image overrides are listed at the top of [Dockerfile](Dockerfile).
If the build network uses a private CA, pass it as a BuildKit secret, for example
`DOCKER_BUILD_ARGS="--secret id=build_ca,src=/path/to/ca-bundle.pem"`.

All three installers share the same preflight, authorization, deployment, startup
verification, post-install authorization, and completion stages. Full Disk Access on
macOS, sudo/root on Linux, and UAC on Windows are handled independently for each
platform. See [Cross-platform installation flow and authorization boundaries](docs/installer-flow.md).

End-to-end runners are centralized under [`e2e/`](e2e/README.md). Linux package tests
require a test PKI; if `gateway-pki` is not available locally, set
`AGENTICGUARD_E2E_PKI_DIR`.

More documentation is available under [docs/README.md](docs/README.md).

## License

Agentic Agent is licensed under the [Apache License, Version 2.0](LICENSE).
You may use, modify, distribute, and commercialize the project in accordance with
the license. Redistributions must retain the license and applicable copyright and
attribution notices. Third-party components remain under their respective licenses.
