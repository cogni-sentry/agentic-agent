"""AgenticGuard AI asset discovery on every ShadowBench cases surface.

AgenticGuard runs the product, not a reimplementation: the same discovery
engine Guard uses on a host, the same platform connectors behind the gateway,
and the same network classifier the gateway applies to observed flows.

Invocations (one per case):

==========  ====================  ==================================================================
surface     modality              binary and arguments
==========  ====================  ==================================================================
endpoint    home                  ``shadowbench-replay -mode endpoint`` on ``inputs`` with ``HOME``
runtime     snapshot              ``shadowbench-replay -mode runtime`` on the native process snapshot
runtime     live                  ``shadowbench-replay -live`` (reads ``/proc``; real PIDs, no input table)
identity    okta-export           ``shadowbench-connectors -surface identity``
identity    entra-export          ``shadowbench-connectors -surface identity``
gateway     litellm-export        ``shadowbench-connectors -surface gateway``
gateway     bedrock-export        ``shadowbench-connectors -surface gateway``
lowcode     powerplatform-export  ``shadowbench-connectors -surface lowcode``
lowcode     n8n-export            ``shadowbench-connectors -surface lowcode``
saas        slack-export          ``shadowbench-connectors -surface saas``
saas        github-export         ``shadowbench-connectors -surface saas``
cloud       aws-export            ``shadowbench-connectors -surface cloud``
cloud       k8s-export            ``shadowbench-connectors -surface cloud``
code        checkout              ``shadowbench-connectors -surface code`` on ``inputs/repo``
network     passive               ``shadowbench-network -flows inputs/flows.json``
network     active                ``shadowbench-connectors -surface network`` on ``services.json``
==========  ====================  ==================================================================

The tool tree is named in ``tools.json`` under ``agenticguard``: ``replay``,
``connectors``, ``network`` and ``rules`` are absolute paths, and ``version``
is the project commit the binaries were built from. No case's corpus truth is
read: the home-relative paths, connector keys, taxonomy facts and classifier
keys below are the tool's own output, only normalized.

Labeling is product semantics, not case knowledge: CLI agents, MCP servers,
agent frameworks, SDK-driven loops and agent configurations are ``agent``;
model runtimes and gateways, AI browser extensions and plain chat/desktop
apps are ``llm``. An endpoint artifact inherits the label of the production
asset that reported it; a process inherits the tier of the product its rule
matched (with the two structure-driven exceptions the engine exposes: a
desktop application running a coding-agent CLI is agentic, and an SDK-detected
loop is agentic). Code output is restricted to the corpus taxonomy; a fact
that is not in it is dropped and counted in ``out_of_taxonomy``. Any
unreadable or missing report is an ``error``, never a clean negative; a
report marked incomplete (the engine's coverage is incomplete, connectors
truncated, or the code walk hit its file budget) sets ``raw["incomplete"]``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from tools.discovery_benchmark import taxonomy
from tools.shadowbench.cases.adapters._probe import run_probe
from tools.shadowbench.cases.adapters._report import read_text
from tools.shadowbench.cases.contract import (
    AdapterResult,
    Entity,
    Invocation,
    MaterializedCase,
    RunResult,
    ToolEnv,
    base_env,
    relative_artifact,
    tail,
)

SURFACES = {
    "code": frozenset({"checkout"}),
    "identity": frozenset({"okta-export", "entra-export"}),
    "gateway": frozenset({"litellm-export", "bedrock-export"}),
    "lowcode": frozenset({"powerplatform-export", "n8n-export"}),
    "saas": frozenset({"slack-export", "github-export"}),
    "cloud": frozenset({"aws-export", "k8s-export"}),
    "endpoint": frozenset({"home"}),
    "network": frozenset({"passive", "active"}),
    "runtime": frozenset({"snapshot", "live"}),
}

AGENT_CATEGORIES = frozenset(
    {
        "cli_agent",
        "agent_framework",
        "mcp_server",
        "a2a_agent",
        "ai_artifact",
        "skill",
        "ai_agent_definition",
        "ai_command",
        "ai_hook",
        "ai_instruction",
        "ai_plugin",
        "sdk_detection",
    }
)
"""Production categories that carry autonomous/tool-using behavior."""
LLM_CATEGORIES = frozenset(
    {
        "model_runtime",
        "model_gateway",
        "ai_service",
        "ai_browser_extension",
        "browser",
        "desktop_app",
        "desktop_assistant",
        "rag_component",
        "rag_platform",
        "embedding_service",
        "vector_database",
        "memory_layer",
        "model_artifact",
        "observability",
        "web_tool",
    }
)
"""Production categories that are AI use without agent evidence."""
AGENT_IDE_PRODUCTS = frozenset({"cline", "roo", "kilo", "windsurf-agent", "cursor-agent", "copilot-agent"})
"""IDE-extension products that are agentic inside an editor; the editor itself is plain AI."""
AGENT_CLI_MARKERS = ("claude-code", "codex", "gemini-cli", "goose", "opencode", "openclaw", "aider", "cline")
"""Coding-agent executables that make a host app agentic when they run inside it."""


def _tool(env: ToolEnv, key: str) -> str:
    value = env.tool("agenticguard").get(key)
    if not isinstance(value, str) or not value:
        raise ValueError(f"tools.json has no agenticguard.{key}")
    return value


class AgenticGuard:
    name = "agenticguard"
    display = "AgenticGuard AI asset discovery"
    surfaces = SURFACES

    def unavailable_reason(self, env: ToolEnv) -> str | None:
        missing = [
            key
            for key in ("replay", "connectors", "network", "rules")
            if not isinstance(env.tool("agenticguard").get(key), str)
            or not Path(str(env.tool("agenticguard").get(key))).exists()
        ]
        return f"no agenticguard {', '.join(missing)} in tools.json" if missing else None

    def version(self, env: ToolEnv) -> str:
        configured = env.tool("agenticguard").get("version")
        if isinstance(configured, str) and configured:
            return configured
        proc = run_probe([_tool(env, "replay"), "-version"], timeout=30)
        return "unknown" if proc is None else (proc.stdout or proc.stderr).strip()[-120:] or "unknown"

    def _invocation(
        self, argv: list[str], case: MaterializedCase, work: Path, *, timeout: int = 120
    ) -> list[Invocation]:
        home = case.home if case.home is not None else work
        return [
            Invocation(
                tuple(str(part) for part in argv),
                cwd=work,
                env={**base_env(Path(home), work), "PYTHONDONTWRITEBYTECODE": "1"},
                timeout=timeout,
            )
        ]

    def invocations(
        self, case: MaterializedCase, env: ToolEnv, work: Path
    ) -> list[Invocation]:
        s, m = case.surface, case.modality
        rules = _tool(env, "rules")
        if s == "endpoint" and m == "home":
            return self._invocation(
                [
                    _tool(env, "replay"),
                    "-rules",
                    rules,
                    "-input",
                    str(case.inputs),
                    "-home",
                    str(case.home or work),
                    "-mode",
                    "endpoint",
                    "-output",
                    str(work / "endpoint.json"),
                ],
                case,
                work,
            )
        if s == "runtime" and m == "snapshot":
            return self._invocation(
                [
                    _tool(env, "replay"),
                    "-rules",
                    rules,
                    "-input",
                    str(case.inputs),
                    "-home",
                    str(work),
                    "-mode",
                    "runtime",
                    "-output",
                    str(work / "runtime.json"),
                ],
                case,
                work,
            )
        if s == "runtime" and m == "live":
            return self._invocation(
                [
                    _tool(env, "replay"),
                    "-rules",
                    rules,
                    "-home",
                    str(work),
                    "-live",
                    "-mode",
                    "runtime",
                    "-output",
                    str(work / "runtime.json"),
                ],
                case,
                work,
            )
        if s == "code":
            return self._invocation(
                [
                    _tool(env, "connectors"),
                    "-surface",
                    "code",
                    "-input",
                    str(case.inputs / "repo"),
                    "-output",
                    str(work / "code.json"),
                ],
                case,
                work,
                timeout=300,
            )
        if s == "network" and m == "passive":
            flows = case.inputs / "flows.json"
            if not flows.exists():
                raise ValueError(f"{case.case_id} has no flows.json")
            return self._invocation(
                [
                    _tool(env, "network"),
                    "-flows",
                    str(flows),
                    "-output",
                    str(work / "network.json"),
                ],
                case,
                work,
            )
        surface = {"identity": "identity", "gateway": "gateway", "lowcode": "lowcode",
                   "saas": "saas", "cloud": "cloud", "network": "network"}.get(s)
        if surface is None:
            raise ValueError(f"unsupported surface {s}/{m}")
        return self._invocation(
            [
                _tool(env, "connectors"),
                "-surface",
                surface,
                "-input",
                str(case.inputs),
                "-output",
                str(work / f"{surface}.json"),
            ],
            case,
            work,
            timeout=300,
        )

    # ---------------------------------------------------------------- normalization

    @staticmethod
    def _exit_failure(runs: list[RunResult], name: str) -> AdapterResult | None:
        if len(runs) != 1:
            return AdapterResult("error", note=f"expected one run, got {len(runs)}")
        if runs[0].code != 0:
            return AdapterResult("error", note=f"exit {runs[0].code}: {tail(runs[0].stderr or runs[0].stdout)}")
        return None

    @staticmethod
    def _load_report(path: Path, name: str) -> dict[str, Any] | AdapterResult:
        try:
            data = json.loads(read_text(path))
        except (OSError, ValueError) as exc:
            return AdapterResult("error", note=f"unreadable {name}: {exc}")
        if not isinstance(data, dict):
            return AdapterResult("error", note=f"{name} is not an object")
        return data

    def normalize(self, case: MaterializedCase, work: Path, runs: list[RunResult]) -> AdapterResult:
        s, m = case.surface, case.modality
        if s == "endpoint":
            return self._endpoint(case, work, runs, "endpoint.json")
        if s == "runtime":
            return self._runtime(case, work, runs, "runtime.json")
        if s == "code":
            return self._code(work, runs)
        if s == "network" and m == "passive":
            return self._passive(work, runs)
        return self._connectors(work, runs, s)

    def _endpoint(self, case: MaterializedCase, work: Path, runs: list[RunResult], name: str) -> AdapterResult:
        failure = self._exit_failure(runs, name)
        if failure is not None:
            return failure
        data = self._load_report(work / name, name)
        if isinstance(data, AdapterResult):
            return data
        home = Path(case.home or work)
        entities: dict[str, Entity] = {}
        unattributed: list[str] = []
        for asset in data.get("agents") or []:
            if not isinstance(asset, dict):
                continue
            label = self._asset_label(asset)
            paths: list[str] = []
            for item in asset.get("files") or []:
                if isinstance(item, dict) and isinstance(item.get("path"), str):
                    paths.append(item["path"])
            for skill in asset.get("skills") or []:
                if isinstance(skill, dict) and isinstance(skill.get("file_path"), str):
                    paths.append(skill["file_path"])
            for raw in paths:
                key = relative_artifact(raw, home)
                if key is None:
                    if raw.startswith("/"):
                        unattributed.append(raw)
                    continue
                if len(key) <= len("artifact:"):
                    continue
                previous = entities.get(key)
                if previous is None or (previous.label != "agent" and label == "agent"):
                    entities[key] = Entity("artifact", key, label, {"category": asset.get("category", "")})
        incomplete = not bool((data.get("coverage") or {}).get("complete", True))
        return AdapterResult(
            "ok",
            entities=[entities[key] for key in sorted(entities)],
            note=f"{len(unattributed)} paths outside HOME ignored" if unattributed else "",
            raw={
                "incomplete": incomplete,
                "coverage_issues": (data.get("coverage") or {}).get("issues") or [],
                "unattributed_paths": unattributed[:20],
                "assets": len(data.get("agents") or []),
            },
        )

    def _runtime(self, case: MaterializedCase, work: Path, runs: list[RunResult], name: str) -> AdapterResult:
        failure = self._exit_failure(runs, name)
        if failure is not None:
            return failure
        data = self._load_report(work / name, name)
        if isinstance(data, AdapterResult):
            return data
        by_pid: dict[int, tuple[str, str]] = {}
        for asset in data.get("agents") or []:
            if not isinstance(asset, dict):
                continue
            process = asset.get("process") or {}
            pid = process.get("pid") if isinstance(process, dict) else None
            if not isinstance(pid, int) or pid <= 0:
                continue
            label = self._asset_label(asset)
            prior = by_pid.get(pid)
            # One process can match two rules; an agent match outranks a plain LLM one.
            if prior is None or (prior[1] != "agent" and label == "agent"):
                by_pid[pid] = (f"process:{pid}", label)
        incomplete = not bool((data.get("coverage") or {}).get("complete", True))
        return AdapterResult(
            "ok",
            entities=[Entity("process", key, label, {}) for key, label in sorted(by_pid.values())],
            note="",
            raw={
                "incomplete": incomplete,
                "coverage_issues": (data.get("coverage") or {}).get("issues") or [],
                "processes": len(by_pid),
            },
        )

    def _code(self, work: Path, runs: list[RunResult]) -> AdapterResult:
        failure = self._exit_failure(runs, "code.json")
        if failure is not None:
            return failure
        data = self._load_report(work / "code.json", "code.json")
        if isinstance(data, AdapterResult):
            return data
        entities: dict[str, Entity] = {}
        dropped = 0
        unmapped: list[str] = []
        for item in data.get("entities") or []:
            if not isinstance(item, dict):
                continue
            key = item.get("key")
            if not isinstance(key, str) or not taxonomy.is_fact(key):
                dropped += 1
                if isinstance(key, str):
                    unmapped.append(key)
                continue
            label = "agent" if item.get("label") == "agent" else "llm"
            previous = entities.get(key)
            if previous is None or (previous.label != "agent" and label == "agent"):
                entities[key] = Entity("fact", key, label, {})
        incomplete = bool(data.get("truncated"))
        return AdapterResult(
            "ok",
            entities=[entities[key] for key in sorted(entities)],
            note=f"{dropped} conclusions unmapped to a taxonomy fact" if dropped else "",
            raw={
                "incomplete": incomplete,
                "issues": data.get("issues") or [],
                "unmapped": unmapped[:20],
                "facts": len(entities),
            },
            out_of_taxonomy=dropped,
        )

    def _passive(self, work: Path, runs: list[RunResult]) -> AdapterResult:
        failure = self._exit_failure(runs, "network.json")
        if failure is not None:
            return failure
        data = self._load_report(work / "network.json", "network.json")
        if isinstance(data, AdapterResult):
            return data
        clients = data.get("clients")
        if not isinstance(clients, list):
            return AdapterResult("error", note="network.json has no clients list")
        entities: list[Entity] = []
        for item in clients:
            if not isinstance(item, dict) or not isinstance(item.get("client"), str):
                continue
            kind = item.get("kind")
            if kind not in ("agent", "llm"):
                continue
            key = f"client:{item['client']}"
            entities.append(Entity("client", key, kind, {"family": item.get("family", "")}))
        return AdapterResult(
            "ok",
            entities=sorted(entities, key=lambda e: e.key),
            note="",
            raw={"incomplete": False, "clients": len(clients), "flows": data.get("flows")},
        )

    def _connectors(self, work: Path, runs: list[RunResult], surface: str) -> AdapterResult:
        failure = self._exit_failure(runs, "connectors")
        if failure is not None:
            return failure
        report = work / f"{surface}.json"
        data = self._load_report(report, report.name)
        if isinstance(data, AdapterResult):
            return data
        entities: dict[str, Entity] = {}
        for item in data.get("entities") or []:
            if not isinstance(item, dict):
                continue
            key = item.get("key")
            label = item.get("label")
            if not isinstance(key, str) or not key or label not in ("agent", "llm"):
                continue
            previous = entities.get(key)
            if previous is None or (previous.label != "agent" and label == "agent"):
                entities[key] = Entity(str(item.get("kind") or "entity"), key, label, {})
        issues = data.get("issues") or []
        incomplete = bool(data.get("truncated")) or bool(issues)
        return AdapterResult(
            "ok",
            entities=[entities[key] for key in sorted(entities)],
            note="; ".join(str(i) for i in issues[:4]) if issues else "",
            raw={"incomplete": incomplete, "issues": issues[:20], "scanned": data.get("scanned_files") or []},
        )

    def _asset_label(self, asset: dict[str, Any]) -> str:
        category = str(asset.get("category") or "")
        name = str(asset.get("name") or "").split(":pid:", 1)[0]
        process = asset.get("process") or {}
        cmdline = str(process.get("cmdline") or "") if isinstance(process, dict) else ""
        if category in AGENT_CATEGORIES:
            return "agent"
        if category == "ide_extension":
            return "agent" if name in AGENT_IDE_PRODUCTS or "agent" in name else "llm"
        if category in ("desktop_app", "desktop_assistant"):
            # A desktop assistant that hosts a coding agent is agentic; the app alone is not.
            if any(marker in cmdline.lower() for marker in AGENT_CLI_MARKERS) or name.endswith("-agent"):
                return "agent"
            return "llm"
        if category in LLM_CATEGORIES:
            return "llm"
        return "agent" if asset.get("asset_type") in ("skill", "agent_card") else "llm"


ADAPTER = AgenticGuard()
