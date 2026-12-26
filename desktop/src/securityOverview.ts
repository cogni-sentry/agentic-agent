import { agentTrails } from "./agentTrail";
import { aiNetworkEvents, consumerApps, consumerProtectionState, recommendedProtection } from "./consumer";
import { securityCenter, securitySourceLabel } from "./securityCenter";
import type { Snapshot } from "./types";

export type SecurityIssueTone = "action" | "review" | "notice";
export type SecurityIssueTarget = "protect" | "activity" | "apps" | "access" | "security";

export type SecurityIssue = {
  id: string;
  tone: SecurityIssueTone;
  category: string;
  title: string;
  summary: string;
  impact: string;
  evidence: string[];
  actionLabel: string;
  actionTarget: SecurityIssueTarget;
};

export type SecurityValue = {
  inspectedConnections: number;
  uncheckedConnections: number;
  blockedConnections: number;
  observedToolSteps: number;
  protectedApps: number;
  protectedSites: number;
  discoveredApps: number;
};

export type HomeSecurityPosture = {
  kind: "good" | "attention" | "risk" | "paused" | "incomplete" | "unavailable";
  label: string;
  title: string;
  detail: string;
};

export function reviewSignalLabel(signal: string): string {
  return ({
    ai_secret_exposure: "可能包含 AI 密钥、令牌或凭据",
    model_artifact: "可能是模型文件或训练产物",
    ai_workspace: "可能是 AI 工作目录",
    "workspace-only skill binding": "只在工作目录中发现 Skill 关联，尚未确认对应宿主应用",
    "host application not observed": "当前没有观察到使用该工作目录的宿主应用正在运行",
    external_url: "文档或配置引用了外部网址（仅提示，不等于风险）",
  } as Record<string, string>)[signal] || `扫描线索：${signal}`;
}

// File discovery also emits ordinary reference hints such as external_url or
// workspace bindings. Those are useful inventory metadata, but they are not
// security findings and must not inflate the security posture or task count.
const securityReviewSignalNames = new Set([
  "ai_secret_exposure",
  "model_artifact",
]);

function securityReviewSignals(values: string[] | undefined): string[] {
  return Array.from(new Set((values || []).filter(value => securityReviewSignalNames.has(value))));
}

function evidenceList(values: string[], limit = 3): string[] {
  const unique = Array.from(new Set(values.filter(Boolean)));
  const shown = unique.slice(0, limit);
  if (unique.length > limit) shown.push(`另有 ${unique.length - limit} 项`);
  return shown;
}

function connectionEvidence(events: ReturnType<typeof aiNetworkEvents>): string[] {
  const counts = new Map<string, number>();
  for (const event of events) {
    const key = `${event.app} → ${event.target}`;
    counts.set(key, (counts.get(key) || 0) + 1);
  }
  return Array.from(counts.entries()).map(([key, count]) => `${key}${count > 1 ? `（${count} 次）` : ""}`);
}

export function securityIssues(
  snapshot: Snapshot,
  options: { accessPending?: boolean } = {},
): SecurityIssue[] {
  const issues: SecurityIssue[] = [];
  const gaps = recommendedProtection(snapshot);
  const events = aiNetworkEvents(snapshot);
  const unreviewed = events.filter(event => event.outcome === "unreviewed");
  const failed = events.filter(event => event.outcome === "failed");

  if (gaps.apps.length || gaps.domains.length) {
    const appNames = gaps.apps.map(asset => asset.display_name || asset.process_name || asset.name).filter(Boolean);
    const title = appNames.length === 1
      ? `${appNames[0]} 的 AI 使用还没有受到完整保护`
      : `${gaps.apps.length} 个正在使用的 AI 应用还没有完整保护`;
    const scope = `${gaps.apps.length} 个应用`;
    issues.push({
      id: "protection-gap",
      tone: "action",
      category: "保护缺口",
      title,
      summary: `Guard 发现 ${scope}尚未加入保护${unreviewed.length ? `，最近还保留了 ${unreviewed.length} 次没有完整检查的 AI 连接` : ""}。`,
      impact: "这些应用仍可正常使用，但 Guard 不能确认其中的内容经过了安全检查。恢复应用保护后，新的符合条件的 TCP 连接会重新进入检查。",
      evidence: evidenceList([
        ...appNames.map(name => `应用：${name}`),
        ...connectionEvidence(unreviewed).map(item => `未完整检查：${item}`),
      ]),
      actionLabel: "按建议完善保护",
      actionTarget: "protect",
    });
  } else if (unreviewed.length) {
    issues.push({
      id: "unreviewed-connections",
      tone: "action",
      category: "未完整检查",
      title: `最近有 ${unreviewed.length} 次 AI 连接没有得到完整检查`,
      summary: "这些连接在当时走了直连或备用路径。记录只能说明它们没有进入完整检查，不能据此判断一定发生了泄露。",
      impact: "Guard 看不到这些连接的安全检查结论。如果其中包含重要文件、账号信息或工作内容，你目前无法确认它们经过了怎样的检查。",
      evidence: evidenceList(connectionEvidence(unreviewed)),
      actionLabel: "查看这些连接",
      actionTarget: "activity",
    });
  }

  const reviewQueue = (snapshot.asset_scan.review_queue || []).map(item => ({
    ...item,
    signals: securityReviewSignals(item.signals),
  })).filter(item => item.signals.length > 0);
  const auditedAssets = snapshot.assets.map(asset => ({
    asset,
    signals: securityReviewSignals(asset.risk?.audit_signals),
  })).filter(item => item.signals.length > 0);
  if (reviewQueue.length || auditedAssets.length) {
    const secretSignal = reviewQueue.some(item => item.signals.includes("ai_secret_exposure"))
      || auditedAssets.some(item => item.signals.includes("ai_secret_exposure"));
    const count = reviewQueue.length + auditedAssets.length;
    issues.push({
      id: "review-discoveries",
      tone: "review",
      category: "需要确认",
      title: secretSignal
        ? "发现一个可能涉及 AI 密钥或凭据的位置"
        : `有 ${count} 个 AI 相关位置需要你确认`,
      summary: secretSignal
        ? "这是 Guard 在清点文件和配置时发现的线索。它说明这些位置值得确认，不等于已经确认密钥泄露，也不表示密钥已经发送给外部。"
        : "这是 Guard 在清点工作目录和配置时发现的线索。它可能是只在工作区使用的 Skill 配置，或对应宿主应用当前没有运行；目前没有观察到它正在联网。",
      impact: secretSignal
        ? "如果这些位置包含真实的访问密钥或敏感配置，应确认是否需要移出项目、改用专用密钥或限制 AI 工具的访问范围。"
        : "你可以确认对应应用是否仍在使用这个目录，以及是否还需要保留这些配置。当前没有证据说明该位置正在向外部发送内容。",
      evidence: evidenceList([
        ...reviewQueue.flatMap(item => [
          `发现：${item.name}${item.path ? `（${item.path}）` : ""}`,
          ...(item.signals || []).map(reviewSignalLabel),
        ]),
        ...auditedAssets.flatMap(({ asset, signals }) => [
          `资产：${asset.display_name || asset.name}`,
          ...signals.map(reviewSignalLabel),
        ]),
      ], 4),
      actionLabel: "查看发现的线索",
      actionTarget: "apps",
    });
  }

  if (snapshot.skill_scan.errors > 0) {
    issues.push({
      id: "skill-scan-errors",
      tone: "action",
      category: "插件检查",
      title: `${snapshot.skill_scan.errors} 个 AI 插件或技能没有完成检查`,
      summary: "Guard 无法为这些项目给出检查结论，因此不能把它们视为已经确认安全。",
      impact: "在重新检查完成前，使用这些插件时应更加谨慎，尤其是会读取文件、运行命令或连接外部服务的插件。",
      evidence: [`已识别插件：${snapshot.skill_scan.total} 个`, `检查失败：${snapshot.skill_scan.errors} 个`],
      actionLabel: "查看 AI 应用和插件",
      actionTarget: "apps",
    });
  } else if (snapshot.skill_scan.pending > 0) {
    const manualScan = !snapshot.skill_scan.auto_scan;
    issues.push({
      id: "skill-scan-pending",
      tone: "notice",
      category: "检查进度",
      title: manualScan
        ? `还有 ${snapshot.skill_scan.pending} 个 AI 插件等待手动扫描`
        : `还有 ${snapshot.skill_scan.pending} 个 AI 插件等待首次检查`,
      summary: manualScan
        ? "Guard 已经找到这些插件，但 Skill 扫描默认不会自动运行。手动触发前，不能把“尚未检查”当作“已经确认安全”。"
        : "Guard 已经找到这些插件，但检查尚未完成。目前没有扫描错误，也不能把“尚未检查”当作“已经确认安全”。",
      impact: manualScan
        ? "请点击“立即扫描”开始检查；如果终端已接入管理平台，则由管理员在平台触发扫描。检查完成前，Guard 暂时不能判断这些插件的能力与配置是否安全。"
        : "在检查完成前，Guard 暂时不能告诉你这些插件声明了哪些工具能力，以及是否存在需要确认的配置。",
      evidence: [
        `已识别插件：${snapshot.skill_scan.total} 个`,
        `已完成：${snapshot.skill_scan.scanned} 个`,
        `${manualScan ? "待手动扫描" : "等待检查"}：${snapshot.skill_scan.pending} 个`,
      ],
      actionLabel: "查看已发现的插件",
      actionTarget: "apps",
    });
  }

  const center = securityCenter(snapshot);
  const priorityFindings = center.findings.filter(finding => finding.level === "high" || finding.level === "medium");
  if (priorityFindings.length) {
    const high = priorityFindings.filter(finding => finding.level === "high").length;
    issues.push({
      id: "security-center-findings",
      tone: high ? "action" : "review",
      category: "安全检查",
      title: high
        ? `安全检查发现 ${priorityFindings.length} 条需要确认的线索，其中 ${high} 条为高风险`
        : `安全检查发现 ${priorityFindings.length} 条需要确认的线索`,
      summary: "这些线索可能来自 AI 对话内容的正则匹配、插件与技能扫描，以及管理平台结合上下文得到的综合判断。它们不会自动被当成已经发生的泄露或攻击。",
      impact: "如果这些内容或技能属于你的正常任务，通常不需要处理；如果出现真实凭据、敏感资料或来源不明的能力，应优先复核。",
      evidence: evidenceList(priorityFindings.map(finding => `${securitySourceLabel(finding.source)}：${finding.title}`), 4),
      actionLabel: "查看安全检查结果",
      actionTarget: "security",
    });
  }

  if (failed.length) {
    issues.push({
      id: "failed-connections",
      tone: "notice",
      category: "连接异常",
      title: `有 ${failed.length} 次 AI 使用出现连接或服务异常`,
      summary: "异常可能来自连接中断、网络、服务端状态或应用自身。它本身不是攻击证据，但会影响 AI 能否正常完成工作。",
      impact: "如果同一应用反复出现，建议检查网络和服务状态；Guard 不会把这类普通失败直接算作安全风险。",
      evidence: evidenceList(connectionEvidence(failed)),
      actionLabel: "查看连接结果",
      actionTarget: "activity",
    });
  }

  if (options.accessPending) {
    issues.push({
      id: "incomplete-discovery",
      tone: "notice",
      category: "检查范围",
      title: "有些项目里的 AI 插件还没有被看到",
      summary: "标准位置已经完成清点。完全磁盘访问尚未开启，因此项目目录和受保护配置里的 AI Skill 可能不在结果中。",
      impact: "Guard 现在显示的检查范围可能比实际使用的 AI 少；未发现的插件不会进入后续清点和检查。",
      evidence: ["应用目录和高频配置：已检查", "项目中的插件与受保护配置：尚未完整检查"],
      actionLabel: "了解如何补全检查",
      actionTarget: "access",
    });
  }

  return issues;
}

// The home hero already presents a protection gap as the primary status.
// Do not repeat that same gap as a second issue card or inflate the navigation
// badge. Advanced/security pages still receive the complete unfiltered list.
export function homeSecurityIssues(
  snapshot: Snapshot,
  options: { accessPending?: boolean } = {},
): SecurityIssue[] {
  const state = consumerProtectionState(snapshot);
  const gaps = recommendedProtection(snapshot);
  const gapInHero = state.kind === "recommend" && (gaps.apps.length > 0 || gaps.domains.length > 0);
  return securityIssues(snapshot, options).filter(issue => !(gapInHero && issue.id === "protection-gap"));
}

// The navigation badge must point to records the Security page can actually
// show. Progress notices such as unscanned Skills remain visible on the home
// issue list and in the Security page coverage summary, but they are not
// findings and must not create a badge with an empty destination.
export function securityNavigationCount(snapshot: Snapshot): number {
  return securityCenter(snapshot).stats.attention;
}

export function homeSecurityPosture(
  snapshot: Snapshot,
  options: { accessPending?: boolean } = {},
): HomeSecurityPosture {
  const state = consumerProtectionState(snapshot);
  if (state.kind === "paused" || state.kind === "incomplete" || state.kind === "unavailable") {
    return {
      kind: state.kind,
      label: state.label,
      title: state.title,
      detail: state.detail,
    };
  }
  const issues = homeSecurityIssues(snapshot, options);
  const findings = securityCenter(snapshot).findings;
  const highFindings = findings.filter(finding => finding.level === "high");
  const reviewFindings = findings.filter(finding => finding.level === "medium");
  const actionIssues = issues.filter(issue => issue.tone === "action");
  const reviewIssues = issues.filter(issue => issue.tone === "review");
  const gaps = recommendedProtection(snapshot);
  if (highFindings.length) {
    const count = highFindings.length;
    return {
      kind: "risk",
      label: `需优先处理 ${count} 项`,
      title: "保护仍在运行，但有安全问题需要优先处理",
      detail: `Guard 已开启 AI 安全检查，同时发现 ${count} 项高风险或明确需要处理的问题。请先查看下方说明；这不表示其他 AI 应用不能继续使用。`,
    };
  }
  const attentionCount = Math.max(
    actionIssues.length,
    reviewIssues.length,
    reviewFindings.length,
    issues.length,
  );
  if (attentionCount || gaps.apps.length) {
    const count = Math.max(attentionCount, gaps.apps.length);
    return {
      kind: "attention",
      label: `${count} 项需要确认`,
      title: "保护正在运行，有事项需要你确认",
      detail: `Guard 正在检查 AI 应用和网络连接，目前有 ${count} 项需要确认。它们可能是正常任务、待检查内容或保护设置，不等同于已经发生攻击或泄露。`,
    };
  }
  const apps = consumerApps(snapshot).filter(app => app.manageable && app.protected);
  return {
    kind: "good",
    label: "防护正常",
    title: apps.length ? "你的 AI 使用正在受到保护" : "AI 安全保护已开启",
    detail: apps.length
      ? `已保护 ${apps.length} 个 AI 应用。Guard 会持续检查本机 AI 连接，目前没有发现需要你处理的安全事项。`
      : "Guard 已准备就绪。开始使用受支持的 AI 应用后，网络连接会自动进入安全检查。",
  };
}

export function securityValue(snapshot: Snapshot): SecurityValue {
  const events = aiNetworkEvents(snapshot);
  const apps = consumerApps(snapshot).filter(app => app.manageable);
  const protectedDestinations = new Set(
    apps
      .filter(app => app.protected)
      .flatMap(app => app.domains.map(domain => domain.host)),
  );
  return {
    inspectedConnections: events.filter(event => event.outcome === "protected" || event.outcome === "active").length,
    uncheckedConnections: events.filter(event => event.outcome === "unreviewed").length,
    blockedConnections: events.filter(event => event.outcome === "blocked").length,
    observedToolSteps: agentTrails(snapshot).reduce((sum, trail) => sum + trail.toolStepCount, 0),
    protectedApps: apps.filter(app => app.protected).length,
    protectedSites: protectedDestinations.size,
    discoveredApps: apps.length,
  };
}
