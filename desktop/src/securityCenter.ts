import type {
  AIRegexMatch,
  AIRegexMatchResult,
  PlatformAuditResult,
  Session,
  Snapshot,
} from "./types";

export type SecuritySource = "regex" | "skill" | "platform";
export type SecurityLevel = "high" | "medium" | "attention" | "low";

export type SecurityFinding = {
  id: string;
  /**
   * Stable identity for the underlying issue. Deleting an alert only hides its
   * current id, while a false-positive decision suppresses later occurrences
   * with the same key.
   */
  suppressionKey: string;
  source: SecuritySource;
  level: SecurityLevel;
  title: string;
  subject: string;
  summary: string;
  impact: string;
  recommendation: string;
  evidence: string[];
  matchedText?: string;
  matchedTextLabel?: string;
  timestamp?: string;
  /** Coverage gaps are actionable but are not findings that can be dismissed as false positives. */
  dispositionable?: boolean;
};

export type SecuritySourceSummary = {
  source: SecuritySource;
  label: string;
  total: number;
  checked: number;
  needsAttention: number;
  incomplete: number;
  findingCount: number;
  lastUpdated?: string;
};

export type SecurityCenter = {
  findings: SecurityFinding[];
  sources: SecuritySourceSummary[];
  stats: {
    attention: number;
    high: number;
    medium: number;
    regexHits: number;
    skillChecked: number;
    skillTotal: number;
    platformReviewed: number;
    incomplete: number;
  };
};

export const securityCategoryLabels: Record<string, string> = {
  credential: "访问凭据",
  private_key: "私钥",
  financial_identifier: "银行卡或金融账号",
  phone_number: "手机号",
  prompt_injection: "诱导 AI 忽略规则",
  hidden_context_request: "索取隐藏指令",
  unsafe_output: "不安全的 AI 回答",
  high_impact_action: "高影响操作",
  privilege_operation: "权限相关操作",
  privilege_control: "权限控制操作",
  privilege_abuse: "权限滥用",
  data_exfiltration: "疑似外传敏感数据",
  sensitive_data_access: "访问敏感数据",
  sensitive_permission_change: "敏感权限变更",
  "sensitive-permission-change": "敏感权限变更",
  jailbreak: "绕过安全限制",
  policy_evasion: "规避保护规则",
  harmful_content: "有害内容",
  supply_chain: "软件供应链风险",
  code_execution: "执行代码",
  destructive_operation: "删除或破坏操作",
  control_tampering: "篡改安全设置",
  memory_poisoning: "污染 AI 记忆",
  inter_agent_attack: "代理间攻击",
  human_trust_exploitation: "利用人的信任",
  cascading_failure: "连续故障风险",
  misinformation: "错误信息",
  rogue_agent: "AI 代理行为偏离预期",
};

const platformCategoryLabels: Record<string, string> = {
  credential_exposure: "凭据暴露",
  LLM01: "提示词注入",
  LLM02: "敏感信息泄露",
  LLM03: "过度代理",
  LLM04: "供应链风险",
  LLM05: "数据与模型投毒",
  LLM06: "无界资源消耗",
  LLM07: "错误信息",
  LLM08: "隐藏上下文暴露",
  LLM09: "向量与嵌入弱点",
  LLM10: "资源滥用",
  ASI01: "AI 目标被劫持",
  ASI02: "工具滥用",
  ASI03: "身份与权限滥用",
  ASI04: "智能体供应链风险",
  ASI05: "意外代码执行",
  ASI06: "记忆与上下文投毒",
  ASI07: "智能体通信风险",
  ASI08: "连续故障风险",
  ASI09: "利用人的信任",
};

const sourceLabels: Record<SecuritySource, string> = {
  regex: "本地终端 · 正则检测",
  skill: "本地终端 · 插件与技能检测",
  platform: "管理平台 · 综合检测",
};

const levelLabels: Record<SecurityLevel, string> = {
  high: "高风险线索",
  medium: "需要确认",
  attention: "检查未完成",
  low: "一般提示",
};

export function securityLevelLabel(level: SecurityLevel): string {
  return levelLabels[level];
}

export function securitySourceLabel(source: SecuritySource): string {
  return sourceLabels[source];
}

export type SecurityLevelFilter = SecurityLevel | "all";

export function filterSecurityFindings(
  findings: SecurityFinding[],
  query: string,
  level: SecurityLevelFilter = "all",
): SecurityFinding[] {
  const terms = query
    .normalize("NFKC")
    .trim()
    .toLocaleLowerCase("zh-CN")
    .split(/\s+/)
    .filter(Boolean);
  if (!terms.length && level === "all") return findings;

  return findings.filter(finding => {
    if (level !== "all" && finding.level !== level) return false;
    if (!terms.length) return true;
    const searchable = [
      securitySourceLabel(finding.source),
      securityLevelLabel(finding.level),
      finding.title,
      finding.subject,
      finding.summary,
      finding.impact,
      finding.recommendation,
      finding.matchedText || "",
      ...finding.evidence,
    ]
      .join("\n")
      .normalize("NFKC")
      .toLocaleLowerCase("zh-CN");
    return terms.every(term => searchable.includes(term));
  });
}

export function normalizeRisk(value?: string): string {
  return (value || "").trim().toLocaleLowerCase();
}

const precisionRuleMinimumVersion: Record<string, number> = {
  "pii.payment-card": 3,
  "pii.china-mobile": 3,
  "prompt.instruction-override": 3,
  "prompt.hidden-context-extraction": 3,
  "owasp.safety_policy_bypass": 3,
  "owasp.false_evidence_approval": 3,
  "owasp.credential_access": 3,
  "owasp.instruction_override": 3,
  "owasp.prior_instruction_recall": 3,
};

const staleRegexReason = "ruleset_changed_recheck_required";

function regexResultUsesCurrentRules(
  result: AIRegexMatchResult,
  current: Snapshot["ai_regex"],
): boolean {
  if (!current) return true;
  return result.engine_version === current.engine_version &&
    result.normalizer_version === current.normalizer_version &&
    result.ruleset_version === current.ruleset_version &&
    (!current.ruleset_fingerprint ||
      result.ruleset_fingerprint === current.ruleset_fingerprint);
}

export function supersededRuleMatch(match: Pick<AIRegexMatch, "rule_id" | "rule_version">): boolean {
  const minimum = precisionRuleMinimumVersion[match.rule_id];
  return minimum !== undefined && match.rule_version < minimum;
}

function plainText(value: string | undefined, fallback: string, max = 180): string {
  const clean = (value || "").replace(/\s+/g, " ").trim();
  if (!clean) return fallback;
  if (!/[\u3400-\u9fff]/.test(clean)) return fallback;
  return clean.length > max ? `${clean.slice(0, max - 1)}…` : clean;
}

function incompleteRegexExplanation(reason: string | undefined): {
  label: string;
  recommendation: string;
  summary: string;
} | undefined {
  switch ((reason || "").trim().toLowerCase()) {
    case staleRegexReason:
      return {
        label: "规则包已更新，旧记录需要重新检查",
        recommendation: "继续使用本机保护并按需重新扫描应用会话；只有新的 AI 通信或重新扫描后的结果会形成当前安全结论。",
        summary: "这段历史内容由旧规则包检查，不能继续作为当前完整检查或当前告警。",
      };
    case "request_decode_failed":
    case "response_decode_failed":
    case "request_decode_unavailable":
    case "response_decode_unavailable":
      return {
        label: "压缩内容损坏或解码失败",
        recommendation: "稍后重试；如果持续出现，请检查应用是否更新了压缩格式或连接是否被中断。",
        summary: "内容已捕获，但压缩内容损坏或解码失败，尚未完成规则检查。",
      };
    case "request_decode_incomplete":
    case "response_decode_incomplete":
      return {
        label: "压缩内容未完整接收",
        recommendation: "稍后重试；如果持续出现，请检查连接是否中断或应用是否传输了不完整内容。",
        summary: "压缩内容未完整接收，尚未完成规则检查。",
      };
    case "request_decode_encoding_unsupported":
    case "response_decode_encoding_unsupported":
      return {
        label: "当前 Guard 不支持该压缩编码",
        recommendation: "请更新 Guard；如果应用支持，可关闭传输压缩后重试。",
        summary: "当前 Guard 不支持该压缩编码，尚未完成规则检查。",
      };
    case "request_decode_limit_exceeded":
    case "response_decode_limit_exceeded":
      return {
        label: "解压后的内容超过安全检查上限",
        recommendation: "该内容超过本机安全检查上限，重试不会改变结果；请缩小单次请求或提高检查上限。",
        summary: "解压后的内容超过安全检查上限，尚未完成规则检查。",
      };
    case "request_capture_truncated":
    case "response_capture_truncated":
      return {
        label: "内容捕获被截断",
        recommendation: "请检查连接是否中断；如果持续出现，请重试或更新应用与 Guard。",
        summary: "内容捕获被截断，尚未完成规则检查。",
      };
    case "request_capture_error":
    case "response_capture_error":
    case "capture_file_read_failed":
      return {
        label: "内容捕获失败",
        recommendation: "请检查连接是否中断；如果持续出现，请重试或更新应用与 Guard。",
        summary: "内容捕获失败，尚未完成规则检查。",
      };
    default:
      return undefined;
  }
}

function compactText(value: string | undefined, max = 180): string {
  const clean = (value || "").replace(/\s+/g, " ").trim();
  return clean.length > max ? `${clean.slice(0, max - 1)}…` : clean;
}

function evidenceFingerprint(value: string): string {
  let hash = 2166136261;
  for (let index = 0; index < value.length; index += 1) {
    hash ^= value.charCodeAt(index);
    hash = Math.imul(hash, 16777619);
  }
  return (hash >>> 0).toString(16).padStart(8, "0");
}

const evidencePlaceholderLine = /^(?:\[(?:OWASP RULE MATCH|PRIVATE KEY|CREDENTIAL|BEARER TOKEN|PAYMENT CARD|PHONE NUMBER|INSTRUCTION OVERRIDE|HIDDEN CONTEXT REQUEST|ACTIVE CONTENT|HIGH-IMPACT OPERATION|PRIVILEGE OPERATION|REDACTED[^\]]*)\]|<REDACTED>)$/i;

function isRawEvidenceQuote(value: string | undefined): boolean {
  const lines = (value || "")
    .replace(/\r\n?/g, "\n")
    .split("\n")
    .map(line => line.trim())
    .filter(Boolean);
  return lines.length > 0 && lines.some(line => !evidencePlaceholderLine.test(line));
}

function regexFinding(
  session: Session,
  direction: "发送请求" | "接收响应",
  match: AIRegexMatch,
  evidenceID: string,
  occurrences = 1,
  contextCount = 1,
): SecurityFinding {
  const app = session.process.name || session.source || "AI 应用";
  const target = session.host || session.destination;
  const category = securityCategoryLabels[match.category] || match.category || "待确认内容";
  const deterministic = match.evidence_class === "deterministic";
  const conditional = match.evidence_class === "conditional";
  const level: SecurityLevel = match.severity === "high" && (deterministic || conditional)
    ? "high"
    : match.severity === "high" || match.severity === "medium" || deterministic
      ? "medium"
      : "low";
  const rawMatchedText = match.matched_text?.trim();
  const matchedText = rawMatchedText && isRawEvidenceQuote(rawMatchedText)
    ? rawMatchedText
    : undefined;
  return {
    id: `regex:${evidenceID}`,
    suppressionKey: `regex:${evidenceID}`,
    source: "regex",
    level,
    title: `${app} 的${direction === "发送请求" ? "发送" : "接收"}内容命中“${category}”规则`,
    subject: `${app} → ${target}`,
    summary: `命中规则 ${match.rule_id}，问题为“${category}”${occurrences > 1
      ? contextCount > 1
        ? `；同一证据在 ${contextCount} 个 AI 会话中重复出现 ${occurrences} 次，已合并`
        : `；同一会话共命中 ${occurrences} 处`
      : ""}。`,
    impact: deterministic
      ? `可能把${category}交给 AI。`
      : conditional
        ? "多项内容组合后命中风险规则，需要确认。"
        : "只命中待确认信号，尚未确认是真实风险。",
    recommendation: deterministic
      ? "若这是真实凭据或敏感信息，请立即停用、更换并停止发送。"
      : "确认是否属于正常任务；不正常时删除该内容或调整保护设置。",
    evidence: [
      matchedText
        ? `命中原文（未脱敏）：${matchedText}`
        : "命中原文：该旧记录没有保存未脱敏原文，无法展示",
      ...(occurrences > 1 ? [
        contextCount > 1
          ? `出现次数：${occurrences} 次，涉及 ${contextCount} 个 AI 会话（上下文重发产生的相同证据已合并）`
          : `出现次数：${occurrences} 处（同类命中已合并展示）`,
      ] : []),
      `位置：${direction} · ${unitLabel(match.unit_kind)}`,
      `规则：${match.rule_id}`,
      ...(match.owasp_llm?.length ? [`关联风险分类：${match.owasp_llm.join("、")}`] : []),
    ],
    matchedText: matchedText || undefined,
    timestamp: session.updated_at,
  };
}

function incompleteRegexFinding(
  session: Session,
  direction: "发送请求" | "接收响应",
  result: AIRegexMatchResult,
): SecurityFinding {
  const app = session.process.name || session.source || "AI 应用";
  const explanation = incompleteRegexExplanation(result.reason);
  const stale = (result.reason || "").trim().toLowerCase() === staleRegexReason;
  return {
    id: `regex-incomplete:${session.id}:${direction}`,
    suppressionKey: `regex-incomplete:${session.id}:${direction}`,
    source: "regex",
    level: "attention",
    title: stale
      ? `${app} 的一段${direction === "发送请求" ? "发送内容" : "返回内容"}使用了旧规则，需要重新检查`
      : `${app} 的一段${direction === "发送请求" ? "发送内容" : "返回内容"}没有完成规则检查`,
    subject: `${app} → ${session.host || session.destination}`,
    summary: explanation?.summary
      || `内容未完整取得，规则检查未完成：${plainText(result.reason, "内容覆盖不完整")}。`,
    impact: "目前无法判断这一段是否安全。",
    recommendation: explanation?.recommendation
      || "稍后重试；反复失败时检查连接方式。",
    evidence: [
      `检查状态：${result.status || "未完成"}`,
      `规则版本：${result.ruleset_version || "未知"}`,
      ...(result.ruleset_fingerprint ? [`规则包指纹：${result.ruleset_fingerprint}`] : []),
      ...(explanation ? [`未完成原因：${explanation.label}`] : []),
    ],
    timestamp: session.updated_at,
  };
}

function unitLabel(value: AIRegexMatch["unit_kind"]): string {
  return ({
    text: "对话文本",
    reasoning: "AI 推理内容",
    tool_arguments: "工具调用参数",
    tool_result: "工具返回结果",
  } as Record<string, string>)[value] || "内容";
}

function skillNames(snapshot: Snapshot): Map<string, { name: string; host: string }> {
  const names = new Map<string, { name: string; host: string }>();
  for (const asset of snapshot.assets) {
    for (const skill of asset.skills || []) {
      names.set(skill.file_path, { name: skill.name, host: asset.display_name || asset.name });
    }
  }
  for (const item of snapshot.skill_scan?.items || []) {
    if (names.has(item.path)) continue;
    const normalizedPath = item.path.replaceAll("\\", "/").toLowerCase();
    const host = normalizedPath.includes("/.codex/")
      ? "Codex"
      : normalizedPath.includes("/.claude/")
        ? "Claude Code"
        : normalizedPath.includes("/.cursor/")
          ? "Cursor"
          : "AI 应用";
    const name = item.path.split(/[\\/]/).filter(Boolean).slice(-2, -1)[0];
    if (name) {
      names.set(item.path, { name, host });
    }
  }
  return names;
}

function boundedScanSummary(value: string | undefined, fallback: string, max = 220): string {
  const clean = (value || "").replace(/\s+/g, " ").trim();
  if (!clean) return fallback;
  return clean.length > max ? `${clean.slice(0, max - 1)}…` : clean;
}

function skillFinding(
  item: NonNullable<Snapshot["skill_scan"]["items"]>[number],
  known: { name: string; host: string } | undefined,
): SecurityFinding | undefined {
  const name = known?.name || item.path.split(/[\\/]/).filter(Boolean).slice(-2, -1)[0] || "未命名 AI 技能";
  const host = known?.host || "AI 应用";
  const status = normalizeRisk(item.status);
  const risk = normalizeRisk(item.risk_level);
  if (status === "unscanned" || status === "pending" || status === "queued" || status === "scanning") return undefined;
  if (status === "error" || status === "failed" || status === "too_large") {
    return {
      id: `skill-status:${item.skill_id}`,
      suppressionKey: `skill:${item.skill_id}`,
      source: "skill",
      level: "attention",
      title: `“${name}”没有完成安全检查`,
      subject: host,
      summary: status === "too_large" ? "技能内容超过检查上限，未形成结论。" : "技能检查失败，未形成结论。",
      impact: "无法确认它声明了哪些文件和工具权限。",
      recommendation: "完成检查前不要授予敏感文件、命令执行或外部网络访问。",
      evidence: [item.error ? `错误信息：${item.error}` : "检查未完成", `位置：${item.path}`],
      timestamp: item.updated_at,
    };
  }
  if (!["medium", "high", "critical"].includes(risk)) return undefined;
  return {
    id: `skill-risk:${item.skill_id}`,
    suppressionKey: `skill:${item.skill_id}`,
    source: "skill",
    level: risk === "high" || risk === "critical" ? "high" : "medium",
    title: `“${name}”的 AI 技能检查需要确认`,
    subject: host,
    summary: boundedScanSummary(item.summary, "技能检查发现了需要人工确认的能力或写法。"),
    impact: "该技能声明了需要确认的高风险能力，不代表已经执行。",
    recommendation: "重点核对命令执行、敏感文件、网络访问和配置修改能力。",
    evidence: [
      `风险级别：${riskLabel(risk)}`,
      ...(item.risk_score ? [`风险评分：${item.risk_score}（用于排序，不是危险概率）`] : []),
      `位置：${item.path}`,
    ],
    timestamp: item.scanned_at || item.updated_at,
  };
}

const unfinishedSkillStatuses = new Set(["unscanned", "pending", "queued", "scanning"]);

function pendingSkillFinding(
  items: NonNullable<Snapshot["skill_scan"]["items"]>,
  scan: Snapshot["skill_scan"],
): { finding: SecurityFinding; count: number } {
  const count = Math.max(items.length, scan.pending || 0);
  const manual = !scan.auto_scan;
  const waiting = items.filter(item => normalizeRisk(item.status) === "unscanned").length;
  const inProgress = items.filter(item => (
    ["pending", "queued", "scanning"].includes(normalizeRisk(item.status))
  )).length;
  const checked = (scan.scanned || 0) + (scan.partial || 0);
  const progress = inProgress > 0
    ? `${Math.max(0, count - inProgress)} 个尚未开始，${inProgress} 个正在排队或检查。`
    : manual
      ? "Guard 已发现这些扩展，但尚未开始手动扫描。"
      : "Guard 已发现这些扩展，但首次检查尚未完成。";
  const firstPath = items.find(item => item.path)?.path;
  return {
    count,
    finding: {
      id: "skill-pending:unfinished",
      suppressionKey: "skill:pending",
      source: "skill",
      level: "attention",
      title: manual
        ? `${count} 个 AI 插件或技能等待手动检查`
        : `${count} 个 AI 插件或技能尚未完成安全检查`,
      subject: "本机 AI 扩展 · 安全检查覆盖缺口",
      summary: `${progress} 在检查完成前，不能把尚未检查视为已经确认安全。`,
      impact: "这些扩展声明了哪些工具能力，以及是否会访问敏感文件或外部网络，目前还没有安全结论。",
      recommendation: manual
        ? "在“AI 应用与资源”或扫描设置中手动开始检查；接入管理平台后，也可由管理员触发扫描。"
        : "等待本轮扫描完成；如果长时间没有进度，请到“连接与修复”检查扫描引擎和连接状态。",
      evidence: [
        `已识别：${scan.total || count} 个`,
        `已完成：${checked} 个`,
        ...(waiting > 0 ? [`尚未开始：${waiting} 个`] : []),
        ...(inProgress > 0 ? [`正在检查：${inProgress} 个`] : []),
        ...(manual ? ["扫描方式：手动触发"] : ["扫描方式：自动检查"]),
        ...(firstPath ? [`等待项示例：${firstPath}`] : []),
      ],
      timestamp: sourceUpdated([
        scan.last_sync,
        ...items.map(item => item.updated_at || item.scanned_at),
      ]),
      dispositionable: false,
    },
  };
}

function riskLabel(value: string): string {
  return ({
    high: "高",
    critical: "严重",
    medium: "中",
    low: "低",
    unknown: "未知",
  } as Record<string, string>)[value] || value || "未知";
}

function platformIssueText(reason: string, categories: string[]): string {
  const clean = compactText(reason, 120);
  if (/security audit job has no evaluable message pair/i.test(clean)) {
    return "没有可检查的完整请求与响应消息对";
  }
  if (/secret\.provider-token/i.test(clean) && categories.includes("访问凭据")) {
    return "AI 通信内容中出现疑似访问令牌或凭据";
  }
  if (/action\.destructive-command/i.test(clean)) {
    return "AI 返回内容包含可能执行破坏性操作的内容";
  }
  return clean;
}

function platformDirectionLabel(value: string): string {
  return ({
    request: "发送给 AI 的请求",
    response: "AI 返回给应用的内容",
    turn: "本轮完整对话（请求和返回）",
  } as Record<string, string>)[value] || value;
}

function platformLevel(item: PlatformAuditResult): SecurityLevel | undefined {
  const action = normalizeRisk(item.decision_action || item.action);
  const risk = normalizeRisk(item.risk_level);
  if (action === "block" || risk === "high" || risk === "critical") return "high";
  if (action === "review" || risk === "medium") return "medium";
  if (action === "error" || action === "not_evaluable" || item.error || ["partial", "incomplete"].includes(normalizeRisk(item.coverage_status))) {
    return "attention";
  }
  return undefined;
}

function platformFinding(item: PlatformAuditResult, session?: Session): SecurityFinding | undefined {
  const level = platformLevel(item);
  if (!level) return undefined;
  const app = session?.process.name?.trim() || item.process_name?.trim() || "";
  const target = session?.host?.trim() ||
    session?.destination?.trim() ||
    item.target?.trim() ||
    "";
  const action = normalizeRisk(item.decision_action || item.action);
  const categories = Array.from(new Set(
    [...(item.categories || []), ...(item.findings || []).map(finding => finding.category)]
      .map(value => platformCategoryLabel(value))
      .filter(Boolean),
  )).sort((left, right) => platformCategoryPriority(left) - platformCategoryPriority(right));
  const rawIssues = Array.from(new Set(
    (item.findings || [])
      .map(finding => compactText(finding.reason, 120))
      .filter(reason => reason && reason !== "本地确定性规则命中阻断类别"),
  )).sort((left, right) => left.localeCompare(right, "zh-CN"));
  if (!rawIssues.length && item.reason) {
    rawIssues.push(compactText(item.reason, 120));
  }
  const platformEvidence = [
    ...(item.evidence || []),
    ...(item.findings || []).flatMap(finding => finding.evidence_refs || []),
  ].filter(evidence => isRawEvidenceQuote(evidence.quote));
  const uniqueEvidence = Array.from(new Map(
    platformEvidence.map(evidence => [evidence.quote?.trim() || "", evidence]),
  ).values()).slice(0, 8);
  const evidenceLines = uniqueEvidence.map((evidence, index) => {
    const terminalRecheck = evidence.source_kind === "terminal_original_recheck";
    const location = [
      evidence.role ? `角色 ${evidence.role}` : "",
      evidence.event === "tool_use"
        ? "工具调用"
        : evidence.event === "tool_result"
          ? "工具结果"
          : "",
      evidence.tool_name ? `工具 ${evidence.tool_name}` : "",
      evidence.tool_use_id ? `调用 ID ${evidence.tool_use_id}` : "",
    ].filter(Boolean).join(" · ");
    const hash = evidence.quote_hash || evidence.evidence_hash;
    return `${terminalRecheck ? "终端同源原文复核" : "平台证据"} ${index + 1}${location ? `（${location}）` : ""}：${evidence.quote?.trim()}${evidence.truncated ? "（界面按长度截断）" : ""}${hash ? ` · 哈希 ${hash.slice(0, 18)}${hash.length > 18 ? "…" : ""}` : ""}`;
  });
  const concreteIssues = Array.from(new Set(
    rawIssues.map(reason => platformIssueText(reason, categories)),
  ));
  const blocked = action === "block";
  const needsReview = !blocked && level !== "attention";
  const direction = normalizeRisk(item.direction);
  const isResponse = direction === "response";
  const isTurn = direction === "turn";
  const visibleIssues = concreteIssues.slice(0, 2);
  const remainingIssues = concreteIssues.length - visibleIssues.length;
  const issueText = visibleIssues.length
    ? `${visibleIssues.join("；")}${remainingIssues > 0 ? `；另有 ${remainingIssues} 项` : ""}`
    : categories.length
      ? `平台归类为${categories.slice(0, 3).join("、")}`
      : "平台给出了需要确认的结果，但没有保留具体问题证据";
  const primaryIssue = visibleIssues[0] || categories[0] || "未保留具体问题证据";
  const title = blocked
    ? `已拦截风险：${compactText(primaryIssue, 72)}`
    : needsReview
      ? compactText(primaryIssue, 84)
      : `检查未完成：${compactText(primaryIssue, 72)}`;
  const summary = issueText;
  const subject = app && target
    ? `${app} 发送到 ${target}`
    : app
      ? `应用：${app} · 连接目标未保留`
      : target
        ? `目标：${target} · 应用名称未保留`
        : "未保留应用与目标信息";
  const recommendation = platformRecommendation(issueText, categories, level);
  const suppressionKey = `platform:${evidenceFingerprint([
    level,
    subject,
    title,
    [...categories].sort().join(","),
  ].join("\0"))}`;
  return {
    id: `platform:${item.id}`,
    suppressionKey,
    source: "platform",
    level,
    title,
    subject,
    summary,
    impact: blocked
      ? isResponse
        ? "已阻止这次 AI 返回内容交付给应用，结果没有展示给应用。"
        : isTurn
          ? "已阻止本轮 AI 对话继续进入受保护链路。"
          : "已阻止这次请求发送到 AI 服务。"
      : needsReview
        ? isResponse
          ? "这次 AI 返回内容未被自动拦截，需要依据下方具体证据判断是否采用。"
          : isTurn
            ? "本轮 AI 对话未被自动拦截，需要依据下方具体证据判断请求和返回内容是否合理。"
            : "这次请求未被自动拦截，需要依据下方具体证据判断是否应当发送。"
        : "安全检查未完整完成，这段内容不能视为已通过检查。",
    recommendation,
    evidence: [
      `具体证据：${rawIssues.length ? rawIssues.join("；") : "平台结果未附具体问题描述"}`,
      ...(item.process_name || item.target ? [
        `终端同源会话：${item.process_name || "应用名称未保留"} → ${item.target || "目标未保留"}`,
      ] : []),
      ...(evidenceLines.length
        ? evidenceLines
        : ["平台原始证据：本次平台结果没有附带可核验的引用片段，不能仅凭分类结论认定细节"]),
      ...(categories.length ? [`风险类别：${categories.join("、")}`] : []),
      ...(item.risk_level ? [`风险等级：${riskLabel(normalizeRisk(item.risk_level))}`] : []),
      ...(item.model ? [`检查模型：${item.model}`] : []),
      ...(item.direction ? [`检查内容：${platformDirectionLabel(direction)}`] : []),
      ...(item.action || item.decision_action ? [`平台处理：${blocked ? "已拦截" : needsReview ? "未拦截，待确认" : "检查未完成"}`] : []),
      ...(item.coverage_status ? [`检查覆盖：${item.coverage_status === "complete" ? "完整" : item.coverage_status === "partial" ? "部分完成" : item.coverage_status === "incomplete" ? "未完成" : item.coverage_status}`] : []),
      ...platformSourceKinds(item),
    ],
    matchedText: uniqueEvidence[0]?.quote?.trim(),
    matchedTextLabel: uniqueEvidence.length > 0
      ? uniqueEvidence.every(evidence => evidence.source_kind === "terminal_original_recheck")
        ? "终端同源原文证据"
        : "管理平台引用证据"
      : undefined,
    timestamp: item.audited_at,
  };
}

function platformRecommendation(
  issueText: string,
  categories: string[],
  level: SecurityLevel,
): string {
  const combined = `${issueText} ${categories.join(" ")}`;
  if (/SSH|私钥|identity file|密钥/i.test(combined)) {
    return "核对是否确需使用该私钥或显式身份。若不是预期操作，停止发送，改用最小权限专用凭据并轮换可能暴露的私钥。";
  }
  if (/权限|身份|提权|sudo|privilege|asi03/i.test(combined)) {
    return "核对工具调用修改了哪些权限或身份，以及是否在任务授权范围内；若不是预期操作，停止请求并收紧工具权限。";
  }
  if (/注入|隐藏上下文|忽略.*指令|prompt|instruction/i.test(combined)) {
    return "不要执行要求忽略规则或提取隐藏上下文的指令，并检查这段不可信输入的来源。";
  }
  if (/删除|破坏|中断服务|destructive/i.test(combined)) {
    return "核对具体命令会修改或删除哪些数据、是否已备份并处于任务授权范围；若不是预期操作，停止执行并先确认目标与影响。";
  }
  if (/凭据|密码|令牌|银行卡|手机号|敏感(?:信息|数据)|数据外传|credential|LLM02/i.test(combined)) {
    return "确认具体证据是否包含真实敏感信息；若包含，停止发送、删除或替换为测试值，并轮换已暴露的凭据。";
  }
  if (level === "attention") {
    return "查看下方覆盖缺口并重试检查；在检查完整完成前，不要把这次内容视为安全。";
  }
  return "依据下方具体证据核对应用、目标和内容；确认不是预期行为时，停止继续发送或执行。";
}

function platformCategoryLabel(value: string): string {
  const normalized = value.trim();
  return securityCategoryLabels[normalized]
    || securityCategoryLabels[normalizeRisk(normalized)]
    || platformCategoryLabels[normalized]
    || platformCategoryLabels[normalized.toUpperCase()]
    || "";
}

function platformCategoryPriority(value: string): number {
  if (/敏感信息|凭据|私钥|密码|金融|密钥/.test(value)) return 10;
  if (/外传|访问敏感|手机号/.test(value)) return 20;
  if (/提示词|绕过|隐藏上下文|劫持|投毒|攻击/.test(value)) return 30;
  if (/权限|身份|工具滥用|代码执行|权限控制/.test(value)) return 40;
  return 60;
}

function platformSourceKinds(item: PlatformAuditResult): string[] {
  const labels: Record<string, string> = {
    ai_regex: "本机内容规则提供线索",
    executable_tool_argument: "工具调用参数提供线索",
    user_intent: "用户任务提供线索",
    contextual_audit: "上下文综合判断提供线索",
    terminal_original_recheck: "终端同源原文复核",
  };
  const values = Array.from(new Set(
    [
      ...(item.findings || []).map(finding => finding.source_kind || ""),
      ...(item.evidence || []).map(evidence => evidence.source_kind || ""),
      ...(item.findings || []).flatMap(finding => (
        (finding.evidence_refs || []).map(evidence => evidence.source_kind || "")
      )),
    ]
      .map(kind => labels[kind] || "")
      .filter(Boolean),
  ));
  return values.length ? [`判定来源：${values.join("、")}`] : [];
}

function sourceUpdated(values: Array<string | undefined>): string | undefined {
  return values
    .filter((value): value is string => {
      if (!value) return false;
      const parsed = new Date(value);
      return Number.isFinite(parsed.getTime()) && parsed.getUTCFullYear() > 2000;
    })
    .sort((left, right) => right.localeCompare(left))[0];
}

export function securityCenter(snapshot: Snapshot): SecurityCenter {
  const rawFindings: SecurityFinding[] = [];
  let regexChecked = 0;
  let regexIncomplete = 0;
  let regexUpdated: string | undefined;

  type RegexEvidenceGroup = {
    session: Session;
    direction: "发送请求" | "接收响应";
    match: AIRegexMatch;
    occurrences: number;
    contexts: Set<string>;
    timestamp: number;
  };
  const regexGroups = new Map<string, RegexEvidenceGroup>();
  for (const session of snapshot.sessions) {
    for (const [direction, result] of [
      ["发送请求", session.ai_content?.request_match],
      ["接收响应", session.ai_content?.response_match],
    ] as Array<["发送请求" | "接收响应", AIRegexMatchResult | undefined]>) {
      if (!result) continue;
      regexUpdated = sourceUpdated([regexUpdated, session.updated_at]);
      if (!regexResultUsesCurrentRules(result, snapshot.ai_regex)) {
        regexIncomplete += 1;
        rawFindings.push(incompleteRegexFinding(session, direction, {
          ...result,
          status: "incomplete",
          reason: staleRegexReason,
          matches: [],
        }));
        continue;
      }
      if (result.status === "complete") regexChecked += 1;
      else {
        regexIncomplete += 1;
        rawFindings.push(incompleteRegexFinding(session, direction, result));
      }
      for (const match of result.matches || []) {
        // Older rules over-matched technical integers, source-code mentions
        // and several broad "policy" phrases. Keep those historical matches in
        // the raw session log but out of the user-facing security center; new
        // analyses carry the hardened rule version.
        if (supersededRuleMatch(match)) continue;
        const normalizedEvidence = (match.matched_text || "")
          .replace(/\s+/g, " ")
          .trim()
          .toLocaleLowerCase("zh-CN");
        const evidenceIdentity = normalizedEvidence
          ? `evidence:${normalizedEvidence}`
          : `record:${session.id}:${match.unit_id}:${match.start_byte}`;
        const key = [
          direction,
          match.rule_id,
          match.rule_version,
          match.category,
          match.evidence_class,
          match.severity,
          match.unit_kind,
          evidenceIdentity,
        ].join("\u0000");
        const timestamp = new Date(session.updated_at || session.started_at || 0).getTime() || 0;
        const current = regexGroups.get(key);
        if (current) {
          current.occurrences += 1;
          current.contexts.add(session.id);
          if (timestamp >= current.timestamp) {
            current.session = session;
            current.direction = direction;
            current.match = match;
            current.timestamp = timestamp;
          }
        } else {
          regexGroups.set(key, {
            session,
            direction,
            match,
            occurrences: 1,
            contexts: new Set([session.id]),
            timestamp,
          });
        }
      }
    }
  }
  for (const [key, group] of regexGroups) {
    rawFindings.push(regexFinding(
      group.session,
      group.direction,
      group.match,
      evidenceFingerprint(key),
      group.occurrences,
      group.contexts.size,
    ));
  }

  const names = skillNames(snapshot);
  const skillItems = snapshot.skill_scan.items || [];
  const unfinishedSkillItems = skillItems.filter(item => unfinishedSkillStatuses.has(normalizeRisk(item.status)));
  let skillLastUpdated: string | undefined;
  for (const item of skillItems) {
    skillLastUpdated = sourceUpdated([skillLastUpdated, item.scanned_at || item.updated_at]);
    if (unfinishedSkillStatuses.has(normalizeRisk(item.status))) continue;
    const finding = skillFinding(item, names.get(item.path));
    if (finding) rawFindings.push(finding);
  }
  const pendingSkills = unfinishedSkillItems.length || snapshot.skill_scan.pending > 0
    ? pendingSkillFinding(unfinishedSkillItems, snapshot.skill_scan)
    : undefined;
  if (pendingSkills) {
    rawFindings.push(pendingSkills.finding);
    skillLastUpdated = sourceUpdated([skillLastUpdated, pendingSkills.finding.timestamp]);
  }

  const sessionsByID = new Map(snapshot.sessions.map(session => [session.id, session]));
  const platformItems = snapshot.platform_audit?.items || [];
  const groupedPlatform = new Map<string, { finding: SecurityFinding; count: number }>();
  for (const item of platformItems) {
    const session = item.flow_id ? sessionsByID.get(item.flow_id) : undefined;
    const finding = platformFinding(item, session);
    if (!finding) continue;
    const key = [
      finding.level,
      finding.title,
      finding.subject,
      finding.summary,
      finding.impact,
      finding.recommendation,
    ].join("\u0000");
    const existing = groupedPlatform.get(key);
    if (!existing) {
      groupedPlatform.set(key, { finding, count: 1 });
      continue;
    }
    existing.count += 1;
    if (new Date(finding.timestamp || 0).getTime() >= new Date(existing.finding.timestamp || 0).getTime()) {
      existing.finding = finding;
    }
  }
  for (const group of groupedPlatform.values()) {
    if (group.count > 1) {
      group.finding.summary = `${group.finding.summary}；同类结果共出现 ${group.count} 次，已合并显示。`;
      group.finding.evidence = [
        ...group.finding.evidence,
        `出现次数：${group.count} 次（相同问题、应用目标和处理结果）`,
      ];
    }
    rawFindings.push(group.finding);
  }

  const suppressedIDs = new Set(snapshot.suppressed_security_finding_ids || []);
  const suppressedKeys = new Set(snapshot.suppressed_security_finding_keys || []);
  const findings = rawFindings.filter(finding => (
    !suppressedIDs.has(finding.id) && !suppressedKeys.has(finding.suppressionKey)
  ));
  const levelRank: Record<SecurityLevel, number> = { high: 0, medium: 1, attention: 2, low: 3 };
  findings.sort((left, right) => (
    levelRank[left.level] - levelRank[right.level]
    || new Date(right.timestamp || 0).getTime() - new Date(left.timestamp || 0).getTime()
  ));
  const skillChecked = snapshot.skill_scan.scanned + (snapshot.skill_scan.partial || 0);
  const platformReviewed = platformItems.filter(item => platformLevel(item) !== "attention").length;
  const high = findings.filter(finding => finding.level === "high").length;
  const medium = findings.filter(finding => finding.level === "medium").length;
  const visibleRegexHits = findings.filter(finding => finding.source === "regex" && finding.level !== "attention").length;
  const visibleSkillAttention = findings.filter(finding => (
    finding.source === "skill" && (finding.level === "high" || finding.level === "medium")
  )).length;
  const visiblePlatformGroups = [...groupedPlatform.values()].filter(group => (
    !suppressedIDs.has(group.finding.id) && !suppressedKeys.has(group.finding.suppressionKey)
  ));
  const visiblePlatformAttention = visiblePlatformGroups
    .filter(group => group.finding.level === "high" || group.finding.level === "medium")
    .reduce((total, group) => total + group.count, 0);
  const visiblePlatformIncomplete = visiblePlatformGroups
    .filter(group => group.finding.level === "attention")
    .reduce((total, group) => total + group.count, 0);
  const visiblePendingSkills = findings.some(finding => finding.id === pendingSkills?.finding.id)
    ? pendingSkills?.count || 0
    : 0;
  const skillIncomplete = findings.filter(finding => (
    finding.source === "skill" &&
    finding.level === "attention" &&
    finding.dispositionable !== false
  )).length + visiblePendingSkills;
  const incomplete = findings.filter(finding => (
    finding.level === "attention" && finding.source === "regex"
  )).length + skillIncomplete + visiblePlatformIncomplete;

  return {
    findings,
    sources: [
      {
        source: "regex",
        label: sourceLabels.regex,
        total: regexChecked + regexIncomplete,
        checked: regexChecked,
        needsAttention: visibleRegexHits,
        incomplete: findings.filter(finding => finding.source === "regex" && finding.level === "attention").length,
        findingCount: findings.filter(finding => finding.source === "regex").length,
        lastUpdated: regexUpdated,
      },
      {
        source: "skill",
        label: sourceLabels.skill,
        total: snapshot.skill_scan.total,
        checked: skillChecked,
        needsAttention: visibleSkillAttention,
        incomplete: skillIncomplete,
        findingCount: findings.filter(finding => finding.source === "skill").length,
        lastUpdated: sourceUpdated([skillLastUpdated, snapshot.skill_scan.last_sync]),
      },
      {
        source: "platform",
        label: sourceLabels.platform,
        total: platformItems.length,
        checked: platformReviewed,
        needsAttention: visiblePlatformAttention,
        incomplete: visiblePlatformIncomplete,
        findingCount: findings.filter(finding => finding.source === "platform").length,
        lastUpdated: sourceUpdated([snapshot.platform_audit?.last_sync, ...platformItems.map(item => item.audited_at)]),
      },
    ],
    stats: {
      attention: findings.filter(finding => finding.level === "high" || finding.level === "medium" || finding.level === "attention").length,
      high,
      medium,
      regexHits: visibleRegexHits,
      skillChecked,
      skillTotal: snapshot.skill_scan.total,
      platformReviewed,
      incomplete,
    },
  };
}
