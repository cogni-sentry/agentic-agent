import type { AgentTrail, AgentTrailStep } from "../agentTrail";
import { toolDisplayName } from "../agentTrail";

function StepGlyph({ kind }: { kind: AgentTrailStep["kind"] }) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true">
      {kind === "request" ? <><path d="M5 12h12" /><path d="M13 8l4 4-4 4" /></> : null}
      {kind === "tool-call" ? <><path d="M9 4l-4 4 4 4" /><path d="M15 12l4 4-4 4" /><path d="M13 6l-2 12" /></> : null}
      {kind === "tool-result" ? <><rect x="5" y="5" width="14" height="14" rx="3" /><path d="M8.5 12l2.2 2.2 4.8-5" /></> : null}
      {kind === "response" ? <><path d="M5 7h14v10H9l-4 3z" /><path d="M9 11h6M9 14h4" /></> : null}
    </svg>
  );
}

function stageShort(trail: AgentTrail): string {
  if (trail.outcome === "protected") return "已检查";
  if (trail.outcome === "active") return "检查进行中";
  if (trail.outcome === "blocked") return "连接已结束";
  if (trail.outcome === "failed") return "连接未完成";
  return "检查不完整";
}

export function AgentTrailStory({ trail, compact = false }: { trail: AgentTrail; compact?: boolean }) {
  return (
    <div className={`trail-story ${compact ? "trail-story-compact" : ""}`} data-testid="agent-trail-story">
      <div className="trail-story-context" aria-label="本次行动上下文">
        <div><small>AI 应用</small><strong>{trail.app}</strong></div>
        <div><small>访问目标</small><strong title={trail.target}>{trail.target}</strong></div>
        <div className={`trail-story-result result-${trail.outcome}`}><small>Guard 结果</small><strong>{stageShort(trail)}</strong></div>
      </div>
      <AgentTrailTimeline trail={trail} compact={compact} />
    </div>
  );
}

export function AgentTrailRoute({ trail }: { trail: AgentTrail }) {
  return (
    <div className={`trail-route trail-route-${trail.outcome}`} aria-label={`${trail.app} 到 ${trail.target} 的安全路径`}>
      <div className="trail-route-node trail-app-node">
        <span className="trail-node-symbol" aria-hidden="true">{trail.app.slice(0, 1).toUpperCase()}</span>
        <div><small>AI 应用</small><strong>{trail.app}</strong></div>
      </div>
      <div className="trail-route-link" aria-hidden="true">
        <span>{trail.toolStepCount ? "工具行动" : "AI 消息"}</span>
        <i />
      </div>
      <div className="trail-route-node trail-guard-node">
        <span className="trail-node-symbol" aria-hidden="true">
          <svg viewBox="0 0 24 24">
            {trail.outcome === "protected" || trail.outcome === "active" ? <path d="M6 12.5l3.5 3.5L18 7" /> : <path d="M12 6v7M12 17v.5" />}
          </svg>
        </span>
        <div><small>Guard 观察</small><strong>{stageShort(trail)}</strong></div>
      </div>
      <div className="trail-route-link" aria-hidden="true">
        <span>{trail.toolStepCount ? `${trail.toolStepCount} 个工具步骤` : "连接结果"}</span>
        <i />
      </div>
      <div className="trail-route-node trail-target-node">
        <span className="trail-node-symbol" aria-hidden="true">
          <svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="7" /><path d="M5 12h14M12 5c3 3 3 11 0 14M12 5c-3 3-3 11 0 14" /></svg>
        </span>
        <div><small>连接网站</small><strong title={trail.target}>{trail.target}</strong></div>
      </div>
    </div>
  );
}

export function AgentTrailTimeline({ trail, compact = false }: { trail: AgentTrail; compact?: boolean }) {
  return (
    <div className={`trail-timeline-wrap ${compact ? "trail-timeline-compact" : ""}`}>
      <ol className="trail-timeline" aria-label={`${trail.app} 的行动时间线`}>
        {trail.steps.map((step, index) => (
          <li className={`trail-step trail-step-${step.kind}`} key={step.id}>
            <span className="trail-step-pin" aria-hidden="true"><StepGlyph kind={step.kind} /></span>
            <div className="trail-step-card">
              <span className="trail-step-index">步骤 {index + 1}</span>
              <strong>{step.title}</strong>
              {!compact ? <p>{step.detail}</p> : null}
              {compact && step.toolName ? <small>工具标识：{step.toolName}</small> : null}
            </div>
          </li>
        ))}
      </ol>
      <p className="trail-order-note">按 Guard 收到的消息顺序展示，不是精确到每一步的耗时计时。</p>
    </div>
  );
}

export function AvailableToolChips({ names }: { names: string[] }) {
  if (!names.length) return null;
  return (
    <div className="trail-tool-chips" aria-label="消息中提到的工具">
      <span>消息里提到的工具</span>
      {names.map(name => (
        <span className="trail-tool-chip" key={name}>
          {toolDisplayName(name)}
          <code>{name}</code>
        </span>
      ))}
    </div>
  );
}
