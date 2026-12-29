import { useEffect, useRef } from "react";
import { AlertDispositionActions } from "../components/AlertDispositionActions";
import { formatTime } from "../lib";
import {
  securityLevelLabel,
  securitySourceLabel,
  type SecurityFinding,
} from "../securityCenter";
import type { AlertDisposition } from "../alertDispositions";

function DetailBlock({
  label,
  children,
  tone = "",
}: {
  label: string;
  children: React.ReactNode;
  tone?: string;
}) {
  return (
    <section className={`security-detail-block${tone ? ` ${tone}` : ""}`}>
      <span>{label}</span>
      {children}
    </section>
  );
}

export function SecurityFindingDetailPage({
  finding,
  onBack,
  onDispose,
}: {
  finding?: SecurityFinding;
  onBack: () => void;
  onDispose: (finding: SecurityFinding, status: AlertDisposition) => void;
}) {
  const backRef = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    backRef.current?.focus();
  }, [finding?.id]);
  if (!finding) {
    return (
      <div className="consumer-page security-detail-page" data-testid="page-security-alert-detail">
        <button ref={backRef} type="button" className="security-detail-back" onClick={onBack}>← 返回安全检查</button>
        <section className="security-empty security-detail-missing" data-testid="security-alert-missing">
          <h2>这条告警已处理或不再存在</h2>
          <p>它可能已被删除、标为误报，或已经从最新检查结果中移除。</p>
          <button type="button" className="button button-secondary security-empty-clear" onClick={onBack}>返回安全检查</button>
        </section>
      </div>
    );
  }

  return (
    <div className="consumer-page security-detail-page" data-testid="page-security-alert-detail">
      <button ref={backRef} type="button" className="security-detail-back" onClick={onBack}>← 返回安全检查</button>

      <article className={`security-detail-card severity-${finding.level}`}>
        <header className="security-detail-head">
          <div className="security-finding-labels">
            <span className={`security-source-badge source-${finding.source}`}>
              {securitySourceLabel(finding.source)}
            </span>
            <span className={`security-level-badge level-${finding.level}`}>
              {securityLevelLabel(finding.level)}
            </span>
          </div>
          <time dateTime={finding.timestamp}>{finding.timestamp ? formatTime(finding.timestamp) : "时间未知"}</time>
        </header>

        <div className="security-detail-title">
          <span className="consumer-kicker">告警说明</span>
          <h1>{finding.title}</h1>
          <p>{finding.subject}</p>
        </div>

        <div className="security-detail-story">
          <DetailBlock label="发现了什么">
            <p>{finding.summary}</p>
          </DetailBlock>
          <DetailBlock label="这意味着什么">
            <p>{finding.impact}</p>
          </DetailBlock>
          <DetailBlock label="建议怎么做" tone="security-detail-advice">
            <p>{finding.recommendation}</p>
          </DetailBlock>
        </div>

        {finding.matchedText ? (
          <section className="security-detail-match">
            <span>
              {finding.matchedTextLabel
                || (finding.source === "platform" ? "综合分析引用的内容" : "本机保存的原始内容")}
              （未脱敏）
            </span>
            <pre>{finding.matchedText}</pre>
          </section>
        ) : null}

        <DetailBlock label="可核验依据" tone="security-detail-evidence">
          <ul>{finding.evidence.map(item => <li key={item}>{item}</li>)}</ul>
        </DetailBlock>

        <section
          className={`security-detail-management${finding.dispositionable === false ? " is-coverage-gap" : ""}`}
          aria-labelledby="security-detail-management-title"
        >
          <div>
            <span>{finding.dispositionable === false ? "如何消除覆盖缺口" : "告警处置"}</span>
            <h2 id="security-detail-management-title">
              {finding.dispositionable === false ? "完成检查后，这条提醒会自动消失" : "这条告警接下来怎么处理？"}
            </h2>
            {finding.dispositionable === false ? (
              <p>尚未完成安全检查属于覆盖缺口，不能标为误报。请按建议完成扫描，系统会根据实际检查结果更新这条事项。</p>
            ) : (
              <p>
                标为误报后，同一问题以后不会再提示；删除只会移除当前这条告警。
                两种操作都不会删除 AI 会话或停止本机保护。
              </p>
            )}
          </div>
          {finding.dispositionable === false ? null : (
            <AlertDispositionActions onDispose={status => onDispose(finding, status)} />
          )}
        </section>
      </article>
    </div>
  );
}
