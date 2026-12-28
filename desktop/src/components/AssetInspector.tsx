import { assetCorrelation } from "../assetCorrelation";
import { assetKind, assetTypeLabel, formatBytes, formatTime, riskTone } from "../lib";
import type { Asset } from "../types";
import { Badge } from "./Primitives";

export function AssetInspector({
  asset,
  domains,
  onClose,
  onToggleProxy,
  busy,
}: {
  asset: Asset | null;
  domains: string[];
  onClose: () => void;
  onToggleProxy: (asset: Asset, enabled: boolean) => void;
  busy: boolean;
}) {
  if (!asset) {
    return (
      <aside className="inspector inspector-empty" aria-label="资产详情">
        <span className="inspector-glyph">◎</span>
        <strong>选择一个资产</strong>
        <p>查看运行证据、关联 Skill/MCP、网络目标和代理状态。</p>
      </aside>
    );
  }
  const kind = assetKind(asset);
  const correlation = assetCorrelation(asset);
  return (
    <aside className="inspector" aria-label="资产详情" data-testid="asset-inspector">
      <header className="inspector-head">
        <div>
          <span className="eyebrow">{assetTypeLabel(asset)}</span>
          <h2 data-i18n-skip>{asset.display_name || asset.name}</h2>
          <p data-i18n-skip>{asset.description || asset.identity || asset.asset_type}</p>
        </div>
        <button className="icon-button" type="button" aria-label="关闭资产详情" onClick={onClose}>×</button>
      </header>
      <div className="inspector-status">
        <Badge tone={asset.running ? "good" : "neutral"}>{asset.running ? "运行中" : "未运行"}</Badge>
        <Badge tone={asset.proxy_enabled ? "good" : asset.proxy_manageable ? "warn" : "neutral"}>
          {asset.proxy_enabled ? "正在保护" : asset.proxy_manageable ? "尚未保护" : "不可保护"}
        </Badge>
        <Badge tone={riskTone(asset)}>{asset.risk?.audit_signals?.length ? "存在风险信号" : asset.confidence === "possible" ? "需复核" : "证据稳定"}</Badge>
      </div>

      {asset.proxy_manageable ? (
        <button
          type="button"
          className={asset.proxy_enabled ? "button button-secondary full" : "button button-primary full"}
          disabled={busy}
          onClick={() => onToggleProxy(asset, !asset.proxy_enabled)}
          data-testid="inspector-proxy-toggle"
        >
          {busy ? "正在更新…" : asset.proxy_enabled ? "停止保护此应用" : "保护此应用"}
        </button>
      ) : null}

      <div className="inspector-section">
        <h3>身份与运行</h3>
        <dl className="detail-grid">
          <div><dt>版本</dt><dd data-i18n-skip>{asset.version || "—"}</dd></div>
          <div><dt>置信度</dt><dd data-i18n-skip>{asset.confidence || "—"}{asset.confidence_score ? ` · ${asset.confidence_score}` : ""}</dd></div>
          <div className="wide"><dt>清点与识别方式</dt><dd data-i18n-skip>{asset.details?.discovery_method || asset.discovery_source || asset.source || "—"}</dd></div>
          <div><dt>PID</dt><dd className="mono">{asset.pid || "—"}</dd></div>
          <div><dt>生命周期</dt><dd data-i18n-skip>{asset.liveness || (asset.running ? "active" : "inactive")}</dd></div>
          <div className="wide"><dt>可执行路径</dt><dd className="mono wrap" data-i18n-skip>{asset.executable || asset.binary_path || asset.install_path || "—"}</dd></div>
          <div><dt>首次发现</dt><dd>{formatTime(asset.first_seen)}</dd></div>
          <div><dt>最近发现</dt><dd>{formatTime(asset.last_seen)}</dd></div>
        </dl>
      </div>

      {correlation ? (
        <div className="inspector-section asset-correlation" data-testid="asset-correlation">
          <div className="inspector-section-title">
            <h3>跨客户端部署</h3>
            <Badge tone={correlation.tone}>{correlation.label}</Badge>
          </div>
          <p className="correlation-note">
            {correlation.state === "mirrored"
              ? "多个客户端使用相同的语义配置。"
              : correlation.state === "variants"
                ? "同名资产存在不同语义配置，请核对差异。"
                : "当前仅发现一个部署位置。"}
          </p>
          <div className="inline-stats correlation-stats">
            <div><strong>{correlation.clients.length}</strong><span>客户端</span></div>
            <div><strong>{correlation.deploymentCount}</strong><span>部署位置</span></div>
            <div><strong>{correlation.variantCount}</strong><span>语义版本</span></div>
          </div>
          {correlation.clients.length ? (
            <ul className="tag-list correlation-clients" aria-label="部署客户端">
              {correlation.clients.map(client => <li key={client} data-i18n-skip>{client}</li>)}
            </ul>
          ) : null}
          {correlation.lineageId ? (
            <dl className="detail-grid correlation-lineage">
              <div className="wide">
                <dt>资产谱系</dt>
                <dd className="mono wrap" data-i18n-skip>{correlation.lineageId}</dd>
              </div>
            </dl>
          ) : null}
        </div>
      ) : null}

      <div className="inspector-section">
        <h3>网络证据</h3>
        <div className="inline-stats">
          <div><strong>{asset.network_requests || 0}</strong><span>请求</span></div>
          <div><strong>{formatBytes(asset.network_bytes)}</strong><span>流量</span></div>
          <div><strong>{domains.length}</strong><span>目标</span></div>
        </div>
        {domains.length ? (
          <div className="domain-observation-list">
            {domains.slice(0, 8).map(domain => {
              const observation = asset.domain_observations?.find(item => item.host === domain);
              return (
                <div key={domain}>
                  <strong className="mono" data-i18n-skip>{domain}</strong>
                  <span>{observation?.request_count || 0} 请求 · {observation?.last_seen ? formatTime(observation.last_seen) : "已观察"}</span>
                </div>
              );
            })}
          </div>
        ) : <p className="muted">暂无已记录的 AI 网络目标。</p>}
      </div>

      <div className="inspector-section">
        <h3>治理状态</h3>
        <dl className="detail-grid">
          <div><dt>流量保护</dt><dd>{asset.proxy_enabled ? "已开启" : asset.proxy_manageable ? "尚未开启" : "不支持"}</dd></div>
          <div><dt>网络关联</dt><dd>{domains.length} 个 AI 域名</dd></div>
          <div><dt>供应链</dt><dd>{asset.risk?.pinned === false ? "版本未固定" : asset.risk?.pinned === true ? "版本已固定" : "未判定"}</dd></div>
          <div><dt>复核状态</dt><dd>{asset.confidence === "possible" ? "需要复核" : "证据稳定"}</dd></div>
        </dl>
      </div>

      {kind === "mcp" ? (
        <div className="inspector-section">
          <h3>MCP 能力</h3>
          <dl className="detail-grid">
            <div><dt>传输</dt><dd data-i18n-skip>{asset.details?.transport || asset.risk?.transport || "—"}</dd></div>
            <div><dt>认证</dt><dd data-i18n-skip>{asset.details?.auth || "—"}</dd></div>
            <div className="wide"><dt>Server</dt><dd className="mono wrap" data-i18n-skip>{asset.identity || asset.details?.url || asset.details?.command || "—"}</dd></div>
          </dl>
          <CapabilityList capabilities={asset.capabilities || []} />
        </div>
      ) : null}

      <div className="inspector-section">
        <h3>关联 Skill</h3>
        {asset.skills?.length || asset.skill_names?.length ? (
          <div className="related-list">
            {(asset.skills || asset.skill_names?.map(name => ({ name })) || []).slice(0, 8).map(skill => (
              <div key={skill.name}>
                <strong data-i18n-skip>{skill.name}</strong>
                <span>
                  {(skill as { tools?: string[] }).tools?.length
                    ? <span data-i18n-skip>{(skill as { tools?: string[] }).tools?.join(" · ")}</span>
                    : "未声明工具"}
                </span>
              </div>
            ))}
          </div>
        ) : <p className="muted">未发现关联 Skill。</p>}
      </div>

      <div className="inspector-section">
        <h3>证据</h3>
        <div className="evidence-list">
          {(asset.evidence_details || []).slice(0, 8).map((evidence, index) => (
            <div key={`${evidence.path}-${index}`}>
              <Badge tone="info">
                {evidence.channel === "local_transport"
                  ? "本地回环归属"
                  : evidence.channel === "network"
                    ? "网络识别"
                    : evidence.channel || evidence.source || "证据"}
              </Badge>
              <span className="wrap">
                {evidence.path ? <strong className="mono" data-i18n-skip>{evidence.path}</strong> : null}
                {evidence.proof ? <span data-i18n-skip>{evidence.proof}</span> : !evidence.path ? "—" : null}
              </span>
            </div>
          ))}
          {!asset.evidence_details?.length && (asset.evidence || []).slice(0, 8).map(evidence => (
            <div key={evidence}><Badge tone="neutral">证据</Badge><span className="mono wrap" data-i18n-skip>{evidence}</span></div>
          ))}
          {!asset.evidence?.length && !asset.evidence_details?.length ? <p className="muted">未提供额外证据。</p> : null}
        </div>
      </div>
    </aside>
  );
}

function CapabilityList({ capabilities }: { capabilities: string[] }) {
  if (!capabilities.length) return <p className="muted">未声明工具、资源或提示词能力。</p>;
  return <ul className="tag-list">{capabilities.slice(0, 12).map(capability => <li key={capability} data-i18n-skip>{capability}</li>)}</ul>;
}
