import { useEffect, useState } from "react";
import { isTauri } from "../api";
import { formatBytes, formatDuration, formatTime, guardLabel, inventoryAssetCount, networkCoverage, relativeTime } from "../lib";
import type { Snapshot } from "../types";
import { Badge, Metric, Section } from "../components/Primitives";
import { CredentialImport } from "../components/CredentialImport";

export function DiagnosticsPage({
  snapshot,
  lastUpdated,
  busy,
  onADRToggle,
  onConfigureUpstream,
  onCredentialsImported,
}: {
  snapshot: Snapshot;
  lastUpdated: Date | null;
  busy: boolean;
  onADRToggle: (enabled: boolean) => Promise<void>;
  onConfigureUpstream: (gateway: string, serverName: string) => Promise<void>;
  onCredentialsImported: () => Promise<void>;
}) {
  const guard = guardLabel(snapshot);
  const network = snapshot.network_intercept;
  const adr = snapshot.adr;
  const runtimeCaptureRequiresManagement = snapshot.gateway.configured === false;
  const standalone = snapshot.gateway.configured === false;
  const platformMetric = snapshot.heartbeat.healthy
    ? { value: "正常", detail: `延迟 ${snapshot.heartbeat.latency_ms} ms`, tone: "good" as const }
    : standalone
      ? { value: "未配置", detail: "独立模式，本地保护保持运行", tone: "neutral" as const }
      : { value: "不可用", detail: "终端保护保持运行，AI 流量本地直连", tone: "warn" as const };
  const coverage = networkCoverage(snapshot);
  const assetTotal = inventoryAssetCount(snapshot.assets);
  const isMacOS = /Mac/i.test(navigator.platform || navigator.userAgent);
  const [gatewayDraft, setGatewayDraft] = useState(snapshot.gateway.address || "");
  const [serverNameDraft, setServerNameDraft] = useState(snapshot.gateway.server_name || "");
  useEffect(() => {
    setGatewayDraft(snapshot.gateway.address || "");
    setServerNameDraft(snapshot.gateway.server_name || "");
  }, [snapshot.gateway.address, snapshot.gateway.server_name]);
  const upstreamDirty = gatewayDraft.trim() !== (snapshot.gateway.address || "") ||
    serverNameDraft.trim() !== (snapshot.gateway.server_name || "");
  return (
    <div className="page-stack" data-testid="page-diagnostics">
      <header className="page-header">
        <div>
          <span className="eyebrow">检查与修复</span>
          <h1>一切是否正常</h1>
          <p>只需关注标为“需要处理”的项目，正常状态会自动保持。</p>
        </div>
        <Badge tone={guard.tone}>{guard.label}</Badge>
      </header>

      <div className="metric-strip diagnostics-metrics">
        <Metric label="平台连接" value={platformMetric.value} detail={platformMetric.detail} tone={platformMetric.tone} />
        <Metric label="AI 资产识别" value={snapshot.asset_scan.coverage?.complete ? "完整" : "部分"} detail={`已发现 ${assetTotal} 个资产`} tone={snapshot.asset_scan.coverage?.complete ? "good" : "warn"} />
        <Metric label="Skill 安全检查" value={`${snapshot.skill_scan.scanned}/${snapshot.skill_scan.total}`} detail={snapshot.skill_scan.errors ? `${snapshot.skill_scan.errors} 项需要处理` : snapshot.skill_scan.pending ? `${snapshot.skill_scan.pending} 项等待检查` : "已完成"} tone={snapshot.skill_scan.errors || snapshot.skill_scan.pending ? "warn" : "good"} />
        <Metric label="运行影响" value={`${snapshot.resources.cpu_percent.toFixed(1)}%`} detail={`内存 ${formatBytes(snapshot.resources.resident_bytes)}`} />
      </div>

      <div className="diagnostics-grid">
        <Section
          title="平台连接文件"
          description="通常不需要修改。仅当管理平台要求更换这台电脑的接入文件时使用。"
          className="diagnostics-wide"
          testId="credential-settings"
        >
          <details className="settings-disclosure">
            <summary>高级：更换这台电脑的接入文件</summary>
            <CredentialImport onImported={onCredentialsImported} />
          </details>
        </Section>

        <Section title="本机安全服务" description="桌面应用启动时自动运行；退出并停止保护时自动停止。">
          <dl className="detail-grid diagnostic-list">
            <div><dt>状态</dt><dd><Badge tone={guard.tone}>{guard.label}</Badge></dd></div>
            <div><dt>已运行</dt><dd>{formatDuration(snapshot.guard.uptime_ms)}</dd></div>
            <div><dt>启动时间</dt><dd>{formatTime(snapshot.guard.started_at)}</dd></div>
            <div><dt>资源占用</dt><dd>{snapshot.resources.cpu_percent.toFixed(1)}% · {formatBytes(snapshot.resources.resident_bytes)}</dd></div>
            <div className="wide"><dt>最近更新</dt><dd>{lastUpdated ? `${relativeTime(lastUpdated.toISOString())} · ${lastUpdated.toLocaleTimeString("zh-CN", { hour12: false })}` : "—"}</dd></div>
            <div className="wide"><dt>需要处理</dt><dd className={snapshot.guard.storage_error ? "text-bad wrap" : "muted"}>{snapshot.guard.storage_error || "无"}</dd></div>
          </dl>
        </Section>

        <Section
          title="流量接管"
          description="终端网络层按资产策略选择送网关、直连或阻断，不依赖业务应用读取代理设置。"
          actions={network?.configured
            ? <Badge tone={network.ready ? "good" : network.state === "error" ? "bad" : "warn"}>{network.ready ? "网络级接管就绪" : network.state === "error" ? "接管异常" : "正在接管"}</Badge>
            : <Badge tone="neutral">未集成</Badge>}
          testId="network-interception-diagnostics"
        >
          {network?.configured ? (
            <>
              <dl className="detail-grid diagnostic-list">
                <div><dt>接管后端</dt><dd>{network.mode === "pf" ? "macOS PF 网络层" : network.mode === "windivert" ? "Windows WinDivert 网络层" : network.mode || "网络层"}</dd></div>
                <div><dt>状态</dt><dd>{network.ready ? "就绪" : network.state || "未知"}</dd></div>
                <div><dt>本机入口</dt><dd className="mono">{network.listen || "—"}</dd></div>
                <div><dt>目的地址</dt><dd className="mono wrap">{network.destination_hosts || "any"}</dd></div>
                <div><dt>目的端口</dt><dd className="mono">{network.destination_ports || "—"}</dd></div>
                <div><dt>本地代理路径</dt><dd className="mono wrap">{network.local_proxy_endpoints?.length ? `已接管 ${network.local_proxy_endpoints.join("、")}` : "未检测到回环代理"}</dd></div>
                <div><dt>IPv6</dt><dd>{network.ipv6 ? "已接管" : "未接管"}</dd></div>
                <div className="wide"><dt>检查结果</dt><dd>{networkStatusMessage(network.message)}</dd></div>
              </dl>
              <div className="coverage-panel" data-testid="network-coverage">
                <div className="coverage-heading">
                  <div><strong>保护范围</strong><span>网络层接管全部业务 TCP，仅 SSH 22、RDP 3389 和管理平台例外；无法识别协议或取得明文时立即回源。</span></div>
                  <Badge tone={coverage.unsupported.length ? "warn" : "good"}>
                    {coverage.unsupported.length ? `TCP 已接管 · ${coverage.unsupported.length} 类未接管` : "传输层完整"}
                  </Badge>
                </div>
                <div className="coverage-grid">
                  <div className={coverage.tcp ? "covered" : "uncovered"}><span>业务 TCP</span><strong>{coverage.tcp ? "已接管" : "未接管"}</strong><small>无需 App 代理配置</small></div>
                  <div className={network.local_proxy_endpoints?.length || !network.ready ? "covered" : "uncovered"}><span>本地 HTTP 代理</span><strong>{network.local_proxy_endpoints?.length ? "已展开检查" : network.ready ? "未检测到" : "等待接管"}</strong><small>浏览器 CONNECT 不再绕过</small></div>
                  <div className="covered"><span>无法识别/取明文</span><strong>立即回源</strong><small>不等待平台，不再绕回 Guard</small></div>
                  <div className={coverage.dns ? "covered" : "uncovered"}><span>域名查询</span><strong>{coverage.dns ? "已保护" : "保持直连"}</strong><small>使用系统解析</small></div>
                  <div className={coverage.quic ? "covered" : "uncovered"}><span>快速 UDP</span><strong>{coverage.quic ? "已保护" : "保持直连"}</strong><small>QUIC / HTTP3</small></div>
                </div>
                <div className="coverage-foot">
                  <span><strong>{coverage.activeGateway}</strong> 条活动连接经 Gateway</span>
                  <span><strong>{coverage.activeDirect}</strong> 条按策略直连</span>
                  {coverage.activeFallback ? <span><strong>{coverage.activeFallback}</strong> 条故障直连</span> : null}
                  {coverage.activeBlocked ? <span><strong>{coverage.activeBlocked}</strong> 条已阻断</span> : null}
                </div>
              </div>
            </>
          ) : <p className="muted">当前 Guard 版本未提供网络接管状态。</p>}
        </Section>

        {!isMacOS ? <Section
          title="AI 智能体运行时行为采集"
          description={runtimeCaptureRequiresManagement
            ? "运行时采集器由管理平台按需下发和控制；未连接管理平台时不会启动 ADR 或 Sysmon。"
            : "选择与启停策略沿用 AI 应用代理配置；运行时采集器由管理平台按需下发，并按平台策略启动或停用。"}
          actions={adr ? <Badge tone={adr.running ? "good" : adr.enabled ? "warn" : "neutral"}>{adrStateLabel(adr.state)}</Badge> : <Badge tone="neutral">未集成</Badge>}
          testId="adr-diagnostics"
        >
          {adr ? (
            <>
              <dl className="detail-grid diagnostic-list">
                <div><dt>采集状态</dt><dd><Badge tone={adr.running ? "good" : adr.enabled ? "warn" : "neutral"}>{adrStateLabel(adr.state)}</Badge></dd></div>
                <div><dt>采集后端</dt><dd>{adr.collector === "sysmon" ? "Windows Sysmon" : adr.collector === "adr" ? "Linux ADR" : adr.collector || "不可用"}</dd></div>
                <div><dt>独立开关</dt><dd>{adr.enabled ? "已启用" : "已停用"}</dd></div>
                <div><dt>平台策略</dt><dd>{adr.gateway_policy_enabled ? "允许采集" : "已停用"}</dd></div>
                <div><dt>已选 AI 进程</dt><dd>{adr.selected_processes || 0}</dd></div>
                <div><dt>批次周期</dt><dd>{adr.batch_duration_ms || 0} ms</dd></div>
                <div><dt>已采集批次</dt><dd>{adr.batches || 0}</dd></div>
                <div><dt>已上传批次</dt><dd>{adr.uploaded_batches || 0}</dd></div>
                <div><dt>最近事件数</dt><dd>{adr.last_event_count || 0}</dd></div>
                <div><dt>最近压缩包</dt><dd>{formatBytes(adr.last_compressed_bytes || 0)}</dd></div>
                <div><dt>最近采集</dt><dd>{relativeTime(adr.last_batch_at)}</dd></div>
                <div><dt>最近上传</dt><dd>{relativeTime(adr.last_upload_at)}</dd></div>
                <div className="wide"><dt>目标 PID</dt><dd className="mono wrap">{adr.selected_pids?.length ? adr.selected_pids.join(", ") : "当前没有已选择且正在运行的 AI 智能体"}</dd></div>
                <div className="wide"><dt>采集器</dt><dd className="mono wrap">{adr.collector_binary_available && adr.collector_config_available ? "可执行文件与配置就绪" : "采集器或配置不可用"}</dd></div>
                {adr.collector === "sysmon" ? <div className="wide"><dt>Sysmon 服务</dt><dd className="mono wrap">{adr.service_name || "未安装"} · {adr.backend_state || "未知"} · {adr.service_managed ? "AgenticGuard 托管" : adr.service_installed ? "复用系统安装" : "待安装"}{adr.collector_version ? ` · v${adr.collector_version}` : ""}{adr.operating_system_version ? ` · Windows ${adr.operating_system_version}` : ""}{adr.compatibility ? ` · ${adr.compatibility}` : ""}</dd></div> : null}
                <div className="wide"><dt>状态说明</dt><dd className={adr.last_error ? "text-bad wrap" : "wrap"}>{runtimeCaptureRequiresManagement ? "独立模式下保持关闭；未连接管理平台不会启动 ADR 或 Sysmon。" : adr.last_error || "运行时行为采集不会覆盖未选择的进程。"}</dd></div>
              </dl>
              <div className="actions-row">
                <button
                  type="button"
                  className={adr.enabled ? "button button-secondary" : "button button-primary"}
                  disabled={busy || runtimeCaptureRequiresManagement || !adr.collector_binary_available || !adr.collector_config_available}
                  onClick={() => void onADRToggle(!adr.enabled)}
                  data-testid="adr-toggle"
                >
                  {adr.enabled ? "停用运行时行为采集" : runtimeCaptureRequiresManagement ? "连接管理平台后启用" : "启用运行时行为采集"}
                </button>
              </div>
            </>
          ) : <p className="muted">当前 Guard 版本未提供运行时行为采集状态。</p>}
        </Section> : null}

        <Section title="管理平台地址" description="已由接入文件自动配置。仅在平台地址迁移时修改。">
          <details className="settings-disclosure">
            <summary>高级：修改管理平台连接</summary>
          <form
            className="upstream-form"
            onSubmit={event => {
              event.preventDefault();
              if (!upstreamDirty || !gatewayDraft.trim()) return;
              void onConfigureUpstream(gatewayDraft.trim(), serverNameDraft.trim());
            }}
          >
            <label>
              <span>管理平台地址</span>
              <input
                type="text"
                value={gatewayDraft}
                onChange={event => setGatewayDraft(event.target.value)}
                placeholder="gateway.example:8443"
                readOnly={!isTauri}
                spellCheck={false}
                autoComplete="off"
                aria-label="管理平台地址"
                data-testid="gateway-address-input"
              />
              <small>通常由平台管理员提供，格式为地址:端口。</small>
            </label>
            <label>
              <span>证书名称</span>
              <input
                type="text"
                value={serverNameDraft}
                onChange={event => setServerNameDraft(event.target.value)}
                placeholder="gateway"
                readOnly={!isTauri}
                spellCheck={false}
                autoComplete="off"
                aria-label="证书名称"
                data-testid="gateway-server-name-input"
              />
              <small>留空时使用 Gateway 地址中的主机名。</small>
            </label>
            <div className="upstream-form-actions">
              <button
                type="submit"
                className="button button-primary"
                disabled={busy || !isTauri || !upstreamDirty || !gatewayDraft.trim()}
                data-testid="gateway-save"
              >
                {busy ? "正在验证连接…" : "保存并检查连接"}
              </button>
              <button
                type="button"
                className="button button-secondary"
                disabled={busy || !upstreamDirty}
                onClick={() => {
                  setGatewayDraft(snapshot.gateway.address || "");
                  setServerNameDraft(snapshot.gateway.server_name || "");
                }}
              >
                恢复当前值
              </button>
            </div>
          </form>
          {!isTauri ? <p className="form-note">浏览器预览模式只读；请在 AgenticGuard Desktop App 中修改连接。</p> : null}
          <dl className="detail-grid diagnostic-list">
            <div><dt>平台连接</dt><dd><Badge tone={snapshot.heartbeat.healthy ? "good" : snapshot.heartbeat.consecutive_failures ? "warn" : "neutral"}>{snapshot.heartbeat.healthy ? "正常" : standalone ? "未配置 · 独立模式" : snapshot.heartbeat.consecutive_failures ? "不可用 · 本地自治" : "等待"}</Badge></dd></div>
            <div><dt>地址</dt><dd className="mono wrap">{snapshot.gateway.address || "—"}</dd></div>
            <div><dt>证书名称</dt><dd className="mono wrap">{snapshot.gateway.server_name || "—"}</dd></div>
            <div><dt>延迟</dt><dd>{snapshot.heartbeat.latency_ms} ms</dd></div>
            <div><dt>最近成功</dt><dd>{relativeTime(snapshot.heartbeat.last_success)}</dd></div>
            <div className="wide"><dt>需要处理</dt><dd className={snapshot.heartbeat.last_error ? "text-bad wrap" : "muted"}>{snapshot.heartbeat.last_error || "无"}</dd></div>
          </dl>
          </details>
        </Section>

        <Section title="AI 资产识别" description="自动发现本机正在使用的 AI 应用、技能、MCP 与相关配置。">
          <dl className="detail-grid diagnostic-list">
            <div><dt>最近清点</dt><dd>{formatTime(snapshot.asset_scan.last_scan)}</dd></div>
            <div><dt>检查方式</dt><dd>{assetScanModeLabel(snapshot.asset_scan.last_mode)}</dd></div>
            <div><dt>耗时</dt><dd>{formatDuration(snapshot.asset_scan.duration_ms)}</dd></div>
            <div><dt>资源占用</dt><dd>{(snapshot.asset_scan.cpu_percent || 0).toFixed(1)}%</dd></div>
            <div><dt>下次检查</dt><dd>{assetScanNextLabel(snapshot.asset_scan.last_mode, snapshot.asset_scan.next_delay_ms || 0)}</dd></div>
            <div><dt>覆盖</dt><dd><Badge tone={snapshot.asset_scan.coverage?.complete ? "good" : "warn"}>{snapshot.asset_scan.coverage?.complete ? "完整" : "部分"}</Badge></dd></div>
            <div><dt>待复核</dt><dd>{snapshot.asset_scan.review_queue?.length || 0}</dd></div>
            <div><dt>资产</dt><dd>{assetTotal}</dd></div>
            <div className="wide"><dt>清点错误</dt><dd className={snapshot.asset_scan.error ? "text-bad wrap" : "muted"}>{snapshot.asset_scan.error || "无"}</dd></div>
            <div className="wide"><dt>需要处理</dt><dd className={snapshot.asset_scan.sync_error ? "text-bad wrap" : "muted"}>{snapshot.asset_scan.sync_error || "无"}</dd></div>
          </dl>
          {snapshot.asset_scan.coverage?.issues?.length ? (
            <div className="issue-list">
              {snapshot.asset_scan.coverage.issues.slice(0, 5).map(issue => <div key={`${issue.surface}-${issue.path}`}><Badge tone="warn">{issue.surface}</Badge><span>{issue.reason || issue.path || issue.status}</span></div>)}
            </div>
          ) : null}
        </Section>

        <Section title="Skill 安全检查" description="检查 Skill 的指令、工具权限和可疑行为。">
          <dl className="detail-grid diagnostic-list">
            <div><dt>自动扫描</dt><dd><Badge tone={snapshot.skill_scan.auto_scan ? "good" : "neutral"}>{snapshot.skill_scan.auto_scan ? "开启" : "关闭"}</Badge></dd></div>
            <div><dt>总数</dt><dd>{snapshot.skill_scan.total}</dd></div>
            <div><dt>已扫描</dt><dd>{snapshot.skill_scan.scanned}</dd></div>
            <div><dt>待扫描</dt><dd>{snapshot.skill_scan.pending}</dd></div>
            <div><dt>部分完成</dt><dd>{snapshot.skill_scan.partial}</dd></div>
            <div><dt>超限</dt><dd>{snapshot.skill_scan.too_large}</dd></div>
            <div><dt>异常</dt><dd>{snapshot.skill_scan.errors}</dd></div>
            <div><dt>最近检查</dt><dd>{relativeTime(snapshot.skill_scan.last_sync)}</dd></div>
            <div className="wide"><dt>需要处理</dt><dd className={snapshot.skill_scan.last_error ? "text-bad wrap" : "muted"}>{snapshot.skill_scan.last_error || (snapshot.skill_scan.errors ? `${snapshot.skill_scan.errors} 个 Skill 需要重新检查` : "无")}</dd></div>
          </dl>
        </Section>
      </div>
    </div>
  );
}
function adrStateLabel(state?: string): string {
  switch (state) {
  case "collecting":
    return "采集运行中";
  case "waiting":
    return "等待 AI 智能体";
  case "disabled":
    return "已停用";
  case "unavailable":
    return "不可用";
  case "backend-stopped":
    return "Sysmon 未运行";
  case "unsupported":
    return "系统不兼容";
  default:
    return state || "未知";
  }
}

function networkStatusMessage(message?: string): string {
  const normalized = (message || "").trim().toLowerCase();
  if (normalized === "network-wide tcp interception is active") return "网络级 TCP 接管正常运行";
  if (normalized === "network-wide tcp interception is disabled") return "网络级 TCP 接管已关闭";
  if (normalized === "network-wide tcp interception is not configured") return "网络级 TCP 接管尚未配置";
  return message || "运行正常";
}

function assetScanModeLabel(mode?: string): string {
  return mode?.startsWith("process") ? "快速检查" : "完整检查";
}

function assetScanNextLabel(mode: string | undefined, nextDelayMs: number): string {
  if (mode === "process-user") return "由桌面应用按需刷新";
  return `${formatDuration(nextDelayMs)}后`;
}
