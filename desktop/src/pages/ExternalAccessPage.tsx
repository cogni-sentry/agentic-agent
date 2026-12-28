import { useEffect, useMemo, useState } from "react";
import { guardErrorMessage, guardRequest } from "../api";
import { currentLocale, translateText } from "../i18n";
import { formatBytes, formatTime, paginateItems } from "../lib";
import { consumerApps, type ConsumerApp } from "../consumer";
import type { Snapshot } from "../types";
import { AppAvatar } from "./AppsPage";
import { Badge, Pagination, Section, Switch } from "../components/Primitives";

type ExternalPolicy = NonNullable<Snapshot["external_access"]>;
type Rule = ExternalPolicy["rules"][number];
type Observation = ExternalPolicy["observations"][number];
type Decision = "allow" | "block";
type DecisionScope = "domain" | "url";

type ExternalAgentProfile = {
  key: string;
  name: string;
  description: string;
  identity: string;
};

export type ExternalNetwork = {
  id: string;
  agentIDs: string[];
  host: string;
  method: string;
  apiPath: string;
  action: "allow" | "block" | "observe" | "mixed";
  decisionSource: string;
  requestCount: number;
  requestBytes: number;
  lastSeen: string;
};

type NetworkDecisionFilter = "all" | ExternalNetwork["action"];
type NetworkTypeFilter = "all" | "api" | "domain";

const NetworkPageSizes = [10, 20, 50];

type ExternalAgentGroup = {
  profile: ExternalAgentProfile;
  agentIDs: string[];
  observations: Observation[];
  networks: ExternalNetwork[];
  domainCount: number;
  pendingCount: number;
  blockedCount: number;
};

export function externalPolicyPayload(policy: ExternalPolicy) {
  return {
    enabled: policy.enabled,
    default_action: "allow",
    force_override: false,
    rules: (policy.rules || []).map((rule: Rule) => ({
      id: rule.id,
      agent_id: rule.agent_id,
      host: rule.host,
      method: rule.method || "",
      api_path: rule.api_path || "",
      action: rule.action,
      enabled: rule.enabled,
    })),
  };
}

export function ExternalAccessPage({
  snapshot,
  notify,
  refresh,
}: {
  snapshot: Snapshot;
  notify: (message: string, tone?: "success" | "error") => void;
  refresh: () => Promise<void>;
}) {
  const [data, setData] = useState<ExternalPolicy | undefined>(snapshot.external_access);
  const [busy, setBusy] = useState(false);
  const [agentQuery, setAgentQuery] = useState("");
  const [selectedAgentKey, setSelectedAgentKey] = useState("");
  const [networkQuery, setNetworkQuery] = useState("");
  const [networkDecision, setNetworkDecision] = useState<NetworkDecisionFilter>("all");
  const [networkType, setNetworkType] = useState<NetworkTypeFilter>("all");
  const [networkPage, setNetworkPage] = useState(1);
  const [networkPageSize, setNetworkPageSize] = useState(NetworkPageSizes[0]);
  const observations = data?.observations || [];
  const rules = data?.rules || [];
  const activePolicy = data || EmptyPolicy();
  const apps = useMemo(() => consumerApps(snapshot), [snapshot]);
  const groups = useMemo(
    () => externalAgentGroups(observations, apps),
    [observations, apps],
  );
  const filteredGroups = useMemo(() => {
    const normalized = agentQuery.trim().toLowerCase();
    if (!normalized) return groups;
    return groups.filter(group => {
      const profile = `${group.profile.name} ${group.profile.description} ${group.profile.identity}`.toLowerCase();
      return profile.includes(normalized);
    });
  }, [groups, agentQuery]);
  const selected = filteredGroups.find(group => group.profile.key === selectedAgentKey)
    || filteredGroups[0]
    || groups.find(group => group.profile.key === selectedAgentKey)
    || groups[0];
  const filteredNetworks = useMemo(
    () => selected
      ? filterExternalNetworks(selected.networks, networkQuery, networkDecision, networkType)
      : [],
    [networkDecision, networkQuery, networkType, selected],
  );
  const networkPageResult = paginateItems(filteredNetworks, networkPage, networkPageSize);
  const hasNetworkFilters = Boolean(networkQuery.trim()) || networkDecision !== "all" || networkType !== "all";
  const selectedAgentBlocked = hasAgentBlock(selected?.agentIDs || [], rules);
  const managedByPlatform = activePolicy.policy_source === "platform" &&
    Boolean(activePolicy.force_override) &&
    snapshot.gateway.configured !== false &&
    Boolean(snapshot.heartbeat?.healthy);

  useEffect(() => {
    if (groups.length && !groups.some(group => group.profile.key === selectedAgentKey)) {
      const next = groups.find(group => group.pendingCount || group.blockedCount) || groups[0];
      setSelectedAgentKey(next.profile.key);
    }
  }, [groups, selectedAgentKey]);

  useEffect(() => {
    setNetworkPage(1);
  }, [networkDecision, networkPageSize, networkQuery, networkType, selected?.profile.key]);

  async function reload() {
    const next = await guardRequest<ExternalPolicy>("/api/external-access");
    setData(next);
  }

  useEffect(() => {
    void reload().catch(() => undefined);
    const timer = window.setInterval(() => void reload().catch(() => undefined), 5000);
    return () => window.clearInterval(timer);
  }, []);

  async function save(policy: ExternalPolicy) {
    setBusy(true);
    try {
      if (policy.enabled) {
        await guardRequest("/api/proxy", "PUT", { enabled: true });
      }
      const next = await guardRequest<ExternalPolicy>(
        "/api/external-access",
        "PUT",
        externalPolicyPayload(policy),
      );
      setData(next);
      notify("本机外链策略已保存并立即生效", "success");
      await refresh();
    } catch (cause) {
      notify(guardErrorMessage(cause), "error");
    } finally {
      setBusy(false);
    }
  }

  function changeEnabled(enabled: boolean) {
    if (managedByPlatform) {
      notify("当前由管理平台管控，请在管理平台修改策略", "error");
      return;
    }
    void save({
      ...activePolicy,
      enabled,
      default_action: "allow",
    });
  }

  function decide(network: ExternalNetwork, scope: DecisionScope, action: Decision) {
    if (managedByPlatform) {
      notify("当前由管理平台管控，请在管理平台修改策略", "error");
      return;
    }
    if (action === "allow" && selectedAgentBlocked) return;
    const domainOnly = network.method === "CONNECT" || scope === "domain";
    const localBase = activePolicy.policy_source === "local"
      ? activePolicy
      : {
        ...activePolicy,
        enabled: true,
        default_action: "allow" as const,
        rules: activePolicy.enabled ? activePolicy.rules : [],
      };
    let nextRules = [...(localBase.rules || [])];
    for (const agentID of network.agentIDs) {
      const method = domainOnly ? "" : network.method;
      const apiPath = domainOnly ? "" : network.apiPath;
      const key = RuleKey(agentID, network.host, method, apiPath);
      nextRules = nextRules.filter(rule => {
        if (scope === "domain") {
          return !(
            rule.agent_id.toLowerCase() === agentID.toLowerCase() &&
            rule.host.toLowerCase() === network.host.toLowerCase()
          );
        }
        return RuleKey(rule.agent_id, rule.host, rule.method || "", rule.api_path || "") !== key;
      });
      nextRules.push({
        id: `local-${scope}-${Date.now()}-${agentID}-${nextRules.length}`,
        agent_id: agentID,
        host: network.host,
        method,
        api_path: apiPath,
        action,
        enabled: true,
      });
    }
    void save({ ...localBase, enabled: true, default_action: "allow", rules: nextRules });
  }

  function restoreAgent() {
    if (!selected || !selectedAgentBlocked || managedByPlatform) return;
    const localBase = activePolicy.policy_source === "local"
      ? activePolicy
      : {
        ...activePolicy,
        enabled: true,
        default_action: "allow" as const,
        rules: activePolicy.enabled ? activePolicy.rules : [],
      };
    const selectedAgents = new Set(selected.agentIDs.map(agentID => agentID.toLowerCase()));
    const nextRules = (localBase.rules || []).filter(rule =>
      !(
        rule.enabled &&
        rule.action === "block" &&
        rule.host.trim() === "*" &&
        !rule.method &&
        !rule.api_path &&
        selectedAgents.has(rule.agent_id.toLowerCase())
      ),
    );
    void save({ ...localBase, enabled: true, default_action: "allow", rules: nextRules });
  }

  function blockAgent() {
    if (managedByPlatform) {
      notify("当前由管理平台管控，请在管理平台修改策略", "error");
      return;
    }
    if (!selected || selectedAgentBlocked) return;
    if (!window.confirm(
      `阻断 ${selected.profile.name} 后，它后续所有网络会话都会被停止，后续放行规则也不能覆盖。此配置会保存到本机数据库并在断网时继续执行。仍要阻断吗？`,
    )) {
      return;
    }
    const localBase = activePolicy.policy_source === "local"
      ? activePolicy
      : {
        ...activePolicy,
        enabled: true,
        default_action: "allow" as const,
        rules: activePolicy.enabled ? activePolicy.rules : [],
      };
    let nextRules = [...(localBase.rules || [])];
    for (const agentID of selected.agentIDs) {
      const key = RuleKey(agentID, "*", "", "");
      nextRules = nextRules.filter(rule =>
        RuleKey(rule.agent_id, rule.host, rule.method || "", rule.api_path || "") !== key,
      );
      nextRules.push({
        id: `local-agent-block-${Date.now()}-${agentID}-${nextRules.length}`,
        agent_id: agentID,
        host: "*",
        method: "",
        api_path: "",
        action: "block",
        enabled: true,
      });
    }
    void save({ ...localBase, enabled: true, default_action: "allow", rules: nextRules });
  }

  function clearNetworkFilters() {
    setNetworkQuery("");
    setNetworkDecision("all");
    setNetworkType("all");
  }

  return (
    <div className="page-stack external-access-page" data-testid="page-external-access">
      <header className="page-header">
        <div>
          <span className="eyebrow">本机独立管控</span>
          <h1>外联访问管控</h1>
          <p>按应用或进程查看全部网络会话，不再局限于 AI 会话。可阻断整个对象或单个网络；本机规则写入 SQLite，平台强制覆盖开启时以平台配置为准。</p>
        </div>
      </header>

      <section className={`external-policy-bar ${activePolicy.enabled ? "is-enabled" : ""}`} aria-label="外链管控策略">
        <div className="external-policy-copy">
          <strong>{activePolicy.enabled ? "外链管控已启用" : "仅观测外联，不主动阻断"}</strong>
          <span>
            {managedByPlatform
              ? "当前由管理平台管控；此处策略只读。断网后可独立修改并保存到本机 SQLite，恢复连接后以管理平台配置为准。"
              : "未命中的请求保持放行并记录；明确阻断的智能体、域名或 API 优先生效，后续放行规则不能覆盖。"}
          </span>
        </div>
        <div className="external-policy-controls">
          <Switch
            checked={Boolean(data?.enabled)}
            disabled={busy || managedByPlatform}
            onChange={changeEnabled}
            label={data?.enabled ? "管控已启用" : "仅观测"}
          />
        </div>
      </section>

      {groups.length ? (
        <div className="app-workspace external-agent-workspace">
          <aside className="app-list-panel external-agent-panel" aria-label="发现外联的应用或进程">
            <label className="app-search">
              <svg viewBox="0 0 20 20" aria-hidden="true"><circle cx="8.5" cy="8.5" r="5.5" /><path d="M12.7 12.7L17 17" /></svg>
              <span className="sr-only">搜索应用或进程</span>
              <input
                type="search"
                value={agentQuery}
                onChange={event => setAgentQuery(event.target.value)}
                placeholder="搜索应用或进程"
                aria-label="搜索应用或进程"
              />
            </label>
            <div className="external-agent-list-caption">
              <span>发现 {groups.length} 个对象</span>
              <small>选择一个应用或进程聚焦其外联网络</small>
            </div>
            <div className="app-list">
              {filteredGroups.map(group => (
                <button
                  type="button"
                  className={`app-list-item external-agent-item ${selected?.profile.key === group.profile.key ? "active" : ""}`}
                  onClick={() => setSelectedAgentKey(group.profile.key)}
                  aria-current={selected?.profile.key === group.profile.key ? "true" : undefined}
                  key={group.profile.key}
                >
                  <AppAvatar name={group.profile.name} />
                  <span>
                    <strong data-i18n-skip>{group.profile.name}</strong>
                    <small className="external-agent-description" data-i18n-skip>{group.profile.description}</small>
                    <em>{group.domainCount} 个域名 · {group.networks.length} 个网络</em>
                  </span>
                  <i
                    className={group.blockedCount ? "blocked" : group.pendingCount ? "warn" : "protected"}
                    aria-hidden="true"
                  />
                </button>
              ))}
              {!filteredGroups.length ? <div className="app-list-empty">没有匹配的应用或进程</div> : null}
            </div>
          </aside>

          {selected ? (
            <section className="app-detail-panel external-agent-detail" aria-labelledby="selected-external-agent-title">
              <header className="app-detail-head external-agent-detail-head">
                <AppAvatar name={selected.profile.name} />
                <div>
                  <h2 id="selected-external-agent-title" data-i18n-skip>{selected.profile.name}</h2>
                  <p data-i18n-skip>{selected.profile.description}</p>
                  <code data-i18n-skip>{selected.profile.identity}</code>
                </div>
                <div className="external-agent-head-actions">
                  <span className={`app-status-badge ${selectedAgentBlocked || selected.blockedCount ? "warn" : selected.pendingCount ? "warn" : "good"}`}>
                    {selectedAgentBlocked
                      ? "对象已阻断"
                      : selected.blockedCount
                        ? `${selected.blockedCount} 个网络阻断`
                        : selected.pendingCount
                          ? `${selected.pendingCount} 个网络待决策`
                          : "网络均已决策"}
                  </span>
                  <button
                    type="button"
                    className="button button-secondary external-agent-block-button"
                    disabled={busy || managedByPlatform}
                    onClick={selectedAgentBlocked ? restoreAgent : blockAgent}
                    data-testid="external-agent-block-button"
                  >
                    {selectedAgentBlocked ? "恢复放行" : "阻断此对象"}
                  </button>
                </div>
              </header>

              <div className="external-agent-metrics">
                <div><span>外联域名</span><strong>{selected.domainCount}</strong></div>
                <div><span>网络端点</span><strong>{selected.networks.length}</strong></div>
                <div><span>待决策</span><strong>{selected.pendingCount}</strong></div>
                <div><span>已阻断</span><strong>{selected.blockedCount}</strong></div>
              </div>

              <Section
                title="这个对象的外联网络"
                description="表格按钮只处理当前 API 或域名；要阻止该对象后续全部访问，请点右上角“阻断此对象”。"
              >
                <div
                  className="external-network-toolbar"
                  role="search"
                  aria-label="搜索和过滤外联网络"
                  data-testid="external-network-toolbar"
                >
                  <label className="search-box external-network-search">
                    <svg viewBox="0 0 20 20" aria-hidden="true"><circle cx="8.5" cy="8.5" r="5.5" /><path d="M12.7 12.7L17 17" /></svg>
                    <input
                      type="search"
                      value={networkQuery}
                      onChange={event => setNetworkQuery(event.target.value)}
                      placeholder="搜索域名、方法或 API"
                      aria-label="搜索当前智能体的外联网络"
                      data-testid="external-network-search"
                    />
                    {networkQuery ? (
                      <button
                        type="button"
                        className="external-network-search-clear"
                        onClick={() => setNetworkQuery("")}
                        aria-label="清空外联网络搜索"
                      >
                        清除
                      </button>
                    ) : null}
                  </label>
                  <label className="external-network-filter">
                    <span>决策</span>
                    <select
                      value={networkDecision}
                      onChange={event => setNetworkDecision(event.target.value as NetworkDecisionFilter)}
                      aria-label="按当前决策筛选"
                      data-testid="external-network-decision-filter"
                    >
                      <option value="all">全部决策</option>
                      <option value="observe">待决策</option>
                      <option value="allow">已放行</option>
                      <option value="block">已阻断</option>
                      <option value="mixed">身份不一致</option>
                    </select>
                  </label>
                  <label className="external-network-filter">
                    <span>类型</span>
                    <select
                      value={networkType}
                      onChange={event => setNetworkType(event.target.value as NetworkTypeFilter)}
                      aria-label="按网络类型筛选"
                      data-testid="external-network-type-filter"
                    >
                      <option value="all">全部类型</option>
                      <option value="api">精确 API</option>
                      <option value="domain">仅域名</option>
                    </select>
                  </label>
                  {hasNetworkFilters ? (
                    <button
                      type="button"
                      className="button button-secondary external-network-clear"
                      onClick={clearNetworkFilters}
                      data-testid="external-network-clear-filters"
                    >
                      清除条件
                    </button>
                  ) : null}
                  <span className="external-network-count" aria-live="polite">
                    {hasNetworkFilters
                      ? `筛选后 ${filteredNetworks.length} / ${selected.networks.length} 个网络`
                      : `共 ${selected.networks.length} 个网络`}
                  </span>
                </div>
                <div className="table-scroll external-network-table">
                  <table>
                    <thead>
                      <tr>
                        <th>域名与 API</th>
                        <th>观测</th>
                        <th>当前决策</th>
                        <th>规则范围与操作</th>
                      </tr>
                    </thead>
                    <tbody>
                      {networkPageResult.items.length ? networkPageResult.items.map(network => {
                        const domainOnly = network.method === "CONNECT";
                        const domainBlockRule = hasAccessRule(network, "domain", "block", rules);
                        const domainAllowRule = hasAccessRule(network, "domain", "allow", rules);
                        const urlBlockRule = !domainOnly && hasAccessRule(network, "url", "block", rules);
                        const urlAllowRule = !domainOnly && hasAccessRule(network, "url", "allow", rules);
                        return (
                          <tr key={network.id}>
                            <td>
                              <div className="external-network-target">
                                <strong className="mono" data-i18n-skip>{network.host}</strong>
                                <span className="external-network-scope">{domainOnly ? "仅域名" : "精确 API"}</span>
                              </div>
                              <code>{domainOnly ? "未取得明文方法或 API" : `${network.method} ${network.apiPath}`}</code>
                            </td>
                            <td>
                              <strong>{network.requestCount} 次</strong>
                              <small>{formatBytes(network.requestBytes)} · {formatTime(network.lastSeen)}</small>
                            </td>
                            <td>
                              <Badge tone={network.action === "block" ? "bad" : network.action === "allow" ? "good" : "warn"}>
                                {decisionLabel(network.action)}
                              </Badge>
                              <small>{decisionSourceLabel(network.decisionSource)}</small>
                            </td>
                            <td>
                              <div className="external-decision-groups">
                                <div className="external-decision-group">
                                  <span>整个域名</span>
                                  <div
                                    className="external-decision-buttons"
                                    role="group"
                                    aria-label={`${selected.profile.name} ${network.host} ${translateText("域名决策", currentLocale())}`}
                                    data-i18n-skip
                                  >
                                    <button
                                      type="button"
                                      className={`button button-secondary ${domainAllowRule && !domainBlockRule ? "is-selected is-allow" : ""}`}
                                      disabled={busy || managedByPlatform || selectedAgentBlocked}
                                      aria-pressed={domainAllowRule && !domainBlockRule}
                                      onClick={() => decide(network, "domain", "allow")}
                                    >
                                      {domainBlockRule ? "恢复放行域名" : "放行域名"}
                                    </button>
                                    <button
                                      type="button"
                                      className={`button button-secondary ${domainBlockRule ? "is-selected is-block" : ""}`}
                                      disabled={busy || managedByPlatform || selectedAgentBlocked || domainBlockRule}
                                      aria-pressed={domainBlockRule}
                                      onClick={() => decide(network, "domain", "block")}
                                    >
                                      阻断域名
                                    </button>
                                  </div>
                                </div>
                                {!domainOnly ? (
                                  <div className="external-decision-group">
                                    <span>仅当前 URL</span>
                                    <div
                                      className="external-decision-buttons"
                                      role="group"
                                      aria-label={`${selected.profile.name} ${network.host} ${network.apiPath} ${translateText("URL 决策", currentLocale())}`}
                                      data-i18n-skip
                                    >
                                      <button
                                        type="button"
                                        className={`button button-secondary ${urlAllowRule && !urlBlockRule ? "is-selected is-allow" : ""}`}
                                        disabled={busy || managedByPlatform || selectedAgentBlocked || domainBlockRule}
                                        aria-pressed={urlAllowRule && !urlBlockRule}
                                        onClick={() => decide(network, "url", "allow")}
                                      >
                                        {urlBlockRule ? "恢复放行 URL" : "放行 URL"}
                                      </button>
                                      <button
                                        type="button"
                                        className={`button button-secondary ${urlBlockRule ? "is-selected is-block" : ""}`}
                                        disabled={busy || managedByPlatform || selectedAgentBlocked || domainBlockRule || urlBlockRule}
                                        aria-pressed={urlBlockRule}
                                        onClick={() => decide(network, "url", "block")}
                                      >
                                        阻断 URL
                                      </button>
                                    </div>
                                  </div>
                                ) : null}
                              </div>
                              <small>{selectedAgentBlocked ? "对象已阻断 · 本机持久化" : domainBlockRule ? "域名规则覆盖全部 URL · 本机持久化" : "仅当前规则范围 · 本机持久化"}</small>
                            </td>
                          </tr>
                        );
                      }) : (
                        <tr>
                          <td colSpan={4} className="external-network-empty">
                            {hasNetworkFilters ? "没有符合搜索或筛选条件的外联网络，可以调整条件后重试。" : "这个智能体还没有记录外联网络。"}
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
                {networkPageResult.total ? (
                  <div className="external-network-pagination">
                    <Pagination
                      page={networkPageResult.page}
                      pages={networkPageResult.pages}
                      total={networkPageResult.total}
                      pageSize={networkPageResult.pageSize}
                      pageSizes={NetworkPageSizes}
                      noun="个网络"
                      onPageChange={setNetworkPage}
                      onPageSizeChange={setNetworkPageSize}
                      testId="external-network-pagination"
                    />
                  </div>
                ) : null}
              </Section>
            </section>
          ) : null}
        </div>
      ) : (
        <Section title="外链观测与决策" description="发生可观测网络会话后，会按应用或进程分组显示在这里。">
          <div className="empty-state">
            <strong>还没有发现可观测网络会话</strong>
            <span>应用或进程访问外部服务后，域名和 URL 会自动补充。</span>
          </div>
        </Section>
      )}
    </div>
  );
}

export function filterExternalNetworks(
  networks: ExternalNetwork[],
  query: string,
  decision: NetworkDecisionFilter,
  type: NetworkTypeFilter,
) {
  const normalized = query.trim().toLowerCase();
  return networks.filter(network => {
    if (decision !== "all" && network.action !== decision) return false;
    const domainOnly = network.method === "CONNECT";
    if (type === "domain" && !domainOnly) return false;
    if (type === "api" && domainOnly) return false;
    if (!normalized) return true;
    return `${network.host} ${network.method} ${network.apiPath}`.toLowerCase().includes(normalized);
  });
}

export function hasAgentBlock(agentIDs: string[], rules: Rule[]) {
  const agents = new Set(agentIDs.map(agentID => agentID.toLowerCase()));
  return rules.some(rule =>
    rule.enabled &&
    rule.action === "block" &&
    rule.host.trim() === "*" &&
    !rule.method &&
    !rule.api_path &&
    agents.has(rule.agent_id.toLowerCase()),
  );
}

export function hasAccessRule(
  network: ExternalNetwork,
  scope: DecisionScope,
  action: Decision,
  rules: Rule[],
) {
  const agents = new Set(network.agentIDs.map(agentID => agentID.toLowerCase()));
  return rules.some(rule => {
    if (!rule.enabled || rule.action !== action || !agents.has(rule.agent_id.toLowerCase())) return false;
    if (rule.host.trim().toLowerCase() !== network.host.toLowerCase()) return false;
    if (scope === "domain") return !rule.method && !rule.api_path;
    return (rule.method || "").toUpperCase() === network.method.toUpperCase() &&
      (rule.api_path || "").toLowerCase() === network.apiPath.toLowerCase();
  });
}

export function externalAgentGroups(
  observations: Observation[],
  apps: ConsumerApp[],
): ExternalAgentGroup[] {
  const grouped = new Map<string, {
    profile: ExternalAgentProfile;
    observations: Observation[];
    agentIDs: Set<string>;
  }>();
  for (const observation of observations) {
    const profile = externalAgentProfile(observation, apps);
    let group = grouped.get(profile.key);
    if (!group) {
      group = { profile, observations: [], agentIDs: new Set() };
      grouped.set(profile.key, group);
    }
    group.observations.push(observation);
    group.agentIDs.add(observation.agent_id);
  }
  return Array.from(grouped.values()).map(group => {
    const networksByID = new Map<string, Observation[]>();
    for (const observation of group.observations) {
      const id = `${observation.host}\0${observation.method}\0${observation.api_path}`;
      networksByID.set(id, [...(networksByID.get(id) || []), observation]);
    }
    const networks = Array.from(networksByID.entries()).map(([id, items]): ExternalNetwork => {
      const actions = new Set(items.map(item => item.action));
      const sources = new Set(items.map(item => item.decision_source));
      return {
        id,
        agentIDs: Array.from(new Set(items.map(item => item.agent_id))),
        host: items[0].host,
        method: items[0].method,
        apiPath: items[0].api_path,
        action: actions.size === 1 ? items[0].action : "mixed",
        decisionSource: sources.size === 1 ? items[0].decision_source : "不同进程身份的策略不一致",
        requestCount: items.reduce((sum, item) => sum + item.request_count, 0),
        requestBytes: items.reduce((sum, item) => sum + item.request_bytes, 0),
        lastSeen: items.map(item => item.last_seen).sort().at(-1) || "",
      };
    }).sort((left, right) =>
      Number(right.action === "observe" || right.action === "mixed") -
        Number(left.action === "observe" || left.action === "mixed") ||
      right.lastSeen.localeCompare(left.lastSeen) ||
      left.host.localeCompare(right.host),
    );
    const identities = Array.from(new Set(group.observations.map(item =>
      identityLabel(item.agent_id),
    ))).sort();
    return {
      profile: {
        ...group.profile,
        identity: identities.join(" / "),
      },
      agentIDs: Array.from(group.agentIDs).sort(),
      observations: group.observations,
      networks,
      domainCount: new Set(group.observations.map(item => item.host)).size,
      pendingCount: networks.filter(network => network.action === "observe" || network.action === "mixed").length,
      blockedCount: networks.filter(network => network.action === "block").length,
    };
  }).sort((left, right) =>
    right.pendingCount - left.pendingCount ||
    right.blockedCount - left.blockedCount ||
    right.networks.length - left.networks.length ||
    left.profile.name.localeCompare(right.profile.name, "zh-CN"),
  );
}

export function externalAgentProfile(observation: Observation, apps: ConsumerApp[]): ExternalAgentProfile {
  const parsed = parseAgentIdentity(observation.agent_id);
  const normalizedName = normalizeIdentity(observation.agent_name);
  const matched = apps.find(app => {
    if (parsed.kind === "app" &&
      app.historyFilters.appIds.some(value => normalizeIdentity(value) === parsed.value)) {
      return true;
    }
    if (parsed.kind === "path" &&
      app.historyFilters.processExecutables.some(value => normalizeIdentity(value) === parsed.value)) {
      return true;
    }
    if (parsed.kind === "name" &&
      app.historyFilters.processNames.some(value => normalizeIdentity(value) === parsed.value)) {
      return true;
    }
    const appName = normalizeIdentity(app.name);
    return appName.length >= 3 && normalizedName.includes(appName);
  });
  if (matched) {
    return {
      key: matched.id,
      name: matched.name,
      description: matched.description,
      identity: identityLabel(observation.agent_id),
    };
  }
  const name = friendlyAgentName(observation.agent_name, parsed.value);
  const description = "本机程序发起的外联连接";
  return {
    key: `fallback:${normalizeIdentity(name)}:${description}`,
    name: name || "未知应用或进程",
    description,
    identity: identityLabel(observation.agent_id),
  };
}

function parseAgentIdentity(agentID: string) {
  if (agentID.startsWith("app:")) return { kind: "app" as const, value: agentID.slice(4) };
  if (agentID.startsWith("path:")) return { kind: "path" as const, value: agentID.slice(5) };
  if (agentID.startsWith("name:")) return { kind: "name" as const, value: agentID.slice(5) };
  return { kind: "name" as const, value: agentID };
}

function identityLabel(agentID: string) {
  const parsed = parseAgentIdentity(agentID);
  if (parsed.kind === "app") return `应用标识 · ${parsed.value}`;
  if (parsed.kind === "path") return `程序路径 · ${parsed.value}`;
  return `进程名称 · ${parsed.value}`;
}

function friendlyAgentName(name: string, fallback: string) {
  return name.replace(/\s*\(Aperitif\)\s*$/i, "").trim() || fallback.split(/[\\/]/).filter(Boolean).at(-1) || "未知应用或进程";
}

function normalizeIdentity(value: string) {
  return value.trim().replaceAll("\\", "/").toLowerCase();
}

function decisionLabel(action: ExternalNetwork["action"]) {
  if (action === "allow") return "已放行";
  if (action === "block") return "已阻断";
  if (action === "mixed") return "进程身份不一致";
  return "待决策";
}

function decisionSourceLabel(source: string) {
  if (source.endsWith(":external-access-agent")) return "智能体阻断规则";
  if (source.startsWith("local:")) return "本机规则";
  if (source.startsWith("platform:")) return "平台规则";
  if (source === "disabled") return "仅观测";
  if (source.startsWith("domain-only:")) return "待决策 · 仅域名";
  return source;
}

function RuleKey(agent: string, host: string, method: string, apiPath: string) {
  return [agent, host, method, apiPath].map(value => value.toLowerCase()).join("\u0000");
}

function EmptyPolicy(): ExternalPolicy {
  return { enabled: false, default_action: "allow", force_override: false, policy_source: "disabled", rules: [], observations: [] };
}
