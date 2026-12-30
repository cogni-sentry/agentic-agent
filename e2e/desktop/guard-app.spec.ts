import { expect, test, type Route } from "@playwright/test";
import { resetMockGuard } from "./mockGuard";
import { protocolOnlyTimelinePage } from "./protocolFixture";

type HistorySession = {
  id: string;
  mode: string;
  route: string;
  protocol: string;
  state: string;
  source: string;
  destination: string;
  process: { name?: string; app_id?: string; executable?: string };
  host: string;
  traffic_class: string;
  capture_source?: string;
  source_session_id?: string;
  conversation_title?: string;
  workspace?: string;
  chat_session_id?: string;
  request_bytes: number;
  response_bytes: number;
  latency_ms: number;
  started_at: string;
  updated_at: string;
  duration_ms: number;
  ai_content?: {
    request_structure?: {
      format?: string;
      messages?: Array<{ role: string; content?: string }>;
    };
    truncated?: boolean;
  };
};

function historySession(
  id: string,
  appID: string,
  processName: string,
  overrides: Partial<HistorySession> = {},
): HistorySession {
  const timestamp = new Date(Date.now() - Number(id.match(/\d+$/)?.[0] || 1) * 60_000).toISOString();
  return {
    id,
    mode: "local_history",
    route: "local_history",
    protocol: "local-history",
    state: "closed",
    source: "local-app-data",
    destination: "local-app-data",
    process: { name: processName, app_id: appID },
    host: `${processName.toLowerCase()}.local`,
    traffic_class: "ai",
    capture_source: "local_history",
    source_session_id: id,
    request_bytes: 120,
    response_bytes: 180,
    latency_ms: 1,
    started_at: timestamp,
    updated_at: timestamp,
    duration_ms: 1,
    ai_content: {
      request_structure: {
        format: "messages",
        messages: [
          { role: "user", content: `用户问题 ${id}` },
          { role: "assistant", content: `助手回答 ${id}` },
        ],
      },
    },
    ...overrides,
  };
}

async function routeHistory(
  route: Route,
  items: HistorySession[],
) {
  const url = new URL(route.request().url());
  const appIDs = url.searchParams.getAll("app_id").map(value => value.toLowerCase());
  const families = url.searchParams.getAll("browser_family").map(value => value.toLowerCase());
  const processNames = url.searchParams.getAll("process_name").map(value => value.toLowerCase());
  const executables = url.searchParams.getAll("process_executable").map(value => value.toLowerCase());
  const filtered = items.filter(session => {
    const appID = session.process.app_id?.toLowerCase() || "";
    const processName = session.process.name?.toLowerCase() || "";
    const executable = session.process.executable?.toLowerCase() || "";
    return !appIDs.length && !families.length &&
      !processNames.length && !executables.length
      ? true
      : appIDs.includes(appID)
        || families.some(family => appID === family || appID.startsWith(`${family}.`))
        || processNames.includes(processName)
        || executables.includes(executable);
  });
  const page = Math.max(1, Number(url.searchParams.get("page") || 1));
  const pageSize = Math.max(1, Number(url.searchParams.get("page_size") || 10));
  const pages = Math.ceil(filtered.length / pageSize);
  const safePage = pages ? Math.min(page, pages) : 1;
  const start = (safePage - 1) * pageSize;
  await route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({
      items: filtered.slice(start, start + pageSize),
      total: filtered.length,
      page: safePage,
      page_size: pageSize,
      pages,
    }),
  });
}

test.beforeEach(async ({ page }) => {
  await resetMockGuard();
  await page.addInitScript(() => {
    window.__AGENTICGUARD_UI_TOKEN__ = "e2e-local-token";
  });
});

test("consumer home, apps, activity, and plain-language controls work together", async ({ page }) => {
  const response = await page.request.get("http://127.0.0.1:18091/api/snapshot");
  const snapshot = await response.json();
  let cursorProtected = false;
  let claudeProtected = false;
  let proxyEnabled = true;
  await page.route("**/api/snapshot", route => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({
      ...snapshot,
      guard: { ...snapshot.guard, proxy_enabled: proxyEnabled },
      processes: snapshot.processes.map((process: { policy_id?: string }) =>
        process.policy_id === "app-cursor"
          ? { ...process, proxy_enabled: cursorProtected, status: cursorProtected ? "proxied" : "unproxied" }
          : process.policy_id === "app-claude"
            ? { ...process, proxy_enabled: claudeProtected, status: claudeProtected ? "proxied" : "unproxied" }
          : process),
      assets: snapshot.assets.map((asset: { policy_id?: string }) =>
        asset.policy_id === "app-cursor"
          ? { ...asset, proxy_enabled: cursorProtected, status: cursorProtected ? "proxied" : "unproxied" }
          : asset.policy_id === "app-claude"
            ? { ...asset, proxy_enabled: claudeProtected, status: claudeProtected ? "proxied" : "unproxied" }
          : asset),
    }),
  }));
  await page.route("**/api/processes/app-cursor", route => {
    if (route.request().method() === "PUT") {
      const body = route.request().postDataJSON() as { enabled?: boolean };
      cursorProtected = body.enabled === true;
      return route.fulfill({ status: 200, contentType: "application/json", body: "{}" });
    }
    return route.continue();
  });
  await page.route("**/api/processes/app-claude", route => {
    if (route.request().method() === "PUT") {
      const body = route.request().postDataJSON() as { enabled?: boolean };
      claudeProtected = body.enabled === true;
      return route.fulfill({ status: 200, contentType: "application/json", body: "{}" });
    }
    return route.continue();
  });
  await page.route("**/api/proxy", route => {
    if (route.request().method() === "PUT") {
      const body = route.request().postDataJSON() as { enabled?: boolean };
      proxyEnabled = body.enabled === true;
      return route.fulfill({ status: 200, contentType: "application/json", body: "{}" });
    }
    return route.continue();
  });

  await page.goto("/");
  await expect(page.getByRole("heading", { name: "本机 AI 安全状态" })).toBeVisible();
  await expect(page.locator(".consumer-status-pill")).toContainText(/需要确认|需优先处理/);
  await expect(page.getByTestId("protection-summary")).toContainText(/保护仍在运行|保护正在运行/);
  await expect(page.getByTestId("home-protection-visual")).toBeVisible();
  await expect(page.getByTestId("home-protection-visual")).toContainText("应用保护率");
  await expect(page.getByTestId("home-protection-visual")).toContainText("已保护 AI 应用");
  await expect(page.getByTestId("home-protection-visual")).toContainText("需要你确认");
  await expect(page.getByTestId("home-protection-visual")).toContainText("活跃 AI 连接");
  await expect(page.getByTestId("security-issues")).toContainText("安全检查与待办");
  await expect(page.getByTestId("security-issues")).not.toContainText("1 个 AI 相关网站还没有加入检查");
  await expect(page.getByTestId("security-issues")).toContainText("发生了什么");
  await expect(page.getByTestId("security-issues")).toContainText("对你意味着什么");
  await expect(page.getByTestId("security-issues")).toContainText("发现的依据");
  await expect(page.getByTestId("security-issues")).toContainText("发现一个可能涉及 AI 密钥或凭据的位置");
  await expect(page.getByTestId("security-issues")).toContainText("有 4 项安全问题需要了解");
  await expect(page.getByTestId("security-issue-card")).toHaveCount(2);
  await page.getByRole("button", { name: "显示其余 2 项问题" }).click();
  await expect(page.getByTestId("security-issue-card")).toHaveCount(4);
  await page.getByRole("button", { name: "收起后续问题" }).click();
  await expect(page.getByTestId("home-skill-security")).toContainText("插件与技能");
  await expect(page.getByTestId("home-skill-security")).toContainText("需要确认");
  await expect(page.getByTestId("home-skill-security")).toContainText("guard-review");
  await expect(page.getByTestId("home-skill-security")).toContainText("待检查");
  await expect(page.getByTestId("ai-usage-overview")).toContainText("最近 24 小时，你在怎样使用 AI");
  await expect(page.getByTestId("ai-usage-overview")).toContainText("安全检查结果");
  await expect(page.getByTestId("ai-usage-overview")).toContainText("次已检查");
  await expect(page.getByTestId("ai-usage-overview")).toContainText("用过的 AI 应用");
  await expect(page.getByTestId("home-ai-traffic-chart")).toBeVisible();
  await expect(page.getByTestId("home-agent-trail")).toHaveCount(0);

  await page.getByRole("button", { name: "完善保护", exact: true }).click();
  await expect(page.getByText(/已完善保护：1 个应用/)).toBeVisible();
  await expect(page.getByTestId("protection-summary")).toContainText(/保护仍在运行|保护正在运行|正在受到保护/);
  await expect(page.locator(".consumer-status-pill")).not.toContainText("可以更完整");

  await page.getByTestId("security-issues").getByRole("button", { name: "查看发现的线索" }).click();
  await expect(page.getByRole("heading", { name: "默认保护识别到的 AI 应用" })).toBeVisible();
  await expect(page.getByText("有 1 个 AI 扩展需要确认")).toBeVisible();
  await page.getByText("查看需要确认的具体线索").click();
  await expect(page.locator(".apps-review-details")).toContainText("可能包含 AI 密钥、令牌或凭据");
  await expect(page.locator(".apps-review-details")).toContainText("不是危险概率");
  await expect(page.getByTestId("apps-coverage")).toContainText("%");
  await expect(page.getByRole("button", { name: /Codex.*正在使用/ })).toBeVisible();
  await expect(page.getByRole("button", { name: /Cursor.*正在使用/ })).toBeVisible();
  await expect(page.getByRole("button", { name: /Claude Desktop.*当前未运行/ })).toBeVisible();
  await page.getByRole("button", { name: /Claude Desktop/ }).click();
  await expect(page.getByTestId("app-detail")).toContainText("Claude Desktop");
  await expect(page.getByTestId("app-protection-map")).toContainText("连接暂未检查");
  const appSwitch = page.getByTestId("consumer-app-protection");
  await expect(appSwitch).not.toBeChecked();
  await page.getByTestId("consumer-app-protection-control").click();
  await expect(page.getByText("已开启这个应用的 AI 连接检查")).toBeVisible();
  await expect(appSwitch).toBeChecked();
  await page.getByTestId("consumer-app-protection-control").click();
  await expect(page.getByText("已暂停这个应用的 AI 连接检查")).toBeVisible();
  await expect(appSwitch).not.toBeChecked();

  await page.getByRole("button", { name: /Codex.*正在使用/ }).click();
  await expect(page.getByTestId("app-protection-map")).toContainText("连接正在接受检查");
  await expect(page.getByTestId("app-session-summary")).toContainText("统一会话历史");
  await expect(page.getByTestId("app-session-summary")).toContainText("连接过的网站");
  await expect(page.getByTestId("app-session-summary")).toContainText("Skill 待确认");
  await expect(page.getByTestId("app-detail")).toContainText("由应用保护自动覆盖，无需单独设置");
  await expect(page.getByRole("checkbox", { name: /api\.openai\.com/ })).toHaveCount(0);

  await page.locator(".content").evaluate(element => element.scrollTo(0, 700));
  await page.getByTestId("nav-activity").click();
  await expect(page.getByRole("heading", { name: "AI 最近在做什么" })).toBeVisible();
  await expect.poll(() => page.locator(".content").evaluate(element => element.scrollTop)).toBe(0);
  await expect(page.getByTestId("agent-trail-showcase")).toContainText("最近一次操作");
  await expect(page.getByTestId("agent-trail-showcase")).toContainText("收到你的请求");
  await expect(page.getByTestId("agent-trail-showcase")).toContainText("「读取保护设置」返回了结果");
  await expect(page.getByTestId("agent-trail-showcase")).toContainText("能看到什么");
  await expect(page.getByTestId("agent-trail-showcase")).toContainText("不能仅凭这里确认");
  await expect(page.getByTestId("agent-trail-showcase")).toContainText("AI 应用");
  await expect(page.getByTestId("agent-trail-showcase")).toContainText("访问目标");
  await expect(page.getByTestId("agent-trail-showcase")).toContainText("Guard 结果");
  await expect(page.getByTestId("activity-overview")).toContainText("需要确认的安全线索");
  await expect(page.getByTestId("activity-overview")).toContainText("先看依据和建议，再决定是否处理");
  await expect(page.getByTestId("activity-overview").getByRole("button", { name: "查看安全检查" })).toBeVisible();
  await expect(page.getByTestId("activity-overview")).toContainText("使用的 AI 应用");
  await expect(page.getByTestId("activity-scope-note")).toContainText("上方统计");
  await expect(page.getByTestId("activity-scope-note")).toContainText("数量可能不同");
  await expect(page.getByTestId("activity-row")).not.toHaveCount(0);
  await page.getByRole("button", { name: /需留意/ }).click();
  await expect(page.getByTestId("activity-row").first()).toContainText("没有经过检查");
  await page.getByTestId("activity-row").first().getByRole("button", { name: "查看证据" }).click();
  await expect(page.getByTestId("activity-row").first()).toContainText("处理方式");
  await expect(page.getByTestId("activity-row").first()).toContainText("不等于已经发生泄露");
  await expect(page.locator("body")).not.toContainText("检查终端网络策略并给出修复建议");

  await page.getByTestId("topbar-protection-toggle").click();
  await expect(page.getByTestId("topbar-protection-toggle")).toContainText("恢复保护");
  await expect(page.getByText(/本机保护已暂停/)).toBeVisible();
  await page.getByTestId("topbar-protection-toggle").click();
  await expect(page.getByTestId("topbar-protection-toggle")).toContainText("暂停保护");
  await expect(page.getByText("本机保护已恢复")).toBeVisible();

  await page.getByRole("button", { name: "查看完整网络记录" }).click();
  await expect(page.getByRole("heading", { name: "AI 连接与进程" })).toBeVisible();
  await page.getByRole("button", { name: /返回简洁视图/ }).click();
  await expect(page.getByRole("heading", { name: "本机 AI 安全状态" })).toBeVisible();
});

test("recent activity discloses a truncated session snapshot", async ({ page }) => {
  await page.route("**/api/snapshot", async route => {
    const response = await route.fetch();
    const snapshot = await response.json();
    const visible = snapshot.sessions.filter((session: { traffic_class?: string }) => (
      session.traffic_class === "ai"
    )).length;
    snapshot.analytics.traffic.ai_sessions = visible + 126;
    await route.fulfill({ response, json: snapshot });
  });

  await page.goto("/activity");
  const overview = page.getByTestId("activity-overview");
  const scope = page.getByTestId("activity-scope-note");
  await expect(overview).toContainText("本页可浏览");
  await expect(overview).toContainText("其余请查看高级控制台");
  await expect(scope).toContainText("另有 126 条未载入下方列表");
  await expect(scope.getByRole("button", { name: "查看高级控制台" })).toBeVisible();
});

test("other agent applications keep independent identity, sites, and protection controls", async ({ page, request }) => {
  const response = await request.get("http://127.0.0.1:18091/api/snapshot");
  const snapshot = await response.json();
  snapshot.assets.push({
    ...snapshot.assets[0],
    id: "deepseek-harness",
    name: "deepseek-harness",
    display_name: "DeepSeek Harness",
    description: "DeepSeek desktop coding agent",
    confidence: "possible",
    asset_type: "file",
    category: "desktop_app",
    asset_class: "ai_application",
    identity: "deepseek-harness",
    process_name: "DeepSeek Harness",
    executable: "/Applications/DeepSeek Harness.app/Contents/MacOS/DeepSeek Harness",
    app_id: "com.deepseek.dsh",
    running: false,
    proxy_manageable: true,
    proxy_enabled: true,
    policy_id: "app-deepseek-harness",
    status: "proxied",
    observed_domains: [],
    domain_observations: [],
    network_requests: 0,
    skills: [],
    skill_names: [],
    skill_count: 0,
    details: {
      profile_bundles: "@deepseek-ai/dsh-base, @deepseek-ai/dsh-web-app",
    },
  });
  const deepseekHistory = [
    historySession("session-offline-one", "com.deepseek.dsh", "DeepSeek Harness", {
      host: "deepseek-harness-local.local",
      capture_source: "local_history",
      conversation_title: "分析离线会话",
      workspace: "/Users/test/deepseek-harness/default-workspace",
      ai_content: {
        request_structure: {
          format: "messages",
          messages: [
            { role: "user", content: "离线会话用户问题" },
            { role: "assistant", content: "离线会话助手回答" },
          ],
        },
      },
    }),
    historySession("session-offline-two", "com.deepseek.dsh", "DeepSeek Harness"),
  ];
  await page.route("**/api/snapshot", route => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify(snapshot),
  }));
  await page.route("**/api/sessions?*", route => routeHistory(route, deepseekHistory));

  await page.goto("/apps");
  await expect(page.getByTestId("apps-overview")).toContainText("发现的 AI 应用4");
  await expect(page.getByTestId("apps-coverage")).toContainText("%");
  await expect(page.getByRole("button", { name: /Codex.*正在使用/ })).toBeVisible();
  await expect(page.getByRole("button", { name: /Cursor.*正在使用/ })).toBeVisible();
  await expect(page.getByRole("button", { name: /Claude Desktop.*当前未运行/ })).toBeVisible();
  await expect(page.getByRole("button", { name: /DeepSeek Harness.*当前未运行/ })).toBeVisible();

  await page.getByRole("button", { name: /Cursor.*正在使用/ }).click();
  await expect(page.getByTestId("app-detail")).toContainText("Cursor");
  await expect(page.getByTestId("app-detail")).toContainText("api.anthropic.com");
  await expect(page.getByTestId("app-protection-map")).toContainText("连接正在接受检查");
  await expect(page.getByTestId("app-session-summary")).toContainText("0 / 0");
  await expect(page.getByTestId("consumer-app-protection")).toBeChecked();

  await page.getByRole("button", { name: /Claude Desktop.*当前未运行/ }).click();
  await expect(page.getByTestId("app-detail")).toContainText("Claude Desktop");
  await expect(page.getByTestId("app-detail")).toContainText("api.anthropic.com");
  await expect(page.getByTestId("app-protection-map")).toContainText("连接暂未检查");
  await expect(page.getByTestId("consumer-app-protection")).not.toBeChecked();

  await page.getByRole("button", { name: /DeepSeek Harness.*当前未运行/ }).click();
  await expect(page.getByTestId("app-detail")).toContainText("DeepSeek Harness");
  await expect(page.getByTestId("app-protection-map")).toContainText("保护已就绪");
  await expect(page.getByTestId("consumer-app-protection")).toBeChecked();
  await expect(page.getByTestId("app-session-summary")).toContainText("统一会话历史2");
  await page.getByTestId("app-detail-tab-history").click();
  await expect(page.getByTestId("app-session-history")).toContainText("会话历史");
  await expect(page.getByTestId("app-session-entry")).toHaveCount(2);
  await expect(page.getByTestId("app-session-history")).toContainText("2 条消息");
  await expect(page.getByTestId("app-session-history")).toContainText("本机历史记录");
  await expect(page.getByTestId("app-session-history")).toContainText("分析离线会话");
  await expect(page.getByTestId("app-session-history")).toContainText("default-workspace");
  await page.getByTestId("app-session-summary-session-offline-one").click();
  await expect(page.getByTestId("app-session-content-session-offline-one")).toContainText("用户");
  await expect(page.getByTestId("app-session-content-session-offline-one")).toContainText("离线会话用户问题");
  await expect(page.getByTestId("app-session-content-session-offline-one")).toContainText("助手");
  await expect(page.getByTestId("app-session-content-session-offline-one")).toContainText("离线会话助手回答");
  await page.getByTestId("app-detail-tab-overview").click();
  await expect(page.getByTestId("app-local-components")).toContainText("@deepseek-ai/dsh-base");
  await expect(page.getByTestId("app-local-components")).toContainText("@deepseek-ai/dsh-web-app");

  await page.getByPlaceholder("搜索应用").fill("Claude");
  await expect(page.getByRole("button", { name: /Claude Desktop/ })).toBeVisible();
  await expect(page.getByRole("button", { name: /Cursor.*正在使用/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Codex.*正在使用/ })).toHaveCount(0);
});

test("app details switch tabs and paginate unified history without a long overview tail", async ({ page }) => {
  await resetMockGuard();
  const pagedHistory = Array.from({ length: 25 }, (_, index) => {
    const number = index + 1;
    return historySession(
      `paged-history-${number}`,
      "com.openai.codex",
      "Codex",
      {
        host: `history-${number}.example`,
        mode: "local_mitm",
        route: "local_ai_fallback",
        protocol: "https",
        destination: `history-${number}.example:443`,
        capture_source: "mitm",
        chat_session_id: `paged-conversation-${number}`,
      },
    );
  });
  await page.route("**/api/sessions?*", route => routeHistory(route, pagedHistory));

  await page.goto("/apps");
  await expect(page.getByTestId("app-detail-tab-overview")).toHaveAttribute("aria-selected", "true");
  await expect(page.getByTestId("app-detail-overview")).toBeVisible();
  await expect(page.getByTestId("app-session-history")).toHaveCount(0);

  await page.getByTestId("app-detail-tab-history").click();
  await expect(page.getByTestId("app-detail-tab-history")).toHaveAttribute("aria-selected", "true");
  await expect(page.getByTestId("app-detail-history")).toBeVisible();
  await expect(page.getByTestId("app-session-entry")).toHaveCount(10);
  const pagination = page.getByTestId("app-history-pagination");
  await expect(pagination).toContainText("共 25 条");
  await expect(pagination).toContainText("第 1 / 3 页");

  await pagination.getByRole("button", { name: "下一页" }).click();
  await expect(pagination).toContainText("第 2 / 3 页");
  await expect(page.getByTestId("app-session-entry")).toHaveCount(10);
  await expect(page.getByTestId("app-detail-history")).toContainText("history-11.example");

  await pagination.getByRole("button", { name: "末页" }).click();
  await expect(pagination).toContainText("第 3 / 3 页");
  await expect(page.getByTestId("app-session-entry")).toHaveCount(5);
  await expect(page.getByTestId("app-detail-history")).toContainText("history-25.example");

  await page.getByTestId("app-detail-tab-overview").click();
  await expect(page.getByTestId("app-detail-overview")).toBeVisible();
  await expect(page.getByTestId("app-session-entry")).toHaveCount(0);
});

test("Safari, Chrome helpers, MITM sessions, and unnamed processes use one history source", async ({ page, request }) => {
  const response = await request.get("http://127.0.0.1:18091/api/snapshot");
  const snapshot = await response.json();
  const template = snapshot.assets.find((asset: { id: string }) => asset.id === "asset-codex");
  snapshot.assets.push(
    {
      ...template,
      id: "asset-safari",
      name: "apple-safari",
      display_name: "Safari",
      process_name: "Safari",
      identity: "application:macos_application|com.apple.safari",
      app_id: "com.apple.Safari",
      policy_id: "app-safari",
      observed_domains: ["chat.deepseek.com"],
      domain_observations: [{ host: "chat.deepseek.com", request_count: 2 }],
      proxy_enabled: true,
      proxy_manageable: true,
    },
    {
      ...template,
      id: "asset-chrome",
      name: "google-chrome",
      display_name: "Google Chrome",
      process_name: "Google Chrome",
      identity: "application:macos_application|com.google.chrome",
      app_id: "com.google.Chrome",
      policy_id: "app-chrome",
      observed_domains: ["chat.deepseek.com"],
      domain_observations: [{ host: "chat.deepseek.com", request_count: 2 }],
      proxy_enabled: true,
      proxy_manageable: true,
    },
  );
  const title = new Date().toISOString();
  const history = [
    historySession("safari-round-1", "com.apple.Safari", "Safari", {
      mode: "local_mitm",
      route: "local_ai_fallback",
      protocol: "https",
      destination: "chat.deepseek.com:443",
      host: "chat.deepseek.com",
      capture_source: "mitm",
      source_session_id: "safari-conversation",
      chat_session_id: "safari-conversation",
      started_at: title,
      updated_at: title,
    }),
    historySession("safari-round-2", "com.apple.Safari", "Safari", {
      mode: "local_mitm",
      route: "local_ai_fallback",
      protocol: "https",
      destination: "chat.deepseek.com:443",
      host: "chat.deepseek.com",
      capture_source: "mitm",
      source_session_id: "safari-conversation",
      chat_session_id: "safari-conversation",
      started_at: title,
      updated_at: title,
    }),
    historySession("chrome-helper-round", "com.google.Chrome.helper", "Google Chrome Helper (Renderer)", {
      mode: "local_mitm",
      route: "local_ai_fallback",
      protocol: "https",
      destination: "chat.deepseek.com:443",
      host: "chat.deepseek.com",
      capture_source: "mitm",
      source_session_id: "chrome-conversation",
      chat_session_id: "chrome-conversation",
      started_at: title,
      updated_at: title,
    }),
    historySession("unrecognized-process", "", "named-local-agent", {
      mode: "local_mitm",
      route: "local_ai_fallback",
      protocol: "https",
      destination: "api.example.test:443",
      host: "api.example.test",
      capture_source: "mitm",
      source_session_id: "unknown-conversation",
      started_at: title,
      updated_at: title,
    }),
  ];
  await page.route("**/api/snapshot", route => route.fulfill({ response, json: snapshot }));
  await page.route("**/api/sessions?*", route => routeHistory(route, history));

  await page.goto("/apps");
  await page.getByRole("button", { name: /Safari/ }).click();
  await page.getByTestId("app-detail-tab-history").click();
  await expect(page.getByTestId("app-session-history")).toContainText("2 条");
  await expect(page.getByTestId("app-session-history")).toContainText("Safari → chat.deepseek.com");
  await expect(page.getByTestId("app-session-history")).toContainText("实时连接记录");

  await page.getByRole("button", { name: /Google Chrome/ }).click();
  await page.getByTestId("app-detail-tab-history").click();
  await expect(page.getByTestId("app-session-history")).toContainText("Google Chrome → chat.deepseek.com");
  await expect(page.getByTestId("app-session-history")).toContainText("Google Chrome Helper (Renderer)");

  await page.goto("/advanced/network");
  const chromeRow = page.getByTestId("session-row").filter({ hasText: "Google Chrome" });
  await expect(chromeRow).toHaveCount(1);
  await expect(chromeRow).toContainText("chat.deepseek.com");
  await expect(chromeRow).not.toContainText("Google Chrome Helper (Renderer)");
  await expect(page.getByTestId("session-row").filter({ hasText: "named-local-agent" })).toBeVisible();
});

test("protected and fully checked AI use shows value without inventing risks", async ({ page, request }) => {
  const response = await request.get("http://127.0.0.1:18091/api/snapshot");
  const snapshot = await response.json();
  snapshot.processes = snapshot.processes.map((process: { policy_id?: string; proxy_enabled?: boolean }) =>
    process.policy_id === "app-claude" ? { ...process, proxy_enabled: true } : process);
  snapshot.domains = snapshot.domains.map((domain: { pattern: string; proxy_enabled?: boolean }) =>
    domain.pattern === "*.anthropic.com" ? { ...domain, proxy_enabled: true } : domain);
  snapshot.assets = snapshot.assets.map((asset: { policy_id?: string; proxy_enabled?: boolean }) =>
    asset.policy_id === "app-claude" ? { ...asset, proxy_enabled: true } : asset);
  snapshot.asset_scan.review_queue = [];
  snapshot.skill_scan = { ...snapshot.skill_scan, scanned: snapshot.skill_scan.total, pending: 0, errors: 0 };
  snapshot.skill_scan.items = (snapshot.skill_scan.items || []).map((item: { risk_level?: string; status?: string }) => ({
    ...item,
    status: "completed",
    risk_level: "low",
    risk_score: 2,
  }));
  snapshot.platform_audit = { last_sync: new Date().toISOString(), items: [] };
  snapshot.sessions = snapshot.sessions.map((session: { traffic_class?: string; route?: string; ai_content?: Record<string, unknown> }) =>
    session.traffic_class === "ai"
      ? {
          ...session,
          route: "gateway",
          state: "closed",
          ai_content: session.ai_content ? { ...session.ai_content, request_match: undefined } : undefined,
        }
      : session);

  await page.route("**/api/snapshot", route => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify(snapshot),
  }));
  await page.goto("/");
  await expect(page.getByTestId("security-issues")).toContainText("目前没有发现需要你处理的安全问题");
  await expect(page.getByTestId("security-issues")).toContainText("不代表任何情况下都绝对安全");
  await expect(page.getByTestId("security-issue-card")).toHaveCount(0);
  await expect(page.locator(".nav-issue-count")).toHaveCount(0);
  await expect(page.getByTestId("ai-usage-overview")).toContainText("安全检查结果");
  await expect(page.getByTestId("ai-usage-overview")).toContainText("本机保留连接均已完成处理");
});

test("security center explains regex, skill, and management platform results together", async ({ page }) => {
  await page.goto("/security");
  await expect(page.getByRole("heading", { name: "看看 AI 接触的内容有没有风险" })).toBeVisible();
  await expect(page.getByTestId("security-summary")).toContainText("发现的风险线索");
  await expect(page.getByTestId("security-summary")).toContainText("AI 扩展已检查");
  // Unfinished scans are one explicit coverage finding rather than an implied
  // clean result. It is counted with the Skill findings in every tab.
  await expect.poll(() => page.locator(".security-tabs button > span").allTextContents()).toEqual(["4", "1", "2", "1"]);
  await expect(page.getByRole("tab", { name: /AI 扩展检查/ })).toContainText("13 待检查");
  await expect(page.getByTestId("security-summary")).toContainText("综合分析已完成");
  await expect(page.locator(".security-source-grid")).toContainText("AI 扩展检查");
  await expect(page.locator(".security-source-grid")).toContainText("综合分析");
  await expect(page.getByTestId("security-finding-regex")).toContainText("访问凭据");
  await expect(page.getByTestId("security-finding-regex")).toContainText("命中规则 credential.provider-token");
  await expect(page.getByTestId("security-finding-regex")).toContainText("本机保存的原始内容（未脱敏）");
  await expect(page.getByTestId("security-finding-regex")).toContainText("sk-fixture-raw-7F2A");
  await expect(page.getByTestId("security-finding-skill").filter({ hasText: "guard-review" }))
    .toContainText("guard-review");
  await expect(page.getByTestId("security-finding-platform")).toContainText("Codex 发送到 api.openai.com");
  await expect(page.getByTestId("security-finding-platform")).toContainText("请求中出现了内部项目路径，可能包含不应交给外部模型的工作上下文。");
  await expect(page.getByTestId("security-finding-platform")).toContainText("请检查 src/internal/customer-export.ts 中的导出逻辑");
  await expect(page.getByTestId("security-finding-platform")).toContainText("综合分析引用的内容（未脱敏）");
  await expect(page.getByTestId("security-finding-platform")).toContainText("这次请求未被自动拦截");
  await expect(page.getByTestId("security-finding-platform")).not.toContainText("其他综合安全风险");
  await expect(page.getByTestId("security-finding-platform")).not.toContainText("等 9 类线索");
  await expect(page.getByTestId("security-finding-platform")).not.toContainText("管理平台结合上下文认为，这段代码审查请求提到了内部路径");
  await expect(page.getByTestId("security-finding-platform")).not.toContainText("页面不显示请求原话");
  const regexFindingOpen = page.getByTestId("security-finding-regex").getByTestId("security-finding-open");
  await regexFindingOpen.focus();
  await expect(regexFindingOpen).toBeFocused();
  await regexFindingOpen.click();
  const findingDetail = page.getByTestId("page-security-alert-detail");
  await expect(findingDetail).toContainText("本机保存的原始内容（未脱敏）");
  await expect(findingDetail).toContainText("sk-fixture-raw-7F2A");
  await expect(findingDetail.getByRole("button", { name: "返回安全检查" }).first()).toBeFocused();
  await findingDetail.getByRole("button", { name: "返回安全检查" }).first().click();
  await expect(regexFindingOpen).toBeFocused();
  await page.getByRole("tab", { name: /综合分析/ }).click();
  await expect(page.getByTestId("security-finding-platform")).toHaveCount(1);
  await expect(page.getByTestId("security-finding-regex")).toHaveCount(0);
  await expect(page.locator("body")).not.toContainText("检查终端网络策略并给出修复建议");
  await page.getByRole("tab", { name: /AI 扩展检查/ }).click();
  await expect(page.getByTestId("security-finding-skill")).toHaveCount(2);
  await expect(page.getByTestId("security-finding-skill").filter({ hasText: "guard-review" })).toHaveCount(1);
  await expect(page.getByTestId("security-finding-skill").filter({ hasText: "尚未完成安全检查" }))
    .toContainText("首次检查尚未完成");
});

test("new actionable alerts pop up in the bottom-right and are not repeated", async ({ page }) => {
  await page.goto("/");
  const toast = page.getByTestId("security-alert-toast");
  await expect(toast).toHaveCount(1);
  await expect(toast).toContainText("新告警");
  await expect(toast).toContainText(/高风险线索|需要确认/);

  const box = await toast.boundingBox();
  const viewport = page.viewportSize();
  expect(box).not.toBeNull();
  expect(viewport).not.toBeNull();
  expect(viewport!.width - (box!.x + box!.width)).toBeLessThanOrEqual(24);
  expect(viewport!.height - (box!.y + box!.height)).toBeLessThanOrEqual(24);

  await toast.getByRole("button", { name: "查看告警" }).click();
  await expect(page).toHaveURL(/\/security\?alert=/);
  await expect(page.getByTestId("page-security-alert-detail")).toBeVisible();

  await page.reload();
  await expect(page.locator("main")).toBeVisible();
  await page.waitForTimeout(5500);
  await expect(page.getByTestId("security-alert-toast")).toHaveCount(0);
});

test("compressed request decode gaps explain the exact incomplete reason", async ({ page, request }) => {
  const response = await request.get("http://127.0.0.1:18091/api/snapshot");
  const snapshot = await response.json();
  const target = snapshot.sessions.find((session: { ai_content?: { request_match?: { matches?: unknown[] } } }) => (
    session.ai_content?.request_match
  ));
  target.ai_content.request_match = {
    ...target.ai_content.request_match,
    status: "incomplete",
    reason: "request_decode_failed",
    matches: [],
  };
  await page.route("**/api/snapshot", route => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify(snapshot),
  }));

  await page.goto("/security");
  const incomplete = page.getByTestId("security-finding-regex").filter({
    hasText: "没有完成规则检查",
  });
  await expect(incomplete).toContainText("内容已捕获，但压缩内容损坏或解码失败，尚未完成规则检查。");
  await incomplete.getByTestId("security-finding-open").click();
  const detail = page.getByTestId("page-security-alert-detail");
  await expect(detail).toContainText("内容已捕获，但压缩内容损坏或解码失败，尚未完成规则检查。");
  await expect(detail).toContainText("未完成原因：压缩内容损坏或解码失败");
});

test("security findings paginate, search, and filter without losing context", async ({ page, request }) => {
  const response = await request.get("http://127.0.0.1:18091/api/snapshot");
  const snapshot = await response.json();
  const template = snapshot.platform_audit.items.find((item: { decision_action?: string }) => item.decision_action === "review")
    || snapshot.platform_audit.items[0];
  snapshot.platform_audit.items = Array.from({ length: 14 }, (_, index) => {
    const number = String(index + 1).padStart(2, "0");
    const high = index % 2 === 0;
    return {
      ...template,
      id: `security-page-${number}`,
      job_id: `security-page-job-${number}`,
      flow_id: "",
      direction: high ? "request" : "response",
      risk_level: high ? "high" : "medium",
      action: high ? "block" : "review",
      decision_action: high ? "block" : "review",
      model: `分页模型 ${number}`,
      reason: `分页线索 ${number}：需要核对这次 AI 请求的用途。`,
      findings: [{
        category: high ? "data_exfiltration" : "sensitive_data_access",
        severity: high ? "high" : "medium",
        reason: `分页核对依据 ${number}`,
        source_kind: "contextual_audit",
      }],
      audited_at: new Date(Date.UTC(2026, 11, 18, 8, 0, Number(number))).toISOString(),
    };
  });
  await page.route("**/api/snapshot", route => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify(snapshot),
  }));

  await page.goto("/security");
  const pagination = page.getByTestId("security-pagination");
  await expect(page.getByTestId("security-list-toolbar")).toBeVisible();
  await expect(page.locator(".security-finding")).toHaveCount(10);
  await expect(pagination).toContainText("共 17 条");
  await expect(pagination).toContainText("第 1 / 2 页");

  await pagination.getByRole("button", { name: "下一页" }).click();
  await expect(pagination).toContainText("第 2 / 2 页");
  await expect(page.locator(".security-finding")).toHaveCount(7);

  const search = page.getByTestId("security-search");
  await search.fill("分页模型 14");
  await expect(page.getByTestId("security-result-count")).toContainText("筛选后 1 / 17 条");
  await expect(pagination).toContainText("第 1 / 1 页");
  await expect(page.locator(".security-finding")).toHaveCount(1);
  await expect(page.locator(".security-finding")).not.toContainText("分页线索 14");
  await page.getByTestId("security-finding-open").click();
  await expect(page.getByTestId("page-security-alert-detail")).toContainText("检查模型：分页模型 14");
  await page.getByRole("button", { name: /返回安全检查/ }).click();

  await page.getByRole("button", { name: "清空搜索" }).click();
  await page.getByTestId("security-level-filter").selectOption("high");
  await expect(page.getByTestId("security-result-count")).toContainText("筛选后 7 / 17 条");
  await expect(page.locator(".security-finding")).toHaveCount(7);
  await expect(pagination).toContainText("第 1 / 1 页");

  await search.fill("没有这个线索");
  await expect(page.getByTestId("security-empty")).toContainText("没有符合搜索或筛选条件的线索");
  await page.getByRole("button", { name: "清除搜索和筛选" }).click();
  await expect(page.getByTestId("security-level-filter")).toHaveValue("all");
  await expect(page.locator(".security-finding")).toHaveCount(10);

  await pagination.getByRole("combobox", { name: "每页条数" }).selectOption("20");
  await expect(page.locator(".security-finding")).toHaveCount(17);
  await expect(pagination).toContainText("第 1 / 1 页");
});

test("pending skills are explained as an inventory instead of pretending they were checked", async ({ page, request }) => {
  const response = await request.get("http://127.0.0.1:18091/api/snapshot");
  const snapshot = await response.json();
  const pendingItems = (snapshot.skill_scan.items || []).map((item: Record<string, unknown>) => ({
    ...item,
    status: "unscanned",
    risk_level: "",
    risk_score: 0,
    scanned_at: "",
    summary: "",
    error: "",
  }));
  snapshot.skill_scan = {
    ...snapshot.skill_scan,
    auto_scan: false,
    total: pendingItems.length,
    scanned: 0,
    partial: 0,
    pending: pendingItems.length,
    too_large: 0,
    errors: 0,
    items: pendingItems,
  };
  await page.route("**/api/snapshot", route => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify(snapshot),
  }));

  await page.goto("/security");
  await page.getByRole("tab", { name: /AI 扩展检查/ }).click();
  const pendingFinding = page.getByTestId("security-finding-skill")
    .filter({ hasText: `${pendingItems.length} 个 AI 插件或技能等待手动检查` });
  await expect(pendingFinding).toHaveCount(1);
  await expect(pendingFinding).toContainText("尚未开始手动扫描");
  await expect(pendingFinding).not.toContainText("已经检查的 AI 内容");
  await pendingFinding.getByTestId("security-finding-open").click();
  await expect(page.getByTestId("page-security-alert-detail")).toContainText("扫描方式：手动触发");
  await page.getByRole("button", { name: /返回安全检查/ }).click();
  await page.getByTestId("nav-apps").click();
  await expect(page).toHaveURL(/\/apps$/);
});

test("recent activity groups repeated checked connections and keeps attention records separate", async ({ page, request }) => {
  const response = await request.get("http://127.0.0.1:18091/api/snapshot");
  const snapshot = await response.json();
  const now = Date.now();
  const session = (
    id: string,
    outcome: "protected" | "blocked" | "unreviewed",
    ageSeconds: number,
  ) => ({
    id,
    route: outcome === "protected" ? "gateway" : outcome === "blocked" ? "blocked" : "local_direct",
    local_route: outcome === "protected" ? "local_ai_gateway" : outcome === "blocked" ? "blocked" : "local_direct",
    state: "closed",
    traffic_class: "ai",
    process: { name: "Codex", executable: "/Applications/Codex.app/Contents/MacOS/Codex" },
    host: "api.deepseek.com",
    destination: "api.deepseek.com:443",
    started_at: new Date(now - ageSeconds * 1000 - 500).toISOString(),
    updated_at: new Date(now - ageSeconds * 1000).toISOString(),
  });
  snapshot.sessions = [
    session("repeat-protected-1", "protected", 5),
    session("repeat-protected-2", "protected", 15),
    session("repeat-protected-3", "protected", 35),
    session("repeat-protected-4", "protected", 55),
    session("repeat-blocked-1", "blocked", 20),
    session("repeat-blocked-2", "blocked", 40),
    session("repeat-unreviewed-1", "unreviewed", 25),
    session("repeat-unreviewed-2", "unreviewed", 45),
  ];
  await page.route("**/api/snapshot", route => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify(snapshot),
  }));

  await page.goto("/activity");
  await expect(page.getByRole("heading", { name: "同类连接合并，异常逐条保留" })).toBeVisible();
  await expect(page.getByTestId("activity-row")).toHaveCount(5);
  await expect(page.getByRole("button", { name: /全部 5/ })).toBeVisible();
  await expect(page.getByRole("button", { name: /已检查 1/ })).toBeVisible();
  await expect(page.getByRole("button", { name: /需留意 4/ })).toBeVisible();

  const repeated = page.getByTestId("activity-row").filter({ hasText: "4 次连接" });
  await expect(repeated).toHaveCount(1);
  await expect(repeated).toContainText("Codex 到 api.deepseek.com 的 4 次连接均已检查");
  await repeated.getByRole("button", { name: "查看证据" }).click();
  await expect(repeated.getByTestId("activity-group-member")).toHaveCount(4);
  await expect(repeated.locator(".activity-group-summary")).toContainText("4 次连接合并展示");

  await expect(page.getByTestId("activity-row").filter({ hasText: "连接已被停止" })).toHaveCount(2);
  await expect(page.getByTestId("activity-row").filter({ hasText: "没有经过检查" })).toHaveCount(2);

  await page.getByRole("button", { name: /已检查 1/ }).click();
  await expect(page.getByTestId("activity-row")).toHaveCount(1);
  await expect(page.getByTestId("activity-row")).toContainText("4 次连接");
  await page.getByRole("button", { name: /需留意 4/ }).click();
  await expect(page.getByTestId("activity-row")).toHaveCount(4);
});

test("unavailable automatic checking uses a compact plain-language notice", async ({ page, request }) => {
  const response = await request.get("http://127.0.0.1:18091/api/snapshot");
  const snapshot = await response.json();
  snapshot.network_intercept = { configured: false, enabled: false, ready: false };
  await page.route("**/api/snapshot", route => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify(snapshot),
  }));
  await page.goto("/");
  await expect(page.locator(".consumer-status-pill")).toContainText("检查未开启");
  const notice = page.getByTestId("protection-summary");
  await expect(notice).toHaveClass(/home-hero-compact/);
  await expect(notice).toContainText("AI 自动检查暂时没开启");
  await expect(notice).toContainText("网络代理或 VPN 设置");
  await expect(notice.getByRole("button", { name: "查看原因" })).toBeVisible();
  expect((await notice.boundingBox())?.height || 0).toBeLessThan(150);
  await expect(page.getByTestId("topbar-protection-toggle")).toContainText("暂停保护");
});

test("management outage keeps local proxy running with an explicit stop control", async ({ page, request }) => {
  const response = await request.get("http://127.0.0.1:18091/api/snapshot");
  const snapshot = await response.json();
  snapshot.heartbeat = {
    ...snapshot.heartbeat,
    healthy: false,
    last_error: "gateway health request timed out",
    consecutive_failures: 1,
  };
  await page.route("**/api/snapshot", route => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify(snapshot),
  }));
  await page.goto("/");
  await expect(page.locator(".consumer-status-pill")).toContainText("本地保护中");
  await expect(page.getByTestId("protection-summary")).toContainText("本机保护持续运行");
  await expect(page.getByTestId("protection-summary")).toContainText("本地 TCP 接管");
  await expect(page.getByTestId("topbar-protection-toggle")).toContainText("暂停保护");
});

test("PF rollback is not reported as system-wide protection", async ({ page, request }) => {
  const response = await request.get("http://127.0.0.1:18091/api/snapshot");
  const snapshot = await response.json();
  snapshot.guard.proxy_enabled = true;
  snapshot.guard.ready = true;
  snapshot.heartbeat.healthy = true;
  snapshot.network_intercept = { configured: false, enabled: false, ready: false };
  await page.route("**/api/snapshot", route => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify(snapshot),
  }));
  await page.goto("/advanced/overview");
  await expect(page.getByTestId("guard-status")).toContainText("系统级保护未就绪");
  const summary = page.getByTestId("protection-summary");
  await expect(summary).toContainText("系统级保护未就绪");
  await expect(summary).toContainText("流量接管已安全回退为直连");
  await expect(summary).not.toContainText("AI 应用保护已生效");
  await expect(summary.getByRole("button", { name: "查看原因" })).toBeVisible();
});

test("standalone mode does not hide a PF rollback on the home page", async ({ page, request }) => {
  const response = await request.get("http://127.0.0.1:18091/api/snapshot");
  const snapshot = await response.json();
  snapshot.gateway = { configured: false, error: "management credentials are unavailable" };
  snapshot.heartbeat = { healthy: false, latency_ms: 0, consecutive_failures: 0 };
  snapshot.guard.ready = true;
  snapshot.guard.proxy_enabled = true;
  snapshot.network_intercept = { configured: false, enabled: false, ready: false };
  await page.route("**/api/snapshot", route => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify(snapshot),
  }));
  await page.goto("/");
  await expect(page.getByTestId("page-home")).toHaveClass(/consumer-state-incomplete/);
  await expect(page.locator(".consumer-status-pill")).toContainText("检查未开启");
  await expect(page.getByTestId("protection-summary")).toContainText("AI 自动检查暂时没开启");
  await expect(page.getByTestId("protection-summary")).not.toContainText("正在本机守护你的 AI 应用");
});

test("content-confirmed browser AI use is visible in consumer and advanced views", async ({ page, request }) => {
  const response = await request.get("http://127.0.0.1:18091/api/snapshot");
  const snapshot = await response.json();
  snapshot.assets.push({
    id: "asset-safari",
    name: "apple-safari",
    display_name: "Safari",
    confidence: "confirmed",
    asset_type: "process",
    category: "browser",
    asset_class: "software",
    process_name: "Safari",
    identity: "com.apple.Safari",
    observed_domains: ["fe-static.deepseek.com"],
    domain_observations: [{
      host: "fe-static.deepseek.com",
      request_count: 6,
      last_seen: "2026-12-18T01:15:29Z",
    }],
    network_requests: 6,
    skill_count: 0,
    running: true,
    proxy_manageable: true,
    policy_id: "asset-safari-policy",
    proxy_enabled: true,
    status: "proxied",
    last_seen: "2026-12-18T01:15:29Z",
  });
  snapshot.processes.push({
    name: "Safari",
    policy_id: "asset-safari-policy",
    proxy_enabled: true,
    running: true,
    observed: true,
    total_flows: 6,
    active_flows: 0,
  });
  snapshot.assets.push({
    id: "network-ai:fe-static.deepseek.com",
    name: "fe-static.deepseek.com",
    display_name: "fe-static.deepseek.com",
    confidence: "confirmed",
    asset_type: "network_session",
    category: "ai_service",
    asset_class: "network_service",
    identity: "network-ai|fe-static.deepseek.com",
    observed_domains: ["fe-static.deepseek.com"],
    domain_observations: [{
      host: "fe-static.deepseek.com",
      request_count: 6,
      last_seen: "2026-12-18T01:15:29Z",
    }],
    skill_count: 0,
    running: false,
    proxy_manageable: false,
    proxy_enabled: false,
    status: "unavailable",
    details: { discovery_method: "local_mitm_ai_session" },
    evidence_details: [{
      channel: "network",
      source: "local_mitm_ai_session",
      proof: "LLM conversation message schema; messages+role",
      confidence: "confirmed",
    }],
  });
  snapshot.domains.push({
    pattern: "fe-static.deepseek.com",
    policy_id: "domain-deepseek-static",
    match_type: "exact",
    proxy_enabled: true,
    status: "proxied",
    observed: true,
    active_flows: 0,
    total_flows: 6,
    request_bytes: 0,
    response_bytes: 0,
    last_seen: "2026-12-18T01:15:29Z",
  });

  await page.route("**/api/snapshot", route => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify(snapshot),
  }));
  await page.goto("/apps");
  await expect(page.getByRole("button", { name: /Safari.*确认使用 DeepSeek/ })).toBeVisible();
  await page.getByRole("button", { name: /Safari.*确认使用 DeepSeek/ }).click();
  await expect(page.getByTestId("app-detail")).toContainText("在 Safari 中确认使用了 DeepSeek");
  await expect(page.getByTestId("app-detail")).toContainText("fe-static.deepseek.com");
  await expect(page.getByTestId("app-detail")).toContainText("仅访问域名不会被当作 AI 使用");

  await page.goto("/advanced/network");
  await expect(page.getByTestId("browser-ai-usage")).toContainText("Safari → DeepSeek");
  await expect(page.getByTestId("browser-ai-usage")).toContainText("内容已确认");
  await expect(page.getByTestId("browser-ai-usage")).toContainText("内容结构已确认");
  await expect(page.getByTestId("browser-ai-usage")).toContainText("6 次请求");
});

test("advanced overview and diagnostics retain current-machine analytics", async ({ page }) => {
  await page.goto("/advanced/overview");
  await expect(page.getByRole("heading", { name: "AI 使用安全概览" })).toBeVisible();
  await expect(page.getByTestId("guard-status")).toContainText("保护运行中");
  await expect(page.getByTestId("protection-summary")).toContainText("AI 应用保护已生效");
  await expect(page.getByTestId("metric-running-agents")).toContainText("2");
  await expect(page.getByTestId("metric-mcp")).toContainText("21");
  await expect(page.getByTestId("ai-asset-analytics")).toContainText("AI 资产总数");
  await expect(page.getByTestId("ai-asset-analytics")).toContainText("21");
  await expect(page.getByTestId("ai-asset-analytics")).toContainText("独立 Skill");
  await expect(page.getByTestId("ai-asset-analytics")).toContainText("14");
  await expect(page.getByTestId("asset-donut")).toBeVisible();
  await expect(page.getByTestId("traffic-chart")).toBeVisible();
  await expect(page.getByTestId("traffic-chart")).not.toContainText("待确认");
  await expect(page.getByTestId("traffic-mix")).toBeVisible();
  await expect(page.getByTestId("traffic-mix")).not.toContainText("待确认");
  await expect(page.getByTestId("traffic-volume-chart")).toBeVisible();
  await expect(page.getByTestId("resource-chart")).toBeVisible();
  await expect(page.getByTestId("resource-gauges")).toBeVisible();
  await expect(page.getByTestId("resource-analytics")).not.toContainText("硬上限");
  await page.locator(".resource-hover-capture").hover({ position: { x: 280, y: 64 } });
  await expect(page.getByTestId("resource-tooltip")).toBeVisible();
  await expect(page.getByTestId("resource-tooltip")).toContainText("CPU");
  await expect(page.getByTestId("resource-tooltip")).toContainText("核");
  await expect(page.getByTestId("resource-tooltip")).toContainText("内存");
  await expect(page.getByTestId("resource-tooltip")).toContainText("MiB");
  await expect(page.getByTestId("resource-tooltip")).toContainText("终端数据");
  await expect(page.getByTestId("metric-resources")).toContainText("核");
  await expect(page.locator(".resource-line.series-cpu").first()).toHaveCSS("stroke", "rgb(44, 102, 88)");
  await expect(page.locator(".resource-line.series-memory").first()).toHaveCSS("stroke", "rgb(15, 118, 110)");
  await expect(page.getByTestId("traffic-sankey")).toBeVisible();
  await expect(page.getByTestId("traffic-sankey")).toContainText("api.openai.com");
  await expect(page.getByTestId("traffic-sankey")).toContainText("MCP");
  await expect(page.getByTestId("traffic-sankey")).toContainText("RAG");
  await expect(page.getByTestId("traffic-sankey")).toContainText("智能体");
  await expect(page.getByTestId("traffic-sankey").getByRole("button", { name: "AI 网络会话" })).toHaveClass("active");
  await expect(page.getByTestId("traffic-sankey")).not.toContainText("www.apple.com");
  await page.getByTestId("traffic-sankey").getByRole("button", { name: "按连接" }).click();
  await expect(page.getByTestId("traffic-sankey")).toContainText("总会话 6 条");
  await page.getByTestId("traffic-sankey").getByRole("button", { name: "全部网络会话" }).click();
  await expect(page.getByTestId("traffic-sankey")).toContainText("总会话 18 条");
  await expect(page.getByTestId("traffic-sankey")).toContainText("www.apple.com");
  await expect(page.getByTestId("traffic-sankey")).toContainText("203.0.113.39:993");
  await expect(page.getByTestId("traffic-sankey")).toContainText("IP 直连");
  await expect(page.getByTestId("traffic-sankey").getByRole("button", { name: "全部网络会话" })).toHaveClass("active");
  await page.locator(".sankey-node").filter({ hasText: "Codex" }).first().click();
  await expect(page.locator(".sankey-focus-strip")).toContainText("Codex");
  await expect(page.locator(".sankey-node.active").filter({ hasText: "api.openai.com" })).toHaveCount(1);
  await expect(page.locator(".sankey-flow.active")).not.toHaveCount(0);
  await expect(page.locator(".sankey-flow.dimmed")).not.toHaveCount(0);
  await page.getByTestId("traffic-sankey").getByRole("button", { name: "按流量" }).click();
  if (await page.locator("html").getAttribute("data-theme") !== "light") {
    await page.getByRole("button", { name: "切换明暗主题" }).click();
  }
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  const sidebar = page.locator(".sidebar");
  const activeNav = page.locator(".side-nav button.active");
  await expect(sidebar).toHaveCSS("background-color", "rgb(251, 249, 244)");
  await expect(activeNav).toHaveCSS("background-color", "rgb(230, 239, 233)");
  await page.getByRole("button", { name: "切换明暗主题" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect(sidebar).toHaveCSS("background-color", "rgb(16, 23, 36)");
  await expect(activeNav).toHaveCSS("background-color", "rgb(23, 43, 77)");
  await page.getByRole("button", { name: "切换明暗主题" }).click();
  await page.getByRole("button", { name: "刷新" }).click();
  await expect(page.getByTestId("topbar-protection-toggle")).toContainText("暂停保护");
  await page.getByTestId("topbar-protection-toggle").click();
  await expect(page.getByText("本机保护已暂停")).toBeVisible();
  await expect(page.getByTestId("topbar-protection-toggle")).toContainText("恢复保护");
  await page.getByTestId("topbar-protection-toggle").click();
  await expect(page.getByText("本机保护已恢复")).toBeVisible();
  await expect(page.getByTestId("proxy-chain")).toContainText("已保护");
  await expect(page.getByTestId("overview-focus-assets")).toContainText("Codex");
  await page.getByTestId("nav-diagnostics").click();
  await expect(page.getByRole("heading", { name: "一切是否正常" })).toBeVisible();
  await page.getByText("高级：修改管理平台连接").click();
  await expect(page.getByText("gateway.test:8443")).toBeVisible();
  await expect(page.getByTestId("gateway-address-input")).toHaveValue("gateway.test:8443");
  await expect(page.getByTestId("gateway-server-name-input")).toHaveValue("gateway.test");
  await expect(page.getByTestId("gateway-save")).toBeDisabled();
  await expect(page.getByText("浏览器预览模式只读")).toBeVisible();
  await expect(page.getByText("自动扫描").first()).toBeVisible();
  await expect(page.getByTestId("network-interception-diagnostics")).toContainText("流量接管");
  await expect(page.getByTestId("network-interception-diagnostics")).toContainText("127.0.0.1:18082");
  await expect(page.getByTestId("network-coverage")).toContainText("业务 TCP");
  await expect(page.getByTestId("network-coverage")).toContainText("本地 HTTP 代理");
  await expect(page.getByTestId("network-coverage")).toContainText("域名查询");
  await expect(page.getByTestId("network-coverage")).toContainText("QUIC / UDP 443");
  await expect(page.getByTestId("network-coverage")).toContainText("已降级到 TLS");
});

test("AI assets, MCP detail, Skill preview, and proxy action", async ({ page }) => {
  await page.goto("/advanced/assets");
  await expect(page.getByRole("heading", { name: "AI 资产" })).toBeVisible();
  await expect(page.getByTestId("asset-coverage-panel")).toContainText("资产结构与治理覆盖");
  await expect(page.getByTestId("asset-donut")).toContainText("21");
  await expect(page.getByTestId("asset-skill-summary")).toContainText("14");
  await expect(page.getByTestId("asset-skill-summary")).toContainText("不计入资产总数");
  await expect(page.locator(".asset-type-controls")).toContainText("全部资产21");
  await expect(page.getByTestId("asset-coverage-panel").locator(".coverage-meter-item")).toHaveCount(5);
  await expect(page.locator(".asset-governance-strip")).toContainText("清点 CPU");
  await expect(page.locator(".asset-governance-strip")).toContainText("4.2%");
  await expect(page.locator(".asset-governance-strip")).toContainText("风险资产0");
  await expect(page.locator(".asset-governance-strip")).toContainText("1 项扫描线索待复核");
  await page.getByTestId("sort-name").click();
  await expect(page.locator("th[aria-sort='ascending']")).toContainText("资产");
  await expect(page.locator(".asset-table tbody tr").first()).toContainText("Claude Desktop");
  await page.getByTestId("sort-name").click();
  await expect(page.locator("th[aria-sort='descending']")).toContainText("资产");
  await expect(page.locator('[data-testid^="asset-row-"]')).toHaveCount(10);
  await expect(page.getByTestId("asset-pagination")).toContainText("第 1 / 3 页");
  await page.getByTestId("asset-pagination").getByRole("button", { name: "下一页" }).click();
  await expect(page.getByTestId("asset-pagination")).toContainText("第 2 / 3 页");
  await page.getByTestId("asset-search").fill("Claude");
  await expect(page.getByTestId("asset-pagination")).toContainText("第 1 / 1 页");
  await page.getByTestId("asset-search").fill("");

  await page.getByTestId("segment-mcp").click();
  await expect(page.getByText("Filesystem MCP")).toBeVisible();
  await page.getByText("Filesystem MCP").click();
  await expect(page.getByTestId("asset-inspector")).toContainText("MCP 能力");
  await expect(page.getByTestId("asset-inspector")).toContainText("mcp:tools");
  const correlation = page.getByTestId("asset-correlation");
  await expect(correlation).toBeVisible();
  await expect(correlation).toContainText("跨客户端部署");
  await expect(correlation).toContainText("一致副本");
  await expect(correlation).toContainText("Codex");
  await expect(correlation).toContainText("Cursor");
  await expect(correlation).toContainText("mcp_server:f86449ada5e36700");

  await page.getByTestId("segment-agent").click();
  await page.getByTestId("asset-search").fill("Claude");
  await expect(page.getByText("Claude Desktop")).toBeVisible();
  await page.getByText("Claude Desktop").click();
  await page.getByTestId("inspector-proxy-toggle").click();
  await expect(page.getByText("已开启这个应用的 AI 连接检查")).toBeVisible();
  await expect(page.getByTestId("asset-inspector")).toContainText("正在保护");

  await page.getByTestId("asset-search").fill("");
  await page.getByTestId("asset-skill-tab").click();
  await expect(page.getByTestId("skill-row")).toHaveCount(10);
  await page.getByTestId("sort-name").click();
  await expect(page.locator("th[aria-sort='ascending']")).toContainText("Skill");
  await expect(page.getByTestId("skill-row").first()).toContainText("deploy-helper");
  await page.getByTestId("sort-name").click();
  await expect(page.locator("th[aria-sort='descending']")).toContainText("Skill");
  await expect(page.getByTestId("skill-pagination")).toContainText("第 1 / 2 页");
  await page.getByTestId("skill-pagination").getByRole("button", { name: "下一页" }).click();
  await expect(page.getByTestId("skill-row")).toHaveCount(4);
  await page.getByTestId("asset-search").fill("guard-review");
  await expect(page.getByTestId("skill-pagination")).toContainText("第 1 / 1 页");
  await expect(page.getByTestId("skill-row")).toHaveCount(1);
  await page.getByRole("button", { name: "预览", exact: true }).first().click();
  await expect(page.getByTestId("skill-preview-dialog")).toBeVisible();
  await expect(page.getByTestId("skill-markdown")).toContainText("Review the local proxy policy");
  await page.getByLabel("全部文件（2）").selectOption("scripts/check.sh");
  await expect(page.locator(".source-view")).toContainText("echo 'guard review complete'");
  await page.getByLabel("全部文件（2）").selectOption("SKILL.md");
  await expect(page.getByTestId("skill-markdown")).toContainText("Review the local proxy policy");
  await page.getByRole("button", { name: "源码视图" }).click();
  await expect(page.locator(".source-view")).toContainText("# Guard Review");
  await page.getByRole("button", { name: "关闭 Skill 预览" }).click();
});

test("discovered entity names that match UI words stay literal in English views", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("agenticguard-locale", "en-US");
  });
  await page.route("**/api/snapshot", async route => {
    const response = await route.fetch();
    const snapshot = await response.json();
    snapshot.assets = snapshot.assets.map((asset: Record<string, unknown>) => (
      asset.id === "asset-codex"
        ? { ...asset, name: "安全检查", display_name: "安全检查" }
        : asset
    ));
    await route.fulfill({ response, json: snapshot });
  });
  await page.route("**/api/skills/**", async route => {
    const response = await route.fetch();
    const preview = await response.json();
    preview.skill = { ...preview.skill, name: "安全检查" };
    preview.html = "<p>安全检查</p>";
    await route.fulfill({ response, json: preview });
  });

  await page.goto("/advanced/assets");
  const assetRow = page.locator(".asset-table tbody tr").filter({ hasText: "安全检查" }).first();
  await expect(assetRow).toContainText("安全检查");
  await expect(assetRow.getByText("Security", { exact: true })).toHaveCount(0);
  await assetRow.click();
  await expect(page.getByTestId("asset-inspector").locator("h2")).toHaveText("安全检查");

  await page.goto("/advanced/overview");
  const focus = page.getByTestId("overview-focus-assets");
  await expect(focus.getByText("安全检查", { exact: true })).toBeVisible();
  await expect(focus.getByText("Security", { exact: true })).toHaveCount(0);

  await page.goto("/apps");
  const appList = page.getByTestId("page-apps").locator(".app-list-item");
  await expect(appList.getByText("安全检查", { exact: true })).toBeVisible();
  await expect(appList.getByText("Security", { exact: true })).toHaveCount(0);

  await page.goto("/advanced/assets");
  await page.getByTestId("asset-skill-tab").click();
  await page.getByRole("button", { name: /预览|Preview/ }).first().click();
  const preview = page.getByTestId("skill-preview-dialog");
  await expect(preview.locator("h2")).toHaveText("安全检查");
  await expect(preview.getByTestId("skill-markdown")).toContainText("安全检查");
});

test("protocol-only MCP calls stay visible across translated protocol details and compact layouts", async ({ page }) => {
  await resetMockGuard();
  await page.addInitScript(() => {
    window.__AGENTICGUARD_UI_TOKEN__ = "e2e-local-token";
  });
  await page.route("**/api/sessions/session-active-1/ai-content?*", async route => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(protocolOnlyTimelinePage),
    });
  });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/advanced/network");
  await page.getByTestId("segment-sessions").click();
  await page.getByTestId("session-row").filter({ hasText: "gpt-5-codex" }).getByRole("button", { name: "查看详情" }).click();
  const dialog = page.getByTestId("session-detail-dialog");
  const protocol = dialog.getByTestId("ai-protocol-summary");
  await expect(protocol).toBeVisible();
  await expect(protocol).toContainText("MCP JSON-RPC");
  await expect(protocol).toContainText("OpenAI Chat Completions");
  await expect(protocol).toContainText("协议转换");
  await expect(protocol).toContainText("WebSocket");
  await expect(protocol).toContainText("调用 1");
  await expect(protocol).toContainText("JSON-RPC");
  const toolBlock = protocol.getByTestId("ai-protocol-block").filter({ hasText: "工具调用" });
  await expect(toolBlock).toContainText("read_file");
  await expect(dialog).not.toContainText("本轮未采集到可展示的调用时序");

  await page.setViewportSize({ width: 760, height: 900 });
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  await expect(protocol).toBeVisible();
});

test("runtime process controls and network sessions work", async ({ page }) => {
  await page.goto("/advanced/network");
  await page.getByTestId("segment-agents").click();
  await expect(page.getByTestId("agent-protection-chart")).toContainText("AI 应用保护画像");
  await expect(page.getByRole("heading", { name: "AI 连接与进程" })).toBeVisible();
  await expect(page.getByTestId("process-row")).toHaveCount(3);
  await expect(page.getByTestId("process-table-section")).not.toContainText("fixture-process");
  await page.getByTestId("sort-name").click();
  await expect(page.locator("th[aria-sort='ascending']")).toContainText("程序");
  await expect(page.getByTestId("process-row").first()).toContainText("Claude");
  await expect(page.getByTestId("process-pagination")).toContainText("第 1 / 1 页");
  // The retained Claude session must not repopulate an exited program's PIDs.
  const claude = page.getByTestId("process-row").filter({ hasText: "Claude" });
  await expect(claude).toContainText("未运行");
  await expect(claude).toContainText("最后观察");
  await expect(claude).not.toContainText("601");
  const codex = page.getByTestId("process-row").filter({ hasText: "Codex" });
  // Only the two independent main instances are visible in the PID column.
  await expect(codex).toContainText("501, 502");
  await expect(codex).not.toContainText("499");
  await expect(codex).toContainText("运行中");
  const claudeSwitch = page.getByTestId("process-switch-app-claude");
  await expect(claudeSwitch).not.toBeChecked();
  await page.getByTestId("process-switch-app-claude-control").click();
  await expect(page.getByText("已开启这个应用的 AI 连接检查")).toBeVisible();
  await expect(claudeSwitch).toBeChecked();
  let interruptedSessionRequests = 0;
  await page.route("**/api/sessions?*", async route => {
    if (route.request().method() === "GET" && interruptedSessionRequests < 2) {
      interruptedSessionRequests += 1;
      await route.abort("failed");
      return;
    }
    await route.continue();
  });
  await page.getByTestId("segment-sessions").click();
  await expect.poll(() => interruptedSessionRequests).toBe(2);
  await expect(page.getByTestId("runtime-session-analytics")).toBeVisible();
  await expect(page.getByTestId("runtime-traffic-mix")).toContainText("AI 网络会话");
  await expect(page.getByTestId("runtime-traffic-mix")).not.toContainText("非 AI");
  await expect(page.getByTestId("runtime-target-ranking").locator(".target-rank-row")).toHaveCount(4);
  await expect(page.getByTestId("runtime-target-ranking")).toContainText("24 小时累计");
  await expect(page.getByTestId("traffic-volume-chart")).toBeVisible();
  await expect(page.getByTestId("session-table-section")).toContainText("同一智能体的网络连接聚合展示");
  await expect(page.getByTestId("session-row")).toHaveCount(3);
  await expect(page.getByTestId("session-table-section")).not.toContainText("fixture-");
  await expect(page.getByTestId("session-table-section")).toContainText("gpt-5-codex");
  await expect(page.getByTestId("session-table-section")).not.toContainText("PF UID");
  await expect(page.locator("th", { hasText: "模式" })).toHaveCount(0);
  await expect(page.getByTestId("session-row").filter({ hasText: "gpt-5-codex" })).toContainText("8 个请求 · 同智能体");
  await page.getByTestId("session-row").filter({ hasText: "gpt-5-codex" }).getByRole("button", { name: "查看详情" }).click();
  await expect(page.getByTestId("session-detail-dialog")).toBeVisible();
  await expect(page.getByTestId("ai-message-pair")).toBeVisible();
  const firstMessage = page.getByTestId("ai-message-card").first();
  await expect(firstMessage).not.toHaveAttribute("open", "");
  await firstMessage.getByTestId("ai-message-toggle").click();
  await expect(firstMessage).toHaveAttribute("open", "");
  await expect(page.getByTestId("session-detail-dialog")).toContainText("8 次网络连接");
  await expect(page.getByTestId("session-detail-dialog")).not.toContainText("具体网络会话");
  await expect(page.getByTestId("session-detail-dialog")).not.toContainText("本地 MITM");
  await expect(page.getByTestId("session-detail-dialog")).toContainText("api.openai.com");
  await expect(page.getByTestId("session-detail-dialog")).toContainText("POST /v1/responses");
  await expect(page.getByTestId("session-detail-dialog")).toContainText("匹配 OpenAI Responses API 请求结构");
  await expect(page.getByTestId("session-detail-dialog")).toContainText("完整调用时序");
  await expect(page.getByTestId("ai-message-pair")).toHaveAttribute("data-complete", "true");
  await expect(page.getByTestId("session-detail-dialog")).toContainText("检查终端网络策略并给出修复建议");
  await expect(page.getByTestId("detail-ai-timeline")).toContainText("完整调用时序");
  await expect(page.getByTestId("detail-ai-timeline").getByTestId("ai-message-card")).toHaveCount(4);
  await expect(page.getByTestId("detail-ai-timeline")).not.toContainText('"messages"');
  await expect(page.getByTestId("detail-ai-timeline")).toContainText("END-OF-TOOL-OUTPUT");
  const protocolSummary = page.getByTestId("detail-ai-timeline").getByTestId("ai-protocol-summary");
  await expect(protocolSummary).toBeVisible();
  await expect(protocolSummary).toContainText("OpenAI Responses");
  await expect(protocolSummary).toContainText("HTTP JSON");
  await expect(protocolSummary).toContainText("SSE");
  await expect(protocolSummary).toContainText("加密推理");
  await expect(page.getByTestId("session-detail-dialog")).not.toContainText("受上限截断");
  await expect(page.getByTestId("detail-ai-timeline")).toContainText("已检查当前策略");
  await page.waitForTimeout(5500);
  await expect(page.getByTestId("session-detail-dialog")).toBeVisible();
  await page.getByTestId("session-detail-dialog").getByRole("button", { name: "关闭", exact: true }).click();
  const tableRow = page.getByTestId("session-row").filter({ hasText: "gpt-5-codex" });
  await expect(tableRow).toContainText("消息正文、工具调用和格式统一在“查看详情”中展示");
  await expect(tableRow).not.toContainText("检查终端网络策略并给出修复建议");
  await expect(tableRow.getByRole("button", { name: "展开明文消息" })).toHaveCount(0);
  await expect(page.getByTestId("session-row").filter({ hasText: "gpt-5-codex" })).not.toContainText("异常");
  await page.getByTestId("sort-target").click();
  await expect(page.locator("th[aria-sort='ascending']")).toContainText("目标");
  await expect(page.getByTestId("session-pagination")).toContainText("第 1 / 1 页");
  await page.getByTestId("runtime-search").fill("openai");
  await expect(page.getByTestId("session-row")).toHaveCount(1);
  await expect(page.getByTestId("session-row").getByText("api.openai.com", { exact: true })).toBeVisible();
  await page.waitForTimeout(5500);
  await expect(page.getByTestId("runtime-search")).toHaveValue("openai");
  await expect(page.getByTestId("session-row")).toHaveCount(1);
  await expect(page.locator(".panel-loading")).toHaveCount(0);
  await page.getByTestId("runtime-search").fill("");
  page.once("dialog", dialog => void dialog.accept());
  await page.getByRole("button", { name: "断开" }).first().click();
  await expect(page.getByText("网络连接已断开")).toBeVisible();
});

test("DeepSeek web session paginates every message pair and decodes SSE formatting", async ({ page }) => {
  await page.goto("/advanced/network");
  await page.getByTestId("segment-sessions").click();
  const row = page.getByTestId("session-row").filter({ hasText: "chat.deepseek.com" });
  await expect(row).toHaveCount(1);
  await expect(row).toContainText("2 个请求 · 同智能体");
  await expect(row).toContainText("deepseek-chat");
  await row.getByRole("button", { name: "查看详情" }).click();

  const dialog = page.getByTestId("session-detail-dialog");
  await expect(dialog).toBeVisible();
  await expect(dialog.getByTestId("session-conversation-item")).toHaveCount(1);
  await expect(dialog.getByTestId("session-turn-list").getByRole("button")).toHaveCount(2);
  await expect(dialog).toContainText("第 2 / 2 轮");
  const pairs = dialog.getByTestId("ai-message-pair");
  await expect(pairs).toHaveCount(1);
  await expect(pairs).toContainText("继续解释");
  await expect(pairs).toContainText("第二轮回答。");
  await dialog.getByTestId("session-turn-list").getByRole("button", { name: /第 1 轮/ }).click();
  await expect(dialog).toContainText("第 1 / 2 轮");
  await expect(pairs).toContainText("第一条 DeepSeek 问题");
  await expect(pairs).toContainText("第一段答案。");
  const assistant = pairs.locator('[data-testid="ai-message-card"][data-message-kind="assistant"]');
  await assistant.getByTestId("ai-message-toggle").click();
  const formatted = await assistant.locator(".ai-message-text").textContent();
  expect(formatted).toBe("第一段答案。\n\n- 要点一\n- 要点二");
  await expect(dialog).not.toContainText("data:");
  await expect(dialog).not.toContainText("event:");

  await dialog.getByTestId("session-connection-details").locator("summary").click();
  await expect(dialog.getByTestId("session-connection-details")).toContainText("2 次网络连接");
});

test("network sessions without a conversation ID stay distinct inside one agent", async ({ page }) => {
  const started = new Date(Date.now() - 10_000).toISOString();
  const ended = new Date().toISOString();
  const independent = (id: string) => ({
    id,
    mode: "local_mitm",
    route: "local_ai_gateway",
    protocol: "https",
    state: "closed",
    source: "127.0.0.1:52000",
    destination: "api.deepseek.com:443",
    process: { pid: 42, name: "codex", executable: "/usr/bin/codex", app_id: "com.openai.codex" },
    method: "POST",
    host: "api.deepseek.com",
    path: "/responses",
    request_bytes: 100,
    response_bytes: 200,
    traffic_class: "ai",
    local_route: "local_ai_gateway",
    latency_ms: 10,
    started_at: started,
    updated_at: ended,
    duration_ms: 1000,
  });
  await page.route("**/api/sessions?*", route => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({
      items: [independent("independent-one"), independent("independent-two")],
      total: 2,
      page: 1,
      page_size: 10,
      pages: 1,
    }),
  }));
  await page.goto("/advanced/network");
  await page.getByTestId("segment-sessions").click();
  await expect(page.getByTestId("session-row")).toHaveCount(1);
  const row = page.getByTestId("session-row").first();
  await expect(row).toContainText("2 个请求 · 同智能体");
  await expect(row).not.toContainText("同一对话");
  await expect(page.getByTestId("session-pagination")).toContainText("共 1 条记录");
  await row.getByRole("button", { name: "查看详情" }).click();
  await expect(page.getByTestId("session-detail-dialog").getByTestId("session-conversation-item")).toHaveCount(2);
});

test("proxy policy simulation and mutations work", async ({ page }) => {
  const response = await page.request.get("http://127.0.0.1:18091/api/snapshot");
  const snapshot = await response.json();
  let claudeProtected = false;
  let proxyEnabled = true;
  await page.route("**/api/snapshot", route => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({
      ...snapshot,
      guard: { ...snapshot.guard, proxy_enabled: proxyEnabled },
      processes: snapshot.processes.map((process: { policy_id?: string }) =>
        process.policy_id === "app-claude"
          ? { ...process, running: true, proxy_enabled: claudeProtected, status: claudeProtected ? "proxied" : "unproxied" }
          : process),
      assets: snapshot.assets.map((asset: { policy_id?: string }) =>
        asset.policy_id === "app-claude"
          ? { ...asset, running: true, proxy_enabled: claudeProtected, status: claudeProtected ? "proxied" : "unproxied" }
          : asset),
    }),
  }));
  await page.route("**/api/processes/app-claude", route => {
    if (route.request().method() === "PUT") {
      const body = route.request().postDataJSON() as { enabled?: boolean };
      claudeProtected = body.enabled === true;
      return route.fulfill({ status: 200, contentType: "application/json", body: "{}" });
    }
    return route.continue();
  });
  await page.route("**/api/proxy", route => {
    if (route.request().method() === "PUT") {
      const body = route.request().postDataJSON() as { enabled?: boolean };
      proxyEnabled = body.enabled === true;
      return route.fulfill({ status: 200, contentType: "application/json", body: "{}" });
    }
    return route.continue();
  });

  await page.goto("/advanced/policy");
  await expect(page.getByRole("heading", { name: "保护设置" })).toBeVisible();
  await expect(page.locator(".policy-boundary-note")).toHaveCount(0);
  await expect(page.getByText(/网络层接管全部业务 TCP/)).toHaveCount(0);
  await expect(page.getByTestId("quick-protect")).toContainText("有应用需要恢复保护");
  await page.getByTestId("quick-protect-button").click();
  await expect(page.getByText(/保护已开启：1 个应用/)).toBeVisible();
  await expect(page.getByTestId("quick-protect")).toContainText("正在使用的 AI 已全部保护");
  await expect(page.locator(".policy-gate")).toHaveCount(0);
  await page.getByTestId("advanced-policy-summary").click();
  await expect(page.getByTestId("policy-process-pagination")).toContainText("第 1 / 3 页");
  await page.getByLabel("搜索应用").fill("Claude");
  await expect(page.getByTestId("policy-process-pagination")).toContainText("第 1 / 1 页");
  await page.getByLabel("搜索应用").fill("");
  await page.getByLabel("应用排序").selectOption("flows:desc");
  await expect(page.locator(".policy-columns .policy-list").first().locator(".policy-row").first()).toContainText("Codex");
  await page.getByLabel("应用排序").selectOption("name:asc");
  await page.getByLabel("搜索网站").fill("anthropic");
  await expect(page.getByTestId("domain-row")).toHaveCount(1);
  await expect(page.getByTestId("domain-pagination")).toContainText("第 1 / 1 页");
  await page.getByLabel("搜索网站").fill("");
  await page.getByLabel("网站排序").selectOption("flows:desc");
  await expect(page.getByTestId("domain-row").first()).toContainText("fixture-10.example");
  await page.getByLabel("网站排序").selectOption("pattern:asc");
  await expect(page.getByTestId("domain-switch-api.openai.com-control")).toHaveCount(0);
  await expect(page.getByTestId("new-domain-input")).toHaveCount(0);
  await page.getByTestId("domain-pagination").getByRole("button", { name: "下一页" }).click();
  await expect(page.getByTestId("domain-pagination")).toContainText("第 2 / 2 页");
  await page.getByTestId("domain-pagination").getByRole("button", { name: "首页" }).click();
  await expect(page.getByTestId("domain-pagination")).toContainText("第 1 / 2 页");

  await page.getByLabel("检查应用").selectOption("app-codex");
  await expect(page.getByTestId("simulation-result")).toContainText("纳入本机审核");

  await page.getByTestId("global-proxy-toggle").click();
  await expect(page.getByText("本机保护已暂停")).toBeVisible();
  await expect(page.getByTestId("global-proxy-toggle")).toContainText("恢复保护");
  await page.getByTestId("global-proxy-toggle").click();
  await expect(page.getByText("本机保护已恢复")).toBeVisible();
  await page.getByTestId("reproxy-existing").click();
  await expect(page.getByText("已重新检查 3 条现有连接，共检查 12 条")).toBeVisible();

  const claudePolicy = page.getByTestId("policy-process-app-claude");
  await expect(claudePolicy).toBeChecked();
  await page.getByTestId("policy-process-app-claude-control").click();
  await expect(claudePolicy).not.toBeChecked();
  await page.getByTestId("policy-process-app-claude-control").click();
  await expect(claudePolicy).toBeChecked();

  await page.getByRole("button", { name: "重新检查", exact: true }).click();
  await expect(page.getByText("管理平台连接正常")).toBeVisible();
});

test("missing Guard provides a recoverable disconnected state", async ({ page }) => {
  await page.route("**/api/snapshot", route => route.abort("connectionrefused"));
  await page.goto("/");
  await expect(page.getByTestId("disconnected-state")).toBeVisible();
  await expect(page.getByRole("heading", { name: "暂时无法确认保护状态" })).toBeVisible();
  await expect(page.getByRole("button", { name: "重新确认" })).toBeVisible();
});

test("standalone mode stays protected without management credentials", async ({ page, request }) => {
  const response = await request.get("http://127.0.0.1:18091/api/snapshot");
  const snapshot = await response.json();
  snapshot.gateway = { configured: false, error: "management credentials are unavailable" };
  snapshot.heartbeat = { healthy: false, latency_ms: 0, consecutive_failures: 0 };
  snapshot.guard.ready = true;
  snapshot.adr = {
    collector: "adr",
    platform: "linux",
    enabled: false,
    state: "disabled",
    running: false,
    batch_duration_ms: 3000,
    batches: 0,
    uploaded_batches: 0,
    last_event_count: 0,
    last_compressed_bytes: 0,
    collector_binary_available: true,
    collector_config_available: true,
    selected_processes: 0
  };
  await page.route("**/api/snapshot", route => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(snapshot) }));
  await page.goto("/");
  await expect(page.locator(".consumer-status-pill")).not.toContainText("状态待确认");
  await expect(page.getByTestId("page-home")).toHaveClass(/consumer-state-good/);
  await expect(page.getByTestId("protection-summary")).toContainText("保护正在运行");
  await expect(page.getByTestId("protection-summary")).toContainText("仅保存在这台设备");
  await expect(page.getByTestId("platform-connection-banner")).toHaveCount(0);
  const isMacOS = await page.evaluate(() => /Mac/i.test(navigator.platform || navigator.userAgent));
  if (!isMacOS) {
    await page.goto("/advanced/diagnostics");
    await expect(page.getByTestId("adr-toggle")).toBeDisabled();
    await expect(page.getByTestId("adr-toggle")).toHaveText("连接管理平台后启用");
    await expect(page.getByTestId("adr-diagnostics")).toContainText("独立模式下保持关闭");
  }
});

test("an AI host shows its installed plugins and skills with separate counts", async ({ page }) => {
  await page.route("**/api/snapshot", async route => {
    const response = await route.fetch();
    const snapshot = await response.json();
    const codex = snapshot.assets.find((asset: { id: string }) => asset.id === "asset-codex");
    codex.display_name = "ChatGPT Desktop";
    codex.skill_count = 18;
    codex.skills = Array.from({ length: 18 }, (_, index) => ({
      name: `skill-${index + 1}`,
      tools: ["shell"],
      file_path: `~/.codex/skills/skill-${index + 1}/SKILL.md`,
    }));
    snapshot.skill_scan.items = codex.skills.map((skill: { name: string; file_path: string }, index: number) => ({
      skill_id: `skill-${index + 1}`,
      path: skill.file_path,
      status: index === 0 ? "completed" : "unscanned",
      risk_level: index === 0 ? "high" : undefined,
      risk_score: index === 0 ? 92 : 0,
      summary: index === 0 ? "技能可运行本机命令并读取工作区之外的文件，需要确认来源和用途。" : undefined,
      updated_at: codex.last_seen,
    }));
    snapshot.skill_scan.scanned = 1;
    snapshot.skill_scan.pending = snapshot.skill_scan.items.length - 1;
    snapshot.assets.push({
      id: "plugin-documents",
      name: "artifact:plugin:documents",
      display_name: "documents",
      confidence: "confirmed",
      asset_type: "artifact",
      category: "ai_plugin",
      asset_class: "ai_artifact",
      identity: "artifact|plugin|codex-documents",
      install_path: "~/.codex/plugins/cache/openai-primary-runtime/documents/26.1119.11507",
      details: { artifact_kind: "plugin", client: "Codex" },
      skill_count: 0,
      skills: [],
      running: false,
      proxy_manageable: false,
      proxy_enabled: false,
      status: "unavailable",
      last_seen: codex.last_seen,
    });
    await route.fulfill({ response, json: snapshot });
  });

  await page.goto("/apps");
  await page.getByRole("button", { name: /ChatGPT Desktop/ }).click();
  await expect(page.getByTestId("app-detail")).toContainText("1 个插件 · 18 个技能");
  await expect(page.getByTestId("app-detail")).toContainText("需要确认");
  await expect(page.getByTestId("app-detail")).toContainText("高风险");
  await expect(page.getByTestId("app-detail")).toContainText("技能可运行本机命令并读取工作区之外的文件");
  await expect(page.getByTestId("app-detail")).toContainText("documents");
  await expect(page.getByTestId("app-detail")).toContainText("插件 · 来自 Codex");
  await expect(page.getByTestId("app-detail")).toContainText("skill-18");
});

test("dialogs trap focus and ARIA tabs support arrow, Home, and End keys", async ({ page }) => {
  await page.goto("/advanced/network");
  await page.getByTestId("segment-sessions").click();
  const trigger = page.getByTestId("session-row").first().getByRole("button", { name: "查看详情" });
  await trigger.click();
  const dialog = page.getByTestId("session-detail-dialog");
  await expect(dialog).toBeVisible();
  await expect.poll(() => dialog.evaluate(element => element.contains(document.activeElement))).toBe(true);
  for (let index = 0; index < 8; index += 1) {
    await page.keyboard.press("Tab");
    expect(await dialog.evaluate(element => element.contains(document.activeElement))).toBe(true);
  }
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  await expect(trigger).toBeFocused();

  await page.goto("/apps");
  const overview = page.getByTestId("app-detail-tab-overview");
  const history = page.getByTestId("app-detail-tab-history");
  await overview.focus();
  await page.keyboard.press("ArrowRight");
  await expect(history).toHaveAttribute("aria-selected", "true");
  await expect(history).toBeFocused();
  await expect(history).toHaveAttribute("tabindex", "0");
  await expect(overview).toHaveAttribute("tabindex", "-1");
  await page.keyboard.press("Home");
  await expect(overview).toHaveAttribute("aria-selected", "true");

  await page.goto("/security");
  const all = page.getByRole("tab", { name: /全部结果/ });
  await all.focus();
  await page.keyboard.press("End");
  await expect(page.getByRole("tab", { name: /综合分析/ })).toHaveAttribute("aria-selected", "true");
});

test("compact window keeps primary navigation and actions usable", async ({ page }) => {
  await page.setViewportSize({ width: 1000, height: 720 });
  await page.goto("/");
  await expect(page.getByTestId("nav-apps")).toHaveAccessibleName("我的 AI 应用");
  await expect(page.locator(".brand")).toHaveAccessibleName("返回 AgenticGuard 首页");
  await expect(page.getByTestId("nav-home")).toBeVisible();
  await expect(page.getByRole("heading", { name: "本机 AI 安全状态" })).toBeVisible();
  await page.getByTestId("nav-apps").click();
  await expect(page.getByRole("heading", { name: "默认保护识别到的 AI 应用" })).toBeVisible();
  await expect(page.getByTestId("app-detail")).toBeVisible();
});

test("normalized asset state keeps overview, policy, and diagnostics consistent", async ({ page }) => {
  let globallyPaused = false;
  await page.route("**/api/snapshot", async route => {
    const response = await route.fetch();
    const snapshot = await response.json();
    snapshot.gateway.configured = false;
    snapshot.heartbeat.healthy = false;
    snapshot.heartbeat.consecutive_failures = 0;
    snapshot.processes = snapshot.processes.map((process: Record<string, unknown>) => {
      const { running: _running, ...rest } = process;
      return rest;
    });
    snapshot.assets = snapshot.assets.map((asset: Record<string, unknown>) => (
      asset.policy_id === "app-codex" || asset.policy_id === "app-cursor"
        ? {
            ...asset,
            running: true,
            proxy_enabled: true,
            proxy_manageable: true,
          }
        : asset
    ));
    if (globallyPaused) snapshot.guard.proxy_enabled = false;
    snapshot.asset_scan.last_mode = "process-user";
    snapshot.asset_scan.next_delay_ms = 0;
    await route.fulfill({ response, json: snapshot });
  });

  await page.goto("/advanced/overview");
  await expect(page.getByTestId("protection-summary")).toContainText("独立保护运行中");
  await expect(page.getByTestId("protection-summary").getByRole("button")).toHaveText("管理保护");

  await page.getByTestId("nav-policy").click();
  await expect(page.getByTestId("quick-protect")).toContainText("2 个应用正在受保护");
  await expect(page.getByTestId("quick-protect")).toContainText("1 个应用暂停了检查");

  globallyPaused = true;
  await page.evaluate(() => window.dispatchEvent(new Event("agenticguard:refresh")));
  await expect(page.getByTestId("quick-protect")).toHaveAttribute("data-state", "paused");
  await expect(page.getByTestId("quick-protect")).toContainText("保护已暂停");
  await expect(page.getByTestId("quick-protect")).not.toContainText("正在使用的 AI 已全部保护");
  await expect(page.getByTestId("quick-protect")).not.toContainText("保护已就绪");
  globallyPaused = false;

  await page.getByTestId("nav-diagnostics").click();
  await expect(page.getByTestId("page-diagnostics")).toContainText("未配置");
  await expect(page.getByTestId("page-diagnostics")).toContainText("独立模式，本地保护保持运行");
  await expect(page.getByTestId("network-interception-diagnostics")).toContainText("网络级 TCP 接管正常运行");
  await expect(page.getByTestId("page-diagnostics")).toContainText("快速检查");
  await expect(page.getByTestId("page-diagnostics")).toContainText("由桌面应用按需刷新");
});

test("advanced alert management provides list, pagination, search, and filters", async ({ page }) => {
  await resetMockGuard();
  await page.route("**/api/snapshot", async route => {
    const response = await route.fetch();
    const snapshot = await response.json();
    snapshot.sessions = [];
    snapshot.platform_audit = { ...(snapshot.platform_audit || {}), items: [] };
    snapshot.skill_scan.items = Array.from({ length: 15 }, (_, index) => {
      const number = index + 1;
      return {
        skill_id: `alert-skill-${number}`,
        path: `~/.codex/skills/alert-skill-${number}/SKILL.md`,
        status: number > 12 ? "error" : "completed",
        risk_level: number > 12 ? "" : number % 2 ? "high" : "medium",
        risk_score: number > 12 ? 0 : 70,
        summary: number > 12 ? "技能扫描未完成" : "技能可运行本机命令并访问外部网络。",
        error: number > 12 ? "scan failed" : "",
        updated_at: new Date(Date.now() - number * 60_000).toISOString(),
      };
    });
    snapshot.skill_scan.total = 15;
    snapshot.skill_scan.scanned = 12;
    snapshot.skill_scan.partial = 0;
    snapshot.skill_scan.pending = 0;
    snapshot.skill_scan.errors = 3;
    snapshot.skill_scan.too_large = 0;
    snapshot.skill_scan.auto_scan = true;
    await route.fulfill({ response, json: snapshot });
  });

  await page.goto("/advanced/alerts");
  await expect(page.getByRole("heading", { name: "告警管理", exact: true })).toBeVisible();
  await expect(page.getByTestId("alert-management-result-count")).toHaveText("共 15 条");
  await expect(page.getByTestId("alert-management-row")).toHaveCount(10);
  const pagination = page.getByTestId("alert-management-pagination");
  await expect(pagination).toContainText("共 15 条");
  await expect(pagination).toContainText("第 1 / 2 页");

  await pagination.getByRole("button", { name: "下一页" }).click();
  await expect(pagination).toContainText("第 2 / 2 页");
  await expect(page.getByTestId("alert-management-row")).toHaveCount(5);

  const search = page.getByTestId("alert-management-search");
  await search.fill("alert-skill-11");
  await expect(page.getByTestId("alert-management-result-count")).toHaveText("筛选后 1 / 15 条");
  await expect(page.getByTestId("alert-management-row")).toHaveCount(1);
  await search.fill("");
  await expect(page.getByTestId("alert-management-row")).toHaveCount(10);

  await page.getByTestId("alert-management-status-filter").selectOption("incomplete");
  await expect(page.getByTestId("alert-management-result-count")).toHaveText("筛选后 3 / 15 条");
  await expect(page.getByTestId("alert-management-row")).toHaveCount(3);
  await page.getByTestId("alert-management-source-filter").selectOption("regex");
  await expect(page.getByTestId("alert-management-empty")).toContainText("没有符合搜索或筛选条件的告警");
  await page.getByTestId("alert-management-clear-filters").click();
  await expect(page.getByTestId("alert-management-result-count")).toHaveText("共 15 条");

  await page.getByTestId("alert-management-row-toggle").first().click();
  await expect(page.getByTestId("alert-management-detail")).toContainText("可核验证据");
  await page.setViewportSize({ width: 760, height: 900 });
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
});

test("active AI details refresh to completion and paginate large message sets", async ({ page, request }) => {
  await request.post("http://127.0.0.1:18091/__test/session-response", {
    data: { id: "session-active-1", complete: false },
  });
  let responseComplete = false;
  let delayedHistoryReleased = false;
  await page.route("**/api/sessions/session-active-1/history?*", async route => {
    const url = new URL(route.request().url());
    if (url.searchParams.get("preferred") === "response") {
      await route.continue();
      return;
    }
    // Capture the in-progress response before completion, but deliver it
    // after the dialog has switched to its completed snapshot. An older
    // request finishing late must not overwrite newer completed history.
    const response = await route.fetch();
    await new Promise(resolve => setTimeout(resolve, 4000));
    delayedHistoryReleased = true;
    await route.fulfill({ response });
  });
  await page.route(url => (
    url.pathname === "/api/sessions/session-active-1/ai-content" &&
    url.searchParams.get("direction") === "timeline"
  ), async route => {
    const url = new URL(route.request().url());
    const pageNumber = Math.max(1, Number(url.searchParams.get("page") || 1));
    const pageSize = Math.max(1, Number(url.searchParams.get("page_size") || 20));
    const messages = Array.from({ length: 45 }, (_, index) => ({
      role: "user",
      content: `分页消息 ${index + 1}`,
    }));
    const fullTimeline = responseComplete
      ? [...messages, { role: "assistant", content: "合并后的模型响应" }]
      : messages;
    const items = fullTimeline.slice((pageNumber - 1) * pageSize, pageNumber * pageSize);
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        session_id: "session-active-1",
        direction: "timeline",
        model: "gpt-5-codex",
        format: "timeline",
        messages: items,
        tools: ["read_policy"],
        page: pageNumber,
        page_size: pageSize,
        total: fullTimeline.length,
        pages: Math.ceil(fullTimeline.length / pageSize),
        request_total: messages.length,
        response_total: responseComplete ? 1 : 0,
      }),
    });
  });

  await page.goto("/advanced/network");
  await page.getByTestId("segment-sessions").click();
  await page.getByTestId("session-row").filter({ hasText: "gpt-5-codex" }).getByRole("button", { name: "查看详情" }).click();
  const dialog = page.getByTestId("session-detail-dialog");
  await expect(dialog).toContainText("45 条请求上下文");
  await expect(dialog).toContainText("模型响应生成中");
  await expect(dialog.getByTestId("detail-ai-timeline-pagination")).toContainText("第 1 / 3 页");
  await expect(dialog.getByTestId("detail-ai-timeline")).toContainText("分页消息 1");
  await dialog.getByTestId("detail-ai-timeline-pagination").getByRole("button", { name: "下一页" }).click();
  await expect(dialog.getByTestId("detail-ai-timeline")).toContainText("分页消息 21");
  await expect(dialog.getByTestId("detail-ai-timeline")).not.toContainText("分页消息 1");

  responseComplete = true;
  await request.post("http://127.0.0.1:18091/__test/session-response", {
    data: { id: "session-active-1", complete: true },
  });
  await expect(dialog).toContainText("1 条模型响应", { timeout: 12000 });
  await expect.poll(() => delayedHistoryReleased, { timeout: 8000 }).toBe(true);
  await page.waitForTimeout(500);
  await expect(dialog).toContainText("1 条模型响应");
  await dialog.getByTestId("detail-ai-timeline-pagination").getByRole("button", { name: "末页" }).click();
  await expect(dialog.getByTestId("detail-ai-timeline")).toContainText("合并后的模型响应");
});

test("macOS scans accessible assets before Full Disk Access and expands after approval", async ({ page }) => {
  await page.addInitScript(() => {
    let userScanCalls = 0;
    let pending = true;
    const tauri = {
      invoke: async (command: string, args?: { path?: string; method?: string; mode?: string }) => {
        if (command === "macos_access_state") return { supported: true, pending, deferScan: false };
        if (command === "open_full_disk_access_settings") return undefined;
        if (command === "complete_macos_access_onboarding") {
          pending = false;
          return undefined;
        }
        if (command === "run_user_asset_scan") {
          userScanCalls += 1;
          (window as typeof window & { __agenticguardUserScanCalls?: number })
            .__agenticguardUserScanCalls = userScanCalls;
          return JSON.stringify({
            assets: [],
            report: { coverage: { complete: true } },
            scanned_at: new Date().toISOString(),
            duration_ms: 1,
          });
        }
        if (command === "guard_request" && args?.path) {
          if (args.path === "/api/assets/inventory") {
            return { status: 200, body: JSON.stringify({ status: "ok", user_scan_calls: userScanCalls }) };
          }
          const response = await fetch(args.path, { method: args.method || "GET" });
          return { status: response.status, body: await response.text() };
        }
        throw new Error(`unexpected Tauri command: ${command}`);
      },
    };
    (window as typeof window & { __TAURI_INTERNALS__: typeof tauri }).__TAURI_INTERNALS__ = tauri;
  });

  await page.goto("/");
  await expect(page.getByRole("heading", { name: "本机 AI 安全状态" })).toBeVisible();
  const dialog = page.getByTestId("macos-access-dialog");
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText("标准目录扫描和网络保护不会因此暂停");
  await page.waitForTimeout(2200);
  const partialScanCalls = await page.evaluate(
    () => (window as typeof window & { __agenticguardUserScanCalls?: number }).__agenticguardUserScanCalls ?? 0,
  );
  expect(partialScanCalls).toBeGreaterThan(0);
  await dialog.getByRole("button", { name: "打开系统设置" }).click();
  await dialog.getByRole("button", { name: "我已完成授权" }).click();
  await expect(dialog).toHaveCount(0);
  await page.waitForTimeout(2200);
  const fullScanCalls = await page.evaluate(
    () => (window as typeof window & { __agenticguardUserScanCalls?: number }).__agenticguardUserScanCalls ?? 0,
  );
  expect(fullScanCalls).toBeGreaterThan(partialScanCalls);
});

test("installer-launched Desktop waits for explicit Full Disk Access authorization before scanning", async ({ page }) => {
  await page.addInitScript(() => {
    let installerScanModes: string[] = [];
    const tauri = {
      invoke: async (command: string, args?: { path?: string; method?: string; mode?: string }) => {
        if (command === "macos_access_state") return { supported: true, pending: true, deferScan: true };
        if (command === "open_full_disk_access_settings") return undefined;
        if (command === "complete_macos_access_onboarding") return undefined;
        if (command === "run_user_asset_scan") {
          installerScanModes.push(args?.mode || "full");
          (window as typeof window & { __agenticguardInstallerScanModes?: string[] })
            .__agenticguardInstallerScanModes = [...installerScanModes];
          return JSON.stringify({ assets: [], report: { coverage: { complete: true } } });
        }
        if (command === "guard_request" && args?.path === "/api/assets/inventory") {
          return { status: 200, body: "{}" };
        }
        if (command === "guard_request") {
          const response = await fetch(args?.path || "/api/snapshot", { method: args?.method || "GET" });
          return { status: response.status, body: await response.text() };
        }
        throw new Error(`unexpected Tauri command: ${command}`);
      },
    };
    (window as typeof window & { __TAURI_INTERNALS__: typeof tauri }).__TAURI_INTERNALS__ = tauri;
  });

  await page.goto("/");
  const dialog = page.getByTestId("macos-access-dialog");
  await expect(dialog).toBeVisible();
  await page.waitForTimeout(2300);
  expect(await page.evaluate(
    () => (window as typeof window & { __agenticguardInstallerScanModes?: string[] }).__agenticguardInstallerScanModes || [],
  )).toEqual([]);
  await dialog.getByRole("button", { name: "我已完成授权" }).click();
  await expect.poll(() => page.evaluate(
    () => (window as typeof window & { __agenticguardInstallerScanModes?: string[] }).__agenticguardInstallerScanModes || [],
  )).toEqual(["processes", "full"]);
  await expect(dialog).toHaveCount(0);
});

test("local conversation changes trigger one debounced lightweight scan", async ({ page }) => {
  await page.addInitScript(() => {
    let watchToken = "v1";
    const scanModes: string[] = [];
    (window as typeof window & { __agenticguardSetWatchToken?: (value: string) => void })
      .__agenticguardSetWatchToken = value => { watchToken = value; };
    const tauri = {
      invoke: async (command: string, args?: { path?: string; method?: string; mode?: string }) => {
        if (command === "macos_access_state") return { supported: true, pending: false, deferScan: false };
        if (command === "local_conversation_watch_state") return watchToken;
        if (command === "run_user_asset_scan") {
          scanModes.push(args?.mode || "full");
          (window as typeof window & { __agenticguardWatchScanModes?: string[] })
            .__agenticguardWatchScanModes = [...scanModes];
          return JSON.stringify({ assets: [], report: { coverage: { complete: false } } });
        }
        if (command === "guard_request" && args?.path === "/api/assets/inventory") {
          return { status: 200, body: "{}" };
        }
        if (command === "guard_request") {
          const response = await fetch(args?.path || "/api/snapshot", { method: args?.method || "GET" });
          return { status: response.status, body: await response.text() };
        }
        throw new Error(`unexpected Tauri command: ${command}`);
      },
    };
    (window as typeof window & { __TAURI_INTERNALS__: typeof tauri }).__TAURI_INTERNALS__ = tauri;
  });

  await page.goto("/");
  await expect.poll(() => page.evaluate(
    () => (window as typeof window & { __agenticguardWatchScanModes?: string[] }).__agenticguardWatchScanModes || [],
  )).toEqual(["processes", "full"]);
  await page.evaluate(() => {
    (window as typeof window & { __agenticguardSetWatchToken: (value: string) => void })
      .__agenticguardSetWatchToken("v2");
  });
  await expect.poll(() => page.evaluate(
    () => (window as typeof window & { __agenticguardWatchScanModes?: string[] }).__agenticguardWatchScanModes || [],
  ), { timeout: 14_000 }).toEqual(["processes", "full", "processes"]);
});

test("non-macOS desktops leave asset scanning to the privileged Guard", async ({ page }) => {
  await page.addInitScript(() => {
    let userScanCalls = 0;
    const tauri = {
      invoke: async (command: string, args?: { path?: string; method?: string }) => {
        if (command === "macos_access_state") return { supported: false, pending: false, deferScan: false };
        if (command === "run_user_asset_scan") {
          userScanCalls += 1;
          (window as typeof window & { __nonMacUserScanCalls?: number }).__nonMacUserScanCalls = userScanCalls;
          throw new Error("non-macOS Desktop must not run the macOS user scan command");
        }
        if (command === "guard_request") {
          const response = await fetch(args?.path || "/api/snapshot", { method: args?.method || "GET" });
          return { status: response.status, body: await response.text() };
        }
        throw new Error(`unexpected Tauri command: ${command}`);
      },
    };
    (window as typeof window & { __TAURI_INTERNALS__: typeof tauri }).__TAURI_INTERNALS__ = tauri;
  });

  await page.goto("/");
  await expect(page.getByRole("heading", { name: "本机 AI 安全状态" })).toBeVisible();
  await page.waitForTimeout(2300);
  expect(await page.evaluate(
    () => (window as typeof window & { __nonMacUserScanCalls?: number }).__nonMacUserScanCalls ?? 0,
  )).toBe(0);
  await expect(page.getByTestId("macos-access-dialog")).toHaveCount(0);
});
