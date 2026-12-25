import { expect, test } from "@playwright/test";
import path from "node:path";
import { protocolOnlyTimelinePage } from "./protocolFixture";

const output = path.join(process.cwd(), "test-results", "desktop-visuals");

test.beforeEach(async ({ page }) => {
  // Screenshots must show settled UI rather than a 120ms navigation color
  // transition captured halfway through.
  await page.emulateMedia({ reducedMotion: "reduce" });
});

test("capture primary desktop surfaces for visual review", async ({ page, request }) => {
  await request.post("http://127.0.0.1:18091/__test/reset");
  await page.addInitScript(() => {
    window.__AGENTICGUARD_UI_TOKEN__ = "e2e-local-token";
  });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "本机 AI 安全状态" })).toBeVisible();
  if (await page.locator("html").getAttribute("data-theme") !== "light") {
    await page.getByRole("button", { name: "切换明暗主题" }).click();
  }
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await page.screenshot({ path: path.join(output, "consumer-home.png"), fullPage: true });
  await page.getByTestId("home-ai-traffic-chart").scrollIntoViewIfNeeded();
  await page.screenshot({ path: path.join(output, "consumer-home-usage.png") });

  await page.getByTestId("nav-security").click();
  await expect(page.getByRole("heading", { name: "看看 AI 接触的内容有没有风险" })).toBeVisible();
  await page.screenshot({ path: path.join(output, "consumer-security.png"), fullPage: true });

  await page.getByTestId("nav-apps").click();
  await expect(page.getByRole("heading", { name: "默认保护识别到的 AI 应用" })).toBeVisible();
  await page.screenshot({ path: path.join(output, "consumer-apps.png"), fullPage: true });
  await page.getByRole("button", { name: /Claude Desktop/ }).click();
  await expect(page.getByTestId("app-protection-map")).toContainText("暂未检查");
  await page.screenshot({ path: path.join(output, "consumer-apps-unprotected.png") });
  await page.getByRole("button", { name: /Codex.*正在使用/ }).click();

  await page.getByTestId("nav-activity").click();
  await expect(page.getByRole("heading", { name: "AI 最近在做什么" })).toBeVisible();
  await page.screenshot({ path: path.join(output, "consumer-activity-top.png"), fullPage: true });
  await page.getByRole("button", { name: /需留意/ }).click();
  await page.getByTestId("activity-row").first().getByRole("button", { name: "查看证据" }).click();
  await page.screenshot({ path: path.join(output, "consumer-activity-evidence.png"), fullPage: true });

  await page.goto("/advanced/overview");
  await expect(page.getByRole("heading", { name: "AI 使用安全概览" })).toBeVisible();
  await page.screenshot({ path: path.join(output, "overview.png"), fullPage: true });

  await page.getByTestId("nav-alerts").click();
  await expect(page.getByRole("heading", { name: "告警管理", exact: true })).toBeVisible();
  await page.screenshot({ path: path.join(output, "alerts-management.png"), fullPage: true });

  await page.getByTestId("nav-policy").click();
  await expect(page.getByRole("heading", { name: "保护设置" })).toBeVisible();
  await page.screenshot({ path: path.join(output, "policy.png"), fullPage: true });

  await page.getByTestId("nav-runtime").click();
  await expect(page.getByRole("heading", { name: "AI 连接与进程" })).toBeVisible();
  await page.getByTestId("session-row").filter({ hasText: "gpt-5-codex" }).getByRole("button", { name: "查看详情" }).click();
  await expect(page.getByTestId("session-detail-dialog")).toBeVisible();
  await page.screenshot({ path: path.join(output, "session-detail.png"), fullPage: true });
  const protocolSummary = page.getByTestId("session-detail-dialog").getByTestId("ai-protocol-summary");
  await expect(protocolSummary).toBeVisible();
  await protocolSummary.scrollIntoViewIfNeeded();
  await page.screenshot({ path: path.join(output, "session-protocol.png"), fullPage: true });
  await page.getByTestId("session-detail-dialog").getByRole("button", { name: "关闭", exact: true }).click();

  await page.getByTestId("nav-diagnostics").click();
  await expect(page.getByTestId("network-interception-diagnostics")).toBeVisible();
  await page.screenshot({ path: path.join(output, "diagnostics.png"), fullPage: true });

  await page.goto("/");
  await expect(page.getByRole("heading", { name: "本机 AI 安全状态" })).toBeVisible();
  await page.getByRole("button", { name: "切换明暗主题" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.screenshot({ path: path.join(output, "consumer-home-dark.png"), fullPage: true });
  await page.getByTestId("nav-apps").click();
  await expect(page.getByRole("heading", { name: "默认保护识别到的 AI 应用" })).toBeVisible();
  await page.screenshot({ path: path.join(output, "consumer-apps-dark.png"), fullPage: true });
});

test("capture security search, filtering, and pagination at desktop and compact widths", async ({ page, request }) => {
  await request.post("http://127.0.0.1:18091/__test/reset");
  await page.addInitScript(() => {
    window.__AGENTICGUARD_UI_TOKEN__ = "e2e-local-token";
  });

  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/security");
  await expect(page.getByTestId("security-list-toolbar")).toBeVisible();
  await page.getByTestId("security-list-toolbar").scrollIntoViewIfNeeded();
  await page.screenshot({ path: path.join(output, "security-controls.png") });
  await page.getByTestId("security-pagination").scrollIntoViewIfNeeded();
  await page.screenshot({ path: path.join(output, "security-pagination.png") });
  await page.getByTestId("security-search").fill("不存在的安全线索");
  await expect(page.getByTestId("security-empty")).toContainText("没有符合搜索或筛选条件的线索");
  await page.getByTestId("security-empty").scrollIntoViewIfNeeded();
  await page.screenshot({ path: path.join(output, "security-empty-search.png") });

  await page.getByTestId("security-search").fill("");
  await page.getByRole("button", { name: "切换明暗主题" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.getByTestId("security-list-toolbar").scrollIntoViewIfNeeded();
  await page.screenshot({ path: path.join(output, "security-controls-dark.png") });
  await page.getByRole("button", { name: "切换明暗主题" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");

  await page.setViewportSize({ width: 760, height: 900 });
  await page.getByTestId("security-list-toolbar").scrollIntoViewIfNeeded();
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  await page.screenshot({ path: path.join(output, "security-controls-compact.png") });
  await page.getByTestId("security-pagination").scrollIntoViewIfNeeded();
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  await page.screenshot({ path: path.join(output, "security-pagination-compact.png") });
});

test("capture grouped recent activity at desktop and compact widths", async ({ page, request }) => {
  const response = await request.get("http://127.0.0.1:18091/api/snapshot");
  const snapshot = await response.json();
  const now = Date.now();
  const repeated = Array.from({ length: 5 }, (_, index) => ({
    id: `visual-protected-${index + 1}`,
    mode: "local_mitm",
    route: "gateway",
    local_route: "local_ai_gateway",
    protocol: "tcp",
    state: "closed",
    traffic_class: "ai",
    process: { name: "Codex", executable: "/Applications/Codex.app/Contents/MacOS/Codex" },
    host: "api.deepseek.com",
    destination: "api.deepseek.com:443",
    started_at: new Date(now - (index + 1) * 20_000 - 1_000).toISOString(),
    updated_at: new Date(now - (index + 1) * 20_000).toISOString(),
  }));
  snapshot.sessions = [
    ...repeated,
    {
      ...repeated[0],
      id: "visual-blocked",
      route: "blocked",
      local_route: "blocked",
      updated_at: new Date(now - 35_000).toISOString(),
    },
    {
      ...repeated[0],
      id: "visual-unreviewed",
      route: "local_direct",
      local_route: "local_direct",
      updated_at: new Date(now - 50_000).toISOString(),
    },
  ];
  await page.route("**/api/snapshot", route => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify(snapshot),
  }));

  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/activity");
  if (await page.locator("html").getAttribute("data-theme") !== "dark") {
    await page.getByRole("button", { name: "切换明暗主题" }).click();
  }
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.getByRole("heading", { name: "同类连接合并，异常逐条保留" }).scrollIntoViewIfNeeded();
  await expect(page.getByTestId("activity-row")).toHaveCount(3);
  await page.screenshot({ path: path.join(output, "activity-grouped.png") });
  const groupedRow = page.getByTestId("activity-row").filter({ hasText: "5 次连接" });
  await groupedRow.getByRole("button", { name: "查看证据" }).click();
  await groupedRow.getByTestId("activity-group-members").scrollIntoViewIfNeeded();
  await page.screenshot({ path: path.join(output, "activity-grouped-expanded.png") });

  await groupedRow.getByRole("button", { name: "收起证据" }).click();
  await page.setViewportSize({ width: 760, height: 900 });
  await page.getByRole("heading", { name: "同类连接合并，异常逐条保留" }).scrollIntoViewIfNeeded();
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  await page.screenshot({ path: path.join(output, "activity-grouped-compact.png") });
});

test("capture compact desktop layout without horizontal overflow", async ({ page, request }) => {
  await request.post("http://127.0.0.1:18091/__test/reset");
  await page.addInitScript(() => {
    window.__AGENTICGUARD_UI_TOKEN__ = "e2e-local-token";
  });
  await page.setViewportSize({ width: 760, height: 900 });
  for (const [route, heading, name] of [
    ["/", "本机 AI 安全状态", "consumer-home-compact.png"],
    ["/apps", "默认保护识别到的 AI 应用", "consumer-apps-compact.png"],
    ["/security", "看看 AI 接触的内容有没有风险", "consumer-security-compact.png"],
    ["/activity", "AI 最近在做什么", "consumer-activity-compact.png"],
    ["/advanced/alerts", "告警管理", "alerts-management-compact.png"],
  ]) {
    await page.goto(route);
    await expect(page.getByRole("heading", { name: heading })).toBeVisible();
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
    await page.screenshot({ path: path.join(output, name), fullPage: true });
  }
});

test("capture app history tab and pagination at desktop and compact widths", async ({ page, request }) => {
  await request.post("http://127.0.0.1:18091/__test/reset");
  await page.addInitScript(() => {
    window.__AGENTICGUARD_UI_TOKEN__ = "e2e-local-token";
  });
  const history = Array.from({ length: 25 }, (_, index) => {
    const number = index + 1;
    const timestamp = new Date(Date.now() - number * 60_000).toISOString();
    return {
      id: `visual-history-${number}`,
      mode: number % 3 ? "local_mitm" : "local_history",
      route: number % 3 ? "local_ai_fallback" : "local_history",
      protocol: number % 3 ? "https" : "local-history",
      state: "closed",
      source: "local-app-data",
      destination: number % 3 ? `chat.deepseek.com:443` : "local-app-data",
      process: { name: "Codex", app_id: "com.openai.codex" },
      host: number % 3 ? "chat.deepseek.com" : "codex-local-session.local",
      traffic_class: "ai",
      capture_source: number % 3 ? "mitm" : "local_history",
      source_session_id: `visual-conversation-${number}`,
      chat_session_id: number % 3 ? `visual-conversation-${number}` : undefined,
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
            { role: "user", content: `统一会话问题 ${number}` },
            { role: "assistant", content: `统一会话回答 ${number}` },
          ],
        },
      },
    };
  });
  await page.route("**/api/sessions?*", async route => {
    const url = new URL(route.request().url());
    const pageNumber = Math.max(1, Number(url.searchParams.get("page") || 1));
    const pageSize = Math.max(1, Number(url.searchParams.get("page_size") || 10));
    const pages = Math.ceil(history.length / pageSize);
    const start = (pageNumber - 1) * pageSize;
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        items: history.slice(start, start + pageSize),
        total: history.length,
        page: pageNumber,
        page_size: pageSize,
        pages,
      }),
    });
  });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/apps");
  await page.getByTestId("app-detail-tab-history").click();
  await expect(page.getByTestId("app-detail-history")).toBeVisible();
  await expect(page.getByTestId("app-session-entry")).toHaveCount(10);
  await page.screenshot({ path: path.join(output, "consumer-app-history.png") });

  await page.setViewportSize({ width: 760, height: 900 });
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  await page.screenshot({ path: path.join(output, "consumer-app-history-compact.png") });
});

test("capture cross-client asset correlation at desktop, dark, and compact widths", async ({ page, request }) => {
  await request.post("http://127.0.0.1:18091/__test/reset");
  await page.addInitScript(() => {
    window.__AGENTICGUARD_UI_TOKEN__ = "e2e-local-token";
  });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/advanced/assets");
  if (await page.locator("html").getAttribute("data-theme") !== "light") {
    await page.getByRole("button", { name: "切换明暗主题" }).click();
  }
  await page.getByTestId("segment-mcp").click();
  await page.getByText("Filesystem MCP").click();
  const correlation = page.getByTestId("asset-correlation");
  await expect(correlation).toContainText("一致副本");
  await correlation.scrollIntoViewIfNeeded();
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  await page.screenshot({ path: path.join(output, "asset-correlation.png") });

  await page.getByRole("button", { name: "切换明暗主题" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await correlation.scrollIntoViewIfNeeded();
  await page.screenshot({ path: path.join(output, "asset-correlation-dark.png") });

  await page.setViewportSize({ width: 760, height: 900 });
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  await expect(correlation).toBeVisible();
  await correlation.scrollIntoViewIfNeeded();
  await page.screenshot({ path: path.join(output, "asset-correlation-compact.png") });
});

test("capture protocol-only MCP call translation details", async ({ page, request }) => {
  await request.post("http://127.0.0.1:18091/__test/reset");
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
  const summary = dialog.getByTestId("ai-protocol-summary");
  await expect(summary).toContainText("MCP JSON-RPC");
  await expect(summary.getByTestId("ai-protocol-block")).toHaveCount(2);
  await summary.scrollIntoViewIfNeeded();
  await page.screenshot({ path: path.join(output, "session-protocol-only.png") });
});
