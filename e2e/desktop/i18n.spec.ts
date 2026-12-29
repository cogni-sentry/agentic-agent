import { expect, test } from "@playwright/test";
import { resetMockGuard } from "./mockGuard";

test.beforeEach(async ({ page }) => {
  await resetMockGuard();
  await page.addInitScript(() => {
    window.__AGENTICGUARD_UI_TOKEN__ = "e2e-local-token";
  });
});

test("switches the desktop interface between Chinese and English", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "本机 AI 安全状态" })).toBeVisible();
  await expect(page.getByTestId("nav-home")).toContainText("首页");

  await page.getByTestId("language-toggle").click();
  await expect(page.getByRole("heading", { name: "Local AI security posture" })).toBeVisible();
  await expect(page.getByTestId("nav-home")).toContainText("Home");
  await expect(page.getByRole("button", { name: "Refresh" })).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("lang", "en-US");
  const remaining = await page.evaluate(() => {
    const values = new Set<string>();
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    while (walker.nextNode()) {
      const node = walker.currentNode;
      const parent = node.parentElement;
      if (!parent || parent.closest("[data-i18n-skip], pre, code, script, style, textarea")) continue;
      const value = (node.nodeValue || "").trim();
      if (/[\u3400-\u9fff]/.test(value)) values.add(value);
    }
    for (const element of document.querySelectorAll("[aria-label], [title], [placeholder]")) {
      if (element.closest("[data-i18n-skip], pre, code, script, style, textarea")) continue;
      for (const attribute of ["aria-label", "title", "placeholder"]) {
        const value = element.getAttribute(attribute)?.trim() || "";
        if (/[\u3400-\u9fff]/.test(value)) values.add(`${attribute}: ${value}`);
      }
    }
    return [...values];
  });
  expect(remaining).toEqual([]);

  await page.reload();
  await expect(page.getByRole("heading", { name: "Local AI security posture" })).toBeVisible();
  await page.getByTestId("language-toggle").click();
  await expect(page.getByRole("heading", { name: "本机 AI 安全状态" })).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("lang", "zh-CN");
  await expect(page.locator(".sync-state")).toContainText(/更新于/);
  await expect(page.locator("body")).not.toContainText("Just now");
});

test("English mode covers all primary desktop pages", async ({ page }) => {
  await page.addInitScript(() => {
    window.__AGENTICGUARD_UI_TOKEN__ = "e2e-local-token";
    localStorage.setItem("agenticguard-locale", "en-US");
  });
  const routes = [
    ["/", "Local AI security posture"],
    ["/apps", "AI apps protected by default"],
    ["/security", "See whether content reaching AI is risky"],
    ["/activity", "What happened"],
    ["/advanced/overview", "AI app protection is active"],
    ["/advanced/alerts", "Alerts"],
    ["/advanced/assets", "Assets and standalone Skills are counted separately"],
    ["/advanced/network", "AI Network & Processes"],
    ["/advanced/policy", "Protection settings"],
    ["/advanced/external", "External network access control"],
    ["/advanced/diagnostics", "Platform connection"],
  ];
  for (const [route, expected] of routes) {
    await page.goto(route);
    await expect(page.locator("main")).toBeVisible();
    await expect(page.locator(".boot-state")).toHaveCount(0);
    await expect(page.locator("main")).toContainText(expected);
    const remaining = await page.evaluate(() => {
      const values = new Set<string>();
      const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      while (walker.nextNode()) {
        const node = walker.currentNode;
        const parent = node.parentElement;
        if (!parent || parent.closest("[data-i18n-skip], pre, code, script, style, textarea")) continue;
        const value = (node.nodeValue || "").trim();
        if (/[\u3400-\u9fff]/.test(value)) values.add(value);
      }
      for (const element of document.querySelectorAll("[aria-label], [title], [placeholder]")) {
        if (element.closest("[data-i18n-skip], pre, code, script, style, textarea")) continue;
        for (const attribute of ["aria-label", "title", "placeholder"]) {
          const value = element.getAttribute(attribute)?.trim() || "";
          if (/[\u3400-\u9fff]/.test(value)) values.add(`${attribute}: ${value}`);
        }
      }
      return [...values];
    });
    // Platform evidence is quoted user/service data and must remain verbatim.
    // Everything else is an interface control or explanation and must be English.
    expect(
      remaining.filter(value => !/^Management evidence \d+:/.test(value)),
      `${route} contains untranslated interface text`,
    ).toEqual([]);
  }
});

test("English mode covers deployment correlation and protocol analysis details", async ({ page }) => {
  await page.addInitScript(() => {
    window.__AGENTICGUARD_UI_TOKEN__ = "e2e-local-token";
    localStorage.setItem("agenticguard-locale", "en-US");
  });
  await page.goto("/advanced/assets");
  await page.getByTestId("segment-mcp").click();
  await page.getByText("Filesystem MCP").click();
  const correlation = page.getByTestId("asset-correlation");
  await expect(correlation).toContainText("Cross-client deployment");
  await expect(correlation).toContainText("Identical copies");
  await expect(correlation).toContainText("Asset lineage");
  await expect(correlation).not.toContainText(/[\u3400-\u9fff]/);

  await page.goto("/advanced/network");
  await page.getByTestId("segment-sessions").click();
  await page.getByTestId("session-row").filter({ hasText: "gpt-5-codex" }).getByRole("button", { name: "View details" }).click();
  const protocol = page.getByTestId("session-detail-dialog").getByTestId("ai-protocol-summary");
  await expect(protocol).toContainText("OpenAI Responses");
  await expect(protocol).toContainText("Encrypted reasoning");
  await expect(protocol).not.toContainText(/[\u3400-\u9fff]/);
});
