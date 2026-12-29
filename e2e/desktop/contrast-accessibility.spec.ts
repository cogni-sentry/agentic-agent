import { expect, test, type Page } from "@playwright/test";
import axe from "axe-core";

const routes = [
  "/",
  "/apps",
  "/activity",
  "/security",
  "/advanced/overview",
  "/advanced/network",
  "/advanced/policy",
  "/advanced/external",
  "/advanced/alerts",
  "/advanced/diagnostics",
  "/advanced/assets",
];

async function colorContrastViolations(page: Page) {
  await page.addScriptTag({ content: axe.source });
  return page.evaluate(async () => {
    const runtime = window as unknown as {
      axe: { run: (context: Document, options: object) => Promise<{
        violations: Array<{ id: string; nodes: Array<{ target: string[]; failureSummary: string }> }>;
      }> };
    };
    const result = await runtime.axe.run(document, {
      runOnly: { type: "rule", values: ["color-contrast"] },
      resultTypes: ["violations"],
    });
    return result.violations;
  });
}

test.beforeEach(async ({ page, request }) => {
  await request.post("http://127.0.0.1:18091/__test/reset");
  await page.addInitScript(() => {
    window.__AGENTICGUARD_UI_TOKEN__ = "e2e-local-token";
  });
});

for (const theme of ["light", "dark"] as const) {
  test(`${theme} theme keeps normal-size text readable across every primary route`, async ({ page }) => {
    await page.addInitScript(value => {
      localStorage.setItem("agenticguard-theme", value);
    }, theme);
    for (const route of routes) {
      await page.goto(route);
      await expect(page.locator(".app-shell")).toBeVisible();
      await page.waitForLoadState("networkidle");
      await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
      const violations = await colorContrastViolations(page);
      expect(
        violations,
        `${theme} ${route}: ${JSON.stringify(violations, null, 2)}`,
      ).toEqual([]);
    }

    await page.goto("/advanced/network");
    await page.getByTestId("segment-sessions").click();
    await expect(page.getByTestId("session-row")).toHaveCount(3);
    await page.getByTestId("session-row").first().getByRole("button", { name: "查看详情" }).click();
    await expect(page.getByTestId("session-detail-dialog")).toBeVisible();
    const dialogViolations = await colorContrastViolations(page);
    expect(
      dialogViolations,
      `${theme} session detail: ${JSON.stringify(dialogViolations, null, 2)}`,
    ).toEqual([]);
  });
}
