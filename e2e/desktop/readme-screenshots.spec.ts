import { mkdir } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "@playwright/test";
import { resetMockGuard } from "./mockGuard";

const e2eRoot = path.dirname(fileURLToPath(import.meta.url));
const repositoryRoot = path.resolve(e2eRoot, "../..");
const screenshotRoot =
  process.env.AGENTICGUARD_UPDATE_README_SCREENSHOTS === "1"
    ? path.resolve(repositoryRoot, "docs", "assets", "screenshots")
    : path.resolve(repositoryRoot, "test-results", "desktop-readme-screenshots");

const pages = [
  { route: "/", name: "home" },
  { route: "/apps", name: "apps" },
  { route: "/advanced/overview", name: "overview" },
  { route: "/advanced/network", name: "network" },
];

test("capture localized README screenshots from mock data", async ({ page }) => {
  await resetMockGuard();
  await page.addInitScript(() => {
    window.__AGENTICGUARD_UI_TOKEN__ = "e2e-local-token";
    localStorage.setItem("agenticguard-theme", "light");
  });

  for (const locale of ["en-US", "zh-CN"] as const) {
    const directory = path.join(screenshotRoot, locale === "en-US" ? "en" : "zh");
    await mkdir(directory, { recursive: true });
    await page.addInitScript(value => localStorage.setItem("agenticguard-locale", value), locale);
    for (const item of pages) {
      await page.goto(item.route);
      await expect(page.locator("main")).toBeVisible();
      await expect(page.locator(".boot-state")).toHaveCount(0);
      await page.waitForTimeout(300);
      await page.screenshot({
        path: path.join(directory, `${item.name}.jpg`),
        type: "jpeg",
        quality: 86,
      });
    }
  }
});
