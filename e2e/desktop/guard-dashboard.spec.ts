import { expect, test } from "@playwright/test";

test.beforeEach(async ({ request }) => {
  await request.post("http://127.0.0.1:18091/__test/reset");
});

test("Guard web console serves consumer routes and the same advanced pages as Desktop", async ({ page }) => {
  await page.goto("http://127.0.0.1:18092/advanced/network");
  await expect(page.getByRole("heading", { name: "AI 连接与进程" })).toBeVisible();
  await expect(page.getByTestId("segment-sessions")).toContainText("AI 网络会话");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await expect(page.locator(".sidebar")).toHaveCSS("background-color", "rgb(251, 249, 244)");

  await page.goto("http://127.0.0.1:18092/");
  await expect(page.getByRole("heading", { name: "本机 AI 安全状态" })).toBeVisible();
  await expect(page.getByTestId("protection-summary")).toBeVisible();

  await page.goto("http://127.0.0.1:18092/advanced/overview");
  await expect(page.getByRole("heading", { name: "AI 使用安全概览" })).toBeVisible();
  await expect(page.getByTestId("asset-donut")).toBeVisible();
  await expect(page.getByTestId("traffic-chart")).toBeVisible();
  await expect(page.getByTestId("resource-chart")).toBeVisible();
  await expect(page.locator(".resource-line.series-cpu").first()).toHaveCSS("stroke", "rgb(44, 102, 88)");
});

test("Guard web console uses its injected local control token", async ({ page }) => {
  await page.goto("http://127.0.0.1:18092/");
  await page.getByTestId("topbar-protection-toggle").click();
  await expect(page.getByRole("heading", { name: "本机保护已暂停" })).toBeVisible();
  await expect(page.getByTestId("topbar-protection-toggle")).toContainText("恢复保护");
  await page.getByTestId("topbar-protection-toggle").click();
  await expect(page.getByText("本机保护已恢复")).toBeVisible();
});
