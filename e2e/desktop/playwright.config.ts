import { defineConfig, devices } from "@playwright/test";
import path from "node:path";
import { fileURLToPath } from "node:url";

const desktopE2ERoot = path.dirname(fileURLToPath(import.meta.url));
const repositoryRoot = path.resolve(desktopE2ERoot, "../..");
const webkitMode = process.env.PLAYWRIGHT_WEBKIT === "1";

export default defineConfig({
  testDir: ".",
  timeout: 30_000,
  expect: { timeout: 8_000 },
  fullyParallel: false,
  workers: 1,
  reporter: [["list"]],
  use: {
    baseURL: "http://127.0.0.1:1420",
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    viewport: { width: 1440, height: 900 },
    channel: webkitMode ? undefined : process.env.PLAYWRIGHT_CHANNEL || "chrome",
  },
  webServer: [
    {
      command: `node ${path.join(desktopE2ERoot, "mock-guard.mjs")}`,
      cwd: repositoryRoot,
      url: "http://127.0.0.1:18091/api/snapshot",
      reuseExistingServer: true,
      timeout: 15_000,
    },
    {
      command: `node ${path.join(desktopE2ERoot, "start-dev.mjs")}`,
      cwd: repositoryRoot,
      url: "http://127.0.0.1:1420",
      reuseExistingServer: true,
      timeout: 30_000,
    },
    {
      command: `node ${path.join(desktopE2ERoot, "mock-guard-dashboard.mjs")}`,
      cwd: repositoryRoot,
      url: "http://127.0.0.1:18092/api/snapshot",
      reuseExistingServer: true,
      timeout: 15_000,
    },
  ],
  projects: webkitMode
    ? [
        {
          name: "desktop-webkit",
          use: { ...devices["Desktop Safari"], browserName: "webkit" },
        },
      ]
    : [
        {
          name: "desktop-chromium",
          use: { ...devices["Desktop Chrome"] },
        },
      ],
});
