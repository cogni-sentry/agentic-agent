import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const scriptRoot = path.dirname(fileURLToPath(import.meta.url));
const e2eRoot = path.resolve(scriptRoot, "..");
const require = createRequire(import.meta.url);
const playwrightCLI = require.resolve("@playwright/test/cli");
const result = spawnSync(
  process.execPath,
  [
    playwrightCLI,
    "test",
    "--config",
    "desktop/playwright.config.ts",
    "desktop/readme-screenshots.spec.ts",
  ],
  {
    cwd: e2eRoot,
    env: {
      ...process.env,
      AGENTICGUARD_UPDATE_README_SCREENSHOTS: "1",
    },
    stdio: "inherit",
  },
);
if (result.error) {
  console.error(result.error.message);
}
process.exit(result.status ?? 1);
