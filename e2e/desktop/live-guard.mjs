import { chromium } from "playwright";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const scriptDirectory = path.dirname(fileURLToPath(import.meta.url));
const repositoryRoot = path.resolve(scriptDirectory, "../..");
const guardBinary = process.env.AGENTICGUARD_E2E_BIN || path.join(repositoryRoot, "bin", "guard");
const listenPort = Number(process.env.AGENTICGUARD_E2E_LIVE_PORT || 18480);
const uiPort = Number(process.env.AGENTICGUARD_E2E_LIVE_UI_PORT || 18481);
const uiURL = `http://127.0.0.1:${uiPort}`;

if (!existsSync(guardBinary)) {
  throw new Error(`Guard binary is missing at ${guardBinary}; run "make build" first`);
}

const stateDirectory = mkdtempSync(path.join(os.tmpdir(), "agenticguard-desktop-live-"));
let guard;
let guardOutput = "";
let browser;

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

async function waitFor(predicate, timeoutMs, description) {
  const deadline = Date.now() + timeoutMs;
  let lastError;
  while (Date.now() < deadline) {
    try {
      if (await predicate()) return;
    } catch (error) {
      lastError = error;
    }
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  throw new Error(`timed out waiting for ${description}${lastError ? `: ${lastError.message}` : ""}`);
}

async function controlStatus() {
  const response = await fetch(`${uiURL}/api/control-status`);
  assert(response.ok, `control status returned HTTP ${response.status}`);
  return response.json();
}

try {
  guard = spawn(guardBinary, [
    "run",
    "--listen", `127.0.0.1:${listenPort}`,
    "--ui-listen", `127.0.0.1:${uiPort}`,
    "--state-file", path.join(stateDirectory, "guard-state.json"),
    "--state-db", path.join(stateDirectory, "guard.db"),
    "--bridge-socket", path.join(stateDirectory, "guard.sock"),
    "--local-mitm-dir", path.join(stateDirectory, "local-mitm"),
    "--app-id", "com.example.live-desktop-e2e",
    "--terminal-id", "desktop-live-e2e",
    "--network-intercept=false",
    "--asset-discovery=false",
    "--runtime-capture=false",
    "--db-max-bytes", "104857600",
    "--db-retention", "24h",
  ], {
    cwd: repositoryRoot,
    stdio: ["ignore", "pipe", "pipe"],
  });
  guard.stdout.on("data", chunk => { guardOutput += chunk.toString(); });
  guard.stderr.on("data", chunk => { guardOutput += chunk.toString(); });

  await waitFor(async () => {
    if (guard.exitCode !== null) {
      throw new Error(`Guard exited with ${guard.exitCode}\n${guardOutput}`);
    }
    const response = await fetch(`${uiURL}/livez`);
    return response.ok;
  }, 15_000, "real Guard readiness");

  const initial = await controlStatus();
  assert(initial.proxy_enabled === true, "real Guard did not start with protection enabled");
  assert(initial.quic_downgrade_enabled === true, "real Guard did not default QUIC downgrade on");

  browser = await chromium.launch({
    channel: process.env.PLAYWRIGHT_CHANNEL || "chrome",
    headless: true,
  });
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  await context.addInitScript(() => {
    localStorage.setItem("agenticguard-locale", "zh-CN");
  });
  const page = await context.newPage();

  await page.goto(uiURL, { waitUntil: "networkidle" });
  await page.getByTestId("page-home").waitFor();
  await page.getByTestId("topbar-protection-toggle").click();
  await waitFor(async () => (await controlStatus()).proxy_enabled === false, 5_000, "global protection pause");
  await page.getByTestId("topbar-protection-toggle").click();
  await waitFor(async () => (await controlStatus()).proxy_enabled === true, 5_000, "global protection resume");

  await page.goto(`${uiURL}/advanced/policy`, { waitUntil: "networkidle" });
  const quicSwitch = page.locator('label:has([data-testid="quic-downgrade-toggle"])');
  await quicSwitch.click();
  await waitFor(async () => (await controlStatus()).quic_downgrade_enabled === false, 5_000, "live QUIC disable");
  await quicSwitch.click();
  await waitFor(async () => (await controlStatus()).quic_downgrade_enabled === true, 5_000, "live QUIC enable");

  await page.goto(`${uiURL}/advanced/diagnostics`, { waitUntil: "networkidle" });
  await page.getByText("本机网络层接管未启用；当前仅使用显式代理路径。").waitFor();

  console.log(`DESKTOP_LIVE_GUARD_E2E_OK guard=${guardBinary} ui=${uiURL}`);
} catch (error) {
  if (guardOutput) {
    console.error("Guard output:\n" + guardOutput);
  }
  throw error;
} finally {
  await browser?.close().catch(() => {});
  if (guard && guard.exitCode === null) {
    guard.kill("SIGTERM");
    await Promise.race([
      new Promise(resolve => guard.once("exit", resolve)),
      new Promise(resolve => setTimeout(resolve, 5_000)),
    ]);
    if (guard.exitCode === null) guard.kill("SIGKILL");
  }
  rmSync(stateDirectory, { recursive: true, force: true });
}
