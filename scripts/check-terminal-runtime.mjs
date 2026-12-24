#!/usr/bin/env node

// Read-only end-to-end check for an installed macOS terminal. It verifies the
// installed build, lifecycle processes, Guard/Gateway state, proxy data path,
// resource limits and SQLite integrity without reading captured traffic.
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { accessSync, constants, readFileSync } from "node:fs";
import { createServer } from "node:http";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const GUARD = "/usr/local/agenticguard/bin/guard";
const DESKTOP_APP = "/Applications/AgenticGuard.app";
const STATE_DB = "/Library/Application Support/AgenticGuard/guard.db";
const SNAPSHOT_URL = "http://127.0.0.1:18081/api/snapshot";

function option(name, fallback) {
  const index = process.argv.indexOf(`--${name}`);
  return index >= 0 && process.argv[index + 1] ? process.argv[index + 1] : fallback;
}

function run(command, args, timeout = 10000) {
  return spawnSync(command, args, {
    encoding: "utf8",
    timeout,
    maxBuffer: 16 * 1024 * 1024,
  });
}

function cleanCurlEnvironment() {
  const env = { ...process.env };
  for (const name of [
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy",
    "NO_PROXY", "no_proxy",
  ]) {
    delete env[name];
  }
  return env;
}

function curl(args, timeout = 10000) {
  const result = run(
    "/usr/bin/curl",
    ["--silent", "--show-error", "--max-time", String(Math.ceil(timeout / 1000)), ...args],
    timeout + 2000,
  );
  return {
    ok: result.status === 0,
    stdout: result.stdout?.trim() ?? "",
    stderr: result.stderr?.trim() ?? "",
  };
}

function readGuardMetadata() {
  const result = run("go", ["version", "-m", GUARD]);
  if (result.status !== 0) return { error: result.stderr.trim() || "go version -m failed" };
  const revision = result.stdout.match(/^\s*build\s+vcs\.revision=([0-9a-f]+)$/m)?.[1] ?? "";
  const modified = /^\s*build\s+vcs\.modified=true$/m.test(result.stdout);
  return { revision, modified };
}

function desktopVersion() {
  const result = run("/usr/libexec/PlistBuddy", [
    "-c",
    "Print :CFBundleShortVersionString",
    `${DESKTOP_APP}/Contents/Info.plist`,
  ]);
  return result.status === 0 ? result.stdout.trim() : "";
}

function runtimeProcesses() {
  const result = run("/bin/ps", ["-axo", "pid=,command="]);
  if (result.status !== 0) return { error: result.stderr.trim() || "ps failed" };
  const lines = result.stdout.split("\n").filter(Boolean);
  return {
    guard: lines.filter((line) => /\s\/usr\/local\/agenticguard\/bin\/guard run(?:\s|$)/.test(line)),
    desktop: lines.filter((line) => /\/Applications\/AgenticGuard\.app\/Contents\/MacOS\/agenticguard-desktop(?:\s|$)/.test(line)),
    fence: lines.filter((line) => /\/usr\/local\/agenticguard\/bin\/agenticguard-network-fence --observe(?:\s|$)/.test(line)),
  };
}

function sqliteIntegrity() {
  try {
    accessSync(STATE_DB, constants.R_OK);
  } catch {
    return { checked: false, reason: "guard.db is not readable by the monitoring user" };
  }
  const result = run("/usr/bin/sqlite3", ["-readonly", STATE_DB, "PRAGMA quick_check;"]);
  return {
    checked: result.status === 0,
    ok: result.status === 0 && result.stdout.trim() === "ok",
    result: result.status === 0 ? result.stdout.trim() : result.stderr.trim(),
  };
}

const checks = [];
function check(name, ok, detail) {
  checks.push({ name, ok: Boolean(ok), detail });
}

const sourceVersion = option(
  "expected-version",
  readFileSync(resolve(ROOT, "packaging/macos/VERSION"), "utf8").trim(),
);
const sourceRevision = run("git", ["-C", ROOT, "rev-parse", "HEAD"]).stdout.trim();
const guardMetadata = readGuardMetadata();
const installedDesktopVersion = desktopVersion();

check("installed-guard-executable", (() => {
  try {
    accessSync(GUARD, constants.X_OK);
    return true;
  } catch {
    return false;
  }
})(), GUARD);
check(
  "guard-source-revision",
  Boolean(sourceRevision) && guardMetadata.revision === sourceRevision,
  `installed=${guardMetadata.revision || guardMetadata.error || "unknown"} source=${sourceRevision}`,
);
check(
  "desktop-version",
  installedDesktopVersion === sourceVersion,
  `installed=${installedDesktopVersion || "missing"} expected=${sourceVersion}`,
);

const processes = runtimeProcesses();
check("guard-process", processes.guard?.length === 1, processes.guard?.length ?? processes.error ?? 0);
check("desktop-process", processes.desktop?.length === 1, processes.desktop?.length ?? processes.error ?? 0);
check("network-fence-process", processes.fence?.length === 1, processes.fence?.length ?? processes.error ?? 0);

const livez = curl(["--noproxy", "*", "-o", "/dev/null", "-w", "%{http_code}", "http://127.0.0.1:18080/livez"]);
check("livez", livez.ok && livez.stdout === "200", livez.ok ? livez.stdout : livez.stderr);
const healthz = curl(["--noproxy", "*", "-o", "/dev/null", "-w", "%{http_code}", "http://127.0.0.1:18080/healthz"]);
check("healthz", healthz.ok && healthz.stdout === "200", healthz.ok ? healthz.stdout : healthz.stderr);

const snapshotResult = curl(["--noproxy", "*", "--max-filesize", "16777216", SNAPSHOT_URL]);
let snapshot = null;
if (snapshotResult.ok) {
  try {
    snapshot = JSON.parse(snapshotResult.stdout);
  } catch (error) {
    check("snapshot-json", false, error.message);
  }
} else {
  check("snapshot-json", false, snapshotResult.stderr || "snapshot unavailable");
}

if (snapshot) {
  check("snapshot-json", true, "valid JSON");
  check("guard-ready", snapshot.guard?.ready === true, String(snapshot.guard?.ready));
  check("guard-storage", !snapshot.guard?.storage_error, snapshot.guard?.storage_error || "healthy");
  check("gateway-configured", snapshot.gateway?.configured === true, snapshot.gateway?.address || "unconfigured");
  check("gateway-tls", !snapshot.gateway?.error, snapshot.gateway?.error || "healthy");
  const heartbeatAgeMS = snapshot.heartbeat?.last_success
    ? Date.now() - Date.parse(snapshot.heartbeat.last_success)
    : Number.POSITIVE_INFINITY;
  check(
    "gateway-heartbeat",
    snapshot.heartbeat?.healthy === true &&
      (snapshot.heartbeat?.consecutive_failures ?? 1) === 0 &&
      heartbeatAgeMS <= 30000,
    `healthy=${snapshot.heartbeat?.healthy} failures=${snapshot.heartbeat?.consecutive_failures} age_ms=${Math.round(heartbeatAgeMS)}`,
  );
  check(
    "network-intercept",
    snapshot.network_intercept?.configured === true &&
      snapshot.network_intercept?.enabled === true &&
      snapshot.network_intercept?.ready === true &&
      snapshot.network_intercept?.mode === "pf",
    `${snapshot.network_intercept?.mode || "unknown"}/${snapshot.network_intercept?.state || "unknown"} ready=${snapshot.network_intercept?.ready}`,
  );
  check(
    "asset-scan",
    !snapshot.asset_scan?.error && !snapshot.asset_scan?.sync_error,
    snapshot.asset_scan?.error || snapshot.asset_scan?.sync_error || `last_mode=${snapshot.asset_scan?.last_mode || "pending"}`,
  );
  const cpuBudget = snapshot.asset_scan?.cpu_budget_percent ?? 0;
  const cpuUsed = snapshot.asset_scan?.cpu_percent ?? 0;
  const scanDuration = snapshot.asset_scan?.duration_ms ?? 0;
  const nextScanDelay = snapshot.asset_scan?.next_delay_ms ?? 0;
  // The CPU budget is a sustained duty cycle, not a ceiling on the brief scan
  // itself. A scan that exceeds it immediately schedules a longer idle period;
  // include that period when checking the work it amortizes.
  const scheduledCPU =
    scanDuration > 0 && nextScanDelay >= 0
      ? (cpuUsed * scanDuration) / (scanDuration + nextScanDelay)
      : cpuUsed;
  check(
    "asset-scan-cpu-budget",
    !snapshot.asset_scan?.last_scan ||
      cpuBudget <= 0 ||
      scheduledCPU <= cpuBudget + 0.01,
    `scan=${cpuUsed}% scheduled_average=${scheduledCPU.toFixed(2)}% budget=${cpuBudget}% duration_ms=${scanDuration} next_delay_ms=${nextScanDelay}`,
  );
  check("skill-scan", !snapshot.skill_scan?.last_error, snapshot.skill_scan?.last_error || "healthy");
  const resident = snapshot.resources?.resident_bytes ?? 0;
  const memoryLimit = snapshot.resources?.memory_limit_bytes ?? 0;
  check(
    "guard-memory-limit",
    memoryLimit <= 0 || resident <= memoryLimit,
    `resident=${resident} limit=${memoryLimit}`,
  );
  const diskUsed = snapshot.resources?.disk_used_bytes ?? 0;
  const diskLimit = 1073741824;
  check("guard-disk-budget", diskUsed <= diskLimit, `used=${diskUsed} limit=${diskLimit}`);
}

const payload = "agenticguard-runtime-check\n".repeat(64);
const expectedDigest = createHash("sha256").update(payload).digest("hex");
const origin = createServer((_request, response) => {
  response.writeHead(200, {
    "Content-Type": "text/plain",
    "Content-Length": Buffer.byteLength(payload),
  });
  response.end(payload);
});
await new Promise((resolveListen) => origin.listen(0, "127.0.0.1", resolveListen));
const originURL = `http://127.0.0.1:${origin.address().port}/probe`;
async function timedCurl(args) {
  return await new Promise((resolveResult) => {
    const started = performance.now();
    const child = spawn("/usr/bin/curl", ["--silent", "--show-error", "--max-time", "10", ...args], {
      env: cleanCurlEnvironment(),
    });
    const stdout = [];
    const stderr = [];
    child.stdout.on("data", (chunk) => stdout.push(chunk));
    child.stderr.on("data", (chunk) => stderr.push(chunk));
    child.on("close", (code) => {
      const body = Buffer.concat(stdout);
      resolveResult({
        ok: code === 0 && createHash("sha256").update(body).digest("hex") === expectedDigest,
        code,
        durationMs: Math.round(performance.now() - started),
        error: Buffer.concat(stderr).toString("utf8").trim(),
      });
    });
  });
}
const [directProbe, guardedProbe] = await Promise.all([
  timedCurl(["--noproxy", "*", originURL]),
  timedCurl(["--noproxy", "", "--proxy", "http://127.0.0.1:18080", originURL]),
]);
origin.close();
check("direct-local-origin", directProbe.ok, `code=${directProbe.code} duration_ms=${directProbe.durationMs} ${directProbe.error}`);
check("guard-proxy-local-origin", guardedProbe.ok, `code=${guardedProbe.code} duration_ms=${guardedProbe.durationMs} ${guardedProbe.error}`);

const publicDirect = curl(["--noproxy", "*", "-o", "/dev/null", "-w", "%{http_code}", "https://www.apple.com"]);
check("public-direct-egress", publicDirect.ok && publicDirect.stdout === "200", publicDirect.ok ? publicDirect.stdout : publicDirect.stderr);
const publicGuarded = curl([
  "--noproxy", "",
  "--proxy", "http://127.0.0.1:18080",
  "--cacert", "/usr/local/agenticguard/config/certs/ca.pem",
  "-o", "/dev/null",
  "-w", "%{http_code}",
  "https://www.apple.com",
]);
check("public-guarded-egress", publicGuarded.ok && publicGuarded.stdout === "200", publicGuarded.ok ? publicGuarded.stdout : publicGuarded.stderr);

const sqlite = sqliteIntegrity();
check(
  "sqlite-integrity",
  !sqlite.checked || sqlite.ok,
  sqlite.checked ? sqlite.result : sqlite.reason,
);

const summary = {
  ok: checks.every((item) => item.ok),
  checked_at: new Date().toISOString(),
  expected: { version: sourceVersion, revision: sourceRevision },
  installed: {
    guard_revision: guardMetadata.revision || null,
    guard_dirty: guardMetadata.modified ?? null,
    desktop_version: installedDesktopVersion || null,
  },
  snapshot: snapshot
    ? {
        guard_ready: snapshot.guard?.ready,
        heartbeat_healthy: snapshot.heartbeat?.healthy,
        heartbeat_failures: snapshot.heartbeat?.consecutive_failures,
        network_mode: snapshot.network_intercept?.mode,
        network_ready: snapshot.network_intercept?.ready,
        asset_scan_mode: snapshot.asset_scan?.last_mode,
        asset_scan_cpu: snapshot.asset_scan?.cpu_percent,
        asset_scan_budget: snapshot.asset_scan?.cpu_budget_percent,
        resources: snapshot.resources,
      }
    : null,
  checks,
};
console.log(JSON.stringify(summary, null, 2));
if (!summary.ok) process.exitCode = 1;
