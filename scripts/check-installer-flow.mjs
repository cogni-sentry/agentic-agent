#!/usr/bin/env node

import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const errors = [];

function read(relativePath) {
  const absolutePath = path.join(root, relativePath);
  if (!existsSync(absolutePath)) {
    errors.push(`${relativePath}: required installer file is missing`);
    return "";
  }
  return readFileSync(absolutePath, "utf8");
}

function requireText(relativePath, content, text, purpose) {
  if (!content.includes(text)) {
    errors.push(`${relativePath}: missing ${purpose}: ${text}`);
  }
}

function requireBefore(relativePath, content, earlier, later, purpose) {
  const earlierIndex = content.indexOf(earlier);
  const laterIndex = content.indexOf(later);
  if (earlierIndex < 0 || laterIndex < 0 || earlierIndex >= laterIndex) {
    errors.push(`${relativePath}: ${purpose}`);
  }
}

function requirePattern(relativePath, content, pattern, purpose) {
  if (!pattern.test(content)) {
    errors.push(`${relativePath}: missing ${purpose}`);
  }
}

const flow = read("docs/installer-flow.md");
for (const text of [
  "## 统一阶段",
  "## 平台授权矩阵",
  "## macOS",
  "## Linux",
  "## Windows",
  "| macOS |",
  "| Linux |",
  "| Windows |",
]) {
  requireText("docs/installer-flow.md", flow, text, "shared installer flow section");
}

for (const relativePath of [
  "docs/packaging.md",
  "docs/deployment.md",
  "docs/authorization.md",
  "packaging/macos/README.md",
  "packaging/linux/README.md",
  "packaging/windows/README.md",
]) {
  requireText(relativePath, read(relativePath), "installer-flow.md", "link to the shared installer flow");
}

const macPostinstall = read("packaging/macos/scripts/installer/postinstall");
requireText(
  "packaging/macos/scripts/installer/postinstall",
  macPostinstall,
  "--asset-full-scan=false",
  "root Guard user-home scan suppression",
);
requireText(
  "packaging/macos/scripts/installer/postinstall",
  macPostinstall,
  "AGENTICGUARD_DEFER_USER_SCAN=1",
  "deferred user-session scan",
);
requireText(
  "packaging/macos/scripts/installer/postinstall",
  macPostinstall,
  "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_AllFiles",
  "current Full Disk Access settings URL",
);
requireText(
  "guard/main.go",
  read("guard/main.go"),
  'return goos != "darwin" || fullScan',
  "macOS daemon asset-scan boundary",
);
requireText(
  "desktop/src/App.tsx",
  read("desktop/src/App.tsx"),
  "if (!isTauri || !macOSAccess.supported || macOSAccess.deferScan) return;",
  "Desktop user-scan isolation to macOS",
);

const linuxHeader = read("packaging/linux/self-extract-header.sh");
requireText(
  "packaging/linux/self-extract-header.sh",
  linuxHeader,
  'echo "[installer] phase=preflight platform=linux authorization=none"',
  "unprivileged Linux preflight phase",
);
requireBefore(
  "packaging/linux/self-extract-header.sh",
  linuxHeader,
  'if [ "${1:-}" = "--check" ]; then',
  'echo "[installer] phase=authorize-install platform=linux mechanism=sudo-root"',
  "Linux check must finish before the privileged install phase",
);
requireText(
  "packaging/linux/self-extract-header.sh",
  linuxHeader,
  'sudo env AGENTICGUARD_DESKTOP_USER="$(id -un)"',
  "Linux sudo/root authorization for the mutation phase",
);
const linuxInstall = read("packaging/linux/install.sh");
requireBefore(
  "packaging/linux/install.sh",
  linuxInstall,
  'if [ "$CHECK_ONLY" = "true" ]; then',
  'if [ "$(id -u)" -ne 0 ]; then',
  "Linux payload check must be allowed without root",
);
requireText(
  "packaging/linux/install.sh",
  linuxInstall,
  "post-install-authorization=none platform=linux",
  "explicit Linux post-install authorization result",
);

const windowsInstaller = read("packaging/windows/installer.nsi.in");
const normalizedWindowsInstaller = windowsInstaller.replace(/\r\n/g, "\n");
requireText(
  "packaging/windows/installer.nsi.in",
  normalizedWindowsInstaller,
  "RequestExecutionLevel admin",
  "single Windows UAC installation authorization",
);
requireText(
  "packaging/windows/installer.nsi.in",
  normalizedWindowsInstaller,
  "不会请求 macOS 式完全磁盘访问或逐个文件夹权限",
  "Windows authorization guidance",
);
requireText(
  "packaging/windows/installer.nsi.in",
  normalizedWindowsInstaller,
  "Page custom ModePageCreate ModePageLeave",
  "Windows installer install/uninstall mode selection page",
);
requireBefore(
  "packaging/windows/installer.nsi.in",
  normalizedWindowsInstaller,
  "Page custom ModePageCreate ModePageLeave",
  "!insertmacro MUI_PAGE_WELCOME",
  "Windows mode selection must appear before the installation pages",
);
requireText(
  "packaging/windows/installer.nsi.in",
  normalizedWindowsInstaller,
  '"/UNINSTALL"',
  "Windows silent installer uninstall switch",
);
requirePattern(
  "packaging/windows/installer.nsi.in",
  normalizedWindowsInstaller,
  /\$\{If\} \$InstallMode == "uninstall"\s+Return/,
  "Windows uninstall mode must bypass installation credential requirements",
);
requireText(
  "packaging/windows/installer.nsi.in",
  normalizedWindowsInstaller,
  "$PLUGINSDIR\\installer-uninstall\\packaging\\windows\\uninstall-package.ps1",
  "Windows installer uninstall mode must run the current package uninstaller",
);
requireText(
  "packaging/windows/installer.nsi.in",
  normalizedWindowsInstaller,
  'File "${SOURCE_DIR}\\scripts\\uninstall-windows.ps1"',
  "Windows installer uninstall mode must embed the current complete cleanup script",
);
requireText(
  "packaging/windows/installer.nsi.in",
  normalizedWindowsInstaller,
  'File "${SOURCE_DIR}\\scripts\\undeploy-windows.ps1"',
  "Windows installer uninstall mode must embed the complete undeploy implementation",
);
const windowsPackagingReadme = read("packaging/windows/README.md");
requireText(
  "packaging/windows/README.md",
  windowsPackagingReadme,
  "'/UNINSTALL'",
  "Windows installer uninstall mode documentation",
);
const windowsInstallerE2E = read("e2e/windows/installer-mode-e2e.ps1")
  .replace(/\r\n/g, "\n");
requireText(
  "e2e/windows/installer-mode-e2e.ps1",
  windowsInstallerE2E,
  "Invoke-InstallerMode INSTALL",
  "Windows installer E2E install-mode exercise",
);
requireText(
  "e2e/windows/installer-mode-e2e.ps1",
  windowsInstallerE2E,
  "Invoke-InstallerMode UNINSTALL",
  "Windows installer E2E uninstall-mode exercise",
);
requireBefore(
  "e2e/windows/installer-mode-e2e.ps1",
  windowsInstallerE2E,
  "Invoke-InstallerMode INSTALL\n    $installed = $true",
  "Wait-ForProductReady\n\n    Invoke-InstallerMode UNINSTALL",
  "Windows installer E2E must install before selecting its uninstall mode",
);
requireText(
  "e2e/windows/installer-mode-e2e.ps1",
  windowsInstallerE2E,
  "WINDOWS_INSTALLER_MODE_E2E_OK",
  "Windows installer E2E success marker",
);
const windowsPackage = read("packaging/windows/install-package.ps1");
requireBefore(
  "packaging/windows/install-package.ps1",
  windowsPackage,
  "if (-not (Test-InstallerElevated))",
  "$packageRoot =",
  "Windows package script must reject an unelevated session before staging files",
);
const windowsScript = read("scripts/install-windows.ps1");
requireText(
  "scripts/install-windows.ps1",
  windowsScript,
  "phase=authorize-install platform=windows mechanism=uac-administrator",
  "Windows UAC authorization phase",
);
requireText(
  "scripts/install-windows.ps1",
  windowsScript,
  "post-install-authorization=none platform=windows",
  "explicit Windows post-install authorization result",
);
requireText(
  "scripts/install-windows.ps1",
  windowsScript,
  "[double]$AssetCPUBudget = 3.0",
  "Windows installer must retain the low-impact 3% default asset-scan budget",
);
const desktopWatchdog = read("packaging/windows/desktop-watchdog.ps1");
const networkSafety = read("packaging/windows/network-safety.ps1");
const deployWindows = read("scripts/deploy-windows.ps1");
const undeployWindows = read("scripts/undeploy-windows.ps1");
requireText(
  "packaging/windows/desktop-watchdog.ps1",
  desktopWatchdog,
  "Start-Process -FilePath $desktopPath",
  "Windows Desktop watchdog must recover the required interactive console",
);
requireText(
  "scripts/deploy-windows.ps1",
  deployWindows,
  "New-ScheduledTaskTrigger -AtLogOn -User $watchdogUser",
  "Windows Desktop watchdog must recover Desktop after logon",
);
requireText(
  "packaging/windows/network-safety.ps1",
  networkSafety,
  "http://127.0.0.1:18081/api/control-status",
  "Windows network safety must use the allocation-light Guard status feed",
);
if (networkSafety.includes("/api/snapshot")) {
  errors.push(
    "packaging/windows/network-safety.ps1: watchdog must not serialize the full Guard snapshot",
  );
}
requireText(
  "scripts/deploy-windows.ps1",
  deployWindows,
  "-RunLevel Limited",
  "Windows Desktop watchdog must restart Desktop with the normal user token",
);
if (deployWindows.includes("browser_quic_policies = $browserQuicPolicies")) {
  errors.push(
    "scripts/deploy-windows.ps1: deployment must not persist Chromium QUIC policy ownership",
  );
}
if (/New-ItemProperty[\s\S]{0,120}QuicAllowed[\s\S]{0,120}-Value 0/.test(deployWindows)) {
  errors.push(
    "scripts/deploy-windows.ps1: deployment must not disable Chromium QUIC through machine policy",
  );
}
requireText(
  "scripts/deploy-windows.ps1",
  deployWindows,
  "WinDivert and the Guard setting",
  "Windows deployment must leave QUIC downgrade under runtime control",
);
requireText(
  "scripts/deploy-windows.ps1",
  deployWindows,
  "已恢复旧版",
  "Windows upgrades must restore browser QUIC policies written by older preview builds",
);
if (undeployWindows.includes("ProcessName -match '^(chrome|msedge|msedgewebview2)$'")) {
  errors.push(
    "scripts/undeploy-windows.ps1: uninstall must not stop ordinary browser processes by name",
  );
}
requireText(
  "scripts/undeploy-windows.ps1",
  undeployWindows,
  "Stop-Process -Id $pidValue -Force -ErrorAction SilentlyContinue",
  "Windows uninstall must tolerate process exit races",
);
requireText(
  "scripts/undeploy-windows.ps1",
  undeployWindows,
  "remainingGuards.Count",
  "Windows uninstall must verify Guard processes have exited",
);
requireText(
  "scripts/undeploy-windows.ps1",
  undeployWindows,
  "function Stop-ProductWatchdogProcesses",
  "Windows uninstall must terminate already-running product watchdogs",
);
requireText(
  "scripts/undeploy-windows.ps1",
  undeployWindows,
  "desktop-watchdog.ps1",
  "Windows uninstall must identify the installed Desktop watchdog process",
);
requireText(
  "scripts/undeploy-windows.ps1",
  undeployWindows,
  "network-safety.ps1",
  "Windows uninstall must identify the installed Network Safety watchdog process",
);
requireText(
  "scripts/undeploy-windows.ps1",
  undeployWindows,
  "$residualWatchdogs",
  "Windows uninstall must verify watchdog processes have exited",
);
requireText(
  "scripts/undeploy-windows.ps1",
  undeployWindows,
  "$residualDesktopProcesses",
  "Windows uninstall must verify Desktop has exited",
);
requireText(
  "scripts/undeploy-windows.ps1",
  undeployWindows,
  "com.agenticguard.desktop",
  "Windows uninstall must remove the Tauri WebView user-data directory",
);
requireBefore(
  "scripts/undeploy-windows.ps1",
  undeployWindows,
  "& takeown.exe /F $directory /R /A /D Y",
  "Remove-Item -LiteralPath $directory -Recurse -Force -ErrorAction Stop",
  "Windows uninstall must release the private-key ACL before deleting the product root",
);
requireText(
  "scripts/undeploy-windows.ps1",
  undeployWindows,
  "$browserQuicPolicyState",
  "Windows uninstall must restore Chromium QUIC policies written by older preview builds",
);
requireText(
  "scripts/undeploy-windows.ps1",
  undeployWindows,
  "function Get-TemporaryProductPaths",
  "Windows uninstall must identify product-owned temporary caches and logs",
);
requireText(
  "scripts/undeploy-windows.ps1",
  undeployWindows,
  "ai-captures|",
  "Windows uninstall must remove temporary AI capture bodies",
);
requireText(
  "scripts/undeploy-windows.ps1",
  undeployWindows,
  "credentials-[0-9a-f-]+",
  "Windows uninstall must remove temporary credential unpack directories",
);
requireText(
  "scripts/undeploy-windows.ps1",
  undeployWindows,
  "$residualTemporaryPaths",
  "Windows uninstall must verify temporary product data was removed",
);
const windowsUninstallPackage = read("packaging/windows/uninstall-package.ps1");
requireBefore(
  "packaging/windows/uninstall-package.ps1",
  windowsUninstallPackage,
  "$managedSysmon = Join-Path",
  "scripts\\uninstall-windows.ps1",
  "Windows uninstall must remove a managed Sysmon before deleting its binaries",
);
requireText(
  "packaging/windows/uninstall-package.ps1",
  windowsUninstallPackage,
  "AgenticGuard-uninstall-",
  "Windows uninstall transcript must stay outside the removed product directory",
);
requirePattern(
  "packaging/windows/installer.nsi.in",
  windowsInstaller,
  /AgenticGuard 部署失败[^\r\n]*\r?\n\s+SetErrorLevel 2\r?\n\s+Abort/,
  "NSIS must return a non-zero error after a failed deployment",
);
requirePattern(
  "packaging/windows/installer.nsi.in",
  windowsInstaller,
  /AgenticGuard 卸载未完整完成[^\r\n]*\r?\n\s+SetErrorLevel 2\r?\n\s+Abort\r?\n\s+\$\{EndIf\}\r?\n\s+DeleteRegKey HKLM/,
  "NSIS must stop before removing registration and return non-zero after a failed cleanup",
);
const windowsUninstallExitTest = read("scripts/test-windows-nsis-uninstall-exit.ps1");
requireText(
  "scripts/test-windows-nsis-uninstall-exit.ps1",
  windowsUninstallExitTest,
  "'/S', \"_?=$installDir\"",
  "Windows uninstall exit-code test must wait for the real in-place uninstaller",
);
requireText(
  "scripts/test-windows-nsis-uninstall-exit.ps1",
  windowsUninstallExitTest,
  "$uninstall.ExitCode -ne 2",
  "Windows uninstall exit-code test must verify a failed cleanup returns non-zero",
);
const windowsControl = read("packaging/windows/agenticguard-control.ps1");
requireText(
  "packaging/windows/agenticguard-control.ps1",
  windowsControl,
  "WinDivertDirectory = Join-Path $packageRoot 'bin'",
  "Windows credential import must copy WinDivert from the unpacked package",
);
requireText(
  "packaging/windows/agenticguard-control.ps1",
  windowsControl,
  "DesktopExecutable = Join-Path $packageRoot 'bin\\desktop\\AgenticGuard.exe'",
  "Windows credential import must copy Desktop from the unpacked package",
);

if (errors.length) {
  console.error("Cross-platform installer flow check failed:");
  for (const error of errors) console.error(`  ${error}`);
  process.exit(1);
}

console.log("Cross-platform installer flow check passed: macOS, Linux, Windows");
