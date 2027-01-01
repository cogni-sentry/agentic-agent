import type { SecurityFinding } from "./securityCenter";

export const ALERT_NOTIFICATIONS_STORAGE_KEY = "agenticguard-alert-notifications-v1";
const MAX_REMEMBERED_ALERTS = 500;

function uniqueAlertIDs(values: unknown[]): string[] {
  const result: string[] = [];
  const seen = new Set<string>();
  for (const value of values) {
    if (typeof value !== "string") continue;
    const id = value.trim();
    if (!id || seen.has(id)) continue;
    seen.add(id);
    result.push(id);
  }
  return result.slice(-MAX_REMEMBERED_ALERTS);
}

export function parseAlertNotificationIDs(raw: string | null): string[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? uniqueAlertIDs(parsed) : [];
  } catch {
    return [];
  }
}

export function readAlertNotificationIDs(): string[] {
  if (typeof window === "undefined") return [];
  try {
    return parseAlertNotificationIDs(
      window.localStorage.getItem(ALERT_NOTIFICATIONS_STORAGE_KEY),
    );
  } catch {
    return [];
  }
}

export function saveAlertNotificationIDs(ids: string[]): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(
      ALERT_NOTIFICATIONS_STORAGE_KEY,
      JSON.stringify(uniqueAlertIDs(ids)),
    );
  } catch {
    // Notification delivery must still work for the current session.
  }
}

export function actionableAlertFindings(
  findings: readonly SecurityFinding[],
): SecurityFinding[] {
  return findings.filter(finding => (
    Boolean(finding.id)
    && (finding.level === "high" || finding.level === "medium")
  ));
}

export function unseenAlertFindings(
  findings: readonly SecurityFinding[],
  notifiedIDs: readonly string[],
): SecurityFinding[] {
  const notified = new Set(notifiedIDs);
  return actionableAlertFindings(findings)
    .filter(finding => !notified.has(finding.id));
}

export function rememberAlertNotificationIDs(
  currentIDs: readonly string[],
  findings: readonly SecurityFinding[],
): string[] {
  return uniqueAlertIDs([
    ...currentIDs,
    ...findings.map(finding => finding.id),
  ]);
}

export type AlertDeliveryPlan = {
  alerts: SecurityFinding[];
  notifiedIDs: string[];
  target: "none" | "in_app" | "background_window";
};

// Fresh alerts are delivered in either the main window or the dedicated
// background notice window. Clicking the notice opens the main application.
export function planAlertDelivery(
  findings: readonly SecurityFinding[],
  notifiedIDs: readonly string[],
  foreground: boolean,
): AlertDeliveryPlan {
  const alerts = unseenAlertFindings(findings, notifiedIDs);
  if (!alerts.length) {
    return { alerts: [], notifiedIDs: [...notifiedIDs], target: "none" };
  }
  return {
    alerts,
    notifiedIDs: rememberAlertNotificationIDs(notifiedIDs, alerts),
    target: foreground ? "in_app" : "background_window",
  };
}
