import type { Snapshot } from "./types";

export type AlertDisposition = "deleted" | "false_positive";

export type AlertDispositionEntry = {
  id: string;
  suppressionKey: string;
  status: AlertDisposition;
  updatedAt: string;
};

export type AlertDispositions = Record<string, AlertDispositionEntry>;

export const ALERT_DISPOSITIONS_STORAGE_KEY = "agenticguard-alert-dispositions-v1";

function isDisposition(value: unknown): value is AlertDisposition {
  return value === "deleted" || value === "false_positive";
}

function isEntry(value: unknown): value is AlertDispositionEntry {
  if (!value || typeof value !== "object") return false;
  const candidate = value as Partial<AlertDispositionEntry>;
  return typeof candidate.id === "string"
    && typeof candidate.suppressionKey === "string"
    && isDisposition(candidate.status)
    && typeof candidate.updatedAt === "string";
}

export function readAlertDispositions(): AlertDispositions {
  if (typeof window === "undefined") return {};
  try {
    const parsed = JSON.parse(window.localStorage.getItem(ALERT_DISPOSITIONS_STORAGE_KEY) || "{}") as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    const dispositions: AlertDispositions = {};
    for (const [key, value] of Object.entries(parsed as Record<string, unknown>)) {
      if (isEntry(value)) dispositions[key] = value;
    }
    return dispositions;
  } catch {
    return {};
  }
}

export function saveAlertDispositions(dispositions: AlertDispositions): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(ALERT_DISPOSITIONS_STORAGE_KEY, JSON.stringify(dispositions));
  } catch {
    // Alert handling must still work for the current session when storage is
    // unavailable (for example in a hardened WebView).
  }
}

export function applyAlertDispositions(
  snapshot: Snapshot,
  dispositions: AlertDispositions,
): Snapshot {
  const entries = Object.values(dispositions);
  const suppressedIDs = new Set<string>();
  const suppressedKeys = new Set<string>();
  for (const entry of entries) {
    if (entry.status === "deleted") {
      suppressedIDs.add(entry.id);
    } else {
      suppressedKeys.add(entry.suppressionKey);
    }
  }
  return {
    ...snapshot,
    suppressed_security_finding_ids: [...suppressedIDs],
    suppressed_security_finding_keys: [...suppressedKeys],
  };
}

export function setAlertDisposition(
  current: AlertDispositions,
  finding: { id: string; suppressionKey: string },
  status: AlertDisposition,
): AlertDispositions {
  return {
    ...current,
    [finding.id]: {
      id: finding.id,
      suppressionKey: finding.suppressionKey,
      status,
      updatedAt: new Date().toISOString(),
    },
  };
}
