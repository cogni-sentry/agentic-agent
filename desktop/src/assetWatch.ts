export const LOCAL_CONVERSATION_DEBOUNCE_MS = 3_000;
export const LOCAL_CONVERSATION_MINIMUM_GAP_MS = 30_000;
export const LOCAL_CONVERSATION_QUIET_AFTER_SCAN_MS = 5_000;
export const FULL_ASSET_SCAN_INTERVAL_MS = 15 * 60 * 1000;
export const HIDDEN_WATCH_INTERVAL_MS = 30_000;
export const FULL_ASSET_SCAN_STORAGE_KEY = "agenticguard-last-full-asset-scan-v1";

type StorageLike = Pick<Storage, "getItem" | "setItem">;

export type AssetScanKind = "full" | "watch";

// A full inventory already contains process discovery. Startup may run one
// separate process preview for fast first paint, but a full scan must never
// repeat that pass.
export function assetScanModes(
  kind: AssetScanKind,
): readonly ("processes" | "full")[] {
  if (kind === "watch") return ["processes"];
  return ["full"];
}

export function nextFullScanDelay(
  now: number,
  lastScanCompletedAt: number,
  interval = FULL_ASSET_SCAN_INTERVAL_MS,
): number {
  if (lastScanCompletedAt <= 0) return 0;
  return Math.max(0, lastScanCompletedAt + interval - now);
}

export function readLastFullAssetScan(storage: StorageLike): number {
  try {
    const value = Number(storage.getItem(FULL_ASSET_SCAN_STORAGE_KEY));
    return Number.isFinite(value) && value > 0 ? value : 0;
  } catch {
    return 0;
  }
}

export function writeLastFullAssetScan(storage: StorageLike, completedAt: number): void {
  if (!Number.isFinite(completedAt) || completedAt <= 0) return;
  try {
    storage.setItem(FULL_ASSET_SCAN_STORAGE_KEY, String(completedAt));
  } catch {
    // Private/storage-restricted WebViews can deny localStorage. Scheduling
    // remains correct for the current window; only persistence is lost.
  }
}

// Watcher callbacks only collect metadata; this policy decides when it is safe
// to spend CPU on a user-session scan. It prevents burst writes from causing a
// scan per write and backs off while an earlier scan is still settling.
export function watchedScanDelay(
  now: number,
  lastWatchScanAt: number,
  lastScanCompletedAt: number,
): number {
  const remainingGap = lastWatchScanAt > 0
    ? Math.max(0, LOCAL_CONVERSATION_MINIMUM_GAP_MS - (now - lastWatchScanAt))
    : 0;
  const remainingQuiet = lastScanCompletedAt > 0
    ? Math.max(0, LOCAL_CONVERSATION_QUIET_AFTER_SCAN_MS - (now - lastScanCompletedAt))
    : 0;
  return Math.max(remainingGap, remainingQuiet);
}
