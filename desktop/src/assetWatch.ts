export const LOCAL_CONVERSATION_DEBOUNCE_MS = 3_000;
export const LOCAL_CONVERSATION_MINIMUM_GAP_MS = 30_000;
export const LOCAL_CONVERSATION_QUIET_AFTER_SCAN_MS = 5_000;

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
