import { describe, expect, it } from "vitest";
import {
  LOCAL_CONVERSATION_DEBOUNCE_MS,
  LOCAL_CONVERSATION_MINIMUM_GAP_MS,
  LOCAL_CONVERSATION_QUIET_AFTER_SCAN_MS,
  watchedScanDelay,
} from "./assetWatch";

describe("local conversation watch timing", () => {
  it("debounces writes before requesting a scan", () => {
    expect(LOCAL_CONVERSATION_DEBOUNCE_MS).toBe(3000);
  });

  it("does not trigger another watched scan inside the minimum gap", () => {
    expect(watchedScanDelay(30_000, 25_000, 20_000)).toBe(LOCAL_CONVERSATION_MINIMUM_GAP_MS - 5_000);
  });

  it("waits for a recently finished full or manual scan to settle", () => {
    expect(watchedScanDelay(40_000, 0, 38_000)).toBe(LOCAL_CONVERSATION_QUIET_AFTER_SCAN_MS - 2_000);
    expect(watchedScanDelay(40_000, 25_000, 36_000))
      .toBe(LOCAL_CONVERSATION_MINIMUM_GAP_MS - 15_000);
  });

  it("allows a scan immediately once both avoidance windows have elapsed", () => {
    expect(watchedScanDelay(60_000, 30_000, 50_000)).toBe(0);
  });
});
