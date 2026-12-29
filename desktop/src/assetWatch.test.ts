import { describe, expect, it } from "vitest";
import {
  FULL_ASSET_SCAN_INTERVAL_MS,
  FULL_ASSET_SCAN_STORAGE_KEY,
  assetScanModes,
  LOCAL_CONVERSATION_DEBOUNCE_MS,
  LOCAL_CONVERSATION_MINIMUM_GAP_MS,
  LOCAL_CONVERSATION_QUIET_AFTER_SCAN_MS,
  nextFullScanDelay,
  readLastFullAssetScan,
  watchedScanDelay,
  writeLastFullAssetScan,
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

  it("does not repeat process discovery inside a full scan", () => {
    expect(assetScanModes("full")).toEqual(["full"]);
    expect(assetScanModes("watch")).toEqual(["processes"]);
  });

  it("schedules the next full scan from completion instead of start", () => {
    expect(nextFullScanDelay(1_000_000, 500_000)).toBe(
      FULL_ASSET_SCAN_INTERVAL_MS - 500_000,
    );
    expect(nextFullScanDelay(2_000_000, 500_000)).toBe(0);
    expect(nextFullScanDelay(1_000_000, 0)).toBe(0);
  });

  it("persists and validates the last completed full scan", () => {
    const values = new Map<string, string>();
    const storage = {
      getItem: (key: string) => values.get(key) ?? null,
      setItem: (key: string, value: string) => { values.set(key, value); },
    };
    writeLastFullAssetScan(storage, 123_456);
    expect(values.get(FULL_ASSET_SCAN_STORAGE_KEY)).toBe("123456");
    expect(readLastFullAssetScan(storage)).toBe(123_456);
    values.set(FULL_ASSET_SCAN_STORAGE_KEY, "not-a-time");
    expect(readLastFullAssetScan(storage)).toBe(0);
  });
});
