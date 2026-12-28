// @vitest-environment jsdom

import { afterEach, describe, expect, it, vi } from "vitest";
import { guardErrorMessage, guardRequest } from "./api";

describe("Guard control errors", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    delete (window as Window & { __AGENTICGUARD_UI_TOKEN__?: string }).__AGENTICGUARD_UI_TOKEN__;
  });

  it("extracts structured API errors instead of showing raw JSON", async () => {
    (window as Window & { __AGENTICGUARD_UI_TOKEN__?: string }).__AGENTICGUARD_UI_TOKEN__ = "test-token";
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({
      status: 502,
      text: async () => JSON.stringify({
        ok: false,
        error: "management platform is not configured; terminal is running in local-only mode",
      }),
    }));

    await expect(guardRequest("/api/gateway/check", "POST")).rejects.toThrow(
      "management platform is not configured; terminal is running in local-only mode",
    );
  });

  it("turns expected control failures into actionable Chinese messages", () => {
    expect(guardErrorMessage(new Error(
      "management platform is not configured; terminal is running in local-only mode",
    ))).toBe("尚未配置管理平台连接；当前以独立模式运行，本地保护不受影响。");
    expect(guardErrorMessage(new Error("guard traffic is paused")))
      .toBe("保护当前已暂停；恢复保护后再检查连接。");
  });
});
