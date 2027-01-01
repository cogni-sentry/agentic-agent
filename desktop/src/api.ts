import { invoke } from "@tauri-apps/api/core";
import type { PageResult } from "./types";

type BridgeResponse = { status: number; body: string };

export type MacOSAccessState = {
  supported: boolean;
  pending: boolean;
  deferScan: boolean;
};

export const isTauri = typeof window !== "undefined" && Boolean(window.__TAURI_INTERNALS__);

function uiControlToken(): string | undefined {
  if (window.__AGENTICGUARD_UI_TOKEN__) return window.__AGENTICGUARD_UI_TOKEN__;
  const meta = document.querySelector<HTMLMetaElement>('meta[name="guard-ui-token"]');
  const value = meta?.content;
  return value && !value.startsWith("__") ? value : undefined;
}

export function guardBaseUrl(): string {
  if (!isTauri) return import.meta.env.VITE_GUARD_BASE_URL || "";
  return localStorage.getItem("agenticguard-base-url") || "http://127.0.0.1:18081";
}

async function browserRequest(method: string, path: string, body?: unknown): Promise<BridgeResponse> {
  const headers = new Headers();
  if (body !== undefined) headers.set("Content-Type", "application/json");
  if (!["GET", "HEAD"].includes(method)) {
    const token = uiControlToken();
    if (!token) {
      throw new Error("本机控制桥不可用。请从 AgenticGuard 桌面 App 打开此页面。");
    }
    headers.set("X-AgenticGuard-UI-Token", token);
  }
  const response = await fetch(`${guardBaseUrl()}${path}`, {
    method,
    headers,
    cache: "no-store",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return { status: response.status, body: await response.text() };
}

export async function guardRequest<T>(path: string, method = "GET", body?: unknown): Promise<T> {
  const canRetry = method === "GET" || method === "HEAD";
  const attempts = canRetry ? 6 : 1;
  let lastError: unknown;
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    try {
      let response: BridgeResponse;
      if (isTauri) {
        response = await invoke<BridgeResponse>("guard_request", {
          baseUrl: guardBaseUrl(),
          method,
          path,
          body: body === undefined ? null : JSON.stringify(body),
        });
      } else {
        response = await browserRequest(method, path, body);
      }
      if (response.status >= 200 && response.status < 300) {
        return response.body ? (JSON.parse(response.body) as T) : (undefined as T);
      }
      const failure = new Error(controlErrorMessage(response.body, response.status));
      if (!canRetry || ![502, 503, 504].includes(response.status)) throw failure;
      lastError = failure;
    } catch (cause) {
      lastError = cause;
      if (!canRetry) throw cause;
    }
    if (attempt + 1 < attempts) await delay(200 * (attempt + 1));
  }
  throw lastError instanceof Error ? lastError : new Error(String(lastError || "Guard request failed"));
}

function controlErrorMessage(body: string, status: number): string {
  const raw = body.trim();
  if (!raw) return `HTTP ${status}`;
  try {
    const payload = JSON.parse(raw) as { error?: unknown; message?: unknown };
    const message = typeof payload.error === "string"
      ? payload.error
      : typeof payload.message === "string"
        ? payload.message
        : "";
    return message.trim() || raw;
  } catch {
    return raw;
  }
}

export function guardErrorMessage(cause: unknown): string {
  const raw = cause instanceof Error ? cause.message : String(cause);
  if (/management platform is not configured|terminal is running in local-only mode|management (?:transport CA|client credentials) (?:is|are) unavailable/i.test(raw)) {
    return "尚未配置管理平台连接；当前以独立模式运行，本地保护不受影响。";
  }
  if (/guard traffic is paused/i.test(raw)) {
    return "保护当前已暂停；恢复保护后再检查连接。";
  }
  if (/local MITM data plane is not ready/i.test(raw)) {
    return "本机检查通道尚未就绪，请稍后重试或到“连接与修复”查看原因。";
  }
  if (/local guard request failed|error sending request|failed to fetch|load failed|connection refused|ECONNREFUSED/i.test(raw)) {
    return isTauri
      ? "本机 Guard 暂时不可达。桌面端正在尝试恢复并会自动重连；如果长时间未恢复，请到“检查与修复”查看状态。"
      : "本机 Guard 暂时不可达，页面会继续自动重试连接。";
  }
  return raw;
}

function delay(milliseconds: number): Promise<void> {
  return new Promise(resolve => window.setTimeout(resolve, milliseconds));
}

export async function configureUpstream(gateway: string, serverName: string): Promise<{ gateway: string; serverName: string }> {
  if (!isTauri) {
    throw new Error("上游连接配置仅支持 AgenticGuard Desktop App");
  }
  return invoke("configure_upstream", { gateway, serverName });
}

export async function importCredentials(packageBytes: number[], password: string): Promise<void> {
  if (!isTauri) {
    throw new Error("凭据导入仅支持 AgenticGuard Desktop App");
  }
  return invoke("import_credentials", { packageBytes, password });
}

export async function runUserAssetScan(mode: "processes" | "full" = "full"): Promise<string> {
  if (!isTauri) throw new Error("用户态资产扫描仅支持 AgenticGuard 桌面 App");
  return invoke("run_user_asset_scan", { mode });
}

export async function localConversationWatchState(): Promise<string> {
  if (!isTauri) return "";
  return invoke("local_conversation_watch_state");
}

export async function macosAccessState(): Promise<MacOSAccessState> {
  if (!isTauri) return { supported: false, pending: false, deferScan: false };
  return invoke("macos_access_state");
}

export async function openFullDiskAccessSettings(): Promise<void> {
  if (!isTauri) throw new Error("系统隐私设置仅能从 AgenticGuard 桌面 App 打开");
  return invoke("open_full_disk_access_settings");
}

export async function completeMacOSAccessOnboarding(): Promise<void> {
  if (!isTauri) throw new Error("macOS 授权确认仅支持 AgenticGuard 桌面 App");
  return invoke("complete_macos_access_onboarding");
}

export type BackgroundAlertNotice = {
  alertId: string;
  title: string;
  message: string;
  severity: "high" | "medium";
  actionLabel: string;
};

export async function showBackgroundAlertNotice(notice: BackgroundAlertNotice): Promise<void> {
  if (!isTauri) return;
  await invoke("show_alert_notification", { notice });
}

export async function getBackgroundAlertNotice(): Promise<BackgroundAlertNotice | null> {
  if (!isTauri) return null;
  return invoke<BackgroundAlertNotice | null>("get_alert_notification");
}

export async function dismissBackgroundAlertNotice(): Promise<void> {
  if (!isTauri) return;
  await invoke("dismiss_alert_notification");
}

export async function openAlertFromBackgroundNotice(): Promise<void> {
  if (!isTauri) return;
  await invoke("open_alert_from_notification");
}

export function guardURL(path: string): string {
  return `${guardBaseUrl()}${path}`;
}

export async function guardAllPages<T>(path: string, params: Record<string, string>): Promise<PageResult<T>> {
  const firstParams = new URLSearchParams({ ...params, page: "1", page_size: "100" });
  const first = await guardRequest<PageResult<T>>(`${path}?${firstParams}`);
  if (first.pages <= 1) return { ...first, items: [...first.items], page: 1, pages: 1 };
  const remaining = await Promise.all(
    Array.from({ length: Math.min(first.pages - 1, 49) }, (_, index) => {
      const pageParams = new URLSearchParams({ ...params, page: String(index + 2), page_size: "100" });
      return guardRequest<PageResult<T>>(`${path}?${pageParams}`);
    }),
  );
  return {
    items: [first, ...remaining].flatMap(page => page.items),
    total: first.total,
    page: 1,
    page_size: 100,
    pages: 1,
  };
}
