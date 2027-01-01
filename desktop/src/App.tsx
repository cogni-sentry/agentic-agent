import { useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import {
  completeMacOSAccessOnboarding,
  configureUpstream,
  dismissBackgroundAlertNotice,
  guardErrorMessage,
  guardRequest,
  isTauri,
  localConversationWatchState,
  macosAccessState,
  openFullDiskAccessSettings,
  runUserAssetScan,
  showBackgroundAlertNotice,
  type BackgroundAlertNotice,
} from "./api";
import {
  applyAlertDispositions,
  readAlertDispositions,
  saveAlertDispositions,
  setAlertDisposition,
  type AlertDisposition,
} from "./alertDispositions";
import {
  actionableAlertFindings,
  readAlertNotificationIDs,
  rememberAlertNotificationIDs,
  saveAlertNotificationIDs,
  planAlertDelivery,
} from "./alertNotifications";
import { consumerProtectionState, recommendedProtection } from "./consumer";
import { securityNavigationCount } from "./securityOverview";
import {
  securityCenter,
  securityLevelLabel,
  type SecurityFinding,
} from "./securityCenter";
import { formatTime } from "./lib";
import type { Asset, ReproxyResult, Snapshot } from "./types";
import { useGuard } from "./useGuard";
import { HomePage } from "./pages/HomePage";
import { ActivityPage } from "./pages/ActivityPage";
import { SecurityPage } from "./pages/SecurityPage";
import { AppsPage } from "./pages/AppsPage";
import { OverviewPage } from "./pages/OverviewPage";
import { AssetsPage } from "./pages/AssetsPage";
import { RuntimePage } from "./pages/RuntimePage";
import { PolicyPage } from "./pages/PolicyPage";
import { ExternalAccessPage } from "./pages/ExternalAccessPage";
import { DiagnosticsPage } from "./pages/DiagnosticsPage";
import { AlertManagementPage } from "./pages/AlertManagementPage";
import { MacOSAccessDialog } from "./components/MacOSAccessDialog";
import {
  HIDDEN_WATCH_INTERVAL_MS,
  LOCAL_CONVERSATION_DEBOUNCE_MS,
  assetScanModes,
  nextFullScanDelay,
  readLastFullAssetScan,
  watchedScanDelay,
  writeLastFullAssetScan,
} from "./assetWatch";
import { CredentialImport } from "./components/CredentialImport";
import { Spinner } from "./components/Primitives";
import { applyLocale, readLocale, setLocale, type AppLocale } from "./i18n";

type RuntimeView = "agents" | "sessions";
type ConsumerPage = "home" | "security" | "activity" | "apps";
type AdvancedPage = "overview" | "alerts" | "assets" | "runtime" | "policy" | "external" | "diagnostics";
type AppArea = "consumer" | "advanced";
type Toast = {
  id: number;
  message: string;
  tone: "success" | "error" | "alert";
  title?: string;
  severity?: "high" | "medium";
  actionLabel?: string;
  onAction?: () => void;
};

const consumerNav: Array<{ id: ConsumerPage; label: string; icon: string }> = [
  { id: "home", label: "首页", icon: "M4 11.5L12 5l8 6.5V20h-5v-6H9v6H4z" },
  { id: "security", label: "安全检查", icon: "M12 3l7 3v5c0 4.6-2.8 8-7 10-4.2-2-7-5.4-7-10V6l7-3z" },
  { id: "apps", label: "我的 AI 应用", icon: "M5 5h6v6H5zM13 5h6v6h-6zM5 13h6v6H5zM13 13h6v6h-6z" },
  { id: "activity", label: "近期动态", icon: "M4 13h3l2-6 4 11 2-5h5" },
];

const advancedNav: Array<{ id: AdvancedPage; label: string; description: string; icon: string }> = [
  { id: "overview", label: "保护概况", description: "保护状态、使用趋势与资源占用", icon: "M4 19V9m5 10V5m5 14v-7m5 7V7" },
  { id: "alerts", label: "检查记录", description: "查看检查结果和处理建议", icon: "M12 4l9 16H3L12 4zM12 9v5M12 17h.01" },
  { id: "assets", label: "AI 应用与资源", description: "查看发现的应用、网站和扩展", icon: "M4 5h16v14H4zM8 9h8M8 13h5" },
  { id: "runtime", label: "连接与活动", description: "查看 AI 应用的连接情况", icon: "M3 12h4l2.5 6 5-12 2.5 6h4" },
  { id: "policy", label: "保护设置", description: "暂停或恢复应用保护", icon: "M12 3l7 3v5c0 4.6-2.8 8-7 10-4.2-2-7-5.4-7-10V6l7-3z" },
  { id: "external", label: "外链管控", description: "管控 AI 智能体的域名与 API", icon: "M5 12h14M12 5l7 7-7 7" },
  { id: "diagnostics", label: "连接与修复", description: "处理无法连接或扫描问题", icon: "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM4.6 15a8 8 0 0 1 0-6M19.4 9a8 8 0 0 1 0 6" },
];

type AppLocation = {
  area: AppArea;
  consumerPage?: ConsumerPage;
  advancedPage?: AdvancedPage;
};

function locationForPath(pathname: string): AppLocation {
  if (pathname === "/apps") return { area: "consumer", consumerPage: "apps" };
  if (pathname === "/security") return { area: "consumer", consumerPage: "security" };
  if (pathname === "/activity") return { area: "consumer", consumerPage: "activity" };
  if (pathname === "/advanced/assets" || pathname === "/agents" || pathname === "/skills") return { area: "advanced", advancedPage: "assets" };
  if (pathname === "/advanced/overview") return { area: "advanced", advancedPage: "overview" };
  if (pathname === "/advanced/alerts" || pathname === "/alerts") return { area: "advanced", advancedPage: "alerts" };
  if (pathname === "/advanced/network" || pathname === "/network") return { area: "advanced", advancedPage: "runtime" };
  if (pathname === "/advanced/policy" || pathname === "/domains") return { area: "advanced", advancedPage: "policy" };
  if (pathname === "/advanced/external") return { area: "advanced", advancedPage: "external" };
  if (pathname === "/advanced/diagnostics" || pathname === "/diagnostics") return { area: "advanced", advancedPage: "diagnostics" };
  return { area: "consumer", consumerPage: "home" };
}

function alertIDForLocation(): string {
  if (window.location.pathname !== "/security") return "";
  return new URLSearchParams(window.location.search).get("alert") || "";
}

function pathForLocation(area: AppArea, consumerPage: ConsumerPage, advancedPage: AdvancedPage): string {
  if (area === "consumer") {
    if (consumerPage === "apps") return "/apps";
    if (consumerPage === "security") return "/security";
    if (consumerPage === "activity") return "/activity";
    return "/";
  }
  return `/advanced/${advancedPage === "runtime" ? "network" : advancedPage}`;
}

function pageTitle(area: AppArea, consumerPage: ConsumerPage, advancedPage: AdvancedPage): string {
  if (area === "consumer") return consumerNav.find(item => item.id === consumerPage)?.label || "首页";
  return advancedNav.find(item => item.id === advancedPage)?.label || "更多工具";
}

export default function App() {
  const { snapshot, loading, error, lastUpdated, refresh } = useGuard();
  const initialLocation = locationForPath(window.location.pathname);
  const [area, setArea] = useState<AppArea>(initialLocation.area);
  const [consumerPage, setConsumerPage] = useState<ConsumerPage>(initialLocation.consumerPage || "home");
  const [advancedPage, setAdvancedPage] = useState<AdvancedPage>(initialLocation.advancedPage || "policy");
  const [selectedAsset, setSelectedAsset] = useState("");
  const [runtimeView, setRuntimeView] = useState<RuntimeView>(initialLocation.advancedPage === "runtime" ? "sessions" : "agents");
  const [runtimeAsset, setRuntimeAsset] = useState("");
  const [selectedAlertId, setSelectedAlertId] = useState(alertIDForLocation);
  const [alertDispositions, setAlertDispositions] = useState(readAlertDispositions);
  const [notifiedAlertIDs, setNotifiedAlertIDs] = useState(readAlertNotificationIDs);
  const [theme, setTheme] = useState(() => localStorage.getItem("agenticguard-theme") || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));
  const [locale, setLocaleState] = useState<AppLocale>(() => readLocale());
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [appForeground, setAppForeground] = useState(() => (
    document.visibilityState === "visible" && document.hasFocus()
  ));
  const [busy, setBusy] = useState(false);
  const [macOSAccess, setMacOSAccess] = useState({ supported: false, pending: false, deferScan: true });
  const [macOSAccessDialogOpen, setMacOSAccessDialogOpen] = useState(false);
  const [macOSAccessBusy, setMacOSAccessBusy] = useState(false);
  const [macOSAccessError, setMacOSAccessError] = useState("");
  const [userScanRequest, setUserScanRequest] = useState(0);
  const fullScanRunning = useRef(false);
  const watchScanRunning = useRef(false);
  const handledUserScanRequest = useRef(0);
  const contentRef = useRef<HTMLDivElement>(null);
  const activeAlertToast = useRef<{ id: number; notice: BackgroundAlertNotice } | null>(null);
  const alertBaselineEstablished = useRef(false);
  const visibleSnapshot = useMemo(
    () => snapshot ? applyAlertDispositions(snapshot, alertDispositions) : snapshot,
    [alertDispositions, snapshot],
  );

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("agenticguard-theme", theme);
  }, [theme]);

  useEffect(() => {
    applyLocale(locale);
  }, [locale]);

  useEffect(() => {
    saveAlertDispositions(alertDispositions);
  }, [alertDispositions]);

  useEffect(() => {
    const applyForeground = (foreground: boolean) => {
      setAppForeground(foreground);
      if (!foreground) {
        // Move an alert that was already visible into the dedicated notice
        // window, then remove the full-window toast so it cannot linger behind
        // another application.
        const pending = activeAlertToast.current;
        activeAlertToast.current = null;
        setToasts(current => current.filter(toast => toast.tone !== "alert"));
        if (pending) {
          void showBackgroundAlertNotice(pending.notice).catch(cause => {
            console.error("background alert notice failed", cause);
          });
        }
      } else {
        void dismissBackgroundAlertNotice().catch(cause => {
          console.error("dismiss background alert notice failed", cause);
        });
      }
    };
    const syncForeground = () => {
      applyForeground(document.visibilityState === "visible" && document.hasFocus());
    };
    window.addEventListener("focus", syncForeground);
    window.addEventListener("blur", syncForeground);
    document.addEventListener("visibilitychange", syncForeground);
    syncForeground();
    let active = true;
    let stopWindowFocus: (() => void) | undefined;
    let stopLifecycleFocus: (() => void) | undefined;
    if (isTauri) {
      const appWindow = getCurrentWindow();
      void appWindow.isFocused().then(focused => {
        if (active) applyForeground(focused);
      });
      void appWindow.onFocusChanged(event => {
        if (active) applyForeground(event.payload);
      }).then(stop => {
        if (active) stopWindowFocus = stop;
        else stop();
      });
      void listen<boolean>("agenticguard:foreground", event => {
        if (active) applyForeground(event.payload);
      }).then(stop => {
        if (active) stopLifecycleFocus = stop;
        else stop();
      });
    }
    return () => {
      active = false;
      window.removeEventListener("focus", syncForeground);
      window.removeEventListener("blur", syncForeground);
      document.removeEventListener("visibilitychange", syncForeground);
      stopWindowFocus?.();
      stopLifecycleFocus?.();
    };
  }, []);

  useEffect(() => {
    const syncDispositions = () => setAlertDispositions(readAlertDispositions());
    window.addEventListener("storage", syncDispositions);
    return () => window.removeEventListener("storage", syncDispositions);
  }, []);

  useEffect(() => {
    contentRef.current?.scrollTo({ top: 0 });
  }, [area, advancedPage, consumerPage, selectedAlertId]);

  useEffect(() => {
    if (isTauri) return;
    const restoreLocation = () => {
      const restored = locationForPath(window.location.pathname);
      setArea(restored.area);
      if (restored.area === "consumer") {
        setConsumerPage(restored.consumerPage || "home");
        setSelectedAlertId(alertIDForLocation());
      } else {
        setSelectedAlertId("");
      }
      if (restored.area === "advanced") {
        setAdvancedPage(restored.advancedPage || "policy");
        if (restored.advancedPage === "runtime") setRuntimeView("sessions");
      }
    };
    window.addEventListener("popstate", restoreLocation);
    return () => window.removeEventListener("popstate", restoreLocation);
  }, []);

  useEffect(() => {
    if (!isTauri) return;
    let active = true;
    void macosAccessState()
      .then(state => {
        if (!active) return;
        setMacOSAccess(state);
        setMacOSAccessDialogOpen(state.pending);
      })
      .catch(cause => {
        if (active) setMacOSAccessError(cause instanceof Error ? cause.message : String(cause));
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!isTauri || !macOSAccess.supported || macOSAccess.deferScan) return;
    let active = true;
    let retryTimer: number | undefined;
    let debounceTimer: number | undefined;
    let fullTimer: number | undefined;
    let initialPreviewTimer: number | undefined;
    let watchTimer: number | undefined;
    let retryDelay = 30_000;
    let lastScanCompletedAt = 0;
    let lastWatchScanAt = 0;
    let watchPending = false;
    let fullPending = false;
    let watchCheckRunning = false;
    let previousWatchToken = "";
    const forcedScan = userScanRequest !== handledUserScanRequest.current;
    handledUserScanRequest.current = userScanRequest;
    let lastFullAttemptAt = forcedScan
      ? 0
      : readLastFullAssetScan(window.localStorage);
    const debounceDelay = LOCAL_CONVERSATION_DEBOUNCE_MS;
    const initialScanDelay = 2_500;

    const scheduleWatchScan = (delay = debounceDelay) => {
      if (!active) return;
      if (debounceTimer !== undefined) window.clearTimeout(debounceTimer);
      debounceTimer = window.setTimeout(() => void runWatchedScan(), delay);
    };

    const runWatchedScan = async () => {
      if (!active) return;
      if (watchScanRunning.current) {
        watchPending = true;
        return;
      }
      const now = Date.now();
      const wait = watchedScanDelay(now, lastWatchScanAt, lastScanCompletedAt);
      if (wait > 0) {
        scheduleWatchScan(wait);
        return;
      }
      lastWatchScanAt = Date.now();
      await runScan("watch");
    };

    const runScan = async (kind: "full" | "watch"): Promise<boolean> => {
      if (!active) return false;
      const running = kind === "full" ? fullScanRunning : watchScanRunning;
      if (running.current) {
        if (kind === "watch") watchPending = true;
        return false;
      }
      running.current = true;
      if (kind === "watch") watchPending = false;
      let completed = false;
      try {
        // Full discovery already includes process discovery. The initial
        // process preview is a separate, single timer, so a full scan must
        // never repeat that pass.
        const modes = assetScanModes(kind);
        for (const mode of modes) {
          const payload = JSON.parse(await runUserAssetScan(mode)) as {
            assets?: Array<Record<string, unknown>>;
            report?: { coverage?: { complete?: boolean } };
            [key: string]: unknown;
          };
          if (Array.isArray(payload.assets)) {
            payload.assets = payload.assets.map(asset => {
              const metadataOnly = { ...asset };
              delete metadataOnly.local_sessions;
              return metadataOnly;
            });
          }
          await guardRequest("/api/assets/inventory", "POST", payload);
          if (active) await refresh();
        }
        completed = true;
        if (retryTimer !== undefined) window.clearTimeout(retryTimer);
        retryTimer = undefined;
        retryDelay = 30_000;
      } catch (cause) {
        if (active) {
          console.error("user asset scan failed", cause);
          window.clearTimeout(retryTimer);
          retryTimer = window.setTimeout(
            () => void (kind === "full" ? runScheduledFullScan() : runScan("watch")),
            retryDelay,
          );
          retryDelay = Math.min(retryDelay * 2, 5 * 60_000);
        }
      } finally {
        running.current = false;
        lastScanCompletedAt = Date.now();
        if (watchPending && active && !watchScanRunning.current) {
          watchPending = false;
          scheduleWatchScan();
        }
      }
      return completed;
    };

    const runScheduledFullScan = async () => {
      fullTimer = undefined;
      if (!active) return;
      if (document.visibilityState === "hidden") {
        fullPending = true;
        return;
      }
      if (fullScanRunning.current) {
        fullTimer = window.setTimeout(() => void runScheduledFullScan(), 1_000);
        return;
      }
      const completed = await runScan("full");
      if (!active || !completed) return;
      lastFullAttemptAt = Date.now();
      // Bounded scans are valid completed attempts even when their report
      // records coverage limits. Persist them so reopening Desktop does not
      // immediately launch another full-home scan.
      writeLastFullAssetScan(window.localStorage, lastFullAttemptAt);
      scheduleFullScan();
    };

    const scheduleFullScan = (delay?: number) => {
      if (!active) return;
      if (fullTimer !== undefined) window.clearTimeout(fullTimer);
      const wait = delay ?? (
        lastFullAttemptAt > 0
          ? nextFullScanDelay(Date.now(), lastFullAttemptAt)
          : initialScanDelay
      );
      fullTimer = window.setTimeout(() => void runScheduledFullScan(), wait);
    };

    const checkForLocalConversationChanges = async () => {
      if (!active || watchCheckRunning) return;
      watchCheckRunning = true;
      try {
        const token = await localConversationWatchState();
        if (!token) return;
        if (!previousWatchToken) {
          previousWatchToken = token;
          return;
        }
        if (token === previousWatchToken) return;
        previousWatchToken = token;
        watchPending = true;
        // IndexedDB/LevelDB and JSONL writes often arrive as a burst. Waiting
        // for quiet after the latest metadata change collapses that burst into
        // one lightweight process/local-history scan.
        scheduleWatchScan();
      } catch (cause) {
        console.error("local conversation watch failed", cause);
      } finally {
        watchCheckRunning = false;
      }
    };

    const resetWatchTimer = () => {
      if (watchTimer !== undefined) window.clearInterval(watchTimer);
      watchTimer = window.setInterval(
        () => void checkForLocalConversationChanges(),
        document.visibilityState === "hidden" ? HIDDEN_WATCH_INTERVAL_MS : 5_000,
      );
    };
    const handleVisibility = () => {
      resetWatchTimer();
      if (document.visibilityState === "visible" && fullPending) {
        fullPending = false;
        scheduleFullScan(0);
      }
    };

    initialPreviewTimer = window.setTimeout(() => {
      if (document.visibilityState !== "hidden") void runScan("watch");
    }, 2_000);
    scheduleFullScan();
    resetWatchTimer();
    void checkForLocalConversationChanges();
    document.addEventListener("visibilitychange", handleVisibility);
    return () => {
      active = false;
      window.clearTimeout(initialPreviewTimer);
      if (fullTimer !== undefined) window.clearTimeout(fullTimer);
      if (watchTimer !== undefined) window.clearInterval(watchTimer);
      window.clearTimeout(retryTimer);
      window.clearTimeout(debounceTimer);
      document.removeEventListener("visibilitychange", handleVisibility);
    };
  }, [macOSAccess.deferScan, macOSAccess.pending, refresh, userScanRequest]);

  const dismissToast = (id: number) => {
    setToasts(current => current.filter(item => item.id !== id));
  };

  const notify = (message: string, tone: "success" | "error" = "success") => {
    const id = Date.now() + Math.random();
    setToasts(current => [...current, { id, message, tone }]);
    window.setTimeout(() => dismissToast(id), 4500);
  };

  const syncPath = (
    nextArea: AppArea,
    nextConsumer: ConsumerPage,
    nextAdvanced: AdvancedPage,
    nextAlertId = "",
  ) => {
    if (isTauri) return;
    const basePath = pathForLocation(nextArea, nextConsumer, nextAdvanced);
    const nextPath = nextAlertId
      ? `${basePath}?alert=${encodeURIComponent(nextAlertId)}`
      : basePath;
    if (`${window.location.pathname}${window.location.search}` !== nextPath) {
      window.history.pushState({}, "", nextPath);
    }
  };

  const navigateConsumer = (next: ConsumerPage) => {
    setArea("consumer");
    setConsumerPage(next);
    setSelectedAlertId("");
    syncPath("consumer", next, advancedPage);
  };

  const navigateAdvanced = (next: AdvancedPage = "policy") => {
    setArea("advanced");
    setAdvancedPage(next);
    if (next === "runtime") setRuntimeView("sessions");
    syncPath("advanced", consumerPage, next);
  };

  const openSecurityAlertID = (alertID: string) => {
    setArea("consumer");
    setConsumerPage("security");
    setSelectedAlertId(alertID);
    syncPath("consumer", "security", advancedPage, alertID);
  };

  const openSecurityAlert = (finding: SecurityFinding) => {
    openSecurityAlertID(finding.id);
  };

  useEffect(() => {
    if (!isTauri) return;
    let active = true;
    let stopListening: (() => void) | undefined;
    void listen<string>("agenticguard:open-alert", event => {
      if (active) openSecurityAlertID(event.payload);
    }).then(stop => {
      if (active) stopListening = stop;
      else stop();
    });
    return () => {
      active = false;
      stopListening?.();
    };
  }, [advancedPage]);

  useEffect(() => {
    if (!visibleSnapshot) return;
    const findings = actionableAlertFindings(securityCenter(visibleSnapshot).findings);
    if (!alertBaselineEstablished.current) {
      alertBaselineEstablished.current = true;
      const baselineIDs = rememberAlertNotificationIDs(notifiedAlertIDs, findings);
      setNotifiedAlertIDs(baselineIDs);
      saveAlertNotificationIDs(baselineIDs);
      return;
    }
    const delivery = planAlertDelivery(
      findings,
      notifiedAlertIDs,
      appForeground,
    );
    const freshAlerts = delivery.alerts;
    if (!freshAlerts.length) return;

    const nextNotifiedIDs = delivery.notifiedIDs;
    setNotifiedAlertIDs(nextNotifiedIDs);
    saveAlertNotificationIDs(nextNotifiedIDs);

    const primary = freshAlerts[0];
    const toastID = Date.now() + Math.random();
    const message = freshAlerts.length === 1
      ? primary.title
      : `${primary.title}；另有 ${freshAlerts.length - 1} 条新告警`;
    const notice: BackgroundAlertNotice = {
      alertId: primary.id,
      title: "新告警",
      message,
      severity: primary.level === "high" ? "high" : "medium",
      actionLabel: "查看告警",
    };
    if (delivery.target === "background_window") {
      void showBackgroundAlertNotice(notice).catch(cause => {
        console.error("background alert notice failed", cause);
      });
      return;
    }
    activeAlertToast.current = { id: toastID, notice };
    setToasts(current => [
      ...current.filter(item => item.tone !== "alert"),
      {
        id: toastID,
        tone: "alert",
        title: notice.title,
        message,
        severity: notice.severity,
        actionLabel: notice.actionLabel,
        onAction: () => {
          activeAlertToast.current = null;
          dismissToast(toastID);
          openSecurityAlert(primary);
        },
      },
    ]);
    window.setTimeout(() => {
      if (activeAlertToast.current?.id === toastID) activeAlertToast.current = null;
      dismissToast(toastID);
    }, 12_000);
  }, [appForeground, notifiedAlertIDs, visibleSnapshot]);

  const closeSecurityAlert = () => {
    setSelectedAlertId("");
    syncPath("consumer", "security", advancedPage);
  };

  const disposeSecurityAlert = (finding: SecurityFinding, status: AlertDisposition) => {
    const next = setAlertDisposition(alertDispositions, finding, status);
    setAlertDispositions(next);
    saveAlertDispositions(next);
    setSelectedAlertId("");
    if (area === "consumer") {
      syncPath("consumer", "security", advancedPage);
    } else {
      syncPath("advanced", consumerPage, advancedPage);
    }
    notify(
      status === "false_positive"
        ? "已标为误报，同一问题以后不再提示"
        : "已删除这条告警，AI 会话和本机保护不受影响",
      "success",
    );
  };

  const runMutation = async (operation: () => Promise<unknown>, success: string) => {
    setBusy(true);
    try {
      await operation();
      notify(success, "success");
      await refresh();
    } catch (cause) {
      notify(guardErrorMessage(cause), "error");
    } finally {
      setBusy(false);
    }
  };

  const toggleProcess = async (policyId: string, enabled: boolean) => {
    await runMutation(
      () => guardRequest(`/api/processes/${encodeURIComponent(policyId)}`, "PUT", { enabled }),
      enabled ? "已开启这个应用的 AI 连接检查" : "已暂停这个应用的 AI 连接检查",
    );
  };

  const toggleAsset = async (asset: Asset, enabled: boolean) => {
    if (!asset.policy_id) {
      notify("Guard 暂时不能直接管理这个应用的连接保护", "error");
      return;
    }
    await toggleProcess(asset.policy_id, enabled);
  };

  const toggleGlobal = async (enabled: boolean) => {
    await runMutation(
      () => guardRequest("/api/proxy", "PUT", { enabled }),
      enabled ? "本机保护已恢复" : "本机保护已暂停；AI 应用仍可联网",
    );
  };

  const toggleQUICDowngrade = async (enabled: boolean) => {
    await runMutation(
      () => guardRequest("/api/quic-downgrade", "PUT", { enabled }),
      enabled
        ? "已开启 QUIC 降级，客户端将回退到可检查的 TLS"
        : "已关闭 QUIC 降级，UDP/443 将恢复原始路径",
    );
  };

  const applyRecommendedProtection = async () => {
    const gaps = recommendedProtection(snapshot as Snapshot);
    if (!gaps.apps.length) {
      notify("正在使用的 AI 已经完整受保护", "success");
      return;
    }
    setBusy(true);
    try {
      for (const asset of gaps.apps) {
        await guardRequest(`/api/processes/${encodeURIComponent(asset.policy_id!)}`, "PUT", { enabled: true });
      }
      notify(`已完善保护：${gaps.apps.length} 个应用`, "success");
    } catch (cause) {
      notify(guardErrorMessage(cause), "error");
    } finally {
      await refresh();
      setBusy(false);
    }
  };

  const reproxyExisting = async () => {
    setBusy(true);
    try {
      const result = await guardRequest<ReproxyResult>("/api/reproxy", "POST");
      const unsupported = result.unsupported || 0;
      notify(
        unsupported > 0
          ? `已检查 ${result.inspected} 条现有连接，其中 ${result.matched} 条需要重新连接；macOS 不允许强制中断其中 ${unsupported} 条，关闭并重新打开对应应用后新连接会接受检查`
          : `已重新检查 ${result.reset} 条现有连接，共检查 ${result.inspected} 条`,
        "success",
      );
      await refresh();
    } catch (cause) {
      notify(guardErrorMessage(cause), "error");
    } finally {
      setBusy(false);
    }
  };

  const toggleADR = async (enabled: boolean) => {
    await runMutation(
      () => guardRequest("/api/runtime-capture", "PUT", { enabled }),
      enabled ? "运行时行为采集已启用" : "运行时行为采集已停用",
    );
  };

  const updateUpstream = async (gateway: string, serverName: string) => {
    await runMutation(() => configureUpstream(gateway, serverName), "管理平台连接已更新");
  };

  const updateSkillScanEngine = async (endpoint: string) => {
    await runMutation(
      () => guardRequest("/api/skill-scan-engine", "PUT", { endpoint }),
      endpoint ? "第三方 Skill 扫描引擎已保存，尚未开始扫描" : "第三方 Skill 扫描引擎已停用",
    );
  };

  const scanSkillsNow = async () => {
    await runMutation(
      () => guardRequest("/api/skill-scan-engine/scan", "POST"),
      "已开始扫描本机 Skill",
    );
  };

  const openAccessSettings = async () => {
    setMacOSAccessBusy(true);
    setMacOSAccessError("");
    try {
      await openFullDiskAccessSettings();
    } catch (cause) {
      setMacOSAccessError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setMacOSAccessBusy(false);
    }
  };

  const completeAccessOnboarding = async () => {
    setMacOSAccessBusy(true);
    setMacOSAccessError("");
    try {
      await completeMacOSAccessOnboarding();
      setMacOSAccess({ supported: true, pending: false, deferScan: false });
      setMacOSAccessDialogOpen(false);
      setUserScanRequest(value => value + 1);
      notify("完全磁盘访问已确认，正在清点本机 AI 应用", "success");
    } catch (cause) {
      setMacOSAccessError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setMacOSAccessBusy(false);
    }
  };

  const openAssetSessions = (asset: Asset) => {
    setRuntimeAsset(asset.id);
    setRuntimeView("sessions");
    setArea("advanced");
    setAdvancedPage("runtime");
    syncPath("advanced", consumerPage, "runtime");
  };

  const consumerState = visibleSnapshot ? consumerProtectionState(visibleSnapshot) : null;
  const securityIssueCount = visibleSnapshot ? securityNavigationCount(visibleSnapshot) : 0;
  const currentTitle = pageTitle(area, consumerPage, advancedPage);
  const localMITMTrustIssue = Boolean(snapshot?.local_mitm?.supported && !snapshot.local_mitm.ready);

  return (
    <div className={`app-shell ${area === "consumer" ? "app-shell-consumer" : "app-shell-advanced"}`}>
      <aside className="sidebar">
        <button type="button" className="brand" onClick={() => navigateConsumer("home")} aria-label="返回 AgenticGuard 首页" title="返回首页">
          <span className="brand-mark" aria-hidden="true"><i /><b /></span>
          <span><strong>AgenticGuard</strong><small>本机 AI 守护</small></span>
        </button>

        {area === "consumer" ? (
          <>
            <nav className="side-nav consumer-nav" aria-label="主导航">
              {consumerNav.map(item => (
                <button
                  type="button"
                  key={item.id}
                  className={consumerPage === item.id ? "active" : ""}
                  onClick={() => navigateConsumer(item.id)}
                  aria-current={consumerPage === item.id ? "page" : undefined}
                  aria-label={item.label}
                  title={item.label}
                  data-testid={`nav-${item.id}`}
                >
                  <svg viewBox="0 0 24 24" aria-hidden="true"><path d={item.icon} /></svg>
                  <span><strong>{item.label}</strong></span>
                  {item.id === "security" && securityIssueCount > 0 ? <em className="nav-issue-count">{securityIssueCount}</em> : null}
                </button>
              ))}
            </nav>
            <div className="sidebar-advanced-separator">
              <span>其他功能</span>
              <button type="button" onClick={() => navigateAdvanced("policy")} aria-label="更多工具" title="更多工具" data-testid="nav-advanced">
                <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M8 9l-4 3 4 3M16 9l4 3-4 3M14 5l-4 14" /></svg>
                更多工具
              </button>
            </div>
          </>
        ) : (
          <>
            <button type="button" className="back-to-simple" onClick={() => navigateConsumer("home")} aria-label="返回简洁视图" title="返回简洁视图">
              <span aria-hidden="true">←</span> 返回简洁视图
            </button>
            <div className="advanced-side-label">更多工具</div>
            <nav className="side-nav advanced-nav" aria-label="更多工具导航">
              {advancedNav.map(item => (
                <button
                  type="button"
                  key={item.id}
                  className={advancedPage === item.id ? "active" : ""}
                  onClick={() => navigateAdvanced(item.id)}
                  aria-current={advancedPage === item.id ? "page" : undefined}
                  aria-label={item.label}
                  title={item.label}
                  data-testid={`nav-${item.id}`}
                >
                  <svg viewBox="0 0 24 24" aria-hidden="true"><path d={item.icon} /></svg>
                  <span><strong>{item.label}</strong><small>{item.description}</small></span>
                </button>
              ))}
            </nav>
          </>
        )}

        <div className="sidebar-local">
          <span className="local-mark">{area === "consumer" ? "本机状态" : "本机保护"}</span>
          <div>
            <span className={`status-dot ${snapshot ? (consumerState?.kind === "good" ? "good" : consumerState?.kind === "unavailable" ? "bad" : "warn") : "neutral"}`} />
            {consumerState?.label || "正在确认"}
          </div>
          <small>{isTauri ? "关闭窗口后仍会继续守护" : "界面预览模式"}</small>
          <small className="truncate">仅管理当前设备</small>
        </div>
      </aside>

      <main className="main">
        <header className="topbar">
          <div className="breadcrumb">
            <span>AgenticGuard</span><i>/</i>
            {area === "advanced" ? <><span>更多工具</span><i>/</i></> : null}
            <strong>{currentTitle}</strong>
          </div>
          <div className="topbar-actions">
            {snapshot ? <span className={`sync-state ${error ? "offline" : ""}`}><i />{error ? "连接中断" : `更新于 ${formatTime(snapshot.generated_at)}`}</span> : null}
            {snapshot ? (
              <button
                type="button"
                className={`protection-toggle ${snapshot.guard.proxy_enabled ? "on" : "off"}`}
                disabled={busy}
                onClick={() => void toggleGlobal(!snapshot.guard.proxy_enabled)}
                data-testid="topbar-protection-toggle"
                aria-label={snapshot.guard.proxy_enabled ? "暂停保护" : "恢复保护"}
              >
                <span aria-hidden="true" />
                {snapshot.guard.proxy_enabled ? "暂停保护" : "恢复保护"}
              </button>
            ) : null}
            <button type="button" className="button button-ghost" onClick={() => void refresh()} disabled={loading}>刷新</button>
            <button
              type="button"
              className="language-toggle"
              data-testid="language-toggle"
              data-i18n-skip
              aria-label={locale === "zh-CN" ? "Switch to English" : "切换到中文"}
              title={locale === "zh-CN" ? "Switch to English" : "切换到中文"}
              onClick={() => {
                const next: AppLocale = locale === "zh-CN" ? "en-US" : "zh-CN";
                setLocaleState(next);
                setLocale(next);
              }}
            >
              {locale === "zh-CN" ? "EN" : "中文"}
            </button>
            <button type="button" className="icon-button" aria-label="切换明暗主题" onClick={() => setTheme(theme === "dark" ? "light" : "dark")}>{theme === "dark" ? "☀" : "◐"}</button>
          </div>
        </header>

        {error && snapshot ? (
          <div className="connection-banner" role="status">
            <strong>本机安全服务暂时不可达</strong>
            <span>当前显示的是 {formatTime(lastUpdated?.toISOString())} 的数据，不能视为最新保护状态。</span>
          </div>
        ) : null}
        {snapshot && localMITMTrustIssue ? (
          <div className="connection-banner certificate-banner" role="alert" data-testid="local-mitm-trust-banner">
            <strong>MITM 证书信任异常，流量接管已暂停</strong>
            <span>{snapshot.local_mitm?.message || "终端 MITM 根证书未能通过系统信任检查。"} 业务网络保持直连，修复后 Guard 会自动恢复接管。</span>
            <button type="button" className="button button-primary" onClick={() => navigateAdvanced("diagnostics")}>查看处理方法</button>
          </div>
        ) : null}
        {snapshot && area === "advanced" && snapshot.gateway.configured !== false && !snapshot.heartbeat.healthy ? (
          <div className="platform-banner" data-testid="platform-connection-banner">
            <div><strong>管理平台暂不可用，本地保护继续运行</strong><span>业务 TCP 接管和本地 AI/非 AI 识别保持生效；不能取得明文的连接立即回源，平台恢复后自动补报。</span></div>
            <button type="button" className="button button-primary" onClick={() => navigateAdvanced("diagnostics")}>检查连接</button>
          </div>
        ) : null}

        <div ref={contentRef} className={`content ${area === "consumer" ? "consumer-content" : "advanced-content"}`}>
          {loading && !snapshot ? <BootState /> : null}
          {!loading && !snapshot ? (
            <DisconnectedState error={error} onRetry={() => void refresh()} onImported={() => refresh()} />
          ) : null}
          {snapshot && area === "consumer" && consumerPage === "home" ? (
            <HomePage
              snapshot={visibleSnapshot!}
              busy={busy}
              accessPending={macOSAccess.pending}
              onProtectRecommended={applyRecommendedProtection}
              onToggleGlobal={toggleGlobal}
              onOpenApps={() => navigateConsumer("apps")}
              onOpenActivity={() => navigateConsumer("activity")}
              onOpenSecurity={() => navigateConsumer("security")}
              onOpenDiagnostics={() => navigateAdvanced("diagnostics")}
              onOpenAccess={() => setMacOSAccessDialogOpen(true)}
            />
          ) : null}
          {snapshot && area === "consumer" && consumerPage === "apps" ? (
            <AppsPage
              snapshot={visibleSnapshot!}
              selectedId={selectedAsset}
              onSelect={setSelectedAsset}
              onToggleAsset={toggleAsset}
              onRefresh={async () => {
                setUserScanRequest(value => value + 1);
                await refresh();
              }}
              onOpenAdvanced={() => navigateAdvanced("assets")}
              onOpenSecurity={() => navigateConsumer("security")}
              busy={busy}
            />
          ) : null}
          {snapshot && area === "consumer" && consumerPage === "activity" ? (
            <ActivityPage
              snapshot={visibleSnapshot!}
              onOpenAdvanced={() => navigateAdvanced("runtime")}
              onOpenSecurity={() => navigateConsumer("security")}
            />
          ) : null}
          {snapshot && area === "consumer" && consumerPage === "security" ? (
            <SecurityPage
              snapshot={snapshot}
              visibleSnapshot={visibleSnapshot!}
              onOpenApps={() => navigateConsumer("apps")}
              selectedAlertId={selectedAlertId}
              onOpenAlert={openSecurityAlert}
              onCloseAlert={closeSecurityAlert}
              onDisposeAlert={disposeSecurityAlert}
            />
          ) : null}
          {snapshot && area === "advanced" && advancedPage === "assets" ? (
            <AssetsPage
              snapshot={visibleSnapshot!}
              selectedId={selectedAsset}
              onSelect={setSelectedAsset}
              onToggleProxy={toggleAsset}
              actionBusy={busy}
              onOpenSessionsForAsset={openAssetSessions}
            />
          ) : null}
          {snapshot && area === "advanced" && advancedPage === "alerts" ? (
            <AlertManagementPage
              snapshot={visibleSnapshot!}
              onDispose={disposeSecurityAlert}
            />
          ) : null}
          {snapshot && area === "advanced" && advancedPage === "overview" ? (
            <OverviewPage
              snapshot={visibleSnapshot!}
              onOpenAsset={id => {
                setSelectedAsset(id);
                setArea("advanced");
                setAdvancedPage("assets");
                syncPath("advanced", consumerPage, "assets");
              }}
              onOpenSessions={() => {
                setRuntimeView("sessions");
                setRuntimeAsset("");
                setArea("advanced");
                setAdvancedPage("runtime");
                syncPath("advanced", consumerPage, "runtime");
              }}
              onOpenPolicy={() => navigateAdvanced("policy")}
              onOpenDiagnostics={() => navigateAdvanced("diagnostics")}
            />
          ) : null}
          {snapshot && area === "advanced" && advancedPage === "runtime" ? (
            <RuntimePage
              snapshot={visibleSnapshot!}
              initialView={runtimeView}
              assetFilterId={runtimeAsset}
              notify={notify}
              refresh={refresh}
              onProcessToggle={toggleProcess}
              busy={busy}
            />
          ) : null}
          {snapshot && area === "advanced" && advancedPage === "policy" ? (
            <PolicyPage
              snapshot={visibleSnapshot!}
              notify={notify}
              refresh={refresh}
              busy={busy}
              onProcessToggle={toggleProcess}
              onGlobalToggle={toggleGlobal}
              onQUICDowngradeToggle={toggleQUICDowngrade}
              onReproxy={reproxyExisting}
            />
          ) : null}
          {snapshot && area === "advanced" && advancedPage === "external" ? (
            <ExternalAccessPage snapshot={visibleSnapshot!} notify={notify} refresh={refresh} />
          ) : null}
          {snapshot && area === "advanced" && advancedPage === "diagnostics" ? (
            <DiagnosticsPage
              snapshot={visibleSnapshot!}
              lastUpdated={lastUpdated}
              busy={busy}
              onADRToggle={toggleADR}
              onConfigureUpstream={updateUpstream}
              onConfigureSkillScanEngine={updateSkillScanEngine}
              onScanSkillsNow={scanSkillsNow}
              onCredentialsImported={() => refresh()}
            />
          ) : null}
        </div>
      </main>

      <div className="toast-stack" aria-live="polite">
        {toasts.map(toast => {
          const alertToast = toast.tone === "alert";
          return (
            <div
              key={toast.id}
              className={`toast toast-${toast.tone}${toast.severity ? ` toast-alert-${toast.severity}` : ""}${alertToast ? " toast-actionable" : ""}`}
              role={alertToast ? "alert" : "status"}
              data-testid={alertToast ? "security-alert-toast" : undefined}
            >
              <div className="toast-copy">
                {toast.title ? (
                  <div className="toast-alert-heading">
                    <span>{securityLevelLabel(toast.severity || "medium")}</span>
                    <strong>{toast.title}</strong>
                  </div>
                ) : null}
                <span>{toast.message}</span>
              </div>
              {toast.actionLabel && toast.onAction ? (
                <button type="button" className="toast-action" onClick={toast.onAction}>
                  {toast.actionLabel}
                </button>
              ) : null}
              {alertToast ? (
                <button
                  type="button"
                  className="toast-dismiss"
                  aria-label="关闭告警弹窗"
                  title="关闭告警弹窗"
                  onClick={() => dismissToast(toast.id)}
                >
                  ×
                </button>
              ) : null}
            </div>
          );
        })}
      </div>
      {macOSAccess.pending && macOSAccessDialogOpen ? (
        <MacOSAccessDialog
          busy={macOSAccessBusy}
          error={macOSAccessError}
          onOpenSettings={() => void openAccessSettings()}
          onComplete={() => void completeAccessOnboarding()}
          onLater={() => setMacOSAccessDialogOpen(false)}
        />
      ) : null}
    </div>
  );
}

function BootState() {
  return (
    <div className="boot-state" data-testid="boot-state">
      <div className="boot-emblem"><span /><span /><span /></div>
      <strong>正在确认本机保护状态</strong>
      <p>查找你正在使用的 AI 应用，并读取最近的连接结果。</p>
      <Spinner label="连接本机安全服务" />
    </div>
  );
}

function DisconnectedState({
  error,
  onRetry,
  onImported,
}: {
  error: string;
  onRetry: () => void;
  onImported: () => Promise<void> | void;
}) {
  return (
    <div className="disconnected-state" data-testid="disconnected-state">
      <span className="disconnected-mark">!</span>
      <h1>暂时无法确认保护状态</h1>
      <p>{error || "本机安全服务还没有响应。这不代表你的 AI 应用已经受到保护。"}</p>
      <button type="button" className="button button-primary" onClick={onRetry}>重新确认</button>
      {isTauri ? <CredentialImport onImported={onImported} compact /> : null}
      <details className="disconnected-details">
        <summary>已经有管理平台提供的接入文件？</summary>
        <div className="recovery-steps">
          <div><span>1</span><p><strong>选择管理平台生成的接入文件</strong><small>通常是名称以 .agcred 结尾的单文件。</small></p></div>
          <div><span>2</span><p><strong>导入后等待自动连接</strong><small>无需填写服务器地址；连接成功后会重新进入本机保护。</small></p></div>
        </div>
      </details>
    </div>
  );
}
