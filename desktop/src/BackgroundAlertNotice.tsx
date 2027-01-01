import { useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  dismissBackgroundAlertNotice,
  getBackgroundAlertNotice,
  openAlertFromBackgroundNotice,
  type BackgroundAlertNotice as Notice,
} from "./api";
import { securityLevelLabel } from "./securityCenter";

export default function BackgroundAlertNotice() {
  const [notice, setNotice] = useState<Notice | null>(null);

  useEffect(() => {
    document.documentElement.dataset.theme = "dark";
    let active = true;
    let stopListening: (() => void) | undefined;
    void getBackgroundAlertNotice().then(value => {
      if (active && value) setNotice(value);
    });
    void listen<Notice>("agenticguard:alert-notice", event => {
      if (active) setNotice(event.payload);
    }).then(stop => {
      if (active) stopListening = stop;
      else stop();
    });
    return () => {
      active = false;
      stopListening?.();
    };
  }, []);

  useEffect(() => {
    if (!notice) return;
    const timer = window.setTimeout(() => {
      void dismissBackgroundAlertNotice();
    }, 12_000);
    return () => window.clearTimeout(timer);
  }, [notice]);

  if (!notice) return <div className="background-alert-shell" aria-hidden="true" />;

  return (
    <div className="background-alert-shell">
      <div
        className={`background-alert-notice toast toast-alert toast-alert-${notice.severity} toast-actionable`}
        role="alert"
        data-testid="background-alert-notice"
      >
        <div className="toast-copy">
          <div className="toast-alert-heading">
            <span>{securityLevelLabel(notice.severity)}</span>
            <strong>{notice.title}</strong>
          </div>
          <span>{notice.message}</span>
        </div>
        <button
          type="button"
          className="toast-action"
          onClick={() => void openAlertFromBackgroundNotice()}
        >
          {notice.actionLabel}
        </button>
        <button
          type="button"
          className="toast-dismiss"
          aria-label="关闭告警弹窗"
          title="关闭告警弹窗"
          onClick={() => {
            setNotice(null);
            void dismissBackgroundAlertNotice();
          }}
        >
          ×
        </button>
      </div>
    </div>
  );
}
