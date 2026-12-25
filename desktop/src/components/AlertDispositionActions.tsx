import type { AlertDisposition } from "../alertDispositions";

export function AlertDispositionActions({
  onDispose,
  compact = false,
}: {
  onDispose: (status: AlertDisposition) => void;
  compact?: boolean;
}) {
  return (
    <div className={`alert-actions${compact ? " alert-actions-compact" : ""}`}>
      <button
        type="button"
        className="button button-secondary alert-action-false-positive"
        onClick={() => onDispose("false_positive")}
      >
        标为误报
      </button>
      <button
        type="button"
        className="button button-danger-ghost"
        onClick={() => onDispose("deleted")}
      >
        删除告警
      </button>
    </div>
  );
}

