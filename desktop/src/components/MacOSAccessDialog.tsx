import { useEffect } from "react";
import { Spinner } from "./Primitives";

type MacOSAccessDialogProps = {
  busy: boolean;
  error: string;
  onOpenSettings: () => void;
  onComplete: () => void;
  onLater: () => void;
};

export function MacOSAccessDialog({
  busy,
  error,
  onOpenSettings,
  onComplete,
  onLater,
}: MacOSAccessDialogProps) {
  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !busy) onLater();
    };
    document.addEventListener("keydown", handleKeyDown);
    return () => document.removeEventListener("keydown", handleKeyDown);
  }, [busy, onLater]);

  return (
    <div className="dialog-backdrop" role="presentation">
      <section
        className="dialog macos-access-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="macos-access-title"
        aria-describedby="macos-access-description"
        data-testid="macos-access-dialog"
      >
        <header className="dialog-head">
          <div>
            <span className="eyebrow">一次系统授权</span>
            <h2 id="macos-access-title">发现全部本机 AI 资产</h2>
            <p id="macos-access-description">
              <span>开启“完全磁盘访问”后，AgenticGuard 才能读取受保护目录中的 AI 配置与 Skill。</span>{" "}
              <span>标准目录扫描和网络保护不会因此暂停。</span>
            </p>
          </div>
          <span className="access-shield" aria-hidden="true">⌘</span>
        </header>

        <div className="macos-access-body">
          <ol className="access-steps">
            <li>
              <span>1</span>
              <div><strong>打开隐私与安全性</strong><small>点击下方按钮，会直接定位到对应设置。</small></div>
            </li>
            <li>
              <span>2</span>
              <div><strong>打开 AgenticGuard 开关</strong><small>只需授权一次，以后不再询问文件夹权限。</small></div>
            </li>
            <li>
              <span>3</span>
              <div><strong>返回这里继续</strong><small>App 会自动切换为完整资产与 Skill 扫描。</small></div>
            </li>
          </ol>
          {error ? <p className="access-error" role="alert">{error}</p> : null}
        </div>

        <footer className="dialog-actions">
          <button type="button" className="button button-ghost" onClick={onLater} disabled={busy}>
            稍后再说
          </button>
          <div>
            <button type="button" className="button button-secondary" onClick={onComplete} disabled={busy}>
              {busy ? <Spinner label="检查授权" /> : "我已完成授权"}
            </button>
            <button type="button" className="button button-primary" onClick={onOpenSettings} disabled={busy}>
              打开系统设置
            </button>
          </div>
        </footer>
      </section>
    </div>
  );
}
