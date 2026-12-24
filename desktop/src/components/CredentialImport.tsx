import { useState } from "react";
import { importCredentials, isTauri } from "../api";

async function readPackage(file: File | undefined): Promise<number[]> {
  if (!file) throw new Error("请选择管理平台提供的接入文件");
  if (file.size > 4 * 1024 * 1024) throw new Error("接入文件超过 4 MiB");
  return Array.from(new Uint8Array(await file.arrayBuffer()));
}

export function CredentialImport({
  onImported,
  compact = false,
}: {
  onImported: () => Promise<void> | void;
  compact?: boolean;
}) {
  const [packageFile, setPackageFile] = useState<File>();
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const submit = async () => {
    setBusy(true);
    setError("");
    try {
      const packageBytes = await readPackage(packageFile);
      await importCredentials(packageBytes, password);
      setPackageFile(undefined);
      setPassword("");
      await onImported();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className={`credential-import ${compact ? "compact" : ""}`} data-testid="credential-import">
      <div className="credential-import-copy">
        <strong>连接这台电脑</strong>
        <p>
          选择管理平台生成的 <code>.agcred</code> 接入文件，再输入管理员提供的安装密码。
          文件只在本机解密，不会上传。
        </p>
      </div>
      <div className="credential-file-grid">
        <label>
          <span>接入文件</span>
          <input
            type="file"
            accept=".agcred,application/octet-stream"
            disabled={busy}
            onChange={event => setPackageFile(event.target.files?.[0])}
            data-testid="credential-package-input"
          />
          <small>{packageFile?.name || "从管理平台下载的单文件"}</small>
        </label>
        <label>
          <span>安装密码</span>
          <input
            type="password"
            autoComplete="current-password"
            disabled={busy}
            value={password}
            onChange={event => setPassword(event.target.value)}
            placeholder="管理员提供的密码"
            data-testid="credential-password-input"
          />
          <small>仅用于本次连接</small>
        </label>
      </div>
      {error ? <p className="credential-error" role="alert">{error}</p> : null}
      {!isTauri ? <p className="form-note">凭据导入仅支持 AgenticGuard Desktop App。</p> : null}
      <button
        type="button"
        className="button button-primary"
        disabled={busy || !isTauri || !packageFile || password.length < 6}
        onClick={() => void submit()}
        data-testid="credential-import-button"
      >
        {busy ? "正在安全连接…" : "连接并开始保护"}
      </button>
    </div>
  );
}
