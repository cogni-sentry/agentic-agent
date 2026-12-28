import { useEffect, useState } from "react";
import { guardRequest } from "../api";
import { formatBytes } from "../lib";
import type { SkillPreview } from "../types";
import { Badge, Spinner } from "./Primitives";
import { useModalFocus } from "./useModalFocus";

export function SkillPreviewDialog({ skillId, onClose }: { skillId: string; onClose: () => void }) {
  const dialogRef = useModalFocus<HTMLElement>({ onEscape: onClose });
  const [preview, setPreview] = useState<SkillPreview | null>(null);
  const [error, setError] = useState("");
  const [selectedFile, setSelectedFile] = useState("SKILL.md");
  const [sourceMode, setSourceMode] = useState(false);
  const [fileLoading, setFileLoading] = useState(false);

  useEffect(() => {
    let mounted = true;
    setPreview(null);
    setError("");
    guardRequest<SkillPreview>(`/api/skills/${encodeURIComponent(skillId)}`)
      .then(result => {
        if (!mounted) return;
        setPreview(result);
        const files = result.skill.files || [];
        setSelectedFile(result.selected_file || files.find(file => file.path.toLowerCase() === "skill.md")?.path || files[0]?.path || "SKILL.md");
        setSourceMode(false);
      })
      .catch(cause => mounted && setError(cause instanceof Error ? cause.message : String(cause)));
    return () => { mounted = false; };
  }, [skillId]);

  const files = preview?.skill.files || [];
  const activeFile = files.find(file => file.path === selectedFile);
  const markdownFile = /\.(md|markdown)$/i.test(activeFile?.path || "");

  const chooseFile = async (file: string) => {
    setSelectedFile(file);
    setSourceMode(false);
    setFileLoading(true);
    setError("");
    try {
      const result = await guardRequest<SkillPreview>(`/api/skills/${encodeURIComponent(skillId)}?file=${encodeURIComponent(file)}`);
      setPreview(result);
      setSelectedFile(result.selected_file || file);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setFileLoading(false);
    }
  };

  return (
    <div className="dialog-backdrop" role="presentation" onMouseDown={event => event.target === event.currentTarget && onClose()}>
      <section ref={dialogRef} tabIndex={-1} className="dialog skill-dialog" role="dialog" aria-modal="true" aria-label="Skill 文件预览" data-testid="skill-preview-dialog">
        <header className="dialog-head">
          <div>
            <span className="eyebrow">SKILL PREVIEW</span>
            <h2>{preview ? <span data-i18n-skip>{preview.skill.name}</span> : "正在读取 Skill"}</h2>
            <p className="mono wrap" data-i18n-skip>{preview?.skill.file_path || skillId}</p>
          </div>
          <button className="icon-button" type="button" aria-label="关闭 Skill 预览" onClick={onClose}>×</button>
        </header>
        {error ? <div className="inline-error">{error}</div> : null}
        {!preview && !error ? <div className="dialog-loading"><Spinner label="读取本地 Skill 文件" /></div> : null}
        {preview ? (
          <div className="skill-preview-layout">
            <aside>
              <div className="preview-meta">
                <Badge tone={preview.skill.risk_level === "high" ? "bad" : preview.skill.risk_level === "medium" ? "warn" : "good"}>
                  {preview.skill.risk_level || "未发现风险"}
                </Badge>
                <span>{preview.skill.scan_status || "未扫描"}</span>
              </div>
              <label className="field-label" htmlFor="skill-file-select">全部文件（{files.length}）</label>
              <select id="skill-file-select" value={selectedFile} onChange={event => void chooseFile(event.target.value)} disabled={fileLoading}>
                {(files.length ? files : [{ path: "SKILL.md", content_loaded: true }]).map(file => (
                  <option value={file.path} key={file.path} data-i18n-skip>{file.path}{file.truncated ? "（已截断）" : ""}</option>
                ))}
              </select>
              <div className="preview-file-meta">
                <span data-i18n-skip>{activeFile?.path || "SKILL.md"}</span>
                <span>{formatBytes(activeFile?.size)}</span>
              </div>
              {preview.skill.scan_summary || preview.skill.description ? <p data-i18n-skip>{preview.skill.scan_summary || preview.skill.description}</p> : null}
            </aside>
            <div className="preview-content">
              <div className="preview-toolbar">
                <span>{fileLoading ? "正在读取文件…" : <span data-i18n-skip>{activeFile?.path || "SKILL.md"}</span>}</span>
                {markdownFile ? (
                  <button type="button" className="text-button" onClick={() => setSourceMode(value => !value)}>
                    {sourceMode ? "渲染视图" : "源码视图"}
                  </button>
                ) : null}
              </div>
              {fileLoading ? <div className="dialog-loading"><Spinner label="读取文件内容" /></div> : activeFile && !activeFile.content_loaded ? (
                <div className="empty-state">
                  <strong>无法预览此文件</strong>
                  {activeFile.unavailable_reason
                    ? <span data-i18n-skip>{activeFile.unavailable_reason}</span>
                    : <span>文件内容未载入或不是文本文件。</span>}
                </div>
              ) : markdownFile && !sourceMode ? (
                <article className="markdown-body" data-testid="skill-markdown" data-i18n-skip dangerouslySetInnerHTML={{ __html: preview.html }} />
              ) : (
                <pre className="source-view">{activeFile?.content || preview.skill.content || "空文件"}</pre>
              )}
            </div>
          </div>
        ) : null}
      </section>
    </div>
  );
}
