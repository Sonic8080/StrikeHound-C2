import { useEffect, useMemo, useRef, useState } from "react";
import { api, type Session, type Task, type ToolEntry } from "./api";

const DEFAULT_TOOL_DIR = "C:\\ProgramData\\rc\\tools";

function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function leafOf(rel: string): string {
  const parts = rel.split(/[\\/]/);
  return parts[parts.length - 1] || rel;
}

function defaultPathFor(tool: ToolEntry): string {
  return `${DEFAULT_TOOL_DIR}\\${leafOf(tool.artifact || tool.entry || tool.id)}`;
}

function dirOf(path: string): string {
  const i = Math.max(path.lastIndexOf("\\"), path.lastIndexOf("/"));
  return i > 0 ? path.slice(0, i) : path;
}

function shortSource(source: string): string {
  return source.replace(/^https?:\/\/(www\.)?github\.com\//, "").replace(/\/+$/, "");
}

type ActivePush = {
  toolId: string;
  toolName: string;
  path: string;
  size: number;
  chunks: number;
  taskIds: string[];
};

type Resolved = Record<string, { status: string; error: string; result: string }>;

export default function Toolbox({
  session,
  tasks,
  catalog,
  onToast,
}: {
  session: Session;
  tasks: Task[];
  catalog: ToolEntry[];
  onToast: (msg: string) => void;
}) {
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const [paths, setPaths] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");
  const [active, setActive] = useState<ActivePush | null>(null);
  const [resolved, setResolved] = useState<Resolved>({});
  const notifiedRef = useRef("");

  useEffect(() => {
    setActive(null);
    setResolved({});
    setErr("");
    notifiedRef.current = "";
  }, [session.sid]);

  const taskById = useMemo(() => {
    const m = new Map<string, Task>();
    for (const t of tasks) m.set(t.id, t);
    return m;
  }, [tasks]);

  // Collect finished chunks monotonically: the task list is windowed, so once
  // a chunk result has been seen it must stay counted after it scrolls out.
  useEffect(() => {
    if (!active) return;
    setResolved((prev) => {
      let changed = false;
      const next = { ...prev };
      for (const id of active.taskIds) {
        const cur = next[id];
        if (cur && (cur.status === "done" || cur.status === "error")) continue;
        const t = taskById.get(id);
        if (t && (t.status === "done" || t.status === "error")) {
          next[id] = { status: t.status, error: t.error, result: t.result };
          changed = true;
        }
      }
      return changed ? next : prev;
    });
  }, [active, taskById]);

  const progress = useMemo(() => {
    if (!active) return null;
    let done = 0;
    let failed = 0;
    let firstError = "";
    let verified = "";
    for (const id of active.taskIds) {
      const r = resolved[id];
      if (!r) continue;
      if (r.status === "error") {
        failed++;
        if (!firstError) firstError = r.error || "chunk failed";
      } else {
        done++;
        if (r.result.startsWith("verified ")) verified = r.result;
      }
    }
    const settled = done + failed;
    return {
      done,
      failed,
      settled,
      total: active.taskIds.length,
      pct: active.taskIds.length ? Math.round((settled / active.taskIds.length) * 100) : 0,
      finished: settled === active.taskIds.length && active.taskIds.length > 0,
      firstError,
      verified,
    };
  }, [active, resolved]);

  useEffect(() => {
    if (!active || !progress || !progress.finished) return;
    const key = `${active.taskIds[0]}:${progress.failed > 0 ? "err" : "ok"}`;
    if (notifiedRef.current === key) return;
    notifiedRef.current = key;
    if (progress.failed > 0) {
      onToast(`${active.toolName} push failed: ${progress.firstError}`);
    } else {
      onToast(`${active.toolName} verified on ${session.hostname} at ${active.path}`);
    }
  }, [active, progress, session.hostname, onToast]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return catalog;
    return catalog.filter((t) =>
      [t.name, t.id, t.description, t.source, t.artifact].some((v) =>
        v.toLowerCase().includes(q),
      ),
    );
  }, [catalog, query]);

  const availableCount = useMemo(
    () => catalog.filter((t) => t.available).length,
    [catalog],
  );

  const pathFor = (tool: ToolEntry): string => paths[tool.id] ?? defaultPathFor(tool);

  const push = async (tool: ToolEntry, dest: string) => {
    const path = dest.trim();
    if (!path) {
      setErr("target path required");
      return;
    }
    setErr("");
    setBusy(tool.id);
    try {
      const r = await api.pushTool(session.sid, tool.id, path);
      setResolved({});
      notifiedRef.current = "";
      setActive({
        toolId: tool.id,
        toolName: r.push.name,
        path: r.push.path,
        size: r.push.size,
        chunks: r.push.chunks,
        taskIds: r.push.task_ids,
      });
      setPaths((cur) => ({ ...cur, [tool.id]: r.push.path }));
      onToast(
        `pushing ${r.push.name} (${fmtBytes(r.push.size)}) to ${r.push.path} — ${r.push.chunks} chunk(s) queued`,
      );
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "push failed");
    } finally {
      setBusy("");
    }
  };

  const pushRunning = !!active && !!progress && !progress.finished;

  return (
    <div className="toolbox">
      <div className="fm-toolbar">
        <input
          className="fm-path"
          value={query}
          spellCheck={false}
          onChange={(e) => setQuery(e.target.value)}
          placeholder={`filter ${catalog.length} tools`}
        />
        <span className="tool-count">
          {availableCount}/{catalog.length} ready
        </span>
      </div>

      {active && progress && (
        <div className={`push-status${progress.failed > 0 ? " push-failed" : ""}`}>
          <div className="push-head">
            <b>{active.toolName}</b>
            <span className="cell-mono">{active.chunks} chunk(s)</span>
            <span className={`badge${progress.finished ? (progress.failed > 0 ? " badge-red" : "") : " badge-dim"}`}>
              {progress.finished ? (progress.failed > 0 ? "failed" : "verified") : "pushing"}
            </span>
          </div>
          <div className="push-path">{active.path}</div>
          <div className="push-bar">
            <div
              className={`push-bar-fill${progress.failed > 0 ? " push-bar-bad" : ""}`}
              style={{ width: `${progress.pct}%` }}
            />
          </div>
          <div className="push-meta">
            {progress.settled}/{progress.total} chunks ·{" "}
            {fmtBytes(Math.round((active.size * progress.settled) / Math.max(1, progress.total)))} /{" "}
            {fmtBytes(active.size)}
            {pushRunning ? " · waiting for next check-in" : ""}
          </div>
          {progress.failed > 0 && <div className="push-err">{progress.firstError}</div>}
          {progress.finished && progress.failed === 0 && (
            <div className="push-ok">{progress.verified || "verified on target"}</div>
          )}
        </div>
      )}

      {err && <div className="form-error">{err}</div>}

      <div className="tool-cards">
        {catalog.length === 0 && (
          <div className="empty">catalog empty / check the tools mount on the core container</div>
        )}
        {catalog.length > 0 && filtered.length === 0 && (
          <div className="empty">no tool matches “{query.trim()}”</div>
        )}
        {filtered.map((tool) => {
          const open = selected === tool.id;
          const pathValue = pathFor(tool);
          return (
            <div
              key={tool.id}
              className={`tool-card${tool.available ? "" : " tool-off"}${open ? " tool-card-on" : ""}`}
            >
              <button
                type="button"
                className="tool-row"
                onClick={() => setSelected(open ? null : tool.id)}
              >
                <span className={`tool-dot${tool.available ? " tool-dot-on" : ""}`} />
                <span className="tool-row-name">{tool.name}</span>
                <span className="tool-row-meta">
                  {tool.available ? fmtBytes(tool.size) : "unavailable"}
                </span>
              </button>
              {open && (
                <div className="tool-detail">
                  <div className="tool-desc">{tool.description}</div>
                  <div className="tool-meta tool-ident">
                    <span>{tool.id}</span>
                    {tool.source && (
                      <>
                        {" · "}
                        <a
                          className="tool-src"
                          href={tool.source}
                          target="_blank"
                          rel="noreferrer"
                          title={tool.source}
                        >
                          {shortSource(tool.source)}
                        </a>
                      </>
                    )}
                    {tool.ref && (
                      <span title={tool.ref}>
                        {" @ "}
                        {tool.ref.length > 12 ? tool.ref.slice(0, 12) : tool.ref}
                      </span>
                    )}
                    {tool.license && <span> · {tool.license}</span>}
                  </div>
                  {tool.available && (
                    <div className="tool-meta">
                      artifact {tool.artifact} · sha256{" "}
                      {(tool.files.find((f) => f.rel === tool.artifact)?.sha256 ?? "").slice(0, 12) ||
                        "—"}
                    </div>
                  )}
                  {!tool.available && <div className="tool-reason">{tool.reason}</div>}
                  {tool.available && (
                    <>
                      <label className="tool-path-label">target path on {session.hostname}</label>
                      <input
                        className="fm-path tool-path"
                        value={pathValue}
                        spellCheck={false}
                        onChange={(e) =>
                          setPaths((cur) => ({ ...cur, [tool.id]: e.target.value }))
                        }
                        placeholder={defaultPathFor(tool)}
                      />
                      <div className="tool-actions">
                        <button
                          className="btn btn-sm btn-primary"
                          disabled={!!busy || pushRunning || !pathValue.trim()}
                          onClick={() => void push(tool, pathValue)}
                        >
                          {busy === tool.id
                            ? "queuing..."
                            : pushRunning
                              ? "push in progress"
                              : "push to target"}
                        </button>
                        <span className="tool-hint">
                          written in 512 KB chunks over the live beacon
                        </span>
                      </div>
                      {tool.run && (
                        <code className="tool-run">{tool.run.replace("{dir}", dirOf(pathValue))}</code>
                      )}
                    </>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
