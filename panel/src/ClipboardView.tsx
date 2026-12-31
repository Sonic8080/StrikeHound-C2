import { useCallback, useEffect, useRef, useState } from "react";
import type { Session, Task } from "./api";

export default function ClipboardView({
  session,
  run,
  active,
}: {
  session: Session;
  run: (type: string, args: Record<string, unknown>) => Promise<Task>;
  active: boolean;
}) {
  const [text, setText] = useState<string | null>(null);
  const [loadedSid, setLoadedSid] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [copied, setCopied] = useState(false);
  const sidRef = useRef(session.sid);
  sidRef.current = session.sid;

  useEffect(() => {
    setText(null);
    setLoadedSid("");
    setErr("");
    setBusy(false);
    setCopied(false);
  }, [session.sid]);

  const load = useCallback(async () => {
    const sid = session.sid;
    setBusy(true);
    setErr("");
    setCopied(false);
    try {
      const t = await run("clipboard_get", {});
      if (sidRef.current !== sid) return;
      if (t.status !== "done") throw new Error(t.error || "clipboard read failed");
      setText(t.result);
      setLoadedSid(sid);
    } catch (ex) {
      if (sidRef.current === sid) {
        setErr(ex instanceof Error ? ex.message : "clipboard read failed");
      }
    } finally {
      if (sidRef.current === sid) setBusy(false);
    }
  }, [session.sid, run]);

  useEffect(() => {
    if (!active || busy || err || loadedSid === session.sid) return;
    void load();
  }, [active, busy, err, loadedSid, session.sid, load]);

  const copy = async () => {
    if (text === null) return;
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "copy failed");
    }
  };

  return (
    <div className="viewer">
      <div className="fm-toolbar">
        <button
          type="button"
          className="btn btn-sm"
          disabled={busy}
          title="refresh clipboard"
          onClick={() => void load()}
        >
          ↻
        </button>
        <span className="clip-title">clipboard_get</span>
        <button
          type="button"
          className="btn btn-sm"
          disabled={busy || !text}
          title="copy clipboard text to this workstation"
          onClick={() => void copy()}
        >
          {copied ? "copied" : "copy"}
        </button>
        <span className="fm-status">
          {busy
            ? "reading clipboard..."
            : loadedSid === session.sid
              ? `${text?.length ?? 0} chars`
              : "not loaded"}
        </span>
      </div>

      {err && <div className="form-error">{err}</div>}

      <div className="clip-body">
        {text === null ? (
          <div className="empty">
            {busy ? "reading clipboard..." : "no clipboard contents loaded"}
          </div>
        ) : text === "" ? (
          <div className="empty">clipboard is empty</div>
        ) : (
          <pre className="clip-text">{text}</pre>
        )}
      </div>
    </div>
  );
}
