import { useEffect, useMemo, useRef, useState, type ChangeEvent } from "react";
import type { Session, Task } from "./api";

// Core validates args.payload at 4 MiB of characters; base64 inflates a raw
// assembly by 4/3, so 3 MiB is the largest binary that still fits the field.
const MAX_PAYLOAD_CHARS = 4 * 1024 * 1024;
const MAX_ASM_BYTES = 3 * 1024 * 1024;
const MAX_ARGS = 64;
const MAX_ARGS_CHARS = 32768;

type Mode = "powershell" | "assembly";

type RunResult = { ok: boolean; text: string };

function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

export default function MemExecView({
  session,
  run,
  active,
}: {
  session: Session;
  run: (type: string, args: Record<string, unknown>, waitMs?: number) => Promise<Task>;
  active: boolean;
}) {
  const [mode, setMode] = useState<Mode>("powershell");
  const [script, setScript] = useState("");
  const [asmB64, setAsmB64] = useState("");
  const [asmName, setAsmName] = useState("");
  const [asmSize, setAsmSize] = useState(0);
  const [argsText, setArgsText] = useState("");
  const [timeoutSec, setTimeoutSec] = useState(120);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [result, setResult] = useState<RunResult | null>(null);
  const fileRef = useRef<HTMLInputElement | null>(null);
  const sidRef = useRef(session.sid);
  sidRef.current = session.sid;

  // A different PC invalidates the in-flight/result state; the staged payload
  // stays so the same tool can be fired at the next host.
  useEffect(() => {
    setBusy(false);
    setErr("");
    setResult(null);
  }, [session.sid]);

  const payload = mode === "powershell" ? script : asmB64;
  const argsList = useMemo(
    () =>
      argsText
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter((s) => s.length > 0),
    [argsText],
  );
  const argsChars = useMemo(() => argsList.reduce((n, s) => n + s.length, 0), [argsList]);

  const onPickFile = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setErr("");
    if (file.size === 0) {
      setErr(`${file.name} is empty`);
      return;
    }
    if (file.size > MAX_ASM_BYTES) {
      setErr(
        `${file.name} is ${(file.size / (1024 * 1024)).toFixed(2)} MB; assembly payloads are capped at 3 MB raw (4 MB base64)`,
      );
      return;
    }
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      setAsmB64(bytesToBase64(bytes));
      setAsmName(file.name);
      setAsmSize(bytes.length);
      setResult(null);
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "could not read the assembly file");
    }
  };

  const switchMode = (next: Mode) => {
    if (next === mode) return;
    setMode(next);
    setErr("");
  };

  const execute = async () => {
    if (busy) return;
    setErr("");
    if (!payload) {
      setErr(mode === "powershell" ? "script is empty" : "no assembly selected");
      return;
    }
    if (payload.length > MAX_PAYLOAD_CHARS) {
      setErr("payload exceeds 4 MB");
      return;
    }
    if (argsList.length > MAX_ARGS) {
      setErr(`at most ${MAX_ARGS} arguments`);
      return;
    }
    if (argsChars > MAX_ARGS_CHARS) {
      setErr("arguments exceed 32 KB total");
      return;
    }
    const sec = Number(timeoutSec);
    if (!Number.isFinite(sec) || sec < 1 || sec > 600) {
      setErr("timeout must be between 1 and 600 seconds");
      return;
    }
    const timeoutMs = Math.round(sec * 1000);
    const sid = session.sid;
    setBusy(true);
    setResult(null);
    try {
      const task = await run(
        "mem_exec",
        { mode, payload, args: argsList, timeout_ms: timeoutMs },
        timeoutMs + 30_000,
      );
      if (sidRef.current !== sid) return;
      if (task.status === "done") {
        setResult({ ok: true, text: task.result || "(no output)" });
      } else {
        const text = [task.error, task.result].filter((s) => s && s.length > 0).join("\n");
        setResult({ ok: false, text: text || "in-memory execution failed" });
      }
    } catch (ex) {
      if (sidRef.current === sid) {
        setErr(ex instanceof Error ? ex.message : "in-memory execution failed");
      }
    } finally {
      if (sidRef.current === sid) setBusy(false);
    }
  };

  const canRun = !busy && payload.length > 0 && payload.length <= MAX_PAYLOAD_CHARS;

  return (
    <div className="viewer memx">
      <div className="fm-toolbar">
        <span className="clip-title">in-memory execution</span>
        <span className="fm-status">
          {active
            ? `${session.hostname} · payload over stdin, no file on disk`
            : "opens when this tab is active"}
        </span>
      </div>

      <div className="memx-form">
        <div className="memx-row">
          <div className="seg" role="tablist" aria-label="payload type">
            <button
              type="button"
              role="tab"
              aria-selected={mode === "powershell"}
              className={mode === "powershell" ? "seg-btn seg-on" : "seg-btn"}
              disabled={busy}
              onClick={() => switchMode("powershell")}
            >
              powershell script
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === "assembly"}
              className={mode === "assembly" ? "seg-btn seg-on" : "seg-btn"}
              disabled={busy}
              onClick={() => switchMode("assembly")}
            >
              .net assembly
            </button>
          </div>
          <label className="memx-timeout">
            timeout
            <input
              type="number"
              min={1}
              max={600}
              value={timeoutSec}
              disabled={busy}
              onChange={(e) => setTimeoutSec(Number(e.target.value))}
            />
            s
          </label>
        </div>

        {mode === "powershell" ? (
          <textarea
            className="memx-code"
            value={script}
            spellCheck={false}
            disabled={busy}
            rows={7}
            placeholder={"# PowerShell script — runs in the agent cycle, output returns as text\nGet-Process | Sort-Object CPU -Descending | Select-Object -First 5 | Out-String"}
            onChange={(e) => setScript(e.target.value)}
          />
        ) : (
          <div className="memx-asm">
            <input
              ref={fileRef}
              type="file"
              accept=".exe,.dll,application/octet-stream"
              className="memx-file"
              onChange={(e) => void onPickFile(e)}
            />
            <button
              type="button"
              className="btn btn-sm"
              disabled={busy}
              onClick={() => fileRef.current?.click()}
            >
              choose assembly
            </button>
            <span className="memx-asm-meta">
              {asmName
                ? `${asmName} · ${(asmSize / 1024).toFixed(1)} KB · base64 ${(asmB64.length / 1024).toFixed(1)} KB`
                : ".exe / .dll managed assembly, up to 3 MB raw — loaded with Assembly.Load and EntryPoint invoked"}
            </span>
            {asmB64 && (
              <button
                type="button"
                className="btn btn-sm"
                disabled={busy}
                onClick={() => {
                  setAsmB64("");
                  setAsmName("");
                  setAsmSize(0);
                }}
              >
                clear
              </button>
            )}
          </div>
        )}

        <div className="memx-args">
          <label>
            <span>
              arguments · one per line{argsList.length > 0 ? ` (${argsList.length})` : ""}
            </span>
            <textarea
              value={argsText}
              spellCheck={false}
              disabled={busy}
              rows={2}
              placeholder="optional — passed as positional args to the script or Main(string[] args)"
              onChange={(e) => setArgsText(e.target.value)}
            />
          </label>
          <button
            type="button"
            className="btn btn-primary memx-run"
            disabled={!canRun}
            onClick={() => void execute()}
          >
            {busy ? "executing in memory..." : "execute in memory"}
          </button>
        </div>
      </div>

      {err && <div className="form-error">{err}</div>}

      <div className="clip-body memx-out">
        {busy ? (
          <div className="empty">running payload in memory — waiting for the agent cycle...</div>
        ) : result ? (
          <>
            <div className={result.ok ? "memx-res memx-res-ok" : "memx-res memx-res-err"}>
              {result.ok ? "completed" : "failed"}
            </div>
            <pre className="clip-text">{result.text}</pre>
          </>
        ) : (
          <div className="empty">
            no output yet — script text or assembly bytes travel over stdin and are decoded in
            memory by powershell.exe; nothing is written to disk
          </div>
        )}
      </div>
    </div>
  );
}
