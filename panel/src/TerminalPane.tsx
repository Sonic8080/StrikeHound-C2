import {
  forwardRef,
  useEffect,
  useImperativeHandle,
  useRef,
  useState,
} from "react";
import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";
import { api } from "./api";

export type TerminalHandle = { send: (text: string) => void };

type Props = {
  sid: string;
  hostname: string;
  shell: "cmd" | "powershell";
  active: boolean;
  enabled: boolean;
};

type Phase = "connecting" | "live" | "exited" | "error";

const encoder = new TextEncoder();

function bytesToB64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

function b64ToBytes(b64: string): Uint8Array {
  if (!b64) return new Uint8Array(0);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

function errText(ex: unknown): string {
  return ex instanceof Error ? ex.message : String(ex);
}

function clampCols(cols: number): number {
  return Math.max(20, Math.min(400, Math.round(cols) || 100));
}

function clampRows(rows: number): number {
  return Math.max(5, Math.min(200, Math.round(rows) || 30));
}

// One xterm.js pane bound to one persistent ConPTY shell on the agent. The
// component only owns the local view: switching PCs or views unmounts it but
// leaves the remote shell running, and remounting replays the core ring buffer.
const TerminalPane = forwardRef<TerminalHandle, Props>(function TerminalPane(
  { sid, hostname, shell, active, enabled },
  ref,
) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const sendRef = useRef<((text: string) => void) | null>(null);
  const [runId, setRunId] = useState(0);
  const [phase, setPhase] = useState<Phase>("connecting");
  const [errMsg, setErrMsg] = useState("");
  const [inputErr, setInputErr] = useState("");
  const [exitCode, setExitCode] = useState(0);
  const enabledRef = useRef(enabled);
  enabledRef.current = enabled;

  useImperativeHandle(
    ref,
    () => ({ send: (text: string) => sendRef.current?.(text) }),
    [],
  );

  useEffect(() => {
    const hostEl = hostRef.current;
    if (!hostEl) return;

    let disposed = false;
    let canInput = false;
    let epoch = 0;
    let offset = 0;
    let streamAbort: AbortController | null = null;
    let fitRaf = 0;
    let resizeTimer = 0;
    let wantCols = 100;
    let wantRows = 30;
    let lastCols = -1;
    let lastRows = -1;
    let inputChain: Promise<void> = Promise.resolve();
    const pendingInput: string[] = [];

    const term = new Terminal({
      cursorBlink: true,
      cursorStyle: "bar",
      fontFamily:
        '"JetBrains Mono", "Cascadia Mono", "SFMono-Regular", Consolas, "Liberation Mono", monospace',
      fontSize: 13,
      lineHeight: 1.2,
      scrollback: 5000,
      convertEol: false,
      theme: {
        background: "#09090b",
        foreground: "#e4e4e7",
        cursor: "#3fcf8e",
        cursorAccent: "#09090b",
        selectionBackground: "rgba(63, 207, 142, 0.28)",
      },
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(hostEl);
    termRef.current = term;
    fitRef.current = fit;

    const fitNow = () => {
      if (disposed) return;
      if (hostEl.clientWidth <= 0 || hostEl.clientHeight <= 0) return;
      try {
        fit.fit();
      } catch {
        /* container is between layouts; the ResizeObserver runs again */
      }
    };
    fitNow();
    wantCols = clampCols(term.cols);
    wantRows = clampRows(term.rows);

    const enqueueInput = (text: string) => {
      if (disposed || !text || !enabledRef.current) return;
      if (!canInput) {
        pendingInput.push(text);
        return;
      }
      const data = bytesToB64(encoder.encode(text));
      inputChain = inputChain.then(async () => {
        if (disposed || !canInput || !enabledRef.current) return;
        try {
          await api.terminalInput(sid, data);
          if (!disposed) setInputErr("");
        } catch (ex) {
          if (!disposed) setInputErr(errText(ex));
        }
      });
    };
    sendRef.current = enqueueInput;

    const sendResize = (cols: number, rows: number) => {
      wantCols = clampCols(cols);
      wantRows = clampRows(rows);
      if (!canInput || !enabledRef.current) return;
      if (wantCols === lastCols && wantRows === lastRows) return;
      lastCols = wantCols;
      lastRows = wantRows;
      const c = wantCols;
      const r = wantRows;
      inputChain = inputChain.then(async () => {
        if (disposed || !canInput || !enabledRef.current) return;
        try {
          await api.terminalResize(sid, c, r);
        } catch {
          /* a later fit or the next open resyncs dimensions */
        }
      });
    };

    const onDataDisp = term.onData((data) => enqueueInput(data));
    const onResizeDisp = term.onResize(({ cols, rows }) => {
      wantCols = clampCols(cols);
      wantRows = clampRows(rows);
      window.clearTimeout(resizeTimer);
      resizeTimer = window.setTimeout(() => sendResize(wantCols, wantRows), 120);
    });

    const poll = async (): Promise<void> => {
      while (!disposed) {
        streamAbort = new AbortController();
        let r;
        try {
          r = await api.terminalStream(sid, offset, epoch, 15000, streamAbort.signal);
        } catch (ex) {
          if (disposed || (ex instanceof DOMException && ex.name === "AbortError")) return;
          setErrMsg(errText(ex));
          setPhase("error");
          return;
        }
        if (disposed) return;

        // Core restarted and lost its in-memory terminal state: reopen.
        if (r.epoch === 0 && epoch !== 0) {
          void boot();
          return;
        }

        if (r.epoch !== epoch) {
          epoch = r.epoch;
          offset = r.start;
          term.reset();
        } else if (r.start > offset) {
          const missed = r.start - offset;
          term.write(
            `\r\n\x1b[33m[strikehound] ${missed} bytes of earlier output are no longer buffered\x1b[0m\r\n`,
          );
          offset = r.start;
        } else if (r.start < offset) {
          offset = r.start;
        }

        const bytes = b64ToBytes(r.data);
        if (bytes.length > 0) {
          term.write(bytes);
          offset = r.start + bytes.length;
        }

        if (r.exited) {
          canInput = false;
          setExitCode(r.exit_code);
          setPhase("exited");
          return;
        }
        if (r.alive) setPhase((p) => (p === "live" ? p : "live"));
      }
    };

    const boot = async (): Promise<void> => {
      try {
        setPhase("connecting");
        setErrMsg("");
        setInputErr("");
        fitNow();
        const openCols = clampCols(term.cols);
        const openRows = clampRows(term.rows);
        wantCols = openCols;
        wantRows = openRows;
        lastCols = openCols;
        lastRows = openRows;
        const res = await api.terminalOpen(sid, shell, openCols, openRows);
        if (disposed) return;
        epoch = res.terminal.epoch;
        offset = res.terminal.base;
        term.reset();
        canInput = true;
        if (res.terminal.exited) {
          canInput = false;
          setExitCode(res.terminal.exit_code);
          setPhase("exited");
          return;
        }
        if (wantCols !== lastCols || wantRows !== lastRows) {
          sendResize(wantCols, wantRows);
        }
        for (const text of pendingInput.splice(0)) enqueueInput(text);
        if (hostEl.offsetParent !== null) {
          window.requestAnimationFrame(() => {
            if (!disposed) term.focus();
          });
        }
        void poll();
      } catch (ex) {
        if (disposed) return;
        setErrMsg(errText(ex));
        setPhase("error");
      }
    };

    const ro = new ResizeObserver(() => {
      if (fitRaf) return;
      fitRaf = window.requestAnimationFrame(() => {
        fitRaf = 0;
        fitNow();
      });
    });
    ro.observe(hostEl);

    void boot();

    return () => {
      disposed = true;
      canInput = false;
      if (sendRef.current === enqueueInput) sendRef.current = null;
      termRef.current = null;
      fitRef.current = null;
      if (streamAbort) streamAbort.abort();
      if (fitRaf) window.cancelAnimationFrame(fitRaf);
      window.clearTimeout(resizeTimer);
      ro.disconnect();
      onDataDisp.dispose();
      onResizeDisp.dispose();
      term.dispose();
    };
  }, [sid, shell, runId]);

  useEffect(() => {
    if (!active) return;
    const raf = window.requestAnimationFrame(() => {
      const el = hostRef.current;
      if (!el || el.clientWidth <= 0 || el.clientHeight <= 0) return;
      try {
        fitRef.current?.fit();
      } catch {
        /* not laid out yet */
      }
      termRef.current?.focus();
    });
    return () => window.cancelAnimationFrame(raf);
  }, [active]);

  const restart = () => setRunId((v) => v + 1);

  return (
    <div className="term-pane">
      <div className="term-host" ref={hostRef} />
      {inputErr && <div className="form-error term-error term-input-err">{inputErr}</div>}
      {!enabled && (
        <div className="term-overlay term-overlay-off" role="status">
          <div className="term-overlay-title">session disconnected</div>
          <div className="term-overlay-sub">
            {hostname} is locked — disconnect kills the agent and leaves the executable
            on the target. run the payload again on the target to bring this session back
          </div>
        </div>
      )}
      {enabled && phase === "connecting" && (
        <div className="term-overlay" role="status">
          <span className="term-spin" />
          <div className="term-overlay-title">
            opening {shell} on {hostname}
          </div>
          <div className="term-overlay-sub">
            one persistent {shell === "cmd" ? "cmd.exe" : "powershell.exe"} session — waiting for
            the agent to attach
          </div>
        </div>
      )}
      {enabled && phase === "exited" && (
        <div className="term-overlay" role="status">
          <div className="term-overlay-title">shell exited (code {exitCode})</div>
          <div className="term-overlay-sub">
            the {shell} process on {hostname} ended — start a fresh session to keep working
          </div>
          <button type="button" className="btn btn-primary" onClick={restart}>
            restart {shell}
          </button>
        </div>
      )}
      {enabled && phase === "error" && (
        <div className="term-overlay" role="alert">
          <div className="term-overlay-title">terminal connection failed</div>
          <div className="term-overlay-sub">{errMsg}</div>
          <button type="button" className="btn btn-primary" onClick={restart}>
            retry
          </button>
        </div>
      )}
    </div>
  );
});

export default TerminalPane;
