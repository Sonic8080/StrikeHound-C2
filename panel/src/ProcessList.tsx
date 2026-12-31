import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { Session, Task } from "./api";

const ROW_STEP = 600;

type Proc = {
  pid: number;
  ppid: number;
  user: string;
  name: string;
  cpu: number;
  mem_kb: number;
  status: string;
};

type PsPayload = {
  procs: Proc[];
  icons: Record<string, string>;
  truncated: boolean;
};

function parsePs(text: string): PsPayload {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new Error("process list is not JSON — agent build may be out of date");
  }
  if (!raw || typeof raw !== "object" || !Array.isArray((raw as { procs?: unknown }).procs)) {
    throw new Error("process list payload has no procs array");
  }
  const body = raw as { procs: unknown[]; icons?: unknown; truncated?: unknown };
  const procs: Proc[] = [];
  for (const item of body.procs) {
    if (!item || typeof item !== "object") continue;
    const r = item as Record<string, unknown>;
    const pid = Number(r.pid);
    if (!Number.isFinite(pid)) continue;
    const num = (v: unknown) => (Number.isFinite(Number(v)) ? Number(v) : 0);
    procs.push({
      pid,
      ppid: num(r.ppid),
      user: typeof r.user === "string" ? r.user : "",
      name: typeof r.name === "string" && r.name ? r.name : "unknown",
      cpu: num(r.cpu),
      mem_kb: num(r.mem_kb),
      status: typeof r.status === "string" && r.status ? r.status.toLowerCase() : "unknown",
    });
  }
  const icons: Record<string, string> = {};
  if (body.icons && typeof body.icons === "object") {
    for (const [name, b64] of Object.entries(body.icons as Record<string, unknown>)) {
      if (typeof b64 === "string" && b64) icons[name.toLowerCase()] = b64;
    }
  }
  return { procs, icons, truncated: body.truncated === true };
}

function fmtMem(kb: number): string {
  if (!Number.isFinite(kb) || kb <= 0) return "0 KB";
  if (kb >= 1024 * 1024) return `${(kb / (1024 * 1024)).toFixed(2)} GB`;
  if (kb >= 1024) return `${(kb / 1024).toFixed(1)} MB`;
  return `${Math.round(kb)} KB`;
}

function statusLabel(status: string): string {
  switch (status) {
    case "running":
      return "Running";
    case "sleeping":
      return "Sleeping";
    case "suspended":
      return "Suspended";
    default:
      return "Unknown";
  }
}

function statusTone(status: string): string {
  if (status === "running") return "run";
  if (status === "suspended") return "susp";
  if (status === "sleeping") return "sleep";
  return "unk";
}

export default function ProcessList({
  session,
  run,
  active,
  onToast,
}: {
  session: Session;
  run: (type: string, args: Record<string, unknown>) => Promise<Task>;
  active: boolean;
  onToast: (msg: string) => void;
}) {
  const [procs, setProcs] = useState<Proc[]>([]);
  const [icons, setIcons] = useState<Record<string, string>>({});
  const [truncated, setTruncated] = useState(false);
  const [loadedSid, setLoadedSid] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [query, setQuery] = useState("");
  const [limit, setLimit] = useState(ROW_STEP);
  const sidRef = useRef(session.sid);
  sidRef.current = session.sid;

  useEffect(() => {
    setProcs([]);
    setIcons({});
    setTruncated(false);
    setLoadedSid("");
    setErr("");
    setBusy(false);
    setQuery("");
    setLimit(ROW_STEP);
  }, [session.sid]);

  const load = useCallback(async () => {
    const sid = session.sid;
    setBusy(true);
    setErr("");
    try {
      const t = await run("ps", {});
      if (sidRef.current !== sid) return;
      if (t.status !== "done") throw new Error(t.error || "process list failed");
      const parsed = parsePs(t.result);
      setProcs(parsed.procs);
      setIcons(parsed.icons);
      setTruncated(parsed.truncated);
      setLoadedSid(sid);
      setLimit(ROW_STEP);
    } catch (ex) {
      if (sidRef.current === sid) {
        setErr(ex instanceof Error ? ex.message : "process list failed");
      }
    } finally {
      if (sidRef.current === sid) setBusy(false);
    }
  }, [session.sid, run]);

  useEffect(() => {
    if (!active || busy || err || loadedSid === session.sid) return;
    void load();
  }, [active, busy, err, loadedSid, session.sid, load]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return procs;
    return procs.filter((p) =>
      `${p.pid} ${p.ppid} ${p.name} ${p.user} ${p.status}`.toLowerCase().includes(q),
    );
  }, [procs, query]);

  const kill = async (p: Proc) => {
    if (!window.confirm(`kill pid ${p.pid} (${p.name}) on ${session.hostname}?`)) return;
    setBusy(true);
    setErr("");
    try {
      const t = await run("kill", { pid: p.pid });
      if (sidRef.current !== session.sid) return;
      if (t.status !== "done") throw new Error(t.error || "kill failed");
      onToast(`killed pid ${p.pid} (${p.name})`);
      const ps = await run("ps", {});
      if (sidRef.current !== session.sid) return;
      if (ps.status !== "done") throw new Error(ps.error || "process list failed");
      const parsed = parsePs(ps.result);
      setProcs(parsed.procs);
      setIcons(parsed.icons);
      setTruncated(parsed.truncated);
      setLoadedSid(session.sid);
    } catch (ex) {
      if (sidRef.current === session.sid) {
        setErr(ex instanceof Error ? ex.message : "kill failed");
      }
    } finally {
      if (sidRef.current === session.sid) setBusy(false);
    }
  };

  const iconFor = (name: string): string | undefined =>
    icons[name.toLowerCase()] ?? icons["@generic"];

  const totalLabel = truncated ? `${procs.length} processes (truncated)` : `${procs.length} processes`;

  return (
    <div className="pl">
      <div className="fm-toolbar">
        <button
          type="button"
          className="btn btn-sm"
          disabled={busy}
          title="refresh process list"
          onClick={() => void load()}
        >
          &#8635;
        </button>
        <input
          className="fm-path"
          value={query}
          spellCheck={false}
          placeholder="filter process / pid / owner / status"
          onChange={(e) => {
            setQuery(e.target.value);
            setLimit(ROW_STEP);
          }}
        />
        <span className="fm-status">
          {busy
            ? "reading processes..."
            : loadedSid === session.sid
              ? query.trim()
                ? `${filtered.length} of ${procs.length} processes`
                : totalLabel
              : "not loaded"}
        </span>
      </div>

      {err && <div className="form-error">{err}</div>}

      <div className="fm-list">
        <table className="grid grid-dense fm-table pl-table">
          <thead>
            <tr>
              <th className="pl-proc">process</th>
              <th className="pl-pidppid">pid / ppid</th>
              <th className="pl-user">owner</th>
              <th className="pl-cpu">cpu</th>
              <th className="pl-mem">memory</th>
              <th className="pl-status">status</th>
              <th className="pl-act">kill</th>
            </tr>
          </thead>
          <tbody>
            {!loadedSid && (
              <tr>
                <td colSpan={7} className="empty">
                  {busy ? "reading process list..." : "no process list loaded"}
                </td>
              </tr>
            )}
            {loadedSid && procs.length === 0 && (
              <tr>
                <td colSpan={7} className="empty">
                  no processes returned
                </td>
              </tr>
            )}
            {loadedSid && procs.length > 0 && filtered.length === 0 && (
              <tr>
                <td colSpan={7} className="empty">
                  no process matches “{query.trim()}”
                </td>
              </tr>
            )}
            {loadedSid &&
              filtered.slice(0, limit).map((p) => {
                const icon = iconFor(p.name);
                const tone = statusTone(p.status);
                const cpuPct = Math.min(100, Math.max(0, p.cpu));
                return (
                  <tr key={`${p.pid}:${p.name}`}>
                    <td className="pl-proc" title={p.name}>
                      <span className="pl-proc-inner">
                        {icon ? (
                          <img className="pl-ic" src={`data:image/png;base64,${icon}`} alt="" />
                        ) : (
                          <span className="pl-ic pl-ic-none" aria-hidden="true" />
                        )}
                        <span className="pl-name">{p.name}</span>
                      </span>
                    </td>
                    <td className="cell-mono pl-pidppid">
                      {p.pid} / {p.ppid}
                    </td>
                    <td className="cell-user pl-user" title={p.user || "unknown owner"}>
                      {p.user || "—"}
                    </td>
                    <td className="cell-mono pl-cpu" title={`${p.cpu.toFixed(1)}% cpu`}>
                      <span className="pl-cpu-inner">
                        <span className="pl-bar" aria-hidden="true">
                          <span className="pl-bar-fill" style={{ width: `${cpuPct}%` }} />
                        </span>
                        <span className="pl-val">{p.cpu.toFixed(1)}%</span>
                      </span>
                    </td>
                    <td className="cell-mono pl-mem" title={`${Math.round(p.mem_kb)} KB`}>
                      {fmtMem(p.mem_kb)}
                    </td>
                    <td className="pl-status">
                      <span className={`pl-st pl-st-${tone}`}>
                        <i aria-hidden="true" />
                        {statusLabel(p.status)}
                      </span>
                    </td>
                    <td className="pl-act">
                      <button
                        type="button"
                        className="btn btn-sm btn-danger fm-actbtn"
                        disabled={busy}
                        title={`kill pid ${p.pid} (${p.name})`}
                        aria-label={`kill ${p.name} (pid ${p.pid})`}
                        onClick={() => void kill(p)}
                      >
                        kill
                      </button>
                    </td>
                  </tr>
                );
              })}
            {loadedSid && filtered.length > limit && (
              <tr>
                <td colSpan={7} className="fm-morecell">
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setLimit((n) => n + ROW_STEP)}
                  >
                    show {Math.min(ROW_STEP, filtered.length - limit)} more of {filtered.length}
                  </button>
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
