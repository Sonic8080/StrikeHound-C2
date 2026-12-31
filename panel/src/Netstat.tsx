import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { Session, Task } from "./api";

const ROW_STEP = 600;

type Conn = {
  proto: string;
  local: string;
  remote: string;
  state: string;
  pid: number;
};

export function parseNetstat(text: string): Conn[] {
  const out: Conn[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trimEnd();
    if (!line || line.startsWith("...")) continue;
    const parts = line.split("\t");
    if (parts.length < 5) continue;
    if (parts[0].toLowerCase() === "proto") continue;
    const pid = Number(parts[4]);
    out.push({
      proto: parts[0].toLowerCase(),
      local: parts[1],
      remote: parts[2],
      state: parts[3],
      pid: Number.isInteger(pid) ? pid : 0,
    });
  }
  return out;
}

export default function Netstat({
  session,
  run,
  active,
}: {
  session: Session;
  run: (type: string, args: Record<string, unknown>) => Promise<Task>;
  active: boolean;
}) {
  const [conns, setConns] = useState<Conn[]>([]);
  const [loadedSid, setLoadedSid] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [query, setQuery] = useState("");
  const [limit, setLimit] = useState(ROW_STEP);
  const sidRef = useRef(session.sid);
  sidRef.current = session.sid;

  useEffect(() => {
    setConns([]);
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
      const t = await run("netstat", {});
      if (sidRef.current !== sid) return;
      if (t.status !== "done") throw new Error(t.error || "netstat failed");
      setConns(parseNetstat(t.result));
      setLoadedSid(sid);
      setLimit(ROW_STEP);
    } catch (ex) {
      if (sidRef.current === sid) {
        setErr(ex instanceof Error ? ex.message : "netstat failed");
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
    if (!q) return conns;
    return conns.filter((c) =>
      `${c.proto} ${c.local} ${c.remote} ${c.state} ${c.pid}`.toLowerCase().includes(q),
    );
  }, [conns, query]);

  const stateClass = (state: string): string => {
    const s = state.toUpperCase();
    if (s === "LISTEN" || s === "LISTENING") return "ns-state ns-listen";
    if (s === "ESTABLISHED") return "ns-state ns-estab";
    return "ns-state";
  };

  return (
    <div className="viewer">
      <div className="fm-toolbar">
        <button
          type="button"
          className="btn btn-sm"
          disabled={busy}
          title="refresh connections"
          onClick={() => void load()}
        >
          ↻
        </button>
        <input
          className="fm-path"
          value={query}
          spellCheck={false}
          placeholder="filter proto / address / state / pid"
          onChange={(e) => {
            setQuery(e.target.value);
            setLimit(ROW_STEP);
          }}
        />
        <span className="fm-status">
          {busy
            ? "reading connections..."
            : loadedSid === session.sid
              ? query.trim()
                ? `${filtered.length} of ${conns.length} connections`
                : `${conns.length} connections`
              : "not loaded"}
        </span>
      </div>

      {err && <div className="form-error">{err}</div>}

      <div className="fm-list">
        <table className="grid grid-dense fm-table ns-table">
          <thead>
            <tr>
              <th className="ns-proto">proto</th>
              <th>local</th>
              <th>remote</th>
              <th className="ns-state-col">state</th>
              <th className="ns-pid">pid</th>
            </tr>
          </thead>
          <tbody>
            {!loadedSid && (
              <tr>
                <td colSpan={5} className="empty">
                  {busy ? "reading connections..." : "no connection list loaded"}
                </td>
              </tr>
            )}
            {loadedSid && conns.length === 0 && (
              <tr>
                <td colSpan={5} className="empty">
                  no TCP connections returned
                </td>
              </tr>
            )}
            {loadedSid && conns.length > 0 && filtered.length === 0 && (
              <tr>
                <td colSpan={5} className="empty">
                  no connection matches “{query.trim()}”
                </td>
              </tr>
            )}
            {loadedSid &&
              filtered.slice(0, limit).map((c, i) => (
                <tr key={`${c.proto}:${c.local}:${c.remote}:${c.pid}:${i}`}>
                  <td className="cell-mono ns-proto">{c.proto}</td>
                  <td className="cell-mono" title={c.local}>
                    <span className="fm-name-text">{c.local}</span>
                  </td>
                  <td className="cell-mono" title={c.remote}>
                    <span className="fm-name-text">{c.remote}</span>
                  </td>
                  <td className={stateClass(c.state)} title={c.state}>
                    <span className="fm-name-text">{c.state}</span>
                  </td>
                  <td className="cell-mono ns-pid">{c.pid}</td>
                </tr>
              ))}
            {loadedSid && filtered.length > limit && (
              <tr>
                <td colSpan={5} className="fm-morecell">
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
