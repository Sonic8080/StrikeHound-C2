import { useEffect, useRef, useState } from "react";
import type { Session } from "./api";

export type PcMenuState = { sid: string; x: number; y: number };

const MENU_W = 224;
const MENU_H = 200;
const CONFIRM_H = 232;

function clamp(n: number, lo: number, hi: number): number {
  return Math.min(hi, Math.max(lo, n));
}

// Fixed-position action menu shared by the console targets table, the graph
// monitors and the graph's online/offline pc list. The parent owns the API
// calls; this component only stages the remove confirmation.
export default function SessionMenu({
  session,
  x,
  y,
  busy,
  onReconnect,
  onDisconnect,
  onRemove,
  onClose,
}: {
  session: Session;
  x: number;
  y: number;
  busy: boolean;
  onReconnect: (s: Session) => void;
  onDisconnect: (s: Session) => void;
  onRemove: (s: Session) => void;
  onClose: () => void;
}) {
  const ref = useRef<HTMLDivElement | null>(null);
  const [confirm, setConfirm] = useState(false);

  useEffect(() => {
    const onDoc = (e: MouseEvent) => {
      if (ref.current?.contains(e.target as Node)) return;
      onClose();
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        onClose();
      }
    };
    document.addEventListener("mousedown", onDoc);
    window.addEventListener("keydown", onKey, true);
    return () => {
      document.removeEventListener("mousedown", onDoc);
      window.removeEventListener("keydown", onKey, true);
    };
  }, [onClose]);

  useEffect(() => {
    setConfirm(false);
  }, [session.sid]);

  const status = session.online ? "online" : session.alive ? "offline" : "disconnected";
  // Reconnect and disconnect act on a live agent. Once the pc goes offline the
  // session has no reachable process, so both entries stay dimmed and inert.
  const offline = !session.online;
  const left = clamp(x, 8, Math.max(8, window.innerWidth - MENU_W - 8));
  const top = clamp(y, 8, Math.max(8, window.innerHeight - (confirm ? CONFIRM_H : MENU_H) - 8));

  return (
    <div
      ref={ref}
      className="sess-menu"
      role="menu"
      aria-label={`${session.hostname} actions`}
      style={{ left, top }}
      onClick={(e) => e.stopPropagation()}
      onContextMenu={(e) => e.preventDefault()}
    >
      <div className="sess-menu-head">
        <span className={session.online ? "dot dot-on" : "dot"} />
        <span className="sess-menu-host">{session.hostname || "unknown"}</span>
        <span className={`sess-menu-state${session.online ? "" : " sess-menu-state-off"}`}>
          {status}
        </span>
      </div>
      {confirm ? (
        <div className="sess-menu-confirm" role="none">
          <div className="sess-menu-confirm-title">
            remove <b>{session.hostname || "unknown"}</b>?
          </div>
          <div className="sess-menu-confirm-note">
            {session.online
              ? "kills the running agent, deletes its executable on the target, then removes this session record and its tasks. it cannot check in again."
              : session.alive
                ? "deletes this session record and its tasks. an agent that is still running and checks in again returns as a new session."
                : "the agent was already killed by disconnect and its executable stays on the target; this only removes the session record and its tasks from the server."}
          </div>
          <div className="sess-menu-confirm-row">
            <button
              type="button"
              className="btn btn-sm"
              disabled={busy}
              onClick={() => setConfirm(false)}
            >
              cancel
            </button>
            <button
              type="button"
              className="btn btn-sm btn-danger"
              disabled={busy}
              onClick={() => onRemove(session)}
            >
              {busy ? "removing..." : "remove"}
            </button>
          </div>
        </div>
      ) : (
        <>
          <button
            type="button"
            role="menuitem"
            className="sess-menu-item"
            disabled={busy || offline}
            title={
              offline
                ? session.alive
                  ? "this pc is offline - reconnect is only available while the agent is online"
                  : "this session is disconnected - run the payload on the target to bring it back"
                : "restart the agent process now (same session)"
            }
            onClick={() => onReconnect(session)}
          >
            <span className="sess-menu-ic" aria-hidden="true">
              ↻
            </span>
            <b>reconnect</b>
            <span>
              {offline
                ? session.alive
                  ? "offline · unavailable"
                  : "disconnected · unavailable"
                : "restart agent process"}
            </span>
          </button>
          <button
            type="button"
            role="menuitem"
            className="sess-menu-item"
            disabled={busy || offline}
            title={
              offline
                ? session.alive
                  ? "this pc is offline - nothing to disconnect"
                  : "already disconnected"
                : "kill the agent process, then lock this session (the executable stays on the target)"
            }
            onClick={() => onDisconnect(session)}
          >
            <span className="sess-menu-ic" aria-hidden="true">
              ⊘
            </span>
            <b>disconnect</b>
            <span>
              {offline
                ? session.alive
                  ? "offline · unavailable"
                  : "already disconnected"
                : "kill agent · lock session"}
            </span>
          </button>
          <button
            type="button"
            role="menuitem"
            className="sess-menu-item sess-menu-danger"
            disabled={busy}
            title={
              session.online
                ? "kill the agent, delete its executable, then remove the session record"
                : !session.alive
                  ? "remove this session record and its tasks; the agent was already killed by disconnect and its executable stays on the target"
                  : "delete the session record and its tasks"
            }
            onClick={() => setConfirm(true)}
          >
            <span className="sess-menu-ic" aria-hidden="true">
              ×
            </span>
            <b>remove</b>
            <span>
              {session.online
                ? "kill agent + self-delete"
                : session.alive
                  ? "delete record + tasks"
                  : "delete record · no agent"}
            </span>
          </button>
        </>
      )}
    </div>
  );
}
