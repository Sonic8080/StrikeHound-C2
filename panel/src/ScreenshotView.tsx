import { useCallback, useEffect, useRef, useState } from "react";
import type { Session, Task } from "./api";

type Display = {
  index: number;
  name: string;
  primary: boolean;
  x: number;
  y: number;
  width: number;
  height: number;
};

type Shot = { monitor: Display; b64: string };

type Busy = "" | "displays" | "capture";

function parseDisplays(text: string): Display[] {
  const raw = JSON.parse(text) as unknown;
  if (!Array.isArray(raw)) throw new Error("monitor list is not an array");
  const out: Display[] = [];
  for (const item of raw) {
    if (!item || typeof item !== "object") continue;
    const r = item as Record<string, unknown>;
    const index = Number(r.index);
    const width = Number(r.width);
    const height = Number(r.height);
    if (!Number.isInteger(index) || !Number.isFinite(width) || !Number.isFinite(height)) {
      continue;
    }
    out.push({
      index,
      name: typeof r.name === "string" && r.name ? r.name : `display ${index + 1}`,
      primary: r.primary === true,
      x: Number(r.x) || 0,
      y: Number(r.y) || 0,
      width,
      height,
    });
  }
  return out.sort((a, b) => a.index - b.index);
}

function displayMeta(d: Display): string {
  return `${d.name} · ${d.width}×${d.height}${d.primary ? " · primary" : ""}`;
}

export default function ScreenshotView({
  session,
  run,
  active,
}: {
  session: Session;
  run: (type: string, args: Record<string, unknown>) => Promise<Task>;
  active: boolean;
}) {
  const [displays, setDisplays] = useState<Display[] | null>(null);
  const [loadedSid, setLoadedSid] = useState("");
  const [busy, setBusy] = useState<Busy>("");
  const [capturingIndex, setCapturingIndex] = useState<number | null>(null);
  const [err, setErr] = useState("");
  const [shot, setShot] = useState<Shot | null>(null);
  const sidRef = useRef(session.sid);
  sidRef.current = session.sid;

  useEffect(() => {
    setDisplays(null);
    setLoadedSid("");
    setBusy("");
    setCapturingIndex(null);
    setErr("");
    setShot(null);
  }, [session.sid]);

  const capture = useCallback(
    async (sid: string, display: Display) => {
      setBusy("capture");
      setCapturingIndex(display.index);
      setErr("");
      try {
        const t = await run("screenshot", { monitor: display.index });
        if (sidRef.current !== sid) return;
        if (t.status !== "done") throw new Error(t.error || "screenshot failed");
        if (!t.result.startsWith("b64:")) throw new Error("agent returned no image data");
        setShot({ monitor: display, b64: t.result.slice(4) });
      } catch (ex) {
        if (sidRef.current === sid) {
          setErr(ex instanceof Error ? ex.message : "screenshot failed");
        }
      } finally {
        if (sidRef.current === sid) {
          setBusy("");
          setCapturingIndex(null);
        }
      }
    },
    [run],
  );

  const loadDisplays = useCallback(async () => {
    const sid = session.sid;
    setBusy("displays");
    setErr("");
    setShot(null);
    try {
      const t = await run("monitors", {});
      if (sidRef.current !== sid) return;
      if (t.status !== "done") throw new Error(t.error || "monitor list failed");
      const list = parseDisplays(t.result);
      if (list.length === 0) throw new Error("agent reported no displays");
      setDisplays(list);
      setLoadedSid(sid);
      if (list.length === 1) {
        await capture(sid, list[0]);
      }
    } catch (ex) {
      if (sidRef.current === sid) {
        setErr(ex instanceof Error ? ex.message : "monitor list failed");
      }
    } finally {
      if (sidRef.current === sid) setBusy((cur) => (cur === "displays" ? "" : cur));
    }
  }, [session.sid, run, capture]);

  useEffect(() => {
    if (!active || busy || err || loadedSid === session.sid) return;
    void loadDisplays();
  }, [active, busy, err, loadedSid, session.sid, loadDisplays]);

  const multi = !!displays && displays.length > 1;
  const status = busy === "displays"
    ? "reading displays..."
    : busy === "capture"
      ? `capturing display ${(capturingIndex ?? 0) + 1}...`
      : loadedSid !== session.sid
        ? "not loaded"
        : displays && displays.length === 1
          ? displayMeta(displays[0])
          : shot
            ? `display ${shot.monitor.index + 1} captured · ${displays?.length ?? 0} displays`
            : `${displays?.length ?? 0} displays · choose one`;

  return (
    <div className="viewer">
      <div className="fm-toolbar">
        <button
          type="button"
          className="btn btn-sm"
          disabled={!!busy}
          title={multi ? "reload display list" : "reload displays and capture"}
          onClick={() => void loadDisplays()}
        >
          ↻
        </button>
        <span className="clip-title">screenshot</span>
        <span className="fm-status">{status}</span>
      </div>

      {err && <div className="form-error">{err}</div>}

      {multi && displays && (
        <div className="shot-picker" role="group" aria-label="choose display to capture">
          {displays.map((d) => {
            const on = shot?.monitor.index === d.index;
            const taking = busy === "capture" && capturingIndex === d.index;
            return (
              <button
                key={d.index}
                type="button"
                className={`shot-mon${on ? " shot-mon-on" : ""}`}
                disabled={!!busy}
                onClick={() => void capture(session.sid, d)}
                title={`capture ${d.name}`}
              >
                <span className="shot-mon-num">
                  {taking ? `capturing display ${d.index + 1}...` : `display ${d.index + 1}`}
                </span>
                <span className="shot-mon-meta">{displayMeta(d)}</span>
              </button>
            );
          })}
        </div>
      )}

      <div className="shot-wrap">
        {shot ? (
          <figure className="shot-figure">
            <img
              className="shot-img"
              src={`data:image/jpeg;base64,${shot.b64}`}
              alt={`screenshot of display ${shot.monitor.index + 1}`}
            />
            <figcaption className="shot-cap">
              display {shot.monitor.index + 1} · {displayMeta(shot.monitor)}
            </figcaption>
          </figure>
        ) : !err ? (
          <div className="empty">
            {busy === "displays"
              ? "reading displays..."
              : busy === "capture"
                ? `capturing display ${(capturingIndex ?? 0) + 1}...`
                : multi
                  ? "select a display above to capture its screen"
                  : "no screenshot captured yet"}
          </div>
        ) : null}
      </div>
    </div>
  );
}
