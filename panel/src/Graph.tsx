import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type PointerEvent as ReactPointerEvent,
  type ReactNode,
} from "react";
import { primaryIp, type Session } from "./api";
import HoundMode from "./HoundMode";

type Pos = { x: number; y: number };
type View = { x: number; y: number; zoom: number };
type Edge = { from: string; to: string };
type GraphState = { pos: Record<string, Pos>; hidden: string[]; edges: Edge[] };
type PcState = "online" | "offline" | "disconnected";
type LinkState = "active" | "unknown" | "severed";

const NODE_W = 168;
// Taller than the monitor artwork so the hostname and the IP address line both
// fit inside the hit rect.
const NODE_H = 100;
const COL_STEP = NODE_W + 48;
const ROW_STEP = NODE_H + 42;
const NODE_CX = NODE_W / 2;
const SERVER_ID = "server";
const MIN_ZOOM = 0.05;
const MAX_ZOOM = 4;

// One colour per link state, shared by the edge CSS classes, the arrowhead
// markers and the legend.
const LINK_COLOR: Record<LinkState, string> = {
  active: "#3fcf8e",
  unknown: "#e8b64c",
  severed: "#ef5a5a",
};

// Arrow endpoints attach to the artwork, not the 168x100 hit box, so the line
// spans the visible gap between the server rack and the monitor (like the
// reference graph) and blockers are judged on what is actually drawn there.
const SERVER_ANCHOR = { cx: NODE_CX, cy: 26, hw: 30, hh: 30 };
const PC_ANCHOR = { cx: NODE_CX, cy: 25.5, hw: 29, hh: 27.5 };
const BLOCK_PAD = 3;

type PcMeta = {
  id: string;
  sid: string;
  label: string;
  ip: string;
  transport: string;
  sub: string;
  state: PcState;
};

type LineGeo = { x1: number; y1: number; x2: number; y2: number };
type PlacedNode = { id: string; pos: Pos };
type AutoLink = LineGeo & { lx: number; ly: number; angle: number };

function clamp(n: number, lo: number, hi: number): number {
  return Math.min(hi, Math.max(lo, n));
}

function loadNum(key: string, fallback: number): number {
  try {
    const v = Number(localStorage.getItem(key));
    return Number.isFinite(v) && v > 0 ? v : fallback;
  } catch {
    return fallback;
  }
}

function saveNum(key: string, value: number): void {
  try {
    localStorage.setItem(key, String(value));
  } catch {
    /* storage blocked; layout simply does not persist */
  }
}

function loadGraph(key: string): GraphState {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return { pos: {}, hidden: [], edges: [] };
    const parsed = JSON.parse(raw) as Partial<GraphState>;
    return {
      pos: parsed.pos && typeof parsed.pos === "object" ? parsed.pos : {},
      hidden: Array.isArray(parsed.hidden) ? parsed.hidden : [],
      edges: Array.isArray(parsed.edges) ? parsed.edges : [],
    };
  } catch {
    return { pos: {}, hidden: [], edges: [] };
  }
}

function loadView(key: string): View {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return { x: 0, y: 0, zoom: 1 };
    const parsed = JSON.parse(raw) as Partial<View>;
    const x = Number(parsed.x);
    const y = Number(parsed.y);
    const zoom = Number(parsed.zoom);
    if (!Number.isFinite(x) || !Number.isFinite(y) || !Number.isFinite(zoom) || zoom <= 0) {
      return { x: 0, y: 0, zoom: 1 };
    }
    return { x, y, zoom: clamp(zoom, MIN_ZOOM, MAX_ZOOM) };
  } catch {
    return { x: 0, y: 0, zoom: 1 };
  }
}

function loadMode(key: string): "graph" | "hound" {
  try {
    return localStorage.getItem(key) === "hound" ? "hound" : "graph";
  } catch {
    return "graph";
  }
}

function saveJson(key: string, value: unknown): void {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    /* storage blocked or full; layout simply does not persist */
  }
}

function ago(ms: number): string {
  if (!ms) return "--";
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m`;
  if (s < 86400) return `${Math.floor(s / 3600)}h`;
  return `${Math.floor(s / 86400)}d`;
}

// A session is online while it checks in; offline when the agent is alive but
// stopped sending heartbeats; disconnected once the operator killed the agent
// and locked the session.
function pcState(s: Session): PcState {
  if (s.online) return "online";
  return s.alive ? "offline" : "disconnected";
}

// Recorded links are active while both ends check in, severed once either end
// was disconnected by the operator, and unknown when an end is only offline:
// without a heartbeat the agent may be asleep or gone, the server cannot tell.
function linkState(a: PcState | undefined, b: PcState | undefined): LinkState {
  if (!a || !b) return "unknown";
  if (a === "disconnected" || b === "disconnected") return "severed";
  if (a === "online" && b === "online") return "active";
  return "unknown";
}

function withLayout(state: GraphState, pcs: Session[]): GraphState {
  const pos = { ...state.pos };
  let changed = false;
  // The server sits left of the monitors. With an existing saved layout it
  // parks left of the leftmost saved node so it never lands on a monitor.
  if (!pos[SERVER_ID]) {
    const saved = Object.values(pos);
    if (saved.length > 0) {
      const minX = Math.min(...saved.map((p) => p.x));
      const minY = Math.min(...saved.map((p) => p.y));
      pos[SERVER_ID] = { x: minX - COL_STEP, y: minY };
    } else {
      pos[SERVER_ID] = { x: 60, y: 60 };
    }
    changed = true;
  }
  const server = pos[SERVER_ID];
  // Every saved monitor position, including hidden ones, stays reserved so a
  // returning check-in never lands on top of a node that may come back.
  const placed = Object.values(pos);
  const collides = (x: number, y: number) =>
    placed.some(
      (p) => Math.abs(p.x - x) < NODE_W + 24 && Math.abs(p.y - y) < NODE_H + 20,
    );
  // Fresh slots stack in one column right of the server, matching the reference
  // graph: every server→PC arrow then runs straight from the rack artwork to
  // its monitor without crossing another node. Saved layouts are left alone.
  let slot = 0;
  for (const s of pcs) {
    const id = `pc:${s.sid}`;
    if (pos[id]) continue;
    for (;;) {
      const x = server.x + COL_STEP;
      const y = server.y + slot * ROW_STEP;
      slot++;
      if (collides(x, y)) continue;
      pos[id] = { x, y };
      placed.push({ x, y });
      changed = true;
      break;
    }
  }
  return changed ? { ...state, pos } : state;
}

// PC→PC edges run centre to centre and stop on each node's hit box.
function linkPoints(a: Pos, b: Pos): LineGeo {
  const ax = a.x + NODE_W / 2;
  const ay = a.y + NODE_H / 2;
  const bx = b.x + NODE_W / 2;
  const by = b.y + NODE_H / 2;
  const dx = bx - ax;
  const dy = by - ay;
  if (dx === 0 && dy === 0) return { x1: ax, y1: ay, x2: bx, y2: by };
  const tx = dx !== 0 ? NODE_W / 2 / Math.abs(dx) : Infinity;
  const ty = dy !== 0 ? NODE_H / 2 / Math.abs(dy) : Infinity;
  const t = Math.min(tx, ty, 0.5);
  return { x1: ax + dx * t, y1: ay + dy * t, x2: bx - dx * t, y2: by - dy * t };
}

// Distance along (dx,dy) from a box centre to the box edge.
function boxExit(dx: number, dy: number, hw: number, hh: number): number {
  const tx = dx !== 0 ? hw / Math.abs(dx) : Infinity;
  const ty = dy !== 0 ? hh / Math.abs(dy) : Infinity;
  return Math.min(tx, ty);
}

function clipAxis(
  p: number,
  d: number,
  lo: number,
  hi: number,
  t0: number,
  t1: number,
): [number, number] | null {
  if (Math.abs(d) < 1e-9) return p < lo || p > hi ? null : [t0, t1];
  let a = (lo - p) / d;
  let b = (hi - p) / d;
  if (a > b) [a, b] = [b, a];
  const n0 = Math.max(t0, a);
  const n1 = Math.min(t1, b);
  return n0 > n1 ? null : [n0, n1];
}

function segmentRect(
  x1: number,
  y1: number,
  x2: number,
  y2: number,
  rx: number,
  ry: number,
  rw: number,
  rh: number,
): { exit: number } | null {
  const x = clipAxis(x1, x2 - x1, rx, rx + rw, 0, 1);
  if (!x) return null;
  const y = clipAxis(y1, y2 - y1, ry, ry + rh, x[0], x[1]);
  if (!y) return null;
  return { exit: y[1] };
}

// Automatic server→PC arrow: runs from the server rack artwork straight to the
// monitor artwork, ending with the arrowhead at the PC. When another monitor
// sits on that line (e.g. an older multi-column saved layout) the arrow starts
// just past the last blocking monitor and still ends on its target. The
// protocol label sits on the line for long arrows and just above it when the
// gap is too tight to fit the text.
function autoLink(
  server: Pos,
  pc: Pos,
  pcId: string,
  nodes: PlacedNode[],
  label: string,
): AutoLink | null {
  const sx = server.x + SERVER_ANCHOR.cx;
  const sy = server.y + SERVER_ANCHOR.cy;
  const px = pc.x + PC_ANCHOR.cx;
  const py = pc.y + PC_ANCHOR.cy;
  const dx = px - sx;
  const dy = py - sy;
  if (Math.hypot(dx, dy) < 1) return null;
  const t0 = boxExit(dx, dy, SERVER_ANCHOR.hw, SERVER_ANCHOR.hh);
  const t1 = boxExit(-dx, -dy, PC_ANCHOR.hw, PC_ANCHOR.hh);
  if (t0 + t1 >= 0.96) return null;
  let ax = sx + dx * t0;
  let ay = sy + dy * t0;
  const bx = px - dx * t1;
  const by = py - dy * t1;

  let cut = 0;
  const rw = (PC_ANCHOR.hw + BLOCK_PAD) * 2;
  const rh = (PC_ANCHOR.hh + BLOCK_PAD) * 2;
  for (const n of nodes) {
    if (n.id === pcId) continue;
    const hit = segmentRect(
      ax,
      ay,
      bx,
      by,
      n.pos.x + PC_ANCHOR.cx - PC_ANCHOR.hw - BLOCK_PAD,
      n.pos.y + PC_ANCHOR.cy - PC_ANCHOR.hh - BLOCK_PAD,
      rw,
      rh,
    );
    if (hit) cut = Math.max(cut, hit.exit);
  }
  if (cut > 0) {
    const seg = Math.hypot(bx - ax, by - ay);
    const skip = Math.min(0.9, cut + (seg > 0 ? 6 / seg : 0));
    ax += (bx - ax) * skip;
    ay += (by - ay) * skip;
  }

  const len = Math.hypot(bx - ax, by - ay);
  if (len < 14) return null;
  let angle = (Math.atan2(by - ay, bx - ax) * 180) / Math.PI;
  if (angle > 90) angle -= 180;
  if (angle < -90) angle += 180;
  const mx = (ax + bx) / 2;
  const my = (ay + by) / 2;
  const onLine = len >= label.length * 6.4 + 30;
  return {
    x1: ax,
    y1: ay,
    x2: bx,
    y2: by,
    lx: mx,
    ly: onLine ? my : my - 10,
    angle: onLine ? angle : 0,
  };
}

type Drag =
  | { kind: "node"; id: string; dx: number; dy: number; ox: number; oy: number; moved: boolean }
  | { kind: "pan"; startX: number; startY: number; ox: number; oy: number };

// The PC node is the Windows monitor artwork (public/monitor.png); the title,
// hit rect, state dot, IP line and menu buttons keep their node geometry.
function MonitorIcon() {
  return (
    <image
      className="gnode-pc-img"
      href="/monitor.png"
      x={NODE_CX - 23}
      y={4}
      width={46}
      height={43}
      preserveAspectRatio="xMidYMid meet"
      aria-hidden="true"
    />
  );
}

// Rack artwork (public/server.png, 512x512 with transparent corners) scaled to
// the same icon footprint as the PC monitor.
function ServerIcon() {
  return (
    <image
      className="gnode-pc-img gnode-server-img"
      href="/server.png"
      x={NODE_CX - 24}
      y={2}
      width={48}
      height={48}
      preserveAspectRatio="xMidYMid meet"
      aria-hidden="true"
    />
  );
}

export default function Graph({
  sessions,
  selected,
  onOpen,
  onPcMenu,
  user,
  workspace,
  serverIp,
}: {
  sessions: Session[];
  selected: string;
  onOpen: (sid: string) => void;
  onPcMenu: (sid: string, x: number, y: number) => void;
  user: string;
  workspace?: ReactNode;
  serverIp?: string;
}) {
  const key = `rc2.graph.v2:${user}`;
  const viewKey = `rc2.graphView.v1:${user}`;
  const modeKey = `rc2.graphMode.v1:${user}`;
  const [graph, setGraph] = useState<GraphState>(() => loadGraph(key));
  const [mode, setMode] = useState<"graph" | "hound">(() => loadMode(modeKey));
  const [view, setView] = useState<View>(() => loadView(viewKey));
  const [editMode, setEditMode] = useState(false);
  const [editFrom, setEditFrom] = useState<string | null>(null);
  const [showHidden, setShowHidden] = useState(false);
  const [pcsOpen, setPcsOpen] = useState(false);
  const [pcTab, setPcTab] = useState<"online" | "offline">("online");
  const [wsH, setWsH] = useState(() => clamp(loadNum("rc2.graphWsH", 324), 190, 560));
  const pageRef = useRef<HTMLDivElement | null>(null);
  const wsRef = useRef<HTMLDivElement | null>(null);
  const dragRef = useRef<Drag | null>(null);
  const movedRef = useRef(false);
  const svgRef = useRef<SVGSVGElement | null>(null);
  const serverLabel = (serverIp ?? "").trim() || "c2-server";

  useEffect(() => {
    saveNum("rc2.graphWsH", wsH);
  }, [wsH]);

  useEffect(() => {
    saveJson(viewKey, view);
  }, [viewKey, view]);

  useEffect(() => {
    try {
      localStorage.setItem(modeKey, mode);
    } catch {
      /* storage blocked; mode simply does not persist */
    }
  }, [modeKey, mode]);

  // Native non-passive wheel listener: React's synthetic wheel handler is
  // passive, so preventDefault there is ignored and the page scrolls while
  // zooming. The world point under the cursor stays fixed while zooming.
  useEffect(() => {
    const el = svgRef.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      const rect = el.getBoundingClientRect();
      const px = e.clientX - rect.left;
      const py = e.clientY - rect.top;
      const unit = e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? rect.height : 1;
      const factor = Math.exp(-e.deltaY * unit * 0.0015);
      setView((v) => {
        const zoom = clamp(v.zoom * factor, MIN_ZOOM, MAX_ZOOM);
        const k = zoom / v.zoom;
        return { x: px - (px - v.x) * k, y: py - (py - v.y) * k, zoom };
      });
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, [mode]);

  // Every session is a node on canvas. New sessions are slotted online first so
  // fresh free slots go to live machines; saved positions never move on their
  // own.
  const ordered = useMemo(() => {
    const rank: Record<PcState, number> = { online: 0, offline: 1, disconnected: 2 };
    return [...sessions].sort((a, b) => rank[pcState(a)] - rank[pcState(b)]);
  }, [sessions]);
  const pcs = useMemo(() => sessions.filter((s) => s.online), [sessions]);
  const offlinePcs = useMemo(() => sessions.filter((s) => !s.online), [sessions]);
  const disconnected = useMemo(() => sessions.filter((s) => !s.alive).length, [sessions]);
  const offlineOnly = offlinePcs.length - disconnected;
  const listedPcs = pcTab === "online" ? pcs : offlinePcs;
  const liveIds = useMemo(() => new Set(sessions.map((s) => `pc:${s.sid}`)), [sessions]);

  // Nothing selected defaults the box to the online list; selecting an offline
  // PC flips to offline so the operator can see the row they opened.
  useEffect(() => {
    if (!selected) {
      setPcTab("online");
      return;
    }
    const cur = sessions.find((s) => s.sid === selected);
    if (cur) setPcTab(cur.online ? "online" : "offline");
    // eslint-disable-next-line react-hooks/exhaustive-deps -- only on selection change
  }, [selected]);

  // Escape leaves the manual-arrow editor from anywhere on the graph tab.
  useEffect(() => {
    if (!editMode) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      setEditMode(false);
      setEditFrom(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [editMode]);

  const openFromBox = (sid: string) => {
    setPcsOpen(false);
    onOpen(sid);
  };

  useEffect(() => {
    setGraph((g) => withLayout(g, ordered));
  }, [ordered]);

  // A removed session should not keep reserving a slot or leave stale hidden
  // and arrow entries behind; the empty pre-fetch list is not authoritative.
  useEffect(() => {
    if (sessions.length === 0) return;
    setGraph((g) => {
      const pos: Record<string, Pos> = {};
      for (const [id, p] of Object.entries(g.pos)) {
        if (id === SERVER_ID || liveIds.has(id)) pos[id] = p;
      }
      const hidden = g.hidden.filter((id) => liveIds.has(id));
      const edges = g.edges.filter((e) => liveIds.has(e.from) && liveIds.has(e.to));
      if (
        Object.keys(pos).length === Object.keys(g.pos).length &&
        hidden.length === g.hidden.length &&
        edges.length === g.edges.length
      ) {
        return g;
      }
      return { pos, hidden, edges };
    });
  }, [liveIds, sessions.length]);

  useEffect(() => {
    saveJson(key, graph);
  }, [key, graph]);

  const meta = useMemo<PcMeta[]>(
    () =>
      ordered.map((s) => {
        const ip = primaryIp(s) || "no ip";
        return {
          id: `pc:${s.sid}`,
          sid: s.sid,
          label: s.hostname || "unknown",
          ip,
          transport: (s.transport || "link").toUpperCase(),
          sub: `${s.username || "?"} · ${ip}`,
          state: pcState(s),
        };
      }),
    [ordered],
  );

  const metaById = useMemo(() => {
    const m = new Map<string, PcMeta>();
    for (const entry of meta) m.set(entry.id, entry);
    return m;
  }, [meta]);

  const hiddenSet = useMemo(() => new Set(graph.hidden), [graph.hidden]);

  const startWsResize = (e: ReactPointerEvent<HTMLDivElement>) => {
    if (e.button !== 0) return;
    e.preventDefault();
    const startY = e.clientY;
    const startH = wsRef.current?.getBoundingClientRect().height ?? wsH;
    const pageH = pageRef.current?.getBoundingClientRect().height ?? 620;
    const maxH = Math.min(560, Math.max(190, pageH - 176));
    const onMove = (ev: PointerEvent) => {
      setWsH(clamp(startH - (ev.clientY - startY), 190, maxH));
    };
    const onUp = () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
    };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
    window.addEventListener("pointercancel", onUp);
  };

  const worldOf = (e: ReactPointerEvent<SVGSVGElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    return {
      x: (e.clientX - rect.left - view.x) / view.zoom,
      y: (e.clientY - rect.top - view.y) / view.zoom,
    };
  };

  const onPointerDown = (e: ReactPointerEvent<SVGSVGElement>) => {
    if (e.button !== 0) return;
    const target = e.target as Element;
    const nodeEl = target.closest("[data-node]");
    const noDrag = target.closest("[data-nodrag]");

    if (nodeEl && !noDrag && !editMode) {
      const id = nodeEl.getAttribute("data-node") ?? "";
      const p = graph.pos[id];
      if (!p) return;
      const w = worldOf(e);
      dragRef.current = {
        kind: "node",
        id,
        dx: p.x - w.x,
        dy: p.y - w.y,
        ox: p.x,
        oy: p.y,
        moved: false,
      };
      movedRef.current = false;
      // Pointer capture is deferred until the pointer actually drags: capturing
      // on press retargets the subsequent click to the <svg>, so a plain click
      // on a monitor would never reach the node's onClick.
      e.preventDefault();
      return;
    }

    if (!nodeEl) {
      dragRef.current = {
        kind: "pan",
        startX: e.clientX,
        startY: e.clientY,
        ox: view.x,
        oy: view.y,
      };
      movedRef.current = false;
      e.currentTarget.setPointerCapture(e.pointerId);
    }
  };

  const onPointerMove = (e: ReactPointerEvent<SVGSVGElement>) => {
    const d = dragRef.current;
    if (!d) return;
    if (d.kind === "node") {
      const w = worldOf(e);
      const nx = w.x + d.dx;
      const ny = w.y + d.dy;
      if (!d.moved && Math.hypot(nx - d.ox, ny - d.oy) > 4) {
        d.moved = true;
        movedRef.current = true;
        try {
          e.currentTarget.setPointerCapture(e.pointerId);
        } catch {
          /* pointer already released; the drag simply ends at pointerup */
        }
      }
      setGraph((g) => ({ ...g, pos: { ...g.pos, [d.id]: { x: nx, y: ny } } }));
    } else {
      setView((v) => ({
        ...v,
        x: d.ox + (e.clientX - d.startX),
        y: d.oy + (e.clientY - d.startY),
      }));
    }
  };

  const endDrag = () => {
    dragRef.current = null;
  };

  const hide = (id: string) => {
    setGraph((g) => ({
      ...g,
      hidden: g.hidden.includes(id) ? g.hidden : [...g.hidden, id],
    }));
    if (editFrom === id) setEditFrom(null);
  };

  const restore = (id: string) => {
    setGraph((g) => ({ ...g, hidden: g.hidden.filter((x) => x !== id) }));
  };

  const nodeClick = (id: string, x: number, y: number) => {
    if (movedRef.current) {
      movedRef.current = false;
      return;
    }
    if (editMode) {
      if (!metaById.has(id)) return;
      if (!editFrom) {
        setEditFrom(id);
        return;
      }
      if (editFrom !== id) {
        const from = editFrom;
        setGraph((g) => ({
          ...g,
          // One arrow per pair: drawing the opposite direction flips the edge
          // instead of stacking a second line on top of the first.
          edges: [
            ...g.edges.filter(
              (e) =>
                !((e.from === from && e.to === id) || (e.from === id && e.to === from)),
            ),
            { from, to: id },
          ],
        }));
      }
      setEditFrom(null);
      return;
    }
    const m = metaById.get(id);
    if (m) {
      onOpen(m.sid);
      onPcMenu(m.sid, x, y);
    }
  };

  const removeEdge = (from: string, to: string) => {
    setGraph((g) => ({
      ...g,
      edges: g.edges.filter((e) => !(e.from === from && e.to === to)),
    }));
  };

  const visible = meta.filter((m) => !hiddenSet.has(m.id));
  const visibleNodes: PlacedNode[] = [];
  for (const m of visible) {
    const p = graph.pos[m.id];
    if (p) visibleNodes.push({ id: m.id, pos: p });
  }
  const serverPos = graph.pos[SERVER_ID];
  const editSourceLabel = editFrom ? metaById.get(editFrom)?.label ?? "source" : "";
  const serverSub = serverLabel.length > 26 ? `${serverLabel.slice(0, 25)}…` : serverLabel;

  if (mode === "hound") {
    return (
      <div className="graph-page" ref={pageRef}>
        <HoundMode user={user} onExit={() => setMode("graph")} />
      </div>
    );
  }

  return (
    <div className="graph-page" ref={pageRef}>
      <div className="graph-bar">
        <button
          type="button"
          className="btn btn-sm"
          title="switch to the minimal BloodHound-style AD graph (hound mode)"
          onClick={() => setMode("hound")}
        >
          hound mode
        </button>
        <div className="graph-pcs">
          <button
            className={`btn btn-sm${pcsOpen ? " btn-primary" : ""}`}
            onClick={() => {
              setPcsOpen((v) => !v);
              if (!selected) setPcTab("online");
            }}
            aria-expanded={pcsOpen}
          >
            pcs · {pcs.length} online / {offlinePcs.length} offline
          </button>
          {pcsOpen && (
            <div className="gpc-pop" role="dialog" aria-label="select a PC">
              <div className="gpc-tabs">
                <button
                  type="button"
                  className={`gpc-tab${pcTab === "online" ? " gpc-tab-on" : ""}`}
                  onClick={() => setPcTab("online")}
                >
                  online <b>{pcs.length}</b>
                </button>
                <button
                  type="button"
                  className={`gpc-tab${pcTab === "offline" ? " gpc-tab-on" : ""}`}
                  onClick={() => setPcTab("offline")}
                >
                  offline <b>{offlinePcs.length}</b>
                </button>
              </div>
              <div className="gpc-list">
                {listedPcs.length === 0 && (
                  <div className="gpc-empty">
                    {pcTab === "online" ? "no online PCs" : "no offline PCs"}
                  </div>
                )}
                {listedPcs.map((s) => (
                  <div
                    key={s.sid}
                    role="button"
                    tabIndex={0}
                    className={`gpc-row${s.online ? "" : " gpc-row-off"}${
                      s.sid === selected ? " gpc-row-on" : ""
                    }`}
                    onClick={(e) => {
                      openFromBox(s.sid);
                      onPcMenu(s.sid, e.clientX, e.clientY);
                    }}
                    onKeyDown={(e) => {
                      if (e.target !== e.currentTarget) return;
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        openFromBox(s.sid);
                      }
                    }}
                    onContextMenu={(e) => {
                      e.preventDefault();
                      onPcMenu(s.sid, e.clientX, e.clientY);
                    }}
                  >
                    <span className={s.online ? "dot dot-on" : "dot"} />
                    <span className="gpc-main">
                      <span className="gpc-name">{s.hostname || "unknown"}</span>
                      <span className="gpc-meta">
                        {s.username || "?"} · {primaryIp(s) || "no ip"}
                      </span>
                    </span>
                    <span className="gpc-side">
                      <span className="gpc-seen">{ago(s.last_seen)}</span>
                      <span className={s.online ? "gpc-state-on" : "gpc-state-off"}>
                        {s.online ? "online" : "offline"}
                      </span>
                    </span>
                    <button
                      type="button"
                      className="sess-kebab"
                      aria-haspopup="menu"
                      aria-label={`${s.hostname || "PC"} actions: reconnect, disconnect, remove`}
                      title="reconnect · disconnect · remove"
                      onClick={(e) => {
                        e.stopPropagation();
                        const r = e.currentTarget.getBoundingClientRect();
                        onPcMenu(s.sid, r.right, r.bottom + 4);
                      }}
                    >
                      ⋯
                    </button>
                  </div>
                ))}
              </div>
              <div className="gpc-foot">
                click a row (online or offline) or ⋯ for actions; reconnect and disconnect
                need an online agent; every pc is drawn on the graph — online bright,
                offline faded
              </div>
            </div>
          )}
        </div>
        <button
          className={editMode ? "btn btn-sm btn-primary" : "btn btn-sm"}
          aria-pressed={editMode}
          title="draw arrows between PCs: click the source PC, then the target PC"
          onClick={() => {
            setEditMode((v) => !v);
            setEditFrom(null);
          }}
        >
          edit
        </button>
        <button
          className="btn btn-sm"
          title="return the view to the origin at 100%"
          onClick={() => setView({ x: 0, y: 0, zoom: 1 })}
        >
          reset
        </button>
        <button
          className="btn btn-sm"
          onClick={() => {
            setView((v) => ({ ...v, zoom: Math.min(MAX_ZOOM, v.zoom * 1.2) }));
          }}
        >
          +
        </button>
        <button
          className="btn btn-sm"
          onClick={() => {
            setView((v) => ({ ...v, zoom: Math.max(MIN_ZOOM, v.zoom / 1.2) }));
          }}
        >
          -
        </button>
        <button className="btn btn-sm" onClick={() => setShowHidden((v) => !v)}>
          hidden ({graph.hidden.length})
        </button>
        <span className="hint">
          {editMode
            ? editFrom
              ? `edit: ${editSourceLabel} → click the target PC · click the source again to cancel · click an arrow to delete it · esc exits edit`
              : "edit: click the source PC (e.g. pc1), then the target PC · click an arrow to delete it · esc exits edit"
            : `${pcs.length} online · ${offlineOnly} offline · ${disconnected} disconnected · scroll to zoom · drag nodes · click a PC for actions and its workspace below · × hides · edit draws pc→pc arrows`}
        </span>
      </div>

      {showHidden && (
        <div className="graph-hidden">
          {graph.hidden.length === 0 && <span className="muted">nothing hidden</span>}
          {graph.hidden.map((id) => (
            <button key={id} className="chip" onClick={() => restore(id)}>
              {metaById.get(id)?.label ?? id} +
            </button>
          ))}
        </div>
      )}

      <div className="graph-canvas">
        <svg
          ref={svgRef}
          className="graph-svg"
          onPointerDown={onPointerDown}
          onPointerMove={onPointerMove}
          onPointerUp={endDrag}
          onPointerCancel={endDrag}
        >
          <defs>
            {(Object.keys(LINK_COLOR) as LinkState[]).map((st) => (
              <marker
                key={st}
                id={`arrow-${st}`}
                markerWidth="10"
                markerHeight="10"
                refX="10"
                refY="5"
                orient="auto"
                markerUnits="userSpaceOnUse"
              >
                <path d="M0,0 L10,5 L0,10 z" fill={LINK_COLOR[st]} />
              </marker>
            ))}
          </defs>

          <g transform={`translate(${view.x},${view.y}) scale(${view.zoom})`}>
            <rect
              className="graph-bg"
              x={-50000}
              y={-50000}
              width={100000}
              height={100000}
            />

            {serverPos &&
              visible.map((m) => {
                const p = graph.pos[m.id];
                if (!p) return null;
                const a = autoLink(serverPos, p, m.id, visibleNodes, m.transport);
                if (!a) return null;
                const st = linkState("online", m.state);
                return (
                  <g key={`${SERVER_ID}->${m.id}`}>
                    <line
                      className={`gedge gedge-auto gedge-${st}`}
                      x1={a.x1}
                      y1={a.y1}
                      x2={a.x2}
                      y2={a.y2}
                      markerEnd={`url(#arrow-${st})`}
                    />
                    <text
                      className={`gedge-label gedge-label-${st}`}
                      transform={`translate(${a.lx},${a.ly}) rotate(${a.angle})`}
                      dy="0.35em"
                    >
                      {m.transport}
                    </text>
                  </g>
                );
              })}

            {graph.edges.map((edge) => {
              if (hiddenSet.has(edge.from) || hiddenSet.has(edge.to)) return null;
              const a = graph.pos[edge.from];
              const b = graph.pos[edge.to];
              const ma = metaById.get(edge.from);
              const mb = metaById.get(edge.to);
              if (!a || !b || !ma || !mb) return null;
              const e = linkPoints(a, b);
              const st = linkState(ma.state, mb.state);
              return (
                <g
                  key={`${edge.from}->${edge.to}`}
                  className={`gedge-manual gedge-${st}`}
                  onPointerDown={(ev) => {
                    if (ev.button !== 0) return;
                    ev.stopPropagation();
                    removeEdge(edge.from, edge.to);
                  }}
                >
                  <line
                    x1={e.x1}
                    y1={e.y1}
                    x2={e.x2}
                    y2={e.y2}
                    markerEnd={`url(#arrow-${st})`}
                  />
                  <line className="gedge-hit" x1={e.x1} y1={e.y1} x2={e.x2} y2={e.y2} />
                  <title>{`${ma.label} (${ma.ip}) → ${mb.label} (${mb.ip}) · ${st} · click to delete`}</title>
                </g>
              );
            })}

            {serverPos && (
              <g
                data-node={SERVER_ID}
                className="gnode gnode-server-node"
                transform={`translate(${serverPos.x},${serverPos.y})`}
              >
                <title>{`server · ${serverLabel} · main node · drag to move · arrows point to every PC`}</title>
                <rect className="gnode-hit" width={NODE_W} height={NODE_H} />
                <circle className="gnode-server-halo" cx={NODE_CX} cy={26} r={32} />
                <ServerIcon />
                <text className="gnode-title gnode-server-title" x={NODE_CX} y={73}>
                  server
                </text>
                <text className="gnode-server-sub" x={NODE_CX} y={89}>
                  {serverSub}
                </text>
              </g>
            )}

            {visible.map((m) => {
              const p = graph.pos[m.id];
              if (!p) return null;
              const on = m.sid === selected;
              const stateCls =
                m.state === "online"
                  ? " gnode-live"
                  : m.state === "offline"
                    ? " gnode-off"
                    : " gnode-cut";
              return (
                <g
                  key={m.id}
                  data-node={m.id}
                  className={`gnode gnode-pc-node${stateCls}${on ? " gnode-on" : ""}${
                    editFrom === m.id ? " gnode-link" : ""
                  }`}
                  transform={`translate(${p.x},${p.y})`}
                  onClick={(ev) => {
                    ev.stopPropagation();
                    nodeClick(m.id, ev.clientX, ev.clientY);
                  }}
                  onContextMenu={(ev) => {
                    ev.preventDefault();
                    ev.stopPropagation();
                    onPcMenu(m.sid, ev.clientX, ev.clientY);
                  }}
                >
                  <title>
                    {editMode
                      ? `${m.label} (${m.ip}) · ${m.state} · click to draw an arrow`
                      : `${m.label} · ${m.state} · ${m.sub} · sid ${m.sid} · click for reconnect / disconnect / remove`}
                  </title>
                  <rect className="gnode-hit" width={NODE_W} height={NODE_H} />
                  <MonitorIcon />
                  <text className="gnode-title" x={NODE_CX} y={77}>
                    {m.label.length > 20 ? `${m.label.slice(0, 19)}…` : m.label}
                  </text>
                  <text className="gnode-ip" x={NODE_CX} y={92}>
                    {m.ip}
                  </text>
                  <circle
                    className={
                      m.state === "online"
                        ? "gnode-online"
                        : m.state === "offline"
                          ? "gnode-dot-off"
                          : "gnode-dot-cut"
                    }
                    cx={NODE_CX + 17}
                    cy={35}
                    r={3.2}
                  />
                  {!editMode && (
                    <>
                      <g
                        data-nodrag="1"
                        className="gnode-menu"
                        onClick={(ev) => {
                          ev.stopPropagation();
                          onPcMenu(m.sid, ev.clientX, ev.clientY);
                        }}
                      >
                        <title>reconnect · disconnect · remove</title>
                        <circle cx={NODE_CX - 26} cy={11} r={7.5} />
                        <circle className="gnode-menu-dot" cx={NODE_CX - 29} cy={11} r={0.9} />
                        <circle className="gnode-menu-dot" cx={NODE_CX - 26} cy={11} r={0.9} />
                        <circle className="gnode-menu-dot" cx={NODE_CX - 23} cy={11} r={0.9} />
                      </g>
                      <g
                        data-nodrag="1"
                        className="gnode-close"
                        onClick={(ev) => {
                          ev.stopPropagation();
                          hide(m.id);
                        }}
                      >
                        <circle cx={NODE_CX + 26} cy={11} r={7.5} />
                        <text x={NODE_CX + 26} y={14.6}>
                          ×
                        </text>
                      </g>
                    </>
                  )}
                </g>
              );
            })}
          </g>
        </svg>
        <div className="graph-legend" aria-hidden="true">
          <span className="gl-group">
            <span className="gl-item">
              <span className="gl-dot gl-dot-on" />
              online
            </span>
            <span className="gl-item">
              <span className="gl-dot gl-dot-off" />
              offline
            </span>
            <span className="gl-item">
              <span className="gl-dot gl-dot-cut" />
              disconnected
            </span>
          </span>
          <span className="gl-sep" />
          <span className="gl-group">
            <span className="gl-item">
              <svg className="gl-line" width="26" height="8" viewBox="0 0 26 8" aria-hidden="true">
                <line className="gl-stroke gl-stroke-active" x1="1" y1="4" x2="25" y2="4" />
              </svg>
              active link
            </span>
            <span className="gl-item">
              <svg className="gl-line" width="26" height="8" viewBox="0 0 26 8" aria-hidden="true">
                <line className="gl-stroke gl-stroke-unknown" x1="1" y1="4" x2="25" y2="4" />
              </svg>
              unknown link
            </span>
            <span className="gl-item">
              <svg className="gl-line" width="26" height="8" viewBox="0 0 26 8" aria-hidden="true">
                <line className="gl-stroke gl-stroke-severed" x1="1" y1="4" x2="25" y2="4" />
              </svg>
              severed link
            </span>
          </span>
        </div>
        {sessions.length === 0 ? (
          <div className="graph-empty">no PCs yet — a node appears when an agent checks in</div>
        ) : visible.length === 0 ? (
          <div className="graph-empty">all PCs hidden — restore one from hidden</div>
        ) : null}
      </div>

      {workspace && (
        <>
          <div
            className="v-split graph-split"
            role="separator"
            aria-orientation="horizontal"
            title="drag to resize graph and workspace"
            onPointerDown={startWsResize}
          >
            <span />
          </div>
          <div className="graph-workspace" ref={wsRef} style={{ height: wsH }}>
            {workspace}
          </div>
        </>
      )}
    </div>
  );
}
