import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type DragEvent as ReactDragEvent,
  type PointerEvent as ReactPointerEvent,
} from "react";
import {
  hound,
  type ClientState,
  type HoundEdge,
  type HoundGraphData,
  type HoundNode,
  type HoundObjectDetail,
  type HoundPath,
  type HoundPathResult,
  type HoundStatus,
  type HoundSummary,
} from "./houndApi";
import { edgeToolHelp } from "./houndEdgeHelp";

type Pt = { x: number; y: number };
type HoundView = { x: number; y: number; zoom: number };
type LayoutOverrides = Record<string, Record<string, Pt>>;
type HoundPersist = {
  sourceId: string;
  targetId: string;
  activeSlot: Slot;
  depth: number;
  selectedId: string;
  pathOpen: boolean;
  pathActive: number;
  overrides: LayoutOverrides;
  view: HoundView;
  fitKey: string;
};
type KindMeta = { icon: string; color: string; label: string };
type Slot = "source" | "target";

const KIND_META: Record<string, KindMeta> = {
  User: { icon: "/hound/user.svg", color: "#32c971", label: "USER" },
  Computer: { icon: "/hound/computer.svg", color: "#e44c3b", label: "COMPUTER" },
  Group: { icon: "/hound/group.svg", color: "#f0c20e", label: "GROUP" },
  GPO: { icon: "/hound/gpo.svg", color: "#3793d6", label: "GPO" },
  OU: { icon: "/hound/ou.svg", color: "#e17b22", label: "OU" },
  Domain: { icon: "/hound/domain.svg", color: "#985ab3", label: "DOMAIN" },
};
const KIND_ORDER = [
  "User",
  "Computer",
  "Group",
  "GPO",
  "OU",
  "Domain",
  "Container",
  "LocalGroup",
  "AIACA",
  "RootCA",
  "EnterpriseCA",
  "NTAuthStore",
  "CertTemplate",
  "IssuancePolicy",
  "Base",
];
const EDGE_COLOR: Record<string, string> = {
  membership: "#5a9cf8",
  session: "#e8b64c",
  privilege: "#f08a5a",
  acl: "#b58cf7",
};
const EDGE_CATEGORIES = ["membership", "session", "privilege", "acl"] as const;
const PATH_COLOR = "#3fcf8e";
const CLIENT_COLOR: Record<ClientState, string> = {
  ACTIVE: "#32c971",
  OFFLINE: "#e8b64c",
  "NOT REGISTERED": "#8a8a95",
  UNKNOWN: "#55555f",
};
const PROP_KEYS = [
  "samaccountname",
  "userprincipalname",
  "displayname",
  "dnshostname",
  "operatingsystem",
  "operatingsystemversion",
  "description",
  "title",
  "department",
  "admincount",
  "pwdlastset",
  "lastlogon",
  "lastlogontimestamp",
  "whencreated",
  "functionallevel",
  "gpcfilesyspath",
  "mail",
  "serviceprincipalnames",
  "primarygroupid",
  "useraccountcontrol",
];
const NODE_R = 26;
const NODE_W = 120;
const NODE_H = 96;
const PATH_GAP_X = 250;
const VIEW_NODE_CAP = 150;
const VIEW_ACL_EDGE_SOFT_CAP = 700;
const MIN_ZOOM = 0.05;
const MAX_ZOOM = 3.5;

function clamp(n: number, lo: number, hi: number): number {
  return Math.min(hi, Math.max(lo, n));
}

function readPt(v: unknown): Pt | null {
  if (!v || typeof v !== "object") return null;
  const x = Number((v as { x?: unknown }).x);
  const y = Number((v as { y?: unknown }).y);
  return Number.isFinite(x) && Number.isFinite(y) ? { x, y } : null;
}

function loadHoundPersist(key: string): Partial<HoundPersist> {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return {};
    const p = JSON.parse(raw) as Record<string, unknown>;
    if (!p || typeof p !== "object") return {};
    const out: Partial<HoundPersist> = {};
    if (typeof p.sourceId === "string") out.sourceId = p.sourceId;
    if (typeof p.targetId === "string") out.targetId = p.targetId;
    if (p.activeSlot === "source" || p.activeSlot === "target") out.activeSlot = p.activeSlot;
    if (typeof p.depth === "number" && Number.isFinite(p.depth)) out.depth = p.depth;
    if (typeof p.selectedId === "string") out.selectedId = p.selectedId;
    if (typeof p.pathOpen === "boolean") out.pathOpen = p.pathOpen;
    if (typeof p.pathActive === "number" && Number.isFinite(p.pathActive)) {
      out.pathActive = Math.max(0, Math.floor(p.pathActive));
    }
    if (typeof p.fitKey === "string") out.fitKey = p.fitKey;
    if (p.overrides && typeof p.overrides === "object") {
      const overrides: LayoutOverrides = {};
      for (const [layout, group] of Object.entries(p.overrides as Record<string, unknown>)) {
        if (!group || typeof group !== "object") continue;
        const pts: Record<string, Pt> = {};
        for (const [id, rawPt] of Object.entries(group as Record<string, unknown>)) {
          const pt = readPt(rawPt);
          if (pt) pts[id] = pt;
        }
        if (Object.keys(pts).length > 0) overrides[layout] = pts;
      }
      out.overrides = overrides;
    }
    const view = readPt(p.view);
    if (view) {
      const zoom = Number((p.view as { zoom?: unknown }).zoom);
      if (Number.isFinite(zoom) && zoom > 0) {
        out.view = { ...view, zoom: clamp(zoom, MIN_ZOOM, MAX_ZOOM) };
      }
    }
    return out;
  } catch {
    return {};
  }
}

function saveHoundPersist(key: string, value: HoundPersist): void {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    /* storage blocked or full; layout simply does not persist */
  }
}

function msg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}
function kindMeta(kind: string): KindMeta {
  return KIND_META[kind] ?? { icon: "", color: "#7c7c88", label: (kind || "OBJECT").toUpperCase() };
}
function slugStatus(s: string): string {
  return s.toLowerCase().replace(/\s+/g, "-");
}
function truncate(s: string, n: number): string {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}
function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}
function fmtIso(iso: string): string {
  if (!iso) return "never";
  return iso.replace("T", " ").replace(/\.\d+Z$/, " UTC").replace(/Z$/, " UTC");
}
function fmtClock(ms: number): string {
  if (!ms) return "--";
  const d = new Date(ms);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}
function ago(ms: number): string {
  if (!ms) return "--";
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}
function fmtProp(v: unknown): string {
  if (v === null || v === undefined) return "—";
  if (typeof v === "boolean") return v ? "yes" : "no";
  if (Array.isArray(v)) {
    if (v.length === 0) return "—";
    const head = v.slice(0, 4).map((x) => (typeof x === "object" ? JSON.stringify(x) : String(x)));
    const more = v.length > 4 ? ` +${v.length - 4}` : "";
    const s = `${head.join(", ")}${more}`;
    return s.length > 110 ? `${s.slice(0, 109)}…` : s;
  }
  if (typeof v === "object") {
    const s = JSON.stringify(v);
    return s.length > 110 ? `${s.slice(0, 109)}…` : s;
  }
  const s = String(v);
  return s.length > 110 ? `${s.slice(0, 109)}…` : s;
}
function edgeColor(e: HoundEdge): string {
  return EDGE_COLOR[e.category] ?? EDGE_COLOR.acl;
}
function edgeMarker(e: HoundEdge): string {
  const cat = e.category in EDGE_COLOR ? e.category : "acl";
  return `url(#hm-arrow-${cat})`;
}
function hashId(s: string): number {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

// Path view lays the selected chain out left to right, one column per hop.
function computePathLayout(path: HoundPath): Record<string, Pt> {
  const pos: Record<string, Pt> = {};
  const n = path.node_ids.length;
  path.node_ids.forEach((id, i) => {
    pos[id] = { x: (i - (n - 1) / 2) * PATH_GAP_X, y: 0 };
  });
  return pos;
}

// Deterministic ring layout: each connected component is BFS-layered from its
// highest-value / highest-degree node; isolated objects are packed below.
function computeLayout(nodes: HoundNode[], edges: HoundEdge[]): Record<string, Pt> {
  const pos: Record<string, Pt> = {};
  if (nodes.length === 0) return pos;
  const ids = new Set(nodes.map((n) => n.id));
  const adj = new Map<string, Set<string>>();
  for (const n of nodes) adj.set(n.id, new Set());
  for (const e of edges) {
    if (e.src !== e.dst && ids.has(e.src) && ids.has(e.dst)) {
      adj.get(e.src)?.add(e.dst);
      adj.get(e.dst)?.add(e.src);
    }
  }
  const degree = (id: string) => adj.get(id)?.size ?? 0;
  const kindRank = (k: string) => {
    const i = KIND_ORDER.indexOf(k);
    return i < 0 ? KIND_ORDER.length : i;
  };
  const sorted = [...nodes].sort((a, b) => {
    const ha = a.highvalue ? 1 : 0;
    const hb = b.highvalue ? 1 : 0;
    if (ha !== hb) return hb - ha;
    const da = degree(a.id);
    const db = degree(b.id);
    if (da !== db) return db - da;
    const ra = kindRank(a.kind);
    const rb = kindRank(b.kind);
    if (ra !== rb) return ra - rb;
    return a.id < b.id ? -1 : 1;
  });

  const seen = new Set<string>();
  type Placed = { id: string; x: number; y: number };
  const comps: { local: Placed[]; size: number }[] = [];
  const isolated: HoundNode[] = [];
  const byId = new Map(nodes.map((n) => [n.id, n]));

  for (const root of sorted) {
    if (seen.has(root.id)) continue;
    if (degree(root.id) === 0) {
      seen.add(root.id);
      isolated.push(root);
      continue;
    }
    const depth = new Map<string, number>();
    depth.set(root.id, 0);
    seen.add(root.id);
    const queue: string[] = [root.id];
    let maxDepth = 0;
    for (let qi = 0; qi < queue.length; qi++) {
      const cur = queue[qi];
      const d = depth.get(cur) ?? 0;
      const nbrs = [...(adj.get(cur) ?? [])]
        .filter((n) => !seen.has(n))
        .sort((a, b) => degree(b) - degree(a) || (a < b ? -1 : 1));
      for (const nb of nbrs) {
        if (seen.has(nb)) continue;
        seen.add(nb);
        depth.set(nb, d + 1);
        maxDepth = Math.max(maxDepth, d + 1);
        queue.push(nb);
      }
    }
    const levels: string[][] = Array.from({ length: maxDepth + 1 }, () => []);
    for (const [id, d] of depth) levels[d].push(id);
    const local: Placed[] = [];
    for (let d = 0; d < levels.length; d++) {
      const arr = levels[d];
      arr.sort((a, b) => {
        const na = byId.get(a);
        const nb = byId.get(b);
        if (!na || !nb) return 0;
        const ra = kindRank(na.kind);
        const rb = kindRank(nb.kind);
        if (ra !== rb) return ra - rb;
        const da = degree(a);
        const db = degree(b);
        if (da !== db) return db - da;
        return a < b ? -1 : 1;
      });
      if (d === 0) {
        local.push({ id: arr[0], x: 0, y: 0 });
        continue;
      }
      const R = Math.max(165 + d * 135, Math.ceil(arr.length / (2 * Math.PI)) * 40);
      const phase = -Math.PI / 2 + ((hashId(arr[0]) % 1000) / 1000) * 0.9;
      for (let i = 0; i < arr.length; i++) {
        const angle = phase + (i / arr.length) * Math.PI * 2;
        local.push({ id: arr[i], x: Math.cos(angle) * R, y: Math.sin(angle) * R });
      }
    }
    comps.push({ local, size: queue.length });
  }

  comps.sort((a, b) => b.size - a.size);
  let xOff = 0;
  let bottomY = 0;
  for (const comp of comps) {
    let minX = Infinity;
    let maxX = -Infinity;
    let maxY = -Infinity;
    for (const p of comp.local) {
      minX = Math.min(minX, p.x);
      maxX = Math.max(maxX, p.x);
      maxY = Math.max(maxY, p.y);
    }
    const shift = 140 + xOff - minX;
    for (const p of comp.local) pos[p.id] = { x: p.x + shift, y: p.y };
    xOff += maxX - minX + 200;
    bottomY = Math.max(bottomY, maxY);
  }
  if (isolated.length > 0) {
    const cols = Math.min(12, Math.ceil(Math.sqrt(isolated.length * 1.6)));
    const startX = 140;
    const startY = comps.length > 0 ? bottomY + 190 : 0;
    isolated.forEach((n, i) => {
      const col = i % cols;
      const row = Math.floor(i / cols);
      pos[n.id] = { x: startX + col * 152, y: startY + row * 116 };
    });
  }
  return pos;
}

function KindIcon({ kind, size = 20 }: { kind: string; size?: number }) {
  const m = KIND_META[kind];
  if (!m) {
    return (
      <span
        className="hg-kind-generic"
        style={{ width: size, height: size, fontSize: Math.max(8, size * 0.5) }}
      >
        {(kind || "?").slice(0, 1)}
      </span>
    );
  }
  return <img src={m.icon} alt="" width={size} height={size} className="hg-kind-img" />;
}

function RelBadge({ rel, category }: { rel: string; category?: string }) {
  const color = EDGE_COLOR[category ?? "acl"] ?? EDGE_COLOR.acl;
  return (
    <span
      className="hg-rel"
      style={{ color, borderColor: `${color}66`, background: `${color}1c` }}
    >
      {rel}
    </span>
  );
}

function EdgeHelpDetails({ rel }: { rel: string }) {
  const help = edgeToolHelp(rel);
  return (
    <div className="hm-ehelp">
      <div className="hm-ehelp-row">
        <span className="hm-ehelp-k">abuse</span>
        <span className="hm-ehelp-v">{help.abuse}</span>
      </div>
      {help.opsec && (
        <div className="hm-ehelp-row">
          <span className="hm-ehelp-k">opsec</span>
          <span className="hm-ehelp-v">{help.opsec}</span>
        </div>
      )}
      <div className="hm-ehelp-links">
        {help.tools.map((t) => (
          <a
            key={t.url}
            className="hm-ehelp-link"
            href={t.url}
            target="_blank"
            rel="noreferrer noopener"
          >
            {t.name} &raquo;
          </a>
        ))}
        {help.tools.length === 0 && <span className="hm-ehelp-none">no dedicated tool</span>}
        {help.refs.map((r) => (
          <a
            key={r.url}
            className="hm-ehelp-ref"
            href={r.url}
            target="_blank"
            rel="noreferrer noopener"
          >
            {r.name} &raquo;
          </a>
        ))}
      </div>
    </div>
  );
}

function EdgeHelpBlock({
  rel,
  category,
  explanation,
}: {
  rel: string;
  category?: string;
  explanation: string;
}) {
  const [open, setOpen] = useState(false);
  const help = edgeToolHelp(rel);
  const helpLabel = help.tools.length > 0 ? "tools" : "help";
  const text =
    explanation && !explanation.startsWith("relationship ") ? explanation : help.abuse;
  return (
    <div className="hm-edge-item">
      <div className="hm-edge-line">
        <RelBadge rel={rel} category={category} />
        <span className="hm-edge-exp">{text}</span>
        <button
          type="button"
          className="hm-ehelp-btn"
          aria-expanded={open}
          title="abuse tools, OPSEC and references"
          onClick={() => setOpen((v) => !v)}
        >
          {open ? "hide" : helpLabel}
        </button>
      </div>
      {open && <EdgeHelpDetails rel={rel} />}
    </div>
  );
}

function ClientBadge({ status }: { status: ClientState }) {
  const color = CLIENT_COLOR[status] ?? CLIENT_COLOR.UNKNOWN;
  return (
    <span
      className="hg-client-badge"
      style={{ color, borderColor: `${color}66`, background: `${color}1a` }}
    >
      <span className="hg-status-dot" style={{ background: color }} />
      {status}
    </span>
  );
}

function SummaryChip({
  item,
  onClick,
}: {
  item: HoundSummary;
  onClick: (id: string) => void;
}) {
  return (
    <button type="button" className="hg-sum-chip" onClick={() => onClick(item.id)} title={item.id}>
      <KindIcon kind={item.kind} size={15} />
      <span>{item.label || item.name}</span>
      {item.highvalue && <span className="hg-hv">HV</span>}
    </button>
  );
}

function DetailBody({
  detail,
  onInspect,
  onSetSource,
  onSetTarget,
  onClose,
}: {
  detail: HoundObjectDetail;
  onInspect: (id: string) => void;
  onSetSource: (id: string) => void;
  onSetTarget: (id: string) => void;
  onClose: () => void;
}) {
  const [relCap, setRelCap] = useState(40);
  const [helpKey, setHelpKey] = useState("");
  const o = detail.object;
  const meta = kindMeta(o.kind);
  const cs: ClientState | null =
    o.kind === "Computer" ? detail.client_status ?? o.client_status ?? "UNKNOWN" : null;
  const client = detail.client;
  const props = o.props ?? {};
  const shownKeys = PROP_KEYS.filter(
    (k) =>
      props[k] !== undefined &&
      props[k] !== null &&
      props[k] !== "" &&
      !(Array.isArray(props[k]) && (props[k] as unknown[]).length === 0),
  );
  const extraKeys = Object.keys(props)
    .filter(
      (k) =>
        !PROP_KEYS.includes(k) &&
        props[k] !== null &&
        props[k] !== "" &&
        typeof props[k] !== "object",
    )
    .slice(0, 8);
  const keys = [...shownKeys, ...extraKeys.filter((k) => !shownKeys.includes(k))].slice(0, 16);
  const outbound = detail.relationships.outbound.slice(0, relCap);
  const inbound = detail.relationships.inbound.slice(0, relCap);
  const truncated =
    detail.relationships.truncated ||
    detail.relationships.outbound.length > relCap ||
    detail.relationships.inbound.length > relCap;

  return (
    <div className="hg-detail">
      <div className="hg-detail-head">
        <KindIcon kind={o.kind} size={40} />
        <div className="hg-detail-title">
          <div className="hg-detail-name" title={o.label || o.name}>
            {o.short_name || o.label || o.name}
          </div>
          <div className="hg-detail-pills">
            <span
              className="hg-kind-pill"
              style={{ color: meta.color, borderColor: `${meta.color}66`, background: `${meta.color}1a` }}
            >
              {meta.label}
            </span>
            {o.highvalue && <span className="hg-hv-pill">HIGH VALUE</span>}
            {o.enabled === false && <span className="hg-off-pill">DISABLED</span>}
          </div>
        </div>
        <button type="button" className="hm-icon-btn" title="close" onClick={onClose}>
          ×
        </button>
      </div>
      <div className="hg-detail-id">
        <span>{o.domain || "—"}</span>
        <span className="hg-mono">{o.id}</span>
      </div>
      {o.description && <div className="hg-detail-desc">{o.description}</div>}

      <div className="hg-detail-actions">
        <button className="btn btn-sm" onClick={() => onSetSource(o.id)}>
          set source
        </button>
        <button className="btn btn-sm" onClick={() => onSetTarget(o.id)}>
          set target
        </button>
      </div>

      {o.kind === "Computer" && cs && (
        <div className={`hg-client-card hg-csc-${slugStatus(cs)}`}>
          <div className="hg-client-head">
            <span className="hg-section-title">C2 client status</span>
            <ClientBadge status={cs} />
          </div>
          {client && <div className="hg-client-reason">{client.reason}</div>}
          <div className="hg-kv">
            {client && (
              <>
                <span>matched host key</span>
                <b>{client.host_key || "—"}</b>
              </>
            )}
            {client && (
              <>
                <span>last heartbeat</span>
                <b>{client.last_seen ? `${fmtClock(client.last_seen)} · ${ago(client.last_seen)}` : "—"}</b>
              </>
            )}
            {client?.session && (
              <>
                <span>session</span>
                <b>
                  {client.session.username || "?"}@{client.session.hostname || "?"} ·{" "}
                  {client.session.transport || "?"} · {client.session.online ? "online" : "offline"}
                </b>
              </>
            )}
            {client?.session && (
              <>
                <span>ip</span>
                <b>{(client.session.ips ?? []).join(", ") || "—"}</b>
              </>
            )}
            {client?.session && (
              <>
                <span>os</span>
                <b>
                  {client.session.os || "—"} {client.session.arch || ""}
                </b>
              </>
            )}
            {client?.session?.note && (
              <>
                <span>note</span>
                <b>{client.session.note}</b>
              </>
            )}
          </div>
          <div className="hg-client-note">
            AD facts come from the local SharpHound snapshot stored in c2.db; live client state
            stays in the C2 session store and is matched on hostname/DNS.
          </div>
        </div>
      )}

      {detail.findings.length > 0 && (
        <div className="hg-detail-section">
          <div className="hg-section-head">
            <span className="hg-section-title">security findings</span>
            <span className="hg-count">{detail.findings.length}</span>
          </div>
          {detail.findings.map((f) => (
            <div key={f.id} className="hg-finding-card">
              <div className="hg-finding-head">
                <span className={`xs-badge xs-sev-${f.severity}`}>{f.severity}</span>
                <b>{f.title}</b>
              </div>
              <div className="hg-finding-exp">{f.explanation || f.summary}</div>
            </div>
          ))}
        </div>
      )}

      {detail.summary && <div className="hg-detail-summary">{detail.summary}</div>}

      {keys.length > 0 && (
        <div className="hg-detail-section">
          <div className="hg-section-head">
            <span className="hg-section-title">AD properties</span>
          </div>
          <dl className="hg-props">
            {keys.map((k) => (
              <div key={k}>
                <dt>{k}</dt>
                <dd title={fmtProp(props[k])}>{fmtProp(props[k])}</dd>
              </div>
            ))}
          </dl>
        </div>
      )}

      {detail.groups.length > 0 && (
        <div className="hg-detail-section">
          <div className="hg-section-head">
            <span className="hg-section-title">groups</span>
            <span className="hg-count">{detail.groups.length}</span>
          </div>
          <div className="hg-chip-wrap">
            {detail.groups.map((g) => (
              <SummaryChip key={g.id} item={g} onClick={onInspect} />
            ))}
          </div>
        </div>
      )}

      {detail.members.length > 0 && (
        <div className="hg-detail-section">
          <div className="hg-section-head">
            <span className="hg-section-title">members</span>
            <span className="hg-count">{detail.members.length}</span>
          </div>
          <div className="hg-chip-wrap">
            {detail.members.slice(0, 60).map((m) => (
              <SummaryChip key={m.id} item={m} onClick={onInspect} />
            ))}
          </div>
        </div>
      )}

      {detail.control.length > 0 && (
        <div className="hg-detail-section">
          <div className="hg-section-head">
            <span className="hg-section-title">control paths</span>
            <span className="hg-count">{detail.control.length}</span>
          </div>
          {detail.control.slice(0, 24).map((c, i) => (
            <div key={`${c.rel}-${c.other.id}-${i}`} className="hg-ctrl-row">
              <span className="hg-ctrl-arrow">{c.direction === "out" ? "→" : "←"}</span>
              <RelBadge rel={c.rel} />
              <button type="button" className="hg-rel-other" onClick={() => onInspect(c.other.id)}>
                <KindIcon kind={c.other.kind} size={14} />
                <span>{c.other.label || c.other.name}</span>
              </button>
            </div>
          ))}
        </div>
      )}

      {detail.sessions.length > 0 && (
        <div className="hg-detail-section">
          <div className="hg-section-head">
            <span className="hg-section-title">sessions</span>
            <span className="hg-count">{detail.sessions.length}</span>
          </div>
          {detail.sessions.slice(0, 30).map((s, i) => (
            <div key={`${s.user.id}-${s.computer.id}-${i}`} className="hg-rel-row">
              <div className="hg-rel-line">
                <RelBadge rel={s.rel} category="session" />
                <span className="hg-session-pair">
                  <SummaryChip item={s.user} onClick={onInspect} />
                  <span className="hg-on">on</span>
                  <SummaryChip item={s.computer} onClick={onInspect} />
                </span>
              </div>
            </div>
          ))}
        </div>
      )}

      {(detail.relationships.outbound_total > 0 || detail.relationships.inbound_total > 0) && (
        <div className="hg-detail-section">
          <div className="hg-section-head">
            <span className="hg-section-title">relationships</span>
            <span className="hg-count">
              {detail.relationships.outbound_total} out · {detail.relationships.inbound_total} in
            </span>
          </div>
          {outbound.map((e, i) => {
            const key = `out-${e.rel}-${e.dst}-${i}`;
            const open = helpKey === key;
            const helpLabel = edgeToolHelp(e.rel).tools.length > 0 ? "tools" : "help";
            return (
              <div key={key} className="hg-rel-row">
                <div className="hg-rel-line">
                  <RelBadge rel={e.rel} category={e.category} />
                  {e.other && (
                    <button type="button" className="hg-rel-other" onClick={() => onInspect(e.other!.id)}>
                      <KindIcon kind={e.other.kind} size={14} />
                      <span>{e.other.label || e.other.name}</span>
                    </button>
                  )}
                  <span className="hg-rel-dir">out</span>
                  <button
                    type="button"
                    className="hm-ehelp-btn"
                    aria-expanded={open}
                    title="abuse tools, OPSEC and references"
                    onClick={() => setHelpKey(open ? "" : key)}
                  >
                    {open ? "hide" : helpLabel}
                  </button>
                </div>
                {open ? (
                  <EdgeHelpDetails rel={e.rel} />
                ) : (
                  e.explanation && <div className="hg-rel-exp">{e.explanation}</div>
                )}
              </div>
            );
          })}
          {inbound.map((e, i) => {
            const key = `in-${e.rel}-${e.src}-${i}`;
            const open = helpKey === key;
            const helpLabel = edgeToolHelp(e.rel).tools.length > 0 ? "tools" : "help";
            return (
              <div key={key} className="hg-rel-row">
                <div className="hg-rel-line">
                  <RelBadge rel={e.rel} category={e.category} />
                  {e.other && (
                    <button type="button" className="hg-rel-other" onClick={() => onInspect(e.other!.id)}>
                      <KindIcon kind={e.other.kind} size={14} />
                      <span>{e.other.label || e.other.name}</span>
                    </button>
                  )}
                  <span className="hg-rel-dir">in</span>
                  <button
                    type="button"
                    className="hm-ehelp-btn"
                    aria-expanded={open}
                    title="abuse tools, OPSEC and references"
                    onClick={() => setHelpKey(open ? "" : key)}
                  >
                    {open ? "hide" : helpLabel}
                  </button>
                </div>
                {open ? (
                  <EdgeHelpDetails rel={e.rel} />
                ) : (
                  e.explanation && <div className="hg-rel-exp">{e.explanation}</div>
                )}
              </div>
            );
          })}
          {truncated && (detail.relationships.outbound_total + detail.relationships.inbound_total > relCap * 2) && (
            <button className="btn btn-sm hg-more" onClick={() => setRelCap((c) => c + 60)}>
              show more relationships
            </button>
          )}
        </div>
      )}
    </div>
  );
}

export default function HoundMode({ onExit, user }: { onExit: () => void; user: string }) {
  const storeKey = `rc2.hound.v1:${user || "admin"}`;
  const [boot] = useState(() => loadHoundPersist(storeKey));
  const [status, setStatus] = useState<HoundStatus | null>(null);
  const [graphData, setGraphData] = useState<HoundGraphData | null>(null);
  const [graphLoading, setGraphLoading] = useState(false);
  const [houndBooted, setHoundBooted] = useState(false);
  const [dataVersion, setDataVersion] = useState(0);

  const [sourceId, setSourceId] = useState(boot.sourceId ?? "");
  const [targetId, setTargetId] = useState(boot.targetId ?? "");
  const [activeSlot, setActiveSlot] = useState<Slot>(boot.activeSlot ?? "source");
  const [depth, setDepth] = useState(() =>
    boot.depth && [2, 3, 4, 5, 6, 8, 10].includes(boot.depth) ? boot.depth : 4,
  );
  const [pathResult, setPathResult] = useState<HoundPathResult | null>(null);
  const [pathActive, setPathActive] = useState(boot.pathActive ?? 0);
  const [pathBusy, setPathBusy] = useState(false);
  const [pathErr, setPathErr] = useState("");
  const [pathRestorePending, setPathRestorePending] = useState(
    () => !!(boot.pathOpen && boot.sourceId),
  );

  const [selectedId, setSelectedId] = useState(boot.selectedId ?? "");
  const [detail, setDetail] = useState<HoundObjectDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(!!boot.selectedId);

  const [view, setView] = useState<HoundView>(() => boot.view ?? { x: 0, y: 0, zoom: 1 });
  const [overrides, setOverrides] = useState<LayoutOverrides>(() => boot.overrides ?? {});

  const [busyImport, setBusyImport] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  const svgRef = useRef<SVGSVGElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const dragRef = useRef<
    | { kind: "node"; id: string; dx: number; dy: number; ox: number; oy: number; moved: boolean }
    | { kind: "pan"; startX: number; startY: number; ox: number; oy: number }
    | null
  >(null);
  const movedRef = useRef(false);
  const detailSeqRef = useRef(0);
  const graphSeqRef = useRef(0);
  const fitKeyRef = useRef(boot.fitKey ?? "");
  const restoreStartedRef = useRef(false);
  const selectedRestoreRef = useRef(boot.selectedId ?? "");

  const activePath = useMemo<HoundPath | null>(() => {
    if (!pathResult || pathResult.paths.length === 0) return null;
    return pathResult.paths[Math.min(pathActive, pathResult.paths.length - 1)];
  }, [pathResult, pathActive]);
  const pathMode = activePath !== null;

  // Large SharpHound exports (thousands of objects, mostly ACL noise) are
  // unreadable as a full canvas. Keep every computer/domain/high-value object in
  // the overview, fill up to the cap by connection count, and drop ACL edges
  // when the view is still dense; path view always shows the real chain.
  const overview = useMemo(() => {
    const allNodes = graphData?.nodes ?? [];
    const allEdges = graphData?.edges ?? [];
    let nodes = allNodes;
    let note = "";
    if (allNodes.length > VIEW_NODE_CAP) {
      const degree = new Map<string, number>();
      for (const e of allEdges) {
        degree.set(e.src, (degree.get(e.src) ?? 0) + 1);
        degree.set(e.dst, (degree.get(e.dst) ?? 0) + 1);
      }
      const rank = (n: HoundNode) =>
        n.highvalue || n.kind === "Computer" || n.kind === "Domain"
          ? 0
          : n.kind === "User" || n.kind === "Group"
            ? 1
            : 2;
      const kindRank = (k: string) => {
        const i = KIND_ORDER.indexOf(k);
        return i < 0 ? KIND_ORDER.length : i;
      };
      const picked = [...allNodes]
        .sort(
          (a, b) =>
            rank(a) - rank(b) ||
            (degree.get(b.id) ?? 0) - (degree.get(a.id) ?? 0) ||
            kindRank(a.kind) - kindRank(b.kind) ||
            (a.id < b.id ? -1 : 1),
        )
        .slice(0, VIEW_NODE_CAP);
      nodes = picked;
      note = `overview shows ${picked.length} of ${allNodes.length} objects`;
    }
    const ids = new Set(nodes.map((n) => n.id));
    let edges = allEdges.filter((e) => ids.has(e.src) && ids.has(e.dst));
    if (edges.length > VIEW_ACL_EDGE_SOFT_CAP) {
      const noAcl = edges.filter((e) => e.category !== "acl");
      if (noAcl.length > 0) {
        edges = noAcl;
        note = `${note ? `${note} - ` : ""}ACL edges hidden in overview (visible in path view)`;
      }
    }
    return { nodes, edges, note };
  }, [graphData]);

  const displayNodes = useMemo<HoundNode[]>(() => {
    if (!activePath) return overview.nodes;
    return activePath.nodes.map((s) => ({
      id: s.id,
      kind: s.kind,
      name: s.name,
      label: s.display_name || s.label || s.name,
      short_name: s.label || s.display_name || s.name,
      sam: s.sam ?? "",
      domain: s.domain ?? "",
      host_key: s.host_key ?? "",
      highvalue: !!s.highvalue,
      client_status: s.client_status,
    }));
  }, [activePath, overview]);
  const displayEdges = useMemo<HoundEdge[]>(
    () => (activePath ? activePath.edges : overview.edges),
    [activePath, overview],
  );

  const layoutKey = useMemo(
    () =>
      activePath
        ? `path:${activePath.node_ids.join("|")}`
        : graphData
          ? `graph:${graphData.generated_at}:${overview.nodes.length}:${overview.edges.length}`
          : "graph:empty",
    [activePath, graphData, overview.nodes.length, overview.edges.length],
  );
  const baseLayout = useMemo(
    () =>
      activePath ? computePathLayout(activePath) : computeLayout(overview.nodes, overview.edges),
    [activePath, overview],
  );
  const pos = useMemo(
    () => ({ ...baseLayout, ...(overrides[layoutKey] ?? {}) }),
    [baseLayout, layoutKey, overrides],
  );
  const nodeById = useMemo(() => {
    const m = new Map<string, HoundNode>();
    for (const n of graphData?.nodes ?? []) m.set(n.id, n);
    return m;
  }, [graphData]);
  const displayNodeById = useMemo(() => {
    const m = new Map<string, HoundNode>();
    for (const n of displayNodes) m.set(n.id, n);
    return m;
  }, [displayNodes]);

  const nodeStatus = useCallback((n: HoundNode): ClientState => {
    if (n.kind !== "Computer") return "UNKNOWN";
    return n.client_status ?? "UNKNOWN";
  }, []);

  const edgeLines = useMemo(() => {
    const pairKey = (a: string, b: string) => (a < b ? `${a}|${b}` : `${b}|${a}`);
    const totals = new Map<string, number>();
    for (const e of displayEdges) {
      if (!pos[e.src] || !pos[e.dst] || e.src === e.dst) continue;
      const k = pairKey(e.src, e.dst);
      totals.set(k, (totals.get(k) ?? 0) + 1);
    }
    const seen = new Map<string, number>();
    const out: {
      e: HoundEdge;
      key: string;
      idx: number;
      x1: number;
      y1: number;
      x2: number;
      y2: number;
      lx: number;
      ly: number;
    }[] = [];
    displayEdges.forEach((e, idx) => {
      const a = pos[e.src];
      const b = pos[e.dst];
      if (!a || !b || e.src === e.dst) return;
      const k = pairKey(e.src, e.dst);
      const n = seen.get(k) ?? 0;
      seen.set(k, n + 1);
      const total = totals.get(k) ?? 1;
      const off = (n - (total - 1) / 2) * 14;
      let dx = b.x - a.x;
      let dy = b.y - a.y;
      const len = Math.hypot(dx, dy) || 1;
      dx /= len;
      dy /= len;
      const px = -dy * off;
      const py = dx * off;
      const reach = Math.sqrt(Math.max(1, (NODE_R + 4) * (NODE_R + 4) - off * off));
      const x1 = a.x + px + dx * reach;
      const y1 = a.y + py + dy * reach;
      const x2 = b.x + px - dx * reach;
      const y2 = b.y + py - dy * reach;
      out.push({
        e,
        key: `${e.src}|${e.dst}|${e.rel}`,
        idx,
        x1,
        y1,
        x2,
        y2,
        lx: (x1 + x2) / 2,
        ly: (y1 + y2) / 2,
      });
    });
    return out;
  }, [displayEdges, pos]);

  // ---- data loaders ----
  const refreshAll = useCallback(async () => {
    const seq = ++graphSeqRef.current;
    setGraphLoading(true);
    try {
      const [st, g] = await Promise.all([hound.status(), hound.graph({ limit: 4000 })]);
      if (seq !== graphSeqRef.current) return;
      setStatus(st);
      setGraphData(g);
    } catch (e) {
      if (seq === graphSeqRef.current) setError(msg(e));
    } finally {
      if (seq === graphSeqRef.current) {
        setGraphLoading(false);
        setHoundBooted(true);
      }
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll, dataVersion]);

  // ---- view / pointer ----
  const fitTo = useCallback((pts: Pt[], maxZoom = 1.15) => {
    const el = svgRef.current;
    if (!el || pts.length === 0) return;
    const rect = el.getBoundingClientRect();
    const w = rect.width || 900;
    const h = rect.height || 560;
    let minX = Infinity;
    let minY = Infinity;
    let maxX = -Infinity;
    let maxY = -Infinity;
    for (const p of pts) {
      minX = Math.min(minX, p.x);
      maxX = Math.max(maxX, p.x);
      minY = Math.min(minY, p.y);
      maxY = Math.max(maxY, p.y);
    }
    const bw = Math.max(maxX - minX + NODE_W, 160);
    const bh = Math.max(maxY - minY + NODE_H, 140);
    const zoom = clamp(Math.min((w - 50) / bw, (h - 50) / bh), 0.12, maxZoom);
    const cx = (minX + maxX) / 2;
    const cy = (minY + maxY) / 2;
    setView({ x: w / 2 - cx * zoom, y: h / 2 - cy * zoom, zoom });
  }, []);

  useEffect(() => {
    if (pathRestorePending) return;
    if (pathMode && activePath) {
      const key = layoutKey;
      if (fitKeyRef.current === key) return;
      fitKeyRef.current = key;
      const raf = requestAnimationFrame(() => {
        const pts = activePath.node_ids.map((id) => baseLayout[id]).filter((p): p is Pt => !!p);
        if (pts.length > 0) fitTo(pts, 1.35);
      });
      return () => cancelAnimationFrame(raf);
    }
    if (!graphData) return;
    const key = layoutKey;
    if (fitKeyRef.current === key) return;
    fitKeyRef.current = key;
    const raf = requestAnimationFrame(() => {
      const pts = overview.nodes.map((n) => baseLayout[n.id]).filter((p): p is Pt => !!p);
      if (pts.length > 0) fitTo(pts, 1.0);
    });
    return () => cancelAnimationFrame(raf);
  }, [pathRestorePending, pathMode, activePath, baseLayout, graphData, overview, fitTo, layoutKey]);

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
  }, []);

  const zoomBy = (factor: number) => {
    const r = svgRef.current?.getBoundingClientRect();
    const w = r?.width ?? 900;
    const h = r?.height ?? 560;
    const cx = w / 2;
    const cy = h / 2;
    setView((v) => {
      const zoom = clamp(v.zoom * factor, MIN_ZOOM, MAX_ZOOM);
      const k = zoom / v.zoom;
      return { x: cx - (cx - v.x) * k, y: cy - (cy - v.y) * k, zoom };
    });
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
    if (nodeEl) {
      const id = nodeEl.getAttribute("data-node") ?? "";
      const p = pos[id];
      if (!p) return;
      const w = worldOf(e);
      dragRef.current = { kind: "node", id, dx: p.x - w.x, dy: p.y - w.y, ox: p.x, oy: p.y, moved: false };
      movedRef.current = false;
      e.currentTarget.setPointerCapture(e.pointerId);
      e.preventDefault();
      return;
    }
    dragRef.current = { kind: "pan", startX: e.clientX, startY: e.clientY, ox: view.x, oy: view.y };
    movedRef.current = false;
    e.currentTarget.setPointerCapture(e.pointerId);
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
      }
      if (d.moved) {
        setOverrides((o) => ({
          ...o,
          [layoutKey]: { ...(o[layoutKey] ?? {}), [d.id]: { x: nx, y: ny } },
        }));
      }
    } else {
      if (
        !movedRef.current &&
        Math.hypot(e.clientX - d.startX, e.clientY - d.startY) > 4
      ) {
        movedRef.current = true;
      }
      setView((v) => ({
        ...v,
        x: d.ox + (e.clientX - d.startX),
        y: d.oy + (e.clientY - d.startY),
      }));
    }
  };

  const endDrag = () => {
    dragRef.current = null;
    window.setTimeout(() => {
      movedRef.current = false;
    }, 0);
  };

  // ---- detail / selection / path ----
  const inspect = useCallback(async (id: string) => {
    setSelectedId(id);
    const seq = ++detailSeqRef.current;
    setDetailLoading(true);
    try {
      const d = await hound.object(id);
      if (seq === detailSeqRef.current) setDetail(d);
    } catch (e) {
      if (seq === detailSeqRef.current) {
        setDetail(null);
        setError(msg(e));
      }
    } finally {
      if (seq === detailSeqRef.current) setDetailLoading(false);
    }
  }, []);

  const focusNode = useCallback(
    (id: string) => {
      const p = pos[id];
      const el = svgRef.current;
      if (!p || !el) return;
      const r = el.getBoundingClientRect();
      const zoom = clamp(Math.max(view.zoom, 1), MIN_ZOOM, MAX_ZOOM);
      setView({
        x: (r.width || 900) / 2 - p.x * zoom,
        y: (r.height || 560) / 2 - p.y * zoom,
        zoom,
      });
    },
    [pos, view.zoom],
  );

  const inspectFromPanel = useCallback(
    (id: string) => {
      void inspect(id);
      const n = nodeById.get(id);
      if (n && n.kind === "Computer") focusNode(id);
    },
    [inspect, nodeById, focusNode],
  );

  const runPath = useCallback(
    async (src: string, tgt: string, maxDepth: number, activeIndex = 0) => {
      if (!src) {
        setPathErr("select a source node first");
        return;
      }
      setPathBusy(true);
      setPathErr("");
      try {
        const res = await hound.path({
          source: src,
          target: tgt || undefined,
          max_depth: maxDepth,
          limit: 6,
        });
        setPathResult(res);
        setPathActive(
          res.paths.length > 0 ? clamp(Math.floor(activeIndex), 0, res.paths.length - 1) : 0,
        );
      } catch (e) {
        setPathErr(msg(e));
        setPathResult(null);
      } finally {
        setPathBusy(false);
      }
    },
    [],
  );

  // Re-run a saved path search once the graph has loaded; the fitted view is
  // restored from storage instead of being recomputed while this is pending.
  useEffect(() => {
    if (!pathRestorePending || !houndBooted || restoreStartedRef.current) return;
    restoreStartedRef.current = true;
    if (!sourceId || !graphData || graphData.nodes.length === 0) {
      setPathRestorePending(false);
      return;
    }
    void runPath(sourceId, targetId, depth, boot.pathActive ?? 0).finally(() => {
      setPathRestorePending(false);
    });
  }, [pathRestorePending, houndBooted, graphData, sourceId, targetId, depth, boot.pathActive, runPath]);

  // The detail drawer is restored from the saved selected object id.
  useEffect(() => {
    if (!houndBooted || !selectedRestoreRef.current) return;
    const id = selectedRestoreRef.current;
    selectedRestoreRef.current = "";
    if (graphData?.nodes.some((n) => n.id === id)) {
      void inspect(id);
    } else {
      setSelectedId("");
    }
  }, [houndBooted, graphData, inspect]);

  useEffect(() => {
    if (pathRestorePending) return;
    saveHoundPersist(storeKey, {
      sourceId,
      targetId,
      activeSlot,
      depth,
      selectedId,
      pathOpen: pathResult !== null,
      pathActive,
      overrides,
      view,
      fitKey: fitKeyRef.current,
    });
  }, [
    storeKey,
    pathRestorePending,
    sourceId,
    targetId,
    activeSlot,
    depth,
    selectedId,
    pathResult,
    pathActive,
    overrides,
    view,
  ]);

  const clearPath = useCallback(() => {
    setPathResult(null);
    setPathActive(0);
    setPathErr("");
  }, []);

  const clearSelection = useCallback(() => {
    clearPath();
    setSourceId("");
    setTargetId("");
    setActiveSlot("source");
  }, [clearPath]);

  const onNodeClick = useCallback(
    (n: HoundNode) => {
      if (n.kind === "Computer") void inspect(n.id);
      if (activeSlot === "source") {
        setSourceId(n.id);
        setActiveSlot("target");
        clearPath();
        return;
      }
      setTargetId(n.id);
      if (sourceId && sourceId !== n.id) {
        void runPath(sourceId, n.id, depth);
      }
    },
    [activeSlot, sourceId, depth, inspect, clearPath, runPath],
  );

  const pickSlot = (slot: Slot) => {
    setActiveSlot(slot);
  };

  const applySource = useCallback(
    (id: string) => {
      setSourceId(id);
      setActiveSlot("target");
      clearPath();
    },
    [clearPath],
  );

  const applyTarget = useCallback(
    (id: string) => {
      setTargetId(id);
      setActiveSlot("target");
      if (sourceId && sourceId !== id) void runPath(sourceId, id, depth);
    },
    [sourceId, depth, runPath],
  );

  const swapEnds = () => {
    if (!sourceId && !targetId) return;
    setSourceId(targetId);
    setTargetId(sourceId);
    setActiveSlot(sourceId ? "target" : "source");
    clearPath();
  };

  const slotLabel = (id: string): string => {
    if (!id) return "";
    const n = nodeById.get(id);
    if (n) return n.label || n.short_name || n.name;
    const d = detail?.object;
    if (d && d.id === id) return d.label || d.short_name || d.name;
    const s = pathResult?.source?.id === id ? pathResult.source : null;
    return s?.label || id;
  };

  // ---- import / clear ----
  const handleFiles = useCallback(async (list: FileList | File[]) => {
    const files = Array.from(list);
    if (files.length === 0) return;
    if (files.length !== 1 || !/\.zip$/i.test(files[0].name)) {
      setNotice("");
      setError("SharpHound .zip archives only — drop a single .zip file");
      return;
    }
    setBusyImport(true);
    setNotice("");
    setError("");
    try {
      const res = await hound.importZip(files[0]);
      const imp = res.import;
      const warn = res.warnings ?? [];
      setNotice(
        `imported ${imp.filename} (${fmtBytes(imp.size_bytes)}): ${imp.objects_count} objects, ${imp.edges_count} edges, ${imp.findings_count} findings from ${imp.files_ok}/${imp.files_total} files${
          warn.length ? ` · ${warn.length} warning(s)` : ""
        }`,
      );
      detailSeqRef.current++;
      setSelectedId("");
      setDetail(null);
      setDetailLoading(false);
      clearSelection();
      setOverrides({});
      setView({ x: 0, y: 0, zoom: 1 });
      fitKeyRef.current = "";
      if (fileInputRef.current) fileInputRef.current.value = "";
      setDataVersion((v) => v + 1);
    } catch (e) {
      setNotice("");
      setError(msg(e));
    } finally {
      setBusyImport(false);
    }
  }, [clearSelection]);

  const clearAllData = useCallback(async () => {
    setClearing(true);
    setNotice("");
    setError("");
    try {
      await hound.clearData();
      detailSeqRef.current++;
      setSelectedId("");
      setDetail(null);
      setDetailLoading(false);
      clearSelection();
      setOverrides({});
      setView({ x: 0, y: 0, zoom: 1 });
      fitKeyRef.current = "";
      setConfirmClear(false);
      setNotice("deleted the local AD graph and import history");
      setDataVersion((v) => v + 1);
    } catch (e) {
      setError(msg(e));
    } finally {
      setClearing(false);
    }
  }, [clearSelection]);

  const onDrop = (ev: ReactDragEvent<HTMLDivElement>) => {
    ev.preventDefault();
    if (ev.dataTransfer?.files?.length) void handleFiles(ev.dataTransfer.files);
  };
  const onDragOver = (ev: ReactDragEvent<HTMLDivElement>) => {
    ev.preventDefault();
  };

  const loaded = !!status?.loaded || (graphData?.nodes.length ?? 0) > 0;

  return (
    <div className="hm-root" onDragOver={onDragOver} onDrop={onDrop}>
      <header className="hm-bar">
        <button
          type="button"
          className="btn btn-sm"
          onClick={onExit}
          title="back to the C2 topology graph"
        >
          ← graph mode
        </button>
        <span className="hm-title">hound mode</span>
        <span className="hm-pill" title={`snapshot sha256 ${status?.sha256 ?? ""}`}>
          SharpHound · local
        </span>
        <span className="hm-stats">
          <span>
            objects <b>{status?.objects ?? 0}</b>
          </span>
          <span>
            edges <b>{status?.edges ?? 0}</b>
          </span>
          <span>
            findings <b>{status?.findings ?? 0}</b>
          </span>
          <span>
            computers <b>{status?.computers ?? 0}</b>
          </span>
        </span>
        <span className="hm-spacer" />
        <span className="hm-updated" title="last successful import">
          {fmtIso(status?.last_updated_time ?? "")}
        </span>
        <input
          ref={fileInputRef}
          type="file"
          accept=".zip,application/zip"
          hidden
          onChange={(e) => {
            if (e.target.files?.length) void handleFiles(e.target.files);
          }}
        />
        <button
          type="button"
          className="btn btn-sm btn-primary"
          disabled={busyImport}
          onClick={() => fileInputRef.current?.click()}
          title="import a SharpHound .zip archive (parsed locally into c2.db)"
        >
          {busyImport ? "importing…" : "import SharpHound .zip"}
        </button>
        <button
          type="button"
          className="btn btn-sm"
          onClick={() => {
            setError("");
            setNotice("");
            setDataVersion((v) => v + 1);
          }}
        >
          refresh
        </button>
      </header>

      {(error || notice) && (
        <div className={`hg-banner ${error ? "hg-banner-err" : "hg-banner-ok"}`}>
          <span>{error || notice}</span>
          <button
            type="button"
            className="hg-banner-x"
            onClick={() => {
              setError("");
              setNotice("");
            }}
          >
            ×
          </button>
        </div>
      )}

      <div className="hm-body">
        <aside className="hm-left">
          <div className="hm-left-scroll">
            <div className="hm-section-head">
              <span className="hm-section-title">path finder</span>
              <button type="button" className="hg-link" onClick={clearSelection}>
                reset
              </button>
            </div>
            <div className="hm-slot-row">
              <div className="hm-slots">
                <button
                  type="button"
                  className={`hm-slot${activeSlot === "source" ? " hm-slot-on" : ""}`}
                  onClick={() => pickSlot("source")}
                  title="click, then click a node to set the path source"
                >
                  <span className="hm-slot-tag hm-slot-tag-source">from</span>
                  <span className={`hm-slot-val${sourceId ? "" : " hm-slot-val-empty"}`}>
                    {sourceId ? slotLabel(sourceId) : "click a node"}
                  </span>
                  {sourceId && (
                    <span
                      className="hm-slot-x"
                      role="button"
                      tabIndex={0}
                      title="clear source"
                      onClick={(e) => {
                        e.stopPropagation();
                        setSourceId("");
                        setActiveSlot("source");
                        clearPath();
                      }}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          e.stopPropagation();
                          setSourceId("");
                          setActiveSlot("source");
                          clearPath();
                        }
                      }}
                    >
                      ×
                    </span>
                  )}
                </button>
                <button
                  type="button"
                  className={`hm-slot${activeSlot === "target" ? " hm-slot-on" : ""}`}
                  onClick={() => pickSlot("target")}
                  title="click, then click a node to set the path target"
                >
                  <span className="hm-slot-tag hm-slot-tag-target">to</span>
                  <span className={`hm-slot-val${targetId ? "" : " hm-slot-val-empty"}`}>
                    {targetId ? slotLabel(targetId) : "any high-value target"}
                  </span>
                  {targetId && (
                    <span
                      className="hm-slot-x"
                      role="button"
                      tabIndex={0}
                      title="clear target"
                      onClick={(e) => {
                        e.stopPropagation();
                        setTargetId("");
                        clearPath();
                      }}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          e.stopPropagation();
                          setTargetId("");
                          clearPath();
                        }
                      }}
                    >
                      ×
                    </span>
                  )}
                </button>
              </div>
              <button
                type="button"
                className="hm-swap"
                title="swap source and target"
                onClick={swapEnds}
                disabled={!sourceId && !targetId}
              >
                ⇅
              </button>
            </div>
            <div className="hm-path-row">
              <label className="hm-field">
                max hops
                <select
                  value={depth}
                  onChange={(e) => {
                    const d = Number(e.target.value);
                    setDepth(d);
                    if (sourceId && pathResult) void runPath(sourceId, targetId, d);
                  }}
                >
                  {[2, 3, 4, 5, 6, 8, 10].map((d) => (
                    <option key={d} value={d}>
                      {d}
                    </option>
                  ))}
                </select>
              </label>
              <button
                type="button"
                className="btn btn-sm btn-primary"
                disabled={pathBusy || !sourceId}
                onClick={() => void runPath(sourceId, targetId, depth)}
              >
                {pathBusy ? "analysing…" : "find paths"}
              </button>
            </div>
            <div className="hm-hint">
              Click a node to fill the highlighted slot ({activeSlot === "source" ? "from" : "to"}).
              With no target, paths are resolved to the nearest high-value targets. Click a
              computer node to slide out its AD details.
            </div>

            {pathErr && <div className="hg-inline-err">{pathErr}</div>}

            {pathResult && (
              <div className="hm-result">
                <div className="hm-result-head">
                  <span>
                    {pathResult.count} path{pathResult.count === 1 ? "" : "s"} ·{" "}
                    {pathResult.target ? "source → target" : "source → high value"}
                  </span>
                  <button type="button" className="hg-link" onClick={clearPath}>
                    clear
                  </button>
                </div>
                {pathResult.paths.length === 0 && (
                  <div className="hg-panel-empty">
                    {pathResult.message || "no traversable path found within max hops"}
                  </div>
                )}
                {pathResult.paths.map((p, i) => (
                  <div key={`${p.target_id}-${i}`} className={`hm-card${i === pathActive ? " hm-card-on" : ""}`}>
                    <button
                      type="button"
                      className="hm-card-head"
                      onClick={() => setPathActive(i)}
                    >
                      <span className="hm-rank">#{i + 1}</span>
                      <span>
                        {p.hops} hop{p.hops === 1 ? "" : "s"} → <b>{truncate(p.target_name, 26)}</b>
                      </span>
                      <span className="hm-score">risk {p.score}</span>
                    </button>
                    {i === pathActive && (
                      <div className="hm-card-body">
                        <div className="hm-narr">
                          {p.narrative.map((line, li) => (
                            <div key={li}>{line}</div>
                          ))}
                        </div>
                        <div className="hg-chip-wrap">
                          {p.nodes.map((n, ni) => (
                            <span key={`${n.id}-${ni}`} className="hm-path-node-wrap">
                              {ni > 0 && <span className="hm-path-arrow">→</span>}
                              <SummaryChip item={n} onClick={inspectFromPanel} />
                            </span>
                          ))}
                        </div>
                        <div className="hm-edges">
                          {p.edges.map((e, ei) => (
                            <EdgeHelpBlock
                              key={ei}
                              rel={e.rel}
                              category={e.category}
                              explanation={e.explanation}
                            />
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
          <div className="hm-left-foot">
            <span>{loaded ? "drop a SharpHound .zip anywhere to replace the graph" : "no graph loaded"}</span>
            {loaded &&
              (!confirmClear ? (
                <button
                  type="button"
                  className="hm-link-danger"
                  disabled={clearing}
                  onClick={() => setConfirmClear(true)}
                >
                  clear data
                </button>
              ) : (
                <span className="hm-confirm">
                  <button
                    type="button"
                    className="hm-link-danger"
                    disabled={clearing}
                    onClick={() => void clearAllData()}
                  >
                    {clearing ? "deleting…" : "confirm delete"}
                  </button>
                  <button type="button" className="hg-link" onClick={() => setConfirmClear(false)}>
                    cancel
                  </button>
                </span>
              ))}
          </div>
        </aside>

        <section className="hg-canvas-wrap hm-canvas-wrap">
          <svg
            ref={svgRef}
            className="hg-svg"
            onPointerDown={onPointerDown}
            onPointerMove={onPointerMove}
            onPointerUp={() => {
              const d = dragRef.current;
              if (d && !movedRef.current) {
                if (d.kind === "node") {
                  const n = displayNodeById.get(d.id);
                  if (n) onNodeClick(n);
                } else {
                  setSelectedId("");
                  setDetail(null);
                }
              }
              endDrag();
            }}
            onPointerCancel={endDrag}
          >
            <defs>
              {EDGE_CATEGORIES.map((cat) => (
                <marker
                  key={cat}
                  id={`hm-arrow-${cat}`}
                  viewBox="0 0 10 10"
                  refX="9"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M0,0 L10,5 L0,10 z" fill={EDGE_COLOR[cat]} />
                </marker>
              ))}
              <marker
                id="hm-arrow-path"
                viewBox="0 0 10 10"
                refX="9"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M0,0 L10,5 L0,10 z" fill={PATH_COLOR} />
              </marker>
              <pattern
                id="hm-grid"
                width={34}
                height={34}
                patternUnits="userSpaceOnUse"
                patternTransform={`translate(${view.x % (34 * view.zoom)} ${view.y % (34 * view.zoom)}) scale(${view.zoom})`}
              >
                <circle cx="1" cy="1" r="1" fill="rgba(255,255,255,0.07)" />
              </pattern>
            </defs>
            <rect x="0" y="0" width="100%" height="100%" fill="url(#hm-grid)" />
            <g transform={`translate(${view.x} ${view.y}) scale(${view.zoom})`}>
              <g className="hg-edges">
                {edgeLines.map((ln) => {
                  const e = ln.e;
                  const incident = selectedId === e.src || selectedId === e.dst;
                  const inPath = pathMode;
                  const op = pathMode ? 1 : incident ? 0.95 : 0.55;
                  const stroke = pathMode && inPath ? PATH_COLOR : edgeColor(e);
                  const sw = pathMode ? 2.4 : incident ? 1.9 : 1.3;
                  const showLabel =
                    pathMode || incident || (view.zoom >= 0.85 && edgeLines.length <= 420);
                  const pillW = e.rel.length * 5.9 + 12;
                  return (
                    <g key={`${ln.key}-${ln.idx}`} opacity={op}>
                      <line
                        x1={ln.x1}
                        y1={ln.y1}
                        x2={ln.x2}
                        y2={ln.y2}
                        stroke={stroke}
                        strokeWidth={sw}
                        markerEnd={
                          pathMode && inPath ? "url(#hm-arrow-path)" : edgeMarker(e)
                        }
                      />
                      {showLabel && (
                        <>
                          <rect
                            className="hg-edge-pill"
                            x={ln.lx - pillW / 2}
                            y={ln.ly - 18}
                            width={pillW}
                            height={16}
                            rx={4}
                            fill="#0b0c10"
                            stroke={`${stroke}66`}
                            strokeWidth={1}
                          />
                          <text
                            x={ln.lx}
                            y={ln.ly - 6.5}
                            className="hg-edge-label"
                            fill={stroke}
                            textAnchor="middle"
                          >
                            {e.rel}
                          </text>
                        </>
                      )}
                    </g>
                  );
                })}
              </g>
              <g className="hg-nodes">
                {displayNodes.map((n, ni) => {
                  const p = pos[n.id];
                  if (!p) return null;
                  const meta = kindMeta(n.kind);
                  const cs = n.kind === "Computer" ? nodeStatus(n) : null;
                  const cls = ["hg-node", `hg-node-${n.kind.toLowerCase()}`];
                  if (cs) cls.push(`hg-nstate-${slugStatus(cs)}`);
                  if (selectedId === n.id) cls.push("hg-node-sel");
                  if (pathMode) cls.push("hg-node-path");
                  if (sourceId === n.id) cls.push("hm-node-from");
                  if (targetId === n.id) cls.push("hm-node-to");
                  const disp = truncate(n.short_name || n.label || n.name, 22);
                  const full = n.label || n.name;
                  return (
                    <g
                      key={n.id}
                      data-node={n.id}
                      className={cls.join(" ")}
                      transform={`translate(${p.x} ${p.y})`}
                    >
                      <title>{`${n.kind}: ${full}${n.domain ? ` · ${n.domain}` : ""}`}</title>
                      <circle className="hg-node-glow" r={NODE_R + 9} style={{ stroke: meta.color }} />
                      <circle className="hg-node-disc" r={NODE_R} style={{ stroke: meta.color }} />
                      {meta.icon ? (
                        <image href={meta.icon} x={-17} y={-17} width={34} height={34} />
                      ) : (
                        <text className="hg-node-generic" y={5} textAnchor="middle">
                          {(n.kind || "?").slice(0, 2).toUpperCase()}
                        </text>
                      )}
                      {(sourceId === n.id ||
                        targetId === n.id ||
                        selectedId === n.id ||
                        pathMode) && (
                        <circle
                          className="hg-node-ring"
                          r={NODE_R + 5}
                          style={{
                            stroke:
                              sourceId === n.id
                                ? PATH_COLOR
                                : targetId === n.id
                                  ? "#e8b64c"
                                  : selectedId === n.id
                                    ? "#ffffff"
                                    : PATH_COLOR,
                          }}
                        />
                      )}
                      <text className="hg-node-label" y={NODE_R + 18} textAnchor="middle">
                        {disp}
                      </text>
                      {pathMode && (
                        <>
                          <circle className="hg-step-badge" cx={-NODE_R + 2} cy={-NODE_R + 2} r={9} />
                          <text
                            className="hg-step-num"
                            x={-NODE_R + 2}
                            y={-NODE_R + 5.5}
                            textAnchor="middle"
                          >
                            {ni + 1}
                          </text>
                        </>
                      )}
                      {n.highvalue && (
                        <g className="hg-hv-badge" transform={`translate(${NODE_R - 2} ${-NODE_R + 2})`}>
                          <circle r={7.5} />
                          <path d="M0 -4.2 L1.2 -1.4 L4.2 -1.1 L1.9 0.9 L2.7 3.9 L0 2.2 L-2.7 3.9 L-1.9 0.9 L-4.2 -1.1 L-1.2 -1.4 Z" />
                        </g>
                      )}
                      {cs && (
                        <>
                          {cs === "ACTIVE" && (
                            <circle
                              cx={NODE_R - 7}
                              cy={NODE_R - 7}
                              r={10}
                              fill="none"
                              stroke={CLIENT_COLOR[cs]}
                              strokeWidth={1.5}
                              className="hg-status-halo"
                            />
                          )}
                          <circle
                            cx={NODE_R - 7}
                            cy={NODE_R - 7}
                            r={5.5}
                            stroke="#0b0c10"
                            strokeWidth={1.5}
                            style={{ fill: CLIENT_COLOR[cs] }}
                          />
                        </>
                      )}
                    </g>
                  );
                })}
              </g>
            </g>
          </svg>

          {graphLoading && !graphData && <div className="hg-loading">loading graph…</div>}

          {pathMode && activePath && (
            <div className="hg-path-banner">
              <div className="hg-path-banner-main">
                <span className="hg-path-banner-tag">path view</span>
                <b>{truncate(activePath.nodes[0]?.label || activePath.nodes[0]?.name || "source", 30)}</b>
                <span className="hg-path-banner-arrow">→</span>
                <b>{truncate(activePath.target_name || "target", 30)}</b>
                <span className="hg-path-banner-meta">
                  {activePath.hops} hop{activePath.hops === 1 ? "" : "s"} · risk {activePath.score}
                </span>
              </div>
              <button type="button" className="btn btn-sm" onClick={clearPath} title="back to the full graph">
                exit path view
              </button>
            </div>
          )}

          {!graphLoading && !loaded && (
            <div className="hg-empty">
              <div className="hg-empty-title">no AD data imported yet</div>
              <p>
                Import a SharpHound .zip archive (drop it anywhere on this view). The C2 parses the
                archive locally into c2.db and renders the Active Directory graph — no BloodHound
                server required.
              </p>
            </div>
          )}

          {!pathMode && (overview.note || graphData?.truncated) && (
            <div className="hg-trunc-note">
              {graphData?.truncated &&
                `view truncated - ${graphData.node_count} of ${graphData.total_objects} objects - ${graphData.edge_count} of ${graphData.total_edges} relationships`}
              {graphData?.truncated && overview.note && " - "}
              {overview.note}
            </div>
          )}

          <div className="hg-legend">
            {EDGE_CATEGORIES.map((cat) => (
              <span key={cat} className="hg-legend-item">
                <i style={{ background: EDGE_COLOR[cat] }} />
                {cat}
              </span>
            ))}
            <span className="hg-legend-item">
              <i style={{ background: PATH_COLOR }} />
              path
            </span>
            <span className="hg-legend-item">
              <i className="hg-l-dot hg-l-dot-active" />
              active client
            </span>
            <span className="hg-legend-item">
              <i className="hg-l-dot hg-l-dot-offline" />
              offline
            </span>
          </div>

          <div className="hg-canvas-ctrl">
            <button
              type="button"
              className="btn btn-sm"
              title="fit graph to view"
              onClick={() => {
                const pts = Object.values(pos);
                if (pts.length > 0) fitTo(pts, 1.0);
              }}
            >
              fit
            </button>
            <button type="button" className="btn btn-sm" title="zoom in" onClick={() => zoomBy(1.25)}>
              +
            </button>
            <button type="button" className="btn btn-sm" title="zoom out" onClick={() => zoomBy(0.8)}>
              −
            </button>
          </div>
        </section>

        {selectedId && (
          <aside className="hm-detail" aria-label="AD object details">
            <div className="hg-detail-headbar">
              <span className="panel-title">AD details</span>
              {detail && (
                <span className="hg-detail-kind">{kindMeta(detail.object.kind).label}</span>
              )}
            </div>
            <div className="hg-detail-scroll">
              {detailLoading && !detail && <div className="hg-panel-empty">loading object…</div>}
              {detailLoading && detail && detail.object.id !== selectedId && (
                <div className="hg-panel-empty">loading object…</div>
              )}
              {!detailLoading && !detail && <div className="hg-panel-empty">object not found</div>}
              {detail && (detail.object.id === selectedId || !detailLoading) && (
                <DetailBody
                  key={detail.object.id}
                  detail={detail}
                  onInspect={inspectFromPanel}
                  onSetSource={(id) => {
                    applySource(id);
                  }}
                  onSetTarget={(id) => {
                    applyTarget(id);
                  }}
                  onClose={() => {
                    detailSeqRef.current++;
                    setSelectedId("");
                    setDetail(null);
                  }}
                />
              )}
            </div>
          </aside>
        )}
      </div>
    </div>
  );
}
