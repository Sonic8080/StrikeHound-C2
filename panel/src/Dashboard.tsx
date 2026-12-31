import { useMemo } from "react";
import {
  primaryIp,
  privilegeLabel,
  type Event as RcEvent,
  type Listener,
  type Payload,
  type Session,
} from "./api";

type BarRow = { label: string; value: number; tone?: "ok" | "amber" | "red" | "blue" };

const pad = (n: number) => String(n).padStart(2, "0");

function fmtClock(ms: number): string {
  if (!ms) return "--";
  const d = new Date(ms);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function ago(ms: number): string {
  if (!ms) return "--";
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  return `${Math.floor(s / 86400)}d`;
}

function fmtBytes(n: number): string {
  if (!n) return "0 B";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function countBy<T>(items: T[], key: (item: T) => string): BarRow[] {
  const counts = new Map<string, number>();
  for (const item of items) {
    const k = key(item);
    if (!k) continue;
    counts.set(k, (counts.get(k) ?? 0) + 1);
  }
  return Array.from(counts, ([label, value]) => ({ label, value })).sort(
    (a, b) => b.value - a.value || a.label.localeCompare(b.label),
  );
}

function integrityTone(level: string): string {
  if (level === "system") return "tag tag-red";
  if (level === "high") return "tag tag-amber";
  if (level === "medium") return "tag tag-green";
  return "tag";
}

function realDomain(s: Pick<Session, "domain">, hostnames: Set<string>): string {
  const raw = (s.domain || "").trim();
  if (!raw) return "";
  const lower = raw.toLowerCase();
  if (lower === "workgroup" || hostnames.has(lower)) return "";
  return raw;
}

function Donut({ online, offline }: { online: number; offline: number }) {
  const total = online + offline;
  const r = 40;
  const c = 2 * Math.PI * r;
  const onLen = total > 0 ? c * (online / total) : 0;
  return (
    <svg
      className="d-chart d-donut"
      viewBox="0 0 128 112"
      role="img"
      aria-label={`${online} of ${total} PCs online`}
    >
      <circle className="d-donut-track" cx="44" cy="56" r={r} />
      {total > 0 && online > 0 && (
        <circle
          className="d-donut-on"
          cx="44"
          cy="56"
          r={r}
          strokeDasharray={`${onLen} ${c - onLen}`}
          transform="rotate(-90 44 56)"
        />
      )}
      <text className="d-donut-big" x="44" y="55" textAnchor="middle">
        {online}
      </text>
      <text className="d-donut-sub" x="44" y="69" textAnchor="middle">
        online
      </text>
      <g transform="translate(96, 30)">
        <circle cx="0" cy="0" r="4" className="d-key-on" />
        <text className="d-key-lab" x="10" y="3.5">
          online
        </text>
        <text className="d-key-val" x="10" y="18">
          {online}
        </text>
        <circle cx="0" cy="34" r="4" className="d-key-off" />
        <text className="d-key-lab" x="10" y="37.5">
          offline
        </text>
        <text className="d-key-val" x="10" y="52">
          {offline}
        </text>
        <text className="d-key-lab" x="0" y="72">
          total
        </text>
        <text className="d-key-val" x="0" y="87">
          {total}
        </text>
      </g>
    </svg>
  );
}

function HBars({ rows, unit }: { rows: BarRow[]; unit?: string }) {
  const shown = rows.filter((r) => r.value > 0).slice(0, 6);
  if (shown.length === 0) return <div className="empty">no data yet</div>;
  const max = Math.max(1, ...shown.map((r) => r.value));
  const rowH = 22;
  const height = shown.length * rowH + 6;
  return (
    <svg
      className="d-chart d-hbars"
      viewBox={`0 0 340 ${height}`}
      role="img"
      aria-label={shown.map((r) => `${r.label}: ${r.value}${unit ?? ""}`).join(", ")}
    >
      {shown.map((r, i) => {
        const y = 3 + i * rowH;
        const label = r.label.length > 18 ? `${r.label.slice(0, 17)}…` : r.label;
        const w = Math.max(3, (r.value / max) * 160);
        return (
          <g key={r.label}>
            <title>{`${r.label}: ${r.value}${unit ?? ""}`}</title>
            <text className="d-lab" x="0" y={y + 12}>
              {label}
            </text>
            <rect className="d-track" x="120" y={y + 3} width="164" height="10" rx="2" />
            <rect
              className={`d-fill${r.tone ? ` d-fill-${r.tone}` : ""}`}
              x="120"
              y={y + 3}
              width={w}
              height="10"
              rx="2"
            />
            <text className="d-val" x="338" y={y + 12} textAnchor="end">
              {r.value}
              {unit ?? ""}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

function Columns({ buckets }: { buckets: { label: string; count: number }[] }) {
  const max = Math.max(1, ...buckets.map((b) => b.count));
  const step = 340 / buckets.length;
  const barW = 24;
  const base = 92;
  const plotH = 76;
  return (
    <svg
      className="d-chart d-cols"
      viewBox="0 0 340 116"
      role="img"
      aria-label={buckets.map((b) => `${b.label}: ${b.count} events`).join(", ")}
    >
      {buckets.map((b, i) => {
        const x = i * step + (step - barW) / 2;
        const h = b.count > 0 ? Math.max(4, (b.count / max) * plotH) : 0;
        return (
          <g key={`${b.label}-${i}`}>
            <title>{`${b.label}: ${b.count}`}</title>
            <rect className="d-track" x={x} y={base - plotH} width={barW} height={plotH} rx="2" />
            {h > 0 && (
              <rect className="d-fill" x={x} y={base - h} width={barW} height={h} rx="2" />
            )}
            <text className="d-val" x={x + barW / 2} y={base - h - 4} textAnchor="middle">
              {b.count}
            </text>
            <text className="d-lab d-lab-c" x={x + barW / 2} y={base + 15} textAnchor="middle">
              {b.label}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

export default function Dashboard({
  sessions,
  listeners,
  payloads,
  events,
}: {
  sessions: Session[];
  listeners: Listener[];
  payloads: Payload[];
  events: RcEvent[];
}) {
  const total = sessions.length;
  const online = sessions.filter((s) => s.online).length;
  const offline = total - online;

  const hostnames = useMemo(
    () => new Set(sessions.map((s) => (s.hostname || "").toLowerCase()).filter(Boolean)),
    [sessions],
  );
  // Workgroup boxes report USERDOMAIN == hostname. Only values that are an
  // actual domain (not a machine name, not WORKGROUP) belong in the panel.
  const domains = useMemo(() => {
    const found = new Set<string>();
    for (const s of sessions) {
      const d = realDomain(s, hostnames);
      if (d) found.add(d);
    }
    return Array.from(found).sort();
  }, [hostnames, sessions]);
  const ips = useMemo(
    () =>
      Array.from(
        new Set(sessions.map((s) => primaryIp(s)).filter((ip): ip is string => Boolean(ip))),
      ).sort(),
    [sessions],
  );
  const osRows = useMemo(() => countBy(sessions, (s) => s.os || "unknown"), [sessions]);
  const trRows = useMemo(() => countBy(sessions, (s) => s.transport || "unknown"), [sessions]);
  const intRows = useMemo(
    () =>
      countBy(sessions, (s) => (s.integrity || "unknown").toLowerCase()).map((r) => ({
        label: privilegeLabel(r.label),
        value: r.value,
        tone: r.label === "system" ? ("red" as const) : r.label === "high" ? ("amber" as const) : ("ok" as const),
      })),
    [sessions],
  );
  const listenerRows = useMemo<BarRow[]>(() => {
    const running = listeners.filter((l) => l.running).length;
    const error = listeners.filter((l) => !l.running && l.status === "error").length;
    const stopped = listeners.length - running - error;
    return [
      { label: "running", value: running, tone: "ok" as const },
      { label: "stopped", value: stopped },
      { label: "error", value: error, tone: "red" as const },
    ];
  }, [listeners]);
  const endpointRows = useMemo(() => {
    const counts = new Map<string, number>();
    for (const p of payloads) {
      for (const e of p.endpoints ?? []) {
        counts.set(e.kind, (counts.get(e.kind) ?? 0) + 1);
      }
    }
    return Array.from(counts, ([label, value]) => ({ label, value })).sort(
      (a, b) => b.value - a.value || a.label.localeCompare(b.label),
    );
  }, [payloads]);
  const actionRows = useMemo(() => countBy(events, (e) => e.action || "unknown"), [events]);
  const dayBuckets = useMemo(() => {
    const DAY = 86_400_000;
    const now = new Date();
    const start = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
    const names = ["Su", "Mo", "Tu", "We", "Th", "Fr", "Sa"];
    return Array.from({ length: 7 }, (_, i) => {
      const from = start - (6 - i) * DAY;
      const label = names[new Date(from).getDay()];
      const count = events.filter((e) => e.ts >= from && e.ts < from + DAY).length;
      return { label, count };
    });
  }, [events]);

  const latestEvents = events.slice(0, 10);
  const payloadBytes = payloads.reduce((n, p) => n + (p.size || 0), 0);
  const runningListeners = listeners.filter((l) => l.running).length;

  return (
    <div className="page dash">
      <div className="dash-cards">
        <div className="d-card d-card-pcs">
          <div className="d-card-title">pcs · online / offline</div>
          <Donut online={online} offline={offline} />
        </div>

        <div className="d-card">
          <div className="d-card-title">listeners</div>
          <div className="d-big">
            {runningListeners}
            <small>/ {listeners.length}</small>
          </div>
          <div className="d-card-sub">running / configured</div>
          <div className="d-card-tags">
            <span className="tag tag-green">{runningListeners} running</span>
            <span className="tag">
              {listeners.length - runningListeners} idle
            </span>
          </div>
        </div>

        <div className="d-card">
          <div className="d-card-title">payloads</div>
          <div className="d-big">{payloads.length}</div>
          <div className="d-card-sub">{fmtBytes(payloadBytes)} across artifacts</div>
          <div className="d-card-tags">
            <span className="tag">{payloads.filter((p) => p.hidden_console).length} hidden</span>
            <span className="tag tag-amber">
              {payloads.filter((p) => p.password_protected).length} pwd
            </span>
          </div>
        </div>

        <div className="d-card">
          <div className="d-card-title">events</div>
          <div className="d-big">{events.length}</div>
          <div className="d-card-sub">latest log entries</div>
          <div className="d-card-tags">
            <span className="tag">{actionRows.length} action kinds</span>
          </div>
        </div>
      </div>

      <div className="dash-grid">
        <section className="panel d-panel">
          <div className="panel-title">hosts by os</div>
          <HBars rows={osRows} />
        </section>

        <section className="panel d-panel">
          <div className="panel-title">sessions by transport</div>
          <HBars rows={trRows} />
        </section>

        <section className="panel d-panel">
          <div className="panel-title">privilege levels</div>
          <HBars rows={intRows} />
        </section>

        <section className="panel d-panel">
          <div className="panel-title">listener status</div>
          <HBars rows={listenerRows} />
        </section>

        <section className="panel d-panel">
          <div className="panel-title">payload endpoints</div>
          <HBars rows={endpointRows} />
        </section>

        <section className="panel d-panel">
          <div className="panel-title">events by action</div>
          <HBars rows={actionRows} />
        </section>

        <section className="panel d-panel">
          <div className="panel-title">events · last 7 days</div>
          <Columns buckets={dayBuckets} />
        </section>

        <section className="panel d-panel">
          <div className="panel-title">domains · {domains.length}</div>
          <div className="d-chips">
            {domains.length === 0 && <span className="muted">no domains yet</span>}
            {domains.map((d) => (
              <span key={d} className="d-chip">
                {d}
              </span>
            ))}
          </div>
        </section>

        <section className="panel d-panel">
          <div className="panel-title">primary ipv4 · {ips.length}</div>
          <div className="d-chips">
            {ips.length === 0 && <span className="muted">no addresses yet</span>}
            {ips.map((ip) => (
              <span key={ip} className="d-chip d-chip-mono">
                {ip}
              </span>
            ))}
          </div>
        </section>

        <section className="panel d-panel">
          <div className="panel-title">hostnames · {sessions.length}</div>
          <div className="d-chips">
            {sessions.length === 0 && <span className="muted">no hosts checked in</span>}
            {sessions.map((s) => {
              const ip = primaryIp(s);
              return (
                <span
                  key={s.sid}
                  className={s.online ? "d-chip d-chip-host d-chip-on" : "d-chip d-chip-host"}
                  title={`${s.hostname} · ${s.username} · ${ip || "no ip"}`}
                >
                  <span className={s.online ? "dot dot-on" : "dot"} />
                  {s.hostname || "unknown"}
                </span>
              );
            })}
          </div>
        </section>
      </div>

      <section className="panel">
        <div className="panel-title">hosts · {sessions.length}</div>
        <table className="grid grid-dense dash-table">
          <thead>
            <tr>
              <th>hostname</th>
              <th>owner</th>
              <th>domain</th>
              <th>priv</th>
              <th>ip</th>
              <th>tr</th>
              <th>state</th>
              <th>seen</th>
            </tr>
          </thead>
          <tbody>
            {sessions.length === 0 && (
              <tr>
                <td colSpan={8} className="empty">
                  no sessions checked in
                </td>
              </tr>
            )}
            {sessions.map((s) => {
              const domain = realDomain(s, hostnames);
              const ip = primaryIp(s);
              return (
                <tr key={s.sid}>
                  <td>
                    <span className={s.online ? "dot dot-on" : "dot"} />
                    {s.hostname || "unknown"}
                  </td>
                  <td className="cell-user">{s.username || "-"}</td>
                  <td className="cell-mono">{domain || "-"}</td>
                  <td>
                    <span
                      className={integrityTone(s.integrity)}
                      title={`integrity level: ${s.integrity || "unknown"}`}
                    >
                      {privilegeLabel(s.integrity)}
                    </span>
                  </td>
                  <td className="cell-mono">{ip || "-"}</td>
                  <td className="cell-mono">{s.transport}</td>
                  <td>
                    <span className={s.online ? "tag tag-green" : "tag"}>
                      {s.online ? "online" : "offline"}
                    </span>
                  </td>
                  <td className="cell-mono">{ago(s.last_seen)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </section>

      <section className="panel">
        <div className="panel-title">recent events</div>
        <div className="d-events">
          {latestEvents.length === 0 && <div className="empty">no events logged yet</div>}
          {latestEvents.map((e, i) => (
            <div className="d-ev" key={`${e.ts}-${i}`}>
              <span className="d-ev-time">{fmtClock(e.ts)}</span>
              <span className="d-ev-actor">{e.actor}</span>
              <span className="d-ev-action">{e.action}</span>
              <span className="d-ev-detail" title={e.detail}>
                {e.detail}
              </span>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
