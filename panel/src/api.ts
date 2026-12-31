export type Transport = "https" | "wss" | "tcp";

export type Endpoint = {
  kind: Transport;
  host: string;
  port: number;
  path: string;
  tls?: boolean;
};

export type Session = {
  sid: string;
  payload_tag: string;
  hostname: string;
  username: string;
  domain: string;
  os: string;
  arch: string;
  pid: number;
  ppid: number;
  integrity: string;
  ips: string[];
  transport: string;
  sleep: number;
  jitter: number;
  first_seen: number;
  last_seen: number;
  alive: boolean;
  online: boolean;
  note: string;
};

const V4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;

// The agent lists its routed adapter's IPv4 first, so ips[0] is the primary
// local address. Filter out APIPA/loopback so an adapter without a lease never
// becomes the address every screen shows for a PC.
export function primaryIp(s: Pick<Session, "ips">): string {
  const v4 = (s.ips ?? []).filter(
    (ip) =>
      V4.test(ip) &&
      ip !== "0.0.0.0" &&
      !ip.startsWith("127.") &&
      !ip.startsWith("169.254."),
  );
  return v4[0] ?? "";
}

// Agents report their token's integrity level. The panel maps it to the
// privilege that level actually grants so a target's authority is readable
// at a glance instead of showing the raw integrity word.
const PRIVILEGE_LABEL: Record<string, string> = {
  system: "SYSTEM",
  high: "Administrator",
  medium: "Standard user",
  low: "Restricted",
};

export function privilegeLabel(level: string): string {
  return PRIVILEGE_LABEL[(level || "").toLowerCase()] ?? "Unknown";
}

export type Listener = {
  id: string;
  name: string;
  kind: "tls" | "tcp" | string;
  bind_host: string;
  bind_port: number;
  callback_host: string;
  status: "stopped" | "running" | "error" | string;
  running: boolean;
  created_at: number;
};

export type Payload = {
  id: string;
  tag: string;
  name: string;
  endpoints: Endpoint[];
  sleep: number;
  jitter: number;
  kill_date: number;
  tls_verify: boolean;
  hidden_console: boolean;
  password_protected: boolean;
  filename: string;
  size: number;
  sha256: string;
  created_by: string;
  created_at: number;
  download: string;
};

export type ToolFile = { rel: string; size: number; sha256: string };

export type ToolEntry = {
  id: string;
  name: string;
  description: string;
  entry: string;
  run: string;
  artifact: string;
  source: string;
  ref: string;
  license: string;
  size: number;
  files: ToolFile[];
  available: boolean;
  reason: string;
};

export type PushResult = {
  sid: string;
  tool: string;
  name: string;
  path: string;
  size: number;
  sha256: string;
  chunks: number;
  task_ids: string[];
  first_task: string;
  last_task: string;
};

export type DirEntry = {
  name: string;
  dir: boolean;
  size: number;
  mtime: number;
  hidden: boolean;
};

export type DirListing = {
  path: string;
  parent: string;
  entries: DirEntry[];
  total?: number;
  truncated?: boolean;
};

export type Task = {
  id: string;
  session_id: string;
  type: string;
  args: Record<string, unknown>;
  status: "queued" | "sent" | "done" | "error" | string;
  result: string;
  error: string;
  created_by: string;
  created_at: number;
  sent_at: number;
  completed_at: number;
};

export type Event = { ts: number; actor: string; action: string; detail: string };

export type TerminalInfo = {
  epoch: number;
  base: number;
  next: number;
  exited: boolean;
  exit_code: number;
  alive: boolean;
  shell: string;
  cols: number;
  rows: number;
  wanted: boolean;
};

export type TerminalStreamFrame = TerminalInfo & { start: number; data: string };

export type McpHealth = {
  ok: boolean;
  service: string;
  version: string;
  tools: number;
  tool_names?: string[];
};

export type McpBundle = {
  service: string;
  version: string;
  transport: string;
  url: string;
  c2_url: string;
  configs: { http: unknown; opencode: unknown; stdio_docker: unknown };
  notes: string[];
};

export type BuildRequest = {
  name: string;
  endpoints: Endpoint[];
  sleep: number;
  jitter: number;
  kill_date: number;
  tls_verify: boolean;
  hidden_console: boolean;
  password?: string;
};

type LoginResponse = { token: string; user: string; expires_in: number };

const TOKEN_KEY = "rc2.token";
const USER_KEY = "rc2.user";

export const loadToken = () => localStorage.getItem(TOKEN_KEY) ?? "";
export const saveToken = (token: string) => localStorage.setItem(TOKEN_KEY, token);
export const clearToken = () => localStorage.removeItem(TOKEN_KEY);
export const loadUser = () => localStorage.getItem(USER_KEY) ?? "";
export const saveUser = (user: string) => localStorage.setItem(USER_KEY, user);
export const clearUser = () => localStorage.removeItem(USER_KEY);

async function req<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = loadToken();
  const headers: Record<string, string> = {
    "content-type": "application/json",
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
  };
  if (init.headers) Object.assign(headers, init.headers as Record<string, string>);

  const res = await fetch(path, { ...init, headers });
  const text = await res.text();
  let body: unknown = text;
  try {
    body = JSON.parse(text);
  } catch {
    /* keep raw */
  }
  if (!res.ok) {
    const msg =
      typeof body === "object" && body !== null && "error" in body
        ? String((body as { error: unknown }).error)
        : `${res.status} ${res.statusText}`;
    throw new Error(msg);
  }
  return body as T;
}

export const api = {
  login: (username: string, password: string) =>
    req<LoginResponse>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),

  sessions: () => req<{ sessions: Session[]; count: number }>("/api/sessions"),
  session: (sid: string) => req<{ session: Session }>(`/api/sessions/${sid}`),
  patchSession: (sid: string, patch: Partial<Pick<Session, "sleep" | "jitter" | "alive" | "note">>) =>
    req<{ session: Session; agent_killed: boolean; restarted: boolean }>(
      `/api/sessions/${sid}`,
      {
        method: "PATCH",
        body: JSON.stringify(patch),
      },
    ),
  deleteSession: (sid: string) =>
    req<{ ok: boolean; self_destruct: boolean; delivered: boolean }>(
      `/api/sessions/${sid}`,
      { method: "DELETE" },
    ),

  tasks: (sid: string, limit = 300) =>
    req<{ tasks: Task[] }>(`/api/tasks?session_id=${encodeURIComponent(sid)}&limit=${limit}`),
  queueTask: (sid: string, type: string, args: Record<string, unknown>) =>
    req<{ task: Task }>(`/api/sessions/${sid}/tasks`, {
      method: "POST",
      body: JSON.stringify({ type, args }),
    }),

  terminalOpen: (sid: string, shell: string, cols: number, rows: number) =>
    req<{ ok: boolean; terminal: TerminalInfo }>(`/api/sessions/${sid}/terminal`, {
      method: "POST",
      body: JSON.stringify({ action: "open", shell, cols, rows }),
    }),
  terminalInput: (sid: string, data: string) =>
    req<{ ok: boolean }>(`/api/sessions/${sid}/terminal`, {
      method: "POST",
      body: JSON.stringify({ action: "input", data }),
    }),
  terminalResize: (sid: string, cols: number, rows: number) =>
    req<{ ok: boolean }>(`/api/sessions/${sid}/terminal`, {
      method: "POST",
      body: JSON.stringify({ action: "resize", cols, rows }),
    }),
  terminalClose: (sid: string) =>
    req<{ ok: boolean }>(`/api/sessions/${sid}/terminal`, {
      method: "POST",
      body: JSON.stringify({ action: "close" }),
    }),
  terminalStream: (sid: string, from: number, epoch: number, waitMs: number, signal?: AbortSignal) =>
    req<TerminalStreamFrame>(
      `/api/sessions/${sid}/terminal/stream?from=${from}&epoch=${epoch}&wait_ms=${waitMs}`,
      { signal },
    ),
  pushTool: (sid: string, tool: string, path?: string) =>
    req<{ ok: boolean; push: PushResult }>(`/api/sessions/${sid}/push-tool`, {
      method: "POST",
      body: JSON.stringify(path ? { tool, path } : { tool }),
    }),

  listeners: () => req<{ listeners: Listener[] }>("/api/listeners"),
  createListener: (body: {
    name: string;
    kind: "tls" | "tcp";
    bind_host: string;
    bind_port: number;
    callback_host: string;
    autostart: boolean;
  }) =>
    req<{ listener: Listener; warning?: string }>("/api/listeners", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  startListener: (id: string) =>
    req<{ listener: Listener }>(`/api/listeners/${id}/start`, { method: "POST" }),
  stopListener: (id: string) =>
    req<{ listener: Listener }>(`/api/listeners/${id}/stop`, { method: "POST" }),
  deleteListener: (id: string) =>
    req<{ ok: boolean }>(`/api/listeners/${id}`, { method: "DELETE" }),

  payloads: () => req<{ payloads: Payload[]; template: boolean }>("/api/payloads"),
  tools: () => req<{ tools: ToolEntry[]; dir: string }>("/api/tools"),
  buildPayload: (body: BuildRequest) =>
    req<{ payload: Payload }>("/api/payloads", { method: "POST", body: JSON.stringify(body) }),
  deletePayload: (id: string) =>
    req<{ ok: boolean }>(`/api/payloads/${id}`, { method: "DELETE" }),
  verifyPayloadPassword: (id: string, password: string) =>
    req<{ ok: boolean }>(`/api/payloads/${id}/verify`, {
      method: "POST",
      body: JSON.stringify({ password }),
    }),

  events: (limit = 200) => req<{ events: Event[] }>(`/api/events?limit=${limit}`),

  // Same-origin nginx proxy to the MCP /health endpoint; no token needed there.
  mcpHealth: () => req<McpHealth>("/mcp-health"),
  // Authenticated: the bundle carries the core's MCP API key for stdio use.
  mcpBundle: () => req<McpBundle>("/api/mcp/bundle"),
};

// The download route is authenticated, so it is fetched with the bearer token
// and handed to the browser as a blob instead of a bare link.
export async function downloadPayload(p: Payload): Promise<void> {
  const res = await fetch(p.download, {
    headers: { Authorization: `Bearer ${loadToken()}` },
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || `${res.status} ${res.statusText}`);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = p.filename || `${p.tag}.exe`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export async function awaitTask(
  sid: string,
  id: string,
  timeoutMs = 180000,
): Promise<Task> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const { tasks } = await api.tasks(sid, 500);
    const t = tasks.find((x) => x.id === id);
    if (t && (t.status === "done" || t.status === "error")) return t;
    if (Date.now() > deadline) throw new Error(`task ${id} timed out`);
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
}

export async function queueAndWait(
  sid: string,
  type: string,
  args: Record<string, unknown>,
  timeoutMs = 180000,
): Promise<Task> {
  const r = await api.queueTask(sid, type, args);
  return awaitTask(sid, r.task.id, timeoutMs);
}
