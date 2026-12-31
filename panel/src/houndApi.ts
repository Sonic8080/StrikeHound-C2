import { loadToken } from "./api";

// ---- HOUND GRAPH API types (mirror core/src/hound/hound_api.cpp output) ----

export type ClientState = "ACTIVE" | "OFFLINE" | "NOT REGISTERED" | "UNKNOWN";

export type BloodHoundProvider = {
  connected: boolean;
  name: string;
  product_edition?: string;
  server_version?: string;
  url?: string;
  error?: string;
};

export type HoundImport = {
  id: string;
  job_id: number;
  filename: string;
  source_type: string;
  sha256: string;
  status: "running" | "done" | "error" | string;
  error: string;
  actor: string;
  size_bytes: number;
  files_total: number;
  files_ok: number;
  objects_count: number;
  edges_count: number;
  findings_count: number;
  started_at: number;
  finished_at: number;
  started_time: string;
  finished_time: string;
};

export type HoundStatus = {
  data_source: string;
  provider: BloodHoundProvider;
  loaded: boolean;
  last_import: HoundImport | null;
  last_updated: number;
  last_updated_time: string;
  sha256: string;
  objects: number;
  edges: number;
  findings: number;
  computers: number;
  domains: number;
  objects_by_kind: Record<string, number>;
};

export type HoundNode = {
  id: string;
  kind: string;
  name: string;
  label: string;
  short_name: string;
  sam: string;
  domain: string;
  host_key: string;
  highvalue: boolean;
  client_status?: ClientState;
  client_online?: boolean;
};

export type HoundEdge = {
  src: string;
  dst: string;
  rel: string;
  category: string;
  props: Record<string, unknown>;
};

export type HoundGraphData = {
  nodes: HoundNode[];
  edges: HoundEdge[];
  truncated: boolean;
  node_count: number;
  edge_count: number;
  total_objects: number;
  total_edges: number;
  computer_count: number;
  center: string | null;
  depth: number;
  generated_at: number;
};

export type HoundSummary = {
  id: string;
  kind: string;
  name: string;
  label: string;
  display_name?: string;
  sam?: string;
  domain?: string;
  host_key?: string;
  highvalue: boolean;
  client_status?: ClientState;
};

export type HoundObject = {
  id: string;
  kind: string;
  name: string;
  label: string;
  short_name: string;
  sam: string;
  domain: string;
  host_key: string;
  description: string;
  highvalue: boolean;
  enabled: boolean | null;
  props: Record<string, unknown>;
  first_seen: number;
  last_seen: number;
  client_status?: ClientState;
  client_online?: boolean;
};

export type HoundRelEdge = HoundEdge & {
  direction?: "in" | "out";
  other?: HoundSummary;
  explanation?: string;
  from?: HoundSummary;
  to?: HoundSummary;
};

export type HoundSessionInfo = {
  sid: string;
  hostname: string;
  host_key: string;
  username: string;
  domain: string;
  os: string;
  arch: string;
  integrity: string;
  ips: string[];
  transport: string;
  pid: number;
  sleep: number;
  jitter: number;
  alive: boolean;
  online: boolean;
  first_seen: number;
  last_seen: number;
  last_seen_time: string;
  note: string;
  status?: string;
};

export type HoundClientInfo = {
  status: ClientState;
  registered: boolean;
  online: boolean;
  host_key: string;
  reason: string;
  last_seen: number;
  last_seen_time: string;
  session: HoundSessionInfo | null;
};

export type HoundFinding = {
  id: string;
  kind: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low" | "info" | string;
  subject_id: string;
  subject_name: string;
  subject_kind: string;
  summary: string;
  explanation: string;
  evidence: Record<string, unknown>;
  created_at: number;
};

export type HoundObjectDetail = {
  object: HoundObject;
  client: HoundClientInfo | null;
  client_status: ClientState | null;
  groups: HoundSummary[];
  members: HoundSummary[];
  sessions: { computer: HoundSummary; user: HoundSummary; rel: string }[];
  control: {
    direction: "in" | "out" | string;
    rel: string;
    other: HoundSummary;
    props: Record<string, unknown>;
  }[];
  relationships: {
    outbound: HoundRelEdge[];
    inbound: HoundRelEdge[];
    outbound_total: number;
    inbound_total: number;
    truncated: boolean;
  };
  findings: HoundFinding[];
  summary: string;
  generated_at: number;
};

export type HoundPathStep = HoundRelEdge & {
  from: HoundSummary;
  to: HoundSummary;
  explanation: string;
};

export type HoundPath = {
  hops: number;
  score: number;
  target_id: string;
  target_name: string;
  target_kind: string;
  node_ids: string[];
  nodes: HoundSummary[];
  edges: HoundPathStep[];
  narrative: string[];
};

export type HoundPathResult = {
  source: HoundSummary;
  target: HoundSummary | null;
  to_highvalue: boolean;
  max_depth: number;
  count: number;
  paths: HoundPath[];
  message?: string;
};

export type HoundFindingList = {
  findings: HoundFinding[];
  total: number;
  limit: number;
  offset: number;
  counts_by_severity: Record<string, number>;
};

export type HoundStats = {
  objects: number;
  edges: number;
  findings: number;
  objects_by_kind: Record<string, number>;
  edges_by_category: Record<string, number>;
  top_relationships: { rel: string; count: number }[];
  findings_by_severity: Record<string, number>;
  domains: HoundSummary[];
  last_import: HoundImport | null;
  last_updated: number;
  last_updated_time: string;
  import_count: number;
  data_source: string;
};

export type HoundClientRow = HoundObject & {
  client: HoundClientInfo;
  client_status: ClientState;
};

export type HoundClientsReport = {
  clients: HoundClientRow[];
  total: number;
  counts: Record<ClientState, number>;
  unmatched_sessions: HoundSessionInfo[];
  unmatched_count: number;
  generated_at: number;
  generated_time: string;
  heartbeat_window_ms: number;
  limit: number;
  offset: number;
};

export type HoundAuditEntry = {
  id: number;
  ts: number;
  time: string;
  actor: string;
  tool: string;
  args: unknown;
  args_hash: string;
  decision: string;
  reason: string;
  approval_id: string;
};

export type HoundApproval = {
  id: string;
  tool: string;
  args: Record<string, unknown>;
  args_hash: string;
  status: string;
  requested_at: number;
  requested_time: string;
  expires_at: number;
  expires_time: string;
  decided_at: number;
  decided_by: string;
  reason: string;
  consumed_at: number;
};

export type HoundPolicy = {
  tool: string;
  title: string;
  description: string;
  enabled: boolean;
  approval_required: boolean;
  updated_at: number;
};

export type HoundAuthorizeResult = {
  decision: "allow" | "denied" | "approval_required" | "approval_pending" | string;
  status?: string;
  approval_id?: string;
  tool?: string;
  args_hash?: string;
  reason?: string;
  message?: string;
  expires_time?: string;
  approval_required?: boolean;
};

export type HoundClearResult = {
  ok: boolean;
  source: string;
  cleared: {
    graph: boolean;
    import_history: boolean;
    data_quality_history?: boolean;
    c2_imports: boolean;
  };
};

export type HoundSearchResult = {
  objects: HoundObject[];
  total: number;
  limit: number;
  offset: number;
};

function qs(params: Record<string, string | number | boolean | undefined | null>): string {
  const parts: string[] = [];
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "") continue;
    parts.push(`${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`);
  }
  return parts.length ? `?${parts.join("&")}` : "";
}

async function hreq<T>(path: string, init: RequestInit = {}, jsonBody = true): Promise<T> {
  const token = loadToken();
  const headers: Record<string, string> = {
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
  };
  if (jsonBody && init.body !== undefined) headers["content-type"] = "application/json";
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

export const hound = {
  status: () => hreq<HoundStatus>("/api/hound/status"),
  stats: () => hreq<HoundStats>("/api/hound/stats"),
  imports: (limit = 30) =>
    hreq<{ imports: HoundImport[]; count: number }>(`/api/hound/imports${qs({ limit })}`),

  // Single SharpHound .zip archive as a raw request body. The core parses the
  // archive locally into c2.db and returns once the import is complete.
  importZip: (file: File) =>
    hreq<{ import: HoundImport; ok: boolean; warnings?: string[] }>(
      `/api/hound/imports${qs({ filename: file.name })}`,
      { method: "POST", body: file },
      false,
    ),

  // Operator-initiated wipe: local AD graph data and C2 import history rows.
  // JWT-only on the core.
  clearData: () =>
    hreq<HoundClearResult>("/api/hound/data/clear", { method: "POST", body: "{}" }),

  graph: (params: {
    kinds?: string;
    limit?: number;
    domain?: string;
    q?: string;
    center?: string;
    depth?: number;
  }) => hreq<HoundGraphData>(`/api/hound/graph${qs(params)}`),

  objects: (params: {
    q?: string;
    kind?: string;
    domain?: string;
    highvalue?: boolean;
    limit?: number;
    offset?: number;
  }) => hreq<HoundSearchResult>(`/api/hound/objects${qs(params)}`),

  object: (id: string) =>
    hreq<HoundObjectDetail>(`/api/hound/objects/${encodeURIComponent(id)}`),

  relationships: (
    id: string,
    params: { direction?: string; rel?: string; limit?: number; offset?: number },
  ) =>
    hreq<{
      id: string;
      direction: string;
      rel: string;
      total: number;
      limit: number;
      offset: number;
      edges: HoundRelEdge[];
    }>(`/api/hound/objects/${encodeURIComponent(id)}/relationships${qs(params)}`),

  path: (body: { source: string; target?: string; max_depth?: number; limit?: number }) =>
    hreq<HoundPathResult>("/api/hound/path", { method: "POST", body: JSON.stringify(body) }),

  findings: (params: {
    severity?: string;
    kind?: string;
    subject_id?: string;
    limit?: number;
    offset?: number;
  }) => hreq<HoundFindingList>(`/api/hound/findings${qs(params)}`),

  clients: (params: { status?: string; q?: string; limit?: number; offset?: number }) =>
    hreq<HoundClientsReport>(`/api/hound/clients${qs(params)}`),

  audit: (params: { limit?: number; tool?: string; decision?: string }) =>
    hreq<{ entries: HoundAuditEntry[]; count: number; limit: number }>(
      `/api/hound/audit${qs(params)}`,
    ),

  approvals: (status = "", limit = 100) =>
    hreq<{ approvals: HoundApproval[]; count: number; status: string }>(
      `/api/hound/approvals${qs({ status, limit })}`,
    ),

  decideApproval: (id: string, approve: boolean, reason = "") =>
    hreq<{ approval: HoundApproval }>(`/api/hound/approvals/${encodeURIComponent(id)}/decide`, {
      method: "POST",
      body: JSON.stringify({ approve, reason }),
    }),

  policy: () =>
    hreq<{ policy: HoundPolicy[]; tools: number }>("/api/hound/mcp/policy"),

  updatePolicy: (
    tool: string,
    patch: { enabled?: boolean; approval_required?: boolean },
  ) =>
    hreq<{ policy: HoundPolicy }>(`/api/hound/mcp/policy/${encodeURIComponent(tool)}`, {
      method: "PATCH",
      body: JSON.stringify(patch),
    }),

  authorize: (tool: string, args: Record<string, unknown>, approval_id?: string) =>
    hreq<HoundAuthorizeResult>("/api/hound/mcp/authorize", {
      method: "POST",
      body: JSON.stringify({ tool, args, ...(approval_id ? { approval_id } : {}) }),
    }),
};
