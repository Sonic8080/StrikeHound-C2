#include "hound_api.hpp"

#include <algorithm>
#include <cctype>
#include <deque>
#include <unordered_map>
#include <unordered_set>

#include "auth.hpp"
#include "crypto.hpp"
#include "hound_analysis.hpp"
#include "hound_ingest.hpp"
#include "hound_registry.hpp"
#include "hound_util.hpp"
#include "util.hpp"

namespace rc::hound {

using json = nlohmann::json;

namespace {

constexpr int64_t kApprovalTtlMs = 10 * 60 * 1000;
constexpr size_t kMaxGraphNodes = 25000;
constexpr size_t kMaxGraphEdges = 100000;

void json_out(httplib::Response& res, const json& j, int status = 200) {
  res.status = status;
  res.set_content(j.dump(), "application/json; charset=utf-8");
}

void err_out(httplib::Response& res, int status, const std::string& msg) {
  json_out(res, {{"error", msg}}, status);
}

bool parse_body(const httplib::Request& req, httplib::Response& res, json& out) {
  try {
    out = json::parse(req.body.empty() ? "{}" : req.body);
    if (!out.is_object()) {
      err_out(res, 400, "json object expected");
      return false;
    }
    return true;
  } catch (...) {
    err_out(res, 400, "invalid json body");
    return false;
  }
}

std::string bearer(const httplib::Request& req) {
  const std::string h = req.get_header_value("Authorization");
  if (h.rfind("Bearer ", 0) == 0) return h.substr(7);
  return {};
}

std::string str_param(const httplib::Request& req, const char* name) {
  return req.has_param(name) ? req.get_param_value(name) : std::string();
}

int int_param(const httplib::Request& req, const char* name, int def, int lo, int hi) {
  if (!req.has_param(name)) return def;
  try {
    return std::clamp(std::stoi(req.get_param_value(name)), lo, hi);
  } catch (...) {
    return def;
  }
}

// Same credential model as operator_auth, plus a JWT-only mode for operator
// decisions (approvals, policy changes) that the MCP API key must never make.
bool hound_auth(const Config& cfg, const httplib::Request& req, httplib::Response& res,
                std::string& actor, bool require_jwt = false) {
  if (!require_jwt) {
    const std::string key = req.get_header_value("X-API-Key");
    if (!cfg.api_key.empty() && !key.empty() && const_time_eq(key, cfg.api_key)) {
      actor = "mcp";
      return true;
    }
  }
  const std::string token = bearer(req);
  if (!token.empty()) {
    if (auto claims = verify_token(cfg, token)) {
      actor = claims->sub;
      return true;
    }
  }
  err_out(res, 401, require_jwt ? "operator login required" : "unauthorized");
  return false;
}

template <typename Fn>
void guarded(httplib::Response& res, Fn&& fn) {
  try {
    fn();
  } catch (const ApiError& e) {
    err_out(res, e.status, e.what());
  } catch (const std::exception& e) {
    err_out(res, 500, std::string("internal error: ") + e.what());
  }
}

std::string url_decode(const std::string& in) {
  std::string out;
  out.reserve(in.size());
  auto hexval = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  for (size_t i = 0; i < in.size(); ++i) {
    if (in[i] == '%' && i + 2 < in.size()) {
      const int hi = hexval(in[i + 1]);
      const int lo = hexval(in[i + 2]);
      if (hi >= 0 && lo >= 0) {
        out.push_back(static_cast<char>((hi << 4) | lo));
        i += 2;
        continue;
      }
    }
    out.push_back(in[i]);
  }
  return out;
}

std::string canon_kind(const std::string& raw) {
  const std::string k = to_lower(trim(raw));
  if (k.empty()) return "";
  if (k == "user" || k == "users") return "User";
  if (k == "computer" || k == "computers") return "Computer";
  if (k == "group" || k == "groups") return "Group";
  if (k == "gpo" || k == "gpos") return "GPO";
  if (k == "ou" || k == "ous" || k == "organizationalunit" || k == "organizationalunits") return "OU";
  if (k == "domain" || k == "domains") return "Domain";
  if (k == "container" || k == "containers") return "Container";
  if (k == "localgroup" || k == "localgroups" || k == "adlocalgroup") return "LocalGroup";
  if (k == "aiaca") return "AIACA";
  if (k == "rootca") return "RootCA";
  if (k == "enterpriseca") return "EnterpriseCA";
  if (k == "ntauthstore") return "NTAuthStore";
  if (k == "certtemplate") return "CertTemplate";
  if (k == "issuancepolicy") return "IssuancePolicy";
  if (k == "base") return "Base";
  return trim(raw);
}

std::unordered_set<std::string> parse_kinds(const std::string& csv) {
  std::unordered_set<std::string> out;
  std::string cur;
  for (size_t i = 0; i <= csv.size(); ++i) {
    if (i == csv.size() || csv[i] == ',') {
      const std::string k = canon_kind(cur);
      if (!k.empty()) out.insert(k);
      cur.clear();
    } else {
      cur.push_back(csv[i]);
    }
  }
  return out;
}

int kind_rank(const std::string& k) {
  if (k == "Domain") return 0;
  if (k == "Group") return 1;
  if (k == "Computer") return 2;
  if (k == "User") return 3;
  if (k == "OU") return 4;
  if (k == "GPO") return 5;
  if (k == "Container") return 6;
  if (k == "LocalGroup") return 7;
  return 8;
}

json node_summary(const HObject& o) {
  return {{"id", o.id},
          {"kind", o.kind},
          {"name", o.name},
          {"label", short_label(o.kind, o.display_name, o.name, o.domain)},
          {"display_name", o.display_name},
          {"sam", o.sam},
          {"domain", o.domain},
          {"host_key", o.host_key},
          {"highvalue", o.highvalue != 0}};
}

json graph_node_json(const HObject& o) {
  return {{"id", o.id},
          {"kind", o.kind},
          {"name", o.name},
          {"label", o.display_name.empty() ? o.name : o.display_name},
          {"short_name", short_label(o.kind, o.display_name, o.name, o.domain)},
          {"sam", o.sam},
          {"domain", o.domain},
          {"host_key", o.host_key},
          {"highvalue", o.highvalue != 0}};
}

std::string resolve_id_in(const std::vector<HObject>& objects, const std::string& key) {
  const std::string k = trim(key);
  if (k.empty()) return "";
  for (const auto& o : objects) {
    if (o.id == k) return o.id;
  }
  const std::string kl = to_lower(k);
  for (const auto& o : objects) {
    if (to_lower(o.id) == kl) return o.id;
  }
  const std::string ku = to_upper(k);
  auto best = [](std::vector<const HObject*>& v) -> std::string {
    std::sort(v.begin(), v.end(), [](const HObject* a, const HObject* b) {
      if (a->highvalue != b->highvalue) return a->highvalue > b->highvalue;
      const int ra = kind_rank(a->kind), rb = kind_rank(b->kind);
      if (ra != rb) return ra < rb;
      return a->id < b->id;
    });
    return v.empty() ? std::string() : v.front()->id;
  };
  std::vector<const HObject*> exact;
  for (const auto& o : objects) {
    if (o.name == ku || to_upper(o.sam) == ku || to_upper(o.display_name) == ku ||
        (!o.host_key.empty() && o.host_key == kl)) {
      exact.push_back(&o);
    }
  }
  if (!exact.empty()) return best(exact);
  std::vector<const HObject*> loose;
  for (const auto& o : objects) {
    if (to_lower(o.name).find(kl) != std::string::npos ||
        to_lower(o.sam).find(kl) != std::string::npos || to_lower(o.display_name).find(kl) != std::string::npos) {
      loose.push_back(&o);
    }
  }
  if (loose.size() == 1) return loose.front()->id;
  std::vector<const HObject*> strong;
  for (auto* o : loose) {
    if (to_lower(o->sam) == kl || (!o->host_key.empty() && o->host_key == kl)) strong.push_back(o);
  }
  if (strong.size() == 1) return strong.front()->id;
  return "";
}

std::vector<GraphPath> paths_to_high_value(const std::vector<HObject>& objects,
                                           const std::vector<HEdge>& edges, const std::string& source,
                                           int max_depth, int max_paths) {
  std::unordered_map<std::string, size_t> idx;
  idx.reserve(objects.size() * 2 + 1);
  for (size_t i = 0; i < objects.size(); ++i) idx.emplace(objects[i].id, i);
  auto sit = idx.find(source);
  if (sit == idx.end()) return {};
  std::vector<std::vector<size_t>> adj(objects.size());
  for (size_t i = 0; i < edges.size(); ++i) {
    if (!edge_traversable(edges[i].rel)) continue;
    auto s = idx.find(edges[i].src);
    auto d = idx.find(edges[i].dst);
    if (s == idx.end() || d == idx.end()) continue;
    adj[s->second].push_back(i);
  }
  std::vector<int> dist(objects.size(), -1);
  std::deque<size_t> q;
  dist[sit->second] = 0;
  q.push_back(sit->second);
  size_t expanded = 0;
  while (!q.empty() && expanded < 400000) {
    const size_t u = q.front();
    q.pop_front();
    ++expanded;
    if (dist[u] >= max_depth) continue;
    for (const size_t ei : adj[u]) {
      const size_t v = idx[edges[ei].dst];
      if (dist[v] != -1) continue;
      dist[v] = dist[u] + 1;
      q.push_back(v);
    }
  }
  struct Cand {
    const HObject* o;
    int d;
  };
  std::vector<Cand> cands;
  for (size_t i = 0; i < objects.size(); ++i) {
    if (objects[i].id == source) continue;
    if (!(objects[i].highvalue || objects[i].kind == "Domain")) continue;
    if (dist[i] >= 1 && dist[i] <= max_depth) cands.push_back(Cand{&objects[i], dist[i]});
  }
  std::sort(cands.begin(), cands.end(), [](const Cand& a, const Cand& b) {
    if (a.d != b.d) return a.d < b.d;
    const int ra = kind_rank(a.o->kind), rb = kind_rank(b.o->kind);
    if (ra != rb) return ra < rb;
    return a.o->name < b.o->name;
  });
  std::vector<Cand> chosen;
  std::unordered_map<std::string, int> per_kind;
  for (const auto& c : cands) {
    if (per_kind[c.o->kind] >= 2) continue;
    chosen.push_back(c);
    per_kind[c.o->kind]++;
    if (chosen.size() >= 6) break;
  }
  std::vector<GraphPath> all;
  for (const auto& c : chosen) {
    auto ps = find_paths(objects, edges, source, c.o->id, c.d, 3);
    for (auto& p : ps) all.push_back(std::move(p));
  }
  std::sort(all.begin(), all.end(), [](const GraphPath& a, const GraphPath& b) {
    if (a.hops != b.hops) return a.hops < b.hops;
    if (a.score != b.score) return a.score < b.score;
    if (a.target_name != b.target_name) return a.target_name < b.target_name;
    return a.node_ids < b.node_ids;
  });
  if (all.size() > static_cast<size_t>(max_paths)) all.resize(static_cast<size_t>(max_paths));
  return all;
}

std::string clean_filename(const std::string& raw, const std::string& def) {
  std::string s = trim(raw);
  const auto slash = s.find_last_of("/\\");
  if (slash != std::string::npos) s = s.substr(slash + 1);
  if (s.empty()) s = def;
  if (s.size() > 180) s.resize(180);
  for (char& c : s) {
    if (static_cast<unsigned char>(c) < 0x20) c = '_';
  }
  return s;
}

bool decode_b64_flexible(std::string in, std::string& out) {
  std::string clean;
  clean.reserve(in.size());
  for (const char c : in) {
    if (c == ' ' || c == '\n' || c == '\r' || c == '\t') continue;
    clean.push_back(c);
  }
  while (clean.size() % 4 != 0) clean.push_back('=');
  return base64_decode(clean, out);
}

bool edge_less(const HEdge& a, const HEdge& b) {
  if (a.category != b.category) return a.category < b.category;
  if (a.rel != b.rel) return a.rel < b.rel;
  if (a.src != b.src) return a.src < b.src;
  return a.dst < b.dst;
}

// Bounded read of the local AD graph. Fails closed when the stored snapshot
// exceeds the C2 read bound instead of returning a partial graph.
HGraph load_snapshot(HoundStore& store) {
  HGraph g = store.load_graph();
  if (g.objects.size() > kMaxGraphNodes) {
    throw ApiError(413, "AD graph exceeds the C2 read bound of " + std::to_string(kMaxGraphNodes) +
                            " objects; refusing to return a partial graph");
  }
  if (g.edges.size() > kMaxGraphEdges) {
    throw ApiError(413, "AD graph exceeds the C2 read bound of " + std::to_string(kMaxGraphEdges) +
                            " relationships; refusing to return a partial graph");
  }
  std::sort(g.objects.begin(), g.objects.end(), [](const HObject& a, const HObject& b) {
    if (a.highvalue != b.highvalue) return a.highvalue > b.highvalue;
    if (a.name != b.name) return a.name < b.name;
    return a.id < b.id;
  });
  std::sort(g.edges.begin(), g.edges.end(), edge_less);
  return g;
}

std::vector<HObject> load_computers(HoundStore& store) {
  HGraph g = load_snapshot(store);
  std::vector<HObject> out;
  for (auto& o : g.objects) {
    if (o.kind == "Computer") out.push_back(std::move(o));
  }
  return out;
}

}  // namespace

HoundService::HoundService(const Config& cfg, Store& c2)
    : cfg_(cfg), c2_(c2), store_(cfg.db_path) {}

void HoundService::init() { store_.init(); }

// ---------------------------------------------------------------------------
// SharpHound ZIP ingest (parsed locally, stored in c2.db)
// ---------------------------------------------------------------------------

json HoundService::import_blob(const std::string& filename, const std::string& bytes,
                               const std::string& actor) {
  if (bytes.empty()) throw ApiError(400, "empty upload");
  std::lock_guard<std::mutex> lk(import_mu_);

  const std::string fn = clean_filename(filename, "upload.zip");
  const std::string sha = sha256_hex(bytes);
  HImport imp;
  imp.id = "imp_" + random_bytes_hex(8);
  imp.filename = fn;
  imp.source_type = "zip";
  imp.sha256 = sha;
  imp.status = "running";
  imp.actor = actor;
  imp.size_bytes = static_cast<int64_t>(bytes.size());
  imp.started_at = now_ms();

  auto fail = [&](int status, const std::string& msg) {
    imp.status = "error";
    imp.error = msg;
    imp.finished_at = now_ms();
    try {
      store_.record_import(imp);
    } catch (...) {
      // Recording the failure must never mask the parse error.
    }
    throw ApiError(status, msg);
  };

  HoundIngest parsed;
  try {
    parsed = ingest_sharphound_zip(bytes, imp.started_at);
  } catch (const std::exception& e) {
    fail(400, std::string("SharpHound ingest failed: ") + e.what());
  }

  for (auto& o : parsed.objects) o.import_id = imp.id;
  const auto derived = compute_findings(parsed.objects, parsed.edges, imp.started_at);
  try {
    store_.replace_graph(parsed.objects, parsed.edges);
  } catch (const std::exception& e) {
    fail(500, std::string("graph store failed: ") + e.what());
  }

  imp.status = "done";
  imp.files_total = parsed.files_total;
  imp.files_ok = parsed.files_ok;
  imp.objects_count = static_cast<int>(parsed.objects.size());
  imp.edges_count = static_cast<int>(parsed.edges.size());
  imp.findings_count = static_cast<int>(derived.size());
  imp.finished_at = now_ms();
  store_.record_import(imp);

  json out = import_to_json(imp);
  out["warnings"] = parsed.warnings;
  out["objects"] = imp.objects_count;
  out["edges"] = imp.edges_count;
  out["findings"] = imp.findings_count;
  return out;
}

json HoundService::list_imports(int limit) {
  limit = std::clamp(limit, 1, 200);
  json arr = json::array();
  for (const auto& i : store_.list_imports(limit)) arr.push_back(import_to_json(i));
  return {{"imports", arr}, {"count", arr.size()}};
}

json HoundService::clear_data(const std::string& actor) {
  std::lock_guard<std::mutex> lk(import_mu_);
  store_.clear_graph();
  store_.clear_imports();
  const std::string args = "{}";
  store_.add_audit(actor, "delete_data", args, sha256_hex(args), "cleared",
                   "operator deleted the local AD graph and import history", "");
  return {{"ok", true},
          {"source", "SharpHound (local)"},
          {"cleared",
           {{"graph", true},
            {"import_history", true},
            {"c2_imports", true}}}};
}

json HoundService::status() {
  const HGraph g = load_snapshot(store_);
  const int64_t now = now_ms();
  const auto derived = compute_findings(g.objects, g.edges, now);

  json by_kind = json::object();
  int64_t computers = 0, domains = 0;
  for (const auto& o : g.objects) {
    const int64_t cur = by_kind.contains(o.kind) && by_kind[o.kind].is_number()
                            ? by_kind[o.kind].get<int64_t>()
                            : 0;
    by_kind[o.kind] = cur + 1;
    if (o.kind == "Computer") ++computers;
    if (o.kind == "Domain") ++domains;
  }

  json last = nullptr;
  int64_t last_at = 0;
  std::string last_sha;
  const auto imps = store_.list_imports(1);
  if (!imps.empty()) last = import_to_json(imps.front());
  // last_updated/sha256 describe the newest successful ingest, not a failed
  // or still-running attempt that sits at the top of the import history.
  for (const auto& im : store_.list_imports(200)) {
    if (im.status == "done" && im.finished_at > 0) {
      last_at = im.finished_at;
      last_sha = im.sha256;
      break;
    }
  }

  return {{"data_source", "SharpHound (local)"},
          {"loaded", !g.objects.empty()},
          {"last_import", last},
          {"last_updated", last_at},
          {"last_updated_time", iso_time(last_at)},
          {"sha256", last_sha},
          {"objects", g.objects.size()},
          {"edges", g.edges.size()},
          {"findings", derived.size()},
          {"computers", computers},
          {"domains", domains},
          {"objects_by_kind", by_kind},
          {"provider",
           {{"name", "Local SharpHound store"},
            {"connected", true},
            {"url", ""},
            {"server_version", ""},
            {"product_edition", "C2 embedded"}}}};
}

// ---------------------------------------------------------------------------
// Live graph queries
// ---------------------------------------------------------------------------

json HoundService::graph(const std::string& kinds_csv, int limit, const std::string& domain,
                         const std::string& q, const std::string& center, int depth) {
  limit = std::clamp(limit, 1, 4000);
  depth = std::clamp(depth, 1, 4);

  const HGraph snap = load_snapshot(store_);
  const std::vector<HObject>& objects = snap.objects;
  const std::vector<HEdge>& edges = snap.edges;

  std::unordered_map<std::string, const HObject*> by_id;
  by_id.reserve(objects.size() * 2 + 1);
  for (const auto& o : objects) by_id.emplace(o.id, &o);

  const auto kinds = parse_kinds(kinds_csv);
  const std::string dom = to_upper(trim(domain));
  const std::string ql = to_lower(trim(q));
  auto passes = [&](const HObject& o) {
    if (!kinds.empty() && !kinds.count(o.kind)) return false;
    if (!dom.empty()) {
      if (o.domain != dom && !(o.kind == "Domain" && o.name == dom)) return false;
    }
    if (!ql.empty()) {
      const std::string hay =
          to_lower(o.name + " " + o.display_name + " " + o.sam + " " + o.id + " " + o.host_key);
      if (hay.find(ql) == std::string::npos) return false;
    }
    return true;
  };

  std::vector<const HObject*> picked;
  bool truncated = false;
  std::string center_id;

  if (!trim(center).empty()) {
    center_id = resolve_id_in(objects, center);
    if (center_id.empty()) throw ApiError(404, "center object not found: " + center);
    std::unordered_map<std::string, std::vector<std::string>> adj;
    adj.reserve(edges.size());
    for (const auto& e : edges) {
      adj[e.src].push_back(e.dst);
      adj[e.dst].push_back(e.src);
    }
    std::unordered_set<std::string> seen;
    std::vector<std::pair<std::string, int>> queue;
    queue.push_back({center_id, 0});
    seen.insert(center_id);
    size_t qi = 0;
    while (qi < queue.size()) {
      const std::string cur = queue[qi].first;
      const int d = queue[qi].second;
      ++qi;
      auto it = by_id.find(cur);
      if (it == by_id.end()) continue;
      if (cur != center_id && !passes(*it->second)) continue;
      if (picked.size() >= static_cast<size_t>(limit)) {
        truncated = true;
        break;
      }
      picked.push_back(it->second);
      if (d >= depth) continue;
      auto ait = adj.find(cur);
      if (ait == adj.end()) continue;
      std::vector<std::string> nbrs = ait->second;
      std::sort(nbrs.begin(), nbrs.end());
      nbrs.erase(std::unique(nbrs.begin(), nbrs.end()), nbrs.end());
      for (const auto& n : nbrs) {
        if (seen.insert(n).second) queue.push_back({n, d + 1});
      }
    }
  } else {
    for (const auto& o : objects) {
      if (passes(o)) picked.push_back(&o);
    }
    std::sort(picked.begin(), picked.end(), [](const HObject* a, const HObject* b) {
      if (a->highvalue != b->highvalue) return a->highvalue > b->highvalue;
      const int ra = kind_rank(a->kind), rb = kind_rank(b->kind);
      if (ra != rb) return ra < rb;
      return a->name < b->name;
    });
    if (picked.size() > static_cast<size_t>(limit)) {
      picked.resize(static_cast<size_t>(limit));
      truncated = true;
    }
  }

  std::unordered_set<std::string> ids;
  ids.reserve(picked.size() * 2 + 1);
  for (auto* o : picked) ids.insert(o->id);

  const auto sessions = c2_.list_sessions();
  const int64_t now = now_ms();
  json nodes = json::array();
  size_t computer_count = 0;
  for (auto* o : picked) {
    json j = graph_node_json(*o);
    if (o->kind == "Computer") {
      const ClientStatus cs = match_client(*o, sessions, now);
      j["client_status"] = cs.status;
      j["client_online"] = cs.online;
      ++computer_count;
    }
    nodes.push_back(std::move(j));
  }

  json ej = json::array();
  for (const auto& e : edges) {
    if (ids.count(e.src) && ids.count(e.dst)) ej.push_back(edge_to_json(e));
  }

  return {{"nodes", nodes},
          {"edges", ej},
          {"truncated", truncated},
          {"node_count", nodes.size()},
          {"edge_count", ej.size()},
          {"total_objects", objects.size()},
          {"total_edges", edges.size()},
          {"computer_count", computer_count},
          {"center", center_id.empty() ? json(nullptr) : json(center_id)},
          {"depth", depth},
          {"generated_at", now}};
}

json HoundService::search(const ObjectFilter& f) {
  ObjectFilter ff = f;
  ff.limit = std::clamp(ff.limit, 1, 500);
  ff.offset = std::max(ff.offset, 0);
  if (!ff.kind.empty()) ff.kind = canon_kind(ff.kind);
  ff.domain = to_upper(trim(ff.domain));
  const std::string ql = to_lower(trim(ff.q));

  const HGraph snap = load_snapshot(store_);
  std::vector<const HObject*> rows;
  for (const auto& o : snap.objects) {
    if (!ff.kind.empty() && o.kind != ff.kind) continue;
    if (!ff.domain.empty() && o.domain != ff.domain) continue;
    if (ff.highvalue_only && !o.highvalue) continue;
    if (!ql.empty()) {
      const std::string hay = to_lower(o.name + " " + o.display_name + " " + o.sam + " " + o.id +
                                      " " + o.description + " " + o.host_key + " " + o.props);
      if (hay.find(ql) == std::string::npos) continue;
    }
    rows.push_back(&o);
  }
  std::sort(rows.begin(), rows.end(), [](const HObject* a, const HObject* b) {
    if (a->highvalue != b->highvalue) return a->highvalue > b->highvalue;
    const int ra = kind_rank(a->kind), rb = kind_rank(b->kind);
    if (ra != rb) return ra < rb;
    if (a->name != b->name) return a->name < b->name;
    return a->id < b->id;
  });

  const auto sessions = c2_.list_sessions();
  const int64_t now = now_ms();
  json arr = json::array();
  for (int i = ff.offset; i < static_cast<int>(rows.size()) &&
                          static_cast<int>(arr.size()) < ff.limit;
       ++i) {
    const HObject& o = *rows[static_cast<size_t>(i)];
    json j = object_to_json(o);
    if (o.kind == "Computer") {
      const ClientStatus cs = match_client(o, sessions, now);
      j["client_status"] = cs.status;
      j["client_online"] = cs.online;
    }
    arr.push_back(std::move(j));
  }
  return {{"objects", arr}, {"total", rows.size()}, {"limit", ff.limit}, {"offset", ff.offset}};
}

json HoundService::object_detail(const std::string& id) {
  const HGraph snap = load_snapshot(store_);
  auto find_obj = [&](const std::string& key) -> const HObject* {
    for (const auto& o : snap.objects) {
      if (o.id == key) return &o;
    }
    return nullptr;
  };
  const HObject* op = find_obj(id);
  if (!op) {
    const std::string rid = resolve_id_in(snap.objects, id);
    if (!rid.empty()) op = find_obj(rid);
  }
  if (!op) throw ApiError(404, "object not found: " + id);
  const HObject& o = *op;
  const std::string oid = o.id;
  const int64_t now = now_ms();
  const auto sessions = c2_.list_sessions();

  json res = object_to_json(o);
  json client = nullptr;
  std::string client_status;
  if (o.kind == "Computer") {
    const ClientStatus cs = match_client(o, sessions, now);
    client = client_status_to_json(cs);
    client_status = cs.status;
    res["client_status"] = cs.status;
    res["client_online"] = cs.online;
  }

  constexpr size_t kEdgeCap = 1500;
  std::vector<HEdge> out_all, in_all;
  for (const auto& e : snap.edges) {
    if (e.src == oid) out_all.push_back(e);
    if (e.dst == oid) in_all.push_back(e);
  }
  std::sort(out_all.begin(), out_all.end(), edge_less);
  std::sort(in_all.begin(), in_all.end(), edge_less);
  const int64_t out_total = static_cast<int64_t>(out_all.size());
  const int64_t in_total = static_cast<int64_t>(in_all.size());
  if (out_all.size() > kEdgeCap) out_all.resize(kEdgeCap);
  if (in_all.size() > kEdgeCap) in_all.resize(kEdgeCap);

  std::unordered_map<std::string, const HObject*> omap;
  omap.reserve(snap.objects.size() * 2 + 1);
  for (const auto& x : snap.objects) omap.emplace(x.id, &x);

  std::unordered_map<std::string, std::string> status_cache;
  auto other_json = [&](const std::string& other_id) -> json {
    auto it = omap.find(other_id);
    if (it == omap.end()) {
      return json{{"id", other_id}, {"kind", ""}, {"name", other_id}, {"label", other_id}};
    }
    json j = node_summary(*it->second);
    if (it->second->kind == "Computer") {
      auto cit = status_cache.find(other_id);
      if (cit == status_cache.end()) {
        cit = status_cache.emplace(other_id, match_client(*it->second, sessions, now).status).first;
      }
      j["client_status"] = cit->second;
    }
    return j;
  };

  json outbound = json::array();
  json inbound = json::array();
  json groups = json::array();
  json members = json::array();
  json sessions_list = json::array();
  json control = json::array();

  for (const auto& e : out_all) {
    json ej = edge_to_json(e);
    ej["direction"] = "out";
    ej["other"] = other_json(e.dst);
    ej["explanation"] = edge_explanation(e.rel);
    if (e.rel == "MemberOf") groups.push_back(other_json(e.dst));
    if (e.rel == "HasSession") {
      sessions_list.push_back({{"computer", node_summary(o)}, {"user", other_json(e.dst)}, {"rel", e.rel}});
    }
    if (e.rel == "AdminTo" || e.rel == "CanRDP" || e.rel == "CanPSRemote" || e.rel == "ExecuteDCOM" ||
        e.rel == "DCSync" || is_acl_edge(e.rel)) {
      control.push_back({{"direction", "out"}, {"rel", e.rel}, {"other", other_json(e.dst)}, {"props", ej["props"]}});
    }
    outbound.push_back(std::move(ej));
  }
  for (const auto& e : in_all) {
    json ej = edge_to_json(e);
    ej["direction"] = "in";
    ej["other"] = other_json(e.src);
    ej["explanation"] = edge_explanation(e.rel);
    if (e.rel == "MemberOf" && o.kind == "Group") members.push_back(other_json(e.src));
    if (e.rel == "HasSession") {
      sessions_list.push_back({{"computer", other_json(e.src)}, {"user", node_summary(o)}, {"rel", e.rel}});
    }
    if (e.rel == "AdminTo" || e.rel == "CanRDP" || e.rel == "CanPSRemote" || e.rel == "ExecuteDCOM" ||
        e.rel == "DCSync" || is_acl_edge(e.rel)) {
      control.push_back({{"direction", "in"}, {"rel", e.rel}, {"other", other_json(e.src)}, {"props", ej["props"]}});
    }
    inbound.push_back(std::move(ej));
  }

  json fnd = json::array();
  for (const auto& f : compute_findings(snap.objects, snap.edges, now)) {
    if (f.subject_id == oid) fnd.push_back(finding_to_json(f));
  }

  const std::string label = short_label(o.kind, o.display_name, o.name, o.domain);
  std::string summary = o.kind + " " + label;
  if (!client_status.empty()) summary += " — client " + client_status;
  summary += " — " + std::to_string(out_total) + " outbound / " + std::to_string(in_total) +
             " inbound relationships";
  if (!fnd.empty()) summary += ", " + std::to_string(fnd.size()) + " finding(s)";

  json rel = {{"outbound", outbound},
              {"inbound", inbound},
              {"outbound_total", out_total},
              {"inbound_total", in_total},
              {"truncated", out_total > static_cast<int64_t>(out_all.size()) ||
                                in_total > static_cast<int64_t>(in_all.size())}};

  return {{"object", res},
          {"client", client},
          {"client_status", client_status.empty() ? json(nullptr) : json(client_status)},
          {"groups", groups},
          {"members", members},
          {"sessions", sessions_list},
          {"control", control},
          {"relationships", rel},
          {"findings", fnd},
          {"summary", summary},
          {"generated_at", now}};
}

json HoundService::relationships(const std::string& id, const std::string& direction,
                                 const std::string& rel, int limit, int offset) {
  const HGraph snap = load_snapshot(store_);
  auto find_obj = [&](const std::string& key) -> const HObject* {
    for (const auto& o : snap.objects) {
      if (o.id == key) return &o;
    }
    return nullptr;
  };
  const HObject* op = find_obj(id);
  if (!op) {
    const std::string rid = resolve_id_in(snap.objects, id);
    if (!rid.empty()) op = find_obj(rid);
  }
  if (!op) throw ApiError(404, "object not found: " + id);
  const std::string oid = op->id;

  std::string dir = to_lower(trim(direction));
  if (dir.empty() || dir == "both") dir = "all";
  if (dir != "in" && dir != "out" && dir != "all") {
    throw ApiError(400, "direction must be in, out or all");
  }
  limit = std::clamp(limit, 1, 1000);
  offset = std::max(offset, 0);
  const std::string relf = trim(rel);

  std::vector<HEdge> edges;
  for (const auto& e : snap.edges) {
    if (dir == "out" && e.src != oid) continue;
    if (dir == "in" && e.dst != oid) continue;
    if (dir == "all" && e.src != oid && e.dst != oid) continue;
    if (!relf.empty() && e.rel != relf) continue;
    edges.push_back(e);
  }
  std::sort(edges.begin(), edges.end(), edge_less);
  const int64_t total = static_cast<int64_t>(edges.size());

  std::unordered_map<std::string, const HObject*> omap;
  omap.reserve(snap.objects.size() * 2 + 1);
  for (const auto& x : snap.objects) omap.emplace(x.id, &x);
  const auto sessions = c2_.list_sessions();
  const int64_t now = now_ms();

  json arr = json::array();
  for (int i = offset; i < static_cast<int>(edges.size()) &&
                       static_cast<int>(arr.size()) < limit;
       ++i) {
    const HEdge& e = edges[static_cast<size_t>(i)];
    const bool outbound = e.src == oid;
    const std::string other_id = outbound ? e.dst : e.src;
    auto it = omap.find(other_id);
    json other = it == omap.end()
                     ? json{{"id", other_id}, {"kind", ""}, {"name", other_id}, {"label", other_id}}
                     : node_summary(*it->second);
    if (it != omap.end() && it->second->kind == "Computer") {
      other["client_status"] = match_client(*it->second, sessions, now).status;
    }
    json ej = edge_to_json(e);
    ej["direction"] = outbound ? "out" : "in";
    ej["other"] = std::move(other);
    ej["explanation"] = edge_explanation(e.rel);
    arr.push_back(std::move(ej));
  }
  return {{"id", oid},
          {"direction", dir},
          {"rel", relf},
          {"total", total},
          {"limit", limit},
          {"offset", offset},
          {"edges", arr}};
}

json HoundService::path(const std::string& source, const std::string& target, int max_depth,
                        int limit) {
  max_depth = std::clamp(max_depth, 1, 12);
  limit = std::clamp(limit, 1, 12);
  if (trim(source).empty()) throw ApiError(400, "source is required");

  const HGraph snap = load_snapshot(store_);
  const std::vector<HObject>& objects = snap.objects;
  const std::vector<HEdge>& edges = snap.edges;
  if (objects.empty()) throw ApiError(404, "graph is empty; import a SharpHound ZIP archive first");

  const std::string src_id = resolve_id_in(objects, source);
  if (src_id.empty()) throw ApiError(404, "source object not found or ambiguous: " + source);

  std::unordered_map<std::string, const HObject*> by_id;
  by_id.reserve(objects.size() * 2 + 1);
  for (const auto& o : objects) by_id.emplace(o.id, &o);

  auto summary_of = [&](const std::string& oid) -> json {
    auto it = by_id.find(oid);
    if (it == by_id.end()) return json{{"id", oid}, {"kind", ""}, {"name", oid}, {"label", oid}};
    return node_summary(*it->second);
  };

  const bool multi = trim(target).empty();
  std::string tgt_id;
  std::vector<GraphPath> paths;
  if (!multi) {
    tgt_id = resolve_id_in(objects, target);
    if (tgt_id.empty()) throw ApiError(404, "target object not found or ambiguous: " + target);
    paths = find_paths(objects, edges, src_id, tgt_id, max_depth, limit);
  } else {
    paths = paths_to_high_value(objects, edges, src_id, max_depth, limit);
  }

  json arr = json::array();
  for (const auto& p : paths) {
    json nodes = json::array();
    for (const auto& nid : p.node_ids) nodes.push_back(summary_of(nid));
    json pe = json::array();
    for (const auto& e : p.edges) {
      json ej = edge_to_json(e);
      ej["from"] = summary_of(e.src);
      ej["to"] = summary_of(e.dst);
      ej["explanation"] = edge_explanation(e.rel);
      pe.push_back(std::move(ej));
    }
    arr.push_back({{"hops", p.hops},
                   {"score", p.score},
                   {"target_id", p.target_id},
                   {"target_name", p.target_name},
                   {"target_kind", p.target_kind},
                   {"node_ids", p.node_ids},
                   {"nodes", nodes},
                   {"edges", pe},
                   {"narrative", p.narrative}});
  }

  json res = {{"source", summary_of(src_id)},
              {"target", multi ? json(nullptr) : summary_of(tgt_id)},
              {"to_highvalue", multi},
              {"max_depth", max_depth},
              {"count", arr.size()},
              {"paths", arr}};
  if (arr.empty()) {
    res["message"] = multi
                         ? "no traversable path from the source to a high-value target within max_depth"
                         : "no traversable path between source and target within max_depth";
  }
  return res;
}

json HoundService::findings(const std::string& severity, const std::string& kind,
                            const std::string& subject_id, int limit, int offset) {
  limit = std::clamp(limit, 1, 500);
  offset = std::max(offset, 0);
  const std::string sev = to_lower(trim(severity));
  if (!sev.empty() && sev != "critical" && sev != "high" && sev != "medium" && sev != "low" &&
      sev != "info") {
    throw ApiError(400, "severity must be critical, high, medium, low or info");
  }
  const std::string kindf = trim(kind);
  const std::string subj = trim(subject_id);

  const HGraph snap = load_snapshot(store_);
  const auto all = compute_findings(snap.objects, snap.edges, now_ms());
  json counts = json::object();
  for (const auto& f : all) {
    const int64_t cur = counts.contains(f.severity) && counts[f.severity].is_number()
                            ? counts[f.severity].get<int64_t>()
                            : 0;
    counts[f.severity] = cur + 1;
  }
  std::vector<const HFinding*> matched;
  for (const auto& f : all) {
    if (!sev.empty() && f.severity != sev) continue;
    if (!kindf.empty() && f.kind != kindf) continue;
    if (!subj.empty() && f.subject_id != subj) continue;
    matched.push_back(&f);
  }
  json arr = json::array();
  for (int i = offset; i < static_cast<int>(matched.size()) &&
                       static_cast<int>(arr.size()) < limit;
       ++i) {
    arr.push_back(finding_to_json(*matched[static_cast<size_t>(i)]));
  }
  return {{"findings", arr},
          {"total", matched.size()},
          {"limit", limit},
          {"offset", offset},
          {"counts_by_severity", counts}};
}

json HoundService::stats() {
  const HGraph snap = load_snapshot(store_);
  const auto derived = compute_findings(snap.objects, snap.edges, now_ms());

  json by_kind = json::object();
  for (const auto& o : snap.objects) {
    const int64_t cur = by_kind.contains(o.kind) && by_kind[o.kind].is_number()
                            ? by_kind[o.kind].get<int64_t>()
                            : 0;
    by_kind[o.kind] = cur + 1;
  }
  json by_category = json::object();
  std::unordered_map<std::string, int64_t> rel_counts;
  for (const auto& e : snap.edges) {
    const int64_t cur_cat = by_category.contains(e.category) && by_category[e.category].is_number()
                                ? by_category[e.category].get<int64_t>()
                                : 0;
    by_category[e.category] = cur_cat + 1;
    rel_counts[e.rel]++;
  }
  std::vector<std::pair<std::string, int64_t>> rels(rel_counts.begin(), rel_counts.end());
  std::sort(rels.begin(), rels.end(), [](const auto& a, const auto& b) {
    if (a.second != b.second) return a.second > b.second;
    return a.first < b.first;
  });
  json top_rels = json::array();
  for (size_t i = 0; i < rels.size() && i < 30; ++i) {
    top_rels.push_back({{"rel", rels[i].first}, {"count", rels[i].second}});
  }
  json by_sev = json::object();
  for (const auto& f : derived) {
    const int64_t cur = by_sev.contains(f.severity) && by_sev[f.severity].is_number()
                            ? by_sev[f.severity].get<int64_t>()
                            : 0;
    by_sev[f.severity] = cur + 1;
  }
  std::vector<const HObject*> doms;
  for (const auto& o : snap.objects) {
    if (o.kind == "Domain") doms.push_back(&o);
  }
  std::sort(doms.begin(), doms.end(), [](const HObject* a, const HObject* b) {
    if (a->highvalue != b->highvalue) return a->highvalue > b->highvalue;
    if (a->name != b->name) return a->name < b->name;
    return a->id < b->id;
  });
  json domains = json::array();
  for (size_t i = 0; i < doms.size() && i < 100; ++i) domains.push_back(node_summary(*doms[i]));

  json last = nullptr;
  int64_t last_at = 0;
  const auto imps = store_.list_imports(200);
  const int import_count = static_cast<int>(imps.size());
  if (!imps.empty()) {
    last = import_to_json(imps.front());
    last_at = imps.front().finished_at;
  }
  return {{"objects", snap.objects.size()},
          {"edges", snap.edges.size()},
          {"findings", derived.size()},
          {"objects_by_kind", by_kind},
          {"edges_by_category", by_category},
          {"top_relationships", top_rels},
          {"findings_by_severity", by_sev},
          {"domains", domains},
          {"last_import", last},
          {"last_updated", last_at},
          {"last_updated_time", iso_time(last_at)},
          {"import_count", import_count},
          {"data_source", "SharpHound (local)"}};
}

json HoundService::clients(const std::string& status_filter, const std::string& q, int limit,
                           int offset) {
  std::string sf = to_upper(trim(status_filter));
  if (!sf.empty() && sf != "ACTIVE" && sf != "OFFLINE" && sf != "NOT REGISTERED" && sf != "UNKNOWN") {
    throw ApiError(400, "status must be ACTIVE, OFFLINE, NOT REGISTERED or UNKNOWN");
  }
  const auto computers = load_computers(store_);
  const auto sessions = c2_.list_sessions();
  const int lim = std::clamp(limit, 1, 5000);
  const int off = std::max(offset, 0);
  int64_t total = 0;
  json rep = build_clients_report(computers, sessions, now_ms(), sf, q, lim, off, &total);
  rep["limit"] = lim;
  rep["offset"] = off;
  return rep;
}

// ---------------------------------------------------------------------------
// MCP integration layer: policy, approval flow, audit
// ---------------------------------------------------------------------------

json HoundService::authorize(const std::string& actor, const std::string& tool,
                             const json& args, const std::string& approval_id) {
  const int64_t now = now_ms();
  store_.expire_approvals(now);

  json argsobj = args.is_object() ? args : json::object();
  argsobj.erase("approval_id");
  const std::string args_s = argsobj.dump();
  const std::string hash = sha256_hex(args_s);
  const std::string tool_name = trim(tool);

  auto denied = [&](const std::string& status, const std::string& reason, const std::string& audit_reason) {
    store_.add_audit(actor, tool_name, args_s, hash, "denied", audit_reason, approval_id);
    return json{{"decision", "denied"},
                {"status", status},
                {"tool", tool_name},
                {"args_hash", hash},
                {"reason", reason}};
  };

  if (tool_name.empty()) return denied("invalid", "tool name is required", "missing tool name");

  auto pol = store_.get_policy(tool_name);
  if (!pol) return denied("unknown_tool", "unknown HOUND tool: " + tool_name, "unknown tool");
  if (!pol->enabled) {
    return denied("disabled", "tool is disabled by operator policy", "tool disabled by policy");
  }
  if (!pol->approval_required) {
    store_.add_audit(actor, tool_name, args_s, hash, "allowed", "policy allows without approval", approval_id);
    return json{{"decision", "allow"},
                {"tool", tool_name},
                {"args_hash", hash},
                {"approval_required", false}};
  }

  if (approval_id.empty()) {
    const HApproval ap =
        store_.create_or_reuse_approval(tool_name, args_s, hash, now, now + kApprovalTtlMs);
    const bool reused = ap.requested_at < now;
    store_.add_audit(actor, tool_name, args_s, hash, "pending_approval",
                     reused ? "identical request is already waiting for operator approval"
                            : "sensitive tool requires operator approval",
                     ap.id);
    return json{{"decision", "approval_required"},
                {"status", "pending"},
                {"approval_id", ap.id},
                {"tool", tool_name},
                {"args_hash", hash},
                {"reused", reused},
                {"requested_at", ap.requested_at},
                {"expires_at", ap.expires_at},
                {"expires_time", iso_time(ap.expires_at)},
                {"message",
                 "Operator approval is required. Ask the operator to approve this request in the HOUND "
                 "GRAPH tab, then repeat the identical tool call with approval_id=\"" +
                     ap.id + "\"."}};
  }

  auto ap = store_.get_approval(approval_id);
  if (!ap) return denied("invalid_approval", "approval not found: " + approval_id, "approval not found");
  if (ap->tool != tool_name || ap->args_hash != hash) {
    return denied("mismatch", "approval does not match this tool call's tool and arguments",
                  "approval tool/args mismatch");
  }
  if (ap->status == "pending") {
    if (ap->expires_at <= now) {
      store_.expire_approvals(now);
      return denied("expired", "approval request has expired", "approval expired");
    }
    store_.add_audit(actor, tool_name, args_s, hash, "approval_pending",
                     "operator has not decided yet", ap->id);
    return json{{"decision", "approval_pending"},
                {"status", "pending"},
                {"approval_id", ap->id},
                {"tool", tool_name},
                {"expires_at", ap->expires_at},
                {"expires_time", iso_time(ap->expires_at)},
                {"message", "The operator has not decided this approval request yet. Wait for the decision and then repeat the call with the same approval_id."}};
  }
  if (ap->status == "denied") {
    return denied("denied", "operator denied the request" + (ap->reason.empty() ? "" : ": " + ap->reason),
                  "operator denied request");
  }
  if (ap->status == "consumed") {
    return denied("consumed", "approval has already been used", "approval already consumed");
  }
  if (ap->status == "expired" || ap->expires_at <= now) {
    store_.expire_approvals(now);
    return denied("expired", "approval has expired", "approval expired");
  }
  if (ap->status == "approved") {
    if (!store_.consume_approval(ap->id, now)) {
      return denied("consumed", "approval could not be consumed (expired or already used)",
                    "approval consume failed");
    }
    store_.add_audit(actor, tool_name, args_s, hash, "allowed",
                     "operator approval " + ap->id + " consumed", ap->id);
    return json{{"decision", "allow"},
                {"tool", tool_name},
                {"args_hash", hash},
                {"approval_id", ap->id},
                {"approval_required", true}};
  }
  return denied("denied", "approval is not in an allowable state", "approval state " + ap->status);
}

json HoundService::list_policy() {
  json arr = json::array();
  for (const auto& p : store_.list_policy()) arr.push_back(policy_to_json(p));
  return {{"policy", arr}, {"tools", arr.size()}};
}

json HoundService::update_policy(const std::string& tool, std::optional<bool> enabled,
                                 std::optional<bool> approval_required, const std::string& actor) {
  const std::string name = trim(tool);
  if (!enabled && !approval_required) {
    throw ApiError(400, "enabled or approval_required is required");
  }
  if (!store_.get_policy(name)) throw ApiError(404, "unknown tool: " + name);
  store_.update_policy(name, enabled, approval_required);
  json change = json::object();
  if (enabled) change["enabled"] = *enabled;
  if (approval_required) change["approval_required"] = *approval_required;
  const std::string change_s = change.dump();
  store_.add_audit(actor, name, change_s, sha256_hex(change_s), "policy_updated",
                   "operator changed tool policy: " + change_s, "");
  auto updated = store_.get_policy(name);
  return {{"policy", updated ? policy_to_json(*updated) : json(nullptr)}};
}

json HoundService::list_approvals(const std::string& status, int limit) {
  limit = std::clamp(limit, 1, 200);
  store_.expire_approvals(now_ms());
  std::string st = to_lower(trim(status));
  if (!st.empty() && st != "pending" && st != "approved" && st != "denied" && st != "expired" &&
      st != "consumed") {
    throw ApiError(400, "status must be pending, approved, denied, expired or consumed");
  }
  json arr = json::array();
  for (const auto& a : store_.list_approvals(st, limit)) arr.push_back(approval_to_json(a));
  return {{"approvals", arr}, {"count", arr.size()}, {"status", st}};
}

json HoundService::decide_approval(const std::string& id, bool approve, const std::string& actor,
                                   const std::string& reason) {
  const int64_t now = now_ms();
  store_.expire_approvals(now);
  auto ap = store_.get_approval(id);
  if (!ap) throw ApiError(404, "approval not found: " + id);
  if (ap->status != "pending") {
    throw ApiError(409, "approval is already " + ap->status + " and cannot be decided");
  }
  const std::string why = trim(reason);
  if (!store_.decide_approval(id, approve, actor, why, now)) {
    throw ApiError(409, "approval could not be decided (it may have just expired)");
  }
  const std::string note =
      approve ? (why.empty() ? "operator approved request" : "operator approved: " + why)
              : (why.empty() ? "operator rejected request" : "operator rejected: " + why);
  store_.add_audit(actor, ap->tool, ap->args, ap->args_hash, approve ? "approved" : "rejected", note,
                   id);
  auto updated = store_.get_approval(id);
  return {{"approval", updated ? approval_to_json(*updated) : json(nullptr)}};
}

json HoundService::list_audit(int limit, const std::string& tool, const std::string& decision) {
  limit = std::clamp(limit, 1, 500);
  const auto rows = store_.list_audit(limit, trim(tool), to_lower(trim(decision)));
  return {{"entries", rows}, {"count", rows.size()}, {"limit", limit}};
}

// ---------------------------------------------------------------------------
// HTTP routes
// ---------------------------------------------------------------------------

void register_hound_routes(httplib::Server& svr, const Config& cfg, HoundService& hound) {
  // ---- status / imports ----
  svr.Get("/api/hound/status", [&](const httplib::Request& req, httplib::Response& res) {
    std::string actor;
    if (!hound_auth(cfg, req, res, actor)) return;
    guarded(res, [&] { json_out(res, hound.status()); });
  });

  svr.Get("/api/hound/imports", [&](const httplib::Request& req, httplib::Response& res) {
    std::string actor;
    if (!hound_auth(cfg, req, res, actor)) return;
    guarded(res, [&] {
      json_out(res, hound.list_imports(int_param(req, "limit", 50, 1, 200)));
    });
  });

  svr.Post("/api/hound/imports", [&](const httplib::Request& req, httplib::Response& res) {
    std::string actor;
    if (!hound_auth(cfg, req, res, actor)) return;
    guarded(res, [&] {
      const std::string ctype = to_lower(req.get_header_value("Content-Type"));
      std::string filename = req.has_param("filename") ? req.get_param_value("filename")
                                                        : req.get_header_value("X-Filename");
      if (req.body.empty()) {
        err_out(res, 400, "empty upload body");
        return;
      }

      // JSON wrapper: {filename, content_base64} | {filename, content}
      if (ctype.find("json") != std::string::npos) {
        json b;
        bool wrapper = false;
        try {
          b = json::parse(req.body);
          if (b.is_object() && (b.contains("content_base64") || b.contains("files") || b.contains("content"))) {
            wrapper = true;
          }
        } catch (...) {
          wrapper = false;
        }
        if (wrapper) {
          if (filename.empty()) filename = jstr(b, "filename");
          if (b.contains("files")) {
            err_out(res, 400,
                    "SharpHound ZIP archives only; loose JSON files are not supported");
            return;
          }
          std::string data;
          if (b.contains("content_base64") && b["content_base64"].is_string()) {
            if (!decode_b64_flexible(b["content_base64"].get<std::string>(), data)) {
              err_out(res, 400, "invalid base64 in content_base64");
              return;
            }
          } else if (b.contains("content") && b["content"].is_string()) {
            data = b["content"].get<std::string>();
          } else {
            err_out(res, 400, "content_base64 (string) is required");
            return;
          }
          const json imp = hound.import_blob(filename.empty() ? "upload.zip" : filename, data, actor);
          json_out(res, {{"import", imp}, {"ok", true}});
          return;
        }
      }

      // Raw archive body with ?filename=... (or X-Filename header)
      if (filename.empty()) filename = "upload.zip";
      const json imp = hound.import_blob(filename, req.body, actor);
      json_out(res, {{"import", imp}, {"ok", true}});
    });
  });

  svr.Post("/api/hound/data/clear", [&](const httplib::Request& req, httplib::Response& res) {
    std::string actor;
    if (!hound_auth(cfg, req, res, actor, /*require_jwt=*/true)) return;
    guarded(res, [&] { json_out(res, hound.clear_data(actor)); });
  });

  // ---- graph / objects ----
  svr.Get("/api/hound/graph", [&](const httplib::Request& req, httplib::Response& res) {
    std::string actor;
    if (!hound_auth(cfg, req, res, actor)) return;
    guarded(res, [&] {
      json_out(res, hound.graph(str_param(req, "kinds"), int_param(req, "limit", 1500, 1, 4000),
                                str_param(req, "domain"), str_param(req, "q"),
                                str_param(req, "center"), int_param(req, "depth", 2, 1, 4)));
    });
  });

  svr.Get("/api/hound/objects", [&](const httplib::Request& req, httplib::Response& res) {
    std::string actor;
    if (!hound_auth(cfg, req, res, actor)) return;
    guarded(res, [&] {
      ObjectFilter f;
      f.q = str_param(req, "q");
      f.kind = str_param(req, "kind");
      f.domain = str_param(req, "domain");
      const std::string hv = to_lower(str_param(req, "highvalue"));
      f.highvalue_only = hv == "1" || hv == "true";
      f.limit = int_param(req, "limit", 25, 1, 500);
      f.offset = int_param(req, "offset", 0, 0, 100000000);
      json_out(res, hound.search(f));
    });
  });

  svr.Get(R"(/api/hound/objects/([^/]+)/relationships)",
          [&](const httplib::Request& req, httplib::Response& res) {
            std::string actor;
            if (!hound_auth(cfg, req, res, actor)) return;
            guarded(res, [&] {
              json_out(res, hound.relationships(url_decode(req.matches[1]), str_param(req, "direction"),
                                                str_param(req, "rel"),
                                                int_param(req, "limit", 200, 1, 1000),
                                                int_param(req, "offset", 0, 0, 100000000)));
            });
          });

  svr.Get(R"(/api/hound/objects/([^/]+))", [&](const httplib::Request& req, httplib::Response& res) {
    std::string actor;
    if (!hound_auth(cfg, req, res, actor)) return;
    guarded(res, [&] { json_out(res, hound.object_detail(url_decode(req.matches[1]))); });
  });

  svr.Post("/api/hound/path", [&](const httplib::Request& req, httplib::Response& res) {
    std::string actor;
    if (!hound_auth(cfg, req, res, actor)) return;
    json b;
    if (!parse_body(req, res, b)) return;
    guarded(res, [&] {
      const std::string source = jstr(b, "source");
      const std::string target = jstr(b, "target");
      const int max_depth = static_cast<int>(jint(b, "max_depth", 6));
      const int limit = static_cast<int>(jint(b, "limit", 5));
      json_out(res, hound.path(source, target, max_depth, limit));
    });
  });

  svr.Get("/api/hound/findings", [&](const httplib::Request& req, httplib::Response& res) {
    std::string actor;
    if (!hound_auth(cfg, req, res, actor)) return;
    guarded(res, [&] {
      json_out(res, hound.findings(str_param(req, "severity"), str_param(req, "kind"),
                                   str_param(req, "subject_id"),
                                   int_param(req, "limit", 100, 1, 500),
                                   int_param(req, "offset", 0, 0, 100000000)));
    });
  });

  svr.Get("/api/hound/stats", [&](const httplib::Request& req, httplib::Response& res) {
    std::string actor;
    if (!hound_auth(cfg, req, res, actor)) return;
    guarded(res, [&] { json_out(res, hound.stats()); });
  });

  svr.Get("/api/hound/clients", [&](const httplib::Request& req, httplib::Response& res) {
    std::string actor;
    if (!hound_auth(cfg, req, res, actor)) return;
    guarded(res, [&] {
      json_out(res, hound.clients(str_param(req, "status"), str_param(req, "q"),
                                  int_param(req, "limit", 500, 1, 5000),
                                  int_param(req, "offset", 0, 0, 100000000)));
    });
  });

  // ---- audit / approvals ----
  svr.Get("/api/hound/audit", [&](const httplib::Request& req, httplib::Response& res) {
    std::string actor;
    if (!hound_auth(cfg, req, res, actor)) return;
    guarded(res, [&] {
      json_out(res, hound.list_audit(int_param(req, "limit", 100, 1, 500), str_param(req, "tool"),
                                     str_param(req, "decision")));
    });
  });

  svr.Get("/api/hound/approvals", [&](const httplib::Request& req, httplib::Response& res) {
    std::string actor;
    if (!hound_auth(cfg, req, res, actor)) return;
    guarded(res, [&] {
      json_out(res, hound.list_approvals(str_param(req, "status"),
                                         int_param(req, "limit", 50, 1, 200)));
    });
  });

  svr.Post(R"(/api/hound/approvals/([^/]+)/decide)",
           [&](const httplib::Request& req, httplib::Response& res) {
             std::string actor;
             if (!hound_auth(cfg, req, res, actor, /*require_jwt=*/true)) return;
             json b;
             if (!parse_body(req, res, b)) return;
             const int ap = jbool_tri(b, "approve");
             if (ap < 0) {
               err_out(res, 400, "approve (boolean) is required");
               return;
             }
             guarded(res, [&] {
               json_out(res, hound.decide_approval(url_decode(req.matches[1]), ap == 1, actor,
                                                   jstr(b, "reason")));
             });
           });

  // ---- MCP policy / authorize ----
  svr.Get("/api/hound/mcp/policy", [&](const httplib::Request& req, httplib::Response& res) {
    std::string actor;
    if (!hound_auth(cfg, req, res, actor)) return;
    guarded(res, [&] { json_out(res, hound.list_policy()); });
  });

  svr.Patch(R"(/api/hound/mcp/policy/([^/]+))",
            [&](const httplib::Request& req, httplib::Response& res) {
              std::string actor;
              if (!hound_auth(cfg, req, res, actor, /*require_jwt=*/true)) return;
              json b;
              if (!parse_body(req, res, b)) return;
              std::optional<bool> enabled;
              std::optional<bool> approval_required;
              const int e = jbool_tri(b, "enabled");
              if (e >= 0) enabled = (e == 1);
              const int ar = jbool_tri(b, "approval_required");
              if (ar >= 0) approval_required = (ar == 1);
              guarded(res, [&] {
                json_out(res, hound.update_policy(url_decode(req.matches[1]), enabled,
                                                  approval_required, actor));
              });
            });

  svr.Post("/api/hound/mcp/authorize", [&](const httplib::Request& req, httplib::Response& res) {
    std::string actor;
    if (!hound_auth(cfg, req, res, actor)) return;
    json b;
    if (!parse_body(req, res, b)) return;
    guarded(res, [&] {
      json args = b.contains("args") ? b["args"] : json::object();
      const json out = hound.authorize(actor, jstr(b, "tool"), args, jstr(b, "approval_id"));
      const std::string decision = out.value("decision", "denied");
      const int status = decision == "allow" ? 200 : (decision == "denied" ? 403 : 200);
      json_out(res, out, status);
    });
  });
}

}  // namespace rc::hound
