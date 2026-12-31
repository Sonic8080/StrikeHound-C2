#include "hound_store.hpp"

#include <stdexcept>

#include "hound_util.hpp"
#include "util.hpp"

namespace rc::hound {

namespace {

class Stmt {
 public:
  Stmt(sqlite3* db, const std::string& sql) : db_(db) {
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &st_, nullptr) != SQLITE_OK) {
      throw std::runtime_error(std::string("hg sqlite prepare: ") + sqlite3_errmsg(db));
    }
  }
  ~Stmt() { sqlite3_finalize(st_); }
  Stmt(const Stmt&) = delete;
  Stmt& operator=(const Stmt&) = delete;

  Stmt& text(int i, const std::string& v) {
    sqlite3_bind_text(st_, i, v.c_str(), static_cast<int>(v.size()), SQLITE_TRANSIENT);
    return *this;
  }
  Stmt& num(int i, int64_t v) {
    sqlite3_bind_int64(st_, i, v);
    return *this;
  }
  Stmt& null(int i) {
    sqlite3_bind_null(st_, i);
    return *this;
  }
  bool step() {
    const int r = sqlite3_step(st_);
    if (r == SQLITE_ROW) return true;
    if (r == SQLITE_DONE) return false;
    throw std::runtime_error(std::string("hg sqlite step: ") + sqlite3_errmsg(db_));
  }
  void reset() {
    sqlite3_reset(st_);
    sqlite3_clear_bindings(st_);
  }
  sqlite3_stmt* get() const { return st_; }

 private:
  sqlite3* db_ = nullptr;
  sqlite3_stmt* st_ = nullptr;
};

std::string ctext(sqlite3_stmt* s, int i) {
  const auto* p = sqlite3_column_text(s, i);
  return p ? std::string(reinterpret_cast<const char*>(p), static_cast<size_t>(sqlite3_column_bytes(s, i)))
           : std::string();
}
int64_t ci64(sqlite3_stmt* s, int i) { return sqlite3_column_int64(s, i); }

constexpr const char* kSchema = R"SQL(
CREATE TABLE IF NOT EXISTS hg_objects (
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, display_name TEXT NOT NULL DEFAULT '',
  sam TEXT NOT NULL DEFAULT '', domain TEXT NOT NULL DEFAULT '', host_key TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '', props TEXT NOT NULL DEFAULT '{}',
  highvalue INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT -1,
  first_seen INTEGER NOT NULL DEFAULT 0, last_seen INTEGER NOT NULL DEFAULT 0,
  import_id TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS hg_edges (
  src TEXT NOT NULL, dst TEXT NOT NULL, rel TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT 'acl', props TEXT NOT NULL DEFAULT '{}',
  PRIMARY KEY (src, dst, rel)
);
CREATE INDEX IF NOT EXISTS idx_hg_edges_src ON hg_edges(src);
CREATE INDEX IF NOT EXISTS idx_hg_edges_dst ON hg_edges(dst);
CREATE TABLE IF NOT EXISTS hg_findings (
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL,
  subject_id TEXT NOT NULL, subject_name TEXT NOT NULL DEFAULT '', subject_kind TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '', explanation TEXT NOT NULL DEFAULT '', evidence TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS hg_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS hg_imports (
  id TEXT PRIMARY KEY, filename TEXT NOT NULL DEFAULT '', source_type TEXT NOT NULL DEFAULT '',
  sha256 TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'done', error TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT '', size_bytes INTEGER NOT NULL DEFAULT 0,
  files_total INTEGER NOT NULL DEFAULT 0, files_ok INTEGER NOT NULL DEFAULT 0,
  objects_count INTEGER NOT NULL DEFAULT 0, edges_count INTEGER NOT NULL DEFAULT 0,
  findings_count INTEGER NOT NULL DEFAULT 0, started_at INTEGER NOT NULL DEFAULT 0,
  finished_at INTEGER NOT NULL DEFAULT 0, job_id INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS hg_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL DEFAULT '',
  tool TEXT NOT NULL, args TEXT NOT NULL DEFAULT '', args_hash TEXT NOT NULL DEFAULT '',
  decision TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', approval_id TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_hg_audit_ts ON hg_audit(ts);
CREATE TABLE IF NOT EXISTS hg_approvals (
  id TEXT PRIMARY KEY, tool TEXT NOT NULL, args TEXT NOT NULL DEFAULT '', args_hash TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending', requested_at INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER NOT NULL DEFAULT 0, decided_at INTEGER NOT NULL DEFAULT 0,
  decided_by TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '',
  consumed_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_hg_approvals_status ON hg_approvals(status);
CREATE TABLE IF NOT EXISTS hg_tool_policy (
  tool TEXT PRIMARY KEY, title TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1, approval_required INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL DEFAULT 0
);
)SQL";

const char* kImportCols =
    "id, filename, source_type, sha256, status, error, actor, size_bytes, files_total, files_ok, "
    "objects_count, edges_count, findings_count, started_at, finished_at, job_id";
const char* kApprovalCols =
    "id, tool, args, args_hash, status, decided_by, reason, requested_at, expires_at, decided_at, "
    "consumed_at";
const char* kPolicyCols = "tool, title, description, enabled, approval_required, updated_at";

HImport import_from_row(sqlite3_stmt* s) {
  HImport i;
  i.id = ctext(s, 0);
  i.filename = ctext(s, 1);
  i.source_type = ctext(s, 2);
  i.sha256 = ctext(s, 3);
  i.status = ctext(s, 4);
  i.error = ctext(s, 5);
  i.actor = ctext(s, 6);
  i.size_bytes = ci64(s, 7);
  i.files_total = static_cast<int>(ci64(s, 8));
  i.files_ok = static_cast<int>(ci64(s, 9));
  i.objects_count = static_cast<int>(ci64(s, 10));
  i.edges_count = static_cast<int>(ci64(s, 11));
  i.findings_count = static_cast<int>(ci64(s, 12));
  i.started_at = ci64(s, 13);
  i.finished_at = ci64(s, 14);
  i.job_id = ci64(s, 15);
  return i;
}

HApproval approval_from_row(sqlite3_stmt* s) {
  HApproval a;
  a.id = ctext(s, 0);
  a.tool = ctext(s, 1);
  a.args = ctext(s, 2);
  a.args_hash = ctext(s, 3);
  a.status = ctext(s, 4);
  a.decided_by = ctext(s, 5);
  a.reason = ctext(s, 6);
  a.requested_at = ci64(s, 7);
  a.expires_at = ci64(s, 8);
  a.decided_at = ci64(s, 9);
  a.consumed_at = ci64(s, 10);
  return a;
}

HPolicy policy_from_row(sqlite3_stmt* s) {
  HPolicy p;
  p.tool = ctext(s, 0);
  p.title = ctext(s, 1);
  p.description = ctext(s, 2);
  p.enabled = ci64(s, 3) != 0;
  p.approval_required = ci64(s, 4) != 0;
  p.updated_at = ci64(s, 5);
  return p;
}

std::vector<HPolicy> default_policies() {
  return {
      {"graph_search", "Graph Search",
       "Search AD objects (users, computers, groups, GPOs, OUs, domains) by name, SAM account or SID.", true, false, 0},
      {"get_computer_information", "Get Computer Information",
       "Full profile for one AD computer: OS, client status, sessions, local admin rights, inbound control and findings.", true, false, 0},
      {"get_user_information", "Get User Information",
       "Full profile for one AD user: groups, admin rights, sessions, delegation, roast flags and findings.", true, false, 0},
      {"get_relationship_information", "Get Relationship Information",
       "List inbound/outbound BloodHound relationships for an object, or edges between a source and a target.", true, false, 0},
      {"graph_path_analysis", "Graph Path Analysis",
       "Find attack paths from a source object to a target or to high-value targets. Sensitive: approval required by default.", true, true, 0},
      {"get_client_status", "Get Client Status",
       "Match AD computers against HOUND Client sessions and report ACTIVE / OFFLINE / NOT REGISTERED / UNKNOWN.", true, false, 0},
      {"get_security_findings", "Get Security Findings",
       "Explainable BloodHound-style security findings (Kerberoasting, AS-REP, delegation, DCSync, admin paths). Sensitive: approval required by default.", true, true, 0},
      {"get_graph_statistics", "Get Graph Statistics",
       "Dataset summary: object and edge counts by kind/relationship, domains, finding counts and last import.", true, false, 0},
  };
}

}  // namespace

HoundStore::HoundStore(const std::string& path) {
  if (sqlite3_open(path.c_str(), &db_) != SQLITE_OK) {
    const std::string msg = db_ ? sqlite3_errmsg(db_) : "open failed";
    if (db_) sqlite3_close(db_);
    db_ = nullptr;
    throw std::runtime_error("hg sqlite open: " + msg);
  }
  sqlite3_busy_timeout(db_, 15000);
}

HoundStore::~HoundStore() {
  if (db_) sqlite3_close(db_);
}

void HoundStore::exec_locked(const std::string& sql) {
  char* err = nullptr;
  if (sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
    std::string msg = err ? err : "sqlite error";
    sqlite3_free(err);
    throw std::runtime_error("hg sqlite: " + msg);
  }
}

void HoundStore::ensure_import_job_column() {
  bool present = false;
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db_, "PRAGMA table_info(hg_imports)", -1, &st, nullptr) != SQLITE_OK) {
    throw std::runtime_error(std::string("hg sqlite prepare: ") + sqlite3_errmsg(db_));
  }
  while (sqlite3_step(st) == SQLITE_ROW) {
    const auto* p = sqlite3_column_text(st, 1);
    if (p && std::string(reinterpret_cast<const char*>(p)) == "job_id") {
      present = true;
      break;
    }
  }
  sqlite3_finalize(st);
  if (!present) exec_locked("ALTER TABLE hg_imports ADD COLUMN job_id INTEGER NOT NULL DEFAULT 0;");
}

void HoundStore::init() {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  exec_locked("PRAGMA journal_mode=WAL;");
  exec_locked("PRAGMA synchronous=NORMAL;");
  exec_locked(kSchema);
  ensure_import_job_column();
  seed_policy(default_policies());
}

HGraph HoundStore::load_graph() {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  HGraph g;
  {
    Stmt st(db_, "SELECT id, kind, name, display_name, sam, domain, host_key, description, props, "
                 "highvalue, enabled, first_seen, last_seen, import_id FROM hg_objects");
    while (st.step()) {
      HObject o;
      o.id = ctext(st.get(), 0);
      o.kind = ctext(st.get(), 1);
      o.name = ctext(st.get(), 2);
      o.display_name = ctext(st.get(), 3);
      o.sam = ctext(st.get(), 4);
      o.domain = ctext(st.get(), 5);
      o.host_key = ctext(st.get(), 6);
      o.description = ctext(st.get(), 7);
      o.props = ctext(st.get(), 8);
      o.highvalue = static_cast<int>(ci64(st.get(), 9));
      o.enabled = static_cast<int>(ci64(st.get(), 10));
      o.first_seen = ci64(st.get(), 11);
      o.last_seen = ci64(st.get(), 12);
      o.import_id = ctext(st.get(), 13);
      g.objects.push_back(std::move(o));
    }
  }
  {
    Stmt st(db_, "SELECT src, dst, rel, category, props FROM hg_edges");
    while (st.step()) {
      HEdge e;
      e.src = ctext(st.get(), 0);
      e.dst = ctext(st.get(), 1);
      e.rel = ctext(st.get(), 2);
      e.category = ctext(st.get(), 3);
      e.props = ctext(st.get(), 4);
      g.edges.push_back(std::move(e));
    }
  }
  return g;
}

void HoundStore::replace_graph(const std::vector<HObject>& objects,
                               const std::vector<HEdge>& edges) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  exec_locked("BEGIN IMMEDIATE;");
  try {
    exec_locked("DELETE FROM hg_objects; DELETE FROM hg_edges; DELETE FROM hg_findings;");
    {
      Stmt ob(db_, "INSERT OR REPLACE INTO hg_objects (id, kind, name, display_name, sam, domain, "
                   "host_key, description, props, highvalue, enabled, first_seen, last_seen, import_id) "
                   "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
      for (const auto& o : objects) {
        ob.reset();
        ob.text(1, o.id).text(2, o.kind).text(3, o.name).text(4, o.display_name).text(5, o.sam);
        ob.text(6, o.domain).text(7, o.host_key).text(8, o.description).text(9, o.props);
        ob.num(10, o.highvalue).num(11, o.enabled).num(12, o.first_seen).num(13, o.last_seen);
        ob.text(14, o.import_id);
        ob.step();
      }
    }
    {
      Stmt eb(db_, "INSERT OR REPLACE INTO hg_edges (src, dst, rel, category, props) VALUES (?,?,?,?,?)");
      for (const auto& e : edges) {
        eb.reset();
        eb.text(1, e.src).text(2, e.dst).text(3, e.rel).text(4, e.category).text(5, e.props);
        eb.step();
      }
    }
    exec_locked("COMMIT;");
  } catch (...) {
    try {
      exec_locked("ROLLBACK;");
    } catch (...) {
      // The original failure is the one worth propagating.
    }
    throw;
  }
}

void HoundStore::clear_graph() {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  exec_locked("DELETE FROM hg_objects; DELETE FROM hg_edges; DELETE FROM hg_findings;");
}

void HoundStore::record_import(const HImport& imp) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt st(db_, "INSERT OR REPLACE INTO hg_imports (id, filename, source_type, sha256, status, "
               "error, actor, size_bytes, files_total, files_ok, objects_count, edges_count, "
               "findings_count, started_at, finished_at, job_id) "
               "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
  st.text(1, imp.id).text(2, imp.filename).text(3, imp.source_type).text(4, imp.sha256);
  st.text(5, imp.status).text(6, imp.error).text(7, imp.actor).num(8, imp.size_bytes);
  st.num(9, imp.files_total).num(10, imp.files_ok).num(11, imp.objects_count);
  st.num(12, imp.edges_count).num(13, imp.findings_count).num(14, imp.started_at);
  st.num(15, imp.finished_at).num(16, imp.job_id);
  st.step();
}

void HoundStore::update_import_job(int64_t job_id, const std::string& status,
                                   const std::string& error, int files_total, int files_ok,
                                   int64_t finished_at) {
  if (job_id <= 0) return;
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt st(db_, "UPDATE hg_imports SET status = ?, error = ?, files_total = ?, files_ok = ?, "
               "finished_at = ? WHERE job_id = ? AND status = 'running'");
  st.text(1, status).text(2, error).num(3, files_total).num(4, files_ok);
  st.num(5, finished_at).num(6, job_id);
  st.step();
}

std::vector<HImport> HoundStore::list_imports(int limit) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  std::vector<HImport> out;
  Stmt st(db_, std::string("SELECT ") + kImportCols +
                   " FROM hg_imports ORDER BY started_at DESC, rowid DESC LIMIT ?");
  st.num(1, limit);
  while (st.step()) out.push_back(import_from_row(st.get()));
  return out;
}

void HoundStore::clear_imports() {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  exec_locked("DELETE FROM hg_imports;");
}

void HoundStore::set_meta(const std::string& key, const std::string& value) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt st(db_, "INSERT OR REPLACE INTO hg_meta (key, value) VALUES (?, ?)");
  st.text(1, key).text(2, value);
  st.step();
}

std::string HoundStore::get_meta(const std::string& key, const std::string& def) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  return get_meta_locked(key, def);
}

std::string HoundStore::get_meta_locked(const std::string& key, const std::string& def) {
  Stmt st(db_, "SELECT value FROM hg_meta WHERE key = ?");
  st.text(1, key);
  return st.step() ? ctext(st.get(), 0) : def;
}

void HoundStore::seed_policy(const std::vector<HPolicy>& defaults) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt st(db_, "INSERT OR IGNORE INTO hg_tool_policy (tool, title, description, enabled, "
               "approval_required, updated_at) VALUES (?,?,?,?,?,?)");
  for (const auto& p : defaults) {
    st.reset();
    st.text(1, p.tool).text(2, p.title).text(3, p.description).num(4, p.enabled ? 1 : 0);
    st.num(5, p.approval_required ? 1 : 0).num(6, p.updated_at);
    st.step();
  }
}

std::vector<HPolicy> HoundStore::list_policy() {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  std::vector<HPolicy> out;
  Stmt st(db_, std::string("SELECT ") + kPolicyCols + " FROM hg_tool_policy ORDER BY rowid");
  while (st.step()) out.push_back(policy_from_row(st.get()));
  return out;
}

std::optional<HPolicy> HoundStore::get_policy(const std::string& tool) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt st(db_, std::string("SELECT ") + kPolicyCols + " FROM hg_tool_policy WHERE tool = ?");
  st.text(1, tool);
  if (!st.step()) return std::nullopt;
  return policy_from_row(st.get());
}

bool HoundStore::update_policy(const std::string& tool, std::optional<bool> enabled,
                               std::optional<bool> approval_required) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt st(db_, "UPDATE hg_tool_policy SET enabled = COALESCE(?, enabled), approval_required = "
               "COALESCE(?, approval_required), updated_at = ? WHERE tool = ?");
  if (enabled) st.num(1, *enabled ? 1 : 0); else st.null(1);
  if (approval_required) st.num(2, *approval_required ? 1 : 0); else st.null(2);
  st.num(3, now_ms()).text(4, tool);
  st.step();
  return sqlite3_changes(db_) > 0;
}

HApproval HoundStore::create_or_reuse_approval(const std::string& tool, const std::string& args,
                                               const std::string& args_hash, int64_t now,
                                               int64_t expires_at) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  {
    Stmt find(db_, std::string("SELECT ") + kApprovalCols +
                       " FROM hg_approvals WHERE tool = ? AND args_hash = ? AND status = 'pending' "
                       "AND expires_at > ? ORDER BY requested_at DESC LIMIT 1");
    find.text(1, tool).text(2, args_hash).num(3, now);
    if (find.step()) {
      HApproval a = approval_from_row(find.get());
      // Refresh the window so an approval the operator is about to click never
      // lapses mid-review while the AI is still asking for the same call.
      Stmt up(db_, "UPDATE hg_approvals SET expires_at = ? WHERE id = ?");
      up.num(1, expires_at).text(2, a.id);
      up.step();
      a.expires_at = expires_at;
      return a;
    }
  }
  HApproval a;
  a.id = "apr_" + random_bytes_hex(8);
  a.tool = tool;
  a.args = args;
  a.args_hash = args_hash;
  a.status = "pending";
  a.requested_at = now;
  a.expires_at = expires_at;
  Stmt st(db_, std::string("INSERT INTO hg_approvals (") + kApprovalCols + ") VALUES (?,?,?,?,?,?,?,?,?,?,?)");
  st.text(1, a.id).text(2, a.tool).text(3, a.args).text(4, a.args_hash).text(5, a.status);
  st.text(6, a.decided_by).text(7, a.reason).num(8, a.requested_at).num(9, a.expires_at);
  st.num(10, a.decided_at).num(11, a.consumed_at);
  st.step();
  return a;
}

std::optional<HApproval> HoundStore::get_approval(const std::string& id) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt st(db_, std::string("SELECT ") + kApprovalCols + " FROM hg_approvals WHERE id = ?");
  st.text(1, id);
  if (!st.step()) return std::nullopt;
  return approval_from_row(st.get());
}

std::vector<HApproval> HoundStore::list_approvals(const std::string& status, int limit) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  std::vector<HApproval> out;
  std::string sql = std::string("SELECT ") + kApprovalCols + " FROM hg_approvals";
  if (!status.empty()) sql += " WHERE status = ?";
  sql += " ORDER BY requested_at DESC LIMIT ?";
  Stmt st(db_, sql);
  int i = 1;
  if (!status.empty()) st.text(i++, status);
  st.num(i++, limit);
  while (st.step()) out.push_back(approval_from_row(st.get()));
  return out;
}

bool HoundStore::decide_approval(const std::string& id, bool approve, const std::string& actor,
                                 const std::string& reason, int64_t now) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt st(db_, "UPDATE hg_approvals SET status = ?, decided_by = ?, reason = ?, decided_at = ? "
               "WHERE id = ? AND status = 'pending' AND expires_at > ?");
  st.text(1, approve ? "approved" : "denied").text(2, actor).text(3, reason).num(4, now);
  st.text(5, id).num(6, now);
  st.step();
  return sqlite3_changes(db_) > 0;
}

bool HoundStore::consume_approval(const std::string& id, int64_t now) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt st(db_, "UPDATE hg_approvals SET status = 'consumed', consumed_at = ? "
               "WHERE id = ? AND status = 'approved' AND expires_at > ?");
  st.num(1, now).text(2, id).num(3, now);
  st.step();
  return sqlite3_changes(db_) > 0;
}

int HoundStore::expire_approvals(int64_t now) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt st(db_, "UPDATE hg_approvals SET status = 'expired' WHERE status IN ('pending','approved') "
               "AND expires_at <= ?");
  st.num(1, now);
  st.step();
  return sqlite3_changes(db_);
}

int64_t HoundStore::add_audit(const std::string& actor, const std::string& tool,
                              const std::string& args, const std::string& args_hash,
                              const std::string& decision, const std::string& reason,
                              const std::string& approval_id) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt st(db_, "INSERT INTO hg_audit (ts, actor, tool, args, args_hash, decision, reason, "
               "approval_id) VALUES (?,?,?,?,?,?,?,?)");
  st.num(1, now_ms()).text(2, actor).text(3, tool).text(4, args).text(5, args_hash);
  st.text(6, decision).text(7, reason).text(8, approval_id);
  st.step();
  return sqlite3_last_insert_rowid(db_);
}

std::vector<nlohmann::json> HoundStore::list_audit(int limit, const std::string& tool,
                                                   const std::string& decision) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  std::string sql = "SELECT id, ts, actor, tool, args, args_hash, decision, reason, approval_id "
                    "FROM hg_audit WHERE 1=1";
  if (!tool.empty()) sql += " AND tool = ?";
  if (!decision.empty()) sql += " AND decision = ?";
  sql += " ORDER BY id DESC LIMIT ?";
  Stmt st(db_, sql);
  int i = 1;
  if (!tool.empty()) st.text(i++, tool);
  if (!decision.empty()) st.text(i++, decision);
  st.num(i++, limit);
  std::vector<nlohmann::json> out;
  while (st.step()) {
    nlohmann::json args = nlohmann::json::object();
    try {
      args = nlohmann::json::parse(ctext(st.get(), 4));
    } catch (...) {
      args = ctext(st.get(), 4);
    }
    out.push_back({{"id", ci64(st.get(), 0)},
                   {"ts", ci64(st.get(), 1)},
                   {"time", iso_time(ci64(st.get(), 1))},
                   {"actor", ctext(st.get(), 2)},
                   {"tool", ctext(st.get(), 3)},
                   {"args", args},
                   {"args_hash", ctext(st.get(), 5)},
                   {"decision", ctext(st.get(), 6)},
                   {"reason", ctext(st.get(), 7)},
                   {"approval_id", ctext(st.get(), 8)}});
  }
  return out;
}

nlohmann::json object_to_json(const HObject& o) {
  nlohmann::json props = nlohmann::json::object();
  try {
    props = nlohmann::json::parse(o.props);
    if (!props.is_object()) props = nlohmann::json::object();
  } catch (...) {
    props = nlohmann::json::object();
  }
  nlohmann::json j = {{"id", o.id},
                      {"kind", o.kind},
                      {"name", o.name},
                      {"label", o.display_name.empty() ? o.name : o.display_name},
                      {"short_name", short_label(o.kind, o.display_name, o.name, o.domain)},
                      {"sam", o.sam},
                      {"domain", o.domain},
                      {"host_key", o.host_key},
                      {"description", o.description},
                      {"highvalue", o.highvalue != 0},
                      {"enabled", o.enabled < 0 ? nlohmann::json(nullptr) : nlohmann::json(o.enabled != 0)},
                      {"props", props},
                      {"first_seen", o.first_seen},
                      {"last_seen", o.last_seen}};
  return j;
}

nlohmann::json finding_to_json(const HFinding& f) {
  nlohmann::json ev = nlohmann::json::object();
  try {
    ev = nlohmann::json::parse(f.evidence);
  } catch (...) {
    ev = nlohmann::json::object();
  }
  return {{"id", f.id}, {"kind", f.kind}, {"title", f.title}, {"severity", f.severity},
          {"subject_id", f.subject_id}, {"subject_name", f.subject_name},
          {"subject_kind", f.subject_kind}, {"summary", f.summary},
          {"explanation", f.explanation}, {"evidence", ev}, {"created_at", f.created_at}};
}

nlohmann::json import_to_json(const HImport& i) {
  return {{"id", i.id}, {"filename", i.filename}, {"source_type", i.source_type},
          {"sha256", i.sha256}, {"status", i.status}, {"error", i.error}, {"actor", i.actor},
          {"size_bytes", i.size_bytes}, {"files_total", i.files_total}, {"files_ok", i.files_ok},
          {"objects_count", i.objects_count}, {"edges_count", i.edges_count},
          {"findings_count", i.findings_count}, {"started_at", i.started_at},
          {"finished_at", i.finished_at}, {"started_time", iso_time(i.started_at)},
          {"finished_time", iso_time(i.finished_at)}, {"job_id", i.job_id}};
}

nlohmann::json approval_to_json(const HApproval& a) {
  nlohmann::json args = nlohmann::json::object();
  try {
    args = nlohmann::json::parse(a.args);
  } catch (...) {
    args = a.args;
  }
  return {{"id", a.id}, {"tool", a.tool}, {"args", args}, {"args_hash", a.args_hash},
          {"status", a.status}, {"requested_at", a.requested_at},
          {"requested_time", iso_time(a.requested_at)}, {"expires_at", a.expires_at},
          {"expires_time", iso_time(a.expires_at)}, {"decided_at", a.decided_at},
          {"decided_by", a.decided_by}, {"reason", a.reason}, {"consumed_at", a.consumed_at}};
}

nlohmann::json policy_to_json(const HPolicy& p) {
  return {{"tool", p.tool}, {"title", p.title}, {"description", p.description},
          {"enabled", p.enabled}, {"approval_required", p.approval_required},
          {"updated_at", p.updated_at}};
}

nlohmann::json edge_to_json(const HEdge& e) {
  nlohmann::json props = nlohmann::json::object();
  try {
    props = nlohmann::json::parse(e.props);
    if (!props.is_object()) props = nlohmann::json::object();
  } catch (...) {
    props = nlohmann::json::object();
  }
  return {{"src", e.src}, {"dst", e.dst}, {"rel", e.rel}, {"category", e.category},
          {"props", props}};
}

}  // namespace rc::hound
