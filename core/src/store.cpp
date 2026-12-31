#include "store.hpp"

#include <stdexcept>
#include <string>

#include "util.hpp"

namespace rc {

namespace {

constexpr int kPageSize = 65536;

const char* kSessionCols =
    "sid, payload_tag, hostname, username, domain, os, arch, pid, ppid, integrity, ips, "
    "transport, sleep, jitter, first_seen, last_seen, alive, note";
const char* kListenerCols =
    "id, name, kind, bind_host, bind_port, callback_host, status, created_at";
const char* kPayloadCols =
    "id, tag, psk, name, endpoints, sleep, jitter, kill_date, tls_verify, filename, size, "
    "sha256, created_by, created_at, hidden_console, password_protected, pwd_salt, "
    "pwd_iter, pwd_verifier";
const char* kTaskCols =
    "id, session_id, type, args, status, result, error, created_by, created_at, sent_at, "
    "completed_at";

class Stmt {
 public:
  Stmt(sqlite3* db, const std::string& sql) : db_(db) {
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &st_, nullptr) != SQLITE_OK) {
      throw std::runtime_error(std::string("sqlite prepare: ") + sqlite3_errmsg(db));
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
  bool step() {
    const int r = sqlite3_step(st_);
    if (r == SQLITE_ROW) return true;
    if (r == SQLITE_DONE) return false;
    throw std::runtime_error(std::string("sqlite step: ") + sqlite3_errmsg(db_));
  }
  sqlite3_stmt* get() const { return st_; }

 private:
  sqlite3* db_ = nullptr;
  sqlite3_stmt* st_ = nullptr;
};

std::string col_text(sqlite3_stmt* s, int i) {
  const auto* p = sqlite3_column_text(s, i);
  return p ? reinterpret_cast<const char*>(p) : "";
}
int col_int(sqlite3_stmt* s, int i) { return sqlite3_column_int(s, i); }
int64_t col_i64(sqlite3_stmt* s, int i) { return sqlite3_column_int64(s, i); }

void exec_sql(sqlite3* db, const std::string& sql) {
  char* err = nullptr;
  if (sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
    std::string msg = err ? err : "sqlite error";
    sqlite3_free(err);
    throw std::runtime_error(msg);
  }
}

std::string jstr(const nlohmann::json& j, const char* key) {
  auto it = j.find(key);
  if (it == j.end() || !it->is_string()) return "";
  return it->get<std::string>();
}

int64_t jint(const nlohmann::json& j, const char* key) {
  auto it = j.find(key);
  if (it == j.end() || !it->is_number_integer()) return 0;
  return it->get<int64_t>();
}

Session session_from_row(sqlite3_stmt* s) {
  Session x;
  x.sid = col_text(s, 0);
  x.payload_tag = col_text(s, 1);
  x.hostname = col_text(s, 2);
  x.username = col_text(s, 3);
  x.domain = col_text(s, 4);
  x.os = col_text(s, 5);
  x.arch = col_text(s, 6);
  x.pid = col_int(s, 7);
  x.ppid = col_int(s, 8);
  x.integrity = col_text(s, 9);
  x.ips = col_text(s, 10);
  x.transport = col_text(s, 11);
  x.sleep_s = col_int(s, 12);
  x.jitter = col_int(s, 13);
  x.first_seen = col_i64(s, 14);
  x.last_seen = col_i64(s, 15);
  x.alive = col_int(s, 16) != 0;
  x.note = col_text(s, 17);
  return x;
}

Listener listener_from_row(sqlite3_stmt* s) {
  Listener l;
  l.id = col_text(s, 0);
  l.name = col_text(s, 1);
  l.kind = col_text(s, 2);
  l.bind_host = col_text(s, 3);
  l.bind_port = col_int(s, 4);
  l.callback_host = col_text(s, 5);
  l.status = col_text(s, 6);
  l.created_at = col_i64(s, 7);
  return l;
}

Payload payload_from_row(sqlite3_stmt* s) {
  Payload p;
  p.id = col_text(s, 0);
  p.tag = col_text(s, 1);
  p.psk = col_text(s, 2);
  p.name = col_text(s, 3);
  p.endpoints = col_text(s, 4);
  p.sleep_s = col_int(s, 5);
  p.jitter = col_int(s, 6);
  p.kill_date = col_i64(s, 7);
  p.tls_verify = col_int(s, 8) != 0;
  p.filename = col_text(s, 9);
  p.size = col_i64(s, 10);
  p.sha256 = col_text(s, 11);
  p.created_by = col_text(s, 12);
  p.created_at = col_i64(s, 13);
  p.hidden_console = col_int(s, 14) != 0;
  p.password_protected = col_int(s, 15) != 0;
  p.pwd_salt = col_text(s, 16);
  p.pwd_iter = col_int(s, 17);
  p.pwd_verifier = col_text(s, 18);
  return p;
}

Task task_from_row(sqlite3_stmt* s) {
  Task t;
  t.id = col_text(s, 0);
  t.session_id = col_text(s, 1);
  t.type = col_text(s, 2);
  t.args = col_text(s, 3);
  t.status = col_text(s, 4);
  t.result = col_text(s, 5);
  t.error = col_text(s, 6);
  t.created_by = col_text(s, 7);
  t.created_at = col_i64(s, 8);
  t.sent_at = col_i64(s, 9);
  t.completed_at = col_i64(s, 10);
  return t;
}

}  // namespace

Store::Store(const std::string& path) {
  if (sqlite3_open(path.c_str(), &db_) != SQLITE_OK) {
    std::string msg = db_ ? sqlite3_errmsg(db_) : "cannot open database";
    if (db_) sqlite3_close(db_);
    db_ = nullptr;
    throw std::runtime_error(msg);
  }
  sqlite3_busy_timeout(db_, 5000);
}

Store::~Store() {
  if (db_) sqlite3_close(db_);
}

void Store::init() {
  std::lock_guard<std::recursive_mutex> lk(mu_);

  // Push chunks are large text values; on a bind-mounted data dir every 4 KB
  // page write costs a slow host call (a 52-chunk commit took ~10 s). 64 KB
  // pages keep it around half a second. WAL cannot change page size, so an
  // existing database is switched out of WAL, vacuumed once, then back.
  int page_size = 0;
  {
    Stmt s(db_, "PRAGMA page_size");
    if (s.step()) page_size = col_int(s.get(), 0);
  }
  if (page_size != kPageSize) {
    exec_sql(db_, "PRAGMA journal_mode=DELETE;");
    exec_sql(db_, "PRAGMA page_size=" + std::to_string(kPageSize) + ";");
  }

  int version = 0;
  {
    Stmt s(db_, "PRAGMA user_version");
    if (s.step()) version = col_int(s.get(), 0);
  }
  // Older schema versions are not migrated: schema changes are breaking by design.
  if (version != kSchemaVersion) {
    exec_sql(db_,
             "DROP TABLE IF EXISTS agents;"
             "DROP TABLE IF EXISTS sessions;"
             "DROP TABLE IF EXISTS tasks;"
             "DROP TABLE IF EXISTS task_blobs;"
             "DROP TABLE IF EXISTS events;"
             "DROP TABLE IF EXISTS listeners;"
             "DROP TABLE IF EXISTS payloads;");
  }

  exec_sql(db_, R"SQL(
    CREATE TABLE IF NOT EXISTS sessions (
      sid         TEXT PRIMARY KEY,
      payload_tag TEXT NOT NULL DEFAULT '',
      hostname    TEXT NOT NULL DEFAULT '',
      username    TEXT NOT NULL DEFAULT '',
      domain      TEXT NOT NULL DEFAULT '',
      os          TEXT NOT NULL DEFAULT '',
      arch        TEXT NOT NULL DEFAULT '',
      pid         INTEGER NOT NULL DEFAULT 0,
      ppid        INTEGER NOT NULL DEFAULT 0,
      integrity   TEXT NOT NULL DEFAULT '',
      ips         TEXT NOT NULL DEFAULT '[]',
      transport   TEXT NOT NULL DEFAULT '',
      sleep       INTEGER NOT NULL DEFAULT 10,
      jitter      INTEGER NOT NULL DEFAULT 20,
      first_seen  INTEGER NOT NULL DEFAULT 0,
      last_seen   INTEGER NOT NULL DEFAULT 0,
      alive       INTEGER NOT NULL DEFAULT 1,
      note        TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_seen ON sessions(last_seen);
    CREATE INDEX IF NOT EXISTS idx_sessions_tag ON sessions(payload_tag);

    CREATE TABLE IF NOT EXISTS listeners (
      id            TEXT PRIMARY KEY,
      name          TEXT NOT NULL,
      kind          TEXT NOT NULL,
      bind_host     TEXT NOT NULL DEFAULT '0.0.0.0',
      bind_port     INTEGER NOT NULL DEFAULT 0,
      callback_host TEXT NOT NULL DEFAULT '',
      status        TEXT NOT NULL DEFAULT 'stopped',
      created_at    INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS payloads (
      id         TEXT PRIMARY KEY,
      tag        TEXT NOT NULL UNIQUE,
      psk        TEXT NOT NULL,
      name       TEXT NOT NULL,
      endpoints  TEXT NOT NULL DEFAULT '[]',
      sleep      INTEGER NOT NULL DEFAULT 10,
      jitter     INTEGER NOT NULL DEFAULT 20,
      kill_date  INTEGER NOT NULL DEFAULT 0,
      tls_verify INTEGER NOT NULL DEFAULT 0,
      filename   TEXT NOT NULL DEFAULT '',
      size       INTEGER NOT NULL DEFAULT 0,
      sha256     TEXT NOT NULL DEFAULT '',
      created_by TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL DEFAULT 0,
      hidden_console     INTEGER NOT NULL DEFAULT 0,
      password_protected INTEGER NOT NULL DEFAULT 0,
      pwd_salt           TEXT NOT NULL DEFAULT '',
      pwd_iter           INTEGER NOT NULL DEFAULT 0,
      pwd_verifier       TEXT NOT NULL DEFAULT ''
    );

    CREATE TABLE IF NOT EXISTS tasks (
      id           TEXT PRIMARY KEY,
      session_id   TEXT NOT NULL,
      type         TEXT NOT NULL,
      args         TEXT NOT NULL DEFAULT '{}',
      status       TEXT NOT NULL DEFAULT 'queued',
      result       TEXT NOT NULL DEFAULT '',
      error        TEXT NOT NULL DEFAULT '',
      created_by   TEXT NOT NULL DEFAULT '',
      created_at   INTEGER NOT NULL DEFAULT 0,
      sent_at      INTEGER NOT NULL DEFAULT 0,
      completed_at INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_tasks_claim ON tasks(session_id, status, created_at);
    CREATE INDEX IF NOT EXISTS idx_tasks_session_created ON tasks(session_id, created_at);

    -- Base64 payload of push chunks, kept out of tasks.args so the task list
    -- stays small. claim_tasks splices `data` into the TASK frame; the row is
    -- dropped when the chunk completes or expires.
    CREATE TABLE IF NOT EXISTS task_blobs (
      task_id TEXT PRIMARY KEY,
      data    TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS events (
      id     TEXT PRIMARY KEY,
      ts     INTEGER NOT NULL,
      actor  TEXT NOT NULL,
      action TEXT NOT NULL,
      detail TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
  )SQL");

  // offline_logged was added after the first schema; keep it in place so an existing
  // database keeps its sessions and payloads instead of a schema bump drop.
  // The PRAGMA statement is scoped so it is finalized before any ALTER runs.
  bool has_offline_col = false;
  {
    Stmt info(db_, "PRAGMA table_info(sessions)");
    while (info.step()) {
      if (col_text(info.get(), 1) == "offline_logged") {
        has_offline_col = true;
        break;
      }
    }
  }
  if (!has_offline_col) {
    exec_sql(db_,
             "ALTER TABLE sessions ADD COLUMN offline_logged INTEGER NOT NULL DEFAULT 0");
  }

  exec_sql(db_, "PRAGMA user_version=" + std::to_string(kSchemaVersion));

  if (page_size != kPageSize) exec_sql(db_, "VACUUM;");
  exec_sql(db_, "PRAGMA journal_mode=WAL;");
  exec_sql(db_, "PRAGMA synchronous=NORMAL;");
  exec_sql(db_, "PRAGMA foreign_keys=ON;");
}

// ---------------------------------------------------------------- sessions

std::optional<Session> Store::upsert_session(const std::string& sid,
                                             const std::string& payload_tag,
                                             const nlohmann::json& info,
                                             const std::string& transport,
                                             const std::string& ip, int sleep_s,
                                             int jitter) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  const int64_t ts = now_ms();
  bool was_offline = false;
  {
    Stmt q(db_, "SELECT alive, offline_logged FROM sessions WHERE sid = ? LIMIT 1");
    q.text(1, sid);
    if (q.step()) {
      was_offline = col_int(q.get(), 0) == 0 || col_int(q.get(), 1) != 0;
    }
  }
  const std::string ips = info.contains("ips") && info["ips"].is_array()
                              ? info["ips"].dump()
                              : std::string("[]");
  Stmt s(db_,
         "INSERT INTO sessions(sid, payload_tag, hostname, username, domain, os, arch, "
         "pid, ppid, integrity, ips, transport, sleep, jitter, first_seen, last_seen, "
         "alive, note) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,'') "
         "ON CONFLICT(sid) DO UPDATE SET payload_tag=excluded.payload_tag, "
         "hostname=excluded.hostname, username=excluded.username, domain=excluded.domain, "
         "os=excluded.os, arch=excluded.arch, pid=excluded.pid, ppid=excluded.ppid, "
         "integrity=excluded.integrity, ips=excluded.ips, transport=excluded.transport, "
         "last_seen=excluded.last_seen, alive=1, offline_logged=0");
  s.text(1, sid)
      .text(2, payload_tag)
      .text(3, jstr(info, "hostname"))
      .text(4, jstr(info, "username"))
      .text(5, jstr(info, "domain"))
      .text(6, jstr(info, "os"))
      .text(7, jstr(info, "arch"))
      .num(8, jint(info, "pid"))
      .num(9, jint(info, "ppid"))
      .text(10, jstr(info, "integrity"))
      .text(11, ips)
      .text(12, transport)
      .num(13, sleep_s)
      .num(14, jitter)
      .num(15, ts)
      .num(16, ts)
      .step();
  if (!ip.empty()) {
    Stmt u(db_, "UPDATE sessions SET ips = ? WHERE sid = ? AND (ips = '[]' OR ips = '')");
    u.text(1, nlohmann::json::array({ip}).dump()).text(2, sid);
    u.step();
  }
  if (was_offline) {
    add_event("system", "session_online",
              "sid=" + sid + " host=" + jstr(info, "hostname"));
  }
  return get_session_locked(sid);
}

std::optional<Session> Store::get_session(const std::string& sid) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  return get_session_locked(sid);
}

std::optional<Session> Store::get_session_locked(const std::string& sid) {
  Stmt s(db_, std::string("SELECT ") + kSessionCols + " FROM sessions WHERE sid = ? LIMIT 1");
  s.text(1, sid);
  if (!s.step()) return std::nullopt;
  return session_from_row(s.get());
}

std::vector<Session> Store::list_sessions() {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt s(db_, std::string("SELECT ") + kSessionCols +
                  " FROM sessions ORDER BY last_seen DESC");
  std::vector<Session> out;
  while (s.step()) out.push_back(session_from_row(s.get()));
  return out;
}

bool Store::touch_session(const std::string& sid, const std::string& ip) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  (void)ip;
  const int64_t ts = now_ms();
  bool was_offline = false;
  std::string host;
  {
    Stmt q(db_, "SELECT offline_logged, hostname FROM sessions WHERE sid = ? LIMIT 1");
    q.text(1, sid);
    if (!q.step()) return false;
    was_offline = col_int(q.get(), 0) != 0;
    host = col_text(q.get(), 1);
  }
  Stmt s(db_, "UPDATE sessions SET last_seen = ?, alive = 1, offline_logged = 0 WHERE sid = ?");
  s.num(1, ts).text(2, sid);
  s.step();
  const bool changed = sqlite3_changes(db_) > 0;
  if (changed && was_offline) {
    add_event("system", "session_online", "sid=" + sid + " host=" + host);
  }
  return changed;
}

std::vector<Session> Store::reap_offline_sessions(int64_t now, int64_t window_ms) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  const int64_t cutoff = now - window_ms;
  std::vector<Session> gone;
  {
    Stmt s(db_, std::string("SELECT ") + kSessionCols +
                    " FROM sessions WHERE alive = 1 AND offline_logged = 0 AND last_seen <= ?");
    s.num(1, cutoff);
    while (s.step()) gone.push_back(session_from_row(s.get()));
  }
  if (!gone.empty()) {
    Stmt u(db_,
           "UPDATE sessions SET offline_logged = 1 "
           "WHERE alive = 1 AND offline_logged = 0 AND last_seen <= ?");
    u.num(1, cutoff);
    u.step();
  }
  return gone;
}

bool Store::set_session_last_seen(const std::string& sid, int64_t ts) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt s(db_, "UPDATE sessions SET last_seen = ? WHERE sid = ?");
  s.num(1, ts).text(2, sid);
  s.step();
  return sqlite3_changes(db_) > 0;
}

bool Store::set_session_config(const std::string& sid, int sleep_s, int jitter) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt s(db_, "UPDATE sessions SET sleep = ?, jitter = ? WHERE sid = ?");
  s.num(1, sleep_s).num(2, jitter).text(3, sid);
  s.step();
  return sqlite3_changes(db_) > 0;
}

bool Store::set_session_alive(const std::string& sid, bool alive) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt s(db_, "UPDATE sessions SET alive = ? WHERE sid = ?");
  s.num(1, alive ? 1 : 0).text(2, sid);
  s.step();
  return sqlite3_changes(db_) > 0;
}

bool Store::set_session_note(const std::string& sid, const std::string& note) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt s(db_, "UPDATE sessions SET note = ? WHERE sid = ?");
  s.text(1, note).text(2, sid);
  s.step();
  return sqlite3_changes(db_) > 0;
}

bool Store::delete_session(const std::string& sid) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  {
    Stmt b(db_,
           "DELETE FROM task_blobs WHERE task_id IN "
           "(SELECT id FROM tasks WHERE session_id = ?)");
    b.text(1, sid);
    b.step();
  }
  {
    Stmt t(db_, "DELETE FROM tasks WHERE session_id = ?");
    t.text(1, sid);
    t.step();
  }
  Stmt s(db_, "DELETE FROM sessions WHERE sid = ?");
  s.text(1, sid);
  s.step();
  return sqlite3_changes(db_) > 0;
}

std::optional<Session> Store::find_latest_session(const std::string& payload_tag,
                                                  const std::string& hostname) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt s(db_, std::string("SELECT ") + kSessionCols +
                  " FROM sessions WHERE payload_tag = ? AND hostname = ? "
                  "ORDER BY last_seen DESC LIMIT 1");
  s.text(1, payload_tag).text(2, hostname);
  if (!s.step()) return std::nullopt;
  return session_from_row(s.get());
}

// --------------------------------------------------------------- listeners

Listener Store::create_listener(const std::string& name, const std::string& kind,
                                const std::string& bind_host, int bind_port,
                                const std::string& callback_host) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  const std::string id = random_uuid();
  Stmt s(db_,
         "INSERT INTO listeners(id, name, kind, bind_host, bind_port, callback_host, "
         "status, created_at) VALUES(?,?,?,?,?,?,'stopped',?)");
  s.text(1, id)
      .text(2, name)
      .text(3, kind)
      .text(4, bind_host)
      .num(5, bind_port)
      .text(6, callback_host)
      .num(7, now_ms());
  s.step();
  return *get_listener(id);
}

std::optional<Listener> Store::get_listener(const std::string& id) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt s(db_, std::string("SELECT ") + kListenerCols + " FROM listeners WHERE id = ? LIMIT 1");
  s.text(1, id);
  if (!s.step()) return std::nullopt;
  return listener_from_row(s.get());
}

std::vector<Listener> Store::list_listeners() {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt s(db_, std::string("SELECT ") + kListenerCols + " FROM listeners ORDER BY created_at ASC");
  std::vector<Listener> out;
  while (s.step()) out.push_back(listener_from_row(s.get()));
  return out;
}

bool Store::set_listener_status(const std::string& id, const std::string& status) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt s(db_, "UPDATE listeners SET status = ? WHERE id = ?");
  s.text(1, status).text(2, id);
  s.step();
  return sqlite3_changes(db_) > 0;
}

bool Store::delete_listener(const std::string& id) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt s(db_, "DELETE FROM listeners WHERE id = ?");
  s.text(1, id);
  s.step();
  return sqlite3_changes(db_) > 0;
}

// ---------------------------------------------------------------- payloads

Payload Store::create_payload(const std::string& tag, const std::string& psk,
                              const std::string& name, const std::string& endpoints,
                              int sleep_s, int jitter, int64_t kill_date,
                              const PayloadFlags& flags, const std::string& filename,
                              int64_t size, const std::string& sha256,
                              const std::string& created_by) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  const std::string id = random_uuid();
  Stmt s(db_,
         "INSERT INTO payloads(id, tag, psk, name, endpoints, sleep, jitter, kill_date, "
         "tls_verify, filename, size, sha256, created_by, created_at, hidden_console, "
         "password_protected, pwd_salt, pwd_iter, pwd_verifier) "
         "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
  s.text(1, id)
      .text(2, tag)
      .text(3, psk)
      .text(4, name)
      .text(5, endpoints)
      .num(6, sleep_s)
      .num(7, jitter)
      .num(8, kill_date)
      .num(9, flags.tls_verify ? 1 : 0)
      .text(10, filename)
      .num(11, size)
      .text(12, sha256)
      .text(13, created_by)
      .num(14, now_ms())
      .num(15, flags.hidden_console ? 1 : 0)
      .num(16, flags.password_protected ? 1 : 0)
      .text(17, flags.pwd_salt)
      .num(18, flags.pwd_iter)
      .text(19, flags.pwd_verifier);
  s.step();
  return *get_payload(id);
}

std::optional<Payload> Store::get_payload(const std::string& id) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt s(db_, std::string("SELECT ") + kPayloadCols + " FROM payloads WHERE id = ? LIMIT 1");
  s.text(1, id);
  if (!s.step()) return std::nullopt;
  return payload_from_row(s.get());
}

std::optional<Payload> Store::payload_by_tag(const std::string& tag) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt s(db_, std::string("SELECT ") + kPayloadCols + " FROM payloads WHERE tag = ? LIMIT 1");
  s.text(1, tag);
  if (!s.step()) return std::nullopt;
  return payload_from_row(s.get());
}

std::vector<Payload> Store::list_payloads() {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt s(db_, std::string("SELECT ") + kPayloadCols + " FROM payloads ORDER BY created_at DESC");
  std::vector<Payload> out;
  while (s.step()) out.push_back(payload_from_row(s.get()));
  return out;
}

bool Store::delete_payload(const std::string& id) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt s(db_, "DELETE FROM payloads WHERE id = ?");
  s.text(1, id);
  s.step();
  return sqlite3_changes(db_) > 0;
}

// ------------------------------------------------------------------- tasks

Task Store::enqueue_task(const std::string& session_id, const std::string& type,
                         const std::string& args_json, const std::string& created_by) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  const std::string id = random_uuid();
  Stmt s(db_,
         "INSERT INTO tasks(id, session_id, type, args, status, created_by, created_at) "
         "VALUES(?,?,?,?,'queued',?,?)");
  s.text(1, id).text(2, session_id).text(3, type).text(4, args_json).text(5, created_by)
      .num(6, now_ms());
  s.step();
  return *get_task_locked(id);
}

std::vector<std::string> Store::enqueue_push_chunks(
    const std::string& session_id, const std::string& created_by,
    const std::vector<std::string>& meta_json, const std::vector<std::string>& data_b64) {
  if (meta_json.size() != data_b64.size()) {
    throw std::invalid_argument("enqueue_push_chunks: metadata/data size mismatch");
  }
  std::lock_guard<std::recursive_mutex> lk(mu_);
  std::vector<std::string> ids;
  ids.reserve(meta_json.size());
  exec_sql(db_, "BEGIN IMMEDIATE");
  try {
    const int64_t ts = now_ms();
    for (size_t i = 0; i < meta_json.size(); ++i) {
      const std::string id = random_uuid();
      Stmt s(db_,
             "INSERT INTO tasks(id, session_id, type, args, status, created_by, created_at) "
             "VALUES(?,?,'push',?,'queued',?,?)");
      s.text(1, id).text(2, session_id).text(3, meta_json[i]).text(4, created_by).num(5, ts);
      s.step();
      Stmt b(db_, "INSERT INTO task_blobs(task_id, data) VALUES(?,?)");
      b.text(1, id).text(2, data_b64[i]);
      b.step();
      ids.push_back(id);
    }
    exec_sql(db_, "COMMIT");
  } catch (...) {
    try {
      exec_sql(db_, "ROLLBACK");
    } catch (...) {
    }
    throw;
  }
  return ids;
}

std::vector<Task> Store::claim_tasks(const std::string& session_id, int limit,
                                     size_t max_args_bytes) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  std::vector<std::string> ids;
  exec_sql(db_, "BEGIN IMMEDIATE");
  try {
    {
      Stmt q(db_,
             "SELECT id, LENGTH(CAST(args AS BLOB)) FROM tasks "
             "WHERE session_id = ? AND status = 'queued' "
             "ORDER BY created_at ASC, rowid ASC LIMIT 64");
      q.text(1, session_id);
      size_t bytes = 0;
      while (q.step() && static_cast<int>(ids.size()) < limit) {
        const std::string id = col_text(q.get(), 0);
        size_t arg_len =
            static_cast<size_t>(col_i64(q.get(), 1) < 0 ? 0 : col_i64(q.get(), 1));
        {
          Stmt b(db_, "SELECT LENGTH(CAST(data AS BLOB)) FROM task_blobs WHERE task_id = ?");
          b.text(1, id);
          if (b.step()) {
            const int64_t extra = col_i64(b.get(), 0);
            if (extra > 0) arg_len += static_cast<size_t>(extra);
          }
        }
        if (!ids.empty() && bytes + arg_len > max_args_bytes) break;
        ids.push_back(id);
        bytes += arg_len;
      }
    }
    const int64_t ts = now_ms();
    for (const auto& id : ids) {
      Stmt u(db_, "UPDATE tasks SET status = 'sent', sent_at = ? WHERE id = ?");
      u.num(1, ts).text(2, id);
      u.step();
    }
    exec_sql(db_, "COMMIT");
  } catch (...) {
    try {
      exec_sql(db_, "ROLLBACK");
    } catch (...) {
    }
    throw;
  }

  std::vector<Task> out;
  out.reserve(ids.size());
  for (const auto& id : ids) {
    Stmt q(db_, std::string("SELECT ") + kTaskCols + " FROM tasks WHERE id = ?");
    q.text(1, id);
    if (!q.step()) continue;
    Task t = task_from_row(q.get());
    if (t.type == "push") {
      Stmt b(db_, "SELECT data FROM task_blobs WHERE task_id = ? LIMIT 1");
      b.text(1, t.id);
      if (b.step()) {
        try {
          auto args = nlohmann::json::parse(t.args);
          args["data"] = col_text(b.get(), 0);
          t.args = args.dump();
        } catch (...) {
          // A corrupt metadata row is left untouched; the agent will reject
          // the chunk instead of the beacon failing as a whole.
        }
      }
    }
    out.push_back(std::move(t));
  }
  return out;
}

bool Store::complete_task_for(const std::string& session_id, const std::string& id,
                              const std::string& result, const std::string& error) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  const std::string status = error.empty() ? "done" : "error";
  Stmt s(db_,
         "UPDATE tasks SET status = ?, result = ?, error = ?, completed_at = ? "
         "WHERE id = ? AND session_id = ?");
  s.text(1, status).text(2, result).text(3, error).num(4, now_ms()).text(5, id)
      .text(6, session_id);
  s.step();
  if (sqlite3_changes(db_) <= 0) return false;
  Stmt d(db_, "DELETE FROM task_blobs WHERE task_id = ?");
  d.text(1, id);
  d.step();
  return true;
}

std::optional<Task> Store::get_task(const std::string& id) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  return get_task_locked(id);
}

std::optional<Task> Store::get_task_locked(const std::string& id) {
  Stmt s(db_, std::string("SELECT ") + kTaskCols + " FROM tasks WHERE id = ? LIMIT 1");
  s.text(1, id);
  if (!s.step()) return std::nullopt;
  return task_from_row(s.get());
}

std::vector<Task> Store::list_tasks(const std::string& session_id, int limit) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  std::string sql = std::string("SELECT ") + kTaskCols + " FROM tasks";
  if (!session_id.empty()) sql += " WHERE session_id = ?";
  sql += " ORDER BY created_at DESC, rowid DESC LIMIT ?";
  Stmt s(db_, sql);
  int idx = 1;
  if (!session_id.empty()) s.text(idx++, session_id);
  s.num(idx, limit);
  std::vector<Task> out;
  while (s.step()) out.push_back(task_from_row(s.get()));
  return out;
}

int Store::expire_overdue_tasks(int64_t now) {
  std::lock_guard<std::recursive_mutex> lk(mu_);

  struct Candidate {
    std::string sid;
    int sleep_s;
    int jitter;
    int64_t last_seen;
  };
  std::vector<Candidate> sessions;
  {
    Stmt q(db_, "SELECT sid, sleep, jitter, last_seen FROM sessions");
    while (q.step()) {
      sessions.push_back({col_text(q.get(), 0), col_int(q.get(), 1), col_int(q.get(), 2),
                          col_i64(q.get(), 3)});
    }
  }

  int failed = 0;
  for (const auto& s : sessions) {
    // Worst case the agent sits one full sleep plus its jitter, then needs a
    // moment to run the work: three of those intervals is the point where a
    // missing result is a lost result rather than a slow one.
    int64_t interval_ms = static_cast<int64_t>(s.sleep_s) * (100 + s.jitter) / 100 * 1000;
    if (interval_ms < 60000) interval_ms = 60000;
    const int64_t grace_ms = 3 * interval_ms;
    if (now - s.last_seen <= grace_ms) continue;

    Stmt u(db_,
           "UPDATE tasks SET status = 'error', error = ?, completed_at = ? "
           "WHERE session_id = ? AND status = 'sent'");
    u.text(1, "agent offline: no result within " + std::to_string(grace_ms / 1000) +
                  "s of delivery")
        .num(2, now)
        .text(3, s.sid);
    u.step();
    const int changed = sqlite3_changes(db_);
    if (changed > 0) {
      // Those sent tasks can never come back; release their chunk payloads.
      Stmt d(db_,
             "DELETE FROM task_blobs WHERE task_id IN (SELECT id FROM tasks "
             "WHERE session_id = ? AND status = 'error' AND completed_at = ?)");
      d.text(1, s.sid).num(2, now);
      d.step();
      failed += changed;
      add_event("agent:" + s.sid, "task_expired",
                std::to_string(changed) + " task(s) had no result after " +
                    std::to_string(grace_ms / 1000) + "s");
    }
  }
  return failed;
}

// ------------------------------------------------------------------ events

void Store::add_event(const std::string& actor, const std::string& action,
                      const std::string& detail) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt s(db_, "INSERT INTO events(id, ts, actor, action, detail) VALUES(?,?,?,?,?)");
  s.text(1, random_uuid()).num(2, now_ms()).text(3, actor).text(4, action).text(5, detail);
  s.step();
}

std::vector<nlohmann::json> Store::list_events(int limit) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Stmt s(db_, "SELECT ts, actor, action, detail FROM events ORDER BY ts DESC LIMIT ?");
  s.num(1, limit);
  std::vector<nlohmann::json> out;
  while (s.step()) {
    out.push_back({{"ts", col_i64(s.get(), 0)},
                   {"actor", col_text(s.get(), 1)},
                   {"action", col_text(s.get(), 2)},
                   {"detail", col_text(s.get(), 3)}});
  }
  return out;
}

}  // namespace rc
