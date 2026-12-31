#pragma once

#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>
#include <sqlite3.h>

namespace rc {

constexpr int kSchemaVersion = 4;

struct Session {
  std::string sid;
  std::string payload_tag;
  std::string hostname;
  std::string username;
  std::string domain;
  std::string os;
  std::string arch;
  std::string integrity;
  std::string ips;
  std::string transport;
  std::string note;
  int pid = 0;
  int ppid = 0;
  int sleep_s = 10;
  int jitter = 20;
  int64_t first_seen = 0;
  int64_t last_seen = 0;
  bool alive = true;
};

struct Listener {
  std::string id;
  std::string name;
  std::string kind;  // tls | tcp
  std::string bind_host;
  std::string callback_host;
  std::string status;  // stopped | running | error
  int bind_port = 0;
  int64_t created_at = 0;
};

struct Payload {
  std::string id;
  std::string tag;
  std::string psk;
  std::string name;
  std::string endpoints;  // JSON array
  std::string filename;
  std::string sha256;
  std::string created_by;
  std::string pwd_salt;      // PBKDF2 salt, hex
  std::string pwd_verifier;  // sha256 of the derived key, hex
  int sleep_s = 10;
  int jitter = 20;
  int64_t kill_date = 0;
  int64_t created_at = 0;
  int64_t size = 0;
  int pwd_iter = 0;
  bool tls_verify = false;
  bool hidden_console = false;
  bool password_protected = false;
};

struct Task {
  std::string id;
  std::string session_id;
  std::string type;
  std::string args;
  std::string status;
  std::string result;
  std::string error;
  std::string created_by;
  int64_t created_at = 0;
  int64_t sent_at = 0;
  int64_t completed_at = 0;
};

class Store {
 public:
  explicit Store(const std::string& path);
  ~Store();

  Store(const Store&) = delete;
  Store& operator=(const Store&) = delete;

  void init();

  // ---- sessions ----
  std::optional<Session> upsert_session(const std::string& sid, const std::string& payload_tag,
                                        const nlohmann::json& info,
                                        const std::string& transport, const std::string& ip,
                                        int sleep_s, int jitter);
  std::optional<Session> get_session(const std::string& sid);
  std::vector<Session> list_sessions();
  bool touch_session(const std::string& sid, const std::string& ip);
  bool set_session_config(const std::string& sid, int sleep_s, int jitter);
  bool set_session_alive(const std::string& sid, bool alive);
  bool set_session_last_seen(const std::string& sid, int64_t ts);
  bool set_session_note(const std::string& sid, const std::string& note);
  // Sessions with alive=1 and no check-in for window_ms: marks them
  // offline_logged and returns the rows whose online->offline edge was just
  // crossed, so the caller emits one session_offline event per transition.
  std::vector<Session> reap_offline_sessions(int64_t now, int64_t window_ms);
  bool delete_session(const std::string& sid);
  std::optional<Session> find_latest_session(const std::string& payload_tag,
                                             const std::string& hostname);

  // ---- listeners ----
  Listener create_listener(const std::string& name, const std::string& kind,
                           const std::string& bind_host, int bind_port,
                           const std::string& callback_host);
  std::optional<Listener> get_listener(const std::string& id);
  std::vector<Listener> list_listeners();
  bool set_listener_status(const std::string& id, const std::string& status);
  bool delete_listener(const std::string& id);

  // ---- payloads ----
  struct PayloadFlags {
    bool tls_verify = false;
    bool hidden_console = false;
    bool password_protected = false;
    std::string pwd_salt;      // hex
    std::string pwd_verifier;  // hex
    int pwd_iter = 0;
  };
  Payload create_payload(const std::string& tag, const std::string& psk,
                         const std::string& name, const std::string& endpoints,
                         int sleep_s, int jitter, int64_t kill_date,
                         const PayloadFlags& flags, const std::string& filename,
                         int64_t size, const std::string& sha256,
                         const std::string& created_by);
  std::optional<Payload> get_payload(const std::string& id);
  std::optional<Payload> payload_by_tag(const std::string& tag);
  std::vector<Payload> list_payloads();
  bool delete_payload(const std::string& id);

  // ---- tasks ----
  Task enqueue_task(const std::string& session_id, const std::string& type,
                    const std::string& args_json, const std::string& created_by);
  // Queues one run of `push` chunk tasks in a single transaction. Each row
  // keeps only its small metadata args (path/offset/total/final/sha256); the
  // base64 chunk itself lives in task_blobs and is attached as `data` only
  // when claim_tasks builds the frame for the agent. Large pushes therefore
  // never bloat task listings or the on-disk ordering. Both vectors must have
  // the same length. Returns the new task ids in chunk order.
  std::vector<std::string> enqueue_push_chunks(const std::string& session_id,
                                               const std::string& created_by,
                                               const std::vector<std::string>& meta_json,
                                               const std::vector<std::string>& data_b64);
  // Claims up to `limit` queued tasks in FIFO order (created_at, then insertion
  // order) while keeping the summed args under `max_args_bytes`. The first
  // always fits so an oversized single task can never starve the queue, but a
  // batch of tool-push chunks never overflows the frame budget in one beacon.
  // The byte count includes any out-of-band chunk data attached at claim time.
  std::vector<Task> claim_tasks(const std::string& session_id, int limit = 16,
                                size_t max_args_bytes = 6u * 1024u * 1024u);
  bool complete_task_for(const std::string& session_id, const std::string& id,
                         const std::string& result, const std::string& error);
  std::optional<Task> get_task(const std::string& id);
  std::vector<Task> list_tasks(const std::string& session_id, int limit);

  // Fails tasks already handed to an agent that has been quiet for longer than
  // three of its own worst-case beacon intervals: that result can no longer
  // arrive, and a task left in "sent" makes the panel poll forever. Queued work
  // is untouched, so a sleeping agent still receives it when it comes back.
  // Returns the number of tasks failed.
  int expire_overdue_tasks(int64_t now_ms);

  // ---- events ----
  void add_event(const std::string& actor, const std::string& action,
                 const std::string& detail);
  std::vector<nlohmann::json> list_events(int limit);

 private:
  std::optional<Session> get_session_locked(const std::string& sid);
  std::optional<Task> get_task_locked(const std::string& id);

  sqlite3* db_ = nullptr;
  std::recursive_mutex mu_;
};

}  // namespace rc
