#pragma once

#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>
#include <sqlite3.h>

namespace rc::hound {

// AD facts parsed from SharpHound JSON live in the hg_objects / hg_edges
// tables of c2.db. The graph is replaced atomically on every import; the
// metadata tables (imports, MCP policy, approvals, audit, meta) sit beside it.

struct HObject {
  std::string id;
  std::string kind;
  std::string name;          // upper-case BloodHound label key
  std::string display_name;  // display form of the BloodHound name
  std::string sam;
  std::string domain;
  std::string host_key;  // computers only, normalised first DNS label
  std::string description;
  std::string props = "{}";
  int highvalue = 0;
  int enabled = -1;  // -1 unknown, 0 false, 1 true
  int64_t first_seen = 0;
  int64_t last_seen = 0;
  std::string import_id;
};

struct HEdge {
  std::string src;
  std::string dst;
  std::string rel;
  std::string category = "acl";  // acl | membership | session | privilege
  std::string props = "{}";
};

struct HFinding {
  std::string id;
  std::string kind;
  std::string title;
  std::string severity;  // critical | high | medium | low | info
  std::string subject_id;
  std::string subject_name;
  std::string subject_kind;
  std::string summary;
  std::string explanation;
  std::string evidence = "{}";
  int64_t created_at = 0;
};

struct HImport {
  std::string id;
  std::string filename;
  std::string source_type;  // zip
  std::string sha256;
  std::string status;  // running | done | error
  std::string error;
  std::string actor;
  int64_t size_bytes = 0;
  int files_total = 0;
  int files_ok = 0;
  int objects_count = 0;
  int edges_count = 0;
  int findings_count = 0;
  int64_t started_at = 0;
  int64_t finished_at = 0;
  int64_t job_id = 0;  // BloodHound file-upload job id
};

struct HApproval {
  std::string id;
  std::string tool;
  std::string args;
  std::string args_hash;
  std::string status;  // pending | approved | denied | expired | consumed
  std::string decided_by;
  std::string reason;
  int64_t requested_at = 0;
  int64_t expires_at = 0;
  int64_t decided_at = 0;
  int64_t consumed_at = 0;
};

struct HPolicy {
  std::string tool;
  std::string title;
  std::string description;
  bool enabled = true;
  bool approval_required = false;
  int64_t updated_at = 0;
};

struct ObjectFilter {
  std::string q;
  std::string kind;
  std::string domain;
  bool highvalue_only = false;
  int limit = 25;
  int offset = 0;
};

struct HGraph {
  std::vector<HObject> objects;
  std::vector<HEdge> edges;
};

// HOUND store. Uses its own SQLite connection on the core database file
// (hg_* tables). SharpHound graph data is stored locally in hg_objects /
// hg_edges; findings are derived from that snapshot at query time.
class HoundStore {
 public:
  explicit HoundStore(const std::string& path);
  ~HoundStore();
  HoundStore(const HoundStore&) = delete;
  HoundStore& operator=(const HoundStore&) = delete;

  void init();

  // ---- graph snapshot (local SharpHound ingest) ----
  HGraph load_graph();
  void replace_graph(const std::vector<HObject>& objects, const std::vector<HEdge>& edges);
  void clear_graph();

  // ---- imports ----
  void record_import(const HImport& imp);
  void update_import_job(int64_t job_id, const std::string& status, const std::string& error,
                         int files_total, int files_ok, int64_t finished_at);
  std::vector<HImport> list_imports(int limit);
  void clear_imports();

  // ---- meta ----
  void set_meta(const std::string& key, const std::string& value);
  std::string get_meta(const std::string& key, const std::string& def = "");

  // ---- MCP tool policy ----
  void seed_policy(const std::vector<HPolicy>& defaults);
  std::vector<HPolicy> list_policy();
  std::optional<HPolicy> get_policy(const std::string& tool);
  bool update_policy(const std::string& tool, std::optional<bool> enabled,
                     std::optional<bool> approval_required);

  // ---- approvals ----
  HApproval create_or_reuse_approval(const std::string& tool, const std::string& args,
                                     const std::string& args_hash, int64_t now,
                                     int64_t expires_at);
  std::optional<HApproval> get_approval(const std::string& id);
  std::vector<HApproval> list_approvals(const std::string& status, int limit);
  bool decide_approval(const std::string& id, bool approve, const std::string& actor,
                       const std::string& reason, int64_t now);
  bool consume_approval(const std::string& id, int64_t now);
  int expire_approvals(int64_t now);

  // ---- audit ----
  int64_t add_audit(const std::string& actor, const std::string& tool, const std::string& args,
                    const std::string& args_hash, const std::string& decision,
                    const std::string& reason, const std::string& approval_id);
  std::vector<nlohmann::json> list_audit(int limit, const std::string& tool,
                                         const std::string& decision);

 private:
  void exec_locked(const std::string& sql);
  void ensure_import_job_column();
  std::string get_meta_locked(const std::string& key, const std::string& def = "");

  sqlite3* db_ = nullptr;
  std::recursive_mutex mu_;
};

// JSON shape helpers shared by the API and the MCP layer.
nlohmann::json object_to_json(const HObject& o);
nlohmann::json finding_to_json(const HFinding& f);
nlohmann::json import_to_json(const HImport& i);
nlohmann::json approval_to_json(const HApproval& a);
nlohmann::json policy_to_json(const HPolicy& p);
nlohmann::json edge_to_json(const HEdge& e);

}  // namespace rc::hound
