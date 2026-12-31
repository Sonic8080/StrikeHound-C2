#pragma once

#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include <httplib.h>
#include <nlohmann/json.hpp>

#include "config.hpp"
#include "hound_store.hpp"
#include "store.hpp"

namespace rc::hound {

// Error carrying an HTTP status so service methods can fail cleanly.
struct ApiError : std::runtime_error {
  int status;
  ApiError(int s, const std::string& msg) : std::runtime_error(msg), status(s) {}
};

// HOUND GRAPH service: local SharpHound ZIP ingest into c2.db (hg_objects /
// hg_edges), Graph Intelligence (findings/paths) over that snapshot, HOUND
// Client Registry and the MCP Integration Layer (policy, approvals, audit).
// No external BloodHound CE application is contacted; the C2 owns the graph.
class HoundService {
 public:
  HoundService(const Config& cfg, Store& c2);
  HoundService(const HoundService&) = delete;
  HoundService& operator=(const HoundService&) = delete;

  void init();

  // ---- SharpHound ZIP ingest (parsed in-process and stored in c2.db) ----
  nlohmann::json import_blob(const std::string& filename, const std::string& bytes,
                             const std::string& actor);
  nlohmann::json status();
  nlohmann::json list_imports(int limit);

  // Operator-initiated data deletion: wipes the local AD graph and the C2's
  // import history rows. JWT-only at the route layer.
  nlohmann::json clear_data(const std::string& actor);

  // ---- graph queries (read from the local c2.db snapshot) ----
  nlohmann::json graph(const std::string& kinds_csv, int limit, const std::string& domain,
                       const std::string& q, const std::string& center, int depth);
  nlohmann::json search(const ObjectFilter& f);
  nlohmann::json object_detail(const std::string& id);
  nlohmann::json relationships(const std::string& id, const std::string& direction,
                               const std::string& rel, int limit, int offset);
  nlohmann::json path(const std::string& source, const std::string& target, int max_depth,
                      int limit);
  nlohmann::json findings(const std::string& severity, const std::string& kind,
                          const std::string& subject_id, int limit, int offset);
  nlohmann::json stats();
  nlohmann::json clients(const std::string& status_filter, const std::string& q, int limit,
                         int offset);

  // ---- MCP integration layer ----
  nlohmann::json authorize(const std::string& actor, const std::string& tool,
                           const nlohmann::json& args, const std::string& approval_id);
  nlohmann::json list_policy();
  nlohmann::json update_policy(const std::string& tool, std::optional<bool> enabled,
                               std::optional<bool> approval_required, const std::string& actor);
  nlohmann::json list_approvals(const std::string& status, int limit);
  nlohmann::json decide_approval(const std::string& id, bool approve, const std::string& actor,
                                 const std::string& reason);
  nlohmann::json list_audit(int limit, const std::string& tool, const std::string& decision);

  HoundStore& store() { return store_; }
  Store& c2() { return c2_; }

 private:
  const Config& cfg_;
  Store& c2_;
  HoundStore store_;
  std::mutex import_mu_;
};

void register_hound_routes(httplib::Server& svr, const Config& cfg, HoundService& hound);

}  // namespace rc::hound
