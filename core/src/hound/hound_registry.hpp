#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "hound_store.hpp"
#include "store.hpp"

namespace rc::hound {

// Client Registry / Heartbeat matching: joins AD computer objects from the
// graph snapshot with live HOUND Client sessions from the core Store.
// AD facts (kind, name, OS, rights) and live client status are kept separate;
// a graph object is never duplicated per session.

struct ClientStatus {
  std::string status = "UNKNOWN";  // ACTIVE | OFFLINE | NOT REGISTERED | UNKNOWN
  bool registered = false;
  bool online = false;
  int64_t last_seen = 0;
  std::string host_key;
  std::string reason;
  nlohmann::json session = nullptr;
};

// A host key must look like a machine name, not a SID or GUID that leaked in
// as a display name for an unresolved placeholder object.
bool valid_host_key(const std::string& key);

std::string computer_host_key(const HObject& o);

nlohmann::json session_summary(const rc::Session& s, int64_t now);

ClientStatus match_client(const HObject& computer, const std::vector<rc::Session>& sessions,
                          int64_t now);

nlohmann::json client_status_to_json(const ClientStatus& c);

// Full registry report: every AD computer with its live client status, counts
// per status, and sessions that did not match any AD computer.
nlohmann::json build_clients_report(const std::vector<HObject>& objects,
                                    const std::vector<rc::Session>& sessions, int64_t now,
                                    const std::string& status_filter, const std::string& q,
                                    int limit, int offset, int64_t* total = nullptr);

}  // namespace rc::hound
