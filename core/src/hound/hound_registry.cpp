#include "hound_registry.hpp"

#include <algorithm>
#include <cctype>
#include <unordered_map>
#include <unordered_set>

#include "hound_util.hpp"
#include "liveness.hpp"
#include "util.hpp"

namespace rc::hound {

bool valid_host_key(const std::string& key) {
  if (key.empty() || key.size() > 63) return false;
  if (starts_with(key, "s-1-")) return false;
  if (key.front() == '-' || key.back() == '-') return false;
  for (const unsigned char c : key) {
    if (!std::isalnum(c) && c != '-' && c != '_') return false;
  }
  return true;
}

std::string computer_host_key(const HObject& o) {
  std::string hk = to_lower(trim(o.host_key));
  if (valid_host_key(hk)) return hk;
  hk = norm_host_key(o.sam);
  if (valid_host_key(hk)) return hk;
  hk = norm_host_key(o.display_name);
  if (valid_host_key(hk)) return hk;
  return hk;
}

nlohmann::json session_summary(const rc::Session& s, int64_t now) {
  nlohmann::json ips = nlohmann::json::array();
  try {
    auto parsed = nlohmann::json::parse(s.ips.empty() ? "[]" : s.ips);
    if (parsed.is_array()) ips = parsed;
  } catch (...) {
    ips = nlohmann::json::array();
  }
  return {{"sid", s.sid},
          {"hostname", s.hostname},
          {"host_key", norm_host_key(s.hostname)},
          {"username", s.username},
          {"domain", s.domain},
          {"os", s.os},
          {"arch", s.arch},
          {"integrity", s.integrity},
          {"ips", ips},
          {"transport", s.transport},
          {"pid", s.pid},
          {"sleep", s.sleep_s},
          {"jitter", s.jitter},
          {"alive", s.alive},
          {"online", session_online(s, now)},
          {"first_seen", s.first_seen},
          {"last_seen", s.last_seen},
          {"last_seen_time", iso_time(s.last_seen)},
          {"note", s.note}};
}

ClientStatus match_client(const HObject& computer, const std::vector<rc::Session>& sessions,
                          int64_t now) {
  ClientStatus cs;
  cs.host_key = computer_host_key(computer);
  if (!valid_host_key(cs.host_key)) {
    cs.status = "UNKNOWN";
    cs.reason = "computer object has no usable hostname; cannot match a HOUND Client";
    return cs;
  }

  const rc::Session* best_any = nullptr;
  const rc::Session* best_online = nullptr;
  for (const auto& s : sessions) {
    if (norm_host_key(s.hostname) != cs.host_key) continue;
    if (!best_any || s.last_seen > best_any->last_seen) best_any = &s;
    if (session_online(s, now) && (!best_online || s.last_seen > best_online->last_seen)) {
      best_online = &s;
    }
  }

  if (!best_any) {
    cs.status = "NOT REGISTERED";
    cs.reason = "no HOUND Client session has reported this hostname";
    return cs;
  }

  cs.registered = true;
  const rc::Session* pick = best_online ? best_online : best_any;
  cs.online = best_online != nullptr;
  cs.status = cs.online ? "ACTIVE" : "OFFLINE";
  cs.last_seen = pick->last_seen;
  cs.reason = cs.online ? "matched an online HOUND Client session"
                        : "matched a HOUND Client session whose heartbeat is stale";
  cs.session = session_summary(*pick, now);
  return cs;
}

nlohmann::json client_status_to_json(const ClientStatus& c) {
  return {{"status", c.status},
          {"registered", c.registered},
          {"online", c.online},
          {"host_key", c.host_key},
          {"reason", c.reason},
          {"last_seen", c.last_seen},
          {"last_seen_time", iso_time(c.last_seen)},
          {"session", c.session}};
}

namespace {

int status_rank(const std::string& s) {
  if (s == "ACTIVE") return 0;
  if (s == "OFFLINE") return 1;
  if (s == "NOT REGISTERED") return 2;
  return 3;
}

}  // namespace

nlohmann::json build_clients_report(const std::vector<HObject>& objects,
                                    const std::vector<rc::Session>& sessions, int64_t now,
                                    const std::string& status_filter, const std::string& q,
                                    int limit, int offset, int64_t* total) {
  limit = std::clamp(limit, 1, 5000);
  offset = std::max(offset, 0);
  const std::string sf = to_upper(trim(status_filter));
  const std::string ql = to_lower(trim(q));

  nlohmann::json counts = {{"ACTIVE", 0}, {"OFFLINE", 0}, {"NOT REGISTERED", 0}, {"UNKNOWN", 0}};
  std::unordered_set<std::string> ad_host_keys;
  nlohmann::json rows = nlohmann::json::array();

  for (const auto& o : objects) {
    if (o.kind != "Computer") continue;
    const ClientStatus cs = match_client(o, sessions, now);
    if (valid_host_key(cs.host_key)) ad_host_keys.insert(cs.host_key);
    counts[cs.status] = counts[cs.status].get<int64_t>() + 1;

    if (!sf.empty() && cs.status != sf) continue;
    if (!ql.empty()) {
      const std::string hay = to_lower(o.name + " " + o.display_name + " " + o.sam + " " +
                                      o.host_key + " " + o.id + " " + o.description);
      if (hay.find(ql) == std::string::npos) continue;
    }
    nlohmann::json row = object_to_json(o);
    row["client"] = client_status_to_json(cs);
    row["client_status"] = cs.status;
    rows.push_back(std::move(row));
  }

  std::sort(rows.begin(), rows.end(), [](const nlohmann::json& a, const nlohmann::json& b) {
    const std::string sa = a.value("client_status", "UNKNOWN");
    const std::string sb = b.value("client_status", "UNKNOWN");
    if (status_rank(sa) != status_rank(sb)) return status_rank(sa) < status_rank(sb);
    return a.value("name", "") < b.value("name", "");
  });

  if (total) *total = static_cast<int64_t>(rows.size());
  nlohmann::json page = nlohmann::json::array();
  for (int i = offset; i < static_cast<int>(rows.size()) && static_cast<int>(page.size()) < limit; ++i) {
    page.push_back(std::move(rows[i]));
  }

  // Sessions that did not match any AD computer: still visible so the operator
  // can see a beacon that has no corresponding graph object.
  nlohmann::json unmatched = nlohmann::json::array();
  for (const auto& s : sessions) {
    const std::string hk = norm_host_key(s.hostname);
    if (valid_host_key(hk) && ad_host_keys.count(hk)) continue;
    nlohmann::json row = session_summary(s, now);
    row["status"] = session_online(s, now) ? "UNMATCHED" : "UNMATCHED OFFLINE";
    unmatched.push_back(std::move(row));
  }
  std::sort(unmatched.begin(), unmatched.end(), [](const nlohmann::json& a, const nlohmann::json& b) {
    const bool ao = a.value("online", false);
    const bool bo = b.value("online", false);
    if (ao != bo) return ao > bo;
    return a.value("last_seen", int64_t{0}) > b.value("last_seen", int64_t{0});
  });

  return {{"clients", page},
          {"total", total ? *total : 0},
          {"counts", counts},
          {"unmatched_sessions", unmatched},
          {"unmatched_count", unmatched.size()},
          {"generated_at", now},
          {"generated_time", iso_time(now)},
          {"heartbeat_window_ms", kSessionOfflineMs}};
}

}  // namespace rc::hound
