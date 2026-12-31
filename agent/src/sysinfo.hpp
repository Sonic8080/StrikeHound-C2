#pragma once

#include <nlohmann/json.hpp>
#include <string>

namespace rc {

struct SysInfo {
  std::string hostname;
  std::string username;
  std::string domain;
  std::string os;
  std::string arch;
  std::string integrity;
  nlohmann::json ips = nlohmann::json::array();
  int pid = 0;
  int ppid = 0;
  int64_t uptime_ms = 0;
};

SysInfo collect_sysinfo();
nlohmann::json sysinfo_json();

// Token user, integrity level and enabled privileges as plain text.
std::string whoami_text();

}  // namespace rc
