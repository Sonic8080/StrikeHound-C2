#pragma once

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <ctime>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace rc::hound {

inline std::string to_lower(std::string s) {
  for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

inline std::string to_upper(std::string s) {
  for (auto& c : s) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  return s;
}

inline std::string trim(std::string s) {
  size_t a = 0;
  size_t b = s.size();
  while (a < b && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
  while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
  return s.substr(a, b - a);
}

inline bool starts_with(const std::string& s, const std::string& p) {
  return s.size() >= p.size() && s.compare(0, p.size(), p) == 0;
}

inline bool ends_with(const std::string& s, const std::string& p) {
  return s.size() >= p.size() && s.compare(s.size() - p.size(), p.size(), p) == 0;
}

// Reads a field as a string. Strings pass through; numbers and booleans become
// their decimal / true / false spelling; anything else yields the fallback.
inline std::string jstr(const nlohmann::json& j, const char* key,
                        const std::string& def = "") {
  if (!j.is_object()) return def;
  auto it = j.find(key);
  if (it == j.end() || it->is_null()) return def;
  if (it->is_string()) return it->get<std::string>();
  if (it->is_boolean()) return it->get<bool>() ? "true" : "false";
  if (it->is_number_integer()) return std::to_string(it->get<int64_t>());
  if (it->is_number_unsigned()) return std::to_string(it->get<uint64_t>());
  if (it->is_number_float()) return std::to_string(it->get<double>());
  return def;
}

inline bool jbool(const nlohmann::json& j, const char* key, bool def = false) {
  if (!j.is_object()) return def;
  auto it = j.find(key);
  if (it == j.end() || it->is_null()) return def;
  if (it->is_boolean()) return it->get<bool>();
  if (it->is_number_integer()) return it->get<int64_t>() != 0;
  if (it->is_string()) {
    const std::string v = to_lower(it->get<std::string>());
    return v == "true" || v == "1" || v == "yes";
  }
  return def;
}

// Tri-state bool: -1 absent, 0 false, 1 true.
inline int jbool_tri(const nlohmann::json& j, const char* key) {
  if (!j.is_object()) return -1;
  auto it = j.find(key);
  if (it == j.end() || it->is_null()) return -1;
  if (it->is_boolean()) return it->get<bool>() ? 1 : 0;
  if (it->is_number_integer()) return it->get<int64_t>() != 0 ? 1 : 0;
  if (it->is_string()) {
    const std::string v = to_lower(it->get<std::string>());
    if (v == "true" || v == "1") return 1;
    if (v == "false" || v == "0") return 0;
  }
  return -1;
}

inline int64_t jint(const nlohmann::json& j, const char* key, int64_t def = 0) {
  if (!j.is_object()) return def;
  auto it = j.find(key);
  if (it == j.end() || it->is_null()) return def;
  if (it->is_number_integer()) return it->get<int64_t>();
  if (it->is_number_unsigned()) return static_cast<int64_t>(it->get<uint64_t>());
  if (it->is_number_float()) return static_cast<int64_t>(it->get<double>());
  if (it->is_string()) {
    try {
      return std::stoll(it->get<std::string>());
    } catch (...) {
      return def;
    }
  }
  return def;
}

inline std::vector<nlohmann::json> jarr(const nlohmann::json& j, const char* key) {
  std::vector<nlohmann::json> out;
  if (!j.is_object()) return out;
  auto it = j.find(key);
  if (it == j.end() || !it->is_array()) return out;
  out.reserve(it->size());
  for (const auto& x : *it) out.push_back(x);
  return out;
}

inline std::vector<std::string> jstr_list(const nlohmann::json& j, const char* key) {
  std::vector<std::string> out;
  if (!j.is_object()) return out;
  auto it = j.find(key);
  if (it == j.end() || !it->is_array()) return out;
  for (const auto& x : *it) {
    if (x.is_string()) out.push_back(x.get<std::string>());
  }
  return out;
}

inline std::string iso_time(int64_t ms) {
  if (ms <= 0) return "";
  const std::time_t t = static_cast<std::time_t>(ms / 1000);
  std::tm tm{};
  gmtime_r(&t, &tm);
  char buf[32];
  std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm);
  return buf;
}

// Hostnames from AD (FQDN `WS01.corp.local`), sessions (`WS01`, `CORP\WS01`)
// and samAccountName (`WS01$`) all reduce to the same lookup key: the first
// DNS label, lowercased, without a NetBIOS prefix or machine-account suffix.
inline std::string norm_host_key(const std::string& raw) {
  std::string s = trim(raw);
  const auto slash = s.find_last_of('\\');
  if (slash != std::string::npos) s = s.substr(slash + 1);
  while (!s.empty() && s.back() == '$') s.pop_back();
  const auto dot = s.find('.');
  if (dot != std::string::npos) s = s.substr(0, dot);
  return to_lower(trim(s));
}

// BloodHound labels group names as `DOMAIN ADMINS@CORP.LOCAL`. The short name
// strips the `@domain` suffix for display while the upper label stays intact.
inline std::string short_label(const std::string& kind, const std::string& display_name,
                               const std::string& name, const std::string& domain) {
  const std::string base = !display_name.empty() ? display_name : name;
  if (kind == "Group" || kind == "User" || kind == "GPO" || kind == "OU") {
    const auto at = base.find('@');
    if (at != std::string::npos && at > 0) return base.substr(0, at);
  }
  if (kind == "Computer") {
    const auto dot = base.find('.');
    if (dot != std::string::npos && dot > 0) return base.substr(0, dot);
  }
  if (kind == "Domain") {
    const auto dot = base.find('.');
    if (dot != std::string::npos && dot > 0) return base.substr(0, dot);
  }
  if (base.empty()) return domain.empty() ? name : domain;
  return base;
}

}  // namespace rc::hound
