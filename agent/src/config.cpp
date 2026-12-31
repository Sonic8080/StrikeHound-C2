#include "config.hpp"

#include <windows.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <nlohmann/json.hpp>

#include "config_slot.hpp"
#include "crypto.hpp"
#include "winutil.hpp"

namespace rc {

using json = nlohmann::json;

namespace {

uint32_t read_u32_le(const unsigned char* p) {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

std::string self_path() {
  wchar_t buf[32768];
  const DWORD n = GetModuleFileNameW(nullptr, buf, 32768);
  if (n == 0 || n >= 32768) return {};
  return wide_to_utf8(std::wstring(buf, n));
}

bool read_file_binary(const std::string& path, std::string& out, size_t max_size) {
  std::ifstream f(path, std::ios::binary);
  if (!f) return false;
  f.seekg(0, std::ios::end);
  const std::streamoff len = f.tellg();
  if (len < 0 || static_cast<size_t>(len) > max_size) return false;
  out.resize(static_cast<size_t>(len));
  f.seekg(0, std::ios::beg);
  if (len > 0) f.read(out.data(), len);
  return static_cast<bool>(f) || f.eof();
}

}  // namespace

std::vector<uint8_t> AgentConfig::psk() const { return hex_decode(psk_hex); }

bool parse_agent_config_json(const std::string& text, AgentConfig& out, std::string& err) {
  json j;
  try {
    j = json::parse(text);
  } catch (const std::exception& e) {
    err = std::string("config json parse failed: ") + e.what();
    return false;
  }
  if (!j.is_object()) {
    err = "config must be a json object";
    return false;
  }

  out.tag = j.value("tag", "");
  out.psk_hex = j.value("psk", "");
  out.sleep_s = j.value("sleep", 10);
  out.jitter = j.value("jitter", 20);
  out.kill_date = j.value("kill_date", static_cast<int64_t>(0));
  out.tls_verify = j.value("tls_verify", false);
  out.ver = j.value("ver", "0.1.0");
  out.sleep_s = std::clamp(out.sleep_s, 1, 3600);
  out.jitter = std::clamp(out.jitter, 0, 90);

  out.endpoints.clear();
  if (j.contains("endpoints") && j["endpoints"].is_array()) {
    for (const auto& e : j["endpoints"]) {
      if (!e.is_object()) continue;
      Endpoint ep;
      ep.kind = e.value("kind", "");
      ep.host = e.value("host", "");
      ep.port = e.value("port", 0);
      ep.path = e.value("path", "");
      ep.tls = e.value("tls", ep.kind == "https" || ep.kind == "wss");
      if (ep.kind.empty() || ep.host.empty() || ep.port <= 0 || ep.port > 65535) continue;
      out.endpoints.push_back(std::move(ep));
    }
  }

  if (out.tag.size() != 16 || hex_decode(out.psk_hex).size() != 32 ||
      out.endpoints.empty()) {
    err = "config incomplete (tag/psk/endpoints)";
    return false;
  }
  return true;
}

bool load_agent_config(AgentConfig& out, std::string& err) {
  if (const char* override_path = std::getenv("RC_AGENT_CONFIG")) {
    if (*override_path) {
      std::string text;
      if (!read_file_binary(override_path, text, 64u * 1024u * 1024u)) {
        err = "cannot read RC_AGENT_CONFIG file";
        return false;
      }
      return parse_agent_config_json(text, out, err);
    }
  }

  const std::string path = self_path();
  if (path.empty()) {
    err = "cannot resolve module path";
    return false;
  }
  std::string image;
  if (!read_file_binary(path, image, 64u * 1024u * 1024u)) {
    err = "cannot read own image";
    return false;
  }

  const std::string magic(kConfigMagic, sizeof(kConfigMagic));
  const size_t pos = image.find(magic);
  if (pos == std::string::npos) {
    err = "config marker not found (unpatched template)";
    return false;
  }
  if (pos + kConfigPrefixSize > image.size()) {
    err = "truncated config slot";
    return false;
  }

  const auto* raw = reinterpret_cast<const unsigned char*>(image.data());
  if (raw[pos + 7] != kConfigVersion) {
    err = "config version mismatch";
    return false;
  }
  const uint32_t len = read_u32_le(raw + pos + 8);
  if (len == 0 || len > kConfigSlotSize ||
      pos + kConfigPrefixSize + len > image.size()) {
    err = "bad config length";
    return false;
  }

  const std::string text = image.substr(pos + kConfigPrefixSize, len);
  return parse_agent_config_json(text, out, err);
}

}  // namespace rc
