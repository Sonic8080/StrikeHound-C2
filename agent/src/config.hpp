#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace rc {

struct Endpoint {
  std::string kind;  // https | wss | tcp
  std::string host;
  int port = 0;
  std::string path;
  bool tls = false;
};

struct AgentConfig {
  std::string tag;
  std::string psk_hex;
  std::vector<Endpoint> endpoints;
  int sleep_s = 10;
  int jitter = 20;
  int64_t kill_date = 0;
  bool tls_verify = false;
  std::string ver = "0.1.0";

  std::vector<uint8_t> psk() const;
};

// Reads the config slot from this EXE (or RC_AGENT_CONFIG for lab testing).
bool load_agent_config(AgentConfig& out, std::string& err);

// Parse a raw JSON config document (used by the loader and tests).
bool parse_agent_config_json(const std::string& text, AgentConfig& out, std::string& err);

}  // namespace rc
