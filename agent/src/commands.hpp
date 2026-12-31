#pragma once

#include <cstdint>
#include <string>

#include <nlohmann/json.hpp>

namespace rc {

struct AgentState {
  int sleep_s = 10;
  int jitter = 20;
  int64_t kill_date = 0;
  bool exit_requested = false;
  std::string sid_hex;
};

struct CommandResult {
  bool ok = true;
  std::string output;
  std::string error;
  bool b64 = false;
};

CommandResult run_command(const std::string& type, const nlohmann::json& args,
                          AgentState& st);

// Launches a copy of this executable with `--resume <sid>` and no console
// window (the restart behind reconnect).
bool spawn_self_mode(const std::string& mode, const std::string& sid_hex, std::string& err);

}  // namespace rc
