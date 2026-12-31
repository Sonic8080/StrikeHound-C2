#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "config.hpp"
#include "store.hpp"

namespace rc {

struct BuildSpec {
  std::string name;
  nlohmann::json endpoints;
  int sleep_s = 10;
  int jitter = 20;
  int64_t kill_date = 0;
  bool tls_verify = false;
  bool hidden_console = false;
  std::string password;
};

struct ToolFileInfo {
  std::string rel;
  int64_t size = 0;
  std::string sha256;
};

struct ToolInfo {
  std::string id;
  std::string name;
  std::string description;
  std::string entry;
  std::string run;
  std::string artifact;  // rel path of the file pushed to the target
  std::string source;    // upstream repository or vendor URL
  std::string ref;       // pinned tag or commit the artifact came from
  std::string license;
  std::string reason;
  std::vector<ToolFileInfo> files;
  int64_t size = 0;  // artifact size in bytes
  bool available = false;
};

// Accepts the operator-supplied endpoint list and rewrites it with only the
// known keys and defaulted paths. Returns false with *err on bad input.
bool normalize_endpoints(nlohmann::json& endpoints, std::string* err);

// Scans <root>/<id>/manifest.json for every tool directory. A tool whose
// manifest names files it does not ship is reported unavailable rather than
// omitted, so the panel can tell the operator what is missing. Results are
// cached per directory state because the catalog endpoint is polled.
std::vector<ToolInfo> scan_tools(const std::string& root);
std::optional<ToolInfo> scan_tool(const std::string& root, const std::string& id);

// Reads the artifact a tool's manifest names. Refuses unavailable tools and
// anything over the 64 MB push limit.
bool read_tool_artifact(const std::string& root, const ToolInfo& tool, std::string& out,
                        std::string& err);

// Copies the template EXE, patches the config slot and optionally flips the PE
// subsystem to GUI. The artifact never carries tools: those are pushed later
// to a live session. Returns nullopt with *err set when the template or the
// spec is unusable.
std::optional<Payload> build_payload(Store& store, const Config& cfg, const BuildSpec& spec,
                                     const std::string& actor, std::string& err);

// Re-derives the traffic key from a candidate password and compares it with the
// verifier recorded at build time. Returns false for payloads without a
// password or on a mismatch.
bool verify_payload_password(const Payload& payload, const std::string& password);

}  // namespace rc
