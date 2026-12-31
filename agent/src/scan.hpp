#pragma once

#include <string>

namespace rc {

// Local exposure scan: host facts, Windows default-configuration checks and
// build-based CVE matches that route to privilege escalation or lateral
// movement. Returns the report as pretty-printed JSON.
std::string exploit_scan_json();

}  // namespace rc
