#pragma once

#include <cstdint>

#include "store.hpp"

namespace rc {

// Liveness is driven by the agent's control worker: a Terminal frame per loop,
// which the core parks for at most kAgentIdleHoldMs when no shell is active
// (TerminalHub::handle). A live agent therefore checks in roughly every
// kAgentIdleHoldMs plus one round trip regardless of its beacon sleep, and a
// killed process or cut connection simply stops the check-ins.
//
// Three missed heartbeats mark the session offline. The old fixed 45 s window
// ignored that cadence: a dead agent kept reading "online" for the remainder
// of the window plus however stale last_seen already was when it died.
constexpr int64_t kAgentIdleHoldMs = 4000;
constexpr int64_t kSessionOfflineMs = 3 * kAgentIdleHoldMs;

inline bool session_online(const Session& s, int64_t now) {
  return s.alive && now - s.last_seen < kSessionOfflineMs;
}

}  // namespace rc
