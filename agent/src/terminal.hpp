#pragma once

#include "config.hpp"
#include "frame.hpp"

namespace rc {

// Starts the detached persistent-shell worker once the agent has a session id.
// The worker keeps one ConPTY shell alive per epoch and streams it over
// FrameType::Terminal frames on the existing endpoints.
void start_terminal_worker(const AgentConfig& cfg, const Sid& sid);

}  // namespace rc
