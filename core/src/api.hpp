#pragma once

#include <httplib.h>

#include "beacon.hpp"
#include "config.hpp"
#include "hound/hound_api.hpp"
#include "listeners.hpp"
#include "store.hpp"
#include "terminal.hpp"

namespace rc {

void register_routes(httplib::Server& svr, const Config& cfg, Store& store,
                     BeaconEngine& engine, ListenerManager& listeners,
                     TerminalHub& terminal, hound::HoundService& hound);

}  // namespace rc
