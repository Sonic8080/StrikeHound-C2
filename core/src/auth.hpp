#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include "config.hpp"

namespace rc {

struct Claims {
  std::string sub;
  int64_t exp_ms = 0;
};

std::string sign_token(const Config& cfg, const std::string& sub,
                       int64_t ttl_ms = 12LL * 3600 * 1000);

std::optional<Claims> verify_token(const Config& cfg, const std::string& token);

}  // namespace rc