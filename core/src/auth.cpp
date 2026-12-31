#include "auth.hpp"

#include <nlohmann/json.hpp>

#include "util.hpp"

namespace rc {

using json = nlohmann::json;

std::string sign_token(const Config& cfg, const std::string& sub, int64_t ttl_ms) {
  const int64_t now = now_ms();
  json header = {{"alg", "HS256"}, {"typ", "JWT"}};
  json payload = {{"sub", sub}, {"iat", now}, {"exp", now + ttl_ms}};
  const std::string signing = b64url(header.dump()) + "." + b64url(payload.dump());
  return signing + "." + b64url(hmac_sha256(cfg.jwt_secret, signing));
}

std::optional<Claims> verify_token(const Config& cfg, const std::string& token) {
  const auto first = token.find('.');
  if (first == std::string::npos) return std::nullopt;
  const auto second = token.find('.', first + 1);
  if (second == std::string::npos) return std::nullopt;
  if (token.find('.', second + 1) != std::string::npos) return std::nullopt;

  const std::string signing = token.substr(0, second);
  const std::string sig = token.substr(second + 1);
  const std::string expected = b64url(hmac_sha256(cfg.jwt_secret, signing));
  if (!const_time_eq(sig, expected)) return std::nullopt;

  try {
    const auto payload = json::parse(b64url_decode(token.substr(first + 1, second - first - 1)));
    Claims c;
    c.sub = payload.value("sub", "");
    c.exp_ms = payload.value("exp", static_cast<int64_t>(0));
    if (c.sub.empty() || c.exp_ms <= now_ms()) return std::nullopt;
    return c;
  } catch (...) {
    return std::nullopt;
  }
}

}  // namespace rc