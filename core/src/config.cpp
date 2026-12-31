#include "config.hpp"

#include <cstdlib>
#include <stdexcept>

#include "util.hpp"

namespace rc {

namespace {
std::string env(const char* key, const std::string& def = "") {
  const char* v = std::getenv(key);
  return v ? std::string(v) : def;
}

bool env_bool(const char* key, bool def) {
  const std::string v = env(key);
  if (v.empty()) return def;
  return v == "1" || v == "true" || v == "TRUE" || v == "yes" || v == "on";
}
}  // namespace

Config Config::from_env() {
  Config c;
  c.port = std::stoi(env("PORT", "8080"));
  c.bind_addr = env("BIND_ADDR", "0.0.0.0");
  c.data_dir = env("DATA_DIR", "/data");
  c.db_path = env("DB_PATH", c.data_dir + "/c2.db");
  c.payload_dir = env("PAYLOAD_DIR", c.data_dir + "/payloads");
  c.cert_dir = env("CERT_DIR", c.data_dir + "/certs");
  c.template_path = env("AGENT_TEMPLATE", c.data_dir + "/templates/strikehound-agent.exe");
  c.tools_dir = env("TOOLS_DIR", "/opt/tools");
  c.panel_dir = env("PANEL_DIR");
  c.admin_user = env("ADMIN_USER", "admin");
  c.admin_pass = env("ADMIN_PASS");
  c.api_key = env("MCP_API_KEY");
  c.jwt_secret = env("JWT_SECRET");
  c.mcp_url = env("MCP_PUBLIC_URL", "http://127.0.0.1:8081/mcp");
  c.c2_public_url = env("C2_PUBLIC_URL", "http://127.0.0.1:8080");
  c.dev_cors = env_bool("DEV_CORS", false);

  if (c.admin_pass.empty()) throw std::runtime_error("ADMIN_PASS is required");
  if (c.jwt_secret.empty()) {
    c.jwt_secret = random_bytes_hex(32);
    c.jwt_generated = true;
  }
  return c;
}

}  // namespace rc
