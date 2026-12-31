#pragma once

#include <string>

namespace rc {

struct Config {
  int port = 8080;
  std::string bind_addr = "0.0.0.0";
  std::string data_dir = "/data";
  std::string db_path = "/data/c2.db";
  std::string payload_dir = "/data/payloads";
  std::string cert_dir = "/data/certs";
  std::string template_path = "/data/templates/strikehound-agent.exe";
  std::string tools_dir = "/opt/tools";
  std::string panel_dir;
  std::string admin_user = "admin";
  std::string admin_pass;
  std::string jwt_secret;
  std::string api_key;
  std::string mcp_url = "http://127.0.0.1:8081/mcp";
  std::string c2_public_url = "http://127.0.0.1:8080";
  bool jwt_generated = false;
  bool dev_cors = false;

  static Config from_env();
};

}  // namespace rc
