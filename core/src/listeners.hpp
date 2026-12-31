#pragma once

#include <atomic>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <httplib.h>

#include "beacon.hpp"
#include "config.hpp"
#include "store.hpp"
#include "terminal.hpp"

namespace rc {

// Owns one thread per listener. TLS listeners serve both the HTTPS beacon
// endpoint and the WSS socket on the same port; TCP listeners speak raw frames.
class ListenerManager {
 public:
  ListenerManager(Store& store, BeaconEngine& engine, TerminalHub& terminal, Config& cfg);
  ~ListenerManager();

  ListenerManager(const ListenerManager&) = delete;
  ListenerManager& operator=(const ListenerManager&) = delete;

  // Generates the self-signed cert pair used by every TLS listener.
  bool ensure_cert(std::string& err);

  bool start(const std::string& id, std::string& err);
  bool stop(const std::string& id);
  void stop_all();
  void restore();
  bool is_running(const std::string& id);

 private:
  struct Running {
    std::string kind;
    std::string bind_host;
    int bind_port = 0;
    std::shared_ptr<httplib::Server> http;
    std::thread accept_thread;
    std::atomic<bool> stopping{false};
    std::atomic<int> stage{0};  // 0 starting, 1 bound, -1 failed
    std::string error;
    int listen_fd = -1;
    std::mutex conn_mu;
    std::vector<std::thread> conns;
  };

  void configure_routes(httplib::Server& svr);
  void run_tls(const std::string& id, std::shared_ptr<Running> r);
  void run_tcp(const std::string& id, std::shared_ptr<Running> r);
  void serve_tcp_conn(std::shared_ptr<Running> r, int fd, const std::string& ip);

  std::string cert_path() const;
  std::string key_path() const;

  Store& store_;
  BeaconEngine& engine_;
  TerminalHub& terminal_;
  Config& cfg_;
  std::mutex mu_;
  std::map<std::string, std::shared_ptr<Running>> running_;
};

}  // namespace rc
