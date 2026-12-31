#include <httplib.h>

#include <chrono>
#include <condition_variable>
#include <exception>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <thread>

#include "api.hpp"
#include "beacon.hpp"
#include "config.hpp"
#include "hound/hound_api.hpp"
#include "liveness.hpp"
#include "listeners.hpp"
#include "terminal.hpp"
#include "store.hpp"
#include "util.hpp"

int main() {
  using namespace rc;
  try {
    Config cfg = Config::from_env();
    if (cfg.jwt_generated) {
      std::cerr << "[c2-core] WARNING: JWT_SECRET not set, using ephemeral secret\n";
    }

    std::error_code ec;
    std::filesystem::create_directories(cfg.data_dir, ec);
    std::filesystem::create_directories(cfg.payload_dir, ec);
    std::filesystem::create_directories(cfg.cert_dir, ec);
    std::filesystem::create_directories(cfg.data_dir + "/templates", ec);

    Store store(cfg.db_path);
    store.init();

    BeaconEngine engine(store);
    TerminalHub terminal(store);
    ListenerManager listeners(store, engine, terminal, cfg);

    // HOUND GRAPH shares the core database file with its own SQLite connection
    // and schema (hg_*); existing C2 tables are never touched by it.
    hound::HoundService hound(cfg, store);
    hound.init();

    std::string cert_err;
    if (!listeners.ensure_cert(cert_err)) {
      std::cerr << "[c2-core] cert generation failed: " << cert_err << "\n";
    }

    httplib::Server svr;
    // Task args topped out around 12 MB; SharpHound archives are an order of
    // magnitude larger, so the request cap is raised for /api/hound/imports.
    svr.set_payload_max_length(256 * 1024 * 1024);
    svr.new_task_queue = [] { return new httplib::ThreadPool(32); };

    register_routes(svr, cfg, store, engine, listeners, terminal, hound);

    std::cout << "[c2-core] v0.1.0 listening on " << cfg.bind_addr << ":" << cfg.port
              << " db=" << cfg.db_path << std::endl;
    if (!std::filesystem::exists(cfg.template_path)) {
      std::cerr << "[c2-core] WARNING: agent template missing at " << cfg.template_path
                << " (payload builds will fail)\n";
    }

    listeners.restore();

    // A task handed to an agent that then goes away (exit, crash, kill date,
    // network loss) otherwise sits in "sent" forever and the operator waits on
    // a result that cannot arrive. The same tick reaps sessions whose control
    // worker stopped checking in: one session_offline event per online->offline
    // edge, emitted within a second of the window expiring.
    std::mutex sweep_mu;
    std::condition_variable_any sweep_cv;
    std::jthread sweeper([&store, &sweep_mu, &sweep_cv](std::stop_token stop) {
      std::unique_lock<std::mutex> lock(sweep_mu, std::defer_lock);
      while (!stop.stop_requested()) {
        lock.lock();
        sweep_cv.wait_for(lock, stop, std::chrono::seconds(1), [] { return false; });
        lock.unlock();
        if (stop.stop_requested()) break;
        try {
          const int64_t now = now_ms();
          for (const auto& s : store.reap_offline_sessions(now, kSessionOfflineMs)) {
            store.add_event("system", "session_offline",
                            "sid=" + s.sid + " host=" + s.hostname +
                                " silent_ms=" + std::to_string(now - s.last_seen));
          }
          store.expire_overdue_tasks(now);
        } catch (const std::exception& e) {
          std::cerr << "[c2-core] sweep failed: " << e.what() << "\n";
        }
      }
    });

    if (!svr.listen(cfg.bind_addr, cfg.port)) {
      std::cerr << "[c2-core] failed to bind " << cfg.bind_addr << ":" << cfg.port
                << std::endl;
      listeners.stop_all();
      return 1;
    }
    listeners.stop_all();
  } catch (const std::exception& e) {
    std::cerr << "[c2-core] fatal: " << e.what() << std::endl;
    return 1;
  }
  return 0;
}
