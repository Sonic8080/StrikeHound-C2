#include "listeners.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <cerrno>
#include <chrono>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>

#include "crypto.hpp"

namespace rc {

namespace {

constexpr size_t kMaxFrameBytes = 8u * 1024u * 1024u + 53u;
constexpr uint32_t kMaxPlaintext = 8u * 1024u * 1024u;
constexpr int kHttpsWaitMs = 10000;
constexpr int kSocketWaitMs = 10000;
constexpr int kIdleTimeoutSec = 120;

bool gen_cert_pair(const std::string& cert_path, const std::string& key_path,
                   std::string& err) {
  EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
  if (!kctx) {
    err = "EVP_PKEY_CTX_new_id failed";
    return false;
  }
  EVP_PKEY* pkey = nullptr;
  bool ok = EVP_PKEY_keygen_init(kctx) == 1 &&
            EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 2048) == 1 &&
            EVP_PKEY_keygen(kctx, &pkey) == 1;
  EVP_PKEY_CTX_free(kctx);
  if (!ok || !pkey) {
    err = "RSA keygen failed";
    return false;
  }

  X509* x509 = X509_new();
  if (!x509) {
    EVP_PKEY_free(pkey);
    err = "X509_new failed";
    return false;
  }

  X509_set_version(x509, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(x509), static_cast<long>(time(nullptr)));
  X509_gmtime_adj(X509_get_notBefore(x509), 0);
  X509_gmtime_adj(X509_get_notAfter(x509), 825L * 24 * 3600);
  X509_set_pubkey(x509, pkey);

  X509_NAME* name = X509_get_subject_name(x509);
  X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                             reinterpret_cast<const unsigned char*>("strikehound-c2"), -1, -1,
                             0);
  X509_set_issuer_name(x509, name);

  auto add_ext = [&](int nid, const char* value) {
    X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, nullptr, nid, value);
    if (ext) {
      X509_add_ext(x509, ext, -1);
      X509_EXTENSION_free(ext);
    }
  };
  add_ext(NID_basic_constraints, "CA:FALSE");
  add_ext(NID_key_usage, "critical,digitalSignature,keyEncipherment");
  add_ext(NID_ext_key_usage, "serverAuth");

  ok = X509_sign(x509, pkey, EVP_sha256()) > 0;

  if (ok) {
    std::error_code ec;
    std::filesystem::create_directories(
        std::filesystem::path(cert_path).parent_path(), ec);
    FILE* kf = fopen(key_path.c_str(), "wb");
    if (kf) {
      ok = PEM_write_PrivateKey(kf, pkey, nullptr, nullptr, 0, nullptr, nullptr) == 1;
      fclose(kf);
      chmod(key_path.c_str(), 0600);
    } else {
      ok = false;
    }
    if (ok) {
      FILE* cf = fopen(cert_path.c_str(), "wb");
      if (cf) {
        ok = PEM_write_X509(cf, x509) == 1;
        fclose(cf);
      } else {
        ok = false;
      }
    }
  }

  X509_free(x509);
  EVP_PKEY_free(pkey);
  if (!ok) err = "failed to write certificate pair";
  return ok;
}

bool recv_all(int fd, void* buf, size_t len, const std::atomic<bool>& stopping,
              std::chrono::steady_clock::time_point* last_active) {
  auto* p = static_cast<unsigned char*>(buf);
  size_t got = 0;
  while (got < len) {
    if (stopping) return false;
    const ssize_t n = recv(fd, p + got, len - got, 0);
    if (n > 0) {
      got += static_cast<size_t>(n);
      *last_active = std::chrono::steady_clock::now();
      continue;
    }
    if (n == 0) return false;
    if (errno == EINTR) continue;
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      const auto idle = std::chrono::steady_clock::now() - *last_active;
      if (idle > std::chrono::seconds(kIdleTimeoutSec)) return false;
      continue;
    }
    return false;
  }
  return true;
}

bool read_frame(int fd, std::string& blob, const std::atomic<bool>& stopping,
                std::chrono::steady_clock::time_point* last_active) {
  unsigned char header[25];
  if (!recv_all(fd, header, sizeof(header), stopping, last_active)) return false;
  if (std::memcmp(header, "RCC2", 4) != 0) return false;

  const uint32_t len = static_cast<uint32_t>(header[21]) |
                       (static_cast<uint32_t>(header[22]) << 8) |
                       (static_cast<uint32_t>(header[23]) << 16) |
                       (static_cast<uint32_t>(header[24]) << 24);
  if (len > kMaxPlaintext) return false;

  const size_t rest = 12u + len + 16u;
  blob.assign(reinterpret_cast<char*>(header), sizeof(header));
  const size_t base = blob.size();
  blob.resize(base + rest);
  return recv_all(fd, blob.data() + base, rest, stopping, last_active);
}

bool send_all(int fd, const std::string& data) {
  size_t sent = 0;
  while (sent < data.size()) {
    const ssize_t n = send(fd, data.data() + sent, data.size() - sent, MSG_NOSIGNAL);
    if (n > 0) {
      sent += static_cast<size_t>(n);
      continue;
    }
    if (n < 0 && errno == EINTR) continue;
    return false;
  }
  return true;
}

bool is_terminal_frame(const std::string& blob) {
  return blob.size() >= 25 && std::memcmp(blob.data(), kMagic, sizeof(kMagic)) == 0 &&
         static_cast<uint8_t>(blob[4]) == static_cast<uint8_t>(FrameType::Terminal);
}

}  // namespace

ListenerManager::ListenerManager(Store& store, BeaconEngine& engine, TerminalHub& terminal,
                                 Config& cfg)
    : store_(store), engine_(engine), terminal_(terminal), cfg_(cfg) {}

ListenerManager::~ListenerManager() { stop_all(); }

std::string ListenerManager::cert_path() const { return cfg_.cert_dir + "/server.crt"; }
std::string ListenerManager::key_path() const { return cfg_.cert_dir + "/server.key"; }

bool ListenerManager::ensure_cert(std::string& err) {
  std::error_code ec;
  std::filesystem::create_directories(cfg_.cert_dir, ec);
  if (std::filesystem::exists(cert_path()) && std::filesystem::exists(key_path())) {
    return true;
  }
  return gen_cert_pair(cert_path(), key_path(), err);
}

void ListenerManager::configure_routes(httplib::Server& svr) {
  svr.set_payload_max_length(kMaxFrameBytes + 1024);
  svr.new_task_queue = [] { return new httplib::ThreadPool(64); };

  svr.Post("/api/v2/beacon", [this](const httplib::Request& req, httplib::Response& res) {
    const std::string resp =
        is_terminal_frame(req.body)
            ? terminal_.handle(req.body, req.remote_addr, "https", kHttpsWaitMs)
            : engine_.handle(req.body, req.remote_addr, "https", kHttpsWaitMs);
    if (resp.empty()) {
      res.status = 409;
      res.set_content("{\"error\":\"unknown_session\"}", "application/json");
      return;
    }
    res.status = 200;
    res.set_content(resp, "application/octet-stream");
  });

  svr.Get("/api/health", [](const httplib::Request&, httplib::Response& res) {
    res.set_content("{\"ok\":true,\"listener\":true}", "application/json");
  });

  svr.WebSocket("/ws", [this](const httplib::Request& req, httplib::ws::WebSocket& ws) {
    ws.set_read_timeout(std::chrono::seconds(70));
    std::string msg;
    for (;;) {
      const auto rr = ws.read(msg);
      if (rr == httplib::ws::ReadResult::Timeout) continue;
      if (rr != httplib::ws::ReadResult::Binary && rr != httplib::ws::ReadResult::Text) {
        break;
      }
      // httplib only exposes a text send(), and a text frame has to be valid
      // UTF-8 while the encrypted frame is arbitrary bytes. Base64 keeps both
      // directions text; WinHTTP rejects a text frame of raw ciphertext.
      std::string frame;
      if (!base64_decode(msg, frame)) {
        std::cerr << "[ws] drop: bad base64 (" << msg.size() << " bytes) head="
                  << msg.substr(0, 24) << " tail="
                  << (msg.size() > 8 ? msg.substr(msg.size() - 8) : msg) << std::endl;
        break;
      }
      std::string resp = is_terminal_frame(frame)
                             ? terminal_.handle(frame, req.remote_addr, "wss", kSocketWaitMs)
                             : engine_.handle(frame, req.remote_addr, "wss", kSocketWaitMs);
      if (resp.empty()) {
        std::cerr << "[ws] drop: frame rejected (" << frame.size() << " bytes)"
                  << std::endl;
        break;
      }
      if (!ws.send(base64_encode(resp))) {
        std::cerr << "[ws] drop: send failed" << std::endl;
        break;
      }
    }
    ws.close();
  });
}

bool ListenerManager::start(const std::string& id, std::string& err) {
  auto l = store_.get_listener(id);
  if (!l) {
    err = "listener not found";
    return false;
  }
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (running_.count(id)) {
      err = "listener already running";
      return false;
    }
  }

  auto r = std::make_shared<Running>();
  r->kind = l->kind;
  r->bind_host = l->bind_host.empty() ? "0.0.0.0" : l->bind_host;
  r->bind_port = l->bind_port;

  if (l->kind == "tls") {
    if (!ensure_cert(err)) {
      store_.set_listener_status(id, "error");
      return false;
    }
    auto svr = std::make_shared<httplib::SSLServer>(cert_path().c_str(), key_path().c_str());
    if (!svr->is_valid()) {
      err = "TLS server init failed";
      store_.set_listener_status(id, "error");
      return false;
    }
    configure_routes(*svr);
    r->http = svr;
  } else if (l->kind != "tcp") {
    err = "unknown listener kind";
    return false;
  }

  {
    std::lock_guard<std::mutex> lk(mu_);
    running_[id] = r;
  }

  if (l->kind == "tls") {
    r->accept_thread = std::thread([this, id, r] { run_tls(id, r); });
  } else {
    r->accept_thread = std::thread([this, id, r] { run_tcp(id, r); });
  }

  for (int i = 0; i < 120; ++i) {
    const int stage = r->stage.load(std::memory_order_acquire);
    if (stage == 1) {
      store_.set_listener_status(id, "running");
      store_.add_event("system", "listener_start",
                       id + " " + l->kind + " " + r->bind_host + ":" +
                           std::to_string(r->bind_port));
      return true;
    }
    if (stage == -1) {
      err = r->error.empty() ? "bind failed" : r->error;
      {
        std::lock_guard<std::mutex> lk(mu_);
        running_.erase(id);
      }
      if (r->accept_thread.joinable()) r->accept_thread.join();
      store_.set_listener_status(id, "error");
      return false;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(25));
  }

  err = "listener startup timeout";
  stop(id);
  return false;
}

void ListenerManager::run_tls(const std::string& id, std::shared_ptr<Running> r) {
  (void)id;
  // listen() blocks, so the bind has to be reported before it starts serving;
  // otherwise start() waits forever for stage 1 and the port looks dead.
  bool bound = false;
  try {
    bound = r->http->bind_to_port(r->bind_host, r->bind_port);
  } catch (...) {
    bound = false;
  }
  if (!bound) {
    r->error = "cannot bind " + r->bind_host + ":" + std::to_string(r->bind_port);
    r->stage.store(-1, std::memory_order_release);
    return;
  }
  r->stage.store(1, std::memory_order_release);
  try {
    r->http->listen_after_bind();
  } catch (...) {
    // stop() interrupts the accept loop; nothing left to report.
  }
}

void ListenerManager::run_tcp(const std::string& id, std::shared_ptr<Running> r) {
  (void)id;
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    r->error = "socket() failed";
    r->stage.store(-1, std::memory_order_release);
    return;
  }
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(static_cast<uint16_t>(r->bind_port));
  if (r->bind_host.empty() || r->bind_host == "0.0.0.0") {
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
  } else if (inet_pton(AF_INET, r->bind_host.c_str(), &addr.sin_addr) != 1) {
    r->error = "invalid bind host " + r->bind_host;
    close(fd);
    r->stage.store(-1, std::memory_order_release);
    return;
  }

  if (bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    r->error = "cannot bind " + r->bind_host + ":" + std::to_string(r->bind_port);
    close(fd);
    r->stage.store(-1, std::memory_order_release);
    return;
  }
  if (listen(fd, 128) != 0) {
    r->error = "listen() failed";
    close(fd);
    r->stage.store(-1, std::memory_order_release);
    return;
  }

  r->listen_fd = fd;
  r->stage.store(1, std::memory_order_release);

  while (!r->stopping) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(fd, &rfds);
    timeval tv{};
    tv.tv_sec = 0;
    tv.tv_usec = 500000;
    const int n = select(fd + 1, &rfds, nullptr, nullptr, &tv);
    if (n <= 0) continue;

    sockaddr_in peer{};
    socklen_t plen = sizeof(peer);
    const int c = accept(fd, reinterpret_cast<sockaddr*>(&peer), &plen);
    if (c < 0) continue;

    timeval rcv{};
    rcv.tv_sec = 1;
    rcv.tv_usec = 0;
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &rcv, sizeof(rcv));

    char ipbuf[64] = {0};
    inet_ntop(AF_INET, &peer.sin_addr, ipbuf, sizeof(ipbuf));

    std::lock_guard<std::mutex> lk(r->conn_mu);
    r->conns.emplace_back([this, r, c, ip = std::string(ipbuf)] {
      serve_tcp_conn(r, c, ip);
    });
  }

  close(fd);
  r->listen_fd = -1;
}

void ListenerManager::serve_tcp_conn(std::shared_ptr<Running> r, int fd,
                                     const std::string& ip) {
  auto last_active = std::chrono::steady_clock::now();
  while (!r->stopping) {
    std::string blob;
    if (!read_frame(fd, blob, r->stopping, &last_active)) break;
    const std::string resp =
        is_terminal_frame(blob)
            ? terminal_.handle(blob, ip, "tcp", kSocketWaitMs)
            : engine_.handle(blob, ip, "tcp", kSocketWaitMs);
    if (resp.empty()) break;
    if (!send_all(fd, resp)) break;
  }
  close(fd);
}

bool ListenerManager::stop(const std::string& id) {
  std::shared_ptr<Running> r;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = running_.find(id);
    if (it == running_.end()) return false;
    r = it->second;
    running_.erase(it);
  }
  r->stopping = true;
  if (r->http) r->http->stop();
  if (r->accept_thread.joinable()) r->accept_thread.join();
  {
    std::lock_guard<std::mutex> lk(r->conn_mu);
    for (auto& t : r->conns) {
      if (t.joinable()) t.join();
    }
    r->conns.clear();
  }
  store_.set_listener_status(id, "stopped");
  store_.add_event("system", "listener_stop", id);
  return true;
}

void ListenerManager::stop_all() {
  std::vector<std::string> ids;
  {
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto& kv : running_) ids.push_back(kv.first);
  }
  for (const auto& id : ids) stop(id);
}

void ListenerManager::restore() {
  for (const auto& l : store_.list_listeners()) {
    if (l.status != "running") continue;
    std::string err;
    if (!start(l.id, err)) {
      store_.add_event("system", "listener_restore_failed", l.id + " " + err);
    }
  }
}

bool ListenerManager::is_running(const std::string& id) {
  std::lock_guard<std::mutex> lk(mu_);
  return running_.count(id) > 0;
}

}  // namespace rc
