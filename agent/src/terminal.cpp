#include "terminal.hpp"

#include <windows.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "crypto.hpp"
#include "transport.hpp"

namespace rc {

namespace {

using json = nlohmann::json;

constexpr size_t kOutCap = 2u * 1024u * 1024u;
constexpr size_t kOutChunk = 128u * 1024u;

// mingw-w64 headers do not declare the ConPTY entry points, so resolve them
// from kernel32 at runtime (Windows 10 1809+).
constexpr DWORD kProcThreadAttributePseudoConsole = 0x00020016u;
constexpr DWORD kExtendedStartupInfoPresent = 0x00080000u;

using CreatePseudoConsoleFn = HRESULT(WINAPI*)(COORD, HANDLE, HANDLE, DWORD, void**);
using ResizePseudoConsoleFn = HRESULT(WINAPI*)(void*, COORD);
using ClosePseudoConsoleFn = VOID(WINAPI*)(void*);

struct ConPtyApi {
  CreatePseudoConsoleFn create = nullptr;
  ResizePseudoConsoleFn resize = nullptr;
  ClosePseudoConsoleFn close = nullptr;
  bool ok = false;
};

template <typename Fn>
bool load_proc(HMODULE mod, const char* name, Fn& fn) {
  FARPROC p = GetProcAddress(mod, name);
  if (!p) return false;
  static_assert(sizeof(fn) == sizeof(p));
  std::memcpy(&fn, &p, sizeof(fn));
  return true;
}

const ConPtyApi& conpty_api() {
  static const ConPtyApi api = [] {
    ConPtyApi a;
    HMODULE mod = GetModuleHandleW(L"kernel32.dll");
    if (!mod) return a;
    a.ok = load_proc(mod, "CreatePseudoConsole", a.create) &&
           load_proc(mod, "ResizePseudoConsole", a.resize) &&
           load_proc(mod, "ClosePseudoConsole", a.close);
    return a;
  }();
  return api;
}

int clamp_cols(int cols) { return std::clamp(cols, 20, 400); }
int clamp_rows(int rows) { return std::clamp(rows, 5, 200); }

// ------------------------------------------------------------------ OutBuffer

// Ring of raw PTY bytes for the active epoch. Offsets are absolute byte
// positions in the terminal stream; the oldest bytes are dropped past kOutCap.
class OutBuffer {
 public:
  struct Chunk {
    int64_t epoch = 0;
    int64_t seq = 0;
    std::string bytes;
  };

  void reset(int64_t epoch) {
    std::lock_guard<std::mutex> lk(mu_);
    epoch_ = epoch;
    base_ = 0;
    data_.clear();
    head_ = 0;
  }

  void append(const char* p, size_t n) {
    if (n == 0) return;
    std::lock_guard<std::mutex> lk(mu_);
    data_.append(p, n);
    trim_locked();
  }

  Chunk peek(size_t max) const {
    std::lock_guard<std::mutex> lk(mu_);
    Chunk c;
    c.epoch = epoch_;
    c.seq = base_;
    const size_t n = std::min(max, size_locked());
    if (n > 0) c.bytes.assign(data_.data() + head_, n);
    return c;
  }

  void ack(int64_t upto) {
    std::lock_guard<std::mutex> lk(mu_);
    if (upto <= base_) return;
    const int64_t end = base_ + static_cast<int64_t>(size_locked());
    if (upto >= end) {
      base_ = end;
      data_.clear();
      head_ = 0;
      return;
    }
    const size_t drop = static_cast<size_t>(upto - base_);
    head_ += drop;
    base_ = upto;
    compact_locked();
  }

  bool empty() const {
    std::lock_guard<std::mutex> lk(mu_);
    return size_locked() == 0;
  }

  int64_t epoch() const {
    std::lock_guard<std::mutex> lk(mu_);
    return epoch_;
  }

  int64_t size() const {
    std::lock_guard<std::mutex> lk(mu_);
    return static_cast<int64_t>(size_locked());
  }

 private:
  size_t size_locked() const { return data_.size() - head_; }

  void compact_locked() {
    if (head_ == 0) return;
    if (head_ >= data_.size()) {
      data_.clear();
      head_ = 0;
      return;
    }
    if (head_ >= 256u * 1024u && head_ >= data_.size() / 2) {
      data_.erase(0, head_);
      head_ = 0;
    }
  }

  void trim_locked() {
    const size_t sz = size_locked();
    if (sz > kOutCap) {
      const size_t over = sz - kOutCap;
      head_ += over;
      base_ += static_cast<int64_t>(over);
    }
    compact_locked();
  }

  mutable std::mutex mu_;
  int64_t epoch_ = 0;
  int64_t base_ = 0;
  std::string data_;
  size_t head_ = 0;
};

// ------------------------------------------------------------------ PtySession

class PtySession {
 public:
  PtySession(OutBuffer& out, int64_t epoch) : out_(out), epoch_(epoch) {}
  ~PtySession() { close(); }

  PtySession(const PtySession&) = delete;
  PtySession& operator=(const PtySession&) = delete;

  bool start(const std::string& shell, int cols, int rows, std::string& err);
  bool resize(int cols, int rows);
  bool write(const std::string& data);
  bool has_exited() const {
    return proc_ != nullptr && WaitForSingleObject(proc_, 0) == WAIT_OBJECT_0;
  }
  int close();

 private:
  void read_loop();

  OutBuffer& out_;
  int64_t epoch_ = 0;
  void* pc_ = nullptr;
  HANDLE in_wr_ = INVALID_HANDLE_VALUE;
  HANDLE out_rd_ = INVALID_HANDLE_VALUE;
  HANDLE proc_ = nullptr;
  std::thread reader_;
  bool closed_ = false;
  int cols_ = 100;
  int rows_ = 30;
  int exit_code_ = 0;
};

bool PtySession::start(const std::string& shell, int cols, int rows, std::string& err) {
  const ConPtyApi& api = conpty_api();
  if (!api.ok) {
    err = "ConPTY unavailable on this Windows build";
    return false;
  }
  cols_ = clamp_cols(cols);
  rows_ = clamp_rows(rows);

  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.bInheritHandle = TRUE;

  HANDLE in_read = INVALID_HANDLE_VALUE;
  HANDLE out_wr = INVALID_HANDLE_VALUE;
  if (!CreatePipe(&in_read, &in_wr_, &sa, 0)) {
    err = "CreatePipe(input) failed: " + std::to_string(GetLastError());
    return false;
  }
  SetHandleInformation(in_wr_, HANDLE_FLAG_INHERIT, 0);
  if (!CreatePipe(&out_rd_, &out_wr, &sa, 0)) {
    err = "CreatePipe(output) failed: " + std::to_string(GetLastError());
    CloseHandle(in_read);
    CloseHandle(in_wr_);
    in_wr_ = INVALID_HANDLE_VALUE;
    return false;
  }
  SetHandleInformation(out_rd_, HANDLE_FLAG_INHERIT, 0);

  COORD size{};
  size.X = static_cast<SHORT>(cols_);
  size.Y = static_cast<SHORT>(rows_);
  void* pc = nullptr;
  const HRESULT hr = api.create(size, in_read, out_wr, 0, &pc);
  CloseHandle(in_read);
  CloseHandle(out_wr);
  if (hr != S_OK || !pc) {
    err = "CreatePseudoConsole failed: " + std::to_string(static_cast<long>(hr));
    CloseHandle(in_wr_);
    CloseHandle(out_rd_);
    in_wr_ = INVALID_HANDLE_VALUE;
    out_rd_ = INVALID_HANDLE_VALUE;
    return false;
  }
  pc_ = pc;

  SIZE_T attr_size = 0;
  InitializeProcThreadAttributeList(nullptr, 1, 0, &attr_size);
  if (attr_size == 0) {
    err = "proc thread attribute size failed";
    api.close(pc_);
    pc_ = nullptr;
    CloseHandle(in_wr_);
    CloseHandle(out_rd_);
    in_wr_ = INVALID_HANDLE_VALUE;
    out_rd_ = INVALID_HANDLE_VALUE;
    return false;
  }
  std::vector<unsigned char> attr_buf(attr_size);
  auto* attrs = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attr_buf.data());
  bool init_ok = InitializeProcThreadAttributeList(attrs, 1, 0, &attr_size) != FALSE;
  bool attr_ok = init_ok &&
                 UpdateProcThreadAttribute(attrs, 0, kProcThreadAttributePseudoConsole, pc_,
                                           sizeof(pc_), nullptr, nullptr) != FALSE;
  if (!attr_ok) {
    err = "pseudoconsole attribute failed: " + std::to_string(GetLastError());
    if (init_ok) DeleteProcThreadAttributeList(attrs);
    api.close(pc_);
    pc_ = nullptr;
    CloseHandle(in_wr_);
    CloseHandle(out_rd_);
    in_wr_ = INVALID_HANDLE_VALUE;
    out_rd_ = INVALID_HANDLE_VALUE;
    return false;
  }

  STARTUPINFOEXW si{};
  si.StartupInfo.cb = sizeof(si);
  // With STARTF_USESTDHANDLES and null handles the child gets the
  // pseudoconsole's client ends; without it cmd.exe inherits the agent's own
  // std handles and never talks to the ConPTY.
  si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
  si.lpAttributeList = attrs;

  // The agent may have been started in a new process group (service, WMI,
  // detached launcher), which leaves the PEB ConsoleFlags "ignore Ctrl+C" bit
  // set and inherited by every descendant. ConPTY turns 0x03 into
  // CTRL_C_EVENT, so shells spawned with that bit ignore Ctrl+C entirely.
  // Clear the bit before spawning so the shell and its children honor it.
  SetConsoleCtrlHandler(nullptr, FALSE);

  std::wstring cmd = shell == "powershell" ? L"powershell.exe -NoLogo -NoProfile"
                                           : L"cmd.exe /D /Q";
  std::vector<wchar_t> cmdbuf(cmd.begin(), cmd.end());
  cmdbuf.push_back(L'\0');

  PROCESS_INFORMATION pi{};
  const BOOL ok = CreateProcessW(nullptr, cmdbuf.data(), nullptr, nullptr, FALSE,
                                 kExtendedStartupInfoPresent | CREATE_UNICODE_ENVIRONMENT,
                                 nullptr, nullptr, &si.StartupInfo, &pi);
  DeleteProcThreadAttributeList(attrs);
  if (!ok) {
    err = "CreateProcess failed: " + std::to_string(GetLastError());
    api.close(pc_);
    pc_ = nullptr;
    CloseHandle(in_wr_);
    CloseHandle(out_rd_);
    in_wr_ = INVALID_HANDLE_VALUE;
    out_rd_ = INVALID_HANDLE_VALUE;
    return false;
  }
  proc_ = pi.hProcess;
  CloseHandle(pi.hThread);
  reader_ = std::thread([this] { read_loop(); });
  return true;
}

void PtySession::read_loop() {
  char buf[8192];
  for (;;) {
    DWORD got = 0;
    if (!ReadFile(out_rd_, buf, static_cast<DWORD>(sizeof(buf)), &got, nullptr)) break;
    if (got == 0) break;
    out_.append(buf, got);
  }
}

bool PtySession::resize(int cols, int rows) {
  cols = clamp_cols(cols);
  rows = clamp_rows(rows);
  if (cols == cols_ && rows == rows_) return true;
  const ConPtyApi& api = conpty_api();
  if (!pc_ || !api.ok) return false;
  COORD size{};
  size.X = static_cast<SHORT>(cols);
  size.Y = static_cast<SHORT>(rows);
  if (api.resize(pc_, size) != S_OK) return false;
  cols_ = cols;
  rows_ = rows;
  return true;
}

bool PtySession::write(const std::string& data) {
  if (in_wr_ == INVALID_HANDLE_VALUE || data.empty()) return true;
  size_t off = 0;
  while (off < data.size()) {
    DWORD wrote = 0;
    const DWORD chunk = static_cast<DWORD>(std::min<size_t>(data.size() - off, 64u * 1024u));
    if (!WriteFile(in_wr_, data.data() + off, chunk, &wrote, nullptr) || wrote == 0) {
      return false;
    }
    off += wrote;
  }
  return true;
}

int PtySession::close() {
  if (closed_) return exit_code_;
  closed_ = true;

  if (proc_) {
    if (WaitForSingleObject(proc_, 200) != WAIT_OBJECT_0) {
      TerminateProcess(proc_, 1);
      WaitForSingleObject(proc_, 1000);
    }
  }
  const ConPtyApi& api = conpty_api();
  if (pc_) {
    if (api.ok) api.close(pc_);
    pc_ = nullptr;
  }
  if (in_wr_ != INVALID_HANDLE_VALUE) {
    CloseHandle(in_wr_);
    in_wr_ = INVALID_HANDLE_VALUE;
  }
  if (reader_.joinable()) reader_.join();
  DWORD code = 0;
  if (proc_) {
    GetExitCodeProcess(proc_, &code);
    CloseHandle(proc_);
    proc_ = nullptr;
  }
  if (out_rd_ != INVALID_HANDLE_VALUE) {
    CloseHandle(out_rd_);
    out_rd_ = INVALID_HANDLE_VALUE;
  }
  exit_code_ = static_cast<int>(code);
  return exit_code_;
}

// ------------------------------------------------------------------ Worker

int64_t json_i64(const json& j, const char* key, int64_t def = 0) {
  auto it = j.find(key);
  if (it == j.end() || !it->is_number_integer()) return def;
  try {
    return it->get<int64_t>();
  } catch (...) {
    return def;
  }
}

bool json_bool(const json& j, const char* key, bool def = false) {
  auto it = j.find(key);
  if (it == j.end() || !it->is_boolean()) return def;
  return it->get<bool>();
}

std::string json_str(const json& j, const char* key, const std::string& def = "") {
  auto it = j.find(key);
  if (it == j.end() || !it->is_string()) return def;
  return it->get<std::string>();
}

struct Worker {
  OutBuffer out;
  std::unique_ptr<PtySession> live;
  int64_t live_epoch = 0;
  int64_t exit_epoch = 0;
  int exit_code = 0;
  int64_t acked_seq = 0;
  int64_t acked_epoch = 0;

  void poll_exit() {
    if (!live || !live->has_exited()) return;
    const int64_t ep = live_epoch;
    const int code = live->close();
    live.reset();
    live_epoch = 0;
    exit_epoch = ep;
    exit_code = code;
  }

  void close_live(bool report_exit) {
    if (!live) return;
    const int64_t ep = live_epoch;
    const int code = live->close();
    live.reset();
    live_epoch = 0;
    if (report_exit) {
      exit_epoch = ep;
      exit_code = code;
    }
  }

  void start_open(int64_t ep, const std::string& shell_in, int cols, int rows) {
    const std::string shell = shell_in == "powershell" ? "powershell" : "cmd";
    cols = clamp_cols(cols);
    rows = clamp_rows(rows);
    if (live && live_epoch == ep) {
      live->resize(cols, rows);
      return;
    }
    if (live) {
      live->close();
      live.reset();
      live_epoch = 0;
    }
    out.reset(ep);
    exit_epoch = 0;
    exit_code = 0;
    auto ps = std::make_unique<PtySession>(out, ep);
    std::string err;
    if (!ps->start(shell, cols, rows, err)) {
      const std::string msg = "\r\n[strikehound] could not start " + shell + ": " + err + "\r\n";
      out.append(msg.data(), msg.size());
      exit_epoch = ep;
      exit_code = -1;
      live_epoch = 0;
      return;
    }
    live = std::move(ps);
    live_epoch = ep;
  }

  void apply_ops(const json& reply) {
    auto it = reply.find("ops");
    if (it == reply.end() || !it->is_array()) return;
    for (const auto& op : *it) {
      if (!op.is_object()) continue;
      const int64_t seq = json_i64(op, "seq", 0);
      if (seq <= 0 || seq <= acked_seq) continue;
      const int64_t ep = json_i64(op, "epoch", 0);
      const std::string kind = json_str(op, "op", "");
      if (kind == "open") {
        start_open(ep, json_str(op, "shell", "cmd"),
                   static_cast<int>(json_i64(op, "cols", 100)),
                   static_cast<int>(json_i64(op, "rows", 30)));
      } else if (kind == "input") {
        if (live && live_epoch == ep) {
          const auto raw = b64_decode(json_str(op, "data", ""));
          if (!raw.empty()) {
            live->write(std::string(raw.begin(), raw.end()));
          }
        }
      } else if (kind == "resize") {
        if (live && live_epoch == ep) {
          live->resize(static_cast<int>(json_i64(op, "cols", 100)),
                       static_cast<int>(json_i64(op, "rows", 30)));
        }
      }
      acked_seq = seq;
      acked_epoch = ep;
    }
  }

  void apply_reply(const json& reply) {
    apply_ops(reply);

    const int64_t reply_epoch = json_i64(reply, "epoch", 0);
    const bool reply_open = json_bool(reply, "open", false);

    if (out.epoch() == reply_epoch && reply_epoch != 0) {
      out.ack(json_i64(reply, "ack", 0));
    }

    // The core is authoritative on which epoch should be running. A closed
    // terminal, an exited one, or an epoch roll kills whatever is still live.
    if (live && (!reply_open || reply_epoch != live_epoch)) {
      const int64_t dead_epoch = live_epoch;
      close_live(false);
      if (out.epoch() == dead_epoch) out.reset(0);
    }

    if (exit_epoch != 0) {
      if (reply_epoch == exit_epoch) {
        if (!reply_open) {
          out.reset(0);
          exit_epoch = 0;
          exit_code = 0;
        }
      } else {
        if (out.epoch() == exit_epoch) out.reset(0);
        exit_epoch = 0;
        exit_code = 0;
      }
    }

    // No process and no buffered bytes/exit report: reset the stream epoch so
    // the next open starts clean at offset 0.
    if (!live && exit_epoch == 0 && out.empty() && out.epoch() != 0 && out.epoch() != reply_epoch) {
      out.reset(0);
    }
  }

  json report() const {
    const OutBuffer::Chunk chunk = out.peek(kOutChunk);
    // Do not report exit until every buffered byte fits in this one chunk.
    // The core marks the terminal exited on that report and stops accepting
    // output for the epoch, which would drop a large tail otherwise.
    const bool exit_ready = exit_epoch != 0 && out.size() <= static_cast<int64_t>(kOutChunk);
    json body = {
        {"agent_epoch", live_epoch},
        {"out_epoch", chunk.bytes.empty() ? 0 : chunk.epoch},
        {"out_seq", chunk.bytes.empty() ? 0 : chunk.seq},
        {"output", chunk.bytes.empty() ? std::string() : b64_encode(chunk.bytes)},
        {"exit_epoch", exit_ready ? exit_epoch : 0},
        {"exit_code", exit_ready ? exit_code : 0},
        {"ack_epoch", acked_epoch},
        {"ack_seq", acked_seq},
        {"started", live != nullptr},
    };
    return body;
  }
};

void run_worker(AgentConfig cfg, Sid sid) {
  const auto key = cfg.psk();
  if (key.size() != 32 || cfg.endpoints.empty()) return;

  Worker w;
  size_t preferred = 0;
  std::string err;

  for (;;) {
    w.poll_exit();

    const json body = w.report();
    std::string payload = body.dump(-1, ' ', false, json::error_handler_t::replace);
    std::string request;
    if (!frame_build(key, FrameType::Terminal, sid, payload, request)) {
      std::this_thread::sleep_for(std::chrono::milliseconds(300));
      continue;
    }

    bool applied = false;
    bool bad_reply = false;
    for (size_t attempt = 0; attempt < cfg.endpoints.size(); ++attempt) {
      const size_t idx = (preferred + attempt) % cfg.endpoints.size();
      const Endpoint& ep = cfg.endpoints[idx];
      auto transport = make_transport(ep.kind);
      if (!transport->connect(ep, cfg.tls_verify, err)) {
        transport->close();
        continue;
      }
      std::string reply;
      if (!transport->exchange(request, reply, err)) {
        transport->close();
        continue;
      }
      transport->close();

      Frame frame;
      if (!frame_open(key, reply, frame) || frame.type != FrameType::Terminal ||
          frame.sid != sid) {
        preferred = idx;
        bad_reply = true;
        break;
      }
      json rj;
      try {
        rj = json::parse(frame.payload);
      } catch (...) {
        preferred = idx;
        bad_reply = true;
        break;
      }
      if (!rj.is_object()) {
        preferred = idx;
        bad_reply = true;
        break;
      }
      preferred = idx;
      w.apply_reply(rj);
      applied = true;
      break;
    }

    if (!applied) {
      std::this_thread::sleep_for(
          std::chrono::milliseconds(bad_reply ? 300 : 1500));
    }
  }
}

}  // namespace

void start_terminal_worker(const AgentConfig& cfg, const Sid& sid) {
  std::thread([cfg, sid] { run_worker(cfg, sid); }).detach();
}

}  // namespace rc
