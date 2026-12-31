#include "terminal.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>

#include "crypto.hpp"
#include "liveness.hpp"
#include "protocol.hpp"

namespace rc {

namespace {

using json = nlohmann::json;

constexpr size_t kOutRingCap = 512u * 1024u;
constexpr size_t kStreamChunk = 256u * 1024u;
constexpr size_t kMaxInputOp = 256u * 1024u;
constexpr size_t kMaxPendingInput = 2u * 1024u * 1024u;
constexpr int kActiveHoldMs = 120;
constexpr int kIdleHoldMs = 15000;  // operator stream long-poll cap

int64_t json_i64(const json& j, const char* key, int64_t def = 0) {
  auto it = j.find(key);
  if (it == j.end() || !it->is_number_integer()) return def;
  try {
    return it->get<int64_t>();
  } catch (...) {
    return def;
  }
}

std::string json_str(const json& j, const char* key, const std::string& def = "") {
  auto it = j.find(key);
  if (it == j.end() || !it->is_string()) return def;
  return it->get<std::string>();
}

bool decode_b64(const std::string& in, std::string& out) {
  if (in.empty()) {
    out.clear();
    return true;
  }
  return base64_decode(in, out);
}

}  // namespace

TerminalHub::TerminalHub(Store& store) : store_(store) {}

std::shared_ptr<TerminalHub::State> TerminalHub::state_for(const std::string& sid) {
  auto& slot = states_[sid];
  if (!slot) slot = std::make_shared<State>();
  return slot;
}

json TerminalHub::snapshot_locked(const State& t) {
  return {{"epoch", t.epoch},
          {"base", t.out_base},
          {"next", t.out_next},
          {"exited", t.exited},
          {"exit_code", t.exit_code},
          {"alive", t.alive},
          {"shell", t.shell},
          {"cols", t.cols},
          {"rows", t.rows},
          {"wanted", t.wanted}};
}

void TerminalHub::queue_op(State& t, Op op) {
  op.seq = ++t.next_seq;
  t.ops.push_back(std::move(op));
}

std::string TerminalHub::handle(const std::string& blob, const std::string& ip,
                                const std::string& transport, int wait_ms) {
  (void)transport;
  (void)wait_ms;
  if (blob.size() < kFrameOverhead || blob.size() > kMaxPlaintext + kFrameOverhead) {
    return {};
  }
  const auto* raw = reinterpret_cast<const uint8_t*>(blob.data());
  if (std::memcmp(raw, kMagic, sizeof(kMagic)) != 0) return {};
  if (raw[4] != static_cast<uint8_t>(FrameType::Terminal)) return {};

  Sid sid{};
  std::memcpy(sid.data(), raw + 5, sid.size());
  const std::string sid_hex = sid_to_hex(sid);

  auto sess = store_.get_session(sid_hex);
  if (!sess || !sess->alive) return {};
  auto payload = store_.payload_by_tag(sess->payload_tag);
  if (!payload) return {};
  const auto key = hex_decode(payload->psk);
  if (key.size() != 32) return {};

  std::string err;
  auto frame = frame_open(key, blob, &err);
  if (!frame || frame->type != FrameType::Terminal) return {};

  json body;
  try {
    body = json::parse(frame->payload);
  } catch (...) {
    return {};
  }
  if (!body.is_object()) return {};

  store_.touch_session(sid_hex, ip);

  json reply;
  {
    std::unique_lock<std::mutex> lk(mu_);
    // Hold the entry by shared_ptr for the whole call: forget() may erase
    // this session while the handler is parked in cv_.wait_for below.
    auto state = state_for(sid_hex);
    State& t = *state;
    bool changed = false;
    bool appended = false;

    const int64_t agent_epoch = json_i64(body, "agent_epoch", 0);
    const int64_t out_epoch = json_i64(body, "out_epoch", 0);
    const int64_t out_seq = json_i64(body, "out_seq", 0);
    const int64_t exit_epoch = json_i64(body, "exit_epoch", 0);
    const int exit_code = static_cast<int>(json_i64(body, "exit_code", 0));
    const int64_t ack_epoch = json_i64(body, "ack_epoch", 0);
    const int64_t ack_seq = json_i64(body, "ack_seq", 0);

    // The agent worker outlives a core restart and keeps its applied-op
    // counter, while this hub starts its sequence over at zero. Re-stamp every
    // queued op above the agent's high-water mark so the worker does not skip
    // them as already applied.
    if (ack_seq > t.next_seq) {
      t.next_seq = ack_seq;
      for (auto& op : t.ops) op.seq = ++t.next_seq;
      changed = true;
    }

    // Output is accepted only for the epoch the operator currently owns and
    // deduplicated by absolute offset. A forward jump means the ring dropped
    // bytes; reset to the new base so the slice stays contiguous.
    if (t.epoch != 0 && out_epoch == t.epoch && out_seq >= 0) {
      std::string bytes;
      if (decode_b64(json_str(body, "output", ""), bytes) && !bytes.empty()) {
        if (out_seq > t.out_next) {
          t.out_data.clear();
          t.out_base = out_seq;
          t.out_next = out_seq;
        }
        const int64_t end = out_seq + static_cast<int64_t>(bytes.size());
        size_t skip = 0;
        if (out_seq < t.out_next) {
          const int64_t overlap = t.out_next - out_seq;
          if (overlap >= static_cast<int64_t>(bytes.size())) {
            skip = bytes.size();
          } else {
            skip = static_cast<size_t>(overlap);
          }
        }
        if (skip < bytes.size()) {
          t.out_data.append(bytes.data() + skip, bytes.size() - skip);
          t.out_next = end;
          if (t.out_data.size() > kOutRingCap) {
            const size_t drop = t.out_data.size() - kOutRingCap;
            t.out_data.erase(0, drop);
            t.out_base += static_cast<int64_t>(drop);
          }
          appended = true;
          changed = true;
        }
      }
    }

    if (exit_epoch != 0 && exit_epoch == t.epoch) {
      if (!t.exited || t.exit_code != exit_code) {
        t.exited = true;
        t.alive = false;
        t.exit_code = exit_code;
        changed = true;
      }
    } else if (agent_epoch != 0 && agent_epoch == t.epoch && t.wanted && !t.exited) {
      if (!t.alive) {
        t.alive = true;
        changed = true;
      }
    }

    if (ack_epoch != 0 && ack_epoch == t.epoch && ack_seq > 0) {
      while (!t.ops.empty() && t.ops.front().seq <= ack_seq) {
        if (t.ops.front().op == "input") {
          t.pending_input =
              t.pending_input >= t.ops.front().raw_len ? t.pending_input - t.ops.front().raw_len
                                                       : 0;
        }
        t.ops.pop_front();
        changed = true;
      }
    }

    bool pending_open = false;
    for (const auto& op : t.ops) {
      if (op.op == "open" && op.epoch == t.epoch) {
        pending_open = true;
        break;
      }
    }
    if (t.wanted && t.epoch != 0 && !t.exited && agent_epoch != t.epoch &&
        exit_epoch != t.epoch && !pending_open) {
      // The agent no longer has the shell for this epoch (process restarted or
      // its reply got lost across a restart). Roll to a fresh epoch so old
      // buffered output cannot collide with the new shell, and reset the ring
      // so the operator view sees the epoch change and starts clean.
      ++t.epoch;
      t.alive = false;
      t.ops.clear();
      t.pending_input = 0;
      t.out_base = 0;
      t.out_next = 0;
      t.out_data.clear();
      Op op;
      op.epoch = t.epoch;
      op.op = "open";
      op.shell = t.shell;
      op.cols = t.cols;
      op.rows = t.rows;
      queue_op(t, std::move(op));
      changed = true;
    }

    if (changed) {
      ++t.rev;
      cv_.notify_all();
    }

    if (t.ops.empty() && !appended) {
      const uint64_t seen = t.rev;
      const bool active = t.wanted && t.alive && !t.exited;
      // Idle agent frames release at the liveness heartbeat so the worker's
      // next check-in is what marks the session online; queued ops still wake
      // this wait immediately through cv_.notify_all().
      const auto hold =
          std::chrono::milliseconds(active ? kActiveHoldMs : kAgentIdleHoldMs);
      cv_.wait_for(lk, hold, [&] { return state->forgotten || t.rev != seen; });
    }
    // Session was removed while this frame was waiting; drop it rather than
    // replying from orphaned state.
    if (state->forgotten) return {};

    reply = {{"epoch", t.epoch},
             {"open", t.wanted && t.epoch != 0 && !t.exited},
             {"ack", t.out_next},
             {"ops", json::array()}};
    for (const auto& op : t.ops) {
      json o = {{"seq", op.seq}, {"epoch", op.epoch}, {"op", op.op}};
      if (op.op == "open") {
        o["shell"] = op.shell;
        o["cols"] = op.cols;
        o["rows"] = op.rows;
      } else if (op.op == "input") {
        o["data"] = op.data;
      } else if (op.op == "resize") {
        o["cols"] = op.cols;
        o["rows"] = op.rows;
      }
      reply["ops"].push_back(std::move(o));
    }
  }

  auto out = frame_build(key, FrameType::Terminal, sid, reply.dump(), &err);
  if (!out) {
    store_.add_event("agent:" + sid_hex, "terminal_frame_error", err);
    return {};
  }
  return *out;
}

bool TerminalHub::open(const std::string& sid, const std::string& shell, int cols, int rows,
                       json& terminal, std::string& err) {
  (void)err;
  const std::string sh = shell == "powershell" ? "powershell" : "cmd";
  cols = std::clamp(cols, 20, 400);
  rows = std::clamp(rows, 5, 200);

  std::lock_guard<std::mutex> lk(mu_);
  auto state = state_for(sid);
  State& t = *state;
  if (t.wanted && !t.exited && t.epoch != 0 && t.shell == sh) {
    if (t.cols != cols || t.rows != rows) {
      t.cols = cols;
      t.rows = rows;
      Op op;
      op.epoch = t.epoch;
      op.op = "resize";
      op.cols = cols;
      op.rows = rows;
      queue_op(t, std::move(op));
      ++t.rev;
      cv_.notify_all();
    }
  } else {
    ++t.epoch;
    t.shell = sh;
    t.cols = cols;
    t.rows = rows;
    t.wanted = true;
    t.alive = false;
    t.exited = false;
    t.exit_code = 0;
    t.ops.clear();
    t.pending_input = 0;
    t.out_base = 0;
    t.out_next = 0;
    t.out_data.clear();

    Op op;
    op.epoch = t.epoch;
    op.op = "open";
    op.shell = sh;
    op.cols = cols;
    op.rows = rows;
    queue_op(t, std::move(op));
    ++t.rev;
    cv_.notify_all();
  }
  terminal = snapshot_locked(t);
  return true;
}

bool TerminalHub::input(const std::string& sid, const std::string& raw, std::string& err) {
  if (raw.size() > kMaxInputOp) {
    err = "input chunk too large";
    return false;
  }
  std::lock_guard<std::mutex> lk(mu_);
  auto it = states_.find(sid);
  if (it == states_.end() || it->second->epoch == 0 || !it->second->wanted ||
      it->second->exited) {
    err = "terminal is not open";
    return false;
  }
  State& t = *it->second;
  if (t.pending_input + raw.size() > kMaxPendingInput) {
    err = "terminal input backlog is full";
    return false;
  }
  Op op;
  op.epoch = t.epoch;
  op.op = "input";
  op.data = base64_encode(raw);
  op.raw_len = raw.size();
  t.pending_input += raw.size();
  queue_op(t, std::move(op));
  ++t.rev;
  cv_.notify_all();
  return true;
}

bool TerminalHub::resize(const std::string& sid, int cols, int rows, std::string& err) {
  (void)err;
  cols = std::clamp(cols, 20, 400);
  rows = std::clamp(rows, 5, 200);
  std::lock_guard<std::mutex> lk(mu_);
  auto it = states_.find(sid);
  if (it == states_.end()) return true;
  State& t = *it->second;
  if (t.epoch == 0 || !t.wanted || t.exited) return true;
  if (t.cols == cols && t.rows == rows) return true;
  t.cols = cols;
  t.rows = rows;
  Op op;
  op.epoch = t.epoch;
  op.op = "resize";
  op.cols = cols;
  op.rows = rows;
  queue_op(t, std::move(op));
  ++t.rev;
  cv_.notify_all();
  return true;
}

bool TerminalHub::close_terminal(const std::string& sid, std::string& err) {
  (void)err;
  std::lock_guard<std::mutex> lk(mu_);
  auto it = states_.find(sid);
  if (it == states_.end()) return true;
  State& t = *it->second;
  t.wanted = false;
  t.alive = false;
  t.ops.clear();
  t.pending_input = 0;
  ++t.rev;
  cv_.notify_all();
  return true;
}

void TerminalHub::forget(const std::string& sid) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = states_.find(sid);
  if (it != states_.end()) {
    it->second->forgotten = true;
    states_.erase(it);
  }
  cv_.notify_all();
}

bool TerminalHub::snapshot(const std::string& sid, json& terminal, std::string& err) {
  (void)err;
  std::lock_guard<std::mutex> lk(mu_);
  auto state = state_for(sid);
  terminal = snapshot_locked(*state);
  return true;
}

bool TerminalHub::stream(const std::string& sid, int64_t from, int64_t epoch, int wait_ms,
                         json& out, std::string& err) {
  (void)err;
  if (wait_ms < 0) wait_ms = 0;
  if (wait_ms > kIdleHoldMs) wait_ms = kIdleHoldMs;

  std::unique_lock<std::mutex> lk(mu_);
  // Keep the State alive across cv_.wait_until; forget() may erase it while
  // this stream poll is parked.
  auto state = state_for(sid);
  State& t = *state;
  const uint64_t seen = t.rev;
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(wait_ms);

  auto start_for = [&]() -> int64_t {
    const bool same = epoch != 0 && t.epoch == epoch;
    int64_t start = same ? std::max<int64_t>(from, t.out_base) : t.out_base;
    if (start > t.out_next) start = t.out_next;
    return start;
  };

  for (;;) {
    const int64_t start = start_for();
    if (t.out_next > start) break;
    if (t.rev != seen) break;
    if (wait_ms <= 0) break;
    if (std::chrono::steady_clock::now() >= deadline) break;
    cv_.wait_until(lk, deadline);
  }

  if (state->forgotten) {
    err = "session removed";
    return false;
  }

  const int64_t start = start_for();
  std::string raw;
  if (start < t.out_next) {
    const size_t off = static_cast<size_t>(start - t.out_base);
    if (off < t.out_data.size()) {
      const size_t avail = static_cast<size_t>(
          std::min<int64_t>(t.out_next - start, static_cast<int64_t>(kStreamChunk)));
      const size_t n = std::min(avail, t.out_data.size() - off);
      raw.assign(t.out_data, off, n);
    }
  }

  out = snapshot_locked(t);
  out["start"] = start;
  out["data"] = base64_encode(raw);
  return true;
}

}  // namespace rc
