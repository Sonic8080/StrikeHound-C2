#pragma once

#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>

#include <nlohmann/json.hpp>

#include "store.hpp"

namespace rc {

// Keeps one persistent host shell per session alive over the agent's normal
// transports. FrameType::Terminal frames exchange state; operator API calls
// queue open/input/resize ops and long-poll output slices from a ring buffer.
class TerminalHub {
 public:
  explicit TerminalHub(Store& store);

  TerminalHub(const TerminalHub&) = delete;
  TerminalHub& operator=(const TerminalHub&) = delete;

  // Handles one already-addressed terminal frame blob. Returns the encrypted
  // reply frame, or an empty string when the frame must be rejected.
  std::string handle(const std::string& blob, const std::string& ip,
                     const std::string& transport, int wait_ms);

  // Operator-side operations. Return false with err set on a rejected action.
  bool open(const std::string& sid, const std::string& shell, int cols, int rows,
            nlohmann::json& terminal, std::string& err);
  bool input(const std::string& sid, const std::string& raw, std::string& err);
  bool resize(const std::string& sid, int cols, int rows, std::string& err);
  bool close_terminal(const std::string& sid, std::string& err);
  bool snapshot(const std::string& sid, nlohmann::json& terminal, std::string& err);
  bool stream(const std::string& sid, int64_t from, int64_t epoch, int wait_ms,
              nlohmann::json& out, std::string& err);
  // Drops all in-memory shell state for a removed session.
  void forget(const std::string& sid);

 private:
  struct Op {
    int64_t seq = 0;
    int64_t epoch = 0;
    std::string op;
    std::string shell;
    int cols = 100;
    int rows = 30;
    std::string data;  // base64 input bytes
    size_t raw_len = 0;
  };

  struct State {
    int64_t epoch = 0;
    std::string shell = "cmd";
    int cols = 100;
    int rows = 30;
    bool wanted = false;
    bool alive = false;
    bool exited = false;
    // Set by forget() before the map entry is dropped; in-flight handlers hold
    // a shared_ptr and need to see the removal while parked on cv_.
    bool forgotten = false;
    int exit_code = 0;
    int64_t next_seq = 0;
    std::deque<Op> ops;
    size_t pending_input = 0;
    int64_t out_base = 0;
    int64_t out_next = 0;
    std::string out_data;
    uint64_t rev = 0;
  };

  static nlohmann::json snapshot_locked(const State& t);
  static void queue_op(State& t, Op op);
  // Must be called with mu_ held. State entries are shared_ptr so a handler
  // parked in cv_.wait_* keeps its State alive if forget() erases the entry.
  std::shared_ptr<State> state_for(const std::string& sid);

  Store& store_;
  std::mutex mu_;
  std::condition_variable cv_;
  std::unordered_map<std::string, std::shared_ptr<State>> states_;
};

}  // namespace rc
