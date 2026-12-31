#pragma once

#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

#include "protocol.hpp"
#include "store.hpp"

namespace rc {

// Decrypts and answers agent frames for every transport. A returned empty
// string means the frame was rejected and the caller must drop the connection.
class BeaconEngine {
 public:
  explicit BeaconEngine(Store& store);

  std::string handle(const std::string& blob, const std::string& ip,
                     const std::string& transport, int wait_ms);

  // Wakes every waiting long-poll so queued tasks ship immediately.
  void notify();

 private:
  std::string handle_hello(const std::string& blob, const std::string& ip,
                           const std::string& transport);
  std::vector<Task> wait_tasks(const std::string& sid, int wait_ms);

  Store& store_;
  std::mutex mu_;
  std::condition_variable cv_;
  uint64_t generation_ = 0;
};

}  // namespace rc
