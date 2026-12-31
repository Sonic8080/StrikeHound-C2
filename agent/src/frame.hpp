#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace rc {

enum class FrameType : uint8_t {
  Hello = 1,
  HelloAck = 2,
  Beacon = 3,
  Task = 4,
  Terminal = 5,
};

constexpr size_t kHeaderSize = 25;
constexpr size_t kNonceSize = 12;
constexpr size_t kTagSize = 16;
constexpr size_t kFrameOverhead = kHeaderSize + kNonceSize + kTagSize;
constexpr size_t kMaxPlaintext = 8u * 1024u * 1024u;
constexpr char kMagic[4] = {'R', 'C', 'C', '2'};

using Sid = std::array<uint8_t, 16>;

struct Frame {
  FrameType type = FrameType::Beacon;
  Sid sid{};
  std::string payload;
};

bool frame_build(const std::vector<uint8_t>& key, FrameType type, const Sid& sid,
                 const std::string& payload, std::string& out);

bool frame_open(const std::vector<uint8_t>& key, const std::string& blob, Frame& out);

}  // namespace rc
