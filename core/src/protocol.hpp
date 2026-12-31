#pragma once

#include <array>
#include <cstdint>
#include <optional>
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

constexpr size_t kHeaderSize = 25;   // magic + type + sid + length (GCM AAD)
constexpr size_t kNonceSize = 12;
constexpr size_t kTagSize = 16;
constexpr size_t kFrameOverhead = kHeaderSize + kNonceSize + kTagSize;  // 53
constexpr size_t kMaxPlaintext = 8u * 1024u * 1024u;
constexpr char kMagic[4] = {'R', 'C', 'C', '2'};

using Sid = std::array<uint8_t, 16>;

struct Frame {
  FrameType type = FrameType::Beacon;
  Sid sid{};
  std::string payload;
};

Sid make_sid();
// Payload tag is 8 bytes; remaining sid bytes are zero for HELLO frames.
Sid sid_from_tag(const std::string& tag_hex);
std::string sid_to_hex(const Sid& sid);

// Encrypts and serializes a frame. Returns nullopt with *err set on failure.
std::optional<std::string> frame_build(const std::vector<uint8_t>& key, FrameType type,
                                       const Sid& sid, const std::string& payload,
                                       std::string* err = nullptr);

// Parses and decrypts a frame. Returns nullopt with *err set on failure.
std::optional<Frame> frame_open(const std::vector<uint8_t>& key, const std::string& blob,
                                std::string* err = nullptr);

}  // namespace rc
