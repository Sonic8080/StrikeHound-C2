#include "protocol.hpp"

#include <cstring>

#include "crypto.hpp"

namespace rc {

namespace {

constexpr size_t kKeyLen = 32;

std::optional<Frame> fail(const char* msg, std::string* err) {
  if (err) *err = msg;
  return std::nullopt;
}

uint32_t read_u32_le(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

void write_u32_le(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>(v & 0xff);
  p[1] = static_cast<uint8_t>((v >> 8) & 0xff);
  p[2] = static_cast<uint8_t>((v >> 16) & 0xff);
  p[3] = static_cast<uint8_t>((v >> 24) & 0xff);
}

}  // namespace

Sid make_sid() {
  auto bytes = random_bytes(16);
  Sid sid{};
  std::memcpy(sid.data(), bytes.data(), sid.size());
  return sid;
}

Sid sid_from_tag(const std::string& tag_hex) {
  Sid sid{};
  const auto tag = hex_decode(tag_hex);
  if (tag.size() >= 8) std::memcpy(sid.data(), tag.data(), 8);
  return sid;
}

std::string sid_to_hex(const Sid& sid) { return hex_encode(sid.data(), sid.size()); }

std::optional<std::string> frame_build(const std::vector<uint8_t>& key, FrameType type,
                                       const Sid& sid, const std::string& payload,
                                       std::string* err) {
  if (err) err->clear();
  if (key.size() != kKeyLen) {
    if (err) *err = "bad key length";
    return std::nullopt;
  }
  if (payload.size() > kMaxPlaintext) {
    if (err) *err = "payload too large";
    return std::nullopt;
  }

  std::string header;
  header.resize(kHeaderSize);
  std::memcpy(header.data(), kMagic, sizeof(kMagic));
  header[4] = static_cast<char>(type);
  std::memcpy(header.data() + 5, sid.data(), sid.size());
  write_u32_le(reinterpret_cast<uint8_t*>(header.data()) + 21,
               static_cast<uint32_t>(payload.size()));

  const auto nonce = random_bytes(kNonceSize);
  if (nonce.size() != kNonceSize) {
    if (err) *err = "rng failure";
    return std::nullopt;
  }

  std::vector<uint8_t> ciphertext;
  std::vector<uint8_t> tag;
  if (!aes256_gcm_encrypt(key, nonce.data(), nonce.size(),
                          reinterpret_cast<const uint8_t*>(header.data()), header.size(),
                          reinterpret_cast<const uint8_t*>(payload.data()), payload.size(),
                          &ciphertext, &tag)) {
    if (err) *err = "gcm encrypt failed";
    return std::nullopt;
  }

  std::string out;
  out.reserve(kHeaderSize + kNonceSize + ciphertext.size() + tag.size());
  out.append(header);
  out.append(reinterpret_cast<const char*>(nonce.data()), nonce.size());
  out.append(reinterpret_cast<const char*>(ciphertext.data()), ciphertext.size());
  out.append(reinterpret_cast<const char*>(tag.data()), tag.size());
  return out;
}

std::optional<Frame> frame_open(const std::vector<uint8_t>& key, const std::string& blob,
                                std::string* err) {
  if (err) err->clear();
  if (key.size() != kKeyLen) return fail("bad key length", err);
  if (blob.size() < kFrameOverhead) return fail("frame too short", err);

  const auto* raw = reinterpret_cast<const uint8_t*>(blob.data());
  if (std::memcmp(raw, kMagic, sizeof(kMagic)) != 0) return fail("bad magic", err);

  const uint8_t raw_type = raw[4];
  if (raw_type < static_cast<uint8_t>(FrameType::Hello) ||
      raw_type > static_cast<uint8_t>(FrameType::Terminal)) {
    return fail("bad frame type", err);
  }

  const uint32_t len = read_u32_le(raw + 21);
  if (len > kMaxPlaintext) return fail("payload too large", err);
  const size_t expected = kHeaderSize + kNonceSize + len + kTagSize;
  if (blob.size() != expected) return fail("length mismatch", err);

  Frame frame;
  frame.type = static_cast<FrameType>(raw_type);
  std::memcpy(frame.sid.data(), raw + 5, frame.sid.size());

  const uint8_t* nonce = raw + kHeaderSize;
  const uint8_t* ciphertext = nonce + kNonceSize;
  const uint8_t* tag = ciphertext + len;

  std::vector<uint8_t> plaintext;
  if (!aes256_gcm_decrypt(key, nonce, kNonceSize, raw, kHeaderSize, ciphertext, len, tag,
                          kTagSize, &plaintext)) {
    return fail("gcm auth failed", err);
  }

  frame.payload.assign(reinterpret_cast<const char*>(plaintext.data()), plaintext.size());
  return frame;
}

}  // namespace rc
