#include "frame.hpp"

#include <cstring>

#include "crypto.hpp"

namespace rc {

namespace {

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

bool frame_build(const std::vector<uint8_t>& key, FrameType type, const Sid& sid,
                 const std::string& payload, std::string& out) {
  if (key.size() != 32 || payload.size() > kMaxPlaintext) return false;

  std::string header;
  header.resize(kHeaderSize);
  std::memcpy(header.data(), kMagic, sizeof(kMagic));
  header[4] = static_cast<char>(type);
  std::memcpy(header.data() + 5, sid.data(), sid.size());
  write_u32_le(reinterpret_cast<uint8_t*>(header.data()) + 21,
               static_cast<uint32_t>(payload.size()));

  const auto nonce = random_bytes(kNonceSize);
  if (nonce.size() != kNonceSize) return false;

  std::vector<uint8_t> ciphertext;
  std::vector<uint8_t> tag;
  if (!aes256_gcm_encrypt(key, nonce.data(), nonce.size(),
                          reinterpret_cast<const uint8_t*>(header.data()), header.size(),
                          reinterpret_cast<const uint8_t*>(payload.data()), payload.size(),
                          ciphertext, tag)) {
    return false;
  }

  out.clear();
  out.reserve(kHeaderSize + kNonceSize + ciphertext.size() + tag.size());
  out.append(header);
  out.append(reinterpret_cast<const char*>(nonce.data()), nonce.size());
  out.append(reinterpret_cast<const char*>(ciphertext.data()), ciphertext.size());
  out.append(reinterpret_cast<const char*>(tag.data()), tag.size());
  return true;
}

bool frame_open(const std::vector<uint8_t>& key, const std::string& blob, Frame& out) {
  if (key.size() != 32 || blob.size() < kFrameOverhead) return false;
  const auto* raw = reinterpret_cast<const uint8_t*>(blob.data());
  if (std::memcmp(raw, kMagic, sizeof(kMagic)) != 0) return false;

  const uint8_t raw_type = raw[4];
  if (raw_type < static_cast<uint8_t>(FrameType::Hello) ||
      raw_type > static_cast<uint8_t>(FrameType::Terminal)) {
    return false;
  }

  const uint32_t len = read_u32_le(raw + 21);
  if (len > kMaxPlaintext) return false;
  if (blob.size() != kHeaderSize + kNonceSize + len + kTagSize) return false;

  out.type = static_cast<FrameType>(raw_type);
  std::memcpy(out.sid.data(), raw + 5, out.sid.size());

  const uint8_t* nonce = raw + kHeaderSize;
  const uint8_t* ciphertext = nonce + kNonceSize;
  const uint8_t* tag = ciphertext + len;

  std::vector<uint8_t> plaintext;
  if (!aes256_gcm_decrypt(key, nonce, kNonceSize, raw, kHeaderSize, ciphertext, len, tag,
                          kTagSize, plaintext)) {
    return false;
  }
  out.payload.assign(reinterpret_cast<const char*>(plaintext.data()), plaintext.size());
  return true;
}

}  // namespace rc
