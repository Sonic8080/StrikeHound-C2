#pragma once

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <chrono>
#include <cstdint>
#include <random>
#include <string>
#include <vector>

namespace rc {

inline int64_t now_ms() {
  using namespace std::chrono;
  return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

inline std::string random_bytes_hex(size_t n) {
  std::vector<unsigned char> buf(n);
  if (RAND_bytes(buf.data(), static_cast<int>(n)) != 1) {
    std::random_device rd;
    for (auto& b : buf) b = static_cast<unsigned char>(rd());
  }
  static const char* hexd = "0123456789abcdef";
  std::string out;
  out.reserve(n * 2);
  for (auto b : buf) {
    out.push_back(hexd[b >> 4]);
    out.push_back(hexd[b & 0x0f]);
  }
  return out;
}

inline std::string random_uuid() {
  std::string h = random_bytes_hex(16);
  // RFC 4122 version 4 + variant
  h[12] = '4';
  h[16] = 'a';
  return h.substr(0, 8) + "-" + h.substr(8, 4) + "-" + h.substr(12, 4) + "-" +
         h.substr(16, 4) + "-" + h.substr(20, 12);
}

inline std::string b64url(const std::string& in) {
  std::vector<unsigned char> buf(4 * ((in.size() + 2) / 3) + 1);
  int len = EVP_EncodeBlock(buf.data(), reinterpret_cast<const unsigned char*>(in.data()),
                            static_cast<int>(in.size()));
  std::string out(reinterpret_cast<char*>(buf.data()), static_cast<size_t>(len));
  for (auto& c : out) {
    if (c == '+') c = '-';
    else if (c == '/') c = '_';
  }
  while (!out.empty() && out.back() == '=') out.pop_back();
  return out;
}

inline std::string b64url_decode(std::string in) {
  for (auto& c : in) {
    if (c == '-') c = '+';
    else if (c == '_') c = '/';
  }
  while (in.size() % 4 != 0) in.push_back('=');
  std::vector<unsigned char> out(3 * (in.size() / 4) + 3);
  int len = EVP_DecodeBlock(out.data(), reinterpret_cast<const unsigned char*>(in.data()),
                            static_cast<int>(in.size()));
  if (len < 0) return {};
  size_t pad = 0;
  for (size_t i = in.size(); i > 0 && in[i - 1] == '='; --i) ++pad;
  if (static_cast<size_t>(len) >= pad) len -= static_cast<int>(pad);
  return std::string(reinterpret_cast<char*>(out.data()), static_cast<size_t>(len));
}

inline std::string hmac_sha256(const std::string& key, const std::string& data) {
  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
       reinterpret_cast<const unsigned char*>(data.data()), data.size(), digest, &len);
  return std::string(reinterpret_cast<char*>(digest), len);
}

inline bool const_time_eq(const std::string& a, const std::string& b) {
  if (a.size() != b.size()) return false;
  unsigned char diff = 0;
  for (size_t i = 0; i < a.size(); ++i) {
    diff |= static_cast<unsigned char>(a[i] ^ b[i]);
  }
  return diff == 0;
}

}  // namespace rc