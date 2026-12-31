#include "crypto.hpp"

#include <windows.h>
#include <bcrypt.h>

#include <cstring>
#include <random>

namespace rc {

namespace {

constexpr size_t kKeyLen = 32;
constexpr size_t kNonceLen = 12;
constexpr size_t kTagLen = 16;

#ifndef BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION
#define BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION 1
#endif

struct AlgHandle {
  BCRYPT_ALG_HANDLE h = nullptr;
  ~AlgHandle() {
    if (h) BCryptCloseAlgorithmProvider(h, 0);
  }
};

struct KeyHandle {
  BCRYPT_KEY_HANDLE h = nullptr;
  ~KeyHandle() {
    if (h) BCryptDestroyKey(h);
  }
};

bool open_key(const std::vector<uint8_t>& key, AlgHandle& alg, KeyHandle& kh) {
  if (key.size() != kKeyLen) return false;
  if (BCryptOpenAlgorithmProvider(&alg.h, BCRYPT_AES_ALGORITHM, nullptr, 0) != 0) {
    return false;
  }
  if (BCryptSetProperty(alg.h, BCRYPT_CHAINING_MODE,
                        reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
                        sizeof(BCRYPT_CHAIN_MODE_GCM), 0) != 0) {
    return false;
  }
  if (BCryptGenerateSymmetricKey(alg.h, &kh.h, nullptr, 0,
                                 reinterpret_cast<PUCHAR>(const_cast<uint8_t*>(key.data())),
                                 static_cast<ULONG>(key.size()), 0) != 0) {
    return false;
  }
  return true;
}

void init_info(BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO& info, const uint8_t* nonce,
               size_t nonce_len, const uint8_t* aad, size_t aad_len, uint8_t* tag,
               size_t tag_len) {
  std::memset(&info, 0, sizeof(info));
  info.cbSize = sizeof(info);
  info.dwInfoVersion = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION;
  info.pbNonce = const_cast<PUCHAR>(nonce);
  info.cbNonce = static_cast<ULONG>(nonce_len);
  info.pbAuthData = const_cast<PUCHAR>(aad);
  info.cbAuthData = static_cast<ULONG>(aad_len);
  info.pbTag = tag;
  info.cbTag = static_cast<ULONG>(tag_len);
}

int nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

}  // namespace

std::string hex_encode(const std::vector<uint8_t>& data) {
  static const char* hexd = "0123456789abcdef";
  std::string out;
  out.reserve(data.size() * 2);
  for (auto b : data) {
    out.push_back(hexd[b >> 4]);
    out.push_back(hexd[b & 0x0f]);
  }
  return out;
}

std::vector<uint8_t> hex_decode(const std::string& hex) {
  if (hex.size() % 2 != 0) return {};
  std::vector<uint8_t> out;
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i < hex.size(); i += 2) {
    const int hi = nibble(hex[i]);
    const int lo = nibble(hex[i + 1]);
    if (hi < 0 || lo < 0) return {};
    out.push_back(static_cast<uint8_t>((hi << 4) | lo));
  }
  return out;
}

std::vector<uint8_t> random_bytes(size_t n) {
  std::vector<uint8_t> out(n);
  if (n == 0) return out;
  if (BCryptGenRandom(nullptr, out.data(), static_cast<ULONG>(n),
                      BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
    std::random_device rd;
    for (auto& b : out) b = static_cast<uint8_t>(rd());
  }
  return out;
}

bool aes256_gcm_encrypt(const std::vector<uint8_t>& key, const uint8_t* nonce,
                        size_t nonce_len, const uint8_t* aad, size_t aad_len,
                        const uint8_t* plaintext, size_t plain_len,
                        std::vector<uint8_t>& ciphertext, std::vector<uint8_t>& tag) {
  if (key.size() != kKeyLen || nonce_len != kNonceLen) return false;
  AlgHandle alg;
  KeyHandle kh;
  if (!open_key(key, alg, kh)) return false;

  tag.assign(kTagLen, 0);
  BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info{};
  init_info(info, nonce, nonce_len, aad, aad_len, tag.data(), tag.size());

  std::vector<uint8_t> out(plain_len + kTagLen);
  ULONG written = 0;
  uint8_t empty = 0;
  const NTSTATUS st =
      BCryptEncrypt(kh.h, const_cast<PUCHAR>(plain_len ? plaintext : &empty),
                    static_cast<ULONG>(plain_len), &info, nullptr, 0, out.data(),
                    static_cast<ULONG>(out.size()), &written, 0);
  if (st != 0) return false;
  out.resize(written);
  ciphertext = std::move(out);
  return true;
}

bool aes256_gcm_decrypt(const std::vector<uint8_t>& key, const uint8_t* nonce,
                        size_t nonce_len, const uint8_t* aad, size_t aad_len,
                        const uint8_t* ciphertext, size_t cipher_len, const uint8_t* tag,
                        size_t tag_len, std::vector<uint8_t>& plaintext) {
  if (key.size() != kKeyLen || nonce_len != kNonceLen || tag_len != kTagLen) return false;
  AlgHandle alg;
  KeyHandle kh;
  if (!open_key(key, alg, kh)) return false;

  std::vector<uint8_t> tag_copy(tag, tag + tag_len);
  BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info{};
  init_info(info, nonce, nonce_len, aad, aad_len, tag_copy.data(), tag_copy.size());

  std::vector<uint8_t> out(cipher_len + kTagLen);
  ULONG written = 0;
  uint8_t empty = 0;
  const NTSTATUS st = BCryptDecrypt(kh.h, const_cast<PUCHAR>(cipher_len ? ciphertext : &empty),
                                    static_cast<ULONG>(cipher_len), &info, nullptr, 0,
                                    out.data(), static_cast<ULONG>(out.size()), &written, 0);
  if (st != 0) return false;
  out.resize(written);
  plaintext = std::move(out);
  return true;
}

std::string b64_encode(const std::string& data) {
  static const char* table =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((data.size() + 2) / 3) * 4);
  size_t i = 0;
  while (i + 2 < data.size()) {
    const uint32_t v = (static_cast<uint8_t>(data[i]) << 16) |
                       (static_cast<uint8_t>(data[i + 1]) << 8) |
                       static_cast<uint8_t>(data[i + 2]);
    out.push_back(table[(v >> 18) & 63]);
    out.push_back(table[(v >> 12) & 63]);
    out.push_back(table[(v >> 6) & 63]);
    out.push_back(table[v & 63]);
    i += 3;
  }
  if (i + 1 == data.size()) {
    const uint32_t v = static_cast<uint8_t>(data[i]) << 16;
    out.push_back(table[(v >> 18) & 63]);
    out.push_back(table[(v >> 12) & 63]);
    out.push_back('=');
    out.push_back('=');
  } else if (i + 2 == data.size()) {
    const uint32_t v = (static_cast<uint8_t>(data[i]) << 16) |
                       (static_cast<uint8_t>(data[i + 1]) << 8);
    out.push_back(table[(v >> 18) & 63]);
    out.push_back(table[(v >> 12) & 63]);
    out.push_back(table[(v >> 6) & 63]);
    out.push_back('=');
  }
  return out;
}

std::vector<uint8_t> b64_decode(const std::string& in) {
  auto val = [](char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
  };
  std::vector<uint8_t> out;
  out.reserve((in.size() / 4) * 3);
  uint32_t buf = 0;
  int bits = 0;
  for (const char c : in) {
    if (c == '=' || c == '\r' || c == '\n' || c == ' ') continue;
    const int v = val(c);
    if (v < 0) return {};
    buf = (buf << 6) | static_cast<uint32_t>(v);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<uint8_t>((buf >> bits) & 0xff));
    }
  }
  return out;
}

std::string sha256_hex(const std::string& data) {
  AlgHandle alg;
  if (BCryptOpenAlgorithmProvider(&alg.h, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) {
    return {};
  }
  DWORD hash_len = 0;
  DWORD got = 0;
  if (BCryptGetProperty(alg.h, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hash_len),
                        sizeof(hash_len), &got, 0) != 0 ||
      hash_len == 0 || hash_len > 64) {
    return {};
  }

  BCRYPT_HASH_HANDLE hash = nullptr;
  if (BCryptCreateHash(alg.h, &hash, nullptr, 0, nullptr, 0, 0) != 0) return {};
  std::vector<uint8_t> digest(hash_len);
  bool ok = BCryptHashData(hash,
                           reinterpret_cast<PUCHAR>(const_cast<char*>(data.data())),
                           static_cast<ULONG>(data.size()), 0) == 0;
  if (ok) ok = BCryptFinishHash(hash, digest.data(), hash_len, 0) == 0;
  BCryptDestroyHash(hash);
  return ok ? hex_encode(digest) : std::string();
}

}  // namespace rc