#include "crypto.hpp"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <cstring>
#include <random>
#include <stdexcept>

namespace rc {

namespace {

constexpr size_t kKeyLen = 32;
constexpr size_t kNonceLen = 12;
constexpr size_t kTagLen = 16;

struct CipherCtx {
  EVP_CIPHER_CTX* ctx = nullptr;
  CipherCtx() : ctx(EVP_CIPHER_CTX_new()) {}
  ~CipherCtx() {
    if (ctx) EVP_CIPHER_CTX_free(ctx);
  }
  CipherCtx(const CipherCtx&) = delete;
  CipherCtx& operator=(const CipherCtx&) = delete;
};

bool valid_gcm_params(const std::vector<uint8_t>& key, size_t nonce_len) {
  return key.size() == kKeyLen && nonce_len == kNonceLen;
}

}  // namespace

std::string hex_encode(const uint8_t* data, size_t len) {
  static const char* hexd = "0123456789abcdef";
  std::string out;
  out.reserve(len * 2);
  for (size_t i = 0; i < len; ++i) {
    out.push_back(hexd[data[i] >> 4]);
    out.push_back(hexd[data[i] & 0x0f]);
  }
  return out;
}

std::string hex_encode(const std::vector<uint8_t>& data) {
  return hex_encode(data.data(), data.size());
}

std::vector<uint8_t> hex_decode(const std::string& hex) {
  if (hex.size() % 2 != 0) return {};
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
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
  std::vector<uint8_t> buf(n);
  if (n == 0) return buf;
  if (!random_fill(buf.data(), n)) {
    throw std::runtime_error("CSPRNG unavailable");
  }
  return buf;
}

bool random_fill(uint8_t* dst, size_t n) {
  if (n == 0) return true;
  if (RAND_bytes(dst, static_cast<int>(n)) == 1) return true;
  std::random_device rd;
  for (size_t i = 0; i < n; ++i) dst[i] = static_cast<uint8_t>(rd());
  return true;
}

bool aes256_gcm_encrypt(const std::vector<uint8_t>& key,
                        const uint8_t* nonce, size_t nonce_len,
                        const uint8_t* aad, size_t aad_len,
                        const uint8_t* plaintext, size_t plain_len,
                        std::vector<uint8_t>* ciphertext,
                        std::vector<uint8_t>* tag) {
  if (!ciphertext || !tag) return false;
  if (!valid_gcm_params(key, nonce_len)) return false;

  CipherCtx c;
  if (!c.ctx) return false;

  if (EVP_EncryptInit_ex(c.ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
    return false;
  }
  if (EVP_CIPHER_CTX_ctrl(c.ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce_len),
                          nullptr) != 1) {
    return false;
  }
  if (EVP_EncryptInit_ex(c.ctx, nullptr, nullptr, key.data(), nonce) != 1) return false;

  int out_len = 0;
  if (aad_len > 0 &&
      EVP_EncryptUpdate(c.ctx, nullptr, &out_len, aad, static_cast<int>(aad_len)) != 1) {
    return false;
  }

  std::vector<uint8_t> out(plain_len + 16);
  int written = 0;
  if (plain_len > 0) {
    if (EVP_EncryptUpdate(c.ctx, out.data(), &written, plaintext,
                          static_cast<int>(plain_len)) != 1) {
      return false;
    }
  }
  int final_len = 0;
  if (EVP_EncryptFinal_ex(c.ctx, out.data() + written, &final_len) != 1) return false;
  out.resize(static_cast<size_t>(written + final_len));

  tag->resize(kTagLen);
  if (EVP_CIPHER_CTX_ctrl(c.ctx, EVP_CTRL_GCM_GET_TAG, static_cast<int>(kTagLen),
                          tag->data()) != 1) {
    return false;
  }
  *ciphertext = std::move(out);
  return true;
}

bool aes256_gcm_decrypt(const std::vector<uint8_t>& key,
                        const uint8_t* nonce, size_t nonce_len,
                        const uint8_t* aad, size_t aad_len,
                        const uint8_t* ciphertext, size_t cipher_len,
                        const uint8_t* tag, size_t tag_len,
                        std::vector<uint8_t>* plaintext) {
  if (!plaintext) return false;
  if (!valid_gcm_params(key, nonce_len) || tag_len != kTagLen) return false;
  if (cipher_len > 0 && !ciphertext) return false;

  CipherCtx c;
  if (!c.ctx) return false;

  if (EVP_DecryptInit_ex(c.ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
    return false;
  }
  if (EVP_CIPHER_CTX_ctrl(c.ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce_len),
                          nullptr) != 1) {
    return false;
  }
  if (EVP_DecryptInit_ex(c.ctx, nullptr, nullptr, key.data(), nonce) != 1) return false;

  int out_len = 0;
  if (aad_len > 0 &&
      EVP_DecryptUpdate(c.ctx, nullptr, &out_len, aad, static_cast<int>(aad_len)) != 1) {
    return false;
  }

  std::vector<uint8_t> out(cipher_len + 16);
  int written = 0;
  if (cipher_len > 0) {
    if (EVP_DecryptUpdate(c.ctx, out.data(), &written, ciphertext,
                          static_cast<int>(cipher_len)) != 1) {
      return false;
    }
  }

  std::vector<uint8_t> tag_copy(tag, tag + tag_len);
  if (EVP_CIPHER_CTX_ctrl(c.ctx, EVP_CTRL_GCM_SET_TAG, static_cast<int>(tag_len),
                          tag_copy.data()) != 1) {
    return false;
  }
  int final_len = 0;
  if (EVP_DecryptFinal_ex(c.ctx, out.data() + written, &final_len) != 1) return false;
  out.resize(static_cast<size_t>(written + final_len));
  *plaintext = std::move(out);
  return true;
}

std::string sha256_hex(const std::string& data) {
  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  if (EVP_Digest(data.data(), data.size(), digest, &len, EVP_sha256(), nullptr) != 1) {
    return {};
  }
  return hex_encode(digest, len);
}

std::string hmac_sha256(const std::string& key, const std::string& data) {
  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  if (HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
           reinterpret_cast<const unsigned char*>(data.data()), data.size(), digest,
           &len) == nullptr) {
    return {};
  }
  return std::string(reinterpret_cast<const char*>(digest), len);
}

std::string base64_encode(const std::string& data) {
  if (data.empty()) return {};
  std::string out(4 * ((data.size() + 2) / 3), '\0');
  const int n = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(out.data()),
                                reinterpret_cast<const unsigned char*>(data.data()),
                                static_cast<int>(data.size()));
  if (n <= 0) return {};
  out.resize(static_cast<size_t>(n));
  return out;
}

bool base64_decode(const std::string& in, std::string& out) {
  if (in.empty() || in.size() % 4 != 0) return false;
  std::string src = in;
  for (char& c : src) {
    if (c == '-') {
      c = '+';
    } else if (c == '_') {
      c = '/';
    }
  }
  out.assign(3 * (src.size() / 4), '\0');
  const int n = EVP_DecodeBlock(reinterpret_cast<unsigned char*>(out.data()),
                                reinterpret_cast<const unsigned char*>(src.data()),
                                static_cast<int>(src.size()));
  if (n < 0) return false;
  size_t pad = 0;
  if (src[src.size() - 1] == '=') ++pad;
  if (src.size() > 1 && src[src.size() - 2] == '=') ++pad;
  out.resize(static_cast<size_t>(n) - pad);
  return true;
}

}  // namespace rc
