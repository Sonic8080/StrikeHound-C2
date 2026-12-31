#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace rc {

std::string hex_encode(const uint8_t* data, size_t len);
std::string hex_encode(const std::vector<uint8_t>& data);

// Malformed input yields an empty vector.
std::vector<uint8_t> hex_decode(const std::string& hex);

// CSPRNG bytes; throws std::runtime_error if no entropy source is available.
std::vector<uint8_t> random_bytes(size_t n);
bool random_fill(uint8_t* dst, size_t n);

std::string sha256_hex(const std::string& data);
// Raw 32-byte HMAC-SHA256 digest (binary string, not hex).
std::string hmac_sha256(const std::string& key, const std::string& data);
std::string base64_encode(const std::string& data);

// Rejects malformed input (bad length or alphabet) by returning false.
bool base64_decode(const std::string& in, std::string& out);

// AES-256-GCM. key must be 32 bytes, nonce 12 bytes, tag 16 bytes.
// aad may be null when aad_len == 0. plaintext may be null when plain_len == 0.
bool aes256_gcm_encrypt(const std::vector<uint8_t>& key,
                        const uint8_t* nonce, size_t nonce_len,
                        const uint8_t* aad, size_t aad_len,
                        const uint8_t* plaintext, size_t plain_len,
                        std::vector<uint8_t>* ciphertext,
                        std::vector<uint8_t>* tag);

bool aes256_gcm_decrypt(const std::vector<uint8_t>& key,
                        const uint8_t* nonce, size_t nonce_len,
                        const uint8_t* aad, size_t aad_len,
                        const uint8_t* ciphertext, size_t cipher_len,
                        const uint8_t* tag, size_t tag_len,
                        std::vector<uint8_t>* plaintext);

}  // namespace rc
