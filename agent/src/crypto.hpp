#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace rc {

std::string hex_encode(const std::vector<uint8_t>& data);
std::vector<uint8_t> hex_decode(const std::string& hex);

std::vector<uint8_t> random_bytes(size_t n);

// SHA-256 digest of a byte string, lowercase hex. Used by the tool trailer to
// verify every dropped file after it hits disk.
std::string sha256_hex(const std::string& data);

std::string b64_encode(const std::string& data);
std::vector<uint8_t> b64_decode(const std::string& in);

// AES-256-GCM via BCrypt. key = 32 bytes, nonce = 12 bytes, tag = 16 bytes.
bool aes256_gcm_encrypt(const std::vector<uint8_t>& key, const uint8_t* nonce,
                        size_t nonce_len, const uint8_t* aad, size_t aad_len,
                        const uint8_t* plaintext, size_t plain_len,
                        std::vector<uint8_t>& ciphertext, std::vector<uint8_t>& tag);

bool aes256_gcm_decrypt(const std::vector<uint8_t>& key, const uint8_t* nonce,
                        size_t nonce_len, const uint8_t* aad, size_t aad_len,
                        const uint8_t* ciphertext, size_t cipher_len, const uint8_t* tag,
                        size_t tag_len, std::vector<uint8_t>& plaintext);

}  // namespace rc
