#include "hound_zip.hpp"

#include <zlib.h>

#include <cctype>
#include <cstdint>
#include <stdexcept>

namespace rc::hound {
namespace {

constexpr uint32_t kEocdSig = 0x06054b50;
constexpr uint32_t kCentralSig = 0x02014b50;
constexpr uint32_t kLocalSig = 0x04034b50;

uint16_t rd16(const std::string& b, size_t off) {
  if (off + 2 > b.size()) throw std::runtime_error("zip: truncated archive");
  return static_cast<uint16_t>(static_cast<unsigned char>(b[off]) |
                               (static_cast<unsigned char>(b[off + 1]) << 8));
}

uint32_t rd32(const std::string& b, size_t off) {
  if (off + 4 > b.size()) throw std::runtime_error("zip: truncated archive");
  return static_cast<uint32_t>(static_cast<unsigned char>(b[off])) |
         (static_cast<uint32_t>(static_cast<unsigned char>(b[off + 1])) << 8) |
         (static_cast<uint32_t>(static_cast<unsigned char>(b[off + 2])) << 16) |
         (static_cast<uint32_t>(static_cast<unsigned char>(b[off + 3])) << 24);
}

bool ends_with_ci(const std::string& s, const std::string& suffix) {
  if (s.size() < suffix.size()) return false;
  const size_t off = s.size() - suffix.size();
  for (size_t i = 0; i < suffix.size(); ++i) {
    if (std::tolower(static_cast<unsigned char>(s[off + i])) !=
        std::tolower(static_cast<unsigned char>(suffix[i]))) {
      return false;
    }
  }
  return true;
}

std::string inflate_entry(const std::string& body, size_t expected) {
  z_stream zs{};
  if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) throw std::runtime_error("zip: inflate init failed");
  std::string out;
  out.resize(expected > 0 ? expected : 4096);
  zs.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(body.data()));
  zs.avail_in = static_cast<uInt>(body.size());

  size_t produced = 0;
  for (;;) {
    if (produced == out.size()) {
      if (out.size() >= (size_t{256} << 20) || out.empty()) {
        inflateEnd(&zs);
        throw std::runtime_error("zip: entry exceeds uncompressed bound");
      }
      out.resize(out.size() * 2);
    }
    zs.next_out = reinterpret_cast<Bytef*>(out.data() + produced);
    zs.avail_out = static_cast<uInt>(out.size() - produced);
    const int rc = inflate(&zs, Z_NO_FLUSH);
    produced = out.size() - zs.avail_out;
    if (rc == Z_STREAM_END) break;
    if (rc != Z_OK) {
      inflateEnd(&zs);
      throw std::runtime_error("zip: deflate stream is corrupt");
    }
    if (zs.avail_in == 0 && zs.avail_out > 0) {
      inflateEnd(&zs);
      throw std::runtime_error("zip: deflate stream ended early");
    }
  }
  const uLong consumed = zs.total_in;
  inflateEnd(&zs);
  if (consumed != body.size()) throw std::runtime_error("zip: trailing bytes in deflate entry");
  out.resize(produced);
  return out;
}

}  // namespace

std::vector<ZipEntry> unzip_archive(const std::string& bytes, const std::string& suffix,
                                    size_t max_entries, size_t max_entry, size_t max_total) {
  if (bytes.size() < 22) throw std::runtime_error("zip: archive is too small");

  const size_t min_pos = bytes.size() > 65557 ? bytes.size() - 65557 : 0;
  size_t eocd = std::string::npos;
  for (size_t pos = bytes.size() - 22 + 1; pos-- > min_pos;) {
    if (rd32(bytes, pos) == kEocdSig) {
      eocd = pos;
      break;
    }
  }
  if (eocd == std::string::npos) throw std::runtime_error("zip: end of central directory not found");

  const uint16_t disk_no = rd16(bytes, eocd + 4);
  const uint16_t cd_disk = rd16(bytes, eocd + 6);
  const uint16_t disk_entries = rd16(bytes, eocd + 8);
  const uint16_t total_entries = rd16(bytes, eocd + 10);
  const uint32_t cd_size = rd32(bytes, eocd + 12);
  const uint32_t cd_off = rd32(bytes, eocd + 16);
  if (disk_no != 0 || cd_disk != 0 || disk_entries != total_entries) {
    throw std::runtime_error("zip: multi-disk archives are not supported");
  }
  if (total_entries == 0xffff || cd_off == 0xffffffffu || cd_size == 0xffffffffu) {
    throw std::runtime_error("zip: ZIP64 archives are not supported");
  }
  if (static_cast<uint64_t>(cd_off) + cd_size > bytes.size()) {
    throw std::runtime_error("zip: central directory is out of bounds");
  }

  std::vector<ZipEntry> out;
  size_t total_out = 0;
  size_t pos = cd_off;
  const size_t cd_end = static_cast<size_t>(cd_off) + cd_size;
  for (uint16_t i = 0; i < total_entries; ++i) {
    if (pos + 46 > cd_end) throw std::runtime_error("zip: central directory entry is truncated");
    if (rd32(bytes, pos) != kCentralSig) throw std::runtime_error("zip: bad central directory entry");
    const uint16_t flags = rd16(bytes, pos + 8);
    const uint16_t method = rd16(bytes, pos + 10);
    const uint32_t comp_size = rd32(bytes, pos + 20);
    const uint32_t uncomp_size = rd32(bytes, pos + 24);
    const uint16_t name_len = rd16(bytes, pos + 28);
    const uint16_t extra_len = rd16(bytes, pos + 30);
    const uint16_t comment_len = rd16(bytes, pos + 32);
    const uint32_t local_off = rd32(bytes, pos + 42);
    const size_t next = pos + 46 + name_len + extra_len + comment_len;
    if (next > cd_end) throw std::runtime_error("zip: central directory entry overflows directory");
    const std::string name = bytes.substr(pos + 46, name_len);
    pos = next;

    if (comp_size == 0xffffffffu || uncomp_size == 0xffffffffu || local_off == 0xffffffffu) {
      throw std::runtime_error("zip: ZIP64 archives are not supported");
    }
    if (name.empty() || name.back() == '/') continue;
    if (!ends_with_ci(name, suffix)) continue;
    if (flags & 0x0001) throw std::runtime_error("zip: encrypted entries are not supported");
    if (out.size() >= max_entries) throw std::runtime_error("zip: too many entries in archive");
    if (uncomp_size > max_entry) throw std::runtime_error("zip: entry " + name + " exceeds size limit");
    if (total_out + uncomp_size > max_total) throw std::runtime_error("zip: archive exceeds total size limit");

    if (static_cast<uint64_t>(local_off) + 30 > bytes.size()) {
      throw std::runtime_error("zip: local header is out of bounds");
    }
    if (rd32(bytes, local_off) != kLocalSig) throw std::runtime_error("zip: bad local file header");
    const uint16_t l_name = rd16(bytes, local_off + 26);
    const uint16_t l_extra = rd16(bytes, local_off + 28);
    const uint64_t data_off = static_cast<uint64_t>(local_off) + 30 + l_name + l_extra;
    if (data_off + comp_size > bytes.size()) throw std::runtime_error("zip: entry data is out of bounds");
    const std::string body = bytes.substr(static_cast<size_t>(data_off), comp_size);

    ZipEntry entry;
    entry.name = name;
    if (method == 0) {
      if (body.size() != uncomp_size) throw std::runtime_error("zip: stored entry size mismatch");
      entry.data = body;
    } else if (method == 8) {
      entry.data = inflate_entry(body, uncomp_size);
      if (entry.data.size() != uncomp_size) throw std::runtime_error("zip: deflated entry size mismatch");
    } else {
      throw std::runtime_error("zip: unsupported compression method " + std::to_string(method));
    }
    total_out += entry.data.size();
    out.push_back(std::move(entry));
  }
  return out;
}

}  // namespace rc::hound
