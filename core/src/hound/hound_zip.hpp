#pragma once

#include <cstddef>
#include <string>
#include <vector>

namespace rc::hound {

struct ZipEntry {
  std::string name;
  std::string data;
};

// Reads every regular file from a ZIP archive whose name ends with suffix
// (case-insensitive). Supports stored and deflate entries; ZIP64 is rejected.
// Bounds: at most max_entries files, max_entry bytes per file, max_total bytes
// overall. Throws std::runtime_error on a malformed or oversized archive.
std::vector<ZipEntry> unzip_archive(const std::string& bytes, const std::string& suffix,
                                    size_t max_entries, size_t max_entry, size_t max_total);

}  // namespace rc::hound
