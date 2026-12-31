#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "hound_store.hpp"

namespace rc::hound {

struct HoundIngest {
  std::vector<HObject> objects;
  std::vector<HEdge> edges;
  int files_total = 0;
  int files_ok = 0;
  std::vector<std::string> warnings;
};

// Parses a SharpHound ZIP archive (v3 flat keys and v4+ data wrappers) into
// objects and relationships. Both SharpHound.exe and BloodHound.py archives
// are accepted. Throws std::runtime_error when the archive holds no readable
// JSON dataset or when the ZIP itself is malformed.
HoundIngest ingest_sharphound_zip(const std::string& zip_bytes, int64_t now_ms);

}  // namespace rc::hound
