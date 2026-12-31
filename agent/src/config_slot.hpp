#pragma once

#include <cstddef>
#include <cstdint>

namespace rc {

// Fixed 8204-byte config slot embedded in the template EXE.
constexpr size_t kConfigSlotSize = 8192;
constexpr char kConfigMagic[7] = {'R', 'C', 'C', 'F', 'G', '2', '!'};
constexpr uint8_t kConfigVersion = 1;
constexpr size_t kConfigPrefixSize = 12;  // magic (7) + version (1) + length (4)

}  // namespace rc

// Points at the embedded slot so the linker keeps it in the image.
const unsigned char* config_slot_begin();
