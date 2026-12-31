#include "config_slot.hpp"

namespace {

// The builder patches this slot in-place: marker, version, JSON length, JSON.
// Default payload "{}" (length 2) is not deployable and is rejected by the loader.
#if defined(__GNUC__)
__attribute__((used))
#endif
const unsigned char kSlot[rc::kConfigPrefixSize + rc::kConfigSlotSize] = {
    'R', 'C', 'C', 'F', 'G', '2', '!', rc::kConfigVersion,
    2, 0, 0, 0,
    '{', '}',
};

}  // namespace

const unsigned char* config_slot_begin() { return kSlot; }
