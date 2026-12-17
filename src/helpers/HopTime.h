#pragma once
#include <stdint.h>

namespace mesh {
namespace hop {

// Compare in timestamp order so a small lead cannot underflow an age.
constexpr uint32_t MaxClockLead = 5;
inline bool inTimeWindow(uint32_t now, uint32_t issued, uint32_t lifetime) {
  return issued && (issued > now ? issued - now <= MaxClockLead : now - issued < lifetime);
}

} // namespace hop
} // namespace mesh
