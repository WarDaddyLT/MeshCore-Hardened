#pragma once
#include <stdint.h>
#include <string.h>

namespace mesh {
// Build the stock plaintext once for both ordinary and authenticated sends.
inline int groupText(uint8_t *out, unsigned maximum, uint32_t timestamp, const char *name, const char *text,
                     int length, bool truncate) {
  if (length < 0) return 0;
  size_t prefix = strlen(name) + 2;
  if (prefix > maximum) return 0;
  if (size_t(length) > maximum - prefix) {
    if (!truncate) return 0;
    length = maximum - prefix;
  }
  memcpy(out, &timestamp, 4);
  out[4] = 0;
  memcpy(out + 5, name, prefix - 2);
  memcpy(out + 5 + prefix - 2, ": ", 2);
  memcpy(out + 5 + prefix, text, length);
  return 5 + prefix + length;
}
} // namespace mesh
