#pragma once

#include <stdint.h>

struct SplashRows {
  int caption;
  int version;
};

// Paint horizontal runs directly in panel pixels. Only the text positions
// convert back to logical coordinates for the driver's existing font API.
template<class Fill>
SplashRows rasterSplash(const uint8_t* bits, int width, int height, float scaleY,
                        int lineHeight, bool twoLines, Fill fill) {
  const int textHeight = lineHeight * (twoLines ? 2 : 1);
  const int scale = width >= 256 && height >= 88 + textHeight + 8 ? 2 : 1;
  const int left = (width - 128 * scale) / 2;
  const int gap = lineHeight / 2 + 2;
  const int top = (height - 44 * scale - gap - textHeight) / 2;
  for (int y = 0; y < 44; ++y) {
    const uint8_t* row = bits + y * 16;
    int start = -1;
    for (int x = 0; x <= 128; ++x) {
      if (x < 128 && (row[x / 8] & (128 >> (x % 8)))) {
        if (start < 0) start = x;
      } else if (start >= 0) {
        fill(left + start * scale, top + y * scale, (x - start) * scale, scale);
        start = -1;
      }
    }
  }
  const int caption = top + 44 * scale + gap;
  return {int(caption / scaleY + 0.5f), int((caption + lineHeight) / scaleY + 0.5f)};
}
