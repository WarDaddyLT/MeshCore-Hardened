#pragma once
#ifdef MESHCORE_AUTH_FLOOD
#include <Arduino.h>
#if defined(NRF52_PLATFORM) || defined(STM32_PLATFORM)
#include <InternalFileSystem.h>
#endif
#include <helpers/IdentityStore.h>

namespace mesh {
namespace f1 {
inline bool provisioned(FILESYSTEM &fs) {
  return fs.exists("/identity/_main.id") || fs.exists("/_main.id") || fs.exists("/f1.used") || fs.exists("/f1.cfg") || fs.exists("/f1.tmp") ||
         fs.exists("/f1.head") || fs.exists("/f1.a") || fs.exists("/f1.b");
}
[[noreturn]] inline void storageHold() {
  for (;;) {
    Serial.println("Storage hold. Preserve flash and restore the original filesystem and identity.");
    delay(5000);
  }
}
#if defined(NRF52_PLATFORM) || defined(STM32_PLATFORM)
void mountInternal();
void finishMount();
#else
inline void finishMount() {}
// Never autoformat an unreadable volume on an upgrade.
template<class Format> void initializeEmpty(Format format) {
  Serial.println("Mount failed. Preserve existing flash. Only on a NEW device type INITIALIZE EMPTY.");
  char line[18]{};
  unsigned n = 0;
  for (;;) {
    if (!Serial.available()) { delay(10); continue; }
    int ch = Serial.read();
    if (ch == '\r' || ch == '\n') {
      if (n == 16 && !memcmp(line, "INITIALIZE EMPTY", 16)) break;
      n = 0;
    } else if (n < sizeof line) line[n++] = ch;
  }
  if (!format()) storageHold();
}
#endif
} // namespace f1
} // namespace mesh
#endif
