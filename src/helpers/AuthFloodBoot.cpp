#if defined(MESHCORE_AUTH_FLOOD) && (defined(NRF52_PLATFORM) || defined(STM32_PLATFORM))
#include "AuthFloodBoot.h"

#include <helpers/IdentityStore.h>

// The pinned nRF52 InternalFS::begin erases the entire volume after a mount
// error. Use the base mount instead. The Wio QSPI driver also invokes
// lfs_format on failure. Intercept that operation during startup only.
static bool mounting = true;

extern "C" int __real_lfs_format(lfs_t *, const lfs_config *);
extern "C" int __wrap_lfs_format(lfs_t *lfs, const lfs_config *cfg) {
  if (mounting) {
    alignas(4) uint8_t bytes[256];
    if (!cfg || !cfg->read || !cfg->block_count || !cfg->read_size || !cfg->block_size)
      return LFS_ERR_IO;
#ifdef STM32_PLATFORM
    // The local STM32 driver reads memory directly and accepts subpage reads.
    const size_t chunk = sizeof bytes;
#else
    const size_t chunk = cfg->read_size;
#endif
    if (chunk > sizeof bytes || cfg->block_size % chunk) return LFS_ERR_IO;
    for (lfs_block_t b = 0; b < cfg->block_count; ++b) {
      for (lfs_off_t pos = 0; pos < cfg->block_size; pos += chunk) {
        if (cfg->read(cfg, b, pos, bytes, chunk)) return LFS_ERR_IO;
        for (size_t i = 0; i < chunk; ++i)
          if (bytes[i] != 0xff) return LFS_ERR_IO;
      }
    }
    // Require a separate physical confirmation for each fully erased volume.
    const char *kind = cfg->block_size == 128 ? "internal" : "external";
    char line[32]{};
    unsigned used = 0;
    uint32_t prompt = millis() - 5000;
    while (true) {
      if (millis() - prompt >= 5000) {
        Serial.print("Empty ");
        Serial.print(kind);
        Serial.println(" flash. Type INITIALIZE EMPTY and press Return to create LittleFS.");
        prompt = millis();
      }
      if (!Serial.available()) {
        delay(10);
        continue;
      }
      int ch = Serial.read();
      if (ch == '\r' || ch == '\n') {
        if (used == 16 && !memcmp(line, "INITIALIZE EMPTY", 16)) break;
        used = 0;
      } else if (used < sizeof line)
        line[used++] = ch;
    }
  }
  return __real_lfs_format(lfs, cfg);
}

void mesh::f1::mountInternal() {
  if (!InternalFS.Adafruit_LittleFS::begin() &&
      (!InternalFS.format() || !InternalFS.Adafruit_LittleFS::begin()))
    storageHold();
}

void mesh::f1::finishMount() {
  mounting = false;
}
#endif
