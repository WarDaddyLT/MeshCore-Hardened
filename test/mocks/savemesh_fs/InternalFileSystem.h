#pragma once
#include <cstdint>
#include <string>

// Small substitutes for the pinned nRF52 filesystem API used by AuthFloodBoot.
using lfs_block_t = uint32_t;
using lfs_off_t = uint32_t;
struct lfs_t {};
constexpr int LFS_ERR_IO = -5;
struct lfs_config {
  unsigned block_count, block_size, read_size;
  int (*read)(const lfs_config *, unsigned, unsigned, void *, unsigned);
};
struct Adafruit_LittleFS {
  bool begin() { return true; }
  bool format() { return true; }
};
inline Adafruit_LittleFS InternalFS;
struct TestConsole {
  std::string input;
  void print(const char *) {}
  void println(const char *) {}
  bool available() const { return !input.empty(); }
  int read() {
    int c = input[0];
    input.erase(0, 1);
    return c;
  }
};
inline TestConsole Serial;
