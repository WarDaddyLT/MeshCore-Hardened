#pragma once

#include <helpers/IdentityStore.h>
#include "ProtectedGatewayFrame.h"

namespace mesh {
namespace protected_gateway {

inline bool decodeHex(const char* text, uint8_t* output, size_t count) {
  if (strlen(text) != 2 * count) return false;
  auto digit = [](char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  for (size_t i = 0; i < count; ++i) {
    int high = digit(text[2 * i]), low = digit(text[2 * i + 1]);
    if (high < 0 || low < 0) return false;
    output[i] = (high << 4) | low;
  }
  return !Utils::isZeroes(output, count);
}

// LittleFS commits the replacement by rename. An unresolved staging file
// indicates an interrupted update and requires explicit local recovery.
template<class State>
class Store {
  struct Record {
    uint32_t version;
    uint32_t sequence;
    uint8_t identity[PUB_KEY_SIZE];
    State state;
    uint8_t digest[32];
  };
  FILESYSTEM* _fs = nullptr;
  bool _healthy = false;
  Record _record{};
  int _slot = 1;

  static const char* slotPath(int slot) { return slot == 0 ? "/gw.a" : "/gw.b"; }
  bool remove(const char* path) { return !_fs->exists(path) || _fs->remove(path); }

  bool mark(const char* path) {
    if (_fs->exists(path)) return true;
    auto marker = writeFile(path);
    if (!marker) return false;
    const uint8_t used = 1;
    const bool written = marker.write(&used, 1) == 1;
    marker.close();
    return written && _fs->exists(path);
  }

  File writeFile(const char* path) {
#if defined(NRF52_PLATFORM)
    return _fs->open(path, FILE_O_WRITE);
#else
    return _fs->open(path, "w", true);
#endif
  }

  bool read(const char* path, Record& out) {
    auto file = _fs->open(path);
    if (!file) return false;
    const bool complete = file.size() == sizeof out
        && file.read(reinterpret_cast<uint8_t*>(&out), sizeof out) == sizeof out;
    file.close();
    if (!complete || out.version != 1) return false;
    uint8_t digest[32];
    Utils::sha256(digest, sizeof digest, reinterpret_cast<const uint8_t*>(&out), offsetof(Record, digest));
    return memcmp(digest, out.digest, sizeof digest) == 0;
  }

public:
  void begin(FILESYSTEM* fs, const Identity& identity) {
    _fs = fs;
    _record = {};
    _record.version = 1;
    memcpy(_record.identity, identity.pub_key, PUB_KEY_SIZE);
    _healthy = _fs && !_fs->exists("/gw.tmp") && !_fs->exists("/gw.recover");
    if (!_healthy) return;
    bool found = false;
    for (int slot = 0; slot < 2; ++slot) {
      if (!_fs->exists(slotPath(slot))) continue;
      Record loaded;
      if (!read(slotPath(slot), loaded) || !identity.matches(loaded.identity)
          || !loaded.sequence || (found && loaded.sequence == _record.sequence)) {
        _healthy = false;
        return;
      }
      if (!found || loaded.sequence > _record.sequence) {
        _record = loaded;
        _slot = slot;
      }
      found = true;
    }
    if (!found && _fs->exists("/gw.used")) _healthy = false;
  }

  bool healthy(const Identity& identity) const { return _healthy && identity.matches(_record.identity); }
  const State& state() const { return _record.state; }

  bool recover(const Identity& identity, const State& safeState) {
    _healthy = false;
    if (!_fs || !mark("/gw.recover") || !mark("/gw.used")
        || !remove("/gw.tmp") || !remove("/gw.a") || !remove("/gw.b")) return false;
    _record = {};
    _record.version = 1;
    memcpy(_record.identity, identity.pub_key, PUB_KEY_SIZE);
    _healthy = true;
    _healthy = commit(safeState, identity) && remove("/gw.recover");
    return _healthy;
  }

  bool commit(const State& next, const Identity& identity) {
    if (!healthy(identity) || _record.sequence == UINT32_MAX) return false;
    _healthy = false;
    Record record = _record;
    ++record.sequence;
    record.state = next;
    Utils::sha256(record.digest, sizeof record.digest, reinterpret_cast<const uint8_t*>(&record), offsetof(Record, digest));
    auto file = writeFile("/gw.tmp");
    if (!file) return false;
    bool ok = file.write(reinterpret_cast<const uint8_t*>(&record), sizeof record) == sizeof record;
    file.close();
    Record verified;
    if (!ok || !read("/gw.tmp", verified) || memcmp(record.digest, verified.digest, 32)
        || !remove(slotPath(1 - _slot))) return false;
    if (!mark("/gw.used")) return false;
    if (!_fs->rename("/gw.tmp", slotPath(1 - _slot)) || !read(slotPath(1 - _slot), verified)
        || memcmp(record.digest, verified.digest, 32)) return false;
    if (!remove(slotPath(_slot))) return false;
    _slot = 1 - _slot;
    _record = verified;
    _healthy = true;
    return true;
  }
};

}  // namespace protected_gateway
}  // namespace mesh
