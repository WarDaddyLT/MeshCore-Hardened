#pragma once
#include "AuthFloodFrame.h"

namespace mesh {
namespace f1 {

// LittleFS snapshot and two independent, matching bounded commit logs.
// A partial append or compaction leaves the service closed. Never pick an
// older copy on disagreement. The two profile buffers live outside the task stack.
class Storage {
  struct Snapshot {
    uint32_t version, revision;
    uint8_t owner[32];
    Profile profile;
  } live{}, scratch{};
  struct Entry {
    uint32_t revision, slot, value;
    uint8_t digest[32];
  };
  static constexpr unsigned Limit = 16;
  unsigned entries = 0;
  uint32_t writes = 0;
  FILESYSTEM *fs = nullptr;
  bool good = false;
  static const char *log(unsigned i) { return i ? "/f1.b" : "/f1.a"; }
  File openRead(const char *name) {
#ifdef RP2040_PLATFORM
    return fs->open(name, "r");
#else
    return fs->open(name);
#endif
  }
  bool remove(const char *name) { return !fs->exists(name) || fs->remove(name); }
  bool write(const char *name, const void *src, size_t length, size_t offset = 0) {
#if defined(NRF52_PLATFORM) || defined(STM32_PLATFORM)
    auto f = fs->open(name, FILE_O_WRITE);
#elif defined(RP2040_PLATFORM)
    auto f = fs->open(name, offset ? "a" : "w");
#else
    auto f = fs->open(name, offset ? "a" : "w", true);
#endif
    if (!f) return false;
    ++writes;
    bool ok = f.size() == offset && f.write((const uint8_t *)src, length) == length;
    f.close();
    if (!ok) return false;
    auto check = openRead(name);
    if (!check) return false;
    ok = check.size() == offset + length;
    uint8_t block[64];
    for (size_t pos = 0; ok && pos < offset + length;) {
      const size_t remaining = pos < offset ? offset - pos : offset + length - pos;
      const size_t n = remaining > sizeof block ? sizeof block : remaining;
      ok = check.read(block, n) == n;
      if (ok && pos >= offset) ok = !memcmp(block, static_cast<const uint8_t *>(src) + (pos - offset), n);
      pos += n;
    }
    check.close();
    return ok;
  }
  static void seal(Entry &e, const Snapshot &s) {
    Utils::sha256(e.digest, 32, (const uint8_t *)&s, sizeof s, (const uint8_t *)&e, offsetof(Entry, digest));
  }
  bool witness(const Entry &e) { return remove("/f1.head") && write("/f1.head", e.digest, 32); }
  bool load(const Identity &id) {
    auto f = openRead("/f1.cfg");
    if (!f) return false;
    bool ok = f.size() == sizeof live && f.read((uint8_t *)&live, sizeof live) == sizeof live;
    f.close();
    if (!ok || live.version != 1 || !id.matches(live.owner) || !live.revision) return false;
    // The pinned Adafruit wrapper only guarantees one open file at a time.
    // Replay each log against the same snapshot and compare the verified tips.
    scratch = live;
    Entry e{};
    uint8_t expected[32]{};
    for (unsigned copy = 0; copy < 2; ++copy) {
      auto journal = openRead(log(copy));
      if (!journal) return false;
      ok = journal.size() && journal.size() % sizeof(Entry) == 0 && journal.size() <= Limit * sizeof(Entry);
      const unsigned n = journal.size() / sizeof(Entry);
      if (copy && n != entries) ok = false;
      entries = n;
      live = scratch;
      for (unsigned i = 0; ok && i < n; ++i) {
        ok = journal.read((uint8_t *)&e, sizeof e) == sizeof e;
        if (!ok) break;
        if (i) {
          if (e.slot >= Capacity || !live.profile.windows[e.slot].take(e.value)) {
            ok = false;
            break;
          }
          ++live.revision;
        }
        Entry verified = e;
        seal(verified, live);
        ok = live.revision == e.revision && !memcmp(e.digest, verified.digest, 32);
      }
      journal.close();
      if (!ok || (copy && memcmp(expected, e.digest, 32))) return false;
      memcpy(expected, e.digest, 32);
    }
    auto head = openRead("/f1.head");
    uint8_t digest[32];
    ok = ok && head && head.size() == 32 && head.read(digest, 32) == 32 && !memcmp(e.digest, digest, 32);
    if (head) head.close();
    return ok;
  }

public:
  void begin(FILESYSTEM *storage, const Identity &id) {
    fs = storage;
    good = false;
    memset(&live, 0, sizeof live);
    if (!fs) return;
    if (fs->exists("/f1.tmp") || fs->exists("/f1.head") || fs->exists("/f1.used") || fs->exists("/f1.cfg") ||
        fs->exists(log(0)) || fs->exists(log(1))) {
      good = load(id) && fs->exists("/f1.used") && !fs->exists("/f1.tmp");
      return;
    }
    live.version = 1;
    memcpy(live.owner, id.pub_key, 32);
    live.profile.width = 2;
    live.profile.limit = 8;
    good = true;
  }
  uint32_t writeAttempts() const { return writes; }
#ifdef NRF52_PLATFORM
  long freeBytes() const {
    if (!fs) return -1;
    auto *volume = fs->_getFS();
    fs->_lockFS();
    uint32_t blocks = 0;
    int err = lfs_traverse(
        volume,
        [](void *ctx, lfs_block_t) {
          ++*static_cast<uint32_t *>(ctx);
          return 0;
        },
        &blocks);
    long free = -1;
    if (!err && blocks <= volume->cfg->block_count)
      free = (volume->cfg->block_count - blocks) * volume->cfg->block_size;
    fs->_unlockFS();
    return free;
  }
#endif
  static constexpr size_t snapshotBytes() { return sizeof(Snapshot); }
  static constexpr size_t entryBytes() { return sizeof(Entry); }
  bool healthy(const Identity &id) const { return good && id.matches(live.owner); }
  const Profile &config() const { return live.profile; }
  Profile &edit() {
    scratch = live;
    return scratch.profile;
  }
  bool save(const Identity &id, const uint8_t *freshNetwork = nullptr) {
    if (!fs || (!freshNetwork && (!healthy(id) || live.revision == UINT32_MAX))) return false;
    good = false;
    const uint8_t marker = 1;
    if (!fs->exists("/f1.used") && !write("/f1.used", &marker, 1)) return false;
    if (freshNetwork) {
      if (!remove("/f1.tmp")) return false;
      memset(&scratch, 0, sizeof scratch);
      scratch.version = 1;
      memcpy(scratch.profile.network, freshNetwork, 16);
      memcpy(scratch.owner, id.pub_key, 32);
      scratch.profile.width = 2;
      scratch.profile.limit = 8;
      // Recovery requires an explicit owner choice before ordinary sending resumes.
      scratch.profile.signedTx = 1;
      scratch.profile.rx = 2;
    }
    ++scratch.revision;
    Entry base{ scratch.revision, Capacity, 0, {} };
    seal(base, scratch);
    if (fs->exists("/f1.tmp") || !write("/f1.tmp", &scratch, sizeof scratch)) return false;
    for (unsigned i = 0; i < 2; ++i)
      if (!remove(log(i)) || !write(log(i), &base, sizeof base)) return false;
    good = witness(base) && remove("/f1.cfg") && fs->rename("/f1.tmp", "/f1.cfg") && load(id) &&
           live.revision == base.revision;
    return good;
  }
  bool accept(const Identity &id, unsigned index, uint32_t value) {
    if (!healthy(id) || index >= Capacity || live.revision == UINT32_MAX ||
        !edit().windows[index].take(value))
      return false;
    if (entries >= Limit) return save(id);
    good = false;
    Entry e{ ++scratch.revision, index, value, {} };
    seal(e, scratch);
    for (unsigned i = 0; i < 2; ++i)
      if (!write(log(i), &e, sizeof e, entries * sizeof e)) return false;
    if (!witness(e)) return false;
    ++entries;
    live = scratch;
    return good = true;
  }
};
} // namespace f1
} // namespace mesh
