#pragma once
#include "HopTime.h"
#include "AuthFloodFrame.h"

namespace mesh {
namespace f1 {

// LittleFS snapshot and two independent, matching bounded commit logs.
// A partial append or compaction leaves the service closed. Never pick an
// older copy on disagreement. The two profile buffers live outside the task stack.
class Storage {
  struct Snapshot {
    // The old little-endian v1 marker is 01 00 00 00. Keep every following
    // offset unchanged. Old readers refuse an active local-trust snapshot.
    uint16_t version;
    uint8_t hopMode, pins;
    uint32_t revision;
    uint8_t owner[32];
    Profile profile;
  } live{}, scratch{};
  struct Entry {
    uint32_t revision, slot, value;
    uint8_t digest[32];
  };
  static constexpr unsigned Limit = 16;
  unsigned entries = 0;
  // Base entry value carries the last reserved UTC second through compaction.
  // Clock-only entries never change the configuration revision or F1 counters.
  uint32_t through = 0, bootFloor = 0;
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
#ifdef ESP32_PLATFORM
    // Arduino ESP32 caches the pre-open stat, which is invalid on creation.
    // Require a new file for snapshots. Appends still check the exact offset.
    if (!offset && fs->exists(name)) return false;
#endif
    auto f = fs->open(name, offset ? "a" : "w", true);
#endif
    if (!f) return false;
    ++writes;
#ifdef ESP32_PLATFORM
    bool ok = !offset || f.size() == offset;
#else
    bool ok = f.size() == offset;
#endif
    ok = ok && f.write((const uint8_t *)src, length) == length;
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
    if (!ok || !id.matches(live.owner) || !live.revision) return false;
    if (live.version == 1) {
      if (live.hopMode || live.pins) return false;
    } else {
#ifdef MESHCORE_HOP
      if (live.version != 2 || !live.hopMode || live.hopMode > 4 ||
          live.profile.enabled || live.profile.exportText || live.profile.signedTx || live.profile.rx ||
          live.profile.scope[0] != '#' || !live.profile.scope[1] ||
          !memchr(live.profile.scope, 0, sizeof live.profile.scope) ||
          Utils::isZeroes(live.profile.network, 16)) return false;
      for (unsigned i = 0; i < Capacity; ++i)
        if ((live.pins & (1u << i)) && !live.profile.members[i].active) return false;
#else
      return false;
#endif
    }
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
      uint32_t floor = 0;
      for (unsigned i = 0; ok && i < n; ++i) {
        ok = journal.read((uint8_t *)&e, sizeof e) == sizeof e;
        if (!ok) break;
        if (e.slot == Capacity) {
          if (i && (live.version != 2 || e.value <= floor)) { ok = false; break; }
          floor = e.value;
        } else {
          if (!i || live.version == 2 || e.slot >= Capacity || !live.profile.windows[e.slot].take(e.value)) {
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
      if (!ok || (copy && (floor != through || memcmp(expected, e.digest, 32)))) return false;
      through = floor;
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
    bootFloor = through = 0;
    good = false;
    memset(&live, 0, sizeof live);
    if (!fs) return;
    if (fs->exists("/f1.tmp") || fs->exists("/f1.head") || fs->exists("/f1.used") || fs->exists("/f1.cfg") ||
        fs->exists(log(0)) || fs->exists(log(1))) {
      good = load(id) && fs->exists("/f1.used") && !fs->exists("/f1.tmp");
      if (good) bootFloor = through;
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
#ifdef MESHCORE_HOP
  // 3 and 4 retain the chosen profile while a companion explicitly sends stock.
  uint8_t hopMode() const { return good && live.hopMode <= 2 ? live.hopMode : 0; }
  uint8_t configuredHop() const {
    return good ? (live.hopMode > 2 ? live.hopMode - 2 : live.hopMode) : 0;
  }
  uint8_t pins() const { return good ? live.pins : 0; }
  uint32_t revision() const { return live.revision; }
  // The volatile RTC and clkreboot both start in May 2024. The old
  // January 2024 cutoff accidentally admitted that fallback on first use.
  // Match the minimum wall time used by repeater advert probation.
  static constexpr uint32_t EarliestUTC = 1735689600u; // 2025-01-01
  uint32_t restartFloor() const { return bootFloor; }
  // Call only after admission and proof verification, before external effects.
  bool reserveTime(const Identity& id, uint32_t now) {
    constexpr uint32_t span = 120;
    if (!healthy(id) || !hopMode() || now < EarliestUTC || now < bootFloor ||
        now > UINT32_MAX - span) return false;
    // Cover every accepted issue time even at the end of a reservation.
    static_assert(hop::MaxClockLead <= span, "Clock lead exceeds reservation");
    if (now + hop::MaxClockLead <= through) return true;
    const uint32_t next = now + span;
    if (entries >= Limit) {
      scratch = live;
      return snapshot(id, nullptr, next);
    }
    Entry e{live.revision, Capacity, next, {}};
    seal(e, live);
    good = false;
    for (unsigned i = 0; i < 2; ++i)
      if (!write(log(i), &e, sizeof e, entries * sizeof e)) return false;
    if (!witness(e)) return false;
    ++entries;
    through = next;
    return good = true;
  }
  bool setHop(const Identity& id, uint8_t mode, uint8_t mask) {
    const auto& c = config();
    if (!healthy(id) || mode > 4 || (!mode && mask) || c.enabled || c.exportText || c.signedTx || c.rx ||
        c.scope[0] != '#' || !c.scope[1] || Utils::isZeroes(c.network, 16)) return false;
    for (unsigned i = 0; i < Capacity; ++i)
      if ((mask & (1u << i)) && !c.members[i].active) return false;
    if (mode == live.hopMode && mask == live.pins) return true;
    scratch = live;
    scratch.version = mode ? 2 : 1;
    scratch.hopMode = mode;
    scratch.pins = mask;
    return save(id);
  }
#endif
  const Profile &config() const { return live.profile; }
  Profile &edit() {
    scratch = live;
    return scratch.profile;
  }
  bool save(const Identity &id, const uint8_t *freshNetwork = nullptr) {
    return snapshot(id, freshNetwork, 0);
  }
private:
  bool snapshot(const Identity &id, const uint8_t *freshNetwork, uint32_t clockReservation) {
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
    if (!clockReservation) ++scratch.revision;
    Entry base{ scratch.revision, Capacity, clockReservation ? clockReservation : through, {} };
    seal(base, scratch);
    if (fs->exists("/f1.tmp") || !write("/f1.tmp", &scratch, sizeof scratch)) return false;
    for (unsigned i = 0; i < 2; ++i)
      if (!remove(log(i)) || !write(log(i), &base, sizeof base)) return false;
    good = witness(base) && remove("/f1.cfg") && fs->rename("/f1.tmp", "/f1.cfg") && load(id) &&
           live.revision == base.revision;
    return good;
  }
public:
  bool accept(const Identity &id, unsigned index, uint32_t value) {
    if (!healthy(id) || live.version != 1 || index >= Capacity || live.revision == UINT32_MAX ||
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
