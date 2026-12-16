#pragma once
#include "AuthFloodStore.h"

#include <Dispatcher.h>
#include <stdio.h>
#ifdef NRF52_PLATFORM
#include <Adafruit_nRFCrypto.h>
#endif

namespace mesh {
namespace f1 {
struct Job {
  Packet inner;
  TransportKey scope;
  uint32_t revision;
  unsigned pending, author, tx;
  bool cancelled, legacy;
};

class Service : public Receiver {
  Job jobs[4]{};
  uint32_t used = 0;
  static bool hex(const char *s, uint8_t *out, unsigned count) {
    return strlen(s) == 2 * count && strspn(s, "0123456789abcdefABCDEF") == 2 * count &&
           Utils::fromHex(out, count, s) && !Utils::isZeroes(out, count);
  }
  void cancel() {
    clear();
    for (auto &job : jobs)
      job.cancelled = true;
  }

public:
  Storage store;
  const Profile &config() const { return store.config(); }
  void begin(FILESYSTEM *fs, const Identity &id) {
    cancel();
    store.begin(fs, id);
    used = config().reserved;
  }
  uint32_t next(const Identity &id) {
    if (!store.healthy(id) || used > config().reserved) return 0;
    if (used == config().reserved) {
      if (used > UINT32_MAX - 32) return 0;
      store.edit().reserved += 32;
      if (!store.save(id)) {
        ++stats.storage;
        return 0;
      }
    }
    return ++used;
  }
  bool commit(const Identity &id, const Message &msg) {
    uint32_t value;
    memcpy(&value, msg.core + 4, 4);
    if (!store.accept(id, msg.author, value)) {
      ++stats.storage;
      return false;
    }
    retire(msg.author, value);
    return true;
  }
  const Job *pending(const Packet &p) const {
    if (!p.auth_job || p.auth_job > 4) return nullptr;
    auto &j = jobs[p.auth_job - 1];
    return j.pending && !j.cancelled ? &j : nullptr;
  }
  void completed(const Packet &p, bool success) {
    if (!p.auth_job || p.auth_job > 4) return;
    auto &j = jobs[p.auth_job - 1];
    if (!j.pending) return;
    --stats.pending;
    if (!success) {
      ++stats.failed;
      j.cancelled = true;
    } else if (j.legacy)
      ++stats.exports;
    else
      ++stats.frames;
    if (!--j.pending && !j.cancelled && !j.legacy) ++stats.messages;
  }
  template <class Admit> bool queue(PacketManager &pool, const Message &msg, const LocalIdentity &id,
                                    int local, const TransportKey &key, uint32_t when, uint32_t revision,
                                    bool legacy, Admit admit) {
    unsigned n = legacy ? 1 : msg.fragments(), slot = 0;
    while (slot < 4 && jobs[slot].pending)
      ++slot;
    if (slot == 4 || !n || n > 3 || pool.getFreeCount() < int(n) + 3) {
      ++stats.budget;
      return false;
    }
    Packet *batch[3]{};
    unsigned i = 0;
    for (; i < n; ++i) {
      auto *p = batch[i] = pool.allocNew();
      if (!p) break;
      if (legacy)
        *p = msg.inner;
      else if (!msg.encode(transcript, config(), key, local, id, i, *p))
        break;
      p->received_over_radio = false;
      p->auth_job = slot + 1;
      if (!admit(p, i)) break;
    }
    if (i != n || !pool.queueBatch(batch, n, 1, when)) {
      for (auto *p : batch)
        if (p) pool.free(p);
      ++stats.budget;
      return false;
    }
    jobs[slot] = { msg.inner, key, revision, n, msg.author, msg.tx, false, legacy };
    ++stats.jobs;
    stats.pending += n;
    return true;
  }

  bool readStats(const char *args, char *reply, bool physical) const {
    if (!strcmp(args, "stats") || !strcmp(args, "stats 0")) {
      snprintf(reply, 124, "rx=%lu proof=%lu replay=%lu scope=%lu denied=%lu budget=%lu",
               (unsigned long)stats.rx, (unsigned long)stats.proof, (unsigned long)stats.replay,
               (unsigned long)stats.scope, (unsigned long)stats.denied, (unsigned long)stats.budget);
      return true;
    }
    if (!strcmp(args, "stats 1")) {
      snprintf(reply, 124, "jobs=%lu pending=%lu tx=%lu done=%lu fail=%lu export=%lu",
               (unsigned long)stats.jobs, (unsigned long)stats.pending, (unsigned long)stats.frames,
               (unsigned long)stats.messages, (unsigned long)stats.failed, (unsigned long)stats.exports);
      return true;
    }
    if (!strcmp(args, "stats 2")) {
      snprintf(reply, 124, "delivered=%lu storage=%lu echoes=%lu", (unsigned long)stats.delivered,
               (unsigned long)stats.storage, (unsigned long)stats.echoes);
      return true;
    }
    if (physical && !strcmp(args, "stats 3")) {
      snprintf(reply, 124, "checks=%lu verify_us=%lu peak_us=%lu writes=%lu", (unsigned long)stats.checks,
               (unsigned long)stats.verifyMicros, (unsigned long)stats.peakMicros,
               (unsigned long)store.writeAttempts());
      return true;
    }
#ifdef NRF52_PLATFORM
    if (physical && !strcmp(args, "stats 4")) {
      const long bytes = store.freeBytes();
      snprintf(reply, 124, "fs_free=%ld stack_min=%lu", bytes,
               (unsigned long)(uxTaskGetStackHighWaterMark(nullptr) * sizeof(StackType_t)));
      return true;
    }
#endif
    return false;
  }

  template <class Grant, class Scope> void command(const char *args, char *reply, const Identity &id,
                                                   char role, const char *mode, bool ready, bool frozen,
                                                   bool physical, Grant grant, Scope scope, bool roomRelay = false) {
    bool relay = role == 'R';
    bool ok = store.healthy(id);
    const auto &c = config();
    unsigned active = 0;
    for (const auto &m : c.members)
      if (m.active) ++active;
    if (!strcmp(args, "key")) {
      Utils::toHex(reply, id.pub_key, 32);
      return;
    }
    if (!strcmp(args, "status")) {
#ifdef MESHCORE_HOP
      if (store.configuredHop()) {
        snprintf(reply, 124, "hop=%s role=%c policy=%s scope=%.31s pins=%02x fs=ok export=0 tx=%s",
                 store.configuredHop() == 2 ? "secure" : "protected", role, mode, c.scope, store.pins(),
                 !store.hopMode() ? "stock" : relay ? "relay" : "signed");
        return;
      }
#endif
      snprintf(reply, 124, "%s %c on=%u active=%u scope=%.31s n=%u fs=%s tx=%s rx=%s export=%u", mode, role,
               c.enabled, ready, c.scope, active, ok ? "ok" : "hold",
               relay        ? "relay"
               : c.signedTx ? "signed"
                            : "stock",
               relay       ? "relay"
               : c.rx == 2 ? "verified"
               : c.rx      ? "both"
                           : "stock",
               relay && c.exportText && strcmp(mode, "locked"));
      return;
    }
    if (readStats(args, reply, physical)) return;
    strcpy(reply, "Err - invalid auth command or state");
#ifdef MESHCORE_HOP
    if (!strncmp(args, "hop ", 4)) {
      if (!ok || stats.pending || !physical || role == 'S') return;
      auto selected = store.configuredHop();
      auto pins = store.pins();
      const char* op = args + 4;
      if (!strcmp(op, "clock")) {
        snprintf(reply, 124, "restart_floor_utc=%lu", (unsigned long)store.restartFloor());
        return;
      }
      if (!strcmp(op, relay ? "off" : "off stock")) {
        if (!selected) return;
        selected = pins = 0;
      } else if (!relay && selected && !strcmp(op, "pause stock")) {
        selected += 2;
      } else if (!relay && selected && !strcmp(op, "resume")) {
        if (!scope(c.scope)) return;
      } else if (!strcmp(op, "protected") || !strcmp(op, "secure")) {
        if (frozen || c.scope[0] != '#' || !scope(c.scope)) return;
        selected = *op == 's' ? 2 : 1;
        if (relay && !roomRelay && strcmp(mode, selected == 2 ? "locked" : "protected")) {
          strcpy(reply, "Err - set matching rules mode first");
          return;
        }
      } else if ((!relay || roomRelay) && selected && (!strncmp(op, "pin ", 4) || !strncmp(op, "unpin ", 6))) {
        bool add = *op == 'p';
        uint8_t key[32];
        if ((add && frozen) || !hex(op + (add ? 4 : 6), key, 32) || id.matches(key)) return;
        unsigned i = 0;
        while (i < Capacity && (!c.members[i].active || memcmp(c.members[i].key, key, 32))) ++i;
        if (i == Capacity) return;
        if (add) pins |= 1u << i;
        else pins &= ~(1u << i);
        if (!store.hopMode()) selected += 2;
      } else return;
      if (c.enabled || c.exportText || c.signedTx || c.rx) {
        strcpy(reply, "Err - disable F1, signed TX, RX and export first");
        return;
      }
      cancel();
      strcpy(reply, store.setHop(id, selected, pins) ? "OK" : "Err - check net, scope and storage");
      return;
    }
#endif
    if (physical && !frozen && !strncmp(args, "recover ", 8)) {
      uint8_t freshNetwork[16];
      // After a damaged commit the previous N might itself be unreadable.
      // Do not accept a replay of a prior operator-supplied network ID.
      if (!ok) {
#ifdef NRF52_PLATFORM
        if (strcmp(args + 8, "random") || !nRFCrypto.Random.generate(freshNetwork, 16) ||
            Utils::isZeroes(freshNetwork, 16))
          return;
#else
        return;
#endif
      } else if (!hex(args + 8, freshNetwork, 16))
        return;
      if (!memcmp(freshNetwork, c.network, 16)) return;
      cancel();
      if (store.save(id, freshNetwork)) {
        used = 0;
        strcpy(reply, "OK - enroll fresh generations");
      } else {
        ++stats.storage;
        strcpy(reply, "Err - storage");
      }
      return;
    }
    if (!ok) {
      strcpy(reply, "Err - storage hold");
      return;
    }
    if (!strcmp(args, "status 1")) {
      unsigned occupied = 0;
      for (const auto &m : c.members)
        if (m.role) ++occupied;
      snprintf(reply, 124, "slots=%u/%u path=%u,%u reserved=%lu net=", occupied, Capacity, c.width, c.limit,
               (unsigned long)c.reserved);
      Utils::toHex(reply + strlen(reply), c.network, 16);
      return;
    }
    if (!strcmp(args, "list") || !strncmp(args, "list ", 5)) {
      unsigned i = 0;
      if (args[4]) {
        if (strlen(args) != 6 || args[5] < '0' || args[5] > '8') return;
        i = args[5] - '0';
      }
      while (i < Capacity && !c.members[i].active)
        ++i;
      if (i == Capacity) {
        strcpy(reply, "end");
        return;
      }
      const auto &m = c.members[i];
      snprintf(reply, 12, "%c next=%u ", m.role, i + 1);
      Utils::toHex(reply + strlen(reply), m.key, 32);
      strcat(reply, " ");
      Utils::toHex(reply + strlen(reply), m.generation, 16);
      return;
    }
#ifdef MESHCORE_HOP
    if (store.configuredHop()) {
      strcpy(reply, "Err - disable hop mode explicitly first");
      return;
    }
#endif
    bool rotateSelf = false;
    auto &v = store.edit();
    if (!strcmp(args, "off")) {
      if (!relay && (v.signedTx || v.rx == 2)) return;
      v.enabled = 0;
    } else if (!strcmp(args, "on")) {
      if (!scope(v.scope) || v.self(id, role) < 0) return;
      v.enabled = 1;
    } else if (!strncmp(args, "net ", 4) && !frozen) {
      if (!hex(args + 4, v.network, 16) ||
          (!Utils::isZeroes(c.network, 16) && memcmp(v.network, c.network, 16)))
        return;
    } else if (!strncmp(args, "scope ", 6) && !frozen) {
      if (strlen(args + 6) > 31 || !scope(args + 6)) return;
      strcpy(v.scope, args + 6);
    } else if (relay && !strcmp(args, "export off"))
      v.exportText = 0;
    else if (relay && !strcmp(args, "export text") && strcmp(mode, "locked"))
      v.exportText = 1;
    else if (!relay && !strcmp(args, "tx stock"))
      v.signedTx = 0;
    else if (!relay && ready && !strcmp(args, "tx signed"))
      v.signedTx = 1;
    else if (!relay && !strcmp(args, "rx stock"))
      v.rx = 0;
    else if (!relay && ready && !strcmp(args, "rx both"))
      v.rx = 1;
    else if (!relay && ready && !strcmp(args, "rx verified"))
      v.rx = 2;
    else if (!relay && !strncmp(args, "path ", 5)) {
      if (strlen(args) < 8 || (args[5] != '2' && args[5] != '3') || args[6] != ' ' || strlen(args + 7) > 2 ||
          strspn(args + 7, "0123456789") != strlen(args + 7))
        return;
      v.width = args[5] - '0';
      v.limit = atoi(args + 7);
      if (!path(v.width, v.limit)) return;
    } else {
      bool bind = !strncmp(args, "bind ", 5);
      if ((!bind && strncmp(args, "remove ", 7)) || (bind && frozen) || Utils::isZeroes(c.network, 16))
        return;
      auto *rest = args + (bind ? 5 : 7);
      Member m{};
      if (!strncmp(rest, "client ", 7)) {
        m.role = 'C';
        rest += 7;
      } else if (!strncmp(rest, "repeater ", 9)) {
        m.role = 'R';
        rest += 9;
      } else
        return;
      if (strlen(rest) != (bind ? 97 : 64)) return;
      char pk[65]{};
      memcpy(pk, rest, 64);
      if (!hex(pk, m.key, 32) || (id.matches(m.key) && role != m.role)) return;
      if (bind) {
        if (rest[64] != ' ' || !hex(rest + 65, m.generation, 16) || !grant(m)) return;
        transcript.reference(m, c.network);
        if (Utils::isZeroes(m.ref, 4)) return;
      }
      Member *target = nullptr;
      for (auto &entry : v.members) {
        if (!entry.role) {
          if (bind && !target) target = &entry;
          continue;
        }
        bool sameKey = !memcmp(m.key, entry.key, 32);
        if (sameKey && m.role != entry.role) return;
        if (sameKey && !bind && entry.active) target = &entry;
        if (!bind) continue;
        if (sameKey && !memcmp(m.generation, entry.generation, 16))
          target = &entry;
        else if ((sameKey && entry.active) || !memcmp(entry.ref, m.ref, 4) ||
                 !memcmp(m.generation, entry.generation, 16))
          return;
      }
      if (!target) {
        strcpy(reply, "Err - full or missing");
        return;
      }
      if (bind) {
        if (target->retired) return;
        for (auto &old : v.members)
          if (&old != target && !memcmp(old.key, m.key, 32)) old.retired = 1;
        if (!relay && !target->role && id.matches(m.key)) {
          rotateSelf = true;
          v.reserved = 0;
        }
        *target = m;
      }
      target->active = bind;
    }
    if (!memcmp(&v, &c, sizeof c)) {
      strcpy(reply, "OK");
      return;
    }
    cancel();
    if (store.save(id)) {
      if (rotateSelf) used = 0;
      strcpy(reply, "OK");
    } else {
      ++stats.storage;
      strcpy(reply, "Err - storage");
    }
  }
};
} // namespace f1
} // namespace mesh
