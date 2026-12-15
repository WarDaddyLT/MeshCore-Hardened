#pragma once
#include <Identity.h>
#include <Packet.h>
#include <Utils.h>
#include <helpers/TransportKeyStore.h>

namespace mesh {
namespace f1 {
constexpr unsigned Capacity = 8;
inline bool validText(const uint8_t *secret, uint8_t hash, const char *name, const char *text,
                      size_t length) {
  if (!name[0] || !length || memchr(text, 0, length) || Utils::isZeroes(secret, 32)) return false;
  uint8_t actual;
  Utils::sha256(&actual, 1, secret, Utils::isZeroes(secret + 16, 16) ? 16 : 32);
  return actual == hash;
}
inline bool header(uint8_t v) {
  return v == 0x54 || v == 0x55;
}
inline bool path(unsigned w, unsigned limit) {
  return (w == 2 || w == 3) && limit && limit <= 24 / w;
}
inline unsigned count(bool scoped, unsigned w, unsigned limit, unsigned bytes) {
  if (!path(w, limit) || bytes < 19 || bytes > 179 || bytes % 16 != 3) return 0;
  unsigned slice = 255 - (scoped ? 6 : 2) - w * limit - 143;
  return (bytes + slice - 1) / slice;
}
inline uint32_t counter(const uint8_t *payload) {
  uint32_t value;
  memcpy(&value, payload + 5, 4);
  return value;
}
inline bool valid(const Packet &p) {
  if (!header(p.header) || p.payload_len < 143 || p.getRawLength() > 255 || p.transport_codes[1] ||
      (p.hasTransportCodes() && (!p.transport_codes[0] || p.transport_codes[0] == 65535)))
    return false;
  unsigned i = unsigned(p.payload[0]) - 0xa0, limit = p.payload[9], bytes = p.payload[10];
  unsigned n = count(p.hasTransportCodes(), p.getPathHashSize(), limit, bytes);
  return i < n && p.getPathHashCount() <= limit && counter(p.payload) &&
         p.payload_len == 143 + (i + 1) * bytes / n - i * bytes / n;
}

struct Member {
  uint8_t key[32], generation[16], ref[4], role, active, retired;
};
struct Window {
  uint64_t bits;
  uint32_t high;
  bool accepts(uint32_t value) const {
    return value && (value > high || (high - value < 64 && !(bits & (uint64_t(1) << (high - value)))));
  }
  bool take(uint32_t value) {
    if (!accepts(value)) return false;
    if (value > high) {
      bits = value - high >= 64 ? 0 : bits << (value - high);
      high = value;
    }
    bits |= uint64_t(1) << (high - value);
    return true;
  }
};
struct Profile {
  uint8_t network[16];
  char scope[32];
  uint8_t enabled, exportText, signedTx, rx, width, limit;
  Member members[Capacity];
  Window windows[Capacity];
  uint32_t reserved;
  int lookup(const uint8_t *ref, char role) const {
    int result = -1;
    for (unsigned i = 0; i < Capacity; ++i) {
      const auto &m = members[i];
      if (!m.active || memcmp(m.ref, ref, 4)) continue;
      if (result >= 0 || m.role != role) return -1;
      result = i;
    }
    return result;
  }
  int self(const Identity &id, char role) const {
    for (unsigned i = 0; i < Capacity; ++i)
      if (members[i].active && members[i].role == role && id.matches(members[i].key)) return i;
    return -1;
  }
};

struct Transcript {
  // Largest TX input is 9 + 16 + 16 + 48 + 1 + 48 + 191.
  uint8_t bytes[336];
  unsigned size = 0;
  void add(const void *data, unsigned len) {
    memcpy(bytes + size, data, len);
    size += len;
  }
  void byte(uint8_t v) { bytes[size++] = v; }
  void record(const Member &m) {
    add(m.key, 32);
    add(m.generation, 16);
  }
  void reference(Member &m, const uint8_t *net) {
    size = 0;
    add("MCH-F1-REF", 10);
    byte(m.role);
    add(net, 16);
    record(m);
    Utils::sha256(m.ref, 4, bytes, size);
  }
  void start(const Profile &cfg, const TransportKey &scope, const Member &author, bool origin) {
    size = 0;
    add("MCH-F1-SCOPE", 12);
    byte(scope.isNull() ? 0x55 : 0x54);
    add(scope.key, 16);
    uint8_t digest[16];
    Utils::sha256(digest, 16, bytes, size);
    size = 0;
    if (origin)
      add("MCH-F1-ORIGIN", 13);
    else
      add("MCH-F1-TX", 9);
    add(cfg.network, 16);
    add(digest, 16);
    record(author);
  }
  void origin(const Profile &cfg, const TransportKey &scope, const Member &author, const Packet &inner,
              const uint8_t *core) {
    start(cfg, scope, author, true);
    byte(inner.header | 0x40);
    if (!scope.isNull()) add(inner.transport_codes, 4);
    byte(inner.getPathHashSize());
    add(core, 10);
    add(inner.payload, inner.payload_len);
  }
  void transmitter(const Profile &cfg, const TransportKey &scope, const Member &author, const Member &tx,
                   const Packet &packet) {
    start(cfg, scope, author, false);
    byte(tx.role);
    record(tx);
    byte(packet.header);
    if (packet.hasTransportCodes()) add(packet.transport_codes, 4);
    byte(packet.path_len);
    add(packet.path, packet.getPathByteLen());
    add(packet.payload, packet.payload_len - 64);
  }
  bool sign(const LocalIdentity &id, uint8_t *signature) const {
    id.sign(signature, bytes, size);
    return id.verify(signature, bytes, size);
  }
};

struct Message {
  Packet inner;
  uint8_t core[10], proof[64];
  unsigned author, tx;
  unsigned fragments() const {
    return count(inner.hasTransportCodes(), inner.getPathHashSize(), core[8], core[9]);
  }
  bool originate(Transcript &t, const Profile &cfg, const TransportKey &scope, unsigned index,
                 const LocalIdentity &id, uint32_t seq) {
    if (index >= Capacity || !seq || !count(!scope.isNull(), cfg.width, cfg.limit, inner.payload_len))
      return false;
    author = tx = index;
    inner.header = scope.isNull() ? 0x15 : 0x14;
    inner.setPathHashSizeAndCount(cfg.width, 0);
    inner.transport_codes[0] = scope.isNull() ? 0 : scope.calcTransportCode(&inner);
    inner.transport_codes[1] = 0;
    memcpy(core, cfg.members[index].ref, 4);
    memcpy(core + 4, &seq, 4);
    core[8] = cfg.limit;
    core[9] = inner.payload_len;
    t.origin(cfg, scope, cfg.members[index], inner, core);
    return t.sign(id, proof);
  }
  bool append(const Identity &id) {
    if (inner.getPathHashCount() >= core[8]) return false;
    id.copyHashTo(inner.path + inner.getPathByteLen(), inner.getPathHashSize());
    inner.setPathHashCount(inner.getPathHashCount() + 1);
    return true;
  }
  bool encode(Transcript &t, const Profile &cfg, const TransportKey &scope, unsigned local,
              const LocalIdentity &id, unsigned i, Packet &out) const {
    unsigned n = fragments();
    if (i >= n || local >= Capacity || !id.matches(cfg.members[local].key)) return false;
    unsigned start = i * core[9] / n, len = (i + 1) * core[9] / n - start;
    out = inner;
    out.header |= 0x40;
    out.payload_len = 143 + len;
    auto *p = out.payload;
    p[0] = 0xa0 + i;
    memcpy(p + 1, core, 10);
    memcpy(p + 11, inner.payload + start, len);
    memcpy(p + 11 + len, proof, 64);
    memcpy(p + 75 + len, cfg.members[local].ref, 4);
    if (!valid(out)) return false;
    t.transmitter(cfg, scope, cfg.members[author], cfg.members[local], out);
    return t.sign(id, p + 79 + len);
  }
};

struct Stats {
  uint32_t rx, proof, replay, scope, denied, budget, jobs, frames, messages, exports, delivered, storage,
      failed, echoes, pending, checks, verifyMicros, peakMicros;
};

class Receiver {
  struct Slot : Message {
    uint32_t since;
    unsigned mask;
  } slots[4]{};
  uint32_t since = 0;
  unsigned total = 0, per[Capacity]{};

  bool checkSignature(const Member &m, const uint8_t *sig) {
    const uint32_t start = micros();
    bool valid = Identity(m.key).verify(sig, transcript.bytes, transcript.size);
    const uint32_t elapsed = micros() - start;
    ++stats.checks;
    stats.verifyMicros += elapsed;
    if (elapsed > stats.peakMicros) stats.peakMicros = elapsed;
    return valid;
  }

public:
  Stats stats{};
  Transcript transcript;
  void clear() {
    for (auto &s : slots)
      s.mask = 0;
  }
  void retire(unsigned a, uint32_t seq) {
    for (auto &s : slots)
      if (s.mask && s.author == a && !memcmp(s.core + 4, &seq, 4)) s.mask = 0;
  }
  // Result is borrowed until next receive. Caller applies local policy before committing the window.
  template <class Allow>
  Message *receive(const Packet &p, const Profile &cfg, const TransportKey &key, uint32_t now, Allow allow) {
    ++stats.rx;
    if (!cfg.enabled || !valid(p)) return nullptr;
    if (p.hasTransportCodes() == key.isNull()) {
      ++stats.scope;
      return nullptr;
    }
    const auto *data = p.payload;
    const auto *sig = data + p.payload_len - 64;
    int a = cfg.lookup(data + 1, 'C'), x = cfg.lookup(sig - 4, p.getPathHashCount() ? 'R' : 'C');
    if (a < 0 || x < 0 || !allow(cfg.members[a]) || !allow(cfg.members[x]) ||
        (!p.getPathHashCount() ? a != x
                               : memcmp(p.path + p.getPathByteLen() - p.getPathHashSize(), cfg.members[x].key,
                                        p.getPathHashSize()) != 0)) {
      ++stats.denied;
      return nullptr;
    }
    if (!cfg.windows[a].accepts(counter(data))) {
      ++stats.replay;
      return nullptr;
    }
    if (now - since >= 1000) {
      since = now;
      total = 0;
      memset(per, 0, sizeof per);
    }
    if (total >= 8 || per[x] >= 4 || per[a] >= 4) {
      ++stats.budget;
      return nullptr;
    }
    ++total;
    ++per[x];
    if (a != x) ++per[a];
    transcript.transmitter(cfg, key, cfg.members[a], cfg.members[x], p);
    if (!checkSignature(cfg.members[x], sig)) {
      ++stats.denied;
      return nullptr;
    }
    Slot *match = nullptr;
    Slot *empty = nullptr;
    for (auto &s : slots) {
      if (now - s.since > 600000) s.mask = 0;
      if (!s.mask) {
        empty = &s;
        continue;
      }
      if (s.author == unsigned(a) && s.tx == unsigned(x) && s.inner.path_len == p.path_len &&
          !memcmp(s.inner.path, p.path, p.getPathByteLen()) &&
          !memcmp(s.inner.transport_codes, p.transport_codes, 4) && !memcmp(s.core, data + 1, 10) &&
          !memcmp(s.proof, sig - 68, 64))
        match = &s;
    }
    if (!match && !empty) {
      ++stats.budget;
      return nullptr;
    }
    auto &s = *(match ? match : empty);
    if (!match) {
      s.since = now;
      s.author = a;
      s.tx = x;
      memcpy(s.core, data + 1, 10);
      memcpy(s.proof, sig - 68, 64);
      s.inner = p;
      s.inner.header &= ~0x40;
      s.inner.payload_len = data[10];
    }
    unsigned n = s.fragments(), i = data[0] - 0xa0;
    if (s.mask & (1u << i)) {
      ++stats.replay;
      return nullptr;
    }
    memcpy(s.inner.payload + i * data[10] / n, data + 11, p.payload_len - 143);
    s.mask |= 1u << i;
    if (s.mask != (1u << n) - 1) return nullptr;
    s.mask = 0;
    if (!key.isNull() && key.calcTransportCode(&s.inner) != p.transport_codes[0]) {
      ++stats.scope;
      return nullptr;
    }
    transcript.origin(cfg, key, cfg.members[a], s.inner, s.core);
    if (!checkSignature(cfg.members[a], s.proof)) {
      ++stats.denied;
      return nullptr;
    }
    ++stats.proof;
    return &s;
  }
};
} // namespace f1
} // namespace mesh
