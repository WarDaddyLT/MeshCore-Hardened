#pragma once

#include <helpers/HopProof.h>
#include <helpers/TransportKeyStore.h>

namespace mesh {
namespace hop {
namespace wire {

// Experimental scoped group flood. Only the opt-in lab parser accepts this version.
constexpr uint8_t Header = 0x94;
constexpr uint8_t Single = 3;
constexpr uint8_t PeerFlag = 0x80;
constexpr unsigned Link = 6;  // MeshCore header, two transport codes, path length
constexpr unsigned Prefix = 56; // role, index, size, issued, record tag, sender key
constexpr unsigned Overhead = Prefix + SIGNATURE_SIZE;
constexpr unsigned GroupFields = 16 + 1 + SIGNATURE_SIZE;  // nonce, hop ceiling, author proof
constexpr unsigned RelayFields = PUB_KEY_SIZE + SIGNATURE_SIZE;
constexpr unsigned SingleFields = 1 + 4 + PUB_KEY_SIZE + GroupFields;
constexpr unsigned SingleMax = MAX_TRANS_UNIT - Link - SingleFields;
constexpr unsigned MaxRecord = GroupFields + RelayFields + MAX_PACKET_PAYLOAD + sizeof(Peer);
constexpr unsigned MinChunk = MAX_TRANS_UNIT - Link - MAX_PATH_SIZE - Overhead;
static_assert(MinChunk > 0 && MaxRecord <= 8 * MinChunk, "Fragment bitmap too small");
static_assert(sizeof(Packet::payload) >= MAX_TRANS_UNIT - Link, "Extended radio buffer required");

inline uint32_t readTime(const uint8_t* p) {
  return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
}

inline void writeTime(uint8_t* p, uint32_t issued) {
  for (unsigned i = 0; i < 4; ++i) p[i] = uint8_t(issued >> (8 * i));
}

inline unsigned fragments(unsigned bytes, unsigned pathBytes) {
  if (pathBytes > MAX_PATH_SIZE || bytes > MaxRecord) return 0;
  unsigned capacity = MAX_TRANS_UNIT - Link - pathBytes - Overhead;
  return (bytes + capacity - 1) / capacity;
}

inline bool groupLength(unsigned n) {
  return n >= 19 && n <= MAX_PACKET_PAYLOAD && n % 16 == 3;
}

inline bool valid(const Packet& p) {
  if (p.header != Header || p.path_len > 255 || !Packet::isValidPathLen(p.path_len) ||
      !p.payload_len || p.getRawLength() > MAX_TRANS_UNIT || !p.transport_codes[0] ||
      p.transport_codes[0] == 0xffff || p.transport_codes[1]) return false;
  const auto* v = p.payload;
  const unsigned path = p.getPathByteLen();
  if (v[0] == Single)
    return !path && p.payload_len > SingleFields && groupLength(p.payload_len - SingleFields) &&
           readTime(v + 1) && v[53] && v[53] <= 63 && v[53] * p.getPathHashSize() <= MAX_PATH_SIZE;
  if (p.payload_len <= Overhead || !readTime(v + 4)) return false;
  const uint8_t role = v[0] & ~PeerFlag;
  if (path) {
    if ((role != uint8_t(Mode::Protected) && role != uint8_t(Mode::Secure)) ||
        memcmp(p.path + path - p.getPathHashSize(), v + 24, p.getPathHashSize())) return false;
  } else if (role) return false;
  const unsigned bytes = v[2] | unsigned(v[3]) << 8;
  const unsigned fields = GroupFields + (path ? RelayFields : 0);
  if (v[0] & PeerFlag) {
    if (bytes < fields + 2 + PUB_KEY_SIZE + 4 || bytes > fields + sizeof(Peer) + MAX_PACKET_PAYLOAD) return false;
  } else if (bytes <= fields || !groupLength(bytes - fields) || (!path && bytes - fields <= SingleMax)) return false;
  const unsigned n = fragments(bytes, path), i = v[1];
  return i < n && p.payload_len == Overhead + (i + 1) * bytes / n - i * bytes / n;
}

inline uint16_t code(const Packet& p, const Scope& scope) {
  TransportKey key;
  memcpy(key.key, scope.region, sizeof key.key);
  return key.calcTransportCode(&p);
}

// Bind the exact fragment and route to the selected scope. The transport code
// covers the completed packet and is only a cheap filter before verification.
inline void fragmentDigest(const Packet& p, const Scope& scope, Digest& result) {
  uint8_t prefix[8 + sizeof(Scope) + 2 + MAX_PATH_SIZE] = {'M','C','H','-','F','R','G',1};
  memcpy(prefix + 8, &scope, sizeof scope);
  unsigned end = 8 + sizeof scope;
  prefix[end++] = p.header;
  prefix[end++] = p.path_len;
  memcpy(prefix + end, p.path, p.getPathByteLen());
  Utils::sha256(result.bytes, sizeof result.bytes, prefix, end + p.getPathByteLen(),
                p.payload, p.payload_len - SIGNATURE_SIZE);
}

inline void writeBody(uint8_t* out, const Group& group) {
  memcpy(out, group.nonce, 16);
  out[16] = group.limit;
  memcpy(out + 17, group.signature, SIGNATURE_SIZE);
  const unsigned extra = group.peer.bytes(group.width);
  if (extra) memcpy(out + GroupFields, &group.peer, extra);
  memcpy(out + GroupFields + extra, group.payload, group.length);
}

inline bool readBody(Group& group, const uint8_t* in, unsigned length, bool peer = false) {
  memcpy(group.nonce, in, 16);
  group.limit = in[16];
  memcpy(group.signature, in + 17, SIGNATURE_SIZE);
  group.peer = Peer{};
  if (peer) {
    constexpr unsigned fixed = 2 + PUB_KEY_SIZE;
    if (length < fixed || !in[GroupFields]) return false;
    group.peer.kind = in[GroupFields];
    group.peer.hops = in[GroupFields + 1];
    const unsigned extra = group.peer.bytes(group.width);
    if (extra > sizeof(Peer) || extra > length) return false;
    memcpy(group.peer.destination, in + GroupFields + 2, PUB_KEY_SIZE);
    memcpy(group.peer.route, in + GroupFields + fixed, extra - fixed);
    in += extra;
    length -= extra;
  }
  if (!length || length > sizeof group.payload) return false;
  group.length = length;
  memcpy(group.payload, in + GroupFields, length);
  return true;
}

// Prepare once per transmission, then emit each balanced slice into the packet pool.
class Encoder {
  uint8_t record[MaxRecord]{};
  uint8_t tag[16]{};
  unsigned size = 0, count = 0;
  Scope scope{};
  uint8_t sender[PUB_KEY_SIZE]{};
  uint8_t path[MAX_PATH_SIZE]{};
  uint8_t width = 0, hops = 0, role = 0;
  uint32_t issued = 0;

public:
  bool inScope(const Scope& domain) const { return !memcmp(&scope, &domain, sizeof scope); }

  unsigned prepare(const Scope& domain, const LocalIdentity& self, const Group& group, const Handoff* hop) {
    count = 0;
    Digest id;
    if ((!group.peer.present() && !groupLength(group.length)) || !group.verify(domain, id)) return 0;
    if (hop ? (!self.matches(hop->relay) || !hop->verify(group, id)) : !self.matches(group.author)) return 0;
    scope = domain;
    issued = group.issued;
    width = group.width;
    memcpy(sender, self.pub_key, sizeof sender);
    hops = hop ? hop->count : 0;
    role = hop ? uint8_t(hop->mode) : (group.length <= SingleMax ? Single : 0);
    if (group.peer.present()) role = PeerFlag | (hop ? uint8_t(hop->mode) : 0);
    size = 0;
    if (hop) {
      memcpy(path, hop->path, width * hops);
      memcpy(record, group.author, PUB_KEY_SIZE);
      memcpy(record + PUB_KEY_SIZE, hop->signature, SIGNATURE_SIZE);
      size = RelayFields;
    }
    writeBody(record + size, group);
    size += GroupFields + group.peer.bytes(width) + group.length;
    Utils::sha256(tag, sizeof tag, record, size);
    count = role == Single ? 1 : fragments(size, width * hops);
    return count;
  }

  bool encode(Packet& p, unsigned i, const LocalIdentity& self) const {
    if (i >= count || !self.matches(sender)) return false;
    p.header = Header;
    p.received_over_radio = false;
#ifdef MESHCORE_AUTH_FLOOD
    p.auth_job = 0;
#endif
    p.setPathHashSizeAndCount(width, hops);
    memcpy(p.path, path, hops * width);
    auto* out = p.payload;
    out[0] = role;
    if (role == Single) {
      writeTime(out + 1, issued);
      memcpy(out + 5, sender, PUB_KEY_SIZE);
      memcpy(out + 5 + PUB_KEY_SIZE, record, size);
      p.payload_len = 5 + PUB_KEY_SIZE + size;
    } else {
      out[1] = i;
      out[2] = uint8_t(size);
      out[3] = uint8_t(size >> 8);
      writeTime(out + 4, issued);
      memcpy(out + 8, tag, sizeof tag);
      memcpy(out + 24, sender, PUB_KEY_SIZE);
      unsigned start = i * size / count, end = (i + 1) * size / count;
      memcpy(out + Prefix, record + start, end - start);
      p.payload_len = Overhead + end - start;
      Digest proof;
      fragmentDigest(p, scope, proof);
      self.sign(out + p.payload_len - SIGNATURE_SIZE, proof.bytes, sizeof proof.bytes);
    }
    p.transport_codes[1] = 0;
    p.transport_codes[0] = code(p, scope);
    return valid(p);
  }
};

enum class Result : uint8_t { Rejected, Partial, Complete };

struct Message {
  Group group;
  Handoff last;
  const Handoff* previous() const { return last.count ? &last : nullptr; }
};

// Each instance belongs to one scope and one policy revision. Reset on a
// configuration change. Never retain a fragment on an unauthenticated claim.
class Receiver {
  struct Slot {
    uint8_t record[MaxRecord];
    uint8_t sender[PUB_KEY_SIZE], tag[16], path[MAX_PATH_SIZE];
    uint32_t issued, started;
    uint16_t size;
    uint8_t role, pathLen, mask;

    bool matches(const Packet& p, unsigned bytes) const {
      return size == bytes && role == p.payload[0] && issued == readTime(p.payload + 4) &&
             pathLen == p.path_len && !memcmp(path, p.path, p.getPathByteLen()) &&
             !memcmp(sender, p.payload + 24, PUB_KEY_SIZE) && !memcmp(tag, p.payload + 8, 16);
    }
  };
  Slot slots[2]{};
  uint32_t second = 0;
  unsigned attempts = 0;

  static bool verify(const Scope& scope, const Message& out) {
    Digest id;
    return out.group.verify(scope, id) && (!out.previous() || out.last.verify(out.group, id));
  }

public:
  void reset() {
    for (auto& s : slots) s.mask = 0;
  }

  // Check a sender's claimed role and full key before crypto. Never record
  // a denial against the claimed key. The caller rechecks author and relay
  // policy and commits replay state before any forwarding or delivery.
  template<class Allow>
  Result accept(const Packet& p, const Scope& scope, Replay& clock, uint32_t now,
                Allow allow, Message& out) {
    if (!p.received_over_radio || !valid(p) || !scope.valid() || p.transport_codes[0] != code(p, scope))
      return Result::Rejected;
    const auto* v = p.payload;
    bool single = v[0] == Single, relayed = p.getPathHashCount() != 0;
    uint32_t issued = readTime(v + (single ? 1 : 4));
    const auto* sender = v + (single ? 5 : 24);
    if (!clock.fresh(now, issued) || Utils::isZeroes(sender, PUB_KEY_SIZE) ||
        !allow(sender, relayed, relayed ? Mode(v[0] & ~PeerFlag) : Mode::Protected)) return Result::Rejected;
    if (now != second) {
      second = now;
      attempts = 0;
    }
    if (attempts >= 8) return Result::Rejected;
    ++attempts;
    if (single) {
      out.last.count = 0;
      out.group.width = p.getPathHashSize();
      out.group.issued = issued;
      memcpy(out.group.author, sender, PUB_KEY_SIZE);
      if (!readBody(out.group, sender + PUB_KEY_SIZE, p.payload_len - SingleFields)) return Result::Rejected;
      return verify(scope, out) ? Result::Complete : Result::Rejected;
    }

    unsigned bytes = v[2] | unsigned(v[3]) << 8, index = v[1];
    unsigned n = fragments(bytes, p.getPathByteLen());
    unsigned start = index * bytes / n, end = (index + 1) * bytes / n;
    Slot* match = nullptr;
    Slot* freeSlot = nullptr;
    for (auto& s : slots) {
      if (s.mask && (now - s.started >= 30 || !inTimeWindow(now, s.issued, Replay::Lifetime))) s.mask = 0;
      if (!s.mask) freeSlot = &s;
      else if (s.matches(p, bytes)) match = &s;
    }
    if ((!match && !freeSlot) || (match && (match->mask & (1u << index)))) return Result::Rejected;
    Digest proof;
    fragmentDigest(p, scope, proof);
    if (!Identity(sender).verify(v + p.payload_len - SIGNATURE_SIZE, proof.bytes, sizeof proof.bytes))
      return Result::Rejected;
    if (!match) {
      match = freeSlot;
      match->started = now;
      match->issued = issued;
      match->role = v[0];
      match->size = bytes;
      match->pathLen = p.path_len;
      memcpy(match->path, p.path, p.getPathByteLen());
      memcpy(match->sender, sender, PUB_KEY_SIZE);
      memcpy(match->tag, v + 8, 16);
    }
    memcpy(match->record + start, v + Prefix, end - start);
    match->mask |= 1u << index;
    if (match->mask != (1u << n) - 1) return Result::Partial;
    match->mask = 0;
    uint8_t tag[16];
    Utils::sha256(tag, sizeof tag, match->record, bytes);
    if (memcmp(tag, match->tag, sizeof tag)) return Result::Rejected;
    out.group.width = p.getPathHashSize();
    out.group.issued = issued;
    out.last.count = p.getPathHashCount();
    const auto* body = match->record;
    if (relayed) {
      memcpy(out.last.relay, sender, PUB_KEY_SIZE);
      memcpy(out.last.path, p.path, p.getPathByteLen());
      out.last.mode = Mode(v[0] & ~PeerFlag);
      memcpy(out.group.author, body, PUB_KEY_SIZE);
      memcpy(out.last.signature, body + PUB_KEY_SIZE, SIGNATURE_SIZE);
      body += RelayFields;
      bytes -= RelayFields;
    } else memcpy(out.group.author, sender, PUB_KEY_SIZE);
    if (!readBody(out.group, body, bytes - GroupFields, v[0] & PeerFlag)) return Result::Rejected;
    return verify(scope, out) ? Result::Complete : Result::Rejected;
  }
};

} // namespace wire
} // namespace hop
} // namespace mesh
