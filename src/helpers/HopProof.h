#pragma once
#include "HopTime.h"

#include <Identity.h>
#include <Packet.h>

// Internal transcripts for the local-trust flood prototype. These structures
// are never cast to radio bytes. No on-air type has been allocated.
namespace mesh {
namespace hop {

enum class Mode : uint8_t { Protected = 1, Secure = 2 };

struct Scope {
  uint8_t network[16];
  uint8_t region[16];
  bool valid() const {
    return !Utils::isZeroes(network, sizeof network) && !Utils::isZeroes(region, sizeof region);
  }
};

struct Digest {
  uint8_t bytes[32];
  bool matches(const Digest& other) const { return memcmp(bytes, other.bytes, sizeof bytes) == 0; }
};

// Simulation parameters, pending measurements. Time is trusted epoch seconds.
// On loss of volatile state reject anything issued at or before startup.
class Replay {
  struct Entry {
    Digest id;
    uint32_t issued;
  };
  Entry entries[16]{};
  uint32_t started, latest;

public:
  static constexpr uint32_t Lifetime = 120;

  explicit Replay(uint32_t bootTime) : started(bootTime), latest(bootTime) {}

  bool fresh(uint32_t now, uint32_t issued) {
    if (!started || now < latest) return false;
    latest = now;
    return issued > started && inTimeWindow(now, issued, Lifetime);
  }

  bool commit(uint32_t now, uint32_t issued, const Digest& id) {
    if (!fresh(now, issued)) return false;
    Entry* slot = nullptr;
    for (auto& entry : entries) {
      if (!inTimeWindow(now, entry.issued, Lifetime)) slot = &entry;
      else if (entry.id.matches(id)) return false;
    }
    if (!slot) return false;
    *slot = {id, issued};
    return true;
  }
};

// Each field is a byte array. Sign the canonical header and payload digest.
// The message identity excludes signatures, fragmentation and relay path.
struct AuthorTranscript {
  uint8_t domain[8] = {'M','C','H','-','A','U','T',1};
  Scope scope;
  uint8_t author[PUB_KEY_SIZE];
  uint8_t nonce[16];
  uint8_t issued[4];
  uint8_t width, limit, length;
  Digest body;
};
static_assert(sizeof(AuthorTranscript) == 127, "Unexpected author transcript padding");

struct HopTranscript {
  uint8_t domain[8] = {'M','C','H','-','H','O','P',1};
  Digest message;
  uint8_t relay[PUB_KEY_SIZE];
  uint8_t mode, count;
  uint8_t path[MAX_PATH_SIZE];
};
static_assert(sizeof(HopTranscript) == 74 + MAX_PATH_SIZE, "Unexpected handoff padding");

// A peer record signs the complete recipient and requested route. Its mutable
// progress is the prefix already traversed, authenticated by the last relay.
struct Peer {
  static constexpr uint8_t Flood = 0xff;
  uint8_t kind = 0;  // zero keeps the original group transcript unchanged
  uint8_t hops = Flood;
  uint8_t destination[PUB_KEY_SIZE]{};
  uint8_t route[MAX_PATH_SIZE]{};

  bool present() const { return kind != 0; }
  bool direct() const { return present() && hops != Flood; }
  uint8_t type() const { return present() ? kind - 1 : PAYLOAD_TYPE_GRP_TXT; }
  unsigned bytes(unsigned width) const {
    return present() ? 2 + PUB_KEY_SIZE + (direct() ? hops * width : 0) : 0;
  }
};
static_assert(sizeof(Peer) == 2 + PUB_KEY_SIZE + MAX_PATH_SIZE, "Peer fields must be contiguous");

// A complete signed message, independent of how it is fragmented.
struct Group {
  uint8_t author[PUB_KEY_SIZE], nonce[16];
  uint32_t issued;
  uint8_t width, limit, length;
  uint8_t payload[MAX_PACKET_PAYLOAD];
  uint8_t signature[SIGNATURE_SIZE];

  Peer peer{};

  bool validPeer() const {
    if (!peer.present() || (peer.direct() && peer.hops > limit) ||
        Utils::isZeroes(peer.destination, PUB_KEY_SIZE) ||
        !memcmp(peer.destination, author, PUB_KEY_SIZE)) return false;
    switch (peer.type()) {
      case PAYLOAD_TYPE_ACK: return length == 4 || length == 6;
      case PAYLOAD_TYPE_ANON_REQ:
        return length >= 51 && length % 16 == 3 && payload[0] == peer.destination[0] &&
               !memcmp(payload + 1, author, PUB_KEY_SIZE);
      case PAYLOAD_TYPE_REQ:
      case PAYLOAD_TYPE_RESPONSE:
      case PAYLOAD_TYPE_TXT_MSG:
      case PAYLOAD_TYPE_PATH:
        return length >= 20 && length % 16 == 4 && payload[0] == peer.destination[0] && payload[1] == author[0];
      default: return false;
    }
  }

  bool forRecipient(const Identity& self, unsigned traversed) const {
    return peer.present() && self.matches(peer.destination) && (!peer.direct() || traversed == peer.hops);
  }

  bool digest(const Scope& scope, Digest& result) const {
    if (!scope.valid() || !issued || !length || length > sizeof payload ||
        !width || width > 3 || !limit || limit > 63 || width * limit > MAX_PATH_SIZE ||
        Utils::isZeroes(author, sizeof author) || Utils::isZeroes(nonce, sizeof nonce)) return false;
    AuthorTranscript t{};
    t.scope = scope;
    memcpy(t.author, author, sizeof author);
    memcpy(t.nonce, nonce, sizeof nonce);
    for (unsigned i = 0; i < 4; ++i) t.issued[i] = uint8_t(issued >> (8 * i));
    t.width = width;
    t.limit = limit;
    t.length = length;
    if (peer.present()) {
      if (!validPeer()) return false;
      memcpy(t.domain, "MCH-PER", 7);
      Utils::sha256(t.body.bytes, sizeof t.body.bytes, reinterpret_cast<const uint8_t*>(&peer),
                    peer.bytes(width), payload, length);
    } else Utils::sha256(t.body.bytes, sizeof t.body.bytes, payload, length);
    Utils::sha256(result.bytes, sizeof result.bytes, reinterpret_cast<const uint8_t*>(&t), sizeof t);
    return true;
  }

  bool sign(const Scope& scope, const LocalIdentity& self) {
    memcpy(author, self.pub_key, sizeof author);
    Digest id;
    if (!digest(scope, id)) return false;
    self.sign(signature, id.bytes, sizeof id.bytes);
    return true;
  }

  bool verify(const Scope& scope, Digest& id) const {
    return digest(scope, id) && Identity(author).verify(signature, id.bytes, sizeof id.bytes);
  }
};

struct Handoff {
  uint8_t relay[PUB_KEY_SIZE];
  Mode mode;
  uint8_t count;
  uint8_t path[MAX_PATH_SIZE];
  uint8_t signature[SIGNATURE_SIZE];

  bool transcript(const Group& group, const Digest& id, HopTranscript& t) const {
    if (!count || count > group.limit || group.width < 1 || group.width > 3 ||
        count * group.width > MAX_PATH_SIZE || (mode != Mode::Protected && mode != Mode::Secure) ||
        Utils::isZeroes(relay, sizeof relay) || !memcmp(relay, group.author, PUB_KEY_SIZE) ||
        memcmp(path + (count - 1) * group.width, relay, group.width)) return false;
    if (group.peer.direct() && (count > group.peer.hops ||
        memcmp(path, group.peer.route, count * group.width))) return false;
    t.message = id;
    memcpy(t.relay, relay, sizeof relay);
    t.mode = static_cast<uint8_t>(mode);
    t.count = count;
    memcpy(t.path, path, count * group.width);
    return true;
  }

  bool verify(const Group& group, const Digest& id) const {
    HopTranscript t{};
    return transcript(group, id, t) &&
           Identity(relay).verify(signature, reinterpret_cast<const uint8_t*>(&t), sizeof t);
  }
};

enum class Trust : uint8_t { Unknown, Allowed, Denied };
enum class Receipt : uint8_t { Rejected, VerifiedAuthor, TrustedAuthor };

// The caller supplies full-key lookups. A verified author may still be unknown
// to this recipient. Check the encrypted channel payload before displaying it.
template<class ClientLookup, class RelayLookup>
Receipt receive(const Scope& scope, Mode mode, Replay& replay, uint32_t now,
                const Group& group, const Handoff& last,
                ClientLookup clientTrust, RelayLookup relayTrust) {
  if ((mode != Mode::Protected && mode != Mode::Secure) ||
      !replay.fresh(now, group.issued)) return Receipt::Rejected;
  if (group.peer.present()) return Receipt::Rejected;
  const auto relay = relayTrust(last.relay);
  const auto author = clientTrust(group.author);
  if (relay == Trust::Denied || author == Trust::Denied ||
      (mode == Mode::Secure && (relay != Trust::Allowed || last.mode != Mode::Secure)))
    return Receipt::Rejected;
  Digest id;
  if (!group.verify(scope, id) || !last.verify(group, id) ||
      !replay.commit(now, group.issued, id)) return Receipt::Rejected;
  return author == Trust::Allowed ? Receipt::TrustedAuthor : Receipt::VerifiedAuthor;
}

// Full destination and current routing progress are checked before the
// application can decrypt, learn a return path or act on an acknowledgement.
// A client reaching another client with no relay must be explicitly trusted.
template<class ClientLookup, class RelayLookup>
Receipt receivePeer(const Scope& scope, Mode mode, Replay& replay, uint32_t now,
                    const Identity& self, const Group& group, const Handoff* last,
                    ClientLookup clientTrust, RelayLookup relayTrust) {
  if ((mode != Mode::Protected && mode != Mode::Secure) ||
      !group.forRecipient(self, last ? last->count : 0) || !replay.fresh(now, group.issued))
    return Receipt::Rejected;
  const auto author = clientTrust(group.author);
  if (author == Trust::Denied || (!last && author != Trust::Allowed)) return Receipt::Rejected;
  if (last) {
    const auto relay = relayTrust(last->relay);
    if (self.matches(last->relay) || relay == Trust::Denied ||
        (mode == Mode::Secure && (relay != Trust::Allowed || last->mode != Mode::Secure)))
      return Receipt::Rejected;
  }
  Digest id;
  if (!group.verify(scope, id) || (last && !last->verify(group, id)) ||
      !replay.commit(now, group.issued, id)) return Receipt::Rejected;
  return author == Trust::Allowed ? Receipt::TrustedAuthor : Receipt::VerifiedAuthor;
}

} // namespace hop
} // namespace mesh
