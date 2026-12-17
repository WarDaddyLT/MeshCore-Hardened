#pragma once

#include "AuthFlood.h"
#include "HopTransport.h"
#include "HopStatus.h"

namespace mesh {
namespace hop {

class Endpoint {
  wire::Receiver receiver;
  uint32_t profileRevision = 0, ruleRevision = 0, last = 0;
  bool active = false;

public:
  Transmit tx;
  status::Channel control;
  status::Observation observed;
  wire::Message message{};
  Replay replay{0};
  Scope scope{};
  Mode mode{};
  uint32_t delivered = 0;
  Receipt lastReceipt = Receipt::Rejected;

  bool initialized() const { return last != 0; }

  bool clockReady(const f1::Storage& store, uint32_t now) const {
    return now >= f1::Storage::EarliestUTC && now >= store.restartFloor() && now >= last;
  }

  void reset() {
    active = false;
    observed = status::Observation{};
    receiver.reset();
    tx.cancel();
    lastReceipt = Receipt::Rejected;
  }

  // After restart, wait out the entire previous persisted acceptance window.
  // The target must supply a synchronized clock. Reject a reset epoch or rollback.
  bool sync(const f1::Storage& store, const Identity& self, const TransportKey& key,
            uint32_t revision, uint32_t now) {
    if (!store.healthy(self) || !store.hopMode() || key.isNull() ||
        !clockReady(store, now)) {
      reset();
      return false;
    }
    if (!last) replay = Replay(now);
    last = now;
    if (!active || profileRevision != store.revision() || ruleRevision != revision ||
        memcmp(scope.region, key.key, sizeof scope.region)) {
      reset();
      profileRevision = store.revision();
      ruleRevision = revision;
      mode = Mode(store.hopMode());
      memcpy(scope.network, store.config().network, sizeof scope.network);
      memcpy(scope.region, key.key, sizeof scope.region);
      active = scope.valid();
    }
    return active;
  }

  static Trust pinned(const f1::Storage& store, char role, const uint8_t* key) {
    for (unsigned i = 0; i < f1::Capacity; ++i) {
      const auto& member = store.config().members[i];
      if ((store.pins() & (1u << i)) && member.active && member.role == role &&
          !memcmp(key, member.key, PUB_KEY_SIZE)) return Trust::Allowed;
    }
    return Trust::Unknown;
  }

  template<class Allow>
  bool assemble(const Packet& p, Allow allow) {
    return active && receiver.accept(p, scope, replay, last, allow, message) == wire::Result::Complete;
  }

  // Restore the inner group packet for ordinary application and filter code.
  void inner(Packet& out, const Packet& received) const {
    out.header = (message.group.peer.type() << PH_TYPE_SHIFT) |
                 (message.group.peer.direct() ? ROUTE_TYPE_TRANSPORT_DIRECT : ROUTE_TYPE_TRANSPORT_FLOOD);
    out.path_len = received.path_len;
    memcpy(out.path, received.path, received.getPathByteLen());
    out.payload_len = message.group.length;
    memcpy(out.payload, message.group.payload, out.payload_len);
    out.transport_codes[0] = wire::code(out, scope);
    out.transport_codes[1] = 0;
    out._snr = received._snr;
    out.received_over_radio = true;
    out.auth_job = 0;
  }

  bool originate(const LocalIdentity& self, RNG& rng, const Packet& packet, uint8_t width) {
    if (!active || tx.busy() || !wire::groupLength(packet.payload_len) || !width || width > 3) return false;
    auto& g = message.group;
    g.peer = Peer{};
    g.width = width;
    g.limit = width == 1 ? 63 : MAX_PATH_SIZE / width;
    g.issued = last;
    rng.random(g.nonce, sizeof g.nonce);
    g.length = packet.payload_len;
    memcpy(g.payload, packet.payload, g.length);
    return g.sign(scope, self) && tx.start(self, scope, mode, ruleRevision, last, g, nullptr);
  }

  // A null route requests discovery by flooding. A non-null empty route
  // explicitly selects direct transmission to a neighbour.
  bool originatePeer(const LocalIdentity& self, RNG& rng, const Packet& packet,
                     const Identity& destination, uint8_t width, const uint8_t* route, unsigned hops) {
    if (!active || tx.busy() || packet.payload_len > MAX_PACKET_PAYLOAD ||
        !width || width > 3 || hops > 63 || hops * width > MAX_PATH_SIZE || (!route && hops)) return false;
    auto& g = message.group;
    g.peer = Peer{};
    g.peer.kind = packet.getPayloadType() + 1;
    memcpy(g.peer.destination, destination.pub_key, PUB_KEY_SIZE);
    if (route) {
      g.peer.hops = hops;
      memcpy(g.peer.route, route, width * hops);
    }
    g.width = width;
    g.limit = width == 1 ? 63 : MAX_PATH_SIZE / width;
    g.issued = last;
    rng.random(g.nonce, sizeof g.nonce);
    g.length = packet.payload_len;
    memcpy(g.payload, packet.payload, g.length);
    return g.sign(scope, self) && tx.start(self, scope, mode, ruleRevision, last, g, nullptr);
  }

  bool pump(PacketManager& pool, const LocalIdentity& self, uint32_t when, int reserve, unsigned limit) {
    return active && tx.pump(pool, self, scope, mode, ruleRevision, last, when, reserve, limit);
  }

  bool permit(const Packet& p) {
    return active && tx.permit(p, scope, mode, ruleRevision, last);
  }
};

} // namespace hop
} // namespace mesh
