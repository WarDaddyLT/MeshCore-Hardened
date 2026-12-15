#pragma once
#include "AuthFlood.h"

namespace mesh {
namespace f1 {
// Stock command 0x03 has a seven-byte header. Keep the text length from the
// transport so embedded zeroes cannot turn an oversized send into a short one.
template <class Send> bool channelCommand(const uint8_t *bytes, size_t length, Send send) {
  if (length <= 7 || bytes[0] != 3 || bytes[1] != 0 || memchr(bytes + 7, 0, length - 7)) return false;
  uint32_t timestamp;
  memcpy(&timestamp, bytes + 3, 4);
  return send(bytes[2], timestamp, reinterpret_cast<const char *>(bytes + 7), length - 7);
}

// Keep the stock hash table separate from authenticated replay state. Only
// consult it after the full proof is verified and committed.
template <class Tables, class Deliver> void inbox(Service &service, const Identity &self,
                                                  const Packet &packet, const TransportKey &key, uint32_t now,
                                                  Tables &tables, Deliver deliver) {
  const auto &c = service.config();
  if (!packet.received_over_radio || !c.rx || !service.store.healthy(self)) return;
  auto *msg = service.receive(packet, c, key, now, [](const Member &) { return true; });
  if (!msg || !service.commit(self, *msg)) return;
  if (self.matches(c.members[msg->author].key)) {
    ++service.stats.echoes;
    return;
  }
  if (c.rx == 1 && tables.wasSeen(&msg->inner)) return;
  if (deliver(msg->inner)) {
    tables.markSeen(&msg->inner);
    ++service.stats.delivered;
  }
}
} // namespace f1
} // namespace mesh
