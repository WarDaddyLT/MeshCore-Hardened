#pragma once

#include "HopProof.h"

namespace mesh {
namespace hop {

// APP ACK values are 32-bit compatibility labels. Only the exact recipient's
// signed return of the original 256-bit message ID can confirm a transmission.
class Chat {
  struct Pending {
    uint8_t recipient[PUB_KEY_SIZE];
    Digest message;
    uint32_t label, sent;
  } pending[8]{};
  unsigned next = 0;
  uint32_t revision = 0;
  struct Recent {
    Digest content;
    uint32_t received;
  } recent[16]{};

public:
  enum Delivery { Full, Duplicate, New };

  void sync(uint32_t current) {
    if (revision == current) return;
    for (auto& p : pending) p.label = 0;
    for (auto& r : recent) r.received = 0;
    revision = current;
  }

  void remember(const Identity& recipient, const Digest& message, uint32_t label, uint32_t millis) {
    auto& p = pending[next++ % 8];
    memcpy(p.recipient, recipient.pub_key, PUB_KEY_SIZE);
    p.message = message;
    p.label = label;
    p.sent = millis;
  }

  // The decrypted PATH must carry exactly one full message digest, then
  // only block padding. The caller has already verified the full author key.
  bool confirm(const Identity& author, const uint8_t* data, unsigned length, uint32_t millis,
               uint32_t& label, uint32_t& elapsed) {
    if (!length || !Packet::isValidPathLen(data[0])) return false;
    const unsigned path = (data[0] & 63) * ((data[0] >> 6) + 1);
    const unsigned used = path + 2 + sizeof(Digest);
    if (length != ((used + 15) & ~15u) || data[path+1] != PAYLOAD_TYPE_ACK ||
        !Utils::isZeroes(data + used, length - used)) return false;
    for (auto& p : pending) {
      if (!p.label || !author.matches(p.recipient) || millis - p.sent >= Replay::Lifetime * 1000u ||
          memcmp(data + path + 2, p.message.bytes, sizeof p.message.bytes)) continue;
      elapsed = millis - p.sent;
      label = p.label;
      p.label = 0;
      return true;
    }
    return false;
  }

  // An application retry can change the route, nonce and attempt number.
  // Deduplicate by full author, application timestamp and exact UTF-8 bytes.
  Delivery observe(const Identity& author, uint32_t timestamp, const char* text, uint32_t now) {
    uint8_t prefix[PUB_KEY_SIZE + 4];
    memcpy(prefix, author.pub_key, PUB_KEY_SIZE);
    memcpy(prefix + PUB_KEY_SIZE, &timestamp, 4);
    Digest id;
    Utils::sha256(id.bytes, sizeof id.bytes, prefix, sizeof prefix,
                  reinterpret_cast<const uint8_t*>(text), strlen(text));
    Recent* slot = nullptr;
    for (auto& r : recent) {
      if (!r.received || (now >= r.received && now - r.received >= Replay::Lifetime)) slot = &r;
      else if (r.content.matches(id)) return Duplicate;
    }
    if (!slot) return Full;
    *slot = {id, now};
    return New;
  }
};

} // namespace hop
} // namespace mesh
