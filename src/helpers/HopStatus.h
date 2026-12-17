#pragma once

#include <Dispatcher.h>
#include "HopFrames.h"

namespace mesh {
namespace hop {
namespace status {

// A targeted zero-path control exchange. Never forward a query or a report.
// Requests and responses have identical fixed length. All multi-byte fields
// are byte arrays, including the little-endian issue time.
constexpr uint8_t Header = (PAYLOAD_VER_3 << PH_VER_SHIFT) | (PAYLOAD_TYPE_CONTROL << PH_TYPE_SHIFT) | ROUTE_TYPE_TRANSPORT_DIRECT;
constexpr uint8_t Job = 0xfe;
constexpr uint32_t Timeout = 20;
constexpr uint32_t AgeLimit = 120;

struct Report {
  uint8_t response;
  uint8_t issued[4], nonce[16];
  uint8_t from[PUB_KEY_SIZE], to[PUB_KEY_SIZE];
  uint8_t mode, decision;
  char name[16];
};
static_assert(sizeof(Report) == 103, "Status transcript padding");

inline bool valid(const Packet& p) {
  return p.header == Header && p.path_len == 0 && p.payload_len == sizeof(Report) + SIGNATURE_SIZE &&
         p.payload[0] <= 1 && p.transport_codes[0] && p.transport_codes[0] != 0xffff && !p.transport_codes[1];
}

inline void digest(const Scope& scope, const Report& report, Digest& result) {
  uint8_t prefix[8 + sizeof(Scope)] = {'M','C','H','-','S','T','A',1};
  memcpy(prefix + 8, &scope, sizeof scope);
  Utils::sha256(result.bytes, sizeof result.bytes, prefix, sizeof prefix,
                reinterpret_cast<const uint8_t*>(&report), sizeof report);
}

inline bool recent(uint32_t now, uint32_t then, uint32_t seconds) {
  return then && now >= then && now - then < seconds;
}

inline bool verify(const Packet& p, const Scope& scope, const Identity& self, uint32_t now, Report& report) {
  if (!p.received_over_radio || !valid(p) || !scope.valid() || p.transport_codes[0] != wire::code(p, scope))
    return false;
  memcpy(&report, p.payload, sizeof report);
  if (!self.matches(report.to) || self.matches(report.from) ||
      !inTimeWindow(now, wire::readTime(report.issued), Timeout) || Utils::isZeroes(report.nonce, 16) ||
      Utils::isZeroes(report.from, PUB_KEY_SIZE)) return false;
  if (report.response) {
    if (!report.mode || report.mode > 2 || !report.decision || report.decision > 2) return false;
  } else if (report.mode || report.decision ||
             !Utils::isZeroes(reinterpret_cast<const uint8_t*>(report.name), sizeof report.name)) return false;
  Digest hash;
  digest(scope, report, hash);
  return Identity(report.from).verify(p.payload + sizeof report, hash.bytes, sizeof hash.bytes);
}

// One queued status packet per node, independent of data forwarding jobs.
class Channel {
  Packet* outstanding = nullptr;
  uint32_t revision = 0, queued = 0, checked = 0;
  Digest expected{};

public:
  bool busy() const { return outstanding != nullptr; }
  bool canSend(uint32_t now) const {
    return now && !busy() && (!queued || (now >= queued && now - queued >= 30));
  }
  bool inspect(const Packet& p, const Scope& scope, const Identity& self, uint32_t now, Report& report) {
    if (checked == now || !valid(p) || !self.matches(p.payload + offsetof(Report, to)) ||
        p.transport_codes[0] != wire::code(p, scope)) return false;
    checked = now;
    return verify(p, scope, self, now, report);
  }
  bool queue(PacketManager& pool, const LocalIdentity& self, const Scope& scope, uint32_t rev,
             Report& report, uint32_t now, uint32_t when) {
    if (!scope.valid() || !canSend(now) || pool.getFreeCount() <= 3 ||
        self.matches(report.to) || Utils::isZeroes(report.to, PUB_KEY_SIZE) ||
        Utils::isZeroes(report.nonce, sizeof report.nonce)) return false;
    auto* p = pool.allocNew();
    if (!p) return false;
    memcpy(report.from, self.pub_key, PUB_KEY_SIZE);
    wire::writeTime(report.issued, now);
    p->header = Header;
    p->path_len = 0;
    p->payload_len = sizeof report + SIGNATURE_SIZE;
    p->auth_job = Job;
    p->received_over_radio = false;
    memcpy(p->payload, &report, sizeof report);
    digest(scope, report, expected);
    self.sign(p->payload + sizeof report, expected.bytes, sizeof expected.bytes);
    p->transport_codes[0] = wire::code(*p, scope);
    p->transport_codes[1] = 0;
    if (!pool.queueBatch(&p, 1, 1, when)) {
      pool.free(p);
      return false;
    }
    outstanding = p;
    revision = rev;
    queued = now;
    return true;
  }
  bool permit(const Packet& p, const Scope& scope, const Identity& self, uint32_t rev, uint32_t now) const {
    if (&p != outstanding || p.auth_job != Job || !valid(p) || revision != rev ||
        !recent(now, queued, Timeout) || p.transport_codes[0] != wire::code(p, scope)) return false;
    Report report;
    memcpy(&report, p.payload, sizeof report);
    Digest hash;
    digest(scope, report, hash);
    return hash.matches(expected) && self.matches(report.from) &&
           self.verify(p.payload + sizeof report, hash.bytes, sizeof hash.bytes);
  }
  void finish(const Packet& p) {
    if (&p == outstanding) outstanding = nullptr;
  }
};

struct Observation {
  uint8_t peer[PUB_KEY_SIZE]{}, nonce[16]{};
  Digest sent{};
  uint32_t requested = 0, answered = 0, transmitted = 0, forwarded = 0;
  uint8_t mode = 0, decision = 0;
  char name[17]{};
  bool pinned = false;

  void select(const uint8_t* key, bool trusted) {
    if (key && !memcmp(peer, key, PUB_KEY_SIZE) && pinned == trusted) return;
    *this = Observation{};
    if (key) memcpy(peer, key, PUB_KEY_SIZE);
    pinned = trusted;
  }
  bool selected() const { return !Utils::isZeroes(peer, sizeof peer); }
  bool waiting(uint32_t now) const { return !answered && recent(now, requested, Timeout); }
  void started(const Report& request, uint32_t now) {
    memcpy(nonce, request.nonce, sizeof nonce);
    requested = now;
    answered = mode = decision = 0;
  }
  // The caller has verified the signature, scope, timestamp and destination.
  bool accept(const Report& report, uint32_t now) {
    if (!pinned || !report.response || !waiting(now) || memcmp(report.from, peer, sizeof peer) ||
        memcmp(report.nonce, nonce, sizeof nonce)) return false;
    mode = report.mode;
    decision = report.decision;
    answered = now;
    for (unsigned i = 0; i < sizeof report.name; ++i) {
      char c = report.name[i];
      name[i] = !c || (c >= 32 && c <= 126) ? c : '?';
    }
    return true;
  }
  void sending(const Digest& id, uint32_t now) {
    sent = id;
    transmitted = now;
    forwarded = 0;
  }
  // Only after the entire relayed record, author and handoff have verified.
  bool observe(const Digest& id, const Handoff& relay, uint32_t now) {
    if (!pinned || forwarded || !recent(now, transmitted, AgeLimit) || !sent.matches(id) ||
        relay.count != 1 || memcmp(relay.relay, peer, sizeof peer)) return false;
    forwarded = now;
    return true;
  }
  const char* modeText(uint32_t now) const {
    if (!selected()) return "UNKNOWN";
    if (!pinned) return "UNVERIFIED";
    if (answered) return !recent(now, answered, AgeLimit) ? "STALE" : mode == 2 ? "SECURE" : "PROTECTED";
    return !requested ? "UNKNOWN" : waiting(now) ? "CHECKING" : "NO REPLY";
  }
  const char* accessText(uint32_t now) const {
    if (!answered) return "UNCONFIRMED";
    if (!recent(now, answered, AgeLimit)) return "STALE";
    return decision == 1 ? "ALLOWED" : "DENIED";
  }
  const char* txText(uint32_t now) const {
    if (!transmitted) return "--";
    if (!recent(now, forwarded ? forwarded : transmitted, AgeLimit)) return "STALE";
    return forwarded ? "FORWARDED" : "UNCONFIRMED";
  }
};

} // namespace status
} // namespace hop
} // namespace mesh
