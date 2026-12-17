#pragma once

#include <Dispatcher.h>
#include "HopFrames.h"

namespace mesh {
namespace hop {
namespace recovery {

// Scoped clock recovery v1. Neither a transport for CLI text nor a time beacon.
constexpr uint8_t Header = 0xac, Job = 0xfd;
constexpr unsigned MaxHops = 8;
constexpr uint32_t Timeout = 60000;
enum Step : uint8_t { Query = 1, Challenge, Set, Receipt, Login, Authorized };

struct Frame {
  uint8_t step, admin[32], target[32], data[22], proof[64];
  uint8_t hops, sender[32], link[64];

  bool request() const { return step == Query || step == Set || step == Login; }
  const uint8_t* source() const { return request() ? admin : target; }
  const uint8_t* destination() const { return request() ? target : admin; }
  uint32_t utc() const { return wire::readTime(data + 18); }

  bool sane() const {
    if (step < Query || step > Authorized || hops > MaxHops || !memcmp(admin, target, 32) ||
        Utils::isZeroes(admin, 32) || Utils::isZeroes(target, 32) ||
        Utils::isZeroes(sender, 32) || (!hops && memcmp(source(), sender, 32)) ||
        (hops && (!memcmp(admin, sender, 32) || !memcmp(target, sender, 32)))) return false;
    if (step == Login) return !Utils::isZeroes(data, 18) && !utc();
    if (step <= Challenge)
      return !Utils::isZeroes(data, 10) && (Utils::isZeroes(data + 10, 12) == (step == Query));
    return !Utils::isZeroes(data, 18) && utc();
  }

  Digest digest(const Scope& scope, bool handoff) const {
    uint8_t prefix[8 + sizeof scope] = {'M','C','H','-','R','T','C',1};
    if (handoff) prefix[7] = 2;
    memcpy(prefix + 8, &scope, sizeof scope);
    Digest d;
    Utils::sha256(d.bytes, 32, prefix, sizeof prefix, &step,
                  handoff ? offsetof(Frame, link) : offsetof(Frame, proof));
    return d;
  }
  void seal(const Scope& scope, const LocalIdentity& self, bool forward) {
    if (forward) ++hops;
    else {
      hops = 0;
      auto d = digest(scope, false);
      self.sign(proof, d.bytes, 32);
    }
    memcpy(sender, self.pub_key, 32);
    auto d = digest(scope, true);
    self.sign(link, d.bytes, 32);
  }
  bool verify(const Scope& scope, const Digest& id) const {
    auto h = digest(scope, true);
    return Identity(sender).verify(link, h.bytes, 32) && Identity(source()).verify(proof, id.bytes, 32);
  }
};
static_assert(sizeof(Frame) == 248 && sizeof(Frame) + wire::Link <= MAX_TRANS_UNIT, "RTC frame size");

inline bool valid(const Packet& p) {
  return p.header == Header && !p.path_len && p.payload_len == sizeof(Frame) &&
         p.transport_codes[0] && p.transport_codes[0] != 0xffff && !p.transport_codes[1];
}

// Each endpoint holds one exchange. A relay needs no per-client session.
class Session {
  uint8_t peer[32]{}, token[18]{}, waiting = 0;
  uint32_t started = 0;
  Scope bound{};
  void bind(const Frame& f) {
    Utils::sha256(token, sizeof token, f.data, sizeof f.data);
  }
public:
  void expire(uint32_t ms) {
    if (ms - started >= Timeout) waiting = 0;
  }
  void cancel() { waiting = 0; }
  bool begin(Frame& f, const Scope& scope, const Identity& self, const Identity& target,
             const uint8_t* random, uint32_t ms, bool login = false) {
    expire(ms);
    if (waiting || !scope.valid() || self.matches(target) || Utils::isZeroes(random, 10)) return false;
    f = Frame{};
    f.step = login ? Login : Query;
    memcpy(f.admin, self.pub_key, 32);
    memcpy(f.target, target.pub_key, 32);
    memcpy(peer, f.target, 32);
    memcpy(token, random, login ? 18 : 10);
    memcpy(f.data, token, login ? 18 : 10);
    started = ms;
    bound = scope;
    waiting = login ? Authorized : Challenge;
    return true;
  }
  // Call only after checking both signatures, destination and current admin ACL.
  bool challenge(Frame& f, const Scope& scope, const uint8_t* random, uint32_t ms) {
    expire(ms);
    if (waiting || f.step != Query || Utils::isZeroes(random, 12)) return false;
    memcpy(peer, f.admin, 32);
    f.step = Challenge;
    memcpy(f.data + 10, random, 12);
    bind(f);
    started = ms;
    bound = scope;
    waiting = Set;
    return true;
  }
  bool matches(const Frame& f, const Scope& scope, uint32_t ms) {
    expire(ms);
    return waiting && f.step == waiting && !memcmp(&scope, &bound, sizeof scope) &&
           !memcmp(peer, f.source(), 32) && !memcmp(token, f.data, waiting == Challenge ? 10 : 18);
  }
  bool commit(Frame& f, const Scope& scope, uint32_t ms, uint32_t now) {
    if (f.step != Challenge || !matches(f, scope, ms) || !now) return false;
    bind(f);
    memcpy(f.data, token, 18);
    wire::writeTime(f.data + 18, now);
    f.step = Set;
    waiting = Receipt;
    return true;
  }
  bool consume(const Frame& f, const Scope& scope, uint32_t ms, uint32_t& estimate) {
    if (f.step != Set || !matches(f, scope, ms)) return false;
    waiting = 0;
    // Half the target's challenge round trip approximates the return trip.
    uint32_t delay = (ms - started + 1000) / 2000;
    if (f.utc() > UINT32_MAX - delay) return false;
    estimate = f.utc() + delay;
    return true;
  }
};

class Channel {
  struct Seen { uint8_t id[16]; uint32_t at; };
  Seen seen[8]{};
  uint32_t checked = 0, queued = 0, revision = 0, profile = 0;
  Packet* outstanding = nullptr;
  Digest expected{};
public:
  Session session;
  void tick(uint32_t ms) {
    session.expire(ms);
    for (auto& s : seen) if (s.at && ms - s.at >= 2 * Timeout) s.at = 0;
  }
  bool receive(const Packet& p, const Scope& scope, const Identity& self, uint32_t ms, Frame& f) {
    if (!ms || outstanding || !p.received_over_radio || !valid(p) || !scope.valid() ||
        p.transport_codes[0] != wire::code(p, scope) || ms - checked < 250) return false;
    memcpy(&f, p.payload, sizeof f);
    if (!f.sane() || self.matches(f.source()) || self.matches(f.sender)) return false;
    tick(ms);
    auto id = f.digest(scope, false);
    Seen* slot = nullptr;
    for (auto& s : seen) {
      if (!s.at) slot = &s;
      else if (!memcmp(s.id, id.bytes, sizeof s.id)) return false;
    }
    if (!slot) return false;
    checked = ms;
    if (!f.verify(scope, id)) return false;
    memcpy(slot->id, id.bytes, sizeof slot->id);
    slot->at = ms;
    return true;
  }
  bool queue(PacketManager& pool, Frame& f, const Scope& scope, const LocalIdentity& self,
             bool forward, uint32_t rev, uint32_t config, uint32_t ms, uint32_t when) {
    if (outstanding || !scope.valid() || pool.getFreeCount() <= 3 ||
        (forward ? f.hops >= MaxHops : !self.matches(f.source()))) return false;
    f.seal(scope, self, forward);
    if (!f.sane()) return false;
    auto* p = pool.allocNew();
    if (!p) return false;
    p->header = Header;
    p->path_len = 0;
    p->payload_len = sizeof f;
    p->received_over_radio = false;
    p->auth_job = Job;
    memcpy(p->payload, &f, sizeof f);
    p->transport_codes[0] = wire::code(*p, scope);
    p->transport_codes[1] = 0;
    if (!valid(*p) || !pool.queueBatch(&p, 1, 1, when)) {
      pool.free(p);
      return false;
    }
    outstanding = p;
    revision = rev;
    profile = config;
    queued = ms;
    expected = f.digest(scope, true);
    return true;
  }
  bool permit(const Packet& p, const Scope& scope, const Identity& self, uint32_t rev,
              uint32_t config, uint32_t ms) const {
    if (&p != outstanding || p.auth_job != Job || !valid(p) || rev != revision ||
        config != profile || ms - queued >= Timeout || p.transport_codes[0] != wire::code(p, scope)) return false;
    Frame f;
    memcpy(&f, p.payload, sizeof f);
    return self.matches(f.sender) && f.digest(scope, true).matches(expected) && self.verify(f.link, expected.bytes, 32);
  }
  void finish(const Packet& p) { if (&p == outstanding) outstanding = nullptr; }
};

} // namespace recovery
} // namespace hop
} // namespace mesh
