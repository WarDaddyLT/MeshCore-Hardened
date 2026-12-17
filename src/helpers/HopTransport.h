#pragma once

#include <Dispatcher.h>
#include "HopFrames.h"

namespace mesh {
namespace hop {

// Own one encoded record, with at most one fragment in the dispatcher.
// The dispatcher retains ownership until a completion or cancellation callback.
// Never recycle a cancelled job while a deferred packet still references it.
class Transmit {
  wire::Encoder encoder;
  Packet* outstanding = nullptr;
  unsigned index = 0, count = 0;
  uint32_t policyRevision = 0, stamp = 0, lastClock = 0;
  Mode requested{};
  Digest expected{};

  static void fingerprint(const Packet& p, Digest& result) {
    // All transmitted bytes, including route and signature. Serialize the
    // short routing prefix separately to avoid a whole extra packet on stack.
    uint8_t prefix[wire::Link + MAX_PATH_SIZE];
    prefix[0] = p.header;
    memcpy(prefix + 1, p.transport_codes, 4);
    prefix[5] = p.path_len;
    memcpy(prefix + wire::Link, p.path, p.getPathByteLen());
    Utils::sha256(result.bytes, sizeof result.bytes, prefix, wire::Link + p.getPathByteLen(),
                  p.payload, p.payload_len);
  }

public:
  static constexpr uint8_t Job = 0xff; // disjoint from F1 slots 1..4
  uint32_t sent = 0, completed = 0, failed = 0;
  bool busy() const { return count || outstanding; }
  bool waiting() const { return count && !outstanding; }
  unsigned remaining() const { return count ? count - index : 0; }

  void cancel() {
    if (count) ++failed;
    count = 0;
  }

  bool start(const LocalIdentity& self, const Scope& scope, Mode mode, uint32_t revision,
             uint32_t now, const Group& group, const Handoff* hop) {
    if (busy() || (mode != Mode::Protected && mode != Mode::Secure) || (hop && hop->mode != mode) ||
        !inTimeWindow(now, group.issued, Replay::Lifetime)) return false;
    count = encoder.prepare(scope, self, group, hop);
    if (!count) return false;
    requested = mode;
    stamp = group.issued;
    policyRevision = revision;
    lastClock = now;
    index = 0;
    return true;
  }

  bool current(const Scope& scope, Mode mode, uint32_t revision, uint32_t now) {
    if (!count || revision != policyRevision || requested != mode || !encoder.inScope(scope) ||
        now < lastClock || !inTimeWindow(now, stamp, Replay::Lifetime)) {
      cancel();
      return false;
    }
    lastClock = now;
    return true;
  }

  // A full queue is transient. Do not consume the reserved management slots
  // or skip a slice. Re-evaluate the epoch and policy on the next loop.
  bool pump(PacketManager& pool, const LocalIdentity& self, const Scope& scope, Mode mode,
            uint32_t revision, uint32_t now, uint32_t when, int reserve, unsigned categoryLimit) {
    if (!waiting() || !current(scope, mode, revision, now) || pool.getFreeCount() <= reserve) return false;
    unsigned queued = 0;
    for (int i = 0; i < pool.getOutboundTotal(); ++i)
      if (pool.getOutboundByIdx(i)->getPayloadType() == PAYLOAD_TYPE_GRP_TXT) ++queued;
    if (queued >= categoryLimit) return false;
    Packet* p = pool.allocNew();
    if (!p) return false;
    if (!encoder.encode(*p, index, self)) {
      pool.free(p);
      cancel();
      return false;
    }
    p->auth_job = Job;
    fingerprint(*p, expected);
    if (!pool.queueBatch(&p, 1, 1, when)) {
      pool.free(p);
      return false;
    }
    outstanding = p;
    return true;
  }

  bool permit(const Packet& p, const Scope& scope, Mode mode, uint32_t revision, uint32_t now) {
    if (&p != outstanding || p.auth_job != Job || !current(scope, mode, revision, now) ||
        !wire::valid(p)) return false;
    Digest actual;
    fingerprint(p, actual);
    return expected.matches(actual);
  }

  void finish(const Packet& p, bool success) {
    if (&p != outstanding) return;
    outstanding = nullptr;
    if (!success || !count) {
      cancel();
      return;
    }
    ++sent;
    if (++index == count) {
      count = 0;
      ++completed;
    }
  }
};

} // namespace hop
} // namespace mesh
