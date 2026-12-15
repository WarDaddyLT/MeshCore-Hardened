#pragma once

#include "RuleStore.h"

#include <helpers/AuthFlood.h>
#include <helpers/RoutingPolicy.h>

// Radio-only adapter. The ordinary Mesh forwarding path never signs input.
namespace auth_relay {
using mesh::f1::Member;
using mesh::f1::Service;

inline bool grant(const RuleStore &rules, const mesh::Identity &self, const Member &member) {
  if (member.role != 'C' && member.role != 'R') return false;
  auto decision = rules.decide(member.role == 'C' ? RuleStore::Client : RuleStore::Repeater, member.key);
  if (self.matches(member.key)) return member.role == 'R' && decision != RuleStore::Denied;
  return decision == RuleStore::Allowed;
}

inline bool ready(const Service &service, const RuleStore &rules, const mesh::Identity &self, bool repeat) {
  const auto &c = service.config();
  int local = c.self(self, 'R');
  return repeat && rules.transitAllowed() && rules.mode() != RuleStore::LegacyRestricted &&
         service.store.healthy(self) && c.enabled && local >= 0 && grant(rules, self, c.members[local]);
}

struct Limits {
  uint8_t all, unscoped, adverts;
  bool exceeded(const mesh::Packet &p) const {
    return mesh::isFloodHopLimitExceeded(&p, all, unscoped, adverts);
  }
};

inline bool permitted(const Service &service, const RuleStore &rules, const mesh::Identity &self,
                      const mesh::Packet &p, const TransportKey &key, const Limits &limits) {
  auto *j = service.pending(p);
  const auto &c = service.config();
  if (!j || rules.revision() != j->revision || memcmp(key.key, j->scope.key, 16) ||
      (j->legacy && (!c.exportText || rules.mode() == RuleStore::Locked)) ||
      p.hasTransportCodes() == key.isNull() ||
      (!key.isNull() && key.calcTransportCode(&j->inner) != p.transport_codes[0]))
    return false;
  auto inbound = j->inner;
  if (!inbound.getPathHashCount()) return false;
  inbound.setPathHashCount(inbound.getPathHashCount() - 1);
  return grant(rules, self, c.members[j->author]) && grant(rules, self, c.members[j->tx]) &&
         !limits.exceeded(inbound);
}

template <class Tables, class Filter, class Schedule>
void forward(Service &service, const RuleStore &rules, const mesh::LocalIdentity &self, const mesh::Packet &p,
             const TransportKey &key, const Limits &limits, mesh::PacketManager &pool, Tables &tables,
             forward_traffic::Budget &rates, uint32_t now, Filter drop, Schedule schedule) {
  if (!p.received_over_radio) return;
  const auto &c = service.config();
  auto *msg = service.receive(p, c, key, now, [&](const Member &m) { return grant(rules, self, m); });
  if (!msg) return;
  auto &inner = msg->inner;
  if (drop(&inner) || limits.exceeded(inner)) return;
  // A returning path is ineligible even after a restart. Short hashes are
  // only used for conservative loop rejection, never as positive trust.
  for (unsigned i = 0; i < inner.getPathByteLen(); i += inner.getPathHashSize())
    if (self.isHashMatch(inner.path + i, inner.getPathHashSize())) return;
  if (!msg->append(self)) return;

  int local = c.self(self, 'R');
  bool committed = false;
  auto enqueue = [&](bool legacy) {
    auto tentative = rates;
    const unsigned count = legacy ? 1 : msg->fragments();
    unsigned queued = 0;
    for (int i = 0; i < pool.getOutboundTotal(); ++i)
      if (forward_traffic::categoryFor(pool.getOutboundByIdx(i)->getPayloadType()) ==
          forward_traffic::GroupText)
        ++queued;
    if (queued + count > forward_traffic::MaxQueuedPerCategory) {
      ++service.stats.budget;
      return false;
    }
    const auto admit = [&](mesh::Packet *frame, unsigned staged) {
      if (!tentative.admit(frame->getPayloadType(), rules.trafficPolicy(), rules.unknownRate(), now))
        return false;
      // All fragments are allocated and signed before the durable replay commit.
      if (staged + 1 == count && !committed) committed = service.commit(self, *msg);
      return staged + 1 < count || committed;
    };
    if (!service.queue(pool, *msg, self, local, key, schedule(), rules.revision(), legacy, admit))
      return false;
    rates = tentative;
    return true;
  };
  enqueue(false);
  if (service.store.healthy(self) && c.exportText && rules.mode() != RuleStore::Locked &&
      !tables.wasSeen(&inner) && enqueue(true))
    tables.markSeen(&inner);
}
} // namespace auth_relay
