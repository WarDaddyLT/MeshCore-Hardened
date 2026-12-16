#pragma once

#include "RuleStore.h"
#include <helpers/HopProof.h>

namespace hop_admission {
using namespace mesh::hop;

// Explicit prototype mode, never inferred from a stored F1 setting.
template<class Policy>
inline bool admitted(const Policy& rules, Mode mode, const Group& group, const Handoff* previous) {
  if (mode != Mode::Protected && mode != Mode::Secure) return false;
  const auto client = rules.localTrust(RuleStore::Client, group.author);
  if (!previous) return client == RuleStore::Allowed;
  if (client == RuleStore::Denied) return false;
  const auto relay = rules.localTrust(RuleStore::Repeater, previous->relay);
  return mode == Mode::Secure ? previous->mode == Mode::Secure && relay == RuleStore::Allowed
                              : relay != RuleStore::Denied;
}

// Sign at dispatch, after the current policy and both proofs have been checked.
// A missing handoff is a client transmission and always requires local admission.
template<class Policy>
inline bool forward(const Policy& rules, Mode mode, const Scope& scope, Replay& replay,
                    uint32_t now, const mesh::LocalIdentity& self, const Group& group,
                    const Handoff* previous, Handoff& outgoing) {
  if (!replay.fresh(now, group.issued) || !admitted(rules, mode, group, previous) ||
      self.matches(group.author) || (previous && previous->count >= group.limit)) return false;
  Digest id;
  if (!group.verify(scope, id) || (previous && !previous->verify(group, id))) return false;
  const unsigned n = previous ? previous->count : 0;
  if (group.peer.present() && (self.matches(group.peer.destination) ||
      (group.peer.direct() && (n >= group.peer.hops ||
       !self.isHashMatch(group.peer.route + n * group.width, group.width))))) return false;
  for (unsigned i = 0; i < n; ++i)
    if (self.isHashMatch(previous->path + i * group.width, group.width)) return false;
  if (!replay.commit(now, group.issued, id)) return false;

  if (previous && previous != &outgoing) memcpy(outgoing.path, previous->path, n * group.width);
  self.copyHashTo(outgoing.path + n * group.width, group.width);
  outgoing.count = n + 1;
  outgoing.mode = mode;
  memcpy(outgoing.relay, self.pub_key, PUB_KEY_SIZE);
  HopTranscript t{};
  if (!outgoing.transcript(group, id, t)) return false;
  self.sign(outgoing.signature, reinterpret_cast<const uint8_t*>(&t), sizeof t);
  return outgoing.verify(group, id);
}

} // namespace hop_admission
