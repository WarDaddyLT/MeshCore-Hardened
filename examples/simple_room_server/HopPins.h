#pragma once

#include <helpers/HopEndpoint.h>
#include "../simple_repeater/HopAdmission.h"

// A room's user ACL and F1 roster do not authorize a hop. Require an
// explicit local pin with the correct role, even for an existing binding.
struct HopPins {
  const mesh::f1::Storage& store;
  RuleStore::Decision localTrust(RuleStore::Subject subject, const uint8_t* key) const {
    if (subject != RuleStore::Client && subject != RuleStore::Repeater) return RuleStore::Unknown;
    char role = subject == RuleStore::Client ? 'C' : 'R';
    return mesh::hop::Endpoint::pinned(store, role, key) == mesh::hop::Trust::Allowed
        ? RuleStore::Allowed : RuleStore::Unknown;
  }
};
