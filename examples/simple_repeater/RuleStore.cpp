#include "RuleStore.h"
#include "CliParse.h"
#include <stddef.h>

namespace {
const char* const Files[] = {"/hardened_rules_a", "/hardened_rules_b"};
const char* const Seals[] = {"/hardened_rules_a_rev", "/hardened_rules_b_rev"};
constexpr const char* Pending = "/hardened_rules_tmp";
constexpr const char* PendingSeal = "/hardened_rules_rev_tmp";
constexpr const char* Provisioned = "/hardened_rules_provisioned";
constexpr const char* ForwardingHold = "/hardened_rules_hold";
constexpr uint8_t Magic[] = {'M', 'C', 'H', 15};
constexpr uint16_t MaxFreezeMinutes = 7 * 24 * 60;
constexpr uint16_t DefaultFreezeMinutes = 60;
constexpr uint32_t FreezeCheckpointSeconds = 15 * 60;
constexpr char SigningDomain[] = "MeshCore Hardened policy v1";
constexpr size_t SignedSize = sizeof(SigningDomain) + RuleStore::ScopeNameSize * 2
                            + offsetof(RuleStore::Rule, signature) + PUB_KEY_SIZE;
constexpr char CheckpointDomain[] = "MeshCore Hardened checkpoint v1";
constexpr char SubnetModeDomain[] = "MeshCore Hardened subnet mode v1";
constexpr char PeerPolicyDomain[] = "MeshCore Hardened onboarding snapshot v1";
constexpr size_t PeerPolicySignedSize = sizeof(PeerPolicyDomain) + 3 * RuleStore::ScopeNameSize + PUB_KEY_SIZE
                                          + offsetof(RuleStore::PeerPolicyProof, signature);
constexpr size_t SubnetModeProofSize = sizeof(SubnetModeDomain) + RuleStore::ScopeNameSize
                                     + offsetof(RuleStore::SubnetModeRecord, signature);
constexpr uint64_t MaxSubnetRevisionAdvance = uint64_t(1) << 32;
constexpr size_t CheckpointSignedSize = sizeof(CheckpointDomain) + RuleStore::ScopeNameSize * 2
                                      + offsetof(RuleStore::Checkpoint, signature);

void checkpointBytes(const RuleStore::Checkpoint& checkpoint, const char* domain, const char* region,
                     uint8_t (&bytes)[CheckpointSignedSize]) {
  size_t offset = 0;
  memcpy(bytes + offset, CheckpointDomain, sizeof(CheckpointDomain));
  offset += sizeof(CheckpointDomain);
  memcpy(bytes + offset, domain, RuleStore::ScopeNameSize);
  offset += RuleStore::ScopeNameSize;
  if (checkpoint.scope == RuleStore::Region) memcpy(bytes + offset, region, RuleStore::ScopeNameSize);
  else memset(bytes + offset, 0, RuleStore::ScopeNameSize);
  offset += RuleStore::ScopeNameSize;
  memcpy(bytes + offset, &checkpoint, offsetof(RuleStore::Checkpoint, signature));
}

void checkpointDigest(const RuleStore::Rule* records, size_t count, uint8_t (&digest)[32]) {
  uint8_t input[32 + RuleStore::WireSize]{};
  for (size_t i = 0; i < count; ++i) {
    memcpy(input + 32, records + i, RuleStore::WireSize);
    mesh::Utils::sha256(digest, sizeof(digest), input, sizeof(input));
    memcpy(input, digest, sizeof(digest));
  }
  memcpy(digest, input, sizeof(digest));
}

void subnetModeBytes(const char* subnet, const RuleStore::SubnetModeRecord& record,
                     uint8_t (&bytes)[SubnetModeProofSize]) {
  memcpy(bytes, SubnetModeDomain, sizeof(SubnetModeDomain));
  memcpy(bytes + sizeof(SubnetModeDomain), subnet, RuleStore::ScopeNameSize);
  memcpy(bytes + sizeof(SubnetModeDomain) + RuleStore::ScopeNameSize,
         &record, offsetof(RuleStore::SubnetModeRecord, signature));
}

bool verifiedSubnetMode(const char* subnet, const RuleStore::SubnetModeRecord& record) {
  if (!*subnet || (record.mode != RuleStore::Normal && record.mode != RuleStore::Protected
      && record.mode != RuleStore::Locked)) return false;
  uint8_t bytes[SubnetModeProofSize];
  subnetModeBytes(subnet, record, bytes);
  return mesh::Identity(record.origin).verify(record.signature, bytes, sizeof(bytes));
}

uint64_t subnetRevision(const RuleStore::SubnetModeRecord& record) {
  uint64_t revision = 0;
  for (unsigned i = 0; i < sizeof(record.revision); ++i) revision |= uint64_t(record.revision[i]) << (8 * i);
  return revision;
}

const char* modeText(RuleStore::Mode mode) {
  switch (mode) {
    case RuleStore::Locked: return "locked";
    case RuleStore::Protected: return "protected";
    case RuleStore::LegacyRestricted: return "restricted";
    default: return "normal";
  }
}

uint32_t decodeRevision(const uint8_t* bytes) {
  return static_cast<uint32_t>(bytes[0])
       | static_cast<uint32_t>(bytes[1]) << 8
       | static_cast<uint32_t>(bytes[2]) << 16
       | static_cast<uint32_t>(bytes[3]) << 24;
}

void encodeRevision(uint8_t* bytes, uint32_t value) {
  for (size_t i = 0; i < 4; i++) {
    bytes[i] = static_cast<uint8_t>(value >> (i * 8));
  }
}

File openRead(FILESYSTEM* fs, const char* path) {
#if defined(RP2040_PLATFORM)
  return fs->open(path, "r");
#else
  return fs->open(path);
#endif
}

File openWrite(FILESYSTEM* fs, const char* path) {
#if defined(NRF52_PLATFORM) || defined(STM32_PLATFORM)
  return fs->open(path, FILE_O_WRITE);
#elif defined(RP2040_PLATFORM)
  return fs->open(path, "w");
#else
  return fs->open(path, "w", true);
#endif
}

bool ensureMarker(FILESYSTEM* fs, const char* path) {
  if (fs->exists(path)) return true;
  auto file = openWrite(fs, path);
  if (!file) return false;
  const uint8_t marker = 1;
  bool written = file.write(&marker, sizeof(marker)) == sizeof(marker);
  file.close();
  return written && fs->exists(path);
}

bool removeIfPresent(FILESYSTEM* fs, const char* path) {
  return !fs->exists(path) || fs->remove(path);
}

bool verifySeal(FILESYSTEM* fs, const char* path, uint32_t revision) {
  auto file = openRead(fs, path);
  if (!file) return false;
  uint8_t stored[4];
  bool valid = file.size() == sizeof(stored)
      && file.read(stored, sizeof(stored)) == sizeof(stored)
      && decodeRevision(stored) == revision;
  file.close();
  return valid;
}

bool commitSeal(FILESYSTEM* fs, const char* path, uint32_t revision) {
  if (!removeIfPresent(fs, PendingSeal)) return false;
  auto file = openWrite(fs, PendingSeal);
  if (!file) return false;
  uint8_t encoded[4];
  encodeRevision(encoded, revision);
  bool written = file.write(encoded, sizeof(encoded)) == sizeof(encoded);
  file.close();
  return written && verifySeal(fs, PendingSeal, revision) && fs->rename(PendingSeal, path);
}

int hexValue(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  c = savemesh::lowerAscii(c);
  return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

bool decodeKey(const char* arg, uint8_t* key) {
  for (size_t i = 0; i < PUB_KEY_SIZE; i++) {
    int hi = hexValue(*arg);
    if (hi < 0) return false;
    int lo = hexValue(*++arg);
    if (lo < 0) return false;
    key[i] = static_cast<uint8_t>((hi << 4) | lo);
    ++arg;
  }
  return *arg == 0 || *arg == ' ';
}

struct TrafficTarget {
  unsigned index;
  bool category;

  const forward_traffic::Limit& select(const forward_traffic::Policy& policy) const {
    return category ? policy.categories[index] : policy.types[index];
  }

  void set(forward_traffic::Policy& policy, uint16_t value) const {
    (category ? policy.categories[index] : policy.types[index]).set(value);
  }
};

bool parseTrafficTarget(const char* input, TrafficTarget& target, const char** action) {
  const char* name;
  if (savemesh::matchCommand(input, "category", &name)) {
    for (unsigned i = 0; i < forward_traffic::CategoryCount; ++i) {
      if (savemesh::matchCommand(name, forward_traffic::CategoryNames[i], action)) {
        target = {i, true};
        return true;
      }
    }
  } else if (savemesh::matchCommand(input, "type", &name)) {
    const char* end = name + strcspn(name, " ");
    size_t length = end - name;
    int value = -1;
    if (length == 4 && name[0] == '0' && savemesh::lowerAscii(name[1]) == 'x' && name[2] == '0') {
      value = hexValue(name[3]);
    } else if (length == 1 || length == 2) {
      char number[3]{};
      memcpy(number, name, length);
      uint16_t parsed;
      if (savemesh::parseUnsigned(number, &parsed)) value = parsed;
    }
    if (value >= 0 && value < static_cast<int>(forward_traffic::TypeCount)) {
      target = {static_cast<unsigned>(value), false};
      while (*end == ' ') ++end;
      *action = end;
      return true;
    }
  }
  return false;
}

void describeTraffic(const TrafficTarget& target, uint16_t limit, char* reply) {
  char number[5];
  snprintf(number, sizeof(number), "0x%02x", target.index);
  const char* name = target.category ? forward_traffic::CategoryNames[target.index] : number;
  if (limit == 0 || limit == forward_traffic::Drop) {
    snprintf(reply, 150, "%s %s %s", target.category ? "category" : "type", name, limit ? "drop" : "allow");
  } else {
    snprintf(reply, 150, "%s %s limit %u", target.category ? "category" : "type", name, static_cast<unsigned>(limit));
  }
}

const char* kindName(uint8_t kind) {
  switch (kind) {
    case RuleStore::Allow: return "allow";
    case RuleStore::Deny: return "deny";
    default: return "filter";
  }
}

const char* subjectName(uint8_t subject) {
  switch (subject) {
    case RuleStore::Client: return "client";
    case RuleStore::Repeater: return "repeater";
    case RuleStore::OneByte: return "1byte";
    case RuleStore::Data: return "data";
    default: return "public";
  }
}

}

void RuleStore::signableBytes(const Snapshot& snapshot, const Rule& rule, uint8_t* bytes) {
  memcpy(bytes, SigningDomain, sizeof(SigningDomain));
  bytes += sizeof(SigningDomain);
  memset(bytes, 0, ScopeNameSize * 2);
  if (rule.scope != Local) memcpy(bytes, snapshot.domain, ScopeNameSize);
  if (rule.scope == Region) memcpy(bytes + ScopeNameSize, snapshot.region, ScopeNameSize);
  bytes += ScopeNameSize * 2;
  memcpy(bytes, &rule, offsetof(Rule, signature));
  memcpy(bytes + offsetof(Rule, signature), rule.origin, PUB_KEY_SIZE);
}

bool RuleStore::validRule(const Rule& rule) {
  return decodeRevision(rule.revision) != 0 && rule.deleted <= 1 && rule.scope <= Global
      && rule.kind >= Allow && rule.kind <= Filter && rule.value <= 1
      && (rule.kind == Filter ? rule.subject >= OneByte && rule.subject <= Public
                              : rule.subject == Client || rule.subject == Repeater);
}

size_t RuleStore::reserveRuleSlot(Snapshot& snapshot) {
  if (snapshot.count < Capacity) return snapshot.count++;
  for (size_t i = 0; i < snapshot.count; ++i) {
    // Local rules never arrive from sync. Reuse that slot in place to
    // preserve other indexes, including an ongoing shared sync cursor.
    if (snapshot.rules[i].scope == Local && snapshot.rules[i].deleted) return i;
  }
  return Capacity;
}

bool RuleStore::load(const char* path, Snapshot& snapshot) {
  auto file = openRead(_fs, path);
  if (!file) return false;
  auto* bytes = reinterpret_cast<uint8_t*>(&snapshot);
  const size_t size = file.size();
  if (size == sizeof(snapshot)) {
    bool complete = file.read(bytes, sizeof(snapshot)) == sizeof(snapshot);
    file.close();
    return complete;
  }

  uint8_t legacyDigest[sizeof(snapshot.digest)];
  constexpr size_t prefixes[] = {offsetof(Snapshot, traffic), offsetof(Snapshot, airtime_share),
                                 offsetof(Snapshot, probation), offsetof(Snapshot, freeze_seconds),
                                 offsetof(Snapshot, floors), offsetof(Snapshot, subnet),
                                 offsetof(Snapshot, onboarding), offsetof(Snapshot, subnet_mode),
                                 offsetof(Snapshot, import_provider), offsetof(Snapshot, import_scopes)};
  uint8_t version = 5;
  for (const size_t prefix : prefixes) {
    if (size == prefix + sizeof(legacyDigest)) break;
    ++version;
  }
  if (version >= Magic[3]) { file.close(); return false; }
  const size_t legacyPrefix = prefixes[version - 5];
  bool complete = file.read(bytes, legacyPrefix) == legacyPrefix
      && file.read(legacyDigest, sizeof(legacyDigest)) == sizeof(legacyDigest);
  file.close();
  if (!complete || memcmp(snapshot.magic, Magic, 3) != 0 || snapshot.magic[3] != version
      || snapshot.mode > (version >= 9 ? Locked : version >= 8 ? Protected : LegacyRestricted)) return false;

  mesh::Utils::sha256(snapshot.digest, sizeof(snapshot.digest), bytes, legacyPrefix);
  if (memcmp(legacyDigest, snapshot.digest, sizeof(legacyDigest)) != 0) return false;
  memcpy(snapshot.magic, Magic, sizeof(Magic));
  if (version < 6) snapshot.traffic = {};
  if (version < 7) snapshot.airtime_share = forward_traffic::DefaultAirtimeShare;
  if (version < 8) snapshot.probation = {};
  if (version < 9) snapshot.freeze_seconds = {};
  if (version < 10) memset(snapshot.floors, 0, sizeof(snapshot.floors));
  if (version < 11) {
    memset(snapshot.subnet, 0, sizeof(snapshot.subnet));
    memset(snapshot.authorities, 0, sizeof(snapshot.authorities));
    const uint8_t empty[PUB_KEY_SIZE]{};
    const uint8_t legacyGrants = (snapshot.domain[0] ? scopePermission(Global) : 0)
                               | (snapshot.domain[0] && snapshot.region[0] ? scopePermission(Region) : 0);
    if (legacyGrants) {
      for (const auto& peer : snapshot.trusted_peers) {
        if (memcmp(peer, empty, sizeof(empty)) == 0) continue;
        auto* authority = authorityFor(snapshot, peer);
        memcpy(authority->key, peer, PUB_KEY_SIZE);
        authority->permissions = legacyGrants;
      }
    }
  }
  if (version < 12) snapshot.onboarding = snapshot.subnet[0] != 0;
  if (version < 13) snapshot.subnet_mode = {};
  if (version < 14) {
    memset(snapshot.import_provider, 0, sizeof(snapshot.import_provider));
    memset(snapshot.import_revision, 0, sizeof(snapshot.import_revision));
  }
  snapshot.import_scopes = 0;
  if (decodeRevision(snapshot.import_revision)) {
    snapshot.import_scopes = scopePermission(Subnet);
    if (snapshot.domain[0]) snapshot.import_scopes |= scopePermission(Global);
    if (snapshot.domain[0] && snapshot.region[0]) snapshot.import_scopes |= scopePermission(Region);
  }
  mesh::Utils::sha256(snapshot.digest, sizeof(snapshot.digest), bytes, offsetof(Snapshot, digest));
  return true;
}

bool RuleStore::validate(const Snapshot& snapshot, const mesh::Identity& node) {
  if (memcmp(snapshot.magic, Magic, sizeof(Magic)) != 0
      || snapshot.mode > Locked || snapshot.count > Capacity || snapshot.room_enabled > 1 || !snapshot.traffic.valid()
      || !snapshot.probation.valid()
      || snapshot.freeze_seconds.get() > uint32_t(MaxFreezeMinutes) * 60
      || snapshot.airtime_share > 100
      || snapshot.room_name[sizeof(snapshot.room_name) - 1]
      || snapshot.domain[ScopeNameSize - 1] || snapshot.region[ScopeNameSize - 1]
      || snapshot.subnet[ScopeNameSize - 1] || snapshot.onboarding > 1
      || (snapshot.onboarding && !snapshot.subnet[0])) return false;

  uint8_t digest[sizeof(snapshot.digest)];
  mesh::Utils::sha256(digest, sizeof(digest), reinterpret_cast<const uint8_t*>(&snapshot),
                     offsetof(Snapshot, digest));
  if (memcmp(digest, snapshot.digest, sizeof(digest)) != 0) return false;
  if (bool(decodeRevision(snapshot.import_revision)) == mesh::Utils::isZeroes(snapshot.import_provider, PUB_KEY_SIZE)
      || (decodeRevision(snapshot.import_revision) && !snapshot.subnet[0])) return false;
  if (snapshot.import_scopes && (!decodeRevision(snapshot.import_revision)
      || !(snapshot.import_scopes & scopePermission(Subnet))
      || (snapshot.import_scopes & ~(scopePermission(Subnet) | scopePermission(Global) | scopePermission(Region))))) {
    return false;
  }

  if (subnetRevision(snapshot.subnet_mode)) {
    if (!verifiedSubnetMode(snapshot.subnet, snapshot.subnet_mode)) return false;
  } else if (!mesh::Utils::isZeroes(reinterpret_cast<const uint8_t*>(&snapshot.subnet_mode),
                                  sizeof(snapshot.subnet_mode))) return false;

  const uint8_t empty[PUB_KEY_SIZE]{};
  const uint8_t scopes = (snapshot.domain[0] ? scopePermission(Global) : 0)
                       | (snapshot.domain[0] && snapshot.region[0] ? scopePermission(Region) : 0)
                       | (snapshot.subnet[0] ? scopePermission(Subnet) : 0);
  for (size_t i = 0; i < sizeof(snapshot.authorities) / sizeof(snapshot.authorities[0]); ++i) {
    const auto& entry = snapshot.authorities[i];
    const bool emptyKey = memcmp(entry.key, empty, sizeof(empty)) == 0;
    if (emptyKey != ((entry.permissions | entry.retired) == 0)
        || (entry.permissions & ~(scopes | RelayPermission)) || (entry.retired & ~scopes)
        || (entry.retired & entry.permissions)) return false;
    if (emptyKey) continue;
    for (size_t prior = 0; prior < i; ++prior) {
      if (memcmp(entry.key, snapshot.authorities[prior].key, PUB_KEY_SIZE) == 0) return false;
    }
  }
  for (size_t i = 0; i < sizeof(snapshot.floors) / sizeof(snapshot.floors[0]); ++i) {
    const auto& entry = snapshot.floors[i];
    const bool global = decodeRevision(entry.global) != 0;
    const bool region = decodeRevision(entry.region) != 0;
    if (!global && !region) {
      if (memcmp(entry.key, empty, sizeof(empty)) != 0) return false;
      continue;
    }
    if (memcmp(entry.key, empty, sizeof(empty)) == 0 || !snapshot.domain[0] || (region && !snapshot.region[0])) return false;
    for (size_t prior = 0; prior < i; ++prior) {
      if (memcmp(entry.key, snapshot.floors[prior].key, PUB_KEY_SIZE) == 0) return false;
    }
  }

  for (size_t i = 0; i < snapshot.count; i++) {
    const auto& rule = snapshot.rules[i];
    if (!validRule(rule) || (rule.scope == Local && !node.matches(rule.origin))
        || (rule.scope != Local && !snapshot.domain[0])
        || (rule.scope == Region && !snapshot.region[0])) return false;
    for (size_t j = 0; j < i; j++) {
      if (memcmp(snapshot.rules[j].id, rule.id, IdSize) == 0) return false;
    }
    uint8_t signed_bytes[SignedSize];
    signableBytes(snapshot, rule, signed_bytes);
    if (!mesh::Identity(rule.origin).verify(rule.signature, signed_bytes, sizeof(signed_bytes))) return false;
  }
  return true;
}

void RuleStore::begin(FILESYSTEM* fs, const mesh::LocalIdentity& node) {
  _fs = fs;
  _forwarding_hold = fs->exists(ForwardingHold);
  bool managed = fs->exists(Provisioned) || fs->exists(Seals[0]) || fs->exists(Seals[1]);
  uint32_t legacy_revisions[2]{};
  for (int slot = 0; slot < 2; slot++) {
    if (!fs->exists(Files[slot]) && !fs->exists(Seals[slot])) continue;
    if (!load(Files[slot], _candidate) || !validate(_candidate, node)) {
      _invalid_slots |= 1 << slot;
      continue;
    }
    uint32_t revision = decodeRevision(_candidate.revision);
    if (!revision || (managed && !verifySeal(fs, Seals[slot], revision))) {
      _invalid_slots |= 1 << slot;
      continue;
    }
    legacy_revisions[slot] = revision;
    if (_active_slot < 0 || revision > decodeRevision(_state.revision)) {
      _state = _candidate;
      _active_slot = slot;
    }
  }
  if (!_invalid_slots && _active_slot >= 0) {
    _ready = managed || ensureMarker(fs, Provisioned);
    if (!managed) {
      for (int slot = 0; slot < 2 && _ready; ++slot) {
        if (legacy_revisions[slot] && !commitSeal(fs, Seals[slot], legacy_revisions[slot])) {
          _invalid_slots |= 1 << slot;
          _ready = false;
        }
      }
    }
  } else {
    _ready = !_invalid_slots && !managed && !_forwarding_hold;
  }
  memcpy(_state.magic, Magic, sizeof(Magic));
}

bool RuleStore::verifyCandidate(const char* path, const uint8_t* digest) {
  if (!load(path, _candidate) || memcmp(_candidate.digest, digest, sizeof(_candidate.digest)) != 0) return false;
  uint8_t read_digest[sizeof(_candidate.digest)];
  mesh::Utils::sha256(read_digest, sizeof(read_digest), reinterpret_cast<const uint8_t*>(&_candidate),
                      offsetof(Snapshot, digest));
  return memcmp(read_digest, digest, sizeof(read_digest)) == 0;
}

bool RuleStore::commit() {
  int slot = _active_slot == 0 ? 1 : 0;
  mesh::Utils::sha256(_candidate.digest, sizeof(_candidate.digest),
                      reinterpret_cast<const uint8_t*>(&_candidate), offsetof(Snapshot, digest));
  uint8_t digest[sizeof(_candidate.digest)];
  memcpy(digest, _candidate.digest, sizeof(digest));
  recordCommitStage("staging-cleanup");
  if (!removeIfPresent(_fs, Pending)) return false;
  // The active sealed policy remains untouched. Reclaim the older inactive
  // slot so a save can fit when the filesystem cannot hold three snapshots.
  const bool reclaim = _ready && _active_slot >= 0
      && verifySeal(_fs, Seals[_active_slot], decodeRevision(_state.revision));
  if (reclaim) {
    recordCommitStage("slot-reclaim");
    if (!removeIfPresent(_fs, Seals[slot]) || !removeIfPresent(_fs, Files[slot])) return false;
  }
  recordCommitStage("staging-open");
  auto file = openWrite(_fs, Pending);
  if (!file) return false;
  const size_t written = file.write(reinterpret_cast<const uint8_t*>(&_candidate), sizeof(_candidate));
  file.close();
  recordCommitStage("staging-write", written);
  if (written != sizeof(_candidate)) return false;
  recordCommitStage("staging-verify", written);
  if (!verifyCandidate(Pending, digest)) return false;
  recordCommitStage("provision-marker", written);
  if (!ensureMarker(_fs, Provisioned)) return false;
  if (!reclaim) {
    recordCommitStage("slot-cleanup", written);
    if (!removeIfPresent(_fs, Seals[slot]) || !removeIfPresent(_fs, Files[slot])) return false;
  }
  recordCommitStage("install", written);
  if (!_fs->rename(Pending, Files[slot])) return false;
  recordCommitStage("installed-verify", written);
  if (!verifyCandidate(Files[slot], digest)) return false;
  recordCommitStage("seal", written);
  if (!commitSeal(_fs, Seals[slot], decodeRevision(_candidate.revision))) return false;

  _state = _candidate;
  _active_slot = slot;
  _invalid_slots &= ~(1 << slot);
  recordCommitStage("committed", written);
  return true;
}

void RuleStore::handleRecoveryCommand(const char* command, char* reply) {
  const char* arg;
#if defined(NRF52_PLATFORM)
  if (savemesh::matchesValue(command, "storage")) {
    unsigned long used = 0;
    _fs->_lockFS();
    auto* lfs = _fs->_getFS();
    const auto blocks = lfs->cfg ? lfs->cfg->block_count : 0;
    const auto blockSize = lfs->cfg ? lfs->cfg->block_size : 0;
    const int result = lfs->cfg ? lfs_traverse(lfs, [](void* count, lfs_block_t) {
      ++*static_cast<unsigned long*>(count);
      return 0;
    }, &used) : -1;
    _fs->_unlockFS();
    if (result >= 0) {
      snprintf(reply, 150, "stage=%s written=%lu snapshot=%lu blocks=%lu used=%lu block-size=%lu",
               _commit_stage, static_cast<unsigned long>(_commit_bytes), static_cast<unsigned long>(sizeof(Snapshot)),
               static_cast<unsigned long>(blocks), used, static_cast<unsigned long>(blockSize));
      return;
    }
    snprintf(reply, 150, "stage=%s written=%lu snapshot=%lu", _commit_stage,
             static_cast<unsigned long>(_commit_bytes), static_cast<unsigned long>(sizeof(Snapshot)));
    return;
  }
#endif
  if (savemesh::matchesValue(command, "recovery")) {
    snprintf(reply, 150, "storage=%s forwarding=%s last=%lu", _ready ? "ready" : "recovery",
             transitAllowed() ? "available" : "held",
             static_cast<unsigned long>(decodeRevision(_state.revision)));
  } else if (savemesh::matchesValue(command, "resume")) {
    if (!_ready || !_forwarding_hold || !_fs->remove(ForwardingHold)) {
      strcpy(reply, "Err - no recoverable forwarding hold");
      return;
    }
    _forwarding_hold = false;
    strcpy(reply, "OK");
  } else if (savemesh::matchCommand(command, "recover", &arg)) {
    if (_ready) {
      strcpy(reply, "Err - policy storage is ready");
      return;
    }
    bool empty = savemesh::matchesValue(arg, "empty");
    uint32_t revision = decodeRevision(_state.revision);
    char expected[11];
    snprintf(expected, sizeof(expected), "%lu", static_cast<unsigned long>(revision));
    if (!empty && (_active_slot < 0 || !savemesh::matchesValue(arg, expected))) {
      strcpy(reply, "Err - confirm with rules recover <last-revision> or rules recover empty");
      return;
    }
    if (revision == UINT32_MAX || !ensureMarker(_fs, ForwardingHold)) {
      strcpy(reply, "Err - unable to hold forwarding");
      return;
    }
    _forwarding_hold = true;

    _candidate = empty ? Snapshot{} : _state;
    _candidate.onboarding = _candidate.subnet[0] != 0;
    _candidate.import_scopes = 0;
    // Recovered revisions can precede peer sessions established before the failure.
    memset(_candidate.sync_key, 0, sizeof(_candidate.sync_key));
    memcpy(_candidate.magic, Magic, sizeof(Magic));
    encodeRevision(_candidate.revision, revision + 1);
    if (!commit()) {
      strcpy(reply, "Err - policy recovery write failed");
      return;
    }
    int other_slot = 1 - _active_slot;
    if ((_invalid_slots & (1 << other_slot))
        && (!removeIfPresent(_fs, Seals[other_slot]) || !removeIfPresent(_fs, Files[other_slot]))) {
      strcpy(reply, "Err - corrupt policy slot could not be cleared");
      return;
    }
    _invalid_slots = 0;
    _ready = true;
    strcpy(reply, "OK - sync key cleared; review policy before rules resume");
  }
}

bool RuleStore::setNeighbourChannel(const uint8_t* key) {
  if (!_ready || decodeRevision(_state.revision) == UINT32_MAX) return false;
  if (memcmp(_state.neighbour_channel, key, ChannelKeySize) == 0) return true;
  _candidate = _state;
  encodeRevision(_candidate.revision, decodeRevision(_state.revision) + 1);
  memcpy(_candidate.neighbour_channel, key, ChannelKeySize);
  return commit();
}

bool RuleStore::setSyncKey(const uint8_t* key) {
  if (!_ready || decodeRevision(_state.revision) == UINT32_MAX) return false;
  if (memcmp(_state.sync_key, key, CIPHER_KEY_SIZE) == 0) return true;
  _candidate = _state;
  encodeRevision(_candidate.revision, decodeRevision(_state.revision) + 1);
  memcpy(_candidate.sync_key, key, CIPHER_KEY_SIZE);
  return commit();
}

uint32_t RuleStore::reservePeerEpoch() {
  const uint32_t revision = decodeRevision(_state.revision);
  if (!forwardingAllowed() || revision == UINT32_MAX) return 0;
  _candidate = _state;
  encodeRevision(_candidate.revision, revision + 1);
  return commit() ? revision + 1 : 0;
}

bool RuleStore::loadRoomIdentity(mesh::LocalIdentity& identity) const {
  if (!_ready) return false;
  const uint8_t empty[sizeof(_state.room_identity)]{};
  if (memcmp(_state.room_identity, empty, sizeof(empty)) == 0) return false;
  identity.readFrom(_state.room_identity, sizeof(_state.room_identity));
  uint8_t signature[SIGNATURE_SIZE];
  identity.sign(signature, Magic, sizeof(Magic));
  return identity.verify(signature, Magic, sizeof(Magic));
}

bool RuleStore::saveRoomIdentity(mesh::LocalIdentity& identity) {
  if (!_ready || decodeRevision(_state.revision) == UINT32_MAX) return false;
  const uint8_t empty[sizeof(_state.room_identity)]{};
  if (memcmp(_state.room_identity, empty, sizeof(empty)) != 0) return false;
  _candidate = _state;
  identity.writeTo(_candidate.room_identity, sizeof(_candidate.room_identity));
  encodeRevision(_candidate.revision, decodeRevision(_state.revision) + 1);
  return commit();
}

bool RuleStore::setRoomEnabled(bool enabled) {
  if (!_ready || decodeRevision(_state.revision) == UINT32_MAX) return false;
  if (_state.room_enabled == enabled) return true;
  _candidate = _state;
  _candidate.room_enabled = enabled;
  encodeRevision(_candidate.revision, decodeRevision(_state.revision) + 1);
  return commit();
}

bool RuleStore::setRoomName(const char* name) {
  if (!_ready || strlen(name) >= sizeof(_state.room_name)
      || decodeRevision(_state.revision) == UINT32_MAX) return false;
  if (strcmp(_state.room_name, name) == 0) return true;
  _candidate = _state;
  memset(_candidate.room_name, 0, sizeof(_candidate.room_name));
  strcpy(_candidate.room_name, name);
  encodeRevision(_candidate.revision, decodeRevision(_state.revision) + 1);
  return commit();
}

const char* RuleStore::scopeName(Scope scope) const {
  if (scope == Global) return _state.domain;
  if (scope == Region) return _state.region;
  if (scope == Subnet) return _state.subnet;
  return "";
}

bool RuleStore::setScope(Scope scope, const char* name) {
  if (!_ready || decodeRevision(_state.revision) == UINT32_MAX
      || (scope != Global && scope != Region && scope != Subnet)) return false;
  size_t length = strlen(name);
  if (!length || length >= ScopeNameSize) return false;
  for (size_t i = 0; i < length; i++) {
    char c = name[i];
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) return false;
  }
  if (strcmp(scopeName(scope), name) == 0) return true;
  if (scope == Subnet && subnetModeRevision()) return false;
  const uint8_t affected = scopePermission(scope) | (scope == Global ? scopePermission(Region) : 0);
  for (const auto& entry : _state.authorities) {
    if ((entry.permissions | entry.retired) & affected) return false;
  }
  if (scope != Subnet) {
    for (const auto& entry : _state.floors) {
      if (decodeRevision(entry.region) || (scope == Global && decodeRevision(entry.global))) return false;
    }
  }
  for (size_t i = 0; i < _state.count; i++) {
    uint8_t rule_scope = _state.rules[i].scope;
    if (rule_scope == scope || (scope == Global && rule_scope == Region)) return false;
  }
  _candidate = _state;
  char* field = scope == Global ? _candidate.domain : scope == Region ? _candidate.region : _candidate.subnet;
  memset(field, 0, ScopeNameSize);
  memcpy(field, name, length);
  if (scope == Subnet) {
    _candidate.onboarding = 1;
    _candidate.import_scopes = 0;
  }
  encodeRevision(_candidate.revision, decodeRevision(_state.revision) + 1);
  return commit();
}

bool RuleStore::startOnboarding() {
  const uint32_t revision = decodeRevision(_state.revision);
  if (!_ready || !_state.subnet[0] || revision == UINT32_MAX) return false;
  if (onboarding() && !peerPolicyStaged()) return true;
  _candidate = _state;
  _candidate.onboarding = 1;
  _candidate.import_scopes = 0;
  encodeRevision(_candidate.revision, revision + 1);
  return commit();
}

uint32_t RuleStore::revision() const {
  return decodeRevision(_state.revision);
}

bool RuleStore::commitOnboarding(uint32_t reviewedRevision, const mesh::Identity& node) {
  if (!onboardingPolicyReady(node) || !_state.subnet[0]
      || reviewedRevision != revision() || reviewedRevision == UINT32_MAX) return false;
  _candidate = _state;
  _candidate.onboarding = 0;
  encodeRevision(_candidate.revision, reviewedRevision + 1);
  return commit();
}

bool RuleStore::onboardingPolicyReady(const mesh::Identity& node) const {
  if (!forwardingAllowed() || !onboarding()) return false;
  if (!peerPolicyStaged()) return true;
  const auto* provider = _state.import_provider;
  if (!trustedPeer(provider) || decide(Repeater, provider) == Denied) return false;
  constexpr Scope scopes[] = {Subnet, Global, Region};
  for (const auto scope : scopes) {
    if ((_state.import_scopes & scopePermission(scope)) && !publisherAllowed(scope, provider, node)) return false;
  }
  return !subnetModeRevision() || publisherAllowed(Subnet, _state.subnet_mode.origin, node);
}

RuleStore::Authority* RuleStore::authorityFor(Snapshot& snapshot, const uint8_t* key) {
  Authority* free = nullptr;
  for (auto& entry : snapshot.authorities) {
    if (memcmp(entry.key, key, PUB_KEY_SIZE) == 0) return &entry;
    if (!free && !(entry.permissions | entry.retired)) free = &entry;
  }
  return free;
}

const RuleStore::Authority* RuleStore::authorityFor(const uint8_t* key) const {
  for (const auto& entry : _state.authorities) {
    if ((entry.permissions | entry.retired) && memcmp(entry.key, key, PUB_KEY_SIZE) == 0) return &entry;
  }
  return nullptr;
}

bool RuleStore::publisherAllowed(Scope scope, const uint8_t* key, const mesh::Identity& node) const {
  if (!_ready || !*scopeName(scope) || (scope == Region && !_state.domain[0])) return false;
  const uint8_t permission = scopePermission(scope);
  const auto* entry = authorityFor(key);
  if (entry && (entry->retired & permission)) return false;
  if (scope != Subnet && node.matches(key)) return true;
  return entry && (entry->permissions & permission);
}

bool RuleStore::setPublisher(Scope scope, const uint8_t* key, bool grant) {
  const uint32_t revision = decodeRevision(_state.revision);
  if (!_ready || revision == UINT32_MAX || !*scopeName(scope) || (scope == Region && !_state.domain[0])
      || mesh::Utils::isZeroes(key, PUB_KEY_SIZE)) return false;
  const uint8_t bit = scopePermission(scope);
  _candidate = _state;
  auto* entry = authorityFor(_candidate, key);
  if (!entry) return false;
  if (entry->retired & bit) return !grant;
  if (grant && (entry->permissions & bit)) return true;
  memcpy(entry->key, key, PUB_KEY_SIZE);
  if (grant) {
    entry->permissions |= bit;
  } else {
    entry->permissions &= ~bit;
    entry->retired |= bit;
    size_t kept = 0;
    for (size_t i = 0; i < _state.count; ++i) {
      const auto& rule = _state.rules[i];
      if (rule.scope != scope || memcmp(rule.origin, key, PUB_KEY_SIZE) != 0) _candidate.rules[kept++] = rule;
    }
    _candidate.count = kept;
  }
  encodeRevision(_candidate.revision, revision + 1);
  return commit();
}

bool RuleStore::relayAllowed(const uint8_t* key) const {
  const auto* entry = authorityFor(key);
  return _ready && entry && (entry->permissions & RelayPermission);
}

bool RuleStore::setRelay(const uint8_t* key, bool allow) {
  const uint32_t revision = decodeRevision(_state.revision);
  if (!_ready || revision == UINT32_MAX || mesh::Utils::isZeroes(key, PUB_KEY_SIZE)) return false;
  if (relayAllowed(key) == allow) return true;
  _candidate = _state;
  auto* entry = authorityFor(_candidate, key);
  if (!entry) return false;
  if (allow) {
    memcpy(entry->key, key, PUB_KEY_SIZE);
    entry->permissions |= RelayPermission;
  } else {
    entry->permissions &= ~RelayPermission;
    if (!(entry->permissions | entry->retired)) memset(entry->key, 0, PUB_KEY_SIZE);
  }
  encodeRevision(_candidate.revision, revision + 1);
  return commit();
}

void RuleStore::describeAuthority(const uint8_t* key, const mesh::Identity& node, char* reply) const {
  const auto* entry = authorityFor(key);
  const auto state = [&](Scope scope) {
    if (entry && (entry->retired & scopePermission(scope))) return "retired";
    return publisherAllowed(scope, key, node) ? "allowed" : "off";
  };
  snprintf(reply, 150, "peer=%u relay=%u global=%s region=%s subnet=%s", trustedPeer(key), relayAllowed(key),
           state(Global), state(Region), state(Subnet));
}

bool RuleStore::trustedPeer(const uint8_t* key) const {
  const uint8_t empty[PUB_KEY_SIZE]{};
  if (memcmp(key, empty, sizeof(empty)) == 0) return false;
  for (const auto& peer : _state.trusted_peers) {
    if (memcmp(peer, key, PUB_KEY_SIZE) == 0) return true;
  }
  return false;
}

bool RuleStore::setTrustedPeer(const uint8_t* key, bool trust, const mesh::Identity& node) {
  const uint8_t empty[PUB_KEY_SIZE]{};
  if (!_ready || decodeRevision(_state.revision) == UINT32_MAX
      || node.matches(key) || memcmp(key, empty, sizeof(empty)) == 0) return false;
  if (trustedPeer(key) == trust) return true;
  _candidate = _state;
  for (auto& peer : _candidate.trusted_peers) {
    if (memcmp(peer, trust ? empty : key, PUB_KEY_SIZE) != 0) continue;
    memcpy(peer, trust ? key : empty, PUB_KEY_SIZE);
    encodeRevision(_candidate.revision, decodeRevision(_state.revision) + 1);
    return commit();
  }
  return false;
}

const RuleStore::Rule* RuleStore::activeLocalClientAllow(const uint8_t* id) const {
  if (!_ready) return nullptr;
  for (size_t i = 0; i < _state.count; ++i) {
    const auto& rule = _state.rules[i];
    if (!rule.deleted && rule.scope == Local && rule.kind == Allow && rule.subject == Client
        && memcmp(rule.id, id, IdSize) == 0) return &rule;
  }
  return nullptr;
}

const RuleStore::Rule* RuleStore::exportRule(size_t index) const {
  if (!_ready || index >= _state.count) return nullptr;
  const auto& rule = _state.rules[index];
  if (rule.scope == Local) return nullptr;
  return &rule;
}

uint32_t RuleStore::checkpointFloor(const Snapshot& snapshot, const uint8_t* origin, Scope scope) {
  for (const auto& entry : snapshot.floors) {
    if (memcmp(entry.key, origin, PUB_KEY_SIZE) == 0) return decodeRevision(entry.forScope(scope));
  }
  return 0;
}

bool RuleStore::hasCheckpointFloor(Scope scope, const mesh::Identity& node) const {
  return _ready && (scope == Global || scope == Region) && checkpointFloor(_state, node.pub_key, scope);
}

void RuleStore::peerPolicyBytes(const Snapshot& snapshot, const PeerPolicyProof& proof,
                               const uint8_t* recipient, uint8_t* bytes) {
  memcpy(bytes, PeerPolicyDomain, sizeof(PeerPolicyDomain));
  bytes += sizeof(PeerPolicyDomain);
  const char* const names[] = {snapshot.subnet, snapshot.domain, snapshot.region};
  for (const auto* name : names) {
    memcpy(bytes, name, ScopeNameSize);
    bytes += ScopeNameSize;
  }
  memcpy(bytes, recipient, PUB_KEY_SIZE);
  memcpy(bytes + PUB_KEY_SIZE, &proof, offsetof(PeerPolicyProof, signature));
}

bool RuleStore::exportPeerPolicy(PeerPolicy& policy, PeerPolicyProof& proof,
                                 const mesh::LocalIdentity& node, const uint8_t* recipient) const {
  if (!transitAllowed() || !trustedPeer(recipient) || !publisherAllowed(Subnet, node.pub_key, node)
      || mesh::Utils::isZeroes(proof.request, sizeof(proof.request))) return false;
  proof.count = 0;
  memcpy(proof.revision, _state.revision, sizeof(proof.revision));
  memcpy(policy.subnet, _state.subnet, ScopeNameSize);
  memcpy(policy.domain, _state.domain, ScopeNameSize);
  memcpy(policy.region, _state.region, ScopeNameSize);
  policy.mode = _state.subnet_mode;
  memcpy(policy.floors, _state.floors, sizeof(policy.floors));
  for (size_t i = 0; i < _state.count; ++i) {
    const auto* rule = exportRule(i);
    if (rule) policy.rules[proof.count++] = *rule;
  }
  mesh::Utils::sha256(proof.digest, sizeof(proof.digest), reinterpret_cast<const uint8_t*>(&policy),
                      PeerPolicy::wireSize(proof.count));
  uint8_t signedBytes[PeerPolicySignedSize];
  peerPolicyBytes(_state, proof, recipient, signedBytes);
  node.sign(proof.signature, signedBytes, sizeof(signedBytes));
  return true;
}

bool RuleStore::verifyPeerPolicyProof(const PeerPolicyProof& proof, const uint8_t* provider,
                                      const mesh::Identity& node) const {
  const auto sourceRevision = decodeRevision(proof.revision);
  if (!forwardingAllowed() || !onboarding() || !trustedPeer(provider)
      || !publisherAllowed(Subnet, provider, node) || proof.count > Capacity || !sourceRevision
      || (memcmp(_state.import_provider, provider, PUB_KEY_SIZE) == 0
          && sourceRevision < decodeRevision(_state.import_revision))
      || mesh::Utils::isZeroes(proof.request, sizeof(proof.request))) return false;
  uint8_t signedBytes[PeerPolicySignedSize];
  peerPolicyBytes(_state, proof, node.pub_key, signedBytes);
  return mesh::Identity(provider).verify(proof.signature, signedBytes, sizeof(signedBytes));
}

bool RuleStore::peerPolicyMatches(const PeerPolicy& policy, uint8_t count) const {
  if (memcmp(policy.subnet, _state.subnet, ScopeNameSize) || memcmp(policy.domain, _state.domain, ScopeNameSize)
      || memcmp(policy.region, _state.region, ScopeNameSize) || memcmp(&policy.mode, &_state.subnet_mode, sizeof(policy.mode))
      || memcmp(policy.floors, _state.floors, sizeof(policy.floors))) return false;
  size_t index = 0;
  for (size_t i = 0; i < _state.count; ++i) {
    const auto* rule = exportRule(i);
    if (!rule) continue;
    if (index >= count || memcmp(rule, &policy.rules[index++], sizeof(*rule))) return false;
  }
  return index == count;
}

bool RuleStore::stagePeerPolicy(const PeerPolicy& policy, const PeerPolicyProof& proof,
                               const uint8_t* provider, const mesh::Identity& node) {
  const uint32_t revision = this->revision();
  if (revision == UINT32_MAX || !verifyPeerPolicyProof(proof, provider, node)) return false;
  if (memcmp(policy.subnet, _state.subnet, ScopeNameSize) || memcmp(policy.domain, _state.domain, ScopeNameSize)
      || memcmp(policy.region, _state.region, ScopeNameSize)) return false;
  uint8_t digest[sizeof(proof.digest)];
  mesh::Utils::sha256(digest, sizeof(digest), reinterpret_cast<const uint8_t*>(&policy),
                      PeerPolicy::wireSize(proof.count));
  if (memcmp(digest, proof.digest, sizeof(digest))) return false;

  _candidate = _state;
  _candidate.import_scopes = scopePermission(Subnet);
  const uint64_t incomingMode = subnetRevision(policy.mode);
  if (incomingMode) {
    const uint64_t current = subnetModeRevision();
    if (!publisherAllowed(Subnet, policy.mode.origin, node) || !verifiedSubnetMode(_state.subnet, policy.mode)
        || (incomingMode > current && incomingMode - current > MaxSubnetRevisionAdvance)) return false;
    if (!node.matches(policy.mode.origin) && (incomingMode > current || (incomingMode == current
        && memcmp(policy.mode.origin, _state.subnet_mode.origin, PUB_KEY_SIZE) > 0))) {
      _candidate.subnet_mode = policy.mode;
    }
  } else if (!mesh::Utils::isZeroes(reinterpret_cast<const uint8_t*>(&policy.mode), sizeof(policy.mode))) {
    return false;
  }

  for (const auto& floor : policy.floors) {
    const bool hasFloor = decodeRevision(floor.global) || decodeRevision(floor.region);
    if (hasFloor == mesh::Utils::isZeroes(floor.key, PUB_KEY_SIZE)) return false;
    if (!hasFloor || node.matches(floor.key)) continue;
    OriginFloor* target = nullptr;
    for (auto& entry : _candidate.floors) {
      if (memcmp(entry.key, floor.key, PUB_KEY_SIZE) == 0) { target = &entry; break; }
      if (!target && mesh::Utils::isZeroes(entry.key, PUB_KEY_SIZE)) target = &entry;
    }
    if (!target) return false;
    memcpy(target->key, floor.key, PUB_KEY_SIZE);
    constexpr Scope scopes[] = {Global, Region};
    for (const auto scope : scopes) {
      const uint32_t incoming = decodeRevision(floor.forScope(scope));
      if (incoming && !publisherAllowed(scope, provider, node)) return false;
      if (incoming) _candidate.import_scopes |= scopePermission(scope);
      if (incoming > decodeRevision(target->forScope(scope))) encodeRevision(target->forScope(scope), incoming);
    }
  }

  size_t retained = 0;
  for (size_t i = 0; i < _state.count; ++i) {
    const auto& old = _state.rules[i];
    const auto scope = static_cast<Scope>(old.scope);
    const uint32_t floor = checkpointFloor(_candidate, old.origin, scope);
    bool keep = scope == Local || floor <= checkpointFloor(_state, old.origin, scope)
             || decodeRevision(old.revision) > floor;
    if (!keep) {
      for (size_t j = 0; j < proof.count; ++j) {
        if (memcmp(&old, &policy.rules[j], sizeof(old)) == 0) { keep = true; break; }
      }
    }
    if (keep) _candidate.rules[retained++] = old;
  }
  _candidate.count = retained;

  for (size_t i = 0; i < proof.count; ++i) {
    const auto& rule = policy.rules[i];
    const auto scope = static_cast<Scope>(rule.scope);
    if ((scope != Global && scope != Region) || !validRule(rule) || !publisherAllowed(scope, rule.origin, node)) {
      return false;
    }
    uint8_t signedBytes[SignedSize];
    signableBytes(_state, rule, signedBytes);
    if (!mesh::Identity(rule.origin).verify(rule.signature, signedBytes, sizeof(signedBytes))) return false;
    for (size_t j = 0; j < i; ++j) {
      if (memcmp(policy.rules[j].id, rule.id, IdSize) == 0) return false;
    }
    if (node.matches(rule.origin)) continue;
    const uint32_t incoming = decodeRevision(rule.revision);
    if (incoming <= checkpointFloor(_state, rule.origin, scope)) continue;
    bool skip = false;
    for (size_t j = 0; j < _state.count; ++j) {
      const auto& old = _state.rules[j];
      if (memcmp(old.id, rule.id, IdSize) != 0) continue;
      if (old.scope != rule.scope || memcmp(old.origin, rule.origin, PUB_KEY_SIZE) != 0) return false;
      if (old.kind != rule.kind || old.subject != rule.subject || old.value != rule.value
          || memcmp(old.subject_key, rule.subject_key, PUB_KEY_SIZE) != 0) return false;
      if (!old.deleted && !rule.deleted && decodeRevision(old.revision) != incoming) return false;
      skip = old.deleted || decodeRevision(old.revision) >= incoming;
      break;
    }
    if (skip) continue;
    size_t slot = 0;
    for (; slot < _candidate.count; ++slot) {
      if (memcmp(_candidate.rules[slot].id, rule.id, IdSize) == 0) break;
    }
    if (slot == _candidate.count) slot = reserveRuleSlot(_candidate);
    if (slot == Capacity) return false;
    _candidate.rules[slot] = rule;
  }
  memcpy(_candidate.import_provider, provider, PUB_KEY_SIZE);
  memcpy(_candidate.import_revision, proof.revision, sizeof(proof.revision));
  encodeRevision(_candidate.revision, revision + 1);
  return commit();
}

bool RuleStore::makeCheckpoint(Scope scope, const mesh::LocalIdentity& node, Checkpoint& checkpoint,
                               Rule (&records)[Capacity]) const {
  if (!forwardingAllowed() || (scope != Global && scope != Region)
      || !publisherAllowed(scope, node.pub_key, node) || !decodeRevision(_state.revision)) return false;
  checkpoint = {};
  checkpoint.scope = scope;
  memcpy(checkpoint.origin, node.pub_key, PUB_KEY_SIZE);
  memcpy(checkpoint.floor, _state.revision, sizeof(checkpoint.floor));
  for (size_t i = 0; i < _state.count; ++i) {
    const auto& rule = _state.rules[i];
    if (rule.scope != scope || rule.deleted || !node.matches(rule.origin)) continue;
    size_t next = checkpoint.count++;
    while (next && memcmp(records[next - 1].id, rule.id, IdSize) > 0) {
      records[next] = records[next - 1];
      --next;
    }
    records[next] = rule;
  }
  checkpointDigest(records, checkpoint.count, checkpoint.digest);
  uint8_t signedBytes[CheckpointSignedSize];
  checkpointBytes(checkpoint, _state.domain, _state.region, signedBytes);
  node.sign(checkpoint.signature, signedBytes, sizeof(signedBytes));
  return true;
}

RuleStore::MergeResult RuleStore::checkCheckpoint(const Checkpoint& checkpoint, const mesh::Identity& node,
                                                bool local) const {
  if (!forwardingAllowed() || (checkpoint.scope != Global && checkpoint.scope != Region) || !_state.domain[0]
      || (checkpoint.scope == Region && !_state.region[0]) || checkpoint.count > Capacity) return Rejected;
  const uint32_t floor = decodeRevision(checkpoint.floor);
  if (!floor || local != node.matches(checkpoint.origin)) return Rejected;
  const auto scope = static_cast<Scope>(checkpoint.scope);
  if (!publisherAllowed(scope, checkpoint.origin, node)) return Rejected;
  if (!local) {
    const auto decision = decide(Repeater, checkpoint.origin);
    if (decision == Denied || (mode() == Locked && decision != Allowed)) return Rejected;
  }
  uint8_t signedBytes[CheckpointSignedSize];
  checkpointBytes(checkpoint, _state.domain, _state.region, signedBytes);
  const mesh::Identity signer(checkpoint.origin);
  if (!signer.verify(checkpoint.signature, signedBytes, sizeof(signedBytes))) return Rejected;
  return floor <= checkpointFloor(_state, checkpoint.origin, scope) ? Current : Changed;
}

RuleStore::MergeResult RuleStore::installCheckpoint(const Checkpoint& checkpoint, const Rule* records,
                                                   size_t count, const mesh::Identity& node, bool local) {
  if (count != checkpoint.count || (count && !records)) return Rejected;
  const auto check = checkCheckpoint(checkpoint, node, local);
  if (check != Changed) return check;
  const auto scope = static_cast<Scope>(checkpoint.scope);
  const uint32_t floor = decodeRevision(checkpoint.floor);
  const mesh::Identity signer(checkpoint.origin);
  uint8_t digest[32];
  checkpointDigest(records, count, digest);
  if (memcmp(digest, checkpoint.digest, sizeof(digest)) != 0) return Rejected;
  for (size_t i = 0; i < count; ++i) {
    const auto& rule = records[i];
    if (!validRule(rule) || rule.deleted || rule.scope != scope || !signer.matches(rule.origin)
        || decodeRevision(rule.revision) > floor || (i && memcmp(records[i - 1].id, rule.id, IdSize) >= 0)) return Rejected;
    uint8_t ruleBytes[SignedSize];
    signableBytes(_state, rule, ruleBytes);
    if (!signer.verify(rule.signature, ruleBytes, sizeof(ruleBytes))) return Rejected;
    for (size_t old = 0; old < _state.count; ++old) {
      const auto& existing = _state.rules[old];
      if (memcmp(existing.id, rule.id, IdSize) != 0) continue;
      if (!signer.matches(existing.origin) || existing.scope != scope) return Rejected;
      if (decodeRevision(existing.revision) <= floor && memcmp(&existing, &rule, WireSize) != 0) return Rejected;
    }
  }
  const uint32_t revision = decodeRevision(_state.revision);
  if (revision == UINT32_MAX) return Rejected;
  _candidate = _state;
  OriginFloor* target = nullptr;
  const uint8_t empty[PUB_KEY_SIZE]{};
  for (auto& entry : _candidate.floors) {
    if (signer.matches(entry.key)) { target = &entry; break; }
    if (!target && memcmp(entry.key, empty, sizeof(empty)) == 0) target = &entry;
  }
  if (!target) return Rejected;
  memcpy(target->key, checkpoint.origin, PUB_KEY_SIZE);
  encodeRevision(target->forScope(scope), floor);

  // Retain updates newer than the checkpoint, including later deletions.
  size_t retained = 0;
  for (size_t i = 0; i < _state.count; ++i) {
    const auto& old = _state.rules[i];
    if (old.scope == scope && signer.matches(old.origin) && decodeRevision(old.revision) <= floor) continue;
    _candidate.rules[retained++] = old;
  }
  _candidate.count = retained;
  for (size_t i = 0; i < count; ++i) {
    bool newer = false;
    for (size_t old = 0; old < retained; ++old) {
      if (memcmp(records[i].id, _candidate.rules[old].id, IdSize) == 0) newer = true;
    }
    if (newer) continue;
    const size_t slot = reserveRuleSlot(_candidate);
    if (slot == Capacity) return Rejected;
    _candidate.rules[slot] = records[i];
  }
  encodeRevision(_candidate.revision, revision + 1);
  return commit() ? Changed : Rejected;
}

RuleStore::MergeResult RuleStore::mergeRule(Rule& rule, const uint8_t* fingerprint,
                                          const mesh::Identity& node, const uint8_t* requiredOrigin) {
  if (!_ready || !_state.domain[0] || rule.scope == Local || !validRule(rule)
      || (rule.scope == Region && !_state.region[0])) return Rejected;
  bool verified = false;
  uint8_t signed_bytes[SignedSize];
  const auto scope = static_cast<Scope>(rule.scope);
  for (const auto& entry : _state.authorities) {
    const auto* peer = entry.key;
    if (!(entry.permissions & scopePermission(scope)) || node.matches(peer)
        || (requiredOrigin && memcmp(peer, requiredOrigin, PUB_KEY_SIZE) != 0)
        || memcmp(peer, fingerprint, FingerprintSize) != 0) continue;
    const auto decision = decide(Repeater, peer);
    if (decision == Denied || (mode() == Locked && decision != Allowed)) continue;
    memcpy(rule.origin, peer, PUB_KEY_SIZE);
    signableBytes(_state, rule, signed_bytes);
    if (mesh::Identity(peer).verify(rule.signature, signed_bytes, sizeof(signed_bytes))) {
      verified = true;
      break;
    }
  }
  if (!verified) return Rejected;
  if (decodeRevision(rule.revision) <= checkpointFloor(_state, rule.origin, scope)) return Current;

  size_t index = 0;
  for (; index < _state.count; index++) {
    const auto& active = _state.rules[index];
    if (memcmp(active.id, rule.id, IdSize) != 0) continue;
    if (active.scope != rule.scope || memcmp(active.origin, rule.origin, PUB_KEY_SIZE) != 0) return Rejected;
    if (active.deleted || decodeRevision(rule.revision) <= decodeRevision(active.revision)) return Current;
    if (!rule.deleted || active.kind != rule.kind || active.subject != rule.subject
        || active.value != rule.value || memcmp(active.subject_key, rule.subject_key, PUB_KEY_SIZE) != 0) {
      return Rejected;
    }
    break;
  }
  if (decodeRevision(_state.revision) == UINT32_MAX) return Rejected;
  _candidate = _state;
  if (index == _state.count) {
    index = reserveRuleSlot(_candidate);
    if (index == Capacity) return Rejected;
  }
  _candidate.rules[index] = rule;
  encodeRevision(_candidate.revision, decodeRevision(_state.revision) + 1);
  return commit() ? Changed : Rejected;
}

RuleStore::Decision RuleStore::decide(Subject subject, const uint8_t* key) const {
  Decision decision = Unknown;
  for (size_t i = 0; i < _state.count; i++) {
    const auto& rule = _state.rules[i];
    if (rule.deleted || rule.kind == Filter || memcmp(rule.subject_key, key, PUB_KEY_SIZE) != 0) continue;
    // A signer can supply a different advertised role with the same key.
    if (rule.kind == Deny) return Denied;
    if (rule.subject == subject || subject == AnyDevice) decision = Allowed;
  }
  return decision;
}

RuleStore::Decision RuleStore::localTrust(Subject subject, const uint8_t* key) const {
  if (!transitAllowed() || (subject != Client && subject != Repeater) ||
      !key || mesh::Utils::isZeroes(key, PUB_KEY_SIZE)) return Denied;
  if (decide(subject, key) == Denied) return Denied;
  for (size_t i = 0; i < _state.count; ++i) {
    const auto& rule = _state.rules[i];
    if (!rule.deleted && rule.scope == Local && rule.kind == Allow && rule.subject == subject &&
        memcmp(rule.subject_key, key, PUB_KEY_SIZE) == 0) return Allowed;
  }
  return Unknown;
}

const char* RuleStore::modeName() const {
  return modeText(mode());
}

RuleStore::Mode RuleStore::mode() const {
  return static_cast<Mode>(_state.mode > _state.subnet_mode.mode ? _state.mode : _state.subnet_mode.mode);
}

uint64_t RuleStore::subnetModeRevision() const {
  return subnetRevision(_state.subnet_mode);
}

RuleStore::MergeResult RuleStore::mergeSubnetMode(const SubnetModeRecord& record, const mesh::Identity& node) {
  if (!forwardingAllowed() || node.matches(record.origin) || !publisherAllowed(Subnet, record.origin, node)) return Rejected;
  const uint64_t incoming = subnetRevision(record);
  const uint64_t current = subnetModeRevision();
  if (!incoming || (incoming > current && incoming - current > MaxSubnetRevisionAdvance)
      || !verifiedSubnetMode(_state.subnet, record)) return Rejected;
  if (incoming < current || (incoming == current
      && memcmp(record.origin, _state.subnet_mode.origin, PUB_KEY_SIZE) <= 0)) return Current;
  const uint32_t revision = decodeRevision(_state.revision);
  if (revision == UINT32_MAX) return Rejected;
  _candidate = _state;
  _candidate.subnet_mode = record;
  encodeRevision(_candidate.revision, revision + 1);
  return commit() ? Changed : Rejected;
}

uint32_t RuleStore::freezeRemaining(uint64_t uptimeMs) const {
  const uint32_t saved = _state.freeze_seconds.get();
  // A monotonic clock regression must not shorten a restriction.
  const uint64_t passed = uptimeMs >= _freezeAnchor ? (uptimeMs - _freezeAnchor) / 1000 : 0;
  return passed < saved ? saved - static_cast<uint32_t>(passed) : 0;
}

void RuleStore::advanceFreeze(uint64_t uptimeMs) {
  if (!forwardingAllowed() || !enrollmentFrozen() || uptimeMs < _nextFreezeWrite) return;
  const uint32_t remaining = freezeRemaining(uptimeMs);
  if (remaining && _state.freeze_seconds.get() - remaining < FreezeCheckpointSeconds) return;
  const uint32_t revision = decodeRevision(_state.revision);
  if (revision == UINT32_MAX) return;
  _nextFreezeWrite = uptimeMs + 60000;
  _candidate = _state;
  _candidate.freeze_seconds.set(remaining);
  encodeRevision(_candidate.revision, revision + 1);
  if (commit()) restartFreezeTimer(uptimeMs);
}

bool RuleStore::saveProbation(const probation::Snapshot& state) {
  if (!_ready || _forwarding_hold || decodeRevision(_state.revision) == UINT32_MAX || !state.valid()) return false;
  _candidate = _state;
  _candidate.probation = state;
  encodeRevision(_candidate.revision, decodeRevision(_state.revision) + 1);
  return commit();
}

bool RuleStore::filterEnabled(Subject subject) const {
  const Rule* latest = nullptr;
  for (size_t i = 0; i < _state.count; i++) {
    const auto& rule = _state.rules[i];
    if (rule.deleted || rule.kind != Filter || rule.subject != subject) continue;
    if (!latest || rule.scope < latest->scope
        || (rule.scope == latest->scope
            && (decodeRevision(rule.revision) > decodeRevision(latest->revision)
                || (decodeRevision(rule.revision) == decodeRevision(latest->revision)
                    && memcmp(rule.origin, latest->origin, PUB_KEY_SIZE) > 0)))) latest = &rule;
  }
  return latest && latest->value;
}

uint16_t RuleStore::unknownRate() const {
  return static_cast<uint16_t>(_state.unknown_rate[0]) | static_cast<uint16_t>(_state.unknown_rate[1]) << 8;
}

int RuleStore::find(const char* id) const {
  size_t length = strcspn(id, " ");
  if (length < 8 || length > IdSize * 2 || !savemesh::isSpacesOnly(id + length)) return -1;
  int index = -1;
  for (size_t i = 0; i < _state.count; i++) {
    char hex[IdSize * 2 + 1];
    mesh::Utils::toHex(hex, _state.rules[i].id, IdSize);
    size_t j = 0;
    while (j < length && savemesh::lowerAscii(hex[j]) == savemesh::lowerAscii(id[j])) j++;
    if (j != length) continue;
    if (index >= 0) return -2;
    index = static_cast<int>(i);
  }
  return index;
}

void RuleStore::describe(size_t index, char* reply) const {
  const auto& rule = _state.rules[index];
  char id[IdSize * 2 + 1], value[PUB_KEY_SIZE * 2 + 1];
  mesh::Utils::toHex(id, rule.id, IdSize);
  if (rule.kind == Filter) {
    strcpy(value, rule.value ? "on" : "off");
  } else {
    mesh::Utils::toHex(value, rule.subject_key, PUB_KEY_SIZE);
  }
  const char* scope = rule.scope == Local ? "local" : rule.scope == Global ? "global:" : "region:";
  const char* name = rule.scope == Local ? "" : scopeName(static_cast<Scope>(rule.scope));
  snprintf(reply, 150, "next=%u %s %s %s %s %s%s", static_cast<unsigned>(index + 1), id,
           kindName(rule.kind), subjectName(rule.subject), value, scope, name);
}

const char* RuleStore::parseScope(const char* input, uint8_t& scope) const {
  while (*input == ' ') ++input;
  if (!*input || savemesh::matchesValue(input, "local")) {
    scope = Local;
  } else if (strncmp(input, "global:", 7) == 0 && _state.domain[0]
             && savemesh::matchesValue(input + 7, _state.domain)) {
    scope = Global;
  } else if (strncmp(input, "region:", 7) == 0 && _state.domain[0] && _state.region[0]
             && savemesh::matchesValue(input + 7, _state.region)) {
    scope = Region;
  } else {
    return "Err - use local or the configured global/region scope";
  }
  return nullptr;
}

void RuleStore::handleCommand(const char* command, char* reply, const mesh::LocalIdentity& node,
                              const mesh::Identity* issuer, uint32_t timestamp, mesh::RNG& rng,
                              bool can_write, bool can_publish, bool& sync_requested, uint64_t uptimeMs) {
  if (!_ready) {
    strcpy(reply, "Err - rule storage unavailable; use rules recovery over USB");
    return;
  }
  unsigned active = 0;
  unsigned free = Capacity - _state.count;
  for (size_t i = 0; i < _state.count; i++) {
    const auto& rule = _state.rules[i];
    active += !rule.deleted;
    free += rule.deleted && rule.scope == Local;
  }

  const char* arg;
  if (savemesh::matchesValue(command, "count")) {
    snprintf(reply, 150, "%u", active);
    return;
  }
  if (savemesh::matchesValue(command, "status")) {
    snprintf(reply, 150, "rev=%lu active=%u deleted=%u capacity=%u free=%u mode=%s rate=%u airtime=%u freeze=%s",
             static_cast<unsigned long>(decodeRevision(_state.revision)), active, _state.count - active,
             static_cast<unsigned>(Capacity), free, modeName(), unknownRate(),
             airtimeShare(), enrollmentFrozen() ? "active" : "off");
    return;
  }
  if (savemesh::matchCommand(command, "list", &arg)) {
    Subject role = AnyDevice;
    if (savemesh::matchCommand(arg, "client", &arg)) role = Client;
    else if (savemesh::matchCommand(arg, "repeater", &arg)) role = Repeater;
    uint16_t cursor = 0;
    if (*arg && !savemesh::parseUnsigned(arg, &cursor)) {
      strcpy(reply, "Err - invalid cursor");
      return;
    }
    while (cursor < _state.count) {
      const auto& rule = _state.rules[cursor];
      if (!rule.deleted && (role == AnyDevice ||
          (rule.subject == role && rule.kind == Allow && rule.scope == Local &&
           localTrust(role, rule.subject_key) == Allowed))) break;
      ++cursor;
    }
    if (cursor < _state.count) describe(cursor, reply);
    else strcpy(reply, "End");
    return;
  }
  if (savemesh::matchCommand(command, "show", &arg)) {
    int index = find(arg);
    if (index >= 0 && !_state.rules[index].deleted) describe(index, reply);
    else strcpy(reply, index == -2 ? "Err - ID ambiguous" : "Err - no active rule");
    return;
  }
  if (savemesh::matchesValue(command, "mode")) {
    snprintf(reply, 150, "mode=%s", modeName());
    return;
  }
  const char* subnetModeArg;
  const bool setSubnetMode = savemesh::matchCommand(command, "subnet mode", &subnetModeArg);
  const uint64_t appliedSubnetRevision = subnetModeRevision();
  if (setSubnetMode && !*subnetModeArg) {
    snprintf(reply, 150, "subnet=%s mode=%s rev=%08lx%08lx local=%s effective=%s",
             _state.subnet[0] ? _state.subnet : "none",
             appliedSubnetRevision ? modeText(static_cast<Mode>(_state.subnet_mode.mode)) : "unset",
             static_cast<unsigned long>(appliedSubnetRevision >> 32),
             static_cast<unsigned long>(appliedSubnetRevision & UINT32_MAX),
             modeText(static_cast<Mode>(_state.mode)), modeName());
    return;
  }
  const char* freezeArgs;
  const bool setFreeze = savemesh::matchCommand(command, "freeze", &freezeArgs);
  if (setFreeze && !*freezeArgs) {
    snprintf(reply, 150, "freeze=%s remaining-seconds=%lu", enrollmentFrozen() ? "active" : "off",
             static_cast<unsigned long>(freezeRemaining(uptimeMs)));
    return;
  }
  TrafficTarget traffic{};
  uint16_t trafficLimit = 0;
  bool setTraffic = savemesh::matchCommand(command, "traffic", &arg);
  if (setTraffic) {
    if (!*arg) {
      strcpy(reply, "type 0..15; categories: group-text group-data direct-text discovery anonymous routing management other");
      return;
    }
    const char* action;
    if (!parseTrafficTarget(arg, traffic, &action)) {
      strcpy(reply, "Err - expected traffic type <0..15> or category <name>");
      return;
    }
    if (!*action) {
      describeTraffic(traffic, traffic.select(_state.traffic).get(), reply);
      return;
    }
    const char* rate;
    if (savemesh::matchesValue(action, "drop")) trafficLimit = forward_traffic::Drop;
    else if (!savemesh::matchesValue(action, "allow")
             && (!savemesh::matchCommand(action, "limit", &rate)
                 || !savemesh::parseUnsigned(rate, &trafficLimit) || !trafficLimit || trafficLimit > forward_traffic::MaxRate)) {
      strcpy(reply, "Err - use allow, drop or limit <1..600>");
      return;
    }
  }
  uint16_t airtimeShareValue = 0;
  const bool setAirtimeShare = savemesh::matchCommand(command, "airtime", &arg);
  if (setAirtimeShare) {
    if (!*arg) {
      snprintf(reply, 150, "airtime=%u", airtimeShare());
      return;
    }
    if (!savemesh::parseUnsigned(arg, &airtimeShareValue) || airtimeShareValue > 100) {
      strcpy(reply, "Err - use airtime <0..100>");
      return;
    }
  }
  if (!can_write) {
    strcpy(reply, "Err - write permission required");
    return;
  }

  uint32_t revision = decodeRevision(_state.revision);
  if (revision == UINT32_MAX) {
    strcpy(reply, "Err - revision exhausted");
    return;
  }
  _candidate = _state;
  if (issuer) {
    bool recorded = false;
    for (auto& writer : _candidate.remote_writers) {
      uint32_t last = decodeRevision(writer.timestamp);
      if (last != 0 && !issuer->matches(writer.key)) continue;
      if (timestamp <= last) {
        strcpy(reply, "Err - stale rule command");
        return;
      }
      memcpy(writer.key, issuer->pub_key, PUB_KEY_SIZE);
      encodeRevision(writer.timestamp, timestamp);
      recorded = true;
      break;
    }
    if (!recorded) {
      strcpy(reply, "Err - remote writer storage full");
      return;
    }
  }
  encodeRevision(_candidate.revision, revision + 1);
  Rule* changed = nullptr;
  if (setSubnetMode) {
    if (!can_publish || !publisherAllowed(Subnet, node.pub_key, node)) {
      strcpy(reply, "Err - local repeater is not a subnet publisher");
      return;
    }
    Mode selected;
    if (savemesh::matchesValue(subnetModeArg, "normal")) selected = Normal;
    else if (savemesh::matchesValue(subnetModeArg, "protected")) selected = Protected;
    else if (savemesh::matchesValue(subnetModeArg, "locked")) selected = Locked;
    else { strcpy(reply, "Err - use subnet mode normal, protected or locked"); return; }
    if (appliedSubnetRevision == UINT64_MAX) { strcpy(reply, "Err - subnet revision exhausted"); return; }
    const uint64_t next = appliedSubnetRevision + 1;
    auto& record = _candidate.subnet_mode;
    memcpy(record.origin, node.pub_key, PUB_KEY_SIZE);
    record.mode = selected;
    for (unsigned i = 0; i < sizeof(record.revision); ++i) record.revision[i] = next >> (8 * i);
    uint8_t bytes[SubnetModeProofSize];
    subnetModeBytes(_candidate.subnet, record, bytes);
    node.sign(record.signature, bytes, sizeof(bytes));
  } else if (setFreeze) {
    const char* duration;
    if (savemesh::matchesValue(freezeArgs, "end")) {
      if (!enrollmentFrozen()) { strcpy(reply, "OK"); return; }
      _candidate.freeze_seconds.set(0);
    } else {
      const bool extending = savemesh::matchCommand(freezeArgs, "extend", &duration);
      if (!extending && !savemesh::matchCommand(freezeArgs, "start", &duration)) {
        strcpy(reply, "Err - use freeze start [minutes], extend <minutes> or end");
        return;
      }
      if (enrollmentFrozen() != extending) {
        strcpy(reply, extending ? "Err - freeze is off" : "Err - freeze active; use extend or end");
        return;
      }
      uint16_t minutes = DefaultFreezeMinutes;
      if (((*duration || extending) && !savemesh::parseUnsigned(duration, &minutes))
          || !minutes || minutes > MaxFreezeMinutes) {
        strcpy(reply, "Err - expected 1..10080 minutes");
        return;
      }
      const uint32_t seconds = (extending ? freezeRemaining(uptimeMs) : 0) + uint32_t(minutes) * 60;
      if (seconds > uint32_t(MaxFreezeMinutes) * 60) {
        strcpy(reply, "Err - combined freeze exceeds seven days");
        return;
      }
      _candidate.freeze_seconds.set(seconds);
    }
  } else if (setTraffic) {
    if (traffic.select(_state.traffic).get() == trafficLimit) {
      strcpy(reply, "OK");
      return;
    }
    traffic.set(_candidate.traffic, trafficLimit);
  } else if (setAirtimeShare) {
    if (airtimeShare() == airtimeShareValue) {
      strcpy(reply, "OK");
      return;
    }
    _candidate.airtime_share = static_cast<uint8_t>(airtimeShareValue);
  } else if (savemesh::matchCommand(command, "delete", &arg)) {
    int index = find(arg);
    if (index < 0) {
      strcpy(reply, index == -2 ? "Err - ID ambiguous" : "Err - unknown ID");
      return;
    }
    changed = &_candidate.rules[index];
    if (changed->deleted) {
      strcpy(reply, "OK - already deleted");
      return;
    }
    if (!node.matches(changed->origin)) {
      strcpy(reply, "Err - delete on the originating repeater");
      return;
    }
    changed->deleted = 1;
  } else if (savemesh::matchCommand(command, "mode", &arg)) {
    if (savemesh::matchesValue(arg, "restricted")) _candidate.mode = LegacyRestricted;
    else if (savemesh::matchesValue(arg, "protected")) _candidate.mode = Protected;
    else if (savemesh::matchesValue(arg, "locked")) _candidate.mode = Locked;
    else if (savemesh::matchesValue(arg, "normal") || savemesh::matchesValue(arg, "open")) _candidate.mode = Normal;
    else {
      strcpy(reply, "Err - use normal, protected, locked or restricted");
      return;
    }
    if (_candidate.mode == _state.mode) {
      strcpy(reply, "OK");
      return;
    }
  } else if (savemesh::matchCommand(command, "rate", &arg)) {
    uint16_t limit;
    if (!savemesh::parseUnsigned(arg, &limit) || limit > 600) {
      strcpy(reply, "Err - expected 0..600 packets per minute");
      return;
    }
    if (limit == unknownRate()) {
      strcpy(reply, "OK");
      return;
    }
    _candidate.unknown_rate[0] = limit & 0xFF;
    _candidate.unknown_rate[1] = limit >> 8;
  } else if (savemesh::matchCommand(command, "add", &arg)) {
    const size_t slot = reserveRuleSlot(_candidate);
    if (slot == Capacity) {
      strcpy(reply, "Err - rule storage full");
      return;
    }
    const char* subject;
    const char* value;
    changed = &_candidate.rules[slot];
    *changed = Rule{};
    if (savemesh::matchCommand(arg, "filter", &subject)) {
      changed->kind = Filter;
      if (savemesh::matchCommand(subject, "1byte", &value)) changed->subject = OneByte;
      else if (savemesh::matchCommand(subject, "data", &value)) changed->subject = Data;
      else if (savemesh::matchCommand(subject, "public", &value)) changed->subject = Public;
      else {
        strcpy(reply, "Err - invalid filter");
        return;
      }
      const char* scope;
      if (savemesh::matchCommand(value, "on", &scope)) changed->value = 1;
      else if (!savemesh::matchCommand(value, "off", &scope)) {
        strcpy(reply, "Err - use on or off");
        return;
      }
      if (const char* error = parseScope(scope, changed->scope)) {
        strcpy(reply, error);
        return;
      }
    } else {
      if (savemesh::matchCommand(arg, "allow", &subject)) changed->kind = Allow;
      else if (savemesh::matchCommand(arg, "deny", &subject)) changed->kind = Deny;
      else {
        strcpy(reply, "Err - invalid rule kind");
        return;
      }
      if (savemesh::matchCommand(subject, "client", &value)) changed->subject = Client;
      else if (savemesh::matchCommand(subject, "repeater", &value)) changed->subject = Repeater;
      else {
        strcpy(reply, "Err - invalid subject");
        return;
      }
      if (!decodeKey(value, changed->subject_key)) {
        strcpy(reply, "Err - expected full public key");
        return;
      }
      if (const char* error = parseScope(value + PUB_KEY_SIZE * 2, changed->scope)) {
        strcpy(reply, error);
        return;
      }
    }
    rng.random(changed->id, IdSize);
    for (size_t i = 0; i < _state.count; i++) {
      if (memcmp(changed->id, _state.rules[i].id, IdSize) == 0) {
        strcpy(reply, "Err - ID collision, retry");
        return;
      }
    }
  } else {
    strcpy(reply, "Err - use rules count/list/show/add/delete/status/mode/rate/traffic/airtime");
    return;
  }

  if (changed) {
    if (changed->scope != Local && !can_publish) {
      strcpy(reply, "Err - admin permission required for shared rules");
      return;
    }
    if (changed->scope != Local && !publisherAllowed(static_cast<Scope>(changed->scope), node.pub_key, node)) {
      strcpy(reply, "Err - local issuer has no publishing authority for this scope");
      return;
    }
    memcpy(changed->issuer, issuer ? issuer->pub_key : node.pub_key, PUB_KEY_SIZE);
    memcpy(changed->origin, node.pub_key, PUB_KEY_SIZE);
    encodeRevision(changed->revision, revision + 1);
    uint8_t signed_bytes[SignedSize];
    signableBytes(_candidate, *changed, signed_bytes);
    node.sign(changed->signature, signed_bytes, sizeof(signed_bytes));
  }
  if (!commit()) {
    strcpy(reply, "Err - rule storage write failed");
    return;
  }
  if (setFreeze) restartFreezeTimer(uptimeMs);
  sync_requested = changed && changed->scope != Local;
  if (changed && !changed->deleted) {
    strcpy(reply, "OK ");
    mesh::Utils::toHex(reply + 3, changed->id, IdSize);
  } else {
    strcpy(reply, "OK");
  }
}
