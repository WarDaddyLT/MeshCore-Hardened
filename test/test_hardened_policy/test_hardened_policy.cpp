#include <gtest/gtest.h>
#include "PolicyPeerSession.h"
#include "ReceiveWork.h"
#include "RuleStore.h"
#include <helpers/AuthenticatedPublicDelivery.h>
#include <helpers/ProtectedGatewayStore.h>
#include <helpers/AuthenticatedPublicSession.h>

namespace {
class TestRandom : public mesh::RNG {
  uint8_t value = 0;
public:
  void random(uint8_t* dest, size_t size) override {
    const uint8_t next = ++value;
    for (size_t i = 0; i < size; ++i) dest[i] = next + i;
  }
};

std::string command(RuleStore& store, const mesh::LocalIdentity& node, TestRandom& rng,
                    const std::string& commandText, bool admin = true) {
  char reply[150]{};
  bool sync = false;
  store.handleCommand(commandText.c_str(), reply, node, nullptr, 0, rng, admin, admin, sync);
  return reply;
}

struct PolicyPair {
  TestRandom rng;
  mesh::LocalIdentity source{&rng};
  mesh::LocalIdentity receiver{&rng};
  MockFS sourceFs, receiverFs;
  RuleStore origin, target;

  void provision() {
    origin.begin(&sourceFs, source);
    target.begin(&receiverFs, receiver);
    for (auto* store : {&origin, &target}) {
      ASSERT_TRUE(store->setScope(RuleStore::Global, "fleet"));
      ASSERT_TRUE(store->setScope(RuleStore::Region, "north"));
      ASSERT_TRUE(store->setScope(RuleStore::Subnet, "bench"));
      EXPECT_FALSE(store->transitAllowed());
    }
    ASSERT_TRUE(origin.setTrustedPeer(receiver.pub_key, true, source));
    ASSERT_TRUE(target.setTrustedPeer(source.pub_key, true, receiver));
    ASSERT_TRUE(origin.setPublisher(RuleStore::Subnet, source.pub_key, true));
    ASSERT_TRUE(target.setPublisher(RuleStore::Subnet, source.pub_key, true));
    ASSERT_TRUE(target.setPublisher(RuleStore::Global, source.pub_key, true));
    ASSERT_TRUE(target.setPublisher(RuleStore::Region, source.pub_key, true));
    ASSERT_TRUE(origin.commitOnboarding(origin.revision(), source));
  }
};
}

TEST(HardenedPolicy, PublicPilotPreservesAuthorProofAndAuthenticatesDirectedHandoff) {
  namespace pilot = mesh::authenticated_public;
  TestRandom rng;
  mesh::LocalIdentity client(&rng), ingress(&rng), relay(&rng);
  uint8_t scope[pilot::ScopeSize] = {1, 2, 3};
  uint8_t key[pilot::LinkKeySize] = {4, 5, 6};
  uint8_t group[pilot::MaxGroupBodySize] = {pilot::PublicHash};
  uint8_t ingressBytes[pilot::MaxFrameSize]{};
  uint8_t handoffBytes[pilot::MaxFrameSize]{};
  const uint8_t path[] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80};

  const auto ingressLength = pilot::writeIngress(ingressBytes, sizeof ingressBytes, scope,
      client, ingress, 9, 15, group, sizeof group);
  ASSERT_EQ(ingressLength, 222u);
  pilot::FrameView original;
  ASSERT_TRUE(original.parse(ingressBytes, ingressLength));
  EXPECT_EQ(original.stage(), pilot::Stage::Ingress);
  EXPECT_EQ(original.authorReference(), 9u);
  EXPECT_EQ(original.authorCounter(), 15u);
  EXPECT_TRUE(pilot::verifyAuthor(original, scope, client, ingress));
  EXPECT_FALSE(pilot::verifyAuthor(original, scope, client, relay));
  EXPECT_FALSE(pilot::verifyLink(original, scope, ingress, relay, key));

  const auto length = pilot::writeHandoff(handoffBytes, sizeof handoffBytes, original, path,
      4, scope, ingress, relay, key, 7, 12);
  ASSERT_EQ(length, 254u);
  pilot::FrameView handoff;
  ASSERT_TRUE(handoff.parse(handoffBytes, length));
  EXPECT_EQ(handoff.stage(), pilot::Stage::Handoff);
  EXPECT_EQ(handoff.pathEntries(), 4u);
  EXPECT_EQ(handoff.linkReference(), 7u);
  EXPECT_EQ(handoff.linkSequence(), 12u);
  EXPECT_EQ(memcmp(original.signature(), handoff.signature(), SIGNATURE_SIZE), 0);
  EXPECT_TRUE(pilot::verifyAuthor(handoff, scope, client, ingress));
  EXPECT_TRUE(pilot::verifyLink(handoff, scope, ingress, relay, key));
  EXPECT_FALSE(pilot::verifyLink(handoff, scope, relay, ingress, key));
  EXPECT_FALSE(handoff.parse(handoffBytes, length - 1));
  EXPECT_EQ(pilot::writeHandoff(handoffBytes, sizeof handoffBytes, original, path,
      5, scope, ingress, relay, key, 7, 12), 0u);
}

TEST(HardenedPolicy, PublicPilotPeersAgreeOnDirectionalSessions) {
  namespace pilot = mesh::authenticated_public;
  TestRandom rng;
  mesh::LocalIdentity r1(&rng), r2(&rng);
  pilot::Session initiator, responder;
  uint8_t scope[pilot::ScopeSize] = {1};
  uint8_t first[pilot::TokenSize] = {1, 0, 0, 0, 1};
  uint8_t second[pilot::TokenSize] = {2, 0, 0, 0, 1};
  uint8_t challenge[pilot::SetupSize], response[pilot::SetupSize], confirm[pilot::SetupSize];
  ASSERT_EQ(initiator.begin(challenge, scope, r1, r2, first, 1), pilot::SetupSize);
  ASSERT_EQ(responder.receive(response, challenge, sizeof challenge, scope, r2, r1, second, 2), pilot::SetupSize);
  ASSERT_EQ(initiator.receive(confirm, response, sizeof response, scope, r1, r2, nullptr, 3), pilot::SetupSize);
  EXPECT_FALSE(initiator.active());
  initiator.queued(true, 4);
  EXPECT_EQ(responder.receive(response, confirm, sizeof confirm, scope, r2, r1, nullptr, 5), 0u);
  ASSERT_TRUE(initiator.active());
  ASSERT_TRUE(responder.active());
  EXPECT_EQ(initiator.txRef(), responder.rxRef());
  EXPECT_EQ(initiator.rxRef(), responder.txRef());
  EXPECT_EQ(memcmp(initiator.txKey(), responder.rxKey(), pilot::LinkKeySize), 0);
  EXPECT_NE(memcmp(initiator.txKey(), initiator.rxKey(), pilot::LinkKeySize), 0);
  EXPECT_TRUE(responder.canReceive(1));
  responder.received(1);
  EXPECT_FALSE(responder.canReceive(1));
}

TEST(HardenedPolicy, PilotRecipientRequiresBothProofsAndTheLocalChannel) {
  namespace pilot = mesh::authenticated_public;
  TestRandom rng;
  mesh::LocalIdentity author(&rng), ingress(&rng), relay(&rng), receiver(&rng);
  pilot::Session sender, recipient;
  uint8_t scope[pilot::ScopeSize] = {1};
  uint8_t first[pilot::TokenSize] = {1, 0, 0, 0, 1};
  uint8_t second[pilot::TokenSize] = {2, 0, 0, 0, 1};
  uint8_t a[pilot::MaxFrameSize], b[pilot::MaxFrameSize], c[pilot::SetupSize];
  ASSERT_EQ(sender.begin(a, scope, relay, receiver, first, 1), pilot::SetupSize);
  ASSERT_EQ(recipient.receive(b, a, pilot::SetupSize, scope, receiver, relay, second, 2), pilot::SetupSize);
  ASSERT_EQ(sender.receive(c, b, pilot::SetupSize, scope, relay, receiver, nullptr, 3), pilot::SetupSize);
  sender.queued(true, 4);
  EXPECT_EQ(recipient.receive(b, c, sizeof c, scope, receiver, relay, nullptr, 5), 0u);
  ASSERT_TRUE(recipient.active());

  uint8_t channel[PUB_KEY_SIZE] = {2};
  uint8_t wrongChannel[PUB_KEY_SIZE] = {3};
  const uint8_t text[] = {1, 2, 3, 4, TXT_TYPE_PLAIN, 'h', 'i'};
  uint8_t body[pilot::MaxGroupBodySize] = {pilot::PublicHash};
  const auto groupLength = 1 + mesh::Utils::encryptThenMAC(channel, body + 1, text, sizeof text);
  pilot::FrameView original, delivery;
  ASSERT_TRUE(original.parse(a, pilot::writeIngress(a, sizeof a, scope, author, ingress, 8, 21, body, groupLength)));
  ASSERT_TRUE(delivery.parse(b, pilot::writeHandoff(b, sizeof b, original, receiver.pub_key, 1, scope,
                                                 relay, receiver, sender.txKey(), sender.txRef(), 1)));
  uint8_t plaintext[16]{};
  uint32_t last = 0;
  auto open = [&](const mesh::Identity& expectedRelay, const mesh::Identity& expectedAuthor,
                  const uint8_t (&key)[PUB_KEY_SIZE]) {
    return pilot::openDelivery(delivery, scope, receiver, expectedRelay, expectedAuthor, ingress, 8,
                               key, recipient, last, plaintext, sizeof plaintext);
  };
  EXPECT_EQ(open(ingress, author, channel), 0u);
  EXPECT_EQ(open(relay, ingress, channel), 0u);
  EXPECT_EQ(open(relay, author, wrongChannel), 0u);
  EXPECT_EQ(last, 0u);
  EXPECT_TRUE(recipient.canReceive(1));
  EXPECT_EQ(open(relay, author, channel), sizeof plaintext);
  EXPECT_EQ(memcmp(plaintext, text, sizeof text), 0);
  EXPECT_EQ(last, 21u);
  EXPECT_EQ(open(relay, author, channel), 0u);
}

TEST(HardenedPolicy, ReclaimsOnlyInactiveSlotBeforeStaging) {
  TestRandom rng;
  mesh::LocalIdentity local(&rng);
  MockFS fs;
  RuleStore store;
  store.begin(&fs, local);
  ASSERT_EQ(command(store, local, rng, "rate 1"), "OK");
  ASSERT_EQ(command(store, local, rng, "rate 2"), "OK");
  ASSERT_TRUE(fs.exists("/hardened_rules_a"));
  ASSERT_TRUE(fs.exists("/hardened_rules_b"));
  const auto revision = store.revision();

  fs.fail_writes = true;
  EXPECT_EQ(command(store, local, rng, "rate 3"), "Err - rule storage write failed");
  EXPECT_FALSE(fs.exists("/hardened_rules_a"));
  EXPECT_FALSE(fs.exists("/hardened_rules_a_rev"));
  EXPECT_TRUE(fs.exists("/hardened_rules_b"));
  EXPECT_TRUE(fs.exists("/hardened_rules_b_rev"));
  EXPECT_EQ(store.revision(), revision);

  fs.fail_writes = false;
  RuleStore reboot;
  reboot.begin(&fs, local);
  EXPECT_TRUE(reboot.transitAllowed());
  EXPECT_EQ(reboot.unknownRate(), 2);
  EXPECT_EQ(reboot.revision(), revision);
  EXPECT_EQ(command(reboot, local, rng, "rate 3"), "OK");
  EXPECT_EQ(reboot.revision(), revision + 1);
}

TEST(HardenedPolicy, AdminPermissionAndDenyPrecedenceAcrossModes) {
  TestRandom rng;
  mesh::LocalIdentity local(&rng), client(&rng);
  MockFS fs;
  RuleStore store;
  store.begin(&fs, local);
  char key[PUB_KEY_SIZE * 2 + 1];
  mesh::Utils::toHex(key, client.pub_key, PUB_KEY_SIZE);
  const auto allow = std::string("add allow client ") + key;
  const auto deny = std::string("add deny client ") + key;

  EXPECT_EQ(store.mode(), RuleStore::Normal);
  EXPECT_EQ(command(store, local, rng, allow, false), "Err - write permission required");
  ASSERT_EQ(command(store, local, rng, allow).substr(0, 3), "OK ");
  EXPECT_EQ(store.decide(RuleStore::Client, client.pub_key), RuleStore::Allowed);
  ASSERT_EQ(command(store, local, rng, deny).substr(0, 3), "OK ");
  for (auto mode : {"protected", "locked", "normal"}) {
    ASSERT_EQ(command(store, local, rng, std::string("mode ") + mode), "OK");
    EXPECT_EQ(store.decide(RuleStore::Client, client.pub_key), RuleStore::Denied);
    EXPECT_EQ(store.decide(RuleStore::Repeater, client.pub_key), RuleStore::Denied);
  }
}

TEST(HardenedPolicy, LocalHopTrustRequiresLocalGrantAndHonorsSharedDeny) {
  PolicyPair pair;
  ASSERT_NO_FATAL_FAILURE(pair.provision());
  mesh::LocalIdentity relay(&pair.rng);
  char key[PUB_KEY_SIZE * 2 + 1];
  mesh::Utils::toHex(key, relay.pub_key, PUB_KEY_SIZE);
  auto apply = [&](const std::string& args) {
    return command(pair.origin, pair.source, pair.rng, args);
  };
  std::string grant = std::string("add allow repeater ") + key;
  ASSERT_EQ("OK ", apply(grant + " global:fleet").substr(0, 3));
  EXPECT_EQ(RuleStore::Allowed, pair.origin.decide(RuleStore::Repeater, relay.pub_key));
  EXPECT_EQ(RuleStore::Unknown, pair.origin.localTrust(RuleStore::Repeater, relay.pub_key));
  EXPECT_EQ("End", apply("list repeater"));
  ASSERT_EQ("OK ", apply(grant + " local").substr(0, 3));
  EXPECT_EQ(RuleStore::Allowed, pair.origin.localTrust(RuleStore::Repeater, relay.pub_key));
  EXPECT_NE("End", apply("list repeater"));
  ASSERT_EQ("OK ", apply(std::string("add deny client ") + key + " global:fleet").substr(0, 3));
  EXPECT_EQ(RuleStore::Denied, pair.origin.localTrust(RuleStore::Repeater, relay.pub_key));
  EXPECT_EQ("End", apply("list repeater"));
  EXPECT_EQ(RuleStore::Denied, pair.target.localTrust(RuleStore::Repeater, relay.pub_key));
}

TEST(HardenedPolicy, SignedCheckpointKeepsDeletedRuleGoneAfterRestart) {
  PolicyPair pair;
  ASSERT_NO_FATAL_FAILURE(pair.provision());
  const auto reply = command(pair.origin, pair.source, pair.rng, "add filter public on global:fleet");
  ASSERT_EQ(reply.substr(0, 3), "OK ");
  auto old = *pair.origin.exportRule(0);
  ASSERT_EQ(pair.target.mergeRule(old, pair.source.pub_key, pair.receiver), RuleStore::Changed);
  ASSERT_EQ(command(pair.origin, pair.source, pair.rng, "delete " + reply.substr(3)), "OK");
  RuleStore::Checkpoint checkpoint{};
  RuleStore::Rule records[RuleStore::Capacity]{};
  ASSERT_TRUE(pair.origin.makeCheckpoint(RuleStore::Global, pair.source, checkpoint, records));
  ASSERT_EQ(checkpoint.count, 0);
  ASSERT_EQ(pair.target.installCheckpoint(checkpoint, records, 0, pair.receiver), RuleStore::Changed);
  EXPECT_FALSE(pair.target.filterEnabled(RuleStore::Public));
  RuleStore reboot;
  reboot.begin(&pair.receiverFs, pair.receiver);
  EXPECT_EQ(reboot.mergeRule(old, pair.source.pub_key, pair.receiver), RuleStore::Current);
  EXPECT_FALSE(reboot.filterEnabled(RuleStore::Public));
}

TEST(HardenedPolicy, PeerSnapshotAndRevocationKeepTransitHeld) {
  PolicyPair pair;
  ASSERT_NO_FATAL_FAILURE(pair.provision());
  ASSERT_EQ(command(pair.origin, pair.source, pair.rng, "add filter data on global:fleet").substr(0, 3), "OK ");
  ASSERT_EQ(command(pair.origin, pair.source, pair.rng, "subnet mode protected"), "OK");
  RuleStore::PeerPolicy body{};
  RuleStore::PeerPolicyProof proof{};
  proof.request[0] = 7;
  ASSERT_TRUE(pair.origin.exportPeerPolicy(body, proof, pair.source, pair.receiver.pub_key));
  EXPECT_FALSE(pair.target.verifyPeerPolicyProof(proof, pair.source.pub_key, pair.source));
  auto tampered = body;
  tampered.rules[0].value ^= 1;
  EXPECT_FALSE(pair.target.stagePeerPolicy(tampered, proof, pair.source.pub_key, pair.receiver));
  pair.receiverFs.fail_writes = true;
  EXPECT_FALSE(pair.target.stagePeerPolicy(body, proof, pair.source.pub_key, pair.receiver));
  EXPECT_FALSE(pair.target.transitAllowed());
  pair.receiverFs.fail_writes = false;
  pair.receiverFs.fail_rename = true;
  EXPECT_FALSE(pair.target.stagePeerPolicy(body, proof, pair.source.pub_key, pair.receiver));
  EXPECT_FALSE(pair.target.transitAllowed());
  pair.receiverFs.fail_rename = false;
  ASSERT_TRUE(pair.target.stagePeerPolicy(body, proof, pair.source.pub_key, pair.receiver));
  EXPECT_FALSE(pair.target.transitAllowed());
  EXPECT_EQ(pair.target.mode(), RuleStore::Protected);
  RuleStore reboot;
  reboot.begin(&pair.receiverFs, pair.receiver);
  EXPECT_TRUE(reboot.peerPolicyStaged());
  ASSERT_TRUE(reboot.setTrustedPeer(pair.source.pub_key, false, pair.receiver));
  EXPECT_FALSE(reboot.commitOnboarding(reboot.revision(), pair.receiver));
  EXPECT_FALSE(reboot.transitAllowed());
  ASSERT_TRUE(reboot.startOnboarding());
  EXPECT_FALSE(reboot.commitOnboarding(reboot.revision() - 1, pair.receiver));
  ASSERT_TRUE(reboot.commitOnboarding(reboot.revision(), pair.receiver));
  EXPECT_TRUE(reboot.transitAllowed());
}

TEST(HardenedPolicy, SubnetScopeAndLocalModePrecedence) {
  PolicyPair pair;
  ASSERT_NO_FATAL_FAILURE(pair.provision());
  ASSERT_EQ(command(pair.origin, pair.source, pair.rng, "subnet mode locked"), "OK");
  const auto locked = pair.origin.subnetModeRecord();
  auto altered = locked;
  altered.mode = RuleStore::Normal;
  EXPECT_EQ(pair.target.mergeSubnetMode(altered, pair.receiver), RuleStore::Rejected);
  EXPECT_EQ(pair.target.mergeSubnetMode(locked, pair.receiver), RuleStore::Changed);
  ASSERT_EQ(command(pair.target, pair.receiver, pair.rng, "mode protected"), "OK");
  ASSERT_EQ(command(pair.origin, pair.source, pair.rng, "subnet mode normal"), "OK");
  ASSERT_EQ(pair.target.mergeSubnetMode(pair.origin.subnetModeRecord(), pair.receiver), RuleStore::Changed);
  EXPECT_EQ(pair.target.mergeSubnetMode(locked, pair.receiver), RuleStore::Current);
  EXPECT_EQ(pair.target.mode(), RuleStore::Protected);
  MockFS outsideFs;
  RuleStore outside;
  outside.begin(&outsideFs, pair.receiver);
  ASSERT_TRUE(outside.setScope(RuleStore::Subnet, "different"));
  ASSERT_TRUE(outside.setPublisher(RuleStore::Subnet, pair.source.pub_key, true));
  EXPECT_EQ(outside.mergeSubnetMode(locked, pair.receiver), RuleStore::Rejected);
  EXPECT_EQ(outside.mode(), RuleStore::Normal);
}

TEST(HardenedPolicy, PeerProofRequiresCorrectScopeAndFreshConfirmation) {
  TestRandom rng;
  mesh::LocalIdentity alice(&rng), bob(&rng);
  PolicyPeerSession a, b;
  PolicyPeerSession::Frame challenge{}, response{}, confirm{};
  uint8_t first[PolicyPeerSession::NonceSize]{1};
  uint8_t second[PolicyPeerSession::NonceSize]{2};
  uint8_t configured[CIPHER_KEY_SIZE]{3};
  uint8_t different[CIPHER_KEY_SIZE]{4};

  ASSERT_TRUE(a.start(bob.pub_key, PolicyPeerSession::Context::Subnet, first, 10));
  ASSERT_TRUE(a.prepare(challenge, "bench", configured, alice));
  a.markHandshakeSent(10);
  EXPECT_FALSE(b.accept(challenge, "outside", configured, bob, 11));
  EXPECT_FALSE(b.accept(challenge, "bench", different, bob, 11));
  ASSERT_TRUE(b.accept(challenge, "bench", configured, bob, 11));
  b.setResponseNonce(second);
  ASSERT_TRUE(b.prepare(response, "bench", configured, bob));
  b.markHandshakeSent(12);
  ASSERT_TRUE(a.accept(response, "bench", configured, alice, 13));
  ASSERT_TRUE(a.prepare(confirm, "bench", configured, alice));
  a.markHandshakeSent(14);
  EXPECT_FALSE(b.active());
  ASSERT_TRUE(b.accept(confirm, "bench", configured, bob, 15));
  EXPECT_TRUE(b.active());
  EXPECT_EQ(memcmp(a.transmitKey(), b.receiveKey(), CIPHER_KEY_SIZE), 0);
  EXPECT_NE(memcmp(a.transmitKey(), a.receiveKey(), CIPHER_KEY_SIZE), 0);
  EXPECT_FALSE(b.accept(confirm, "bench", configured, bob, 16));
  b.markReceived(1);
  EXPECT_FALSE(b.canReceiveSequence(1));
  b.expire(3600016);
  EXPECT_TRUE(b.free());
}

TEST(HardenedPolicy, ProtectedProbationFollowsTheSeventyTwoHourRamp) {
  probation::Snapshot saved{};
  saved.entries[0].key[0] = 1;
  saved.entries[0].subject = RuleStore::Client;
  const uint8_t* key = saved.entries[0].key;
  const auto unknown = [](const uint8_t*, uint8_t) { return false; };
  constexpr uint32_t wall = 1767225600;
  constexpr unsigned expected[] = {0, 2, 4, 6};
  for (unsigned day = 0; day < 4; ++day) {
    probation::Ledger ledger;
    ledger.begin(saved);
    const uint64_t uptime = uint64_t(day) * 86400000;
    unsigned forwarded = 0;
    for (unsigned i = 0; i < probation::PerKeyPerMinute; ++i) {
      const uint32_t stamp = wall + i;
      forwarded += ledger.admit(key, RuleStore::Client, stamp, stamp, uptime, true, unknown);
    }
    EXPECT_EQ(forwarded, expected[day]) << "day " << day;
    EXPECT_FALSE(ledger.admit(key, RuleStore::Client, wall, wall, uptime, true, unknown));
  }
}

TEST(HardenedPolicy, AirtimeAndCategoryBudgetsLeaveIndependentCapacity) {
  forward_traffic::Policy policy{};
  policy.categories[forward_traffic::GroupText].set(1);
  forward_traffic::Budget packets;
  EXPECT_TRUE(packets.admit(PAYLOAD_TYPE_GRP_TXT, policy, 0, 100));
  EXPECT_FALSE(packets.admit(PAYLOAD_TYPE_GRP_TXT, policy, 0, 100));
  EXPECT_TRUE(packets.admit(PAYLOAD_TYPE_TXT_MSG, policy, 0, 100));
  EXPECT_TRUE(packets.admit(PAYLOAD_TYPE_GRP_TXT, policy, 0, 60100));

  forward_traffic::AirtimeBudget airtime;
  EXPECT_TRUE(airtime.admit(100, 80, 100, 100));
  EXPECT_TRUE(airtime.admit(100, 80, 100, 100));
  EXPECT_FALSE(airtime.admit(100, 80, 100, 100));
  EXPECT_TRUE(airtime.admit(500, 80, 100, 100));
}

TEST(HardenedPolicy, ReceiveChecksRejectIncompleteFramesBeforeCryptoWork) {
  mesh::Packet packet;
  packet.header = PAYLOAD_TYPE_GRP_TXT << PH_TYPE_SHIFT;
  packet.payload_len = 1 + CIPHER_MAC_SIZE + CIPHER_BLOCK_SIZE - 1;
  EXPECT_FALSE(receive_work::validFrame(packet));
  ++packet.payload_len;
  EXPECT_TRUE(receive_work::validFrame(packet));
  packet.header = PAYLOAD_TYPE_ADVERT << PH_TYPE_SHIFT;
  packet.payload_len = PUB_KEY_SIZE + sizeof(uint32_t) + SIGNATURE_SIZE - 1;
  EXPECT_FALSE(receive_work::validFrame(packet));
  ++packet.payload_len;
  EXPECT_TRUE(receive_work::validFrame(packet));

  receive_work::Budget work(500, 2);
  EXPECT_TRUE(work.admit(100));
  EXPECT_TRUE(work.admit(100));
  EXPECT_FALSE(work.admit(599));
  EXPECT_TRUE(work.admit(600));
}

TEST(HardenedPolicy, ReadOnlyRuleCommandsNeverChangePersistentState) {
  TestRandom rng;
  mesh::LocalIdentity node(&rng), client(&rng);
  MockFS fs;
  RuleStore store;
  store.begin(&fs, node);
  char key[PUB_KEY_SIZE * 2 + 1];
  mesh::Utils::toHex(key, client.pub_key, PUB_KEY_SIZE);
  auto rule = command(store, node, rng, std::string("add allow client ") + key);
  ASSERT_EQ("OK ", rule.substr(0, 3));
  const std::string writes[] = {"mode normal", "mode protected", "mode locked", "rate 1",
                                "freeze start 2", "delete " + rule.substr(3),
                                std::string("add deny client ") + key};
  for (auto mode : {"normal", "protected", "locked"}) {
    ASSERT_EQ("OK", command(store, node, rng, std::string("mode ") + mode));
    const auto files = fs.files;
    const auto revision = store.revision();
    EXPECT_EQ(0u, command(store, node, rng, "status", false).find("rev="));
    for (const auto& write : writes) {
      EXPECT_EQ("Err - write permission required", command(store, node, rng, write, false));
      EXPECT_EQ(revision, store.revision());
      EXPECT_EQ(RuleStore::Allowed, store.decide(RuleStore::Client, client.pub_key));
      EXPECT_TRUE(files == fs.files);
    }
  }
}

TEST(HardenedPolicy, BoundedWorkAndIndependentRecoveryAcrossMillisWrap) {
  constexpr uint32_t start = UINT32_MAX - 100;
  receive_work::Budget adverts(250, 4);
  forward_traffic::Budget packets;
  forward_traffic::Policy policy{};
  policy.categories[forward_traffic::GroupText].set(4);
  forward_traffic::AirtimeBudget group, management;
  mesh::Packet incomplete;
  incomplete.header = PAYLOAD_TYPE_ADVERT << PH_TYPE_SHIFT;
  incomplete.payload_len = 1;
  for (unsigned i = 0; i < 10000; ++i) {
    ASSERT_FALSE(receive_work::validFrame(incomplete));
    ASSERT_EQ(i < 4, adverts.admit(start));
    ASSERT_EQ(i < 4, packets.admit(PAYLOAD_TYPE_GRP_TXT, policy, 0, start));
    ASSERT_EQ(i < 2, group.admit(start, 100, 100, 100));
  }
  EXPECT_EQ(4u, adverts.attempts);
  EXPECT_EQ(9996u, adverts.drops);
  EXPECT_TRUE(packets.admit(PAYLOAD_TYPE_REQ, policy, 0, start));
  EXPECT_TRUE(management.admit(start, 100, 100, 100));
  EXPECT_FALSE(adverts.admit(start + 249u));
  EXPECT_TRUE(adverts.admit(start + 250u));
  EXPECT_FALSE(group.admit(start + 999u, 100, 100, 100));
  EXPECT_TRUE(group.admit(start + 1000u, 100, 100, 100));
  EXPECT_FALSE(packets.admit(PAYLOAD_TYPE_GRP_TXT, policy, 0, start + 59999u));
  EXPECT_TRUE(packets.admit(PAYLOAD_TYPE_GRP_TXT, policy, 0, start + 60000u));
}

TEST(ProtectedGateway, IndependentVectorAndDestinationBinding) {
  namespace gw = mesh::protected_gateway;
  class Seed : public mesh::RNG {
  public:
    void random(uint8_t* output, size_t count) override {
      for (size_t i = 0; i < count; ++i) output[i] = i;
    }
  } seed;
  mesh::LocalIdentity author(&seed);
  mesh::Identity gateway("29acbae141bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd7");
  uint8_t generation[16], scope[16], payload[19], expected[94], actual[gw::MaxWire];
  ASSERT_TRUE(gw::decodeHex("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf", generation, sizeof generation));
  ASSERT_TRUE(gw::decodeHex("997132bea4e4292b5e57a1e47abd9f69", scope, sizeof scope));
  ASSERT_TRUE(gw::decodeHex("112a86ea8e52ee6a7481f9e218ad956e9e1c77", payload, sizeof payload));
  ASSERT_TRUE(gw::decodeHex(
      "564081219ce34301000000112a86ea8e52ee6a7481f9e218ad956e9e1c77"
      "a46fc0fecdc5fff87832a5a71bdbe64d4850a26de0ccbc41164a96d416bf734164"
      "c2508b030b24f2161c13b3d6139d138811b446b3753237c400c6688d78b201",
      expected, sizeof expected));
  uint8_t publicPsk[32]{};
  ASSERT_TRUE(gw::decodeHex("8b3387e9c5cdea6ac9e5edbaa115cd72", publicPsk, 16));
  uint8_t plaintext[] = {0, 0xf1, 0x53, 0x65, 0, 'T', 'e', 's', 't', ':', ' ', 'h', 'i'};
  uint8_t stock[19]{0x11};
  ASSERT_EQ(18, mesh::Utils::encryptThenMAC(publicPsk, stock + 1, plaintext, sizeof plaintext));
  ASSERT_EQ(0, memcmp(stock, payload, sizeof stock));
  ASSERT_EQ(sizeof expected, gw::encode(actual, sizeof actual, author, gateway,
                                       generation, scope, gw::ScopedHeader, 1, stock, sizeof stock));
  EXPECT_EQ(0, memcmp(expected, actual, sizeof expected));
  gw::FrameView frame;
  ASSERT_TRUE(frame.parse(actual, sizeof expected));
  EXPECT_TRUE(gw::verify(frame, author, gateway, generation, scope, gw::ScopedHeader));
  mesh::Packet exported;
  ASSERT_TRUE(gw::prepareExport(exported, frame, gw::ScopedHeader, 2));
  gw::appendExportHop(exported, gateway);
  // Independently calculate the transport code from the stock payload.
  SHA256 transport;
  transport.resetHMAC(scope, sizeof scope);
  const uint8_t type = PAYLOAD_TYPE_GRP_TXT;
  transport.update(&type, 1);
  transport.update(exported.payload, exported.payload_len);
  transport.finalizeHMAC(scope, sizeof scope, exported.transport_codes, 2);
  uint8_t serialized[27], expectedExport[27], hash[MAX_HASH_SIZE], expectedHash[MAX_HASH_SIZE];
  ASSERT_TRUE(gw::decodeHex("1428ef00004129ac112a86ea8e52ee6a7481f9e218ad956e9e1c77",
                            expectedExport, sizeof expectedExport));
  ASSERT_EQ(sizeof serialized, exported.writeTo(serialized));
  EXPECT_EQ(0, memcmp(serialized, expectedExport, sizeof serialized));
  exported.calculatePacketHash(hash);
  ASSERT_TRUE(gw::decodeHex("ca2f436b42457960", expectedHash, sizeof expectedHash));
  EXPECT_EQ(0, memcmp(hash, expectedHash, sizeof hash));
  EXPECT_FALSE(gw::verify(frame, author, author, generation, scope, gw::ScopedHeader));
  EXPECT_FALSE(gw::verify(frame, gateway, gateway, generation, scope, gw::ScopedHeader));
  EXPECT_FALSE(gw::verify(frame, author, gateway, generation, scope, gw::UnscopedHeader));
  scope[0] ^= 1;
  EXPECT_FALSE(gw::verify(frame, author, gateway, generation, scope, gw::ScopedHeader));
  scope[0] ^= 1;
  actual[gw::PrefixSize] ^= 1;
  EXPECT_FALSE(gw::verify(frame, author, gateway, generation, scope, gw::ScopedHeader));
  EXPECT_FALSE(frame.parse(actual, sizeof expected - 1));
  EXPECT_FALSE(frame.parse(actual, sizeof expected + 1));
  actual[2] = 1;
  EXPECT_FALSE(frame.parse(actual, sizeof expected));

  uint8_t maxBody[gw::MaxBody]{42};
  memset(scope, 0, sizeof scope);
  ASSERT_EQ(gw::MaxWire, gw::encode(actual, sizeof actual, author, gateway,
                                  generation, scope, gw::UnscopedHeader, UINT32_MAX,
                                  maxBody, sizeof maxBody));
  ASSERT_TRUE(frame.parse(actual, sizeof actual));
  EXPECT_EQ(UINT32_MAX, frame.counter());
  EXPECT_TRUE(gw::verify(frame, author, gateway, generation, scope, gw::UnscopedHeader));
}

TEST(ProtectedGateway, PrivateUtf8SurvivesUnscopedExport) {
  namespace gw = mesh::protected_gateway;
  TestRandom rng;
  mesh::LocalIdentity author(&rng), gateway(&rng);
  uint8_t key[32]{}, generation[16], unscoped[16]{};
  rng.random(key, 16);
  rng.random(generation, sizeof generation);
  uint8_t plain[165]{42, 0, 0, 0, 0};
  const char prefix[] = u8"Wio: Žinutė";
  memcpy(plain + 5, prefix, sizeof prefix - 1);
  memset(plain + 5 + sizeof prefix - 1, 'x', sizeof plain - 5 - (sizeof prefix - 1));
  uint8_t body[gw::MaxBody];
  mesh::Utils::sha256(body, 1, key, sizeof key);
  ASSERT_EQ(sizeof body - 1, mesh::Utils::encryptThenMAC(key, body + 1, plain, sizeof plain));
  uint8_t wire[gw::MaxWire];
  ASSERT_EQ(sizeof wire, gw::encode(wire, sizeof wire, author, gateway,
                                   generation, unscoped, gw::UnscopedHeader, 33, body, sizeof body));
  gw::FrameView frame;
  ASSERT_TRUE(frame.parse(wire, sizeof wire));
  EXPECT_TRUE(gw::verify(frame, author, gateway, generation, unscoped, gw::UnscopedHeader));

  mesh::Packet out;
  ASSERT_TRUE(gw::prepareExport(out, frame, gw::UnscopedHeader, 3));
  gw::appendExportHop(out, gateway);
  EXPECT_EQ(1, out.getPathHashCount());
  EXPECT_EQ(3, out.getPathHashSize());
  EXPECT_FALSE(out.hasTransportCodes());
  EXPECT_EQ(0, memcmp(out.path, gateway.pub_key, 3));
  uint8_t decoded[176];
  ASSERT_EQ(sizeof decoded, mesh::Utils::MACThenDecrypt(key, decoded, out.payload + 1, out.payload_len - 1));
  EXPECT_EQ(0, memcmp(decoded, plain, sizeof plain));
  wire[3] ^= 0x80;  // A forged lookup reference cannot choose a different key.
  EXPECT_FALSE(gw::verify(frame, author, gateway, generation, unscoped, gw::UnscopedHeader));
  wire[1] |= 1;
  EXPECT_FALSE(frame.parse(wire, sizeof wire));
}

TEST(ProtectedGateway, BindingRequiresCurrentLocalClientAllow) {
  namespace gw = mesh::protected_gateway;
  TestRandom rng;
  mesh::LocalIdentity repeater(&rng), client(&rng);
  MockFS fs;
  RuleStore rules;
  rules.begin(&fs, repeater);
  char key[PUB_KEY_SIZE * 2 + 1];
  mesh::Utils::toHex(key, client.pub_key, PUB_KEY_SIZE);
  const auto allowCmd = std::string("add allow client ") + key + " local";
  const auto result = command(rules, repeater, rng, allowCmd);
  ASSERT_EQ("OK ", result.substr(0, 3));
  const auto id = result.substr(3);
  uint8_t binding[RuleStore::IdSize];
  ASSERT_TRUE(gw::decodeHex(id.c_str(), binding, sizeof binding));
  ASSERT_NE(nullptr, rules.activeLocalClientAllow(binding));
  EXPECT_EQ(RuleStore::Allowed, rules.decide(RuleStore::Client, client.pub_key));
  const auto deny = command(rules, repeater, rng, std::string("add deny client ") + key + " local");
  ASSERT_EQ("OK ", deny.substr(0, 3));
  EXPECT_NE(nullptr, rules.activeLocalClientAllow(binding));
  EXPECT_EQ(RuleStore::Denied, rules.decide(RuleStore::Client, client.pub_key));
  ASSERT_EQ("OK", command(rules, repeater, rng, "delete " + deny.substr(3)));
  ASSERT_EQ("OK", command(rules, repeater, rng, "delete " + id));
  RuleStore reboot;
  reboot.begin(&fs, repeater);
  EXPECT_EQ(nullptr, reboot.activeLocalClientAllow(binding));
  const auto replacement = command(reboot, repeater, rng, allowCmd);
  ASSERT_EQ("OK ", replacement.substr(0, 3));
  EXPECT_NE(id, replacement.substr(3));
  EXPECT_EQ(nullptr, reboot.activeLocalClientAllow(binding));
}

TEST(ProtectedGateway, DurableCounterAndInterruptedCommit) {
  namespace gw = mesh::protected_gateway;
  uint32_t reservedThrough = UINT32_MAX - 32;
  ASSERT_TRUE(gw::reserveCounterBlock(reservedThrough));
  EXPECT_EQ(UINT32_MAX, reservedThrough);
  EXPECT_FALSE(gw::reserveCounterBlock(reservedThrough));
  struct Counter { uint32_t high; };
  MockFS fs;
  TestRandom rng;
  mesh::LocalIdentity owner(&rng), other(&rng);
  gw::Store<Counter> store;
  store.begin(&fs, owner);
  ASSERT_TRUE(store.commit({32}, owner));
  ASSERT_TRUE(store.commit({64}, owner));
  gw::Store<Counter> rebooted;
  rebooted.begin(&fs, owner);
  ASSERT_TRUE(rebooted.healthy(owner));
  EXPECT_EQ(64u, rebooted.state().high);
  fs.fail_rename = true;
  EXPECT_FALSE(rebooted.commit({96}, owner));
  gw::Store<Counter> interrupted;
  interrupted.begin(&fs, owner);
  EXPECT_FALSE(interrupted.healthy(owner));
  fs.fail_rename = false;
  ASSERT_TRUE(interrupted.recover(owner, {0}));
  EXPECT_TRUE(interrupted.healthy(owner));
  fs.files["/gw.recover"] = "interrupted";
  rebooted.begin(&fs, owner);
  EXPECT_FALSE(rebooted.healthy(owner));
  ASSERT_TRUE(rebooted.recover(owner, {0}));
  EXPECT_FALSE(fs.exists("/gw.recover"));
  rebooted.begin(&fs, other);
  EXPECT_FALSE(rebooted.healthy(other));
}

int main(int argc, char** argv) {
  testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
