#include <gtest/gtest.h>
#include "HopAdmission.h"
#include "ChannelMatch.h"
#include "../../examples/simple_room_server/HopPins.h"
#include <helpers/HopEndpoint.h>
#include <helpers/HopChat.h>
#include <helpers/HopClock.h>
#include <helpers/ui/HopPage.h>
#include <helpers/StaticPoolPacketManager.h>

namespace {
using namespace mesh::hop;
using hop_admission::forward;

struct Seeds : mesh::RNG {
  unsigned seed = 0;
  void random(uint8_t* out, size_t n) override {
    for (size_t i = 0; i < n; ++i) out[i] = ++seed;
  }
};

std::string key(const mesh::Identity& id) {
  char hex[2 * PUB_KEY_SIZE + 1];
  mesh::Utils::toHex(hex, id.pub_key, PUB_KEY_SIZE);
  return hex;
}

struct Node {
  mesh::LocalIdentity self;
  MockFS fs;
  RuleStore rules;
  Replay replay{99};
  Seeds& rng;

  explicit Node(Seeds& seeds) : self(&seeds), rng(seeds) {
    rules.begin(&fs, self);
  }

  std::string cli(std::string args, bool admin = true) {
    char reply[150]{};
    bool sync = false;
    rules.handleCommand(args.c_str(), reply, self, nullptr, 0, rng, admin, admin, sync);
    return reply;
  }
};

struct HopTrust : testing::Test {
  Seeds rng;
  mesh::LocalIdentity author{&rng};
  Node a{rng}, b{rng};
  Scope scope{{1},{2}};
  Group group{};
  Handoff first{}, second{};
  void SetUp() override {
    group.width = 2;
    group.limit = 32;
    group.issued = 100;
    group.nonce[0] = 1;
    group.length = 19;
    group.payload[0] = 7;
    ASSERT_TRUE(group.sign(scope, author));
    ASSERT_EQ("OK ", a.cli("add allow client " + key(author)).substr(0, 3));
  }
  bool ingress(Mode mode = Mode::Secure) {
    return forward(a.rules, mode, scope, a.replay, 100, a.self, group, nullptr, first);
  }
  bool transit(Mode mode = Mode::Secure) {
    return forward(b.rules, mode, scope, b.replay, 101, b.self, group, &first, second);
  }
};

TEST_F(HopTrust, NoticePolicyAlsoBlocksPersistedPublicKey) {
  uint8_t channel[16]{};
  EXPECT_FALSE(isPrivateNoticeKey(channel));
  ASSERT_TRUE(mesh::Utils::fromHex(channel, sizeof channel, "8b3387e9c5cdea6ac9e5edbaa115cd72"));
  EXPECT_FALSE(isPrivateNoticeKey(channel));
  // Simulate older firmware which accepted Public into storage.
  ASSERT_TRUE(a.rules.setNeighbourChannel(channel));
  RuleStore restored;
  restored.begin(&a.fs, a.self);
  ASSERT_TRUE(restored.forwardingAllowed());
  ASSERT_TRUE(isPublicChannelKey(restored.neighbourChannel()));
  EXPECT_FALSE(isPrivateNoticeKey(restored.neighbourChannel()));
  rng.random(channel, sizeof channel);
  ASSERT_TRUE(isPrivateNoticeKey(channel));
  ASSERT_TRUE(restored.setNeighbourChannel(channel));
  RuleStore changed;
  changed.begin(&a.fs, a.self);
  EXPECT_TRUE(isPrivateNoticeKey(changed.neighbourChannel()));
}

TEST_F(HopTrust, LegacyOpenAndRestrictedPreserveDenyAcrossUpgrade) {
  ASSERT_EQ("OK ", a.cli("add deny client " + key(b.self)).substr(0, 3));
  // v5 ends at the rule table. v6 adds traffic limits, v7 the airtime share.
  constexpr size_t v5 = 12 + 16 + 16 + PRV_KEY_SIZE + PUB_KEY_SIZE + MAX_ADVERT_DATA_SIZE +
                        1 + 32 + 8 * PUB_KEY_SIZE + 8 * (PUB_KEY_SIZE + 4) + 24 * sizeof(RuleStore::Rule);
  for (int version : {5, 6, 7}) {
    for (int mode : {0, 1}) {
      SCOPED_TRACE(testing::Message() << version << "/" << mode);
      MockFS fs;
      const auto prefix = v5 + (version >= 6 ? sizeof(forward_traffic::Policy) : 0) + (version >= 7);
      auto& record = fs.files["/hardened_rules_a"];
      for (const auto& file : a.fs.files) {
        if (file.second.size() > prefix && file.second[9] == 2) record = file.second.substr(0, prefix);
      }
      ASSERT_EQ(prefix, record.size());
      record[3] = version;
      record[8] = mode;
      uint8_t digest[32];
      mesh::Utils::sha256(digest, sizeof digest, reinterpret_cast<const uint8_t*>(record.data()), prefix);
      record.append(reinterpret_cast<const char*>(digest), sizeof digest);
      for (int boot = 0; boot < 2; ++boot) {
        RuleStore upgraded;
        upgraded.begin(&fs, a.self);
        ASSERT_TRUE(upgraded.forwardingAllowed());
        EXPECT_EQ(mode ? RuleStore::LegacyRestricted : RuleStore::Normal, upgraded.mode());
        EXPECT_EQ(RuleStore::Denied, upgraded.decide(RuleStore::Client, b.self.pub_key));
        if (!boot) {
          uint8_t channel[16]{1};
          ASSERT_TRUE(upgraded.setNeighbourChannel(channel));
        }
      }
      record[8] ^= 1;
      RuleStore corrupt;
      corrupt.begin(&fs, a.self);
      EXPECT_FALSE(corrupt.forwardingAllowed());
    }
  }
}

TEST_F(HopTrust, LocalRoleListsRespectDenyRemovalRebootAndCursor) {
  auto grant = a.cli("add allow repeater " + key(b.self));
  ASSERT_EQ("OK ", grant.substr(0, 3));
  EXPECT_NE(std::string::npos, a.cli("list client", false).find(key(author)));
  EXPECT_EQ("End", a.cli("list client 1"));
  EXPECT_NE(std::string::npos, a.cli("list repeater 1").find(key(b.self)));
  EXPECT_EQ("Err - invalid cursor", a.cli("list client -1"));
  auto deny = a.cli("add deny client " + key(b.self));
  ASSERT_EQ("OK ", deny.substr(0, 3));
  EXPECT_EQ("End", a.cli("list repeater"));
  EXPECT_NE(std::string::npos, a.cli("list 1").find(key(b.self)));
  ASSERT_EQ("OK", a.cli("delete " + deny.substr(3)));
  EXPECT_NE("End", a.cli("list repeater"));
  ASSERT_EQ("OK", a.cli("delete " + grant.substr(3)));
  RuleStore restored;
  restored.begin(&a.fs, a.self);
  EXPECT_EQ(RuleStore::Unknown, restored.localTrust(RuleStore::Repeater, b.self.pub_key));
  EXPECT_EQ(RuleStore::Allowed, restored.localTrust(RuleStore::Client, author.pub_key));
}

TEST_F(HopTrust, SecureOnlyNeedsLocalNeighborAndPreservesAuthor) {
  ASSERT_TRUE(ingress());
  EXPECT_FALSE(transit());
  ASSERT_EQ("OK ", b.cli("add allow client " + key(a.self)).substr(0, 3));
  EXPECT_FALSE(transit());
  ASSERT_EQ("OK ", b.cli("add allow repeater " + key(a.self)).substr(0, 3));
  ASSERT_TRUE(transit());
  EXPECT_EQ(2, second.count);
  Digest id;
  ASSERT_TRUE(group.verify(scope, id));
  EXPECT_TRUE(second.verify(group, id));
  EXPECT_TRUE(b.self.matches(second.relay));
  EXPECT_TRUE(author.matches(group.author));
  EXPECT_FALSE(transit());
  EXPECT_FALSE(forward(b.rules, Mode::Secure, scope, b.replay, 101, b.self, group, nullptr, second));
}

TEST_F(HopTrust, ProtectedChecksDirectClientButAllowsUnlistedRelay) {
  ASSERT_EQ(RuleStore::Unknown, b.rules.localTrust(RuleStore::Client, author.pub_key));
  ASSERT_EQ(RuleStore::Unknown, b.rules.localTrust(RuleStore::Repeater, a.self.pub_key));
  EXPECT_FALSE(forward(b.rules, Mode::Protected, scope, b.replay, 100, b.self,
                       group, nullptr, second));
  ASSERT_TRUE(ingress(Mode::Protected));
  EXPECT_TRUE(transit(Mode::Protected));
  Node denied(rng);
  ASSERT_EQ("OK ", denied.cli("add deny client " + key(author)).substr(0, 3));
  EXPECT_FALSE(forward(denied.rules, Mode::Protected, scope, denied.replay, 101, denied.self,
                       group, &first, second));
}

TEST_F(HopTrust, ProtectedDoesNotConferSecureTransit) {
  ASSERT_TRUE(ingress(Mode::Protected));
  ASSERT_EQ("OK ", b.cli("add allow repeater " + key(a.self)).substr(0, 3));
  EXPECT_FALSE(transit());
  first.mode = Mode::Secure;
  EXPECT_FALSE(transit());
  first.mode = Mode::Protected;
  EXPECT_TRUE(transit(Mode::Protected));
}

TEST_F(HopTrust, BothSignaturesAndScopeRequiredBeforeReplayCommit) {
  ASSERT_TRUE(ingress());
  group.payload[1] ^= 1;
  EXPECT_FALSE(transit(Mode::Protected));
  group.payload[1] ^= 1;
  group.signature[10] ^= 1;
  EXPECT_FALSE(transit(Mode::Protected));
  group.signature[10] ^= 1;
  scope.region[0] ^= 1;
  EXPECT_FALSE(transit(Mode::Protected));
  scope.region[0] ^= 1;
  first.signature[31] ^= 1;
  EXPECT_FALSE(transit(Mode::Protected));
  first.signature[31] ^= 1;
  first.count = 255;
  EXPECT_FALSE(transit(Mode::Protected));
  first.count = 1;
  EXPECT_TRUE(transit(Mode::Protected));
}

TEST_F(HopTrust, RevocationBeforeDispatchStopsBothModes) {
  ASSERT_TRUE(ingress());
  ASSERT_EQ("OK ", b.cli("add allow repeater " + key(a.self)).substr(0, 3));
  auto deny = b.cli("add deny client " + key(a.self));
  ASSERT_EQ("OK ", deny.substr(0, 3));
  EXPECT_FALSE(transit());
  EXPECT_FALSE(transit(Mode::Protected));
  ASSERT_EQ("OK", b.cli("delete " + deny.substr(3)));
  ASSERT_EQ("OK ", b.cli("add deny client " + key(author)).substr(0, 3));
  EXPECT_FALSE(transit());
  EXPECT_FALSE(transit(Mode::Protected));
}

TEST_F(HopTrust, UnknownIdentitiesDoNotConsumeTrustSlotsOrReplayEntries) {
  const auto revision = b.rules.revision();
  for (unsigned i = 1; i <= 10000; ++i) {
    Group other = group;
    memcpy(other.author, &i, sizeof i);
    ASSERT_FALSE(forward(b.rules, Mode::Protected, scope, b.replay, 100, b.self, other, nullptr, second));
  }
  EXPECT_EQ(revision, b.rules.revision());
  EXPECT_EQ("0", b.cli("count"));
  ASSERT_TRUE(ingress());
  EXPECT_TRUE(transit(Mode::Protected));
}

TEST_F(HopTrust, BoundedReplayCacheExpiryAndRestart) {
  Replay replay{100};
  Digest id{};
  EXPECT_FALSE(replay.commit(100, 100, id));
  EXPECT_FALSE(replay.commit(101, 100, id));
  EXPECT_FALSE(replay.commit(101, 107, id));
  for (unsigned i = 0; i < 16; ++i) {
    id.bytes[0] = i;
    ASSERT_TRUE(replay.commit(101, 101, id));
  }
  id.bytes[0] = 17;
  EXPECT_FALSE(replay.commit(102, 102, id));
  id.bytes[0] = 0;
  EXPECT_FALSE(replay.commit(103, 101, id));
  EXPECT_FALSE(replay.commit(102, 101, id));
  EXPECT_FALSE(replay.commit(221, 101, id));
  EXPECT_TRUE(replay.commit(221, 221, id));
  Replay reboot{222};
  EXPECT_FALSE(reboot.commit(222, 221, id));
  EXPECT_FALSE(reboot.commit(223, 221, id));
}
TEST_F(HopTrust, RecipientRequiresFinalRelayAndSeparatesPersonalTrust) {
  ASSERT_TRUE(ingress());
  ASSERT_EQ("OK ", b.cli("add allow repeater " + key(a.self)).substr(0, 3));
  ASSERT_TRUE(transit());
  auto unknown = [](const uint8_t*) { return Trust::Unknown; };
  auto trusted = [&](const uint8_t* k) { return author.matches(k) ? Trust::Allowed : Trust::Unknown; };
  auto relay = [&](const uint8_t* k) { return b.self.matches(k) ? Trust::Allowed : Trust::Unknown; };
  Replay inbox{99}, friendInbox{99};
  auto check = [&](const Handoff& last) {
    return receive(scope, Mode::Secure, inbox, 102, group, last, unknown, relay);
  };
  EXPECT_EQ(Receipt::Rejected, check(first));
  second.path[0] ^= 1;
  EXPECT_EQ(Receipt::Rejected, check(second));
  second.path[0] ^= 1;
  group.payload[0] ^= 1;
  EXPECT_EQ(Receipt::Rejected, check(second));
  group.payload[0] ^= 1;
  EXPECT_EQ(Receipt::VerifiedAuthor, check(second));
  EXPECT_EQ(Receipt::Rejected, check(second));
  EXPECT_EQ(Receipt::Rejected, receive(scope, Mode::Protected, inbox, 103, group, first, unknown, unknown));
  EXPECT_EQ(Receipt::TrustedAuthor,
            receive(scope, Mode::Secure, friendInbox, 102, group, second, trusted, relay));
}

TEST_F(HopTrust, LoopAndLimitRejectedIndependentOfDuplicateState) {
  ASSERT_TRUE(ingress());
  ASSERT_TRUE(transit(Mode::Protected));
  Replay empty{99};
  Handoff output{};
  EXPECT_FALSE(forward(a.rules, Mode::Protected, scope, empty, 102, a.self, group, &second, output));
  group.limit = 1;
  ASSERT_TRUE(group.sign(scope, author));
  ASSERT_TRUE(ingress());
  EXPECT_FALSE(transit(Mode::Protected));
}

TEST_F(HopTrust, RejectInvalidPathBudgetsAndUnavailableTime) {
  Digest id;
  for (uint8_t width = 1; width <= 3; ++width) {
    group.width = width;
    group.limit = width == 1 ? 63 : MAX_PATH_SIZE / width;
    ASSERT_TRUE(group.digest(scope, id));
    ++group.limit;
    EXPECT_FALSE(group.digest(scope, id));
  }
  Replay noClock{0};
  EXPECT_FALSE(noClock.commit(101, 100, id));
  EXPECT_FALSE(noClock.commit(102, 101, id));
}
struct Air : mesh::Radio, mesh::MillisecondClock {
  uint8_t bytes[MAX_TRANS_UNIT]{};
  int len = 0;
  unsigned sent = 0;
  unsigned long getMillis() override { return 1000; }
  int recvRaw(uint8_t* out, int maximum) override {
    int size = len;
    len = 0;
    if (size > maximum) return 0;
    memcpy(out, bytes, size);
    return size;
  }
  uint32_t getEstAirtimeFor(int size) override { return size; }
  float packetScore(float, int) override { return 1; }
  bool startSendRaw(const uint8_t*, int) override { ++sent; return true; }
  bool isSendComplete() override { return true; }
  void onSendFinished() override {}
  bool isInRecvMode() const override { return true; }
};

struct LabDispatcher : mesh::Dispatcher {
  mesh::Packet received;
  unsigned delivered = 0;
  LabDispatcher(Air& air, StaticPoolPacketManager& pool) : Dispatcher(air, air, pool) { begin(); }
  mesh::DispatcherAction onRecvPacket(mesh::Packet*) override {
    ADD_FAILURE() << "Hop frame passed to stock handler";
    return ACTION_RELEASE;
  }
  int calcRxDelay(float, uint32_t) const override { return 0; }
  void onHopFrame(const mesh::Packet& p) override { received = p; ++delivered; }
};

struct HopWire : HopTrust {
  Air air;
  StaticPoolPacketManager pool{4};
  LabDispatcher dispatcher{air, pool};
  wire::Encoder encoder;
  wire::Receiver receiver;
  wire::Message message{};
  Replay clock{99};

  static bool allow(const uint8_t*, bool, Mode) { return true; }

  void transmit(const mesh::LocalIdentity& sender, unsigned index) {
    mesh::Packet p;
    ASSERT_TRUE(encoder.encode(p, index, sender));
    unsigned before = dispatcher.delivered;
    air.len = p.writeTo(air.bytes);
    EXPECT_EQ(p.getRawLength(), air.len);
    EXPECT_LE(air.len, MAX_TRANS_UNIT);
    mesh::Packet stored;
    EXPECT_FALSE(stored.readFrom(air.bytes, air.len));
    dispatcher.loop();
    ASSERT_EQ(before + 1, dispatcher.delivered);
    EXPECT_TRUE(dispatcher.received.received_over_radio);
    EXPECT_EQ(4, pool.getFreeCount());
  }
};

TEST_F(HopWire, SignedPathConfirmsOnlyTheExpectedRecipientAndOriginalMessage) {
  Chat app;
  Digest digest;
  ASSERT_TRUE(group.digest(scope, digest));
  app.remember(b.self, digest, 0x11223344, 500);
  uint8_t path[48]{};
  path[0] = 0x42; // two two-byte hashes
  a.self.copyHashTo(path + 1, 2);
  b.self.copyHashTo(path + 3, 2);
  path[5] = PAYLOAD_TYPE_ACK;
  memcpy(path + 6, digest.bytes, 32);
  uint32_t label = 0, elapsed = 0;
  EXPECT_FALSE(app.confirm(a.self, path, sizeof path, 600, label, elapsed));
  EXPECT_FALSE(app.confirm(b.self, path, 32, 600, label, elapsed));
  path[47] = 1;
  EXPECT_FALSE(app.confirm(b.self, path, sizeof path, 600, label, elapsed));
  path[47] = 0;
  path[37] ^= 1;
  EXPECT_FALSE(app.confirm(b.self, path, sizeof path, 600, label, elapsed));
  path[37] ^= 1;
  EXPECT_TRUE(app.confirm(b.self, path, sizeof path, 600, label, elapsed));
  EXPECT_EQ(0x11223344u, label);
  EXPECT_EQ(100u, elapsed);
  EXPECT_FALSE(app.confirm(b.self, path, sizeof path, 601, label, elapsed));
  app.remember(b.self, digest, 1, 600);
  EXPECT_FALSE(app.confirm(b.self, path, sizeof path, 120600, label, elapsed));
  app.sync(1);
  app.remember(b.self, digest, 1, 120601);
  app.sync(2);
  EXPECT_FALSE(app.confirm(b.self, path, sizeof path, 120602, label, elapsed));
  EXPECT_EQ(Chat::New, app.observe(author, 20, "Žinutė", 100));
  EXPECT_EQ(Chat::Duplicate, app.observe(author, 20, "Žinutė", 101));
  EXPECT_EQ(Chat::New, app.observe(a.self, 20, "Žinutė", 101));
  EXPECT_EQ(Chat::New, app.observe(author, 21, "Žinutė", 101));
  EXPECT_EQ(Chat::New, app.observe(author, 20, "Žinutė", 220));
}

TEST_F(HopWire, PeerOriginRejectsBadRoutesAndUnpinnedZeroHop) {
  MockFS fs;
  mesh::f1::Storage store;
  store.begin(&fs, author);
  auto& config = store.edit();
  memcpy(config.network, scope.network, 16);
  strcpy(config.scope, "#bench");
  ASSERT_TRUE(store.save(author));
  ASSERT_TRUE(store.setHop(author, 2, 0));
  Endpoint origin;
  TransportKey domain{};
  memcpy(domain.key, scope.region, 16);
  constexpr uint32_t now = 1800000000;
  ASSERT_TRUE(origin.sync(store, author, domain, 0, now));
  mesh::Packet packet;
  packet.header = PAYLOAD_TYPE_TXT_MSG << PH_TYPE_SHIFT;
  packet.payload_len = 20;
  memset(packet.payload, 0, packet.payload_len);
  packet.payload[0] = b.self.pub_key[0];
  packet.payload[1] = author.pub_key[0];
  uint8_t route[64]{};
  EXPECT_FALSE(origin.originatePeer(author, rng, packet, b.self, 2, route, 33));
  EXPECT_FALSE(origin.originatePeer(author, rng, packet, b.self, 2, nullptr, 1));
  ASSERT_TRUE(origin.originatePeer(author, rng, packet, b.self, 2, route, 0));
  auto& g = origin.message.group;
  EXPECT_TRUE(g.peer.direct());
  EXPECT_FALSE(forward(a.rules, Mode::Secure, scope, a.replay, now, a.self, g, nullptr, first));
  auto accept = [](const uint8_t*) { return Trust::Allowed; };
  auto unknown = [](const uint8_t*) { return Trust::Unknown; };
  EXPECT_EQ(Receipt::Rejected, receivePeer(scope, Mode::Secure, clock, now, b.self, g,
                                          nullptr, unknown, accept));
  EXPECT_EQ(Receipt::TrustedAuthor, receivePeer(scope, Mode::Secure, clock, now, b.self, g,
                                               nullptr, accept, unknown));
  origin.tx.cancel();
  ASSERT_TRUE(origin.originatePeer(author, rng, packet, b.self, 2, nullptr, 0));
  EXPECT_FALSE(g.peer.direct());
  ASSERT_TRUE(forward(a.rules, Mode::Secure, scope, a.replay, now, a.self, g, nullptr, first));
}

TEST_F(HopWire, DirectClientUnpinSurvivesRestartForTextAndReplies) {
  for (auto mode : {Mode::Protected, Mode::Secure}) {
    MockFS fs;
    mesh::f1::Service service;
    service.begin(&fs, b.self);
    auto cli = [&](const std::string& command) {
      char reply[150]{};
      service.command(command.c_str(), reply, b.self, 'C', "client", false, false, true,
                      [](const mesh::f1::Member&) { return true; }, [](const char*) { return true; });
      return std::string(reply);
    };
    ASSERT_EQ("OK", cli("net 11111111111111111111111111111111"));
    ASSERT_EQ("OK", cli("scope #bench"));
    ASSERT_EQ("OK", cli("bind client " + key(author) + " 22222222222222222222222222222222"));
    ASSERT_EQ("OK", cli(mode == Mode::Secure ? "hop secure" : "hop protected"));
    auto client = [&](const uint8_t* k) { return Endpoint::pinned(service.store, 'C', k); };
    auto relay = [&](const uint8_t* k) { return Endpoint::pinned(service.store, 'R', k); };
    group.peer.hops = 0;
    group.length = 20;
    memcpy(group.peer.destination, b.self.pub_key, PUB_KEY_SIZE);
    b.self.copyHashTo(group.payload);
    author.copyHashTo(group.payload + 1);
    Replay replay{99};
    auto check = [&](Receipt expected) {
      for (auto type : {PAYLOAD_TYPE_TXT_MSG, PAYLOAD_TYPE_PATH}) {
        group.peer.kind = type + 1;
        ++group.nonce[0];  // Fresh message on each attempt, including after unpin.
        ASSERT_TRUE(group.sign(scope, author));
        EXPECT_EQ(expected, receivePeer(scope, mode, replay, 100, b.self, group, nullptr, client, relay));
      }
    };
    check(Receipt::Rejected);
    ASSERT_EQ("OK", cli("hop pin " + key(author)));
    check(Receipt::TrustedAuthor);
    ASSERT_EQ("OK", cli("hop unpin " + key(author)));
    check(Receipt::Rejected);
    service.begin(&fs, b.self);
    ASSERT_TRUE(service.store.healthy(b.self));
    ASSERT_EQ(mode == Mode::Secure ? 2 : 1, service.store.hopMode());
    check(Receipt::Rejected);
    ASSERT_EQ("OK", cli("hop pin " + key(author)));
    check(Receipt::TrustedAuthor);
  }
}

TEST_F(HopWire, EncryptedDirectTextUsesOnlySelectedRelaysAndFullRecipient) {
  mesh::LocalIdentity recipient(&rng);
  ASSERT_EQ("OK ", b.cli("add allow repeater " + key(a.self)).substr(0, 3));
  ASSERT_EQ("OK ", b.cli("add allow client " + key(author)).substr(0, 3));
  group.peer.kind = PAYLOAD_TYPE_TXT_MSG + 1;
  group.peer.hops = 2;
  a.self.copyHashTo(group.peer.route, 2);
  b.self.copyHashTo(group.peer.route + 2, 2);
  memcpy(group.peer.destination, recipient.pub_key, PUB_KEY_SIZE);
  uint8_t secret[32], plain[] = {100, 0, 0, 0, 0, 'h', 'i'};
  author.calcSharedSecret(secret, recipient);
  recipient.copyHashTo(group.payload);
  author.copyHashTo(group.payload + 1);
  group.length = 2 + mesh::Utils::encryptThenMAC(secret, group.payload + 2, plain, sizeof plain);
  ASSERT_TRUE(group.sign(scope, author));
  auto transfer = [&](const mesh::LocalIdentity& sender, const Handoff* previous, uint32_t now) {
    unsigned n = encoder.prepare(scope, sender, group, previous);
    ASSERT_GT(n, 0u);
    for (unsigned i = n; i > 0; --i) {
      ASSERT_NO_FATAL_FAILURE(transmit(sender, i - 1));
      EXPECT_EQ(i == 1 ? wire::Result::Complete : wire::Result::Partial,
                receiver.accept(dispatcher.received, scope, clock, now, allow, message));
    }
  };
  ASSERT_NO_FATAL_FAILURE(transfer(author, nullptr, 100));
  EXPECT_FALSE(forward(b.rules, Mode::Secure, scope, b.replay, 100, b.self,
                       message.group, nullptr, second));
  ASSERT_TRUE(forward(a.rules, Mode::Secure, scope, a.replay, 100, a.self,
                      message.group, nullptr, first));
  ASSERT_NO_FATAL_FAILURE(transfer(a.self, &first, 101));
  auto accept = [](const uint8_t*) { return Trust::Allowed; };
  auto unknown = [](const uint8_t*) { return Trust::Unknown; };
  EXPECT_EQ(Receipt::Rejected, receivePeer(scope, Mode::Secure, clock, 101, recipient,
            message.group, message.previous(), accept, accept));
  ASSERT_TRUE(forward(b.rules, Mode::Secure, scope, b.replay, 101, b.self,
                      message.group, message.previous(), second));
  ASSERT_NO_FATAL_FAILURE(transfer(b.self, &second, 102));
  mesh::Identity collision(recipient.pub_key);
  collision.pub_key[31] ^= 1;
  EXPECT_EQ(Receipt::Rejected, receivePeer(scope, Mode::Secure, clock, 102, collision,
            message.group, message.previous(), accept, accept));
  EXPECT_EQ(Receipt::Rejected, receivePeer(scope, Mode::Secure, clock, 102, recipient,
            message.group, message.previous(), accept, unknown));
  EXPECT_EQ(Receipt::Rejected, receive(scope, Mode::Secure, clock, 102, message.group,
            message.last, accept, accept));
  ASSERT_EQ(Receipt::VerifiedAuthor, receivePeer(scope, Mode::Secure, clock, 102, recipient,
            message.group, message.previous(), unknown, accept));
  EXPECT_EQ(Receipt::Rejected, receivePeer(scope, Mode::Secure, clock, 103, recipient,
            message.group, message.previous(), unknown, accept));
  uint8_t decoded[MAX_PACKET_PAYLOAD]{};
  recipient.calcSharedSecret(secret, author);
  ASSERT_EQ(16, mesh::Utils::MACThenDecrypt(secret, decoded, message.group.payload + 2,
                                            message.group.length - 2));
  EXPECT_EQ(0, memcmp(decoded, plain, sizeof plain));
  Digest id;
  auto changed = message.group;
  changed.peer.route[0] ^= 1;
  EXPECT_FALSE(changed.verify(scope, id));
  changed = message.group;
  changed.peer.kind = PAYLOAD_TYPE_REQ + 1;
  EXPECT_FALSE(changed.verify(scope, id));
  changed = message.group;
  changed.peer.destination[31] ^= 1;
  EXPECT_FALSE(changed.verify(scope, id));
}

TEST_F(HopWire, PeerBoundsAndCanonicalLengths) {
  group.peer.kind = PAYLOAD_TYPE_PATH + 1;
  memcpy(group.peer.destination, b.self.pub_key, PUB_KEY_SIZE);
  group.payload[0] = b.self.pub_key[0];
  group.payload[1] = author.pub_key[0];
  group.length = 180;
  group.peer.hops = 32;
  a.self.copyHashTo(group.peer.route + 62, 2);
  ASSERT_TRUE(group.sign(scope, author));
  first.count = 32;
  first.mode = Mode::Secure;
  memcpy(first.relay, a.self.pub_key, PUB_KEY_SIZE);
  memcpy(first.path, group.peer.route, MAX_PATH_SIZE);
  HopTranscript t{};
  Digest id;
  ASSERT_TRUE(group.digest(scope, id));
  ASSERT_TRUE(first.transcript(group, id, t));
  a.self.sign(first.signature, reinterpret_cast<const uint8_t*>(&t), sizeof t);
  auto n = encoder.prepare(scope, a.self, group, &first);
  ASSERT_EQ(7u, n);
  for (unsigned i = 0; i < n; ++i) {
    ASSERT_NO_FATAL_FAILURE(transmit(a.self, i));
    EXPECT_EQ(i + 1 == n ? wire::Result::Complete : wire::Result::Partial,
              receiver.accept(dispatcher.received, scope, clock, 101, allow, message));
  }
  EXPECT_TRUE(message.group.forRecipient(b.self, 32));
  EXPECT_FALSE(message.group.forRecipient(b.self, 31));
  group.peer.hops = 33;
  EXPECT_FALSE(group.sign(scope, author));
  group.peer.hops = Peer::Flood;
  group.peer.kind = PAYLOAD_TYPE_ACK + 1;
  group.length = 5;
  EXPECT_FALSE(group.sign(scope, author));
  group.length = 6;
  ASSERT_TRUE(group.sign(scope, author));
  ASSERT_EQ(1u, encoder.prepare(scope, author, group, nullptr));
  ASSERT_NO_FATAL_FAILURE(transmit(author, 0));
  ASSERT_EQ(wire::Result::Complete, receiver.accept(dispatcher.received, scope, clock, 102, allow, message));
  EXPECT_FALSE(message.group.peer.direct());
  EXPECT_EQ(PAYLOAD_TYPE_ACK, message.group.peer.type());
  ASSERT_TRUE(ingress());
  uint8_t record[wire::MaxRecord]{};
  wire::writeBody(record, group);
  record[wire::GroupFields + 1] = 63;
  EXPECT_FALSE(wire::readBody(message.group, record, 40, true));
  EXPECT_FALSE(wire::readBody(message.group, record, 33, true));
}

TEST_F(HopWire, OneSecondAheadForwardsOnce) {
  group.issued = 101;
  ASSERT_TRUE(group.sign(scope, author));
  ASSERT_EQ(1, encoder.prepare(scope, author, group, nullptr));
  ASSERT_NO_FATAL_FAILURE(transmit(author, 0));
  unsigned calls = 0;
  auto policy = [&](const uint8_t* sender, bool relay, Mode) {
    ++calls;
    return !relay && author.matches(sender);
  };
  ASSERT_EQ(wire::Result::Complete, receiver.accept(dispatcher.received, scope, clock, 100, policy, message));
  EXPECT_EQ(1u, calls);
  ASSERT_TRUE(forward(a.rules, Mode::Protected, scope, clock, 100, a.self, message.group, nullptr, first));
  EXPECT_FALSE(forward(a.rules, Mode::Protected, scope, clock, 102, a.self, message.group, nullptr, first));
}

TEST_F(HopTrust, RoomRelayRequiresLocalRolePins) {
  mesh::f1::Service service;
  service.begin(&a.fs, a.self);
  auto cli = [&](const std::string& command, bool physical = true) {
    char reply[150]{};
    service.command(command.c_str(), reply, a.self, 'R', "locked", false, false, physical,
                    [](const mesh::f1::Member&) { return true; }, [](const char*) { return true; }, true);
    return std::string(reply);
  };
  ASSERT_EQ("OK", cli("net 11111111111111111111111111111111"));
  ASSERT_EQ("OK", cli("scope #bench"));
  ASSERT_EQ("OK", cli("bind client " + key(author) + " 22222222222222222222222222222222"));
  ASSERT_EQ("OK", cli("bind repeater " + key(b.self) + " 33333333333333333333333333333333"));
  ASSERT_EQ("OK", cli("hop protected"));
  HopPins policy{service.store};
  EXPECT_FALSE(hop_admission::admitted(policy, Mode::Protected, group, nullptr));
  EXPECT_NE("OK", cli("hop pin " + key(author), false));
  ASSERT_EQ("OK", cli("hop pin " + key(author)));
  ASSERT_TRUE(forward(policy, Mode::Protected, scope, a.replay, 100, a.self, group, nullptr, first));
  ASSERT_EQ("OK", cli("hop secure"));
  ASSERT_TRUE(forward(a.rules, Mode::Secure, scope, b.replay, 100, b.self, group, nullptr, first));
  EXPECT_FALSE(hop_admission::admitted(policy, Mode::Secure, group, &first));
  ASSERT_EQ("OK", cli("hop pin " + key(b.self)));
  service.begin(&a.fs, a.self);
  EXPECT_EQ(RuleStore::Unknown, policy.localTrust(RuleStore::Client, b.self.pub_key));
  EXPECT_TRUE(hop_admission::admitted(policy, Mode::Secure, group, &first));
  ASSERT_EQ("OK", cli("hop unpin " + key(b.self)));
  EXPECT_FALSE(hop_admission::admitted(policy, Mode::Secure, group, &first));
}

TEST_F(HopWire, SecureEndToEndWithoutSharedRoster) {
  ASSERT_EQ("OK ", b.cli("add allow repeater " + key(a.self)).substr(0, 3));
  auto acceptA = [&](const uint8_t* sender, bool relay, Mode) {
    return !relay && a.rules.localTrust(RuleStore::Client, sender) == RuleStore::Allowed;
  };
  auto acceptB = [&](const uint8_t* sender, bool relay, Mode mode) {
    return relay && mode == Mode::Secure &&
           b.rules.localTrust(RuleStore::Repeater, sender) == RuleStore::Allowed;
  };
  ASSERT_EQ(1, encoder.prepare(scope, author, group, nullptr));
  ASSERT_NO_FATAL_FAILURE(transmit(author, 0));
  EXPECT_EQ(wire::Result::Rejected, receiver.accept(dispatcher.received, scope, clock, 100, acceptB, message));
  ASSERT_EQ(wire::Result::Complete, receiver.accept(dispatcher.received, scope, clock, 100, acceptA, message));
  ASSERT_TRUE(forward(a.rules, Mode::Secure, scope, a.replay, 100, a.self, message.group, message.previous(), first));
  ASSERT_EQ(2, encoder.prepare(scope, a.self, message.group, &first));
  for (int i = 1; i >= 0; --i) {
    ASSERT_NO_FATAL_FAILURE(transmit(a.self, i));
    ASSERT_EQ(i ? wire::Result::Partial : wire::Result::Complete,
              receiver.accept(dispatcher.received, scope, clock, 101, acceptB, message));
  }
  ASSERT_TRUE(forward(b.rules, Mode::Secure, scope, b.replay, 101, b.self, message.group, message.previous(), second));
  ASSERT_EQ(2, encoder.prepare(scope, b.self, message.group, &second));
  for (int i = 0; i < 2; ++i) {
    ASSERT_NO_FATAL_FAILURE(transmit(b.self, i));
    ASSERT_EQ(i ? wire::Result::Complete : wire::Result::Partial,
              receiver.accept(dispatcher.received, scope, clock, 102, allow, message));
  }
  auto client = [](const uint8_t*) { return Trust::Unknown; };
  auto finalRelay = [&](const uint8_t* k) { return b.self.matches(k) ? Trust::Allowed : Trust::Unknown; };
  EXPECT_EQ(Receipt::VerifiedAuthor, receive(scope, Mode::Secure, clock, 102, message.group,
                                             message.last, client, finalRelay));
  EXPECT_EQ(0, memcmp(group.signature, message.group.signature, SIGNATURE_SIZE));
  EXPECT_EQ(0, memcmp(group.payload, message.group.payload, group.length));
}

TEST_F(HopWire, FragmentedLeadSurvivesReassemblyAndForwardQueue) {
  group.issued = 106;
  group.length = 179;
  ASSERT_TRUE(group.sign(scope, author));
  ASSERT_EQ(3, encoder.prepare(scope, author, group, nullptr));
  ASSERT_NO_FATAL_FAILURE(transmit(author, 0));
  EXPECT_EQ(wire::Result::Rejected, receiver.accept(dispatcher.received, scope, clock, 100, allow, message));
  for (unsigned i = 0; i < 3; ++i) {
    ASSERT_NO_FATAL_FAILURE(transmit(author, i));
    ASSERT_EQ(i == 2 ? wire::Result::Complete : wire::Result::Partial,
              receiver.accept(dispatcher.received, scope, clock, 101, allow, message));
  }
  ASSERT_TRUE(forward(a.rules, Mode::Secure, scope, clock, 101, a.self, message.group, nullptr, first));
  Transmit tx;
  EXPECT_FALSE(tx.start(a.self, scope, Mode::Secure, 1, 100, message.group, &first));
  ASSERT_TRUE(tx.start(a.self, scope, Mode::Secure, 1, 101, message.group, &first));
  EXPECT_TRUE(tx.current(scope, Mode::Secure, 1, 101));
  EXPECT_TRUE(tx.current(scope, Mode::Secure, 1, 225));
  EXPECT_FALSE(tx.current(scope, Mode::Secure, 1, 226));
}

TEST_F(HopWire, RejectMalformedReplayedAndForgedFragments) {
  group.length = 179;
  ASSERT_TRUE(group.sign(scope, author));
  ASSERT_EQ(3, encoder.prepare(scope, author, group, nullptr));
  ASSERT_NO_FATAL_FAILURE(transmit(author, 0));
  auto p = dispatcher.received;
  int len = p.writeTo(air.bytes);
  mesh::Packet parsed;
  for (int i = 0; i < len; ++i) EXPECT_FALSE(dispatcher.tryParsePacket(&parsed, air.bytes, i));
  ASSERT_TRUE(dispatcher.tryParsePacket(&parsed, air.bytes, len));
  EXPECT_EQ(wire::Result::Rejected, receiver.accept(parsed, scope, clock, 100, allow, message));
  p.payload[wire::Prefix] ^= 1;
  p.transport_codes[0] = wire::code(p, scope);
  EXPECT_EQ(wire::Result::Rejected, receiver.accept(p, scope, clock, 100, allow, message));
  auto other = scope;
  other.network[0] ^= 2;
  EXPECT_EQ(wire::Result::Rejected, receiver.accept(dispatcher.received, other, clock, 100, allow, message));
  EXPECT_EQ(wire::Result::Partial, receiver.accept(dispatcher.received, scope, clock, 100, allow, message));
  EXPECT_EQ(wire::Result::Rejected, receiver.accept(dispatcher.received, scope, clock, 100, allow, message));
  for (unsigned i : {2, 1}) {
    ASSERT_NO_FATAL_FAILURE(transmit(author, i));
    ASSERT_EQ(i == 1 ? wire::Result::Complete : wire::Result::Partial,
              receiver.accept(dispatcher.received, scope, clock, 101, allow, message));
  }
  EXPECT_EQ(179, message.group.length);
  EXPECT_FALSE(message.previous());
}

TEST_F(HopWire, MaximumEncodedPathsRoundTripLargestGroup) {
  group.length = 179;
  for (unsigned width = 1; width <= 3; ++width) {
    group.width = width;
    group.limit = width == 1 ? 63 : MAX_PATH_SIZE / width;
    ASSERT_TRUE(group.sign(scope, author));
    Handoff final{};
    final.count = group.limit;
    final.mode = Mode::Secure;
    memcpy(final.relay, a.self.pub_key, PUB_KEY_SIZE);
    a.self.copyHashTo(final.path + width * (group.limit - 1), width);
    Digest id;
    HopTranscript t{};
    ASSERT_TRUE(group.verify(scope, id));
    ASSERT_TRUE(final.transcript(group, id, t));
    a.self.sign(final.signature, reinterpret_cast<const uint8_t*>(&t), sizeof t);
    ASSERT_EQ(6, encoder.prepare(scope, a.self, group, &final));
    for (unsigned i = 0; i < 6; ++i) {
      ASSERT_NO_FATAL_FAILURE(transmit(a.self, i));
      ASSERT_EQ(i == 5 ? wire::Result::Complete : wire::Result::Partial,
                receiver.accept(dispatcher.received, scope, clock, 100 + width, allow, message));
    }
    EXPECT_EQ(group.limit, message.last.count);
    EXPECT_EQ(group.width, message.group.width);
    EXPECT_EQ(group.length, message.group.length);
  }
}
TEST_F(HopWire, TwoSlotsExpireWithoutReplacingActiveMessages) {
  group.length = 179;
  mesh::Packet header[3];
  for (int i = 0; i < 3; ++i) {
    group.nonce[0] = i + 1;
    ASSERT_TRUE(group.sign(scope, author));
    ASSERT_EQ(3, encoder.prepare(scope, author, group, nullptr));
    ASSERT_NO_FATAL_FAILURE(transmit(author, 0));
    header[i] = dispatcher.received;
    EXPECT_EQ(i < 2 ? wire::Result::Partial : wire::Result::Rejected,
              receiver.accept(header[i], scope, clock, 100, allow, message));
  }
  EXPECT_EQ(wire::Result::Rejected, receiver.accept(header[2], scope, clock, 129, allow, message));
  EXPECT_EQ(wire::Result::Partial, receiver.accept(header[2], scope, clock, 130, allow, message));
  for (unsigned i = 1; i < 3; ++i) {
    ASSERT_NO_FATAL_FAILURE(transmit(author, i));
    EXPECT_EQ(i == 1 ? wire::Result::Partial : wire::Result::Complete,
              receiver.accept(dispatcher.received, scope, clock, 131, allow, message));
  }
  EXPECT_EQ(3, message.group.nonce[0]);
}

TEST_F(HopWire, ForgedFirstFragmentsCannotOccupyBothSlots) {
  group.length = 179;
  for (int i = 1; i <= 3; ++i) {
    group.nonce[0] = i;
    ASSERT_TRUE(group.sign(scope, author));
    ASSERT_EQ(3, encoder.prepare(scope, author, group, nullptr));
    ASSERT_NO_FATAL_FAILURE(transmit(author, 0));
    auto p = dispatcher.received;
    if (i < 3) {
      p.payload[p.payload_len - 1] ^= 1;
      p.transport_codes[0] = wire::code(p, scope);
      EXPECT_EQ(wire::Result::Rejected, receiver.accept(p, scope, clock, 100, allow, message));
    } else EXPECT_EQ(wire::Result::Partial, receiver.accept(p, scope, clock, 100, allow, message));
  }
}

TEST_F(HopWire, SizeBoundariesAndPolicyBudget) {
  for (unsigned size = 19; size <= 179; size += 16) {
    group.length = size;
    ASSERT_TRUE(group.sign(scope, author));
    unsigned n = encoder.prepare(scope, author, group, nullptr);
    ASSERT_EQ(size <= 131 ? 1 : size < 179 ? 2 : 3, n);
    for (unsigned i = 0; i < n; ++i) {
      ASSERT_NO_FATAL_FAILURE(transmit(author, i));
      EXPECT_EQ(i + 1 == n ? wire::Result::Complete : wire::Result::Partial,
                receiver.accept(dispatcher.received, scope, clock, 100 + size / 16, allow, message));
    }
  }
  auto p = dispatcher.received;
  for (unsigned i = 0; i < 8; ++i) {
    auto bad = p;
    bad.payload[wire::Prefix] ^= 1;
    bad.transport_codes[0] = wire::code(bad, scope);
    EXPECT_EQ(wire::Result::Rejected, receiver.accept(bad, scope, clock, 115, allow, message));
  }
  EXPECT_EQ(wire::Result::Rejected, receiver.accept(p, scope, clock, 115, allow, message));
  EXPECT_EQ(wire::Result::Partial, receiver.accept(p, scope, clock, 116, allow, message));
}

TEST_F(HopWire, PaceSixFragmentsWithoutConsumingReservedPackets) {
  group.length = 179;
  ASSERT_TRUE(group.sign(scope, author));
  Handoff final{};
  final.mode = Mode::Secure;
  final.count = group.limit;
  memcpy(final.relay, a.self.pub_key, PUB_KEY_SIZE);
  a.self.copyHashTo(final.path + 62, 2);
  Digest id;
  HopTranscript t{};
  ASSERT_TRUE(group.verify(scope, id));
  ASSERT_TRUE(final.transcript(group, id, t));
  a.self.sign(final.signature, reinterpret_cast<const uint8_t*>(&t), sizeof t);
  Transmit tx;
  ASSERT_TRUE(tx.start(a.self, scope, Mode::Secure, 12, 101, group, &final));
  EXPECT_EQ(6, tx.remaining());
  auto pump = [&] { return tx.pump(pool, a.self, scope, Mode::Secure, 12, 101, 200, 3, 4); };
  auto* reserved = pool.allocNew();
  EXPECT_FALSE(pump());
  pool.free(reserved);
  for (unsigned i = 0; i < 6; ++i) {
    ASSERT_TRUE(pump());
    EXPECT_FALSE(pump());
    ASSERT_EQ(1, pool.getOutboundTotal());
    EXPECT_EQ(3, pool.getFreeCount());
    EXPECT_EQ(nullptr, pool.getNextOutbound(199));
    auto* p = pool.getNextOutbound(200);
    ASSERT_NE(nullptr, p);
    EXPECT_EQ(i, p->payload[1]);
    EXPECT_TRUE(tx.permit(*p, scope, Mode::Secure, 12, 101));
    tx.finish(*p, true);
    pool.free(p);
  }
  EXPECT_FALSE(tx.busy());
  EXPECT_EQ(1u, tx.completed);
  EXPECT_EQ(6u, tx.sent);
  EXPECT_EQ(4, pool.getFreeCount());
}

TEST_F(HopWire, DenyBetweenFragmentsCancelsQueuedTransmission) {
  group.length = 179;
  ASSERT_TRUE(group.sign(scope, author));
  ASSERT_TRUE(ingress());
  Transmit tx;
  auto revision = a.rules.revision();
  ASSERT_TRUE(tx.start(a.self, scope, Mode::Secure, revision, 101, group, &first));
  for (unsigned i = 0; i < 2; ++i) {
    ASSERT_TRUE(tx.pump(pool, a.self, scope, Mode::Secure, revision, 101 + i, 0, 3, 4));
    auto* p = pool.getNextOutbound(0);
    ASSERT_NE(nullptr, p);
    if (i) ASSERT_EQ("OK ", a.cli("add deny client " + key(author)).substr(0, 3));
    bool ok = tx.permit(*p, scope, Mode::Secure, a.rules.revision(), 102);
    EXPECT_EQ(!i, ok);
    tx.finish(*p, ok);
    pool.free(p);
    if (!i) ASSERT_TRUE(tx.waiting());
  }
  EXPECT_EQ(1u, tx.sent);
  EXPECT_EQ(0u, tx.completed);
  EXPECT_EQ(1u, tx.failed);
  EXPECT_FALSE(tx.busy());
}

TEST_F(HopWire, DeferredPacketsCannotChangeScopeBodyOrEpoch) {
  for (int attempt = 0; attempt < 4; ++attempt) {
    Transmit tx;
    ASSERT_TRUE(tx.start(author, scope, Mode::Protected, 0, 101, group, nullptr));
    ASSERT_TRUE(tx.pump(pool, author, scope, Mode::Protected, 0, 101, 0, 3, 4));
    auto* p = pool.getNextOutbound(0);
    ASSERT_NE(nullptr, p);
    auto changed = scope;
    if (attempt == 0) p->payload[20] ^= 1;
    if (attempt == 1) changed.network[4] ^= 1;
    EXPECT_FALSE(tx.permit(*p, changed, attempt == 2 ? Mode::Secure : Mode::Protected,
                           0, attempt == 3 ? 220 : 101));
    tx.finish(*p, false);
    EXPECT_FALSE(tx.busy());
    EXPECT_EQ(1u, tx.failed);
    pool.free(p);
  }
}

TEST_F(HopTrust, ExplicitLocalProfileKeepsF1StateAndPinsOnlySelectedKeys) {
  mesh::f1::Service service;
  MockFS fs;
  service.begin(&fs, author);
  auto cli = [&](const std::string& command, bool physical = true) {
    char reply[150]{};
    service.command(command.c_str(), reply, author, 'C', "client", false, false, physical,
                    [](const mesh::f1::Member&) { return true; }, [](const char*) { return true; });
    return std::string(reply);
  };
  EXPECT_NE("OK", cli("hop secure"));
  ASSERT_EQ("OK", cli("net 11111111111111111111111111111111"));
  ASSERT_EQ("OK", cli("scope #bench"));
  ASSERT_EQ("OK", cli("bind repeater " + key(a.self) + " 22222222222222222222222222222222"));
  ASSERT_TRUE(service.store.accept(author, 0, 81));
  auto profile = service.config();
  EXPECT_NE("OK", cli("hop secure", false));
  EXPECT_EQ(0, service.store.hopMode());
  ASSERT_EQ("OK", cli("hop secure"));
  EXPECT_EQ("restart_floor_utc=0", cli("hop clock"));
  EXPECT_NE("restart_floor_utc=0", cli("hop clock", false));
  EXPECT_EQ(Trust::Unknown, Endpoint::pinned(service.store, 'R', a.self.pub_key));
  EXPECT_NE("OK", cli("hop pin " + key(b.self)));
  ASSERT_EQ("OK", cli("hop pin " + key(a.self)));
  EXPECT_NE("OK", cli("tx stock"));
  EXPECT_NE("OK", cli("off"));
  service.begin(&fs, author);
  ASSERT_TRUE(service.store.healthy(author));
  EXPECT_EQ(2, service.store.hopMode());
  EXPECT_EQ(Trust::Allowed, Endpoint::pinned(service.store, 'R', a.self.pub_key));
  EXPECT_EQ(Trust::Unknown, Endpoint::pinned(service.store, 'C', a.self.pub_key));
  EXPECT_EQ("OK", cli("hop unpin " + key(a.self)));
  EXPECT_EQ(Trust::Unknown, Endpoint::pinned(service.store, 'R', a.self.pub_key));
  EXPECT_NE("OK", cli("hop off"));
  ASSERT_EQ("OK", cli("hop off stock"));
  service.begin(&fs, author);
  ASSERT_TRUE(service.store.healthy(author));
  EXPECT_EQ(0, service.store.hopMode());
  EXPECT_EQ(0, memcmp(&profile, &service.config(), sizeof profile));
}

TEST_F(HopTrust, InterruptedProfileSwitchPreservesBaselineOrHolds) {
  MockFS fs;
  mesh::f1::Storage original;
  original.begin(&fs, author);
  auto& config = original.edit();
  memcpy(config.network, scope.network, 16);
  strcpy(config.scope, "#bench");
  config.reserved = 96;
  ASSERT_TRUE(original.save(author));
  ASSERT_TRUE(original.accept(author, 0, 42));
  for (uint8_t mode : {2, 0}) {
    bool saved = false;
    for (int step = 0; step < 2000 && !saved; ++step) {
      auto cut = fs;
      mesh::f1::Storage live;
      live.begin(&cut, author);
      ASSERT_TRUE(live.healthy(author));
      cut.mutations_before_cut = step;
      saved = live.setHop(author, mode, 0);
      cut.mutations_before_cut = -1;
      mesh::f1::Storage restored;
      restored.begin(&cut, author);
      if (saved) ASSERT_TRUE(restored.healthy(author));
      if (!restored.healthy(author)) {
        EXPECT_EQ(0, restored.hopMode());
        EXPECT_FALSE(restored.setHop(author, 2, 0));
        continue;
      }
      EXPECT_EQ(saved ? mode : original.hopMode(), restored.hopMode());
      EXPECT_EQ(original.config().reserved, restored.config().reserved);
      EXPECT_FALSE(restored.config().windows[0].accepts(42));
    }
    ASSERT_TRUE(saved);
    ASSERT_TRUE(original.setHop(author, mode, 0));
  }
  EXPECT_EQ(1, fs.files["/f1.cfg"][0]);
  for (unsigned i = 1; i < 4; ++i) EXPECT_EQ(0, fs.files["/f1.cfg"][i]);
}

TEST_F(HopWire, ResetClockHoldsSignedDataUntilLocalAdminCorrection) {
  constexpr uint32_t fallback = 1715770351;
  constexpr uint32_t corrected = 1800000000;
  TransportKey domain{};
  memcpy(domain.key, scope.region, sizeof scope.region);
  for (uint8_t mode : {1, 2}) {
    MockFS fs;
    mesh::f1::Storage store;
    store.begin(&fs, author);
    auto& config = store.edit();
    memcpy(config.network, scope.network, 16);
    strcpy(config.scope, "#bench");
    ASSERT_TRUE(store.save(author));
    ASSERT_TRUE(store.setHop(author, mode, 0));
    Endpoint endpoint;
    EXPECT_EQ(0u, store.restartFloor());
    EXPECT_FALSE(endpoint.sync(store, author, domain, 0, fallback));
    EXPECT_FALSE(endpoint.sync(store, author, domain, 0, fallback + 3600));
    EXPECT_FALSE(store.reserveTime(author, fallback));
    ASSERT_TRUE(endpoint.sync(store, author, domain, 0, corrected));
    ASSERT_TRUE(store.reserveTime(author, corrected));
    store.begin(&fs, author);
    Endpoint restarted;
    EXPECT_FALSE(restarted.sync(store, author, domain, 0, fallback));
    EXPECT_FALSE(restarted.sync(store, author, domain, 0, corrected + 1));
    EXPECT_TRUE(restarted.sync(store, author, domain, 0, corrected + 120));
    EXPECT_EQ(mode, store.hopMode());
  }
}

TEST_F(HopWire, RestartFloorRejectsRolledBackClockAndPriorTraffic) {
  MockFS fs;
  mesh::f1::Storage store;
  store.begin(&fs, author);
  auto& config = store.edit();
  memcpy(config.network, scope.network, 16);
  strcpy(config.scope, "#bench");
  config.reserved = 96;
  ASSERT_TRUE(store.save(author));
  ASSERT_TRUE(store.accept(author, 0, 42));
  ASSERT_TRUE(store.setHop(author, 2, 0));
  const uint32_t revision = store.revision();
  constexpr uint32_t now = 1800000000;
  EXPECT_FALSE(store.reserveTime(author, 0));
  EXPECT_FALSE(store.reserveTime(a.self, now));
  ASSERT_TRUE(store.reserveTime(author, now));
  auto writes = store.writeAttempts();
  ASSERT_TRUE(store.reserveTime(author, now + 120 - MaxClockLead));
  EXPECT_EQ(writes, store.writeAttempts());
  EXPECT_EQ(0u, store.restartFloor());
  EXPECT_EQ(revision, store.revision());

  store.begin(&fs, author);
  ASSERT_TRUE(store.healthy(author));
  EXPECT_EQ(now + 120, store.restartFloor());
  TransportKey domain{};
  memcpy(domain.key, scope.region, 16);
  Endpoint endpoint;
  EXPECT_FALSE(endpoint.sync(store, author, domain, 0, now - 3600));
  EXPECT_FALSE(endpoint.sync(store, author, domain, 0, now + 119));
  PageRows rows;
  rows.render(endpoint.observed, now, true, true, true, endpoint.clockReady(store, now));
  EXPECT_STREQ("Clock hold", rows.line[1]);
  ASSERT_TRUE(endpoint.sync(store, author, domain, 0, now + 120));
  Digest digest{};
  EXPECT_FALSE(endpoint.replay.commit(now + 121, now + 120, digest));
  EXPECT_TRUE(endpoint.replay.commit(now + 121, now + 121, digest));
  ASSERT_TRUE(store.setHop(author, 4, 0));
  ASSERT_TRUE(store.setHop(author, 0, 0));
  ASSERT_TRUE(store.accept(author, 0, 43));
  ASSERT_TRUE(store.setHop(author, 1, 0));
  store.begin(&fs, author);
  ASSERT_TRUE(store.healthy(author));
  EXPECT_EQ(now + 120, store.restartFloor());
  EXPECT_EQ(96u, store.config().reserved);
  EXPECT_FALSE(store.config().windows[0].accepts(42));
  EXPECT_FALSE(store.config().windows[0].accepts(43));
}

TEST_F(HopWire, TimeReservationSurvivesCompactionAndInterruptedWrites) {
  MockFS fs;
  mesh::f1::Storage store;
  store.begin(&fs, author);
  auto& config = store.edit();
  memcpy(config.network, scope.network, 16);
  strcpy(config.scope, "#bench");
  ASSERT_TRUE(store.save(author));
  ASSERT_TRUE(store.setHop(author, 2, 0));
  auto revision = store.revision();
  uint32_t now = 1800000000;
  for (int i = 0; i < 32; ++i, now += 121) {
    if (i == 1 || i == 15) {
      bool complete = false;
      for (int step = 0; !complete && step < 2000; ++step) {
        auto cut = fs;
        mesh::f1::Storage copy;
        copy.begin(&cut, author);
        ASSERT_TRUE(copy.healthy(author));
        cut.mutations_before_cut = step;
        complete = copy.reserveTime(author, now);
        EXPECT_EQ(complete, copy.healthy(author));
        cut.mutations_before_cut = -1;
        copy.begin(&cut, author);
        if (complete) ASSERT_TRUE(copy.healthy(author));
        if (copy.healthy(author))
          EXPECT_EQ(complete ? now + 120 : now - 1, copy.restartFloor());
        else EXPECT_EQ(0, copy.hopMode());
      }
      ASSERT_TRUE(complete);
    }
    ASSERT_TRUE(store.reserveTime(author, now));
    store.begin(&fs, author);
    ASSERT_TRUE(store.healthy(author));
    EXPECT_EQ(now + 120, store.restartFloor());
    EXPECT_EQ(revision, store.revision());
  }
  fs.files["/f1.b"].back() ^= 1;
  store.begin(&fs, author);
  EXPECT_FALSE(store.healthy(author));
  EXPECT_FALSE(store.reserveTime(author, now));
}

TEST_F(HopWire, EndpointChecksClockAndCancelsAfterPersistedProfileChange) {
  mesh::f1::Storage store;
  MockFS fs;
  store.begin(&fs, author);
  auto& cfg = store.edit();
  memcpy(cfg.network, scope.network, 16);
  strcpy(cfg.scope, "#bench");
  ASSERT_TRUE(store.save(author));
  ASSERT_TRUE(store.setHop(author, 2, 0));
  Endpoint endpoint;
  TransportKey domain{};
  memcpy(domain.key, scope.region, 16);
  constexpr uint32_t now = 1800000000;
  EXPECT_FALSE(endpoint.sync(store, author, domain, 0, 0));
  ASSERT_TRUE(endpoint.sync(store, author, domain, 0, now));
  mesh::Packet packet;
  packet.payload_len = group.length;
  memcpy(packet.payload, group.payload, group.length);
  ASSERT_TRUE(endpoint.originate(author, rng, packet, 2));
  ASSERT_TRUE(endpoint.pump(pool, author, 0, 3, 4));
  auto* p = pool.getNextOutbound(0);
  ASSERT_NE(nullptr, p);
  ASSERT_TRUE(endpoint.permit(*p));
  ASSERT_TRUE(store.setHop(author, 1, 0));
  ASSERT_TRUE(endpoint.sync(store, author, domain, 0, now + 1));
  EXPECT_FALSE(endpoint.permit(*p));
  EXPECT_TRUE(endpoint.tx.busy());
  endpoint.tx.finish(*p, false);
  pool.free(p);
  EXPECT_FALSE(endpoint.tx.busy());
  EXPECT_FALSE(endpoint.sync(store, author, domain, 0, now));
  EXPECT_FALSE(endpoint.originate(author, rng, packet, 2));
}
TEST_F(HopWire, StatusIsDirectSignedScopedAndBoundToOneChallenge) {
  status::Observation view;
  view.select(a.self.pub_key, true);
  status::Channel client, repeater;
  status::Report query{}, received{}, answer{};
  memcpy(query.to, a.self.pub_key, PUB_KEY_SIZE);
  rng.random(query.nonce, sizeof query.nonce);
  ASSERT_TRUE(client.queue(pool, author, scope, 1, query, 100, 0));
  view.started(query, 100);
  auto* p = pool.getNextOutbound(0);
  ASSERT_NE(nullptr, p);
  EXPECT_TRUE(p->hasTransportCodes());
  EXPECT_EQ(173, p->getRawLength());
  EXPECT_TRUE(p->isRouteDirect());
  ASSERT_TRUE(client.permit(*p, scope, author, 1, 100));
  EXPECT_FALSE(client.permit(*p, scope, author, 2, 100));
  EXPECT_FALSE(client.permit(*p, scope, author, 1, 120));
  air.len = p->writeTo(air.bytes);
  dispatcher.loop();
  client.finish(*p);
  pool.free(p);
  EXPECT_FALSE(client.canSend(129));
  EXPECT_TRUE(client.canSend(130));
  ASSERT_EQ(1, dispatcher.delivered);
  EXPECT_FALSE(status::verify(dispatcher.received, scope, a.self, 94, received));
  EXPECT_TRUE(status::verify(dispatcher.received, scope, a.self, 95, received));
  EXPECT_FALSE(status::verify(dispatcher.received, scope, a.self, 120, received));
  EXPECT_FALSE(status::verify(dispatcher.received, scope, b.self, 100, received));
  auto wrongScope = scope;
  wrongScope.network[2] ^= 1;
  EXPECT_FALSE(status::verify(dispatcher.received, wrongScope, a.self, 100, received));
  ASSERT_TRUE(repeater.inspect(dispatcher.received, scope, a.self, 101, received));
  EXPECT_FALSE(repeater.inspect(dispatcher.received, scope, a.self, 101, received));
  EXPECT_TRUE(author.matches(received.from));
  memcpy(answer.to, received.from, PUB_KEY_SIZE);
  memcpy(answer.nonce, received.nonce, 16);
  answer.mode = 2;
  answer.decision = 1;
  answer.response = 1;
  strcpy(answer.name, "North Hill");
  ASSERT_TRUE(repeater.queue(pool, a.self, scope, 8, answer, 101, 0));
  p = pool.getNextOutbound(0);
  ASSERT_NE(nullptr, p);
  ASSERT_TRUE(repeater.permit(*p, scope, a.self, 8, 102));
  EXPECT_FALSE(repeater.permit(*p, scope, a.self, 9, 102));
  air.len = p->writeTo(air.bytes);
  dispatcher.loop();
  repeater.finish(*p);
  pool.free(p);
  ASSERT_EQ(2, dispatcher.delivered);
  auto altered = dispatcher.received;
  altered.payload[offsetof(status::Report, decision)] = 2;
  altered.transport_codes[0] = wire::code(altered, scope);
  EXPECT_FALSE(client.inspect(altered, scope, author, 102, received));
  EXPECT_STREQ("UNCONFIRMED", view.accessText(102));
  ASSERT_TRUE(client.inspect(dispatcher.received, scope, author, 103, received));
  auto wrong = received;
  wrong.nonce[5] ^= 1;
  EXPECT_FALSE(view.accept(wrong, 103));
  ASSERT_TRUE(view.accept(received, 103));
  EXPECT_FALSE(view.accept(received, 104));
  EXPECT_STREQ("North Hill", view.name);
  EXPECT_STREQ("SECURE", view.modeText(104));
  EXPECT_STREQ("ALLOWED", view.accessText(104));
  EXPECT_STREQ("--", view.txText(104));
  EXPECT_STREQ("STALE", view.accessText(223));
  EXPECT_STREQ("STALE", view.modeText(223));
}

TEST_F(HopTrust, SilenceRevocationAndForwardingHaveSeparateEvidence) {
  status::Observation view;
  view.select(a.self.pub_key, false);
  EXPECT_STREQ("UNVERIFIED", view.modeText(100));
  status::Report query{};
  rng.random(query.nonce, 16);
  view.started(query, 100);
  status::Report report = query;
  report.response = 1;
  report.mode = 1;
  report.decision = 2;
  memcpy(report.from, a.self.pub_key, 32);
  EXPECT_FALSE(view.accept(report, 101));
  view.select(a.self.pub_key, true);
  view.started(query, 102);
  EXPECT_STREQ("CHECKING", view.modeText(103));
  EXPECT_STREQ("NO REPLY", view.modeText(122));
  EXPECT_STREQ("UNCONFIRMED", view.accessText(122));
  EXPECT_FALSE(view.accept(report, 123));
  view.started(query, 132);
  ASSERT_TRUE(view.accept(report, 133));
  EXPECT_STREQ("DENIED", view.accessText(133));
  EXPECT_STREQ("PROTECTED", view.modeText(133));
  Digest id{};
  rng.random(id.bytes, sizeof id.bytes);
  view.sending(id, 140);
  ASSERT_TRUE(ingress());
  auto other = id;
  other.bytes[0] ^= 1;
  EXPECT_FALSE(view.observe(other, first, 141));
  first.count = 2;
  EXPECT_FALSE(view.observe(id, first, 141));
  first.count = 1;
  EXPECT_STREQ("UNCONFIRMED", view.txText(141));
  ASSERT_TRUE(view.observe(id, first, 142));
  EXPECT_STREQ("FORWARDED", view.txText(143));
  EXPECT_STREQ("DENIED", view.accessText(143));
  EXPECT_FALSE(view.observe(id, first, 144));
  view.select(b.self.pub_key, true);
  EXPECT_STREQ("--", view.txText(144));
  EXPECT_STREQ("UNCONFIRMED", view.accessText(144));
}

TEST_F(HopTrust, OledToggleDefaultsToCancelAndRetainsPinsAcrossRestart) {
  PageMenu menu;
  EXPECT_EQ(PageMenu::None, menu.press(false, 10));
  EXPECT_EQ(PageMenu::None, menu.press(false, 20));
  EXPECT_EQ(PageMenu::Back, menu.press(false, 30));
  EXPECT_EQ(PageMenu::None, menu.press(true, 50));
  menu.move(true, 51);
  menu.move(true, 52);
  EXPECT_EQ(PageMenu::None, menu.press(true, 53));
  menu.move(true, 54);
  EXPECT_EQ(PageMenu::Toggle, menu.press(true, 55));
  menu.press(false, 100);
  menu.press(false, 101);
  menu.move(false, 102);
  EXPECT_FALSE(menu.open(12102));

  mesh::f1::Storage store;
  MockFS fs;
  store.begin(&fs, author);
  auto& config = store.edit();
  memcpy(config.network, scope.network, 16);
  strcpy(config.scope, "#bench");
  auto& m = config.members[0];
  m.active = 1;
  m.role = 'R';
  memcpy(m.key, a.self.pub_key, PUB_KEY_SIZE);
  ASSERT_TRUE(store.save(author));
  ASSERT_TRUE(store.setHop(author, 2, 1));
  ASSERT_TRUE(store.setHop(author, 4, store.pins()));
  store.begin(&fs, author);
  ASSERT_TRUE(store.healthy(author));
  EXPECT_EQ(0, store.hopMode());
  EXPECT_EQ(2, store.configuredHop());
  ASSERT_TRUE(store.setHop(author, store.configuredHop(), store.pins()));
  store.begin(&fs, author);
  EXPECT_EQ(2, store.hopMode());
  EXPECT_EQ(Trust::Allowed, Endpoint::pinned(store, 'R', a.self.pub_key));
}

TEST_F(HopTrust, OledFramesFitWioDisplay) {
  struct Display {
    int x = 0, y = 0;
    void setCursor(int col, int row) { x = col; y = row; }
    void print(const char* line) {
      EXPECT_LE(x + strlen(line) * 6, 128u);
      EXPECT_LE(y + 8, 64);
      if (getenv("MCH_OLED_CAPTURE")) printf("TEXT %d %d %s\n", x, y, line);
    }
    void fillRect(int col, int row, int width, int height) {
      if (getenv("MCH_OLED_CAPTURE")) printf("RECT %d %d %d %d\n", col, row, width, height);
    }
  } display;
  status::Observation view;
  auto capture = [&](uint32_t now, bool enabled = true) {
    PageRows rows;
    rows.render(view, now, true, true, enabled);
    rows.draw(display);
  };
  capture(100, false);
  uint8_t key[PUB_KEY_SIZE] = {0xab, 0xcd, 0x42};
  view.select(key, false);
  capture(100);
  view.select(key, true);
  status::Report query{};
  query.nonce[0] = 1;
  view.started(query, 100);
  capture(101);
  capture(120);
  status::Report answer = query;
  answer.response = 1;
  memcpy(answer.from, key, sizeof key);
  strcpy(answer.name, "North Hill");
  answer.mode = 1;
  answer.decision = 2;
  view.started(query, 130);
  ASSERT_TRUE(view.accept(answer, 131));
  capture(132);
  answer.mode = 2;
  answer.decision = 1;
  view.started(query, 160);
  ASSERT_TRUE(view.accept(answer, 161));
  Digest id{};
  id.bytes[0] = 1;
  view.sending(id, 162);
  capture(163);
  Handoff relay{};
  memcpy(relay.relay, key, sizeof key);
  relay.count = 1;
  ASSERT_TRUE(view.observe(id, relay, 164));
  capture(173);
  capture(300);
  PageMenu menu;
  menu.press(true, 1);
  PageRows options;
  menu.render(options, true);
  options.draw(display);
  menu.move(true, 2);
  menu.move(true, 3);
  menu.press(true, 4);
  PageRows confirm;
  menu.render(confirm, true);
  confirm.draw(display);
  status::Observation empty;
  auto captureState = [&](bool healthy, bool configured, bool ready) {
    PageRows rows;
    rows.render(empty, 100, healthy, configured, configured, ready);
    rows.draw(display);
  };
  captureState(true, true, true);
  captureState(true, true, false);
  captureState(true, false, false);
  captureState(false, false, false);
}

TEST(HopClock, BoundedLeadPreservesReplayAndExpiry) {
  Replay replay{90};
  Digest id{};
  EXPECT_FALSE(replay.commit(100, 106, id));
  ASSERT_TRUE(replay.commit(100, 105, id));
  EXPECT_FALSE(replay.commit(100, 105, id));
  EXPECT_FALSE(replay.commit(105, 105, id));
  EXPECT_FALSE(replay.commit(104, 105, id));
  EXPECT_FALSE(replay.commit(224, 105, id));
  EXPECT_FALSE(replay.commit(225, 105, id));
  EXPECT_TRUE(replay.commit(225, 225, id));
  EXPECT_FALSE(inTimeWindow(UINT32_MAX, 1, 120));
  EXPECT_FALSE(inTimeWindow(1, UINT32_MAX, 120));
  EXPECT_TRUE(inTimeWindow(UINT32_MAX - 5, UINT32_MAX, 120));
}

TEST_F(HopWire, LeadNearReservationEndCannotReplayAfterRestart) {
  MockFS fs;
  mesh::f1::Storage store;
  store.begin(&fs, author);
  auto& config = store.edit();
  memcpy(config.network, scope.network, 16);
  strcpy(config.scope, "#bench");
  ASSERT_TRUE(store.save(author));
  ASSERT_TRUE(store.setHop(author, 2, 0));
  constexpr uint32_t now = 1800000000;
  ASSERT_TRUE(store.reserveTime(author, now));
  ASSERT_TRUE(store.reserveTime(author, now + 116));
  store.begin(&fs, author);
  ASSERT_TRUE(store.healthy(author));
  EXPECT_EQ(now + 236, store.restartFloor());
  Replay restarted{store.restartFloor()};
  EXPECT_FALSE(restarted.fresh(now + 236, now + 121));
}

TEST_F(HopWire, ClockRecoveryCrossesTwoRelaysWithLocalTrustOnly) {
  using hop_admission::clockAllowed;
  Node target(rng);
  auto allowRelay = [](Node& n, Node& peer) {
    ASSERT_EQ("OK ", n.cli("add allow repeater " + key(peer.self)).substr(0, 3));
  };
  allowRelay(a, b);
  allowRelay(b, a);
  allowRelay(b, target);
  allowRelay(target, b);
  for (auto mode : {"normal", "protected", "locked"}) {
    for (auto* n : {&a, &b, &target}) {
      n->cli(std::string("mode ") + mode);
      ASSERT_STREQ(mode, n->rules.modeName());
    }
    recovery::Channel client, firstRelay, secondRelay, server;
    recovery::Frame f{};
    uint32_t ms = 1000;
    auto transfer = [&](recovery::Channel& from, const mesh::LocalIdentity& signer,
                        recovery::Channel& to, const mesh::Identity& next, bool forward) {
      ASSERT_TRUE(from.queue(pool, f, scope, signer, forward, 1, 1, ms, 0));
      auto* packet = pool.getNextOutbound(0);
      ASSERT_NE(nullptr, packet);
      packet->received_over_radio = true;
      ms += 500;
      ASSERT_TRUE(to.receive(*packet, scope, next, ms, f));
      from.finish(*packet);
      pool.free(packet);
    };
    ASSERT_TRUE(client.session.begin(f, scope, author, target.self, a.self.pub_key, ms));
    for (unsigned round = 0; round < 2; ++round) {
      ASSERT_NO_FATAL_FAILURE(transfer(client, author, firstRelay, a.self, false));
      EXPECT_FALSE(clockAllowed(b.rules, f, false, false, 8));
      ASSERT_TRUE(clockAllowed(a.rules, f, false, false, 8));
      ASSERT_NO_FATAL_FAILURE(transfer(firstRelay, a.self, secondRelay, b.self, true));
      EXPECT_FALSE(clockAllowed(b.rules, f, false, false, 1));
      ASSERT_TRUE(clockAllowed(b.rules, f, false, false, 8));
      ASSERT_NO_FATAL_FAILURE(transfer(secondRelay, b.self, server, target.self, true));
      EXPECT_FALSE(clockAllowed(target.rules, f, true, false, 8));
      ASSERT_TRUE(clockAllowed(target.rules, f, true, true, 8));
      if (!round) {
        ASSERT_TRUE(server.session.challenge(f, scope, b.self.pub_key, ms));
      } else {
        uint32_t estimate = 0;
        ASSERT_TRUE(server.session.consume(f, scope, ms, estimate));
        EXPECT_EQ(1800000002u, estimate);
        f.step = recovery::Receipt;
        wire::writeTime(f.data + 18, estimate);
      }
      ASSERT_NO_FATAL_FAILURE(transfer(server, target.self, secondRelay, b.self, false));
      ASSERT_TRUE(clockAllowed(b.rules, f, false, false, 8));
      ASSERT_NO_FATAL_FAILURE(transfer(secondRelay, b.self, firstRelay, a.self, true));
      ASSERT_TRUE(clockAllowed(a.rules, f, false, false, 8));
      ASSERT_NO_FATAL_FAILURE(transfer(firstRelay, a.self, client, author, true));
      if (!round) ASSERT_TRUE(client.session.commit(f, scope, ms, 1800000000));
      else EXPECT_TRUE(client.session.matches(f, scope, ms));
    }
  }
}

TEST_F(HopWire, ClockRecoveryRechecksProofScopeQueueAndDuplicate) {
  recovery::Channel sender, relay, target;
  recovery::Frame f{};
  ASSERT_TRUE(sender.session.begin(f, scope, author, b.self, a.self.pub_key, 1000));
  ASSERT_TRUE(sender.queue(pool, f, scope, author, false, 1, 2, 1000, 0));
  auto* p = pool.getNextOutbound(0);
  ASSERT_NE(nullptr, p);
  ASSERT_EQ(254, p->getRawLength());
  EXPECT_FALSE(sender.permit(*p, scope, author, 2, 2, 1001));
  EXPECT_FALSE(sender.permit(*p, scope, author, 1, 3, 1001));
  EXPECT_FALSE(sender.permit(*p, scope, author, 1, 2, 61000));
  ASSERT_TRUE(sender.permit(*p, scope, author, 1, 2, 1001));
  air.len = p->writeTo(air.bytes);
  dispatcher.loop();
  ASSERT_EQ(1, dispatcher.delivered);
  sender.finish(*p);
  pool.free(p);
  auto copy = dispatcher.received;
  Scope wrong = scope;
  wrong.network[0]++;
  EXPECT_FALSE(relay.receive(copy, wrong, a.self, 2000, f));
  ASSERT_TRUE(relay.receive(copy, scope, a.self, 2500, f));
  EXPECT_FALSE(relay.receive(copy, scope, a.self, 3000, f));
  ASSERT_TRUE(relay.queue(pool, f, scope, a.self, true, 1, 1, 3100, 0));
  p = pool.getNextOutbound(0);
  ASSERT_NE(nullptr, p);
  p->received_over_radio = true;
  copy = *p;
  copy.payload[offsetof(recovery::Frame, proof)] ^= 1;
  copy.transport_codes[0] = wire::code(copy, scope);
  EXPECT_FALSE(target.receive(copy, scope, b.self, 4000, f));
  ASSERT_TRUE(target.receive(*p, scope, b.self, 4500, f));
  EXPECT_EQ(1, f.hops);
  EXPECT_TRUE(a.self.matches(f.sender));
  EXPECT_TRUE(b.self.matches(f.destination()));
  relay.finish(*p);
  pool.free(p);
}

TEST_F(HopWire, ClockWriteNeedsOutstandingChallengeAndIsSingleUse) {
  recovery::Session client, server;
  recovery::Frame f{};
  ASSERT_TRUE(client.begin(f, scope, author, b.self, author.pub_key, 1000));
  ASSERT_TRUE(server.challenge(f, scope, a.self.pub_key, 2000));
  auto other = f;
  other.data[0] ^= 1;
  EXPECT_FALSE(client.commit(other, scope, 3000, 1800000000));
  ASSERT_TRUE(client.commit(f, scope, 3000, 1800000000));
  other = f;
  other.data[0] ^= 1;
  uint32_t estimate = 0;
  EXPECT_FALSE(server.consume(other, scope, 4000, estimate));
  auto timed = server;
  EXPECT_FALSE(timed.consume(f, scope, 62000, estimate));
  EXPECT_FALSE(recovery::Session{}.consume(f, scope, 4000, estimate));
  ASSERT_TRUE(server.consume(f, scope, 4000, estimate));
  EXPECT_EQ(1800000001u, estimate);
  EXPECT_FALSE(server.consume(f, scope, 4001, estimate));
  f.step = recovery::Receipt;
  EXPECT_TRUE(client.matches(f, scope, 5000));
  client.cancel();
  EXPECT_FALSE(client.matches(f, scope, 5001));
}

} // namespace
