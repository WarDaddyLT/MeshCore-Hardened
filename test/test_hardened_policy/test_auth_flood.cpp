#include <gtest/gtest.h>
#include <helpers/AuthFlood.h>
#include <helpers/StaticPoolPacketManager.h>
#include <vector>

namespace {
using namespace mesh;
using namespace mesh::f1;
class Seeds : public RNG {
  unsigned offset = 0;

public:
  void random(uint8_t *out, size_t n) override {
    for (unsigned i = 0; i < n; ++i)
      out[i] = offset + i;
    offset += n;
  }
};

std::string hex(const uint8_t *bytes, size_t length) {
  char result[129]{};
  Utils::toHex(result, bytes, length);
  for (char &ch : result)
    ch = tolower(ch);
  return result;
}
std::string digest(const uint8_t *data, size_t n) {
  uint8_t result[32];
  Utils::sha256(result, 32, data, n);
  return hex(result, 32);
}
std::string wire(const Packet &p) {
  uint8_t bytes[255];
  return digest(bytes, p.writeTo(bytes));
}

struct Network {
  Seeds rng;
  LocalIdentity devices[6];
  Profile cfg{};
  TransportKey key{};
  Transcript t;
  Network() {
    cfg.enabled = 1;
    cfg.width = 2;
    cfg.limit = 8;
    for (int i = 0; i < 16; ++i)
      cfg.network[i] = 0x90 + i;
    Utils::fromHex(key.key, 16, "997132bea4e4292b5e57a1e47abd9f69");
    for (int j = 0; j < 6; ++j) {
      devices[j] = LocalIdentity(&rng);
      auto &m = cfg.members[j];
      m.active = 1;
      m.role = j ? 'R' : 'C';
      memcpy(m.key, devices[j].pub_key, 32);
      for (int i = 0; i < 16; ++i)
        m.generation[i] = 0xa0 + 16 * j + i;
      t.reference(m, cfg.network);
    }
  }
  Message start(unsigned seq, bool large = false) {
    uint8_t psk[32]{}, plain[165] = { 0, 0xf1, 0x53, 0x65, 0, 'T', 'e', 's', 't', ':', ' ', 'h', 'i' };
    if (large) memset(plain + 11, 'X', 154);
    if (key.isNull())
      for (int i = 0; i < 16; ++i)
        psk[i] = i;
    else
      Utils::fromHex(psk, 16, "8b3387e9c5cdea6ac9e5edbaa115cd72");
    Message m{};
    Utils::sha256(m.inner.payload, 1, psk, 16);
    m.inner.payload_len = 1 + Utils::encryptThenMAC(psk, m.inner.payload + 1, plain, large ? 165 : 13);
    EXPECT_TRUE(m.originate(t, cfg, key, 0, devices[0], seq));
    return m;
  }
  Packet send(const Message &m, int node = 0, unsigned i = 0) {
    Packet p;
    EXPECT_TRUE(m.encode(t, cfg, key, node, devices[node], i, p));
    return p;
  }
  Message *receive(Receiver &r, const Packet &p, unsigned now = 0) {
    return r.receive(p, cfg, key, now, [](const Member &) { return true; });
  }
};

TEST(AuthFlood, IndependentVectors) {
  Network n;
  auto msg = n.start(1);
  EXPECT_EQ("982950fec9658349215a8126251b4ca30b4768ed19b3c76792cdbe21570b80b5", digest(n.t.bytes, n.t.size));
  EXPECT_EQ("112a86ea8e52ee6a7481f9e218ad956e9e1c77", hex(msg.inner.payload, 19));
  const char *hashes[] = { "c872dac4f2aac8fd6132fbdf3dddcda95041ad477bee0fe54b460d39e816881c",
                           "9671390c8af086873bfad7baddd6a4ee5cd7ffe6a4b58713bd9e8a21fb5273f8",
                           "3a1b732fc833df596d1b6d5feab6d9d47682f6de0458d07729e29507795dce64" };
  Receiver r;
  for (int i = 0; i < 3; ++i) {
    if (i) ASSERT_TRUE(msg.append(n.devices[i]));
    auto p = n.send(msg, i);
    EXPECT_EQ(168 + i * 2, p.getRawLength());
    EXPECT_EQ(hashes[i], wire(p));
    auto *result = n.receive(r, p);
    ASSERT_NE(nullptr, result);
    msg = *result;
  }
  EXPECT_EQ("29ac2543", hex(msg.inner.path, 4));
  msg = n.start(33, true);
  EXPECT_EQ("b2514081f0c77385d0ec676451426b1c9b020ba9f51109d8739a165610aa792b", wire(n.send(msg)));
  EXPECT_EQ("a84fb9b6c3d7f77aa48fa600ca01039fe4842a1ec139b652db8bbc18f8613fb1", wire(n.send(msg, 0, 1)));
  n.key = {};
  n.cfg.width = 3;
  msg = n.start(34, true);
  EXPECT_EQ("f7f2d7f25d71b72753ac651b8362f94f1bea9f4c09c4b72d7e81339d2662adb8", digest(n.t.bytes, n.t.size));
  uint8_t hash[8];
  msg.inner.calculatePacketHash(hash);
  EXPECT_EQ("d932b3666ad75131", hex(hash, 8));
  for (int i = 0; i < 3; ++i)
    EXPECT_EQ(i ? 205 : 204, n.send(msg, 0, i).getRawLength());
  EXPECT_EQ("026c69fcc4684eaa48d4ae8a675057c553708799234bab16ececf08f08362581", wire(n.send(n.start(35))));
}
} // namespace

namespace {
TEST(AuthFlood, EverySizeAndFinalHop) {
  Network n;
  for (unsigned scoped : { 1, 0 }) {
    if (!scoped) n.key = {};
    for (n.cfg.width = 2; n.cfg.width <= 3; ++n.cfg.width)
      for (n.cfg.limit = 1; n.cfg.limit * n.cfg.width <= 24; ++n.cfg.limit)
        for (unsigned size = 19; size <= 179; size += 16) {
          Message m{};
          m.inner.payload_len = size;
          memset(m.inner.payload, 7, size);
          ASSERT_TRUE(m.originate(n.t, n.cfg, n.key, 0, n.devices[0], 37));
          for (int h = 0; h < n.cfg.limit; h++)
            ASSERT_TRUE(m.append(n.devices[1]));
          ASSERT_FALSE(m.append(n.devices[1]));
          Receiver r;
          for (int i = m.fragments() - 1; i >= 0; --i) {
            auto p = n.send(m, 1, i);
            ASSERT_LE(p.getRawLength(), 255);
            EXPECT_EQ(i == 0, n.receive(r, p) != nullptr);
            --p.payload_len;
            EXPECT_FALSE(valid(p));
          }
        }
  }
}

TEST(AuthFlood, WrongCredentialsFragmentsAndProof) {
  Network n;
  auto m = n.start(1, true);
  auto a = n.send(m), b = n.send(m, 0, 1);
  Receiver r;
  EXPECT_FALSE(n.receive(r, b));
  EXPECT_FALSE(n.receive(r, b));
  b.payload[11] ^= 1;
  EXPECT_FALSE(n.receive(r, b));
  EXPECT_TRUE(n.receive(r, a));
  n.cfg.network[0] ^= 1;
  EXPECT_FALSE(n.receive(r, a, 1100));
  n.cfg.network[0] ^= 1;
  ASSERT_TRUE(m.append(n.devices[1]));
  auto p = n.send(m, 1);
  p.path[0] ^= 1;
  EXPECT_FALSE(n.receive(r, p, 2200));
  EXPECT_FALSE(r.receive(a, n.cfg, n.key, 3200, [](const Member &) { return false; }));
  n.cfg.members[3] = n.cfg.members[0];
  EXPECT_EQ(-1, n.cfg.lookup(a.payload + 1, 'C'));
  n.cfg.members[3] = {};
  m.proof[0] ^= 1;
  EXPECT_FALSE(n.receive(r, n.send(m, 1), 4300));
  EXPECT_FALSE(n.receive(r, n.send(m, 1, 1), 4300));
  n.key.key[0] ^= 1;
  EXPECT_FALSE(n.receive(r, a, 5500));
  n.key.key[0] ^= 1;
  n.cfg.members[0].generation[0] ^= 1;
  EXPECT_FALSE(n.receive(r, a, 6900));
}

TEST(AuthFlood, ReplayCompactionAndFaults) {
  Network n;
  Window w{};
  ASSERT_TRUE(w.take(65));
  EXPECT_TRUE(w.take(2));
  EXPECT_FALSE(w.take(1));
  EXPECT_FALSE(w.take(2));
  EXPECT_TRUE(w.take(129));
  EXPECT_FALSE(w.take(65));
  MockFS fs;
  auto &id = n.devices[1];
  Storage store;
  store.begin(&fs, id);
  store.edit() = n.cfg;
  ASSERT_TRUE(store.save(id));
  for (int i = 1; i <= 35; ++i) {
    auto stale = fs.files;
    ASSERT_TRUE(store.accept(id, 0, i));
    Storage boot;
    boot.begin(&fs, id);
    ASSERT_TRUE(boot.healthy(id));
    EXPECT_FALSE(boot.config().windows[0].accepts(i));
    for (auto path : { "/f1.a", "/f1.b", "/f1.head" }) {
      MockFS cut = fs;
      cut.files[path] = stale[path];
      boot.begin(&cut, id);
      EXPECT_FALSE(boot.healthy(id));
    }
    MockFS both = fs;
    both.files["/f1.a"] = stale["/f1.a"];
    both.files["/f1.b"] = stale["/f1.b"];
    boot.begin(&both, id);
    EXPECT_FALSE(boot.healthy(id));
  }
  fs.fail_writes = true;
  EXPECT_FALSE(store.accept(id, 0, 36));
  EXPECT_FALSE(store.healthy(id));
  fs.fail_writes = false;
  store.begin(&fs, id);
  fs.fail_rename = true;
  store.edit().enabled = 0;
  EXPECT_FALSE(store.save(id));
  store.begin(&fs, id);
  EXPECT_FALSE(store.healthy(id));
}

TEST(AuthFlood, ForcedChainsDiamondLoopAndBranchLoss) {
  Network n;
  MockFS files[6];
  Service nodes[6];
  for (int i = 0; i < 6; ++i) {
    nodes[i].begin(&files[i], n.devices[i]);
    nodes[i].store.edit() = n.cfg;
    ASSERT_TRUE(nodes[i].store.save(n.devices[i]));
  }
  using Frames = std::vector<Packet>;
  StaticPoolPacketManager pool(10);
  unsigned now = 0;
  int deliveries = 0;
  auto hop = [&](int node, const Frames &incoming) {
    now += 2000;
    auto &s = nodes[node];
    auto &id = n.devices[node];
    Frames output;
    for (auto &p : incoming) {
      auto *msg = s.receive(p, s.config(), n.key, now, [](const Member &) { return true; });
      if (!msg) continue;
      EXPECT_TRUE(s.commit(id, *msg));
      if (node == 5) {
        uint8_t secret[32]{}, plain[184]{};
        Utils::fromHex(secret, 16, "8b3387e9c5cdea6ac9e5edbaa115cd72");
        EXPECT_GT(Utils::MACThenDecrypt(secret, plain, msg->inner.payload + 1, msg->inner.payload_len - 1),
                  0);
        EXPECT_EQ(0, memcmp(plain + 5, "Test: ", 6));
        ++deliveries;
        continue;
      }
      EXPECT_TRUE(msg->append(id));
      EXPECT_TRUE(
          s.queue(pool, *msg, id, node, n.key, now, 0, false, [](Packet *, unsigned) { return true; }));
      while (auto *frame = pool.getNextOutbound(now)) {
        EXPECT_TRUE(s.pending(*frame));
        output.push_back(*frame);
        s.completed(*frame, true);
        pool.free(frame);
      }
    }
    return output;
  };
  for (int i : { 1, 2 }) {
    auto m = n.start(i);
    auto first = hop(i, { n.send(m) });
    ASSERT_EQ(1, first.size());
    auto second = hop(3 - i, first);
    ASSERT_EQ(1, second.size());
    hop(5, second);
    hop(5, second);
    EXPECT_EQ(i, deliveries);
  }
  for (int i = 3; i <= 5; ++i) {
    auto m = n.start(i, true);
    auto first = hop(1, { n.send(m, 0, 1), n.send(m) });
    ASSERT_EQ(2, first.size());
    Frames left, right;
    if (i != 4) left = hop(2, first);
    if (i != 5) right = hop(3, first);
    auto merged = hop(4, left.empty() ? right : left);
    ASSERT_EQ(2, merged.size());
    EXPECT_TRUE(hop(4, right).empty());
    EXPECT_TRUE(hop(1, merged).empty());
    hop(5, merged);
    nodes[5].begin(&files[5], n.devices[5]);
    hop(5, merged);
    EXPECT_EQ(i, deliveries);
  }
  EXPECT_EQ(pool.getFreeCount(), 10);
}

TEST(AuthFlood, EnrollmentFreezeRotationReservationAndQueue) {
  Network n;
  Service s;
  MockFS fs;
  auto &id = n.devices[0];
  s.begin(&fs, id);
  auto cli = [&](std::string args, bool frozen = false) {
    char reply[130]{};
    s.command(
        args.c_str(), reply, id, 'C', "wio", s.config().enabled, frozen, true,
        [](const Member &) { return true; }, [](const char *name) { return *name == '#'; });
    return std::string(reply);
  };
  auto pk = hex(id.pub_key, 32);
  auto bind = "bind client " + pk + " " + hex(n.cfg.members[0].generation, 16);
  EXPECT_NE("OK", cli(bind));
  ASSERT_EQ("OK", cli("net " + hex(n.cfg.network, 16)));
  EXPECT_NE("OK", cli(bind, true));
  ASSERT_EQ("OK", cli(bind));
  ASSERT_EQ("OK", cli("scope #lt"));
  ASSERT_EQ("OK", cli("on"));
  ASSERT_EQ("OK", cli("tx signed"));
  EXPECT_NE("OK", cli("off"));
  EXPECT_NE("OK", cli("path 3 9"));
  EXPECT_EQ(1, s.next(id));
  s.begin(&fs, id);
  EXPECT_EQ(33, s.next(id));
  StaticPoolPacketManager pool(5);
  auto m = n.start(34, true);
  auto admit = [](Packet *, unsigned) { return true; };
  EXPECT_FALSE(s.queue(pool, m, id, 0, n.key, 0, 0, false, [](Packet *, unsigned i) { return i == 0; }));
  EXPECT_EQ(5, pool.getFreeCount());
  ASSERT_TRUE(s.queue(pool, m, id, 0, n.key, 0, 0, false, admit));
  EXPECT_FALSE(s.queue(pool, m, id, 0, n.key, 0, 0, false, admit));
  ASSERT_EQ("OK", cli("remove client " + pk));
  while (auto *p = pool.getNextOutbound(0)) {
    EXPECT_FALSE(s.pending(*p));
    s.completed(*p, false);
    pool.free(p);
  }
  EXPECT_EQ(0, s.stats.pending);
  ASSERT_EQ("OK", cli("bind client " + pk + " " + std::string(32, 'a')));
  ASSERT_EQ("OK", cli("remove client " + pk));
  EXPECT_NE("OK", cli(bind));
}
} // namespace

#include <helpers/GroupText.h>
namespace {
class TestRadio : public Radio, public MillisecondClock {
public:
  unsigned long now = 0;
  unsigned sent = 0;
  bool complete = true;
  unsigned long getMillis() override { return now; }
  int recvRaw(uint8_t *, int) override { return 0; }
  uint32_t getEstAirtimeFor(int len) override { return len; }
  float packetScore(float, int) override { return 0; }
  bool startSendRaw(const uint8_t *, int) override {
    ++sent;
    return true;
  }
  bool isSendComplete() override { return complete; }
  void onSendFinished() override {}
  bool isInRecvMode() const override { return true; }
};
class Scheduled : public Dispatcher {
public:
  Service &service;
  bool permitted = true;
  Scheduled(TestRadio &r, PacketManager &q, Service &s) : Dispatcher(r, r, q), service(s) {}
  DispatcherAction onRecvPacket(Packet *) override { return ACTION_RELEASE; }
  bool permitAuthTransmit(const Packet &p) override { return permitted && service.pending(p); }
  void logTx(Packet *p, int) override { service.completed(*p, true); }
  void logTxFail(Packet *p, int) override { service.completed(*p, false); }
};

TEST(AuthFlood, TimeoutChargesFullFrameAndDefersUntilRefill) {
  struct Limited : Scheduled {
    using Scheduled::Scheduled;
    unsigned admissions = 0;
    unsigned long getDutyCycleWindowMs() const override { return 600; }
    bool deferAuthTransmit(const Packet &) override {
      ++admissions;
      return false;
    }
  };
  TestRadio radio;
  StaticPoolPacketManager pool(8);
  Service service;
  Limited dispatcher(radio, pool, service);
  dispatcher.begin();
  Network n;
  MockFS fs;
  auto &id = n.devices[0];
  service.begin(&fs, id);
  service.store.edit() = n.cfg;
  ASSERT_TRUE(service.store.save(id));
  for (unsigned seq = 1; seq <= 2; ++seq)
    ASSERT_TRUE(service.queue(pool, n.start(seq), id, 0, n.key, 1, 0, false,
                              [](Packet *, unsigned) { return true; }));
  radio.complete = false;
  radio.now = 100;
  dispatcher.loop();
  ASSERT_EQ(1, radio.sent);
  radio.now += 300;
  dispatcher.loop();
  // 300 - 168 = 132 ms. Above the stock threshold, below the next frame.
  EXPECT_EQ(132, dispatcher.getRemainingTxBudget());
  EXPECT_EQ(0, dispatcher.getTotalAirTime());
  EXPECT_EQ(1, service.stats.failed);
  EXPECT_EQ(1, service.stats.pending);
  EXPECT_EQ(1, radio.sent);
  EXPECT_EQ(1, dispatcher.admissions);
  EXPECT_EQ(1, pool.getOutboundTotal());
  radio.complete = true;
  radio.now += 1001;
  dispatcher.loop();
  EXPECT_EQ(2, radio.sent);
  EXPECT_EQ(2, dispatcher.admissions);
  radio.now += 168;
  dispatcher.loop();
  EXPECT_EQ(132, dispatcher.getRemainingTxBudget());
  EXPECT_EQ(168, dispatcher.getTotalAirTime());
  EXPECT_EQ(1, service.stats.messages);
  EXPECT_EQ(0, service.stats.pending);
  EXPECT_EQ(8, pool.getFreeCount());
}

TEST(AuthFlood, RadioParserAndCancellationBetweenFragments) {
  TestRadio radio;
  StaticPoolPacketManager pool(8);
  Service service;
  Scheduled dispatcher(radio, pool, service);
  dispatcher.begin();
  Network n;
  MockFS fs;
  auto &id = n.devices[0];
  service.begin(&fs, id);
  service.store.edit() = n.cfg;
  ASSERT_TRUE(service.store.save(id));
  auto msg = n.start(1, true);
  auto p = n.send(msg);
  uint8_t raw[256];
  int length = p.writeTo(raw);
  Packet parsed;
  EXPECT_FALSE(parsed.readFrom(raw, length));
  for (int i = 0; i < length; ++i)
    EXPECT_FALSE(dispatcher.tryParsePacket(&parsed, raw, i));
  ASSERT_TRUE(dispatcher.tryParsePacket(&parsed, raw, length));
  EXPECT_EQ(wire(p), wire(parsed));
  EXPECT_FALSE(dispatcher.tryParsePacket(&parsed, raw, length + 1));
  raw[0] = 0x14;
  EXPECT_FALSE(dispatcher.tryParsePacket(&parsed, raw, length));
  ASSERT_TRUE(service.queue(pool, msg, id, 0, n.key, 1, 0, false, [](Packet *, unsigned) { return true; }));
  radio.now = 100;
  dispatcher.loop();
  EXPECT_EQ(1, radio.sent);
  EXPECT_EQ(0, service.stats.frames);
  dispatcher.permitted = false;
  radio.now += 1000;
  dispatcher.loop();
  radio.now += 1000;
  dispatcher.loop();
  EXPECT_EQ(1, service.stats.frames);
  EXPECT_EQ(0, service.stats.messages);
  EXPECT_EQ(1, service.stats.failed);
  EXPECT_EQ(8, pool.getFreeCount());
}

TEST(AuthFlood, StockCommandBodyAndUtf8Limit) {
  const uint8_t request[] = { 3, 0, 0, 0, 0xf1, 0x53, 0x65, 'h', 'i' };
  uint32_t stamp;
  memcpy(&stamp, request + 3, 4);
  uint8_t plain[165], psk[32]{}, body[19]{ 0x11 };
  const auto *text = (const char *)request + 7;
  ASSERT_TRUE(Utils::fromHex(psk, 16, "8b3387e9c5cdea6ac9e5edbaa115cd72"));
  ASSERT_TRUE(validText(psk, 0x11, "Public", text, 2));
  EXPECT_FALSE(validText(psk, 0x10, "Public", text, 2));
  EXPECT_FALSE(validText(psk, 0x11, "", text, 2));
  for (bool stock : { true, false }) {
    int len = groupText(plain, 160, stamp, "Test", text, 2, stock);
    ASSERT_EQ(13, len);
    ASSERT_EQ(18, Utils::encryptThenMAC(psk, body + 1, plain, len));
    EXPECT_EQ("112a86ea8e52ee6a7481f9e218ad956e9e1c77", hex(body, 19));
  }
  std::string utf8(152, 'x');
  utf8 += "ė";
  ASSERT_EQ(154, utf8.size());
  EXPECT_EQ(165, groupText(plain, 160, stamp, "Test", utf8.data(), utf8.size(), false));
  utf8 += "a";
  EXPECT_EQ(0, groupText(plain, 160, stamp, "Test", utf8.data(), utf8.size(), false));
  EXPECT_EQ(165, groupText(plain, 160, stamp, "Test", utf8.data(), utf8.size(), true));
}

TEST(AuthFlood, ExportPreservesStockHistoryAndHash) {
  Network n;
  Service s;
  StaticPoolPacketManager pool(8);
  auto m = n.start(1);
  ASSERT_TRUE(m.append(n.devices[1]));
  ASSERT_TRUE(m.append(n.devices[2]));
  EXPECT_FALSE(s.config().exportText);
  ASSERT_TRUE(s.queue(pool, m, n.devices[2], 2, n.key, 0, 0, true, [](Packet *, unsigned) { return true; }));
  auto *p = pool.getNextOutbound(0);
  ASSERT_NE(nullptr, p);
  EXPECT_EQ(0x14, p->header);
  EXPECT_EQ("29ac2543", hex(p->path, 4));
  uint8_t hash[8];
  p->calculatePacketHash(hash);
  EXPECT_EQ("ca2f436b42457960", hex(hash, 8));
  EXPECT_EQ(0, memcmp(p->payload, m.inner.payload, 19));
  EXPECT_EQ(n.key.calcTransportCode(p), p->transport_codes[0]);
  s.completed(*p, true);
  EXPECT_EQ(1, s.stats.exports);
  pool.free(p);
}
} // namespace

#include "AuthFloodRelay.h"
#include "ChannelMatch.h"

#include <helpers/AuthFloodChat.h>
#include <helpers/SimpleMeshTables.h>

namespace {
struct Relay {
  Network &network;
  LocalIdentity &self;
  MockFS fs;
  Service service;
  RuleStore rules;
  SimpleMeshTables tables;
  StaticPoolPacketManager pool{ 12 };
  forward_traffic::Budget rates;
  auth_relay::Limits limits{ 8, 8, 8 };
  bool repeat = true, blockPublic = false;
  unsigned now = 0;

  Relay(Network &n, int index) : network(n), self(n.devices[index]) {
    rules.begin(&fs, self);
    service.begin(&fs, self);
    service.store.edit() = n.cfg;
    EXPECT_TRUE(service.store.save(self));
  }
  std::string command(const std::string &args) {
    char reply[150]{};
    bool sync = false;
    rules.handleCommand(args.c_str(), reply, self, nullptr, 0, network.rng, true, true, sync);
    return reply;
  }
  std::string allow(unsigned who) {
    auto result = command(std::string("add allow ") + (who ? "repeater " : "client ") +
                          hex(network.devices[who].pub_key, 32) + " local");
    EXPECT_EQ("OK ", result.substr(0, 3)) << result;
    return result.substr(3);
  }
  void receive(Packet packet, bool radio = true) {
    packet.received_over_radio = radio;
    if (!auth_relay::ready(service, rules, self, repeat)) return;
    now += 1001;
    auth_relay::forward(
        service, rules, self, packet, network.key, limits, pool, tables, rates, now,
        [&](const Packet *p) {
          return rules.trafficPolicy().drops(p->getPayloadType()) ||
                 (blockPublic && isPublicChannelPacket(p));
        },
        [&]() { return now; });
  }
  std::vector<Packet> drain() {
    std::vector<Packet> sent;
    while (auto *p = pool.getNextOutbound(now)) {
      bool allowed = auth_relay::ready(service, rules, self, repeat) &&
                     auth_relay::permitted(service, rules, self, *p, network.key, limits);
      if (allowed) sent.push_back(*p);
      service.completed(*p, allowed);
      pool.free(p);
    }
    return sent;
  }
};

TEST(AuthFlood, ProductionRelayPolicyAndRevocation) {
  Network n;
  Relay r(n, 1);
  auto p = n.send(n.start(1));
  r.receive(p);
  EXPECT_TRUE(r.drain().empty());
  auto allow = r.allow(0);
  r.repeat = false;
  r.receive(p);
  r.repeat = true;
  r.receive(p, false);
  r.blockPublic = true;
  r.receive(p);
  r.blockPublic = false;
  EXPECT_TRUE(r.drain().empty());
  r.receive(p);
  EXPECT_EQ(1, r.pool.getOutboundTotal());
  ASSERT_EQ("OK", r.command("delete " + allow));
  EXPECT_TRUE(r.drain().empty());
  r.allow(0);
  r.receive(p);
  EXPECT_TRUE(r.drain().empty());
  auto msg = n.start(2);
  ASSERT_TRUE(msg.append(n.devices[2]));
  p = n.send(msg, 2);
  r.receive(p);
  EXPECT_TRUE(r.drain().empty());
  r.allow(2);
  r.limits.all = 1;
  r.receive(p);
  EXPECT_TRUE(r.drain().empty());
  r.limits.all = 8;
  r.receive(p);
  ASSERT_EQ(1, r.pool.getOutboundTotal());
  ASSERT_EQ("OK ", r.command("add deny repeater " + hex(n.devices[2].pub_key, 32) + " local").substr(0, 3));
  EXPECT_TRUE(r.drain().empty());
  ASSERT_EQ("OK ", r.command("add deny client " + hex(n.devices[0].pub_key, 32) + " local").substr(0, 3));
  r.receive(n.send(n.start(3)));
  EXPECT_TRUE(r.drain().empty());
  EXPECT_EQ(12, r.pool.getFreeCount());
}

TEST(AuthFlood, CommandThroughMixedRelaysAndInbox) {
  Network n;
  Relay a(n, 1), b(n, 2), c(n, 3);
  a.allow(0);
  b.allow(0);
  c.allow(0);
  b.allow(1);
  c.allow(2);
  ASSERT_EQ("OK", a.command("mode protected"));
  ASSERT_EQ("OK", c.command("mode protected"));
  ASSERT_EQ(RuleStore::Normal, b.rules.mode());
  Service receiver;
  MockFS fs;
  SimpleMeshTables seen;
  receiver.begin(&fs, n.devices[5]);
  n.cfg.members[5].role = 'C';
  n.t.reference(n.cfg.members[5], n.cfg.network);
  n.cfg.rx = 2;
  receiver.store.edit() = n.cfg;
  ASSERT_TRUE(receiver.store.save(n.devices[5]));
  uint8_t cmd[] = { 3, 0, 0, 0, 0xf1, 0x53, 0x65, 'h', 'i' };
  uint8_t key[32]{};
  ASSERT_TRUE(Utils::fromHex(key, 16, "8b3387e9c5cdea6ac9e5edbaa115cd72"));
  auto send = [&](uint8_t channel, uint32_t stamp, const char *text, size_t length) {
    Message m{};
    uint8_t plain[165];
    int len = groupText(plain, 160, stamp, "Test", text, length, false);
    if (!len || channel != 0) return false;
    m.inner.payload[0] = 0x11;
    m.inner.payload_len = 1 + Utils::encryptThenMAC(key, m.inner.payload + 1, plain, len);
    if (!m.originate(n.t, n.cfg, n.key, 0, n.devices[0], 1)) return false;
    a.receive(n.send(m));
    return true;
  };
  ASSERT_FALSE(channelCommand(cmd, 7, send));
  cmd[1] = 1;
  ASSERT_FALSE(channelCommand(cmd, sizeof cmd, send));
  cmd[1] = 0;
  ASSERT_TRUE(channelCommand(cmd, sizeof cmd, send));
  auto frames = a.drain();
  ASSERT_EQ(1, frames.size());
  b.receive(frames[0]);
  frames = b.drain();
  ASSERT_EQ(1, frames.size());
  c.receive(frames[0]);
  frames = c.drain();
  ASSERT_EQ(1, frames.size());
  auto &packet = frames.front();
  packet.received_over_radio = true;
  auto deliver = [&](Packet &inner) {
    EXPECT_EQ(3, inner.getPathHashCount());
    uint8_t plain[184];
    int len = Utils::MACThenDecrypt(key, plain, inner.payload + 1, inner.payload_len - 1);
    EXPECT_EQ(16, len);
    EXPECT_EQ(0, memcmp(plain + 5, "Test: hi", 8));
    return len > 0;
  };
  inbox(receiver, n.devices[5], packet, n.key, 0, seen, deliver);
  inbox(receiver, n.devices[5], packet, n.key, 1000, seen, deliver);
  EXPECT_EQ(1, receiver.stats.delivered);
  EXPECT_EQ(1, receiver.stats.replay);
}

TEST(AuthFlood, LockedExportAndMixedOrder) {
  Network n;
  Relay r(n, 1);
  r.allow(0);
  r.service.store.edit().exportText = 1;
  ASSERT_TRUE(r.service.store.save(r.self));
  for (int seq = 1; seq <= 3; ++seq) {
    auto msg = n.start(seq);
    if (seq == 2) r.tables.markSeen(&msg.inner);
    if (seq == 3) ASSERT_EQ("OK", r.command("mode locked"));
    r.receive(n.send(msg));
    auto frames = r.drain();
    ASSERT_EQ(seq == 1 ? 2 : 1, frames.size());
    EXPECT_TRUE(header(frames[0].header));
    if (seq == 1) {
      EXPECT_EQ(0x14, frames[1].header);
      EXPECT_TRUE(r.tables.wasSeen(&msg.inner));
    }
  }
  ASSERT_EQ("OK", r.command("mode normal"));
  EXPECT_EQ(1, r.service.stats.exports);
  EXPECT_EQ(3, r.service.stats.messages);
}
} // namespace

namespace {
TEST(AuthFlood, PowerLossAtEachMutationAndCounterExhaustion) {
  Network n;
  MockFS fs;
  auto &id = n.devices[0];
  Storage base;
  base.begin(&fs, id);
  base.edit() = n.cfg;
  ASSERT_TRUE(base.save(id));
  ASSERT_EQ(Storage::snapshotBytes(), fs.files["/f1.cfg"].size());
  ASSERT_EQ(Storage::entryBytes(), fs.files["/f1.a"].size());
  for (int seq = 1; seq <= 16; ++seq) {
    if (seq == 2 || seq == 16) {
      bool complete = false;
      for (int i = 0; i < 2000 && !complete; ++i) {
        MockFS cut = fs;
        Storage active;
        active.begin(&cut, id);
        ASSERT_TRUE(active.healthy(id));
        cut.mutations_before_cut = i;
        complete = active.accept(id, 0, seq);
        cut.mutations_before_cut = -1;
        Storage reboot;
        reboot.begin(&cut, id);
        if (complete) ASSERT_TRUE(reboot.healthy(id));
        if (reboot.healthy(id)) {
          EXPECT_FALSE(reboot.config().windows[0].accepts(seq - 1));
          EXPECT_EQ(complete, !reboot.config().windows[0].accepts(seq));
        }
      }
      ASSERT_TRUE(complete);
    }
    ASSERT_TRUE(base.accept(id, 0, seq));
  }
  base.edit().reserved = UINT32_MAX - 31;
  ASSERT_TRUE(base.save(id));
  Service sender;
  sender.begin(&fs, id);
  EXPECT_EQ(0, sender.next(id));
  const auto rotate = [&](std::string args, bool physical = true) {
    char reply[130]{};
    sender.command(
        args.c_str(), reply, id, 'C', "wio", false, false, physical, [](const Member &) { return true; },
        [](const char *) { return true; });
    return std::string(reply);
  };
  auto pk = hex(id.pub_key, 32);
  ASSERT_EQ("OK", rotate("remove client " + pk));
  ASSERT_EQ("OK", rotate("bind client " + pk + " " + std::string(32, '7')));
  EXPECT_EQ(1, sender.next(id));
  EXPECT_NE("OK", rotate("recover " + hex(n.cfg.network, 16)));
  EXPECT_NE(0u, rotate("recover " + std::string(32, '8'), false).find("OK"));
  EXPECT_EQ(0u, rotate("recover " + std::string(32, '8')).find("OK"));
  EXPECT_EQ(-1, sender.config().self(id, 'C'));
  EXPECT_TRUE(sender.config().signedTx);
  EXPECT_FALSE(sender.config().enabled);
  EXPECT_EQ("88888888888888888888888888888888", hex(sender.config().network, 16));
  printf("F1 snapshot %zu, entry %zu, packet %zu, service %zu bytes on host\n", Storage::snapshotBytes(),
         Storage::entryBytes(), sizeof(Packet), sizeof(Service));
}

TEST(AuthFlood, BoundedWorkSeparatePathsExpiryAndReplayWindow) {
  Network n;
  auto a = n.start(1, true), b = a;
  ASSERT_TRUE(a.append(n.devices[1]));
  ASSERT_TRUE(b.append(n.devices[2]));
  Receiver r;
  EXPECT_FALSE(n.receive(r, n.send(a, 1, 0), 0));
  EXPECT_FALSE(n.receive(r, n.send(b, 2, 1), 10));
  EXPECT_TRUE(n.receive(r, n.send(a, 1, 1), 20));
  EXPECT_FALSE(n.receive(r, n.send(b, 2, 0), 600012));
  EXPECT_TRUE(n.receive(r, n.send(b, 2, 1), 600013));
  for (int i = 0; i < 3; i++)
    EXPECT_FALSE(n.receive(r, n.send(a, 1, 0), 600014));
  EXPECT_GT(r.stats.budget, 0u);
  r.clear();
  uint32_t now = UINT32_MAX - 20;
  EXPECT_FALSE(n.receive(r, n.send(a, 1, 0), now));
  EXPECT_TRUE(n.receive(r, n.send(a, 1, 1), 30));
  MockFS fs;
  Service s;
  s.begin(&fs, n.devices[1]);
  s.store.edit() = n.cfg;
  ASSERT_TRUE(s.store.save(n.devices[1]));
  for (auto seq : { 65, 63, 2 }) {
    ASSERT_TRUE(s.store.accept(n.devices[1], 0, seq));
    s.begin(&fs, n.devices[1]);
  }
  EXPECT_FALSE(s.config().windows[0].accepts(1));
  EXPECT_FALSE(s.config().windows[0].accepts(2));
  EXPECT_TRUE(s.config().windows[0].accepts(64));
}

TEST(AuthFlood, MixedInboxPreservesVerifiedReplayAfterStockArrival) {
  Network n;
  auto msg = n.start(7);
  auto p = n.send(msg);
  p.received_over_radio = true;
  Service s;
  MockFS fs;
  SimpleMeshTables tables;
  auto &id = n.devices[5];
  s.begin(&fs, id);
  n.cfg.rx = 1;
  s.store.edit() = n.cfg;
  ASSERT_TRUE(s.store.save(id));
  tables.markSeen(&msg.inner);
  unsigned deliveries = 0;
  auto received = [&](Packet &) {
    ++deliveries;
    return true;
  };
  inbox(s, id, p, n.key, 0, tables, received);
  EXPECT_EQ(0, deliveries);
  EXPECT_EQ(1, s.stats.proof);
  EXPECT_FALSE(s.config().windows[0].accepts(7));
  tables.clear(&msg.inner);
  inbox(s, id, p, n.key, 2000, tables, received);
  EXPECT_EQ(0, deliveries);
  auto next = n.send(n.start(8));
  next.received_over_radio = true;
  inbox(s, id, next, n.key, 3000, tables, received);
  EXPECT_EQ(1, deliveries);
  EXPECT_TRUE(tables.wasSeen(&msg.inner));
}
} // namespace

namespace {
TEST(AuthFlood, ProtectedProductionChainsBothDirectionsAndFragmentCounts) {
  Network n;
  Relay rak(n, 1), solar(n, 2);
  rak.allow(0);
  solar.allow(0);
  rak.allow(2);
  solar.allow(1);
  ASSERT_EQ("OK", rak.command("mode protected"));
  ASSERT_EQ("OK", solar.command("mode protected"));
  MockFS fs;
  Service dest;
  auto &receiver = n.devices[5];
  n.cfg.members[5].role = 'C';
  n.t.reference(n.cfg.members[5], n.cfg.network);
  n.cfg.rx = 2;
  dest.begin(&fs, receiver);
  dest.store.edit() = n.cfg;
  ASSERT_TRUE(dest.store.save(receiver));
  SimpleMeshTables tables;
  unsigned delivered = 0;
  for (int seq = 1; seq <= 4; ++seq) {
    auto &first = seq % 2 ? rak : solar;
    auto &last = seq % 2 ? solar : rak;
    n.cfg.width = seq < 3 ? 2 : 3;
    auto original = n.start(seq, true);
    int parts = original.fragments();
    ASSERT_EQ(n.cfg.width, parts);
    for (int i = parts - 1; i >= 0; --i)
      first.receive(n.send(original, 0, i));
    auto firstFrames = first.drain();
    ASSERT_EQ(parts, firstFrames.size());
    for (auto &f : firstFrames)
      last.receive(f);
    auto lastFrames = last.drain();
    ASSERT_EQ(parts, lastFrames.size());
    for (int i = 0; i < parts; ++i) {
      auto &f = lastFrames[i];
      ASSERT_EQ(2, f.getPathHashCount());
      ASSERT_EQ(0, memcmp(f.path, first.self.pub_key, n.cfg.width));
      ASSERT_EQ(0, memcmp(f.path + n.cfg.width, last.self.pub_key, n.cfg.width));
      f.received_over_radio = true;
      auto accept = [&](Packet &inner) {
        ++delivered;
        return inner.payload_len == 179 && !memcmp(inner.payload, original.inner.payload, 179);
      };
      inbox(dest, receiver, f, n.key, 10000 * seq + i * 1001, tables, accept);
      EXPECT_EQ(i == parts - 1 ? seq : seq - 1, delivered);
      inbox(dest, receiver, f, n.key, 10000 * seq + i * 1001, tables, accept);
    }
    EXPECT_EQ(seq, dest.stats.delivered);
    first.receive(lastFrames.back());
    EXPECT_TRUE(first.drain().empty());
  }
  EXPECT_EQ(10, rak.service.stats.frames);
  EXPECT_EQ(10, solar.service.stats.frames);
}

TEST(AuthFlood, InterruptedCompactionCannotReuseNetwork) {
  Network n;
  MockFS fs;
  Service target;
  auto &id = n.devices[1];
  target.begin(&fs, id);
  target.store.edit() = n.cfg;
  ASSERT_TRUE(target.store.save(id));
  ASSERT_TRUE(target.store.accept(id, 0, 7));
  fs.files["/f1.tmp"] = "partial replacement";
  target.begin(&fs, id);
  EXPECT_FALSE(target.store.healthy(id));
  auto restore = "recover " + hex(n.cfg.network, 16);
  char reply[130]{};
  target.command(
      restore.c_str(), reply, id, 'R', "protected", false, false, true, [](const Member &) { return true; },
      [](const char *) { return true; });
  EXPECT_EQ(0, strncmp(reply, "Err", 3));
  EXPECT_FALSE(target.store.healthy(id));
  EXPECT_FALSE(target.config().windows[0].accepts(7));
}
} // namespace

namespace {
// Published RFC 8032 section 7.1, test 1. This seed is a public test fixture.
TEST(AuthFlood, Ed25519Rfc8032) {
  class Fixture : public RNG {
  public:
    void random(uint8_t *out, size_t n) override {
      ASSERT_EQ(32, n);
      ASSERT_TRUE(Utils::fromHex(out, n, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"));
    }
  } fixture;
  LocalIdentity id(&fixture);
  ASSERT_EQ("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", hex(id.pub_key, 32));
  uint8_t signature[64], empty[1]{};
  id.sign(signature, empty, 0);
  EXPECT_EQ("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            hex(signature, 64));
  EXPECT_TRUE(id.verify(signature, empty, 0));
  signature[0] ^= 1;
  EXPECT_FALSE(id.verify(signature, empty, 0));
}

TEST(AuthFlood, ProductionDiamondWithRateAndAirtimePressure) {
  Network n;
  Relay start(n, 1), left(n, 2), right(n, 3), merge(n, 4);
  for (auto *r : { &start, &left, &right, &merge }) {
    r->allow(0);
    ASSERT_EQ("OK", r->command("mode protected"));
  }
  left.allow(1);
  right.allow(1);
  merge.allow(2);
  merge.allow(3);
  start.allow(4);
  for (unsigned seq = 1; seq <= 3; ++seq) {
    auto m = n.start(seq, true);
    for (unsigned i = 0; i < 2; ++i)
      start.receive(n.send(m, 0, i));
    auto branch = start.drain();
    ASSERT_EQ(2, branch.size());
    for (auto &f : branch) {
      if (seq != 2) left.receive(f);
      if (seq != 3) right.receive(f);
    }
    auto l = left.drain(), r = right.drain();
    EXPECT_EQ(seq == 2 ? 0 : 2, l.size());
    EXPECT_EQ(seq == 3 ? 0 : 2, r.size());
    for (auto &f : l)
      merge.receive(f);
    for (auto &f : r)
      merge.receive(f);
    auto output = merge.drain();
    ASSERT_EQ(2, output.size());
    for (auto &f : output)
      start.receive(f);
    EXPECT_TRUE(start.drain().empty());
  }
  ASSERT_EQ("OK", start.command("rate 1"));
  auto m = n.start(4, true);
  for (unsigned i = 0; i < 2; ++i)
    start.receive(n.send(m, 0, i));
  EXPECT_TRUE(start.drain().empty());
  EXPECT_TRUE(start.service.config().windows[0].accepts(4));
  EXPECT_EQ(12, start.pool.getFreeCount());
  forward_traffic::AirtimeBudget budget;
  EXPECT_TRUE(budget.admit(0, 1000, 1000, 25));
  EXPECT_TRUE(budget.admit(0, 1000, 1000, 25));
  EXPECT_FALSE(budget.admit(1, 1000, 1000, 25));
  EXPECT_TRUE(budget.admit(40000, 1000, 1000, 25));
}
} // namespace

namespace {
TEST(AuthFlood, ObservationPagesAreReadOnly) {
  Network n;
  MockFS fs;
  Service s;
  auto &id = n.devices[2];
  s.begin(&fs, id);
  s.store.edit() = n.cfg;
  ASSERT_TRUE(s.store.save(id));
  const auto writes = s.store.writeAttempts();
  const auto p = n.send(n.start(1));
  auto *msg = s.receive(p, s.config(), n.key, 100, [](const Member &) { return true; });
  ASSERT_NE(nullptr, msg);
  ASSERT_TRUE(s.commit(id, *msg));
  EXPECT_EQ(writes + 3, s.store.writeAttempts());
  EXPECT_EQ(2, s.stats.checks);
  char reply[124]{};
  const auto before = fs.files;
  EXPECT_FALSE(s.readStats("stats 3", reply, false));
  EXPECT_TRUE(s.readStats("stats 3", reply, true));
  EXPECT_NE(nullptr, strstr(reply, "checks=2 "));
  EXPECT_FALSE(s.readStats("off", reply, true));
  EXPECT_FALSE(s.readStats("recover random", reply, true));
  EXPECT_FALSE(s.readStats("stats 1 extra", reply, true));
  EXPECT_EQ(before, fs.files);
}
} // namespace
