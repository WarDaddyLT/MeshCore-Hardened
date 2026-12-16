#ifndef WIO_HOP_BENCH
#error USB diagnostic only. Never include in released firmware.
#endif

#include "target.h"
#include "../simple_repeater/HopAdmission.h"
#include <helpers/HopFrames.h>
#include <helpers/StaticPoolPacketManager.h>
#include <helpers/GroupText.h>

namespace {
using namespace mesh::hop;

// USB loopback only. No radio initialization, RF send, BLE or filesystem.
struct TestIO : mesh::Radio, mesh::MillisecondClock {
  unsigned long getMillis() override { return millis(); }
  int recvRaw(uint8_t*, int) override { return 0; }
  uint32_t getEstAirtimeFor(int) override { return 0; }
  float packetScore(float, int) override { return 0; }
  bool startSendRaw(const uint8_t*, int) override { return false; }
  bool isSendComplete() override { return false; }
  void onSendFinished() override {}
  bool isInRecvMode() const override { return false; }
} io;
StaticPoolPacketManager pool(2);
struct Parser : mesh::Dispatcher {
  Parser() : Dispatcher(io, io, pool) {}
  mesh::DispatcherAction onRecvPacket(mesh::Packet*) override { return ACTION_RELEASE; }
} parser;

struct Seed : mesh::RNG {
  uint8_t data[32];
  void random(uint8_t* out, size_t len) override {
    if (len == sizeof data) memcpy(out, data, len);
  }
} seed;
struct Policy {
  uint8_t client[32], relay[32];
  RuleStore::Decision localTrust(RuleStore::Subject role, const uint8_t* key) const {
    const auto* grant = role == RuleStore::Client ? client : relay;
    return memcmp(grant, key, PUB_KEY_SIZE) ? RuleStore::Unknown : RuleStore::Allowed;
  }
} policy;
mesh::LocalIdentity self;
Scope scope{};
uint8_t channel[32], config[128], raw[255], plain[184];
mesh::Packet packet;
wire::Message message{};
wire::Receiver receiver;
wire::Encoder encoder;
Handoff nextHop{};
Replay replay{99};
Mode mode = Mode::Secure;
bool seeded, ready, overflow;
char line[530];
unsigned used, frames;
uint32_t now = 100;

void output(const uint8_t* bytes, unsigned count) {
  Serial.print("OK ");
  mesh::Utils::printHex(Serial, bytes, count);
  Serial.println();
}

bool decode(const char* args, uint8_t* data, unsigned length) {
  return strlen(args) == 2 * length && mesh::Utils::fromHex(data, length, args);
}

#if defined(FIVE_CLIENT)
volatile unsigned busyEdges;
void displayBusy() { ++busyEdges; }
bool screenReady;
void showClient() {
  screenReady = display.begin();
  if (!screenReady) return;
  attachInterrupt(digitalPinToInterrupt(PIN_DISPLAY_BUSY), displayBusy, CHANGE);
  display.forceFullRefresh();
  display.startFrame();
  display.setTextSize(1);
  display.setCursor(3, 5);
  display.print("MeshCore");
  display.setCursor(3, 18);
  display.print("Hardened");
  display.setCursor(3, 33);
#ifdef FIVE_ECHO
  display.print("T-Echo Lite");
#else
  display.print("ThinkNode M5");
#endif
  display.setCursor(3, 48);
  display.print("USB client");
  display.setCursor(3, 63);
  display.print("Radio off");
  display.endFrame();
  detachInterrupt(digitalPinToInterrupt(PIN_DISPLAY_BUSY));
}
#endif

bool dispatch() {
#ifdef FIVE_CLIENT
  if (!strcmp(line, "screen")) {
    Serial.printf("OK %u %u\n", unsigned(screenReady), unsigned(busyEdges));
    return true;
  }
#endif
#if defined(FIVE_CLIENT) || defined(FIVE_RELAY)
  if (!strcmp(line, "newcase")) {
    ready = seeded = false;
    receiver.reset();
    scope = Scope{};
    frames = 0;
    Serial.println("OK");
    return true;
  }
#endif
  if (!strcmp(line, "version")) {
#if defined(FIVE_RELAY)
    Serial.println("WIO-RELAY-2");
#elif defined(FIVE_ECHO)
    Serial.println("ECHO-CLIENT-2");
#elif defined(FIVE_CLIENT)
    Serial.println("M5-CLIENT-2");
#else
    Serial.println("HOP-USB-1");
#endif
    return true;
  }
  if (!strncmp(line, "seed ", 5) && !seeded && decode(line + 5, seed.data, 32)) {
    self = mesh::LocalIdentity(&seed);
    memset(seed.data, 0, sizeof seed.data);
    seeded = true;
    output(self.pub_key, 32);
    return true;
  }
  if (!seeded) return false;
#if defined(FIVE_RELAY)
  if (!strncmp(line,"make ",5) || !strncmp(line,"inbox ",6)) return false;
#elif defined(FIVE_CLIENT)
  if (!strncmp(line,"relay ",6)) return false;
#endif
  if (!strncmp(line, "init ", 5) && decode(line + 5, config, sizeof config)) {
#if defined(FIVE_RELAY) || defined(FIVE_CLIENT)
    // Each isolated case has a new scope. Preserve the replay cache within a case.
    if (memcmp(&scope, config, sizeof scope)) {
      // Each new fixture advances all five synthetic clocks together.
      // Keep the receiver's normal eight-verification limit per second.
      ++now;
      replay = Replay(now - 1);
      message = wire::Message{};
    }
#endif
    memcpy(&scope, config, 32);
    memcpy(channel, config + 32, 32);
    memcpy(policy.client, config + 64, 32);
    memcpy(policy.relay, config + 96, 32);
    memset(config, 0, sizeof config);
    ready = scope.valid();
    receiver.reset();
    frames = 0;
    if (ready) Serial.println("OK");
    return ready;
  }
  if (!ready) return false;
  if (!strcmp(line, "secure") || !strcmp(line, "protected")) {
    mode = line[0] == 's' ? Mode::Secure : Mode::Protected;
    frames = 0;
    receiver.reset();
    Serial.println("OK");
    return true;
  }
#ifdef FIVE_CLIENT
  // Destination, random nonce, route count (255 for discovery), then 2-byte hashes.
  if (!strncmp(line, "peer ", 5)) {
    const unsigned size = strlen(line + 5) / 2;
    if (size < 49 || size > 55 || !decode(line + 5, raw, size)) return false;
    const unsigned hops = raw[48];
    if (hops == Peer::Flood ? size != 49 : (hops > 3 || size != 49 + 2 * hops)) return false;
    auto& g = message.group;
    g.peer = Peer{};
    g.peer.kind = PAYLOAD_TYPE_TXT_MSG + 1;
    g.peer.hops = hops;
    memcpy(g.peer.destination, raw, 32);
    memcpy(g.peer.route, raw + 49, size - 49);
    memcpy(g.nonce, raw + 32, 16);
    g.width = 2;
    g.limit = 32;
    g.issued = now;
    uint8_t secret[32];
    self.calcSharedSecret(secret, g.peer.destination);
    wire::writeTime(plain, now);
    plain[4] = 0;
    memset(plain + 5, 'X', 32);
    g.payload[0] = g.peer.destination[0];
    g.payload[1] = self.pub_key[0];
    g.length = 2 + mesh::Utils::encryptThenMAC(secret, g.payload + 2, plain, 37);
    memset(secret, 0, sizeof secret);
    uint32_t start = micros();
    if (!g.sign(scope, self)) return false;
    unsigned long elapsed = micros() - start;
    frames = encoder.prepare(scope, self, g, nullptr);
    if (!frames) return false;
    Serial.printf("OK %u %lu\n", frames, elapsed);
    return true;
  }
#endif
  if (!strncmp(line, "make ", 5) && decode(line + 5, raw, 17) && raw[0] && raw[0] <= 154) {
    auto& g = message.group;
    g.peer = Peer{};
    g.width = 2;
    g.limit = 32;
    g.issued = now;
    memcpy(g.nonce, raw + 1, 16);
    memset(raw + 1, 'X', raw[0]);
    int len = mesh::groupText(plain, 160, now, "Test", (const char*)raw + 1, raw[0], false);
    if (!len) return false;
    mesh::Utils::sha256(g.payload, 1, channel, 32);
    g.length = 1 + mesh::Utils::encryptThenMAC(channel, g.payload + 1, plain, len);
    uint32_t start = micros();
    if (!g.sign(scope, self)) return false;
    unsigned long elapsed = micros() - start;
    frames = encoder.prepare(scope, self, g, nullptr);
    if (!frames) return false;
    Serial.printf("OK %u %lu\n", frames, elapsed);
    return true;
  }
  if (!strncmp(line, "get ", 4) && strlen(line) == 5) {
    unsigned i = line[4] - '0';
    if (i >= frames || !encoder.encode(packet, i, self)) return false;
    output(raw, packet.writeTo(raw));
    return true;
  }
  bool relay = !strncmp(line, "relay ", 6);
  if (!relay && strncmp(line, "inbox ", 6)) return false;
  frames = 0;
  unsigned n = strlen(line + 6) / 2;
  if (!n || n > sizeof raw || !decode(line + 6, raw, n) || !parser.tryParsePacket(&packet, raw, n))
    return false;
  packet.received_over_radio = true; // synthetic injection into this diagnostic only
  auto allow = [](const uint8_t* key, bool hop, Mode m) {
    if (!hop) return policy.localTrust(RuleStore::Client, key) == RuleStore::Allowed;
    return mode == Mode::Protected || (m == mode && policy.localTrust(RuleStore::Repeater, key) == RuleStore::Allowed);
  };
  // Advance a synthetic clock at one second per eight USB frames.
#if !defined(FIVE_RELAY) && !defined(FIVE_CLIENT)
  static unsigned inputs;
  if (++inputs % 8 == 0) ++now;
#endif
  uint32_t start = micros();
  auto result = receiver.accept(packet, scope, replay, now, allow, message);
  if (result == wire::Result::Rejected) return false;
  if (result == wire::Result::Partial) {
    Serial.println("PART");
    return true;
  }
  if (relay) {
    if (!hop_admission::forward(policy, mode, scope, replay, now, self, message.group, message.previous(), nextHop))
      return false;
    frames = encoder.prepare(scope, self, message.group, &nextHop);
    if (!frames) return false;
    Serial.printf("OK %u %lu\n", frames, static_cast<unsigned long>(micros() - start));
    return true;
  }
  if (!message.previous()) return false;
  auto client = [](const uint8_t* k) {
    return policy.localTrust(RuleStore::Client, k) == RuleStore::Allowed ? Trust::Allowed : Trust::Unknown;
  };
  auto peer = [](const uint8_t* k) {
    return policy.localTrust(RuleStore::Repeater, k) == RuleStore::Allowed ? Trust::Allowed : Trust::Unknown;
  };
  auto& g = message.group;
#ifdef FIVE_CLIENT
  if (g.peer.present()) {
    if (g.peer.type() != PAYLOAD_TYPE_TXT_MSG) return false;
    auto receipt = receivePeer(scope, mode, replay, now, self, g, message.previous(), client, peer);
    if (receipt == Receipt::Rejected) return false;
    Digest digest;
    start = micros();
    if (!g.verify(scope, digest)) return false;
    unsigned long elapsed = micros() - start;
    uint8_t secret[32];
    self.calcSharedSecret(secret, g.author);
    int length = mesh::Utils::MACThenDecrypt(secret, plain, g.payload + 2, g.length - 2);
    memset(secret, 0, sizeof secret);
    if (length != 48 || wire::readTime(plain) != g.issued || plain[4] ||
        !mesh::Utils::isZeroes(plain + 37, 11)) return false;
    for (int i = 5; i < 37; ++i) if (plain[i] != 'X') return false;
    Serial.printf("OK 32 %lu %u\n", elapsed, unsigned(receipt));
    return true;
  }
#endif
  auto receipt = receive(scope, mode, replay, now, g, message.last, client, peer);
  if (receipt == Receipt::Rejected) return false;
  start = micros();
  Digest id;
  if (!g.verify(scope, id)) return false;
  unsigned long elapsed = micros() - start;
  int length = mesh::Utils::MACThenDecrypt(channel, plain, g.payload + 1, g.length - 1);
  if (length < 12 || memcmp(plain + 5, "Test: ", 6)) return false;
  while (length > 11 && !plain[length - 1]) --length;
  for (int i = 11; i < length; ++i) if (plain[i] != 'X') return false;
  Serial.printf("OK %u %lu %u\n", unsigned(length - 11), elapsed, unsigned(receipt));
  return true;
}
} // namespace

void setup() {
  Serial.begin(115200);
  board.begin();
#ifdef FIVE_CLIENT
  showClient();
#endif
}
void loop() {
  while (Serial.available()) {
    char c = Serial.read();
    if (c == '\n' || c == '\r') {
      line[used] = 0;
      if (overflow || (used && !dispatch())) Serial.println("ERR");
      memset(line, 0, sizeof line);
      used = 0;
      overflow = false;
    } else if (used < sizeof line - 1 && c) line[used++] = c;
    else overflow = true;
  }
  delay(1);
}
