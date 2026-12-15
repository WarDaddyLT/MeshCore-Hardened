// Three-board, USB-controlled scoped radio diagnostic. All roles and keys expire at reset.
#ifndef WIO_GATEWAY_USB_BENCH
#error "Only build this file in the isolated Wio USB bench environment"
#endif
#include "target.h"
#include <helpers/ProtectedGatewayFrame.h>
#include <helpers/TransportKeyStore.h>

extern RADIO_CLASS radio;

namespace {
namespace gw = mesh::protected_gateway;
mesh::LocalIdentity local;
mesh::Identity sender, destination;
TransportKey scope{};
uint8_t generation[16], secret[32], wire[gw::MaxWire];
uint32_t floorCounter, counter;
bool ready, configured;
uint32_t lastTx;
uint8_t transmissions;
uint8_t pending[27];
bool exportReady;

bool transmitOnce(uint8_t* data, size_t length) {
  if (transmissions >= 2 || (transmissions && millis() - lastTx < 20000)
      || radio.scanChannel() != RADIOLIB_CHANNEL_FREE) return false;
  ++transmissions;
  lastTx = millis();
  return radio.transmit(data, length) == RADIOLIB_ERR_NONE;
}
char line[560];
size_t used;
bool overflow;

void output(const uint8_t* bytes, size_t count) {
  Serial.print("OK ");
  mesh::Utils::printHex(Serial, bytes, count);
  Serial.println();
}

bool decode(uint8_t* dst, size_t size, const char* text) {
  return strlen(text) == size * 2 && mesh::Utils::fromHex(dst, size, text);
}

bool configure(const char* args) {
  // One configuration per boot. Scope, generation, channel and both full identities.
  uint8_t config[112];
  if (!decode(config, sizeof config, args)) return false;
  for (size_t i = 0; i < 48; i += 16) {
    if (mesh::Utils::isZeroes(config + i, 16)) return false;
  }
  if (configured && memcmp(scope.key, config, 16)) return false;
  if (configured && !memcmp(generation, config + 16, 16)) return false;
  exportReady = false;
  floorCounter = counter = 0;
  memcpy(scope.key, config, 16);
  memcpy(generation, config + 16, 16);
  memcpy(secret, config + 32, 16);
  memcpy(sender.pub_key, config + 48, 32);
  memcpy(destination.pub_key, config + 80, 32);
  configured = !sender.matches(destination);
  if (configured) Serial.println("OK");
  return configured;
}

bool signProbe(bool overRadio) {
  if (!sender.matches(local) || counter >= 3) return false;
  uint8_t plain[16] = {0, 0, 0, 0, 0, 'W', 'i', 'o', ':', ' ', 'p', 'r', 'o', 'b', 'e', '1'};
  plain[0] = ++counter;
  uint8_t body[19];
  mesh::Utils::sha256(body, 1, secret, 16);
  if (mesh::Utils::encryptThenMAC(secret, body + 1, plain, sizeof plain) != 18) return false;
  auto size = gw::encode(wire, sizeof wire, local, destination, generation, scope.key,
                         gw::ScopedHeader, counter, body, sizeof body);
  if (size != 94) return false;
  if (overRadio && !transmitOnce(wire, size)) return false;
  output(wire, size);
  return true;
}

bool readRadio(size_t size) {
  return radio.receive(wire, sizeof wire, 6000) == RADIOLIB_ERR_NONE
      && radio.getPacketLength() == size;
}

bool exportProbe(const char* args) {
  gw::FrameView frame;
  exportReady = false;
  if (args ? !decode(wire, 94, args) : !readRadio(94)) return false;
  if (!frame.parse(wire, 94) || frame.counter() <= floorCounter
      || !gw::verify(frame, sender, local, generation, scope.key, gw::ScopedHeader)) return false;
  mesh::Packet packet;
  if (!gw::prepareExport(packet, frame, gw::ScopedHeader, 2)) return false;
  packet.transport_codes[0] = scope.calcTransportCode(&packet);
  gw::appendExportHop(packet, local);
  floorCounter = frame.counter();
  if (packet.writeTo(pending) != sizeof pending) return false;
  exportReady = !args && destination.matches(local);
  output(pending, sizeof pending);
  return true;
}

bool checkProbe(const char* args) {
  mesh::Packet packet;
  uint8_t plain[16], hash;
  mesh::Utils::sha256(&hash, 1, secret, 16);
  if (args ? !decode(wire, 27, args) : !readRadio(27)) return false;
  if (!packet.readFrom(wire, 27)
      || packet.header != gw::ScopedHeader || packet.path_len != 0x41
      || memcmp(packet.path, destination.pub_key, 2) || packet.payload_len != 19
      || packet.transport_codes[0] != scope.calcTransportCode(&packet) || packet.transport_codes[1]
      || packet.payload[0] != hash
      || mesh::Utils::MACThenDecrypt(secret, plain, packet.payload + 1, 18) != 16
      || memcmp(plain + 5, "Wio: probe1", 11)) return false;
  output(wire, 27);
  return true;
}

bool command() {
  if (!ready) return false;
  if (!strcmp(line, "id")) {
    output(local.pub_key, PUB_KEY_SIZE);
    return true;
  }
  if (!strncmp(line, "configure ", 10)) return configure(line + 10);
  if (!configured) return false;
  if (!strcmp(line, "probe")) return signProbe(false);
  if (!strcmp(line, "send")) return signProbe(true);
  if (!strcmp(line, "listen")) return exportProbe(nullptr);
  if (!strcmp(line, "observe")) return checkProbe(nullptr);
  if (!strcmp(line, "forward") && exportReady) {
    exportReady = false;
    if (!transmitOnce(pending, sizeof pending)) return false;
    Serial.println("OK");
    return true;
  }
  if (!strncmp(line, "export ", 7)) return exportProbe(line + 7);
  if (!strncmp(line, "check ", 6)) return checkProbe(line + 6);
  return false;
}
}

void setup() {
  Serial.begin(115200);
  board.begin();
  if (!radio_init()) return;
  local = radio_new_identity();
  // EU/UK Narrow, independent bench sync word. Fail closed on any setup error.
  if (radio.setFrequency(869.618f) || radio.setBandwidth(62.5f)
      || radio.setSpreadingFactor(8) || radio.setCodingRate(8)
      || radio.setPreambleLength(32) || radio.setCRC(1)
      || radio.setSyncWord(0xA6) || radio.setOutputPower(-9)) return;
  ready = true;
}

void loop() {
  while (Serial.available()) {
    const char c = Serial.read();
    if (c == '\r' || c == '\n') {
      line[used] = 0;
      if (overflow || (used && !command())) Serial.println("ERR");
      memset(line, 0, sizeof line);
      used = 0;
      overflow = false;
    } else if (used < sizeof line - 1) line[used++] = c;
    else overflow = true;
  }
  delay(1);
}
