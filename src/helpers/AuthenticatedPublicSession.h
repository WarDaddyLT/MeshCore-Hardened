#pragma once

#include "AuthenticatedPublicFrame.h"
#include <Utils.h>

namespace mesh {
namespace authenticated_public {

constexpr size_t TokenSize = 16;
constexpr size_t SetupFieldsSize = 1 + 2 * PUB_KEY_SIZE + 2 * TokenSize;
constexpr size_t SetupSize = 2 + SetupFieldsSize + SIGNATURE_SIZE;
constexpr char SetupDomain[] = "MH-PUBLIC-SETUP-1";
constexpr char SetupKeyLabel[] = "MH-PUBLIC-LINK-KEY-1";
constexpr char SetupRefLabel[] = "MH-PUBLIC-LINK-REF-1";
enum class Setup : uint8_t { Challenge = 1, Response = 2, Confirm = 3 };

class Session {
public:
  size_t begin(uint8_t* output, const uint8_t* scope, const LocalIdentity& local,
               const Identity& peer, const uint8_t* token, uint32_t now) {
    if (_state != Idle || local.matches(peer) || !validToken(token)) return 0;
    memcpy(_first, token, TokenSize);
    memset(_second, 0, TokenSize);
    _state = AwaitResponse;
    _started = now;
    writeSetup(output, Setup::Challenge, scope, local, local, peer);
    return SetupSize;
  }

  size_t receive(uint8_t* output, const uint8_t* frame, size_t len, const uint8_t* scope,
                 const LocalIdentity& local, const Identity& peer, const uint8_t* token, uint32_t now) {
    if (len != SetupSize || frame[0] != ControlHeader || frame[1] != TwoBytePath
        || local.matches(peer) || _state == Active) return 0;
    const uint8_t* fields = frame + 2;
    const auto stage = static_cast<Setup>(fields[0]);
    const uint8_t* initiator = fields + 1;
    const uint8_t* responder = initiator + PUB_KEY_SIZE;
    const uint8_t* first = responder + PUB_KEY_SIZE;
    const uint8_t* second = first + TokenSize;
    if (!validToken(first)) return 0;
    switch (stage) {
      case Setup::Challenge:
        if (_state != Idle || !peer.matches(initiator) || !local.matches(responder)
            || !Utils::isZeroes(second, TokenSize) || !validToken(token)
            || !verifySetup(fields, scope, peer)) return 0;
        memcpy(_first, first, TokenSize);
        memcpy(_second, token, TokenSize);
        _state = AwaitConfirm;
        _started = now;
        writeSetup(output, Setup::Response, scope, local, peer, local);
        return SetupSize;
      case Setup::Response:
        if (_state != AwaitResponse || !local.matches(initiator) || !peer.matches(responder)
            || memcmp(_first, first, TokenSize) || !validToken(second)
            || !verifySetup(fields, scope, peer)) return 0;
        memcpy(_second, second, TokenSize);
        if (!derive(scope, local, peer, local, peer, 0)) { reset(); return 0; }
        writeSetup(output, Setup::Confirm, scope, local, local, peer);
        _state = ConfirmQueued;
        return SetupSize;
      case Setup::Confirm:
        if (_state != AwaitConfirm || !peer.matches(initiator) || !local.matches(responder)
            || memcmp(_first, first, TokenSize) || memcmp(_second, second, TokenSize)
            || !verifySetup(fields, scope, peer)) return 0;
        if (!derive(scope, local, peer, peer, local, 1)) { reset(); return 0; }
        _state = Active;
        _started = now;
        return 0;
    }
    return 0;
  }

  void queued(bool success, uint32_t now) {
    if (!success) reset();
    else if (_state == ConfirmQueued) {
      _state = Active;
      _started = now;
    }
  }

  void expire(uint32_t now) {
    const uint32_t lifetime = active() ? 3600000UL : 240000UL;
    if (_state != Idle && now - _started >= lifetime) reset();
  }

  bool active() const { return _state == Active; }
  void reset() {
    wipe(_txKey, sizeof _txKey);
    wipe(_rxKey, sizeof _rxKey);
    _sent = _received = 0;
    _state = Idle;
  }
  const uint8_t* txKey() const { return _txKey; }
  const uint8_t* rxKey() const { return _rxKey; }
  uint32_t txRef() const { return _txRef; }
  uint32_t rxRef() const { return _rxRef; }
  uint32_t nextSequence() const { return _sent + 1; }
  void sent(uint32_t seq) { _sent = seq; }
  bool canReceive(uint32_t seq) const { return active() && seq > _received; }
  void received(uint32_t seq) { _received = seq; }

private:
  enum State { Idle, AwaitResponse, AwaitConfirm, ConfirmQueued, Active };
  State _state = Idle;
  uint8_t _first[TokenSize]{};
  uint8_t _second[TokenSize]{};
  uint8_t _txKey[LinkKeySize]{};
  uint8_t _rxKey[LinkKeySize]{};
  uint32_t _txRef = 0, _rxRef = 0, _sent = 0, _received = 0, _started = 0;
  static constexpr size_t InputSize = sizeof(SetupDomain) - 1 + ScopeSize + SetupFieldsSize;

  static void wipe(uint8_t* value, size_t size) {
    volatile uint8_t* bytes = value;
    while (size--) *bytes++ = 0;
  }

  static bool validToken(const uint8_t* token) {
    return token && readCounter(token) && readCounter(token + 4);
  }

  static void signingInput(uint8_t* input, const uint8_t* scope, const uint8_t* fields) {
    memcpy(input, SetupDomain, sizeof(SetupDomain) - 1);
    memcpy(input + sizeof(SetupDomain) - 1, scope, ScopeSize);
    memcpy(input + sizeof(SetupDomain) - 1 + ScopeSize, fields, SetupFieldsSize);
  }

  static bool verifySetup(const uint8_t* fields, const uint8_t* scope, const Identity& signer) {
    uint8_t input[InputSize];
    signingInput(input, scope, fields);
    return signer.verify(fields + SetupFieldsSize, input, sizeof input);
  }

  void writeSetup(uint8_t* output, Setup stage, const uint8_t* scope, const LocalIdentity& signer,
                  const Identity& initiator, const Identity& responder) const {
    output[0] = ControlHeader;
    output[1] = TwoBytePath;
    output[2] = static_cast<uint8_t>(stage);
    memcpy(output + 3, initiator.pub_key, PUB_KEY_SIZE);
    memcpy(output + 3 + PUB_KEY_SIZE, responder.pub_key, PUB_KEY_SIZE);
    memcpy(output + 3 + 2 * PUB_KEY_SIZE, _first, TokenSize);
    memcpy(output + 3 + 2 * PUB_KEY_SIZE + TokenSize, _second, TokenSize);
    uint8_t input[InputSize];
    signingInput(input, scope, output + 2);
    signer.sign(output + 2 + SetupFieldsSize, input, sizeof input);
  }

  static void expand(uint8_t* out, size_t size, const uint8_t* prk, const char* label,
                     size_t labelLength, uint8_t direction) {
    SHA256 sha;
    constexpr uint8_t block = 1;
    sha.resetHMAC(prk, LinkKeySize);
    sha.update(label, labelLength);
    sha.update(&direction, 1);
    sha.update(&block, 1);
    sha.finalizeHMAC(prk, LinkKeySize, out, size);
  }

  bool derive(const uint8_t* scope, const LocalIdentity& local, const Identity& peer,
              const Identity& initiator, const Identity& responder, uint8_t direction) {
    uint8_t secret[PUB_KEY_SIZE], salt[LinkKeySize], prk[LinkKeySize], reference[4];
    local.calcSharedSecret(secret, peer);
    if (Utils::isZeroes(secret, sizeof secret)) return false;
    SHA256 sha;
    sha.update(SetupDomain, sizeof(SetupDomain) - 1);
    sha.update(scope, ScopeSize);
    sha.update(initiator.pub_key, PUB_KEY_SIZE);
    sha.update(responder.pub_key, PUB_KEY_SIZE);
    sha.update(_first, TokenSize);
    sha.update(_second, TokenSize);
    sha.finalize(salt, sizeof salt);
    sha.resetHMAC(salt, sizeof salt);
    sha.update(secret, sizeof secret);
    sha.finalizeHMAC(salt, sizeof salt, prk, sizeof prk);
    wipe(secret, sizeof secret);
    expand(_txKey, sizeof _txKey, prk, SetupKeyLabel, sizeof(SetupKeyLabel) - 1, direction);
    expand(_rxKey, sizeof _rxKey, prk, SetupKeyLabel, sizeof(SetupKeyLabel) - 1, direction ^ 1);
    expand(reference, sizeof reference, prk, SetupRefLabel, sizeof(SetupRefLabel) - 1, direction);
    _txRef = readCounter(reference);
    expand(reference, sizeof reference, prk, SetupRefLabel, sizeof(SetupRefLabel) - 1, direction ^ 1);
    _rxRef = readCounter(reference);
    wipe(prk, sizeof prk);
    return true;
  }
};

}  // namespace authenticated_public
}  // namespace mesh
