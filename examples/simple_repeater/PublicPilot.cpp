#include "MyMesh.h"

#ifdef MESHCORE_PUBLIC_PILOT
#include <Utils.h>

namespace pilot = mesh::authenticated_public;

bool MyMesh::pilotPeerAllowed() const {
  if (!_pilotPeerSet) return false;
  const auto decision = _rules.decide(RuleStore::Repeater, _pilotPeer.pub_key);
  const auto mode = _rules.mode();
  if (mode == RuleStore::Locked || mode == RuleStore::LegacyRestricted) {
    return decision == RuleStore::Allowed;
  }
  return decision != RuleStore::Denied;
}

bool MyMesh::pilotDeliveryAllowed() const {
  if (!_pilotDeliverySet) return false;
  const auto decision = _rules.decide(RuleStore::Client, _pilotDelivery.pub_key);
  return decision == RuleStore::Allowed || (decision == RuleStore::Unknown && _rules.mode() == RuleStore::Normal);
}

bool MyMesh::pilotToken(uint8_t* token) {
  if (!_pilotEpoch) _pilotEpoch = _rules.reservePeerEpoch();
  if (!_pilotEpoch || _pilotToken == UINT32_MAX) return false;
  pilot::writeCounter(token, _pilotEpoch);
  pilot::writeCounter(token + 4, ++_pilotToken);
  getRNG()->random(token + 8, 8);
  return true;
}

bool MyMesh::queuePilot(const uint8_t* frame, size_t length, bool forwarding) {
  if (!length || _mgr->getFreeCount() <= forward_traffic::ReservedFreePackets) return false;
  auto* packet = obtainNewPacket();
  if (!packet) return false;
  if (!tryParsePacket(packet, frame, length) || (forwarding && !admitForwardedPacket(packet))) {
    releasePacket(packet);
    return false;
  }
  sendPacket(packet, 1, 500);
  return true;
}

bool MyMesh::connectPilot(pilot::Session& session, const mesh::Identity& peer) {
  uint8_t frame[pilot::SetupSize], nonce[pilot::TokenSize];
  session.expire(millis());
  if (mesh::Utils::isZeroes(_pilotScope, sizeof _pilotScope) || !pilotToken(nonce)) return false;
  const size_t length = session.begin(frame, _pilotScope, self_id, peer, nonce, millis());
  const bool queued = queuePilot(frame, length, false);
  if (length) session.queued(queued, millis());
  return queued;
}

void MyMesh::receivePilotSetup(pilot::Session& session, const mesh::Identity& peer,
                               const uint8_t* frame, size_t length) {
  if (!_pilotReceive.admit(millis())) return;
  uint8_t nonce[pilot::TokenSize]{};
  if (frame[2] == static_cast<uint8_t>(pilot::Setup::Challenge) && !pilotToken(nonce)) return;
  uint8_t response[pilot::SetupSize];
  const auto size = session.receive(response, frame, length, _pilotScope, self_id, peer, nonce, millis());
  if (size) session.queued(queuePilot(response, size, false), millis());
}

bool MyMesh::pilotCommand(const char* command, char* reply) {
  if (strncmp(command, "pilot ", 6)) return false;
  command += 6;
  if (!strcmp(command, "stats")) {
    _pilotSession.expire(millis());
    _pilotDeliverySession.expire(millis());
    if (!pilotPeerAllowed()) _pilotSession.reset();
    if (!pilotDeliveryAllowed()) _pilotDeliverySession.reset();
    snprintf(reply, 150, "session=%u ingress=%lu handoff=%lu queued=%lu last=%lu peer-drop=%lu egress=%u sent=%lu",
        unsigned(_pilotSession.active()), _pilotIngressCount, _pilotHandoffCount, _pilotQueued,
        static_cast<unsigned long>(_pilotLast), _pilotPeerPolicyDrops,
        unsigned(_pilotDeliverySession.active()), _pilotDeliveryQueued);
  } else if (!strcmp(command, "stop")) {
    _pilotSession.reset();
    _pilotDeliverySession.reset();
    memset(_pilotScope, 0, sizeof _pilotScope);
    _pilotPeerSet = _pilotAuthorSet = _pilotDeliverySet = false;
    _pilotProbation = false;
    strcpy(reply, "OK");
  } else if (!strncmp(command, "scope ", 6)) {
    uint8_t scope[pilot::ScopeSize];
    if (mesh::Utils::isZeroes(_pilotScope, sizeof _pilotScope)
        && savemesh::isHex(command + 6, 2 * sizeof scope)
        && mesh::Utils::fromHex(scope, sizeof scope, command + 6)
        && !mesh::Utils::isZeroes(scope, sizeof scope)) {
      memcpy(_pilotScope, scope, sizeof scope);
      _pilotIngressCount = _pilotHandoffCount = _pilotQueued = 0;
      _pilotPeerPolicyDrops = 0;
      _pilotDeliveryQueued = 0;
      _pilotObserved = _pilotLast = 0;
      strcpy(reply, "OK");
    } else strcpy(reply, "Err - stop pilot and set a fresh scope");
  } else if (!strncmp(command, "peer ", 5)) {
    uint8_t key[PUB_KEY_SIZE];
    if (!_pilotPeerSet && savemesh::isHex(command + 5, 2 * PUB_KEY_SIZE)
        && mesh::Utils::fromHex(key, sizeof key, command + 5)
        && !self_id.matches(key) && !mesh::Utils::isZeroes(key, sizeof key)) {
      _pilotPeer = mesh::Identity(key);
      _pilotPeerSet = true;
      strcpy(reply, "OK");
    } else strcpy(reply, "Err - set one peer per pilot");
  } else if (!strncmp(command, "author ", 7)) {
    // 4-byte little-endian reference, author key, ingress key.
    const char* fields = command + 7;
    uint8_t encoded[4 + 2 * PUB_KEY_SIZE];
    const auto* author = encoded + 4;
    const auto* ingress = author + PUB_KEY_SIZE;
    if (!_pilotAuthorSet && savemesh::isHex(fields, 2 * sizeof encoded)
        && mesh::Utils::fromHex(encoded, sizeof encoded, fields)
        && !mesh::Utils::isZeroes(author, PUB_KEY_SIZE) && !mesh::Utils::isZeroes(ingress, PUB_KEY_SIZE)) {
      _pilotReference = pilot::readCounter(encoded);
      _pilotAuthor = mesh::Identity(author);
      _pilotIngress = mesh::Identity(ingress);
      _pilotAuthorSet = true;
      strcpy(reply, "OK");
    } else strcpy(reply, "Err - set one author and ingress per pilot");
  } else if (!strcmp(command, "probation")) {
    const int seconds = _pilotAuthorSet ? _probation.secondsRemaining(_pilotAuthor.pub_key, uptime_millis) : -1;
    snprintf(reply, 150, "approved=%u observed=%lu remaining-seconds=%d",
             unsigned(_pilotProbation), static_cast<unsigned long>(_pilotObserved), seconds);
  } else if (!strcmp(command, "probation on")) {
    if (!_pilotAuthorSet || mesh::Utils::isZeroes(_pilotScope, sizeof _pilotScope)) {
      strcpy(reply, "Err - configure the scoped author before approving probation");
    } else {
      _pilotProbation = true;
      strcpy(reply, "OK");
    }
  } else if (!strncmp(command, "delivery ", 9)) {
    uint8_t key[PUB_KEY_SIZE];
    if (!_pilotDeliverySet && _pilotPeerSet && savemesh::isHex(command + 9, 2 * PUB_KEY_SIZE)
        && mesh::Utils::fromHex(key, sizeof key, command + 9)
        && !self_id.matches(key) && !_pilotPeer.matches(key) && !mesh::Utils::isZeroes(key, sizeof key)) {
      _pilotDelivery = mesh::Identity(key);
      _pilotDeliverySet = true;
      strcpy(reply, "OK");
    } else strcpy(reply, "Err - set one pilot recipient after the repeater peer");
  } else if (!strcmp(command, "connect")) {
    const bool queued = pilotPeerAllowed() && connectPilot(_pilotSession, _pilotPeer);
    strcpy(reply, queued ? "OK" : "Err - pilot peer or queue unavailable");
  } else if (!strcmp(command, "delivery-connect")) {
    const bool queued = pilotDeliveryAllowed() && connectPilot(_pilotDeliverySession, _pilotDelivery);
    strcpy(reply, queued ? "OK" : "Err - pilot recipient or queue unavailable");
  } else strcpy(reply, "Err - unknown pilot command");
  return true;
}

void MyMesh::receivePilot(const mesh::Packet& packet) {
  if (mesh::Utils::isZeroes(_pilotScope, sizeof _pilotScope)) return;
  _pilotSession.expire(millis());
  _pilotDeliverySession.expire(millis());
  if (packet.header == pilot::ControlHeader && _pilotDeliverySet) {
    const auto* first = packet.payload + 1;
    const auto* second = first + PUB_KEY_SIZE;
    if ((self_id.matches(first) && _pilotDelivery.matches(second))
        || (_pilotDelivery.matches(first) && self_id.matches(second))) {
      if (pilotDeliveryAllowed()) {
        uint8_t setup[pilot::SetupSize];
        const auto length = packet.writeTo(setup);
        receivePilotSetup(_pilotDeliverySession, _pilotDelivery, setup, length);
      } else {
        _pilotDeliverySession.reset();
      }
      return;
    }
  }
  if (!pilotPeerAllowed()) {
    _pilotSession.reset();
    if (packet.header == pilot::ControlHeader
        || (packet.getPathHashCount() == 1 && self_id.isHashMatch(packet.path, 2))) {
      ++_pilotPeerPolicyDrops;
    }
    return;
  }
  uint8_t frame[MAX_TRANS_UNIT];
  const size_t length = packet.writeTo(frame);
  if (packet.header == pilot::ControlHeader) {
    receivePilotSetup(_pilotSession, _pilotPeer, frame, length);
    return;
  }
  if (!_pilotAuthorSet || _prefs.disable_fwd || !_rules.transitAllowed()
      || _rules.trafficPolicy().drops(packet.getPayloadType())
      || _filter_prefs.filter_public || _rules.filterEnabled(RuleStore::Public)) return;
  pilot::FrameView view;
  if (!view.parse(frame, length) || view.authorReference() != _pilotReference
      || view.authorCounter() <= _pilotLast || view.authorCounter() <= _pilotObserved) return;
  const bool ingress = view.stage() == pilot::Stage::Ingress;
  if (ingress) {
    if (!self_id.matches(_pilotIngress) || !_pilotSession.active()) return;
  } else if (self_id.matches(_pilotIngress) || view.pathEntries() != 1
             || !self_id.isHashMatch(view.path(), 2) || !_pilotSession.active()
             || view.linkReference() != _pilotSession.rxRef()
             || !_pilotSession.canReceive(view.linkSequence())
             || !pilot::verifyLink(view, _pilotScope, _pilotPeer, self_id, _pilotSession.rxKey())) return;
  const auto decision = _rules.decide(RuleStore::Client, _pilotAuthor.pub_key);
  const auto mode = _rules.mode();
  const bool probation = _pilotProbation && mode == RuleStore::Protected && decision == RuleStore::Unknown;
  if (decision == RuleStore::Denied || (mode != RuleStore::Normal && decision != RuleStore::Allowed && !probation)
      || !_pilotReceive.admit(millis()) || !pilot::verifyAuthor(view, _pilotScope, _pilotAuthor, _pilotIngress)) return;
  if (probation) {
    _pilotObserved = view.authorCounter();
    const auto hasDecision = [this](const uint8_t* key, uint8_t subject) {
      return _rules.decide(static_cast<RuleStore::Subject>(subject), key) != RuleStore::Unknown;
    };
    if (!_probation.admitVerified(_pilotAuthor.pub_key, RuleStore::Client, uptime_millis, hasDecision,
                                   !_rules.enrollmentFrozen())) {
      ++_probation_drops;
      return;
    }
  }
  if (shouldDropByRate(&packet, _radio_forward_budget)) return;

  if (ingress) {
    uint8_t output[pilot::MaxFrameSize];
    const auto sequence = _pilotSession.nextSequence();
    const auto size = pilot::writeHandoff(output, sizeof output, view, _pilotPeer.pub_key,
        1, _pilotScope, self_id, _pilotPeer, _pilotSession.txKey(), _pilotSession.txRef(), sequence);
    if (!queuePilot(output, size, true)) return;
    _pilotSession.sent(sequence);
    ++_pilotIngressCount;
    ++_pilotQueued;
  } else {
    if (_pilotDeliverySet) {
      if (!pilotDeliveryAllowed() || !_pilotDeliverySession.active()) return;
      uint8_t output[pilot::MaxFrameSize];
      const auto sequence = _pilotDeliverySession.nextSequence();
      const auto size = pilot::writeHandoff(output, sizeof output, view, _pilotDelivery.pub_key, 1,
          _pilotScope, self_id, _pilotDelivery, _pilotDeliverySession.txKey(), _pilotDeliverySession.txRef(), sequence);
      if (!queuePilot(output, size, true)) return;
      _pilotDeliverySession.sent(sequence);
      ++_pilotDeliveryQueued;
    }
    _pilotSession.received(view.linkSequence());
    ++_pilotHandoffCount;
  }
  _pilotLast = view.authorCounter();
}
#endif
