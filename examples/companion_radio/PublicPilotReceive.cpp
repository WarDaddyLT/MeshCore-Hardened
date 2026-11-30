#include "MyMesh.h"

#ifdef MESHCORE_PUBLIC_PILOT
namespace pilot = mesh::authenticated_public;

bool MyMesh::handlePilotReceiveCommand(size_t length) {
  constexpr uint8_t Configure = 0xf1, Status = 0xf2, Stop = 0xf3;
  switch (cmd_frame[0]) {
    case Configure: {
      constexpr size_t RecordSize = 2 + pilot::ScopeSize + 3 * PUB_KEY_SIZE + 4;
      ChannelDetails channel;
      if (length != RecordSize || !getChannel(cmd_frame[1], channel)
          || !mesh::Utils::isZeroes(_pilotReceiveScope, sizeof _pilotReceiveScope)) break;
      const auto* scope = cmd_frame + 2;
      const auto* peer = scope + pilot::ScopeSize;
      const auto* author = peer + PUB_KEY_SIZE;
      const auto* ingress = author + PUB_KEY_SIZE;
      const auto reference = pilot::readCounter(ingress + PUB_KEY_SIZE);
      if (!reference || mesh::Utils::isZeroes(scope, pilot::ScopeSize)
          || mesh::Utils::isZeroes(peer, PUB_KEY_SIZE) || self_id.matches(peer)
          || mesh::Utils::isZeroes(author, PUB_KEY_SIZE) || mesh::Utils::isZeroes(ingress, PUB_KEY_SIZE)) break;
      memcpy(_pilotReceiveScope, scope, sizeof _pilotReceiveScope);
      _pilotReceivePeer = mesh::Identity(peer);
      _pilotReceiveAuthor = mesh::Identity(author);
      _pilotReceiveIngress = mesh::Identity(ingress);
      _pilotReceiveReference = reference;
      _pilotReceiveChannel = cmd_frame[1];
      writeOKFrame();
      return true;
    }
    case Status: {
      if (length != 1) break;
      _pilotReceiveSession.expire(millis());
      uint8_t reply[10 + sizeof _pilotReceiveText] = {Status, uint8_t(_pilotReceiveSession.active())};
      pilot::writeCounter(reply + 2, _pilotReceiveCount);
      pilot::writeCounter(reply + 6, _pilotReceiveLast);
      memcpy(reply + 10, _pilotReceiveText, _pilotReceiveLength);
      _serial->writeFrame(reply, 10 + _pilotReceiveLength);
      return true;
    }
    case Stop:
      if (length != 1) break;
      _pilotReceiveSession.reset();
      memset(_pilotReceiveScope, 0, sizeof _pilotReceiveScope);
      memset(_pilotReceiveText, 0, sizeof _pilotReceiveText);
      _pilotReceiveLast = _pilotReceiveCount = _pilotReceiveLength = 0;
      writeOKFrame();
      return true;
    default:
      return false;
  }
  writeErrFrame(ERR_CODE_ILLEGAL_ARG);
  return true;
}

mesh::DispatcherAction MyMesh::onRecvPacket(mesh::Packet* packet) {
  if (packet->getPayloadVer() == PAYLOAD_VER_1) return mesh::Mesh::onRecvPacket(packet);
  if (!packet->received_over_radio || mesh::Utils::isZeroes(_pilotReceiveScope, sizeof _pilotReceiveScope)) {
    return ACTION_RELEASE;
  }
  const uint32_t now = millis();
  _pilotReceiveSession.expire(now);
  if (now - _pilotReceiveWindow >= 1500) {
    _pilotReceiveWindow = now;
    _pilotReceiveWork = 0;
  }
  if (_pilotReceiveWork >= 4) return ACTION_RELEASE;
  ++_pilotReceiveWork;
  uint8_t frame[MAX_TRANS_UNIT];
  const auto length = packet->writeTo(frame);
  if (packet->header == pilot::ControlHeader) {
    uint8_t token[pilot::TokenSize], response[pilot::SetupSize];
    // This lab build uses a fresh independently provisioned scope per run.
    getRNG()->random(token, sizeof token);
    if (!pilot::readCounter(token) || !pilot::readCounter(token + 4)) return ACTION_RELEASE;
    const auto size = _pilotReceiveSession.receive(response, frame, length, _pilotReceiveScope,
                                                   self_id, _pilotReceivePeer, token, now);
    if (size) {
      auto* reply = obtainNewPacket();
      const bool ready = reply && tryParsePacket(reply, response, size);
      if (ready) sendPacket(reply, 1, 500);
      else if (reply) releasePacket(reply);
      _pilotReceiveSession.queued(ready, now);
    }
  } else {
    pilot::FrameView view;
    ChannelDetails channel;
    if (view.parse(frame, length) && getChannel(_pilotReceiveChannel, channel)) {
      uint8_t plaintext[pilot::MaxGroupBodySize - 3];
      const auto size = pilot::openDelivery(view, _pilotReceiveScope, self_id, _pilotReceivePeer,
          _pilotReceiveAuthor, _pilotReceiveIngress, _pilotReceiveReference, channel.channel.secret,
          _pilotReceiveSession, _pilotReceiveLast, plaintext, sizeof plaintext);
      if (size) {
        _pilotReceiveLength = size - 5;
        while (_pilotReceiveLength && plaintext[4 + _pilotReceiveLength] == 0) --_pilotReceiveLength;
        memcpy(_pilotReceiveText, plaintext + 5, _pilotReceiveLength);
        _pilotReceiveText[_pilotReceiveLength] = 0;
        ++_pilotReceiveCount;
        if (_listener) {
          _listener->onChannelMessageRecv(packet, channel, reinterpret_cast<const char*>(_pilotReceiveText));
        }
      }
    }
  }
  return ACTION_RELEASE;
}
#endif
