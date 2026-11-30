#pragma once

#include "AuthenticatedPublicSession.h"
#include "TxtDataHelpers.h"

namespace mesh {
namespace authenticated_public {

// The final companion accepts the immutable author proof and the last hop
// independently. Failed checks leave both replay counters unchanged.
inline size_t openDelivery(const FrameView& frame, const uint8_t* scope,
                           const Identity& receiver, const Identity& repeater,
                           const Identity& author, const Identity& ingress,
                           uint32_t authorReference, const uint8_t (&channelSecret)[PUB_KEY_SIZE],
                           Session& session, uint32_t& lastAuthorCounter,
                           uint8_t* plaintext, size_t capacity) {
  if (!frame.valid() || frame.stage() != Stage::Handoff || frame.pathEntries() != 1
      || !receiver.isHashMatch(frame.path(), 2) || frame.authorReference() != authorReference
      || frame.authorCounter() <= lastAuthorCounter || frame.linkReference() != session.rxRef()
      || !session.canReceive(frame.linkSequence()) || frame.groupLength() - 3 > capacity
      || !verifyLink(frame, scope, repeater, receiver, session.rxKey())
      || !verifyAuthor(frame, scope, author, ingress)) {
    return 0;
  }

  const int length = Utils::MACThenDecrypt(channelSecret, plaintext, frame.groupBody() + 1,
                                        frame.groupLength() - 1);
  if (length <= 5 || plaintext[4] != TXT_TYPE_PLAIN) return 0;
  session.received(frame.linkSequence());
  lastAuthorCounter = frame.authorCounter();
  return length;
}

}
}
