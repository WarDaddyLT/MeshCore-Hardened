#pragma once

#include <Identity.h>
#include <SHA256.h>

namespace mesh {
namespace authenticated_public {

constexpr uint8_t TextHeader = 0x56;
constexpr uint8_t ControlHeader = 0x6e;
constexpr uint8_t TwoBytePath = 0x40;
constexpr uint8_t PublicHash = 0x11;
constexpr uint8_t MaxPathEntries = 4;
constexpr size_t ScopeSize = 16;
constexpr size_t LinkKeySize = 32;
constexpr size_t LinkTagSize = 16;
constexpr size_t AuthorFieldsSize = 8;
constexpr size_t LinkFieldsSize = 8;
constexpr size_t MaxGroupBodySize = 147;
constexpr size_t MaxFrameSize = 254;

enum class Stage : uint8_t { Ingress = 1, Handoff = 2 };

inline uint32_t readCounter(const uint8_t* bytes) {
  uint32_t value = 0;
  for (uint8_t i = 0; i < 4; ++i) value |= uint32_t(bytes[i]) << (i * 8);
  return value;
}

inline void writeCounter(uint8_t* bytes, uint32_t value) {
  for (uint8_t i = 0; i < 4; ++i) bytes[i] = (value >> (i * 8)) & 0xff;
}

inline void writeLength(uint8_t* bytes, size_t value) {
  bytes[0] = value & 0xff;
  bytes[1] = (value >> 8) & 0xff;
}

inline bool validGroupBody(const uint8_t* bytes, size_t length) {
  return length >= 19 && length <= MaxGroupBodySize && (length - 3) % 16 == 0
      && bytes[0] == PublicHash;
}

class FrameView {
public:
  bool parse(const uint8_t* bytes, size_t length) {
    _bytes = nullptr;
    if (length < 3 || length > MaxFrameSize || bytes[0] != TextHeader
        || (bytes[1] & 0xc0) != TwoBytePath) return false;
    const uint8_t entries = bytes[1] & 0x3f;
    if (entries > MaxPathEntries) return false;
    const size_t stageOffset = 2 + 2 * entries;
    if (stageOffset >= length) return false;
    const auto stage = static_cast<Stage>(bytes[stageOffset]);
    if (stage != Stage::Ingress && stage != Stage::Handoff) return false;
    if (stage == Stage::Ingress && entries != 0) return false;
    const size_t authorOffset = stageOffset + 1;
    const size_t fixedLength = authorOffset + AuthorFieldsSize + SIGNATURE_SIZE
        + (stage == Stage::Handoff ? LinkFieldsSize + LinkTagSize : 0);
    if (length < fixedLength + 19) return false;
    const size_t groupLength = length - fixedLength;
    const auto* author = bytes + authorOffset;
    if (!validGroupBody(author + AuthorFieldsSize, groupLength) || !readCounter(author + 4)) return false;
    if (stage == Stage::Handoff && !readCounter(bytes + length - LinkTagSize - 4)) return false;
    _bytes = bytes;
    _length = length;
    _authorOffset = authorOffset;
    _groupLength = groupLength;
    _stage = stage;
    return true;
  }

  bool valid() const { return _bytes != nullptr; }
  Stage stage() const { return _stage; }
  uint8_t pathEntries() const { return _bytes[1] & 0x3f; }
  const uint8_t* path() const { return _bytes + 2; }
  const uint8_t* bytes() const { return _bytes; }
  size_t length() const { return _length; }
  const uint8_t* authorFields() const { return _bytes + _authorOffset; }
  uint32_t authorReference() const { return readCounter(authorFields()); }
  uint32_t authorCounter() const { return readCounter(authorFields() + 4); }
  const uint8_t* groupBody() const { return authorFields() + AuthorFieldsSize; }
  size_t groupLength() const { return _groupLength; }
  const uint8_t* signature() const { return groupBody() + groupLength(); }
  uint32_t linkReference() const { return readCounter(signature() + SIGNATURE_SIZE); }
  uint32_t linkSequence() const { return readCounter(signature() + SIGNATURE_SIZE + 4); }
  const uint8_t* linkTag() const { return _bytes + _length - LinkTagSize; }

private:
  const uint8_t* _bytes = nullptr;
  size_t _length = 0;
  size_t _authorOffset = 0;
  size_t _groupLength = 0;
  Stage _stage = Stage::Ingress;
};

constexpr char OriginDomain[] = "MH-PUBLIC-ORIGIN-1";
constexpr char LinkDomain[] = "MH-PUBLIC-LINK-1";
constexpr size_t MaxOriginInput = sizeof(OriginDomain) - 1 + ScopeSize + 2 * PUB_KEY_SIZE
    + AuthorFieldsSize + 2 + MaxGroupBodySize;

inline size_t writeOriginInput(uint8_t* input, const uint8_t* scope, const uint8_t* authorKey,
                               const uint8_t* ingressKey, const uint8_t* fields, size_t groupLength) {
  size_t offset = 0;
  memcpy(input + offset, OriginDomain, sizeof(OriginDomain) - 1); offset += sizeof(OriginDomain) - 1;
  memcpy(input + offset, scope, ScopeSize); offset += ScopeSize;
  memcpy(input + offset, authorKey, PUB_KEY_SIZE); offset += PUB_KEY_SIZE;
  memcpy(input + offset, ingressKey, PUB_KEY_SIZE); offset += PUB_KEY_SIZE;
  memcpy(input + offset, fields, AuthorFieldsSize); offset += AuthorFieldsSize;
  writeLength(input + offset, groupLength); offset += 2;
  memcpy(input + offset, fields + AuthorFieldsSize, groupLength);
  return offset + groupLength;
}

inline bool verifyAuthor(const FrameView& frame, const uint8_t* scope, const Identity& author,
                         const Identity& ingress) {
  if (!frame.valid()) return false;
  uint8_t input[MaxOriginInput];
  const size_t length = writeOriginInput(input, scope, author.pub_key, ingress.pub_key,
                                        frame.authorFields(), frame.groupLength());
  return author.verify(frame.signature(), input, length);
}

inline void computeLinkTag(uint8_t* tag, const uint8_t* bytes, size_t length, const uint8_t* scope,
                           const Identity& sender, const Identity& receiver, const uint8_t* key) {
  uint8_t encodedLength[2];
  writeLength(encodedLength, length);
  SHA256 sha;
  sha.resetHMAC(key, LinkKeySize);
  sha.update(LinkDomain, sizeof(LinkDomain) - 1);
  sha.update(scope, ScopeSize);
  sha.update(sender.pub_key, PUB_KEY_SIZE);
  sha.update(receiver.pub_key, PUB_KEY_SIZE);
  sha.update(encodedLength, sizeof(encodedLength));
  sha.update(bytes, length);
  sha.finalizeHMAC(key, LinkKeySize, tag, LinkTagSize);
}

inline bool verifyLink(const FrameView& frame, const uint8_t* scope, const Identity& sender,
                       const Identity& receiver, const uint8_t* key) {
  if (!frame.valid() || frame.stage() != Stage::Handoff) return false;
  uint8_t expected[LinkTagSize];
  computeLinkTag(expected, frame.bytes(), frame.length() - LinkTagSize, scope, sender, receiver, key);
  uint8_t difference = 0;
  for (size_t i = 0; i < LinkTagSize; ++i) difference |= expected[i] ^ frame.linkTag()[i];
  return difference == 0;
}

inline size_t writeIngress(uint8_t* output, size_t capacity, const uint8_t* scope,
                           const LocalIdentity& author, const Identity& ingress, uint32_t reference,
                           uint32_t counter, const uint8_t* group, size_t groupLength) {
  const size_t length = 3 + AuthorFieldsSize + groupLength + SIGNATURE_SIZE;
  if (!counter || !validGroupBody(group, groupLength) || length > capacity) return 0;
  output[0] = TextHeader;
  output[1] = TwoBytePath;
  output[2] = static_cast<uint8_t>(Stage::Ingress);
  auto* fields = output + 3;
  writeCounter(fields, reference);
  writeCounter(fields + 4, counter);
  memcpy(fields + AuthorFieldsSize, group, groupLength);
  uint8_t input[MaxOriginInput];
  const size_t inputLength = writeOriginInput(input, scope, author.pub_key, ingress.pub_key,
                                             fields, groupLength);
  author.sign(fields + AuthorFieldsSize + groupLength, input, inputLength);
  return length;
}

inline size_t writeHandoff(uint8_t* output, size_t capacity, const FrameView& original,
                           const uint8_t* path, uint8_t pathEntries, const uint8_t* scope,
                           const Identity& sender, const Identity& receiver, const uint8_t* key,
                           uint32_t sessionReference, uint32_t sequence) {
  if (!original.valid() || !sequence || pathEntries > MaxPathEntries) return 0;
  const size_t pathLength = 2 * pathEntries;
  const size_t authorLength = AuthorFieldsSize + original.groupLength() + SIGNATURE_SIZE;
  const size_t length = 3 + pathLength + authorLength + LinkFieldsSize + LinkTagSize;
  if (length > capacity) return 0;
  auto* fields = output + 3 + pathLength;
  memmove(fields, original.authorFields(), authorLength);
  output[0] = TextHeader;
  output[1] = TwoBytePath | pathEntries;
  if (pathLength) memcpy(output + 2, path, pathLength);
  output[2 + pathLength] = static_cast<uint8_t>(Stage::Handoff);
  auto* trailer = fields + authorLength;
  writeCounter(trailer, sessionReference);
  writeCounter(trailer + 4, sequence);
  computeLinkTag(trailer + LinkFieldsSize, output, length - LinkTagSize, scope, sender, receiver, key);
  return length;
}

}  // namespace authenticated_public
}  // namespace mesh
