#pragma once

#include <Identity.h>
#include <Packet.h>
#include <SHA256.h>

namespace mesh {
namespace protected_gateway {

constexpr uint8_t Header = 0x56;
constexpr uint8_t Path = 0x40;
constexpr uint8_t Stage = 0x81;
constexpr uint8_t ScopedHeader = 0x14;
constexpr uint8_t UnscopedHeader = 0x15;
constexpr size_t PrefixSize = 11;
constexpr size_t GenerationSize = 16;
constexpr size_t ScopeSize = 16;
constexpr size_t MaxBody = 179;
constexpr size_t MaxWire = PrefixSize + MaxBody + SIGNATURE_SIZE;
constexpr char RefDomain[] = "MCH-GW-REF-1";
constexpr char TextDomain[] = "MCH-GW-TEXT-1";
constexpr size_t MaxTranscript = sizeof(TextDomain) - 1 + 2 * PUB_KEY_SIZE
    + GenerationSize + ScopeSize + 1 + PrefixSize + 2 + MaxBody;

inline bool reserveCounterBlock(uint32_t& reservedThrough) {
  constexpr uint32_t BlockSize = 32;
  if (reservedThrough > UINT32_MAX - BlockSize) return false;
  reservedThrough += BlockSize;
  return true;
}

inline bool validBody(size_t length) {
  return length >= 19 && length <= MaxBody && (length - 3) % 16 == 0;
}

inline void reference(uint8_t (&output)[4], const Identity& author, const Identity& gateway,
                      const uint8_t* generation) {
  SHA256 sha;
  sha.reset();
  sha.update(RefDomain, sizeof(RefDomain) - 1);
  sha.update(author.pub_key, PUB_KEY_SIZE);
  sha.update(gateway.pub_key, PUB_KEY_SIZE);
  sha.update(generation, GenerationSize);
  sha.finalize(output, sizeof output);
}

class FrameView {
public:
  bool parse(const uint8_t* wire, size_t length) {
    _wire = nullptr;
    if (length < PrefixSize + 19 + SIGNATURE_SIZE || length > MaxWire
        || wire[0] != Header || wire[1] != Path || wire[2] != Stage) return false;
    const auto bodyLength = length - PrefixSize - SIGNATURE_SIZE;
    if (!validBody(bodyLength) || !(wire[7] | wire[8] | wire[9] | wire[10])) return false;
    _wire = wire;
    _bodyLength = bodyLength;
    return true;
  }

  bool valid() const { return _wire != nullptr; }
  const uint8_t* prefix() const { return _wire; }
  const uint8_t* reference() const { return _wire + 3; }
  uint32_t counter() const {
    uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i) value |= uint32_t(_wire[7 + i]) << (8 * i);
    return value;
  }
  const uint8_t* body() const { return _wire + PrefixSize; }
  size_t bodyLength() const { return _bodyLength; }
  const uint8_t* signature() const { return body() + bodyLength(); }

private:
  const uint8_t* _wire = nullptr;
  size_t _bodyLength = 0;
};

inline bool prepareExport(Packet& out, const FrameView& frame, uint8_t header, uint8_t hashSize) {
  if (!frame.valid() || (header != ScopedHeader && header != UnscopedHeader)
      || hashSize < 1 || hashSize > 3) return false;
  out.header = header;
  out.setPathHashSizeAndCount(hashSize, 0);
  out.payload_len = frame.bodyLength();
  memcpy(out.payload, frame.body(), frame.bodyLength());
  out.transport_codes[0] = out.transport_codes[1] = 0;
  return true;
}

inline void appendExportHop(Packet& out, const Identity& gateway) {
  gateway.copyHashTo(out.path, out.getPathHashSize());
  out.setPathHashCount(1);
}

inline size_t transcript(uint8_t (&out)[MaxTranscript], const FrameView& frame,
                         const Identity& author, const Identity& gateway,
                         const uint8_t* generation, const uint8_t* scope, uint8_t header) {
  size_t offset = 0;
  auto append = [&](const void* bytes, size_t count) {
    memcpy(out + offset, bytes, count);
    offset += count;
  };
  append(TextDomain, sizeof(TextDomain) - 1);
  append(author.pub_key, PUB_KEY_SIZE);
  append(gateway.pub_key, PUB_KEY_SIZE);
  append(generation, GenerationSize);
  append(scope, ScopeSize);
  out[offset++] = header;
  append(frame.prefix(), PrefixSize);
  out[offset++] = frame.bodyLength();   // LE16, bounded below 256
  out[offset++] = 0;
  append(frame.body(), frame.bodyLength());
  return offset;
}

inline bool verify(const FrameView& frame, const Identity& author, const Identity& gateway,
                   const uint8_t* generation, const uint8_t* scope, uint8_t header) {
  if (!frame.valid() || (header != ScopedHeader && header != UnscopedHeader)) return false;
  uint8_t expected[4];
  reference(expected, author, gateway, generation);
  if (memcmp(expected, frame.reference(), sizeof expected) != 0) return false;
  uint8_t input[MaxTranscript];
  const auto length = transcript(input, frame, author, gateway, generation, scope, header);
  return author.verify(frame.signature(), input, length);
}

inline size_t encode(uint8_t* out, size_t capacity, const LocalIdentity& author,
                     const Identity& gateway, const uint8_t* generation, const uint8_t* scope,
                     uint8_t header, uint32_t counter, const uint8_t* body, size_t length) {
  if (!validBody(length) || !counter || (header != ScopedHeader && header != UnscopedHeader)) return 0;
  const auto size = PrefixSize + length + SIGNATURE_SIZE;
  if (capacity < size) return 0;
  out[0] = Header;
  out[1] = Path;
  out[2] = Stage;
  uint8_t ref[4];
  reference(ref, author, gateway, generation);
  memcpy(out + 3, ref, sizeof ref);
  for (unsigned i = 0; i < 4; ++i) out[7 + i] = counter >> (8 * i);
  memcpy(out + PrefixSize, body, length);
  FrameView frame;
  if (!frame.parse(out, size)) return 0;
  uint8_t input[MaxTranscript];
  const auto inputLength = transcript(input, frame, author, gateway, generation, scope, header);
  author.sign(out + PrefixSize + length, input, inputLength);
  return size;
}

}  // namespace protected_gateway
}  // namespace mesh
