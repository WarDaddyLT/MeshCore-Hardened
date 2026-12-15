#pragma once

#include <helpers/IdentityStore.h>

namespace mesh {
namespace f1 {
namespace migration {

// An I/O error cannot be treated as permission to replace a file.
enum class Presence { Missing, Present, Fault };
inline Presence probe(FILESYSTEM &fs, const char *path) {
#ifdef NRF52_PLATFORM
  lfs_info info{};
  fs._lockFS();
  int rc = lfs_stat(fs._getFS(), path, &info);
  fs._unlockFS();
  if (rc == LFS_ERR_NOENT) return Presence::Missing;
  return rc == 0 && info.type == LFS_TYPE_REG ? Presence::Present : Presence::Fault;
#else
  return fs.exists(path) ? Presence::Present : Presence::Missing;
#endif
}

// Both files live on different volumes. Never open two handles on one volume.
// Small chunks keep unaligned application buffers out of direct QSPI DMA.
inline bool transfer(FILESYSTEM &src, FILESYSTEM &dst, const char *name, const char *target,
                     size_t size, bool verify) {
  auto in = src.open(name);
  if (!in) return false;
#ifdef NRF52_PLATFORM
  auto out = dst.open(target, verify ? FILE_O_READ : FILE_O_WRITE);
#else
  auto out = verify ? dst.open(target) : dst.open(target, "w", true);
#endif
  bool ok = out && in.size() == size && out.size() == (verify ? size : 0);
  alignas(4) uint8_t bytes[64], check[64];
  while (ok && size) {
    size_t n = size < sizeof bytes ? size : sizeof bytes;
    ok = in.read(bytes, n) == n;
    if (ok && verify) ok = out.read(check, n) == n && !memcmp(bytes, check, n);
    else if (ok) ok = out.write(bytes, n) == n;
    size -= n;
  }
  in.close();
  if (out) out.close();
  return ok;
}

// A reset before rename leaves the source and possibly a partial stage.
// A reset after rename leaves two copies. Only retire a byte-identical source.
inline bool moveVerified(FILESYSTEM &src, FILESYSTEM &dst, const char *name,
                         const char *stage, size_t required = 0) {
  const auto source = probe(src, name), target = probe(dst, name), pending = probe(dst, stage);
  if (source == Presence::Fault || target == Presence::Fault || pending == Presence::Fault) return false;
  if (source == Presence::Missing) return pending == Presence::Missing;
  auto original = src.open(name);
  if (!original) return false;
  const size_t size = original.size();
  original.close();
  if (required && size != required) return false;
  if (target == Presence::Missing) {
    if (pending == Presence::Present && !dst.remove(stage)) return false;
    if (!transfer(src, dst, name, stage, size, false) ||
        !transfer(src, dst, name, stage, size, true) ||
        probe(dst, name) != Presence::Missing || !dst.rename(stage, name)) return false;
  } else if (pending == Presence::Present) {
    return false;
  }
  return transfer(src, dst, name, name, size, true) && src.remove(name);
}

inline bool migrate(FILESYSTEM &primary, FILESYSTEM &secondary) {
  return moveVerified(secondary, primary, "/_main.id", "/f1-move-id", PUB_KEY_SIZE + PRV_KEY_SIZE) &&
         moveVerified(secondary, primary, "/new_prefs", "/f1-move-prefs") &&
         moveVerified(primary, secondary, "/contacts3", "/f1-move-contacts") &&
         moveVerified(primary, secondary, "/channels2", "/f1-move-channels") &&
         moveVerified(primary, secondary, "/adv_blobs", "/f1-move-blobs");
}
} // namespace migration
} // namespace f1
} // namespace mesh
