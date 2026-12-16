#!/usr/bin/env bash
set -e
mkdir -p .working
D=$(mktemp -d .working/five-host.XXXXXXXX)
echo "Host matrix output in $D"
git rev-parse HEAD > "$D/revision"
for variant in upstream normal hop; do
  root=.
  flags=()
  if [ "$variant" = upstream ]; then
    root=.working/five-stock
    echo '5e275d988f993a24e9a7da47f3fd75350e97c165c1437157fbaa3e708262dd25  .working/five-stock.tar.gz' | shasum -a 256 -c -
  elif [ "$variant" = hop ]; then
    flags=(-DMESHCORE_AUTH_FLOOD -DMESHCORE_HOP -Iexamples/simple_repeater examples/simple_repeater/RuleStore.cpp src/helpers/TransportKey.cpp)
  fi
  c++ -std=c++17 -O2 -DSAVEMESH_REAL_CRYPTO -Itest/mocks/savemesh_fs -I"$root/src" -I"$root/lib/ed25519" \
    -I.pio/libdeps/native_hardened/Crypto -Itest/mocks scripts/hil/five_device.cpp \
    "$root"/src/{Identity,Dispatcher,Mesh,Packet,Utils,helpers/StaticPoolPacketManager}.cpp \
    "${flags[@]}" .pio/build/native_hardened/*/{libCrypto,libed25519}.a -o "$D/$variant"
done
FIVE_HOST_DIR="$D" python3 scripts/hil/five_matrix.py
