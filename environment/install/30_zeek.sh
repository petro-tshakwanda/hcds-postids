#!/usr/bin/env bash
# Zeek from the official GitHub tag with submodules (no Spicy, no zeekctl: not needed offline).
source "$(dirname "$0")/common.sh"
log "Zeek ${ZEEK_VER}"
clone_tag zeek/zeek "v${ZEEK_VER}" zeek --recurse-submodules --shallow-submodules
cd "$SRC/zeek"
./configure --prefix=/opt/zeek --generator=Ninja --build-type=Release \
  --disable-spicy --disable-zeekctl --disable-broker-tests --disable-btest --disable-btest-pcaps \
  --disable-cpp-tests --disable-javascript --disable-zkg --disable-zeek-client
ninja -C build -j"$JOBS" && ninja -C build install
/opt/zeek/bin/zeek --version
record zeek "$ZEEK_VER"
rm -rf "$SRC/zeek"
