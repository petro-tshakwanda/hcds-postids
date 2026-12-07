#!/usr/bin/env bash
# LibDAQ + Snort 3 from the official GitHub tags.
source "$(dirname "$0")/common.sh"
log "LibDAQ v${LIBDAQ_VER}"
clone_tag snort3/libdaq "v${LIBDAQ_VER}" libdaq
cd "$SRC/libdaq" && ./bootstrap && ./configure --prefix="$PREFIX" && make -j"$JOBS" && make install && ldconfig
log "Snort ${SNORT_VER}"
clone_tag snort3/snort3 "${SNORT_VER}" snort3
cd "$SRC/snort3"
./configure_cmake.sh --prefix="$PREFIX" --disable-tcmalloc --disable-docs --disable-static-daq
cd build && make -j"$JOBS" && make install && ldconfig
snort -V 2>&1 | head -3
record snort "$SNORT_VER (libdaq $LIBDAQ_VER)"
rm -rf "$SRC/libdaq" "$SRC/snort3"
