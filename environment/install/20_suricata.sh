#!/usr/bin/env bash
# Suricata from the official GitHub tag (libhtp is part of the Rust tree since 8.0).
source "$(dirname "$0")/common.sh"
log "Suricata ${SURICATA_VER}"
clone_tag OISF/suricata "suricata-${SURICATA_VER}" suricata
cd "$SRC/suricata"
./scripts/bundle.sh suricata-update || log "suricata-update not bundled (optional)"
./autogen.sh
./configure --prefix=/usr --sysconfdir=/etc --localstatedir=/var --disable-gccmarch-native
make -j"$JOBS" && make install install-conf && ldconfig
# keep the rules shipped with the source tree (decoder/stream/app-layer events)
mkdir -p /opt/hcds/rules/suricata-bundled && cp rules/*.rules /opt/hcds/rules/suricata-bundled/
suricata -V
record suricata "$SURICATA_VER"
rm -rf "$SRC/suricata"
