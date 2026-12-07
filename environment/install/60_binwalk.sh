#!/usr/bin/env bash
# Binwalk v3 (Rust) from the official GitHub tag, built with the locked dependency set.
source "$(dirname "$0")/common.sh"
log "Binwalk ${BINWALK_VER}"
clone_tag ReFirmLabs/binwalk "v${BINWALK_VER}" binwalk
cd "$SRC/binwalk" && cargo build --release --locked
install -m755 target/release/binwalk "$PREFIX/bin/binwalk"
binwalk --version 2>&1 | head -1; record binwalk "$BINWALK_VER"
rm -rf "$SRC/binwalk" ~/.cargo/registry
