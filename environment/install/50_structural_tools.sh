#!/usr/bin/env bash
# ExifTool, pngcheck and Gifsicle from their official GitHub tags.
source "$(dirname "$0")/common.sh"
log "ExifTool ${EXIFTOOL_VER}"
clone_tag exiftool/exiftool "${EXIFTOOL_VER}" exiftool
cd "$SRC/exiftool" && perl Makefile.PL && make && make install
exiftool -ver; record exiftool "$EXIFTOOL_VER"
log "pngcheck ${PNGCHECK_VER}"
clone_tag pnggroup/pngcheck "v${PNGCHECK_VER}" pngcheck
cd "$SRC/pngcheck" && cmake -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j"$JOBS"
install -m755 "$(find build -maxdepth 2 -type f -name pngcheck | head -1)" "$PREFIX/bin/pngcheck"
pngcheck -h 2>&1 | head -1; record pngcheck "$PNGCHECK_VER"
log "Gifsicle ${GIFSICLE_VER}"
clone_tag kohler/gifsicle "v${GIFSICLE_VER}" gifsicle
cd "$SRC/gifsicle" && autoreconf -i && ./configure --prefix="$PREFIX" --disable-gifview && make -j"$JOBS" && make install
gifsicle --version | head -1; record gifsicle "$GIFSICLE_VER"
rm -rf "$SRC/exiftool" "$SRC/pngcheck" "$SRC/gifsicle"
