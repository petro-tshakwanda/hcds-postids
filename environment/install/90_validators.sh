#!/usr/bin/env bash
# Standard format validators used as baselines for the formats added in v2.2 (manuscript Tab. "Validators"):
#   JHOVE 1.28 (TIFF, PDF, JPEG, GIF, PNG modules), qpdf 11.9 (qpdf --check), GPAC MP4Box 2.2 (MP4Box -info).
# tiffinfo comes with libtiff-tools (80_extras.sh).
# The versions of the published campaign are tried first; if the Ubuntu mirror has since replaced one of
# them by a newer patch release, that release is installed instead and recorded in VALIDATORS.lock.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
if ! apt-get install -y -q --no-install-recommends \
       jhove=1.28.0+dfsg2-2 qpdf=11.9.0-1.1ubuntu0.1 gpac=2.2.1+dfsg1-3.1build2; then
  echo "pinned validator versions not available; installing the current ones" >&2
  apt-get install -y -q --no-install-recommends jhove qpdf gpac
fi
rm -rf /var/lib/apt/lists/*
mkdir -p /opt/hcds
dpkg-query -W -f='${Package} ${Version}\n' jhove qpdf gpac | tee /opt/hcds/VALIDATORS.lock
jhove -v 2>&1 | head -1 || true
qpdf --version | head -1
MP4Box -version 2>&1 | head -1 || true
