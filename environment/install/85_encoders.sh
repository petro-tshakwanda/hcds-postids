#!/usr/bin/env bash
# Encoders that produce the benign WebP, HEIC and AVIF sources (experiments/07_generate_encoded.py):
# cwebp (webp), heif-enc (libheif-examples) with the x265 and aom plugins, at the exact versions of
# manifests/corpora/encoders.lock, so that the generated files are byte-identical to the article's.
# A version that the archive no longer serves is taken from Launchpad's copy of that exact build.
set -euo pipefail
LOCK="${1:-$(dirname "$0")/../../manifests/corpora/encoders.lock}"
export DEBIAN_FRONTEND=noninteractive
if awk 'NF && NF!=2{bad=1} END{exit !bad}' "$LOCK" || grep -qE '^[^ ]+ *$' "$LOCK"; then
  echo "ERROR: $LOCK has a package without a version; restore it: git checkout -- manifests/corpora/encoders.lock"; exit 2
fi
apt-get update -q
specs=(); while read -r p v; do [[ -n "$p" ]] && specs+=("$p=$v"); done < "$LOCK"
# the shared library must match the tools, or apt picks a newer libheif1 and refuses the pins
hv=$(awk '$1=="libheif-examples"{print $2}' "$LOCK"); specs+=("libheif1=$hv" "libheif-plugin-aomdec=$hv" "libheif-plugin-libde265=$hv")
if ! apt-get install -y -q --no-install-recommends "${specs[@]}"; then
  echo "[encoders] pinned versions not all in the archive: using Launchpad's builds"
  tmp=$(mktemp -d); cd "$tmp"
  # the binary packages of the two source packages, at the locked versions
  wv=$(awk '$1=="webp"{print $2}' "$LOCK"); hv=$(awk '$1=="libheif-examples"{print $2}' "$LOCK")
  for d in webp libwebp7 libwebpdemux2 libwebpmux3 libsharpyuv0; do
    curl -fsSLO "https://launchpad.net/ubuntu/+archive/primary/+files/${d}_${wv#*:}_amd64.deb"; done
  for d in libheif-examples libheif1 libheif-plugin-x265 libheif-plugin-aomenc libheif-plugin-aomdec libheif-plugin-libde265; do
    curl -fsSLO "https://launchpad.net/ubuntu/+archive/primary/+files/${d}_${hv#*:}_amd64.deb"; done
  apt-get install -y -q --no-install-recommends --allow-downgrades ./*.deb
  cd /; rm -rf "$tmp"
fi
rm -rf /var/lib/apt/lists/*
cwebp -version; heif-enc --version 2>&1 | head -1
