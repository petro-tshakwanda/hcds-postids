#!/usr/bin/env bash
# Shared helpers for the install scripts. Usage: source "$(dirname "$0")/common.sh"
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$HERE/versions.env"
SRC=${SRC:-/opt/src}
PREFIX=${PREFIX:-/usr/local}
JOBS=${JOBS:-$(nproc)}
mkdir -p "$SRC"
log() { echo "[$(date -u +%H:%M:%S)] $*"; }
# clone_tag <github owner/repo> <tag> <dir> [extra git args]
clone_tag() {
  local repo=$1 tag=$2 dir=$3; shift 3
  rm -rf "$SRC/$dir"
  git -c advice.detachedHead=false clone --depth 1 --branch "$tag" "$@" "https://github.com/$repo.git" "$SRC/$dir"
}
record() { mkdir -p /opt/hcds; echo "$1: $2" >> /opt/hcds/BUILD_VERSIONS.txt; }
