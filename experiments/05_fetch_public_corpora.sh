#!/usr/bin/env bash
# Download the public "open-provenance" corpora used by the replication campaign (manuscript
# Section VI-A): real-world JPEG, PNG, GIF, WebP, HEIF and PDF files from (i) Ubuntu 24.04
# packages and (ii) public GitHub sample-image repositories. Every source is pinned: Ubuntu
# packages by exact version (manifests/corpora/ubuntu_packages.lock), Git repositories by commit
# (manifests/corpora/git_sources.lock). Re-running with the lock files fetches identical bytes.
#
#   bash experiments/05_fetch_public_corpora.sh [--update-locks]
# Output: $HCDS_DATA/raw/<source>/... (about 9 GB). Needs apt (Ubuntu 24.04) and git.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
DATA="${HCDS_DATA:-$REPO/data}"
RAW="$DATA/raw"; DEB="$DATA/debs"; LOCKDIR="$REPO/manifests/corpora"
mkdir -p "$RAW" "$DEB" "$LOCKDIR"
UPDATE=0; [[ "${1:-}" == "--update-locks" ]] && UPDATE=1

# ------------------------------------------------------------------ Ubuntu packages
# source-id  package  (each package is one independent producer / pipeline)
PKGS=(
  gif_cards:pysolfc-cardsets gif_picons_usenix:picon-usenix gif_picons_users:picon-users
  gif_picons_domains:picon-domains gif_doxygen:trilinos-doc gif_wims:wims-modules
  gif_ttkthemes:tcl-ttkthemes gif_nagios:nagios-images gif_scratch:scratch gif_album:album-data
  jpg_sauerbraten:sauerbraten jpg_freedroid:freedroidrpg-data jpg_redeclipse:redeclipse-data
  jpg_povray:povray-examples jpg_opencvdoc:opencv-doc jpg_stk:supertuxkart-data
  jpg_alienarena:alien-arena-data jpg_endlesssky:endless-sky-data jpg_blenderdoc:blender-doc
  png_minty:mint-y-icons png_paper:paper-icon-theme png_yaru:yaru-theme-icon png_jsmath:jsmath-fonts
  png_widelands:widelands-data png_wesnoth:wesnoth-1.16-data
  webp_qtcreator:qtcreator-doc webp_shotcut:shotcut-data webp_blupimania:blupimania-common
  pdf_texlive_extra:texlive-latex-extra-doc pdf_texlive_pub:texlive-publishers-doc
  pdf_texlive_pictures:texlive-pictures-doc pdf_texlive_science:texlive-science-doc
)
PLOCK="$LOCKDIR/ubuntu_packages.lock"
if [[ $UPDATE -eq 1 || ! -s "$PLOCK" ]]; then
  : > "$PLOCK"
  for e in "${PKGS[@]}"; do
    p=${e#*:}; v=$(apt-cache policy "$p" | awk '/Candidate:/{print $2}')
    echo "${e%%:*} $p $v" >> "$PLOCK"
  done
fi
# The image deletes apt's package lists to stay small: fetch them once before downloading.
if [[ -z "$(ls -A /var/lib/apt/lists 2>/dev/null | grep -v -e '^lock$' -e '^partial$' || true)" ]]; then
  echo "[ubuntu] apt-get update (package lists are not in the image)"
  apt-get update -qq
fi
DLOCK="$LOCKDIR/ubuntu_debs.sha256"; touch "$DLOCK"
fetch_deb() {   # $1 package  $2 version: archive first, then Launchpad's copy of that exact build
  local pkg=$1 ver=$2 v=${2#*:} a
  if apt-get download "$pkg=$ver" >/dev/null 2>&1; then ls -t "${pkg}"_*.deb | head -1; return 0; fi
  for a in all amd64; do
    if curl -fsSL -o "${pkg}_${v}_${a}.deb" \
         "https://launchpad.net/ubuntu/+archive/primary/+files/${pkg}_${v}_${a}.deb"; then
      echo "${pkg}_${v}_${a}.deb"; return 0
    fi
    rm -f "${pkg}_${v}_${a}.deb"
  done
  return 1
}
cd "$DEB"
while read -r sid pkg ver; do
  [[ -z "$sid" || "$sid" == \#* ]] && continue
  if [[ ! -d "$RAW/$sid" ]]; then
    echo "[ubuntu] $sid <- $pkg=$ver"
    f=$(fetch_deb "$pkg" "$ver") || { echo "ERROR: cannot download $pkg=$ver (archive and Launchpad)"; exit 1; }
    sha=$(sha256sum "$f" | cut -d' ' -f1)
    want=$(awk -v s="$sid" '$1==s{print $4; exit}' "$DLOCK")
    if [[ -n "$want" && "$want" != "$sha" ]]; then
      echo "ERROR: $f SHA-256 $sha differs from the lock ($want)"; exit 1
    fi
    [[ -z "$want" ]] && echo "$sid $pkg $ver $sha" >> "$DLOCK"
    mkdir -p "$RAW/$sid" && dpkg-deb -x "$f" "$RAW/$sid"
    rm -f "$f"
  fi
done < "$PLOCK"

# ------------------------------------------------------------------ Git repositories
# source-id  repository  (camera and format-conformance sample corpora)
GITS=(
  cam_metadata_extractor:drewnoakes/metadata-extractor-images
  cam_exif_samples:ianare/exif-samples
  test_pillow:python-pillow/Pillow
  test_libpng:pnggroup/libpng
  test_avif:AOMediaCodec/av1-avif
  test_heifconf:nokiatech/heif_conformance
  test_libjpegturbo:libjpeg-turbo/libjpeg-turbo
  test_libwebp:webmproject/libwebp-test-data
  test_libheif:strukturag/libheif
  test_pdfjs:mozilla/pdf.js
)
GLOCK="$LOCKDIR/git_sources.lock"
if [[ $UPDATE -eq 1 || ! -s "$GLOCK" ]]; then
  : > "$GLOCK"
  for e in "${GITS[@]}"; do
    r=${e#*:}; c=$(git ls-remote "https://github.com/$r.git" HEAD | cut -f1)
    echo "${e%%:*} $r $c" >> "$GLOCK"
  done
fi
while read -r sid repo commit; do
  [[ -z "$sid" || "$sid" == \#* ]] && continue
  [[ -d "$RAW/$sid" ]] && continue
  echo "[git] $sid <- $repo@$commit"
  mkdir -p "$RAW/$sid" && cd "$RAW/$sid"
  git init -q && git remote add origin "https://github.com/$repo.git"
  git fetch -q --depth 1 origin "$commit" && git checkout -q FETCH_HEAD && rm -rf .git
done < "$GLOCK"
echo "raw corpora in $RAW"
du -sh "$RAW"
