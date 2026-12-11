#!/usr/bin/env bash
# Second-wave corpora (manuscript Section VI-A, "independent producers"): camera, HEIC, TIFF/raw and
# MP4/MOV/3GP sample repositories that were NOT used for any design decision of policies v2, v2.1c
# or v2.2. Every repository is pinned by commit in manifests/corpora/git_sources_wave2.lock.
#
#   bash experiments/05b_fetch_wave2.sh
# Output: $HCDS_DATA/raw2/<source>/... (about 1.3 GB). Wave-2 files live apart from wave 1 so that
# the wave-1 index (manifests/corpora/index.csv) is never changed by adding them.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
DATA="${HCDS_DATA:-$REPO/data}"
RAW2="$DATA/raw2"; LOCK="$REPO/manifests/corpora/git_sources_wave2.lock"
mkdir -p "$RAW2"
while read -r sid repo commit; do
  [[ -z "$sid" || "$sid" == \#* ]] && continue
  [[ -d "$RAW2/$sid" ]] && continue
  echo "[git] $sid <- $repo@$commit"
  mkdir -p "$RAW2/$sid" && cd "$RAW2/$sid"
  git init -q && git remote add origin "https://github.com/$repo.git"
  git fetch -q --depth 1 origin "$commit" && git checkout -q FETCH_HEAD && rm -rf .git
  cd "$REPO"
done < "$LOCK"

# Git LFS: some repositories (w2_ffc) store media as LFS pointers. Replace each pointer by the
# object served by GitHub for that commit and check it against the pointer's SHA-256 (oid).
while read -r sid repo commit; do
  [[ -z "$sid" || "$sid" == \#* ]] && continue
  { grep -rl -m1 '^version https://git-lfs.github.com/spec/v1' "$RAW2/$sid" 2>/dev/null || true; } | while read -r f; do
    rel="${f#$RAW2/$sid/}"; oid=$(awk '/^oid sha256:/{sub("sha256:","",$2); print $2}' "$f")
    curl -sfL --retry 3 -o "$f.tmp" "https://media.githubusercontent.com/media/$repo/$commit/$rel"
    if [[ "$(sha256sum "$f.tmp" | cut -d' ' -f1)" == "$oid" ]]; then mv "$f.tmp" "$f"; else echo "LFS mismatch $rel"; rm -f "$f.tmp"; fi
  done
done < "$LOCK"
du -sh "$RAW2"
