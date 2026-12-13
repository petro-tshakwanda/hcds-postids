#!/usr/bin/env bash
# Host-side check before the v2.3 network runs (docs/LAPTOP_RUNS.md, step 1). Changes nothing.
#   bash environment/preflight_v23.sh
cd "$(dirname "$0")/.."
ok=1; say() { printf '%-58s %s\n' "$1" "$2"; }
command -v docker >/dev/null && docker info >/dev/null 2>&1 && say "docker daemon" OK || { say "docker daemon" "NOT RUNNING (sudo systemctl start docker)"; ok=0; }
free_gb=$(df -BG --output=avail . | tail -1 | tr -dc 0-9)
[[ $free_gb -ge 40 ]] && say "free disk here (need >= 40 GB)" "${free_gb} GB" || { say "free disk here (need >= 40 GB)" "${free_gb} GB  TOO LITTLE"; ok=0; }
[[ -s data/PAIRED/observations.csv && -s data/BG/observations.csv ]] && say "data/ of the v2.2 campaign" OK || { say "data/ of the v2.2 campaign" "MISSING (move it here, step 0)"; ok=0; }
[[ "$(grep -o 'v2\.3\.0\|2\.3\.0' src/hcds/__init__.py | head -1)" == "2.3.0" ]] && say "repository version" 2.3.0 || { say "repository version" "NOT 2.3.0 (step 0)"; ok=0; }
for u in https://www.snort.org/downloads/community/snort3-community-rules.tar.gz \
         https://rules.emergingthreats.net/open/ \
         https://database.clamav.net/ \
         https://downloads.digitalcorpora.org/corpora/files/govdocs1/zipfiles/ \
         https://commons.wikimedia.org/w/api.php \
         https://upload.wikimedia.org/ \
         https://archive.org/advancedsearch.php; do
  code=$(curl -s -o /dev/null -m 20 -A "hcds-postids-research/2.3" -w '%{http_code}' -I "$u" || echo 000)
  [[ $code =~ ^(2|3|4)..$ && $code != 000 ]] && say "$u" "reachable ($code)" || { say "$u" "UNREACHABLE ($code)"; ok=0; }
done
[[ $ok == 1 ]] && echo "preflight: all OK" || echo "preflight: fix the lines marked above, then run it again"
