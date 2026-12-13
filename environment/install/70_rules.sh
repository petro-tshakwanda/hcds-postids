#!/usr/bin/env bash
# Rule and signature sets, frozen at build time and fingerprinted in /opt/hcds/rules/RULES.lock.
#   RULESET=full     (default) Snort 3 Community Rules from snort.org, ET Open for Suricata via
#                    suricata-update, ClamAV main/daily/bytecode via freshclam. Needs Internet.
#   RULESET=bundled  offline fallback: Snort built-in rules only, the rules shipped in the Suricata
#                    source tree, no ClamAV database. Used only where the rule hosts are unreachable.
# To reproduce a published campaign exactly, mount its archived snapshot over /opt/hcds/rules.
source "$(dirname "$0")/common.sh"
RULESET=${RULESET:-full}
R=/opt/hcds/rules
mkdir -p "$R/snort" "$R/suricata" /var/lib/clamav
LOCK="$R/RULES.lock"
echo "ruleset_mode: $RULESET" > "$LOCK"
echo "frozen_utc: $(date -u +%FT%TZ)" >> "$LOCK"
if [ "$RULESET" = "full" ]; then
  curl -fsSL -o /tmp/s3c.tgz https://www.snort.org/downloads/community/snort3-community-rules.tar.gz
  tar -xzf /tmp/s3c.tgz -C /tmp && cp /tmp/snort3-community-rules/snort3-community.rules "$R/snort/"
  suricata-update --suricata-version "$SURICATA_VER" --no-test --no-reload -o "$R/suricata" \
                  --data-dir /var/lib/suricata
  # ClamAV is built from source (40_clamav.sh), which installs no freshclam.conf: write a minimal one.
  # DatabaseOwner root: the image has no "clamav" user for freshclam to switch to.
  cat > "$R/freshclam.conf" <<'CONF'
DatabaseDirectory /var/lib/clamav
DatabaseMirror database.clamav.net
DatabaseOwner root
UpdateLogFile /dev/null
LogTime yes
ConnectTimeout 60
ReceiveTimeout 300
CONF
  cp "$R/freshclam.conf" /usr/local/etc/freshclam.conf 2>/dev/null || true
  freshclam --config-file="$R/freshclam.conf" --datadir=/var/lib/clamav --stdout
  ls /var/lib/clamav/*.c?d >/dev/null   # fail the build if no database arrived
  echo "clamav_db: $(sigtool --info /var/lib/clamav/daily.c?d 2>/dev/null | grep -E '^(Version|Build time)' | tr '\n' ' ')" >> "$LOCK"
else
  : > "$R/snort/snort3-community.rules"
  cat /opt/hcds/rules/suricata-bundled/*.rules > "$R/suricata/suricata.rules"
  echo "clamav_db: none (bundled mode: ClamAV has no signatures and is excluded from analyses)" >> "$LOCK"
fi
for f in "$R/snort/snort3-community.rules" "$R/suricata/suricata.rules"; do
  n=$(grep -cE '^(alert|drop|reject|pass|block)' "$f" || true)
  echo "$(basename "$f"): enabled_rules=$n sha256=$(sha256sum "$f" | cut -d' ' -f1)" >> "$LOCK"
done
cat "$LOCK"
