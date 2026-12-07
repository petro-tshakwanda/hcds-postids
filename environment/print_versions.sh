#!/usr/bin/env bash
# Print the version of every tool in the evaluation environment.
echo "date_utc: $(date -u +%FT%TZ)"
echo "kernel: $(uname -srm)"
echo "cpu: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs) x $(nproc)"
echo "mem_gib: $(awk '/MemTotal/{printf "%.1f", $2/1048576}' /proc/meminfo)"
echo "python: $(python3 --version 2>&1)"
echo "hcds: $(python3 -m hcds.cli --version 2>&1)"
echo "snort: $(snort -V 2>&1 | grep -m1 -o 'Version [0-9.]*')"
echo "libdaq: $(snort --daq-dir /usr/local/lib/daq --daq-list 2>/dev/null | grep -m1 -E "^pcap")"
echo "suricata: $(suricata -V 2>&1)"
echo "zeek: $(zeek --version 2>&1)"
echo "clamav: $(clamscan --version 2>&1)"
echo "exiftool: $(exiftool -ver 2>&1)"
echo "pngcheck: $(pngcheck -h 2>&1 | head -1)"
echo "gifsicle: $(gifsicle --version 2>&1 | head -1)"
echo "binwalk: $(binwalk --version 2>&1 | head -1)"
python3 - <<'PY'
import importlib
for m in ("numpy", "pandas", "scipy", "matplotlib", "PIL", "scapy"):
    try:
        print(f"{m}: {importlib.import_module(m).__version__}")
    except Exception as e:
        print(f"{m}: missing ({e})")
PY
