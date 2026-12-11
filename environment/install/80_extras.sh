#!/usr/bin/env bash
# Extras for the second experimental wave (TIFF/MP4 encoders and the TLS experiment):
#   ffmpeg (Ubuntu 7:6.1.1) and libtiff-tools (Ubuntu 4.5.1) for encoder-produced MP4 and TIFF files,
#   mitmproxy 12.3.1 (PyPI) as the TLS-decrypting proxy, and openssl/curl for the HTTPS origin and client.
source "$(dirname "$0")/common.sh"
log "extras"
apt-get update -q
apt-get install -y -q --no-install-recommends ffmpeg libtiff-tools openssl curl tcpdump
rm -rf /var/lib/apt/lists/*
python3 -m venv /opt/venv-proxy
/opt/venv-proxy/bin/pip install --no-cache-dir mitmproxy==12.3.1
ln -sf /opt/venv-proxy/bin/mitmdump /usr/local/bin/mitmdump
record ffmpeg "$(ffmpeg -version | head -1 | cut -d' ' -f3)"
record libtiff-tools "$(dpkg-query -W -f='${Version}' libtiff-tools)"
record mitmproxy "$(/opt/venv-proxy/bin/mitmdump --version | head -1 | awk '{print $2}')"
