#!/usr/bin/env bash
# System packages for building every tool (Ubuntu 24.04).
set -euo pipefail
source "$(dirname "$0")/versions.env"
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
  build-essential cmake ninja-build pkg-config autoconf automake libtool git curl wget ca-certificates \
  python3 python3-pip python3-venv python3-dev python3-yaml perl make flex libfl-dev bison swig gawk file xz-utils \
  libpcap-dev libdumbnet-dev libhwloc-dev libluajit-5.1-dev libssl-dev libpcre2-dev zlib1g-dev \
  liblzma-dev uuid-dev libunwind-dev libmnl-dev libyaml-dev libjansson-dev libcap-ng-dev libmagic-dev \
  libnet1-dev libnetfilter-queue-dev libmaxminddb-dev libkrb5-dev libzmq3-dev libnuma-dev \
  libpng-dev libjpeg-dev libgif-dev libfontconfig1-dev libbz2-dev libzstd-dev liblz4-dev \
  libcurl4-openssl-dev libjson-c-dev libxml2-dev libncurses-dev check \
  "rustc-${RUST_TOOLCHAIN}" "cargo-${RUST_TOOLCHAIN}" cbindgen \
  tcpreplay iproute2 procps time jq sqlite3
# make the pinned Rust toolchain the default
ln -sf "/usr/bin/rustc-${RUST_TOOLCHAIN}" /usr/local/bin/rustc
ln -sf "/usr/bin/cargo-${RUST_TOOLCHAIN}" /usr/local/bin/cargo
[ -x "/usr/bin/rustdoc-${RUST_TOOLCHAIN}" ] && ln -sf "/usr/bin/rustdoc-${RUST_TOOLCHAIN}" /usr/local/bin/rustdoc || true
rustc --version && cargo --version
rm -rf /var/lib/apt/lists/*
