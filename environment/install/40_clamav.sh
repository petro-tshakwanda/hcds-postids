#!/usr/bin/env bash
# ClamAV from the official GitHub tag.
# Rust crates that ClamAV pins to git repositories are cloned with the git CLI at the exact
# commit recorded in Cargo.lock and wired in through [patch] entries (same bytes, no libgit2
# fetch; avoids proxy issues of some cargo builds).
source "$(dirname "$0")/common.sh"
log "ClamAV ${CLAMAV_VER}"
# ClamAV 1.5 depends on crates that use Rust edition 2024 (stable since Rust 1.85) and a crate that needs Rust 1.87. Suricata was
# built with Rust 1.84 in an earlier step; from here on (ClamAV, Binwalk) Ubuntu's rustc-1.89 is used.
RUST_CLAMAV=1.89
apt-get update -q && apt-get install -y -q --no-install-recommends "rustc-${RUST_CLAMAV}" "cargo-${RUST_CLAMAV}"
ln -sf "/usr/bin/rustc-${RUST_CLAMAV}" /usr/local/bin/rustc && ln -sf "/usr/bin/cargo-${RUST_CLAMAV}" /usr/local/bin/cargo
rm -rf /var/lib/apt/lists/*
rustc --version && cargo --version
record rust-for-clamav-binwalk "$(rustc --version | cut -d' ' -f2)"
clone_tag Cisco-Talos/clamav "clamav-${CLAMAV_VER}" clamav
cd "$SRC/clamav"
python3 - "$SRC" <<'PY'
import re, subprocess, sys, pathlib
src = pathlib.Path(sys.argv[1]); lock = pathlib.Path("Cargo.lock").read_text()
patches = {}
for name, url, rev in re.findall(r'name = "([^"]+)"\nversion = "[^"]+"\nsource = "git\+([^?#"]+)[^#"]*#([0-9a-f]+)"', lock):
    d = src / f"gitdep-{name}"
    if not d.exists():
        subprocess.run(["git", "init", "-q", str(d)], check=True)
        subprocess.run(["git", "-C", str(d), "fetch", "-q", "--depth", "1", url, rev], check=True)
        subprocess.run(["git", "-C", str(d), "checkout", "-q", "FETCH_HEAD"], check=True)
    crate = next(p.parent for p in d.rglob("Cargo.toml") if re.search(rf'name\s*=\s*"{re.escape(name)}"', p.read_text()))
    patches.setdefault(url, []).append(f'{name} = {{ path = "{crate}" }}')
    print(f"patched {name} -> {crate} @ {rev}")
with open("Cargo.toml", "a") as fh:
    for url, lines in patches.items():
        fh.write(f'\n[patch."{url}"]\n' + "\n".join(lines) + "\n")
PY
mkdir -p build && cd build
cmake .. -G Ninja -D CMAKE_BUILD_TYPE=Release -D CMAKE_INSTALL_PREFIX="$PREFIX" \
  -D ENABLE_MILTER=OFF -D ENABLE_TESTS=OFF -D ENABLE_MAN_PAGES=OFF -D ENABLE_DOXYGEN=OFF \
  -D ENABLE_CLAMONACC=OFF -D DATABASE_DIRECTORY=/var/lib/clamav
ninja -j"$JOBS"
ninja install
ldconfig
mkdir -p /var/lib/clamav
clamscan --version
record clamav "$CLAMAV_VER"
rm -rf "$SRC/clamav" "$SRC"/gitdep-*
