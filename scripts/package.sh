#!/bin/bash
# Build the wolfSSL release and package it: tresigma.3dsx always; tresigma.cia and tresigma.3ds only if `makerom` and `bannertool` are installed.
# The CIA/CCI part (scripts/app.rsf) has NOT been run on hardware. Output: dist/
set -euo pipefail
cd "$(dirname "$0")/.."
export DEVKITPRO=${DEVKITPRO:-/opt/devkitpro} DEVKITARM=${DEVKITARM:-/opt/devkitpro/devkitARM}
export PATH=$PATH:$DEVKITPRO/tools/bin:$DEVKITARM/bin
mkdir -p dist
(cd tresigma && cargo +nightly 3ds build --release --locked --features tls-wolfssl)
T=tresigma/target/armv6k-nintendo-3ds/release
cp $T/tresigma.3dsx dist/tresigma.3dsx
if strings dist/tresigma.3dsx | grep -qE 'FakeNet|sim_net|tresigma-sim'; then echo "simulator strings in the release binary" >&2; exit 1; fi
if command -v makerom >/dev/null && command -v bannertool >/dev/null; then
  bannertool makebanner -i tresigma/icon.png -a /dev/null -o dist/banner.bnr 2>/dev/null || bannertool makebanner -i tresigma/icon.png -o dist/banner.bnr
  bannertool makesmdh -s tresigma -l "Unofficial Signal client (linked device)" -p tresigma -i tresigma/icon.png -o dist/icon.icn
  makerom -f cia -o dist/tresigma.cia -target t -elf $T/tresigma.elf -rsf scripts/app.rsf -icon dist/icon.icn -banner dist/banner.bnr
  makerom -f cci -o dist/tresigma.3ds -target t -elf $T/tresigma.elf -rsf scripts/app.rsf -icon dist/icon.icn -banner dist/banner.bnr
else
  echo "makerom/bannertool not found: only dist/tresigma.3dsx was produced" >&2
fi
(cd dist && sha256sum tresigma.* > SHA256SUMS)
ls -l dist
