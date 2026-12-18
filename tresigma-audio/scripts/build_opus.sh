#!/bin/sh
# Cross-builds libopus 1.5.2 (fixed-point) with devkitARM into ../.prefix (local, git-ignored).
set -e
export DEVKITPRO=${DEVKITPRO:-/opt/devkitpro} DEVKITARM=${DEVKITARM:-/opt/devkitpro/devkitARM}
export PATH=$PATH:$DEVKITARM/bin
A=$(cd "$(dirname "$0")/.." && pwd); W=${TMPDIR:-/tmp}/opus-build; mkdir -p $W && cd $W
# SHA-256 as published in https://downloads.xiph.org/releases/opus/SHA256SUMS.txt (read 2026-12-18). The tarball is never extracted unverified.
OPUS_SHA256=65c1d2f78b9f2fb20082c38cbe47c951ad5839345876e46941612ee87f9a7ce1
[ -d opus-1.5.2 ] || {
  curl -fLO https://downloads.xiph.org/releases/opus/opus-1.5.2.tar.gz
  echo "$OPUS_SHA256  opus-1.5.2.tar.gz" | sha256sum -c - || { rm -f opus-1.5.2.tar.gz; echo "opus tarball hash mismatch" >&2; exit 1; }
  tar xzf opus-1.5.2.tar.gz
}
mkdir -p arm && cd arm
../opus-1.5.2/configure --host=arm-none-eabi --prefix=$A/.prefix --disable-shared --enable-static --disable-doc \
  --disable-extra-programs --enable-fixed-point --disable-intrinsics --disable-rtcd \
  CFLAGS="-O2 -march=armv6k -mtune=mpcore -mfloat-abi=hard -mtp=soft -ffunction-sections -fdata-sections -D__3DS__" \
  LDFLAGS="-specs=3dsx.specs -L$DEVKITPRO/libctru/lib" LIBS="-lctru -lm"
make -j8 && make install
# host build (same fixed-point config) for the native benchmark
cd .. && mkdir -p host && cd host
../opus-1.5.2/configure --prefix=$A/.prefix-host --disable-shared --enable-static --disable-doc --disable-extra-programs \
  --enable-fixed-point --disable-intrinsics --disable-rtcd CFLAGS="-O2"
make -j8 && make install
