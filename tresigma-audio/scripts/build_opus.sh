#!/bin/sh
# Cross-builds libopus 1.5.2 (fixed-point) with devkitARM into ../.prefix (local, git-ignored).
set -e
export DEVKITPRO=${DEVKITPRO:-/opt/devkitpro} DEVKITARM=${DEVKITARM:-/opt/devkitpro/devkitARM}
export PATH=$PATH:$DEVKITARM/bin
A=$(cd "$(dirname "$0")/.." && pwd); W=${TMPDIR:-/tmp}/opus-build; mkdir -p $W && cd $W
[ -d opus-1.5.2 ] || { curl -fLO https://downloads.xiph.org/releases/opus/opus-1.5.2.tar.gz && tar xzf opus-1.5.2.tar.gz; }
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
