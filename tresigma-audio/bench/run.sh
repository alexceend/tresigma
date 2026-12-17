#!/bin/sh
# usage: bench/run.sh   (needs .prefix-host from scripts/build_opus.sh)
set -e; cd "$(dirname "$0")/.."; F=third_party/faad2
SRC=$(ls $F/libfaad/*.c | grep -v -E 'drm_dec|ssr' ) ; SRC=$(ls $F/libfaad/*.c)
for v in float fixed; do
  X=""; [ $v = fixed ] && X="-DFIXED_POINT"
  gcc -O2 $X -DHAVE_LRINTF=1 -DHAVE_MEMCPY=1 -DHAVE_STRING_H=1 -DHAVE_INTTYPES_H=1 -DPACKAGE_VERSION='"2.x"' -I$F/libfaad -I$F/include -Ithird_party/minimp3 -I.prefix-host/include \
    bench/hostbench.c $SRC .prefix-host/lib/libopus.a -lm -o bench/hostbench_$v
  echo "== faad2 $v"; ./bench/hostbench_$v assets
done
