#!/usr/bin/env bash
# Build the TLS harness .3dsx for one backend. Usage: scripts/tls-harness/build.sh mbedtls|wolfssl OUT.3dsx   (wolfssl needs scripts/build_wolfssl.sh first)
set -euo pipefail
cd "$(dirname "$0")/../.."
B=$1 OUT=$2; : "${DEVKITPRO:=/opt/devkitpro}"; GCC=$DEVKITPRO/devkitARM/bin/arm-none-eabi-gcc
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
{ echo "const unsigned char ca_der[] = {"; xxd -i < tresigma/signal_root_ca.der; echo "}; const unsigned ca_der_len = sizeof ca_der;"; } > "$W/ca.c"
F="-O2 -march=armv6k -mtune=mpcore -mfloat-abi=hard -mtp=soft -mword-relocations -D__3DS__ -DTS_TLS_TEST -DHARNESS_NAME=\"$B\" -I$DEVKITPRO/libctru/include -Itresigma/src"
if [ "$B" = wolfssl ]; then
  F="$F -DWOLFSSL_USER_SETTINGS -Itresigma/wolfssl -Ibuild/wolfssl/include"; SH=tresigma/src/tls_wolf.c; LIBS="build/wolfssl/lib/libwolfssl.a"
else
  F="$F -I$DEVKITPRO/portlibs/3ds/include"; SH=tresigma/src/tls.c; LIBS="-L$DEVKITPRO/portlibs/3ds/lib -lmbedtls -lmbedx509 -lmbedcrypto"
fi
$GCC $F -specs=3dsx.specs -o "$W/h.elf" scripts/tls-harness/main.c "$W/ca.c" $SH $LIBS -L$DEVKITPRO/libctru/lib -lctru -lm
$DEVKITPRO/tools/bin/3dsxtool "$W/h.elf" "$OUT"
