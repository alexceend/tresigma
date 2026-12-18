#!/usr/bin/env bash
# Build wolfSSL for the 3DS (armv6k) into build/wolfssl/{include,lib}. Used by tresigma/build.rs when the `tls-wolfssl` feature is on.
# The source is the official GitHub release tag, downloaded once and verified against the pinned SHA-256 before it is unpacked.
# License: GPL-3.0-or-later (wolfSSL), combined with the AGPL-3.0-or-later app (GPLv3 s13); see THIRD_PARTY_NOTICES.md.
# Usage: scripts/build_wolfssl.sh      (needs DEVKITPRO/DEVKITARM; idempotent)
set -euo pipefail
VER=5.9.4
URL=https://github.com/wolfSSL/wolfssl/archive/refs/tags/v${VER}-stable.tar.gz
SHA256=7256bfc89b183a75183806c7debfa203443873b0b4a562e1b80d68e01b45ac57
cd "$(dirname "$0")/.."
ROOT=$PWD OUT=$ROOT/build/wolfssl
: "${DEVKITARM:=/opt/devkitpro/devkitARM}"
CC=$DEVKITARM/bin/arm-none-eabi-gcc AR=$DEVKITARM/bin/arm-none-eabi-ar
STAMP=$OUT/.built-$VER-$(sha256sum tresigma/wolfssl/user_settings.h | cut -c1-16)
[ -f "$STAMP" ] && [ -f "$OUT/lib/libwolfssl.a" ] && { echo "wolfssl $VER up to date"; exit 0; }
mkdir -p "$OUT/dl" "$OUT/src" "$OUT/obj" "$OUT/include" "$OUT/lib"
TGZ=$OUT/dl/wolfssl-$VER.tar.gz
[ -f "$TGZ" ] || curl -fsSL -o "$TGZ" "$URL"
echo "$SHA256  $TGZ" | sha256sum -c --quiet - || { echo "build_wolfssl: SHA-256 mismatch for $TGZ (expected $SHA256); deleting it" >&2; rm -f "$TGZ"; exit 1; }
[ -f "$OUT/src/wolfssl/ssl.h" ] || tar -xzf "$TGZ" -C "$OUT/src" --strip-components=1
W=$OUT/src
CFLAGS="-O2 -march=armv6k -mtune=mpcore -mfloat-abi=hard -mtp=soft -mword-relocations -ffunction-sections -fdata-sections -D__3DS__ -DWOLFSSL_USER_SETTINGS -I$ROOT/tresigma/wolfssl -I$W -I/opt/devkitpro/libctru/include -Wno-unused"
SRCS="src/internal src/keys src/ssl src/tls src/tls13 src/wolfio src/ssl_load src/ssl_misc src/x509 src/ssl_certman src/ssl_sess
 wolfcrypt/src/aes wolfcrypt/src/asn wolfcrypt/src/chacha wolfcrypt/src/chacha20_poly1305 wolfcrypt/src/coding wolfcrypt/src/curve25519 wolfcrypt/src/ecc wolfcrypt/src/ed25519 wolfcrypt/src/error wolfcrypt/src/fe_operations wolfcrypt/src/ge_operations wolfcrypt/src/hash wolfcrypt/src/hmac wolfcrypt/src/logging wolfcrypt/src/memory wolfcrypt/src/misc wolfcrypt/src/poly1305 wolfcrypt/src/random wolfcrypt/src/rsa wolfcrypt/src/sha256 wolfcrypt/src/sha512 wolfcrypt/src/sha wolfcrypt/src/sp_int wolfcrypt/src/wc_port wolfcrypt/src/wc_encrypt wolfcrypt/src/wolfmath wolfcrypt/src/sha3 wolfcrypt/src/md5 wolfcrypt/src/cpuid wolfcrypt/src/kdf"
rm -f "$OUT"/obj/*.o
for s in $SRCS; do echo "$W/$s.c $OUT/obj/$(basename $s).o"; done | xargs -P "$(nproc)" -L1 sh -c '"$0" '"$CFLAGS"' -c "$1" -o "$2"' "$CC"
rm -f "$OUT/lib/libwolfssl.a"; "$AR" rcs "$OUT/lib/libwolfssl.a" "$OUT"/obj/*.o
rm -rf "$OUT/include/wolfssl"; mkdir -p "$OUT/include"; cp -r "$W/wolfssl" "$OUT/include/wolfssl"
rm -f "$OUT"/.built-*; touch "$STAMP"
echo "wolfssl $VER built: $(du -k "$OUT/lib/libwolfssl.a" | cut -f1) KB"
