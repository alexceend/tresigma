#!/usr/bin/env bash
# SHA-256 of every file in the vendored C/Rust sources that live in the repo (no network). `--update` rewrites the list after a reviewed change.
# Covers: shine (C), the patched jpeg-decoder and image-webp, the pinned Signal root certificate, the TLS shims (mbedtls and wolfSSL) and the wolfSSL build settings.
set -euo pipefail
cd "$(dirname "$0")/.."
LIST=scripts/vendor-checksums.txt
files() { find tresigma-mp3/third_party tresigma-media/third_party tresigma/signal_root_ca.der tresigma/src/tls.c tresigma/src/tls_wolf.c tresigma/src/tls_test.h tresigma/wolfssl/user_settings.h -type f | LC_ALL=C sort; }
case "${1:-}" in
  --update) files | xargs sha256sum > "$LIST"; echo "vendor-checksums: wrote $(wc -l < "$LIST") entries to $LIST" ;;
  *) # exact set and exact hashes: an added, removed or modified file fails
     sha256sum -c --quiet "$LIST" >&2 || { echo "vendor-checksums: FAIL (modified or missing file; if reviewed: scripts/vendor-checksums.sh --update)" >&2; exit 1; }
     if ! diff <(files) <(awk '{print $2}' "$LIST" | LC_ALL=C sort) >&2; then echo "vendor-checksums: FAIL (file set differs from $LIST)" >&2; exit 1; fi
     echo "vendor-checksums: OK ($(wc -l < "$LIST") files)" ;;
esac
