#!/usr/bin/env bash
# Reproducible vendor/libsignal: clone signalapp/libsignal at the exact tag and verify the commit and a clean tree.
# Usage: scripts/fetch-vendor.sh        (clones if vendor/libsignal is missing, then always verifies)
set -euo pipefail
TAG=v0.109.3
COMMIT=ed4fb2a9f2d5b531db2bc16ecf047533aad185f1
URL=https://github.com/signalapp/libsignal
cd "$(dirname "$0")/.."
if [ ! -e vendor/libsignal ]; then
  mkdir -p vendor
  git clone --quiet --branch "$TAG" --depth 1 "$URL" vendor/libsignal
fi
got=$(git -C vendor/libsignal rev-parse HEAD)
if [ "$got" != "$COMMIT" ]; then
  echo "vendor/libsignal is at $got, expected $COMMIT ($TAG). Remove vendor/libsignal and re-run." >&2; exit 1
fi
if [ -n "$(git -C vendor/libsignal status --porcelain)" ]; then
  echo "vendor/libsignal has local modifications; the build would not match $TAG." >&2
  git -C vendor/libsignal status --short >&2; exit 1
fi
echo "vendor/libsignal OK: $TAG ($COMMIT), clean tree"
scripts/vendor-checksums.sh   # vendored C/Rust sources that live in the repo (shine, patched jpeg-decoder/image-webp, root CA, tls.c)
