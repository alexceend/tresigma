#!/usr/bin/env bash
# Bounded libFuzzer run of every target in fuzz/ (see docs/supply-chain.md / docs/release-readiness.md 2.2).
# Usage: scripts/fuzz.sh [seconds-per-target=90] [target...]     Needs: nightly toolchain + cargo-fuzz (cargo install cargo-fuzz).
# Seeds are copied at run time from the repo fixtures into fuzz/corpus/<target> (gitignored); crashes land in fuzz/artifacts/<target>.
# Exit status 1 if any target crashed, timed out or ran out of memory.
set -euo pipefail
cd "$(dirname "$0")/.."
SECS=${1:-90}; shift || true
command -v cargo-fuzz >/dev/null || { echo "fuzz.sh: cargo-fuzz missing: cargo install --locked cargo-fuzz" >&2; exit 2; }
cd fuzz
TARGETS=("$@"); [ ${#TARGETS[@]} -gt 0 ] || mapfile -t TARGETS < <(sed -n 's/^name = "\(.*\)"$/\1/p' Cargo.toml | grep -v '^tresigma-fuzz$')
seed() { # seed <target> <files...>
  mkdir -p "corpus/$1"; local t=$1; shift
  for f in "$@"; do [ -f "$f" ] && cp -n "$f" "corpus/$t/$(basename "$f")" || true; done
}
seed jpeg ../tresigma-media/tests/fixtures/*.jpg
seed png ../tresigma-media/tests/fixtures/*.png ../tresigma-media/tests/*.png
seed webp ../tresigma-media/tests/fixtures/*.webp
seed audio ../tresigma-audio/assets/android.aac ../tresigma-audio/assets/ios.m4a ../tresigma-audio/assets/desktop.mp3
cargo +nightly fuzz build -O --fuzz-dir . >/dev/null
BIN=target/x86_64-unknown-linux-gnu/release
rc=0; pids=(); J=${JOBS:-$(( $(nproc) / 2 ))}; [ "$J" -ge 1 ] || J=1
run() {
  local t=$1 ml=4096; case $t in jpeg|png|webp|audio) ml=262144;; esac
  mkdir -p "corpus/$t" "artifacts/$t"
  "$BIN/$t" -max_total_time="$SECS" -timeout=10 -rss_limit_mb=1024 -max_len=$ml -artifact_prefix="artifacts/$t/" "corpus/$t" > "log-$t.txt" 2>&1 \
    && echo "ok    $t ($(grep -Eo 'cov: [0-9]+' "log-$t.txt" | tail -1), $(grep -Eo 'exec/s: [0-9]+' "log-$t.txt" | tail -1))" \
    || { echo "FAIL  $t: see fuzz/log-$t.txt and fuzz/artifacts/$t/"; return 1; }
}
for t in "${TARGETS[@]}"; do
  run "$t" & pids+=($!)
  while [ "$(jobs -rp | wc -l)" -ge "$J" ]; do sleep 1; done
done
for p in "${pids[@]}"; do wait "$p" || rc=1; done
exit $rc
