#!/usr/bin/env bash
# CI-style gate for release builds. Fails if:
#  - sim-primary is reachable in the release feature set of tresigma / tresigma-core,
#  - the release ELF contains simulator strings,
#  - the locked git dependencies (ctru-rs, shim-3ds, pthread-3ds) moved off their reviewed commits,
#  - vendor/libsignal is not the pinned tag.
# Needs: DEVKITPRO/DEVKITARM env, nightly toolchain with cargo-3ds. Also runs cargo deny / cargo audit when installed.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
fail() { echo "check-release: FAIL: $*" >&2; exit 1; }

scripts/fetch-vendor.sh

# FFI signature check (i64 vs C long class of bugs) runs before the slow build.
scripts/check-ffi.sh || fail "FFI signature mismatch (scripts/check-ffi.sh)"

# Reviewed pins. Cargo.toml cannot carry `rev` for these (pthread-3ds asks for an unpinned ctru-sys from the same repo, which
# cargo rejects as a duplicate `links = "ctru"`), so Cargo.lock is the pin and this script is the enforcement.
declare -A PIN=(
  [ctru-rs]=6c51d775419fe7e83e268263fdb47d042e111f02
  [ctru-sys]=6c51d775419fe7e83e268263fdb47d042e111f02
  [shim-3ds]=9801508482a9841fae1b1883ba762245449810c8
  [pthread-3ds]=5d9e47ae75fcdbdbf38cc0d9314daeb3c508c75e
)
for lock in tresigma/Cargo.lock tresigma-audio/Cargo.lock tresigma-calls/Cargo.lock tresigma-media/Cargo.lock phase0/rust/Cargo.lock; do
  [ -f "$lock" ] || continue
  for name in "${!PIN[@]}"; do
    # every `source = "git+...#<commit>"` of that package must be the pinned commit
    bad=$(awk -v n="$name" -v c="${PIN[$name]}" '/^name = /{cur=$3; gsub(/"/,"",cur)} /^source = "git\+/{ if (cur==n && index($0,"#" c)==0) print FILENAME": "n": "$0 }' "$lock")
    [ -z "$bad" ] || fail "unpinned git dependency: $bad"
  done
done

# 1. no sim-primary in any release feature set (default features and an explicit `default = [...]`)
if grep -hE '^default *=.*sim-primary' tresigma/Cargo.toml tresigma-core/Cargo.toml; then fail "sim-primary in default features"; fi
if grep -hE '^[a-z-]+ *= *\[.*"(tresigma-core/)?sim-primary"' tresigma/Cargo.toml tresigma-core/Cargo.toml | grep -v '^sim-primary'; then
  fail "another feature enables sim-primary"
fi
(cd tresigma && cargo +nightly tree --locked --target armv6k-nintendo-3ds -e features -i tresigma-core | grep -q 'feature "sim-primary"') \
  && fail "sim-primary resolves into the default release feature set"

# 2. build release and scan the ELF
(cd tresigma && cargo +nightly 3ds build --release --locked)
ELF=tresigma/target/armv6k-nintendo-3ds/release/tresigma.elf
[ -f "$ELF" ] || fail "no $ELF"
MARKERS='SIM-provisioning-code|aaaaaaaa-1111-4222|bbbbbbbb-1111-4222|tresigma-sim|simulador|sim-primary|SimPrimary|simdemo'
if strings -a "$ELF" | grep -E "$MARKERS"; then fail "simulator strings in $ELF"; fi

# 3. dependency policy (optional tools)
if command -v cargo-deny >/dev/null; then (cd tresigma && cargo deny --all-features --config ../deny.toml check) ; else echo "check-release: cargo-deny not installed, skipped"; fi
if command -v cargo-audit >/dev/null; then (cd tresigma && cargo audit) ; else echo "check-release: cargo-audit not installed, skipped"; fi
echo "check-release: OK ($ELF clean)"
