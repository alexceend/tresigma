#!/usr/bin/env bash
# CycloneDX SBOM (JSON) of the Rust dependency graph of every crate, into docs/sbom/<crate>.cdx.json. Needs: cargo install --locked cargo-cyclonedx.
# Uses --target armv6k-nintendo-3ds so the BOM lists what the .3dsx links, not host-only crates. C components (mbedtls, libctru, shine,
# libopus) are not seen by cargo: they are listed by hand in docs/supply-chain.md.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v cargo-cyclonedx >/dev/null || { echo "sbom.sh: cargo-cyclonedx missing (cargo install --locked cargo-cyclonedx)" >&2; exit 2; }
mkdir -p docs/sbom
for c in tresigma tresigma-core tresigma-media tresigma-dec tresigma-mp3 tresigma-audio tresigma-calls; do
  rm -f "$c"/*.cdx.json
  cargo cyclonedx --manifest-path "$c/Cargo.toml" --format json --target armv6k-nintendo-3ds --spec-version 1.5 -q
  f=$(ls "$c"/*.cdx.json | head -1); mv "$f" "docs/sbom/$c.cdx.json"
done
# the file lists are stable; drop the serialNumber/timestamp noise so reruns diff cleanly
python3 -I - <<'P'
import json,glob
for f in glob.glob("docs/sbom/*.cdx.json"):
    d=json.load(open(f)); d.pop("serialNumber",None); d.get("metadata",{}).pop("timestamp",None)
    json.dump(d,open(f,"w"),indent=1,sort_keys=True); open(f,"a").write("\n")
P
echo "sbom: wrote $(ls docs/sbom/*.cdx.json | wc -l) files in docs/sbom/"
