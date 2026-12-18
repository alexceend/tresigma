# tresigma

tresigma is an **unofficial, third-party** linked-device client for the Nintendo 3DS (Rust, `armv6k-nintendo-3ds`) that is compatible with the Signal protocol. It is **not affiliated with, endorsed by or sponsored by Signal Messenger LLC or the Signal Foundation**; "Signal" is a trademark of its owners and is used here only to describe protocol compatibility. The icon and logo are original (`scripts/gen-icon.py`). License: AGPL-3.0-or-later (see `LICENSE`, `THIRD_PARTY_NOTICES.md`).
Security audit and hardening roadmap: `docs/security-audit.md`.

## Build

```sh
export DEVKITPRO=/opt/devkitpro DEVKITARM=/opt/devkitpro/devkitARM PATH=$PATH:/opt/devkitpro/tools/bin:/opt/devkitpro/devkitARM/bin
scripts/fetch-vendor.sh                       # vendor/libsignal at the pinned tag, verified
cd tresigma && cargo +nightly 3ds build --release --locked
```

Host tests: `cd tresigma-core && cargo test` (and `--features sim-primary`).

## Reproducible vendored libsignal

`vendor/` is git-ignored. `scripts/fetch-vendor.sh` clones `signalapp/libsignal` at tag `v0.109.3`, checks that HEAD is exactly
commit `ed4fb2a9f2d5b531db2bc16ecf047533aad185f1` and that the tree has no local modifications. It also verifies an existing checkout.

## Release gate

`scripts/check-release.sh` builds the release binary with `--locked` and fails if `sim-primary` is reachable in the release feature
set, if simulator strings are in the ELF, if `ctru-rs`/`ctru-sys`/`shim-3ds`/`pthread-3ds` in any `Cargo.lock` moved off the
reviewed commits, or if vendor/libsignal is not the pinned tag. It also runs `cargo deny` (`deny.toml`) and `cargo audit` when installed.

Git dependencies: `ctru-rs` is pinned by `Cargo.lock` rather than `rev =` in `Cargo.toml`, because `pthread-3ds` requests an unpinned
`ctru-sys` from the same repository and cargo then sees two packages with `links = "ctru"`. Pinned commits: ctru-rs/ctru-sys
`6c51d775`, shim-3ds `98015084`, pthread-3ds `5d9e47ae`.
