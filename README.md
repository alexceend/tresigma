# tresigma

Unofficial Signal client for the Nintendo 3DS (Rust). Linked device only: you scan a QR from your phone, like Signal Desktop. Not affiliated with Signal Messenger LLC or the Signal Foundation. License: AGPL-3.0-or-later.

**Experimental and unaudited. Don't use it where a mistake would hurt.**

## Features

1:1 and group text (groups: send by fan-out), photos, stickers, voice notes, disappearing messages, receipts, contact names/avatars, safety numbers, blocking. Calls are auto-declined.

## Install

Grab `tresigma.3dsx` (Homebrew Launcher, `sdmc:/3ds/`), `tresigma.cia` (FBI) or `tresigma.3ds` (flashcart/emulator) from Releases. Needs custom firmware. The `.cia`/`.3ds` are untested on hardware.

Keys: list `A` open, `Y` account/unlink, `SELECT` about. Chat `A` write, pad left/right select message, `X` open/copy, `SELECT` voice note.

## Differences from the official clients

The protocol is libsignal v0.109.3, unmodified (pinned commit). Everything around it is different:

| | Official | tresigma |
|---|---|---|
| Platform | OS keystore, sandbox | Homebrew: any other homebrew can read memory and the SD card |
| TLS | System stack | wolfSSL 5.9.4 (or mbedTLS 2.28), TLS 1.2+, only Signal's root CA trusted, depends on the console clock |
| At rest | Keystore-bound key | Your passphrase: Argon2id (4 MiB, ~1 s) wraps a data key; every file ChaCha20-Poly1305. Auto-lock after 15 min/HOME/sleep |
| Offline attack | Needs the device | **Copying the SD card allows offline guessing**, limited only by Argon2id. Use a long passphrase |
| Sending | Sealed sender | Identified sender (the server sees who writes to whom); receiving sealed sender works |
| Groups | Sender keys | Per-member fan-out (max 50): more metadata for the server, still end-to-end encrypted |
| Contacts sync | Read/write | Read-only, only to get profile keys |
| Calls, backups, stories, payments | Yes | No |
| Push | FCM/APNs | None: the app keeps its own WebSocket while open |
| Updates | Store-signed | Unsigned builds; dependencies pinned (`Cargo.lock`, vendor checksums) |
| Logs | - | `diag.txt` on the SD, ids redacted, nothing leaves the console |
| Decoders | Native | Bundled image/audio decoders on untrusted input, lightly fuzzed |

What you trust beyond libsignal: the small TLS shim, the passphrase protecting the SD, the glue code in `tresigma-core`, and the console itself. Details: `docs/security-audit.md`, `docs/encrypted-storage.md`.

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
