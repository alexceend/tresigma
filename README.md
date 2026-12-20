# tresigma

tresigma is an **unofficial, third-party** linked-device client for the Nintendo 3DS (Rust, `armv6k-nintendo-3ds`) that is compatible with the Signal protocol. It is **not affiliated with, endorsed by or sponsored by Signal Messenger LLC or the Signal Foundation**; "Signal" is a trademark of its owners and is used here only to describe protocol compatibility. The icon and logo are original (`scripts/gen-icon.py`). License: AGPL-3.0-or-later (see `LICENSE`, `THIRD_PARTY_NOTICES.md`).
Security audit and hardening roadmap: `docs/security-audit.md`.

**Status: experimental, not audited by anyone outside this repository.** Do not rely on it for anything where a mistake would hurt you. Read "What is different from the official clients" before you trust it with your account.

## What it does

- Linked device only: you scan a QR from the phone (Signal > Settings > Linked devices), exactly like Signal Desktop. It never registers an account and never touches your phone number.
- Receives and sends 1:1 text, photos (receive), stickers, voice notes (send and receive), disappearing-message timers, read/delivery receipts (follows the phone's setting), group chats (receive, send by fan-out), contact and group names/avatars (profile fetch, storage service), safety numbers, key-change warnings, blocking.
- Incoming calls are declined automatically. There is no calling.
- Runs on an Old 3DS (single ARM11 core @ 268 MHz, 64 MB): that shapes most of the design below.

## What is different from the official clients (security and cryptography)

The Signal protocol itself is not reimplemented: sessions, X3DH/PQXDH, the Double Ratchet, sender keys, sealed sender and zkgroup are libsignal **v0.109.3** (`vendor/libsignal`, pinned to one commit and checked by `scripts/fetch-vendor.sh`; the tree must be unmodified). What differs is everything around it. Details and findings: `docs/security-audit.md`.

| Area | Official clients | tresigma | Why it matters |
|---|---|---|---|
| **Platform and trust** | Android/iOS/Desktop with OS keystore, sandbox, signed updates | Homebrew on a custom-firmware 3DS. Any homebrew you run has full access to the app's memory and SD card. No OS keystore, no sandbox, no secure boot for the app | The console's security is the ceiling. Do not use a console you do not control |
| **TLS** | System stack | Own TLS shim: **wolfSSL 5.9.4** (`--features tls-wolfssl`, recommended: connects and syncs faster on the console; `scripts/build_wolfssl.sh`) or mbedTLS 2.28 (the cargo default; `tresigma/src/tls_wolf.c`, `tls.c`). TLS 1.2 minimum, AEAD ECDHE suites, **only the Signal root CA is trusted** (pinned, `signal_root_ca.der`; no 3DS system store exists), host name checked, connect/handshake/send timeouts | A smaller, less reviewed TLS stack than the OS one. Certificate validity depends on the console clock (a wrong clock fails closed and is reported) |
| **Data at rest** | Android: SQLCipher with a key in the keystore (or Molly's passphrase). Desktop: key in the OS keychain | **Everything is encrypted with a passphrase** you choose (min. 8 chars): Argon2id (4 MiB, t=3, about 1 s on an Old 3DS) wraps a random data key; every file is ChaCha20-Poly1305 with its path as AAD (files cannot be swapped). Auto-lock after 15 min idle, on HOME and sleep; failed-unlock back-off (counter stored plain on the SD). Format: `docs/encrypted-storage.md` | The SD card is removable and FAT: **someone who copies it can guess the passphrase offline**, bounded only by Argon2id with 4 MiB (weak against a GPU compared with the 64 MiB+ desktop apps use). Use a long passphrase. A 3DS has no secure delete: unlinking wipes files but flash may keep remnants |
| **Memory hygiene** | Managed by the OS | Secrets are `zeroize`d on drop and on lock (key, account, passphrase buffers); the decrypted read cache (4 MiB) is wiped on lock. No swap exists, but the process memory is readable by other homebrew | Same ceiling as the platform |
| **Randomness** | OS CSPRNG | The 3DS PS service via ctru; the app skips ticks if it fails rather than continuing with weak randomness | Fails closed |
| **Sending** | Sealed sender where possible | Sends **identified** (not sealed sender). Receiving sealed sender is supported (trust root checked, expiry checked per message) | The server sees who is talking to whom for messages sent from the 3DS. Content stays end-to-end encrypted |
| **Groups (send)** | Sender keys with group send endorsements | Pairwise fan-out: the same message is sent to each member as a normal 1:1 message with the group context; max 50 members | More traffic and more metadata exposure to the server per message than sender-key sends; still end-to-end encrypted. Protocol-valid but less tested against real clients |
| **Attachments** | Native | Encrypted upload/download with the standard attachment cipher; image decoders (JPEG, WebP, MP3, AAC) are bundled third-party C/Rust code compiled for the 3DS and run on untrusted input | A decoder bug is a remote attack surface; they are fuzz-tested only lightly (`fuzz/`) |
| **Storage service (contacts)** | Full read/write | **Read only**, to learn profile keys (names/photos). Needs the account entropy pool, which the phone gives a newly linked device | It never writes to your account's storage |
| **Calls, backups, stories, usernames, payments** | Yes | **Not implemented** (calls are declined) | |
| **Push / background** | FCM/APNs or a foreground service | None: the app keeps its own WebSocket open while it runs | No Google/Apple services involved; nothing is delivered while the app is closed |
| **Updates and supply chain** | Store-signed | You build or download a `.3dsx`/`.cia` yourself. Dependencies are pinned by `Cargo.lock`, libsignal by commit, vendored C by checksum (`scripts/vendor-checksums.txt`), `deny.toml` for advisories | Verify what you install; the binary is not signed by anyone |
| **Diagnostics** | Redacted logs only on request | `diag.txt` on the SD card (counters, timings, errors; ids and numbers are redacted by `redact_diag`). No telemetry leaves the console | Delete `diag.txt` before sharing the SD card |

**The point of security, in short:** the cryptographic protocol is libsignal's, unmodified; what you trust additionally is (1) the small TLS shim pinned to Signal's root, (2) the passphrase-based protection of the SD card, (3) the unverified-by-others glue code in `tresigma-core`, and (4) the console itself.

Not reviewed or tested by Signal or by any third party. Known gaps are listed in `docs/security-audit.md` and `docs/release-readiness.md`.

## Install

Build with `scripts/package.sh` (wolfSSL build):

- `tresigma.3dsx` for the Homebrew Launcher (copy to `sdmc:/3ds/`).
- `tresigma.cia` to install with FBI (needs custom firmware); `tresigma.3ds` (CCI) for flashcards/emulators.

`.cia` and `.3ds` need `makerom` and `bannertool` on the packaging machine; the script only produces the `.3dsx` when they are missing. **The `.cia`/`.3ds` recipe (`scripts/app.rsf`) has not been run on hardware.** The binary is unsigned either way.

## In-app

List: `A` open a chat, `Y` account (storage use, **unlink this console**), `SELECT` about/licence. Chat: `A` write, `Y` next attachment, pad left/right select any message (`X` opens an attachment or copies a text message into the draft), `SELECT` voice note.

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
