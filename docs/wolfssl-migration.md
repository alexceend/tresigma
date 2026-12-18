# wolfSSL TLS backend (feature `tls-wolfssl`)

Status: implemented as a second backend, **default is still mbedtls 2.28.8** (behaviour unchanged). Measured in Azahar only; see "What only a real console can verify".

## What changed
- `tresigma/src/tls_wolf.c`: same `ts_*`/`tc_*` C interface as `tls.c` (so `net.rs` is untouched). Pinned Signal CA only (`signal_root_ca.der`, loaded with `wolfSSL_CTX_load_verify_buffer`), `WOLFSSL_VERIFY_PEER` with no verify callback, SNI plus `wolfSSL_check_domain_name` (fail closed if either cannot be set), TLS 1.2 minimum (1.3 negotiated), no session tickets or cache, Ed25519/RSA/ECDSA leaf verification, RSA >= 2048 and EC >= 256 bits (`RSA_MIN_SIZE`, `ECC_MIN_KEY_SZ`). Non-blocking connect decided from `poll` revents, EAGAIN accepted, no `SO_ERROR` (same as `tls.c`). Entropy: `PS_GenerateRandomBytes` (libctru PS), the same source `tls.c` seeds mbedtls from. Error strings keep the `what: code text` style plus actionable hints (clock for date errors, hostname mismatch, not signed by the pinned CA).
- `tresigma/wolfssl/user_settings.h`: the wolfSSL build configuration. `scripts/build_wolfssl.sh`: downloads the official `v5.9.4-stable` GitHub tag tarball, checks the pinned SHA-256 (`7256bfc8...ac57`) before unpacking, builds for armv6k into `build/wolfssl/` (gitignored). `tresigma/build.rs` picks the backend from the cargo feature.
- `scripts/check_ffi.py`: checks the Rust declarations against `tls.c` and against `tls_wolf.c` separately (verified: a `long` in `tls_wolf.c:tc_write` is caught). `scripts/vendor-checksums.*` now also covers `tls_wolf.c`, `tls_test.h`, `user_settings.h`.
- Test-only (never in release): build with `TRESIGMA_TLS_TEST=1` and `tls.c`/`tls_wolf.c` read a local server address and replacement CA from the SD and log each handshake (`src/tls_test.h`); `scripts/tls-harness/` is a small `.3dsx` that performs only the unauthenticated provisioning WebSocket upgrade, plus `matrix.sh` which drives local `openssl s_server` cases through Azahar.
- Notices: `THIRD_PARTY_NOTICES.md`, `tresigma/src/ui/notices.txt` (wolfSSL is GPL-3.0-or-later; combined with AGPL-3.0-or-later via GPLv3 s13; headers in the downloaded source say "version 3 or any later version").

## How to switch
```
scripts/build_wolfssl.sh                                   # once (network only for the download from github.com)
cd tresigma && cargo +nightly 3ds build --release --locked --features tls-wolfssl
```
Default (no feature) links mbedtls from devkitPro portlibs exactly as before. The two backends are never linked together.

## Measured (Azahar, x86 host, so times are emulator times, not console times)
Real unauthenticated handshake to `chat.signal.org` + provisioning upgrade (`GET /v1/websocket/provisioning/` -> `101 Switching Protocols`), harness `.3dsx`, 2 runs each:

| | mbedtls 2.28.8 | wolfSSL 5.9.4 |
|---|---|---|
| result | OK, 101 | OK, 101 |
| version / suite | TLS 1.2 ECDHE-RSA-AES256-GCM-SHA384 | TLS 1.3 AES256-GCM-SHA384 |
| leaf key verified | RSA (fallback leaf; ECDHE-RSA suites only offered) | **Ed25519** (the server's preferred leaf, verified directly against the pinned CA) |
| handshake | 797-885 ms | 421-453 ms |
| heap growth per session (`mallinfo().arena`, first session, slot 0) | 40 KB | 24 KB (TLS 1.2: 32 KB) |

Size (`tresigma.elf`/`.3dsx`, release, backend replaces the other): ELF text 2,923,620 -> 3,024,060 B (+98 KB), `.3dsx` 2,977,944 -> 3,073,016 B (**+95,072 B, +3.2%**). Peak heap is approximated by arena growth around the handshake (no in-handshake high-water hook), so the true transient peak can be somewhat higher; CTX with the CA is persistent and was already in the 1034K baseline of the harness.

Local failure paths (127.0.0.1 `openssl s_server`, host name verified as `chat.signal.org`, test CA; `scripts/tls-harness/matrix.sh`):

| case | mbedtls | wolfSSL |
|---|---|---|
| Ed25519 leaf | FAIL (alert, cannot verify) | OK |
| RSA leaf | OK (TLS 1.2) | OK (TLS 1.3) |
| ECDSA P-256 leaf | FAIL (only ECDHE-RSA offered) | OK |
| TLS 1.2-only server | OK | OK (TLS 1.2, 1445 ms: slower RSA/ECDHE path) |
| TLS 1.1-only server | FAIL | FAIL (`-313 received alert fatal error`) |
| wrong hostname | FAIL (`-0x2700`) | FAIL (`-322 peer subject name mismatch`) |
| wrong CA pin | FAIL (`-0x2700`) | FAIL (`-188 ... not signed by the pinned Signal CA`) |
| expired leaf (bad clock) | FAIL (`-0x2700`) | FAIL (`-151 ... is the console clock correct?`) |

The wolfSSL messages are the more legible ones, which also covers the "bad clock note" in release-readiness P0-6 for this backend. Note a console with the wrong clock produces the date error only for dates outside the certificate window.

## Risks
- Source is the GitHub tag tarball (the project's official release asset URL was not found); integrity rests on the pinned SHA-256, which I computed on first download, not from a published checksum. Cross-check against an independent copy before a release.
- Not all hardening of the mbedtls profile is replicated: no explicit hash allow-list (SHA-1 certificate signatures are not explicitly refused; the chain here is SHA-256 RSA-signed root), not tested. Key-size floors are set.
- `wolfSSL_get_verify_result` is unavailable in this build; the only post-handshake check is a peer certificate must exist. Verification failures abort the handshake (VERIFY_PEER, no callback) and this is what the matrix exercised.
- wolfSSL is GPLv3: combined work is distributed under AGPL-3.0-or-later; keep the source offer.
- `__3DS__` plus `-mword-relocations` build flags and `SP_WORD_SIZE 32` are carried over from the earlier phase-0 build; ARM11 speed of RSA/Ed25519 on real hardware is unmeasured.
- The app ("tresigma" feature build) was built and linked with `tls-wolfssl` and passes `scripts/check-release.sh` for the default build; the full app was not driven end to end with wolfSSL because the first screen is the password-setup gate (needs touch keyboard input). The harness links the exact production shim file.

## What only the user's real console can verify
Handshake time and heap on Old 3DS (267 MHz, 64 MB app heap ceiling), 3DS Wi-Fi quirks (the poll-revents connect path is identical to `tls.c`), the real clock behaviour (`time()` source) and the message shown, the full app flow (link, websocket keepalive over several minutes, CDN slot 1) with `--features tls-wolfssl`, and RSA/Ed25519 verification time on ARM11.

## Recommendation: when to flip the default
Flip `tls-wolfssl` to default when all of: (1) a full link + a few minutes of authenticated websocket + one attachment download run on an Old 3DS with this build; (2) the SHA-256 of the source tarball is confirmed against a second independent source; (3) the RSA-fallback leaf on Signal's side is either gone or the next flip is imminent, whichever first. Argument for flipping soon: mbedtls 2.28 is end of life and cannot verify the Ed25519 leaf Signal already serves (our matrix shows it fails on it), while wolfSSL verifies it with a smaller handshake and less heap. Keep the mbedtls feature path for one release as a fallback (`--no-default-features` equivalent: invert the feature then).
