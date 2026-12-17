# tresigma security audit

Scope: `master` at 7c5af5a (tresigma, tresigma-core, tresigma-audio, tresigma-media, tresigma-calls, vendored libsignal v0.109.3 as a path dependency). Read-only review by code reading and a few `openssl`/`rustc` queries. Nothing was run on hardware or an emulator, and nothing was fuzzed.

Branches: `feat/attachments` is at 3fbf08a, an ancestor of master with no new code, so no attachment-related finding depends on it. `feat/calls-fallback` (f4295b8) adds `call.rs` and call handling in `receive.rs`. Findings that exist only there are marked **[calls-fallback]**.

Severity is assessed for the real deployment: a 3DS with the SD card as the only storage, a TLS-authenticated peer (chat.signal.org), and untrusted contacts and attachments.

## Summary of top findings

| # | Sev | Finding |
|---|-----|---------|
| S1 | **High** | `account.json` holds every secret in plaintext on FAT: ACI+PNI identity private keys, the account password, the profile key, and the `account_entropy_pool` (the AEP). The AEP is never used by the app. |
| S2 | **High** | Protocol store and MessageDb are plaintext and have no integrity protection. A thief can read all history, and anyone with write access can plant identities or sessions. |
| S3 | **Medium** | TLS: `mbedtls_ssl_set_hostname` return value ignored (on failure, mbedtls 2.x silently skips the name check). No connect, handshake or read timeout. mbedtls 2.28.8 is end-of-life. Default X.509 profile. |
| S4 | **Medium** | TOFU identity trust with no UI. A changed key fails closed, but incoming messages are acked and dropped silently, and the peer is permanently unsendable. No safety numbers. |
| S5 | **Medium** | Wire-length handling assumes 64-bit `usize`: WebSocket 64-bit length truncated by `as usize`, M4A box and table arithmetic that can wrap on armv6k, unbounded fragment accumulation. All end in desync or panic, not memory corruption. |
| S6 | **Medium** | No zeroization anywhere. The password sits in `TlsNet.path`, in the request `String`, in `Account`, and in HTTP request buffers. |
| S7 | **Low/Med** | Supply chain: `vendor/` is git-ignored, so the libsignal that is built cannot be reproduced from the repo. ctru-rs, shim-3ds and pthread-3ds are git dependencies with no `rev` in `Cargo.toml`. They are pinned only by `Cargo.lock`. |
| S8 | **Low** | The RNG path is sound and fails closed (see section 2). No silent weak-entropy fallback was found. |

## 1. Secrets at rest

**S1 (High): `account.json`**
- `tresigma-core/src/flow.rs:15-32` defines `Account`. It is serialised with `serde_json` at `flow.rs:35-37` and written by `tresigma/src/real.rs:184-197` to `sdmc:/3ds/tresigma/account.json`.
- Contents: `aci_identity`, `pni_identity` (private keys), `password` (HTTP Basic and WebSocket auth), `profile_key`, `aci/pni_signed_pre_key`, `aci/pni_kyber_last_resort`, `account_entropy_pool`.
- An SD-card thief obtains:
  - the password, so they can connect as the linked device and read the live message queue (until the user unlinks it on the phone);
  - the ACI identity private key, so they can impersonate the user permanently (the identity key is shared with the primary) and decrypt any new PreKey messages for which one-time or last-resort keys remain;
  - the AEP, from which Signal derives the storage-service and backup keys. This is the worst item, and the app does not need it.
- FAT has no permissions, and the directory is world-readable by any homebrew app on the console.
- Fix:
  1. Stop persisting `account_entropy_pool`, `pni_*` and `profile_key` unless a feature uses them. Drop them from `Account` immediately after linking.
  2. Encrypt the file with a key derived from a user passphrase (the 3DS has a touch keyboard). Use Argon2id, or PBKDF2-HMAC-SHA256 with a high iteration count. mbedtls and RustCrypto are already linked. Seal it with AES-256-GCM or XChaCha20-Poly1305, with a random salt and nonce, and keep the KDF parameters in the header.
  3. Optionally mix in a console-bound secret (see Molly mapping), accepting that it is not a real hardware keystore.

**S2 (High): protocol store and MessageDb**
- `tresigma-core/src/store.rs:36-76` (`FsStorage`) writes `identity`, `meta`, `pk/`, `spk/`, `kpk/`, `klr/`, `ses/<aci>.<dev>`, `rid/<aci>.<dev>` and `msg/<thread>` in plaintext. The whole message history (up to 200 per thread, `store.rs:17`) is readable.
- No MAC or authentication exists. Anyone who can write to the SD can:
  - replace `rid/<aci>.<dev>` (pre-seeding a trusted identity);
  - replace sessions (`store.rs:147-160`);
  - delete `klr_used/*`, defeating the kyber base-key reuse check (`store.rs:206-218`).
- `FsStorage::read` (`store.rs:37-51`) promotes a stale `*.tmp` file to the real name when the real file is missing. A crash during the first write of a file can promote a partial `identity`, or a planted `.tmp` can be adopted. The comment assumes the `.tmp` is complete, which holds only for rename-after-remove crashes. Fix: write a length and checksum trailer, or fsync and verify before promotion.
- `MessageDb::load` (`store.rs:323-326`): `r.len() < 13 + n` with `n = u32 as usize` can wrap on 32-bit. A tampered file can make `r[13..13+n]` panic at startup (`threads()` runs it for every file), which is a local denial of service. Low, requires SD write.
- Fix: put every file in one authenticated container keyed from the passphrase (AEAD, with path and version as AAD). Add `.tmp` verification.

## 2. RNG, end to end (target armv6k-nintendo-3ds)

Verified by reading the sources:

- App and libsignal code: `rand::rngs::OsRng` (`tresigma/src/real.rs:72,145,288`, `net.rs:19`). In rand 0.9 this goes `OsRng` -> `getrandom 0.3.4`.
  - `getrandom-0.3.4/src/backends.rs:132` selects `backends/getrandom.rs` for `all(target_os="horizon", target_arch="arm")`.
  - That calls `libc::getrandom`, which is provided by the `shim-3ds` crate (`~/.cargo/git/checkouts/shim-3ds-81153c1e46723db0/9801508/src/lib.rs:16-60`).
  - The shim does `psInit()` and then `PS_GenerateRandomBytes()`, the hardware RNG via the PS service. On any failure it returns -1 with errno set.
- `getrandom` turns -1 into `Err`. `OsRng.unwrap_err()` and `expect("rng")` then panic, which is fail-closed. There is no time-seeded fallback and no `/dev/urandom`.
- Rust std (`sys/random/mod.rs:47-50` in the nightly rust-src) uses the same `libc::getrandom` for `horizon` (`HashMap` `RandomState` keys). It `assert_ne!(r, -1)`, so it also fails closed.
- TLS: `tresigma/src/tls.c:25` `rng()` calls `PS_GenerateRandomBytes` directly as the entropy source for `mbedtls_ctr_drbg_seed` (`tls.c:42`). Any non-zero return makes the seed fail, and `ts_connect` returns -1 with an error. No fallback.
  - `MBEDTLS_ENTROPY_HARDWARE_ALT` and `MBEDTLS_NO_PLATFORM_ENTROPY` are set in the portlibs `config.h`, but the entropy module is not used because the DRBG is seeded with the shim's callback.
  - The DRBG's automatic reseed calls the same callback.
- libsignal v0.109.3 and spqr v1.7.0 take the caller's RNG. Their `OsRng` and `rand::rng()` uses are in tests (`kem.rs:554+`, `identity_key.rs:221+`, `fingerprint.rs:365`, spqr `chain.rs:624`, `gf.rs`).
- Finding **S8 (Low)**: `OsRng.unwrap_err()` is called once per `tick` (`real.rs:288`). `tick` runs every frame, so a PS-service outage panics the whole app mid-session. There is no `panic = "abort"` set and no panic handler that wipes state. The failure is safe but abrupt; a message could be lost (see section 5, "known gap" in `receive.rs`). Fix: create one `UnwrapErr<OsRng>` and reuse it, or handle the error and show "RNG unavailable".
- Not verified: the quality of `PS_GenerateRandomBytes` itself (Nintendo's PS module; it is a hardware RNG per libctru docs, but there is no independent evidence here).

## 3. TLS configuration (`tresigma/src/tls.c`)

- Positives:
  - `mbedtls_ssl_conf_min_version(3,3)` (TLS 1.2 minimum).
  - Three AEAD ECDHE-RSA suites only (`tls.c:53`).
  - `VERIFY_REQUIRED`.
  - A private CA chain of exactly one pinned root (`tresigma/signal_root_ca.der`).
  - Renegotiation is off by default.
  - No session set (`mbedtls_ssl_set_session` is never called), so resumption is not used even though `MBEDTLS_SSL_SESSION_TICKETS` is compiled in.
- The pinned root: SHA-256 `DD:B0:F9:2B:...:DC:9D:F6:5A`, RSA-4096, `CN=Signal Messenger`, valid 2022-01-26 to **2032-01-24**. It is byte-identical to `vendor/libsignal/rust/net/res/signal.cer`. The same libsignal tree now also ships `signal-ed25519.cer` (valid from 2026-06-16) and `signal-mldsa-87.cer` (from 2026-12-04). The server is migrating, and the RSA root will stop being usable in 2032 at the latest. The comment at `tls.c:51` says the Ed25519 leaf is not verifiable by mbedtls, so this is an availability risk with a hard date.
- **S3a (Medium): hostname check can be silently skipped.** `mbedtls_ssl_set_hostname(&ssl, host)` at `tls.c:61` has its return value ignored. In mbedtls 2.28, if it fails (allocation failure, or hostname over 255 bytes) `ssl->hostname` stays NULL, and verification then proceeds without a name check. The 3DS has little RAM, so allocation failure is plausible. Fix: check the return value, and after the handshake assert `mbedtls_ssl_get_peer_cert` and `mbedtls_ssl_get_verify_result == 0`.
- **S3b (Medium): no timeouts.** `connect()` has no timeout. `rcv()` (`tls.c:27-31`) uses `cur_timeout = -1` during the handshake, so `recv` blocks forever. A black-holed network freezes the single-threaded UI. `Ws::connect`'s 15 s deadline (`net.rs:81-86`) only applies after the TLS handshake. Fix: non-blocking socket plus `poll` with a deadline, or `SO_RCVTIMEO`.
- **S3c (Medium): clock-dependent verification.** The config has `MBEDTLS_HAVE_TIME_DATE`, so certificate validity is checked against the 3DS RTC.
  - If the clock is wrong (it often is; the 3DS does not sync by default), the handshake fails: fail-closed, and the user has to fix the clock.
  - If an attacker controls the clock (local access, or an NTP-on-the-same-LAN scenario if the user enabled internet time sync), they can set it back and have an expired or revoked leaf accepted. This needs an already-stolen leaf key, so impact is limited. There is no revocation check and no leaf pin.
  - The same clock feeds sealed-sender certificate expiry (`receive.rs:105`, `validate_with_trust_roots(roots, ts)`) and outgoing message timestamps (`real.rs:182`).
  - Fix: warn in the UI when the clock is before the build date or implausible. Optionally also pin the leaf SPKI hash with an update path.
- **S3d (Medium): mbedtls 2.28.8.** `/opt/devkitpro/portlibs/3ds/include/mbedtls/version.h` reports 2.28.8. The 2.28 LTS line stopped receiving fixes at the end of 2024, and 2.28.8 predates later 2.28.x security releases. I did not have network access to list the CVEs fixed since; check the mbedtls security advisories. Upgrading means building mbedtls 3.6 LTS for armv6k (see roadmap). It would also give TLS 1.3, which libsignal's own server stack is moving towards.
- **S3e (Low): X.509 profile.** The default profile for PRESET_DEFAULT is used, without an explicit `mbedtls_ssl_conf_cert_profile`. Set an explicit profile (SHA-256+ only, RSA >= 2048, no SHA-1/MD5).
- No 3DS system trust store exists, so pinning the Signal root is the right design. DNS uses the system resolver over plaintext, but a spoofed IP only causes a failed handshake because of pinning.

## 4. Parsers on untrusted data

The peer is TLS-authenticated, so most of these need a compromised or malicious server, a compromised CA key, or (for attachments and voice notes) a malicious contact. Since `usize` is 32-bit on armv6k and host fuzzing runs 64-bit, the issues are the ones a 64-bit fuzzer cannot see.

**WebSocket frame parser (`tresigma/src/net.rs:100-129`)**
- **S5a (Medium/Low):** `net.rs:107`: `u64::from_be_bytes(..) as usize` truncates on 32-bit. A length like `0x1_0000_0010` becomes 16 and passes the `n > 1<<20` check at `net.rs:109`. The parser then consumes 16 bytes as a whole frame and desyncs. This is not memory-unsafe, since the check precedes the slice. Fix: compare the u64 against the limit before casting.
- **S5b (Medium):** `net.rs:119` `self.msg.extend(p)` for continuation frames has no cap. The server can send endless non-FIN frames of up to 1 MiB each and exhaust the 64-96 MB heap (an allocation failure aborts). Add a total message cap (for example 2 MiB).
- **S5c (Low):** control frames (ping, close) are not checked for FIN, or for payload of 125 bytes or less. The reserved bits are ignored.
- **S5d (Low):** the `Sec-WebSocket-Accept` header is not validated (`net.rs:89` only checks the `101` status line). It is protected by TLS, but is a cheap check to add.
- Positives: payload size is bounded to 1 MiB, the `fill` buffer is 1 KiB, and the upgrade response is limited to 8 KiB.

**Hand-written protobuf (`net.rs:39-54`)**
- `vi()` (`net.rs:40-43`) is bounded (it rejects a shift above 63). `let l = vi(&mut b)? as usize` truncates a 64-bit length on armv6k. A length such as `0x1_0000_0005` becomes 5 and passes `l > b.len()`, so fields misparse. There is no memory unsafety, because the slice is bounded after the cast. Use `usize::try_from`.
- This parser only handles the provisioning socket. The authenticated socket uses `prost` (`engine.rs`, `receive.rs`).

**Chunked and HTTP (`flow.rs:84-111`)**
- Chunk size is bounded to 1 MiB (`flow.rs:99`) and `Content-Length` to 1 MiB (`flow.rs:107`). `https_roundtrip` caps raw data at 1 MiB (`net.rs:166`). `p + 2 + n + 2` cannot overflow with `n <= 1<<20`. No issue found. Chunk extensions and trailers are ignored. Conflicting `Content-Length` and `Transfer-Encoding` is resolved in favour of chunked (the permissive choice, but the connection is single-use).

**M4A demuxer (`tresigma-audio/src/m4a.rs`) (Medium on armv6k, Low on host)**
- `m4a.rs:19-23`: `sz = lo as usize` for `largesize` (the high word is rejected, good). `o + sz > d.len()` can wrap on 32-bit when `sz` is near 4 GiB. Because `o >= 0`, `o + sz` wraps to a small value, passes, and then `v.push((t, o+h..o+sz))` creates an inverted range. A later `&d[r]` panics.
- `m4a.rs:58`: `12 + 4 * i` can wrap on 32-bit for a huge `i`. Because of `u32be` bounds checks it returns `None` only if the wrapped index is out of range, otherwise it reads a wrong table position.
- `m4a.rs:68`: `Vec::with_capacity(n)` with `n` taken straight from `stsz` (up to 4 G entries of 16 bytes). That is an allocation failure or capacity overflow, which aborts. Cap `n` by `d.len() / 4`.
- `m4a.rs:72`: `o + z > d.len()` has the same wrap issue. A wrapped `(o, z)` is later used as `M4A[o..]` plus `z as u32` in the decoder (`main.rs:78`). Use `checked_add`.
- `m4a.rs:66`: `co64` reads only the low 32 bits of each 64-bit offset (high word ignored). A file with offsets above 4 GiB is misread, not exploited.
- `m4a.rs:39-40`: `esds_asc` assumes fixed descriptor layouts (`o += 3`, `o += 13`) and ignores the descriptor flags. Wrong ASC only, bounds-checked by `e.get`.
- The only test uses one iOS clip. There is no fuzz or malformed-input test.

**C decoders (faad2, minimp3) (High-risk category, unverified)**
- `tresigma-audio/third_party/faad2` (no version string: `PACKAGE_VERSION` is defined as `"2.x"` in `build.rs:10`) and `minimp3` are compiled with `cc`. The 3DS has no ASLR and no NX guarantees for homebrew, so a memory-corruption bug in a decoder fed attacker-controlled voice notes is direct code execution inside the app.
- faad2 and minimp3 have a history of memory-safety bugs on malformed streams. I could not identify the exact faad2 version, so I could not map it to specific CVEs.
- Fix: record the exact upstream commit of each vendored library, rebuild from the latest release, build the C glue with `-fstack-protector-strong -D_FORTIFY_SOURCE=2` where devkitARM allows, run the decoders under ASan/libFuzzer on the host with 32-bit builds (`-m32`) so size arithmetic matches, and cap input size and decode duration.
- The glue passes lengths as `u32`/`i32` (`main.rs:56,78,91`: `(MP3.len() - self.pos).min(16384) as i32`). Those are fine, but `MP3[self.pos..]` and `OPK[self.pos + 1]` (`main.rs:105`) index without bounds checks. This is demo code operating on embedded assets, not network data.

**Attachment cipher (`tresigma-media/src/cipher.rs`)**
- Digest is verified, then the HMAC is verified over the whole blob before any decryption, and the blob is capped at 4 MiB. The `size as usize` copy is bounded by `n`. Checked and found sound.
- Image decoders: `MAX_PIXELS` 16M (2M for progressive) and a 16 MiB PNG limit (`decode.rs`). Reasonable bounds. `jpeg-decoder` is vendored and patched in `third_party/`; the patch itself was not diffed against upstream (the commit that added it is `bd31128`, tagged as the media crate import). The SSSE3 `unsafe` is host-only.

**Panics reachable from the network**
- `Cargo.toml` sets no `panic` key, and the `armv6k-nintendo-3ds` target spec (`rustc --print target-spec-json`) has no `panic-strategy` entry, so the default is unwind. A panic in the main thread unwinds out of `main` without cleanup, and the user sees a crash. Anything that panics is a remote crash:
  - `engine.rs:165` and `receive.rs:335,340`: `device_id as u8` and `source_device_id as u8` truncate u32 to u8 (for example 257 becomes device 1). The server can already speak for any device, so this is Low.
  - `store.rs:326` (tampered file, local).
  - The `expect()`s on RNG failure (section 2).
- Fix: `panic = "abort"` in the release profile (smaller binary too), plus a top-level `catch_unwind` that shows an error screen, and replace `as u8` with `u8::try_from`.

## 5. Protocol logic

- **S4 (Medium): TOFU, no key-change UX** (`store.rs:129-143`). `is_trusted_identity` returns true if no identity is stored or the key matches. A changed key returns false, which libsignal turns into `UntrustedIdentity`.
  - Incoming: `receive.rs:427-428` maps it to `Event::Undecryptable`, which is **acked** (`done(...)`). The message is lost, nothing is shown to the user, and `engine.rs:139` stores only the last warning in `warn`.
  - Outgoing: `engine.rs:173` returns an error string, so the user sees "No enviado" but has no way to accept the new key. The contact is unreachable until the SD files are edited by hand.
  - There is no safety-number display, no verification flag, and no "key changed" banner. libsignal ships `fingerprint.rs` (v0.109.3), which would give the numeric fingerprint.
  - Fix: persist a trust state per contact (`unverified | verified | blocked-changed`). On change, show a banner and offer "accept the new key", which saves the identity explicitly. Do not ack-and-drop; keep the message pending, or store it as an "undecryptable" line. Show a safety number from `libsignal_protocol::fingerprint`.
- **Replay and duplicates.** Replays are blocked by libsignal's ratchet (`DuplicatedMessage` becomes an undecryptable, acked). Deduplication at the DB layer is by `(ts, outgoing)` where `ts` is the **sender-chosen** `DataMessage.timestamp` (`receive.rs:390`, `store.rs:335`). A malicious contact can reuse an old timestamp so a later message is silently dropped as a duplicate (acked), or choose timestamps to reorder the display. Low. Fix: key on `(server_guid or envelope ts, sender, device)` and store the local arrival time for ordering.
- **Non-idempotent receive (known, noted in code).** `receive.rs:406`: the ratchet advances before `db.append`. If the append fails, the redelivery hits `DuplicatedMessage` and the message is lost. Medium for reliability, Low for security. Fix: write plaintext to a pending file before ack, or advance the session only after the append succeeds.
- **Sealed sender** (`receive.rs:355-376`). The sender certificate is validated against two hard-coded trust roots with the device clock as `now`. Wrong clocks mean either rejection of valid messages or acceptance of expired sender certificates (replay of an old cert reveals nothing new, but weakens expiry). Self-send is rejected. Unsupported inner types (sender key, plaintext) are acked and dropped. Low.
- **Prekey exhaustion.** `keys()` (`engine.rs:153-160`) only runs when `want_keys` is set (queue empty, or 10 messages seen) and uploads 20 EC plus 20 Kyber keys. Nothing is replenished while offline, and a server-supplied `count` above 10 suppresses replenishment. When one-time keys run out, the server uses the signed prekey and the Kyber last-resort key, so sessions still start but with weaker forward secrecy. The last-resort base-key list (`store.rs:206-218`) is capped at 64 entries, so after 64 distinct sessions an old base key could be replayed. The signed prekey (id 1) and the Kyber last-resort key (id 1) are never rotated (`link.rs:48-50`). Signal clients rotate them periodically. Medium/Low. Fix: rotate the signed prekey every ~30 days, keep the old one briefly, and raise the base-key cap or make it per-key persistent.
- **Session size cap** (`store.rs:16`): records over 192 KiB are rejected on load and store (`store.rs:150,156`). A peer that makes the record grow (skipped message keys, SPQR state) permanently breaks that conversation: decrypt fails with an error, acked and dropped, and every send fails. This is a remote denial of service against one conversation, and it is silent. Fix: prune old message keys and archived states instead of refusing.
- **Outgoing 409/410** (`engine.rs:167-192`, `send.rs:615-628`): bounded to 4 retries. `Mismatched.extra` devices have their sessions deleted and are removed from `devs`; `missing` and `stale` devices get fresh bundles. `process_prekey_bundle` goes through the TOFU identity store, so a changed identity key on a re-fetched bundle fails closed. A malicious server can force session deletion and re-establishment (the server can already do this). `device id as u8` appears here too. Acceptable.
- **Bundle parsing** (`send.rs:537-557`): `x.device_id` is range-checked with `u8::try_from`, signatures are verified in `process_prekey_bundle`. Sound.
- **Account auth in the URL** (`engine.rs:40-42`): `/v1/websocket/?login=<aci>.<dev>&password=<pw>`. This is what libsignal-service-rs does. Proxies or logs on the server side can see it, but the TLS layer protects it in transit. Prefer the `Authorization: Basic` header if the server accepts it on the WebSocket upgrade.
- **Provisioning**: the envelope MAC (HMAC-SHA256, constant time) is verified before decrypting (`provisioning.rs:128-132`), key pair mismatch is rejected (`flow.rs:51-59`), and the generated password is 24 characters from a 62-letter alphabet (about 143 bits). The `aci` used afterwards is `r.uuid` from the server's link response, not the one inside the (authenticated) provision message, and the two are never compared. Add a check.
- **[calls-fallback] call spam.** Offers from any contact are accepted (`receive.rs`, `Parsed::Offer`), each creating a history line in the thread. Threads are trimmed to 200 entries (`MAX_THREAD_MESSAGES`), so a contact can evict real messages by sending offers with distinct call ids. With `auto_decline` on, every offer also triggers an outgoing Hangup (amplification of requests to the server). The offer timestamp is the sender-controlled envelope `client_timestamp`. Fix: exempt call lines from the cap or keep a separate cap, rate-limit declines per sender per minute, and use the local arrival time for the staleness check.
- `calls-fallback` also adds a `settings` file read with `key=value` lines (`store.rs`, `setting_bool`): plaintext, unauthenticated, and writable from the SD. A tampered file can only flip `auto_decline`.

## 6. Logging and leakage

- Release builds: no `println!` or file logging was found in `tresigma/` or `tresigma-core/` outside `sim-primary`. `tls.c` writes only to an in-memory error string (`tls.c:21-24`), which contains mbedtls error text, never keys or URLs. `net.rs:89` echoes only the HTTP status line.
- The password only appears in `engine::ws_path` (`engine.rs:40`), stored in `TlsNet.path`, and in `flow::http_request` (`flow.rs:73-81`). Neither is printed.
- Sim code is correctly gated: `sim.rs`, `sim_net.rs` and the encrypt-for-tests helper are behind `#[cfg(feature = "sim-primary")]` or `cfg(test)` (`lib.rs:10-15`, `provisioning.rs:6,65`). The sim state directory is `sdmc:/3ds/tresigma-sim` and is wiped at start (`main.rs:20`, only with the feature). `main.rs:34-` (`simdemo`, writes `ui/log.txt` and framebuffer dumps) is feature-gated. Release builds must never enable `sim-primary`; nothing enforces this beyond a comment. Fix: add a `compile_error!` if `sim-primary` is combined with `--release`, or a CI check.
- `tresigma-audio/src/main.rs:118,227` writes `sdmc:/tresigma-audio/log.txt` with decode stats. It is a demo binary and contains no secrets.
- Git history (19 commits, `git log -p -S'password'`, plus a file listing): no real credentials, keys or account files are committed. Matches are code and docs. `phase0/tls/azahar_log.txt` and `tresigma-audio/azahar_run_log.txt` contain emulator output only (no `password`/`login=` matches). The `.gitignore` excludes `vendor/` and `build/`, but not `account.json`; the repository has no such file, but add `account.json`, `*.json` under `sdmc*` and `tresigma-sim/` to be safe.
- `tresigma/azahar_qr.png` and `docs/screens/` are tracked images. I did not inspect them; check that no QR in them encodes a live provisioning URL.
- Console: the 3DS homebrew console (`println!`) was not used in `tresigma/`. The UI is custom framebuffer drawing, so no scrollback of secrets.

## 7. Memory hygiene

- No `zeroize` or `secrecy` dependency exists in any `Cargo.toml`. Secrets that stay in RAM and are never wiped:
  - `Account` (password, private keys as base64 `String`s) lives for the whole run (`engine.rs:51`, `real.rs`).
  - `TlsNet.path` holds the password for the lifetime of the app (`net.rs:135`).
  - The WebSocket request `String` with the password (`net.rs:78`) and the Basic-auth header (`flow.rs:74`) are plain `String` and `Vec`, freed without being overwritten.
  - `Store::identity.pair` holds the identity key pair for the run.
  - Decrypted session and prekey records are read into temporary `Vec`s (`store.rs:95-96`).
  - mbedtls `ssl`/`conf` contexts are freed with `mbedtls_ssl_free`, which does zeroize.
- On a device with no memory protection and no swap, an attacker needs code execution or a RAM dump, so the practical risk is Low. It matters if the app is later exited without power-off (homebrew launchers keep freed heap).
- Fix: derive the in-memory secrets lazily (decrypt `account.json` only when needed), use `Zeroizing<String>` for the password and path, `ZeroizeOnDrop` wrappers for key structs, and wipe on exit and on auto-lock.
- Panic handling (section 4) leaves everything in RAM. With `panic = "abort"` the process exits, but memory is not wiped either way.

## 8. Supply chain

- **S7a (Medium): `vendor/` is git-ignored** (`.gitignore`: `vendor/`). `tresigma`, `tresigma-core` and others depend on `../vendor/libsignal/rust/protocol` by path. The checked-out tree is `v0.109.3` and `git status` inside it is clean, but a fresh clone cannot build and nothing in the repo records the commit (`ed4fb2a9f2d5b531db2bc16ecf047533aad185f1` in my check). A local modification would not appear in any diff. Fix: add it as a git submodule at a pinned commit, or a `[patch]`/git dependency with `rev` and `cargo vendor` checksums.
- **S7b (Low/Med): git dependencies without a `rev`.** `ctru-rs = { git = "https://github.com/rust3ds/ctru-rs" }` appears in `tresigma/Cargo.toml:7`, `tresigma-audio/Cargo.toml:7-8`, `tresigma-calls/Cargo.toml:8` and `tresigma-media/Cargo.toml:13`. `shim-3ds` and `pthread-3ds` come in transitively. All are pinned only by each crate's `Cargo.lock` (ctru-rs 6c51d775, shim-3ds 98015084, pthread-3ds 5d9e47ae), and the lockfiles are tracked in git. A `cargo update` or a lockfile deletion would move to the branch head. Because `shim-3ds` provides `getrandom` (section 2), a malicious update there would compromise all key generation. Add `rev = "..."` to every `Cargo.toml`, and record the hashes in the docs.
- spqr is a git dependency with a tag (`SparsePostQuantumRatchet.git?tag=v1.7.0#3a69df8f`). Tags can be moved, but the lockfile holds the commit.
- **Vendored C and Rust code:**
  - `tresigma-audio/third_party/faad2` (102 files), `minimp3` (2 files, MIT-style `LICENSE`): version unknown, see section 4.
  - `tresigma-media/third_party/jpeg-decoder` (20 files): a local patch of the upstream crate (its `Cargo.toml` is the normalised crates.io form).
  - `phase0/wolfssl/` (git-ignored) was an earlier experiment and is not in the build.
- **build.rs:** `tresigma/build.rs` compiles `src/tls.c` only, with absolute paths into `/opt/devkitpro`, and links mbedtls from `/opt/devkitpro/portlibs/3ds/lib`. `tresigma-audio/build.rs` compiles the vendored C and links a local `.prefix` libopus. `tresigma-core/build.rs` runs prost-build on the checked-in `.proto` files. No build script downloads anything (`grep` for `curl|wget|http` found nothing). The toolchain (devkitPro, mbedtls binaries from `portlibs`) is outside the repo and unverified: its provenance is a build-environment risk.
- `Cargo.lock` has 210 packages in `tresigma/`. No `cargo audit`/`cargo deny` was run (no network). Add both to CI.

## 9. Comparison with Molly's hardening

| Molly feature | Maps to the 3DS? | Notes |
|---|---|---|
| Passphrase-encrypted database | Yes, and it is the highest-value item | Argon2id/PBKDF2 -> AEAD container for `account.json`, the protocol store and the messages (S1, S2). Cost: key derivation time on the ARM11 (tune iterations to about 1 s on an old 3DS). |
| RAM wiping on lock/exit | Partly | `zeroize` on drop and on lock. No swap exists, so only the live heap matters. |
| Auto-lock after inactivity | Yes | Drop the decrypted key and the `Account` after N minutes of no input or when the lid closes. Needs the passphrase prompt (touch keyboard exists). |
| Lock on lid close / sleep | Yes | libctru exposes the APT sleep event. |
| No Google services / push | Already true | The device polls over its own WebSocket. There is no FCM. |
| Proxy / Tor / censorship circumvention | Partly | A SOCKS5 or HTTP CONNECT proxy is feasible in `tls.c` (connect to the proxy, then TLS inside). Tor is not realistic on the ARM11 (no arti port, too heavy). A Signal TLS proxy (`signal.tube`-style) is the simplest option. |
| Screen security / blocking screenshots | N/A | No screenshot API for homebrew; mention only for emulator. |
| Secure-delete / panic wipe | Partly | FAT gives no secure delete. Overwrite then delete the encrypted file, or make wiping the key sufficient (an encrypted container makes this trivial). |
| Unidentified-delivery and sealed sender defaults | Receive only today | Outgoing is identified sender (`send.rs`); sending sealed needs the access key and a sender certificate from `/v1/certificate/delivery`. |
| Verified safety numbers, key-change warnings | Yes | See S4. |
| Hardware keystore | No | The 3DS has the console-unique OTP/movable.sed keys, which a homebrew app can read (they are what the 3DS homebrew scene extracts), so they give binding to the console, not protection from the app's own privilege. Treat as defence in depth only, never as a replacement for the passphrase. |

## 10. Prioritised remediation roadmap

Ordered, each item a small PR.

1. `panic = "abort"` in release profiles, plus `u8::try_from` for the `device_id as u8` casts (`engine.rs:165`, `receive.rs:335,340`). Replace the per-tick `OsRng.unwrap_err()` with a handled error. (S8, section 4)
2. TLS hardening in `tls.c`: check `mbedtls_ssl_set_hostname`, add connect and handshake timeouts, set an explicit certificate profile, verify `get_verify_result == 0` after the handshake. (S3a-c, S3e)
3. Parser limits: compare the 64-bit WebSocket length before casting, cap the reassembled message at about 2 MiB, check FIN and length on control frames, validate `Sec-WebSocket-Accept`, use `usize::try_from` in the protobuf helper. (S5a-d)
4. M4A: `checked_add`/`checked_mul` everywhere, cap `n` against the file length, add a 32-bit (`-m32`) test and a small mutation fuzz loop. (section 4)
5. Stop persisting unused secrets: remove `account_entropy_pool`, `profile_key` and the PNI material from `Account` unless needed; migrate existing files. (S1, first half)
6. Pin supply chain: add `rev` to all `ctru-rs` git dependencies; move libsignal to a submodule at a recorded commit; add `cargo audit`/`cargo deny` to CI; add a `compile_error!` that bans `sim-primary` together with `--release`. (S7)
7. Key-change UX: persisted trust state, banner, accept-new-key action, safety number from `libsignal_protocol::fingerprint`; stop acking-and-dropping `UntrustedIdentity` silently. (S4)
8. Passphrase-encrypted storage: one AEAD container layer under `Storage`, KDF parameters in a header, passphrase prompt at start, tmp-file verification. (S1, S2)
9. Zeroization: `zeroize`/`secrecy` for the password, path, keys and request buffers; auto-lock that drops them. (S6)
10. Protocol robustness: persist plaintext before ack (or advance the session after the append), prune oversized sessions instead of refusing, rotate the signed prekey and Kyber last-resort key, replenish prekeys on a schedule, key dedupe on server data. **[calls-fallback]**: separate cap and rate limit for call lines and auto-declines.
11. Upgrade mbedtls to the current 3.6 LTS for armv6k (or rebuild 2.28 at its last release as a stopgap), and plan for the Ed25519/ML-DSA server certificate chain before the RSA root's 2032 expiry.
12. C decoders: record versions, update faad2/minimp3, build with hardening flags, fuzz on 32-bit host, and cap input size before calling them from any network path.
13. Optional: proxy support, auto-lock on lid close, `Authorization` header for the WebSocket.

## What I could not verify

- Nothing was executed on a real 3DS or in Azahar. The behaviour of `time()`/the RTC, the `PS_GenerateRandomBytes` quality, and what a hardware attacker can read from the SD card are inferred from sources.
- mbedtls 2.28.8's specific open CVEs (no network access). I only know it is an end-of-life line.
- faad2 and minimp3 versions, local patches, and any bugs reachable through the glue in `tresigma-audio/csrc/glue.c` (the glue itself was not reviewed line by line).
- Whether the real server accepts `Authorization: Basic` on the WebSocket upgrade, whether it now requires TLS 1.3, or what its leaf certificate chain looks like today (the audit uses the checked-in root only).
- The vendored `jpeg-decoder` patch was not diffed against upstream, and the libsignal tree was only checked for a clean git state at tag v0.109.3, not diffed against upstream.
- libsignal and spqr internals (session size growth, `DuplicatedMessage` behaviour under SPQR, `validate_with_trust_roots` details) were read at the call sites only.
- The network-facing behaviour of `feat/calls-fallback` beyond the diff of `receive.rs`, `call.rs` and `store.rs`.
- No dependency-level audit (`cargo audit`/`deny`) was possible offline, and the devkitPro toolchain and portlibs binaries were taken as given.

**Update:** the C decoders (faad2, minimp3) and `m4a.rs` were replaced by symphonia 0.6.1 with input/output/decode-error caps (`tresigma-dec`), which addresses S5 for M4A and the C-decoder items in section 4; see docs/decoder-evaluation.md.
