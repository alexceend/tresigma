# Encryption at rest (audit S1, S2, Molly mapping)

Code: `tresigma-core/src/crypt.rs` (format, KDF, `EncStorage`, migration), `tresigma/src/real.rs` (lock model, backoff), `tresigma/src/ui/mod.rs` (lock screens, idle and APT hook).

## Format
- `keys` (plain): `TSK1 | ver | m_kib | t | salt[16] | nonce[12] | ChaCha20-Poly1305(data key)`. The wrapping key is Argon2id(passphrase, salt). The first 29 bytes (magic, version, KDF parameters, salt) are the AAD, so weakening the parameters fails authentication.
- Every other file goes through `EncStorage<S>` (a `Storage` wrapper): `ver | nonce[12] | ciphertext+tag`, random 96-bit nonce, AAD = `"tresigma/file/v1\0" + logical path` (a trailing `.tmp` is stripped, so tmp+rename keeps working and files cannot be swapped). A failed check is `InvalidData`, never "absent". This includes account.json, the protocol store and the message DB.
- Plain on purpose: `keys`, `settings` (hand-edited, e.g. `calls.auto_decline`, `lock.idle_minutes`), `unlock_fails`.
- Changing the passphrase only re-wraps the key (`crypt::change_passphrase`, new salt, nonce and parameters). There is no UI for it yet.

## Argon2id cost (measured)
Azahar configured as **Old 3DS** (`is_new_3ds=false`, 100% CPU clock), guest time (`Instant` is `svcGetSystemTick`), release build, `sim-primary` run:

| m (KiB) | t | guest time |
|---|---|---|
| 1024 | 1 | 84 ms |
| 4096 | 1 | 331 ms |
| **4096** | **3** | **945 ms (chosen, `KdfParams::DEFAULT`)** |
| 8192 | 2 | 1275 ms |

Unlock and first setup in the UI took about 1.8 s and 1.6 s guest time including frame draws, the AEAD and account loading. The 4 MiB Argon2 block array is a transient allocation, freed and wiped after each derivation (the 1.4 MB "peak heap" in the sim log is sampled between frames and does not include it). Azahar does not model the ARM11 cache (16 KB L1, no L2), and Argon2 is memory-bound, so real hardware can be 1.1x to 2x or more slower (about 1 to 2 s, possibly more). Parameters live in the header: if it is too slow, run `change_passphrase` with other parameters.

## Lock model
- First run (or legacy data): passphrase screen before the QR (minimum 8 characters, set + confirm, no "no passphrase" option). The passphrase is never kept: `Zeroizing<String>` with fixed capacity (no realloc copies) wiped right after use; keyboard shows `*`.
- App start: unlock screen. Auto-lock after `lock.idle_minutes` without input (default 15, clamped to 0.1..60 so that editing `settings` cannot disable it) and on APT sleep/suspend (lid closed or HOME). Lock = wipe the key (`KeySlot`), drop engine (Account is `ZeroizeOnDrop`), sockets, thumbnails, and the UI's thread/chat/draft copies.
- Wrong passphrase: free twice, then 5 s doubling to 15 min, counter persisted in `unlock_fails`. This only slows UI guessing. **An attacker who copies the SD card attacks `keys` offline; the only bound is the Argon2id cost** (about 1 s per guess on the console, much less on a GPU/PC with 4 MiB): use a long passphrase.

## Migration
If no `keys` exists but `account.json` or `identity` do: the setup screen says so. Steps: encrypt every file into `mig/<path>` and read each back to compare; write `keys` (commit point); for each file overwrite the plaintext with zeros, then rename the verified copy over it. A crash after the commit is resumed at the next unlock (`finish_migration`, needs no key); a crash before it leaves the plaintext untouched and the next setup wipes `mig/`. The plaintext is therefore the verified backup until the commit. **Secure delete is best effort**: FAT and SD wear levelling do not guarantee the old clusters are overwritten.

## Secret hygiene and where plain copies remain
Done: `Account` (`ZeroizeOnDrop`), `to_json` returns `Zeroizing`, account.json bytes are wiped after parsing, `ws_path` returns `Zeroizing<String>`, Argon2 blocks and derived keys wiped, passphrase wiped.
Unavoidable or not done:
- libsignal: `IdentityKeyPair`/`PrivateKey` are `Copy` and not zeroized; session records, prekeys and decrypted message bodies are plain `Vec`/`String` on the heap and are only freed, not wiped, on lock.
- `TlsNet` keeps the websocket path (with the password) in a plain `String` and mbedtls keeps its own buffers (`net.rs`, `tls.c` belong to feat/hardening; follow-up: `Zeroizing<String>` in `TlsNet` and `mbedtls_platform_zeroize`).
- The decrypted `Storage::read` result is a plain `Vec` for every file (only account.json is wrapped).

## Not covered
- Rollback of a file to an older valid version, or deleting a file, is not detected (S2: `klr_used`, `rid`).
- File names, sizes and mtimes are plain: the SD reveals contact ACIs (`msg/`, `ses/`, `rid/`) and activity. Molly encrypts the whole database.
- A power loss in the middle of the first write of a file leaves a partial `.tmp` that is promoted and then fails authentication (fail closed, but that file then needs manual removal).
- `settings` and `unlock_fails` are unauthenticated.
- Migration only covers files `list` shows: stray legacy `*.tmp` files stay on the SD in plaintext.
- If the app ends in the error state (for example account.json fails authentication) the key is wiped on idle but nothing else is offered; fix by hand.
- Lid-close/HOME locking uses `aptHook` (needs `aptMainLoop`, now called in both frame loops); it could not be exercised in Azahar.

## Console-bound key (feasibility, not implemented)
libctru offers `PS_GetLocalFriendCodeSeed`, `PS_GetDeviceId` and `PS_EncryptDecryptAes` (fixed system key slots). These values are readable by any homebrew on the console and the LFCS is dumpable from NAND, so mixing them in only protects against an SD-only thief. The requirement that the passphrase alone must still unlock means a passphrase-only wrap must exist, and an SD thief simply attacks that wrap. Net value is about zero, so it was not implemented. FS secure values need a save-data archive, which SD homebrew does not have. Not verified on hardware or in Azahar (PS AES needs dumped keys).
