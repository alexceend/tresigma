# Signal linked-device protocol: notes for tresigma (3DS)

Sources (shallow clones in /tmp/claude-1000/scratch, state as of 2026-12-17):
`LSR` = whisperfish/libsignal-service-rs @ e4b545d (src/...), `LS` = signalapp/libsignal @ ed4fb2a,
`CLI` = AsamK/signal-cli (lib/src/main/java/org/asamk/signal/manager/...), `presage` = whisperfish/presage.
Items marked (live) were verified against chat.signal.org with openssl/curl today; (est) are my estimates, not measurements.

## 0. Headline findings (read first)

1. **Server transport is mid-migration to gRPC.** LSR commit e71e575 (2026-11-26, "start the migration to gRPC") moved prekey
   upload/fetch and message send from REST-over-WebSocket to gRPC over HTTP/2 (LSR src/grpc/mod.rs, src/websocket/keys.rs:111-259,
   src/websocket/sender.rs:26-99). Only sender certificate (`GET /v1/certificate/delivery`, keys.rs:264-294) and link/provisioning stay REST.
   The old REST shapes are in `git show e71e575^:src/websocket/{keys,sender}.rs`. I could NOT confirm whether production still accepts the
   REST paths; nothing public announces removal (a Feb 2025 Signal-Server commit blocks old REST for specified client versions). Test before relying on it.
2. **New sessions require SPQR** (sparse post-quantum ratchet, ML-KEM-768 "Braid"): LS rust/protocol/src/ratchet.rs:83-88,146-151
   `min_version: V1 // Require that all clients speak SPQR`. Linking also must advertise `spqr:true` or server answers 409 (LSR src/push_service/linking.rs:29-47).
   PQXDH with a Kyber1024 prekey is also mandatory for outgoing bundles (LS session.rs:249-274). A from-scratch 3DS client therefore needs
   X3DH+Kyber1024 KEM + Double Ratchet + SPQR (spqr crate v1.7.0, signalapp/SparsePostQuantumRatchet). Practically: reuse libsignal (Rust) cross-compiled to armv6k-nintendo-3ds.
3. **TLS**: chat.signal.org uses a private Signal root, not public CAs. (live) Default TLS1.3 handshake gives an **Ed25519 leaf** (signed by the Signal RSA root,
   no intermediate). If the client advertises only RSA sigalgs you get an **RSA-2048 leaf** (TLS1.2 ECDHE-RSA-AES256-GCM-SHA384 works; verified with the 2022 RSA root).
   ALPN offers h2 and http/1.1; **WebSocket upgrade over HTTP/1.1 works** (live: `101 Switching Protocols` on /v1/websocket/provisioning/).
   Pin the 4096-bit RSA root (valid to 2032-01-24; LSR certs/signal-root-ca-2022-01-26.pem, LS rust/net/res/signal.cer, 1503 B). The Ed25519 root
   (2036-06-16, 494 B) and ML-DSA-87 root (7641 B) exist for rotation (LS rust/net/src/certs.rs:5-17); the 3DS stack can't do either, so RSA root + RSA-leaf sigalg is the path; plan for a 2032 cliff.

## 1. Device linking (provisioning)

Endpoints host `chat.signal.org:443`; all HTTP/1.1-capable.

1. Open **unauthenticated WebSocket** `wss://chat.signal.org/v1/websocket/provisioning/` (LSR src/provisioning/mod.rs:189-197; LS rust/net/src/env.rs:978-979).
   Keepalive path `/v1/keepalive/provisioning`.
2. WebSocket frames are protobuf `WebSocketMessage{type, request|response}` (protobuf/WebSocketResources.proto:13-39). Server sends a **request**
   `PUT /v1/address` whose body is `ProvisioningAddress{ string address = 1 }` (the provisioning UUID; opaque, don't parse) (LSR src/provisioning/pipe.rs:87-120).
   Client replies `WebSocketResponseMessage{id, status:200, message:"OK"}`.
3. **Client generates a Curve25519 (djb, 0x05-prefixed 33 B) keypair** (pipe.rs:44) and builds the QR/URL:
   `sgnl://linkdevice?uuid=<address>&pub_key=<base64(33B pubkey)>` (pipe.rs:100-112). Query values are percent-encoded; signal-cli uses standard base64
   with `=` stripped then URL-encoded (CLI api/DeviceLinkUrl.java:46-56), presage uses relaxed base64. Render as QR (on 3DS: draw it; primary scans it).
4. Primary scans, sends `PUT /v1/message` over the same socket, body `ProvisionEnvelope{ bytes publicKey=1; bytes body=2 }`; ack with 200 (pipe.rs:125-145).
5. **ProvisioningCipher** (LSR src/provisioning/cipher.rs:117-175; LS rust/provisioning/src/lib.rs:26,76-80,108-225):
   - ECDH(our private, `publicKey`) -> HKDF-SHA256, salt none, info `"TextSecure Provisioning Message"`, 64 B out = AES key (32) || HMAC key (32).
   - `body = 0x01 || IV(16) || AES-256-CBC-PKCS7(ProvisionMessage) || HMAC-SHA256(0x01||IV||ct)(32)`. Verify MAC over everything before the last 32 B.
6. **ProvisionMessage** (protobuf/Provisioning.proto:28-48): aciIdentityKeyPublic=1, aciIdentityKeyPrivate=2, number=3 (optional now; "numberless" in CLI),
   provisioningCode=4, userAgent=5, profileKey=6, readReceipts=7, aci=8, provisioningVersion=9, pni=10, pniIdentityKeyPublic=11, pniIdentityKeyPrivate=12,
   (13 reserved, old masterKey), ephemeralBackupKey=14, accountEntropyPool=15 (64-char; master key derives from it), mediaRootBackupKey=16, aciBinary=17, pniBinary=18.
   MVP needs: ACI/PNI identity keypairs, aci/pni (or binary), provisioningCode, profileKey, (number if present).
7. **Client generates**: random 24-char alphanumeric password (presage linking.rs:74-76), registrationId and pniRegistrationId = random in 1..16380 (LSR provisioning/mod.rs:129-133),
   for each of ACI and PNI: a signed EC prekey (signed by identity key) and a Kyber1024 **last-resort** prekey (signed) (mod.rs:295-321). One-time pools are NOT sent at link time.
8. **Device name encryption** (LSR src/account_manager.rs:721-755): ephemeral Curve25519 keypair; `master = ECDH(eph_priv, aciIdentityPublic)`;
   `k1=HMAC(master,"auth")`, `synthIV=HMAC(k1,name)[0..16]`, `k2=HMAC(master,"cipher")`, `ck=HMAC(k2,synthIV)`; ciphertext = AES-256-CTR(ck, IV=0, name).
   Protobuf `DeviceName{ephemeralPublic=1, syntheticIv=2, ciphertext=3}`, then base64 -> JSON `name`.
9. **`PUT /v1/devices/link`** (LSR src/push_service/linking.rs:82-100), HTTP Basic auth `username=<phone number>, password=<generated>`.
   **Username resolved from upstream code (not live-tested):** LSR provisioning/mod.rs:276-280,365-370 *requires* `ProvisionMessage.number` and uses `phone_number.to_string()` (E.164) as the username;
   signal-cli (ProvisioningManagerImpl.registerLinkedDevice) handles numberless accounts and passes `account.getAci()` (the ACI UUID) instead. tresigma: `number` if present and non-empty, else the ACI (lowercase UUID) (`flow::auth_username`). The password is the same 24-char alphanumeric string used afterwards.
   HTTP shape we send (flow::http_request): `PUT /v1/devices/link HTTP/1.1`, `Host`, `Authorization: Basic`, `Content-Type: application/json`, `Content-Length`, `Connection: close`, fresh TLS connection (the provisioning socket is closed first). JSON camelCase:
   ```
   { verificationCode: provisioningCode,
     accountAttributes: { fetchesMessages:true, name:<b64 DeviceName>, registrationId, pniRegistrationId,
                          capabilities:{ attachmentBackfill:false, spqr:true, usernameChangeSyncMessage:true } },
     aciSignedPreKey:{keyId,publicKey,signature}, pniSignedPreKey:{...},
     aciPqLastResortPreKey:{keyId,publicKey,signature}, pniPqLastResortPreKey:{...} }   // keys base64
   ```
   Response `{uuid(ACI), pni, deviceId}`. Errors: 403 bad code, 409 capability downgrade, 411 device limit.
   Auth user for everything afterwards: `<aci>.<deviceId>` (LSR configuration.rs:57-71), same password.
10. **After link**: the account is live but has no one-time prekeys. Authenticated, upload batches of 100 EC + 100 Kyber one-time prekeys per identity (PRE_KEY_BATCH_SIZE=100, refresh below 10; LSR pre_keys.rs:478-484;
    old REST: `PUT /v2/keys?identity=aci|pni`, count `GET /v2/keys?identity=`). signal-cli does exactly this ("Refreshing pre keys") then sends `SyncMessage.Request` for CONTACTS/BLOCKED/CONFIGURATION/KEYS (CLI ProvisioningManagerImpl.java ~L241-262; proto SyncMessage.Request type enum SignalService.proto:588-598).
    Minimal MVP can skip one-time prekeys: last-resort keys alone work (weaker forward secrecy, still functional for receiving first messages).
11. Provisioning code expires quickly (~60 s on primary side); socket must be open and the whole step 4-9 done promptly. signal-cli waits 120 s for the message.

**Provisioning-socket frames observed live (Azahar, phase 1c):** besides the `PUT /v1/address` request, the only other frames before the primary acts are
type-2 RESPONSEs `{id, status 200, "OK"}` (65 B) answering our own `GET /v1/keepalive/provisioning` requests (ids 101, 102 ... every 30 s). They are not requests and need no reply. The server's `x-signal-timestamp` is an HTTP header on the 101, not a frame (libsignal ws.rs:644-660).
The server closes the provisioning socket after roughly a minute without a scan, so the QR is short-lived (reconnect for a new one; not yet automated).

**Phase 1c implementation:** `tresigma-core/src/flow.rs` (`complete_link`: decrypt -> `link::build` -> raw HTTP bytes via a caller-supplied `send` -> `Account`), app glue in `tresigma/src/main.rs`.
Credentials are written to `sdmc:/3ds/tresigma/account.json` (tmp file + rename, refuses to overwrite an existing account). FAT has no permissions; nothing is ever printed except status, device id and the path. The file holds the account password and all private keys in clear (planned: encrypt at rest later). The cargo feature `sim-primary` (off by default; never build releases with it) adds a fake primary and a local stub of `PUT /v1/devices/link`; it writes `sim_account.json` instead.

## 2. Receiving

- `wss://chat.signal.org/v1/websocket/` with `Authorization: Basic base64("<aci>.<deviceId>:<password>")`; optional header `X-Signal-Receive-Stories: false` (LSR src/receiver.rs:25-43). Keepalive `GET /v1/keepalive` request over the socket (~every 30 s; websocket/mod.rs:237-250).
- Server pushes `WebSocketRequestMessage{verb:PUT, path:/api/v1/message, body=Envelope, id}`; end of backlog is `PUT /api/v1/queue/empty` (LSR messagepipe.rs:88-150). **Ack** = `WebSocketResponseMessage{id, status:200}`; send after durable processing; unacked is redelivered (messagepipe.rs AckHandle). Frames are binary WS messages.
- `Envelope` (SignalService.proto:13-70): type {DOUBLE_RATCHET=1, PREKEY_MESSAGE=3, SERVER_DELIVERY_RECEIPT=5, UNIDENTIFIED_SENDER=6, PLAINTEXT_CONTENT=8}, sourceServiceId=11, sourceDeviceId=7, destinationServiceId=13, clientTimestamp=5, content=8, serverGuid=9, serverTimestamp=10; `*Binary` variants 19-21 (16-B UUIDs).
- Decrypt (LSR src/cipher.rs:279-470): check destination==our ACI (sealed to PNI rejected); PREKEY_MESSAGE -> `message_decrypt_prekey` (consumes one-time EC prekey + Kyber prekey, creates session); DOUBLE_RATCHET -> `message_decrypt_signal`; PLAINTEXT_CONTENT only for DecryptionErrorMessage. Then strip padding (0x80 then zeros) and parse `Content`.
- **Sealed sender** (type 6): `sealed_sender_decrypt` (LSR cipher.rs:789, LS rust/protocol/src/sealed_sender.rs:1853,2013). Ephemeral/static ECDH + HKDF-SHA256 (salt prefix "UnidentifiedDelivery"), AES-256-GCM-SIV for v2; inner `UnidentifiedSenderMessage.Message{type, senderCertificate, content}`. Must validate SenderCertificate against **unidentified sender trust roots** (two hardcoded keys, LSR configuration.rs:231-234: `BbqY1DzohE4NUZoVF+L18oUPrK3kILllLEJh2UnPSsEx`, `BYhU6tPjqP46KGZEzRs1OL4U39V5dlPJ/X09ha4rErkm`). Sealed-sender receive is unavoidable (most traffic from contacts with sender-certificate access).
- `Content` oneof (proto:106-120): dataMessage=1 (body=field 1), syncMessage=2, callMessage=3, nullMessage=4, receiptMessage=5, typingMessage=6, decryptionError=8, story=9, edit=11; sidecar senderKeyDistributionMessage=7, pniSignatureMessage=10.
- **Sync messages** (only accepted when sender ACI == self, cipher.rs ~L160): `SyncMessage.Sent{destinationServiceId=7, timestamp=2, message=3 (DataMessage), ...}` = messages the phone sent (transcripts); Contacts/Groups/Blocked/Keys/Configuration arrive as attachments or small messages. Contacts blobs are CDN attachments (AES-CBC+HMAC) - skip in MVP; show raw ACI/E164 instead of names.
- Group messages arrive as DataMessage with `groupV2` context (master key) + SenderKey (type 6 sealed with SenderKeyMessage, needs SKDM sidecar handling). Group names/members need Groups v2 (storage service + zkgroup). **Out of MVP.**
- Delivery/read receipts are optional: send `ReceiptMessage{type=DELIVERY,timestamp[]}`.

## 3. Sending

LSR src/sender.rs:357-460 (send_message), 592-700 (try_send), 932-1130 (fan-out + session setup).
1. Device list = known sub-device sessions for recipient + device 1 always (sender.rs:932-965). For own account, exclude own deviceId.
2. For each device without session: **prekey fetch** (gRPC `Keys.GetPreKeys{target, device_id}` now, LSR keys.rs:236-259; REST before: `GET /v2/keys/{serviceId}/{deviceId|*}` returns identityKey + per-device {signedPreKey, preKey, pqPreKey, registrationId}). `process_prekey_bundle` verifies signatures, does X3DH + Kyber encaps + SPQR init.
3. `cipher.encrypt` per device -> `OutgoingPushMessage{type, destinationDeviceId, destinationRegistrationId, content(b64)}`; type PREKEY_MESSAGE until acked, then DOUBLE_RATCHET. Padding: pad content (0x80 + zeros) to 80-byte multiples before encrypting.
4. Send: REST `PUT /v1/messages/{dest}` body `{messages:[...], timestamp, online, urgent}` (pre-migration) or gRPC `Messages.SendMessage` (now). 409 MismatchedDevices {missing, extra}: drop sessions for extras, create sessions for missing, retry (sender.rs:700+, up to 4 loops). 410 stale devices: re-fetch prekeys. 428 captcha/challenge possible.
5. **Multi-device fan-out**: after sending to recipient, also send `SyncMessage.Sent` transcript to our own other devices (sender.rs:420-445; sync is never sealed-sender, `send_sync_message`). Note-to-self sends only the Sent transcript.
6. Unidentified (sealed) send optional: needs `GET /v1/certificate/delivery` (sender cert) + recipient's unidentified access key (derived from profile key; needs profile fetch). **MVP: send identified (authenticated) - server accepts it.**
7. Identity-key trust: store remote identity on first use; on change, `UntrustedIdentity`; decide policy (TOFU auto-accept is fine for MVP).

## 4. Storage on device (est. sizes)

| Item | Count | Size each | Notes |
|---|---|---|---|
| ACI+PNI identity keypairs | 2 | 33+32 B | + registrationIds |
| credentials: aci, pni, deviceId, password, profileKey, AEP | 1 | <300 B | keep encrypted/secure-ish |
| signed EC prekeys (current + prior ~30-90 d, STALE_AGE=90d, pre_keys.rs:475-476) | ~2 x 2 | ~140 B | |
| Kyber1024 last-resort prekey (private ~3168 B + public 1568 B + sig) | 2 (+rotations) | ~4.8 KB | ML-KEM-1024 sizes |
| one-time EC prekeys | 100 x 2 | ~70 B | ~14 KB |
| one-time Kyber1024 prekeys | 100 x 2 | ~4.8 KB | ~960 KB (could shrink to 20-50 each) |
| Session records (per remote device) | per contact device | est. 3-15 KB (2 KB DR + SPQR state: ML-KEM-768 dk 2400 B, ek 1184/1152 B, encaps state 2080 B, plus up to 3 archived `MAX_ARCHIVED_SESSIONS` and up to 2000 skipped message keys: consts.rs:8-11) | 50 contacts ~ 0.5-1 MB |
| Remote identities | per contact | 33 B | |
| Message history | - | app-defined | ring buffer on SD |
Total for a modest MVP: ~1-2 MB. SD card has plenty; the Kyber one-time pool dominates and is optional.

## 5. Minimum viable text-only MVP

Needed: link -> upload-or-skip one-time keys -> receive (1:1, sealed + unsealed) -> ack -> render text from DataMessage/Sync.Sent -> send 1:1 text (identified) with fan-out + Sent sync transcript.
Skip: groups, attachments, contacts sync (display ACI/numbers), profiles/names, stories, calls, typing, receipts, usernames, storage service, unidentified-send, SVR/backup keys.

| Concern | Needed? |
|---|---|
| Protobuf | **Yes, unavoidable**: WebSocketMessage, ProvisioningAddress/Envelope/Message, DeviceName, Envelope, Content/DataMessage/SyncMessage(Sent,Request)/ReceiptMessage, sealed sender protos, SignalMessage/PreKeySignalMessage wire, SessionRecord storage. Use nanopb/upb or hand-rolled varint parser (only a few fields). |
| WebSocket | **Yes**: provisioning socket + authenticated socket, binary frames, ping/keepalive. RFC6455 is simple; implement over HTTP/1.1 upgrade (live-verified works). |
| HTTP/1.1 | Sufficient for linking (`PUT /v1/devices/link`, JSON) and for REST send/prekeys (REST-over-WebSocket requests, also protobuf-wrapped, or plain HTTPS). |
| HTTP/2 | Only if the server forces gRPC for send/prekeys (LSR already did). gRPC = HTTP/2 + protobuf; ALPN h2 on grpc.chat.signal.org (live). Expensive on 3DS (nghttp2). First verify whether REST-over-WS still works; that decides MVP feasibility. |
| TLS | TLS1.2/1.3 client with custom trust anchor: pin Signal RSA root (3DS sslc `SSLC` root-cert-add APIs, or bundled mbedTLS/wolfSSL). Force RSA sigalgs to receive RSA leaf (Ed25519 unsupported by sslc/mbedTLS-classic). SNI required. No other pinning (cert chain: leaf signed directly by root). |
| Crypto | X25519/XEdDSA (identity sign), HKDF, HMAC-SHA256, AES-CBC/CTR/GCM-SIV, SHA-256/512, **ML-KEM-1024 (PQXDH) + ML-KEM-768 incremental (SPQR)**, ECDH. |
| Protocol impl | Don't hand-write: compile `libsignal-protocol` + `spqr` (pure Rust, libcrux-ml-kem has portable backend) for armv6k-nintendo-3ds. (The user's cargo cache has ctru-rs, pthread-3ds, shim-3ds, boring checkouts, so a Rust-on-3DS toolchain seems present.) |

## 6. Hard parts on a 3DS (ARM11 MPCore 268 MHz ARMv6K, no NEON/DSP; Old3DS app memory ~64 MB; New3DS 804 MHz/~124 MB; (est) from background knowledge)

- **Kyber/ML-KEM CPU**: ML-KEM-768 full handshake ~3.5M cycles on Cortex-M4 (asm), ~7M on M0+ (source: arXiv 2603.19340 benchmark); portable C on ARM11 (has UMULL, no SIMD) ~5-15M cycles per op set = ~20-60 ms at 268 MHz. ML-KEM-1024 ~1.5-2x. PQXDH session setup = 1 KEM encaps + X25519 x3-4 + 2 sig verifies: well under 0.5 s. Each SPQR step is similar but occasional. Fine. (est)
- **X25519/Ed25519**: donna-32 on ARM11 ~1-2M cycles (4-8 ms) per scalar mult; XEdDSA sign/verify ~10-20 ms. Processing a message batch of ~20 is fine; a 200-message backlog after link ~ seconds. Prekey upload with 100 Kyber1024 keygens (~15-30 ms each) ~2-3 s: acceptable; do it in a background thread (thread priorities on 3DS: use the 2 available syscore cores sparingly).
- **TLS cost**: ECDHE (X25519 or P-256) + RSA-2048 verify (public op cheap ~ms) ~ <0.5 s handshake; AES-GCM no hardware accel (~5-10 MB/s fine). The real obstacles: (a) TLS1.2/1.3 + SNI + custom root with the system `sslc` service (supports adding root CA via sslcAddTrustedRootCA, TLS1.2 support on updated system only) or bundling mbedTLS (ROM/RAM ~100-200 KB); (b) server offers h2 + X25519MLKEM768 hybrid by default, client must negotiate plain RSA/ECDHE; (c) system clock must be correct for cert validity (3DS clocks drift/reset: validate against `X-Signal-Timestamp`/Date header or skip time check consciously).
- **RAM**: DR+SPQR session state is small; the danger is deserializing a session with 2000 skipped keys plus 3 archives in one go (hundreds of KB). Keep sessions in on-SD files, load one at a time. Rust `std` + prost + tokio is heavy; prefer blocking sockets via libctru `soc` (needs ~1 MB socket buffer alloc) and a single-thread poll loop.
- **Long-lived WebSocket**: 3DS sleeps (lid closed) drop sockets; server queues messages so reconnect + drain + ack works. Keepalive 30 s means Wi-Fi stays active in-app only.
- **Server fragility**: capability flags (spqr, attachmentBackfill, usernameChangeSyncMessage) and `userAgent` can cause 409/block; keep `LinkCapabilities` in sync with Signal-Desktop (LSR linking.rs:28 note).
- **UI/input**: QR rendering on 3DS top screen (400x240) is OK; text input via system keyboard (swkbd) applet.

## 7. Risks / unknowns to verify next
1. Does production still accept REST-over-WS for `PUT /v1/messages/{id}` and `GET /v2/keys/...` (a link-test with authenticated socket would tell; unauthenticated probe returns 401 either way).
2. Numberless link: whether `PUT /v1/devices/link` auth username is ACI when `number` absent (CLI NumberlessProvisioningTest.java, ProvisioningManagerImpl.java parsePni).
3. Whether a session whose peer lacks SPQR works (min_version V1 suggests no); and how old sessions behave.
4. Exact per-session byte sizes (measure with libsignal `SessionRecord::serialize()` on a test pair).
