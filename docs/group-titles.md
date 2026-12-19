# Group titles (Groups v2, read only)

Status: implemented and verified ONLY against the simulated server (`sim-primary`) and unit tests. Nothing here has talked to Signal's real servers.

## What the app does

A group thread shows `Grupo xxxx` until its title is known, then the real title. Title work runs lazily and never blocks the UI or message receiving.
The master key of a group is stored the first time a message of that group is accepted (`gtitle::note`, called from `receive.rs`, best effort).

Per group, one record `gt/<64 hex group id>` (encrypted like every other store file): master key, highest revision seen in a message, revision of
the cached title, state (0 unknown, 1 titled, 2 refused) and the title. Titles are loaded once into an in-memory map in `Engine`
(`Engine::group_title`), so `RealBackend::name()` does no store access per row per frame.

Steps, each one bounded and run by ONE idle `tick` at most (`Engine::gt_step`, `gtitle.rs`):

| step | what | where | cost (Azahar guest time, bench) |
|---|---|---|---|
| 0 | `GET /v1/certificate/auth/group?redemptionStartSeconds=D&redemptionEndSeconds=D+7d&v101=true&zkcCredential=true` | authenticated websocket (`Engine::request`), once a day | one REST round trip |
| A | `AuthCredentialWithPniResponse::receive(params, aci, pni, D)`, serialized and stored in `gcred` | CPU | 99 ms, plus 12 ms once to parse the production params (bench; the 606 ms the sim engine logs also contains the sim-only generation of the fake server's key pair) |
| B | `AuthCredentialWithPni::present` -> `Authorization: Basic base64(hex(GroupPublicParams) ":" hex(presentation))` | CPU, once per group | 407 ms |
| C | `GET /v2/groups/` HTTP/1.0 on `storage.signal.org` via `dl_open`/`dl_step` (`Bg::Gt`), body cap 1 MiB | second TLS slot, same as avatars | network |
| D | protobuf `GroupResponse` -> `Group.title` -> `GroupSecretParams::decrypt_blob_with_padding` -> `GroupAttributeBlob.title` -> sanitise | CPU | 28 ms (bench), 122 ms in the sim engine path |

All numbers are Azahar guest time (about one tick per instruction, no cache model): a lower bound for the ARM11, real hardware probably 1.1-2x worse, NOT measured.
Even at 3x every CPU step stays around or under 1.3 s (presentation 407 ms), so the "run in small steps" fallback is just the split above; `present()` itself cannot be split further without forking zkgroup.

Gating (`Engine::gt_idle`): connected, the server said "queue empty" on this connection (initial sync done), clock sane, no touch for 4 s (`GT_QUIET`),
no other background job (profiles, avatars, contacts blob), empty outbox, nothing held or replaying, at least `gt_gap` (1 s) since the last step.
One group at a time. A fetch is queued when a group has never been fetched or a message announced a higher revision than the cached one.
Failures are never retried in a loop: every group is tried at most once per session; a failed credential request/verification switches the whole feature off for the session;
403/404 is stored (state 2) and retried only after a message announces a newer revision. `dl_cancel` (the user starts an attachment download) re-queues the group.

The title is attacker-controlled (any member sets it): control, bidi, zero-width characters are dropped, trimmed, at most 60 characters (`gtitle::clean_title`).

## Behaviour you should know about

* Existing groups keep `Grupo xxxx` until their NEXT text message after this build: no master key was stored before, and a backfill would need the Storage Service manifest
  (account entropy pool, which `flow.rs` deliberately does not persist). Group messages still in the server backlog fill records in as that backlog syncs.
* A rename shows up only at the next text message of the group: group-update DataMessages without text are rejected in `receive::interpret` before `note()` runs
  (every text message carries the current revision, so it self-heals). Calling `note` for them would need the `group_thread_allowed` cap to stay in force.
* The once-a-day credential `GET` goes through the synchronous `Engine::request` (like profile fetches): a slow chat server can hold one tick for up to 20 s (`REQ_TIMEOUT`), then the connection is dropped and rebuilt.
  Only the storage download is asynchronous (tested with a server that never answers); the credential request is not covered by such a test.
* A 401 from storage drops the cached credential (`gcred`), so a bad one is not reused for its 2 days. The PNI used for `receive` is the one the credential response carries, our linked `Account.pni` is the fallback.

## Sources (public only)

* Production `ServerPublicParams`: Signal-Android `app/build.gradle.kts`, `buildConfigField("String", "ZKGROUP_SERVER_PUBLIC_PARAMS", ...)` in the release block (file blob `c05596c6` of
  https://github.com/signalapp/Signal-Android/blob/main/app/build.gradle.kts, line 300 at the time; the staging value at line 510 is NOT used). The same string is in Signal-Desktop
  https://github.com/signalapp/Signal-Desktop/blob/main/config/production.json (`serverPublicParams`, blob `28a0430c`). It is copied byte for byte by a script, never typed; `gtitle::tests::production_params_parse`
  checks that it deserializes with the vendored zkgroup (libsignal v0.109.3). It is public data, but it is the trust anchor of the credential check: review it again on every libsignal bump.
* Credential request: Signal-Android `lib/libsignal-service/.../api/groupsv2/GroupsV2ApiHelper.kt` (`GET /v1/certificate/auth/group?redemptionStartSeconds=..&redemptionEndSeconds=..&v101=true`, 7 days of credentials, day-aligned start) and
  Signal-Desktop `ts/textsecure/WebAPI.preload.ts` `getGroupCredentials` (adds `zkcCredential=true`; its result type also has `pni`). The vendored zkgroup only knows the `Zkc` credential version, hence we send both flags like Desktop.
  UNVERIFIED: what exactly `v101` / `zkcCredential` select server side, and whether a client sending only `v101` (Android) gets the same credential type.
* Response JSON: `CredentialResponse { credentials: [TemporalCredential { credential: bytes (base64), redemptionTime: long }], callLinkAuthCredentials }` (Android `CredentialResponse.kt`, `TemporalCredential.kt`);
  Desktop `GroupCredentialType { credential: string, redemptionTime: number }`. We take the entry whose `redemptionTime` equals today's UTC midnight and accept `credential` as standard base64 with or without padding.
  PNI: our own `Account.pni`, else the `pni` of that response (`PNI:` prefix tolerated).
* Receive + presentation: Android `GroupsV2Api.getGroupsV2AuthorizationString` -> `receiveAuthCredentialWithPniAsServiceId(aci, pni, redemptionTime, response)` then `createAuthCredentialPresentation(random, groupSecretParams, credential)`;
  Rust: `zkgroup::auth::AuthCredentialWithPniResponse::receive` / `AuthCredentialWithPni::present` (vendor/libsignal/rust/zkgroup).
* Authorization header: `GroupsV2AuthorizationString.java`: `Credentials.basic(hex(groupSecretParams.getPublicParams().serialize()), hex(presentation.serialize()))`; Desktop `generateGroupAuth` is the same.
* Request: `PushServiceSocket.getGroupsV2Group`: `GET /v2/groups/` on `STORAGE_URL = https://storage.signal.org` (`app/build.gradle.kts`), body decoded as `GroupResponse` (`group = 1`, `group_send_endorsements_response = 2`).
  Android additionally treats a missing `X-Signal-Timestamp` response header as an error; we do not need it. 403 = not in group, 404 = group not found.
* Protos: `lib/libsignal-service/src/main/protowire/Groups.proto` (`Group.title = 2`, `Group.version = 6`, `GroupAttributeBlob.title = 1`); only these fields are declared in `tresigma-core/proto/Groups.proto`.
* Blob cipher: Android `GroupsV2Operations.decryptTitle` -> `ClientZkGroupCipher.decryptBlob` which (libsignal `java/shared/java/org/signal/libsignal/zkgroup/groups/ClientZkGroupCipher.java`)
  calls `Native.GroupSecretParams_DecryptBlobWithPadding`, i.e. `decrypt_blob_with_padding` (NOT `decrypt_blob`); its encrypt side uses `EncryptBlobWithPaddingDeterministic(..., 0)`.
  The sim server encrypts with `encrypt_blob_with_padding(.., 0)` to match; a title is `trim()`med by Android, we also sanitise.
* The `group_send_endorsements_response` is never parsed: its zkgroup code uses a rayon thread pool, and with `panic = "abort"` a failed pool spawn on the 3DS would kill the app. Our `Group.proto` simply does not declare it (prost skips unknown fields).

## Feasibility on the 3DS

* zkgroup (with libsignal-account-keys, poksho, zkcredential, rayon as dependencies) compiles for `armv6k-nintendo-3ds` unchanged: `cargo +nightly 3ds build --release --locked` passes.
  `.3dsx` size 3,461,760 -> 3,556,556 bytes (+94,796, +2.7 %) once the code is reachable (an unused dependency adds nothing under LTO, so measure only with real calls).
* Memory: the response is held whole (cap 1 MiB, typically a few KB to a few hundred KB for large groups), the ServerPublicParams are parsed once and kept (~1 KB serialized).
* TLS: `storage.signal.org` is signed by the same private Signal CA as chat/cdn (PLAN.md Phase 0b verified chat, storage and cdn with mbedtls); `net.rs::dl_open` uses the same pinned CA and no host list, so no second root and no verification bypass.

## Tests

* `gtitle::tests`: production params parse; sanitising; credential JSON; a full generated-server round trip (issue -> receive -> present -> the "server" verifies the presentation for that group -> title blob encrypted like Android -> parse); record bookkeeping.
* `sim_net` (feature `sim-primary`): the fake serves the credential over the websocket and `GET /v2/groups/` on `storage.signal.org` verifying the Basic header like the real server (real zkgroup presentation check):
  title fetched/cached/survives restart with no traffic; newer revision refetches once; 403 remembered and not retried (also after restart); credential failure not retried in a loop;
  a storage server that never answers does not stop message receiving (every tick < 1.5 s); no title work while the user touches the console.
* Azahar scenario (`--features sim-primary`): log line `bench zkgroup group title: ...` and `groups: thread 'Cena del viernes'` in `sdmc:/3ds/tresigma-sim/ui/log.txt`; `diag.txt` carries `gt="titles=.. todo=.. cred=.. ms=[recv, present, decode] <last event>"` (no ids, no titles).

## NOT verified (needs the real server)

* That the production server accepts our request exactly as built: credential query flags, `credentials[]` shape and `pni` field, the day-aligned `redemptionTime` pick, our HTTP/1.0 request with Basic auth to storage (Android/Desktop use HTTP/2 or 1.1 via OkHttp/fetch), `GroupResponse` field 1.
* That storage.signal.org answers HTTP/1.0 without chunked encoding / with `Content-Length` (the reader rejects `Transfer-Encoding: chunked`; avatars on the CDN work with the same reader, storage is untested).
* That a real credential verifies against the production params in our build (it should: same zkgroup, same params as Android).
* Real ARM11 timings (the numbers above are emulator guest time).
* Group avatar (`Group.avatarUrl`, a CDN blob encrypted with the same blob cipher) is NOT implemented; members, roles and the disappearing-messages timer are ignored.
