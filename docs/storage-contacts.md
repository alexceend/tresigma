# Storage-service contact sync (read only)

Why: the phone never answers our contacts-sync request, and profile keys otherwise only arrive inside messages, so chats whose peer never sent a
key have no avatar/name. The phone's Storage Service holds a `ContactRecord` per contact (aci, profileKey, given/family and system names).

## Where the key comes from
* `ProvisionMessage.accountEntropyPool` (AEP, 64 chars `[0-9a-z]`) is now kept in `Account.aep` (encrypted account file, zeroized on drop) for NEW links only.
  Before this change `flow.rs` discarded it. Existing `account.json` files are never rewritten, so they have no AEP.
* For those, `SyncMessage.keys.accountEntropyPool` (field 13/3) is accepted from our own other device only (like every sync message) and stored in the
  encrypted store record `aep`; a `SyncMessage.Request{KEYS}` is added to the daily contacts request while no AEP is known. Whether the phone answers is NOT verified
  (it did not answer the contacts request). Without either source the feature is inert and the diag says `no account entropy pool`; relinking is the sure way.
* Only the derived storage key (HMAC of the SVR key, one way) is held in RAM, `Zeroizing`.

## Derivation (storage_svc.rs)
AEP -> HKDF-SHA256(no salt, info `20240801_SIGNAL_SVR_MASTER_KEY`) -> HMAC-SHA256(., `Storage Service Encryption`) = storage key (libsignal `account-keys`).
Manifest key = HMAC(storage key, `Manifest_<version>`); item key = HMAC(storage key, `Item_<base64 raw id>`), or with `ManifestRecord.recordIkm` (field 4)
HKDF(recordIkm, info `20240801_SIGNAL_STORAGE_SERVICE_ITEM_` || raw id). Blob = nonce(12) || AES-256-GCM || tag(16). Sources: Signal-Android `StorageService.proto`
(public), mautrix-signal `storageservice.go` (public); the Android `StorageKey.kt` page itself could not be fetched, so the label strings come from the Go client.

## Flow (engine `sc_step`, one bounded step per idle tick, after profiles, before group titles)
1. `GET /v1/storage/auth` on the websocket -> Basic credentials. 2. `GET /v1/storage/manifest[/version/N]` on storage.signal.org (HTTP/1.0, same reader as group titles; 204 = nothing newer).
3. Unknown contact ids (persisted set `scs`, with the last fully read version) are read in batches of 40 with `PUT /v1/storage/read`, at most 4000 per session.
4. For accounts we have a conversation with (or already a profile record for): profile key if none is known, profile name and system (address-book) name only if empty.
   A new key queues the ordinary `prof_step` fetch, which overrides the fallback name and downloads the avatar.
Gated like `gt_step` (synced, 4 s quiet, nothing else queued, UI not busy). Errors: 3 strikes then off for the session; 401/403 re-fetch credentials. A changed record gets a new id on the server, so only changes are read.

## Not verified
Everything against the real server (endpoints, HTTP/1.0 acceptance, status codes, `recordIkm` presence, 204 semantics) and whether the phone sends `Keys`. Tests use only the simulated server
(`sim_net.rs` `storage_svc_open`, encrypting with the same derivation). Contacts without a conversation are read but not stored (a conversation that starts later gets its key from its first message).
