# Groups (GroupV2)

## Stage 1 (done): receive-only

* Group identity: `group::group_id(master_key)` = first 32 bytes squeezed from `Sho("Signal_ZKGroup_20200424_GroupMasterKey_GroupSecretParams_DeriveFromMasterKey", master_key)`,
  exactly `GroupSecretParams::derive_from_master_key().get_group_identifier()` (vendor/libsignal rust/zkgroup). Thread key `g-<64 hex>`.
  Test vector (master key bytes 100..131) was produced by running the vendored zkgroup itself; libsignal has no such vector in its tests.
* Sender Keys: `Store::sender` implements libsignal's `SenderKeyStore` (`sk/<aci>.<dev>.<distribution id>`, through the encrypted storage;
  record <= 192 KiB, <= 256 files, an arbitrary old one is dropped when full). `SenderKeyDistributionMessage`s found in any decrypted `Content`
  (1:1, sealed or not) are processed before the content is interpreted; sealed-sender inner type `SenderKey` goes through `group_decrypt`.
* Ack policy. Signal's clients ack every envelope and ask the sender for a retry (DecryptionErrorMessage) when a key is missing. We cannot send
  that yet, so a group message with no sender key (`NoSenderKeyState`) is NOT acked: the engine keeps the frame (<= 16) and replays it right after
  the next distribution message; if the connection drops the server redelivers it. The server's guid is counted in `skdefer`; at the 3rd delivery we
  ack and drop it (`senderkey: ... acked and dropped`) so it cannot be redelivered forever. Every other failure (bad signature, replay, corrupt) is acked.
* Messages: a `DataMessage.groupV2` goes to the group thread; the sender's ACI is stored in the record (flag bit 7 + 16 bytes after the pointer; old
  records are unchanged). The phone's sent-transcript for a group lands there as outgoing. Delivery receipts go to the member, not the group.
  Opening a group marks it read locally only (no per-member READ receipts).
* UI: list rows get a two-heads badge; incoming bubbles show the sender's name (phone name > profile name > +number > short ACI); the chat bottom
  screen had "Grupo: solo lectura" (removed in Stage 3). The title is "Grupo xxxx" (first 4 hex of the id) until stage 2.
* diag.txt: `group msg new=..`, `senderkey: <reason>` in `last=`, and `group=[stored, keys stored, held]`. Never content.
* Also: the E.164 of a sealed-sender certificate is kept encrypted in the contact record (`pc/<aci>`, flag bit 4) as the last-resort name; never logged.

## Stage 2: title DONE (docs/group-titles.md, sim-verified only); members / avatar NOT done

The production `ServerPublicParams` were later taken from Signal-Android's build config (see docs/group-titles.md); the text below is the original reasoning.

Stopped here on purpose, it cannot be verified offline:
* The production `ServerPublicParams` are NOT in the vendored libsignal (only the generic types and test params); they ship in Signal-Android's
  build config. Without them the group auth credential cannot be verified, so nothing could be tested except against our own fake.
* `GET /v2/groups/` is served by the Groups/storage service (its own host, HTTP Basic with `hex(GroupPublicParams):hex(AuthCredentialPresentation)`),
  not by the chat websocket; only `GET /v1/certificate/auth/group?redemptionStartSeconds&redemptionEndSeconds` is a chat endpoint. The response is
  a `Group` protobuf (not in our protos) whose title is `GroupSecretParams::decrypt_blob`-encrypted. zkgroup (curve25519-dalek) on a 267 MHz ARM11
  for the credential `receive` + presentation proof is unmeasured.

## Stage 3: sending by pairwise fan-out (done, sim-verified only)

Smallest sound design, protocol-valid without sender keys: the same `DataMessage{body, groupV2{masterKey, revision}}` goes as an ordinary identified 1:1 message
(`PUT /v1/messages/<aci>`, the existing 1:1 path) to every member except us; our other devices get ONE sync transcript (`Sent` with no destination, the group context identifies the chat).
* Members: `gtitle::parse_group` also decrypts `Group.members[].userId` (UuidCiphertext, `decrypt_service_id`; PNI members dropped) and `gm/<hex id>` stores revision | too-big flag | 16-byte ACIs.
  They come with the same idle-only fetch as titles (also queued at startup for groups that have a title but no member file). Until known, sending is refused ("Miembros del grupo aun no cargados") and a fetch is queued
  (`Engine::group_send_check`). The revision sent is the last one fetched.
* Cap 50 members (`gtitle::MAX_MEMBERS`): bigger groups are refused ("Grupo con mas de 50 miembros: no se puede escribir"), their list is not decrypted.
* Outbox: one `Out` for the thread; `send_group` handles 4 members per tick (each is blocking REST work) and the engine re-queues it until none is left. The local copy and the phone transcript are made once, as soon as one member accepted.
  Members that failed are retried as a separate `Out` (up to `MAX_TRIES`, no second copy, then a warning in diag); if nobody accepted, nothing is stored and the user sees "No enviado". A member whose key changed counts as failed (not sent).
* UI: keyboard and Enviar work in groups; voice notes stay 1:1 only (the SELECT / "Voz" button is dimmed in groups).
* NOT verified: anything against the real server (does Signal-Android show a message that arrives as a plain 1:1 message with groupV2 and a stale or missing sender key? that is how the protocol allows it, but untested);
  per-member delivery/read receipts for our group messages are not shown; no Sender Key / multi-recipient send, no group-membership change handling beyond the next fetch (a member added later is missed until the next revision fetch).
* Tests: `gtitle::tests` (member decrypt, cap, record), `sim_net::tests::group_text_fans_out_once_and_retries_failed_members`, `group_text_total_failure_is_reported_not_stored`.
