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
  screen shows "Grupo: solo lectura" with sending, writing and voice disabled. The title is "Grupo xxxx" (first 4 hex of the id) until stage 2.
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

## Stage 3 (NOT done): sending

Needs: a sender key of ours per group (`create_sender_key_distribution_message`), SKDM 1:1 to every member device that lacks it (member list =
Stage 2), `group_encrypt` + a multi-recipient sealed-sender message (`sealed_sender_multi_recipient_encrypt`) with `GroupSendEndorsementsResponse`
(token auth `PUT /v1/messages/multi_recipient`), 409/410 handling, a sync transcript for the phone, and per-member delivery/read receipts.
