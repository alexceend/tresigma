# Retry requests for group messages without a sender key

Problem: a sealed-sender group (Sender Key) message arrives before we hold the sender's key. We cannot open it, so we do not ack it
(it is redelivered on each connect). Signal clients answer this with a *retry request*; so do we now (`receive.rs`, `engine.rs::retry_flush`,
`group.rs::retry_once`, `send.rs::plaintext_body`).

## Wire shape (taken from public source reading only, NOT verified against a real phone or server)

Sources (raw GitHub, main branch, read 2026-12-19):
- Signal-Android `app/.../messages/MessageDecryptor.kt` (`buildResultForDecryptionError`): builds
  `DecryptionErrorMessage.forOriginalMessage(originalContent, originalType, envelope.clientTimestamp, protocolException.senderDevice)`;
  original type = the sealed-sender inner type (`SENDERKEY` for a group message); per-recipient cap (`decryptionErrorCounts`, LRU 100,
  `retryReceiptMaxCount`, reset after `retryReceiptMaxCountResetAge`); duplicates (`ProtocolDuplicateMessageException`) are ignored.
- Signal-Android `app/.../jobs/SendRetryReceiptJob.kt`: wraps it in `PlaintextContent`, `EnvelopeContent.plaintext(content, groupId)`,
  `sendMessage(..., urgent = false)`, sealed sender requested when the recipient allows it.
- Signal-Android `lib/libsignal-service/.../crypto/EnvelopeContent.java`: `processUnsealedSender` for plaintext content = OutgoingPushMessage
  type `PLAINTEXT_CONTENT` (8), content = base64 of `plaintextContent.serialize()` (no further padding); `processSealedSender` uses
  `UNIDENTIFIED_SENDER` with content hint IMPLICIT. `SignalServiceCipher.encrypt` picks sealed vs unsealed by whether sealed-sender access exists.
- Signal-Android `MessageContentProcessor.kt` (`handleRetryReceipt`, `handleSenderKeyRetryReceipt`): ignores it unless
  `decryptionErrorMessage.deviceId == own deviceId` and the requester has an ACI; no ratchet key => sender-key path: finds the original
  message by (requester, sent timestamp) in its message log / DB, requires its thread to be a V2 group, deletes the "sender key shared" record for the
  requester device, then re-sends the original (`ResendMessageJob`) or at least the distribution message (`SenderKeyDistributionSendJob`).
  If the original is not found it does nothing.
- libsignal `rust/protocol/src/protocol.rs` (also `vendor/libsignal`): `DecryptionErrorMessage::for_original` gives `ratchet_key = None` for SenderKey;
  `PlaintextContent::from(DecryptionErrorMessage)` = 0xC0 | Content protobuf | 0x80.

What we send: identified (not sealed) `PUT /v1/messages/{sender aci}` `{"messages":[{"type":8,"destinationDeviceId":d,"destinationRegistrationId":reg,
"content":b64(PlaintextContent)}],"timestamp":now,"online":false,"urgent":false}` to every device of the sender (like a normal send; only the device
named in the message acts, others drop it), with `original_type = SenderKey`, `original_timestamp = envelope client timestamp`,
`original_sender_device_id = USMC sender device`. `destinationRegistrationId` comes from a session with that device (bundle fetched if needed).

## Our rules
- Request only for a frame we unsealed (certificate valid), not from ourselves or a blocked sender, first delivery (not replay, not the held-guid fast path).
- Once per (sender, device, client timestamp), persisted in `skretry` (64 newest), so reconnects and restarts do not repeat it. Max 5 per run.
- Only queued to the outbox when the connection is up and the UI is not busy (`Engine::busy`); a failed send is not looped (one request, `tries`
  only counts reconnect re-queues like other raw sends).
- The held frame is still NOT acked. Reason: if the phone is offline or has pruned its log nothing arrives and acking would lose the message; the
  existing 3 deliveries + 6 h rule still drops it, and redeliveries cost no unseal (held_guids). Official clients ack. The resend arrives as a
  new envelope (new ciphertext, same timestamp); whichever of the original/resend opens first is stored, the other is a duplicate (acked, not stored twice).
  Note a fresh distribution message starts at the sender's CURRENT chain position, so the old frame may become undecryptable: the resend covers it.

## Unverified / risks
- That the real server accepts an identified `PLAINTEXT_CONTENT` (type 8) PUT with these exact fields, and that the phone acts on an unsealed one
  (Android code shows the unsealed path exists; the receive handler has no sealed-only check in the file read).
- That `destinationRegistrationId` from our own session is accepted (normal sends use it).
- Whether the phone's `retryReceipts` remote flag is on, and that its message log still holds the original.
- Sealed sender (IMPLICIT hint, needs the sender's profile-key access) is not implemented.
- Tested only against `sim_net::FakeNet` (a simulated Carla phone written from the Android description) and unit tests.
