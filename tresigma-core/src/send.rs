//! Outgoing 1:1 text (identified, not sealed-sender): content building, per-device encryption, the
//! `PUT /v1/messages/{uuid}` JSON body, and 409/410 handling as pure functions. No I/O.
//! Body shape from LSR e71e575^ (sender.rs OutgoingPushMessages, push_service MismatchedDevices/StaleDevices).
//! Unverified: production may require gRPC (docs/linking-protocol.md 0.1).
use crate::{
    proto::{sync_message::Sent, Content, DataMessage, SyncMessage},
    store::{block_on, pad, Storage, Store},
    Error,
};
use base64::{alphabet, engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig}, Engine};
use libsignal_protocol::{
    kem, message_encrypt, process_prekey_bundle, CiphertextMessage, DeviceId, IdentityKey, PreKeyBundle, PublicKey, ProtocolAddress,
    SessionStore,
};
use prost::Message as _;
use serde::{Deserialize, Serialize};
use std::time::SystemTime;

/// Encodes with padding, decodes with or without (Signal is inconsistent).
pub const B64: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent));

/// Shown instead of sending to a contact whose identity key changed and was not approved yet.
pub const KEY_CHANGED: &str = "Clave de seguridad cambiada";

pub fn put_path(dest_aci: &str) -> String { format!("/v1/messages/{dest_aci}") }
/// Prekey bundle fetch path; device 1 uses `*` like LSR (all devices).
pub fn bundle_path(dest_aci: &str, device: u32) -> String {
    if device == 1 { format!("/v2/keys/{dest_aci}/*") } else { format!("/v2/keys/{dest_aci}/{device}") }
}

/// The conversation's disappearing-messages timer as it goes on the wire: (seconds, version), (0, 0) = never set. Every message we
/// send must carry it, or the other side's disappearing chat stops working (Signal-Desktop sends `expireTimerVersion` always).
pub type Timer = (u32, u32);
fn with_timer(mut d: DataMessage, (secs, ver): Timer) -> DataMessage {
    d.expire_timer = (secs > 0).then_some(secs);
    d.expire_timer_version = (ver > 0).then_some(ver);
    d
}

/// Unpadded `Content{DataMessage{body, timestamp}}`.
pub fn text_content(body: &str, ts: u64) -> Vec<u8> { text_content_t(body, ts, (0, 0)) }
pub fn text_content_t(body: &str, ts: u64, t: Timer) -> Vec<u8> {
    Content { data_message: Some(with_timer(DataMessage { body: Some(body.into()), timestamp: Some(ts), ..Default::default() }, t)), ..Default::default() }.encode_to_vec()
}

/// Unpadded `Content{SyncMessage.Sent}` transcript for our other devices.
pub fn sync_sent_content(dest_aci: &str, body: &str, ts: u64) -> Vec<u8> { sync_sent_content_t(dest_aci, body, ts, (0, 0)) }
pub fn sync_sent_content_t(dest_aci: &str, body: &str, ts: u64, t: Timer) -> Vec<u8> {
    let sent = Sent {
        destination_service_id: Some(dest_aci.into()),
        timestamp: Some(ts),
        message: Some(with_timer(DataMessage { body: Some(body.into()), timestamp: Some(ts), ..Default::default() }, t)),
        expiration_start_timestamp: (t.0 > 0).then_some(ts),
        ..Default::default()
    };
    Content { sync_message: Some(SyncMessage { sent: Some(sent), ..Default::default() }), ..Default::default() }.encode_to_vec()
}

/// Group text as an ordinary 1:1 message carrying `GroupContextV2` (pairwise fan-out, no sender keys): `Content{DataMessage{body, groupV2}}`.
fn group_data(body: &str, ts: u64, t: Timer, mk: &[u8; 32], rev: u32) -> DataMessage {
    with_timer(DataMessage { body: Some(body.into()), timestamp: Some(ts), group_v2: Some(crate::proto::GroupContextV2 { master_key: Some(mk.to_vec()), revision: Some(rev) }), ..Default::default() }, t)
}
pub fn group_text_content_t(body: &str, ts: u64, t: Timer, mk: &[u8; 32], rev: u32) -> Vec<u8> {
    Content { data_message: Some(group_data(body, ts, t, mk, rev)), ..Default::default() }.encode_to_vec()
}
/// Transcript for our other devices: no destination, the group context identifies the conversation.
pub fn sync_sent_group_t(body: &str, ts: u64, t: Timer, mk: &[u8; 32], rev: u32) -> Vec<u8> {
    let sent = Sent { timestamp: Some(ts), message: Some(group_data(body, ts, t, mk, rev)), expiration_start_timestamp: (t.0 > 0).then_some(ts), ..Default::default() };
    Content { sync_message: Some(SyncMessage { sent: Some(sent), ..Default::default() }), ..Default::default() }.encode_to_vec()
}

/// Unpadded `Content{DataMessage{attachments:[ptr]}}` (voice note: no body).
pub fn att_content(ptr: &crate::proto::AttachmentPointer, ts: u64) -> Vec<u8> { att_content_t(ptr, ts, (0, 0)) }
pub fn att_content_t(ptr: &crate::proto::AttachmentPointer, ts: u64, t: Timer) -> Vec<u8> {
    Content { data_message: Some(with_timer(DataMessage { timestamp: Some(ts), attachments: vec![ptr.clone()], ..Default::default() }, t)), ..Default::default() }.encode_to_vec()
}
/// Transcript of `att_content` for our other devices.
pub fn sync_sent_att(dest_aci: &str, ptr: &crate::proto::AttachmentPointer, ts: u64) -> Vec<u8> { sync_sent_att_t(dest_aci, ptr, ts, (0, 0)) }
pub fn sync_sent_att_t(dest_aci: &str, ptr: &crate::proto::AttachmentPointer, ts: u64, t: Timer) -> Vec<u8> {
    let sent = Sent { destination_service_id: Some(dest_aci.into()), timestamp: Some(ts), message: Some(with_timer(DataMessage { timestamp: Some(ts), attachments: vec![ptr.clone()], ..Default::default() }, t)), expiration_start_timestamp: (t.0 > 0).then_some(ts), ..Default::default() };
    Content { sync_message: Some(SyncMessage { sent: Some(sent), ..Default::default() }), ..Default::default() }.encode_to_vec()
}

#[derive(Serialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct OutgoingMessage {
    /// 1 = CIPHERTEXT (double ratchet), 3 = PREKEY_BUNDLE (legacy REST numbering), 8 = PLAINTEXT_CONTENT (retry request).
    pub r#type: u32,
    pub destination_device_id: u32,
    pub destination_registration_id: u32,
    pub content: String,
}

#[derive(Serialize, Debug)]
pub struct OutgoingBody {
    pub messages: Vec<OutgoingMessage>,
    pub timestamp: u64,
    pub online: bool,
    pub urgent: bool,
}
impl OutgoingBody {
    pub fn to_json(&self) -> Vec<u8> { serde_json::to_vec(self).expect("plain struct") }
}

fn addr(name: &str, d: DeviceId) -> ProtocolAddress { ProtocolAddress::new(name.to_string(), d) }

/// Devices to send to: every device we hold a session for plus device 1; `skip` removes our own device for sync copies.
pub fn target_devices<S: Storage>(store: &Store<S>, dest_aci: &str, skip: Option<u32>) -> Result<Vec<DeviceId>, Error> {
    let mut v = store.sessions_for(dest_aci)?;
    let one = DeviceId::new(1).expect("1 is valid");
    if !v.contains(&one) { v.push(one); }
    v.retain(|d| Some(u32::from(*d)) != skip);
    v.sort();
    Ok(v)
}

/// Subset of `devices` with no usable session: fetch prekey bundles for these (`bundle_path`).
pub fn missing_sessions<S: Storage>(store: &Store<S>, dest_aci: &str, devices: &[DeviceId]) -> Result<Vec<DeviceId>, Error> {
    let mut out = vec![];
    for d in devices {
        let usable = block_on(store.session.load_session(&addr(dest_aci, *d)))?.and_then(|r| r.session_version().ok()).is_some();
        if !usable { out.push(*d); }
    }
    Ok(out)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyEntity { key_id: u32, public_key: String, #[serde(default)] signature: String }
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Device { device_id: u32, registration_id: u32, signed_pre_key: KeyEntity, pre_key: Option<KeyEntity>, pq_pre_key: KeyEntity }
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BundleResponse { identity_key: String, devices: Vec<Device> }

/// Parse a `GET /v2/keys/{aci}/{device|*}` 200 body into bundles (signatures are verified later by `process_prekey_bundle`).
pub fn parse_bundles(json: &[u8]) -> Result<Vec<PreKeyBundle>, Error> {
    let r: BundleResponse = serde_json::from_slice(json).map_err(|_| Error::BadMessage("prekey response"))?;
    let d = |s: &str| B64.decode(s).map_err(|_| Error::BadMessage("prekey base64"));
    let pk = |s: &str| PublicKey::deserialize(&d(s)?).map_err(|_| Error::BadKey);
    let identity = IdentityKey::decode(&d(&r.identity_key)?)?;
    r.devices.iter().map(|x| {
        let ec = x.pre_key.as_ref().map(|k| Ok::<_, Error>((k.key_id.into(), pk(&k.public_key)?))).transpose()?;
        Ok(PreKeyBundle::new(
            x.registration_id,
            DeviceId::new(u8::try_from(x.device_id).map_err(|_| Error::BadMessage("device id"))?).map_err(|_| Error::BadMessage("device id"))?,
            ec,
            x.signed_pre_key.key_id.into(),
            pk(&x.signed_pre_key.public_key)?,
            d(&x.signed_pre_key.signature)?,
            x.pq_pre_key.key_id.into(),
            kem::PublicKey::deserialize(&d(&x.pq_pre_key.public_key)?)?,
            d(&x.pq_pre_key.signature)?,
            identity,
        )?)
    }).collect()
}

/// Start sessions from fetched bundles (TOFU identity trust; an `UntrustedIdentity` error means the peer's key changed).
pub fn process_bundles<S: Storage, R: rand::Rng + rand::CryptoRng>(
    store: &mut Store<S>, rng: &mut R, local: &ProtocolAddress, dest_aci: &str, bundles: &[PreKeyBundle], now: SystemTime,
) -> Result<(), Error> {
    for b in bundles {
        // a different identity is recorded as "changed" first, so the UI can offer approval; libsignal then refuses it (Sending)
        store.identity.note_bundle_identity(dest_aci, b.identity_key()?)?;
        block_on(process_prekey_bundle(&addr(dest_aci, b.device_id()?), local, &mut store.session, &mut store.identity, b, now, rng))?;
    }
    Ok(())
}

/// Pad + encrypt `content` (from `text_content` / `sync_sent_content`) for each device, which must all have sessions.
pub fn encrypt<S: Storage, R: rand::Rng + rand::CryptoRng>(
    store: &mut Store<S>, rng: &mut R, local: &ProtocolAddress, dest_aci: &str, devices: &[DeviceId], content: &[u8], ts: u64, now: SystemTime,
) -> Result<OutgoingBody, Error> {
    let padded = pad(content.to_vec());
    let mut messages = vec![];
    for d in devices {
        let a = addr(dest_aci, *d);
        let m = block_on(message_encrypt(&padded, &a, local, &mut store.session, &mut store.identity, now, rng))?;
        let ty = match &m { CiphertextMessage::PreKeySignalMessage(_) => 3, CiphertextMessage::SignalMessage(_) => 1, _ => return Err(Error::BadMessage("unexpected ciphertext type")) };
        let reg = block_on(store.session.load_session(&a))?.ok_or(Error::BadMessage("session vanished"))?.remote_registration_id()?;
        messages.push(OutgoingMessage { r#type: ty, destination_device_id: u32::from(*d), destination_registration_id: reg, content: B64.encode(m.serialize()) });
    }
    Ok(OutgoingBody { messages, timestamp: ts, online: false, urgent: true })
}

/// Identified PUT body carrying a `PlaintextContent` (retry request) to every device in `devices` (like Signal-Android's retry receipt;
/// only the device named inside the DecryptionErrorMessage acts on it): envelope type PLAINTEXT_CONTENT = 8, not encrypted, no padding
/// (the content carries its own 0x80 boundary), `urgent=false`. A session is needed only for each device's registration id.
pub fn plaintext_body<S: Storage>(store: &Store<S>, dest_aci: &str, devices: &[DeviceId], content: &[u8], ts: u64) -> Result<OutgoingBody, Error> {
    let mut messages = vec![];
    for d in devices {
        let reg = block_on(store.session.load_session(&addr(dest_aci, *d)))?.ok_or(Error::BadMessage("session vanished"))?.remote_registration_id()?;
        messages.push(OutgoingMessage { r#type: 8, destination_device_id: u32::from(*d), destination_registration_id: reg, content: B64.encode(content) });
    }
    Ok(OutgoingBody { messages, timestamp: ts, online: false, urgent: false })
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    Sent { needs_sync: bool },
    /// 409: drop sessions for `extra`, start sessions for `missing`, re-encrypt, retry (max ~4 loops).
    Mismatched { missing: Vec<u32>, extra: Vec<u32> },
    /// 410: our sessions to these devices are stale; drop them and fetch fresh bundles.
    Stale(Vec<u32>),
    Unregistered,
    TooLarge,
    /// 428 captcha/challenge or anything else: not retryable here.
    Failed(u16),
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct Resp { needs_sync: bool, missing_devices: Vec<u32>, extra_devices: Vec<u32>, stale_devices: Vec<u32> }

pub fn parse_outcome(status: u16, body: &[u8]) -> Outcome {
    let r: Resp = serde_json::from_slice(body).unwrap_or_default();
    match status {
        200 | 204 => Outcome::Sent { needs_sync: r.needs_sync },
        409 => Outcome::Mismatched { missing: r.missing_devices, extra: r.extra_devices },
        410 => Outcome::Stale(r.stale_devices),
        404 => Outcome::Unregistered,
        413 => Outcome::TooLarge,
        s => Outcome::Failed(s),
    }
}

/// Apply a 409/410 to the store. Returns the devices that now need a bundle fetch (`missing`, plus `stale`).
pub fn apply_outcome<S: Storage>(store: &Store<S>, dest_aci: &str, o: &Outcome) -> Result<Vec<DeviceId>, Error> {
    let dev = |v: &[u32]| v.iter().filter_map(|d| DeviceId::new(u8::try_from(*d).ok()?).ok()).collect::<Vec<_>>();
    match o {
        Outcome::Mismatched { missing, extra } => {
            for d in dev(extra) { store.delete_session(&addr(dest_aci, d))?; }
            Ok(dev(missing))
        }
        Outcome::Stale(s) => {
            for d in dev(s) { store.delete_session(&addr(dest_aci, d))?; }
            Ok(dev(s))
        }
        _ => Ok(vec![]),
    }
}
