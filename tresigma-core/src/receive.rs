//! Authenticated-websocket receive path: frame bytes in, (ack bytes + decoded event) out. No I/O.
//! Wire formats: docs/linking-protocol.md section 2 (LSR messagepipe.rs / cipher.rs). Unverified against the live server.
use crate::{
    proto::{envelope, web_socket_message, Content, Envelope, SyncMessage, WebSocketMessage, WebSocketRequestMessage, WebSocketResponseMessage},
    store::{block_on, is_storage_error, unpad, Message, MessageDb, Storage, Store},
    Error,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use libsignal_protocol::{
    message_decrypt_prekey, message_decrypt_signal, sealed_sender_decrypt_to_usmc, CiphertextMessageType, DeviceId, PreKeySignalMessage,
    ProtocolAddress, PublicKey, ServiceId, SignalMessage, SignalProtocolError, Timestamp,
};
use prost::Message as _;
use std::time::SystemTime;

/// Hardcoded unidentified-sender trust roots (LSR configuration.rs:231-234).
pub const TRUST_ROOTS_B64: [&str; 2] = ["BbqY1DzohE4NUZoVF+L18oUPrK3kILllLEJh2UnPSsEx", "BYhU6tPjqP46KGZEzRs1OL4U39V5dlPJ/X09ha4rErkm"];

pub fn default_trust_roots() -> Vec<PublicKey> {
    TRUST_ROOTS_B64.iter().filter_map(|k| PublicKey::deserialize(&B64.decode(k).ok()?).ok()).collect()
}

pub struct Ctx<'a> {
    /// Our ACI, lowercase hyphenated.
    pub aci: &'a str,
    pub device_id: u32,
    pub trust_roots: &'a [PublicKey],
    pub now: SystemTime,
}

#[derive(Debug, PartialEq)]
pub enum Event {
    /// `PUT /api/v1/queue/empty`: the backlog is drained.
    QueueEmpty,
    /// A text message was stored in `thread` (the peer's ACI). `sender` is who sent it (== our ACI for sync transcripts).
    Text { thread: String, sender: String, sender_device: u32, message: Message, new: bool },
    /// Something we deliberately do not handle (receipts, typing, groups, ...), with the reason.
    Ignored(&'static str),
    /// Acked but not decryptable (duplicate, no session, bad MAC...). The app may send a retry request later.
    Undecryptable(String),
    /// Reply to a request we sent over the socket (keepalive, sends).
    Response { id: u64, status: u32, body: Vec<u8> },
}

pub struct Handled {
    pub event: Event,
    /// Serialized `WebSocketMessage` to send back, if any.
    pub response: Option<Vec<u8>>,
}

pub fn ack(id: u64, status: u32) -> Vec<u8> {
    WebSocketMessage {
        r#type: Some(web_socket_message::Type::Response as i32),
        response: Some(WebSocketResponseMessage { id: Some(id), status: Some(status), message: Some("OK".into()), ..Default::default() }),
        ..Default::default()
    }
    .encode_to_vec()
}

/// `GET /v1/keepalive` request frame (send every ~30 s).
pub fn keepalive(id: u64) -> Vec<u8> {
    WebSocketMessage {
        r#type: Some(web_socket_message::Type::Request as i32),
        request: Some(WebSocketRequestMessage { verb: Some("GET".into()), path: Some("/v1/keepalive".into()), id: Some(id), ..Default::default() }),
        ..Default::default()
    }
    .encode_to_vec()
}

fn svc(s: &Option<String>, b: &Option<Vec<u8>>) -> Option<ServiceId> {
    b.as_deref().and_then(ServiceId::parse_from_service_id_binary).or_else(|| s.as_deref().and_then(ServiceId::parse_from_service_id_string))
}

fn aci_str(s: &ServiceId) -> Option<String> {
    matches!(s, ServiceId::Aci(_)).then(|| s.service_id_string())
}

/// Decrypt one envelope. `Ok(None)` = not for us / nothing to decrypt.
fn decrypt<S: Storage, R: rand::Rng + rand::CryptoRng>(
    store: &mut Store<S>, ctx: &Ctx, env: &Envelope, rng: &mut R,
) -> Result<Result<(String, u32, Vec<u8>), &'static str>, SignalProtocolError> {
    let local = ProtocolAddress::new(ctx.aci.to_string(), DeviceId::new(ctx.device_id as u8).map_err(|_| SignalProtocolError::InvalidArgument("device id".into()))?);
    let content = env.content.as_deref().unwrap_or_default();
    let ty = envelope::Type::try_from(env.r#type.unwrap_or(0)).unwrap_or(envelope::Type::Unknown);
    let from_env = || -> Result<ProtocolAddress, SignalProtocolError> {
        let id = svc(&env.source_service_id, &env.source_service_id_binary).and_then(|s| aci_str(&s)).ok_or_else(|| SignalProtocolError::InvalidArgument("source".into()))?;
        let dev = DeviceId::new(env.source_device_id.unwrap_or(0) as u8).map_err(|_| SignalProtocolError::InvalidArgument("source device".into()))?;
        Ok(ProtocolAddress::new(id, dev))
    };
    let (sender, plain) = match ty {
        envelope::Type::DoubleRatchet => {
            let a = from_env()?;
            let p = block_on(message_decrypt_signal(&SignalMessage::try_from(content)?, &a, &local, &mut store.session, &mut store.identity, rng))?;
            (a, p)
        }
        envelope::Type::PrekeyMessage => {
            let a = from_env()?;
            let m = PreKeySignalMessage::try_from(content)?;
            let p = block_on(message_decrypt_prekey(&m, &a, &local, &mut store.session, &mut store.identity, &mut store.pre_key, &store.signed, &mut store.kyber, rng))?;
            (a, p.plaintext)
        }
        envelope::Type::UnidentifiedSender => {
            // Same as libsignal's sealed_sender_decrypt, but accepting several trust roots.
            let usmc = block_on(sealed_sender_decrypt_to_usmc(content, &store.identity))?;
            let ts = Timestamp::from_epoch_millis(ctx.now.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64));
            if !usmc.sender()?.validate_with_trust_roots(ctx.trust_roots, ts)? {
                return Err(SignalProtocolError::InvalidSealedSenderMessage("trust root validation failed".into()));
            }
            let (uuid, dev) = (usmc.sender()?.sender_uuid()?.to_lowercase(), usmc.sender()?.sender_device_id()?);
            if uuid == ctx.aci && u32::from(dev) == ctx.device_id {
                return Err(SignalProtocolError::SealedSenderSelfSend);
            }
            let a = ProtocolAddress::new(uuid, dev);
            let p = match usmc.msg_type()? {
                CiphertextMessageType::Whisper => block_on(message_decrypt_signal(&SignalMessage::try_from(usmc.contents()?)?, &a, &local, &mut store.session, &mut store.identity, rng))?,
                CiphertextMessageType::PreKey => {
                    let m = PreKeySignalMessage::try_from(usmc.contents()?)?;
                    block_on(message_decrypt_prekey(&m, &a, &local, &mut store.session, &mut store.identity, &mut store.pre_key, &store.signed, &mut store.kyber, rng))?.plaintext
                }
                _ => return Ok(Err("sealed sender: unsupported inner type (sender key/plaintext)")),
            };
            (a, p)
        }
        envelope::Type::ServerDeliveryReceipt => return Ok(Err("server delivery receipt")),
        envelope::Type::PlaintextContent => return Ok(Err("plaintext content (decryption error receipt)")),
        envelope::Type::Unknown => return Ok(Err("unknown envelope type")),
    };
    Ok(Ok((sender.name().to_string(), u32::from(sender.device_id()), plain)))
}

/// Body and the first attachment pointer (shortcut: extra attachments of a message are dropped). None = nothing to show.
fn text_and_att(d: &crate::proto::DataMessage) -> Option<(String, Option<Vec<u8>>)> {
    let att = d.attachments.first().map(|a| a.encode_to_vec());
    let body = d.body.clone().unwrap_or_default();
    (!body.is_empty() || att.is_some()).then_some((body, att))
}

/// Parsed `Content`: (thread, outgoing, body, timestamp), or why it is ignored.
fn interpret(ctx: &Ctx, sender: &str, sender_dev: u32, env_ts: u64, plain: Vec<u8>) -> Result<(String, bool, String, u64, Option<Vec<u8>>), &'static str> {
    let c = Content::decode(&*unpad(plain).map_err(|_| "bad padding")?).map_err(|_| "bad Content protobuf")?;
    if let Some(d) = c.data_message {
        if d.group_v2.is_some() { return Err("group message"); }
        let (body, att) = text_and_att(&d).ok_or("data message without text")?;
        return Ok((sender.to_string(), false, body, d.timestamp.unwrap_or(env_ts), att));
    }
    if let Some(SyncMessage { sent: Some(sent), .. }) = c.sync_message {
        // only our own account may speak sync, and never our own device
        if sender != ctx.aci || sender_dev == ctx.device_id { return Err("sync message from a non-own device"); }
        let m = sent.message.unwrap_or_default();
        if m.group_v2.is_some() { return Err("group sync transcript"); }
        let (body, att) = text_and_att(&m).ok_or("sync transcript without text")?;
        let dest = svc(&sent.destination_service_id, &sent.destination_service_id_binary).and_then(|s| aci_str(&s)).ok_or("sync transcript without destination ACI")?;
        return Ok((dest, true, body, sent.timestamp.or(m.timestamp).unwrap_or(env_ts), att));
    }
    Err(if c.sync_message.is_some() { "other sync message" } else if c.receipt_message.is_some() { "receipt" } else if c.typing_message.is_some() { "typing" } else { "unsupported content" })
}

/// Handle one binary websocket frame. Decrypts, stores the text in `db`, and returns the ack to send.
/// `Err` (storage failure) means: do NOT ack, the server will redeliver.
/// Known gap: decrypt advances ratchet state before `db.append`; if append fails the retry hits DuplicatedMessage (message lost).
pub fn handle_frame<S: Storage, R: rand::Rng + rand::CryptoRng>(
    store: &mut Store<S>, db: &mut MessageDb<S>, ctx: &Ctx, rng: &mut R, frame: &[u8],
) -> Result<Handled, Error> {
    let m = WebSocketMessage::decode(frame).map_err(|_| Error::Protobuf)?;
    if let Some(r) = m.response.filter(|_| m.r#type == Some(web_socket_message::Type::Response as i32)) {
        return Ok(Handled { event: Event::Response { id: r.id.unwrap_or(0), status: r.status.unwrap_or(0), body: r.body.unwrap_or_default() }, response: None });
    }
    let req = m.request.ok_or(Error::BadMessage("websocket frame without request"))?;
    let id = req.id.unwrap_or(0);
    let done = |event| Ok(Handled { event, response: Some(ack(id, 200)) });
    match (req.verb.as_deref(), req.path.as_deref()) {
        (Some("PUT"), Some("/api/v1/queue/empty")) => return done(Event::QueueEmpty),
        (Some("PUT"), Some("/api/v1/message")) => {}
        _ => return done(Event::Ignored("unknown request")),
    }
    let env = Envelope::decode(req.body.as_deref().unwrap_or_default()).map_err(|_| Error::Protobuf)?;
    if let Some(d) = svc(&env.destination_service_id, &env.destination_service_id_binary) {
        if aci_str(&d).as_deref() != Some(ctx.aci) { return done(Event::Ignored("not addressed to our ACI")); }
    }
    match decrypt(store, ctx, &env, rng) {
        Err(e) if is_storage_error(&e) => Err(Error::Io(e.to_string())),
        Err(e) => done(Event::Undecryptable(e.to_string())),
        Ok(Err(why)) => done(Event::Ignored(why)),
        Ok(Ok((sender, dev, plain))) => match interpret(ctx, &sender, dev, env.client_timestamp.unwrap_or(0), plain) {
            Err(why) => done(Event::Ignored(why)),
            Ok((thread, outgoing, body, ts, att)) => {
                let message = Message { ts, outgoing, body, att };
                let new = db.append(&thread, &message)?;
                done(Event::Text { thread, sender, sender_device: dev, message, new })
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{attachment_pointer::AttachmentIdentifier, AttachmentPointer, DataMessage};
    fn ctx() -> Ctx<'static> { Ctx { aci: "me", device_id: 2, trust_roots: &[], now: SystemTime::now() } }
    fn att_content(body: Option<&str>) -> Vec<u8> {
        let a = AttachmentPointer { attachment_identifier: Some(AttachmentIdentifier::CdnKey("k".into())), flags: Some(1), ..Default::default() };
        let d = DataMessage { body: body.map(Into::into), timestamp: Some(5), attachments: vec![a.clone(), a], ..Default::default() };
        crate::store::pad(Content { data_message: Some(d), ..Default::default() }.encode_to_vec())
    }
    #[test]
    fn attachment_only_message_is_kept_with_first_pointer() {
        let (thread, out, body, ts, att) = interpret(&ctx(), "bob", 1, 9, att_content(None)).unwrap();
        assert_eq!((thread.as_str(), out, body.as_str(), ts), ("bob", false, "", 5));
        let p = crate::attach::parse(&att.unwrap()).unwrap();
        assert_eq!((p.flags, p.attachment_identifier), (Some(1), Some(AttachmentIdentifier::CdnKey("k".into()))));
        assert!(interpret(&ctx(), "bob", 1, 9, crate::store::pad(Content { data_message: Some(DataMessage::default()), ..Default::default() }.encode_to_vec())).is_err());
    }
    #[test]
    fn message_db_keeps_pointer() {
        let t = crate::e2e::Tmp::new("attdb");
        let mut db = MessageDb::new(std::rc::Rc::new(std::cell::RefCell::new(t.fs())));
        assert!(db.append("t", &Message { ts: 1, outgoing: false, body: "".into(), att: Some(vec![1, 2, 3]) }).unwrap());
        db.append("t", &Message { ts: 2, outgoing: true, body: "x".into(), att: None }).unwrap();
        let v = db.load("t").unwrap();
        assert_eq!((v[0].att.clone(), v[1].att.clone(), v[1].body.as_str()), (Some(vec![1, 2, 3]), None, "x"));
    }
}
