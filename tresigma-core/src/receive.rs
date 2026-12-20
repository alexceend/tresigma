//! Authenticated-websocket receive path: frame bytes in, (ack bytes + decoded event) out. No I/O.
//! Wire formats: docs/linking-protocol.md section 2 (LSR messagepipe.rs / cipher.rs). Unverified against the live server.
use crate::{
    proto::{envelope, web_socket_message, Content, Envelope, SyncMessage, WebSocketMessage, WebSocketRequestMessage, WebSocketResponseMessage},
    call::{self, CallState},
    store::{block_on, is_storage_error, unpad, Message, MessageDb, Storage, Store, Upsert},
    Error,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use libsignal_protocol::{
    group_decrypt, DecryptionErrorMessage, PlaintextContent, message_decrypt_prekey, message_decrypt_signal, process_sender_key_distribution_message, SenderKeyDistributionMessage, sealed_sender_decrypt_to_usmc, CiphertextMessageType, PreKeySignalMessage,
    ProtocolAddress, PublicKey, ServiceId, SignalMessage, SignalProtocolError, Timestamp,
};
use prost::Message as _;
use std::time::SystemTime;

/// Unidentified-sender trust root for PRODUCTION: server certificate id 3 in libsignal's `KNOWN_SERVER_CERTIFICATES`
/// (rust/protocol/src/sealed_sender.rs). The earlier list held the staging root (`BYhU...`, id 2) and one of unverified origin,
/// and every sealed-sender message from a real contact failed with "trust root validation failed" (seen on a real Old 3DS).
pub const TRUST_ROOTS_B64: [&str; 1] = ["BUkY0I+9+oPgDCn4+Ac6Iu813yvqkDr/ga8DzLxFxuk6"];

pub fn default_trust_roots() -> Vec<PublicKey> {
    TRUST_ROOTS_B64.iter().filter_map(|k| PublicKey::deserialize(&B64.decode(k).ok()?).ok()).collect()
}

pub struct Ctx<'a> {
    /// Our ACI, lowercase hyphenated.
    pub aci: &'a str,
    pub device_id: u32,
    pub trust_roots: &'a [PublicKey],
    pub now: SystemTime,
    /// `calls.auto_decline`: hang up on incoming offers (a RingRTC callee's `Hangup::Normal`) instead of leaving them ringing on the phone.
    pub auto_decline: bool,
    /// Re-running a frame that was held (not acked) for lack of a sender key: do not count it as another server delivery.
    pub replay: bool,
}

#[derive(Debug, PartialEq)]
pub enum Event {
    /// `PUT /api/v1/queue/empty`: the backlog is drained.
    QueueEmpty,
    /// A text message was stored in `thread` (the peer's ACI). `sender` is who sent it (== our ACI for sync transcripts).
    Text { thread: String, sender: String, sender_device: u32, message: Message, new: bool },
    /// A fresh 1:1 call offer was recorded in `from`'s thread. `reply` (if `declined`) is the unpadded Hangup `Content` to send back.
    IncomingCall { from: String, call_id: u64, ts: u64, video: bool, declined: bool, reply: Option<Vec<u8>> },
    /// A call history line in `thread` changed (missed, answered elsewhere, outgoing, stale offer).
    CallLog { thread: String, call_id: u64, state: CallState },
    /// A profile key arrived without anything to show (a data message that only carries the key).
    ProfileKey { aci: String, key: Vec<u8> },
    /// DELIVERY (`level` 1) / READ (2) receipt from `thread`'s peer for `n` of our messages there.
    Receipt { thread: String, level: u8, n: usize, ts: Vec<u64> },
    /// Our phone read messages (sync `Read`): `n` incoming records were marked read.
    ReadSync { n: usize },
    /// The phone answered our contacts request: encoded `AttachmentPointer` of the (encrypted) contacts blob.
    ContactsBlob { ptr: Vec<u8> },
    /// The conversation's disappearing-messages timer was (re)set by a timer-update message (0 = off).
    Timer { thread: String, secs: u32 },
    /// The phone's `SyncMessage.Configuration` was stored (`cfg` file): the settings it carried.
    Config { read_receipts: Option<bool>, typing: Option<bool> },
    /// The phone sent the account entropy pool (kept in the encrypted store, never in the event or the log).
    KeysSync,
    /// The phone's blocked list replaced ours (`n` accounts).
    Blocked { n: usize },
    /// Informational, acked: something about Sender Keys (a distribution message was stored, or a group message was given up on). Never content.
    SenderKey(&'static str),
    /// NOT acked: a group message whose sender key we do not have (yet). The engine keeps the frame and replays it after the next
    /// distribution message; otherwise the server redelivers it on the next connection (see `group::MAX_DEFERRALS`).
    SenderKeyHeld,
    /// NOT acked: the sealed-sender certificate looks expired by OUR clock (and the envelope carried no server time to judge by): the console's
    /// clock is most likely wrong. The server keeps the message and redelivers it, so nothing is lost while the user fixes the date.
    ClockOff,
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
    /// (account, 32-byte profile key) seen in this message: the sender's own, or ours in a sync transcript.
    pub key: Option<(String, Vec<u8>)>,
    /// A Sender Key distribution message was stored from this frame (held group messages may open now).
    pub skdm: bool,
    /// (sender ACI, E.164) from a sealed-sender certificate. Personal data: the engine stores it in the contact record and never logs it.
    pub number: Option<(String, String)>,
    /// A contact's identity key differs from the approved one (recorded before the ack; the message itself was accepted and stored).
    pub key_changed: bool,
    /// A group frame we hold for lack of a sender key: the retry request (a serialized `PlaintextContent` carrying a
    /// `DecryptionErrorMessage`) to send to the original sender's device. docs/retry-requests.md.
    pub retry: Option<Retry>,
}

pub struct Retry { pub to: String, pub device: u32, pub ts: u64, pub content: Vec<u8> }

thread_local! { static CERT_OK: std::cell::RefCell<Vec<Vec<u8>>> = const { std::cell::RefCell::new(Vec::new()) }; }

/// Cheap look at a websocket frame: (request id, envelope server guid) of a pushed message. No decryption.
pub fn peek_guid(frame: &[u8]) -> Option<(u64, String)> {
    let req = WebSocketMessage::decode(frame).ok()?.request?;
    if (req.verb.as_deref(), req.path.as_deref()) != (Some("PUT"), Some("/api/v1/message")) { return None; }
    let env = Envelope::decode(req.body.as_deref()?).ok()?;
    Some((req.id.unwrap_or(0), env.server_guid.filter(|g| !g.is_empty())?))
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

/// `+` and 6-15 digits (E.164); anything else is not worth showing.
fn valid_e164(n: &str) -> bool { n.strip_prefix('+').is_some_and(|d| (6..=15).contains(&d.len()) && d.bytes().all(|c| c.is_ascii_digit())) }

fn aci_str(s: &ServiceId) -> Option<String> {
    matches!(s, ServiceId::Aci(_)).then(|| s.service_id_string())
}

/// Marker of the "certificate expired by the local clock" failure (see `Event::ClockOff`).
const CLOCK_OFF: &str = "sender certificate expired by the local clock";

/// Decrypt one envelope. `Ok(None)` = not for us / nothing to decrypt.
fn decrypt<S: Storage, R: rand::Rng + rand::CryptoRng>(
    store: &mut Store<S>, ctx: &Ctx, env: &Envelope, rng: &mut R, orig: &mut Option<(String, u32, Vec<u8>)>,
) -> Result<Result<(String, u32, Vec<u8>, Option<String>), &'static str>, SignalProtocolError> {
    let local = ProtocolAddress::new(ctx.aci.to_string(), crate::device_id(ctx.device_id).map_err(SignalProtocolError::InvalidArgument)?);
    let content = env.content.as_deref().unwrap_or_default();
    let ty = envelope::Type::try_from(env.r#type.unwrap_or(0)).unwrap_or(envelope::Type::Unknown);
    let from_env = || -> Result<ProtocolAddress, SignalProtocolError> {
        let id = svc(&env.source_service_id, &env.source_service_id_binary).and_then(|s| aci_str(&s)).ok_or_else(|| SignalProtocolError::InvalidArgument("source".into()))?;
        let dev = crate::device_id(env.source_device_id.unwrap_or(0)).map_err(SignalProtocolError::InvalidArgument)?;
        Ok(ProtocolAddress::new(id, dev))
    };
    let mut number = None;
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
            // Like Signal-Android: judge the certificate at the SERVER's receive time when the envelope has it, so a wrong console clock (or a
            // message that waited days in the queue) cannot make a valid certificate look expired. Without it we fall back to our clock.
            let local_ms = ctx.now.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
            let (at, by_server) = match env.server_timestamp.filter(|t| *t > 0) { Some(t) => (t, true), None => (local_ms, false) };
            // The two signature checks (server certificate under the trust roots, sender certificate under the server key) cost about a
            // second on the ARM11 and a sender reuses one certificate for a day: a certificate that verified once, byte for byte under the
            // same roots, is not verified again. Only the expiry (cheap) is judged per message.
            let key: Vec<u8> = [usmc.sender()?.serialized()?.to_vec(), ctx.trust_roots.iter().flat_map(|r| r.serialize().to_vec()).collect()].concat();
            let known = CERT_OK.with(|c| c.borrow().iter().any(|k| *k == key)) && at <= usmc.sender()?.expiration()?.epoch_millis();
            if !known {
                if !usmc.sender()?.validate_with_trust_roots(ctx.trust_roots, Timestamp::from_epoch_millis(at))? {
                    if !by_server && usmc.sender()?.expiration()?.epoch_millis() <= at { return Err(SignalProtocolError::InvalidSealedSenderMessage(CLOCK_OFF.into())); }
                    return Err(SignalProtocolError::InvalidSealedSenderMessage("trust root validation failed".into()));
                }
                CERT_OK.with(|c| { let mut c = c.borrow_mut(); if c.len() >= 32 { c.remove(0); } c.push(key); });
            }
            let (uuid, dev) = (usmc.sender()?.sender_uuid()?.to_lowercase(), usmc.sender()?.sender_device_id()?);
            if uuid == ctx.aci && u32::from(dev) == ctx.device_id {
                return Err(SignalProtocolError::SealedSenderSelfSend);
            }
            number = usmc.sender()?.sender_e164()?.filter(|n| valid_e164(n)).map(String::from);
            let a = ProtocolAddress::new(uuid, dev);
            let p = match usmc.msg_type()? {
                CiphertextMessageType::Whisper => block_on(message_decrypt_signal(&SignalMessage::try_from(usmc.contents()?)?, &a, &local, &mut store.session, &mut store.identity, rng))?,
                CiphertextMessageType::PreKey => {
                    let m = PreKeySignalMessage::try_from(usmc.contents()?)?;
                    block_on(message_decrypt_prekey(&m, &a, &local, &mut store.session, &mut store.identity, &mut store.pre_key, &store.signed, &mut store.kyber, rng))?.plaintext
                }
                CiphertextMessageType::SenderKey => { *orig = Some((a.name().to_string(), u32::from(dev), usmc.contents()?.to_vec())); block_on(group_decrypt(usmc.contents()?, &mut store.sender, &a))? }
                _ => return Ok(Err("sealed sender: unsupported inner type (plaintext)")),
            };
            (a, p)
        }
        envelope::Type::ServerDeliveryReceipt => return Ok(Err("server delivery receipt")),
        envelope::Type::PlaintextContent => return Ok(Err("plaintext content (decryption error receipt)")),
        envelope::Type::Unknown => return Ok(Err("unknown envelope type")),
    };
    Ok(Ok((sender.name().to_string(), u32::from(sender.device_id()), plain, number)))
}

/// Body and the first attachment pointer (shortcut: extra attachments of a message are dropped). None = nothing to show.
fn text_and_att(d: &crate::proto::DataMessage) -> Option<(String, Option<Vec<u8>>)> {
    if let Some((emoji, att)) = crate::attach::sticker(d) { return Some((emoji, Some(att))); } // a sticker: body = its emoji
    let att = d.attachments.first().map(crate::attach::clean);
    let body = d.body.clone().unwrap_or_default();
    (!body.is_empty() || att.is_some()).then_some((body, att))
}

fn group_thread(g: &crate::proto::GroupContextV2) -> Result<String, &'static str> {
    crate::group::group_id(g.master_key.as_deref().unwrap_or_default()).map(|id| crate::group::thread_key(&id)).ok_or("group message with a bad master key")
}

/// The `Content.senderKeyDistributionMessage` of a decrypted (still padded) plaintext, if any.
fn skdm_bytes(plain: &[u8]) -> Option<Vec<u8>> {
    let end = plain.iter().rposition(|b| *b != 0).filter(|i| plain[*i] == 0x80)?;
    Content::decode(&plain[..end]).ok()?.sender_key_distribution_message
}

enum Parsed {
    Text { thread: String, outgoing: bool, body: String, ts: u64, att: Option<Vec<u8>>, pk: Option<(String, Vec<u8>)>, timer: Timer, /** group master key + revision announced by the message */ gk: Option<(Vec<u8>, u32)> },
    /// `EXPIRATION_TIMER_UPDATE`: the conversation's timer changed (no text).
    TimerUpdate { thread: String, timer: Timer },
    Key { aci: String, key: Vec<u8> },
    Receipt { thread: String, level: u8, ts: Vec<u64> },
    ReadSync { items: Vec<(String, u64)> },
    Contacts { ptr: Vec<u8> },
    Config(crate::proto::sync_message::Configuration),
    Keys(String),
    Blocked(Vec<String>),
    Offer { thread: String, id: u64, video: bool, ts: u64 },
    Hangup { thread: String, id: u64, ts: u64, ty: call::hangup::Type },
    CallSync { thread: String, id: u64, ts: u64, state: CallState },
}

fn gk_of(d: &crate::proto::DataMessage) -> Option<(Vec<u8>, u32)> { d.group_v2.as_ref().map(|g| (g.master_key.clone().unwrap_or_default(), g.revision.unwrap_or(0))) }

/// `DataMessage.expireTimer` / `expireTimerVersion`, and for our own sent transcripts the start of the countdown.
#[derive(Clone, Copy, Default, Debug, PartialEq)]
pub struct Timer { pub secs: u32, pub version: u32, pub start: Option<u64> }
fn timer_of(d: &crate::proto::DataMessage, start: Option<u64>) -> Timer { Timer { secs: d.expire_timer.unwrap_or(0), version: d.expire_timer_version.unwrap_or(0), start } }
const EXPIRATION_TIMER_UPDATE: u32 = 2;

/// Parsed `Content`, or why it is ignored.
fn interpret(ctx: &Ctx, sender: &str, sender_dev: u32, env_ts: u64, plain: Vec<u8>) -> Result<Parsed, &'static str> {
    let c = Content::decode(&*unpad(plain).map_err(|_| "bad padding")?).map_err(|_| "bad Content protobuf")?;
    if let Some(d) = c.data_message {
        let thread = match &d.group_v2 { Some(g) => group_thread(g)?, None => sender.to_string() };
        let pk = d.profile_key.clone().filter(|k| k.len() == crate::profile::KEY_LEN).map(|k| (sender.to_string(), k));
        // no text to show: a timer change, a bare profile key, or nothing we know
        if d.flags.unwrap_or(0) & EXPIRATION_TIMER_UPDATE != 0 { return Ok(Parsed::TimerUpdate { thread, timer: timer_of(&d, None) }); }
        let Some((body, att)) = text_and_att(&d) else { return pk.map(|(aci, key)| Parsed::Key { aci, key }).ok_or(if d.sticker.is_some() { "sticker invalid" } else { "data message without text" }) };
        return Ok(Parsed::Text { thread, outgoing: false, body, ts: d.timestamp.unwrap_or(env_ts), att, pk, timer: timer_of(&d, None), gk: gk_of(&d) });
    }
    if let Some(cm) = c.call_message {
        // our own account's call messages (accepted/declined elsewhere) are covered by the phone's sync CallEvent
        if sender == ctx.aci { return Err("call message from our own account"); }
        // offers are sent per device; one for another of our devices is not ours to answer
        if cm.destination_device_id.is_some_and(|d| d != 0 && d != ctx.device_id) { return Err("call message for another device"); }
        let thread = sender.to_string();
        if let Some(o) = cm.offer {
            let video = o.r#type == Some(call::offer::Type::OfferVideoCall as i32);
            return Ok(Parsed::Offer { thread, id: o.id.ok_or("offer without call id")?, video, ts: env_ts });
        }
        if let Some(h) = cm.hangup {
            let ty = call::hangup::Type::try_from(h.r#type.unwrap_or(0)).map_err(|_| "hangup with unknown type")?;
            return Ok(Parsed::Hangup { thread, id: h.id.ok_or("hangup without call id")?, ts: env_ts, ty });
        }
        return Err(if cm.busy.is_some() { "call busy" } else if cm.answer.is_some() { "call answer" } else if !cm.ice_update.is_empty() { "call ice update" } else { "unsupported call message" });
    }
    if let Some(SyncMessage { sent: Some(sent), .. }) = c.sync_message {
        // only our own account may speak sync, and never our own device
        if sender != ctx.aci || sender_dev == ctx.device_id { return Err("sync message from a non-own device"); }
        let m = sent.message.unwrap_or_default();
        // in a transcript the DataMessage.profileKey is OUR key (it is our own message)
        let pk = m.profile_key.clone().filter(|k| k.len() == crate::profile::KEY_LEN).map(|k| (ctx.aci.to_string(), k));
        let dest = match &m.group_v2 {
            Some(g) => group_thread(g)?,
            None => svc(&sent.destination_service_id, &sent.destination_service_id_binary).and_then(|s| aci_str(&s)).ok_or("sync transcript without destination ACI")?,
        };
        let ts = sent.timestamp.or(m.timestamp).unwrap_or(env_ts);
        if m.flags.unwrap_or(0) & EXPIRATION_TIMER_UPDATE != 0 { return Ok(Parsed::TimerUpdate { thread: dest, timer: timer_of(&m, None) }); }
        let Some((body, att)) = text_and_att(&m) else { return pk.map(|(aci, key)| Parsed::Key { aci, key }).ok_or("sync transcript without text") };
        // our own message: the countdown starts when the phone started it (or at the send time if it did not say)
        return Ok(Parsed::Text { thread: dest, outgoing: true, body, ts, att, pk, timer: timer_of(&m, Some(sent.expiration_start_timestamp.filter(|s| *s > 0).unwrap_or(ts))), gk: gk_of(&m) });
    }
    if let Some(SyncMessage { call_event: Some(e), .. }) = &c.sync_message {
        if sender != ctx.aci || sender_dev == ctx.device_id { return Err("sync message from a non-own device"); }
        let state = call::from_sync(e).ok_or("call event that is not a 1:1 call outcome")?;
        // conversationId: service id binary (16-byte ACI, or prefixed) per the proto comment; a string is tolerated
        let id = e.conversation_id.as_deref().ok_or("call event without conversation")?;
        let thread = svc(&std::str::from_utf8(id).ok().map(String::from), &Some(id.to_vec())).and_then(|s| aci_str(&s)).ok_or("call event for a non-ACI conversation")?;
        return Ok(Parsed::CallSync { thread, id: e.call_id.ok_or("call event without call id")?, ts: e.timestamp.unwrap_or(env_ts), state });
    }
    if let Some(r) = &c.receipt_message {
        if sender == ctx.aci { return Err("receipt from our own account"); }
        let level = match crate::proto::receipt_message::Type::try_from(r.r#type.unwrap_or(0)) { Ok(crate::proto::receipt_message::Type::Delivery) => 1, Ok(crate::proto::receipt_message::Type::Read) => 2, _ => return Err("viewed receipt") };
        return Ok(Parsed::Receipt { thread: sender.to_string(), level, ts: r.timestamp.clone() });
    }
    if let Some(sm) = &c.sync_message {
        if sender != ctx.aci || sender_dev == ctx.device_id { return Err("sync message from a non-own device"); }
        if !sm.read.is_empty() {
            let items = sm.read.iter().filter_map(|r| Some((svc(&r.sender_aci, &r.sender_aci_binary).and_then(|s| aci_str(&s))?, r.timestamp?))).collect();
            return Ok(Parsed::ReadSync { items });
        }
        if let Some(a) = sm.keys.as_ref().and_then(|k| k.account_entropy_pool.clone()).filter(|a| crate::storage_svc::valid_aep(a)) { return Ok(Parsed::Keys(a)); }
        if let Some(c) = &sm.configuration { return Ok(Parsed::Config(c.clone())); }
        if let Some(b) = &sm.blocked {
            let bin = b.acis_binary.iter().cloned().chain(b.blocked_acis.iter().filter_map(|x| x.aci_binary.clone()));
            let acis = b.acis.iter().map(|a| a.to_lowercase()).chain(bin.filter_map(|x| ServiceId::parse_from_service_id_binary(&x)).filter_map(|s| aci_str(&s))).collect();
            return Ok(Parsed::Blocked(acis));
        }
        if let Some(b) = sm.contacts.as_ref().and_then(|c| c.blob.as_ref()) { return Ok(Parsed::Contacts { ptr: b.encode_to_vec() }); }
    }
    Err(if c.sync_message.is_some() { "other sync message" } else if c.receipt_message.is_some() { "receipt" } else if c.typing_message.is_some() { "typing" } else { "unsupported content" })
}

/// Handle one binary websocket frame. Decrypts, stores the text in `db`, and returns the ack to send.
/// `Err` (storage failure) means: do NOT ack, the server will redeliver.
/// Known gap: decrypt advances ratchet state before `db.append`; if append fails the retry hits DuplicatedMessage (message lost).
/// Hence every other write after decrypt is best-effort and ordered AFTER the message is stored: only `append` (and call-log upserts,
/// whose frame carries nothing else) may fail the frame.
pub fn handle_frame<S: Storage, R: rand::Rng + rand::CryptoRng>(
    store: &mut Store<S>, db: &mut MessageDb<S>, ctx: &Ctx, rng: &mut R, frame: &[u8],
) -> Result<Handled, Error> {
    let (mut skdm, mut num) = (false, None);
    let mut h = handle_inner(store, db, ctx, rng, frame, &mut skdm, &mut num)?;
    h.skdm = skdm;
    h.number = num;
    h.key_changed = store.identity.take_changed();
    Ok(h)
}

fn handle_inner<S: Storage, R: rand::Rng + rand::CryptoRng>(
    store: &mut Store<S>, db: &mut MessageDb<S>, ctx: &Ctx, rng: &mut R, frame: &[u8], skdm: &mut bool, num: &mut Option<(String, String)>,
) -> Result<Handled, Error> {
    let m = WebSocketMessage::decode(frame).map_err(|_| Error::Protobuf)?;
    if let Some(r) = m.response.filter(|_| m.r#type == Some(web_socket_message::Type::Response as i32)) {
        return Ok(Handled { event: Event::Response { id: r.id.unwrap_or(0), status: r.status.unwrap_or(0), body: r.body.unwrap_or_default() }, response: None, key: None, skdm: false, number: None, key_changed: false, retry: None });
    }
    let req = m.request.ok_or(Error::BadMessage("websocket frame without request"))?;
    let id = req.id.unwrap_or(0);
    let done = |event| Ok(Handled { event, response: Some(ack(id, 200)), key: None, skdm: false, number: None, key_changed: false, retry: None });
    match (req.verb.as_deref(), req.path.as_deref()) {
        (Some("PUT"), Some("/api/v1/queue/empty")) => return done(Event::QueueEmpty),
        (Some("PUT"), Some("/api/v1/message")) => {}
        _ => return done(Event::Ignored("unknown request")),
    }
    let env = Envelope::decode(req.body.as_deref().unwrap_or_default()).map_err(|_| Error::Protobuf)?;
    if let Some(d) = svc(&env.destination_service_id, &env.destination_service_id_binary) {
        if aci_str(&d).as_deref() != Some(ctx.aci) { return done(Event::Ignored("not addressed to our ACI")); }
    }
    let mut orig = None;
    match decrypt(store, ctx, &env, rng, &mut orig) {
        Err(e) if is_storage_error(&e) => Err(Error::Io(e.to_string())),
        // Signal's own clients ack everything and send a retry request; we cannot send one, so a group message we have no key for
        // is NOT acked: the server keeps it and redelivers on the next connection, when the distribution message may have arrived.
        // After MAX_DEFERRALS deliveries AND MAX_DEFER_AGE_S since the first (so reconnect flaps never lose it) we ack and drop it.
        Err(SignalProtocolError::NoSenderKeyState { .. }) => {
            if ctx.replay { return Ok(Handled { event: Event::SenderKeyHeld, response: None, key: None, skdm: false, number: None, key_changed: false, retry: None }); }
            let guid: String = env.server_guid.clone().filter(|g| !g.is_empty()).unwrap_or_else(|| format!("{}-{}", env.source_service_id.as_deref().unwrap_or("x"), env.client_timestamp.unwrap_or(0)));
            let now_s = ctx.now.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs());
            let (n, age) = crate::group::defer_bump(&store.shared(), &guid, now_s).map_err(|e| Error::Io(e.to_string()))?;
            if n >= crate::group::MAX_DEFERRALS && age >= crate::group::MAX_DEFER_AGE_S { done(Event::SenderKey("no key for a group message after 3 deliveries over hours: acked and dropped")) }
            else {
                // what an official client would answer: a DecryptionErrorMessage for the original (no ratchet key: it is a sender key message)
                let retry = orig.filter(|(who, ..)| *who != ctx.aci).and_then(|(to, device, bytes)| {
                    let ts = env.client_timestamp.filter(|t| *t > 0)?;
                    let m = DecryptionErrorMessage::for_original(&bytes, CiphertextMessageType::SenderKey, Timestamp::from_epoch_millis(ts), device).ok()?;
                    Some(Retry { to, device, ts, content: PlaintextContent::from(m).serialized().to_vec() })
                });
                Ok(Handled { event: Event::SenderKeyHeld, response: None, key: None, skdm: false, number: None, key_changed: false, retry })
            }
        }
        Err(SignalProtocolError::InvalidSealedSenderMessage(m)) if m == CLOCK_OFF => Ok(Handled { event: Event::ClockOff, response: None, key: None, skdm: false, number: None, key_changed: false, retry: None }),
        Err(e) => done(Event::Undecryptable(e.to_string())),
        Ok(Err(why)) => done(Event::Ignored(why)),
        Ok(Ok((sender, dev, plain, number))) => {
            // after decrypt (the ratchet must advance) but before anything is stored, acked as usual; no receipts, no profile key, no number
            if sender != ctx.aci && store.is_blocked(&sender) { return done(Event::Ignored("blocked")); }
            if let Some(n) = number.filter(|_| sender != ctx.aci) { *num = Some((sender.clone(), n)); }
            if sender != ctx.aci {
                if let (Some(b), Ok(d)) = (skdm_bytes(&plain), crate::device_id(dev)) {
                    match SenderKeyDistributionMessage::try_from(&b[..]).and_then(|m| block_on(process_sender_key_distribution_message(&ProtocolAddress::new(sender.clone(), d), &m, &mut store.sender))) {
                        Ok(()) => *skdm = true,
                        // a failing disk must not cost the message that came with the key (ratchet state is already advanced: a
                        // redelivery would be a duplicate): go on, the key is lost and the sender has to distribute again
                        Err(e) if is_storage_error(&e) => {}
                        Err(_) => return done(Event::SenderKey("bad sender key distribution message")),
                    }
                }
            }
            match interpret(ctx, &sender, dev, env.client_timestamp.unwrap_or(0), plain) {
            Err(_) if *skdm => done(Event::SenderKey("distribution message stored")),
            Err(why) => done(Event::Ignored(why)),
            Ok(Parsed::Text { thread, outgoing, body, ts, att, pk, timer, gk }) => {
                let group = crate::group::is_group(&thread);
                let from = if group && !outgoing { crate::profile::uuid_bytes(&sender) } else { None };
                // a stranger can invent group master keys: bound the number of group threads they can make us create
                if group && !db.group_thread_allowed(&thread) { return done(Event::Ignored("too many group threads")); }
                let now = ctx.now.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
                let exp = (timer.secs > 0).then(|| (timer.secs, timer.start.map_or(0, |s| s.min(now.max(1)))));
                let message = Message { ts, outgoing, body, att, call: None, rcpt: 0, from, exp };
                let new = db.append(&thread, &message)?;
                if let (true, Some((mk, rev))) = (group, &gk) { let _ = crate::gtitle::note(&store.shared(), mk, *rev); } // best effort: the title is cosmetic
                // the message carries the conversation's timer: follow it (1:1 only; a group's timer lives in its group state). Strictly
                // AFTER the append and best-effort: the ratchet is already advanced, so a failure here must not leave the frame un-acked
                // (its redelivery would be a duplicate and the message, already stored, would only be acked as Undecryptable).
                if !group { let _ = db.apply_timer(&thread, timer.secs, timer.version); }
                done(Event::Text { thread, sender, sender_device: dev, message, new }).map(|mut h| { h.key = pk; h })
            }
            Ok(Parsed::TimerUpdate { thread, timer }) => {
                // the update is the whole content: nothing else to lose, and a redelivery would be a duplicate; ack either way
                if !crate::group::is_group(&thread) && db.apply_timer(&thread, timer.secs, timer.version).is_err() { return done(Event::Ignored("timer update not saved (disk error)")); }
                done(Event::Timer { thread, secs: timer.secs })
            }
            Ok(Parsed::Key { aci, key }) => done(Event::ProfileKey { aci: aci.clone(), key: key.clone() }).map(|mut h| { h.key = Some((aci, key)); h }),
            Ok(Parsed::Receipt { thread, level, ts }) => { let n = db.set_rcpt(&thread, &ts, true, level).unwrap_or(0); done(Event::Receipt { thread, level, n, ts }) }
            Ok(Parsed::ReadSync { items }) => {
                let mut n = 0;
                let now = ctx.now.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
                for (aci, ts) in items { n += db.set_rcpt(&aci, &[ts], false, 2).unwrap_or(0); let _ = db.start_expiry(&aci, Some(&[ts]), now); } // read on the phone: the timer runs
                done(Event::ReadSync { n })
            }
            Ok(Parsed::Contacts { ptr }) => done(Event::ContactsBlob { ptr }),
            Ok(Parsed::Keys(a)) => {
                if crate::store::put(&store.shared(), "aep", a.as_bytes()).is_err() { return done(Event::Ignored("keys sync not saved (disk error)")); }
                done(Event::KeysSync)
            }
            Ok(Parsed::Config(c)) => {
                // Acked even when the disk refuses: the ratchet already advanced, so a redelivery would only be a duplicate (setting lost either way)
                let mut ok = true;
                for (k, v) in [("readReceipts", c.read_receipts), ("typingIndicators", c.typing_indicators), ("unidentifiedDeliveryIndicators", c.unidentified_delivery_indicators), ("linkPreviews", c.link_previews)] {
                    if let Some(v) = v { ok &= store.cfg_set(k, v).is_ok(); }
                }
                if !ok { return done(Event::Ignored("config sync not saved (disk error)")); }
                done(Event::Config { read_receipts: c.read_receipts, typing: c.typing_indicators })
            }
            Ok(Parsed::Blocked(acis)) => { if store.set_blocked(&acis).is_err() { return done(Event::Ignored("blocked list not saved (disk error)")); } done(Event::Blocked { n: acis.len() }) }
            Ok(Parsed::Offer { thread, id, video, ts }) => {
                let now = ctx.now.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
                if now.saturating_sub(ts) > call::OFFER_TTL_MS {
                    let new = db.upsert_call(&thread, id, ts, CallState::Missed, Upsert::Offer)?;
                    return done(if new { Event::CallLog { thread, call_id: id, state: CallState::Missed } } else { Event::Ignored("stale call offer (duplicate)") });
                }
                let state = if ctx.auto_decline { CallState::Declined } else { CallState::Ringing };
                if !db.upsert_call(&thread, id, ts, state, Upsert::Offer)? { return done(Event::Ignored("duplicate call offer")); }
                let reply = ctx.auto_decline.then(|| call::hangup_content(id, call::hangup::Type::HangupNormal, ctx.device_id));
                done(Event::IncomingCall { from: thread, call_id: id, ts, video, declined: ctx.auto_decline, reply })
            }
            Ok(Parsed::Hangup { thread, id, ts, ty }) => {
                let state = call::after_hangup(ty);
                if db.upsert_call(&thread, id, ts, state, Upsert::Hangup)? { done(Event::CallLog { thread, call_id: id, state }) } else { done(Event::Ignored("hangup without a ringing call")) }
            }
            Ok(Parsed::CallSync { thread, id, ts, state }) => {
                if db.upsert_call(&thread, id, ts, state, Upsert::Sync)? { done(Event::CallLog { thread, call_id: id, state }) } else { done(Event::Ignored("call event already recorded")) }
            }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{attachment_pointer::AttachmentIdentifier, AttachmentPointer, DataMessage};
    fn ctx() -> Ctx<'static> { Ctx { aci: "me", device_id: 2, trust_roots: &[], now: SystemTime::now(), auto_decline: false, replay: false } }
    fn att_content(body: Option<&str>) -> Vec<u8> {
        let a = AttachmentPointer { attachment_identifier: Some(AttachmentIdentifier::CdnKey("k".into())), flags: Some(1), ..Default::default() };
        let d = DataMessage { body: body.map(Into::into), timestamp: Some(5), attachments: vec![a.clone(), a], ..Default::default() };
        crate::store::pad(Content { data_message: Some(d), ..Default::default() }.encode_to_vec())
    }
    #[test]
    fn attachment_only_message_is_kept_with_first_pointer() {
        let Parsed::Text { thread, outgoing: out, body, ts, att, .. } = interpret(&ctx(), "bob", 1, 9, att_content(None)).unwrap() else { panic!() };
        assert_eq!((thread.as_str(), out, body.as_str(), ts), ("bob", false, "", 5));
        let p = crate::attach::parse(&att.unwrap()).unwrap();
        assert_eq!((p.flags, p.attachment_identifier), (Some(1), Some(AttachmentIdentifier::CdnKey("k".into()))));
        assert!(interpret(&ctx(), "bob", 1, 9, crate::store::pad(Content { data_message: Some(DataMessage::default()), ..Default::default() }.encode_to_vec())).is_err());
    }
    #[test]
    fn sticker_message_is_kept_with_marked_pointer_and_emoji() {
        use crate::proto::data_message::Sticker;
        let data = AttachmentPointer { attachment_identifier: Some(AttachmentIdentifier::CdnKey("k".into())), content_type: Some("image/webp".into()), ..Default::default() };
        let d = DataMessage { timestamp: Some(7), sticker: Some(Sticker { emoji: Some("\u{1F600}".into()), data: Some(data), pack_id: Some(vec![1; 16]), pack_key: Some(vec![2; 32]), sticker_id: Some(3) }), ..Default::default() };
        let c = crate::store::pad(Content { data_message: Some(d), ..Default::default() }.encode_to_vec());
        let Parsed::Text { body, att, ts, .. } = interpret(&ctx(), "bob", 1, 9, c).unwrap() else { panic!() };
        assert_eq!((body.as_str(), ts), ("\u{1F600}", 7));
        assert_eq!(crate::attach::kind(&crate::attach::parse(&att.unwrap()).unwrap()), crate::attach::Kind::Sticker);
    }
    #[test]
    fn hostile_flags_and_invalid_stickers_on_the_wire() {
        // an ordinary attachment with the local sticker bit set must NOT become a sticker
        let a = AttachmentPointer { attachment_identifier: Some(AttachmentIdentifier::CdnKey("k".into())), content_type: Some("image/jpeg".into()), flags: Some(crate::attach::STICKER_FLAG | 1), ..Default::default() };
        let c = crate::store::pad(Content { data_message: Some(DataMessage { timestamp: Some(5), attachments: vec![a], ..Default::default() }), ..Default::default() }.encode_to_vec());
        let Parsed::Text { att, .. } = interpret(&ctx(), "bob", 1, 9, c).unwrap() else { panic!() };
        let p = crate::attach::parse(&att.unwrap()).unwrap();
        assert_eq!((p.flags, crate::attach::kind(&p)), (Some(1), crate::attach::Kind::Image)); // wire flags kept, local bit gone
        // a sticker missing its pack fields is ignored with its own label
        use crate::proto::data_message::Sticker;
        let data = AttachmentPointer { attachment_identifier: Some(AttachmentIdentifier::CdnKey("k".into())), ..Default::default() };
        let c = crate::store::pad(Content { data_message: Some(DataMessage { timestamp: Some(7), sticker: Some(Sticker { data: Some(data), ..Default::default() }), ..Default::default() }), ..Default::default() }.encode_to_vec());
        assert_eq!(interpret(&ctx(), "bob", 1, 9, c).err(), Some("sticker invalid"));
    }
    #[test]
    fn call_state_and_attachment_bits_are_independent() {
        use crate::call::CallState;
        let t = crate::e2e::Tmp::new("bits");
        let mut db = MessageDb::new(std::rc::Rc::new(std::cell::RefCell::new(t.fs())));
        let all = [CallState::Ringing, CallState::Missed, CallState::Declined, CallState::Answered, CallState::Outgoing, CallState::OutgoingMissed];
        let mut ts = 0;
        for (n, c) in std::iter::once(None).chain(all.iter().map(|c| Some(*c))).enumerate() {
            for att in [None, Some(vec![9u8; 5])] {
                for out in [false, true] {
                    ts += 1;
                    assert!(db.append("t", &Message { ts, outgoing: out, body: format!("b{n}"), att: att.clone(), call: c, rcpt: 0, ..Default::default() }).unwrap());
                }
            }
        }
        let v = db.load("t").unwrap();
        assert_eq!(v.len(), 28);
        let mut i = 0;
        for c in std::iter::once(None).chain(all.iter().map(|c| Some(*c))) { for att in [None, Some(vec![9u8; 5])] { for out in [false, true] {
            assert_eq!((v[i].call, &v[i].att, v[i].outgoing), (c, &att, out), "record {i}");
            i += 1;
        } } }
    }
    #[test]
    fn receipt_bits_are_independent_and_old_records_still_load() {
        use crate::call::CallState;
        let t = crate::e2e::Tmp::new("rcptbits");
        let st = std::rc::Rc::new(std::cell::RefCell::new(t.fs()));
        let mut db = MessageDb::new(st.clone());
        let mut ts = 0;
        for c in [None, Some(CallState::Missed), Some(CallState::OutgoingMissed)] { for att in [None, Some(vec![1u8])] { for out in [false, true] { for r in 0..3u8 {
            ts += 1;
            assert!(db.append("t", &Message { ts, outgoing: out, body: "b".into(), att: att.clone(), call: c, rcpt: if c.is_some() { 0 } else { r }, ..Default::default() }).unwrap());
        } } } }
        let v = db.load("t").unwrap();
        let mut i = 0;
        for c in [None, Some(CallState::Missed), Some(CallState::OutgoingMissed)] { for att in [None, Some(vec![1u8])] { for out in [false, true] { for r in 0..3u8 {
            assert_eq!((v[i].call, &v[i].att, v[i].outgoing, v[i].rcpt), (c, &att, out, if c.is_some() { 0 } else { r }), "record {i}");
            i += 1;
        } } } }
        // a record written before bits 5-6 existed (flags 0x01 = outgoing text) loads as "sent"
        let old: Vec<u8> = [&5u64.to_be_bytes()[..], &[0x01], &2u32.to_be_bytes(), b"hi"].concat();
        st.borrow_mut().write("msg/old", &old).unwrap();
        let m = db.load("old").unwrap();
        assert_eq!((m[0].outgoing, m[0].rcpt, m[0].body.as_str()), (true, 0, "hi"));
        // raising only: set_rcpt never lowers, and only touches the matching side/timestamps
        db.append("old", &Message { ts: 5, outgoing: false, body: "same ts, incoming".into(), ..Default::default() }).unwrap();
        assert_eq!(db.set_rcpt("old", &[5], true, 2).unwrap(), 1);
        assert_eq!(db.set_rcpt("old", &[5], true, 1).unwrap(), 0);
        let m = db.load("old").unwrap();
        assert_eq!((m[0].rcpt, m[1].rcpt), (2, 0));
    }
    #[test]
    fn group_data_message_and_sync_transcript_route_to_the_group_thread() {
        use crate::proto::{sync_message::Sent, GroupContextV2, SyncMessage};
        let mk = vec![3u8; 32];
        let want = crate::group::thread_key(&crate::group::group_id(&mk).unwrap());
        let gc = Some(GroupContextV2 { master_key: Some(mk.clone()), revision: Some(2) });
        let enc = |c: Content| crate::store::pad(c.encode_to_vec());
        // incoming from a member: group thread, not the sender's 1:1 thread
        let c = enc(Content { data_message: Some(DataMessage { body: Some("hi".into()), timestamp: Some(5), group_v2: gc.clone(), ..Default::default() }), ..Default::default() });
        let Parsed::Text { thread, outgoing, body, .. } = interpret(&ctx(), "bob", 1, 9, c).unwrap() else { panic!() };
        assert_eq!((thread.as_str(), outgoing, body.as_str()), (want.as_str(), false, "hi"));
        // the phone's sent-transcript: outgoing in the group thread, no destination needed
        let sent = Sent { timestamp: Some(6), message: Some(DataMessage { body: Some("yo".into()), timestamp: Some(6), group_v2: gc.clone(), ..Default::default() }), ..Default::default() };
        let c = enc(Content { sync_message: Some(SyncMessage { sent: Some(sent), ..Default::default() }), ..Default::default() });
        let Parsed::Text { thread, outgoing, body, ts, .. } = interpret(&ctx(), "me", 1, 9, c).unwrap() else { panic!() };
        assert_eq!((thread.as_str(), outgoing, body.as_str(), ts), (want.as_str(), true, "yo", 6));
        // group update without text, and a master key of the wrong size, are ignored with a reason
        let c = enc(Content { data_message: Some(DataMessage { group_v2: gc, ..Default::default() }), ..Default::default() });
        assert_eq!(interpret(&ctx(), "bob", 1, 9, c).err(), Some("data message without text"));
        let c = enc(Content { data_message: Some(DataMessage { body: Some("x".into()), group_v2: Some(GroupContextV2 { master_key: Some(vec![1; 5]), revision: None }), ..Default::default() }), ..Default::default() });
        assert_eq!(interpret(&ctx(), "bob", 1, 9, c).err(), Some("group message with a bad master key"));
    }
    #[test]
    fn keys_sync_is_read_only_from_our_own_other_device_and_validated() {
        use crate::proto::{sync_message::Keys, Content, SyncMessage};
        let enc = |a: &str| crate::store::pad(Content { sync_message: Some(SyncMessage { keys: Some(Keys { account_entropy_pool: Some(a.into()) }), ..Default::default() }), ..Default::default() }.encode_to_vec());
        let good = "k".repeat(64);
        assert!(matches!(interpret(&ctx(), "me", 1, 9, enc(&good)), Ok(Parsed::Keys(a)) if a == good));
        assert_eq!(interpret(&ctx(), "bob", 1, 9, enc(&good)).err(), Some("sync message from a non-own device"));
        assert_eq!(interpret(&ctx(), "me", 2, 9, enc(&good)).err(), Some("sync message from a non-own device"));
        assert_eq!(interpret(&ctx(), "me", 1, 9, enc("short")).err(), Some("other sync message"));
    }
    #[test]
    fn expiry_trailer_roundtrips_beside_every_flag_and_old_records_load_unchanged() {
        use crate::call::CallState;
        let t = crate::e2e::Tmp::new("expbits");
        let st = std::rc::Rc::new(std::cell::RefCell::new(t.fs()));
        let mut db = MessageDb::new(st.clone());
        let g = format!("g-{}", "cd".repeat(32));
        let (mut ts, mut want) = (1_000u64, vec![]);
        for c in [None, Some(CallState::Missed)] { for att in [None, Some(vec![7u8, 8])] { for r in 0..3u8 { for from in [None, Some([9u8; 16])] { for exp in [None, Some((60u32, 0u64)), Some((u32::MAX, u64::MAX))] {
            ts += 1;
            let m = Message { ts, outgoing: r == 1, body: format!("b{ts}"), att: att.clone(), call: c, rcpt: r, from, exp };
            assert!(db.append(&g, &m).unwrap());
            want.push(m);
        } } } } }
        // far-future / never-started timers never count as expired, so load() shows everything; load_all is the raw log
        let all = db.load_all(&g).unwrap();
        assert_eq!(all.len(), 72.min(crate::store::MAX_THREAD_MESSAGES));
        let skip = want.len() - all.len();
        for (a, b) in all.iter().zip(&want[skip..]) { assert_eq!(a, b); }
        assert_eq!(db.load(&g).unwrap().len(), all.len());
        // a record written before the trailer existed (bit 31 of len clear) loads with no expiry, also with every other trailer
        st.borrow_mut().write("msg/old", &[&5u64.to_be_bytes()[..], &[0x01], &2u32.to_be_bytes(), b"hi"].concat()).unwrap();
        assert_eq!(db.load_all("old").unwrap()[0].exp, None);
        // a truncated trailer ends the log instead of reading garbage
        let mut bad = vec![]; bad.extend_from_slice(&5u64.to_be_bytes()); bad.push(1); bad.extend_from_slice(&(2u32 | 0x8000_0000).to_be_bytes()); bad.extend_from_slice(b"hi"); bad.extend_from_slice(&[0; 5]);
        st.borrow_mut().write("msg/cut", &bad).unwrap();
        assert!(db.load_all("cut").unwrap().is_empty());
    }

    #[test]
    fn expired_messages_are_hidden_swept_and_a_thread_of_only_expired_ones_leaves_the_list() {
        let t = crate::e2e::Tmp::new("expsweep");
        let mut db = MessageDb::new(std::rc::Rc::new(std::cell::RefCell::new(t.fs())));
        let now = 2_000_000_000_000u64; // the sweep clock
        let past = 1_000u64; // started in 1970: already expired by the real clock too, so load() hides it
        db.append("a", &Message { ts: 1, body: "gone".into(), att: Some(vec![4, 2]), exp: Some((5, past)), ..Default::default() }).unwrap();
        db.append("a", &Message { ts: 2, body: "unread".into(), exp: Some((5, 0)), ..Default::default() }).unwrap();
        db.append("a", &Message { ts: 3, body: "plain".into(), ..Default::default() }).unwrap();
        db.append("b", &Message { ts: 4, body: "only".into(), exp: Some((5, past)), ..Default::default() }).unwrap();
        assert_eq!(db.load("a").unwrap().iter().map(|m| m.ts).collect::<Vec<_>>(), [2, 3], "hidden at once, before any sweep");
        assert_eq!(db.load_all("a").unwrap().len(), 3);
        assert_eq!(db.threads().unwrap().iter().map(|t| t.0.as_str()).collect::<Vec<_>>(), ["a"]);
        // redelivery of an already-expired message is still a duplicate until the sweep removes it
        assert!(!db.append("a", &Message { ts: 1, body: "gone".into(), ..Default::default() }).unwrap());
        let gone = db.sweep("a", now).unwrap();
        assert_eq!((gone.iter().map(|m| m.ts).collect::<Vec<_>>(), gone[0].att.clone()), (vec![1], Some(vec![4, 2])), "the pointer comes back so cached thumbnails can be purged");
        assert_eq!(db.sweep("a", now).unwrap().len(), 0);
        assert_eq!(db.load_all("a").unwrap().len(), 2);
        // start_expiry only touches incoming, not-yet-started records, optionally by timestamp
        assert_eq!(db.start_expiry("a", Some(&[3]), 500).unwrap(), 0);
        assert_eq!(db.start_expiry("a", None, 500).unwrap(), 1);
        assert_eq!(db.start_expiry("a", None, 600).unwrap(), 0);
        assert_eq!(db.load_all("a").unwrap()[0].exp, Some((5, 500)));
        // timers: Signal-Desktop's version rule
        assert_eq!(db.timer("a"), (0, 0));
        assert!(!db.apply_timer("a", 30, 0).unwrap(), "no version: ignored");
        assert!(db.apply_timer("a", 30, 2).unwrap());
        assert!(!db.apply_timer("a", 99, 1).unwrap(), "older version: ignored");
        assert!(db.apply_timer("a", 60, 2).unwrap(), "same version, other value: glare, follows");
        assert!(!db.apply_timer("a", 60, 2).unwrap());
        assert!(db.apply_timer("a", 0, 3).unwrap());
        assert_eq!(db.timer("a"), (0, 3));
    }

    #[test]
    fn outgoing_content_carries_timer_and_version_only_when_set() {
        use prost::Message as _;
        let text = |t| Content::decode(&*crate::send::text_content_t("x", 5, t)).unwrap().data_message.unwrap();
        let d = text((604800, 7));
        assert_eq!((d.expire_timer, d.expire_timer_version), (Some(604800), Some(7)));
        let d = text((0, 7));
        assert_eq!((d.expire_timer, d.expire_timer_version), (None, Some(7)), "timer off at version 7: the version still goes");
        let d = text((0, 0));
        assert_eq!((d.expire_timer, d.expire_timer_version), (None, None));
        let c = Content::decode(&*crate::send::sync_sent_content_t("a", "x", 5, (30, 2))).unwrap().sync_message.unwrap().sent.unwrap();
        assert_eq!((c.expiration_start_timestamp, c.message.unwrap().expire_timer), (Some(5), Some(30)));
        let c = Content::decode(&*crate::send::sync_sent_content("a", "x", 5)).unwrap().sync_message.unwrap().sent.unwrap();
        assert_eq!(c.expiration_start_timestamp, None);
        // incoming: a timer-update flag with no body is a TimerUpdate, a sent transcript's start is kept, a missing start falls back to the send time
        let enc = |c: Content| crate::store::pad(c.encode_to_vec());
        let upd = enc(Content { data_message: Some(DataMessage { flags: Some(2), expire_timer: Some(60), expire_timer_version: Some(3), ..Default::default() }), ..Default::default() });
        assert!(matches!(interpret(&ctx(), "bob", 1, 9, upd), Ok(Parsed::TimerUpdate { timer: Timer { secs: 60, version: 3, .. }, .. })));
        let sent = |start| enc(Content { sync_message: Some(SyncMessage { sent: Some(crate::proto::sync_message::Sent { destination_service_id: Some("bbbbbbbb-2222-4222-8333-555555555555".into()), timestamp: Some(8), expiration_start_timestamp: start, message: Some(DataMessage { body: Some("m".into()), expire_timer: Some(60), ..Default::default() }), ..Default::default() }), ..Default::default() }), ..Default::default() });
        let Parsed::Text { timer, .. } = interpret(&ctx(), "me", 1, 9, sent(Some(7))).unwrap() else { panic!() };
        assert_eq!(timer.start, Some(7));
        let Parsed::Text { timer, .. } = interpret(&ctx(), "me", 1, 9, sent(None)).unwrap() else { panic!() };
        assert_eq!(timer.start, Some(8));
    }
    #[test]
    fn sender_field_survives_save_load_next_to_every_other_flag() {
        let t = crate::e2e::Tmp::new("fromdb");
        let st = std::rc::Rc::new(std::cell::RefCell::new(t.fs()));
        let mut db = MessageDb::new(st.clone());
        let g = format!("g-{}", "ab".repeat(32));
        let (x, y) = (Some([1u8; 16]), Some([2u8; 16]));
        let mut ts = 0;
        for att in [None, Some(vec![1u8, 2])] { for r in 0..3u8 { for from in [None, x, y] { ts += 1; assert!(db.append(&g, &Message { ts, outgoing: false, body: "b".into(), att: att.clone(), rcpt: r, from, ..Default::default() }).unwrap()); } } }
        // same timestamp from two different members is two messages; the same member twice is a redelivery
        assert!(db.append(&g, &Message { ts: 1000, from: x, ..Default::default() }).unwrap());
        assert!(db.append(&g, &Message { ts: 1000, from: y, ..Default::default() }).unwrap());
        assert!(!db.append(&g, &Message { ts: 1000, from: y, ..Default::default() }).unwrap());
        let v = db.load(&g).unwrap();
        assert_eq!(v.len(), 20);
        let mut i = 0;
        for att in [None, Some(vec![1u8, 2])] { for r in 0..3u8 { for from in [None, x, y] { assert_eq!((&v[i].att, v[i].rcpt, v[i].from), (&att, r, from), "record {i}"); i += 1; } } }
        // a 1:1 thread's old records (no bit 7) still load with no sender
        st.borrow_mut().write("msg/old", &[&5u64.to_be_bytes()[..], &[0x01], &2u32.to_be_bytes(), b"hi"].concat()).unwrap();
        assert_eq!(db.load("old").unwrap()[0].from, None);
        assert_eq!(db.threads().unwrap().len(), 2);
    }
    #[test]
    fn message_db_keeps_pointer() {
        let t = crate::e2e::Tmp::new("attdb");
        let mut db = MessageDb::new(std::rc::Rc::new(std::cell::RefCell::new(t.fs())));
        assert!(db.append("t", &Message { ts: 1, outgoing: false, body: "".into(), att: Some(vec![1, 2, 3]), ..Default::default() }).unwrap());
        db.append("t", &Message { ts: 2, outgoing: true, body: "x".into(), ..Default::default() }).unwrap();
        let v = db.load("t").unwrap();
        assert_eq!((v[0].att.clone(), v[1].att.clone(), v[1].body.as_str()), (Some(vec![1, 2, 3]), None, "x"));
    }
}

#[cfg(test)]
mod trust_root_tests {
    #[test]
    fn production_root_parses() { assert_eq!(super::default_trust_roots().len(), super::TRUST_ROOTS_B64.len()); }
}

/// Fuzzing entry point (feature `fuzzing`, never in release): `Content` plaintext as a peer controls it, through the real interpreter.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_interpret(plain: Vec<u8>) {
    let ctx = Ctx { aci: "00000000-0000-4000-8000-000000000000", device_id: 2, trust_roots: &[], now: SystemTime::UNIX_EPOCH, auto_decline: false, replay: false };
    let _ = interpret(&ctx, "11111111-1111-4111-8111-111111111111", 1, 1, plain);
}
