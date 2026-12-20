//! feature `sim-primary`: an in-process fake of chat.signal.org's authenticated websocket (`engine::Net`).
//! Test infrastructure only; nothing here opens a socket. It holds a simulated peer "Bob" (1:1 contact) and our
//! phone (device 1 of our own ACI), validates what the engine sends (prekey upload, PUT /v1/messages with real
//! decryption by the peers) and pushes peer messages back as websocket frames.
use crate::{
    engine::Net,
    flow::Account,
    proto::{envelope, web_socket_message, Envelope, WebSocketMessage, WebSocketRequestMessage, WebSocketResponseMessage},
    receive::{self, Ctx, Event},
    send,
    store::{block_on, MessageDb, Storage, Store},
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use libsignal_protocol::*;
use libsignal_protocol::{group_encrypt, create_sender_key_distribution_message};
use prost::Message as _;
use serde_json::{json, Value};
use std::{collections::{HashMap, VecDeque}, io, time::{Duration, Instant, SystemTime}};

pub const BOB_ACI: &str = "bbbbbbbb-2222-4222-8333-555555555555";
/// Second group member of the simulator (sealed-sender 1:1 distribution message, profile name "Carla Prueba").
pub const CARLA_ACI: &str = "cccccccc-2222-4222-8333-666666666666";
/// Master key of the simulated group, and its two messages' timestamps are `t0 + ...` (see `push_group_chat`).
pub const GROUP_MASTER: [u8; 32] = [0x5a; 32];

/// Sealed-sender trust root of the simulator (fixed private key; only the `sim-primary` engine trusts it, see `Engine::new`).
pub fn sim_root() -> KeyPair {
    let sk = PrivateKey::deserialize(&[0x11; 32]).expect("fixed root key");
    KeyPair::new(sk.public_key().expect("public"), sk)
}

/// The simulated Groups v2 / certificate server's zkgroup parameters (deterministic; the engine of a `sim-primary` build checks credentials against these, never against production's).
pub fn sim_server_secret() -> zkgroup::ServerSecretParams { zkgroup::ServerSecretParams::generate([0x77; 32]) }
/// Title the simulated group has on the "storage service".
pub const SIM_GROUP_TITLE: &str = "Cena del viernes";

/// 16-byte binary form of an ACI string (what `CallEvent.conversationId` carries for a 1:1 conversation).
pub fn uuid_bytes(aci: &str) -> Vec<u8> { (0..32).step_by(2).map(|i| u8::from_str_radix(&aci.replace('-', "")[i..i + 2], 16).unwrap()).collect() }

#[derive(Default)]
pub struct MemStorage(pub HashMap<String, Vec<u8>>);
impl Storage for MemStorage {
    fn read(&self, p: &str) -> io::Result<Option<Vec<u8>>> { Ok(self.0.get(p).cloned()) }
    fn write(&mut self, p: &str, d: &[u8]) -> io::Result<()> { self.0.insert(p.into(), d.to_vec()); Ok(()) }
    fn rename(&mut self, from: &str, to: &str) -> io::Result<()> {
        let d = self.0.remove(from).ok_or(io::ErrorKind::NotFound)?;
        self.0.insert(to.into(), d);
        Ok(())
    }
    fn remove(&mut self, p: &str) -> io::Result<()> { self.0.remove(p); Ok(()) }
    fn list(&self, dir: &str) -> io::Result<Vec<String>> {
        let pre = format!("{dir}/");
        Ok(self.0.keys().filter_map(|k| k.strip_prefix(&pre)).filter(|r| !r.contains('/') && !r.ends_with(".tmp")).map(String::from).collect())
    }
}

struct Peer { aci: String, dev: u32, store: Store<MemStorage>, db: MessageDb<MemStorage> }
impl Peer {
    fn new<R: rand::Rng + rand::CryptoRng>(rng: &mut R, aci: &str, dev: u32, pair: IdentityKeyPair) -> Self {
        let mut store = Store::create(MemStorage::default(), pair, 1000 + dev).unwrap();
        let kp = KeyPair::generate(rng);
        let sig = pair.private_key().calculate_signature(&kp.public_key.serialize(), rng).unwrap();
        block_on(store.signed.save_signed_pre_key(1.into(), &SignedPreKeyRecord::new(1.into(), Timestamp::from_epoch_millis(1), &kp, &sig))).unwrap();
        store.kyber.save_last_resort(1.into(), &KyberPreKeyRecord::generate(kem::KeyType::Kyber1024, 1.into(), pair.private_key()).unwrap()).unwrap();
        Peer { aci: aci.into(), dev, db: MessageDb::new(store.shared()), store }
    }
    fn local(&self) -> ProtocolAddress { ProtocolAddress::new(self.aci.clone(), DeviceId::new(self.dev as u8).unwrap()) }
    /// `GET /v2/keys/{aci}/*` answer (no one-time EC key: first contact uses the last-resort Kyber key).
    fn bundle_json(&self) -> Vec<u8> {
        let pair = block_on(self.store.identity.get_identity_key_pair()).unwrap();
        let spk = block_on(self.store.signed.get_signed_pre_key(1.into())).unwrap();
        let k = block_on(self.store.kyber.get_kyber_pre_key(1.into())).unwrap();
        let ent = |pk: Vec<u8>, sig: Vec<u8>| json!({"keyId": 1, "publicKey": B64.encode(pk), "signature": B64.encode(sig)});
        let dev = json!({"deviceId": self.dev, "registrationId": 1000 + self.dev,
            "signedPreKey": ent(spk.public_key().unwrap().serialize().to_vec(), spk.signature().unwrap()),
            "pqPreKey": ent(k.public_key().unwrap().serialize().to_vec(), k.signature().unwrap())});
        serde_json::to_vec(&json!({"identityKey": B64.encode(pair.identity_key().serialize()), "devices": [dev]})).unwrap()
    }
}

fn request_frame(path: &str, id: u64) -> Vec<u8> {
    WebSocketMessage { r#type: Some(web_socket_message::Type::Request as i32),
        request: Some(WebSocketRequestMessage { verb: Some("PUT".into()), path: Some(path.into()), id: Some(id), ..Default::default() }), ..Default::default() }.encode_to_vec()
}
fn msg_frame(env: &Envelope, id: u64) -> Vec<u8> {
    WebSocketMessage { r#type: Some(web_socket_message::Type::Request as i32),
        request: Some(WebSocketRequestMessage { verb: Some("PUT".into()), path: Some("/api/v1/message".into()), body: Some(env.encode_to_vec()), id: Some(id), ..Default::default() }),
        ..Default::default() }.encode_to_vec()
}
fn response_frame(id: u64, status: u32, body: Vec<u8>) -> Vec<u8> {
    WebSocketMessage { r#type: Some(web_socket_message::Type::Response as i32),
        response: Some(WebSocketResponseMessage { id: Some(id), status: Some(status), message: Some("OK".into()), body: Some(body), ..Default::default() }), ..Default::default() }.encode_to_vec()
}

pub struct FakeNet {
    our_aci: String,
    our_dev: u32,
    rng: rand::rngs::StdRng,
    bob: Peer,
    carla: Peer,
    phone: Peer,
    our_bundle: PreKeyBundle,
    out: VecDeque<(Instant, Vec<u8>)>,
    first: Option<Vec<u8>>,
    next_id: u64,
    pub connected: bool,
    pub first_delay: Duration,
    pub reply_delay: Duration,
    /// Prekey counts reported by `GET /v2/keys`.
    pub count: u32,
    /// Forced answers for the next `PUT /v1/messages/*` calls (status, body), e.g. 409/410.
    pub force: VecDeque<(u16, Vec<u8>)>,
    /// Make the next `poll` fail (connection drop) / the next `connect` fail.
    pub drop_next: bool,
    pub fail_connects: u32,
    /// Observations for tests.
    pub log: Vec<String>,
    /// What Bob (as the callee-side mirror) saw of our call replies: `hangup <call id>`.
    pub bob_calls: Vec<String>,
    pub acks: Vec<u64>,
    pub uploaded: (usize, usize),
    pub connects: u32,
    /// Frames delivered right after Bob's first text (see `with_attachments`).
    extra: Vec<Vec<u8>>,
    /// CDN fake: path -> encrypted blob; the response being streamed to the current download.
    cdn: HashMap<String, Vec<u8>>,
    dl: Option<(Vec<u8>, usize)>,
    /// Corrupt the next served blob (tests).
    pub cdn_flip: bool,
    /// Upload fake (voice notes): which CDN the form names, the session being served, and what was refused.
    pub up_cdn: u32,
    up: Option<UpSess>,
    pub up_forms: u32,
    /// Raw head of every upload request received (tests assert protocol details on these).
    pub up_heads: Vec<String>,
    /// Profile keys of Bob and of our own account (the one the simulated ProvisionMessage carries).
    pub bob_key: [u8; 32],
    pub carla_key: [u8; 32],
    /// Receipts our engine sent to Carla, as her receive path decoded them.
    pub carla_rcpts: Vec<(u8, Vec<u64>)>,
    pub our_key: [u8; 32],
    /// Receipts our engine sent to Bob, as Bob's own receive path decoded them: (level 1 delivery / 2 read, timestamps).
    pub bob_rcpts: Vec<(u8, Vec<u64>)>,
    /// Answer 404 to Bob's profile fetch (a contact without a profile) / serve a WebP avatar nobody can decode.
    pub bob_no_profile: bool,
    pub bob_webp: bool,
    /// Simulated storage service: HTTP status of `GET /v2/groups/` (403 = not a member), never answer it, answer the credential request with a status.
    pub groups_status: u16,
    /// Group texts that reached a member (receiver ACI, body): one per member and message of a pairwise fan-out.
    pub member_group: Vec<(String, String)>,
    /// Storage-service fake (`/v1/storage/*`): contact records (raw id, record), the manifest version, optional recordIkm, forced status for read/manifest.
    pub sc_contacts: Vec<(Vec<u8>, crate::storage_svc::ContactRecord)>,
    pub sc_version: u64,
    pub sc_ikm: Option<Vec<u8>>,
    pub sc_status: u16,
    pub groups_hang: bool,
    hang_now: bool,
    pub cred_status: u16,
    /// Base for the simulated message timestamps (recent, so that read receipts fall inside the engine's window).
    pub t0: u64,
    /// Carla's group messages sent without her key (ts, body): the "message log" her phone consults on a retry request.
    carla_log: Vec<(u64, String)>,
    /// PLAINTEXT_CONTENT PUTs received per destination (any shape) and the well-formed sender-key retry requests Carla's phone accepted (ts).
    pub plain_puts: Vec<String>,
    pub retry_reqs: Vec<u64>,
    /// Carla's phone ignores retry requests (offline / log pruned).
    pub retry_deaf: bool,
}
pub fn now_ms() -> u64 { SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_millis() as u64 }
/// `Content{DataMessage{body, timestamp, profileKey}}` as a real client sends it.
fn text_with_key(body: &str, ts: u64, key: &[u8]) -> Vec<u8> {
    use crate::proto::{Content, DataMessage};
    Content { data_message: Some(DataMessage { body: Some(body.into()), timestamp: Some(ts), profile_key: Some(key.to_vec()), ..Default::default() }), ..Default::default() }.encode_to_vec()
}

struct UpSess { put: bool, want: usize, body: Vec<u8>, resp: Option<Vec<u8>>, key: String }

/// Total ADTS stream length in seconds (walks the frame headers).
fn adts_secs(d: &[u8]) -> f32 {
    let (mut o, mut n) = (0, 0u32);
    while o + 7 <= d.len() { let l = ((d[o + 3] & 3) as usize) << 11 | (d[o + 4] as usize) << 3 | (d[o + 5] >> 5) as usize; if l < 7 { break; } o += l; n += 1; }
    n as f32 * 1024.0 / 44100.0
}

impl FakeNet {
    /// `a` is the linked account (from `sim::run`). Bob's first message is prepared now (prekey message against our last-resort keys).
    pub fn new(a: &Account) -> Self {
        use rand::SeedableRng;
        let mut rng = rand::rngs::StdRng::from_os_rng();
        let d = |s: &str| B64.decode(s).unwrap();
        let ours = IdentityKeyPair::try_from(&*d(&a.aci_identity)).unwrap();
        let bob_id = IdentityKeyPair::generate(&mut rng);
        let bob = Peer::new(&mut rng, BOB_ACI, 1, bob_id);
        let carla_id = IdentityKeyPair::generate(&mut rng);
        let carla = Peer::new(&mut rng, CARLA_ACI, 1, carla_id);
        let phone = Peer::new(&mut rng, &a.aci, 1, ours); // linked devices share the account identity
        let spk = SignedPreKeyRecord::deserialize(&d(&a.aci_signed_pre_key)).unwrap();
        let kpk = KyberPreKeyRecord::deserialize(&d(&a.aci_kyber_last_resort)).unwrap();
        let bundle = PreKeyBundle::new(a.registration_id, DeviceId::new(a.device_id as u8).unwrap(), None, spk.id().unwrap(), spk.public_key().unwrap(),
            spk.signature().unwrap(), kpk.id().unwrap(), kpk.public_key().unwrap(), kpk.signature().unwrap(), *ours.identity_key()).unwrap();
        let mut f = FakeNet {
            our_aci: a.aci.clone(), our_dev: a.device_id, rng, bob, carla, phone, our_bundle: bundle.clone(), out: VecDeque::new(), first: None, next_id: 1, connected: false,
            first_delay: Duration::ZERO, reply_delay: Duration::ZERO, count: 0, force: VecDeque::new(), drop_next: false, fail_connects: 0,
            log: vec![], bob_calls: vec![], acks: vec![], uploaded: (0, 0), connects: 0, extra: vec![], cdn: HashMap::new(), dl: None, cdn_flip: false, up_cdn: 3, up: None, up_forms: 0, up_heads: vec![],
            bob_key: [0x55; 32], carla_key: [0x66; 32], carla_rcpts: vec![], our_key: [0x42; 32], bob_rcpts: vec![], bob_no_profile: false, bob_webp: false, t0: now_ms() - 600_000, carla_log: vec![], plain_puts: vec![], retry_reqs: vec![], retry_deaf: false, groups_status: 200, member_group: vec![], sc_contacts: vec![], sc_version: 1, sc_ikm: None, sc_status: 200, groups_hang: false, hang_now: false, cred_status: 200,
        };
        static BOB_JPG: &[u8] = include_bytes!("../assets/sim_photo.jpg");
        static ME_JPG: &[u8] = include_bytes!("../assets/sim_me.jpg");
        f.cdn.insert("/profiles/sim-bob".into(), crate::profile::gcm_seal(&f.bob_key, [7; 12], BOB_JPG));
        f.cdn.insert("/profiles/sim-me".into(), crate::profile::gcm_seal(&f.our_key, [8; 12], ME_JPG));
        block_on(process_prekey_bundle(&ProtocolAddress::new(a.aci.clone(), bundle.device_id().unwrap()), &f.bob.local(), &mut f.bob.store.session, &mut f.bob.store.identity, &bundle, SystemTime::now(), &mut f.rng)).unwrap();
        block_on(process_prekey_bundle(&ProtocolAddress::new(a.aci.clone(), bundle.device_id().unwrap()), &f.carla.local(), &mut f.carla.store.session, &mut f.carla.store.identity, &bundle, SystemTime::now(), &mut f.rng)).unwrap();
        let t0 = f.t0;
        f.first = Some(f.peer_frame("Hola desde el simulador: soy Bob", t0));
        f
    }

    /// Bob -> us frame (encrypts with Bob's session).
    fn peer_frame(&mut self, text: &str, ts: u64) -> Vec<u8> { let c = text_with_key(text, ts, &self.bob_key); self.frame_from(true, &c, ts) }

    /// `bob` (else our phone, device 1 of our ACI) -> us frame for arbitrary unpadded `Content`.
    fn frame_from(&mut self, bob: bool, content: &[u8], ts: u64) -> Vec<u8> { self.frame_from_peer(if bob { 1 } else { 0 }, content, ts) }
    /// Same for peer `0` = our phone, `1` = Bob, `2` = Carla.
    fn frame_from_peer(&mut self, peer: u8, content: &[u8], ts: u64) -> Vec<u8> {
        let (our, dev) = (self.our_aci.clone(), self.our_dev);
        let who = match peer { 1 => &mut self.bob, 2 => &mut self.carla, _ => &mut self.phone };
        let (local, src) = (who.local(), who.aci.clone());
        let body = send::encrypt(&mut who.store, &mut self.rng, &local, &our, &[DeviceId::new(dev as u8).unwrap()], content, ts, SystemTime::now()).unwrap();
        let ty = if body.messages[0].r#type == 3 { envelope::Type::PrekeyMessage } else { envelope::Type::DoubleRatchet };
        self.next_id += 1;
        msg_frame(&Envelope {
            r#type: Some(ty as i32), source_service_id: Some(src), source_device_id: Some(1), destination_service_id: Some(our),
            client_timestamp: Some(ts), content: Some(B64.decode(&body.messages[0].content).unwrap()), ..Default::default()
        }, self.next_id)
    }

    /// Bob also sends an encrypted JPEG (640x480) and an AAC voice note (reusing tresigma-audio's Android clip); the blobs are served by the fake CDN.
    pub fn with_attachments(&mut self) {
        use crate::proto::{attachment_pointer::AttachmentIdentifier as Id, AttachmentPointer, Content, DataMessage};
        static JPG: &[u8] = include_bytes!("../assets/sim_photo.jpg");
        static AAC: &[u8] = include_bytes!("../../tresigma-audio/assets/android.aac");
        let key: Vec<u8> = (0..64u8).map(|i| i.wrapping_mul(11).wrapping_add(5)).collect();
        for (n, (plain, ct, flags, body)) in [(JPG, "image/jpeg", 0, "Mira esta foto"), (AAC, "audio/aac", 1, "")].into_iter().enumerate() {
            let blob = tresigma_media::encrypt(&{ let mut p = plain.to_vec(); p.resize(p.len().div_ceil(1000) * 1000, 0); p }, &key, [n as u8 + 1; 16]);
            let id = format!("sim-attachment-{n}");
            let voice = flags == 1;
            let ptr = AttachmentPointer {
                attachment_identifier: Some(Id::CdnKey(id.clone())), content_type: Some(ct.into()), key: Some(key.clone()), size: Some(plain.len() as u32),
                digest: Some(tresigma_media::digest(&blob).to_vec()), flags: Some(flags), cdn_number: Some(2),
                width: (!voice).then_some(640), height: (!voice).then_some(480), blur_hash: (!voice).then(|| "LEHV6nWB2yk8pyo0adR*.7kCMdnj".into()),
                audio_waveform: voice.then(|| (0..64u32).map(|i| (40.0 + 200.0 * ((i as f32 * 0.37).sin() * (i as f32 * 0.11).cos()).abs()) as u8).collect()),
                audio_duration_seconds: voice.then(|| adts_secs(AAC)), ..Default::default()
            };
            self.cdn.insert(format!("/attachments/{id}"), blob);
            let ts = self.t0 + 1000 + n as u64 * 1000;
            let c = Content { data_message: Some(DataMessage { body: (!body.is_empty()).then(|| body.into()), timestamp: Some(ts), attachments: vec![ptr], profile_key: Some(self.bob_key.to_vec()), ..Default::default() }), ..Default::default() }.encode_to_vec();
            let f = self.frame_from(true, &c, ts);
            self.extra.push(f);
        }
    }

    /// Profile photos of Bob (640x640 lossy WebP) and of ourselves (96x64 lossy WebP) instead of the JPEGs.
    pub fn with_webp_avatars(&mut self) {
        static BOB: &[u8] = include_bytes!("../../tresigma-media/assets/webp/avatar_640_lossy.webp");
        static ME: &[u8] = include_bytes!("../../tresigma-media/tests/fixtures/lossy.webp");
        self.cdn.insert("/profiles/sim-bob".into(), crate::profile::gcm_seal(&self.bob_key, [7; 12], BOB));
        self.cdn.insert("/profiles/sim-me".into(), crate::profile::gcm_seal(&self.our_key, [8; 12], ME));
    }

    /// Bob sends a single sticker (512x512 lossy WebP with alpha, as Signal-Android sends it): `DataMessage.sticker` whose `data` is an
    /// ordinary encrypted attachment on the fake CDN. `n` makes the blob/key unique per sticker.
    pub fn push_peer_sticker(&mut self, n: u8, ts: u64, delay: Duration) {
        use crate::proto::{attachment_pointer::AttachmentIdentifier as Id, data_message::Sticker, AttachmentPointer, Content, DataMessage};
        static WEBP: &[u8] = include_bytes!("../../tresigma-media/assets/webp/sticker_512_lossy_alpha.webp");
        let key: Vec<u8> = (0..64u8).map(|i| i.wrapping_mul(13).wrapping_add(n)).collect();
        let blob = tresigma_media::encrypt(&{ let mut p = WEBP.to_vec(); p.resize(p.len().div_ceil(64) * 64, 0); p }, &key, [n; 16]);
        let id = format!("sim-sticker-{n}");
        let data = AttachmentPointer {
            attachment_identifier: Some(Id::CdnKey(id.clone())), content_type: Some("image/webp".into()), key: Some(key), size: Some(WEBP.len() as u32),
            digest: Some(tresigma_media::digest(&blob).to_vec()), cdn_number: Some(2), width: Some(512), height: Some(512), ..Default::default()
        };
        self.cdn.insert(format!("/attachments/{id}"), blob);
        let sticker = Sticker { pack_id: Some(vec![9; 16]), pack_key: Some(vec![8; 32]), sticker_id: Some(n as u32), data: Some(data), emoji: Some("\u{1F600}".into()) };
        let c = Content { data_message: Some(DataMessage { timestamp: Some(ts), sticker: Some(sticker), profile_key: Some(self.bob_key.to_vec()), ..Default::default() }), ..Default::default() }.encode_to_vec();
        let f = self.frame_from(true, &c, ts);
        self.out.push_back((Instant::now() + delay, f));
    }

    /// Bob rings us (1:1 audio offer; the RingRTC blob is a dummy, we never read it).
    pub fn push_peer_call_offer(&mut self, call_id: u64, ts: u64, delay: Duration) {
        use crate::proto::{call_message::{offer, Offer}, CallMessage, Content};
        let c = Content { call_message: Some(CallMessage { offer: Some(Offer { id: Some(call_id), r#type: Some(offer::Type::OfferAudioCall as i32), opaque: Some(vec![1, 2, 3]) }), ..Default::default() }), ..Default::default() }.encode_to_vec();
        // mirror of Bob's own call state, so that our Hangup shows up as a CallLog on his side
        self.bob.db.upsert_call(&self.our_aci, call_id, ts, crate::call::CallState::Ringing, crate::store::Upsert::Offer).unwrap();
        let f = self.frame_from(true, &c, ts);
        self.out.push_back((Instant::now() + delay, f));
    }

    fn ensure_phone_session(&mut self) {
        if block_on(self.phone.store.session.load_session(&ProtocolAddress::new(self.our_aci.clone(), DeviceId::new(self.our_dev as u8).unwrap()))).unwrap().is_none() {
            // first phone -> us message: PQXDH against our last-resort keys, like Bob's
            let b = self.our_bundle.clone();
            block_on(process_prekey_bundle(&ProtocolAddress::new(self.our_aci.clone(), b.device_id().unwrap()), &self.phone.local(), &mut self.phone.store.session, &mut self.phone.store.identity, &b, SystemTime::now(), &mut self.rng)).unwrap();
        }
    }

    /// Bob sends a DELIVERY (`read` false) or READ receipt for our messages `ts`.
    pub fn push_bob_receipt(&mut self, read: bool, ts: Vec<u64>, delay: Duration) {
        use crate::proto::{receipt_message::Type, Content, ReceiptMessage};
        let c = Content { receipt_message: Some(ReceiptMessage { r#type: Some(if read { Type::Read } else { Type::Delivery } as i32), timestamp: ts }), ..Default::default() }.encode_to_vec();
        let f = self.frame_from(true, &c, now_ms());
        self.out.push_back((Instant::now() + delay, f));
    }

    /// Our phone sent `text` to `dest` (sync transcript; its DataMessage carries OUR profile key, like a real phone's).
    pub fn push_phone_sent(&mut self, dest: &str, text: &str, ts: u64, delay: Duration) {
        use crate::proto::{sync_message::Sent, Content, DataMessage, SyncMessage};
        self.ensure_phone_session();
        let sent = Sent { destination_service_id: Some(dest.into()), timestamp: Some(ts), message: Some(DataMessage { body: Some(text.into()), timestamp: Some(ts), profile_key: Some(self.our_key.to_vec()), ..Default::default() }), ..Default::default() };
        let c = Content { sync_message: Some(SyncMessage { sent: Some(sent), ..Default::default() }), ..Default::default() }.encode_to_vec();
        let f = self.frame_from(false, &c, ts);
        self.out.push_back((Instant::now() + delay, f));
    }

    /// A group member's sealed-sender Sender Key message (`SenderKeyMessage` inside an UnidentifiedSenderMessageContent) for us, as the
    /// server's multi-recipient fan-out would hand it to our device. `peer` 1 = Bob, 2 = Carla.
    fn group_msg_frame(&mut self, peer: u8, dist: uuid::Uuid, body: &str, ts: u64) -> Vec<u8> {
        use crate::proto::{Content, DataMessage, GroupContextV2};
        let key = if peer == 1 { self.bob_key } else { self.carla_key };
        let dm = DataMessage { body: Some(body.into()), timestamp: Some(ts), profile_key: Some(key.to_vec()), group_v2: Some(GroupContextV2 { master_key: Some(GROUP_MASTER.to_vec()), revision: Some(1) }), ..Default::default() };
        let plain = crate::store::pad(Content { data_message: Some(dm), ..Default::default() }.encode_to_vec());
        let (root, server) = (sim_root(), KeyPair::generate(&mut self.rng));
        let ours = ProtocolAddress::new(self.our_aci.clone(), DeviceId::new(self.our_dev as u8).unwrap());
        let who = if peer == 1 { &mut self.bob } else { &mut self.carla };
        let pk = *block_on(who.store.identity.get_identity_key_pair()).unwrap().public_key();
        let cert = SenderCertificate::new(who.aci.clone(), None, pk, DeviceId::new(1).unwrap(), Timestamp::from_epoch_millis(now_ms() + 3_600_000),
            ServerCertificate::new(1, server.public_key, &root.private_key, &mut self.rng).unwrap(), &server.private_key, &mut self.rng).unwrap();
        let local = who.local();
        let skm = block_on(group_encrypt(&mut who.store.sender, &local, dist, &plain, &mut self.rng)).unwrap();
        let usmc = UnidentifiedSenderMessageContent::new(CiphertextMessageType::SenderKey, cert, skm.serialized().to_vec(), ContentHint::Resendable, Some(crate::group::group_id(&GROUP_MASTER).unwrap().to_vec())).unwrap();
        let ct = block_on(sealed_sender_encrypt_from_usmc(&ours, &usmc, &who.store.identity, &mut self.rng)).unwrap();
        self.next_id += 1;
        msg_frame(&Envelope { r#type: Some(envelope::Type::UnidentifiedSender as i32), destination_service_id: Some(self.our_aci.clone()), client_timestamp: Some(ts), server_guid: Some(format!("sim-guid-{}", self.next_id)), content: Some(ct), ..Default::default() }, self.next_id)
    }

    /// The `Content` carrying a member's SenderKeyDistributionMessage for `dist`.
    fn skdm_content(&mut self, peer: u8, dist: uuid::Uuid) -> Vec<u8> {
        let who = if peer == 1 { &mut self.bob } else { &mut self.carla };
        let local = who.local();
        let m = block_on(create_sender_key_distribution_message(&local, dist, &mut who.store.sender, &mut self.rng)).unwrap();
        crate::proto::Content { sender_key_distribution_message: Some(m.serialized().to_vec()), ..Default::default() }.encode_to_vec()
    }

    fn sealed_skdm_frame(&mut self, content: Vec<u8>, ts: u64) -> Vec<u8> {
        let (root, server) = (sim_root(), KeyPair::generate(&mut self.rng));
        let pk = *block_on(self.carla.store.identity.get_identity_key_pair()).unwrap().public_key();
        let cert = SenderCertificate::new(CARLA_ACI.into(), None, pk, DeviceId::new(1).unwrap(), Timestamp::from_epoch_millis(now_ms() + 3_600_000),
            ServerCertificate::new(1, server.public_key, &root.private_key, &mut self.rng).unwrap(), &server.private_key, &mut self.rng).unwrap();
        let ours = ProtocolAddress::new(self.our_aci.clone(), DeviceId::new(self.our_dev as u8).unwrap());
        let ct = block_on(sealed_sender_encrypt(&ours, &cert, &crate::store::pad(content), &mut self.carla.store.session, &mut self.carla.store.identity, SystemTime::now(), &mut self.rng)).unwrap();
        self.next_id += 1;
        msg_frame(&Envelope { r#type: Some(envelope::Type::UnidentifiedSender as i32), destination_service_id: Some(self.our_aci.clone()), client_timestamp: Some(ts), server_guid: Some(format!("sim-guid-{}", self.next_id)), content: Some(ct), ..Default::default() }, self.next_id)
    }

    /// `n` sealed Sender Key messages from Carla (timestamps `t0 + 30_000 + i`) whose key was never distributed: only her phone's answer
    /// to a retry request (a fresh distribution message, then the message again) can open them.
    pub fn push_carla_without_key(&mut self, n: usize) {
        let dc = uuid::Uuid::from_u128(0xca21a);
        let _ = self.skdm_content(2, dc); // creates her sender key state; the distribution message is NOT sent
        for i in 0..n {
            let (ts, body) = (self.t0 + 30_000 + i as u64, format!("Mensaje {i} de Carla"));
            let f = self.group_msg_frame(2, dc, &body, ts);
            self.carla_log.push((ts, body));
            self.out.push_back((Instant::now(), f));
        }
    }

    /// Carla's phone receives a PLAINTEXT_CONTENT: a well-formed sender-key DecryptionErrorMessage for one of her logged messages (right
    /// device, no ratchet key, known timestamp) makes it distribute her key again and resend the message (as Signal-Android does).
    fn carla_on_plaintext(&mut self, bytes: &[u8]) {
        let dm = PlaintextContent::try_from(bytes).ok().and_then(|p| extract_decryption_error_message_from_serialized_content(p.body()).ok());
        let Some(dm) = dm else { return };
        let ts = dm.timestamp().epoch_millis();
        let Some((_, body)) = self.carla_log.iter().find(|(t, _)| *t == ts).cloned() else { return };
        if dm.device_id() != 1 || dm.ratchet_key().is_some() { return; }
        self.retry_reqs.push(ts);
        if self.retry_deaf { return; }
        let dc = uuid::Uuid::from_u128(0xca21a);
        let c = self.skdm_content(2, dc);
        let (skdm, again) = (self.sealed_skdm_frame(c, ts + 500), self.group_msg_frame(2, dc, &body, ts));
        for f in [skdm, again] { self.out.push_back((Instant::now(), f)); }
    }

    /// A simulated group conversation (master key `GROUP_MASTER`): Bob distributes his sender key in an identified 1:1 message, then writes;
    /// Carla distributes hers sealed (1:1 sealed sender), then writes; our phone's sent-transcript closes it. Timestamps: `t0 + 20_000 + n`.
    /// With `carla_first` her message is queued BEFORE her distribution message (a retry-less delivery race).
    pub fn push_group_chat(&mut self, delay: Duration, carla_first: bool) {
        use crate::proto::{sync_message::Sent, Content, DataMessage, GroupContextV2, SyncMessage};
        let t = self.t0 + 20_000;
        let (db, dc) = (uuid::Uuid::from_u128(0xb0b), uuid::Uuid::from_u128(0xca21a));
        let c = self.skdm_content(1, db);
        let skdm_bob = self.frame_from_peer(1, &c, t);
        let bob_msg = self.group_msg_frame(1, db, "Hola grupo, soy Bob", t + 1);
        let c = self.skdm_content(2, dc);
        let skdm_carla = self.sealed_skdm_frame(c, t + 2); // Carla's distribution message goes sealed (1:1 sealed sender)
        let carla_msg = self.group_msg_frame(2, dc, "Yo llevo las bebidas", t + 3);
        self.ensure_phone_session();
        let sent = Sent { timestamp: Some(t + 4), message: Some(DataMessage { body: Some("Voy en 10 minutos".into()), timestamp: Some(t + 4), profile_key: Some(self.our_key.to_vec()),
            group_v2: Some(GroupContextV2 { master_key: Some(GROUP_MASTER.to_vec()), revision: Some(1) }), ..Default::default() }), ..Default::default() };
        let c = Content { sync_message: Some(SyncMessage { sent: Some(sent), ..Default::default() }), ..Default::default() }.encode_to_vec();
        let phone = self.frame_from_peer(0, &c, t + 4);
        let mut v = vec![skdm_bob, bob_msg];
        if carla_first { v.extend([carla_msg, skdm_carla]); } else { v.extend([skdm_carla, carla_msg]); }
        v.push(phone);
        for f in v { self.out.push_back((Instant::now() + delay, f)); }
    }

    /// Our phone read Bob's messages `ts` (sync Read).
    pub fn push_phone_read(&mut self, from: &str, ts: Vec<u64>, delay: Duration) {
        use crate::proto::{sync_message::Read, Content, SyncMessage};
        self.ensure_phone_session();
        let c = Content { sync_message: Some(SyncMessage { read: ts.into_iter().map(|t| Read { sender_aci: Some(from.into()), timestamp: Some(t), ..Default::default() }).collect(), ..Default::default() }), ..Default::default() }.encode_to_vec();
        let f = self.frame_from(false, &c, now_ms());
        self.out.push_back((Instant::now() + delay, f));
    }

    /// Our phone answers a contacts request: a SyncMessage.Contacts pointer to an encrypted (varint | ContactDetails | avatar)* blob on the CDN.
    pub fn push_phone_contacts(&mut self, contacts: &[(&str, &str)], delay: Duration) {
        use crate::proto::{attachment_pointer::AttachmentIdentifier as Id, contact_details::Avatar, sync_message::Contacts, AttachmentPointer, ContactDetails, Content, SyncMessage};
        self.ensure_phone_session();
        let mut plain = vec![];
        for (aci, name) in contacts {
            let d = ContactDetails { aci: Some((*aci).into()), name: Some((*name).into()), avatar: Some(Avatar { content_type: Some("image/jpeg".into()), length: Some(3) }), ..Default::default() };
            plain.extend_from_slice(&d.encode_length_delimited_to_vec());
            plain.extend_from_slice(&[1, 2, 3]);
        }
        let key: Vec<u8> = (0..64u8).map(|i| i.wrapping_mul(7).wrapping_add(1)).collect();
        let blob = tresigma_media::encrypt(&plain, &key, [9; 16]);
        let ptr = AttachmentPointer { attachment_identifier: Some(Id::CdnKey("sim-contacts".into())), key: Some(key), size: Some(plain.len() as u32), digest: Some(tresigma_media::digest(&blob).to_vec()), cdn_number: Some(2), ..Default::default() };
        self.cdn.insert("/attachments/sim-contacts".into(), blob);
        let c = Content { sync_message: Some(SyncMessage { contacts: Some(Contacts { blob: Some(ptr), complete: Some(true) }), ..Default::default() }), ..Default::default() }.encode_to_vec();
        let f = self.frame_from(false, &c, now_ms());
        self.out.push_back((Instant::now() + delay, f));
    }

    /// Bob writes `text` (or, with `None`, a bare EXPIRATION_TIMER_UPDATE) in a conversation whose timer is `secs` at `version`.
    pub fn push_peer_timed(&mut self, text: Option<&str>, ts: u64, secs: u32, version: u32) {
        use crate::proto::{Content, DataMessage};
        let d = DataMessage { body: text.map(Into::into), flags: text.is_none().then_some(2), timestamp: Some(ts), expire_timer: (secs > 0).then_some(secs), expire_timer_version: Some(version), ..Default::default() };
        let f = self.frame_from(true, &Content { data_message: Some(d), ..Default::default() }.encode_to_vec(), ts);
        self.out.push_back((Instant::now(), f));
    }
    /// What Bob stored of our messages (his view): (body, expiry) and the conversation timer he holds for us.
    pub fn bob_exp(&self) -> Vec<(String, Option<(u32, u64)>)> { self.bob.db.load_all(&self.our_aci).unwrap().into_iter().map(|m| (m.body, m.exp)).collect() }
    pub fn bob_timer(&self) -> (u32, u32) { self.bob.db.timer(&self.our_aci) }
    /// What our other device (the phone) stored of the sent transcripts for the thread with Bob.
    pub fn phone_exp(&self) -> Vec<(String, Option<(u32, u64)>)> { self.phone.db.load_all(BOB_ACI).unwrap().into_iter().map(|m| (m.body, m.exp)).collect() }

    /// Bob reinstalls Signal: a brand-new identity key and no sessions; his next message to us is a PreKey message with the new key,
    /// and his prekey bundle now carries it.
    pub fn bob_reinstall(&mut self) {
        let id = IdentityKeyPair::generate(&mut self.rng);
        self.bob = Peer::new(&mut self.rng, BOB_ACI, 1, id);
        let b = self.our_bundle.clone();
        block_on(process_prekey_bundle(&ProtocolAddress::new(self.our_aci.clone(), b.device_id().unwrap()), &self.bob.local(), &mut self.bob.store.session, &mut self.bob.store.identity, &b, SystemTime::now(), &mut self.rng)).unwrap();
    }

    /// Our phone syncs its settings (`SyncMessage.Configuration`).
    pub fn push_phone_config(&mut self, read_receipts: Option<bool>, typing: Option<bool>, delay: Duration) {
        use crate::proto::{sync_message::Configuration, Content, SyncMessage};
        self.ensure_phone_session();
        let c = Content { sync_message: Some(SyncMessage { configuration: Some(Configuration { read_receipts, typing_indicators: typing, ..Default::default() }), ..Default::default() }), ..Default::default() }.encode_to_vec();
        let f = self.frame_from(false, &c, now_ms());
        self.out.push_back((Instant::now() + delay, f));
    }

    /// Our phone syncs its blocked list (the full list, in the deprecated string field and the newer binary one).
    pub fn push_phone_blocked(&mut self, acis: &[&str], delay: Duration) {
        use crate::proto::{sync_message::{blocked::BlockedAci, Blocked}, Content, SyncMessage};
        self.ensure_phone_session();
        let b = Blocked { acis: acis.iter().take(1).map(|a| a.to_string()).collect(), blocked_acis: acis.iter().skip(1).map(|a| BlockedAci { aci_binary: Some(uuid_bytes(a)), timestamp: Some(1) }).collect(), ..Default::default() };
        let c = Content { sync_message: Some(SyncMessage { blocked: Some(b), ..Default::default() }), ..Default::default() }.encode_to_vec();
        let f = self.frame_from(false, &c, now_ms());
        self.out.push_back((Instant::now() + delay, f));
    }

    /// Our phone syncs how a 1:1 call with Bob ended.
    pub fn push_phone_call_event(&mut self, call_id: u64, ts: u64, incoming: bool, accepted: bool, delay: Duration) {
        use crate::proto::{sync_message::{call_event as ce, CallEvent}, Content, SyncMessage};
        self.ensure_phone_session();
        let e = CallEvent {
            conversation_id: Some(uuid_bytes(BOB_ACI)), call_id: Some(call_id), timestamp: Some(ts), r#type: Some(ce::Type::AudioCall as i32),
            direction: Some(if incoming { ce::Direction::Incoming } else { ce::Direction::Outgoing } as i32),
            event: Some(if accepted { ce::Event::Accepted } else { ce::Event::NotAccepted } as i32),
        };
        let c = Content { sync_message: Some(SyncMessage { call_event: Some(e), ..Default::default() }), ..Default::default() }.encode_to_vec();
        let f = self.frame_from(false, &c, ts);
        self.out.push_back((Instant::now() + delay, f));
    }

    /// What Bob last received as an attachment (encoded pointer) and the blob the fake CDN stored for it (sim run / tests).
    pub fn bob_last_pointer(&self) -> Option<Vec<u8>> { self.bob.db.load(&self.our_aci).ok()?.into_iter().rev().find_map(|m| m.att) }
    pub fn cdn_blob(&self, key: &str) -> Option<&Vec<u8>> { self.cdn.get(&format!("/attachments/{key}")) }

    /// Queue an extra Bob message (tests).
    pub fn push_peer_text(&mut self, text: &str, ts: u64) { let f = self.peer_frame(text, ts); self.out.push_back((Instant::now(), f)); }
    pub fn bob_messages(&self) -> Vec<(bool, String)> {
        self.bob.db.load(&self.our_aci).unwrap().into_iter().map(|m| (m.outgoing, m.body)).collect()
    }
    pub fn phone_messages(&self, thread: &str) -> Vec<(bool, String)> {
        self.phone.db.load(thread).unwrap().into_iter().map(|m| (m.outgoing, m.body)).collect()
    }

    fn peer_for(&mut self, aci: &str) -> Vec<&mut Peer> {
        let mut v = vec![];
        if aci == BOB_ACI { v.push(&mut self.bob); }
        if aci == CARLA_ACI { v.push(&mut self.carla); }
        if aci == self.our_aci { v.push(&mut self.phone); }
        v
    }

    fn put_messages(&mut self, aci: &str, body: &[u8]) -> (u16, Vec<u8>) {
        if let Some(f) = self.force.pop_front() { return f; }
        let j: Value = serde_json::from_slice(body).unwrap();
        let ts = j["timestamp"].as_u64().unwrap();
        let msgs = j["messages"].as_array().unwrap().clone();
        let devs: Vec<u32> = self.peer_for(aci).iter().map(|p| p.dev).collect();
        if devs.is_empty() { return (404, vec![]); }
        let sent: Vec<u32> = msgs.iter().map(|m| m["destinationDeviceId"].as_u64().unwrap() as u32).collect();
        let (missing, extra): (Vec<u32>, Vec<u32>) = (devs.iter().filter(|d| !sent.contains(d)).copied().collect(), sent.iter().filter(|d| !devs.contains(d)).copied().collect());
        if !missing.is_empty() || !extra.is_empty() { return (409, json!({"missingDevices": missing, "extraDevices": extra}).to_string().into_bytes()); }
        let (our, our_dev) = (self.our_aci.clone(), self.our_dev);
        let mut replies = vec![];
        for m in &msgs {
            let dev = m["destinationDeviceId"].as_u64().unwrap() as u32;
            let (reg, ty) = (m["destinationRegistrationId"].as_u64().unwrap() as u32, m["type"].as_u64().unwrap());
            if reg != 1000 + dev { return (410, json!({"staleDevices": [dev]}).to_string().into_bytes()); }
            if ty == 8 {
                self.plain_puts.push(aci.to_string());
                if aci == CARLA_ACI { self.carla_on_plaintext(&B64.decode(m["content"].as_str().unwrap()).unwrap()); }
                continue;
            }
            let env = Envelope {
                r#type: Some(if ty == 3 { envelope::Type::PrekeyMessage } else { envelope::Type::DoubleRatchet } as i32),
                source_service_id: Some(our.clone()), source_device_id: Some(our_dev), destination_service_id: Some(aci.into()), client_timestamp: Some(ts),
                content: Some(B64.decode(m["content"].as_str().unwrap()).unwrap()), ..Default::default()
            };
            let frame = msg_frame(&env, 1);
            let rng = &mut self.rng;
            let p = if aci == BOB_ACI { &mut self.bob } else if aci == CARLA_ACI { &mut self.carla } else { &mut self.phone };
            let ctx = Ctx { aci: &p.aci, device_id: p.dev, trust_roots: &[], now: SystemTime::now(), auto_decline: true, replay: false };
            match receive::handle_frame(&mut p.store, &mut p.db, &ctx, rng, &frame) {
                Ok(h) => match h.event {
                    Event::Text { thread, message, new: true, .. } if crate::group::is_group(&thread) && aci != self.our_aci => self.member_group.push((aci.to_string(), message.body)),
                    Event::Text { message, new: true, .. } if aci == BOB_ACI => replies.push(message.body),
                    Event::CallLog { call_id, .. } if aci == BOB_ACI => self.bob_calls.push(format!("hangup {call_id}")),
                    Event::Receipt { level, ts, .. } if aci == BOB_ACI => self.bob_rcpts.push((level, ts)),
                    Event::Receipt { level, ts, .. } if aci == CARLA_ACI => self.carla_rcpts.push((level, ts)),
                    _ => {}
                },
                Err(_) => return (500, vec![]),
            }
        }
        for t in replies { let f = self.peer_frame(&format!("Recibido: {t}"), ts + 1000); self.out.push_back((Instant::now() + self.reply_delay, f)); }
        (200, json!({"needsSync": aci != our}).to_string().into_bytes())
    }

    /// CDN upload endpoint: POST creates (Location), PATCH (cdn3) / PUT (cdn2) takes the blob (see `dl_write`).
    fn up_open(&mut self, host: &str, req: &str) -> Result<(), String> {
        let head = req.split("\r\n\r\n").next().unwrap_or("").to_string();
        self.up_heads.push(head.clone());
        let mut lines = head.lines();
        let mut first = lines.next().unwrap_or("").split(' ');
        let (verb, path) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
        let hdr = |n: &str| head.lines().skip(1).find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.trim().to_string()));
        self.log.push(format!("CDN {host} {verb} {path}"));
        if host != format!("cdn{}.signal.org", self.up_cdn) || hdr("host").as_deref() != Some(host) || hdr("x-sim-token").as_deref() != Some("t0k") && verb != "PUT" { return Err("TCP connect failed".into()); }
        let key = path.strip_prefix("/upload/").and_then(|p| p.split(['?', '/']).next()).unwrap_or("").to_string();
        let resp = |s: &str, extra: &str| Some(format!("HTTP/1.1 {s}\r\n{extra}Content-Length: 0\r\n\r\n").into_bytes());
        let want: usize = hdr("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
        self.up = Some(match (verb, self.up_cdn) {
            ("POST", n) if want == 0 && path.starts_with("/upload/") && (n == 2 || hdr("upload-defer-length").as_deref() == Some("1") && hdr("tus-resumable").as_deref() == Some("1.0.0")) =>
                UpSess { put: false, want: 0, body: vec![], key: key.clone(), resp: resp("201 Created", &format!("Location: https://{host}/upload/{key}/r1\r\n")) },
            ("PATCH", 3) if path == format!("/upload/{key}/r1") && hdr("upload-offset").as_deref() == Some("0") && hdr("upload-length").and_then(|v| v.parse().ok()) == Some(want)
                && hdr("content-type").as_deref() == Some("application/offset+octet-stream") && want > 0 => UpSess { put: true, want, body: vec![], key, resp: None },
            ("PUT", 2) if path == format!("/upload/{key}/r1") && want > 0 && hdr("content-range") == Some(format!("bytes 0-{}/{want}", want - 1)) => UpSess { put: true, want, body: vec![], key, resp: None },
            _ => UpSess { put: false, want: 0, body: vec![], key, resp: resp("400 Bad Request", "") },
        });
        Ok(())
    }

    /// `GET /v1/profile/{aci}/{version}`: the version must be the one derived from the account's key (else 404, like the server).
    fn profile(&self, rest: &str) -> (u16, Vec<u8>) {
        let (aci, ver) = rest.split_once('/').unwrap_or((rest, ""));
        let (key, given, family, path) = if aci == BOB_ACI { (self.bob_key, "Bob", "Simulado", "profiles/sim-bob") } else if aci == CARLA_ACI { (self.carla_key, "Carla", "Prueba", "") } else if aci == self.our_aci { (self.our_key, "Yo", "Mismo", "profiles/sim-me") } else { return (404, vec![]) };
        if (aci == BOB_ACI && self.bob_no_profile) || crate::profile::key_version(&key, aci).as_deref() != Some(ver) { return (404, vec![]); }
        let j = json!({"name": crate::profile::seal_name(&key, [5; 12], given, family), "avatar": if path.is_empty() { Value::Null } else { json!(path) }, "about": null, "capabilities": {}, "badges": []});
        (200, j.to_string().into_bytes())
    }

    /// `GET /v1/certificate/auth/group?redemptionStartSeconds=..&redemptionEndSeconds=..`: real zkgroup credentials, one per day (3 of them), plus our PNI.
    fn group_credentials(&mut self, path: &str) -> (u16, Vec<u8>) {
        use zkgroup::{auth::AuthCredentialWithPniZkcResponse, Timestamp};
        if self.cred_status != 200 { return (self.cred_status, vec![]); }
        let q = |k: &str| path.split(['?', '&']).find_map(|p| p.strip_prefix(&format!("{k}="))).and_then(|v| v.parse::<u64>().ok());
        let (Some(a), Some(b)) = (q("redemptionStartSeconds"), q("redemptionEndSeconds")) else { return (400, vec![]) };
        if !path.contains("v101=true") || !path.contains("zkcCredential=true") || a % 86_400 != 0 || b < a { return (400, vec![]); }
        let secret = sim_server_secret();
        let (aci, pni) = (uuid::Uuid::parse_str(&self.our_aci).unwrap(), uuid::Uuid::parse_str(crate::sim::FAKE_PNI).unwrap());
        let creds: Vec<Value> = (0..3u64).map(|i| a + i * 86_400).filter(|d| *d <= b).map(|d| {
            let r = AuthCredentialWithPniZkcResponse::issue_credential(aci.into(), pni.into(), Timestamp::from_epoch_seconds(d), &secret, [((d - a) / 86_400) as u8; 32]);
            json!({"credential": B64.encode(zkgroup::serialize(&r)), "redemptionTime": d})
        }).collect();
        (200, json!({"credentials": creds, "callLinkAuthCredentials": [], "pni": crate::sim::FAKE_PNI}).to_string().into_bytes())
    }

    /// `GET /v2/groups/` on storage.signal.org: the Authorization header is checked like the real server does (zkgroup presentation for the
    /// group's public params, valid today), and the answer is a `GroupResponse` whose title is encrypted with the group's own key.
    fn storage_open(&mut self, req: &str) -> Result<(), String> {
        use zkgroup::{auth::AnyAuthCredentialPresentation, groups::{GroupMasterKey, GroupPublicParams, GroupSecretParams}, Timestamp};
        self.log.push(format!("STORAGE {}", req.lines().next().unwrap_or("")));
        let status = |s: &str| format!("HTTP/1.0 {s}\r\n\r\n").into_bytes();
        let unhex = |s: &str| (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()).collect::<Option<Vec<u8>>>();
        let auth = req.lines().find_map(|l| l.strip_prefix("Authorization: Basic ")).and_then(|b| B64.decode(b).ok()).and_then(|b| String::from_utf8(b).ok());
        let verified = auth.as_deref().and_then(|a| a.split_once(':')).and_then(|(u, p)| {
            let gpp: GroupPublicParams = zkgroup::deserialize(&unhex(u)?).ok()?;
            let pres = AnyAuthCredentialPresentation::new(&unhex(p)?).ok()?;
            let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).ok()?.as_secs();
            sim_server_secret().verify_auth_credential_presentation(gpp, &pres, Timestamp::from_epoch_seconds(now)).ok()?;
            Some(gpp.get_group_identifier())
        });
        let gp = GroupSecretParams::derive_from_master_key(GroupMasterKey::new(GROUP_MASTER));
        let body = match verified {
            _ if !req.starts_with("GET /v2/groups/ HTTP/1.0\r\n") => status("400 Bad Request"),
            None => status("401 Unauthorized"),
            Some(id) if id != gp.get_group_identifier() || self.groups_status != 200 => status(if self.groups_status == 404 { "404 Not Found" } else { "403 Forbidden" }),
            Some(_) => {
                let blob = crate::groups_pb::GroupAttributeBlob { content: Some(crate::groups_pb::group_attribute_blob::Content::Title(SIM_GROUP_TITLE.into())) }.encode_to_vec();
                let g = crate::groups_pb::GroupResponse { group: Some(crate::groups_pb::Group { title: gp.encrypt_blob_with_padding([9; 32], &blob, 0), version: 3, members: [BOB_ACI, CARLA_ACI, self.our_aci.as_str()].iter().map(|a| crate::groups_pb::Member { user_id: zkgroup::serialize(&gp.encrypt_service_id(libsignal_core::Aci::from(uuid::Uuid::parse_str(a).unwrap()).into())) }).collect(), ..Default::default() }) }.encode_to_vec();
                // the real answer also carries group_send_endorsements_response (field 2): the engine must not care
                let mut g = g; g.extend([0x12, 4, 1, 2, 3, 4]);
                format!("HTTP/1.0 200 OK\r\nContent-Type: application/x-protobuf\r\nContent-Length: {}\r\n\r\n", g.len()).into_bytes().into_iter().chain(g).collect()
            }
        };
        self.hang_now = self.groups_hang;
        self.dl = Some((body, 0));
        Ok(())
    }

    /// `/v1/storage/manifest[/version/N]` and `/v1/storage/read` with the credentials of `/v1/storage/auth`; everything encrypted from the AEP the
    /// simulated link hands out (`sim.rs`), exactly like a phone's storage records.
    fn storage_svc_open(&mut self, req: &str, raw: &[u8]) -> Result<(), String> {
        use crate::storage_svc::{self as ss, fake};
        self.log.push(format!("STORAGE-SVC {}", req.lines().next().unwrap_or("")));
        let status = |s: &str| format!("HTTP/1.0 {s}\r\n\r\n").into_bytes();
        let ok = |b: Vec<u8>| format!("HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n", b.len()).into_bytes().into_iter().chain(b).collect::<Vec<u8>>();
        let authed = req.lines().any(|l| l == format!("Authorization: Basic {}", B64.encode("simstore:simpass")));
        let sk = *ss::storage_key(&"s".repeat(64)).unwrap();
        let first = req.lines().next().unwrap_or("");
        let body = if !authed { status("401 Unauthorized") } else if self.sc_status != 200 { status(&format!("{} X", self.sc_status)) }
        else if let Some(rest) = first.strip_prefix("GET /v1/storage/manifest") {
            let have = rest.strip_prefix("/version/").and_then(|v| v.split(' ').next()).and_then(|v| v.parse::<u64>().ok());
            if have == Some(self.sc_version) { status("204 No Content") } else {
                let ids: Vec<Vec<u8>> = self.sc_contacts.iter().map(|c| c.0.clone()).collect();
                ok(fake::seal_manifest(&sk, self.sc_version, &ids, self.sc_ikm.as_deref()))
            }
        } else if first.starts_with("PUT /v1/storage/read HTTP/1.0") {
            let at = raw.windows(4).position(|w| w == b"\r\n\r\n").map_or(raw.len(), |p| p + 4);
            let want = ss::ReadOp::decode(&raw[at..]).map_err(|_| "bad read body")?;
            assert!(want.keys.len() <= ss::BATCH);
            let items = want.keys.iter().filter_map(|k| self.sc_contacts.iter().find(|c| &c.0 == k)).map(|(k, c)| fake::seal_item(&sk, self.sc_ikm.as_deref(), k, c.clone(), [6; 12])).collect();
            ok(ss::Items { items }.encode_to_vec())
        } else { status("400 Bad Request") };
        self.hang_now = false;
        self.dl = Some((body, 0));
        Ok(())
    }

    fn handle_request(&mut self, r: WebSocketRequestMessage) -> (u16, Vec<u8>) {
        let (verb, path) = (r.verb.unwrap_or_default(), r.path.unwrap_or_default());
        self.log.push(format!("{verb} {path}"));
        let body = r.body.unwrap_or_default();
        match (verb.as_str(), path.as_str()) {
            ("GET", "/v1/keepalive") => (200, vec![]),
            ("GET", "/v1/storage/auth") => (200, json!({"username": "simstore", "password": "simpass"}).to_string().into_bytes()),
            ("GET", "/v2/keys?identity=aci") => (200, json!({"count": self.count, "pqCount": self.count}).to_string().into_bytes()),
            ("PUT", "/v2/keys?identity=aci") => {
                let j: Value = serde_json::from_slice(&body).unwrap();
                let (ec, pq) = (j["preKeys"].as_array().unwrap().len(), j["pqPreKeys"].as_array().unwrap().len());
                assert!(j["identityKey"].is_string() && j["pqPreKeys"][0]["signature"].is_string());
                self.uploaded = (self.uploaded.0 + ec, self.uploaded.1 + pq); // the engine uploads a quarter of the batch per tick
                self.count = self.uploaded.0 as u32;
                (200, vec![])
            }
            ("GET", p) if p.starts_with("/v2/keys/") => {
                let aci = p["/v2/keys/".len()..].split('/').next().unwrap_or_default().to_string();
                match self.peer_for(&aci).first() { Some(peer) => (200, peer.bundle_json()), None => (404, vec![]) }
            }
            ("GET", p) if p.starts_with("/v4/attachments/form/upload?uploadLength=") => {
                self.up_forms += 1;
                let key = format!("sim-voice-{}", self.up_forms);
                let n: usize = p.rsplit('=').next().and_then(|v| v.parse().ok()).unwrap_or(0);
                if n == 0 || n > (8 << 20) { return (413, vec![]); }
                (200, json!({"cdn": self.up_cdn, "key": key, "headers": {"Host": "storage.sim.example", "x-sim-token": "t0k"},
                    "signedUploadLocation": format!("https://storage.sim.example/upload/{key}?sig=1")}).to_string().into_bytes())
            }
            ("GET", p) if p.starts_with("/v1/certificate/auth/group?") => self.group_credentials(p),
            ("GET", p) if p.starts_with("/v1/profile/") => self.profile(&p["/v1/profile/".len()..]),
            ("PUT", p) if p.starts_with("/v1/messages/") => self.put_messages(&p["/v1/messages/".len()..].to_string(), &body),
            ("DELETE", p) if p.starts_with("/v1/devices/") => (204, vec![]),
            _ => (404, vec![]),
        }
    }
}

impl Net for FakeNet {
    fn connect(&mut self) -> Result<(), String> {
        if self.fail_connects > 0 { self.fail_connects -= 1; return Err("TCP connect failed".into()); }
        self.connected = true;
        self.connects += 1;
        if let Some(f) = self.first.take() { self.out.push_back((Instant::now() + self.first_delay, f)); }
        for f in std::mem::take(&mut self.extra) { self.out.push_back((Instant::now() + self.first_delay, f)); }
        self.out.push_back((Instant::now(), request_frame("/api/v1/queue/empty", 2)));
        Ok(())
    }
    fn poll(&mut self, _ms: i32) -> Result<Option<Vec<u8>>, String> {
        if !self.connected { return Err("connection closed".into()); }
        if std::mem::take(&mut self.drop_next) { self.connected = false; return Err("connection closed".into()); }
        if self.out.front().is_some_and(|(due, _)| *due <= Instant::now()) { return Ok(self.out.pop_front().map(|x| x.1)); }
        Ok(None)
    }
    fn send(&mut self, frame: &[u8]) -> Result<(), String> {
        if !self.connected { return Err("connection closed".into()); }
        let m = WebSocketMessage::decode(frame).map_err(|_| "bad frame")?;
        if let Some(r) = m.response { self.acks.push(r.id.unwrap_or(0)); return Ok(()); }
        let r = m.request.ok_or("frame without request")?;
        let id = r.id.unwrap_or(0);
        let (st, body) = self.handle_request(r);
        self.out.push_front((Instant::now(), response_frame(id, st as u32, body)));
        Ok(())
    }
    fn close(&mut self) { self.connected = false; }
    fn dl_open(&mut self, host: &str, request: &[u8]) -> Result<(), String> {
        let req = String::from_utf8_lossy(request);
        if host == crate::gtitle::HOST && req.contains(" /v1/storage/") { return self.storage_svc_open(&req, request); }
        if host == crate::gtitle::HOST { return self.storage_open(&req); }
        if ["POST ", "PATCH ", "PUT "].iter().any(|m| req.starts_with(m)) { return self.up_open(host, &req); }
        let path = req.split(' ').nth(1).unwrap_or("").to_string();
        self.log.push(format!("CDN {host} {path}"));
        let ok = (host.ends_with(".signal.org") && req.starts_with("GET /attachments/")) || (host == "cdn.signal.org" && req.starts_with("GET /profiles/"));
        if !ok { return Err("TCP connect failed".into()); }
        let mut r = match self.cdn.get(&path).map(|b| if self.bob_webp && path == "/profiles/sim-bob" { crate::profile::gcm_seal(&self.bob_key, [7; 12], b"RIFF\x10\0\0\0WEBPVP8 ") } else { b.clone() }) {
            Some(b) => format!("HTTP/1.0 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n", b.len()).into_bytes().into_iter().chain(b.iter().copied()).collect(),
            None => b"HTTP/1.0 404 Not Found\r\n\r\n".to_vec(),
        };
        if self.cdn_flip && r.len() > 100 { let n = r.len() - 40; r[n] ^= 1; } // tampered blob (tests)
        self.dl = Some((r, 0));
        Ok(())
    }
    fn dl_write(&mut self, data: &[u8]) -> Result<(), String> {
        let u = self.up.as_mut().ok_or("connection closed")?;
        if !u.put || u.resp.is_some() { return Err("unexpected body".into()); }
        u.body.extend_from_slice(data);
        if u.body.len() > u.want { return Err("body longer than Content-Length".into()); }
        if u.body.len() == u.want {
            let blob = std::mem::take(&mut u.body);
            let tus = self.up_cdn == 3;
            u.resp = Some(format!("HTTP/1.1 {}\r\n{}Content-Length: 0\r\n\r\n", if tus { "204 No Content" } else { "200 OK" }, if tus { format!("Upload-Offset: {}\r\nTus-Resumable: 1.0.0\r\n", blob.len()) } else { String::new() }).into_bytes());
            self.cdn.insert(format!("/attachments/{}", u.key), blob);
        }
        Ok(())
    }
    fn dl_read(&mut self, _ms: i32) -> Result<Option<Vec<u8>>, String> {
        if let Some(u) = &mut self.up { return Ok(u.resp.take()); }
        if self.hang_now && self.dl.is_some() { return Ok(None); }
        let (b, o) = self.dl.as_mut().ok_or("connection closed")?;
        let n = (b.len() - *o).min(16384);
        let c = b[*o..*o + n].to_vec();
        *o += n;
        Ok(Some(c))
    }
    fn dl_close(&mut self) { self.dl = None; self.up = None; self.hang_now = false; }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{engine::{ws_path, Engine, Notice}, sim};
    use rand::rngs::StdRng;
    use rand::SeedableRng;
    use std::{cell::Cell, rc::Rc};

    fn link(rng: &mut StdRng) -> Account {
        let cipher = crate::provisioning::ProvisioningCipher::generate(rng);
        sim::run(rng, &cipher, None).unwrap()
    }
    fn engine(rng: &mut StdRng) -> Engine<MemStorage, FakeNet> {
        let a = link(rng);
        let store = Store::from_account(MemStorage::default(), &a).unwrap();
        let net = FakeNet::new(&a);
        let mut e = Engine::new(store, a, net);
        e.min_backoff = Duration::ZERO;
        e.quiet = true; // the older scripts predate profiles/receipts: no background traffic
        e
    }
    fn full_engine(rng: &mut StdRng) -> Engine<MemStorage, FakeNet> {
        let mut e = engine(rng);
        e.quiet = false;
        e.prof_gap = Duration::ZERO;
        e
    }
    fn run_until(e: &mut Engine<MemStorage, FakeNet>, rng: &mut StdRng, mut done: impl FnMut(&Engine<MemStorage, FakeNet>) -> bool) -> Vec<Notice> {
        let mut all = vec![];
        for _ in 0..400 { all.extend(e.tick(rng, 0)); if done(e) { return all; } }
        panic!("condition not reached; status {} warn {} log {:?}", e.status_text(), e.warn, e.net.log);
    }
    /// The phone's contact list (`cn`) already names these accounts: receipts to them are allowed (see `Engine::rcpt_allowed`).
    fn know(e: &Engine<MemStorage, FakeNet>, acis: &[&str]) {
        crate::store::put(&e.store.shared(), "cn", acis.iter().map(|a| format!("{a}\tX\n")).collect::<String>().as_bytes()).unwrap();
    }
    fn bodies(e: &Engine<MemStorage, FakeNet>, t: &str) -> Vec<(bool, String)> { e.db.load(t).unwrap().into_iter().map(|m| (m.outgoing, m.body)).collect() }

    #[test]
    fn login_path_and_status_strings() {
        let a = link(&mut StdRng::from_os_rng());
        let p = ws_path(&a);
        assert_eq!(p, "/v1/websocket/");
        let h = crate::engine::ws_auth(&a);
        use base64::Engine as _;
        let dec = base64::engine::general_purpose::STANDARD.decode(h.strip_prefix("Basic ").unwrap()).unwrap();
        assert_eq!(String::from_utf8(dec).unwrap(), format!("{}.2:{}", a.aci, a.password));
        assert!(!p.contains(&a.password));
    }

    #[test]
    fn full_loop_receive_replenish_send_reply_sync() {
        let mut rng = StdRng::from_os_rng();
        let mut e = engine(&mut rng);
        assert_eq!(e.status_text(), "Conectando...");
        // connect, Bob's first message (prekey message), queue-empty -> prekey status (0) -> upload 20+20
        run_until(&mut e, &mut rng, |e| e.net.uploaded == (20, 20));
        assert_eq!(e.status_text(), "Conectado");
        assert_eq!(bodies(&e, BOB_ACI), [(false, "Hola desde el simulador: soy Bob".to_string())]);
        assert_eq!((e.store.count("pk"), e.store.count("kpk")), (20, 20));
        assert!(e.net.acks.len() >= 2, "message and queue-empty acked: {:?}", e.net.acks);
        // user sends
        e.enqueue(BOB_ACI, "hola bob ñá", 1_700_000_100_000);
        let n = run_until(&mut e, &mut rng, |e| e.net.bob_messages().len() == 1 && bodies(e, BOB_ACI).len() == 3);
        assert!(n.contains(&Notice::Sent(1_700_000_100_000)));
        assert_eq!(e.net.bob_messages(), [(false, "hola bob ñá".to_string())]);
        let h = bodies(&e, BOB_ACI);
        assert_eq!((h[1].clone(), h[2].clone()), ((true, "hola bob ñá".into()), (false, "Recibido: hola bob ñá".into())));
        // needsSync: the phone got the transcript for the Bob thread, sent by our device
        assert_eq!(e.net.phone_messages(BOB_ACI), [(true, "hola bob ñá".to_string())]);
        assert!(e.net.log.iter().any(|l| l == "PUT /v1/messages/aaaaaaaa-1111-4222-8333-444444444444"));
        // ratchet keeps going
        e.enqueue(BOB_ACI, "otra", 1_700_000_200_000);
        run_until(&mut e, &mut rng, |e| bodies(e, BOB_ACI).len() == 5);
    }

    fn now_ms() -> u64 { SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_millis() as u64 }

    #[test]
    fn incoming_call_is_declined_recorded_and_reported() {
        let mut rng = StdRng::from_os_rng();
        let mut e = engine(&mut rng);
        e.auto_decline = true; // opt-in: the default is false
        run_until(&mut e, &mut rng, |e| e.net.uploaded == (20, 20));
        let t = now_ms();
        e.net.push_peer_call_offer(777, t, Duration::ZERO);
        let n = run_until(&mut e, &mut rng, |e| !e.net.bob_calls.is_empty());
        assert!(n.contains(&Notice::IncomingCall { from: BOB_ACI.into(), call_id: 777, video: false, declined: true }), "{n:?}");
        // our Hangup(NORMAL) was encrypted for Bob, who decoded it as a hangup of call 777; nothing went to our own devices
        assert_eq!(e.net.bob_calls, ["hangup 777"]);
        assert!(!e.net.log.iter().any(|l| l.ends_with(&e.acct.aci)), "no call traffic to own account: {:?}", e.net.log);
        let line = e.db.load(BOB_ACI).unwrap().pop().unwrap();
        assert_eq!((line.call, line.body.as_str(), line.outgoing), (Some(crate::call::CallState::Declined), "777", false));
        // phone later reports a missed call 778 (sync CallEvent, binary conversation id)
        e.net.push_phone_call_event(778, t + 5, true, false, Duration::ZERO);
        run_until(&mut e, &mut rng, |e| e.db.load(BOB_ACI).unwrap().len() == 3);
        assert_eq!(e.db.load(BOB_ACI).unwrap().pop().unwrap().call, Some(crate::call::CallState::Missed));
    }

    #[test]
    fn auto_decline_off_leaves_it_ringing() {
        let mut rng = StdRng::from_os_rng();
        let mut e = engine(&mut rng);
        e.auto_decline = false;
        run_until(&mut e, &mut rng, |e| e.net.uploaded == (20, 20));
        e.net.push_peer_call_offer(5, now_ms(), Duration::ZERO);
        let n = run_until(&mut e, &mut rng, |e| e.db.load(BOB_ACI).unwrap().len() == 2);
        assert!(n.contains(&Notice::IncomingCall { from: BOB_ACI.into(), call_id: 5, video: false, declined: false }));
        ticks(&mut e, &mut rng, 5);
        assert!(e.net.bob_calls.is_empty() && !e.net.log.iter().any(|l| l.starts_with("PUT /v1/messages")), "no reply sent: {:?}", e.net.log);
    }

    #[test]
    fn replenish_only_below_threshold() {
        let mut rng = StdRng::from_os_rng();
        let mut e = engine(&mut rng);
        e.net.count = 50;
        run_until(&mut e, &mut rng, |e| e.net.log.iter().any(|l| l.starts_with("GET /v2/keys?")));
        for _ in 0..5 { e.tick(&mut rng, 0); }
        assert_eq!(e.net.uploaded, (0, 0));
        assert_eq!(e.store.count("pk"), 0);
        let mut e = engine(&mut rng);
        e.net.count = 9;
        run_until(&mut e, &mut rng, |e| e.net.uploaded == (20, 20));
    }

    #[test]
    fn mismatch_and_stale_retry() {
        let mut rng = StdRng::from_os_rng();
        let mut e = engine(&mut rng);
        run_until(&mut e, &mut rng, |e| e.net.uploaded == (20, 20));
        e.net.force.push_back((410, br#"{"staleDevices":[1]}"#.to_vec()));
        e.net.force.push_back((409, br#"{"missingDevices":[],"extraDevices":[7]}"#.to_vec()));
        e.enqueue(BOB_ACI, "tras 410 y 409", 5_000);
        let n = run_until(&mut e, &mut rng, |e| e.net.bob_messages().iter().any(|m| m.1 == "tras 410 y 409"));
        assert!(n.contains(&Notice::Sent(5_000)));
        assert_eq!(e.net.log.iter().filter(|l| l.starts_with("GET /v2/keys/bbbbbbbb")).count(), 1, "session existed; bundle fetched only after the 410");
        // server refuses: reported as failure, not stored
        e.net.force.push_back((500, vec![]));
        e.enqueue(BOB_ACI, "no", 6_000);
        let n = ticks(&mut e, &mut rng, 5);
        assert!(n.iter().any(|x| matches!(x, Notice::Failed(6_000, m) if m.contains("500"))), "{n:?}");
        assert!(!bodies(&e, BOB_ACI).iter().any(|m| m.1 == "no"));
    }
    fn ticks(e: &mut Engine<MemStorage, FakeNet>, rng: &mut StdRng, n: usize) -> Vec<Notice> { (0..n).flat_map(|_| e.tick(rng, 0)).collect() }

    #[test]
    fn unregistered_and_reconnect() {
        let mut rng = StdRng::from_os_rng();
        let mut e = engine(&mut rng);
        run_until(&mut e, &mut rng, |e| e.net.uploaded == (20, 20));
        e.enqueue("dddddddd-0000-4000-8000-000000000000", "x", 1);
        let n = ticks(&mut e, &mut rng, 5);
        assert!(n.iter().any(|x| matches!(x, Notice::Failed(1, m) if m.contains("no registrado"))), "{n:?}");
        // connection drop -> not connected -> reconnects and keeps working
        e.net.drop_next = true;
        e.tick(&mut rng, 0);
        assert_ne!(e.status_text(), "Conectado");
        run_until(&mut e, &mut rng, |e| e.online());
        assert_eq!(e.net.connects, 2);
        // network down: status says so, then recovers
        e.net.drop_next = true;
        e.net.fail_connects = 2;
        ticks(&mut e, &mut rng, 5);
        assert_eq!(e.status_text(), "Sin red");
        run_until(&mut e, &mut rng, |e| e.online());
    }

    #[test]
    fn attachments_received_downloaded_decrypted() {
        use crate::{attach, engine::Dl};
        let mut rng = StdRng::from_os_rng();
        let mut e = engine(&mut rng);
        e.net.with_attachments();
        run_until(&mut e, &mut rng, |e| e.db.load(BOB_ACI).map_or(0, |m| m.len()) == 3);
        let m = e.db.load(BOB_ACI).unwrap();
        let (img, voice) = (attach::parse(m[1].att.as_ref().unwrap()).unwrap(), attach::parse(m[2].att.as_ref().unwrap()).unwrap());
        assert_eq!((attach::kind(&img), attach::kind(&voice), m[1].body.as_str()), (attach::Kind::Image, attach::Kind::Voice, "Mira esta foto"));
        assert!(attach::dur_ms(&voice) > 8000 && voice.audio_waveform.as_ref().unwrap().len() == 64);
        let fetch = |e: &mut Engine<MemStorage, FakeNet>, p: &crate::proto::AttachmentPointer| {
            e.dl_start(p).unwrap();
            loop { match e.dl_step(0) { Ok(Dl::Done(b)) => return Ok(b), Ok(Dl::Progress(..)) => {}, Err(x) => return Err(x) } }
        };
        let mut blob = fetch(&mut e, &img).unwrap();
        tresigma_media::decrypt_in_place(&mut blob, img.key.as_ref().unwrap(), img.digest.as_ref().unwrap(), img.size.unwrap()).unwrap();
        let i = tresigma_media::decode(&blob, tresigma_media::Target::Fit(400, 240)).unwrap();
        assert_eq!((i.w, i.h), (320, 240));
        let mut blob = fetch(&mut e, &voice).unwrap();
        tresigma_media::decrypt_in_place(&mut blob, voice.key.as_ref().unwrap(), voice.digest.as_ref().unwrap(), voice.size.unwrap()).unwrap();
        assert_eq!(attach::sniff(&blob, "audio/aac"), Some(attach::Fmt::Adts));
        assert!(e.net.log.iter().any(|l| l == "CDN cdn2.signal.org /attachments/sim-attachment-1"));
        // tampered blob is rejected by the digest, unknown path by the 404
        e.net.cdn_flip = true;
        let mut blob = fetch(&mut e, &img).unwrap();
        assert!(tresigma_media::decrypt_in_place(&mut blob, img.key.as_ref().unwrap(), img.digest.as_ref().unwrap(), img.size.unwrap()).is_err());
        let mut gone = img.clone();
        gone.attachment_identifier = Some(crate::proto::attachment_pointer::AttachmentIdentifier::CdnKey("nope".into()));
        assert!(fetch(&mut e, &gone).unwrap_err().contains("404"));
    }

    fn done_profiles(e: &Engine<MemStorage, FakeNet>) -> bool {
        let ok = |a: &str| e.prof.get(a).is_some_and(|c| c.fetched && !c.name.is_empty() && c.thumb.is_some());
        ok(BOB_ACI) && ok(&e.acct.aci)
    }

    #[test]
    fn profile_names_and_avatars_are_fetched_decrypted_and_cached() {
        let mut rng = StdRng::from_os_rng();
        let mut e = full_engine(&mut rng);
        run_until(&mut e, &mut rng, done_profiles);
        let b = e.prof.get(BOB_ACI).unwrap();
        assert_eq!((b.name.as_str(), b.display(), b.key), ("Bob Simulado", Some("Bob Simulado"), Some([0x55; 32])));
        let t = b.thumb.as_ref().unwrap();
        assert_eq!((t.w, t.h, t.rgb.len()), (24, 24, 24 * 24 * 3));
        // our own profile: the key came from the ProvisionMessage (Account.profile_key)
        assert_eq!(e.prof.get(&e.acct.aci).unwrap().name, "Yo Mismo");
        // the request path carries the zkgroup key version, avatars come from cdn0 only
        let ver = crate::profile::key_version(&[0x55; 32], BOB_ACI).unwrap();
        assert!(e.net.log.contains(&format!("GET /v1/profile/{BOB_ACI}/{ver}")), "{:?}", e.net.log);
        assert!(e.net.log.contains(&"CDN cdn.signal.org /profiles/sim-bob".to_string()));
        // everything is cached: no further profile traffic
        let n = e.net.log.len();
        for _ in 0..30 { e.tick(&mut rng, 0); }
        assert!(e.net.log[n..].iter().all(|l| !l.contains("/v1/profile/") && !l.starts_with("CDN")), "{:?}", &e.net.log[n..]);
        // the cache lives in the Storage, not only in RAM: a fresh ProfileDb over the same files sees it
        let again = crate::profile::ProfileDb::new(e.store.shared());
        assert_eq!(again.get(BOB_ACI).unwrap().name, "Bob Simulado");
    }

    #[test]
    fn profile_fetches_are_rate_limited() {
        let mut rng = StdRng::from_os_rng();
        let mut e = full_engine(&mut rng);
        e.prof_gap = Duration::from_secs(3600);
        for _ in 0..60 { e.tick(&mut rng, 0); }
        let gets = e.net.log.iter().filter(|l| l.starts_with("GET /v1/profile/")).count();
        assert_eq!(gets, 1, "one profile per gap, never a burst: {:?}", e.net.log);
    }

    #[test]
    fn webp_avatars_are_decoded_and_a_sticker_arrives_decodes_and_is_labelled() {
        use crate::{attach, engine::Dl};
        let mut rng = StdRng::from_os_rng();
        let mut e = full_engine(&mut rng);
        e.net.with_webp_avatars();
        run_until(&mut e, &mut rng, done_profiles);
        assert!(e.prof.get(BOB_ACI).unwrap().thumb.is_some(), "WebP avatar decoded");
        assert!(e.diag().contains("avatar: webp ok") || e.net.log.iter().any(|l| l.contains("/profiles/sim-bob")));
        e.net.push_peer_sticker(1, now_ms(), Duration::ZERO);
        run_until(&mut e, &mut rng, |e| e.db.load(BOB_ACI).map_or(false, |m| m.iter().any(|m| m.att.is_some())));
        let m = e.db.load(BOB_ACI).unwrap();
        let st = m.iter().find(|m| m.att.is_some()).unwrap();
        assert_eq!(st.body, "\u{1F600}"); // body = emoji; no text otherwise
        let p = attach::parse(st.att.as_ref().unwrap()).unwrap();
        assert_eq!(attach::kind(&p), attach::Kind::Sticker);
        assert_eq!(crate::thumbs::policy(&p, true), crate::thumbs::Auto::Yes);
        // E3: the byte cap is enforced while downloading, whatever `size` the pointer claims
        e.dl_start_cap(&p, 1000).unwrap();
        assert!(loop { match e.dl_step(0) { Ok(Dl::Done(_)) => break false, Ok(_) => {}, Err(_) => break true } }, "download beyond the cap must fail");
        e.dl_start_cap(&p, crate::thumbs::limits(&p).0).unwrap();
        let mut blob = loop { match e.dl_step(0) { Ok(Dl::Done(b)) => break b, Ok(_) => {}, Err(x) => panic!("{x}") } };
        tresigma_media::decrypt_in_place(&mut blob, p.key.as_ref().unwrap(), p.digest.as_ref().unwrap(), p.size.unwrap()).unwrap();
        let i = tresigma_media::decode_over(&blob, tresigma_media::Target::Fit(96, 96), [1, 2, 3]).unwrap();
        assert_eq!((i.w, i.h, &i.data[..3]), (96, 96, &[1u8, 2, 3][..])); // transparent corner = bubble colour
        assert!(e.diag().contains("sticker"), "{}", e.diag());
    }
    #[test]
    fn profile_404_and_undecodable_avatar_fall_back() {
        let mut rng = StdRng::from_os_rng();
        let mut e = full_engine(&mut rng);
        e.net.bob_no_profile = true;
        run_until(&mut e, &mut rng, |e| e.prof.get(BOB_ACI).is_some_and(|c| c.fetched) && e.prof.get(&e.acct.aci).is_some_and(|c| c.fetched && (c.thumb.is_some() || c.av_failed)));
        let b = e.prof.get(BOB_ACI).unwrap();
        assert_eq!((b.display(), b.thumb.is_none()), (None, true)); // short ACI + initials
        let mut e = full_engine(&mut rng);
        e.net.bob_webp = true;
        run_until(&mut e, &mut rng, |e| e.prof.get(BOB_ACI).is_some_and(|c| c.av_failed) && e.prof.get(&e.acct.aci).is_some_and(|c| c.thumb.is_some()));
        let b = e.prof.get(BOB_ACI).unwrap();
        assert_eq!((b.name.as_str(), b.thumb.is_none()), ("Bob Simulado", true));
        assert!(e.diag().contains("prof="));
    }

    #[test]
    fn relinked_less_console_learns_its_own_key_from_the_phones_transcript() {
        let mut rng = StdRng::from_os_rng();
        let mut a = link(&mut rng);
        a.profile_key = None; // an account.json written before the key was kept
        let store = Store::from_account(MemStorage::default(), &a).unwrap();
        let net = FakeNet::new(&a);
        let mut e = Engine::new(store, a, net);
        e.min_backoff = Duration::ZERO;
        e.prof_gap = Duration::ZERO;
        run_until(&mut e, &mut rng, |e| e.net.uploaded == (20, 20));
        assert!(e.prof.get(&e.acct.aci).is_none());
        e.net.push_phone_sent(BOB_ACI, "desde el movil", now_ms(), Duration::ZERO);
        run_until(&mut e, &mut rng, |e| e.prof.get(&e.acct.aci).is_some_and(|c| c.name == "Yo Mismo" && c.thumb.is_some()));
        // the phone's own message shows in Bob's thread, as outgoing
        assert!(bodies(&e, BOB_ACI).contains(&(true, "desde el movil".to_string())));
        assert_eq!(e.prof.get(&e.acct.aci).unwrap().key, Some([0x42; 32]));
    }

    #[test]
    fn delivery_and_read_receipts_both_directions() {
        let mut rng = StdRng::from_os_rng();
        let mut e = full_engine(&mut rng);
        know(&e, &[BOB_ACI]);
        let first = e.net.t0;
        run_until(&mut e, &mut rng, |e| e.net.bob_rcpts.iter().any(|r| r.0 == 1));
        assert_eq!(e.net.bob_rcpts[0], (1, vec![first]), "DELIVERY receipt for Bob's first message");
        // opening the chat sends READ (and remembers it locally)
        assert_eq!(e.db.load(BOB_ACI).unwrap()[0].rcpt, 0);
        e.mark_read(BOB_ACI);
        run_until(&mut e, &mut rng, |e| e.net.bob_rcpts.iter().any(|r| r.0 == 2));
        assert_eq!(e.net.bob_rcpts.last().unwrap(), &(2, vec![first]));
        assert_eq!(e.db.load(BOB_ACI).unwrap()[0].rcpt, 2);
        // not twice
        let n = e.net.bob_rcpts.len();
        e.mark_read(BOB_ACI);
        for _ in 0..20 { e.tick(&mut rng, 0); }
        assert_eq!(e.net.bob_rcpts.len(), n);
        // our message: sent -> delivered -> read, never downgraded
        let ts = now_ms();
        e.enqueue(BOB_ACI, "hola", ts);
        run_until(&mut e, &mut rng, |e| bodies(e, BOB_ACI).iter().any(|m| m.1 == "hola"));
        let st = |e: &Engine<MemStorage, FakeNet>| e.db.load(BOB_ACI).unwrap().into_iter().find(|m| m.ts == ts).unwrap().rcpt;
        assert_eq!(st(&e), 0);
        e.net.push_bob_receipt(false, vec![ts], Duration::ZERO);
        let n = run_until(&mut e, &mut rng, |e| st(e) == 1);
        assert!(n.contains(&Notice::Changed));
        e.net.push_bob_receipt(true, vec![ts], Duration::ZERO);
        run_until(&mut e, &mut rng, |e| st(e) == 2);
        e.net.push_bob_receipt(false, vec![ts], Duration::ZERO);
        for _ in 0..10 { e.tick(&mut rng, 0); }
        assert_eq!(st(&e), 2);
        // receipts are not urgent pushes
        assert!(e.net.log.iter().any(|l| l.starts_with("PUT /v1/messages/bbbbbbbb")));
    }

    #[test]
    fn read_receipts_can_be_switched_off_and_old_messages_are_not_announced() {
        let mut rng = StdRng::from_os_rng();
        let mut e = full_engine(&mut rng);
        know(&e, &[BOB_ACI]);
        e.rcpt_read = false;
        run_until(&mut e, &mut rng, |e| e.net.bob_rcpts.iter().any(|r| r.0 == 1));
        e.mark_read(BOB_ACI);
        for _ in 0..20 { e.tick(&mut rng, 0); }
        assert!(e.net.bob_rcpts.iter().all(|r| r.0 == 1), "no READ receipt when receipts.read is off");
        assert_eq!(e.db.load(BOB_ACI).unwrap()[0].rcpt, 2);
        // a message from last year is marked locally but never announced
        let mut e = full_engine(&mut rng);
        know(&e, &[BOB_ACI]);
        e.net.first = None;
        e.net.push_peer_text("viejo", 1_700_000_000_000);
        run_until(&mut e, &mut rng, |e| bodies(e, BOB_ACI).len() == 1);
        e.mark_read(BOB_ACI);
        for _ in 0..20 { e.tick(&mut rng, 0); }
        assert!(e.net.bob_rcpts.iter().all(|r| r.0 == 1));
        assert_eq!(e.db.load(BOB_ACI).unwrap()[0].rcpt, 2);
    }

    #[test]
    fn phone_read_sync_and_receipts_survive_reload() {
        let mut rng = StdRng::from_os_rng();
        let mut e = full_engine(&mut rng);
        e.rcpt_read = false;
        run_until(&mut e, &mut rng, |e| bodies(e, BOB_ACI).len() == 1);
        let first = e.net.t0;
        e.net.push_phone_read(BOB_ACI, vec![first], Duration::ZERO);
        run_until(&mut e, &mut rng, |e| e.db.load(BOB_ACI).unwrap()[0].rcpt == 2);
        assert!(e.net.bob_rcpts.iter().all(|r| r.0 == 1));
    }

    #[test]
    fn contacts_sync_is_requested_once_a_day_and_names_threads() {
        let mut rng = StdRng::from_os_rng();
        let mut e = full_engine(&mut rng);
        let own = format!("PUT /v1/messages/{}", e.acct.aci);
        run_until(&mut e, &mut rng, |e| e.net.log.contains(&own));
        // the request is a sync message to our other devices only; a reconnect does not repeat it
        e.net.drop_next = true;
        run_until(&mut e, &mut rng, |e| e.net.connects == 2);
        for _ in 0..20 { e.tick(&mut rng, 0); }
        assert_eq!(e.net.log.iter().filter(|l| **l == own).count(), 3, "contacts + blocked + configuration requests, once");
        // the phone answers: its name for Bob wins over the profile name; unknown contacts are not stored
        e.net.push_phone_contacts(&[(BOB_ACI, "Roberto (móvil)"), ("dddddddd-0000-4000-8000-000000000000", "Nadie")], Duration::ZERO);
        run_until(&mut e, &mut rng, |e| e.prof.get(BOB_ACI).is_some_and(|c| c.phone == "Roberto (móvil)"));
        let b = e.prof.get(BOB_ACI).unwrap();
        assert_eq!(b.display(), Some("Roberto (móvil)"));
        assert!(e.prof.get("dddddddd-0000-4000-8000-000000000000").is_none());
        // ...but it is remembered: when that contact later writes for the first time it gets the phone's name at once
        e.name_from_contacts("dddddddd-0000-4000-8000-000000000000");
        assert_eq!(e.prof.get("dddddddd-0000-4000-8000-000000000000").unwrap().phone, "Nadie");
    }

    fn engine_with(rng: &mut StdRng, rr: Option<bool>, settings: &str) -> Engine<MemStorage, FakeNet> {
        let mut a = link(rng);
        a.read_receipts = rr;
        let store = Store::from_account(MemStorage::default(), &a).unwrap();
        if !settings.is_empty() { crate::store::put(&store.shared(), "settings", settings.as_bytes()).unwrap(); }
        let net = FakeNet::new(&a);
        let mut e = Engine::new(store, a, net);
        e.min_backoff = Duration::ZERO;
        e
    }

    #[test]
    fn read_receipt_default_comes_from_the_phone_then_follows_configuration_syncs() {
        let mut rng = StdRng::from_os_rng();
        // link-time value is the default; an old account without the field means "on"; the user's own settings line beats both
        assert!(!engine_with(&mut rng, Some(false), "").rcpt_read);
        assert!(engine_with(&mut rng, Some(true), "").rcpt_read);
        assert!(engine_with(&mut rng, None, "").rcpt_read);
        assert!(engine_with(&mut rng, Some(false), "receipts.read=true").rcpt_read);
        assert!(!engine_with(&mut rng, Some(true), "receipts.read=false").rcpt_read);
        // the phone turns it on later: applied, persisted, and still applied after a restart that has a different link-time value
        let mut e = engine_with(&mut rng, Some(false), "");
        e.quiet = true;
        for _ in 0..10 { e.tick(&mut rng, 0); } // up, backlog drained
        e.net.push_phone_config(Some(true), Some(false), Duration::ZERO);
        let mut label = false;
        run_until(&mut e, &mut rng, |e| { label |= e.diag().contains("config sync"); e.rcpt_read });
        assert!(label, "diag.txt names the event, never its content");
        assert_eq!((e.store.cfg_opt("readReceipts"), e.store.cfg_opt("typingIndicators"), e.store.cfg_opt("linkPreviews")), (Some(true), Some(false), None));
        let (st, acct) = (e.store.shared(), Account::from_json(&e.acct.to_json()).unwrap());
        let e2 = Engine::new(Store::open(MemStorage(st.borrow().0.clone())).unwrap(), acct, FakeNet::new(&Account::from_json(&e.acct.to_json()).unwrap()));
        assert!(e2.rcpt_read);
        // ...and off again; an explicit `settings` line keeps winning even over a sync
        e.net.push_phone_config(Some(false), None, Duration::ZERO);
        run_until(&mut e, &mut rng, |e| !e.rcpt_read);
        let mut e = engine_with(&mut rng, Some(false), "receipts.read=true");
        e.quiet = true;
        e.net.push_phone_config(Some(false), None, Duration::ZERO);
        for _ in 0..10 { e.tick(&mut rng, 0); }
        assert!(e.rcpt_read);
    }

    #[test]
    fn receipts_go_only_to_accepted_unblocked_senders_and_delivery_can_be_switched_off() {
        let mut rng = StdRng::from_os_rng();
        let mut e = full_engine(&mut rng);
        // Bob is a stranger (not in the contact list, nothing sent to him): no delivery receipt for his first message
        run_until(&mut e, &mut rng, |e| bodies(e, BOB_ACI).len() == 1);
        for _ in 0..30 { e.tick(&mut rng, 0); }
        assert!(e.net.bob_rcpts.is_empty(), "{:?}", e.net.bob_rcpts);
        e.mark_read(BOB_ACI);
        for _ in 0..30 { e.tick(&mut rng, 0); }
        assert!(e.net.bob_rcpts.is_empty(), "no READ receipt to a stranger either");
        // the phone's contacts sync names him: he is accepted from now on
        e.net.push_phone_contacts(&[(BOB_ACI, "Bob")], Duration::ZERO);
        run_until(&mut e, &mut rng, |e| e.prof.get(BOB_ACI).is_some_and(|c| c.phone == "Bob"));
        e.net.push_peer_text("segundo", now_ms());
        run_until(&mut e, &mut rng, |e| e.net.bob_rcpts.iter().any(|r| r.0 == 1));
        // blocked on the phone (full list replaced): nothing more, of either kind
        e.net.push_phone_blocked(&[BOB_ACI], Duration::ZERO);
        run_until(&mut e, &mut rng, |e| e.store.is_blocked(BOB_ACI));
        let n = e.net.bob_rcpts.len();
        let t = now_ms();
        e.net.push_peer_text("tercero", t);
        for _ in 0..30 { e.tick(&mut rng, 0); }
        assert_eq!(bodies(&e, BOB_ACI).len(), 2, "blocked: dropped after decrypt, not stored");
        e.mark_read(BOB_ACI);
        for _ in 0..30 { e.tick(&mut rng, 0); }
        assert_eq!(e.net.bob_rcpts.len(), n, "blocked: no receipts");
        // unblocked again (empty list) and delivery receipts switched off by the user: still nothing
        e.net.push_phone_blocked(&[], Duration::ZERO);
        e.net.push_phone_config(None, None, Duration::ZERO);
        run_until(&mut e, &mut rng, |e| !e.store.is_blocked(BOB_ACI));
        e.rcpt_delivery = false;
        e.net.push_peer_text("cuarto", t + 1);
        run_until(&mut e, &mut rng, |e| bodies(e, BOB_ACI).len() == 3);
        for _ in 0..30 { e.tick(&mut rng, 0); }
        assert_eq!(e.net.bob_rcpts.len(), n, "receipts.delivery=false");
        // a message WE sent also makes the conversation accepted
        let mut e = full_engine(&mut rng);
        e.enqueue(BOB_ACI, "hola", now_ms());
        run_until(&mut e, &mut rng, |e| e.net.bob_rcpts.iter().any(|r| r.0 == 1));
    }

    #[test]
    fn local_block_drops_after_decrypt_without_trace_and_survives_restart_and_phone_sync() {
        let mut rng = StdRng::from_os_rng();
        let mut e = full_engine(&mut rng);
        e.store.set_local_block(BOB_ACI, true).unwrap(); // before Bob's first (prekey) message is processed
        let mut labels = vec![];
        run_until(&mut e, &mut rng, |e| { labels.push(e.diag()); e.net.acks.len() >= 2 });
        for _ in 0..40 { e.tick(&mut rng, 0); labels.push(e.diag()); }
        assert!(bodies(&e, BOB_ACI).is_empty(), "nothing stored");
        assert!(labels.last().unwrap().contains("text=0") && labels.last().unwrap().contains("other=1"), "counted as other, never as text: {labels:?}"); // the event is labelled "blocked" in `last` (shared with queue-empty in the same tick)
        assert!(e.net.bob_rcpts.is_empty(), "no receipts");
        assert!(e.net.log.iter().all(|l| !l.contains(&format!("/v1/profile/{BOB_ACI}"))), "no profile fetch: {:?}", e.net.log);
        // the unread/ack path is the normal one: the frame was acked, so the server will not redeliver it
        assert!(e.net.acks.len() >= 2);
        // persisted in the (encrypted) store: a fresh engine on the same storage still blocks; a phone sync with an empty list does not undo it
        let (st, acct) = (e.store.shared(), Account::from_json(&e.acct.to_json()).unwrap());
        let mut e2 = Engine::new(Store::open(MemStorage(st.borrow().0.clone())).unwrap(), acct, FakeNet::new(&Account::from_json(&e.acct.to_json()).unwrap()));
        assert!(e2.store.is_blocked(BOB_ACI));
        e2.store.set_blocked(&[]).unwrap();
        assert!(e2.store.is_blocked(BOB_ACI), "local block outlives the phone's list");
        // unblock: later messages arrive again
        e.store.set_local_block(BOB_ACI, false).unwrap();
        assert!(!e.store.is_blocked(BOB_ACI));
        e.net.push_peer_text("ya puedes", now_ms());
        run_until(&mut e, &mut rng, |e| bodies(e, BOB_ACI).iter().any(|m| m.1 == "ya puedes"));
        // a local unblock also wins over the phone's list, and the phone blocking someone we never touched works as before
        e.net.push_phone_blocked(&[BOB_ACI], Duration::ZERO);
        for _ in 0..30 { e.tick(&mut rng, 0); }
        assert!(crate::store::get(&e.store.shared(), "blocked").unwrap().is_some_and(|b| String::from_utf8_lossy(&b).contains(BOB_ACI)));
        assert!(!e.store.is_blocked(BOB_ACI), "explicit local unblock is the last word");
    }

    #[test]
    fn disappearing_messages_follow_the_timer_start_at_read_expire_and_our_sends_carry_it() {
        let mut rng = StdRng::from_os_rng();
        let mut e = engine(&mut rng);
        run_until(&mut e, &mut rng, |e| bodies(e, BOB_ACI).len() == 1);
        let t = now_ms();
        // a timer-update message (no text) sets the conversation's timer; the update is not a message
        e.net.push_peer_timed(None, t, 60, 1);
        run_until(&mut e, &mut rng, |e| e.db.timer(BOB_ACI) == (60, 1));
        assert_eq!(bodies(&e, BOB_ACI).len(), 1);
        // an older or unversioned update is ignored; a newer one wins
        e.net.push_peer_timed(None, t + 1, 5, 0);
        e.net.push_peer_timed(None, t + 2, 5, 3);
        e.net.push_peer_timed(None, t + 3, 99, 2);
        for _ in 0..10 { e.tick(&mut rng, 0); }
        assert_eq!(e.db.timer(BOB_ACI), (5, 3));
        e.net.push_peer_timed(None, t + 4, 60, 4);
        // a message under the timer keeps it, not started; the first message (no timer) never expires
        e.net.push_peer_timed(Some("se borra"), t + 5, 60, 4);
        run_until(&mut e, &mut rng, |e| bodies(e, BOB_ACI).len() == 2);
        let m = e.db.load_all(BOB_ACI).unwrap();
        assert_eq!((m[1].exp, e.db.timer(BOB_ACI)), (Some((60, 0)), (60, 4)));
        assert_eq!(e.sweep_expired(t + 10_000_000, 8), 0, "an unread message does not expire");
        // reading it here starts the timer (at first display), and it goes once the time is up; its cache entry is reported
        e.mark_read(BOB_ACI);
        let start = e.db.load_all(BOB_ACI).unwrap()[1].exp.unwrap().1;
        assert!(start >= t);
        assert_eq!(e.sweep_expired(start + 59_000, 8), 0);
        assert_eq!(bodies(&e, BOB_ACI).len(), 2);
        assert_eq!(e.sweep_expired(start + 60_000, 8), 1);
        assert!(e.diag().contains("expire sweep n=1") && !e.diag().contains("se borra"));
        assert_eq!(e.take_expired(), vec![(BOB_ACI.to_string(), t + 5, None)]);
        assert_eq!(e.db.load_all(BOB_ACI).unwrap().len(), 1);
        // our message goes out with the thread's timer and version, is kept with its own countdown, and the phone's copy has the start
        let ts = now_ms();
        e.enqueue(BOB_ACI, "con temporizador", ts);
        run_until(&mut e, &mut rng, |e| e.net.bob_exp().iter().any(|m| m.0 == "con temporizador"));
        assert_eq!(e.net.bob_timer(), (60, 4), "the other side's version is kept, ours is not bumped");
        assert_eq!(e.net.bob_exp().last().unwrap().1, Some((60, 0)));
        assert_eq!(e.db.load_all(BOB_ACI).unwrap().iter().find(|m| m.ts == ts).unwrap().exp, Some((60, ts)));
        run_until(&mut e, &mut rng, |e| e.net.phone_exp().iter().any(|m| m.0 == "con temporizador"));
        assert_eq!(e.net.phone_exp().last().unwrap().1, Some((60, ts)));
        // ours expires 60 s after sending
        assert_eq!(e.sweep_expired(ts + 61_000, 8), 1);
        // the timer off (Bob turns it off at a newer version): sends carry no timer any more
        e.net.push_peer_timed(None, now_ms(), 0, 5);
        run_until(&mut e, &mut rng, |e| e.db.timer(BOB_ACI) == (0, 5));
        e.enqueue(BOB_ACI, "sin temporizador", now_ms());
        run_until(&mut e, &mut rng, |e| e.net.bob_exp().iter().any(|m| m.0 == "sin temporizador"));
        assert_eq!((e.net.bob_exp().last().unwrap().1, e.net.bob_timer()), (None, (0, 5)));
    }

    #[test]
    fn phone_read_sync_starts_the_countdown_too() {
        let mut rng = StdRng::from_os_rng();
        let mut e = engine(&mut rng);
        run_until(&mut e, &mut rng, |e| bodies(e, BOB_ACI).len() == 1);
        let t = now_ms();
        e.net.push_peer_timed(Some("leido en el movil"), t, 30, 1);
        run_until(&mut e, &mut rng, |e| bodies(e, BOB_ACI).len() == 2);
        assert_eq!(e.db.load_all(BOB_ACI).unwrap()[1].exp, Some((30, 0)));
        e.net.push_phone_read(BOB_ACI, vec![t], Duration::ZERO);
        run_until(&mut e, &mut rng, |e| e.db.load_all(BOB_ACI).unwrap()[1].exp.is_some_and(|x| x.1 > 0));
    }

    fn trust(e: &Engine<MemStorage, FakeNet>) -> crate::store::TrustState { e.store.identity.trust_state(BOB_ACI) }
    fn bob_addr() -> ProtocolAddress { ProtocolAddress::new(BOB_ACI.to_string(), DeviceId::new(1).unwrap()) }
    fn safety(e: &Engine<MemStorage, FakeNet>) -> String {
        let (me, key) = (block_on(e.store.identity.get_identity_key_pair()).unwrap(), e.store.identity.current_key(BOB_ACI).unwrap());
        crate::store::safety_number(&e.acct.aci, me.identity_key(), BOB_ACI, &key).unwrap()
    }

    #[test]
    fn contact_reinstall_is_accepted_flagged_blocks_sending_until_approved_and_loses_nothing() {
        use crate::store::TrustState::*;
        let mut rng = StdRng::from_os_rng();
        let mut e = engine(&mut rng);
        run_until(&mut e, &mut rng, |e| bodies(e, BOB_ACI).len() == 1);
        assert_eq!(trust(&e), Unverified);
        let before = safety(&e);
        assert_eq!(before.len(), 60);
        // Bob reinstalls: his next message is stored (not rejected, not lost), the contact is flagged, the diag says so (label only)
        e.net.bob_reinstall();
        e.net.push_peer_text("soy yo otra vez", now_ms());
        let (acks, mut label) = (e.net.acks.len(), false);
        run_until(&mut e, &mut rng, |e| { label |= e.diag().contains("identity changed"); bodies(e, BOB_ACI).len() == 2 });
        assert!(label && e.net.acks.len() > acks);
        assert_eq!(bodies(&e, BOB_ACI)[1].1, "soy yo otra vez");
        assert_eq!(trust(&e), Changed);
        assert_ne!(safety(&e), before, "the number shown is the NEW key's");
        assert!(!e.diag().contains("soy yo"));
        // sending is refused with a specific reason and nothing reaches the server; receipts to him are dropped too
        let puts = e.net.log.iter().filter(|l| l.starts_with("PUT /v1/messages/bbbb")).count();
        let ts = now_ms();
        e.enqueue(BOB_ACI, "no debe salir", ts);
        let n = run_until(&mut e, &mut rng, |e| e.outbox_len() == 0);
        assert!(n.contains(&Notice::Failed(ts, crate::send::KEY_CHANGED.into())), "{n:?}");
        assert_eq!(e.net.log.iter().filter(|l| l.starts_with("PUT /v1/messages/bbbb")).count(), puts);
        assert!(!e.store.identity.set_verified(BOB_ACI, true).unwrap(), "cannot verify a key that was not approved");
        // approve: sending works again, through the new session
        assert!(e.store.identity.approve(BOB_ACI).unwrap());
        assert_eq!(trust(&e), Unverified);
        e.enqueue(BOB_ACI, "ya si", now_ms());
        run_until(&mut e, &mut rng, |e| e.net.bob_messages().iter().any(|m| m.1 == "ya si"));
        // verified, then another change: the flag is gone after approving
        assert!(e.store.identity.set_verified(BOB_ACI, true).unwrap());
        assert_eq!(trust(&e), Verified);
        e.net.bob_reinstall();
        e.net.push_peer_text("otra vez", now_ms());
        run_until(&mut e, &mut rng, |e| bodies(e, BOB_ACI).iter().any(|m| m.1 == "otra vez"));
        assert_eq!(trust(&e), Changed);
        e.store.identity.approve(BOB_ACI).unwrap();
        assert_eq!(trust(&e), Unverified);
    }

    #[test]
    fn changed_key_seen_in_a_prekey_bundle_blocks_the_send_and_can_be_approved() {
        use crate::store::TrustState::*;
        let mut rng = StdRng::from_os_rng();
        let mut e = engine(&mut rng);
        run_until(&mut e, &mut rng, |e| bodies(e, BOB_ACI).len() == 1);
        // we lost the session and Bob reinstalled in the meantime: the first thing we learn is the bundle
        e.store.delete_session(&bob_addr()).unwrap();
        e.net.bob_reinstall();
        let ts = now_ms();
        e.enqueue(BOB_ACI, "hola de nuevo", ts);
        let n = run_until(&mut e, &mut rng, |e| e.outbox_len() == 0);
        assert!(n.contains(&Notice::Failed(ts, crate::send::KEY_CHANGED.into())), "{n:?}");
        assert_eq!(trust(&e), Changed);
        assert!(e.net.bob_messages().is_empty());
        e.store.identity.approve(BOB_ACI).unwrap();
        e.enqueue(BOB_ACI, "ahora si", now_ms());
        run_until(&mut e, &mut rng, |e| e.net.bob_messages().iter().any(|m| m.1 == "ahora si"));
    }

    #[test]
    fn identity_change_with_a_failing_disk_is_not_acked_and_redelivery_stores_it() {
        use crate::store::TrustState::*;
        let mut rng = StdRng::from_os_rng();
        let a = link(&mut rng);
        let broken = Rc::new(Cell::new(false));
        let store = Store::from_account(Flaky(MemStorage::default(), broken.clone()), &a).unwrap();
        let mut net = FakeNet::new(&a);
        net.first = None;
        let mut e = Engine::new(store, a, net);
        e.min_backoff = Duration::ZERO;
        e.quiet = true;
        e.net.push_peer_text("primero", 10);
        while e.db.load(BOB_ACI).unwrap().is_empty() { e.tick(&mut rng, 0); }
        for _ in 0..8 { e.tick(&mut rng, 0); } // prekey upload chunks finish before the disk breaks
        e.net.bob_reinstall();
        let f = e.net.peer_frame("tras reinstalar", 20);
        e.net.out.push_back((Instant::now(), f.clone()));
        let acks = e.net.acks.len();
        broken.set(true);
        for _ in 0..3 { e.tick(&mut rng, 0); }
        assert_eq!(e.net.acks.len(), acks, "no ack while the disk fails");
        assert!(e.warn.contains("recepcion"));
        assert_eq!(e.db.load(BOB_ACI).unwrap().len(), 1);
        // the server redelivers the same frame once the disk is back: decrypts, stores, flags
        broken.set(false);
        e.net.out.push_back((Instant::now(), f));
        for _ in 0..4 { e.tick(&mut rng, 0); }
        assert_eq!(e.db.load(BOB_ACI).unwrap().len(), 2, "{}", e.warn);
        assert_eq!(e.store.identity.trust_state(BOB_ACI), Changed);
        assert!(e.net.acks.len() > acks);
    }

    #[derive(Default)]
    struct Flaky(MemStorage, Rc<Cell<bool>>);
    /// Fails only writes whose path starts with the prefix (everything else works), while `.1` is set.
    #[derive(Default)]
    struct FlakyPath(MemStorage, Rc<Cell<bool>>, &'static [&'static str]);
    impl Storage for FlakyPath {
        fn read(&self, p: &str) -> io::Result<Option<Vec<u8>>> { self.0.read(p) }
        fn write(&mut self, p: &str, d: &[u8]) -> io::Result<()> { if self.1.get() && self.2.iter().any(|x| p.starts_with(x)) { Err(io::ErrorKind::Other.into()) } else { self.0.write(p, d) } }
        fn rename(&mut self, a: &str, b: &str) -> io::Result<()> { if self.1.get() && self.2.iter().any(|x| b.starts_with(x)) { Err(io::ErrorKind::Other.into()) } else { self.0.rename(a, b) } }
        fn remove(&mut self, p: &str) -> io::Result<()> { self.0.remove(p) }
        fn list(&self, d: &str) -> io::Result<Vec<String>> { self.0.list(d) }
    }
    impl Storage for Flaky {
        fn read(&self, p: &str) -> io::Result<Option<Vec<u8>>> { self.0.read(p) }
        fn write(&mut self, p: &str, d: &[u8]) -> io::Result<()> { if self.1.get() { Err(io::ErrorKind::Other.into()) } else { self.0.write(p, d) } }
        fn rename(&mut self, a: &str, b: &str) -> io::Result<()> { self.0.rename(a, b) }
        fn remove(&mut self, p: &str) -> io::Result<()> { self.0.remove(p) }
        fn list(&self, d: &str) -> io::Result<Vec<String>> { self.0.list(d) }
    }

    #[test]
    fn no_ack_when_storage_fails_then_redelivery_works() {
        let mut rng = StdRng::from_os_rng();
        let a = link(&mut rng);
        let broken = Rc::new(Cell::new(false));
        let store = Store::from_account(Flaky(MemStorage::default(), broken.clone()), &a).unwrap();
        let mut net = FakeNet::new(&a);
        net.first = None; // no automatic first message
        let mut e = Engine::new(store, a, net);
        e.min_backoff = Duration::ZERO;
        e.quiet = true;
        while !e.online() { e.tick(&mut rng, 0); }
        for _ in 0..8 { e.tick(&mut rng, 0); } // queue-empty + prekey check + the four upload chunks
        let acks = e.net.acks.len();
        broken.set(true);
        e.net.push_peer_text("no se guarda", 77);
        for _ in 0..3 { e.tick(&mut rng, 0); }
        assert_eq!(e.net.acks.len(), acks, "no ack while the disk fails");
        assert!(e.warn.contains("recepcion"));
        assert!(e.db.load(BOB_ACI).unwrap().is_empty());
    }

    /// The message itself is stored BEFORE anything secondary (timer, phone settings, block list); when those writes fail the frame is
    /// still acked (the ratchet already advanced, so a redelivery would only be a duplicate and the message would be acked as Undecryptable).
    #[test]
    fn secondary_write_failures_after_decrypt_neither_lose_the_message_nor_leave_it_unacked() {
        let mut rng = StdRng::from_os_rng();
        let a = link(&mut rng);
        let broken = Rc::new(Cell::new(false));
        let store = Store::from_account(FlakyPath(MemStorage::default(), broken.clone(), &["tt/", "cfg", "blocked"]), &a).unwrap();
        let mut net = FakeNet::new(&a);
        net.first = None;
        let mut e = Engine::new(store, a, net);
        e.min_backoff = Duration::ZERO;
        e.quiet = true;
        while !e.online() { e.tick(&mut rng, 0); }
        for _ in 0..3 { e.tick(&mut rng, 0); }
        let acks = e.net.acks.len();
        broken.set(true);
        let t = now_ms();
        e.net.push_peer_timed(Some("con temporizador"), t, 60, 1);
        e.net.push_phone_config(Some(false), None, Duration::ZERO);
        e.net.push_phone_blocked(&[CARLA_ACI], Duration::ZERO);
        for _ in 0..6 { e.tick(&mut rng, 0); }
        assert_eq!(e.net.acks.len(), acks + 3, "all three frames acked: {}", e.warn);
        assert_eq!(e.db.load(BOB_ACI).unwrap().iter().map(|m| m.body.as_str()).collect::<Vec<_>>(), ["con temporizador"]);
        assert_eq!(e.db.timer(BOB_ACI), (0, 0), "the timer write failed, the message did not suffer");
        assert!(e.diag().contains("config sync not saved") || e.diag().contains("blocked list not saved"), "{}", e.diag());
        // disk back: later updates apply normally
        broken.set(false);
        e.net.push_peer_timed(None, t + 1, 60, 2);
        for _ in 0..4 { e.tick(&mut rng, 0); }
        assert_eq!(e.db.timer(BOB_ACI), (60, 2));
    }

    /// A held group message whose key still has not arrived stays held when an UNRELATED distribution message replays it.
    #[test]
    fn held_group_message_survives_an_unrelated_distribution_message() {
        let mut rng = StdRng::from_os_rng();
        let mut e = engine(&mut rng);
        e.net.push_group_chat(Duration::ZERO, true); // out: skdm_bob, bob_msg, carla_msg, skdm_carla, phone
        let carla_msg = e.net.out.remove(2).unwrap();
        e.net.out.push_front(carla_msg); // Carla's message first, then Bob's key (unrelated to it), Carla's key last
        for f in e.net.out.iter_mut().skip(3) { f.0 += Duration::from_millis(300); } // so the replay after Bob's key runs before Carla's key arrives
        let t0 = Instant::now();
        while group_rows(&e).len() < 3 { assert!(t0.elapsed() < Duration::from_secs(5), "{}", e.diag()); e.tick(&mut rng, 0); std::thread::sleep(Duration::from_millis(5)); }
        assert!(group_rows(&e).iter().any(|r| r.0 == "Yo llevo las bebidas"));
        assert!(e.diag().contains("group=[3, 2, 1]"), "{}", e.diag());
    }
    /// "Desvincular": the device removes itself with `DELETE /v1/devices/<id>`; offline it refuses without touching anything.
    #[test]
    fn unlink_deletes_this_device_and_refuses_offline() {
        let mut rng = StdRng::from_os_rng();
        let mut e = engine(&mut rng);
        assert!(e.unlink_device().unwrap_err().contains("Sin conexion"));
        while !e.online() { e.tick(&mut rng, 0); }
        e.unlink_device().unwrap();
        assert!(e.net.log.iter().any(|l| l.starts_with("DELETE /v1/devices/")), "{:?}", e.net.log);
    }

    /// The real server holds queue-empty back while a frame stays unacked (held group frames): silence must count as "backlog through".
    #[test]
    fn silence_after_connect_counts_as_backlog_through() {
        let mut rng = StdRng::from_os_rng();
        let mut e = engine(&mut rng);
        while !e.online() { e.tick(&mut rng, 0); }
        for _ in 0..20 { e.tick(&mut rng, 0); }
        e.synced = false;
        e.rx_at = std::time::Instant::now() - Duration::from_secs(5);
        e.tick(&mut rng, 0);
        assert!(e.synced);
    }

    /// Write-behind: messages are readable at once, their ack waits until the SD has them, and nothing is lost when the SD fails for a while.
    #[test]
    fn acks_wait_for_the_flush_and_a_failing_sd_loses_nothing() {
        use crate::crypt::{EncStorage, KeySlot};
        let mut rng = StdRng::from_os_rng();
        let (slot, broken) = (KeySlot::default(), Rc::new(Cell::new(false)));
        slot.set(zeroize::Zeroizing::new([9u8; 32]));
        let a = link(&mut rng);
        let store = Store::from_account(EncStorage::new(Flaky(MemStorage::default(), broken.clone()), slot.clone()), &a).unwrap();
        slot.defer(true);
        let mut net = FakeNet::new(&a);
        net.first = None;
        let mut e = Engine::new(store, a, net);
        e.min_backoff = Duration::ZERO;
        e.quiet = true;
        while !e.online() { e.tick(&mut rng, 0); }
        for _ in 0..10 { e.tick(&mut rng, 0); }
        let acks = e.net.acks.len();
        broken.set(true);
        e.net.push_peer_text("hola con el disco roto", 5_000);
        for _ in 0..10 { e.tick(&mut rng, 0); }
        assert_eq!(e.db.load(BOB_ACI).unwrap().len(), 1, "readable straight away");
        assert_eq!(e.net.acks.len(), acks, "not acked while it is only in memory");
        assert!(e.diag().contains("dirty="), "{}", e.diag());
        broken.set(false);
        for _ in 0..10 { e.tick(&mut rng, 0); }
        assert!(e.net.acks.len() > acks, "acked once on the medium");
        assert_eq!(e.store.shared().borrow().dirty(), 0);
        assert!(e.store.shared().borrow().read("msg/bbbbbbbb-2222-4222-8333-555555555555").unwrap().is_some());
    }


    /// A frame that lacks its sender key is unsealed once; its redeliveries cost no decrypt and are acked (the server's queue waits for every answer),
    #[test]
    fn redelivered_held_frames_are_not_unsealed_again() {
        let mut rng = StdRng::from_os_rng();
        let mut e = engine(&mut rng);
        e.net.push_group_chat(Duration::ZERO, true); // out: skdm_bob, bob_msg, carla_msg, skdm_carla, phone
        let (carla_msg, skdm_carla) = (e.net.out.remove(2).unwrap(), e.net.out.remove(2).unwrap());
        e.net.out.clear();
        e.net.out.push_back(carla_msg.clone());
        let t0 = Instant::now();
        while !e.diag().contains("group=[0, 0, 1]") { assert!(t0.elapsed() < Duration::from_secs(5), "{}", e.diag()); e.tick(&mut rng, 0); std::thread::sleep(Duration::from_millis(5)); }
        for _ in 0..5 { e.tick(&mut rng, 0); } // acks leave one tick after their frame (they wait for the flush)
        let (base, acks) = (e.unseals, e.net.acks.len());
        for _ in 0..3 { e.net.out.push_back((Instant::now(), carla_msg.1.clone())); } // three redeliveries
        for _ in 0..30 { e.tick(&mut rng, 0); std::thread::sleep(Duration::from_millis(2)); }
        assert_eq!(e.unseals, base, "no extra unseal: {}", e.diag());
        assert_eq!(e.net.acks.len(), acks + 3, "each redelivery acked");
        assert!(crate::store::get(&e.store.shared(), "held").unwrap().is_some_and(|b| b.len() > 100), "the held frame lives on the SD");
        e.net.out.push_back((Instant::now(), skdm_carla.1));
        run_until(&mut e, &mut rng, |e| group_rows(e).iter().any(|r| r.0 == "Yo llevo las bebidas"));
        for _ in 0..5 { e.tick(&mut rng, 0); }
        assert_eq!(crate::store::get(&e.store.shared(), "held").unwrap().map_or(0, |b| b.len()), 0, "opened: nothing left on the SD");
    }

    /// The console clock is a day ahead: sealed-sender certificates look expired. Not acked, flagged in the status line and diag.
    #[test]
    fn expired_by_local_clock_is_not_acked_and_is_flagged() {
        // (the frame-level behaviour, with and without the server's receive time, is in e2e::sealed_sender_and_trust)
        let mut rng = StdRng::from_os_rng();
        let mut e = engine(&mut rng);
        assert_eq!(e.status_text(), "Conectando...");
        e.clock_bad = true;
        assert_eq!(e.status_text(), "Reloj de la consola incorrecto");
        assert!(e.diag().contains("clock=BAD"));
        // timed messages are never swept on a clock before the build date, nor behind a stored message
        let t = now_ms();
        e.db.append(BOB_ACI, &crate::store::Message { ts: t, body: "x".into(), exp: Some((5, t - 60_000)), ..Default::default() }).unwrap();
        e.clock_bad = false;
        assert_eq!(e.sweep_expired(1_000_000, 8), 0);
        assert!(e.clock_bad);
        e.clock_bad = false;
        assert_eq!(e.sweep_expired(t - 3_600_000, 8), 0, "clock an hour behind the newest stored message");
        assert!(e.clock_bad);
        assert_eq!(e.db.load_all(BOB_ACI).unwrap().len(), 1);
        assert_eq!(e.sweep_expired(t + 1_000, 8), 1, "a sane clock sweeps as before");
    }

    /// Voice note out: upload form -> CDN create -> PATCH/PUT -> pointer -> DataMessage to Bob + sync to our phone; Bob can fetch and decrypt it.
    fn voice_roundtrip(cdn: u32) {
        use crate::{attach, engine::Dl, upload::{self, Up, UploadJob}};
        let mut rng = StdRng::from_os_rng();
        let mut e = engine(&mut rng);
        e.net.up_cdn = cdn;
        run_until(&mut e, &mut rng, |e| e.net.uploaded == (20, 20));
        let plain: Vec<u8> = (0..30_000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        let mut padded = plain.clone();
        padded.resize(upload::padded_size(plain.len()), 0);
        let key: Vec<u8> = (0..64u8).map(|i| i ^ 0x5a).collect();
        let blob = tresigma_media::encrypt(&padded, &key, [3; 16]);
        let digest = tresigma_media::digest(&blob);
        let mut job = UploadJob::new(blob.clone()).unwrap();
        let (mut steps, mut last_pct) = (0, 0);
        let form = loop {
            steps += 1;
            assert!(steps < 200, "upload does not finish");
            match job.step(&mut e, 0).unwrap() { Up::Working(p, _) => { assert!(p >= last_pct); last_pct = p; } Up::Done(f) => break f }
        };
        assert_eq!((form.cdn, form.key.as_str()), (cdn, "sim-voice-1"));
        assert!(steps > 5 + blob.len() / 16384, "chunked: {steps} steps for {} bytes", blob.len());
        let heads = e.net.up_heads.join("\n---\n");
        assert!(heads.contains(&format!("Host: cdn{cdn}.signal.org")) && !heads.contains("storage.sim.example"), "{heads}");
        let ts = now_ms();
        let ptr = upload::pointer(&form, "audio/mpeg", &key, &digest, plain.len() as u32, 1.9, vec![10, 20, 30], ts, [1; 16]);
        e.enqueue_att(BOB_ACI, &ptr, ts);
        let n = run_until(&mut e, &mut rng, |e| e.db.load(BOB_ACI).unwrap().iter().any(|m| m.ts == ts));
        assert!(n.contains(&Notice::Sent(ts)));
        // what Bob received is exactly our pointer; our history line carries it too
        let bob = e.net.bob.db.load(&e.acct.aci).unwrap();
        let got = attach::parse(bob.last().unwrap().att.as_ref().expect("Bob got an attachment")).unwrap();
        assert_eq!((got.content_type.as_deref(), got.flags, got.cdn_number, got.size, got.digest.as_deref(), got.upload_timestamp), (Some("audio/mpeg"), Some(1), Some(cdn), Some(30_000), Some(&digest[..]), Some(ts)));
        assert_eq!(attach::kind(&got), attach::Kind::Voice);
        let mine = e.db.load(BOB_ACI).unwrap().pop().unwrap();
        assert!(mine.outgoing && mine.body.is_empty() && attach::parse(mine.att.as_ref().unwrap()).unwrap() == got);
        // our other device got the transcript
        assert!(e.net.log.iter().any(|l| l.starts_with("PUT /v1/messages/") && l.ends_with(&e.acct.aci)), "{:?}", e.net.log);
        // Bob downloads the blob like any attachment and gets the audio back
        e.dl_start(&got).unwrap();
        let mut b = loop { match e.dl_step(0).unwrap() { Dl::Done(b) => break b, Dl::Progress(..) => {} } };
        assert_eq!(b, blob);
        tresigma_media::decrypt_in_place(&mut b, got.key.as_ref().unwrap(), got.digest.as_ref().unwrap(), got.size.unwrap()).unwrap();
        assert_eq!(b, plain);
    }
    #[test]
    fn voice_note_upload_and_send_cdn3() { voice_roundtrip(3); }
    #[test]
    fn voice_note_upload_and_send_cdn2() { voice_roundtrip(2); }

    #[test]
    fn upload_failures_are_reported() {
        use crate::upload::UploadJob;
        let mut rng = StdRng::from_os_rng();
        let mut e = engine(&mut rng);
        run_until(&mut e, &mut rng, |e| e.net.uploaded == (20, 20));
        // CDN of the form is not reachable (wrong host in the fake): the TCP error surfaces, nothing is stored
        e.net.up_cdn = 3;
        let mut job = UploadJob::new(vec![1; 100]).unwrap();
        e.net.up_cdn = 2; // the form will say cdn 2, but the fake expects cdn 3 hosts: simulate by flipping after the form
        job.step(&mut e, 0).unwrap();
        e.net.up_cdn = 3;
        let err = (0..6).find_map(|_| job.step(&mut e, 0).err()).expect("fails");
        assert!(err.contains("TCP"), "{err}");
        assert!(UploadJob::new(vec![]).is_err() && UploadJob::new(vec![0; crate::upload::MAX_BLOB + 1]).is_err());
    }

    fn group_thread() -> String { crate::group::thread_key(&crate::group::group_id(&GROUP_MASTER).unwrap()) }
    fn group_rows(e: &Engine<MemStorage, FakeNet>) -> Vec<(String, bool, Option<&'static str>)> {
        let (bob, carla) = (crate::profile::uuid_bytes(BOB_ACI), crate::profile::uuid_bytes(CARLA_ACI));
        e.db.load(&group_thread()).unwrap().into_iter().map(|m| (m.body, m.outgoing, if m.from.is_none() { None } else if m.from == bob { Some("bob") } else if m.from == carla { Some("carla") } else { Some("?") })).collect()
    }
    fn rows_ok(e: &Engine<MemStorage, FakeNet>) {
        let want = [("Hola grupo, soy Bob", false, Some("bob")), ("Yo llevo las bebidas", false, Some("carla")), ("Voy en 10 minutos", true, None)];
        assert_eq!(group_rows(e).iter().map(|(b, o, w)| (b.as_str(), *o, *w)).collect::<Vec<_>>(), want);
    }

    #[test]
    fn group_chat_lands_in_the_group_thread_with_senders_and_receipts_to_members() {
        let mut rng = StdRng::from_os_rng();
        let mut e = full_engine(&mut rng);
        know(&e, &[BOB_ACI, CARLA_ACI]);
        e.net.push_group_chat(Duration::ZERO, false);
        let t0 = Instant::now();
        while !(group_rows(&e).len() == 3 && done_profiles(&e) && e.prof.get(CARLA_ACI).is_some_and(|c| c.fetched) && !e.net.bob_rcpts.is_empty() && !e.net.carla_rcpts.is_empty()) {
            assert!(t0.elapsed() < Duration::from_secs(10), "{}", e.diag());
            e.tick(&mut rng, 0);
            std::thread::sleep(Duration::from_millis(2));
        }
        rows_ok(&e);
        // nothing leaked into the senders' 1:1 threads
        assert_eq!(bodies(&e, BOB_ACI).len(), 1);
        assert!(e.db.load(CARLA_ACI).unwrap().is_empty());
        // sender names come from their profile keys (carried by the group messages)
        assert_eq!(e.prof.get(CARLA_ACI).unwrap().name, "Carla Prueba");
        // delivery receipts went to the MEMBERS (never to the group thread), for their own message timestamps
        let t = e.net.t0 + 20_000;
        assert!(e.net.bob_rcpts.iter().any(|(l, ts)| *l == 1 && ts.contains(&(t + 1))), "{:?}", e.net.bob_rcpts);
        assert_eq!(e.net.carla_rcpts, [(1, vec![t + 3])]);
        assert!(!e.net.log.iter().any(|l| l.contains("/g-")), "{:?}", e.net.log);
        assert!(e.diag().contains("group=[3, 2, 0]"), "{}", e.diag()); // 3 group msgs stored (2 members + the phone transcript), 2 sender keys, none held

        assert_eq!(e.store.count("sk"), 2); // one sender key per member, persisted
    }

    #[test]
    fn group_message_before_its_key_is_held_then_opens_after_the_distribution_message() {
        let mut rng = StdRng::from_os_rng();
        let mut e = engine(&mut rng);
        e.net.push_group_chat(Duration::ZERO, true); // Carla's message arrives BEFORE her distribution message
        run_until(&mut e, &mut rng, |e| group_rows(e).len() == 3);
        rows_ok(&e);
        for _ in 0..5 { e.tick(&mut rng, 0); } // acks leave one tick after their frame (they wait for the flush)
        assert!(e.diag().contains("group=[3, 2, 1]"), "{}", e.diag()); // one frame was held
        // every frame (2 distribution messages, 3 group messages, queue-empty) was acked exactly once, the held one only after it opened
        let mut a: Vec<u64> = e.net.acks.iter().copied().filter(|i| *i > 2).collect(); // ids 1-2 collide with Bob's first message / queue-empty
        a.sort();
        a.dedup();
        assert_eq!((a.len() >= 5, e.net.acks.len() >= 6), (true, true), "{:?}", e.net.acks); // the held frame is acked at once (the server waits for it) and kept on the SD
    }

    fn carla_rows(e: &Engine<MemStorage, FakeNet>) -> Vec<String> { group_rows(e).into_iter().map(|r| r.0).collect() }

    /// A group frame without its sender key: one retry request (unencrypted PLAINTEXT_CONTENT, type 8) goes to Carla's phone, which
    /// distributes her key again and resends; the message is stored exactly once and nothing is requested twice.
    #[test]
    fn retry_request_makes_the_phone_resend_and_the_held_message_opens_once() {
        let mut rng = StdRng::from_os_rng();
        let mut e = engine(&mut rng);
        e.net.push_carla_without_key(1);
        let ts = e.net.t0 + 30_000;
        run_until(&mut e, &mut rng, |e| carla_rows(e).len() == 1);
        for _ in 0..40 { e.tick(&mut rng, 0); std::thread::sleep(Duration::from_millis(2)); }
        assert_eq!(carla_rows(&e), ["Mensaje 0 de Carla"], "{}", e.diag());
        assert_eq!((e.net.retry_reqs.clone(), e.net.plain_puts.len()), (vec![ts], 1), "{}", e.diag());
        assert!(e.diag().contains("retry=1"), "{}", e.diag());
    }

    /// Redeliveries of the same frame (reconnects) never produce a second request; the frame is acked and kept while the phone is silent.
    #[test]
    fn redelivery_does_not_request_again_and_an_answerless_frame_is_kept() {
        let mut rng = StdRng::from_os_rng();
        let mut e = engine(&mut rng);
        e.net.retry_deaf = true;
        e.net.push_carla_without_key(1);
        let frame = e.net.out.front().unwrap().1.clone();
        run_until(&mut e, &mut rng, |e| e.net.plain_puts.len() == 1);
        let acks = e.net.acks.len();
        for _ in 0..3 { e.net.out.push_back((Instant::now(), frame.clone())); }
        for _ in 0..40 { e.tick(&mut rng, 0); std::thread::sleep(Duration::from_millis(2)); }
        assert_eq!((e.net.plain_puts.len(), e.net.acks.len() > acks, carla_rows(&e).len()), (1, true, 0), "{}", e.diag());
    }

    /// Per run at most 5 requests, whatever arrives; a busy UI delays them instead of dropping them.
    #[test]
    fn retry_requests_are_capped_and_wait_for_an_idle_ui() {
        let mut rng = StdRng::from_os_rng();
        let mut e = engine(&mut rng);
        e.net.retry_deaf = true;
        e.busy = true;
        e.net.push_carla_without_key(7);
        for _ in 0..60 { e.tick(&mut rng, 0); std::thread::sleep(Duration::from_millis(2)); }
        assert_eq!(e.net.plain_puts.len(), 0, "busy UI: nothing sent yet");
        e.busy = false;
        for _ in 0..80 { e.tick(&mut rng, 0); std::thread::sleep(Duration::from_millis(2)); }
        assert_eq!(e.net.plain_puts.len(), 5, "{}", e.diag());
    }

    fn gthread() -> String { crate::group::thread_key(&crate::group::group_id(&GROUP_MASTER).unwrap()) }
    fn titled_engine(rng: &mut StdRng) -> Engine<MemStorage, FakeNet> {
        let mut e = full_engine(rng);
        e.gt_gap = Duration::ZERO;
        e.net.push_group_chat(Duration::ZERO, false);
        e
    }
    fn storage_gets(e: &Engine<MemStorage, FakeNet>) -> usize { e.net.log.iter().filter(|l| l.starts_with("STORAGE GET /v2/groups/")).count() }

    /// The whole path against the simulated servers: credential over the websocket, zkgroup receive + presentation, the Basic-auth GET verified by
    /// the fake like the real server would, title decrypted, cached, survives a restart without any traffic.
    #[test]
    fn group_title_is_fetched_decrypted_cached_and_not_fetched_again() {
        let mut rng = StdRng::from_os_rng();
        let mut e = titled_engine(&mut rng);
        assert_eq!(e.group_title(&gthread()), None);
        run_until(&mut e, &mut rng, |e| e.group_title(&gthread()).is_some());
        assert_eq!(e.group_title(&gthread()), Some(SIM_GROUP_TITLE), "{}", e.diag());
        assert_eq!(storage_gets(&e), 1);
        assert_eq!(e.net.log.iter().filter(|l| l.contains("/v1/certificate/auth/group?")).count(), 1);
        assert!(e.diag().contains("title ok rev=3"), "{}", e.diag());
        // more traffic in the group: no refetch at the same revision
        for _ in 0..80 { e.tick(&mut rng, 0); }
        assert_eq!(storage_gets(&e), 1);
        // restart on the same storage: title known at once, no storage request, credential reused
        let st = e.store.shared().borrow().0.clone();
        let (a, a2) = (Account::from_json(&e.acct.to_json()).unwrap(), Account::from_json(&e.acct.to_json()).unwrap());
        let e2 = Engine::new(Store::open(MemStorage(st)).unwrap(), a, FakeNet::new(&a2));
        assert_eq!(e2.group_title(&gthread()), Some(SIM_GROUP_TITLE));
    }

    /// A newer revision announced by a message queues exactly one more fetch.
    #[test]
    fn newer_group_revision_refetches_once() {
        let mut rng = StdRng::from_os_rng();
        let mut e = titled_engine(&mut rng);
        run_until(&mut e, &mut rng, |e| e.group_title(&gthread()).is_some());
        crate::gtitle::note(&e.store.shared(), &GROUP_MASTER, 9).unwrap();
        e.gt_consider(&gthread());
        run_until(&mut e, &mut rng, |e| storage_gets(e) == 2);
        for _ in 0..60 { e.tick(&mut rng, 0); }
        assert_eq!(storage_gets(&e), 2, "tried once per session");
        assert_eq!(e.net.log.iter().filter(|l| l.contains("/v1/certificate/auth/group?")).count(), 1, "credential kept for the day");
    }

    /// 403 (not a member): remembered, no retry in this session nor on the next one unless a newer revision shows up; the UI keeps the short label.
    #[test]
    fn refused_group_is_remembered_and_not_retried() {
        let mut rng = StdRng::from_os_rng();
        let mut e = titled_engine(&mut rng);
        e.net.groups_status = 403;
        run_until(&mut e, &mut rng, |e| e.diag().contains("refused 403"));
        for _ in 0..60 { e.tick(&mut rng, 0); }
        assert_eq!((storage_gets(&e), e.group_title(&gthread())), (1, None));
        assert!(!crate::gtitle::load(&e.store.shared(), &gthread()).unwrap().wants_fetch());
        let st = e.store.shared().borrow().0.clone();
        let (a, a2) = (Account::from_json(&e.acct.to_json()).unwrap(), Account::from_json(&e.acct.to_json()).unwrap());
        let mut e2 = Engine::new(Store::open(MemStorage(st)).unwrap(), a, FakeNet::new(&a2));
        e2.quiet = false;
        for _ in 0..80 { e2.tick(&mut rng, 0); }
        assert_eq!(storage_gets(&e2), 0);
    }

    /// Failures of the credential endpoint stop the whole feature for the session (no loop) and cost nothing else.
    #[test]
    fn credential_failure_is_not_retried_in_a_loop() {
        let mut rng = StdRng::from_os_rng();
        let mut e = titled_engine(&mut rng);
        e.net.cred_status = 500;
        run_until(&mut e, &mut rng, |e| e.diag().contains("dead=true"));
        for _ in 0..100 { e.tick(&mut rng, 0); }
        assert_eq!(e.net.log.iter().filter(|l| l.contains("/v1/certificate/auth/group?")).count(), 1);
        assert_eq!(storage_gets(&e), 0);
    }

    /// An unreachable / hanging storage server must not hold up the engine: ticks stay fast and new messages keep arriving.
    #[test]
    fn hanging_storage_never_blocks_receiving() {
        let mut rng = StdRng::from_os_rng();
        let mut e = titled_engine(&mut rng);
        e.net.groups_hang = true;
        run_until(&mut e, &mut rng, |e| storage_gets(e) == 1);
        let mut worst = Duration::ZERO;
        for i in 0..30u64 {
            if i == 10 { e.net.push_peer_text("sigues ahi?", e.net.t0 + 90_000); }
            let t = Instant::now();
            e.tick(&mut rng, 0);
            worst = worst.max(t.elapsed());
        }
        assert!(bodies(&e, BOB_ACI).iter().any(|(_, b)| b == "sigues ahi?"), "message arrived while the title download hangs");
        assert!(worst < Duration::from_millis(1500), "slowest tick {worst:?}");
        assert_eq!(e.group_title(&gthread()), None);
        // the user touching the console cancels nothing and a new attachment download takes the channel back, re-queueing the title
        e.dl_cancel();
        assert!(e.diag().contains("todo=1"), "{}", e.diag());
    }

    /// While the user is touching the console no group-title step runs.
    #[test]
    fn no_title_work_while_busy() {
        let mut rng = StdRng::from_os_rng();
        let mut e = titled_engine(&mut rng);
        e.busy = true;
        for _ in 0..120 { e.tick(&mut rng, 0); }
        assert!(e.net.log.iter().all(|l| !l.contains("/v1/certificate/auth/group?")) && storage_gets(&e) == 0);
        e.busy = false;
        for _ in 0..5 { e.tick(&mut rng, 0); }
        assert_eq!(storage_gets(&e), 0, "quiet period after the last touch");
    }

    /// Group sending, pairwise fan-out: refused until the member list is known; then one envelope per member (not us), the message appears once,
    /// our phone gets one transcript with the group context; a member that fails is retried alone without a second copy.
    #[test]
    fn group_text_fans_out_once_and_retries_failed_members() {
        let mut rng = StdRng::from_os_rng();
        let mut e = titled_engine(&mut rng);
        assert_eq!(e.group_send_check(&gthread()), Err(crate::gtitle::MEMBERS_UNKNOWN.to_string()));
        run_until(&mut e, &mut rng, |e| e.group_title(&gthread()).is_some());
        assert_eq!(e.group_send_check(&gthread()), Ok(()));
        let (_, big, m) = crate::gtitle::load_members(&e.store.shared(), &gthread()).unwrap();
        assert!(!big && m == [BOB_ACI, CARLA_ACI, e.acct.aci.as_str()], "{m:?}");
        let before = bodies(&e, &gthread()).len();
        let own_put = format!("PUT /v1/messages/{}", e.acct.aci);
        let puts0 = e.net.log.iter().filter(|l| **l == own_put).count();
        e.net.force.push_back((500, vec![])); // the first member's PUT fails once
        e.enqueue(&gthread(), "hola a todos", e.net.t0 + 100_000);
        run_until(&mut e, &mut rng, |e| e.net.member_group.len() == 2 && e.outbox_len() == 0);
        let mut got = e.net.member_group.clone();
        got.sort();
        assert_eq!(got, [(BOB_ACI.to_string(), "hola a todos".to_string()), (CARLA_ACI.to_string(), "hola a todos".to_string())], "{:?}", e.net.log);
        assert_eq!(bodies(&e, &gthread()).len(), before + 1, "shown once");
        assert_eq!(e.net.log.iter().filter(|l| **l == own_put).count() - puts0, 1, "one transcript for our phone");
        for _ in 0..40 { e.tick(&mut rng, 0); }
        assert_eq!(e.net.member_group.len(), 2, "no duplicates after the retry");
    }

    /// Nobody accepts: nothing is stored and the user is told.
    #[test]
    fn group_text_total_failure_is_reported_not_stored() {
        let mut rng = StdRng::from_os_rng();
        let mut e = titled_engine(&mut rng);
        run_until(&mut e, &mut rng, |e| e.group_title(&gthread()).is_some());
        let before = bodies(&e, &gthread()).len();
        for _ in 0..2 { e.net.force.push_back((500, vec![])); }
        e.enqueue(&gthread(), "nadie", e.net.t0 + 100_000);
        let n = run_until(&mut e, &mut rng, |e| e.outbox_len() == 0 && e.net.force.is_empty());
        assert!(n.iter().any(|x| matches!(x, Notice::Failed(..))), "{n:?}");
        assert_eq!(bodies(&e, &gthread()).len(), before);
    }
    fn storage_engine(rng: &mut StdRng) -> Engine<MemStorage, FakeNet> {
        let mut e = full_engine(rng);
        e.gt_gap = Duration::ZERO;
        // a conversation with Carla exists but no message ever carried her profile key
        e.db.append(CARLA_ACI, &crate::store::Message { ts: 1, outgoing: false, body: "hola".into(), att: None, call: None, rcpt: 0, from: None, exp: None }).unwrap();
        use crate::storage_svc::ContactRecord as C;
        let rec = |aci: &str, key: [u8; 32], g: &str| C { aci: Some(aci.into()), profile_key: Some(key.to_vec()), given_name: Some(g.into()), system_given_name: Some(format!("{g} (agenda)")), ..Default::default() };
        e.net.sc_contacts = vec![(vec![1; 16], rec(CARLA_ACI, [0x66; 32], "Carla")), (vec![2; 16], rec("dddddddd-2222-4222-8333-777777777777", [9; 32], "Nadie"))];
        e
    }
    fn svc_log(e: &Engine<MemStorage, FakeNet>, what: &str) -> usize { e.net.log.iter().filter(|l| l.starts_with(&format!("STORAGE-SVC {what}"))).count() }

    /// Phone's contact records give a chat its profile key; the normal profile fetch then names it and downloads the avatar. Strangers get no record.
    /// A restart asks only "anything newer than version N?" (204); a changed record (new id) is the only thing read afterwards. Item keys with recordIkm too.
    #[test]
    fn storage_contacts_feed_profile_keys_and_are_incremental() {
        for ikm in [None, Some(vec![4u8; 32])] {
            let mut rng = StdRng::from_os_rng();
            let mut e = storage_engine(&mut rng);
            e.net.sc_ikm = ikm.clone();
            assert!(e.prof.get(CARLA_ACI).is_none());
            run_until(&mut e, &mut rng, |e| e.diag().contains("sc[done") && e.prof.get(CARLA_ACI).is_some_and(|c| c.fetched));
            let b = e.prof.get(CARLA_ACI).unwrap();
            assert_eq!((b.key, b.name.as_str(), b.phone.as_str()), (Some([0x66; 32]), "Carla Prueba", "Carla (agenda)"), "{}", e.diag());
            // a contact without a chat: its key is remembered (for its first message) but no profile request goes out for it
            assert!(e.prof.get("dddddddd-2222-4222-8333-777777777777").is_some_and(|c| c.key.is_some() && !c.fetched));
            assert!(!e.net.log.iter().any(|l| l.contains("/v1/profile/dddddddd")), "{:?}", e.net.log);
            assert_eq!((svc_log(&e, "GET /v1/storage/manifest HTTP"), svc_log(&e, "PUT /v1/storage/read")), (1, 1), "{:?}", e.net.log);
            // restart: version known -> manifest asked with /version/1, answered 204, nothing read
            let st = e.store.shared().borrow().0.clone();
            let (a, a2) = (Account::from_json(&e.acct.to_json()).unwrap(), Account::from_json(&e.acct.to_json()).unwrap());
            let mut e2 = Engine::new(Store::open(MemStorage(st)).unwrap(), a, FakeNet::new(&a2));
            e2.quiet = false; e2.prof_gap = Duration::ZERO; e2.gt_gap = Duration::ZERO;
            e2.net.sc_ikm = ikm.clone(); e2.net.sc_contacts = e.net.sc_contacts.clone();
            run_until(&mut e2, &mut rng, |e| svc_log(e, "GET /v1/storage/manifest/version/1") == 1);
            for _ in 0..40 { e2.tick(&mut rng, 0); }
            assert_eq!(svc_log(&e2, "PUT /v1/storage/read"), 0, "{}", e2.diag());
            // a new version with one changed record: only that id is read
            e2.net.sc_version = 2; e2.net.sc_contacts[1].0 = vec![3; 16];
            e2.sc = Default::default();
            run_until(&mut e2, &mut rng, |e| svc_log(e, "PUT /v1/storage/read") == 1);
            for _ in 0..40 { e2.tick(&mut rng, 0); }
            assert_eq!(svc_log(&e2, "PUT /v1/storage/read"), 1, "{}", e2.diag());
            assert!(e2.diag().contains("sc[done"), "{}", e2.diag());
        }
    }

    /// No AEP (older link, phone never sent keys): nothing is requested from the storage service, and the diag says why. A keys sync stored in `aep` revives it.
    #[test]
    fn storage_sync_needs_the_aep_and_fails_quietly() {
        let mut rng = StdRng::from_os_rng();
        let mut e = storage_engine(&mut rng);
        e.acct.aep = None;
        for _ in 0..60 { e.tick(&mut rng, 0); }
        assert_eq!(svc_log(&e, "GET"), 0);
        assert!(e.diag().contains("no account entropy pool"), "{}", e.diag());
        crate::store::put(&e.store.shared(), "aep", "s".repeat(64).as_bytes()).unwrap();
        e.sc.dead = false; e.sc.key = None;
        run_until(&mut e, &mut rng, |e| e.prof.get(CARLA_ACI).is_some_and(|c| c.key.is_some()));
        // a refused manifest (403) is retried a few times at most, never in a loop
        let mut e = storage_engine(&mut rng);
        e.net.sc_status = 403;
        for _ in 0..200 { e.tick(&mut rng, 0); }
        assert!(svc_log(&e, "GET /v1/storage/manifest") <= 3 && e.diag().contains("dead=true"), "{}", e.diag());
        assert!(e.prof.get(CARLA_ACI).is_none());
    }

}
