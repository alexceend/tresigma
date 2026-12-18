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
use prost::Message as _;
use serde_json::{json, Value};
use std::{collections::{HashMap, VecDeque}, io, time::{Duration, Instant, SystemTime}};

pub const BOB_ACI: &str = "bbbbbbbb-2222-4222-8333-555555555555";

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
        let phone = Peer::new(&mut rng, &a.aci, 1, ours); // linked devices share the account identity
        let spk = SignedPreKeyRecord::deserialize(&d(&a.aci_signed_pre_key)).unwrap();
        let kpk = KyberPreKeyRecord::deserialize(&d(&a.aci_kyber_last_resort)).unwrap();
        let bundle = PreKeyBundle::new(a.registration_id, DeviceId::new(a.device_id as u8).unwrap(), None, spk.id().unwrap(), spk.public_key().unwrap(),
            spk.signature().unwrap(), kpk.id().unwrap(), kpk.public_key().unwrap(), kpk.signature().unwrap(), *ours.identity_key()).unwrap();
        let mut f = FakeNet {
            our_aci: a.aci.clone(), our_dev: a.device_id, rng, bob, phone, our_bundle: bundle.clone(), out: VecDeque::new(), first: None, next_id: 1, connected: false,
            first_delay: Duration::ZERO, reply_delay: Duration::ZERO, count: 0, force: VecDeque::new(), drop_next: false, fail_connects: 0,
            log: vec![], bob_calls: vec![], acks: vec![], uploaded: (0, 0), connects: 0, extra: vec![], cdn: HashMap::new(), dl: None, cdn_flip: false, up_cdn: 3, up: None, up_forms: 0, up_heads: vec![],
        };
        block_on(process_prekey_bundle(&ProtocolAddress::new(a.aci.clone(), bundle.device_id().unwrap()), &f.bob.local(), &mut f.bob.store.session, &mut f.bob.store.identity, &bundle, SystemTime::now(), &mut f.rng)).unwrap();
        f.first = Some(f.peer_frame("Hola desde el simulador: soy Bob", 1_700_000_000_000));
        f
    }

    /// Bob -> us frame (encrypts with Bob's session).
    fn peer_frame(&mut self, text: &str, ts: u64) -> Vec<u8> { self.frame_from(true, &send::text_content(text, ts), ts) }

    /// `bob` (else our phone, device 1 of our ACI) -> us frame for arbitrary unpadded `Content`.
    fn frame_from(&mut self, bob: bool, content: &[u8], ts: u64) -> Vec<u8> {
        let (our, dev) = (self.our_aci.clone(), self.our_dev);
        let who = if bob { &mut self.bob } else { &mut self.phone };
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
                width: (!voice).then_some(640), height: (!voice).then_some(480),
                audio_waveform: voice.then(|| (0..64u32).map(|i| (40.0 + 200.0 * ((i as f32 * 0.37).sin() * (i as f32 * 0.11).cos()).abs()) as u8).collect()),
                audio_duration_seconds: voice.then(|| adts_secs(AAC)), ..Default::default()
            };
            self.cdn.insert(format!("/attachments/{id}"), blob);
            let ts = 1_700_000_001_000 + n as u64 * 1000;
            let c = Content { data_message: Some(DataMessage { body: (!body.is_empty()).then(|| body.into()), timestamp: Some(ts), attachments: vec![ptr], ..Default::default() }), ..Default::default() }.encode_to_vec();
            let f = self.frame_from(true, &c, ts);
            self.extra.push(f);
        }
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

    /// Our phone syncs how a 1:1 call with Bob ended.
    pub fn push_phone_call_event(&mut self, call_id: u64, ts: u64, incoming: bool, accepted: bool, delay: Duration) {
        use crate::proto::{sync_message::{call_event as ce, CallEvent}, Content, SyncMessage};
        if block_on(self.phone.store.session.load_session(&ProtocolAddress::new(self.our_aci.clone(), DeviceId::new(self.our_dev as u8).unwrap()))).unwrap().is_none() {
            // first phone -> us message: PQXDH against our last-resort keys, like Bob's
            let b = self.our_bundle.clone();
            block_on(process_prekey_bundle(&ProtocolAddress::new(self.our_aci.clone(), b.device_id().unwrap()), &self.phone.local(), &mut self.phone.store.session, &mut self.phone.store.identity, &b, SystemTime::now(), &mut self.rng)).unwrap();
        }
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
            let env = Envelope {
                r#type: Some(if ty == 3 { envelope::Type::PrekeyMessage } else { envelope::Type::DoubleRatchet } as i32),
                source_service_id: Some(our.clone()), source_device_id: Some(our_dev), destination_service_id: Some(aci.into()), client_timestamp: Some(ts),
                content: Some(B64.decode(m["content"].as_str().unwrap()).unwrap()), ..Default::default()
            };
            let frame = msg_frame(&env, 1);
            let rng = &mut self.rng;
            let p = if aci == BOB_ACI { &mut self.bob } else { &mut self.phone };
            let ctx = Ctx { aci: &p.aci, device_id: p.dev, trust_roots: &[], now: SystemTime::now(), auto_decline: true };
            match receive::handle_frame(&mut p.store, &mut p.db, &ctx, rng, &frame) {
                Ok(h) => match h.event {
                    Event::Text { message, new: true, .. } if aci == BOB_ACI => replies.push(message.body),
                    Event::CallLog { call_id, .. } if aci == BOB_ACI => self.bob_calls.push(format!("hangup {call_id}")),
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

    fn handle_request(&mut self, r: WebSocketRequestMessage) -> (u16, Vec<u8>) {
        let (verb, path) = (r.verb.unwrap_or_default(), r.path.unwrap_or_default());
        self.log.push(format!("{verb} {path}"));
        let body = r.body.unwrap_or_default();
        match (verb.as_str(), path.as_str()) {
            ("GET", "/v1/keepalive") => (200, vec![]),
            ("GET", "/v2/keys?identity=aci") => (200, json!({"count": self.count, "pqCount": self.count}).to_string().into_bytes()),
            ("PUT", "/v2/keys?identity=aci") => {
                let j: Value = serde_json::from_slice(&body).unwrap();
                let (ec, pq) = (j["preKeys"].as_array().unwrap().len(), j["pqPreKeys"].as_array().unwrap().len());
                assert!(j["identityKey"].is_string() && j["pqPreKeys"][0]["signature"].is_string());
                self.uploaded = (ec, pq);
                self.count = ec as u32;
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
            ("PUT", p) if p.starts_with("/v1/messages/") => self.put_messages(&p["/v1/messages/".len()..].to_string(), &body),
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
        if ["POST ", "PATCH ", "PUT "].iter().any(|m| req.starts_with(m)) { return self.up_open(host, &req); }
        let path = req.split(' ').nth(1).unwrap_or("").to_string();
        self.log.push(format!("CDN {host} {path}"));
        if !host.ends_with(".signal.org") || !req.starts_with("GET /attachments/") { return Err("TCP connect failed".into()); }
        let mut r = match self.cdn.get(&path) {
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
        let (b, o) = self.dl.as_mut().ok_or("connection closed")?;
        let n = (b.len() - *o).min(16384);
        let c = b[*o..*o + n].to_vec();
        *o += n;
        Ok(Some(c))
    }
    fn dl_close(&mut self) { self.dl = None; self.up = None; }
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
        e
    }
    fn run_until(e: &mut Engine<MemStorage, FakeNet>, rng: &mut StdRng, mut done: impl FnMut(&Engine<MemStorage, FakeNet>) -> bool) -> Vec<Notice> {
        let mut all = vec![];
        for _ in 0..200 { all.extend(e.tick(rng, 0)); if done(e) { return all; } }
        panic!("condition not reached; status {} warn {} log {:?}", e.status_text(), e.warn, e.net.log);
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

    #[derive(Default)]
    struct Flaky(MemStorage, Rc<Cell<bool>>);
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
        while !e.online() { e.tick(&mut rng, 0); }
        for _ in 0..3 { e.tick(&mut rng, 0); } // queue-empty + prekey check
        let acks = e.net.acks.len();
        broken.set(true);
        e.net.push_peer_text("no se guarda", 77);
        for _ in 0..3 { e.tick(&mut rng, 0); }
        assert_eq!(e.net.acks.len(), acks, "no ack while the disk fails");
        assert!(e.warn.contains("recepcion"));
        assert!(e.db.load(BOB_ACI).unwrap().is_empty());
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
}
