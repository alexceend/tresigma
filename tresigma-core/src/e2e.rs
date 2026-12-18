//! In-process loopback: several accounts exchange text through store + receive + send + prekeys, with a test "server"
//! that only shuttles bytes. Reloads the store from disk between messages. Never touches a network.
use crate::{prekeys, receive::{self, Ctx, Event}, send::{self, Outcome}, store::*, proto::*};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use libsignal_protocol::*;
use prost::Message as _;
use serde_json::{json, Value};
use std::{path::PathBuf, time::SystemTime};

pub struct Tmp(pub PathBuf);
impl Tmp {
    pub fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("tresigma-test-{}-{tag}-{:x}", std::process::id(), rand::random::<u32>()));
        Tmp(p)
    }
    pub fn fs(&self) -> FsStorage { FsStorage(self.0.clone()) }
}
impl Drop for Tmp { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }

pub const ALICE: &str = "aaaaaaaa-1111-4222-8333-444444444444";
pub const BOB: &str = "bbbbbbbb-1111-4222-8333-555555555555";
pub const CAROL: &str = "cccccccc-1111-4222-8333-666666666666";

pub struct Acct { pub tmp: Tmp, pub aci: &'static str, pub dev: u32, pub store: Store<FsStorage>, pub db: MessageDb<FsStorage> }
impl Acct {
    fn finish(tmp: Tmp, aci: &'static str, dev: u32, store: Store<FsStorage>) -> Self {
        let db = MessageDb::new(store.shared());
        Acct { tmp, aci, dev, store, db }
    }
    /// What the app does after a restart: drop everything in RAM and reopen from the files.
    pub fn reload(&mut self) {
        let store = Store::open(self.tmp.fs()).unwrap();
        self.db = MessageDb::new(store.shared());
        self.store = store;
    }
    pub fn local(&self) -> ProtocolAddress { ProtocolAddress::new(self.aci.into(), DeviceId::new(self.dev as u8).unwrap()) }
}

pub fn new_acct(aci: &'static str, dev: u32, identity: IdentityKeyPair) -> Acct {
    let tmp = Tmp::new(&aci[..4]);
    let mut store = Store::create(tmp.fs(), identity, 1000 + dev).unwrap();
    let mut rng = rand::rng();
    let kp = KeyPair::generate(&mut rng);
    let sig = identity.private_key().calculate_signature(&kp.public_key.serialize(), &mut rng).unwrap();
    block_on(store.signed.save_signed_pre_key(1.into(), &SignedPreKeyRecord::new(1.into(), Timestamp::from_epoch_millis(1), &kp, &sig))).unwrap();
    let k = KyberPreKeyRecord::generate(kem::KeyType::Kyber1024, 1.into(), identity.private_key()).unwrap();
    store.kyber.save_last_resort(1.into(), &k).unwrap();
    Acct::finish(tmp, aci, dev, store)
}

/// The linked device (our 3DS) as produced by the Phase 1 simulated link when `sim-primary` is on.
#[cfg(feature = "sim-primary")]
pub fn linked_acct() -> Acct {
    let mut rng = rand::rng();
    let cipher = crate::provisioning::ProvisioningCipher::generate(&mut rng);
    let a = crate::sim::run(&mut rng, &cipher, Some("+34600000000")).unwrap();
    assert_eq!(a.aci, ALICE);
    let tmp = Tmp::new("sim");
    let store = Store::from_account(tmp.fs(), &a).unwrap();
    Acct::finish(tmp, ALICE, a.device_id, store)
}

/// What chat.signal.org would answer to `GET /v2/keys/{aci}/*` for this device (one-time keys taken from `uploaded`).
pub fn bundle_json(a: &Acct, uploaded: Option<&Value>) -> Vec<u8> {
    let pair = block_on(a.store.identity.get_identity_key_pair()).unwrap();
    let spk = block_on(a.store.signed.get_signed_pre_key(1.into())).unwrap();
    let ent = |id: u32, pk: Vec<u8>, sig: Vec<u8>| json!({"keyId": id, "publicKey": B64.encode(pk), "signature": B64.encode(sig)});
    let (pre, pq) = match uploaded {
        Some(u) => (Some(u["preKeys"][0].clone()), u["pqPreKeys"][0].clone()),
        None => {
            let k = block_on(a.store.kyber.get_kyber_pre_key(1.into())).unwrap();
            (None, ent(1, k.public_key().unwrap().serialize().to_vec(), k.signature().unwrap()))
        }
    };
    let mut dev = json!({"deviceId": a.dev, "registrationId": 1000 + a.dev,
        "signedPreKey": ent(1, spk.public_key().unwrap().serialize().to_vec(), spk.signature().unwrap()), "pqPreKey": pq});
    if let Some(p) = pre { dev["preKey"] = p; }
    serde_json::to_vec(&json!({"identityKey": B64.encode(pair.identity_key().serialize()), "devices": [dev]})).unwrap()
}

pub fn frame(env: &Envelope, id: u64) -> Vec<u8> {
    WebSocketMessage {
        r#type: Some(web_socket_message::Type::Request as i32),
        request: Some(WebSocketRequestMessage { verb: Some("PUT".into()), path: Some("/api/v1/message".into()), body: Some(env.encode_to_vec()), id: Some(id), ..Default::default() }),
        ..Default::default()
    }.encode_to_vec()
}

/// The test server: takes the JSON body `from` PUT, returns the websocket frame for device `to` (None if not in the body).
pub fn deliver(from: &Acct, to: &Acct, dest_aci: &str, body: &send::OutgoingBody, id: u64) -> Option<Vec<u8>> {
    let j: Value = serde_json::from_slice(&body.to_json()).unwrap();
    let m = j["messages"].as_array().unwrap().iter().find(|m| m["destinationDeviceId"] == to.dev)?;
    assert_eq!(m["destinationRegistrationId"], 1000 + to.dev);
    let ty = match m["type"].as_u64().unwrap() { 3 => envelope::Type::PrekeyMessage, 1 => envelope::Type::DoubleRatchet, t => panic!("type {t}") };
    Some(frame(&Envelope {
        r#type: Some(ty as i32), source_service_id: Some(from.aci.into()), source_device_id: Some(from.dev),
        destination_service_id: Some(dest_aci.into()), client_timestamp: Some(j["timestamp"].as_u64().unwrap()),
        content: Some(B64.decode(m["content"].as_str().unwrap()).unwrap()), ..Default::default()
    }, id))
}

pub fn recv(to: &mut Acct, roots: &[PublicKey], f: &[u8]) -> (Event, Option<Vec<u8>>) {
    let ctx = Ctx { aci: to.aci, device_id: to.dev, trust_roots: roots, now: SystemTime::now(), auto_decline: true, replay: false };
    let h = receive::handle_frame(&mut to.store, &mut to.db, &ctx, &mut rand::rng(), f).unwrap();
    (h.event, h.response)
}

/// What the app does to send text: sessions -> (bundles) -> encrypt -> body. Returns the PUT body.
pub fn send_text(from: &mut Acct, dest: &Acct, uploaded: Option<&Value>, text: &str, ts: u64) -> send::OutgoingBody {
    let mut rng = rand::rng();
    let local = from.local();
    // the server's device list for dest is just `dest.dev` here (real app: sessions + device 1, then 409 corrects)
    let devs = vec![DeviceId::new(dest.dev as u8).unwrap()];
    let missing = send::missing_sessions(&from.store, dest.aci, &devs).unwrap();
    if !missing.is_empty() {
        assert_eq!(send::bundle_path(dest.aci, 1), format!("/v2/keys/{}/*", dest.aci));
        let b = send::parse_bundles(&bundle_json(dest, uploaded)).unwrap();
        send::process_bundles(&mut from.store, &mut rng, &local, dest.aci, &b, SystemTime::now()).unwrap();
    }
    send::encrypt(&mut from.store, &mut rng, &local, dest.aci, &devs, &send::text_content(text, ts), ts, SystemTime::now()).unwrap()
}

fn text_of(e: Event) -> (String, String, bool, String) {
    match e { Event::Text { thread, message, new, sender, .. } => (thread, message.body, new, sender), o => panic!("{o:?}") }
}

pub fn run_loopback(mut alice: Acct) {
    let mut rng = rand::rng();
    let mut bob = new_acct(BOB, 1, IdentityKeyPair::generate(&mut rng));
    let mut alice_phone = new_acct(ALICE, 1, block_on(alice.store.identity.get_identity_key_pair()).unwrap());
    let no_roots: &[PublicKey] = &[];
    let alice_local = alice.local();

    // 1. Bob -> Alice, first message: PQXDH prekey message against Alice's last-resort keys (no one-time keys yet).
    let body = send_text(&mut bob, &alice, None, "hola alice", 1_000);
    assert_eq!(body.messages[0].r#type, 3);
    let f = deliver(&bob, &alice, ALICE, &body, 7).unwrap();
    assert!(deliver(&bob, &bob, BOB, &body, 7).is_none());
    alice.reload(); // simulate an app restart before the message arrives
    let (ev, resp) = recv(&mut alice, no_roots, &f);
    assert_eq!(text_of(ev), (BOB.into(), "hola alice".into(), true, BOB.into()));
    let ack = WebSocketMessage::decode(&*resp.unwrap()).unwrap().response.unwrap();
    assert_eq!((ack.id, ack.status), (Some(7), Some(200)));
    // redelivery of the same frame: undecryptable duplicate, acked, not stored twice
    let (ev, resp) = recv(&mut alice, no_roots, &f);
    assert!(matches!(ev, Event::Undecryptable(_)) && resp.is_some());
    assert_eq!(alice.db.load(BOB).unwrap().len(), 1);

    // 2. Alice -> Bob reply (session came from Bob's prekey message: plain ratchet message), plus Sent transcript to her phone.
    bob.reload();
    let body = send_text(&mut alice, &bob, None, "hola bob", 2_000);
    // Bob is a 'prekey' bundle target for Alice? No: Alice has a session from Bob's message, but not from her own bundle fetch.
    let f = deliver(&alice, &bob, BOB, &body, 8).unwrap();
    let (ev, _) = recv(&mut bob, no_roots, &f);
    assert_eq!(text_of(ev).1, "hola bob");
    // transcript to ALICE phone (device 1), not to ourselves
    let skip = Some(alice.dev);
    let sync_devs = send::target_devices(&alice.store, ALICE, skip).unwrap();
    assert_eq!(sync_devs, vec![DeviceId::new(1).unwrap()]);
    let b = send::parse_bundles(&bundle_json(&alice_phone, None)).unwrap();
    send::process_bundles(&mut alice.store, &mut rng, &alice_local, ALICE, &b, SystemTime::now()).unwrap();
    let sync = send::encrypt(&mut alice.store, &mut rng, &alice_local, ALICE, &sync_devs, &send::sync_sent_content(BOB, "hola bob", 2_000), 2_000, SystemTime::now()).unwrap();
    // the phone gets the transcript from ALICE device 2 (the 3DS)
    let f = deliver(&alice, &alice_phone, ALICE, &sync, 9).unwrap();
    let (ev, _) = recv(&mut alice_phone, no_roots, &f);
    assert_eq!(text_of(ev), (BOB.into(), "hola bob".into(), true, ALICE.into()));
    assert!(alice_phone.db.load(BOB).unwrap()[0].outgoing);

    // 3. ratchet continues across reloads, several round trips with out-of-order delivery
    let mut frames = vec![];
    for i in 0..3u64 {
        alice.reload();
        bob.reload();
        let body = send_text(&mut bob, &alice, None, &format!("b{i}"), 3_000 + i);
        assert_eq!(body.messages[0].r#type, 1, "alice already replied in step 2");
        frames.push(deliver(&bob, &alice, ALICE, &body, 10 + i).unwrap());
    }
    for i in [2usize, 0, 1] { assert_eq!(text_of(recv(&mut alice, no_roots, &frames[i]).0).1, format!("b{i}")); }
    alice.reload();
    let body = send_text(&mut alice, &bob, None, "reply", 4_000);
    assert_eq!(body.messages[0].r#type, 1);
    let f = deliver(&alice, &bob, BOB, &body, 20).unwrap();
    assert_eq!(text_of(recv(&mut bob, no_roots, &f).0).1, "reply");
    bob.reload();
    let body = send_text(&mut bob, &alice, None, "after ack", 5_000);
    assert_eq!(body.messages[0].r#type, 1);
    let f = deliver(&bob, &alice, ALICE, &body, 21).unwrap();
    assert_eq!(text_of(recv(&mut alice, no_roots, &f).0).1, "after ack");
    let hist: Vec<_> = alice.db.load(BOB).unwrap().into_iter().map(|m| m.body).collect();
    assert_eq!(hist, ["hola alice", "b2", "b0", "b1", "after ack"]); // arrival order (b2 came first)

    // 4. replenish one-time prekeys; Carol's first message consumes them
    let up = prekeys::build_upload(&mut alice.store, &mut rng, 5, 3).unwrap();
    let up: Value = serde_json::from_slice(&up).unwrap();
    assert_eq!((up["preKeys"].as_array().unwrap().len(), up["pqPreKeys"].as_array().unwrap().len()), (5, 3));
    assert_eq!((alice.store.count("pk"), alice.store.count("kpk")), (5, 3));
    let mut carol = new_acct(CAROL, 1, IdentityKeyPair::generate(&mut rng));
    alice.reload();
    let body = send_text(&mut carol, &alice, Some(&up), "carol here", 6_000);
    let f = deliver(&carol, &alice, ALICE, &body, 30).unwrap();
    let (ev, _) = recv(&mut alice, no_roots, &f);
    assert_eq!(text_of(ev).1, "carol here");
    assert_eq!((alice.store.count("pk"), alice.store.count("kpk")), (4, 2), "one-time keys consumed");
    assert!(prekeys::needs_replenish(br#"{"count":3,"pqCount":50}"#).unwrap());
    assert!(!prekeys::needs_replenish(br#"{"count":30,"pqCount":50}"#).unwrap());

    // 5. thread listing is most-recent-first
    let t = alice.db.threads().unwrap();
    assert_eq!(t[0].0, CAROL);
}

#[test]
fn loopback_plain() {
    let mut rng = rand::rng();
    run_loopback(new_acct(ALICE, 2, IdentityKeyPair::generate(&mut rng)));
}

#[cfg(feature = "sim-primary")]
#[test]
fn loopback_with_simulated_link() {
    run_loopback(linked_acct());
}

#[test]
fn sealed_sender_and_trust() {
    let mut rng = rand::rng();
    let mut alice = new_acct(ALICE, 2, IdentityKeyPair::generate(&mut rng));
    let mut bob = new_acct(BOB, 1, IdentityKeyPair::generate(&mut rng));
    let root = KeyPair::generate(&mut rng);
    let server = KeyPair::generate(&mut rng);
    let bob_pk = *block_on(bob.store.identity.get_identity_key_pair()).unwrap().public_key();
    let cert = |exp: u64, uuid: &str| { let mut rng = rand::rng(); SenderCertificate::new(
        uuid.into(), None, bob_pk, DeviceId::new(1).unwrap(),
        Timestamp::from_epoch_millis(exp), ServerCertificate::new(1, server.public_key, &root.private_key, &mut rng).unwrap(), &server.private_key, &mut rng).unwrap() };
    let now_ms = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_millis() as u64;

    let sealed = |bob: &mut Acct, c: &SenderCertificate, alice: &Acct, text: &str| {
        // Bob needs a session with Alice (first message = prekey message inside the sealed envelope)
        let b = send::parse_bundles(&bundle_json(alice, None)).unwrap();
        let mut rng = rand::rng();
        let bob_local = bob.local();
        if send::missing_sessions(&bob.store, ALICE, &[DeviceId::new(2).unwrap()]).unwrap().len() == 1 {
            send::process_bundles(&mut bob.store, &mut rng, &bob_local, ALICE, &b, SystemTime::now()).unwrap();
        }
        let ct = block_on(sealed_sender_encrypt(&ProtocolAddress::new(ALICE.into(), DeviceId::new(2).unwrap()), c, &pad(send::text_content(text, 1)), &mut bob.store.session, &mut bob.store.identity, SystemTime::now(), &mut rng)).unwrap();
        frame(&Envelope { r#type: Some(envelope::Type::UnidentifiedSender as i32), destination_service_id: Some(ALICE.into()), client_timestamp: Some(1), content: Some(ct), ..Default::default() }, 1)
    };
    let good = cert(now_ms + 3_600_000, BOB);
    let f = sealed(&mut bob, &good, &alice, "sealed hi");
    // wrong trust root: acked as undecryptable, nothing stored
    let other_root = KeyPair::generate(&mut rng).public_key;
    assert!(matches!(recv(&mut alice, &[other_root], &f).0, Event::Undecryptable(_)));
    assert!(alice.db.load(BOB).unwrap().is_empty());
    // second root in the list matches
    let (ev, _) = recv(&mut alice, &[other_root, root.public_key], &f);
    assert_eq!(text_of(ev), (BOB.into(), "sealed hi".into(), true, BOB.into()));
    // expired certificate
    let f = sealed(&mut bob, &cert(now_ms - 1000, BOB), &alice, "late");
    // by OUR clock it is expired: most likely the console's clock is wrong. NOT acked (the server redelivers), flagged, nothing stored
    let (ev, resp) = recv(&mut alice, &[root.public_key], &f);
    assert!(ev == Event::ClockOff && resp.is_none(), "{ev:?}");
    assert_eq!(alice.db.load(BOB).unwrap().len(), 1, "only the earlier 'sealed hi'");
    // the same frame carrying the server's receive time (inside the certificate's life) opens whatever the console clock says
    let mut env = Envelope::decode(&*WebSocketMessage::decode(&*f).unwrap().request.unwrap().body.unwrap()).unwrap();
    env.server_timestamp = Some(now_ms - 60_000);
    let (ev, resp) = recv(&mut alice, &[root.public_key], &frame(&env, 2));
    assert_eq!(text_of(ev), (BOB.into(), "late".into(), false /* same client ts as "sealed hi": a duplicate, but it decrypted */, BOB.into()));
    assert!(resp.is_some());
    // a certificate that is expired at the server's own time is simply invalid: acked as undecryptable
    let f = sealed(&mut bob, &cert(now_ms - 1000, BOB), &alice, "forged");
    let mut env = Envelope::decode(&*WebSocketMessage::decode(&*f).unwrap().request.unwrap().body.unwrap()).unwrap();
    env.server_timestamp = Some(now_ms);
    let (ev, resp) = recv(&mut alice, &[root.public_key], &frame(&env, 3));
    assert!(matches!(ev, Event::Undecryptable(_)) && resp.is_some());
}

#[test]
fn envelope_edge_cases() {
    let mut rng = rand::rng();
    let mut alice = new_acct(ALICE, 2, IdentityKeyPair::generate(&mut rng));
    let queue_empty = WebSocketMessage { r#type: Some(1), request: Some(WebSocketRequestMessage { verb: Some("PUT".into()), path: Some("/api/v1/queue/empty".into()), id: Some(5), ..Default::default() }), ..Default::default() }.encode_to_vec();
    let (ev, r) = recv(&mut alice, &[], &queue_empty);
    assert_eq!(ev, Event::QueueEmpty);
    assert_eq!(WebSocketMessage::decode(&*r.unwrap()).unwrap().response.unwrap().id, Some(5));
    // sealed to our PNI / other destination: ignored but acked
    let f = frame(&Envelope { r#type: Some(1), destination_service_id: Some(format!("PNI:{BOB}")), ..Default::default() }, 6);
    assert!(matches!(recv(&mut alice, &[], &f), (Event::Ignored(_), Some(_))));
    // garbage content: acked
    let f = frame(&Envelope { r#type: Some(1), source_service_id: Some(BOB.into()), source_device_id: Some(1), content: Some(vec![1, 2, 3]), ..Default::default() }, 7);
    assert!(matches!(recv(&mut alice, &[], &f), (Event::Undecryptable(_), Some(_))));
    // garbage frame: error, no ack
    let ctx = Ctx { aci: ALICE, device_id: 2, trust_roots: &[], now: SystemTime::now(), auto_decline: true, replay: false };
    assert!(receive::handle_frame(&mut alice.store, &mut alice.db, &ctx, &mut rng, &[0xff, 0xff]).is_err());
    // a response frame (keepalive reply) is surfaced and not answered
    let r = WebSocketMessage { r#type: Some(2), response: Some(WebSocketResponseMessage { id: Some(101), status: Some(200), ..Default::default() }), ..Default::default() }.encode_to_vec();
    assert_eq!(recv(&mut alice, &[], &r), (Event::Response { id: 101, status: 200, body: vec![] }, None));
}

#[test]
fn server_outcomes_409_410() {
    let mut rng = rand::rng();
    let mut alice = new_acct(ALICE, 2, IdentityKeyPair::generate(&mut rng));
    let bob = new_acct(BOB, 1, IdentityKeyPair::generate(&mut rng));
    let _ = send_text(&mut alice, &bob, None, "x", 1);
    assert_eq!(alice.store.sessions_for(BOB).unwrap().len(), 1);
    assert_eq!(send::parse_outcome(200, br#"{"needsSync":true}"#), Outcome::Sent { needs_sync: true });
    let o = send::parse_outcome(409, br#"{"missingDevices":[3],"extraDevices":[1]}"#);
    assert_eq!(o, Outcome::Mismatched { missing: vec![3], extra: vec![1] });
    let need = send::apply_outcome(&alice.store, BOB, &o).unwrap();
    assert_eq!(need, vec![DeviceId::new(3).unwrap()]);
    assert!(alice.store.sessions_for(BOB).unwrap().is_empty(), "extra device session dropped");
    let _ = send_text(&mut alice, &bob, None, "y", 2);
    let o = send::parse_outcome(410, br#"{"staleDevices":[1]}"#);
    assert_eq!(send::apply_outcome(&alice.store, BOB, &o).unwrap(), vec![DeviceId::new(1).unwrap()]);
    assert!(alice.store.sessions_for(BOB).unwrap().is_empty());
    assert_eq!(send::parse_outcome(404, b""), Outcome::Unregistered);
    assert_eq!(send::parse_outcome(428, b"{}"), Outcome::Failed(428));
    assert_eq!(send::parse_outcome(413, b""), Outcome::TooLarge);
}

#[test]
fn message_db_bounds_and_dedupe() {
    let t = Tmp::new("db");
    let store = Store::create(t.fs(), IdentityKeyPair::generate(&mut rand::rng()), 1).unwrap();
    let mut db = MessageDb::new(store.shared());
    for i in 0..250u64 { assert!(db.append(BOB, &Message { ts: i, outgoing: i % 2 == 0, body: format!("m{i}"), ..Default::default() }).unwrap()); }
    assert!(!db.append(BOB, &Message { ts: 249, outgoing: false, body: "dup".into(), ..Default::default() }).unwrap());
    let all = db.load(BOB).unwrap();
    assert_eq!((all.len(), all[0].body.as_str(), all[199].body.as_str()), (200, "m50", "m249"));
    assert!(db.append("../evil", &Message { ts: 1, outgoing: false, body: "x".into(), ..Default::default() }).is_err());
}

#[test]
fn storage_sizes() {
    let mut rng = rand::rng();
    let mut alice = new_acct(ALICE, 2, IdentityKeyPair::generate(&mut rng));
    let bob = new_acct(BOB, 1, IdentityKeyPair::generate(&mut rng));
    let _ = send_text(&mut alice, &bob, None, "x", 1);
    let size = |p: &str| std::fs::metadata(alice.tmp.0.join(p)).unwrap().len();
    println!("SIZES identity={} session={} signed={} kyber_lr={}", size("identity"), size(&format!("ses/{BOB}.1")), size("spk/1"), size("klr/1"));
    // oversize sessions are refused rather than loaded
    std::fs::write(alice.tmp.0.join(format!("ses/{BOB}.1")), vec![0u8; MAX_SESSION_BYTES + 1]).unwrap();
    assert!(block_on(alice.store.session.load_session(&ProtocolAddress::new(BOB.into(), DeviceId::new(1).unwrap()))).is_err());
}

// ---- heap peak measurement (per-thread counting allocator, test builds only) ----
mod heap {
    use std::{alloc::{GlobalAlloc, Layout, System}, cell::Cell};
    thread_local! { static CUR: Cell<usize> = const { Cell::new(0) }; static PEAK: Cell<usize> = const { Cell::new(0) }; }
    pub struct Counting;
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            let _ = CUR.try_with(|c| { c.set(c.get() + l.size()); let _ = PEAK.try_with(|p| p.set(p.get().max(c.get()))); });
            unsafe { System.alloc(l) }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            let _ = CUR.try_with(|c| c.set(c.get().saturating_sub(l.size())));
            unsafe { System.dealloc(p, l) }
        }
    }
    /// Peak heap growth (bytes) of `f` on this thread.
    pub fn peak<T>(f: impl FnOnce() -> T) -> (T, usize) {
        let base = CUR.get();
        PEAK.set(base);
        let r = f();
        (r, PEAK.get() - base)
    }
}
#[global_allocator]
static A: heap::Counting = heap::Counting;

#[test]
fn peak_heap_estimates() {
    let mut rng = rand::rng();
    let mut alice = new_acct(ALICE, 2, IdentityKeyPair::generate(&mut rng));
    let mut bob = new_acct(BOB, 1, IdentityKeyPair::generate(&mut rng));
    let body = send_text(&mut bob, &alice, None, "hi", 1);
    let f = deliver(&bob, &alice, ALICE, &body, 1).unwrap();
    let (_, open) = heap::peak(|| { alice.reload(); });
    let (_, first) = heap::peak(|| recv(&mut alice, &[], &f));
    let body = send_text(&mut alice, &bob, None, "yo", 2);
    let f = deliver(&alice, &bob, BOB, &body, 2).unwrap();
    let (_, reply) = heap::peak(|| recv(&mut bob, &[], &f));
    let (_, enc) = heap::peak(|| send_text(&mut bob, &alice, None, "again", 3));
    let (_, up) = heap::peak(|| prekeys::build_upload(&mut alice.store, &mut rng, 100, 100).unwrap());
    println!("PEAK open_store={open} receive_prekey_msg={first} receive_ratchet_msg={reply} encrypt={enc} upload_100ec_100kyber={up}");
}

// ---- call fallback -------------------------------------------------------------------------------

use crate::{call::{self, CallState}, proto::{call_message as cmsg, sync_message::call_event as ce}};

fn call_frame(from: &mut Acct, to: &Acct, ts: u64, cm: Option<CallMessage>, sync: Option<sync_message::CallEvent>, id: u64) -> Vec<u8> {
    let c = Content { call_message: cm, sync_message: sync.map(|e| SyncMessage { call_event: Some(e), ..Default::default() }), ..Default::default() };
    let mut rng = rand::rng();
    let local = from.local();
    let devs = vec![DeviceId::new(to.dev as u8).unwrap()];
    if !send::missing_sessions(&from.store, to.aci, &devs).unwrap().is_empty() {
        let b = send::parse_bundles(&bundle_json(to, None)).unwrap();
        send::process_bundles(&mut from.store, &mut rng, &local, to.aci, &b, SystemTime::now()).unwrap();
    }
    let body = send::encrypt(&mut from.store, &mut rng, &local, to.aci, &devs, &c.encode_to_vec(), ts, SystemTime::now()).unwrap();
    deliver(from, to, to.aci, &body, id).unwrap()
}
fn offer(call_id: u64, video: bool, dest_dev: Option<u32>) -> CallMessage {
    CallMessage {
        offer: Some(cmsg::Offer { id: Some(call_id), r#type: Some(if video { cmsg::offer::Type::OfferVideoCall } else { cmsg::offer::Type::OfferAudioCall } as i32), opaque: Some(vec![9; 40]) }),
        destination_device_id: dest_dev, ..Default::default()
    }
}
fn hangup(call_id: u64, ty: cmsg::hangup::Type) -> CallMessage { CallMessage { hangup: Some(cmsg::Hangup { id: Some(call_id), r#type: Some(ty as i32), device_id: Some(1) }), ..Default::default() } }
fn now_ms() -> u64 { SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_millis() as u64 }
fn recv_with(to: &mut Acct, auto: bool, f: &[u8]) -> Event {
    let ctx = Ctx { aci: to.aci, device_id: to.dev, trust_roots: &[], now: SystemTime::now(), auto_decline: auto, replay: false };
    receive::handle_frame(&mut to.store, &mut to.db, &ctx, &mut rand::rng(), f).unwrap().event
}
fn last_call(a: &Acct, t: &str) -> (Option<CallState>, String) { let m = a.db.load(t).unwrap().pop().unwrap(); (m.call, m.body) }

#[test]
fn offer_is_declined_with_normal_hangup_and_recorded() {
    let mut rng = rand::rng();
    let mut bob = new_acct(BOB, 1, IdentityKeyPair::generate(&mut rng));
    let mut alice = new_acct(ALICE, 2, IdentityKeyPair::generate(&mut rng));
    let t = now_ms();
    let f = call_frame(&mut bob, &alice, t, Some(offer(42, false, Some(2))), None, 1);
    let Event::IncomingCall { from, call_id, ts, video, declined, reply } = recv_with(&mut alice, true, &f) else { panic!("not an incoming call") };
    assert_eq!((from.as_str(), call_id, ts, video, declined), (BOB, 42, t, false, true));
    // the reply is what a RingRTC callee sends: CallMessage.hangup{id, type NORMAL, no device id}
    let c = Content::decode(&*reply.unwrap()).unwrap().call_message.unwrap().hangup.unwrap();
    assert_eq!((c.id, c.r#type, c.device_id), (Some(42), Some(cmsg::hangup::Type::HangupNormal as i32), None));
    assert_eq!(last_call(&alice, BOB), (Some(CallState::Declined), "42".into()));
    // server redelivers the same offer: silent, not a second line
    let f2 = call_frame(&mut bob, &alice, t, Some(offer(42, false, None)), None, 2);
    assert!(matches!(recv_with(&mut alice, true, &f2), Event::Ignored(_)));
    assert_eq!(alice.db.load(BOB).unwrap().len(), 1);
    // the caller's own hangup afterwards does not turn "rechazada" into "perdida"
    let f3 = call_frame(&mut bob, &alice, t + 1, Some(hangup(42, cmsg::hangup::Type::HangupNormal)), None, 3);
    assert!(matches!(recv_with(&mut alice, true, &f3), Event::Ignored(_)));
    assert_eq!(last_call(&alice, BOB).0, Some(CallState::Declined));
    // survives a restart
    alice.reload();
    assert_eq!(last_call(&alice, BOB).0, Some(CallState::Declined));
}

#[test]
fn ringing_then_caller_hangs_up_is_missed_and_video_is_flagged() {
    let mut rng = rand::rng();
    let mut bob = new_acct(BOB, 1, IdentityKeyPair::generate(&mut rng));
    let mut alice = new_acct(ALICE, 2, IdentityKeyPair::generate(&mut rng));
    let t = now_ms();
    let f = call_frame(&mut bob, &alice, t, Some(offer(7, true, None)), None, 1);
    // auto-decline off: recorded as ringing, no reply to send
    assert!(matches!(recv_with(&mut alice, false, &f), Event::IncomingCall { video: true, declined: false, reply: None, .. }));
    assert_eq!(last_call(&alice, BOB).0, Some(CallState::Ringing));
    let f = call_frame(&mut bob, &alice, t + 9_000, Some(hangup(7, cmsg::hangup::Type::HangupNormal)), None, 2);
    assert_eq!(recv_with(&mut alice, false, &f), Event::CallLog { thread: BOB.into(), call_id: 7, state: CallState::Missed });
    assert_eq!(last_call(&alice, BOB).0, Some(CallState::Missed));
    // a hangup for a call we never saw is dropped, no phantom line
    let f = call_frame(&mut bob, &alice, t + 10_000, Some(hangup(8, cmsg::hangup::Type::HangupNormal)), None, 3);
    assert!(matches!(recv_with(&mut alice, false, &f), Event::Ignored(_)));
    assert_eq!(alice.db.load(BOB).unwrap().len(), 1);
}

#[test]
fn stale_offer_and_offers_for_other_devices_and_non_offers() {
    let mut rng = rand::rng();
    let mut bob = new_acct(BOB, 1, IdentityKeyPair::generate(&mut rng));
    let mut alice = new_acct(ALICE, 2, IdentityKeyPair::generate(&mut rng));
    let f = call_frame(&mut bob, &alice, now_ms() - call::OFFER_TTL_MS - 5_000, Some(offer(1, false, None)), None, 1);
    assert_eq!(recv_with(&mut alice, true, &f), Event::CallLog { thread: BOB.into(), call_id: 1, state: CallState::Missed });
    // addressed to device 5, we are device 2
    let f = call_frame(&mut bob, &alice, now_ms(), Some(offer(2, false, Some(5))), None, 2);
    assert!(matches!(recv_with(&mut alice, true, &f), Event::Ignored("call message for another device")));
    // answer / ice / busy are not ours to interpret
    let ice = CallMessage { ice_update: vec![cmsg::IceUpdate { id: Some(3), opaque: Some(vec![1]) }], ..Default::default() };
    let f = call_frame(&mut bob, &alice, now_ms(), Some(ice), None, 3);
    assert!(matches!(recv_with(&mut alice, true, &f), Event::Ignored("call ice update")));
    assert_eq!(alice.db.load(BOB).unwrap().len(), 1);
}

#[test]
fn sync_call_events_from_the_phone() {
    let mut rng = rand::rng();
    let id = IdentityKeyPair::generate(&mut rng);
    let mut phone = new_acct(ALICE, 1, id);
    let mut alice = new_acct(ALICE, 2, id);
    let t = now_ms();
    let ev = |call_id, dir: ce::Direction, e: ce::Event, ty: ce::Type, conv: Vec<u8>| sync_message::CallEvent {
        conversation_id: Some(conv), call_id: Some(call_id), timestamp: Some(t), r#type: Some(ty as i32), direction: Some(dir as i32), event: Some(e as i32) };
    let bob_bin = (0..32).step_by(2).map(|i| u8::from_str_radix(&BOB.replace('-', "")[i..i + 2], 16).unwrap()).collect::<Vec<u8>>();
    for (n, (dir, e, want)) in [(ce::Direction::Incoming, ce::Event::NotAccepted, CallState::Missed), (ce::Direction::Incoming, ce::Event::Accepted, CallState::Answered),
        (ce::Direction::Outgoing, ce::Event::Accepted, CallState::Outgoing), (ce::Direction::Outgoing, ce::Event::NotAccepted, CallState::OutgoingMissed)].into_iter().enumerate() {
        let f = call_frame(&mut phone, &alice, t, None, Some(ev(100 + n as u64, dir, e, ce::Type::AudioCall, bob_bin.clone())), n as u64);
        assert_eq!(recv_with(&mut alice, true, &f), Event::CallLog { thread: BOB.into(), call_id: 100 + n as u64, state: want });
        assert_eq!(last_call(&alice, BOB), (Some(want), (100 + n).to_string()));
    }
    assert!(alice.db.load(BOB).unwrap().last().unwrap().outgoing, "outgoing events are on our side of the thread");
    // the same event again, group calls, DELETE and unknown conversations leave history alone
    let before = alice.db.load(BOB).unwrap().len();
    for e in [ev(103, ce::Direction::Outgoing, ce::Event::NotAccepted, ce::Type::AudioCall, bob_bin.clone()), ev(200, ce::Direction::Incoming, ce::Event::NotAccepted, ce::Type::GroupCall, bob_bin.clone()),
              ev(201, ce::Direction::Incoming, ce::Event::Delete, ce::Type::AudioCall, bob_bin.clone()), ev(202, ce::Direction::Incoming, ce::Event::NotAccepted, ce::Type::AudioCall, vec![1, 2, 3])] {
        let f = call_frame(&mut phone, &alice, t, None, Some(e), 9);
        assert!(matches!(recv_with(&mut alice, true, &f), Event::Ignored(_)));
    }
    assert_eq!(alice.db.load(BOB).unwrap().len(), before);
    // our own offer-time line is upgraded by the phone's word: declined here, then the phone logs it as missed -> stays declined; answered -> answered
    let f = call_frame(&mut phone, &alice, t, None, Some(ev(300, ce::Direction::Incoming, ce::Event::Accepted, ce::Type::VideoCall, bob_bin.clone())), 10);
    assert!(matches!(recv_with(&mut alice, true, &f), Event::CallLog { state: CallState::Answered, .. }));
    // a peer cannot forge sync: same message from Bob is rejected
    let mut bob = new_acct(BOB, 1, IdentityKeyPair::generate(&mut rng));
    let f = call_frame(&mut bob, &alice, t, None, Some(ev(400, ce::Direction::Incoming, ce::Event::NotAccepted, ce::Type::AudioCall, bob_bin)), 11);
    assert!(matches!(recv_with(&mut alice, true, &f), Event::Ignored("sync message from a non-own device")));
}

#[test]
fn settings_file_and_call_state_roundtrip() {
    let t = Tmp::new("set");
    let store = Store::create(t.fs(), IdentityKeyPair::generate(&mut rand::rng()), 1).unwrap();
    assert!(store.setting_bool("calls.auto_decline", true));
    store.shared().borrow_mut().write("settings", b"x=1\ncalls.auto_decline = false\n").unwrap();
    assert!(!store.setting_bool("calls.auto_decline", true));
    assert!(store.setting_bool("other", true));
    let mut db = MessageDb::new(store.shared());
    db.upsert_call(BOB, 1, 5, CallState::Declined, Upsert::Offer).unwrap();
    // phone says missed, but we did decline it: stays declined
    assert!(!db.upsert_call(BOB, 1, 5, CallState::Missed, Upsert::Sync).unwrap());
    assert!(db.upsert_call(BOB, 1, 5, CallState::Answered, Upsert::Sync).unwrap());
    assert_eq!(db.load(BOB).unwrap()[0].call, Some(CallState::Answered));
}

/// Group (GroupV2) receive path end to end: sealed-sender Sender Key messages, the distribution message that arrives (or not) first,
/// the ack policy, thread routing and the stored sender.
#[test]
fn group_messages_via_sender_key() {
    use crate::group;
    let mut rng = rand::rng();
    let mut alice = new_acct(ALICE, 2, IdentityKeyPair::generate(&mut rng));
    let mut bob = new_acct(BOB, 1, IdentityKeyPair::generate(&mut rng));
    let (root, server) = (KeyPair::generate(&mut rng), KeyPair::generate(&mut rng));
    let bob_pk = *block_on(bob.store.identity.get_identity_key_pair()).unwrap().public_key();
    let now_ms = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_millis() as u64;
    let cert = SenderCertificate::new(BOB.into(), Some("+34600111222".into()), bob_pk, DeviceId::new(1).unwrap(), Timestamp::from_epoch_millis(now_ms + 3 * 86_400_000),
        ServerCertificate::new(1, server.public_key, &root.private_key, &mut rng).unwrap(), &server.private_key, &mut rng).unwrap();
    let roots = [root.public_key];
    let alice_addr = ProtocolAddress::new(ALICE.into(), DeviceId::new(2).unwrap());
    let b = send::parse_bundles(&bundle_json(&alice, None)).unwrap();
    let bl = bob.local();
    send::process_bundles(&mut bob.store, &mut rng, &bl, ALICE, &b, SystemTime::now()).unwrap();

    let master = [7u8; 32];
    let gid = group::group_id(&master).unwrap();
    let thread = group::thread_key(&gid);
    let dist = uuid::Uuid::from_u128(42);
    let skdm = block_on(libsignal_protocol::create_sender_key_distribution_message(&bob.local(), dist, &mut bob.store.sender, &mut rng)).unwrap();
    let env = |guid: &str, ct: Vec<u8>| frame(&Envelope { r#type: Some(envelope::Type::UnidentifiedSender as i32), destination_service_id: Some(ALICE.into()), client_timestamp: Some(77), server_guid: Some(guid.into()), content: Some(ct), ..Default::default() }, 9);
    let group_frame = |bob: &mut Acct, guid: &str, body: &str, ts: u64| {
        let dm = DataMessage { body: Some(body.into()), timestamp: Some(ts), group_v2: Some(GroupContextV2 { master_key: Some(master.to_vec()), revision: Some(1) }), profile_key: Some(vec![9; 32]), ..Default::default() };
        let plain = pad(Content { data_message: Some(dm), ..Default::default() }.encode_to_vec());
        let bl = bob.local();
        let skm = block_on(libsignal_protocol::group_encrypt(&mut bob.store.sender, &bl, dist, &plain, &mut rand::rng())).unwrap();
        let usmc = UnidentifiedSenderMessageContent::new(CiphertextMessageType::SenderKey, cert.clone(), skm.serialized().to_vec(), ContentHint::Resendable, Some(gid.to_vec())).unwrap();
        env(guid, block_on(sealed_sender_encrypt_from_usmc(&alice_addr, &usmc, &bob.store.identity, &mut rand::rng())).unwrap())
    };
    let skdm_frame = |bob: &mut Acct| {
        let plain = pad(Content { sender_key_distribution_message: Some(skdm.serialized().to_vec()), ..Default::default() }.encode_to_vec());
        env("guid-skdm", block_on(sealed_sender_encrypt(&alice_addr, &cert, &plain, &mut bob.store.session, &mut bob.store.identity, SystemTime::now(), &mut rand::rng())).unwrap())
    };
    let clock = std::cell::Cell::new(SystemTime::now());
    let run = |a: &mut Acct, f: &[u8], replay: bool| {
        let ctx = Ctx { aci: ALICE, device_id: 2, trust_roots: &roots, now: clock.get(), auto_decline: true, replay };
        receive::handle_frame(&mut a.store, &mut a.db, &ctx, &mut rand::rng(), f).unwrap()
    };

    // 1. the group message beats its distribution message: NOT acked however many reconnect flaps deliver it within the age bound...
    let m1 = group_frame(&mut bob, "guid-1", "hola grupo", 1000);
    for _ in 0..6 { let h = run(&mut alice, &m1, false); assert_eq!(h.event, Event::SenderKeyHeld); assert!(h.response.is_none()); }
    // ...and acked and dropped by the first delivery after MAX_DEFER_AGE_S (it must not come back forever)
    clock.set(clock.get() + std::time::Duration::from_secs(group::MAX_DEFER_AGE_S + 1));
    let h = run(&mut alice, &m1, false);
    assert!(matches!(h.event, Event::SenderKey(w) if w.contains("dropped")) && h.response.is_some());
    clock.set(SystemTime::now());
    // a held replay in the same session is not another delivery
    let m2 = group_frame(&mut bob, "guid-2", "segundo", 2000);
    assert!(run(&mut alice, &m2, false).response.is_none());
    for _ in 0..5 { assert_eq!(run(&mut alice, &m2, true).event, Event::SenderKeyHeld); }
    // 2. the distribution message arrives; the held frame now opens and lands in the GROUP thread, not in Bob's 1:1 thread
    let h = run(&mut alice, &skdm_frame(&mut bob), false);
    assert_eq!(h.number, Some((BOB.to_string(), "+34600111222".to_string()))); // phone number of the sealed-sender certificate, for the engine's name fallback
    assert!(h.skdm && h.response.is_some() && matches!(h.event, Event::SenderKey(_)));
    let h = run(&mut alice, &m2, true);
    assert!(h.response.is_some());
    let Event::Text { thread: t, sender, message, new, .. } = h.event else { panic!("{:?}", h.event) };
    assert_eq!((t.as_str(), sender.as_str(), message.body.as_str(), message.outgoing, new), (thread.as_str(), BOB, "segundo", false, true));
    assert_eq!(h.key, Some((BOB.to_string(), vec![9; 32])));
    assert!(alice.db.load(BOB).unwrap().is_empty());
    let stored = alice.db.load(&thread).unwrap();
    assert_eq!((stored.len(), stored[0].from), (1, crate::profile::uuid_bytes(BOB)));
    // 3. later messages work without another distribution; the same sender+ts is a duplicate, a different member with the same ts is not
    let m3 = group_frame(&mut bob, "guid-3", "tercero", 3000);
    assert!(matches!(run(&mut alice, &m3, false).event, Event::Text { new: true, .. }));
    assert!(matches!(run(&mut alice, &m3, false).event, Event::Undecryptable(_))); // same frame again: the sender key chain already advanced
    alice.reload();
    let stored = alice.db.load(&thread).unwrap();
    assert_eq!(stored.iter().map(|m| m.body.as_str()).collect::<Vec<_>>(), ["segundo", "tercero"]);
    assert!(stored.iter().all(|m| m.from == crate::profile::uuid_bytes(BOB)));
    assert!(alice.db.threads().unwrap().iter().any(|(t, _)| *t == thread));
}
