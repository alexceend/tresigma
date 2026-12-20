//! `RealBackend`: the UI's `Backend` over tresigma-core. Single-threaded: `tick()` runs once per frame and does at most one
//! blocking step (TLS connect, link PUT, one send), always after telling the UI what is about to happen.
//! Phases: Link (provisioning websocket, QR regenerated on close/timeout) -> Run (`engine::Engine` on the authenticated socket).
use crate::net::*;
use crate::media::Media;
use crate::voice::VoiceCtl;
use crate::ui::backend::{AttInfo, AttStatus, Backend, LockState, Msg, Thread, VoiceState};
use rand::rngs::OsRng;
use rand_core::TryRngCore as _;
use std::{cell::RefCell, collections::HashMap, rc::Rc, time::{Duration, Instant, SystemTime}};
use tresigma_core::{
    attach,
    crypt::{self, CryptError, EncStorage, KdfParams, KeySlot},
    engine::{Engine, Net as _, Notice},
    flow::{self, Account},
    group,
    provisioning::ProvisioningCipher,
    store::{FsStorage, MessageDb, Store, Storage},
};
use zeroize::Zeroizing;

#[cfg(feature = "sim-primary")]
type NetImpl = tresigma_core::sim_net::FakeNet;
#[cfg(not(feature = "sim-primary"))]
type NetImpl = TlsNet;
type Enc = EncStorage<crate::bgfs::BgFs>;
type Eng = Engine<Enc, NetImpl>;

const QR_LIFETIME: Duration = Duration::from_secs(60);

enum Step { Idle, Connecting, Addr(Instant), Scan(Instant), Finishing(Vec<u8>) }

struct Link {
    step: Step,
    ws: Option<Ws>,
    cipher: Option<ProvisioningCipher>,
    url: Option<String>,
    status: String,
    retry_at: Instant,
    last_ka: Instant,
    kid: u64,
    #[cfg(feature = "sim-primary")]
    sim_at: Option<Instant>,
}

enum LinkEv { None, Changed, Linked(Account) }

impl Link {
    fn new() -> Self {
        Link { step: Step::Idle, ws: None, cipher: None, url: None, status: "Conectando...".into(), retry_at: Instant::now(), last_ka: Instant::now(), kid: 100,
               #[cfg(feature = "sim-primary")] sim_at: None }
    }

    /// Drop the socket and start over with a fresh address/QR after `wait`.
    fn restart(&mut self, why: &str, wait: Duration) {
        self.ws = None;
        unsafe { ts_close() };
        self.cipher = None;
        self.url = None;
        self.step = Step::Idle;
        self.status = why.into();
        self.retry_at = Instant::now() + wait;
    }

    /// Next provisioning-socket message: Some(envelope bytes) once the primary sent the ProvisionEnvelope (already acked).
    fn on_message(&mut self, m: &[u8]) -> R<Option<Vec<u8>>> {
        let top = fields(m).ok_or("bad protobuf")?;
        let Some(req) = top.iter().find(|f| f.0 == 2) else { return Ok(None) }; // responses to our keepalives
        let rf = fields(req.2).ok_or("bad request")?;
        let id = rf.iter().find(|f| f.0 == 4).map_or(0, |f| f.1);
        let field = |n| rf.iter().find(|f| f.0 == n).map_or(&[][..], |f| f.2);
        let ws = self.ws.as_ref().ok_or("no socket")?;
        match (field(1), field(2)) {
            (b"PUT", b"/v1/address") => {
                let uuid = fields(field(3)).and_then(|b| b.iter().find(|f| f.0 == 1).map(|f| f.2.to_vec())).ok_or("no address in body")?;
                let uuid = String::from_utf8(uuid).map_err(|_| "address not utf8")?;
                ws.send(2, &ws_response(id, 200))?;
                // The QR pub_key is exactly this cipher's public key; its private half decrypts the ProvisionEnvelope.
                let cipher = ProvisioningCipher::generate(&mut OsRng.unwrap_err());
                let pk = cipher.0.public_key.serialize(); // 33 bytes, 0x05 prefix
                self.url = Some(format!("sgnl://linkdevice?uuid={}&pub_key={}", urlenc(&uuid), urlenc(&b64(&pk, false))));
                self.cipher = Some(cipher);
                self.step = Step::Scan(Instant::now());
                self.status = "Escanea el QR con Signal".into();
                self.last_ka = Instant::now();
                #[cfg(feature = "sim-primary")]
                { self.sim_at = Some(Instant::now() + Duration::from_secs(4)); }
                Ok(None)
            }
            (b"PUT", b"/v1/message") => { ws.send(2, &ws_response(id, 200))?; Ok(Some(field(3).to_vec())) } // ack first, like LSR/libsignal
            _ => { ws.send(2, &ws_response(id, 404))?; Ok(None) }
        }
    }

    /// Waiting for the address (`scanning` false) or for the scan (true). `t0` = when this wait began.
    fn wait(&mut self, t0: Instant, scanning: bool) -> LinkEv {
        self.step = if scanning { Step::Scan(t0) } else { Step::Addr(t0) };
        let now = Instant::now();
        if now.duration_since(t0) > if scanning { QR_LIFETIME } else { Duration::from_secs(30) } {
            self.restart(if scanning { "QR caducado, generando otro..." } else { "Sin direccion del servidor, reintentando..." }, Duration::from_secs(1));
            return LinkEv::Changed;
        }
        let Some(ws) = self.ws.as_mut() else { return LinkEv::None };
        let ev = match ws.poll(0) {
            Ok(Ev::Msg(m)) => self.on_message(&m),
            Ok(Ev::None) => Ok(None),
            Err(e) => Err(e),
        };
        match ev {
            Err(e) => { self.restart(&format!("Se cerro la conexion ({e}), nuevo QR..."), Duration::from_secs(1)); return LinkEv::Changed; }
            Ok(Some(env)) => { self.status = "Vinculando...".into(); self.step = Step::Finishing(env); return LinkEv::Changed; }
            Ok(None) => {}
        }
        if scanning && self.last_ka.elapsed() > Duration::from_secs(30) {
            self.last_ka = Instant::now();
            self.kid += 1;
            if let Err(e) = self.ws.as_ref().map_or(Ok(()), |w| w.send(2, &ws_request(self.kid, "GET", "/v1/keepalive/provisioning"))) {
                self.restart(&format!("Se cerro la conexion ({e}), nuevo QR..."), Duration::from_secs(1));
                return LinkEv::Changed;
            }
        }
        #[cfg(feature = "sim-primary")]
        if self.sim_at.is_some_and(|t| now >= t) {
            // The simulated phone scans: envelope encrypted to the real ephemeral key of the shown QR.
            self.sim_at = None;
            let sim = tresigma_core::sim::SimPrimary::new(&mut OsRng.unwrap_err(), Some("+34600000000"));
            let env = sim.envelope(&mut OsRng.unwrap_err(), &self.cipher.as_ref().expect("cipher").0.public_key);
            SIM.with(|s| s.set(Some(sim)));
            self.status = "Vinculando...".into();
            self.step = Step::Finishing(env);
            return LinkEv::Changed;
        }
        LinkEv::None
    }

    fn tick(&mut self) -> LinkEv {
        match std::mem::replace(&mut self.step, Step::Idle) {
            Step::Idle => {
                if Instant::now() < self.retry_at { return LinkEv::None; }
                self.status = "Conectando...".into();
                self.step = Step::Connecting; // the UI draws this before the blocking handshake below
                LinkEv::Changed
            }
            Step::Connecting => match Ws::connect("chat.signal.org", "/v1/websocket/provisioning/", None) {
                Ok(w) => { self.ws = Some(w); self.step = Step::Addr(Instant::now()); LinkEv::Changed }
                Err(e) => { self.restart(&format!("Sin conexion: {e}"), Duration::from_secs(5)); LinkEv::Changed }
            },
            Step::Addr(t0) => self.wait(t0, false),
            Step::Scan(t0) => self.wait(t0, true),
            Step::Finishing(env) => {
                let cipher = self.cipher.take().expect("cipher");
                let mut rng = OsRng.unwrap_err();
                #[cfg(not(feature = "sim-primary"))]
                let res = flow::complete_link(&mut rng, &cipher, &env, https_roundtrip);
                #[cfg(feature = "sim-primary")]
                let res = {
                    // The simulated primary's stub stands in for chat.signal.org; no network is touched.
                    let sim = SIM.with(|s| s.take()).expect("sim primary");
                    flow::complete_link(&mut rng, &cipher, &env, |req| sim.stub_server(req))
                };
                match res {
                    Ok(a) => { self.ws = None; unsafe { ts_close() }; LinkEv::Linked(a) }
                    Err(e) => { self.restart(&format!("Fallo al vincular: {e}"), Duration::from_secs(3)); LinkEv::Changed }
                }
            }
        }
    }
}
#[cfg(feature = "sim-primary")]
thread_local! { static SIM: std::cell::Cell<Option<tresigma_core::sim::SimPrimary>> = const { std::cell::Cell::new(None) }; }

/// `Locked`/`Setup`: no key in memory yet (see crypt.rs). `Link` and `Run` only exist while the data key is held.
enum Phase { Locked, Setup(bool), Link(Box<Link>), Run(Box<Eng>), Dead(String) }

pub struct RealBackend {
    dir: &'static str,
    bg: crate::bgfs::BgFs,
    slot: KeySlot,
    phase: Phase,
    db: MessageDb<Enc>,
    /// Failed unlocks (persisted in the plain `unlock_fails` file) and when the next attempt is allowed.
    fails: u32,
    wait_until: Instant,
    idle: Duration,
    last_diag_at: Instant,
    ui_busy: bool,
    /// Thread ids are indexes (+1) into this append-only list, so they survive re-sorting.
    ids: RefCell<Vec<String>>,
    /// Newest incoming ts the user has seen per thread (shortcut: unread counts are per session, not persisted).
    read: RefCell<HashMap<String, u64>>,
    own: String,
    pending: Vec<(String, String, u64)>,
    err: Option<String>,
    toasts: Vec<String>,
    last_ts: u64,
    status: String,
    last_diag: String,
    media: Media,
    /// Thread whose chat is on screen: its newest images/stickers get automatic previews.
    open_thread: Option<String>,
    scan: bool,
    pub voice: VoiceCtl,
}

/// Wrong-passphrase backoff: free for 2 failures, then 5 s doubling up to 15 min. Only slows the UI: an attacker with the SD
/// card attacks `keys` offline, bounded solely by the Argon2id cost.
fn backoff(fails: u32) -> Duration {
    if fails < 3 { Duration::ZERO } else { Duration::from_secs((5u64 << (fails - 3).min(8)).min(900)) }
}

/// Last-resort label: the phone's / profile name is looked up first (`RealBackend::name`).
fn short_name(own: &str, aci: &str) -> String {
    if aci == own { "Notas (yo)".into() } else { aci.chars().take(8).collect() }
}
fn rgb(t: &tresigma_core::profile::Thumb) -> Rc<tresigma_media::Rgb> { Rc::new(tresigma_media::Rgb { w: t.w as u16, h: t.h as u16, data: t.rgb.clone() }) }

fn now_ms() -> u64 { SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64) }

/// account.json goes through the encrypted storage like everything else; never overwrites an existing one.
pub fn save_account(st: &mut Enc, a: &Account) -> std::io::Result<()> {
    if st.read("account.json")?.is_some() {
        return Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "account.json exists, refusing to overwrite"));
    }
    st.write("account.json.tmp", &a.to_json())?;
    st.rename("account.json.tmp", "account.json")
}

/// Append one state line to `<dir>/diag.txt`. The file is PLAINTEXT on the SD, so the line is redacted first (ids, numbers, secrets) and the
/// file restarts when it passes 48 KiB (no unbounded growth, no long activity history).
/// Slowest call (ms) of each kind since the last diag line: engine tick, media tick, thread list. The app is single-threaded, so every ms here is a frozen UI.
static SLOW: [std::sync::atomic::AtomicU32; 3] = [const { std::sync::atomic::AtomicU32::new(0) }; 3];
fn slow(i: usize, t0: Instant) { SLOW[i].fetch_max(t0.elapsed().as_millis().min(u32::MAX as u128) as u32, std::sync::atomic::Ordering::Relaxed); }
fn slow_take() -> String { let g = |i: usize| SLOW[i].swap(0, std::sync::atomic::Ordering::Relaxed); format!("slow_ms eng={} media={} list={}", g(0), g(1), g(2)) }


/// One-off timing of the crypto hot path on THIS console (file `bench` marks it done): the numbers decide what is worth optimising.
fn bench_once(dir: &str) {
    use libsignal_protocol::KeyPair;
    let mark = format!("{dir}/bench");
    if std::path::Path::new(&mark).exists() { return; }
    let _ = std::fs::write(&mark, b"1"); // first: a crash inside must not repeat on every launch
    let mut rng = OsRng.unwrap_err();
    let (a, b) = (KeyPair::generate(&mut rng), KeyPair::generate(&mut rng));
    let t = Instant::now();
    for _ in 0..4 { let _ = a.private_key.calculate_agreement(&b.public_key); }
    let dh = t.elapsed().as_millis() / 4;
    let sig = a.calculate_signature(&[7u8; 64], &mut rng).unwrap();
    let t = Instant::now();
    for _ in 0..4 { let _ = a.public_key.verify_signature(&[7u8; 64], &sig); }
    let ver = t.elapsed().as_millis() / 4;
    diag_log(dir, &format!("bench x25519_ms={dh} xeddsa_verify_ms={ver}"));
}

/// UI frames since start: a watchdog thread logs where the main thread is stuck when this stops moving (a hang left no trace before).
static FRAMES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
fn watchdog(dir: &'static str) {
    let _ = std::thread::Builder::new().stack_size(32 * 1024).spawn(move || {
        let (mut last, mut still) = (u32::MAX, 0u32);
        loop {
            std::thread::sleep(Duration::from_secs(3));
            let f = FRAMES.load(std::sync::atomic::Ordering::Relaxed);
            if f == last { still += 3; if still == 6 || still % 30 == 0 { diag_log(dir, &format!("HANG main thread stuck {still}s in: {}", tresigma_core::WHERE.lock().map(|w| w.clone()).unwrap_or_default())); } } else { still = 0; }
            last = f;
        }
    });
}

fn diag_log(dir: &str, line: &str) {
    use std::io::Write;
    let path = format!("{dir}/diag.txt");
    let big = std::fs::metadata(&path).is_ok_and(|m| m.len() > 48 * 1024);
    let mut o = std::fs::OpenOptions::new();
    if big { o.write(true).truncate(true).create(true); } else { o.create(true).append(true); }
    if let Ok(mut f) = o.open(&path) { let _ = writeln!(f, "{}", tresigma_core::engine::redact_diag(line)); }
}

fn open_engine(fsw: &crate::bgfs::BgFs, slot: &KeySlot, a: Account) -> Result<Eng, String> {
    let fs = || EncStorage::new(fsw.clone(), slot.clone());
    // journal left by the last run (crash, battery, exit mid-checkpoint): replay it before anything reads the store
    fs().recover().map_err(|e| format!("journal: {e}"))?;
    // account.json is written first; the protocol store is created from it on first run (or after a crash in between).
    let store = Store::open(fs()).or_else(|e| match e { tresigma_core::Error::BadMessage("no identity file") => Store::from_account(fs(), &a), e => Err(e) }) // an integrity failure must not be papered over by re-creating the identity
        .map_err(|e| format!("almacen: {e}"))?;
    #[cfg(feature = "sim-primary")]
    let net = { let mut n = tresigma_core::sim_net::FakeNet::new(&a); n.with_attachments(); n.with_webp_avatars(); n.first_delay = Duration::from_secs(2); n.reply_delay = Duration::from_secs(1); n };
    #[cfg(not(feature = "sim-primary"))]
    let net = TlsNet::new(tresigma_core::engine::ws_path(&a).to_string(), tresigma_core::engine::ws_auth(&a).to_string()); // shortcut: TlsNet keeps this String un-zeroized (net.rs belongs to feat/hardening)
    Ok(Engine::new(store, a, net))
}

impl RealBackend {
    pub fn new(dir: &'static str) -> Self {
        let slot = KeySlot::default();
        slot.defer(true); // write-behind: the engine flushes a file per tick and holds each ack until its state is on the SD
        let raw = FsStorage(std::path::PathBuf::from(dir));
        watchdog(dir);
        let bg = crate::bgfs::BgFs::new(std::path::PathBuf::from(dir));
        let db = MessageDb::new(Rc::new(RefCell::new(EncStorage::new(bg.clone(), slot.clone()))));
        let phase = match crypt::has_keys(&raw) {
            Ok(true) => Phase::Locked,
            Ok(false) => crypt::has_legacy(&raw).map_or_else(|e| Phase::Dead(format!("SD: {e}")), Phase::Setup),
            Err(e) => Phase::Dead(format!("SD: {e}")),
        };
        // Plain, hand-edited file; clamped so that editing it cannot disable the lock.
        let idle = raw.read("settings").ok().flatten().and_then(|b| String::from_utf8_lossy(&b).lines().filter_map(|l| l.split_once('=')).find(|(k, _)| k.trim() == "lock.idle_minutes").and_then(|(_, v)| v.trim().parse::<f32>().ok()))
            .filter(|m| m.is_finite() && *m > 0.0).unwrap_or(15.0).clamp(0.1, 60.0);
        let fails = raw.read("unlock_fails").ok().flatten().and_then(|b| String::from_utf8_lossy(&b).trim().parse().ok()).unwrap_or(0u32);
        RealBackend { dir, bg, slot, phase, db, fails, wait_until: Instant::now() + backoff(fails), idle: Duration::from_secs_f32(idle * 60.0), ids: RefCell::new(vec![]), read: RefCell::new(HashMap::new()), own: String::new(), pending: vec![], err: None, last_ts: 0, status: String::new(), last_diag: String::new(), last_diag_at: Instant::now() - Duration::from_secs(5), ui_busy: false, toasts: vec![], media: Media::new(), open_thread: None, scan: false, voice: VoiceCtl::new() }
    }

    fn list_threads_inner(&self) -> Vec<Thread> {
        self.db.threads().unwrap_or_default().into_iter().map(|(aci, last)| Thread {
            id: self.id(&aci), name: self.name(&aci), avatar: self.contact(&aci).and_then(|c| c.thumb.as_ref().map(rgb)), group: group::is_group(&aci), trust: self.trust(&aci), blocked: if let Phase::Run(e) = &self.phase { e.store.is_blocked(&aci) } else { false }, timer: if let Phase::Run(e) = &self.phase { e.db.timer(&aci).0 } else { 0 },
            last: {
                let sticker = last.att.as_deref().and_then(attach::parse).is_some_and(|p| attach::kind(&p) == attach::Kind::Sticker);
                let t: String = if let Some(c) = last.call { c.label().replace('\n', " ") }
                    else if sticker { format!("{} {}", attach::label(attach::Kind::Sticker), last.body.chars().filter(|c| (*c as u32) < 0x100).collect::<String>()).trim_end().into() } // the font has no emoji: only what it can draw
                    else if last.body.is_empty() { last.att.as_deref().and_then(attach::parse).map_or(String::new(), |p| attach::label(attach::kind(&p)).into()) } else { last.body.replace('\n', " ") };
                match self.who(&last) { Some(w) => format!("{w}: {t}"), None => t }
            }, ts: last.ts / 1000, unread: self.unread(&aci, last.ts),
        }).collect()
    }
    /// Queue automatic previews: the newest images/stickers of the open chat, and the last sticker of every thread (stickers are small).
    fn scan_previews(&mut self) {
        use tresigma_core::thumbs::{ThumbDb, MAX_AUTO};
        let Phase::Run(e) = &self.phase else { return };
        let pick = |m: &tresigma_core::store::Message, trusted: bool| -> Option<(u64, tresigma_core::proto::AttachmentPointer, bool, bool)> {
            let p = attach::parse(m.att.as_deref()?)?;
            matches!(attach::kind(&p), attach::Kind::Image | attach::Kind::Sticker).then_some((m.ts, p, m.outgoing, trusted))
        };
        let mut items: Vec<_> = vec![];
        if let Some(t) = &self.open_thread {
            let all = self.db.load(t).unwrap_or_default();
            let trusted = self.trusted(t, &all);
            items = all.iter().rev().filter_map(|m| pick(m, trusted)).take(MAX_AUTO).collect();
        }
        for (t, last) in self.db.threads().unwrap_or_default() {
            if let Some(it) = pick(&last, false).filter(|(_, p, ..)| attach::kind(p) == attach::Kind::Sticker) {
                let trusted = self.trusted(&t, &self.db.load(&t).unwrap_or_default());
                items.push((it.0, it.1, it.2, trusted));
            }
        }
        self.media.want(items, Some(ThumbDb::new(e.store.shared())));
    }

    /// A conversation we trust enough for automatic downloads: a 1:1 thread with a contact we know (saved name or profile name) or one
    /// where we have sent a message ourselves. Groups and strangers keep the manual "Abrir X".
    fn trusted(&self, aci: &str, msgs: &[tresigma_core::store::Message]) -> bool {
        let _ = msgs;
        !group::is_group(aci) && matches!(&self.phase, Phase::Run(e) if e.rcpt_allowed(aci))
    }

    fn raw(&self) -> FsStorage { FsStorage(std::path::PathBuf::from(self.dir)) }
    fn enc(&self) -> Enc { EncStorage::new(self.bg.clone(), self.slot.clone()) }
    fn set_fails(&mut self, n: u32) {
        self.fails = n;
        self.wait_until = Instant::now() + backoff(n);
        let _ = self.raw().write("unlock_fails", n.to_string().as_bytes());
    }

    /// The data key is now in `slot`: load account.json (authenticated) and enter Link or Run.
    fn start(&mut self) {
        self.phase = match self.enc().read("account.json") {
            Ok(None) => Phase::Link(Box::new(Link::new())),
            Ok(Some(b)) => match Account::from_json(&Zeroizing::new(b)) {
                Ok(a) => { self.own = a.aci.clone(); match open_engine(&self.bg, &self.slot, a) { Ok(e) => Phase::Run(Box::new(e)), Err(e) => Phase::Dead(e) } }
                Err(_) => Phase::Dead("account.json ilegible (no se toca)".into()),
            },
            Err(e) => Phase::Dead(format!("account.json no pasa la verificacion ({e})")),
        };
        for (aci, last) in self.db.threads().unwrap_or_default() { self.read.borrow_mut().insert(aci, last.ts); }
        if matches!(self.phase, Phase::Run(_)) { bench_once(self.dir); }
    }

    fn id(&self, aci: &str) -> u32 {
        let mut v = self.ids.borrow_mut();
        (v.iter().position(|x| x == aci).unwrap_or_else(|| { v.push(aci.into()); v.len() - 1 }) + 1) as u32
    }
    fn aci(&self, id: u32) -> Option<String> { self.ids.borrow().get((id as usize).wrapping_sub(1)).cloned() }
    fn contact(&self, aci: &str) -> Option<Rc<tresigma_core::profile::Contact>> {
        if let Phase::Run(e) = &self.phase { e.prof.get(aci) } else { None }
    }
    /// Who wrote an incoming group message (phone name, profile name or short ACI); None outside groups and for our own messages.
    fn who(&self, m: &tresigma_core::store::Message) -> Option<String> {
        let b = m.from?;
        let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
        Some(self.name(&format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])))
    }
    fn name(&self, aci: &str) -> String {
        if group::is_group(aci) { return match &self.phase { Phase::Run(e) => e.group_title(aci).map(String::from), _ => None }.unwrap_or_else(|| group::short_label(aci)); }
        if aci == self.own { return "Notas (yo)".into(); }
        self.contact(aci).and_then(|c| c.display().map(String::from)).unwrap_or_else(|| short_name(&self.own, aci))
    }
    fn trust(&self, aci: &str) -> tresigma_core::store::TrustState {
        match &self.phase { Phase::Run(e) if !group::is_group(aci) && aci != self.own => e.store.identity.trust_state(aci), _ => tresigma_core::store::TrustState::Unverified }
    }
    fn unread(&self, aci: &str, last_ts: u64) -> u32 {
        let r = self.read.borrow().get(aci).copied().unwrap_or(0);
        if last_ts <= r { return 0; }
        self.db.load(aci).map_or(0, |m| m.iter().filter(|m| !m.outgoing && m.ts > r).count() as u32)
    }
    fn set_status(&mut self) -> bool {
        let s = match &self.phase {
            Phase::Link(l) => l.status.clone(),
            Phase::Run(e) => self.err.clone().unwrap_or_else(|| e.status_text().into()),
            Phase::Dead(m) => m.clone(),
            Phase::Locked | Phase::Setup(_) => String::new(),
        };
        let changed = s != self.status;
        self.status = s;
        changed
    }
}

#[cfg(feature = "sim-primary")]
impl RealBackend {
    /// Bob sends sticker `n` (a 512x512 WebP with alpha).
    pub fn sim_sticker(&mut self, n: u8) {
        let Phase::Run(e) = &mut self.phase else { return };
        e.net.push_peer_sticker(n, now_ms(), Duration::ZERO);
    }
    /// How many times the fake CDN served paths containing `needle` (proves cache hits: no second download).
    pub fn sim_cdn_gets(&self, needle: &str) -> usize {
        let Phase::Run(e) = &self.phase else { return 0 };
        e.net.log.iter().filter(|l| l.starts_with("CDN") && l.contains(needle)).count()
    }
    /// Forget the in-memory thumbnails (as after a restart): the next scan must come from the encrypted cache.
    pub fn sim_drop_thumbs(&mut self) { self.media.thumbs.clear(); self.scan = true; }
    pub fn sim_diag(&self) -> String { format!("{} | {}", if let Phase::Run(e) = &self.phase { e.diag() } else { String::new() }, self.media.diag()) }
    /// Scripted peers for the simulated session: 0 = Bob rings us, 1 = our phone syncs a missed call with Bob.
    pub fn sim_call(&mut self, what: u8) {
        let Phase::Run(e) = &mut self.phase else { return };
        let ts = now_ms();
        match what { 0 => e.net.push_peer_call_offer(777, ts, Duration::ZERO), _ => e.net.push_phone_call_event(778, ts + 1, true, false, Duration::ZERO) }
    }
}

#[cfg(feature = "sim-primary")]
impl RealBackend {
    /// Decrypts what Bob received (pointer + blob from the fake CDN) into `path`; returns a one-line description for the sim log.
    pub fn sim_voice_dump(&mut self, path: &str) -> String {
        use tresigma_core::proto::attachment_pointer::AttachmentIdentifier as Id;
        let Phase::Run(e) = &mut self.phase else { return "no engine".into() };
        let Some(p) = e.net.bob_last_pointer().and_then(|b| attach::parse(&b)) else { return "Bob received no attachment".into() };
        let Some(Id::CdnKey(k)) = p.attachment_identifier.clone() else { return "no cdn key".into() };
        let Some(mut blob) = e.net.cdn_blob(&k).cloned() else { return format!("cdn has no blob {k}") };
        let digest_ok = tresigma_media::digest(&blob)[..] == *p.digest.as_deref().unwrap_or(&[]);
        let r = tresigma_media::decrypt_in_place(&mut blob, p.key.as_deref().unwrap_or(&[]), p.digest.as_deref().unwrap_or(&[]), p.size.unwrap_or(0));
        let _ = std::fs::write(path, &blob);
        format!("Bob got {:?} flags {:?} cdn {:?} size {:?} dur {:?}s waveform {} uploadTs {:?}; blob {} B digest_ok {digest_ok} decrypt {:?}; plaintext {} B -> {path}",
            p.content_type, p.flags, p.cdn_number, p.size, p.audio_duration_seconds, p.audio_waveform.as_ref().map_or(0, Vec::len), p.upload_timestamp, e.net.cdn_blob(&k).map_or(0, Vec::len), r.is_ok(), blob.len())
    }

    /// Bob sets the conversation's timer to `secs` and writes a message under it.
    pub fn sim_timer(&mut self, secs: u32) {
        let Phase::Run(e) = &mut self.phase else { return };
        let ts = tresigma_core::sim_net::now_ms();
        e.net.push_peer_timed(None, ts, secs, 1);
        e.net.push_peer_timed(Some("Este mensaje se borra solo"), ts + 1, secs, 1);
    }

    /// Bob writes `text` (plain 1:1 message).
    pub fn sim_text(&mut self, text: &str) {
        if let Phase::Run(e) = &mut self.phase { e.net.push_peer_text(text, tresigma_core::sim_net::now_ms()); }
    }

    /// Bob reinstalls Signal (new identity key) and writes to us.
    pub fn sim_key_change(&mut self) {
        let Phase::Run(e) = &mut self.phase else { return };
        e.net.bob_reinstall();
        e.net.push_peer_text("Reinstale Signal, soy yo", tresigma_core::sim_net::now_ms());
    }

    /// A simulated group conversation (Bob + Carla distribute sender keys and write, our phone answers); `carla_first` = race.
    pub fn sim_group(&mut self, carla_first: bool) {
        if let Phase::Run(e) = &mut self.phase { e.net.push_group_chat(Duration::ZERO, carla_first); }
    }

    /// Scripted profile/receipt events: 0 = Bob delivered our last message, 1 = Bob read it, 2 = our phone wrote to an unknown contact
    /// (no profile: initials), 3 = the phone's contacts sync names Bob.
    pub fn sim_profiles(&mut self, what: u8) {
        use tresigma_core::sim_net::{now_ms as sim_now, BOB_ACI};
        let Phase::Run(e) = &mut self.phase else { return };
        let last = e.db.load(BOB_ACI).unwrap_or_default().iter().rev().find(|m| m.outgoing && m.call.is_none()).map(|m| m.ts);
        match (what, last) {
            (0, Some(t)) => e.net.push_bob_receipt(false, vec![t], Duration::ZERO),
            (1, Some(t)) => e.net.push_bob_receipt(true, vec![t], Duration::ZERO),
            (2, _) => e.net.push_phone_sent("cccccccc-3333-4333-8333-666666666666", "Nos vemos el sabado", sim_now() - 3 * 86_400_000, Duration::ZERO),
            (3, _) => e.net.push_phone_contacts(&[(BOB_ACI, "Roberto (movil)"), ("cccccccc-3333-4333-8333-666666666666", "Carla")], Duration::ZERO),
            _ => {}
        }
    }
}

impl Backend for RealBackend {
    fn lock_state(&self) -> LockState {
        match self.phase { Phase::Locked => LockState::Unlock, Phase::Setup(m) => LockState::Setup { migrate: m }, _ => LockState::Open }
    }
    fn lock_wait(&self) -> u32 { self.wait_until.saturating_duration_since(Instant::now()).as_secs_f32().ceil() as u32 }
    fn idle_limit(&self) -> Option<Duration> { Some(self.idle) }
    fn storage_report(&self) -> Vec<String> {
        let sz = |p: &std::path::Path| -> (u64, u32) { let mut t = (0u64, 0u32); if let Ok(r) = std::fs::read_dir(p) { for e in r.flatten() { if let Ok(m) = e.metadata() { if m.is_file() { t.0 += m.len(); t.1 += 1; } } } } t };
        let (mut cats, mut total) = ([0u64; 4], 0u64); // chats, photos, keys+sessions, other
        if let Ok(r) = std::fs::read_dir(self.dir) {
            for e in r.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                let (b, _) = if e.metadata().is_ok_and(|m| m.is_dir()) { sz(&e.path()) } else { (e.metadata().map_or(0, |m| m.len()), 1) };
                total += b;
                match name.as_str() { "msg" => cats[0] += b, "thumb" => cats[1] += b, "ses" | "kpk" | "pk" | "spk" | "klr" | "klr_used" | "identity" | "account.json" | "keys" => cats[2] += b, _ => cats[3] += b }
            }
        }
        let n: usize = self.db.threads().unwrap_or_default().iter().map(|(a, _)| self.db.load(a).map_or(0, |m| m.len())).sum();
        let kb = |b: u64| format!("{}.{} KB", b / 1024, b % 1024 * 10 / 1024);
        vec![format!("Total en la SD: {}", kb(total)), format!("Chats: {} ({n} mensajes, ~{} B cada uno)", kb(cats[0]), if n > 0 { cats[0] / n as u64 } else { 0 }),
             format!("Fotos (miniaturas): {}", kb(cats[1])), format!("Claves y sesiones: {}", kb(cats[2])), format!("Otros (perfiles, grupos): {}", kb(cats[3])),
             format!("Limite: {} mensajes por chat", tresigma_core::store::MAX_THREAD_MESSAGES)]
    }
    fn unlink(&mut self, keep_history: bool, local_only: bool) -> Result<(), String> {
        match &mut self.phase { Phase::Run(e) => if !local_only { e.unlink_device()? }, Phase::Locked | Phase::Link(_) | Phase::Dead(_) if local_only => {}, _ => return Err("Desbloquea la app primero".into()) }
        self.phase = Phase::Locked; // drops the engine and settles its pending writes
        self.slot.lock();
        let keep: &[&str] = if keep_history { &["keys", "settings", "unlock_fails", "diag.txt", "bench", "msg", "thumb", "pc", "trust"] } else { &["keys", "settings", "unlock_fails", "diag.txt", "bench"] };
        if let Ok(r) = std::fs::read_dir(self.dir) {
            for e in r.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if keep.contains(&name.as_str()) { continue; }
                let p = e.path(); // always a direct child of our own directory
                if p.is_dir() { let _ = std::fs::remove_dir_all(&p); } else { let _ = std::fs::remove_file(&p); }
            }
        }
        self.ids.borrow_mut().clear(); self.read.borrow_mut().clear(); self.own.clear();
        Ok(())
    }
    fn shutdown(&mut self) { if let Phase::Run(e) = &mut self.phase { e.flush_all(); } }
    fn ui_busy(&mut self, b: bool) { self.ui_busy = b; if let Phase::Run(e) = &mut self.phase { e.busy = b; } }
    fn unlock(&mut self, pass: &str) -> Result<(), String> {
        if !matches!(self.phase, Phase::Locked) { return Ok(()); }
        if self.lock_wait() > 0 { return Err(format!("Espera {} s", self.lock_wait())); }
        match crypt::unlock(&mut self.raw(), pass) {
            Ok(k) => { self.slot.set(k); self.set_fails(0); self.start(); Ok(()) }
            Err(CryptError::WrongPassphrase) => { self.set_fails(self.fails + 1); Err("Contraseña incorrecta".into()) }
            Err(e) => Err(format!("No se pudo abrir ({e})")),
        }
    }
    fn set_pass(&mut self, pass: &str) -> Result<(), String> {
        let Phase::Setup(migrate) = self.phase else { return Ok(()) };
        let k = crypt::setup(&mut self.raw(), pass, KdfParams::DEFAULT, migrate).map_err(|e| format!("No se pudo cifrar ({e})"))?;
        self.slot.set(k);
        self.start();
        Ok(())
    }
    fn lock(&mut self) {
        if matches!(self.phase, Phase::Dead(_)) { self.slot.lock(); }
        if !matches!(self.phase, Phase::Run(_)) { return; }
        if let Phase::Run(e) = &mut self.phase { e.flush_all(); } // before the key goes: pending files are sealed with it
        self.phase = Phase::Locked; // drops the engine: Account (zeroized on drop), Store, TlsNet
        unsafe { ts_close() };
        self.slot.lock();
        self.media = Media::new();
        self.voice = VoiceCtl::new();
        self.ids.borrow_mut().clear();
        self.read.borrow_mut().clear();
        (self.pending, self.toasts, self.own, self.err, self.status) = (vec![], vec![], String::new(), None, String::new());
        self.wait_until = Instant::now();
    }
    fn list_threads(&self) -> Vec<Thread> {
        let t0 = Instant::now();
        let r = RealBackend::list_threads_inner(self);
        slow(2, t0);
        r
    }
    fn messages(&self, id: u32) -> Vec<Msg> {
        let Some(aci) = self.aci(id) else { return vec![] };
        let all = self.db.load(&aci).unwrap_or_default();
        if let Some(t) = all.iter().filter(|m| !m.outgoing).map(|m| m.ts).max() { self.read.borrow_mut().insert(aci.clone(), t); }
        all.into_iter().map(|m| {
            let att = m.att.as_deref().and_then(attach::parse).map(|p| AttInfo {
                kind: attach::kind(&p), dur_ms: attach::dur_ms(&p), bars: attach::bars(p.audio_waveform.as_deref().unwrap_or(&[]), 40),
                w: p.width.unwrap_or(0), h: p.height.unwrap_or(0), thumb: self.media.thumbs.get(&m.ts).cloned(), pending: self.media.pending(m.ts, &p), blur: self.media.blurs.get(&m.ts).cloned(),
            });
            let sticker = att.as_ref().is_some_and(|a| a.kind == attach::Kind::Sticker);
            let who = self.who(&m).unwrap_or_default();
            Msg { exp: m.exp, state: if m.outgoing { m.rcpt.min(2) + 1 } else { 0 }, from_me: m.outgoing, text: if sticker { String::new() } else { m.call.map_or(m.body, |c| c.label().into()) }, ts: m.ts / 1000, call: m.call.is_some(), att, ms: m.ts, who }
        })
            .chain(self.pending.iter().filter(|p| p.0 == aci).map(|p| Msg { exp: None, state: 0, from_me: true, text: p.1.clone(), ts: p.2 / 1000, call: false, att: None, ms: p.2, who: String::new() }))
            .collect()
    }
    fn send_text(&mut self, id: u32, text: &str) {
        let (Some(aci), Phase::Run(e)) = (self.aci(id), &mut self.phase) else { return };
        if e.store.is_blocked(&aci) { return; } // nothing goes to a blocked contact
        if group::is_group(&aci) { if let Err(m) = e.group_send_check(&aci) { self.err = Some(m); return; } } // pairwise fan-out needs the member list (docs/groups.md)
        self.last_ts = now_ms().max(self.last_ts + 1);
        self.pending.push((aci.clone(), text.into(), self.last_ts));
        e.enqueue(&aci, text, self.last_ts);
    }
    fn safety_number(&self, id: u32) -> Option<String> {
        let (aci, Phase::Run(e)) = (self.aci(id)?, &self.phase) else { return None };
        let me = tresigma_core::store::block_on(libsignal_protocol::IdentityKeyStore::get_identity_key_pair(&e.store.identity)).ok()?;
        tresigma_core::store::safety_number(&self.own, me.identity_key(), &aci, &e.store.identity.current_key(&aci)?)
    }
    fn approve_key(&mut self, id: u32) {
        let (Some(aci), Phase::Run(e)) = (self.aci(id), &mut self.phase) else { return };
        if let Err(err) = e.store.identity.approve(&aci) { self.err = Some(format!("No se pudo guardar: {err}")); }
    }
    fn set_blocked(&mut self, id: u32, b: bool) {
        let (Some(aci), Phase::Run(e)) = (self.aci(id), &mut self.phase) else { return };
        if group::is_group(&aci) { return; }
        if let Err(err) = e.store.set_local_block(&aci, b) { self.err = Some(format!("No se pudo guardar: {err}")); }
    }
    fn set_verified(&mut self, id: u32, v: bool) {
        let (Some(aci), Phase::Run(e)) = (self.aci(id), &mut self.phase) else { return };
        if let Err(err) = e.store.identity.set_verified(&aci, v) { self.err = Some(format!("No se pudo guardar: {err}")); }
    }
    fn chat_opened(&mut self, id: u32) {
        let (Some(aci), Phase::Run(e)) = (self.aci(id), &mut self.phase) else { return };
        e.mark_read(&aci);
        if self.open_thread.as_deref() != Some(&aci) { self.open_thread = Some(aci); self.scan = true; }
    }
    fn me(&self) -> Option<(String, Option<Rc<tresigma_media::Rgb>>)> {
        let c = self.contact(&self.own)?;
        Some((c.display().unwrap_or("Yo").to_string(), c.thumb.as_ref().map(rgb)))
    }
    fn att_open(&mut self, id: u32, ts: u64) {
        if self.voice.busy() { return; } // the CDN socket is in use by the upload
        let Some(aci) = self.aci(id) else { return };
        let m = self.db.load(&aci).unwrap_or_default().into_iter().find(|m| m.ts == ts);
        if let Some((p, mine)) = m.and_then(|m| Some((attach::parse(&m.att?)?, m.outgoing))) { self.media.open(ts, p, mine); }
    }
    fn att_toggle(&mut self) { self.media.toggle(); }
    fn att_stop(&mut self) {
        let e = if let Phase::Run(e) = &mut self.phase { Some(&mut **e) } else { None };
        self.media.stop(e);
        self.scan = true; // a preview that the viewer pre-empted is queued again
    }
    fn att_status(&self) -> AttStatus { self.media.status() }
    fn voice_start(&mut self) -> Result<(), String> {
        if !matches!(self.phase, Phase::Run(_)) { return Err("Sin conexion".into()); }
        self.media.stop::<Enc, NetImpl>(None); // the CDN socket and the audio channel are shared with downloads/playback
        self.voice.start()
    }
    fn voice_stop(&mut self) { self.voice.stop(); }
    fn voice_send(&mut self, id: u32) { if let Some(aci) = self.aci(id).filter(|a| !group::is_group(a)) { self.voice.send(aci); } }
    fn voice_cancel(&mut self) {
        if self.voice.busy() { if let Phase::Run(e) = &mut self.phase { e.net.dl_close(); } }
        self.voice.cancel();
    }
    fn voice_status(&self) -> VoiceState { self.voice.status() }
    fn status(&self) -> String { self.status.clone() }
    fn take_toast(&mut self) -> Option<String> { if self.toasts.is_empty() { None } else { Some(self.toasts.remove(0)) } }
    fn link_url(&self) -> Option<String> { if let Phase::Link(l) = &self.phase { l.url.clone() } else { None } }
    fn linked(&self) -> bool { !matches!(self.phase, Phase::Link(_)) }
    fn tick(&mut self) -> bool {
        FRAMES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut changed = false;
        match &mut self.phase {
            Phase::Link(l) => match l.tick() {
                LinkEv::None => {}
                LinkEv::Changed => changed = true,
                LinkEv::Linked(a) => {
                    changed = true;
                    self.own = a.aci.clone();
                    self.phase = match save_account(&mut self.enc(), &a) {
                        Ok(()) => match open_engine(&self.bg, &self.slot, a) { Ok(e) => Phase::Run(Box::new(e)), Err(e) => Phase::Dead(e) },
                        Err(e) => Phase::Dead(format!("Vinculado pero NO se pudo guardar ({e}). Quita el dispositivo en el movil.")),
                    };
                }
            },
            Phase::Run(e) => {
                for (_, ts, _) in e.take_expired() { self.media.thumbs.remove(&ts); } // a deleted message must not leave its photo behind
                self.media.hold = self.voice.busy() || self.ui_busy;
                let t0 = Instant::now();
                changed |= self.media.tick(Some(&mut **e));
                changed |= self.voice.tick(Some(&mut **e));
                if let VoiceState::Err(m) = self.voice.status() { if !e.warn.ends_with(&m) { e.warn = format!("voz: {m}"); } } // the diag must say why a voice note failed
                slow(1, t0);
                // at most one diag line per 2 s: a FAT open+append per received frame was itself a stall
                if self.last_diag_at.elapsed() >= Duration::from_secs(2) {
                    let d = format!("{} | {}", e.diag(), self.media.diag());
                    if d != self.last_diag { diag_log(self.dir, &format!("{d} | {} {} tls={}", slow_take(), e.take_slow(), if cfg!(feature = "tls-wolfssl") { "wolfssl" } else { "mbedtls" })); self.last_diag = d; }
                    self.last_diag_at = Instant::now();
                }
                // panic = "abort": an RNG failure (PS service down) inside tick would kill the app, so probe first and just skip the tick
                if OsRng.try_fill_bytes(&mut [0u8; 32]).is_err() {
                    if self.err.is_none() { self.err = Some("RNG no disponible".into()); changed = true; }
                    return self.set_status() | changed;
                }
                let t0 = Instant::now();
                let notes = e.tick(&mut OsRng.unwrap_err(), 0);
                slow(0, t0);
                for n in notes {
                    match n {
                        Notice::Changed => { changed = true; self.scan = true; }
                        Notice::Sent(ts) => { self.pending.retain(|p| p.2 != ts); self.err = None; }
                        Notice::IncomingCall { from, video, declined, .. } => {
                            let who = self.name(&from);
                            self.toasts.push(format!("{} de {who}{}", if video { "Videollamada entrante" } else { "Llamada entrante" }, if declined { " - rechazada automaticamente" } else { " - suena en tu movil" }));
                            changed = true;
                        }
                        Notice::Failed(ts, why) => { self.pending.retain(|p| p.2 != ts); self.err = Some(format!("No enviado: {why}")); changed = true; }
                    }
                }
            }
            Phase::Dead(_) | Phase::Locked | Phase::Setup(_) => {}
        }
        if self.scan { self.scan = false; self.scan_previews(); }
        self.set_status() | changed
    }
}
