//! Authenticated-session engine: websocket frames in/out through a `Net`, no sockets of its own.
//! Receives (receive.rs), sends text (send.rs, REST requests carried over the same websocket like Signal's own clients),
//! replenishes prekeys (small batches), keepalive, reconnect with backoff. One heavy step per `tick`.
//! Unverified against the real server (docs/linking-protocol.md 0.1): only exercised against `sim::FakeNet`.
use crate::{
    attach,
    flow::Account,
    prekeys,
    profile::{self, ProfileDb, Thumb},
    proto::{self, web_socket_message, WebSocketMessage, WebSocketRequestMessage},
    receive::{self, Ctx, Event},
    send::{self, Outcome},
    store::{Message, MessageDb, Storage, Store},
};
use libsignal_protocol::{ProtocolAddress, PublicKey};
use prost::Message as _;
use serde::Deserialize;
use std::{collections::VecDeque, time::{Duration, Instant, SystemTime}};

/// The authenticated websocket as the engine sees it. `poll` waits at most `ms` for one binary frame.
pub trait Net {
    fn connect(&mut self) -> Result<(), String>;
    /// Start connecting without freezing the caller: Ok(true) = connected, Ok(false) = still dialing (call `connect_poll` every tick). Default: blocking `connect`.
    fn connect_start(&mut self) -> Result<bool, String> { self.connect().map(|_| true) }
    fn connect_poll(&mut self) -> Result<bool, String> { Ok(true) }
    fn poll(&mut self, ms: i32) -> Result<Option<Vec<u8>>, String>;
    fn send(&mut self, frame: &[u8]) -> Result<(), String>;
    fn close(&mut self);
    /// Open a SECOND, short-lived TLS connection to `host` (CDN, unauthenticated) and send `request`. The websocket stays up.
    fn dl_open(&mut self, host: &str, request: &[u8]) -> Result<(), String>;
    /// Wait up to `ms` for response bytes: `None` = nothing yet, `Some(empty)` = the server closed the connection.
    fn dl_read(&mut self, ms: i32) -> Result<Option<Vec<u8>>, String>;
    fn dl_close(&mut self);
    /// Write more bytes to the CDN connection opened by `dl_open` (uploads; `dl_open`'s request carries only the head).
    fn dl_write(&mut self, _data: &[u8]) -> Result<(), String> { Err("subida no soportada".into()) }
}

pub enum Dl {
    /// (bytes so far, Content-Length if known)
    Progress(usize, Option<usize>),
    /// The complete (still encrypted) blob.
    Done(Vec<u8>),
}

#[derive(Debug, PartialEq)]
pub enum Notice {
    /// Something to redraw (new message, status change).
    Changed,
    /// Outgoing message `ts` was delivered and stored.
    Sent(u64),
    Failed(u64, String),
    /// A 1:1 call offer arrived (and was hung up on if `declined`): show it.
    IncomingCall { from: String, call_id: u64, video: bool, declined: bool },
}

/// `raw` = ready-made `Content` (call replies, receipts, sync requests): sent to `dest` only, no history line, no sync copy.
/// `urgent` is the push-priority hint of the PUT (false for receipts and sync traffic, like Signal's clients).
#[derive(Clone)]
struct Out { /** group fan-out state: members still to send to (None = not expanded yet), failures of this pass, successes, error text, local copy + sync done */ gm: Option<Vec<String>>, gfail: Vec<String>, gok: u32, gerr: String, gdone: bool, /** the conversation's disappearing-messages timer (secs, version) when this was queued */ timer: send::Timer, dest: String, text: String, ts: u64, tries: u32, raw: Option<Vec<u8>>, urgent: bool, label: &'static str, /** encoded AttachmentPointer: a voice note */ att: Option<Vec<u8>>, /** retry request: send `raw` unencrypted as PLAINTEXT_CONTENT to every device */ plain: bool }

/// Parse the contacts-sync stream (varint length | ContactDetails | avatar bytes)*. Returns (records seen, named contacts,
/// `(aci, name)` of every named contact). Peer-controlled input (decrypted from the primary device): every length is checked.
pub fn parse_contacts(b: &[u8]) -> (usize, usize, Vec<(String, String)>) {
    let (mut r, mut seen, mut out) = (b, 0, vec![]);
    while !r.is_empty() && seen < 5000 {
        seen += 1;
        let Ok(len) = prost::decode_length_delimiter(r) else { break };
        let skip = prost::length_delimiter_len(len);
        let Some(rec) = skip.checked_add(len).and_then(|e| r.get(skip..e)) else { break };
        let Ok(d) = proto::ContactDetails::decode(rec) else { break };
        r = &r[skip + len..];
        r = r.get(d.avatar.as_ref().and_then(|a| a.length).unwrap_or(0) as usize..).unwrap_or(&[]);
        let aci = d.aci.clone().map(|a| a.to_lowercase()).or_else(|| d.aci_binary.as_deref().and_then(uuid_string));
        let (Some(aci), Some(name)) = (aci, d.name.filter(|n| !n.is_empty())) else { continue };
        out.push((aci, name.chars().filter(|c| !c.is_control()).take(60).collect()));
    }
    (seen, out.len(), out)
}


/// Make a diagnostics line safe to keep in plaintext on the SD: UUIDs (ACIs) -> `<id>`, runs of 6+ digits (phone numbers, ids) -> `<num>`,
/// everything after "password=" cut. libsignal error texts embed the peer address ("untrusted identity for address <aci>.<dev>").
pub fn redact_diag(s: &str) -> String {
    let s = s.split("password=").next().unwrap_or("");
    let b: Vec<char> = s.chars().collect();
    let is_uuid = |w: &[char]| w.len() == 36 && w.iter().enumerate().all(|(k, c)| if [8, 13, 18, 23].contains(&k) { *c == '-' } else { c.is_ascii_hexdigit() });
    // pass 1: UUIDs, found at EVERY offset (a digit run right before one must not swallow its first digits)
    let (mut ids, mut i) = (String::new(), 0);
    while i < b.len() {
        if i + 36 <= b.len() && is_uuid(&b[i..i + 36]) { ids.push_str("<id>"); i += 36; } else { ids.push(b[i]); i += 1; }
    }
    // pass 2: dotted IPv4 addresses (four groups of 1-3 digits) -> <ip>, then runs of 6+ digits -> <num>
    let b: Vec<char> = ids.chars().collect();
    let (mut out, mut i) = (String::new(), 0);
    while i < b.len() {
        if b[i].is_ascii_digit() {
            let run = |from: usize| (from..b.len()).find(|&k| !b[k].is_ascii_digit()).unwrap_or(b.len());
            let (mut j, mut groups) = (i, 0);
            while groups < 4 { let e = run(j); if e == j || e - j > 3 { break; } groups += 1; j = e; if groups < 4 { if b.get(j) == Some(&'.') { j += 1; } else { break; } } }
            if groups == 4 { out.push_str("<ip>"); i = j; continue; }
            let j = run(i);
            if j - i >= 6 { out.push_str("<num>"); } else { out.extend(&b[i..j]); }
            i = j; continue;
        }
        out.push(b[i]); i += 1;
    }
    out
}

/// Background (no user action) download: profile avatar or the contacts-sync blob, then its decrypt/decode step.
enum Bg { Av(String, [u8; 32]), AvDec(String, [u8; 32], Vec<u8>), Ct(proto::AttachmentPointer), CtDec(proto::AttachmentPointer, Vec<u8>), /** group title download: thread, master key */ Gt(String, [u8; 32]), /** storage-service download: the record ids being read (none = the manifest) */ Sc(Vec<Vec<u8>>) }
/// Group-title work that is split in ticks (each piece is one bounded step, see gtitle.rs): verify the day credential / open the storage connection.
enum GtJob { Recv(u64, Vec<u8>), Open(String, [u8; 32], Vec<u8>) }
/// Quiet time after the last touch before group-title crypto may run, and the gap between two of its steps.
const GT_QUIET: Duration = Duration::from_secs(4);
/// Retry requests sent per run (Signal-Android also caps them per recipient).
const MAX_RETRY_REQ: u8 = 5;
const MAX_HELD: usize = 16;
const AV_CAP: usize = 1024 * 1024; // iOS uploads 1024 px q0.95 JPEGs (docs/media-protocols.md A)
/// 2025-01-01: no sane console clock is earlier than the build.
const MIN_SANE_MS: u64 = 1_735_689_600_000;
const DAY_MS: u64 = 24 * 3600 * 1000;
/// Read receipts are only sent for messages newer than this (older ones are marked locally): no burst after an upgrade.
const RCPT_WINDOW_MS: u64 = 3 * DAY_MS;
const RCPT_DELIVERY: u8 = 0;
const RCPT_READ: u8 = 1;

#[derive(Deserialize, Default)]
#[serde(default)]
struct ProfileJson { name: Option<String>, avatar: Option<String> }

fn now_ms() -> u64 { SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64) }
fn uuid_string(b: &[u8]) -> Option<String> {
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    (b.len() == 16).then(|| format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]))
}

fn pct(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}
/// Request path of the authenticated websocket. Credentials are NOT in the URL: the server treated that socket as anonymous
/// (probe: `GET /v1/devices` -> 401 "Authenticated resource"); they go in `ws_auth` as an `Authorization` header.
pub fn ws_path(_: &Account) -> &'static str { "/v1/websocket/" }
/// `Authorization` header value (`Basic base64(<aci>.<device>:<password>)`). Contains the password: never log it.
pub fn ws_auth(a: &Account) -> zeroize::Zeroizing<String> {
    use base64::Engine as _;
    let cred = zeroize::Zeroizing::new(format!("{}.{}:{}", a.aci, a.device_id, a.password));
    zeroize::Zeroizing::new(format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(cred.as_bytes())))
}

const REQ_TIMEOUT: Duration = Duration::from_secs(10); // diag: answers take 0.2 s, or never (20 s freezes of the whole UI)
const KEEPALIVE: Duration = Duration::from_secs(30);
const MAX_TRIES: u32 = 3;
fn es<E: std::fmt::Display>(e: E) -> String { e.to_string() }

pub struct Engine<S: Storage, N: Net> {
    pub net: N,
    pub acct: Account,
    pub store: Store<S>,
    pub db: MessageDb<S>,
    /// Non-fatal problems (prekey upload refused, sync transcript failed...), last one only.
    pub warn: String,
    /// The console clock looks wrong: a sealed-sender certificate failed by it (frame left un-acked), or the timed-message sweep refused it.
    pub clock_bad: bool,
    /// `calls.auto_decline` from the `settings` file (default false: hanging up from the 3DS also ends the call on the phone).
    pub auto_decline: bool,
    /// First reconnect delay; doubles up to 60 s.
    pub min_backoff: Duration,
    roots: Vec<PublicKey>,
    up: bool,
    connecting: bool,
    fails: u32,
    next_try: Instant,
    last_err: String,
    probe_pending: bool,
    probe: String, // auth probe result: status codes and prekey counters only
    av_ev: String, // last avatar download/decode outcome (last_ev is overwritten by the next frame)
    last_ev: String, // label of the last received event, never message content
    stat: [u32; 5], // frames, queue-empty, new texts, calls/logs, other (diagnostics only)
    last_ka: Instant,
    next_id: u64,
    backlog: VecDeque<Vec<u8>>,
    outbox: VecDeque<Out>,
    want_keys: bool,
    unseen: u32,
    dl: Option<attach::Http>,
    dl_t: Instant,
    /// Test switch: no background profile / receipt / contacts-sync traffic (keeps the older scripted tests deterministic).
    pub quiet: bool,
    /// The user is touching the console: postpone profile/avatar/receipt work (queued, not dropped) so the UI answers first.
    pub busy: bool,
    /// One-time-key chunks still to upload (a quarter of the batch per tick: one tick must not freeze the UI for seconds).
    key_chunks: u8,
    /// `receipts.delivery` / `receipts.read` settings (default true).
    pub rcpt_delivery: bool,
    pub rcpt_read: bool,
    /// Minimum gap between two profile fetches.
    pub prof_gap: Duration,
    pub prof: ProfileDb<S>,
    prof_todo: VecDeque<String>,
    av_todo: VecDeque<String>,
    ct_todo: Option<proto::AttachmentPointer>,
    prof_scanned: bool,
    prof_next: Instant,
    bg: Option<Bg>,
    rq: Vec<(String, u8, Vec<u64>)>,
    /// Frames of group messages whose sender key has not arrived (not acked), replayed after the next distribution message.
    held: Vec<Vec<u8>>,
    gstat: [u32; 3], // group msgs stored, sender keys stored, frames held for lack of a key (diagnostics only)
    replay_held: bool,
    /// Server guids of group frames we already unsealed and found no sender key for: a redelivery is not unsealed again (about 3 s each on the ARM11).
    held_guids: std::collections::HashSet<String>,
    pub unseals: u32,
    /// Acks wait until the state their frame changed is on the SD (write-behind): a crash then means redelivery, never loss.
    acks: Vec<Vec<u8>>,
    dirty_n: usize,
    io_last: String,
    dl_seen: Instant, // last time dl_step looked at the socket: time spent frozen elsewhere is not the server's silence
    /// Retry requests waiting for a quiet moment, and how many this run has sent (cap `MAX_RETRY_REQ`).
    retry_q: Vec<receive::Retry>,
    retry_n: u8,
    /// Slowest connect / frame handling / blocking request (ms) since `take_slow`: where a frozen tick went.
    slow: [u32; 3],
    slow_path: (u32, String), // slowest blocking request since take_slow: (ms, verb + path without ids)
    replay_q: VecDeque<Vec<u8>>, // held frames waiting to be retried, one per tick (each retry is a full sealed-sender decrypt: seconds on the ARM11)
    /// Expiry sweep: round-robin cursor over the threads, when the next one is due, and what was deleted since the app last asked.
    sweep_at: usize,
    next_sweep: Instant,
    expired: Vec<(String, u64, Option<Vec<u8>>)>,
    /// Group titles: decrypted titles by thread (what the UI reads, no store access per frame), the groups still to fetch, the ones already
    /// tried this session (a failure is retried next session, never in a loop), the step in flight, the day credential and diagnostics.
    titles: std::collections::HashMap<String, String>,
    gt_todo: VecDeque<String>,
    gt_tried: std::collections::HashSet<String>,
    gt_job: Option<GtJob>,
    gt_cred: Option<(u64, Vec<u8>)>,
    gt_params: Option<zkgroup::ServerPublicParams>,
    gt_pni: Option<String>,
    gt_dead: bool,
    gt_next: Instant,
    /// Minimum gap between two group-title steps.
    pub gt_gap: Duration,
    gt_ev: String,
    /// Read-only storage-service contact sync (storage_svc.rs, docs/storage-contacts.md).
    pub(crate) sc: crate::storage_svc::Sc,
    gt_ms: [u32; 3], // last credential verification / presentation / whole download+decode (ms), diagnostics only
    /// Last frame (or connect): the real server never sends queue-empty while a held group frame stays unacked, so 4 s of silence counts as "backlog through".
    pub(crate) rx_at: Instant,
    dialing: bool,
    /// Anything at all from the server (keepalive replies included): a half-open socket (wifi gone to sleep, NAT timeout) looks "up" forever otherwise.
    heard: Instant,
    pub(crate) synced: bool,    // the server said "queue empty" on this connection: the initial backlog is through
    busy_at: Instant,
    pstat: [u32; 8], // names ok, no profile (404), fetch failed, avatars ok, avatar unusable, receipts sent, receipts got, contacts named (diagnostics only)
}

impl<S: Storage, N: Net> Engine<S, N> {
    pub fn new(store: Store<S>, acct: Account, net: N) -> Self {
        let now = Instant::now();
        let auto_decline = store.setting_bool("calls.auto_decline", false);
        // read receipts: the user's own `settings` line > what the phone last synced (Configuration) > the phone's value at link time > on
        let (rcpt_delivery, rcpt_read) = (store.setting_bool("receipts.delivery", true), store.setting_opt("receipts.read").or(store.cfg_opt("readReceipts")).or(acct.read_receipts).unwrap_or(true));
        let prof = ProfileDb::new(store.shared());
        let mut prof_todo = VecDeque::new();
        if let Some(k) = acct.profile_key.as_deref().and_then(|k| base64::Engine::decode(&crate::send::B64, k).ok()).and_then(|k| <[u8; 32]>::try_from(k).ok()) {
            // our own key from the link: seed it (the record may already hold a newer one learned from a sync transcript)
            if prof.update(&acct.aci, |c| if c.key.is_none() { c.key = Some(k); }).unwrap_or(false) { prof_todo.push_back(acct.aci.clone()); }
        }
        let mut e = Engine {
            quiet: false, busy: false, key_chunks: 0, rcpt_delivery, rcpt_read, prof_gap: Duration::from_secs(1), prof, prof_todo, av_todo: VecDeque::new(), ct_todo: None, prof_scanned: false,
            prof_next: now, bg: None, rq: vec![], held: vec![], clock_bad: false, gstat: [0; 3], replay_held: false, held_guids: Default::default(), unseals: 0, acks: vec![], dialing: false, rx_at: now, heard: now, dirty_n: 0, io_last: String::new(), dl_seen: now, slow_path: (0, String::new()), retry_q: vec![], retry_n: 0, slow: [0; 3], replay_q: VecDeque::new(), pstat: [0; 8], titles: Default::default(), gt_todo: Default::default(), gt_tried: Default::default(), gt_job: None, gt_cred: None, gt_params: None, gt_pni: None, gt_dead: false, gt_next: now, gt_gap: Duration::from_secs(1), gt_ev: String::new(), sc: Default::default(), gt_ms: [0; 3], synced: false, busy_at: now - GT_QUIET, sweep_at: 0, next_sweep: now, expired: vec![],
            net, acct, db: MessageDb::new(store.shared()), store, warn: String::new(), auto_decline, min_backoff: Duration::from_secs(1),
            roots: { let mut r = receive::default_trust_roots(); #[cfg(feature = "sim-primary")] r.push(crate::sim_net::sim_root().public_key); r }, up: false, connecting: false, fails: 0, next_try: now, last_err: String::new(), stat: [0; 5], av_ev: String::new(), last_ev: String::new(), probe_pending: false, probe: String::new(),
            last_ka: now, next_id: 1000, backlog: VecDeque::new(), outbox: VecDeque::new(), want_keys: false, unseen: 0, dl: None, dl_t: now,
        };
        e.load_held();
        for (t, r) in crate::gtitle::all(&e.store.shared()) {
            if !r.title.is_empty() { e.titles.insert(t.clone(), r.title.clone()); }
            if r.wants_fetch() || (r.state != 2 && crate::gtitle::load_members(&e.store.shared(), &t).is_none()) { e.gt_todo.push_back(t); }
        }
        e
    }

    /// The real title of group thread `g-...` once known (decrypted from the Groups v2 server), else None (the UI shows "Grupo xxxx").
    pub fn group_title(&self, thread: &str) -> Option<&str> { self.titles.get(thread).map(String::as_str) }

    /// Remove THIS linked device from the account (`DELETE /v1/devices/<id>`, authenticated as itself). Err = text for the user; the caller wipes the SD.
    pub fn unlink_device(&mut self) -> Result<(), String> {
        if !self.up { return Err("Sin conexion: no se puede avisar a Signal".into()); }
        match self.request("DELETE", &format!("/v1/devices/{}", self.acct.device_id), None)? {
            (200 | 204 | 404, _) => Ok(()), // 404: the phone already removed us
            (401 | 403, _) => Ok(()),       // already unlinked from the phone's side
            (s, _) => Err(format!("Signal respondio HTTP {s}")),
        }
    }
    pub fn status_text(&self) -> &'static str {
        if self.clock_bad { "Reloj de la consola incorrecto" }
        else if self.up { "Conectado" }
        else if self.connecting || self.last_err.is_empty() { "Conectando..." }
        else if self.last_err.contains("DNS") || self.last_err.contains("TCP") { "Sin red" }
        else if self.last_err.contains(" 401") || self.last_err.contains(" 403") { "No autorizado (dispositivo desvinculado?)" }
        else { "Reconectando..." }
    }
    pub fn online(&self) -> bool { self.up }
    /// Messages still waiting to be sent (tests, UI "sending" state).
    pub fn take_slow(&mut self) -> String { let t = std::mem::take(&mut self.slow); { let p = std::mem::take(&mut self.slow_path); format!("conn={} frame={} req={} ({})", t[0], t[1], t[2], p.1) } }
    fn lap(&mut self, i: usize, t0: Instant) { self.slow[i] = self.slow[i].max(t0.elapsed().as_millis().min(u32::MAX as u128) as u32); }
    pub fn outbox_len(&self) -> usize { self.outbox.len() }
    /// One-line state for the on-device diagnostics file: no keys, ids or message text, only counters and error strings.
    pub fn diag(&self) -> String { format!("up={} fails={} err={:?} warn={:?} frames={} qempty={} text={} call={} other={} last={:?} todo={}/{} probe={:?} prof={:?} group={:?} av={:?} unseals={} retry={} dirty={} {} silent={}s clock={} gt={:?}", self.up, self.fails, self.last_err, self.warn, self.stat[0], self.stat[1], self.stat[2], self.stat[3], self.stat[4], self.last_ev, self.prof_todo.len(), self.av_todo.len(), self.probe, self.pstat, self.gstat, self.av_ev, self.unseals, self.retry_n, self.dirty_n, self.store.shared().borrow_mut().io_stats(), self.heard.elapsed().as_secs(), if self.clock_bad { "BAD (Reloj de la consola incorrecto)" } else { "ok" }, format!("sc[{} ph={} dead={} fails={}] titles={} todo={} tried={} cred={} dead={} ms={:?} {}", self.sc.ev, self.sc.phase, self.sc.dead, self.sc.fails, self.titles.len(), self.gt_todo.len(), self.gt_tried.len(), self.gt_cred.is_some(), self.gt_dead, self.gt_ms, self.gt_ev)) }

    /// Start downloading an attachment blob (one at a time; replaces any download in progress).
    pub fn dl_start(&mut self, p: &crate::proto::AttachmentPointer) -> Result<(), String> { self.dl_start_cap(p, attach::CAP) }
    /// Same with a hard cap on the downloaded bytes (previews: the sender's `size` is a claim, this is the limit).
    pub fn dl_start_cap(&mut self, p: &crate::proto::AttachmentPointer, cap: usize) -> Result<(), String> {
        self.dl_cancel();
        let (host, req) = attach::plan(p)?;
        self.net.dl_open(host, &req)?;
        self.dl = Some(attach::Http::new(cap.min(attach::CAP)));
        self.dl_t = Instant::now();
        Ok(())
    }
    /// Pull what has arrived, for at most ~`budget_ms` of wall time. Errors close the download.
    pub fn dl_step(&mut self, budget_ms: u64) -> Result<Dl, String> {
        let t0 = Instant::now();
        if self.dl_seen.elapsed() > Duration::from_secs(2) { self.dl_t = t0; } // we were busy (ticks of seconds on the ARM11), not the server silent
        self.dl_seen = t0;
        loop {
            let r = self.net.dl_read(if t0.elapsed().as_millis() == 0 { 5 } else { 0 });
            let Some(h) = self.dl.as_mut() else { return Err("sin descarga".into()) };
            let res = match r {
                Err(e) => Err(e),
                Ok(None) if self.dl_t.elapsed() > Duration::from_secs(30) => Err("descarga sin respuesta".into()),
                Ok(None) => Ok(false),
                Ok(Some(c)) if c.is_empty() => h.eof().map(|_| true),
                Ok(Some(c)) => { self.dl_t = Instant::now(); h.feed(&c) }
            };
            match res {
                Err(e) => { self.dl_cancel(); return Err(e); }
                Ok(true) => { self.net.dl_close(); return Ok(Dl::Done(self.dl.take().map(attach::Http::into_body).unwrap_or_default())); }
                Ok(false) => if t0.elapsed().as_millis() as u64 >= budget_ms { let (a, b) = h.progress(); return Ok(Dl::Progress(a, b)); },
            }
        }
    }
    /// Cancel the download in progress; a background job that owned it goes back to its queue.
    pub fn dl_cancel(&mut self) {
        match self.bg.take() {
            Some(Bg::Av(a, _)) | Some(Bg::AvDec(a, ..)) => self.av_todo.push_front(a),
            Some(Bg::Ct(p)) | Some(Bg::CtDec(p, _)) => self.ct_todo = Some(p),
            Some(Bg::Gt(t, _)) => { self.gt_tried.remove(&t); self.gt_todo.push_front(t); }
            Some(Bg::Sc(keys)) => { for k in keys.into_iter().rev() { self.sc.todo.push_front(k); } }
            None => {}
        }
        if self.dl.take().is_some() { self.net.dl_close(); }
    }

    pub fn enqueue(&mut self, dest: &str, text: &str, ts: u64) {
        let timer = self.db.timer(dest);
        self.outbox.push_back(Out { timer, dest: dest.into(), text: text.into(), ts, tries: 0, raw: None, urgent: true, label: "", att: None, plain: false, gm: None, gfail: vec![], gok: 0, gerr: String::new(), gdone: false });
    }

    /// A voice note whose blob is already uploaded: sent to `dest`, mirrored to our other devices and logged with its pointer.
    pub fn enqueue_att(&mut self, dest: &str, ptr: &crate::proto::AttachmentPointer, ts: u64) {
        let timer = self.db.timer(dest);
        self.outbox.push_back(Out { timer, dest: dest.into(), text: String::new(), ts, tries: 0, raw: None, urgent: true, label: "", att: Some(ptr.encode_to_vec()), plain: false, gm: None, gfail: vec![], gok: 0, gerr: String::new(), gdone: false });
    }
    /// One REST request over the authenticated socket (used for the attachment upload form).
    pub fn rest(&mut self, verb: &str, path: &str, body: Option<&[u8]>) -> Result<(u16, Vec<u8>), String> { self.request(verb, path, body) }

    /// Put pending files on the SD for a few ms and, once nothing is pending, send the acks that were waiting for it.
    fn flush_and_ack(&mut self) {
        let budget = if self.busy { 30 } else { 150 };
        let r = self.store.shared().borrow_mut().flush_step(budget);
        match r {
            Ok(n) => self.dirty_n = n,
            Err(e) => { self.warn = format!("disco: {e}"); return; }
        }
        if self.dirty_n == 0 && !self.acks.is_empty() && self.up && self.store.shared().borrow().busy() == 0 {
            for a in std::mem::take(&mut self.acks) { if let Err(e) = self.net.send(&a) { self.drop_conn(e); break; } }
        }
        // apply the journal to the real files in the gaps: one file a tick while the UI is in use, more when idle or when it piles up
        let jl = self.store.shared().borrow().journal_len();
        if jl > 0 && (!self.busy || jl > 8) && self.acks.is_empty() && self.store.shared().borrow().busy() == 0 {
            if let Err(e) = self.store.shared().borrow_mut().checkpoint_step(0, jl > 8) { self.warn = format!("disco: {e}"); }
        }
    }
    /// Everything pending to the SD now (lock, exit); acks go out if the socket is still up.
    pub fn flush_all(&mut self) {
        if let Err(e) = self.store.shared().borrow_mut().flush_step(u64::MAX) { self.warn = format!("disco: {e}"); return; }
        self.store.shared().borrow_mut().settle();
        self.dirty_n = 0;
        self.flush_and_ack();
    }

    fn drop_conn(&mut self, why: String) {
        self.up = false;
        self.net.close();
        // frames of the dead socket: their request ids mean nothing on the next one (an ack would hit another message); the server redelivers
        self.acks.clear(); // their frames come back on the next socket
        // held frames stay: they were acked and live on the SD (`held`), the server will not send them again
        self.backlog.clear();
        self.fails += 1;
        self.last_err = why;
        self.next_try = Instant::now() + (self.min_backoff * (1u32 << self.fails.min(6)).min(60)).min(Duration::from_secs(60));
    }

    /// One REST request over the socket; frames that are not its response are kept for `tick`.
    fn request(&mut self, verb: &str, path: &str, body: Option<&[u8]>) -> Result<(u16, Vec<u8>), String> {
        let t0 = Instant::now();
        crate::mark(&format!("request {verb} {}", path.split('?').next().unwrap_or("")));
        let r = self.request_inner(verb, path, body);
        crate::mark("tick");
        self.lap(2, t0);
        let ms = t0.elapsed().as_millis().min(u32::MAX as u128) as u32;
        if ms >= self.slow_path.0 { self.slow_path = (ms, format!("{verb} {}", path.split('?').next().unwrap_or(""))); }
        r
    }
    fn request_inner(&mut self, verb: &str, path: &str, body: Option<&[u8]>) -> Result<(u16, Vec<u8>), String> {
        if !self.up { return Err("sin conexion".into()); }
        self.next_id += 1;
        let id = self.next_id;
        let frame = WebSocketMessage {
            r#type: Some(web_socket_message::Type::Request as i32),
            request: Some(WebSocketRequestMessage {
                verb: Some(verb.into()), path: Some(path.into()), body: body.map(<[u8]>::to_vec), id: Some(id),
                headers: vec!["content-type:application/json".into()],
            }),
            ..Default::default()
        }.encode_to_vec();
        if let Err(e) = self.net.send(&frame) { self.drop_conn(e.clone()); return Err(e); }
        let t0 = Instant::now();
        loop {
            if t0.elapsed() > REQ_TIMEOUT { self.drop_conn("request timeout".into()); return Err("tiempo agotado".into()); }
            match self.net.poll(50) {
                Err(e) => { self.drop_conn(e.clone()); return Err(e); }
                Ok(None) => {}
                Ok(Some(f)) => {
                    self.heard = Instant::now();
                    let r = WebSocketMessage::decode(&*f).ok().filter(|m| m.r#type == Some(web_socket_message::Type::Response as i32)).and_then(|m| m.response);
                    match r {
                        Some(r) if r.id == Some(id) => return Ok((r.status.unwrap_or(0) as u16, r.body.unwrap_or_default())),
                        Some(_) => {} // keepalive reply or similar
                        None => self.backlog.push_back(f),
                    }
                }
            }
        }
    }

    /// Frames waiting for a sender key (queued for replay or still held), length-prefixed, in the encrypted store.
    fn persist_held(&mut self) {
        let mut b = vec![];
        for f in self.held.iter().chain(self.replay_q.iter()) { b.extend((f.len() as u32).to_be_bytes()); b.extend(f); }
        if crate::store::put(&self.store.shared(), "held", &b).is_err() { self.warn = "disco: held".into(); }
    }
    fn load_held(&mut self) {
        let Some(b) = crate::store::get(&self.store.shared(), "held").ok().flatten() else { return };
        let mut r = &b[..];
        while r.len() >= 4 {
            let l = u32::from_be_bytes([r[0], r[1], r[2], r[3]]) as usize;
            if r.len() < 4 + l || self.held.len() >= MAX_HELD { break; }
            self.held.push(r[4..4 + l].to_vec());
            r = &r[4 + l..];
        }
        self.replay_held = !self.held.is_empty(); // a key may have arrived while we were off
    }

    fn handle<R: rand::Rng + rand::CryptoRng>(&mut self, rng: &mut R, f: &[u8], n: &mut Vec<Notice>) { self.handle_ex(rng, f, n, false) }

    fn handle_ex<R: rand::Rng + rand::CryptoRng>(&mut self, rng: &mut R, f: &[u8], n: &mut Vec<Notice>, replay: bool) {
        let t0 = Instant::now();
        self.handle_ex_inner(rng, f, n, replay);
        self.lap(1, t0);
    }
    fn handle_ex_inner<R: rand::Rng + rand::CryptoRng>(&mut self, rng: &mut R, f: &[u8], n: &mut Vec<Notice>, replay: bool) {
        let peek = if self.held_guids.is_empty() && !replay { None } else { receive::peek_guid(f) };
        if let (false, Some((id, guid))) = (replay, &peek) {
            if self.held_guids.contains(guid) {
                // known to lack its sender key: count the delivery (the age/count rule still ends it) but do not pay for another unseal
                self.rx_at = Instant::now(); self.stat[0] += 1; self.stat[4] += 1;
                let now_s = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs());
                let _ = now_s;
                self.last_ev = "senderkey: already held (acked)".into();
                self.acks.push(receive::ack(*id, 200));
                return;
            }
        }
        self.unseals += 1;
        let ctx = Ctx { aci: &self.acct.aci, device_id: self.acct.device_id, trust_roots: &self.roots, now: SystemTime::now(), auto_decline: self.auto_decline, replay };
        self.rx_at = Instant::now(); self.stat[0] += 1;
        match receive::handle_frame(&mut self.store, &mut self.db, &ctx, rng, f) {
            // Err = storage failure or garbage: no ack, the server redelivers.
            Err(e) => self.warn = format!("recepcion: {e}"),
            Ok(h) => {
                self.last_ev = match &h.event {
                    Event::QueueEmpty => "queue-empty".into(), Event::Text { new, thread, .. } if crate::group::is_group(thread) => format!("group msg new={new}"),
                    Event::Text { new, message, .. } => format!("{} new={new}", if message.att.as_deref().and_then(attach::parse).is_some_and(|p| attach::kind(&p) == attach::Kind::Sticker) { "sticker" } else { "text" }),
                    Event::SenderKey(w) => format!("senderkey: {w}"), Event::ClockOff => "clock wrong: sealed-sender certificate expired, not acked".into(), Event::SenderKeyHeld => "senderkey: no key yet, not acked (held)".into(),
                    Event::IncomingCall { .. } => "call".into(), Event::CallLog { .. } => "call-log".into(),
                    Event::ProfileKey { .. } => "profile-key".into(), Event::Receipt { level, n, .. } => format!("receipt level={level} n={n}"),
                    Event::ReadSync { n } => format!("read-sync n={n}"), Event::ContactsBlob { .. } => "contacts-blob".into(),
                    Event::Timer { .. } => "timer update".into(), Event::Config { .. } => "config sync".into(), Event::KeysSync => "keys sync".into(), Event::Blocked { n } => format!("blocked sync n={n}"),
                    Event::Ignored("blocked") => "blocked".into(), Event::Ignored(w) => format!("ignored: {w}"), Event::Undecryptable(e) => format!("undecryptable: {e}"),
                    Event::Response { id, status, .. } => format!("response id={id} status={status}"),
                };
                if h.key_changed { self.last_ev = format!("identity changed; {}", self.last_ev); n.push(Notice::Changed); }
                self.stat[match h.event { Event::QueueEmpty => 1, Event::Text { .. } => 2, Event::IncomingCall { .. } | Event::CallLog { .. } => 3, _ => 4 }] += 1;
                if h.event == Event::ClockOff { self.clock_bad = true; n.push(Notice::Changed); }
                if let Some((aci, key)) = &h.key { self.learn_key(aci, key); }
                // phone number from the sealed-sender certificate: last-resort display name (stored encrypted, never logged)
                if let Some((aci, num)) = &h.number { if self.prof.update(aci, |c| if c.number != *num { c.number = num.clone(); }).unwrap_or(false) { n.push(Notice::Changed); } }
                // a replay that still has no key stays held (an unrelated distribution message must not empty the list)
                if h.event == Event::SenderKeyHeld {
                    // The server delivers its queue in order and waits for every answer (queue-empty never came in any diag while frames stayed unanswered):
                    // keep the frame on the SD, answer it, and replay it when the sender key arrives.
                    if !self.held.iter().any(|x| x == f) { if self.held.len() >= MAX_HELD { self.held.remove(0); } self.held.push(f.to_vec()); }
                    if !replay { if let Some((id, _)) = receive::peek_guid(f) { self.acks.push(receive::ack(id, 200)); } }
                    self.persist_held();
                }
                if h.event == Event::SenderKeyHeld { if let Some((_, g)) = receive::peek_guid(f) { if self.held_guids.len() < 256 { self.held_guids.insert(g); } } }
                if let Some(r) = h.retry { if self.retry_q.len() < MAX_RETRY_REQ as usize && !self.store.is_blocked(&r.to) { self.retry_q.push(r); } }
                if h.skdm { self.held_guids.clear(); } // a new sender key: every held frame is worth one more try
                if h.skdm { self.replay_held = true; self.gstat[1] += 1; }
                if h.event == Event::SenderKeyHeld && !replay { self.gstat[2] += 1; }
                if matches!(&h.event, Event::Text { thread, new: true, .. } if crate::group::is_group(thread)) { self.gstat[0] += 1; }
                match h.event {
                    Event::Text { new: true, thread, message, sender, .. } => {
                        n.push(Notice::Changed); self.unseen += 1; if self.unseen >= 10 { self.want_keys = true; self.unseen = 0; }
                        // in a group the delivery receipt goes to the member who wrote it, never to the group thread
                        let peer = if crate::group::is_group(&thread) { sender.clone() } else { thread.clone() };
                        if crate::group::is_group(&thread) { self.gt_consider(&thread); }
                        self.name_from_contacts(&peer);
                        if !message.outgoing && self.rcpt_delivery && !self.quiet && self.rcpt_allowed(&peer) { self.rcpt_queue(&peer, RCPT_DELIVERY, message.ts); }
                    }
                    Event::Receipt { n: c, .. } => { self.pstat[6] += c as u32; if c > 0 { n.push(Notice::Changed); } }
                    Event::ReadSync { n: c } => if c > 0 { n.push(Notice::Changed); },
                    Event::Config { .. } => self.refresh_rcpt(),
                    Event::KeysSync => { self.sc.key = None; self.sc.dead = false; self.sc.fails = 0; if self.sc.phase == 3 && self.sc.ver == 0 { self.sc.phase = 0; } }
                    Event::Timer { .. } => n.push(Notice::Changed),
                    Event::ContactsBlob { ptr } => if !self.quiet { self.ct_todo = attach::parse(&ptr); },
                    Event::QueueEmpty => self.backlog_through(),
                    Event::IncomingCall { from, call_id, video, declined, reply, .. } => {
                        if let Some(r) = reply {
                            let ts = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
                            self.outbox.push_back(Out { timer: (0, 0), dest: from.clone(), text: String::new(), ts, tries: 0, raw: Some(r), urgent: true, label: "llamada", att: None, plain: false, gm: None, gfail: vec![], gok: 0, gerr: String::new(), gdone: false });
                        }
                        n.push(Notice::IncomingCall { from, call_id, video, declined });
                        n.push(Notice::Changed);
                    }
                    Event::CallLog { .. } => n.push(Notice::Changed),
                    _ => {}
                }
                if let Some(r) = h.response { self.acks.push(r); }
            }
        }
    }

    /// Remember `key` as the profile key of `aci`; a changed key queues a profile fetch.
    fn learn_key(&mut self, aci: &str, key: &[u8]) {
        let Ok(k) = <[u8; 32]>::try_from(key) else { return };
        let changed = self.prof.update(aci, |c| if c.key != Some(k) { c.key = Some(k); c.fetched = false; c.tries = 0; c.av_failed = false; });
        match changed { Ok(true) => { if !self.prof_todo.iter().any(|a| a == aci) { self.prof_todo.push_back(aci.into()); } } Ok(false) => {} Err(e) => self.warn = format!("perfil: {e}") }
    }

    /// Re-derive `rcpt_read` after the phone's Configuration changed (an explicit `settings` line still wins).
    fn refresh_rcpt(&mut self) {
        self.rcpt_read = self.store.setting_opt("receipts.read").or(self.store.cfg_opt("readReceipts")).or(self.acct.read_receipts).unwrap_or(true);
    }

    /// May we send a receipt (delivery or read) to `peer`? Never to a blocked account. Otherwise only to an "accepted" conversation:
    /// the sender is in the phone's contact list (`cn`, from the contacts sync) or we have already written to them (a message of ours,
    /// sent here or by the phone, is in the thread). Signal-Android gates READ receipts the same way (SendReadReceiptJob:
    /// isMessageRequestAccepted + not blocked); its delivery receipts have no such gate, we apply it to both so that a stranger
    /// cannot learn that this number is online. Before the first contacts sync only the "we wrote to them" half can apply.
    /// Peer we may talk to implicitly (receipts, automatic downloads): a phone contact or a thread where we wrote, never blocked or key-changed.
    pub fn rcpt_allowed(&self, peer: &str) -> bool {
        if self.store.is_blocked(peer) || self.store.identity.trust_state(peer) == crate::store::TrustState::Changed { return false; }
        let known = crate::store::get(&self.store.shared(), "cn").ok().flatten().is_some_and(|b| String::from_utf8_lossy(&b).lines().any(|l| l.split_once('\t').is_some_and(|(a, _)| a == peer)));
        known || self.db.load(peer).is_ok_and(|m| m.iter().any(|m| m.outgoing && m.call.is_none()))
    }

    /// Coalesce receipts per (peer, kind); `rcpt_flush` turns them into one message each.
    fn rcpt_queue(&mut self, dest: &str, kind: u8, ts: u64) {
        match self.rq.iter_mut().find(|r| r.0 == dest && r.1 == kind && r.2.len() < 50) {
            Some(r) => if !r.2.contains(&ts) { r.2.push(ts); },
            None => self.rq.push((dest.into(), kind, vec![ts])),
        }
    }
    /// Queue the pending retry requests (a sender key we lack: ask the sender's device to distribute it again and resend). At most once
    /// per (sender, device, timestamp) ever (persisted), at most `MAX_RETRY_REQ` per run; only called while up and not busy.
    fn retry_flush(&mut self) {
        for r in std::mem::take(&mut self.retry_q) {
            if self.retry_n >= MAX_RETRY_REQ { break; }
            match crate::group::retry_once(&self.store.shared(), &r.to, r.device, r.ts) {
                Ok(true) => { self.retry_n += 1; self.outbox.push_back(Out { timer: (0, 0), dest: r.to, text: String::new(), ts: now_ms(), tries: 0, raw: Some(r.content), urgent: false, label: "reintento", att: None, plain: true, gm: None, gfail: vec![], gok: 0, gerr: String::new(), gdone: false }); }
                Ok(false) => {}
                Err(e) => self.warn = format!("reintento: {e}"),
            }
        }
    }

    fn rcpt_flush(&mut self) {
        for (dest, kind, ts) in std::mem::take(&mut self.rq) {
            let ty = if kind == RCPT_READ { proto::receipt_message::Type::Read } else { proto::receipt_message::Type::Delivery };
            let raw = proto::Content { receipt_message: Some(proto::ReceiptMessage { r#type: Some(ty as i32), timestamp: ts }), ..Default::default() }.encode_to_vec();
            self.outbox.push_back(Out { timer: (0, 0), dest, text: String::new(), ts: now_ms(), tries: 0, raw: Some(raw), urgent: false, label: "recibo", att: None, plain: false, gm: None, gfail: vec![], gok: 0, gerr: String::new(), gdone: false });
            self.pstat[5] += 1;
        }
    }

    /// Delete the expired messages of up to `budget` threads (round-robin; one small file read each, so a tick stays cheap) and note
    /// them for `take_expired`. Returns how many messages were deleted.
    pub fn sweep_expired(&mut self, now: u64, budget: usize) -> usize {
        let mut threads = self.store.shared().borrow().list("msg").unwrap_or_default();
        threads.sort();
        let mut n = 0;
        for i in 0..budget.min(threads.len()) {
            let t = &threads[(self.sweep_at + i) % threads.len()];
            n += self.sweep_thread(t, now);
        }
        self.sweep_at = self.sweep_at.wrapping_add(budget);
        n
    }
    /// Sweep one thread now (chat open).
    pub fn sweep_thread(&mut self, thread: &str, now: u64) -> usize {
        // a clock before the build date, or behind a stored message, cannot say what has expired: never delete on it
        if now < MIN_SANE_MS { self.clock_bad = true; return 0; }
        match self.db.sweep(thread, now) {
            Err(crate::Error::BadMessage("clock")) => { self.clock_bad = true; 0 }
            Ok(gone) => {
                if !gone.is_empty() { self.last_ev = format!("expire sweep n={}", gone.len()); }
                let n = gone.len();
                let tdb = crate::thumbs::ThumbDb::new(self.store.shared());
                for id in gone.iter().filter_map(|m| m.att.as_deref().and_then(crate::attach::parse)).filter_map(|p| crate::thumbs::id(&p)) { tdb.remove(&id); }
                self.expired.extend(gone.into_iter().map(|m| (thread.to_string(), m.ts, m.att)));
                n
            }
            Err(e) => { self.warn = format!("caducidad: {e}"); 0 }
        }
    }
    /// (thread, message ts, encoded attachment pointer) of messages deleted since the last call: drop whatever is cached for them
    /// (decoded thumbnails; an on-disk thumbnail cache keyed by the attachment digest must be purged from the pointer here).
    pub fn take_expired(&mut self) -> Vec<(String, u64, Option<Vec<u8>>)> { std::mem::take(&mut self.expired) }

    /// The user is looking at `thread`: mark its unread incoming messages read and (if `receipts.read`) tell the sender.
    pub fn mark_read(&mut self, thread: &str) {
        if thread == self.acct.aci { return; }
        // first display: the disappearing-message timers of what is on screen start now, and anything already due goes
        let now = now_ms();
        if let Err(e) = self.db.start_expiry(thread, None, now) { self.warn = format!("caducidad: {e}"); }
        self.sweep_thread(thread, now);
        // groups: mark locally only (shortcut: no per-member READ receipts yet)
        let group = crate::group::is_group(thread);
        let Ok(all) = self.db.load(thread) else { return };
        let ts: Vec<u64> = all.iter().filter(|m| !m.outgoing && m.call.is_none() && m.rcpt < 2).map(|m| m.ts).collect();
        if ts.is_empty() || self.db.set_rcpt(thread, &ts, false, 2).is_err() { return; }
        if self.rcpt_read && !self.quiet && !group && self.rcpt_allowed(thread) {
            let now = now_ms();
            for t in ts.into_iter().filter(|t| now.saturating_sub(*t) < RCPT_WINDOW_MS) { self.rcpt_queue(thread, RCPT_READ, t); }
        }
    }

    /// Ask the primary for a contacts sync (names as saved in the phone), at most once a day. The answer arrives as `ContactsBlob`.
    fn request_contacts(&mut self) {
        let last = crate::store::get(&self.store.shared(), "sync_req").ok().flatten().and_then(|b| <[u8; 8]>::try_from(b).ok()).map_or(0, u64::from_be_bytes);
        let now = now_ms();
        // once a day, but also whenever we have never kept the contact names (`cn`): older installs only stored them for existing threads
        let have_cn = crate::store::get(&self.store.shared(), "cn").ok().flatten().is_some();
        if now.saturating_sub(last) < if have_cn { DAY_MS } else { 600_000 } { return; } // every 10 min until the phone has answered once
        if crate::store::put(&self.store.shared(), "sync_req", &now.to_be_bytes()).is_ok() {
            // contacts (names, "accepted" senders), the blocked list and the receipt/typing settings: one small request each
            let mut kinds = vec![proto::sync_message::request::Type::Contacts, proto::sync_message::request::Type::Blocked, proto::sync_message::request::Type::Configuration];
            if self.aep().is_none() { kinds.push(proto::sync_message::request::Type::Keys); } // the storage-service key (docs/storage-contacts.md)
            for (i, t) in kinds.into_iter().enumerate() {
                let req = proto::sync_message::Request { r#type: Some(t as i32) };
                let raw = proto::Content { sync_message: Some(proto::SyncMessage { request: Some(req), ..Default::default() }), ..Default::default() }.encode_to_vec();
                self.outbox.push_back(Out { timer: (0, 0), dest: self.acct.aci.clone(), text: String::new(), ts: now + i as u64, tries: 0, raw: Some(raw), urgent: false, label: "sync", att: None, plain: false, gm: None, gfail: vec![], gok: 0, gerr: String::new(), gdone: false });
            }
        }
    }

    /// Start one background download if the download channel is free.
    fn bg_start(&mut self) {
        if self.bg.is_some() || self.dl.is_some() || !self.up { return; }
        if let Some(p) = self.ct_todo.take() {
            match attach::plan(&p) {
                Ok((host, req)) if self.net.dl_open(host, &req).is_ok() => { self.dl = Some(attach::Http::new(attach::CAP)); self.dl_t = Instant::now(); self.bg = Some(Bg::Ct(p)); }
                _ => {}
            }
            return;
        }
        while let Some(aci) = self.av_todo.pop_front() {
            let Some(c) = self.prof.get(&aci) else { continue };
            let Some(key) = c.key else { continue };
            if c.av_failed || c.thumb.is_some() || !profile::valid_avatar_path(&c.path) { continue; }
            // avatars live on cdn0 (Signal-Android: retrieveProfileAvatar -> downloadFromCdn(cdn 0, path))
            let req = attach::get_request("cdn.signal.org", &format!("/{}", c.path));
            if self.net.dl_open("cdn.signal.org", &req).is_ok() {
                self.dl = Some(attach::Http::new(AV_CAP)); self.dl_t = Instant::now(); self.bg = Some(Bg::Av(aci, key));
            } else { self.av_fail(&aci); }
            return;
        }
    }
    fn av_fail(&mut self, aci: &str) {
        self.pstat[4] += 1;
        let _ = self.prof.update(aci, |c| { c.tries = c.tries.saturating_add(1); if c.tries >= 3 { c.av_failed = true; } });
    }

    fn bg_step(&mut self, n: &mut Vec<Notice>) {
        // a download in flight keeps being read whatever the UI does (a starved socket times out); only the CPU-heavy decode waits
        if self.busy && matches!(self.bg, Some(Bg::AvDec(..) | Bg::CtDec(..))) { return; }
        let Some(job) = self.bg.take() else { return };
        match job {
            Bg::Av(aci, key) => match self.dl_step(0) {
                Ok(Dl::Progress(..)) => self.bg = Some(Bg::Av(aci, key)),
                Ok(Dl::Done(b)) => self.bg = Some(Bg::AvDec(aci, key, b)),
                Err(e) => { self.last_ev = format!("avatar: {e}"); self.av_fail(&aci); }
            },
            Bg::Gt(t, mk) => match self.dl_step(0) {
                Ok(Dl::Progress(..)) => self.bg = Some(Bg::Gt(t, mk)),
                Ok(Dl::Done(b)) => self.gt_done(&t, &mk, &b, n),
                // 403: no longer a member; 404: gone. Remembered until a message announces a newer revision.
                Err(e) if e.contains(" 403") || e.contains(" 404") => { self.gt_ev = format!("refused {}", if e.contains(" 403") { 403 } else { 404 }); if let Some(mut r) = crate::gtitle::load(&self.store.shared(), &t) { r.state = 2; r.got = r.seen; let _ = crate::gtitle::save(&self.store.shared(), &t, &r); } }
                Err(e) if e.contains(" 401") => { self.gt_ev = "storage 401: credential dropped".into(); self.gt_cred = None; let _ = self.store.shared().borrow_mut().remove("gcred"); }
                Err(e) => self.gt_ev = format!("download: {}", e.chars().take(40).collect::<String>()),
            },
            Bg::Sc(keys) => match self.dl_step(0) {
                Ok(Dl::Progress(..)) => self.bg = Some(Bg::Sc(keys)),
                Ok(Dl::Done(b)) => if self.sc_got(&keys, &b) { n.push(Notice::Changed); },
                Err(e) => {
                    for k in keys.into_iter().rev() { self.sc.todo.push_front(k); }
                    if e.contains(" 204") || e.contains(" 404") { self.sc.phase = 3; self.sc.ev = "manifest up to date / none".into(); } // 204: nothing newer than the version we read
                    else if e.contains(" 401") || e.contains(" 403") { self.sc.auth = None; self.sc.phase = 0; self.sc_fail(format!("storage {}", e.chars().take(30).collect::<String>())); }
                    else { self.sc_fail(format!("download: {}", e.chars().take(40).collect::<String>())); }
                }
            },
            Bg::Ct(p) => match self.dl_step(0) {
                Ok(Dl::Progress(..)) => self.bg = Some(Bg::Ct(p)),
                Ok(Dl::Done(b)) => self.bg = Some(Bg::CtDec(p, b)),
                Err(e) => self.last_ev = format!("contacts blob: {e}"),
            },
            Bg::AvDec(aci, key, blob) => {
                let mut webp = false;
                // marked failed BEFORE decoding: a decoder that aborts the process must not be retried on every launch
                let _ = self.prof.update(&aci, |c| c.av_failed = true);
                let r = profile::gcm_open(&key, &blob).ok_or("avatar: bad tag".to_string())
                    .and_then(|img| { webp = img.starts_with(b"RIFF"); Ok(img) })
                    .and_then(|img| tresigma_media::decode(&img, tresigma_media::Target::Cover(profile::THUMB, profile::THUMB)).map_err(|e| format!("avatar: {e}")));
                match r {
                    Ok(i) if i.w <= 255 && i.h <= 255 => {
                        if webp { self.last_ev = "avatar: webp ok".into(); }
                        let t = Thumb { w: i.w as u8, h: i.h as u8, rgb: i.data };
                        if self.prof.update(&aci, |c| { c.thumb = Some(t); c.av_failed = false; }).unwrap_or(false) { self.pstat[3] += 1; n.push(Notice::Changed); }
                    }
                    Ok(_) => { let _ = self.prof.update(&aci, |c| c.av_failed = true); }
                    Err(e) => { // formats the decoders do not handle: initials circle instead
                        self.last_ev = if webp { "avatar: webp failed".into() } else { e };
                        self.pstat[4] += 1;
                        let _ = self.prof.update(&aci, |c| c.av_failed = true);
                    }
                }
            }
            Bg::CtDec(p, mut blob) => {
                match tresigma_media::decrypt_in_place(&mut blob, p.key.as_deref().unwrap_or(&[]), p.digest.as_deref().unwrap_or(&[]), p.size.unwrap_or(0)) {
                    Ok(()) => if self.apply_contacts(&blob) > 0 { n.push(Notice::Changed); },
                    Err(e) => self.last_ev = format!("contacts blob: {e}"),
                }
            }
        }
    }

    /// Give `aci` the phone's contact name from the last contacts sync (file `cn`, one `aci<TAB>name` per line) if it has none yet.
    /// First time we hear from `aci`: its profile key may already be known from the storage service.
    fn prof_if_keyed(&mut self, aci: &str) {
        if self.prof.get(aci).is_some_and(|c| c.key.is_some() && !c.fetched && c.tries < 3) && !self.prof_todo.iter().any(|a| a == aci) { self.prof_todo.push_back(aci.into()); }
    }
    pub(crate) fn name_from_contacts(&mut self, aci: &str) {
        self.prof_if_keyed(aci);
        if self.prof.get(aci).is_some_and(|c| !c.phone.is_empty()) { return; }
        let Some(b) = crate::store::get(&self.store.shared(), "cn").ok().flatten() else { return };
        let Some(name) = String::from_utf8_lossy(&b).lines().find_map(|l| l.split_once('\t').filter(|(a, _)| *a == aci).map(|(_, n)| n.to_string())) else { return };
        if self.prof.update(aci, |c| c.phone = name).unwrap_or(false) { self.pstat[7] += 1; }
    }

    /// Apply the contacts-sync stream (see `parse_contacts`): keep the phone's name for every contact we have a conversation with.
    /// Returns how many names changed.
    fn apply_contacts(&mut self, b: &[u8]) -> usize {
        let threads: Vec<String> = self.store.shared().borrow().list("msg").unwrap_or_default();
        let (seen, named, list) = parse_contacts(b);
        let (mut changed, mut all) = (0, String::new());
        for (aci, name) in list {
            if all.len() < 400_000 { all += &format!("{aci}\t{name}\n"); } // every contact, so a NEW conversation gets its name at its first message
            if !threads.contains(&aci) { continue; }
            if self.prof.update(&aci, |c| c.phone = name).unwrap_or(false) { changed += 1; self.pstat[7] += 1; }
        }
        self.last_ev = format!("contacts total={seen} named={named} applied={changed}");
        if !all.is_empty() { let _ = crate::store::put(&self.store.shared(), "cn", all.as_bytes()); }
        changed
    }

    /// One profile fetch (`GET /v1/profile/{aci}/{version}` over the authenticated socket). Returns whether something changed.
    fn prof_step(&mut self) -> bool {
        if !self.prof_scanned {
            self.prof_scanned = true;
            let chats: std::collections::HashSet<String> = self.store.shared().borrow().list("msg").unwrap_or_default().into_iter().collect(); // keys of contacts without a chat wait for their first message
            for aci in self.prof.all() {
                // failures are retried once per session (3 tries each), not forever-marked
                let _ = self.prof.update(&aci, |c| if c.av_failed && c.thumb.is_none() { c.av_failed = false; c.tries = 0; });
                if chats.contains(&aci) && self.prof.get(&aci).is_some_and(|c| c.key.is_some() && !c.fetched && c.tries < 3) && !self.prof_todo.contains(&aci) { self.prof_todo.push_back(aci.clone()); }
                if self.prof.get(&aci).is_some_and(|c| !c.path.is_empty() && c.thumb.is_none() && !c.av_failed) { self.av_todo.push_back(aci); }
            }
            return false;
        }
        let Some(aci) = self.prof_todo.pop_front() else { return false };
        let Some(c) = self.prof.get(&aci) else { return false };
        let Some(key) = c.key else { return false };
        if c.fetched || c.tries >= 3 { return false; }
        let Some(ver) = profile::key_version(&key, &aci) else { self.last_ev = "profile: bad aci/key version".into(); return false };
        self.prof_next = Instant::now() + self.prof_gap;
        match self.request("GET", &format!("/v1/profile/{aci}/{ver}"), None) {
            Err(e) => { self.last_ev = format!("profile err={e}"); self.prof_todo.push_back(aci); false }
            Ok((200, body)) => {
                let j: ProfileJson = serde_json::from_slice(&body).unwrap_or_default();
                let name = j.name.as_deref().and_then(|n| profile::open_name(&key, n));
                if let Some(p) = j.avatar.as_deref().filter(|p| !profile::valid_avatar_path(p)) { self.last_ev = format!("avatar path rejected len={}", p.len()); }
                let raw_av = j.avatar.is_some();
                let path = j.avatar.filter(|p| profile::valid_avatar_path(p)).unwrap_or_default();
                self.pstat[if name.is_some() || !path.is_empty() { 0 } else { 2 }] += 1;
                let has_path = !path.is_empty();
                self.last_ev = format!("profile 200 name={} avatar={}", name.is_some(), if has_path { "path" } else if raw_av { "rejected" } else { "none" });
                let r = self.prof.update(&aci, |c| {
                    c.fetched = true;
                    if let Some(n) = name { c.name = n; }
                    if c.path != path { c.path = path; c.thumb = None; c.av_failed = false; }
                });
                if has_path && !self.av_todo.contains(&aci) { self.av_todo.push_back(aci); }
                r.unwrap_or(false)
            }
            Ok((404, _)) => { self.pstat[1] += 1; self.last_ev = "profile 404".into(); let _ = self.prof.update(&aci, |c| c.fetched = true); false }
            Ok((429, _)) => { self.prof_todo.push_back(aci); self.prof_next = Instant::now() + Duration::from_secs(60); false }
            Ok((st, _)) => {
                self.last_ev = format!("profile status={st}");
                self.pstat[2] += 1;
                let again = self.prof.update(&aci, |c| c.tries = c.tries.saturating_add(1)).is_ok_and(|_| self.prof.get(&aci).is_some_and(|c| c.tries < 3));
                if again { self.prof_todo.push_back(aci); }
                false
            }
        }
    }

    fn aep(&self) -> Option<zeroize::Zeroizing<String>> {
        let ok = |s: &str| crate::storage_svc::valid_aep(s);
        self.acct.aep.as_deref().filter(|s| ok(s)).map(|s| s.to_string())
            .or_else(|| crate::store::get(&self.store.shared(), "aep").ok().flatten().and_then(|b| String::from_utf8(b).ok()).filter(|s| ok(s)))
            .map(zeroize::Zeroizing::new)
    }
    fn sc_idle(&self) -> bool {
        self.up && self.synced && !self.clock_bad && !self.sc.dead && self.sc.phase < 3 && self.sc.next.is_none_or(|t| Instant::now() >= t) && self.busy_at.elapsed() >= GT_QUIET
            && self.bg.is_none() && self.dl.is_none() && self.gt_job.is_none()
            && self.outbox.is_empty() && self.backlog.is_empty() && self.replay_q.is_empty() && self.rq.is_empty() && self.av_todo.is_empty() && self.ct_todo.is_none() && self.prof_todo.is_empty()
    }
    fn sc_fail(&mut self, why: String) { self.sc.ev = why.chars().take(60).collect(); self.sc.fails += 1; if self.sc.fails >= 3 { self.sc.dead = true; } }
    /// ONE bounded piece of storage-service work: credentials, then the manifest, then one batch of records per call (the answer is handled in `bg_step`).
    fn sc_step(&mut self) -> bool {
        use crate::storage_svc as ss;
        self.sc.next = Some(Instant::now() + self.gt_gap);
        if !self.sc.loaded { let b = crate::store::get(&self.store.shared(), ss::STATE).ok().flatten().unwrap_or_default(); self.sc.load(&b); }
        if self.sc.key.is_none() {
            match self.aep().and_then(|a| ss::storage_key(&a)) {
                Some(k) => self.sc.key = Some(k),
                None => { self.sc.dead = true; self.sc.ev = "no account entropy pool (relink, or the phone's keys sync)".into(); return false; }
            }
        }
        if self.sc.phase == 0 {
            match self.request("GET", "/v1/storage/auth", None) {
                Ok((200, b)) => match ss::auth_header(&b) { Ok(a) => { self.sc.auth = Some(a); self.sc.phase = 1; } Err(e) => self.sc_fail(e) },
                Ok((st, _)) => self.sc_fail(format!("storage auth: HTTP {st}")),
                Err(e) => self.sc_fail(format!("storage auth: {e}")),
            }
            return false;
        }
        let Some(auth) = self.sc.auth.clone() else { self.sc.phase = 0; return false };
        let (req, keys) = if self.sc.phase == 1 { (ss::manifest_request(&auth, self.sc.ver), vec![]) } else {
            if self.sc.todo.is_empty() {
                self.sc.ver = self.sc.new_ver;
                let _ = crate::store::put(&self.store.shared(), ss::STATE, &self.sc.encode(self.sc.ver));
                self.sc.phase = 3; self.sc.ev = format!("done v{} applied={}", self.sc.ver, self.sc.applied);
                return false;
            }
            let keys: Vec<Vec<u8>> = (0..ss::BATCH).filter_map(|_| self.sc.todo.pop_front()).collect();
            (ss::read_request(&auth, &keys), keys)
        };
        if self.net.dl_open(ss::HOST, &req).is_ok() { self.dl = Some(attach::Http::new(ss::MAX_BODY)); self.dl_t = Instant::now(); self.bg = Some(Bg::Sc(keys)); }
        else { for k in keys.into_iter().rev() { self.sc.todo.push_front(k); } self.sc_fail("connect to storage failed".into()); }
        false
    }
    /// An answer arrived (`keys` empty = the manifest). Returns whether a name/key became visible.
    fn sc_got(&mut self, keys: &[Vec<u8>], body: &[u8]) -> bool {
        use crate::storage_svc as ss;
        let Some(sk) = self.sc.key.clone() else { return false };
        if keys.is_empty() {
            match ss::parse_manifest(&sk, body) {
                Ok((v, ids, ikm)) => {
                    let all: std::collections::HashSet<&Vec<u8>> = ids.iter().collect();
                    self.sc.known.retain(|k| all.contains(k));
                    let fresh: Vec<Vec<u8>> = ids.iter().filter(|i| !self.sc.known.contains(*i)).cloned().collect();
                    // too many to read in one go: the version is not marked as read, the next session continues with what is still unknown
                    self.sc.new_ver = if fresh.len() > ss::MAX_IDS { self.sc.ver } else { v };
                    self.sc.ev = format!("manifest v{v} ids={} new={}", ids.len(), fresh.len());
                    self.sc.todo = fresh.into_iter().take(ss::MAX_IDS).collect();
                    self.sc.ikm = ikm; self.sc.phase = 2;
                }
                Err(e) => { self.sc.dead = true; self.sc.ev = e; }
            }
            return false;
        }
        let items = match ss::parse_items(body) { Ok(i) => i, Err(e) => { self.sc.dead = true; self.sc.ev = e; return false; } };
        let threads: Vec<String> = self.store.shared().borrow().list("msg").unwrap_or_default();
        let mut changed = false;
        for it in &items {
            if let Some(info) = ss::open_contact(&sk, self.sc.ikm.as_deref(), it) { changed |= self.sc_apply(info, &threads); }
        }
        self.sc.known.extend(keys.iter().cloned()); // answered, absent or unreadable: not asked again
        self.sc.batches += 1;
        if self.sc.batches % 10 == 0 { let _ = crate::store::put(&self.store.shared(), ss::STATE, &self.sc.encode(self.sc.ver)); }
        self.sc.ev = format!("read batch {} applied={} left={}", self.sc.batches, self.sc.applied, self.sc.todo.len());
        changed
    }
    /// Only accounts we talk to (or already know): profile key if we have none, names only as fallbacks (the profile fetch overrides the name).
    fn sc_apply(&mut self, i: crate::storage_svc::Info, threads: &[String]) -> bool {
        let chat = threads.contains(&i.aci);
        if !chat && self.prof.get(&i.aci).is_none() && self.sc.applied >= 400 { return false; } // contacts without a chat: remember their key (cap), fetch only when a chat exists
        let mut keyed = false;
        let r = self.prof.update(&i.aci, |c| {
            if let (None, Some(k)) = (c.key, i.key) { c.key = Some(k); c.fetched = false; c.tries = 0; keyed = true; }
            if c.name.is_empty() { c.name = i.name.clone(); }
            if c.phone.is_empty() { c.phone = i.phone.clone(); }
        });
        if keyed && chat && !self.prof_todo.contains(&i.aci) { self.prof_todo.push_back(i.aci.clone()); }
        let ch = matches!(r, Ok(true));
        if ch { self.sc.applied += 1; }
        ch
    }

    /// A group message announced `thread`: queue its title unless we have it at that revision or already tried this session.
    pub fn gt_consider(&mut self, thread: &str) {
        if self.gt_tried.contains(thread) || self.gt_todo.iter().any(|t| t == thread) { return; }
        if crate::gtitle::load(&self.store.shared(), thread).is_some_and(|r| r.wants_fetch()) { self.gt_todo.push_back(thread.into()); }
    }

    /// May the user write to group `thread` now? Err = the Spanish reason; unknown members queue an (idle-only) fetch.
    pub fn group_send_check(&mut self, thread: &str) -> Result<(), String> {
        match crate::gtitle::load_members(&self.store.shared(), thread) {
            Some((_, true, _)) => Err(crate::gtitle::TOO_BIG.into()),
            Some(_) => Ok(()),
            None => {
                if crate::gtitle::load(&self.store.shared(), thread).is_some() && !self.gt_todo.iter().any(|t| t == thread) { self.gt_tried.remove(thread); self.gt_dead = false; self.gt_todo.push_back(thread.into()); }
                Err(crate::gtitle::MEMBERS_UNKNOWN.into())
            }
        }
    }

    /// Nothing else wants the CPU or the sockets: initial backlog through, no touch for `GT_QUIET`, no other background job, outbox empty.
    fn gt_idle(&self) -> bool {
        self.up && self.synced && !self.clock_bad && !self.gt_dead && Instant::now() >= self.gt_next && self.busy_at.elapsed() >= GT_QUIET
            && self.bg.is_none() && self.dl.is_none() && (self.gt_job.is_some() || !self.gt_todo.is_empty())
            && self.outbox.is_empty() && self.backlog.is_empty() && self.replay_q.is_empty() && self.rq.is_empty() && self.av_todo.is_empty() && self.ct_todo.is_none() && self.prof_todo.is_empty()
    }

    fn backlog_through(&mut self) { if !self.synced { self.want_keys = true; self.synced = true; if !self.quiet { self.request_contacts(); } } }

    fn gt_fail(&mut self, why: &str) { self.gt_ev = why.chars().take(60).collect(); }

    /// ONE bounded piece of group-title work (see gtitle.rs). Returns whether something visible changed.
    fn gt_step<R: rand::Rng + rand::CryptoRng>(&mut self, rng: &mut R) -> bool {
        self.gt_next = Instant::now() + self.gt_gap;
        let now_s = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let t0 = Instant::now();
        let ms = |t: Instant| t.elapsed().as_millis().min(u32::MAX as u128) as u32;
        match self.gt_job.take() {
            Some(GtJob::Recv(day, resp)) => {
                // the PNI the server just told us (it issued the credential for it), our linked one as fallback
                let pni = self.gt_pni.clone().filter(|p| !p.is_empty()).unwrap_or_else(|| self.acct.pni.clone());
                let r = self.gt_params().and_then(|p| crate::gtitle::receive(&p, &self.acct.aci, &pni, day, &resp));
                self.gt_ms[0] = ms(t0);
                match r {
                    Ok(c) => { let mut b = day.to_be_bytes().to_vec(); b.extend(&c); let _ = crate::store::put(&self.store.shared(), "gcred", &b); self.gt_cred = Some((day, c)); self.gt_ev = "credential ok".into(); }
                    Err(e) => { self.gt_dead = true; self.gt_fail(&format!("credential: {e}")); }
                }
                return false;
            }
            Some(GtJob::Open(t, mk, req)) => {
                if self.net.dl_open(crate::gtitle::HOST, &req).is_ok() {
                    self.dl = Some(attach::Http::new(crate::gtitle::MAX_BODY)); self.dl_t = Instant::now(); self.bg = Some(Bg::Gt(t, mk));
                } else { self.gt_fail("connect to storage failed"); }
                return false;
            }
            None => {}
        }
        let Some(thread) = self.gt_todo.front().cloned() else { return false };
        if self.gt_cred.is_none() {
            self.gt_cred = crate::store::get(&self.store.shared(), "gcred").ok().flatten().and_then(|b| Some((u64::from_be_bytes(b.get(..8)?.try_into().ok()?), b.get(8..)?.to_vec())));
        }
        if !self.gt_cred.as_ref().is_some_and(|(d, _)| crate::gtitle::cred_usable(*d, now_s)) {
            let day = crate::gtitle::day_of(now_s);
            match self.request("GET", &crate::gtitle::cred_path(day), None) {
                Ok((200, b)) => match crate::gtitle::parse_credentials(&b, day) {
                    Ok((resp, pni)) => { self.gt_pni = pni; self.gt_job = Some(GtJob::Recv(day, resp)); }
                    Err(e) => { self.gt_dead = true; self.gt_fail(&e); }
                },
                Ok((st, _)) => { self.gt_dead = true; self.gt_fail(&format!("credentials: HTTP {st}")); }
                Err(e) => { self.gt_dead = true; self.gt_fail(&format!("credentials: {e}")); }
            }
            return false;
        }
        self.gt_todo.pop_front();
        self.gt_tried.insert(thread.clone());
        let (Some(rec), Some((_, cred))) = (crate::gtitle::load(&self.store.shared(), &thread), self.gt_cred.clone()) else { return false };
        let mut rnd = [0u8; 32];
        rng.fill_bytes(&mut rnd);
        match self.gt_params().and_then(|p| crate::gtitle::authorization(&p, &cred, &rec.mk, rnd)) {
            Ok(auth) => { self.gt_ms[1] = ms(t0); self.gt_job = Some(GtJob::Open(thread, rec.mk, crate::gtitle::request(&auth))); }
            Err(e) => self.gt_fail(&e),
        }
        false
    }
    fn gt_params(&mut self) -> Result<zkgroup::ServerPublicParams, String> {
        if self.gt_params.is_none() { self.gt_params = Some(crate::gtitle::server_params()?); }
        self.gt_params.clone().ok_or_else(|| "params".to_string())
    }
    /// The storage answer arrived: decrypt, sanitise, cache (record + in-memory map).
    fn gt_done(&mut self, thread: &str, mk: &[u8; 32], body: &[u8], n: &mut Vec<Notice>) {
        let t0 = Instant::now();
        match crate::gtitle::parse_group(body, mk) {
            Ok((title, ver, members)) => {
                if let Err(e) = crate::gtitle::save_members(&self.store.shared(), thread, ver, members.as_deref()) { self.warn = format!("grupo: {e}"); }
                let mut r = crate::gtitle::load(&self.store.shared(), thread).unwrap_or(crate::gtitle::Rec { mk: *mk, ..Default::default() });
                r.state = 1; r.got = ver; r.seen = r.seen.min(ver); r.title = title.clone(); // the server is authoritative: a message claiming a higher revision does not make us loop
                self.gt_tried.remove(thread); // success: a later, newer revision may fetch again
                if let Err(e) = crate::gtitle::save(&self.store.shared(), thread, &r) { self.warn = format!("grupo: {e}"); return; }
                self.gt_ev = format!("title ok rev={ver} len={}", title.chars().count());
                if !title.is_empty() && self.titles.insert(thread.to_string(), title.clone()) != Some(title) { n.push(Notice::Changed); }
            }
            Err(e) => self.gt_fail(&e),
        }
        self.gt_ms[2] = t0.elapsed().as_millis().min(u32::MAX as u128) as u32;
    }

    fn keys<R: rand::Rng + rand::CryptoRng>(&mut self, rng: &mut R) -> Result<(), String> {
        if self.key_chunks == 0 {
            let (st, body) = self.request("GET", prekeys::STATUS_PATH, None)?;
            if st != 200 { return Err(format!("claves: HTTP {st}")); }
            if !prekeys::needs_replenish(&body).map_err(es)? { return Ok(()); }
            self.key_chunks = 4;
        }
        // a quarter of the batch per tick, always both kinds (the server contract is one non-empty list of each); Kyber keygen + SD writes are the slow part on the ARM11
        let (ec, pq) = (prekeys::SMALL_BATCH / 4, prekeys::SMALL_BATCH / 4);
        let up = prekeys::build_upload(&mut self.store, rng, ec, pq).map_err(es)?;
        let r = self.request("PUT", prekeys::UPLOAD_PATH, Some(&up));
        match r {
            Ok((st, _)) if (200..300).contains(&st) => { self.key_chunks -= 1; if self.key_chunks > 0 { self.want_keys = true; } Ok(()) }
            Ok((st, _)) => { self.key_chunks = 0; Err(format!("subida de claves: HTTP {st}")) }
            Err(e) => { self.key_chunks = 0; Err(e) }
        }
    }

    /// Encrypt `content` for `dest`'s devices (fetching bundles / retrying on 409 and 410) and PUT it. Returns the server's needsSync.
    fn deliver<R: rand::Rng + rand::CryptoRng>(&mut self, rng: &mut R, dest: &str, content: &[u8], ts: u64, skip_own: bool, urgent: bool) -> Result<bool, String> {
        self.deliver_ex(rng, dest, content, ts, skip_own, urgent, false)
    }

    /// `plain`: `content` is a serialized `PlaintextContent` (retry request), sent as is to every device.
    #[allow(clippy::too_many_arguments)]
    fn deliver_ex<R: rand::Rng + rand::CryptoRng>(&mut self, rng: &mut R, dest: &str, content: &[u8], ts: u64, skip_own: bool, urgent: bool, plain: bool) -> Result<bool, String> {
        let skip = skip_own.then_some(self.acct.device_id);
        let local = ProtocolAddress::new(self.acct.aci.clone(), crate::device_id(self.acct.device_id)?);
        let mut devs = send::target_devices(&self.store, dest, skip).map_err(es)?;
        for _ in 0..4 {
            for d in send::missing_sessions(&self.store, dest, &devs).map_err(es)? {
                let (st, body) = self.request("GET", &send::bundle_path(dest, u32::from(d)), None)?;
                match st { 200 => {}, 404 => return Err("contacto no registrado".into()), s => return Err(format!("claves del contacto: HTTP {s}")) }
                let bundles: Vec<_> = send::parse_bundles(&body).map_err(es)?.into_iter()
                    .filter(|b| b.device_id().is_ok_and(|x| Some(u32::from(x)) != skip)).collect();
                if let Err(e) = send::process_bundles(&mut self.store, rng, &local, dest, &bundles, SystemTime::now()) {
                    return Err(if self.store.identity.trust_state(dest) == crate::store::TrustState::Changed { send::KEY_CHANGED.into() } else { es(e) });
                }
                for x in send::target_devices(&self.store, dest, skip).map_err(es)? { if !devs.contains(&x) { devs.push(x); } }
            }
            if !send::missing_sessions(&self.store, dest, &devs).map_err(es)?.is_empty() { return Err("sin sesion con el contacto".into()); }
            let mut body = match plain { true => send::plaintext_body(&self.store, dest, &devs, content, ts), false => send::encrypt(&mut self.store, rng, &local, dest, &devs, content, ts, SystemTime::now()) }.map_err(es)?;
            body.urgent = urgent;
            let (st, resp) = self.request("PUT", &send::put_path(dest), Some(&body.to_json()))?;
            let o = send::parse_outcome(st, &resp);
            match &o {
                Outcome::Sent { needs_sync } => return Ok(*needs_sync),
                Outcome::Mismatched { .. } | Outcome::Stale(_) => {
                    let need = send::apply_outcome(&self.store, dest, &o).map_err(es)?;
                    if let Outcome::Mismatched { extra, .. } = &o { devs.retain(|d| !extra.contains(&u32::from(*d))); }
                    for d in need { if !devs.contains(&d) { devs.push(d); } }
                }
                Outcome::Unregistered => return Err("contacto no registrado".into()),
                Outcome::TooLarge => return Err("mensaje demasiado grande".into()),
                Outcome::Failed(s) => return Err(format!("servidor: HTTP {s}")),
            }
        }
        Err("demasiados reintentos (409/410)".into())
    }

    /// Group text by pairwise fan-out: the same `DataMessage{body, groupV2}` as a 1:1 message to every member but us, a few members per tick
    /// (each is blocking REST work). The local copy and the phone's transcript are made once, as soon as one member accepted; members that failed
    /// are retried as a separate Out (`gdone`, no second copy). Nothing is stored when nobody accepted (the user sees "No enviado").
    fn send_group<R: rand::Rng + rand::CryptoRng>(&mut self, rng: &mut R, o: &mut Out) -> Result<(), String> {
        const BATCH: usize = 4;
        let own = self.acct.aci.clone();
        let rec = crate::gtitle::load(&self.store.shared(), &o.dest).ok_or("grupo desconocido")?;
        if o.gm.is_none() {
            let (_, big, m) = crate::gtitle::load_members(&self.store.shared(), &o.dest).ok_or(crate::gtitle::MEMBERS_UNKNOWN)?;
            if big { return Err(crate::gtitle::TOO_BIG.into()); }
            o.gm = Some(m.into_iter().filter(|a| *a != own).collect());
        }
        let content = send::group_text_content_t(&o.text, o.ts, o.timer, &rec.mk, rec.got);
        for _ in 0..BATCH {
            if !self.up { break; }
            let Some(m) = o.gm.as_mut().filter(|v| !v.is_empty()).map(|v| v.remove(0)) else { break };
            let r = if self.store.identity.trust_state(&m) == crate::store::TrustState::Changed { Err(send::KEY_CHANGED.into()) } else { self.deliver(rng, &m, &content, o.ts, false, true) };
            match r { Ok(_) => o.gok += 1, Err(e) => { o.gerr = e; o.gfail.push(m); } }
        }
        let gm = o.gm.get_or_insert_with(Vec::new);
        if !self.up { gm.append(&mut o.gfail); return Err(o.gerr.clone()); } // connection died: everything not yet sent goes again after the reconnect
        if !gm.is_empty() { return Ok(()); } // more members next tick (the caller re-queues us)
        let failed = std::mem::take(&mut o.gfail);
        if o.gok == 0 && !o.gdone && !failed.is_empty() { o.gm = Some(failed); return Err(o.gerr.clone()); }
        if !o.gdone {
            o.gdone = true;
            if let Err(e) = self.deliver(rng, &own, &send::sync_sent_group_t(&o.text, o.ts, o.timer, &rec.mk, rec.got), o.ts, true, true) { self.warn = format!("sync: {e}"); }
            self.db.append(&o.dest, &Message { ts: o.ts, outgoing: true, body: o.text.clone(), exp: (o.timer.0 > 0).then_some((o.timer.0, o.ts)), ..Default::default() }).map_err(es)?;
        }
        if !failed.is_empty() {
            if o.tries + 1 < MAX_TRIES { let mut r = o.clone(); (r.gm, r.tries, r.gok) = (Some(failed), o.tries + 1, 0); self.outbox.push_back(r); }
            else { self.warn = format!("grupo: {} miembros sin entregar ({})", failed.len(), o.gerr); }
        }
        Ok(())
    }

    fn send_one<R: rand::Rng + rand::CryptoRng>(&mut self, rng: &mut R, o: &mut Out) -> Result<(), String> {
        let own = self.acct.aci.clone();
        if o.raw.is_none() && o.att.is_none() && crate::group::is_group(&o.dest) { return self.send_group(rng, o); }
        // the contact's key changed and the user has not approved it: nothing leaves (receipts and hangups are simply dropped)
        if o.dest != own && self.store.identity.trust_state(&o.dest) == crate::store::TrustState::Changed {
            return if o.raw.is_some() { Ok(()) } else { Err(send::KEY_CHANGED.into()) };
        }
        if let Some(a) = &o.att {
            let ptr = attach::parse(a).ok_or("adjunto invalido")?;
            if o.dest == own {
                self.deliver(rng, &own, &send::sync_sent_att_t(&own, &ptr, o.ts, o.timer), o.ts, true, true)?;
            } else if self.deliver(rng, &o.dest, &send::att_content_t(&ptr, o.ts, o.timer), o.ts, false, true)? {
                if let Err(e) = self.deliver(rng, &own, &send::sync_sent_att_t(&o.dest, &ptr, o.ts, o.timer), o.ts, true, true) { self.warn = format!("sync: {e}"); }
            }
            self.db.append(&o.dest, &Message { ts: o.ts, outgoing: true, body: String::new(), att: Some(a.clone()), exp: (o.timer.0 > 0).then_some((o.timer.0, o.ts)), ..Default::default() }).map_err(es)?;
            return Ok(());
        }
        if let Some(raw) = &o.raw {
            let own = o.dest == self.acct.aci;
            self.deliver_ex(rng, &o.dest, raw, o.ts, own, o.urgent, o.plain)?;
            return Ok(());
        }
        if o.dest == own {
            self.deliver(rng, &own, &send::sync_sent_content_t(&own, &o.text, o.ts, o.timer), o.ts, true, true)?;
        } else if self.deliver(rng, &o.dest, &send::text_content_t(&o.text, o.ts, o.timer), o.ts, false, true)? {
            // delivered; our other devices get a transcript (failure is only a warning)
            if let Err(e) = self.deliver(rng, &own, &send::sync_sent_content_t(&o.dest, &o.text, o.ts, o.timer), o.ts, true, true) { self.warn = format!("sync: {e}"); }
        }
        self.db.append(&o.dest, &Message { ts: o.ts, outgoing: true, body: o.text.clone(), exp: (o.timer.0 > 0).then_some((o.timer.0, o.ts)), ..Default::default() }).map_err(es)?;
        Ok(())
    }

    /// Drive the connection: connect/backoff, receive (at most 4 frames), keepalive, prekeys, one queued send.
    /// `poll_ms` is how long the first receive may block (0 from a UI loop).
    pub fn tick<R: rand::Rng + rand::CryptoRng>(&mut self, rng: &mut R, poll_ms: i32) -> Vec<Notice> {
        let mut n = vec![];
        let now = Instant::now();
        if self.busy { self.busy_at = now; }
        if now >= self.next_sweep {
            self.next_sweep = now + Duration::from_secs(20);
            if self.sweep_expired(now_ms(), 3) > 0 { n.push(Notice::Changed); }
        }
        self.flush_and_ack();
        if self.up && !self.synced && self.rx_at.elapsed() > Duration::from_secs(4) { self.backlog_through(); }
        if !self.up {
            if now < self.next_try && !self.dialing { return n; }
            if !self.connecting { self.connecting = true; n.push(Notice::Changed); return n; } // lets the UI show "Conectando..." first
            let tc = Instant::now();
            crate::mark("connect");
            let cr = if self.dialing { self.net.connect_poll() } else { self.net.connect_start() };
            crate::mark("tick");
            self.lap(0, tc);
            if cr == Ok(false) { self.dialing = true; return n; } // the handshake runs on its own thread: the UI keeps going
            self.dialing = false;
            self.connecting = false;
            match cr.map(|_| ()) {
                Ok(()) => { self.up = true; self.clock_bad = false; self.fails = 0; self.last_err.clear(); self.last_ka = now; self.rx_at = now; self.heard = now; self.want_keys = false; self.key_chunks = 0; self.probe_pending = true; self.synced = false; }
                Err(e) => self.drop_conn(e),
            }
            n.push(Notice::Changed);
            return n;
        }
        for i in 0..4 {
            // each frame is a sealed-sender decrypt (seconds on the ARM11): stop after ~300 ms, or after one while the user is touching the console
            if i > 0 && (self.busy || now.elapsed() > Duration::from_millis(300)) { break; }
            if self.dirty_n > 12 { break; } // the SD is behind: let it catch up before taking more state
            let f = match self.backlog.pop_front() {
                Some(f) => Some(f),
                None => match self.net.poll(if i == 0 { poll_ms } else { 0 }) { Ok(f) => f, Err(e) => { self.drop_conn(e); n.push(Notice::Changed); return n; } },
            };
            let Some(f) = f else { break };
            self.heard = Instant::now();
            crate::mark("handle frame");
            self.handle(rng, &f, &mut n);
            crate::mark("tick");
            if !self.up { n.push(Notice::Changed); return n; }
        }
        if self.up && self.heard.elapsed() > KEEPALIVE + Duration::from_secs(20) { self.drop_conn("sin respuesta del servidor".into()); n.push(Notice::Changed); return n; }
        if self.last_ka.elapsed() > KEEPALIVE {
            self.last_ka = Instant::now();
            self.next_id += 1;
            if let Err(e) = self.net.send(&receive::keepalive(self.next_id)) { self.drop_conn(e); n.push(Notice::Changed); return n; }
        }
        if self.replay_held { self.replay_held = false; self.replay_q.extend(std::mem::take(&mut self.held)); }
        if !self.busy && self.up {
            if let Some(f) = self.replay_q.pop_front() { self.handle_ex(rng, &f, &mut n, true); self.persist_held(); }
        }
        if !self.busy { self.retry_flush(); }
        if !self.quiet && !self.busy { self.rcpt_flush(); self.bg_start(); }
        if self.bg.is_some() { crate::mark("bg_step"); self.bg_step(&mut n); crate::mark("tick"); if self.last_ev.starts_with("avatar") { self.av_ev = self.last_ev.clone(); } }
        if self.probe_pending {
            self.probe_pending = false;
            let d = match self.request("GET", "/v1/devices", None) { Ok((st, b)) => format!("devices {st} len={}", b.len()), Err(e) => format!("devices err={e}") };
            let k = match self.request("GET", "/v2/keys?identity=aci", None) {
                Ok((st, b)) => format!("keys {st} {}", if b.len() < 80 { String::from_utf8_lossy(&b).into_owned() } else { format!("len={}", b.len()) }),
                Err(e) => format!("keys err={e}"),
            };
            self.probe = format!("{d}; {k}");
            n.push(Notice::Changed);
        } else if self.want_keys && !self.busy {
            self.want_keys = false;
            if let Err(e) = self.keys(rng) { self.warn = e; }
        } else if let Some(mut o) = self.outbox.pop_front() {
            match self.send_one(rng, &mut o) {
                Ok(()) if o.gm.as_ref().is_some_and(|m| !m.is_empty()) => self.outbox.push_front(o),
                Ok(()) if o.raw.is_some() => {}
                Err(e) if o.raw.is_some() => {
                    o.tries += 1;
                    if !self.up && o.tries < MAX_TRIES { self.outbox.push_front(o); } else { self.warn = format!("{}: {e}", o.label); }
                }
                Ok(()) => { n.push(Notice::Sent(o.ts)); n.push(Notice::Changed); }
                Err(e) => {
                    o.tries += 1;
                    if !self.up && o.tries < MAX_TRIES { self.outbox.push_front(o); } // connection died: retry after reconnect
                    else { n.push(Notice::Failed(o.ts, e)); }
                    n.push(Notice::Changed);
                }
            }
        } else if !self.quiet && !self.busy && Instant::now() >= self.prof_next {
            if !(self.prof_scanned && self.prof_todo.is_empty()) { if self.prof_step() { n.push(Notice::Changed); } }
            else if self.sc_idle() { if self.sc_step() { n.push(Notice::Changed); } }
            else if self.gt_idle() { crate::mark("gt_step"); let ch = self.gt_step(rng); crate::mark("tick"); if ch { n.push(Notice::Changed); } }
        }
        n
    }
}

#[cfg(test)]
mod redact_tests {
    use super::redact_diag;
    #[test]
    fn diag_lines_lose_ids_numbers_and_secrets() {
        let l = "recepcion: untrusted identity for address 0a0a0a0a-0a0a-4a0a-8a0a-0a0a0a0a0a0a.2 from +34600123456 password=hunter2";
        let r = redact_diag(l);
        assert!(!r.contains("0a0a") && !r.contains("34600123456") && !r.contains("hunter2"), "{r}");
        assert!(r.contains("<id>.2") && r.contains("<num>"));
        assert_eq!(redact_diag("frames=79 qempty=1 todo=0/0"), "frames=79 qempty=1 todo=0/0");
        // a UUID right after a digit run keeps its leading digits out of the output; dotted IPv4 goes too
        let r = redact_diag("n=5aaaaaaaa-1111-4222-8333-444444444444 id=12345678-1111-4222-8333-444444444444 peer 192.168.1.20:443 v1.2");
        assert_eq!(r, "n=5<id> id=<id> peer <ip>:443 v1.2", "{r}");
    }
}

#[cfg(test)]
mod contacts_tests {
    use super::parse_contacts;
    use prost::Message;
    #[test]
    fn contacts_stream_lengths_never_overflow() {
        // a varint length of u64::MAX: `skip + len` wrapped with overflow-checks off (and panicked with them on)
        let mut b = vec![]; prost::encode_length_delimiter(usize::MAX, &mut b).ok(); b.extend_from_slice(&[0xff; 4]);
        assert_eq!(parse_contacts(&b).2.len(), 0);
        let c = crate::proto::ContactDetails { aci: Some("AAAAAAAA-1111-4222-8333-444444444444".into()), name: Some("Ana\n".into()), ..Default::default() };
        let mut ok = vec![]; c.encode_length_delimited(&mut ok).unwrap();
        assert_eq!(parse_contacts(&ok).2, vec![("aaaaaaaa-1111-4222-8333-444444444444".to_string(), "Ana".to_string())]);
    }
}
