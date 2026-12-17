//! Authenticated-session engine: websocket frames in/out through a `Net`, no sockets of its own.
//! Receives (receive.rs), sends text (send.rs, REST requests carried over the same websocket like Signal's own clients),
//! replenishes prekeys (small batches), keepalive, reconnect with backoff. One heavy step per `tick`.
//! Unverified against the real server (docs/linking-protocol.md 0.1): only exercised against `sim::FakeNet`.
use crate::{
    attach,
    flow::Account,
    prekeys,
    proto::{web_socket_message, WebSocketMessage, WebSocketRequestMessage},
    receive::{self, Ctx, Event},
    send::{self, Outcome},
    store::{Message, MessageDb, Storage, Store},
};
use libsignal_protocol::{ProtocolAddress, PublicKey};
use prost::Message as _;
use std::{collections::VecDeque, time::{Duration, Instant, SystemTime}};

/// The authenticated websocket as the engine sees it. `poll` waits at most `ms` for one binary frame.
pub trait Net {
    fn connect(&mut self) -> Result<(), String>;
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

/// `raw` = ready-made `Content` (call replies): sent to `dest` only, no history line, no sync copy.
struct Out { dest: String, text: String, ts: u64, tries: u32, raw: Option<Vec<u8>>, /** encoded AttachmentPointer: a voice note */ att: Option<Vec<u8>> }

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

const REQ_TIMEOUT: Duration = Duration::from_secs(20);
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
}

impl<S: Storage, N: Net> Engine<S, N> {
    pub fn new(store: Store<S>, acct: Account, net: N) -> Self {
        let now = Instant::now();
        let auto_decline = store.setting_bool("calls.auto_decline", false);
        Engine {
            net, acct, db: MessageDb::new(store.shared()), store, warn: String::new(), auto_decline, min_backoff: Duration::from_secs(1),
            roots: receive::default_trust_roots(), up: false, connecting: false, fails: 0, next_try: now, last_err: String::new(), stat: [0; 5], last_ev: String::new(), probe_pending: false, probe: String::new(),
            last_ka: now, next_id: 1000, backlog: VecDeque::new(), outbox: VecDeque::new(), want_keys: false, unseen: 0, dl: None, dl_t: now,
        }
    }

    pub fn status_text(&self) -> &'static str {
        if self.up { "Conectado" }
        else if self.connecting || self.last_err.is_empty() { "Conectando..." }
        else if self.last_err.contains("DNS") || self.last_err.contains("TCP") { "Sin red" }
        else if self.last_err.contains(" 401") || self.last_err.contains(" 403") { "No autorizado (dispositivo desvinculado?)" }
        else { "Reconectando..." }
    }
    pub fn online(&self) -> bool { self.up }
    /// One-line state for the on-device diagnostics file: no keys, ids or message text, only counters and error strings.
    pub fn diag(&self) -> String { format!("up={} fails={} err={:?} warn={:?} frames={} qempty={} text={} call={} other={} last={:?} probe={:?}", self.up, self.fails, self.last_err, self.warn, self.stat[0], self.stat[1], self.stat[2], self.stat[3], self.stat[4], self.last_ev, self.probe) }

    /// Start downloading an attachment blob (one at a time; replaces any download in progress).
    pub fn dl_start(&mut self, p: &crate::proto::AttachmentPointer) -> Result<(), String> {
        self.dl_cancel();
        let (host, req) = attach::plan(p)?;
        self.net.dl_open(host, &req)?;
        self.dl = Some(attach::Http::new(attach::CAP));
        self.dl_t = Instant::now();
        Ok(())
    }
    /// Pull what has arrived, for at most ~`budget_ms` of wall time. Errors close the download.
    pub fn dl_step(&mut self, budget_ms: u64) -> Result<Dl, String> {
        let t0 = Instant::now();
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
    pub fn dl_cancel(&mut self) { if self.dl.take().is_some() { self.net.dl_close(); } }

    pub fn enqueue(&mut self, dest: &str, text: &str, ts: u64) {
        self.outbox.push_back(Out { dest: dest.into(), text: text.into(), ts, tries: 0, raw: None, att: None });
    }

    /// A voice note whose blob is already uploaded: sent to `dest`, mirrored to our other devices and logged with its pointer.
    pub fn enqueue_att(&mut self, dest: &str, ptr: &crate::proto::AttachmentPointer, ts: u64) {
        self.outbox.push_back(Out { dest: dest.into(), text: String::new(), ts, tries: 0, raw: None, att: Some(ptr.encode_to_vec()) });
    }
    /// One REST request over the authenticated socket (used for the attachment upload form).
    pub fn rest(&mut self, verb: &str, path: &str, body: Option<&[u8]>) -> Result<(u16, Vec<u8>), String> { self.request(verb, path, body) }

    fn drop_conn(&mut self, why: String) {
        self.up = false;
        self.net.close();
        self.fails += 1;
        self.last_err = why;
        self.next_try = Instant::now() + (self.min_backoff * (1u32 << self.fails.min(6)).min(60)).min(Duration::from_secs(60));
    }

    /// One REST request over the socket; frames that are not its response are kept for `tick`.
    fn request(&mut self, verb: &str, path: &str, body: Option<&[u8]>) -> Result<(u16, Vec<u8>), String> {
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

    fn handle<R: rand::Rng + rand::CryptoRng>(&mut self, rng: &mut R, f: &[u8], n: &mut Vec<Notice>) {
        let ctx = Ctx { aci: &self.acct.aci, device_id: self.acct.device_id, trust_roots: &self.roots, now: SystemTime::now(), auto_decline: self.auto_decline };
        self.stat[0] += 1;
        match receive::handle_frame(&mut self.store, &mut self.db, &ctx, rng, f) {
            // Err = storage failure or garbage: no ack, the server redelivers.
            Err(e) => self.warn = format!("recepcion: {e}"),
            Ok(h) => {
                self.last_ev = match &h.event {
                    Event::QueueEmpty => "queue-empty".into(), Event::Text { new, .. } => format!("text new={new}"),
                    Event::IncomingCall { .. } => "call".into(), Event::CallLog { .. } => "call-log".into(),
                    Event::Ignored(w) => format!("ignored: {w}"), Event::Undecryptable(e) => format!("undecryptable: {e}"),
                    Event::Response { id, status, .. } => format!("response id={id} status={status}"),
                };
                self.stat[match h.event { Event::QueueEmpty => 1, Event::Text { .. } => 2, Event::IncomingCall { .. } | Event::CallLog { .. } => 3, _ => 4 }] += 1;
                match h.event {
                    Event::Text { new: true, .. } => { n.push(Notice::Changed); self.unseen += 1; if self.unseen >= 10 { self.want_keys = true; self.unseen = 0; } }
                    Event::QueueEmpty => self.want_keys = true,
                    Event::IncomingCall { from, call_id, video, declined, reply, .. } => {
                        if let Some(r) = reply {
                            let ts = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
                            self.outbox.push_back(Out { dest: from.clone(), text: String::new(), ts, tries: 0, raw: Some(r), att: None });
                        }
                        n.push(Notice::IncomingCall { from, call_id, video, declined });
                        n.push(Notice::Changed);
                    }
                    Event::CallLog { .. } => n.push(Notice::Changed),
                    _ => {}
                }
                if let Some(r) = h.response {
                    if let Err(e) = self.net.send(&r) { self.drop_conn(e); }
                }
            }
        }
    }

    fn keys<R: rand::Rng + rand::CryptoRng>(&mut self, rng: &mut R) -> Result<(), String> {
        let (st, body) = self.request("GET", prekeys::STATUS_PATH, None)?;
        if st != 200 { return Err(format!("claves: HTTP {st}")); }
        if !prekeys::needs_replenish(&body).map_err(es)? { return Ok(()); }
        let up = prekeys::build_upload(&mut self.store, rng, prekeys::SMALL_BATCH, prekeys::SMALL_BATCH).map_err(es)?;
        let (st, _) = self.request("PUT", prekeys::UPLOAD_PATH, Some(&up))?;
        if (200..300).contains(&st) { Ok(()) } else { Err(format!("subida de claves: HTTP {st}")) }
    }

    /// Encrypt `content` for `dest`'s devices (fetching bundles / retrying on 409 and 410) and PUT it. Returns the server's needsSync.
    fn deliver<R: rand::Rng + rand::CryptoRng>(&mut self, rng: &mut R, dest: &str, content: &[u8], ts: u64, skip_own: bool) -> Result<bool, String> {
        let skip = skip_own.then_some(self.acct.device_id);
        let local = ProtocolAddress::new(self.acct.aci.clone(), crate::device_id(self.acct.device_id)?);
        let mut devs = send::target_devices(&self.store, dest, skip).map_err(es)?;
        for _ in 0..4 {
            for d in send::missing_sessions(&self.store, dest, &devs).map_err(es)? {
                let (st, body) = self.request("GET", &send::bundle_path(dest, u32::from(d)), None)?;
                match st { 200 => {}, 404 => return Err("contacto no registrado".into()), s => return Err(format!("claves del contacto: HTTP {s}")) }
                let bundles: Vec<_> = send::parse_bundles(&body).map_err(es)?.into_iter()
                    .filter(|b| b.device_id().is_ok_and(|x| Some(u32::from(x)) != skip)).collect();
                send::process_bundles(&mut self.store, rng, &local, dest, &bundles, SystemTime::now()).map_err(es)?;
                for x in send::target_devices(&self.store, dest, skip).map_err(es)? { if !devs.contains(&x) { devs.push(x); } }
            }
            if !send::missing_sessions(&self.store, dest, &devs).map_err(es)?.is_empty() { return Err("sin sesion con el contacto".into()); }
            let body = send::encrypt(&mut self.store, rng, &local, dest, &devs, content, ts, SystemTime::now()).map_err(es)?;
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

    fn send_one<R: rand::Rng + rand::CryptoRng>(&mut self, rng: &mut R, o: &Out) -> Result<(), String> {
        let own = self.acct.aci.clone();
        if let Some(a) = &o.att {
            let ptr = attach::parse(a).ok_or("adjunto invalido")?;
            if o.dest == own {
                self.deliver(rng, &own, &send::sync_sent_att(&own, &ptr, o.ts), o.ts, true)?;
            } else if self.deliver(rng, &o.dest, &send::att_content(&ptr, o.ts), o.ts, false)? {
                if let Err(e) = self.deliver(rng, &own, &send::sync_sent_att(&o.dest, &ptr, o.ts), o.ts, true) { self.warn = format!("sync: {e}"); }
            }
            self.db.append(&o.dest, &Message { ts: o.ts, outgoing: true, body: String::new(), att: Some(a.clone()), call: None }).map_err(es)?;
            return Ok(());
        }
        if let Some(raw) = &o.raw {
            self.deliver(rng, &o.dest, raw, o.ts, false)?;
            return Ok(());
        }
        if o.dest == own {
            self.deliver(rng, &own, &send::sync_sent_content(&own, &o.text, o.ts), o.ts, true)?;
        } else if self.deliver(rng, &o.dest, &send::text_content(&o.text, o.ts), o.ts, false)? {
            // delivered; our other devices get a transcript (failure is only a warning)
            if let Err(e) = self.deliver(rng, &own, &send::sync_sent_content(&o.dest, &o.text, o.ts), o.ts, true) { self.warn = format!("sync: {e}"); }
        }
        self.db.append(&o.dest, &Message { ts: o.ts, outgoing: true, body: o.text.clone(), att: None, call: None }).map_err(es)?;
        Ok(())
    }

    /// Drive the connection: connect/backoff, receive (at most 4 frames), keepalive, prekeys, one queued send.
    /// `poll_ms` is how long the first receive may block (0 from a UI loop).
    pub fn tick<R: rand::Rng + rand::CryptoRng>(&mut self, rng: &mut R, poll_ms: i32) -> Vec<Notice> {
        let mut n = vec![];
        let now = Instant::now();
        if !self.up {
            if now < self.next_try { return n; }
            if !self.connecting { self.connecting = true; n.push(Notice::Changed); return n; } // lets the UI show "Conectando..." before the blocking handshake
            self.connecting = false;
            match self.net.connect() {
                Ok(()) => { self.up = true; self.fails = 0; self.last_err.clear(); self.last_ka = now; self.want_keys = false; self.probe_pending = true; }
                Err(e) => self.drop_conn(e),
            }
            n.push(Notice::Changed);
            return n;
        }
        for i in 0..4 {
            let f = match self.backlog.pop_front() {
                Some(f) => Some(f),
                None => match self.net.poll(if i == 0 { poll_ms } else { 0 }) { Ok(f) => f, Err(e) => { self.drop_conn(e); n.push(Notice::Changed); return n; } },
            };
            let Some(f) = f else { break };
            self.handle(rng, &f, &mut n);
            if !self.up { n.push(Notice::Changed); return n; }
        }
        if self.last_ka.elapsed() > KEEPALIVE {
            self.last_ka = Instant::now();
            self.next_id += 1;
            if let Err(e) = self.net.send(&receive::keepalive(self.next_id)) { self.drop_conn(e); n.push(Notice::Changed); return n; }
        }
        if self.probe_pending {
            self.probe_pending = false;
            let d = match self.request("GET", "/v1/devices", None) { Ok((st, b)) => format!("devices {st} len={}", b.len()), Err(e) => format!("devices err={e}") };
            let k = match self.request("GET", "/v2/keys?identity=aci", None) {
                Ok((st, b)) => format!("keys {st} {}", if b.len() < 80 { String::from_utf8_lossy(&b).into_owned() } else { format!("len={}", b.len()) }),
                Err(e) => format!("keys err={e}"),
            };
            self.probe = format!("{d}; {k}");
            n.push(Notice::Changed);
        } else if self.want_keys {
            self.want_keys = false;
            if let Err(e) = self.keys(rng) { self.warn = e; }
        } else if let Some(mut o) = self.outbox.pop_front() {
            match self.send_one(rng, &o) {
                Ok(()) if o.raw.is_some() => {}
                Err(e) if o.raw.is_some() => {
                    o.tries += 1;
                    if !self.up && o.tries < MAX_TRIES { self.outbox.push_front(o); } else { self.warn = format!("llamada: {e}"); }
                }
                Ok(()) => { n.push(Notice::Sent(o.ts)); n.push(Notice::Changed); }
                Err(e) => {
                    o.tries += 1;
                    if !self.up && o.tries < MAX_TRIES { self.outbox.push_front(o); } // connection died: retry after reconnect
                    else { n.push(Notice::Failed(o.ts, e)); }
                    n.push(Notice::Changed);
                }
            }
        }
        n
    }
}
