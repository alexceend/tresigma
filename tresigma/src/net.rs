//! TLS shim bindings (src/tls.c, one global connection), RFC 6455 client, and the protobuf bits of the provisioning socket.
use tresigma_core::{engine::Net, wire};
use rand::rngs::OsRng;
use rand_core::TryRngCore as _;
use std::ffi::{c_char, c_int, c_uchar, c_uint, CStr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

extern "C" {
    pub fn ts_connect(host: *const c_char, ca: *const c_uchar, calen: c_uint) -> c_int;
    pub fn ts_read(b: *mut c_uchar, n: c_int, timeout_ms: c_int) -> c_int;
    pub fn ts_write(b: *const c_uchar, n: c_int) -> c_int;
    pub fn ts_close();
    pub fn tc_connect(h: c_int, host: *const c_char, ca: *const c_uchar, calen: c_uint) -> c_int;
    pub fn tc_read(h: c_int, b: *mut c_uchar, n: c_int, timeout_ms: c_int) -> c_int;
    pub fn tc_write(h: c_int, b: *const c_uchar, n: c_int) -> c_int;
    pub fn tc_close(h: c_int);
    fn ts_err() -> *const c_char;
    fn ts_sha1(b: *const c_uchar, n: c_uint, out: *mut c_uchar) -> c_int;
}
pub static CA: &[u8] = include_bytes!("../signal_root_ca.der");
pub type R<T> = Result<T, String>;

pub fn tls_err() -> String { unsafe { CStr::from_ptr(ts_err()).to_string_lossy().into_owned() } }
pub fn rand_bytes(b: &mut [u8]) { OsRng.try_fill_bytes(b).expect("rng"); }

const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
pub fn b64(d: &[u8], pad: bool) -> String {
    let mut s = String::new();
    for c in d.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..=c.len() { s.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char); }
        if pad { for _ in c.len()..3 { s.push('='); } }
    }
    s
}
pub fn urlenc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

// ---- protobuf (just WebSocketMessage / ProvisioningAddress) ----
pub fn varint(o: &mut Vec<u8>, mut v: u64) { while v >= 0x80 { o.push(v as u8 | 0x80); v >>= 7; } o.push(v as u8); }
pub fn ld(o: &mut Vec<u8>, tag: u8, d: &[u8]) { o.push(tag); varint(o, d.len() as u64); o.extend_from_slice(d); }
pub use tresigma_core::wire::fields;
pub fn ws_request(id: u64, verb: &str, path: &str) -> Vec<u8> {
    let mut r = vec![]; ld(&mut r, 0x0a, verb.as_bytes()); ld(&mut r, 0x12, path.as_bytes()); r.push(0x20); varint(&mut r, id);
    let mut m = vec![0x08, 1]; ld(&mut m, 0x12, &r); m
}
pub fn ws_response(id: u64, status: u64) -> Vec<u8> {
    let mut r = vec![0x08]; varint(&mut r, id); r.push(0x10); varint(&mut r, status); ld(&mut r, 0x1a, b"OK");
    let mut m = vec![0x08, 2]; ld(&mut m, 0x1a, &r); m
}

// ---- WebSocket over TLS ----
/// Let the system process HOME / sleep / exit requests while a blocking wait keeps the app away from its frame loop (an engine tick can last
/// seconds on the ARM11). False = the system wants the app gone.
pub fn pump() -> bool {
    extern "C" { fn aptMainLoop() -> bool; static mut ts_abort: c_int; }
    unsafe { let ok = aptMainLoop(); std::ptr::write_volatile(&raw mut ts_abort, !ok as c_int); ok } // the C shims (also on connect threads) only read the flag
}

pub struct Ws { inb: Vec<u8>, msg: wire::Reasm }
pub enum Ev { Msg(Vec<u8>), None }
impl Ws {
    fn fill(&mut self, ms: i32) -> R<()> {
        let mut t = [0u8; 1024];
        let n = unsafe { ts_read(t.as_mut_ptr(), t.len() as c_int, ms) };
        if n < 0 { return Err(tls_err()); }
        self.inb.extend_from_slice(&t[..n as usize]); Ok(())
    }
    pub fn connect(host: &str, path: &str, auth: Option<&str>) -> R<Ws> {
        let h = format!("{host}\0");
        if unsafe { ts_connect(h.as_ptr() as _, CA.as_ptr(), CA.len() as c_uint) } != 0 { return Err(tls_err()); }
        let mut k = [0u8; 16]; rand_bytes(&mut k);
        let key = b64(&k, true);
        let authh = auth.map_or(String::new(), |a| format!("Authorization: {a}\r\n"));
        let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n{authh}Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nUser-Agent: tresigma/0.1\r\n\r\n");
        if unsafe { ts_write(req.as_ptr(), req.len() as c_int) } != 0 { return Err(tls_err()); }
        let mut w = Ws { inb: vec![], msg: Default::default() };
        let t0 = Instant::now();
        let end = loop {
            if let Some(p) = w.inb.windows(4).position(|x| x == b"\r\n\r\n") { break p + 4; }
            if w.inb.len() > 8192 || t0.elapsed() > Duration::from_secs(15) { return Err("bad/timeout HTTP upgrade response".into()); }
            w.fill(500)?;
        };
        let head = String::from_utf8_lossy(&w.inb[..end]).into_owned();
        w.inb.drain(..end);
        if !head.starts_with("HTTP/1.1 101") { return Err(format!("upgrade refused: {}", head.lines().next().unwrap_or(""))); }
        // RFC 6455 4.1: Sec-WebSocket-Accept = base64(SHA-1(key + GUID))
        let want = { let m = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11"); let mut h = [0u8; 20];
            if unsafe { ts_sha1(m.as_ptr(), m.len() as c_uint, h.as_mut_ptr()) } != 0 { return Err("sha1 failed".into()); } b64(&h, true) };
        let got = head.lines().find_map(|l| l.split_once(':').filter(|(n, _)| n.eq_ignore_ascii_case("sec-websocket-accept")).map(|(_, v)| v.trim()));
        if got != Some(want.as_str()) { return Err("bad Sec-WebSocket-Accept".into()); }
        Ok(w)
    }
    pub fn send(&self, op: u8, d: &[u8]) -> R<()> {
        let mut f = vec![0x80 | op];
        match d.len() { n if n < 126 => f.push(0x80 | n as u8), n if n < 65536 => { f.push(0xfe); f.extend((n as u16).to_be_bytes()); } n => { f.push(0xff); f.extend((n as u64).to_be_bytes()); } }
        let mut m = [0u8; 4]; rand_bytes(&mut m); f.extend(m);
        f.extend(d.iter().enumerate().map(|(i, b)| b ^ m[i & 3]));
        if unsafe { ts_write(f.as_ptr(), f.len() as c_int) } != 0 { Err(tls_err()) } else { Ok(()) }
    }
    /// Wait up to `ms` for a complete data message; answers ping/close itself.
    pub fn poll(&mut self, ms: i32) -> R<Ev> {
        if !pump() { return Err("saliendo".into()); }
        loop {
            if let Some(f) = wire::parse_frame(&self.inb).map_err(String::from)? {
                self.inb.drain(..f.used);
                match f.op {
                    9 => self.send(10, &f.payload)?,
                    8 => return Err("server closed the WebSocket".into()),
                    0 | 1 | 2 => { if let Some(m) = self.msg.feed(f).map_err(String::from)? { return Ok(Ev::Msg(m)); } }
                    _ => {}
                }
                continue;
            }
            let before = self.inb.len();
            self.fill(ms)?;
            if self.inb.len() == before { return Ok(Ev::None); }
        }
    }
}


/// Connections are dialed on their own thread (TCP + TLS handshake took 5-16 s and froze the only UI thread). While a dial is in flight the other
/// TLS slot is left alone (poll answers "nothing", sends wait), so two threads never run inside the TLS library at once.
type DialRes = Arc<Mutex<Option<R<Ws>>>>;
#[derive(Default)]
struct DlSt { done: bool, err: Option<String>, cancel: bool }
struct DlConn { st: Arc<Mutex<DlSt>>, h: Option<std::thread::JoinHandle<()>>, queued: Vec<u8> }
/// The authenticated websocket for `engine::Engine`. Credentials live only in `path`; it is never printed.
#[cfg_attr(feature = "sim-primary", allow(dead_code))]
pub struct TlsNet { path: String, auth: String, ws: Option<Ws>, dial: Option<(std::thread::JoinHandle<()>, DialRes)>, dl: Option<DlConn>, held: Vec<Vec<u8>>, old: Option<std::thread::JoinHandle<()>> }
#[cfg_attr(feature = "sim-primary", allow(dead_code))]
impl TlsNet {
    pub fn new(path: String, auth: String) -> Self { TlsNet { path, auth, ws: None, dial: None, dl: None, held: vec![], old: None } }
    fn dl_dialing(&self) -> bool { self.dl.as_ref().is_some_and(|d| !d.st.lock().unwrap().done) }
    /// A finished dial's error, or Ok once connected; flushes what was queued meanwhile.
    fn dl_ready(&mut self) -> R<bool> {
        let Some(d) = self.dl.as_mut() else { return Err("sin conexion con la CDN".into()) };
        let (done, err) = { let s = d.st.lock().unwrap(); (s.done, s.err.clone()) };
        if !done { return Ok(false); }
        if let Some(h) = d.h.take() { let _ = h.join(); }
        if let Some(e) = err { return Err(e); }
        if !d.queued.is_empty() { let q = std::mem::take(&mut d.queued); if unsafe { tc_write(1, q.as_ptr(), q.len() as c_int) } != 0 { return Err(tls_err()); } }
        Ok(true)
    }
}
impl Net for TlsNet {
    fn connect(&mut self) -> R<()> {
        self.ws = None;
        self.ws = Some(Ws::connect(tresigma_core::flow::HOST, &self.path, Some(&self.auth))?);
        Ok(())
    }
    fn connect_start(&mut self) -> R<bool> {
        self.ws = None;
        if let Some(h) = self.old.take() { let _ = h.join(); }
        if let Some(d) = self.dl.take() { if let Some(h) = d.h { let _ = h.join(); } unsafe { tc_close(1) } }
        let res: DialRes = Arc::new(Mutex::new(None));
        let (r2, path, auth) = (res.clone(), self.path.clone(), self.auth.clone());
        let h = std::thread::Builder::new().stack_size(192 * 1024).spawn(move || {
            let r = Ws::connect(tresigma_core::flow::HOST, &path, Some(&auth));
            *r2.lock().unwrap() = Some(r);
        }).map_err(|e| format!("hilo: {e}"))?;
        self.dial = Some((h, res));
        Ok(false)
    }
    fn connect_poll(&mut self) -> R<bool> {
        if !pump() { return Err("saliendo".into()); }
        let Some((_, res)) = &self.dial else { return Ok(self.ws.is_some()) };
        let Some(r) = res.lock().unwrap().take() else { return Ok(false) };
        if let Some((h, _)) = self.dial.take() { let _ = h.join(); }
        self.ws = Some(r?);
        Ok(true)
    }
    fn poll(&mut self, ms: i32) -> R<Option<Vec<u8>>> {
        if self.dl_dialing() { std::thread::sleep(Duration::from_millis(ms.clamp(0, 5) as u64)); return Ok(None); }
        for f in std::mem::take(&mut self.held) { self.ws.as_ref().ok_or("connection closed")?.send(2, &f)?; }
        match self.ws.as_mut().ok_or("connection closed")?.poll(ms)? { Ev::Msg(m) => Ok(Some(m)), Ev::None => Ok(None) }
    }
    fn send(&mut self, f: &[u8]) -> R<()> {
        if self.dl_dialing() { self.held.push(f.to_vec()); return Ok(()); }
        for h in std::mem::take(&mut self.held) { self.ws.as_ref().ok_or("connection closed")?.send(2, &h)?; }
        self.ws.as_ref().ok_or("connection closed")?.send(2, f)
    }
    fn close(&mut self) { self.held.clear(); if self.ws.take().is_some() { unsafe { ts_close() } } }
    // CDN download on TLS slot 1 (the websocket keeps slot 0): dialed on a thread, bytes written before it is up are queued.
    fn dl_open(&mut self, host: &str, request: &[u8]) -> R<()> {
        if self.dial.is_some() { return Err("sin conexion".into()); }
        if let Some(h) = self.old.take() { let _ = h.join(); }
        if let Some(d) = self.dl.take() { if let Some(h) = d.h { let _ = h.join(); } unsafe { tc_close(1) } }
        let st = Arc::new(Mutex::new(DlSt::default()));
        let (s2, host, req) = (st.clone(), format!("{host}\0"), request.to_vec());
        let h = std::thread::Builder::new().stack_size(192 * 1024).spawn(move || {
            let r = if unsafe { tc_connect(1, host.as_ptr() as _, CA.as_ptr(), CA.len() as c_uint) } != 0 { Err(tls_err()) }
                else if unsafe { tc_write(1, req.as_ptr(), req.len() as c_int) } != 0 { let e = tls_err(); unsafe { tc_close(1) }; Err(e) } else { Ok(()) };
            let mut s = s2.lock().unwrap();
            if s.cancel { unsafe { tc_close(1) }; }
            s.err = r.err(); s.done = true;
        }).map_err(|e| format!("hilo: {e}"))?;
        self.dl = Some(DlConn { st, h: Some(h), queued: vec![] });
        Ok(())
    }
    fn dl_read(&mut self, ms: i32) -> R<Option<Vec<u8>>> {
        if !pump() { return Err("saliendo".into()); }
        if !self.dl_ready()? { std::thread::sleep(Duration::from_millis(ms.clamp(0, 5) as u64)); return Ok(None); }
        let mut b = vec![0u8; 8192];
        let n = unsafe { tc_read(1, b.as_mut_ptr(), b.len() as c_int, ms) };
        match n {
            0 => Ok(None),
            n if n > 0 => { b.truncate(n as usize); Ok(Some(b)) }
            _ => { let e = tls_err(); if e == "connection closed" { Ok(Some(vec![])) } else { Err(e) } }
        }
    }
    fn dl_write(&mut self, data: &[u8]) -> R<()> {
        if !pump() { return Err("saliendo".into()); }
        if !self.dl_ready()? { if let Some(d) = self.dl.as_mut() { d.queued.extend_from_slice(data); } return Ok(()); }
        if unsafe { tc_write(1, data.as_ptr(), data.len() as c_int) } != 0 { Err(tls_err()) } else { Ok(()) }
    }
    fn dl_close(&mut self) {
        match self.dl.take() {
            Some(d) if !d.st.lock().unwrap().done => { d.st.lock().unwrap().cancel = true; if let Some(h) = d.h { self.dial_old(h); } } // closed by the dial thread itself
            Some(d) => { if let Some(h) = d.h { let _ = h.join(); } unsafe { tc_close(1) } }
            None => unsafe { tc_close(1) },
        }
    }
}
impl Drop for TlsNet {
    fn drop(&mut self) { // one thread in the TLS library at a time, also across lock/unlock
        if let Some((h, _)) = self.dial.take() { let _ = h.join(); }
        if let Some(h) = self.old.take() { let _ = h.join(); }
        if let Some(d) = self.dl.take() { d.st.lock().unwrap().cancel = true; if let Some(h) = d.h { let _ = h.join(); } }
    }
}
impl TlsNet {
    /// Park a cancelled dial's handle: the next dial joins it first (one thread in the TLS library at a time).
    fn dial_old(&mut self, h: std::thread::JoinHandle<()>) { self.old = Some(h); }
}

/// Fresh TLS connection (any open socket is closed first), one HTTP/1.1 request, read to close. Only for `PUT /v1/devices/link`.
#[cfg(not(feature = "sim-primary"))]
pub fn https_roundtrip(req: &[u8]) -> Result<Vec<u8>, String> {
    use tresigma_core::flow;
    unsafe { ts_close() };
    let h = format!("{}\0", flow::HOST);
    if unsafe { ts_connect(h.as_ptr() as _, CA.as_ptr(), CA.len() as c_uint) } != 0 { return Err(tls_err()); }
    if unsafe { ts_write(req.as_ptr(), req.len() as c_int) } != 0 { return Err(tls_err()); }
    let (mut raw, t0) = (vec![], Instant::now());
    loop {
        let mut t = [0u8; 1024];
        let n = unsafe { ts_read(t.as_mut_ptr(), t.len() as c_int, 500) };
        let eof = n < 0; // server closes after the response (Connection: close)
        if n > 0 { raw.extend_from_slice(&t[..n as usize]); }
        if matches!(flow::parse_response(&raw, eof), Ok(Some(_))) || eof { break; }
        if t0.elapsed() > Duration::from_secs(30) || raw.len() > 1 << 20 { return Err("link response timeout".into()); }
    }
    unsafe { ts_close() };
    Ok(raw)
}
