//! TLS shim bindings (src/tls.c, one global connection), RFC 6455 client, and the protobuf bits of the provisioning socket.
use tresigma_core::engine::Net;
use rand::rngs::OsRng;
use rand_core::TryRngCore as _;
use std::ffi::{c_char, c_int, c_uchar, c_uint, CStr};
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
/// Parse a message into (field, varint value, bytes) triples.
pub fn fields(mut b: &[u8]) -> Option<Vec<(u64, u64, &[u8])>> {
    fn vi(b: &mut &[u8]) -> Option<u64> {
        let (mut v, mut s) = (0u64, 0);
        loop { let x = *b.first()?; *b = &b[1..]; v |= ((x & 0x7f) as u64) << s; if x < 0x80 { return Some(v); } s += 7; if s > 63 { return None; } }
    }
    let mut out = vec![];
    while !b.is_empty() {
        let t = vi(&mut b)?;
        match t & 7 {
            0 => out.push((t >> 3, vi(&mut b)?, &[][..])),
            2 => { let l = vi(&mut b)? as usize; if l > b.len() { return None; } out.push((t >> 3, 0, &b[..l])); b = &b[l..]; }
            _ => return None,
        }
    }
    Some(out)
}
pub fn ws_request(id: u64, verb: &str, path: &str) -> Vec<u8> {
    let mut r = vec![]; ld(&mut r, 0x0a, verb.as_bytes()); ld(&mut r, 0x12, path.as_bytes()); r.push(0x20); varint(&mut r, id);
    let mut m = vec![0x08, 1]; ld(&mut m, 0x12, &r); m
}
pub fn ws_response(id: u64, status: u64) -> Vec<u8> {
    let mut r = vec![0x08]; varint(&mut r, id); r.push(0x10); varint(&mut r, status); ld(&mut r, 0x1a, b"OK");
    let mut m = vec![0x08, 2]; ld(&mut m, 0x1a, &r); m
}

// ---- WebSocket over TLS ----
pub struct Ws { inb: Vec<u8>, msg: Vec<u8> }
pub enum Ev { Msg(Vec<u8>), None }
impl Ws {
    fn fill(&mut self, ms: i32) -> R<()> {
        let mut t = [0u8; 1024];
        let n = unsafe { ts_read(t.as_mut_ptr(), t.len() as c_int, ms) };
        if n < 0 { return Err(tls_err()); }
        self.inb.extend_from_slice(&t[..n as usize]); Ok(())
    }
    pub fn connect(host: &str, path: &str) -> R<Ws> {
        let h = format!("{host}\0");
        if unsafe { ts_connect(h.as_ptr() as _, CA.as_ptr(), CA.len() as c_uint) } != 0 { return Err(tls_err()); }
        let mut k = [0u8; 16]; rand_bytes(&mut k);
        let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\nUser-Agent: tresigma/0.1\r\n\r\n", b64(&k, true));
        if unsafe { ts_write(req.as_ptr(), req.len() as c_int) } != 0 { return Err(tls_err()); }
        let mut w = Ws { inb: vec![], msg: vec![] };
        let t0 = Instant::now();
        let end = loop {
            if let Some(p) = w.inb.windows(4).position(|x| x == b"\r\n\r\n") { break p + 4; }
            if w.inb.len() > 8192 || t0.elapsed() > Duration::from_secs(15) { return Err("bad/timeout HTTP upgrade response".into()); }
            w.fill(500)?;
        };
        let head = String::from_utf8_lossy(&w.inb[..end]).into_owned();
        w.inb.drain(..end);
        if !head.starts_with("HTTP/1.1 101") { return Err(format!("upgrade refused: {}", head.lines().next().unwrap_or(""))); }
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
        loop {
            if self.inb.len() >= 2 {
                let b = &self.inb;
                let (op, fin, mut n, mut o) = (b[0] & 15, b[0] & 0x80 != 0, (b[1] & 0x7f) as usize, 2);
                let masked = b[1] & 0x80 != 0;
                if n == 126 && b.len() >= 4 { n = u16::from_be_bytes([b[2], b[3]]) as usize; o = 4; }
                else if n == 127 && b.len() >= 10 { n = u64::from_be_bytes(b[2..10].try_into().unwrap()) as usize; o = 10; }
                else if n >= 126 { o = usize::MAX; }
                if o != usize::MAX && n > 1 << 20 { return Err("frame too large".into()); }
                if o != usize::MAX && b.len() >= o + 4 * masked as usize + n {
                    let k = if masked { Some([b[o], b[o + 1], b[o + 2], b[o + 3]]) } else { None };
                    let s = o + 4 * masked as usize;
                    let mut p = b[s..s + n].to_vec();
                    if let Some(k) = k { for (i, x) in p.iter_mut().enumerate() { *x ^= k[i & 3]; } }
                    self.inb.drain(..s + n);
                    match op {
                        9 => self.send(10, &p)?,
                        8 => return Err("server closed the WebSocket".into()),
                        0 | 1 | 2 => { self.msg.extend(p); if fin { return Ok(Ev::Msg(std::mem::take(&mut self.msg))); } }
                        _ => {}
                    }
                    continue;
                }
            }
            let before = self.inb.len();
            self.fill(ms)?;
            if self.inb.len() == before { return Ok(Ev::None); }
        }
    }
}


/// The authenticated websocket for `engine::Engine`. Credentials live only in `path`; it is never printed.
#[cfg_attr(feature = "sim-primary", allow(dead_code))]
pub struct TlsNet { path: String, ws: Option<Ws> }
#[cfg_attr(feature = "sim-primary", allow(dead_code))]
impl TlsNet { pub fn new(path: String) -> Self { TlsNet { path, ws: None } } }
impl Net for TlsNet {
    fn connect(&mut self) -> R<()> {
        self.ws = None;
        self.ws = Some(Ws::connect(tresigma_core::flow::HOST, &self.path)?);
        Ok(())
    }
    fn poll(&mut self, ms: i32) -> R<Option<Vec<u8>>> {
        match self.ws.as_mut().ok_or("connection closed")?.poll(ms)? { Ev::Msg(m) => Ok(Some(m)), Ev::None => Ok(None) }
    }
    fn send(&mut self, f: &[u8]) -> R<()> { self.ws.as_ref().ok_or("connection closed")?.send(2, f) }
    fn close(&mut self) { if self.ws.take().is_some() { unsafe { ts_close() } } }
    // CDN download on TLS slot 1 (the websocket keeps slot 0).
    fn dl_open(&mut self, host: &str, request: &[u8]) -> R<()> {
        let h = format!("{host}\0");
        if unsafe { tc_connect(1, h.as_ptr() as _, CA.as_ptr(), CA.len() as c_uint) } != 0 { return Err(tls_err()); }
        if unsafe { tc_write(1, request.as_ptr(), request.len() as c_int) } != 0 { let e = tls_err(); unsafe { tc_close(1) }; return Err(e); }
        Ok(())
    }
    fn dl_read(&mut self, ms: i32) -> R<Option<Vec<u8>>> {
        let mut b = vec![0u8; 8192];
        let n = unsafe { tc_read(1, b.as_mut_ptr(), b.len() as c_int, ms) };
        match n {
            0 => Ok(None),
            n if n > 0 => { b.truncate(n as usize); Ok(Some(b)) }
            _ => { let e = tls_err(); if e == "connection closed" { Ok(Some(vec![])) } else { Err(e) } }
        }
    }
    fn dl_close(&mut self) { unsafe { tc_close(1) } }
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
