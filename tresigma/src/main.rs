use ctru::prelude::*;
use ctru::services::gfx::{Screen, Swap};
use libsignal_protocol::KeyPair;
use qrcode::{Color, EcLevel, QrCode};
use rand::rngs::OsRng;
use rand_core::TryRngCore as _;
use std::ffi::{c_char, c_int, c_uchar, c_uint, CStr};
use std::time::{Duration, Instant};

extern "C" {
    fn ts_connect(host: *const c_char, ca: *const c_uchar, calen: c_uint) -> c_int;
    fn ts_read(b: *mut c_uchar, n: c_int, timeout_ms: c_int) -> c_int;
    fn ts_write(b: *const c_uchar, n: c_int) -> c_int;
    fn ts_close();
    fn ts_err() -> *const c_char;
}
static CA: &[u8] = include_bytes!("../signal_root_ca.der");
type R<T> = Result<T, String>;

fn tls_err() -> String { unsafe { CStr::from_ptr(ts_err()).to_string_lossy().into_owned() } }
fn rand_bytes(b: &mut [u8]) { OsRng.try_fill_bytes(b).expect("rng"); }

const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
fn b64(d: &[u8], pad: bool) -> String {
    let mut s = String::new();
    for c in d.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..=c.len() { s.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char); }
        if pad { for _ in c.len()..3 { s.push('='); } }
    }
    s
}
fn urlenc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

// ---- protobuf (just WebSocketMessage / ProvisioningAddress) ----
fn varint(o: &mut Vec<u8>, mut v: u64) { while v >= 0x80 { o.push(v as u8 | 0x80); v >>= 7; } o.push(v as u8); }
fn ld(o: &mut Vec<u8>, tag: u8, d: &[u8]) { o.push(tag); varint(o, d.len() as u64); o.extend_from_slice(d); }
/// Parse a message into (field, varint value, bytes) triples.
fn fields(mut b: &[u8]) -> Option<Vec<(u64, u64, &[u8])>> {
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
fn ws_request(id: u64, verb: &str, path: &str) -> Vec<u8> {
    let mut r = vec![]; ld(&mut r, 0x0a, verb.as_bytes()); ld(&mut r, 0x12, path.as_bytes()); r.push(0x20); varint(&mut r, id);
    let mut m = vec![0x08, 1]; ld(&mut m, 0x12, &r); m
}
fn ws_response(id: u64, status: u64) -> Vec<u8> {
    let mut r = vec![0x08]; varint(&mut r, id); r.push(0x10); varint(&mut r, status); ld(&mut r, 0x1a, b"OK");
    let mut m = vec![0x08, 2]; ld(&mut m, 0x1a, &r); m
}

// ---- WebSocket over TLS ----
struct Ws { inb: Vec<u8>, msg: Vec<u8> }
enum Ev { Msg(Vec<u8>), None }
impl Ws {
    fn fill(&mut self, ms: i32) -> R<()> {
        let mut t = [0u8; 1024];
        let n = unsafe { ts_read(t.as_mut_ptr(), t.len() as c_int, ms) };
        if n < 0 { return Err(tls_err()); }
        self.inb.extend_from_slice(&t[..n as usize]); Ok(())
    }
    fn connect(host: &str, path: &str) -> R<Ws> {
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
    fn send(&self, op: u8, d: &[u8]) -> R<()> {
        let mut f = vec![0x80 | op];
        match d.len() { n if n < 126 => f.push(0x80 | n as u8), n if n < 65536 => { f.push(0xfe); f.extend((n as u16).to_be_bytes()); } n => { f.push(0xff); f.extend((n as u64).to_be_bytes()); } }
        let mut m = [0u8; 4]; rand_bytes(&mut m); f.extend(m);
        f.extend(d.iter().enumerate().map(|(i, b)| b ^ m[i & 3]));
        if unsafe { ts_write(f.as_ptr(), f.len() as c_int) } != 0 { Err(tls_err()) } else { Ok(()) }
    }
    /// Wait up to `ms` for a complete data message; answers ping/close itself.
    fn poll(&mut self, ms: i32) -> R<Ev> {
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

// ---- drawing ----
fn draw_qr(gfx: &Gfx, text: &str) -> R<usize> {
    let qr = QrCode::with_error_correction_level(text, EcLevel::L).map_err(|e| format!("QR: {e}"))?;
    let (n, scale) = (qr.width(), 232 / qr.width());
    let mut top = gfx.top_screen.borrow_mut();
    top.set_double_buffering(false);
    top.swap_buffers();
    let fb = top.raw_framebuffer(); // BGR8, column-major, 240 px tall, rotated
    let buf = unsafe { std::slice::from_raw_parts_mut(fb.ptr, fb.width * fb.height * 3) };
    buf.fill(0xff);
    let (ox, oy) = ((fb.height - n * scale) / 2, (fb.width - n * scale) / 2);
    for (i, c) in qr.to_colors().iter().enumerate() {
        if *c != Color::Dark { continue; }
        for dy in 0..scale { for dx in 0..scale {
            let (x, y) = (ox + i % n * scale + dx, oy + i / n * scale + dy);
            let p = (x * fb.width + (fb.width - 1 - y)) * 3;
            buf[p..p + 3].fill(0);
        } }
    }
    Ok(n)
}

fn heap() -> (i32, u32) {
    extern "C" { fn mallinfo() -> [c_int; 10]; fn linearSpaceFree() -> u32; }
    unsafe { (mallinfo()[7] / 1024, linearSpaceFree() / 1024) } // uordblks
}

fn link_url(apps: &Apps, gfx: &Gfx, log: &mut impl FnMut(&str), exit: &mut impl FnMut() -> bool) -> R<(String, Ws)> {
    let _ = (apps, gfx);
    log("TLS 1.2 -> chat.signal.org ...");
    let mut ws = Ws::connect("chat.signal.org", "/v1/websocket/provisioning/")?;
    log("WebSocket 101 OK, waiting for address");
    let t0 = Instant::now();
    loop {
        if exit() { return Err("cancelled".into()); }
        if t0.elapsed() > Duration::from_secs(30) { return Err("no provisioning address in 30s".into()); }
        let Ev::Msg(m) = ws.poll(100)? else { continue };
        let top = fields(&m).ok_or("bad protobuf")?;
        let Some(req) = top.iter().find(|f| f.0 == 2) else { continue };
        let rf = fields(req.2).ok_or("bad request")?;
        let id = rf.iter().find(|f| f.0 == 4).map_or(0, |f| f.1);
        let path = rf.iter().find(|f| f.0 == 2).map_or(&[][..], |f| f.2);
        if path != b"/v1/address" { ws.send(2, &ws_response(id, 404))?; continue; }
        let body = rf.iter().find(|f| f.0 == 3).map_or(&[][..], |f| f.2);
        let uuid = fields(body).and_then(|b| b.iter().find(|f| f.0 == 1).map(|f| f.2.to_vec())).ok_or("no address in body")?;
        let uuid = String::from_utf8(uuid).map_err(|_| "address not utf8")?;
        ws.send(2, &ws_response(id, 200))?;
        let kp = KeyPair::generate(&mut OsRng.unwrap_err());
        let pk = kp.public_key.serialize(); // 33 bytes, 0x05 prefix
        // private key is kept only in this scope for now: phase 1b will hold it for ProvisionEnvelope decryption
        let url = format!("sgnl://linkdevice?uuid={}&pub_key={}", urlencode_uuid(&uuid), urlenc(&b64(&pk, false)));
        return Ok((url, ws));
    }
}
fn urlencode_uuid(s: &str) -> String { urlenc(s) }

struct Apps;
fn main() {
    let gfx = Gfx::new().unwrap();
    let mut hid = Hid::new().unwrap();
    let apps = Apps;
    let _soc = Soc::new();
    let console = Console::new(gfx.bottom_screen.borrow_mut());
    println!("tresigma 0.1 (phase 1a)\nSTART = exit\n");
    let _ = &console;
    let mut log = |s: &str| println!("{s}");
    let mut exit = || { hid.scan_input(); hid.keys_down().contains(KeyPad::START) };
    let res = link_url(&apps, &gfx, &mut log, &mut exit);
    let mut ws = None;
    match res {
        Ok((url, w)) => {
            println!("URL:\n{url}\n");
            match draw_qr(&gfx, &url) {
                Ok(n) => println!("QR v{} ({n} modules) shown on top.\nScan with Signal > Linked devices.", (n - 17) / 4),
                Err(e) => println!("ERROR {e}"),
            }
            let (h, l) = heap();
            println!("heap {h}K linear free {l}K");
            ws = Some(w);
        }
        Err(e) => println!("ERROR: {e}"),
    }
    let mut last = Instant::now();
    let mut kid = 100u64;
    while gfx.wait_for_vblank() == () && hid_loop(&mut hid) {
        if let Some(w) = ws.as_mut() {
            // keepalive every 30s; any socket error is shown, never fatal
            let r = w.poll(0).and_then(|ev| { if let Ev::Msg(m) = ev { println!("server msg {} B (not handled in 1a)", m.len()); }
                if last.elapsed() > Duration::from_secs(30) { last = Instant::now(); kid += 1; w.send(2, &ws_request(kid, "GET", "/v1/keepalive/provisioning"))?; } Ok(()) });
            if let Err(e) = r { println!("ERROR: {e}"); ws = None; }
        }
        unsafe { gfxFlushBuffers(); gfxSwapBuffers(); }
    }
    unsafe { ts_close() };
}
extern "C" { fn gfxFlushBuffers(); fn gfxSwapBuffers(); }
fn hid_loop(h: &mut Hid) -> bool { h.scan_input(); !h.keys_down().contains(KeyPad::START) }
