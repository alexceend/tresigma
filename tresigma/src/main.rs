use ctru::prelude::*;
use ctru::services::gfx::{Screen, Swap};
use tresigma_core::{flow, provisioning::ProvisioningCipher};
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

fn link_url(apps: &Apps, gfx: &Gfx, log: &mut impl FnMut(&str), exit: &mut impl FnMut() -> bool) -> R<(String, Ws, ProvisioningCipher)> {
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
        // The QR pub_key is exactly this cipher's public key; its private half decrypts the ProvisionEnvelope.
        let cipher = ProvisioningCipher::generate(&mut OsRng.unwrap_err());
        let pk = cipher.0.public_key.serialize(); // 33 bytes, 0x05 prefix
        let url = format!("sgnl://linkdevice?uuid={}&pub_key={}", urlenc(&uuid), urlenc(&b64(&pk, false)));
        return Ok((url, ws, cipher));
    }
}

// ---- Phase 1c: link + persist ----
const DIR: &str = "sdmc:/3ds/tresigma";

/// Fresh TLS connection (the provisioning socket is closed first), one HTTP/1.1 request, read to close.
#[cfg(not(feature = "sim-primary"))]
fn https_roundtrip(req: &[u8]) -> Result<Vec<u8>, String> {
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

fn save_account(a: &flow::Account) -> std::io::Result<()> {
    use std::{fs, io::Write};
    let _ = fs::create_dir("sdmc:/3ds");
    let _ = fs::create_dir(DIR);
    let name = if cfg!(feature = "sim-primary") { "sim_account.json" } else { "account.json" };
    let (tmp, dst) = (format!("{DIR}/{name}.tmp"), format!("{DIR}/{name}"));
    if !cfg!(feature = "sim-primary") && fs::metadata(&dst).is_ok() {
        return Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "account.json exists, refusing to overwrite"));
    }
    let mut f = fs::File::create(&tmp)?;
    f.write_all(&a.to_json())?;
    f.sync_all()?;
    drop(f);
    let _ = fs::remove_file(&dst); // sim only; real path was checked above
    fs::rename(&tmp, &dst)
}

/// Decrypt + link + persist. Prints status only: never keys, codes, passwords or the envelope.
fn on_envelope(cipher: &ProvisioningCipher, env: &[u8]) {
    println!("ProvisionEnvelope received ({} B), linking...", env.len());
    let mut rng = OsRng.unwrap_err();
    #[cfg(not(feature = "sim-primary"))]
    let res = flow::complete_link(&mut rng, cipher, env, https_roundtrip);
    #[cfg(feature = "sim-primary")]
    let res = {
        // The simulated primary's stub server stands in for chat.signal.org; no network is touched.
        let sim = SIM.with(|s| s.take()).expect("sim primary");
        flow::complete_link(&mut rng, cipher, env, |req| sim.stub_server(req))
    };
    match res {
        Ok(a) => match save_account(&a) {
            Ok(()) => println!("\nLinked! device id {}\nSaved to {DIR}/", a.device_id),
            Err(e) => println!("\nLinked on the server but SAVE FAILED: {e}\n(credentials lost, remove device from phone)"),
        },
        Err(e) => println!("\nLink FAILED: {e}"),
    }
}
#[cfg(feature = "sim-primary")]
thread_local! { static SIM: std::cell::Cell<Option<tresigma_core::sim::SimPrimary>> = const { std::cell::Cell::new(None) }; }

/// Handle one provisioning-socket message after the address. Returns true when a link was attempted.
fn on_message(ws: &mut Ws, cipher: &ProvisioningCipher, m: &[u8]) -> R<bool> {
    let top = fields(m).ok_or("bad protobuf")?;
    let ty = top.iter().find(|f| f.0 == 1).map_or(0, |f| f.1);
    if let Some(req) = top.iter().find(|f| f.0 == 2) {
        let rf = fields(req.2).ok_or("bad request")?;
        let id = rf.iter().find(|f| f.0 == 4).map_or(0, |f| f.1);
        let field = |n| rf.iter().find(|f| f.0 == n).map_or(&[][..], |f| f.2);
        if field(1) == b"PUT" && field(2) == b"/v1/message" {
            ws.send(2, &ws_response(id, 200))?; // ack first, like LSR/libsignal
            on_envelope(cipher, field(3));
            return Ok(true);
        }
        // Not part of the linking handshake: report (verb/path only) and answer 404.
        println!("ws request {} {} ({} B body)", String::from_utf8_lossy(field(1)), String::from_utf8_lossy(field(2)), field(3).len());
        ws.send(2, &ws_response(id, 404))?;
    } else {
        // 65 B type-2 messages are the server's RESPONSE{id,200,"OK"} to our /v1/keepalive/provisioning
        // requests (verified live in Azahar). Only a non-200 is worth showing.
        let rs = top.iter().find(|f| f.0 == 3).and_then(|f| fields(f.2)).unwrap_or_default();
        let status = rs.iter().find(|f| f.0 == 2).map_or(0, |f| f.1);
        if ty != 2 || status != 200 { println!("ws msg type {ty} status {status} ({} B)", m.len()); }
    }
    Ok(false)
}

struct Apps;
fn main() {
    let gfx = Gfx::new().unwrap();
    let mut hid = Hid::new().unwrap();
    let apps = Apps;
    let _soc = Soc::new();
    let console = Console::new(gfx.bottom_screen.borrow_mut());
    println!("tresigma 0.1 (phase 1c{})\nSTART = exit\n", if cfg!(feature = "sim-primary") { ", SIM PRIMARY" } else { "" });
    let _ = &console;
    let mut log = |s: &str| println!("{s}");
    let mut exit = || { hid.scan_input(); hid.keys_down().contains(KeyPad::START) };
    let res = link_url(&apps, &gfx, &mut log, &mut exit);
    let (mut ws, mut cipher) = (None, None);
    match res {
        Ok((url, w, c)) => {
            println!("URL:\n{url}\n");
            match draw_qr(&gfx, &url) {
                Ok(n) => println!("QR v{} ({n} modules) shown on top.\nScan with Signal > Linked devices.", (n - 17) / 4),
                Err(e) => println!("ERROR {e}"),
            }
            let (h, l) = heap();
            println!("heap {h}K linear free {l}K");
            ws = Some(w);
            cipher = Some(c);
        }
        Err(e) => println!("ERROR: {e}"),
    }
    let mut last = Instant::now();
    let mut kid = 100u64;
    #[cfg(feature = "sim-primary")]
    let mut sim_at = ws.is_some().then(Instant::now);
    while gfx.wait_for_vblank() == () && hid_loop(&mut hid) {
        if let (Some(w), Some(c)) = (ws.as_mut(), cipher.as_ref()) {
            // keepalive every 30s; any socket error is shown, never fatal
            #[cfg(feature = "sim-primary")]
            if sim_at.is_some_and(|t| t.elapsed() > Duration::from_secs(3)) {
                sim_at = None;
                let sim = tresigma_core::sim::SimPrimary::new(&mut OsRng.unwrap_err(), Some("+34600000000"));
                let env = sim.envelope(&mut OsRng.unwrap_err(), &c.0.public_key);
                SIM.with(|s| s.set(Some(sim)));
                on_envelope(c, &env);
                ws = None;
                continue;
            }
            let r = w.poll(0).and_then(|ev| {
                if let Ev::Msg(m) = ev { if on_message(w, c, &m)? { return Ok(true); } }
                if last.elapsed() > Duration::from_secs(30) { last = Instant::now(); kid += 1; w.send(2, &ws_request(kid, "GET", "/v1/keepalive/provisioning"))?; }
                Ok(false)
            });
            match r { Ok(true) => ws = None, Ok(false) => {}, Err(e) => { println!("ERROR: {e}"); ws = None; } }
        }
        unsafe { gfxFlushBuffers(); gfxSwapBuffers(); }
    }
    unsafe { ts_close() };
}
extern "C" { fn gfxFlushBuffers(); fn gfxSwapBuffers(); }
fn hid_loop(h: &mut Hid) -> bool { h.scan_input(); !h.keys_down().contains(KeyPad::START) }
