//! Phase 6 feasibility bench: Opus + SRTP crypto cost, UDP/STUN reachability, on 3DS (Azahar or hardware).
//! Times are svcGetSystemTick (268.11 MHz). Under Azahar that clock counts *emulated* guest cycles
//! (see calibration line), not host time; marker files give host wall-clock via mtime.
use aes::Aes128;
use ctr::cipher::{KeyIvInit, StreamCipher};
use ctru::prelude::*;
use ctru::services::gfx::Screen;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use std::io::Write;
use std::net::{ToSocketAddrs, UdpSocket};
use std::time::Duration;

const HZ: f64 = 268_111_856.0;
const DIR: &str = "sdmc:/3ds/tresigma/calls";

extern "C" {
    fn ob_ticks() -> u64;
    fn ob_loop(n: u32);
    fn ob_memloop(buf: *mut u8, n: u32);
    fn ob_init(rate: i32, drate: i32, br: i32, cplx: i32, fms: i32, esz: *mut i32, dsz: *mut i32) -> i32;
    fn ob_fsamp() -> i32;
    fn ob_modes(i: i32) -> i32;
    fn ob_encode(pcm: *const i16, nf: i32) -> i32;
    fn ob_decode(nf: i32, plc_every: i32, out: *mut i16) -> i32;
    fn ob_free();
    fn ob_gcm(keybits: i32, len: i32, n: i32) -> i32;
    fn ob_cm_sha1(len: i32, n: i32) -> i32;
    fn mallinfo() -> [i32; 10];
}

fn heap_kb() -> i32 { unsafe { mallinfo()[7] / 1024 } }
fn mark(n: &str) { let _ = std::fs::File::create(format!("{DIR}/mark_{n}")); }
fn ms(t: u64) -> f64 { t as f64 * 1000.0 / HZ }

struct Out { top: Vec<String>, bot: Vec<String>, log: String }
impl Out {
    fn t(&mut self, s: String) { self.log += &format!("{s}\n"); self.top.push(s); }
    fn b(&mut self, s: String) { self.log += &format!("{s}\n"); self.bot.push(s); }
}

fn speech(rate: usize, secs: f32) -> Vec<i16> {
    let (n, mut ph, mut rng) = ((rate as f32 * secs) as usize, 0f32, 12345u32);
    (0..n).map(|i| {
        let t = i as f32 / rate as f32;
        let f0 = 110.0 + 25.0 * (t * 2.1).sin();
        ph += 2.0 * std::f32::consts::PI * f0 / rate as f32;
        let env = (0.5 + 0.5 * (t * 7.0).sin()).max(0.0); // ~syllable rate
        let mut s = 0.0;
        for k in 1..=10 { s += (k as f32 * ph).sin() / k as f32 * if k == 3 || k == 7 { 1.6 } else { 1.0 }; }
        rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
        let noise = ((rng >> 16) as f32 / 32768.0 - 1.0) * 0.08;
        ((s * env * 0.35 + noise) * 12000.0) as i16
    }).collect()
}

fn opus_bench(o: &mut Out, rate: i32, drate: i32, br: i32, cplx: i32, fms: i32) {
    let nf: i32 = 100; // 100 frames
    let (mut e, mut d) = (0, 0);
    let h0 = heap_kb();
    if unsafe { ob_init(rate, drate, br, cplx, fms, &mut e, &mut d) } != 0 { o.t("opus init fail".into()); return; }
    let h1 = heap_kb();
    let fsamp = unsafe { ob_fsamp() } as usize;
    let pcm = speech(rate as usize, (nf as usize * fsamp) as f32 / rate as f32 + 0.1);
    let mut out = vec![0i16; 5760];
    unsafe {
        ob_encode(pcm.as_ptr(), 2); ob_decode(2, 0, out.as_mut_ptr()); // warm caches/state
        let t0 = ob_ticks(); let bytes = ob_encode(pcm.as_ptr(), nf);
        let t1 = ob_ticks(); let md = (ob_modes(0), ob_modes(1), ob_modes(2)); ob_decode(nf, 0, out.as_mut_ptr());
        let t2 = ob_ticks(); ob_decode(nf, 5, out.as_mut_ptr());
        let t3 = ob_ticks();
        let per = nf as f64;
        let (en, de, pl) = (ms(t1 - t0) / per, ms(t2 - t1) / per, ms(t3 - t2) / per);
        let fr = fms as f64;
        let kbps = bytes as f64 * 8.0 / (nf as f64 * fr);
        o.t(format!("{}>{}k {}k c{} {}ms: enc {:.2} dec {:.2} plc {:.2} S{}H{}C{}", rate / 1000, drate / 1000, br / 1000, cplx, fms, en, de, pl, md.0, md.1, md.2));
        o.log += &format!("   cpu%% (ideal 1 CPI) enc+dec = {:.1}%%  actual {:.1} kbps  state enc {}B dec {}B  heap +{}KB\n",
            (en + de) / fr * 100.0, kbps, e, d, h1 - h0);
        ob_free();
    }
}

fn crypto(o: &mut Out) {
    let n = 2000;
    for len in [60, 240] {
        let mut row = format!("len{len}:");
        for (name, f) in [
            ("gcm256", Box::new(move || unsafe { ob_gcm(256, len, n) }) as Box<dyn Fn() -> i32>),
            ("gcm128", Box::new(move || unsafe { ob_gcm(128, len, n) })),
            ("cm+sha1", Box::new(move || unsafe { ob_cm_sha1(len, n) })),
        ] {
            let t0 = unsafe { ob_ticks() }; let r = f(); let t = unsafe { ob_ticks() } - t0;
            row += &format!(" {name} {:.0}us", ms(t) * 1000.0 / n as f64 + 0.0 * r as f64);
        }
        // RustCrypto soft AES-CTR + HMAC-SHA1 (what a pure-Rust stack would use)
        let mac0 = <Hmac<Sha1> as KeyInit>::new_from_slice(&[5u8; 20]).unwrap();
        let mut buf = vec![4u8; len as usize];
        let t0 = unsafe { ob_ticks() };
        for i in 0..n {
            let mut c = ctr::Ctr128BE::<Aes128>::new(&[1u8; 16].into(), &[2u8; 16].into());
            c.apply_keystream(&mut buf);
            let mut m = mac0.clone(); m.update(&[3u8; 12]); m.update(&buf); m.update(&(i as u32).to_be_bytes());
            std::hint::black_box(m.finalize().into_bytes());
        }
        let t = unsafe { ob_ticks() } - t0;
        row += &format!(" rc-cm+sha1 {:.0}us", ms(t) * 1000.0 / n as f64);
        o.b(row);
    }
}

fn stun(o: &mut Out) {
    let _soc = match Soc::new() { Ok(s) => s, Err(e) => { o.b(format!("STUN: soc init fail {e:?}")); return; } };
    let addr = match ("stun.l.google.com", 19302).to_socket_addrs().ok().and_then(|mut a| a.find(|x| x.is_ipv4())) {
        Some(a) => a, None => { o.b("STUN: DNS fail".into()); return; }
    };
    let s = UdpSocket::bind("0.0.0.0:0").unwrap();
    s.set_read_timeout(Some(Duration::from_secs(4))).ok();
    let mut req = [0u8; 20];
    req[1] = 1; req[4..8].copy_from_slice(&0x2112A442u32.to_be_bytes());
    for (i, b) in req[8..].iter_mut().enumerate() { *b = (i * 37 + 11) as u8; }
    mark("stun_send");
    let t0 = unsafe { ob_ticks() };
    if let Err(e) = s.send_to(&req, addr) { o.b(format!("STUN send fail {e}")); return; }
    let mut buf = [0u8; 512];
    match s.recv_from(&mut buf) {
        Ok((n, _)) => {
            let t = unsafe { ob_ticks() } - t0; mark("stun_recv");
            let ok = n >= 20 && buf[0] == 1 && buf[1] == 1 && buf[8..20] == req[8..20];
            let (mut p, mut mapped) = (20, false);
            while p + 4 <= n { let (ty, l) = (u16::from_be_bytes([buf[p], buf[p + 1]]), u16::from_be_bytes([buf[p + 2], buf[p + 3]]) as usize);
                if ty == 0x0020 || ty == 0x0001 { mapped = true; } p += 4 + (l + 3) / 4 * 4; }
            o.b(format!("STUN: UDP ok={ok} {n}B mapped-addr={mapped} rtt(emu clock) {:.0}ms", ms(t)));
        }
        Err(e) => o.b(format!("STUN: no reply ({e})")),
    }
}

fn main() {
    let _ = std::fs::create_dir_all(DIR);
    let gfx = Gfx::new().unwrap();
    let mut o = Out { top: vec![], bot: vec![], log: String::new() };
    mark("start");

    let t0 = unsafe { ob_ticks() }; unsafe { ob_loop(20_000_000) }; let t = unsafe { ob_ticks() } - t0;
    mark("calib");
    o.t(format!("calib: 40M instr = {} ticks ({:.3} tick/instr)", t, t as f64 / 40e6));
    o.log += &format!("   ={:.1} ms at 268.11MHz\n", ms(t));

    // 4 MiB x 8 passes (= 1M lines): >> 16 KB L1, small enough for the Old 3DS heap (a 33 MiB Vec aborted there).
    let mut big = vec![1u8; 4 << 20];
    let t0 = unsafe { ob_ticks() }; for _ in 0..8 { unsafe { ob_memloop(big.as_mut_ptr(), 1 << 17) } } let t = unsafe { ob_ticks() } - t0;
    o.t(format!("memcal: 1M cache-line misses = {:.3} tick/instr", t as f64 / 3.145728e6));
    drop(big);
    // (encode rate, decode rate, bitrate, complexity, ptime)
    for (r, dr, b, c, f) in [(16000, 16000, 16000, 9, 20), (16000, 16000, 24000, 9, 20), (16000, 16000, 24000, 5, 20), (16000, 16000, 24000, 2, 20), (16000, 16000, 16000, 1, 20), (16000, 16000, 16000, 0, 20),
                             (48000, 48000, 32000, 9, 20), (48000, 48000, 32000, 9, 60), (48000, 16000, 32000, 9, 20), (48000, 16000, 32000, 9, 60),
                             (48000, 48000, 24000, 5, 20)] {
        opus_bench(&mut o, r, dr, b, c, f);
    }
    mark("opus");
    crypto(&mut o);
    mark("crypto");
    // STUN is a one-shot network probe: skipped when the host created this flag file (study allowed 1 request).
    if std::path::Path::new("sdmc:/3ds/tresigma/calls_nostun").exists() { o.b("STUN: skipped (flag file)".into()); } else { stun(&mut o); }
    mark("end");

    let _ = std::fs::write(format!("{DIR}/bench.txt"), &o.log);
    // show on both screens, then dump raw framebuffers (col-major BGR8)
    let top = Console::new(gfx.top_screen.borrow_mut());
    for l in &o.top { println!("{}", &l[..l.len().min(50)]); }
    let bot = Console::new(gfx.bottom_screen.borrow_mut());
    bot.select();
    for l in &o.bot { println!("{}", l); }
    let mut hid = Hid::new().unwrap();
    for _ in 0..10 { gfx.wait_for_vblank(); }
    drop(top); drop(bot);
    let dump = |suf: &str, w: usize, fb: *const u8| {
        let buf = unsafe { std::slice::from_raw_parts(fb, w * 240 * 3) };
        if let Ok(mut f) = std::fs::File::create(format!("{DIR}/{suf}.raw")) { let _ = f.write_all(buf); }
    };
    dump("top", 400, gfx.top_screen.borrow_mut().raw_framebuffer().ptr);
    dump("bot", 320, gfx.bottom_screen.borrow_mut().raw_framebuffer().ptr);
    mark("dumped");
    loop { gfx.wait_for_vblank(); hid.scan_input(); if hid.keys_down().contains(KeyPad::START) { break; } }
}
